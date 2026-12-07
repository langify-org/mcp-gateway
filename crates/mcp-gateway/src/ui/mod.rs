//! Zero-JS Maud operator Web UI and `/api/status` bound to `server.ui_listen` (§5.1, §5.3, §6.1).
//!
//! Enforces Invariant `C2` (`SingleOperatorAdminBoundary`):
//! - Every `VaultAdmin` operation is accessed strictly through `Guarded<VaultAdmin, OperatorProof>::access(&proof)`.
//! - Every TV-Login approval (`approve_code`, `clear_pending_approvals`, `pending_approval_count`)
//!   statically requires `&OperatorProof`.
//! - `POST /logout` bumps `admin_epoch` in the OBV1 vault via `VaultAdmin::bump_admin_epoch()` and
//!   synchronizes `AuthServer::set_admin_epoch(new_epoch)` for immediate server-side session revocation.

mod views;

use std::future::Future;
use std::str::FromStr;
use std::sync::Arc;

use axum::extract::{Form, Path, Query, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use gateway_auth::{
    ApprovalError, AuthServer, OperatorAuthError, OperatorProof, session_cookie_name,
};
use gateway_core::{ClientId, EndpointName, Guarded, UnixSecs};
use serde::Deserialize;
use serde_json::json;
use token_vault::{
    BeginOutcome, CredentialId, FlowNonce, PendingError, RemoteRevocation, VaultAdmin,
    VaultAdminError, parse_endpoints_fingerprint_hex,
};

use crate::config::UiPublicSettings;
use crate::html::html_resp;
use crate::http_guards::{
    BrowserGuardConfig, SecurityHeadersConfig, bearer_token, browser_guard, healthz,
    join_base_path, matching_cookies, security_headers, see_other,
};
use crate::state::{GatewayConfigSnapshot, GatewayRuntimeState, auth_server, unix_now};

#[derive(Clone)]
pub(super) struct UiState {
    auth: AuthServer,
    vault_admin: Arc<Guarded<VaultAdmin, OperatorProof>>,
    ui_cfg: UiPublicSettings,
    base_path: String,
}

impl UiState {
    fn new(snapshot: Arc<GatewayConfigSnapshot>, runtime: Arc<GatewayRuntimeState>) -> Self {
        let auth = auth_server(&snapshot, &runtime);
        let base_path = snapshot.ui.public_base_url.base_path_prefix().to_owned();
        Self {
            auth,
            vault_admin: Arc::clone(&runtime.vault_admin),
            ui_cfg: snapshot.ui.clone(),
            base_path,
        }
    }

    pub(super) fn path(&self, suffix: &str) -> String {
        join_base_path(&self.base_path, suffix)
    }

    pub(super) fn cfg(&self) -> &UiPublicSettings {
        &self.ui_cfg
    }

    pub(super) fn auth(&self) -> &AuthServer {
        &self.auth
    }

    fn is_https(&self) -> bool {
        self.ui_cfg.public_base_url.is_https()
    }

    fn cookie_path(&self) -> &str {
        if self.is_https() || self.base_path.is_empty() {
            "/"
        } else {
            &self.base_path
        }
    }

    fn session_cookie_name(&self) -> &'static str {
        session_cookie_name(self.is_https())
    }

    fn oauth_flow_cookie_name(&self, cred_id: &CredentialId) -> String {
        if self.is_https() {
            format!("__Host-mcpgw_oauth_flow.{}", cred_id.as_str())
        } else {
            format!("mcpgw_oauth_flow.{}", cred_id.as_str())
        }
    }

    fn with_cookie(&self, mut resp: Response, name: &str, val: &str, max_age: u64) -> Response {
        let secure = if self.is_https() { "; Secure" } else { "" };
        let hdr = HeaderValue::from_str(&format!(
            "{name}={val}; HttpOnly; SameSite=Lax; Path={}; Max-Age={max_age}{secure}",
            self.cookie_path()
        ))
        .expect("valid UI Set-Cookie header");
        resp.headers_mut().append(header::SET_COOKIE, hdr);
        resp
    }

    fn session_cookie_proof(&self, headers: &HeaderMap, now: UnixSecs) -> Option<OperatorProof> {
        matching_cookies(headers, self.session_cookie_name())
            .find_map(|v| self.auth.verify_operator_session(v, now).ok())
    }

    fn browser_proof(&self, headers: &HeaderMap, now: UnixSecs) -> Option<OperatorProof> {
        if self.ui_cfg.allow_unauthenticated {
            self.auth.issue_unauthenticated_operator_proof().ok()
        } else {
            self.session_cookie_proof(headers, now)
        }
    }

    fn notice(&self, notice: Notice) -> Response {
        see_other(&self.path(&format!("/?notice={}", notice.code())))
    }

    fn err_page(&self, status: StatusCode, msg: &str) -> Response {
        html_resp(status, views::render_error_page(self, msg))
    }

    fn vault_err(&self, err: VaultAdminError) -> Response {
        self.err_page(vault_err_status(&err), &err.to_string())
    }

    fn require_cred(
        &self,
        headers: &HeaderMap,
        raw_id: &str,
        now: UnixSecs,
    ) -> Result<(OperatorProof, CredentialId), Response> {
        let Some(proof) = self.browser_proof(headers, now) else {
            return Err(see_other(&self.path("/login")));
        };
        let id = CredentialId::from_str(raw_id)
            .map_err(|_| self.err_page(StatusCode::BAD_REQUEST, "Invalid credential ID."))?;
        Ok((proof, id))
    }
}

/// Builds the private operator UI + `/api/status` router bound to `server.ui_listen`.
pub fn router(snapshot: Arc<GatewayConfigSnapshot>, runtime: Arc<GatewayRuntimeState>) -> Router {
    let base = &snapshot.ui.public_base_url;
    let is_https = base.is_https();
    let guard_cfg = BrowserGuardConfig::new(base.authority(), base.origin(), is_https)
        .with_healthz_host_exemption(base.base_path_prefix());
    let sec_cfg = SecurityHeadersConfig::new(is_https, "same-origin");

    let state = UiState::new(snapshot, runtime);
    let mut app = Router::new()
        .route(&state.path("/healthz"), get(healthz))
        .route(&state.path("/api/status"), get(api_status))
        .route(&state.path("/login"), get(login_get).post(login_post))
        .route(&state.path("/logout"), post(logout_post))
        .route(&state.path("/"), get(dashboard))
        .route(&state.path("/approvals"), post(approvals_post))
        .route(&state.path("/approvals/clear"), post(approvals_clear_post))
        .route(&state.path("/auth/start/{id}"), post(auth_start))
        .route(&state.path("/auth/callback/{id}"), get(auth_callback))
        .route(&state.path("/oauth/callback/{id}"), get(auth_callback))
        .route(&state.path("/auth/paste/{id}"), post(auth_paste))
        .route(&state.path("/auth/revoke/{id}"), post(auth_revoke));

    if !state.base_path.is_empty() {
        app = app
            .route("/healthz", get(healthz))
            .route(&state.base_path, get(dashboard));
    }

    app.with_state(state)
        .layer(middleware::from_fn_with_state(guard_cfg, browser_guard))
        .layer(middleware::from_fn_with_state(sec_cfg, security_headers))
}

async fn try_credential_flow_cookies<F, Fut>(
    state: &UiState,
    cred_id: &CredentialId,
    headers: &HeaderMap,
    mut attempt: F,
) -> Result<Result<(), VaultAdminError>, Response>
where
    F: FnMut(FlowNonce) -> Fut,
    Fut: Future<Output = Result<(), VaultAdminError>>,
{
    let cookie_name = state.oauth_flow_cookie_name(cred_id);
    let cookies: Vec<&str> = matching_cookies(headers, &cookie_name).collect();
    if cookies.is_empty() {
        return Err(state.err_page(
            StatusCode::BAD_REQUEST,
            "Missing authorization flow cookie. Please start login again from the dashboard.",
        ));
    }
    let mut last_err: Option<VaultAdminError> = None;
    for raw in cookies {
        let Ok(nonce) = FlowNonce::decode(raw) else {
            last_err = Some(VaultAdminError::Pending(PendingError::FlowNonceMismatch));
            continue;
        };
        match attempt(nonce).await {
            Ok(()) => return Ok(Ok(())),
            Err(err @ VaultAdminError::Pending(PendingError::FlowNonceMismatch)) => {
                last_err = Some(err);
            }
            Err(err) => return Ok(Err(err)),
        }
    }
    Ok(Err(last_err.unwrap_or(VaultAdminError::Pending(
        PendingError::FlowNonceMismatch,
    ))))
}

fn json_resp(status: StatusCode, hdr: (HeaderName, &'static str), code: &str) -> Response {
    (
        status,
        [(hdr.0, HeaderValue::from_static(hdr.1))],
        Json(json!({ "error": code })),
    )
        .into_response()
}

async fn api_status(State(state): State<UiState>, headers: HeaderMap) -> Response {
    let now = unix_now();
    if let Some(proof) = state.browser_proof(&headers, now) {
        let report = state.vault_admin.access(&proof).status();
        return Json(report).into_response();
    }
    if let Some(tok) = bearer_token(&headers) {
        match state.auth.verify_operator_token(tok, now) {
            Ok((proof, _)) => {
                let report = state.vault_admin.access(&proof).status();
                return Json(report).into_response();
            }
            Err(OperatorAuthError::RateLimited { retry_after_secs }) => {
                let mut resp = (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({
                        "error": "rate_limited",
                        "retry_after_secs": retry_after_secs,
                    })),
                )
                    .into_response();
                if let Ok(val) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                    resp.headers_mut().insert(header::RETRY_AFTER, val);
                }
                return resp;
            }
            Err(_) => {}
        }
    }
    json_resp(
        StatusCode::UNAUTHORIZED,
        (header::WWW_AUTHENTICATE, "Bearer"),
        "unauthorized",
    )
}

async fn login_get(State(state): State<UiState>, headers: HeaderMap) -> Response {
    if state.browser_proof(&headers, unix_now()).is_some() {
        return see_other(&state.path("/"));
    }
    html_resp(StatusCode::OK, views::render_login(&state, None))
}

#[derive(Deserialize)]
struct LoginForm {
    token: String,
}

async fn login_post(State(state): State<UiState>, Form(form): Form<LoginForm>) -> Response {
    if state.ui_cfg.allow_unauthenticated {
        return see_other(&state.path("/"));
    }
    match state.auth.verify_operator_token(&form.token, unix_now()) {
        Ok((_proof, cookie)) => state.with_cookie(
            see_other(&state.path("/")),
            state.session_cookie_name(),
            cookie.as_str(),
            cookie.max_age_secs(),
        ),
        Err(OperatorAuthError::InvalidToken) => html_resp(
            StatusCode::UNAUTHORIZED,
            views::render_login(&state, Some("Invalid operator token.")),
        ),
        Err(OperatorAuthError::RateLimited { retry_after_secs }) => {
            let msg = format!(
                "Too many failed login attempts. Please wait {retry_after_secs} seconds and try again."
            );
            let mut resp = html_resp(
                StatusCode::TOO_MANY_REQUESTS,
                views::render_login(&state, Some(&msg)),
            );
            if let Ok(val) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
            resp
        }
        Err(OperatorAuthError::TokenAuthDisabled) => see_other(&state.path("/")),
        Err(_) => html_resp(
            StatusCode::UNAUTHORIZED,
            views::render_login(&state, Some("Authentication failed.")),
        ),
    }
}

async fn logout_post(State(state): State<UiState>, headers: HeaderMap) -> Response {
    if state.ui_cfg.allow_unauthenticated {
        return see_other(&state.path("/"));
    }
    let now = unix_now();
    if let Some(proof) = state.session_cookie_proof(&headers, now) {
        // MAJ-04: Run OBV1 `admin_epoch` disk persistence AND in-memory `AuthServer` sync in a
        // detached task so a client disconnect mid-`fsync` cannot cancel `set_admin_epoch`.
        let vault_admin = Arc::clone(&state.vault_admin);
        let auth = state.auth.clone();
        let sync_res = tokio::spawn(async move {
            let new_epoch = vault_admin.access(&proof).bump_admin_epoch().await?;
            // Synchronize gateway-auth's monotonic admin_epoch lower bound immediately (M-3).
            auth.set_admin_epoch(new_epoch);
            Ok::<u64, VaultAdminError>(new_epoch)
        })
        .await;
        match sync_res {
            Ok(Ok(_new_epoch)) => {}
            Ok(Err(err)) => {
                tracing::warn!(error = %err, "failed to persist logout admin_epoch");
                return state.with_cookie(state.vault_err(err), state.session_cookie_name(), "", 0);
            }
            Err(join_err) => {
                tracing::error!(error = %join_err, "logout admin_epoch sync task failed");
                return state.with_cookie(
                    state.err_page(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Failed to complete logout.",
                    ),
                    state.session_cookie_name(),
                    "",
                    0,
                );
            }
        }
    }
    state.with_cookie(
        see_other(&state.path("/login")),
        state.session_cookie_name(),
        "",
        0,
    )
}

#[derive(Deserialize, Default)]
struct DashboardQuery {
    #[serde(default)]
    notice: Option<String>,
}

async fn dashboard(
    State(state): State<UiState>,
    headers: HeaderMap,
    Query(query): Query<DashboardQuery>,
) -> Response {
    let now = unix_now();
    let Some(proof) = state.browser_proof(&headers, now) else {
        return see_other(&state.path("/login"));
    };
    let notice = query.notice.as_deref().and_then(Notice::from_code);
    let report = state.vault_admin.access(&proof).status();
    let pending_approvals = state.auth.pending_approval_count(&proof, now);
    html_resp(
        StatusCode::OK,
        views::render_dashboard(&state, &report.credentials, pending_approvals, notice, None),
    )
}

#[derive(Deserialize)]
struct ApprovalForm {
    code: String,
    client_id: String,
    endpoint: String,
}

async fn approvals_post(
    State(state): State<UiState>,
    headers: HeaderMap,
    Form(form): Form<ApprovalForm>,
) -> Response {
    let now = unix_now();
    let Some(proof) = state.browser_proof(&headers, now) else {
        return see_other(&state.path("/login"));
    };

    let res = (|| -> Result<(ClientId, EndpointName), (StatusCode, String)> {
        let client_id = ClientId::parse(&form.client_id)
            .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid client_id.".to_owned()))?;
        let endpoint = EndpointName::parse(&form.endpoint)
            .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid endpoint.".to_owned()))?;
        state
            .auth
            .approve_code(&proof, &form.code, &client_id, &endpoint, now)
            .map(|_| (client_id, endpoint))
            .map_err(|err| {
                let status = match err {
                    ApprovalError::TableFull => StatusCode::CONFLICT,
                    ApprovalError::InvalidCodeFormat
                    | ApprovalError::UnknownClient
                    | ApprovalError::UnknownEndpoint
                    | ApprovalError::ClientNotAuthorized => StatusCode::BAD_REQUEST,
                };
                (status, err.to_string())
            })
    })();

    match res {
        Ok((client_id, endpoint)) => {
            tracing::info!(
                client_id = %client_id,
                endpoint = %endpoint,
                "operator approved TV-Login confirmation code"
            );
            state.notice(Notice::Approved)
        }
        Err((status, msg)) => {
            tracing::warn!(
                status = status.as_u16(),
                reason = %msg,
                "operator TV-Login approval rejected"
            );
            let report = state.vault_admin.access(&proof).status();
            let pending_approvals = state.auth.pending_approval_count(&proof, now);
            html_resp(
                status,
                views::render_dashboard(
                    &state,
                    &report.credentials,
                    pending_approvals,
                    None,
                    Some(&msg),
                ),
            )
        }
    }
}

async fn approvals_clear_post(State(state): State<UiState>, headers: HeaderMap) -> Response {
    let now = unix_now();
    let Some(proof) = state.browser_proof(&headers, now) else {
        return see_other(&state.path("/login"));
    };
    let _ = state.auth.clear_pending_approvals(&proof);
    state.notice(Notice::ApprovalsCleared)
}

fn extract_confirm_fingerprint(body: &[u8]) -> Result<Option<[u8; 32]>, &'static str> {
    if body.is_empty() {
        return Ok(None);
    }
    let raw = std::str::from_utf8(body).map_err(|_| "Invalid form encoding.")?;
    for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
        if k == "confirm_fingerprint" && !v.is_empty() {
            return parse_endpoints_fingerprint_hex(&v)
                .map(Some)
                .ok_or("Invalid endpoint confirmation fingerprint.");
        }
    }
    Ok(None)
}

async fn auth_start(
    State(state): State<UiState>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    let (proof, cred_id) = state.require_cred(&headers, &raw_id, unix_now())?;
    let confirmed_fp = extract_confirm_fingerprint(&body)
        .map_err(|msg| state.err_page(StatusCode::BAD_REQUEST, msg))?;

    match state
        .vault_admin
        .access(&proof)
        .begin_connect(&cred_id, confirmed_fp)
        .await
        .map_err(|e| state.vault_err(e))?
    {
        BeginOutcome::Confirm {
            endpoints,
            changed,
            fingerprint_hex,
        } => Ok(html_resp(
            StatusCode::OK,
            views::render_confirm(&state, &cred_id, &endpoints, changed, &fingerprint_hex),
        )),
        BeginOutcome::Redirect {
            authorize_url,
            flow_nonce,
            manual_paste_redirect_uri: None,
        } => {
            let encoded = flow_nonce.encode();
            let cookie_name = state.oauth_flow_cookie_name(&cred_id);
            Ok(state.with_cookie(
                see_other(&authorize_url),
                &cookie_name,
                &encoded,
                state.ui_cfg.upstream_oauth_ttl_secs,
            ))
        }
        BeginOutcome::Redirect {
            authorize_url,
            flow_nonce,
            manual_paste_redirect_uri: Some(redir),
        } => {
            let encoded = flow_nonce.encode();
            let cookie_name = state.oauth_flow_cookie_name(&cred_id);
            let resp = html_resp(
                StatusCode::OK,
                views::render_manual_paste(&state, &cred_id, Some((&authorize_url, &redir)), None),
            );
            Ok(state.with_cookie(
                resp,
                &cookie_name,
                &encoded,
                state.ui_cfg.upstream_oauth_ttl_secs,
            ))
        }
    }
}

#[derive(Deserialize, Default)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
}

async fn auth_callback(
    State(state): State<UiState>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Result<Response, Response> {
    let (proof, cred_id) = state.require_cred(&headers, &raw_id, unix_now())?;
    if q.error.is_some() {
        return Err(state.err_page(
            StatusCode::BAD_REQUEST,
            "The authorization server returned an error. Return to the dashboard to retry.",
        ));
    }
    let (Some(code), Some(oauth_state)) = (
        q.code.filter(|s| !s.is_empty()),
        q.state.filter(|s| !s.is_empty()),
    ) else {
        return Err(state.err_page(
            StatusCode::BAD_REQUEST,
            "Missing required `code` or `state` callback parameters.",
        ));
    };
    let iss = q.iss.as_deref();
    try_credential_flow_cookies(&state, &cred_id, &headers, |nonce| {
        let admin = state.vault_admin.access(&proof);
        let (id, c, st) = (&cred_id, &code, &oauth_state);
        async move { admin.finish_connect(id, c, st, iss, &nonce).await }
    })
    .await?
    .map_err(|e| state.vault_err(e))?;

    // Clear ONLY this credential's flow cookie on verified completion!
    let cookie_name = state.oauth_flow_cookie_name(&cred_id);
    Ok(state.with_cookie(state.notice(Notice::Connected), &cookie_name, "", 0))
}

#[derive(Deserialize)]
struct PasteForm {
    callback_url: String,
}

async fn auth_paste(
    State(state): State<UiState>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<PasteForm>,
) -> Result<Response, Response> {
    let (proof, cred_id) = state.require_cred(&headers, &raw_id, unix_now())?;
    let res = try_credential_flow_cookies(&state, &cred_id, &headers, |nonce| {
        let admin = state.vault_admin.access(&proof);
        let (id, url) = (&cred_id, &form.callback_url);
        async move { admin.finish_connect_from_url(id, url, &nonce).await }
    })
    .await?;
    match res {
        Ok(()) => {
            let cookie_name = state.oauth_flow_cookie_name(&cred_id);
            Ok(state.with_cookie(state.notice(Notice::Connected), &cookie_name, "", 0))
        }
        Err(err) if is_retryable_paste_error(&err) => Ok(html_resp(
            StatusCode::BAD_REQUEST,
            views::render_manual_paste(&state, &cred_id, None, Some(&err.to_string())),
        )),
        Err(err) => Err(state.vault_err(err)),
    }
}

fn is_retryable_paste_error(err: &VaultAdminError) -> bool {
    match err {
        VaultAdminError::Pending(PendingError::UnknownState | PendingError::FlowNonceMismatch)
        | VaultAdminError::InvalidCallback(_) => true,
        VaultAdminError::Pending(
            PendingError::Expired | PendingError::StaleEpoch | PendingError::TooManyPending,
        )
        | VaultAdminError::AuthorizationDenied(_)
        | VaultAdminError::UnknownCredential(_)
        | VaultAdminError::NotOAuthCredential(_)
        | VaultAdminError::MissingRegistrationEndpoint
        | VaultAdminError::OAuth(_)
        | VaultAdminError::StaleFlow
        | VaultAdminError::Vault(_)
        | VaultAdminError::Entropy(_) => false,
    }
}

async fn auth_revoke(
    State(state): State<UiState>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let (proof, cred_id) = state.require_cred(&headers, &raw_id, unix_now())?;
    let remote = state
        .vault_admin
        .access(&proof)
        .disconnect(&cred_id)
        .await
        .map_err(|e| state.vault_err(e))?;
    Ok(state.notice(Notice::Revoke(remote)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Notice {
    Approved,
    ApprovalsCleared,
    Connected,
    Revoke(RemoteRevocation),
}

impl Notice {
    const ALL: [Self; 7] = [
        Self::Approved,
        Self::ApprovalsCleared,
        Self::Connected,
        Self::Revoke(RemoteRevocation::Confirmed),
        Self::Revoke(RemoteRevocation::NothingToRevoke),
        Self::Revoke(RemoteRevocation::NoEndpoint),
        Self::Revoke(RemoteRevocation::Unconfirmed),
    ];

    fn code(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::ApprovalsCleared => "approvals-cleared",
            Self::Connected => "connected",
            Self::Revoke(RemoteRevocation::Confirmed) => "revoked",
            Self::Revoke(RemoteRevocation::NothingToRevoke) => "cleared",
            Self::Revoke(RemoteRevocation::NoEndpoint) => "revoked-locally",
            Self::Revoke(RemoteRevocation::Unconfirmed) => "revoke-unconfirmed",
        }
    }

    fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|n| n.code() == code)
    }

    pub(super) fn banner(self) -> (&'static str, &'static str) {
        match self {
            Self::Approved => (
                "banner ok",
                "Confirmation code approved (valid for 120 seconds for one redemption).",
            ),
            Self::ApprovalsCleared => ("banner ok", "All pending TV-Login approvals cleared."),
            Self::Connected => ("banner ok", "Credential connected successfully."),
            Self::Revoke(RemoteRevocation::Confirmed) => (
                "banner ok",
                "Credential revoked: the provider confirmed the revocation and the gateway deleted its copy.",
            ),
            Self::Revoke(RemoteRevocation::NothingToRevoke) => (
                "banner ok",
                "Credential cleared. The gateway held no tokens for it, so there was nothing to revoke.",
            ),
            Self::Revoke(RemoteRevocation::NoEndpoint) => (
                "banner warn",
                "Removed from this gateway only. The provider advertises no revocation endpoint, so the tokens may stay valid there until they expire. Revoke the grant in the provider's own settings to be sure.",
            ),
            Self::Revoke(RemoteRevocation::Unconfirmed) => (
                "banner warn",
                "Removed from this gateway, but the provider did not confirm the revocation (details are in the gateway log). The tokens may still be valid there. Revoke the grant in the provider's own settings.",
            ),
        }
    }
}

fn vault_err_status(err: &VaultAdminError) -> StatusCode {
    match err {
        VaultAdminError::UnknownCredential(_) => StatusCode::NOT_FOUND,
        VaultAdminError::NotOAuthCredential(_)
        | VaultAdminError::Pending(_)
        | VaultAdminError::StaleFlow
        | VaultAdminError::InvalidCallback(_)
        | VaultAdminError::AuthorizationDenied(_) => StatusCode::BAD_REQUEST,
        VaultAdminError::MissingRegistrationEndpoint | VaultAdminError::OAuth(_) => {
            StatusCode::BAD_GATEWAY
        }
        VaultAdminError::Vault(_) | VaultAdminError::Entropy(_) => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_admin_error_typed_classification() {
        assert!(is_retryable_paste_error(&VaultAdminError::Pending(
            PendingError::UnknownState
        )));
        assert!(is_retryable_paste_error(&VaultAdminError::Pending(
            PendingError::FlowNonceMismatch
        )));
        assert!(is_retryable_paste_error(&VaultAdminError::InvalidCallback(
            "bad url".to_owned()
        )));
        assert!(!is_retryable_paste_error(&VaultAdminError::Pending(
            PendingError::Expired
        )));
        assert!(!is_retryable_paste_error(
            &VaultAdminError::AuthorizationDenied("access_denied".to_owned())
        ));
        assert!(!is_retryable_paste_error(&VaultAdminError::OAuth(
            "token exchange failed".to_owned()
        )));

        assert_eq!(
            vault_err_status(&VaultAdminError::InvalidCallback("bad".to_owned())),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            vault_err_status(&VaultAdminError::AuthorizationDenied("denied".to_owned())),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            vault_err_status(&VaultAdminError::Pending(PendingError::Expired)),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            vault_err_status(&VaultAdminError::OAuth("upstream 500".to_owned())),
            StatusCode::BAD_GATEWAY
        );
    }

    #[test]
    fn extract_confirm_fingerprint_decodes_form_urlencoded() {
        assert_eq!(extract_confirm_fingerprint(b"").unwrap(), None);
        assert_eq!(
            extract_confirm_fingerprint(b"other=value&confirm_fingerprint=").unwrap(),
            None
        );
        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let body = format!("foo=bar&confirm_fingerprint=%30{}", &hex[1..]);
        let parsed = extract_confirm_fingerprint(body.as_bytes())
            .unwrap()
            .expect("fingerprint parsed");
        assert_eq!(parsed[0], 0x01);
        assert_eq!(parsed[31], 0xef);
        assert!(extract_confirm_fingerprint(b"confirm_fingerprint=not-hex").is_err());
        assert!(extract_confirm_fingerprint(&[0xff, 0xfe]).is_err());
    }
}
