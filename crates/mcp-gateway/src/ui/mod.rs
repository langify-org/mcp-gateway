//! Zero-JS Maud operator Web UI and `/api/status` bound to `server.ui_listen`.
//!
//! Uses `token_vault::Operator` exclusively; every Vault operation requires an unforgeable
//! `&SessionProof` minted by `Operator`. Enforces `Host` verification, Fetch Metadata /
//! `Origin` CSRF validation, strict zero-JS CSP, and bounded form body reads.

mod views;

use std::future::Future;
use std::str::FromStr;

use axum::extract::{Form, Path, Query, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use serde::Deserialize;
use serde_json::json;
use token_vault::{
    BeginOutcome, CredentialId, FlowBinding, LoginError, Operator, OperatorError, PendingError,
    RemoteRevocation, SESSION_TTL_SECS, SessionProof, UiPublicInfo,
    parse_endpoints_fingerprint_hex,
};

use crate::html::html_resp;
use crate::http_guards::{
    BrowserGuardConfig, bearer_token, browser_guard, healthz, join_base_path, matching_cookies,
    security_headers, see_other,
};

const FLOW_MAX_AGE_SECS: u64 = 900;

#[derive(Clone)]
pub(super) struct UiState {
    operator: Operator,
    base_path: String,
}

impl UiState {
    fn new(operator: Operator) -> Self {
        let base_path = operator.ui_config().public_base_url.base_path().to_owned();
        Self {
            operator,
            base_path,
        }
    }

    pub(super) fn path(&self, suffix: &str) -> String {
        join_base_path(&self.base_path, suffix)
    }

    pub(super) fn cfg(&self) -> &UiPublicInfo {
        self.operator.ui_config()
    }

    fn with_cookie(&self, mut resp: Response, name: &str, val: &str, max_age: u64) -> Response {
        let cfg = self.cfg();
        let secure = if cfg.is_https { "; Secure" } else { "" };
        let hdr = HeaderValue::from_str(&format!(
            "{name}={val}; HttpOnly; SameSite=Lax; Path={}; Max-Age={max_age}{secure}",
            cfg.cookie_path
        ))
        .expect("valid cookie header");
        resp.headers_mut().append(header::SET_COOKIE, hdr);
        resp
    }

    fn session_cookie_proof(&self, headers: &HeaderMap) -> Option<SessionProof> {
        matching_cookies(headers, self.cfg().session_cookie_name)
            .find_map(|v| self.operator.check_session(v))
    }

    fn browser_session(&self, headers: &HeaderMap) -> Option<SessionProof> {
        self.operator
            .unauthenticated_proof()
            .or_else(|| self.session_cookie_proof(headers))
    }

    fn notice(&self, notice: Notice) -> Response {
        see_other(&self.path(&format!("/?notice={}", notice.code())))
    }

    fn err_page(&self, status: StatusCode, msg: &str) -> Response {
        html_resp(status, views::render_error_page(self, msg))
    }

    fn op_err(&self, err: OperatorError) -> Response {
        self.err_page(op_err_status(&err), &err.to_string())
    }

    fn require_cred(
        &self,
        headers: &HeaderMap,
        raw_id: &str,
    ) -> Result<(SessionProof, CredentialId), Response> {
        let Some(session) = self.browser_session(headers) else {
            return Err(see_other(&self.path("/login")));
        };
        let id = CredentialId::from_str(raw_id)
            .map_err(|_| self.err_page(StatusCode::BAD_REQUEST, "Invalid credential ID."))?;
        Ok((session, id))
    }
}

/// Builds the operator UI + `/api/status` router bound to `server.ui_listen`.
pub fn router(operator: Operator) -> Router {
    let info = operator.ui_config();
    let is_https = info.is_https;
    let guard_cfg = BrowserGuardConfig::new(
        info.public_base_url.authority(),
        info.public_base_url.origin(),
        is_https,
    )
    .with_healthz_host_exemption(info.public_base_url.base_path());

    let state = UiState::new(operator);
    let mut app = Router::new()
        .route(&state.path("/healthz"), get(healthz))
        .route(&state.path("/api/status"), get(api_status))
        .route(&state.path("/login"), get(login_get).post(login_post))
        .route(&state.path("/logout"), post(logout_post))
        .route(&state.path("/"), get(dashboard))
        .route(&state.path("/auth/start/{id}"), post(auth_start))
        .route(&state.path("/auth/callback/{id}"), get(auth_callback))
        .route(&state.path("/auth/paste/{id}"), post(auth_paste))
        .route(&state.path("/auth/revoke/{id}"), post(auth_revoke));

    if !state.base_path.is_empty() {
        app = app
            .route("/healthz", get(healthz))
            .route(&state.base_path, get(dashboard));
    }

    app.with_state(state)
        .layer(middleware::from_fn_with_state(guard_cfg, browser_guard))
        .layer(middleware::from_fn_with_state(is_https, security_headers))
}

fn looks_like_flow_token(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

async fn try_flow_cookies<F, Fut>(
    state: &UiState,
    headers: &HeaderMap,
    mut attempt: F,
) -> Result<Result<(), OperatorError>, Response>
where
    F: FnMut(FlowBinding) -> Fut,
    Fut: Future<Output = Result<(), OperatorError>>,
{
    let cookies: Vec<&str> = matching_cookies(headers, state.cfg().flow_cookie_name).collect();
    if cookies.is_empty() {
        return Err(state.err_page(
            StatusCode::BAD_REQUEST,
            "Missing authorization flow cookie. Please start login again from the dashboard.",
        ));
    }
    let mut last_err = None;
    for raw in cookies {
        match attempt(state.operator.parse_flow_cookie(raw)).await {
            Ok(()) => return Ok(Ok(())),
            Err(err @ OperatorError::Pending(PendingError::FlowCookieMismatch)) => {
                last_err = Some(err);
            }
            Err(err) => return Ok(Err(err)),
        }
    }
    Ok(Err(last_err.expect("non-empty flow cookies")))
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
    if let Some(session) = state.browser_session(&headers) {
        return Json(state.operator.status(&session)).into_response();
    }
    if let Some(tok) = bearer_token(&headers)
        && let Ok(session) = state.operator.check_operator_bearer(tok)
    {
        return Json(state.operator.status(&session)).into_response();
    }
    json_resp(
        StatusCode::UNAUTHORIZED,
        (header::WWW_AUTHENTICATE, "Bearer"),
        "unauthorized",
    )
}

async fn login_get(State(state): State<UiState>, headers: HeaderMap) -> Response {
    if state.browser_session(&headers).is_some() {
        return see_other(&state.path("/"));
    }
    html_resp(StatusCode::OK, views::render_login(&state, None))
}

#[derive(Deserialize)]
struct LoginForm {
    token: String,
}

async fn login_post(State(state): State<UiState>, Form(form): Form<LoginForm>) -> Response {
    let cfg = state.cfg();
    if cfg.is_unauthenticated {
        return see_other(&state.path("/"));
    }
    match state.operator.login(&form.token) {
        Ok((val, _)) => state.with_cookie(
            see_other(&state.path("/")),
            cfg.session_cookie_name,
            &val,
            SESSION_TTL_SECS,
        ),
        Err(LoginError::InvalidToken) => html_resp(
            StatusCode::UNAUTHORIZED,
            views::render_login(&state, Some("Invalid operator token.")),
        ),
        Err(LoginError::UnauthenticatedMode) => see_other(&state.path("/")),
    }
}

async fn logout_post(State(state): State<UiState>, headers: HeaderMap) -> Response {
    let cfg = state.cfg();
    let resp = if !cfg.is_unauthenticated {
        if let Some(session) = state.session_cookie_proof(&headers)
            && let Err(err) = state.operator.logout(&session).await
        {
            tracing::warn!(error = %err, "failed to persist logout session epoch");
            return state.with_cookie(state.op_err(err), cfg.session_cookie_name, "", 0);
        }
        see_other(&state.path("/login"))
    } else {
        see_other(&state.path("/"))
    };
    state.with_cookie(resp, cfg.session_cookie_name, "", 0)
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
    let Some(session) = state.browser_session(&headers) else {
        return see_other(&state.path("/login"));
    };
    let notice = query.notice.as_deref().and_then(Notice::from_code);
    let report = state.operator.status(&session);
    html_resp(
        StatusCode::OK,
        views::render_dashboard(&state, &report.credentials, notice),
    )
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
    let (session, cred_id) = state.require_cred(&headers, &raw_id)?;
    let confirmed_fp = extract_confirm_fingerprint(&body)
        .map_err(|msg| state.err_page(StatusCode::BAD_REQUEST, msg))?;
    let cfg = state.cfg();
    let (flow_raw, flow_binding) = match matching_cookies(&headers, cfg.flow_cookie_name)
        .filter(|v| looks_like_flow_token(v))
        .last()
    {
        Some(raw) => (raw.to_owned(), state.operator.parse_flow_cookie(raw)),
        None => state
            .operator
            .mint_flow_cookie()
            .map_err(|e| state.op_err(e))?,
    };
    let resp = match state
        .operator
        .begin(&session, &cred_id, &flow_binding, confirmed_fp)
        .await
        .map_err(|e| state.op_err(e))?
    {
        BeginOutcome::Confirm {
            endpoints,
            changed,
            fingerprint_hex,
        } => html_resp(
            StatusCode::OK,
            views::render_confirm(&state, &cred_id, &endpoints, changed, &fingerprint_hex),
        ),
        BeginOutcome::Redirect {
            authorize_url,
            manual_paste_redirect_uri: None,
        } => see_other(&authorize_url),
        BeginOutcome::Redirect {
            authorize_url,
            manual_paste_redirect_uri: Some(redir),
        } => html_resp(
            StatusCode::OK,
            views::render_manual_paste(&state, &cred_id, Some((&authorize_url, &redir)), None),
        ),
    };
    Ok(state.with_cookie(resp, cfg.flow_cookie_name, &flow_raw, FLOW_MAX_AGE_SECS))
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
    let (session, cred_id) = state.require_cred(&headers, &raw_id)?;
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
    try_flow_cookies(&state, &headers, |binding| {
        let (op, s, id, c, st) = (&state.operator, &session, &cred_id, &code, &oauth_state);
        async move { op.complete(s, id, &binding, c, st, iss).await }
    })
    .await?
    .map_err(|e| state.op_err(e))?;
    Ok(state.notice(Notice::Connected))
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
    let (session, cred_id) = state.require_cred(&headers, &raw_id)?;
    let res = try_flow_cookies(&state, &headers, |binding| {
        let (op, s, id, url) = (&state.operator, &session, &cred_id, &form.callback_url);
        async move { op.complete_from_url(s, id, &binding, url).await }
    })
    .await?;
    match res {
        Ok(()) => Ok(state.notice(Notice::Connected)),
        Err(err) if is_retryable_paste_error(&err) => Ok(html_resp(
            StatusCode::BAD_REQUEST,
            views::render_manual_paste(&state, &cred_id, None, Some(&err.to_string())),
        )),
        Err(err) => Err(state.op_err(err)),
    }
}

fn is_retryable_paste_error(err: &OperatorError) -> bool {
    match err {
        OperatorError::Pending(PendingError::UnknownState | PendingError::FlowCookieMismatch)
        | OperatorError::InvalidCallback(_) => true,
        OperatorError::Pending(
            PendingError::Expired | PendingError::StaleEpoch | PendingError::TooManyPending,
        )
        | OperatorError::AuthorizationDenied(_)
        | OperatorError::UnknownCredential(_)
        | OperatorError::NotOAuthCredential(_)
        | OperatorError::MissingRegistrationEndpoint
        | OperatorError::OAuth(_)
        | OperatorError::StaleFlow
        | OperatorError::Vault(_)
        | OperatorError::Entropy(_) => false,
    }
}

async fn auth_revoke(
    State(state): State<UiState>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let (session, cred_id) = state.require_cred(&headers, &raw_id)?;
    let remote = state
        .operator
        .revoke(&session, &cred_id)
        .await
        .map_err(|e| state.op_err(e))?;
    Ok(state.notice(Notice::Revoke(remote)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Notice {
    Connected,
    Revoke(RemoteRevocation),
}

impl Notice {
    const ALL: [Self; 5] = [
        Self::Connected,
        Self::Revoke(RemoteRevocation::Confirmed),
        Self::Revoke(RemoteRevocation::NothingToRevoke),
        Self::Revoke(RemoteRevocation::NoEndpoint),
        Self::Revoke(RemoteRevocation::Unconfirmed),
    ];

    fn code(self) -> &'static str {
        match self {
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

fn op_err_status(err: &OperatorError) -> StatusCode {
    match err {
        OperatorError::UnknownCredential(_) => StatusCode::NOT_FOUND,
        OperatorError::NotOAuthCredential(_)
        | OperatorError::Pending(_)
        | OperatorError::StaleFlow
        | OperatorError::InvalidCallback(_)
        | OperatorError::AuthorizationDenied(_) => StatusCode::BAD_REQUEST,
        OperatorError::MissingRegistrationEndpoint | OperatorError::OAuth(_) => {
            StatusCode::BAD_GATEWAY
        }
        OperatorError::Vault(_) | OperatorError::Entropy(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operator_error_typed_classification() {
        assert!(is_retryable_paste_error(&OperatorError::Pending(
            PendingError::UnknownState
        )));
        assert!(is_retryable_paste_error(&OperatorError::Pending(
            PendingError::FlowCookieMismatch
        )));
        assert!(is_retryable_paste_error(&OperatorError::InvalidCallback(
            "bad url".to_owned()
        )));
        assert!(!is_retryable_paste_error(&OperatorError::Pending(
            PendingError::Expired
        )));
        assert!(!is_retryable_paste_error(
            &OperatorError::AuthorizationDenied("access_denied".to_owned())
        ));
        assert!(!is_retryable_paste_error(&OperatorError::OAuth(
            "token exchange failed".to_owned()
        )));

        assert_eq!(
            op_err_status(&OperatorError::InvalidCallback("bad".to_owned())),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            op_err_status(&OperatorError::AuthorizationDenied("denied".to_owned())),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            op_err_status(&OperatorError::Pending(PendingError::Expired)),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            op_err_status(&OperatorError::OAuth("upstream 500".to_owned())),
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
        // Verify percent-decoding via url::form_urlencoded::parse (%30 == '0').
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
