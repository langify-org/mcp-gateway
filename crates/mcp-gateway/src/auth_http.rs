//! Public OAuth 2.1 AS & Stateless TV-Login HTTP routes mounted on `mcp_listen` (§5.1, §5.3).
//!
//! Routes:
//! - `GET /healthz` (+ `{base_path}/healthz`)
//! - `GET /.well-known/oauth-authorization-server[base_path]` (RFC 8414)
//! - `GET /.well-known/oauth-protected-resource` & `/.well-known/oauth-protected-resource/{*rest}` (RFC 9728)
//! - `GET {base_path}/authorize` (stateless TV-Login initiation, ZERO RAM, per-flow cookie with max-4 pruning, `Referrer-Policy: no-referrer`)
//! - `GET/POST {base_path}/authorize/poll` (strictly read-only `GET` via `peek_flow` + CSRF-protected `POST` `[Complete Authorization]` / `[Cancel]`)
//! - `POST {base_path}/token` (`Host`-validated, `client_secret_basic` / `client_secret_post`, PKCE `S256`, RT)

use axum::body::Body;
use axum::extract::{OriginalUri, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use gateway_auth::{
    AuthServer, AuthorizeError, AuthorizeParams, FlowError, FlowId, FlowStatus, PollOutcome,
    TokenError, TokenRequest,
};
use gateway_core::{ClientId, EndpointName};
use maud::{Markup, html};
use serde_json::json;

use crate::html::{html_resp, page, page_with_refresh};
use crate::http_guards::{
    BrowserGuardConfig, SecurityHeadersConfig, browser_guard, healthz, is_prefetch_request,
    join_base_path, matching_cookies, read_bounded_body, security_headers, see_other,
    single_header_str, valid_host,
};
use crate::state::unix_now;

const POLL_REFRESH_SECS: u64 = 3;
/// Maximum active per-flow cookies retained per browser (SEC-L02).
const MAX_ACTIVE_FLOW_COOKIES: usize = 4;

#[derive(Clone)]
struct AuthHttpState {
    auth: AuthServer,
    title: String,
    base_path: String,
    expected_host: String,
    is_https: bool,
    max_body_bytes: usize,
}

impl AuthHttpState {
    fn new(auth: AuthServer, title: String, max_body_bytes: usize) -> Self {
        let base = auth.public_base_url();
        let base_path = base.base_path_prefix().to_owned();
        let expected_host = base.authority();
        let is_https = base.is_https();
        Self {
            auth,
            title,
            base_path,
            expected_host,
            is_https,
            max_body_bytes,
        }
    }

    fn path(&self, suffix: &str) -> String {
        join_base_path(&self.base_path, suffix)
    }

    fn poll_url_with_token(&self, flow_token: &str) -> String {
        let mut qs = url::form_urlencoded::Serializer::new(String::new());
        qs.append_pair("f", flow_token);
        format!("{}?{}", self.path("/authorize/poll"), qs.finish())
    }

    fn flow_cookie_prefix(&self) -> &'static str {
        if self.is_https {
            "__Host-mcpgw_flow."
        } else {
            "mcpgw_flow."
        }
    }

    fn flow_cookie_path(&self) -> String {
        if self.is_https {
            "/".to_owned()
        } else {
            self.path("/authorize")
        }
    }

    fn set_flow_cookie(
        &self,
        mut resp: Response,
        cookie_name: &str,
        nonce: &str,
        max_age_secs: u64,
    ) -> Response {
        let path = self.flow_cookie_path();
        let secure = if self.is_https { "; Secure" } else { "" };
        let hdr = HeaderValue::from_str(&format!(
            "{cookie_name}={nonce}; Path={path}; HttpOnly; SameSite=Lax{secure}; Max-Age={max_age_secs}"
        ))
        .expect("valid flow Set-Cookie header");
        resp.headers_mut().append(header::SET_COOKIE, hdr);
        resp
    }

    fn clear_flow_cookie(&self, resp: Response, flow_id: &FlowId) -> Response {
        let cookie_name = self.auth.flow_cookie_name(flow_id);
        self.set_flow_cookie(resp, &cookie_name, "", 0)
    }
}

/// Builds the OAuth 2.1 AS + TV-Login + metadata router to merge into `mcp_listen`.
pub fn router(auth: AuthServer, title: String, max_body_bytes: usize) -> Router {
    let base = auth.public_base_url();
    let is_https = base.is_https();
    let guard_cfg = BrowserGuardConfig::new(base.authority(), base.origin(), is_https);
    let sec_cfg = SecurityHeadersConfig::new(is_https, "no-referrer");
    let state = AuthHttpState::new(auth, title, max_body_bytes);

    let as_meta_path = state.auth.authorization_server_metadata_path();
    let authorize_path = state.path("/authorize");
    let poll_path = state.path("/authorize/poll");
    let token_path = state.path("/token");

    // Browser-facing `/authorize` and `/authorize/poll`: strict Host + CSRF on POST +
    // zero-JS CSP + Referrer-Policy: no-referrer + Cache-Control: no-store.
    let authorize_router = Router::new()
        .route(&authorize_path, get(authorize_get))
        .route(&poll_path, get(poll_get).post(poll_post))
        .with_state(state.clone())
        .layer(middleware::from_fn_with_state(guard_cfg, browser_guard))
        .layer(middleware::from_fn_with_state(sec_cfg, security_headers));

    // Machine-facing OAuth 2.1 metadata & `/token` routes.
    let mut api_router = Router::new()
        .route("/healthz", get(healthz))
        .route(&as_meta_path, get(authorization_server_metadata))
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/{*rest}",
            get(protected_resource_metadata),
        )
        .route(&token_path, post(token_post));

    if !state.base_path.is_empty() {
        api_router = api_router.route(&state.path("/healthz"), get(healthz));
    }

    api_router.with_state(state).merge(authorize_router)
}

async fn authorization_server_metadata(State(state): State<AuthHttpState>) -> Response {
    let meta = state.auth.authorization_server_metadata();
    let mut resp = Json(meta).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn protected_resource_metadata(
    State(state): State<AuthHttpState>,
    OriginalUri(uri): OriginalUri,
) -> Response {
    match state
        .auth
        .protected_resource_metadata_by_well_known_path(uri.path())
    {
        Some(meta) => {
            let mut resp = Json(meta).into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        None => (StatusCode::NOT_FOUND, Json(json!({ "error": "not_found" }))).into_response(),
    }
}

/// Collects distinct valid gateway flow cookie names present in `Cookie` headers, in order.
///
/// Validates the 32-char lowercase hex `flow_id` suffix strictly before echoing any cookie name
/// back in a clearing `Set-Cookie` header.
fn existing_flow_cookie_names<'a>(headers: &'a HeaderMap, prefix: &str) -> Vec<&'a str> {
    let mut names = Vec::new();
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let Some((k, _)) = pair.split_once('=') else {
                continue;
            };
            let k = k.trim();
            if let Some(suffix) = k.strip_prefix(prefix)
                && suffix.len() == 32
                && suffix
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && !names.contains(&k)
            {
                names.push(k);
            }
        }
    }
    names
}

/// `GET /authorize`: validates OAuth parameters, writes ZERO server RAM, sets the per-flow
/// cookie (`__Host-mcpgw_flow.<flow_id>` or `mcpgw_flow.<flow_id>`), prunes excess flow
/// cookies to cap active cookies at 4 per browser (`SEC-L02`), and redirects `303` to
/// `/authorize/poll?f=<urlencoded_flow_token>` with `Referrer-Policy: no-referrer`.
async fn authorize_get(
    State(state): State<AuthHttpState>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let raw_query = uri.query().unwrap_or("");
    let params = match AuthorizeParams::from_urlencoded(raw_query) {
        Ok(p) => p,
        Err(err) => return authorize_error_response(&state, err),
    };
    match state.auth.begin_authorize(&params, unix_now()) {
        Ok(begun) => {
            tracing::info!(
                client_id = %begun.client_id,
                endpoint = %begun.endpoint,
                "oauth authorize flow started"
            );
            let poll_loc = state.poll_url_with_token(&begun.flow_token);
            let mut resp = see_other(&poll_loc);
            resp.headers_mut().insert(
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            );
            // SEC-L02: Cap active flow cookies at MAX_ACTIVE_FLOW_COOKIES (4) by clearing excess
            // existing flow cookies before setting the newly minted flow cookie.
            let existing: Vec<&str> =
                existing_flow_cookie_names(&headers, state.flow_cookie_prefix())
                    .into_iter()
                    .filter(|&name| name != begun.cookie_name)
                    .collect();
            let max_retained = MAX_ACTIVE_FLOW_COOKIES - 1;
            let excess = existing.len().saturating_sub(max_retained);
            for &old_name in &existing[..excess] {
                resp = state.set_flow_cookie(resp, old_name, "", 0);
            }
            state.set_flow_cookie(
                resp,
                &begun.cookie_name,
                begun.flow_nonce.as_str(),
                begun.cookie_max_age_secs,
            )
        }
        Err(err) => authorize_error_response(&state, err),
    }
}

/// Extracts a single non-empty parameter `key` from `application/x-www-form-urlencoded` input.
fn single_form_param(raw: &str, key: &str) -> Result<String, &'static str> {
    let mut found: Option<String> = None;
    for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
        if k == key {
            if found.is_some() {
                return Err("duplicate flow parameter");
            }
            if !v.is_empty() {
                found = Some(v.into_owned());
            }
        }
    }
    found.ok_or("missing flow token")
}

/// `GET /authorize/poll?f=<flow_token>` (`SEC-L03`):
/// - Strictly read-only: calls `peek_flow` ONLY — NEVER calls `redeem_flow` on `GET`!
/// - Verifies `flow_token` to resolve ONLY its per-flow cookie (NEVER mutates cookies on error).
/// - While `Pending`: renders zero-JS HTML with `<meta http-equiv="refresh" content="3;url=/authorize/poll?f=...">`,
///   confirmation code `XXXXX-XXXXX`, and `POST /authorize/poll` `[Complete Authorization]` (`action=continue`) + `[Cancel]`.
/// - When `ApprovedReady`: renders zero-JS HTML (no auto-refresh, no consumption) with a prominent
///   `POST /authorize/poll` `[Complete Authorization]` button (and `[Cancel]`).
/// - When `Expired` with valid matching cookie: returns `200` on prefetch without touching cookies,
///   or clears ONLY that flow cookie and redirects `303 redirect_uri?error=access_denied&...&iss=...`.
async fn poll_get(
    State(state): State<AuthHttpState>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let flow_token = match single_form_param(uri.query().unwrap_or(""), "f") {
        Ok(f) => f,
        Err(msg) => {
            tracing::warn!(reason = msg, "oauth poll GET rejected (400)");
            return html_resp(
                StatusCode::BAD_REQUEST,
                render_authorize_error(&state, "invalid_request", msg),
            );
        }
    };

    let flow_id = match state.auth.verify_flow_id(&flow_token) {
        Ok(id) => id,
        Err(_) => {
            tracing::warn!(
                reason = "invalid_or_expired_flow_token",
                "oauth poll GET rejected (400)"
            );
            return html_resp(
                StatusCode::BAD_REQUEST,
                render_authorize_error(
                    &state,
                    "invalid_request",
                    "Invalid or expired authorization flow token.",
                ),
            );
        }
    };

    let cookie_name = state.auth.flow_cookie_name(&flow_id);
    let cookies: Vec<&str> = matching_cookies(&headers, &cookie_name).collect();
    if cookies.is_empty() {
        tracing::warn!(
            reason = "missing_flow_cookie",
            "oauth poll GET rejected (403)"
        );
        return html_resp(
            StatusCode::FORBIDDEN,
            render_authorize_error(
                &state,
                "access_denied",
                "Missing browser flow cookie for this authorization request.",
            ),
        );
    }

    let now = unix_now();
    let prefetch = is_prefetch_request(&headers);
    for raw_nonce in cookies {
        match state.auth.peek_flow(&flow_token, raw_nonce, now) {
            Ok(FlowStatus::Pending {
                client_id,
                endpoint,
                redirect_uri,
                confirmation_code,
                expires_in_secs,
                ..
            }) => {
                return poll_pending_response(
                    &state,
                    &flow_token,
                    &client_id,
                    &endpoint,
                    &redirect_uri,
                    &confirmation_code,
                    expires_in_secs,
                    None,
                );
            }
            Ok(FlowStatus::ApprovedReady {
                client_id,
                endpoint,
                redirect_uri,
                confirmation_code,
                ..
            }) => {
                return poll_approved_response(
                    &state,
                    &flow_token,
                    &client_id,
                    &endpoint,
                    &redirect_uri,
                    &confirmation_code,
                );
            }
            Ok(FlowStatus::Expired {
                flow_id,
                redirect_url,
            }) => {
                if prefetch {
                    return html_resp(
                        StatusCode::OK,
                        render_authorize_error(
                            &state,
                            "access_denied",
                            "This authorization request has expired.",
                        ),
                    );
                }
                let resp = see_other(redirect_url.as_str());
                return state.clear_flow_cookie(resp, &flow_id);
            }
            Err(FlowError::InvalidOrMismatch) => continue,
            Err(FlowError::ClientNotAuthorized) => {
                return html_resp(
                    StatusCode::FORBIDDEN,
                    render_authorize_error(
                        &state,
                        "access_denied",
                        "Client is no longer authorized for this endpoint.",
                    ),
                );
            }
            Err(FlowError::Entropy(msg)) => {
                tracing::error!(error = %msg, "CSPRNG failure during peek_flow");
                return html_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    render_authorize_error(&state, "server_error", "Internal server error."),
                );
            }
        }
    }

    // NEVER clear or modify cookies on nonce mismatch!
    tracing::warn!(
        reason = "flow_cookie_mismatch",
        "oauth poll GET rejected (403)"
    );
    html_resp(
        StatusCode::FORBIDDEN,
        render_authorize_error(
            &state,
            "access_denied",
            "Flow cookie does not match this authorization request.",
        ),
    )
}

/// `POST /authorize/poll`: `Host` + CSRF (`Sec-Fetch-Site` / `Origin`) protected form handler
/// for `[Complete Authorization]` (`action=continue` -> `redeem_flow`) and
/// `[Cancel]` (`action=cancel` -> `cancel_flow`).
async fn poll_post(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Ok(raw_body) = std::str::from_utf8(&body) else {
        return html_resp(
            StatusCode::BAD_REQUEST,
            render_authorize_error(&state, "invalid_request", "Form body is not valid UTF-8."),
        );
    };

    let mut flow_token: Option<String> = None;
    let mut action: Option<String> = None;
    for (k, v) in url::form_urlencoded::parse(raw_body.as_bytes()) {
        match k.as_ref() {
            "f" => {
                if flow_token.is_some() {
                    return html_resp(
                        StatusCode::BAD_REQUEST,
                        render_authorize_error(
                            &state,
                            "invalid_request",
                            "Duplicate flow parameter.",
                        ),
                    );
                }
                if !v.is_empty() {
                    flow_token = Some(v.into_owned());
                }
            }
            "action" => action = Some(v.into_owned()),
            _ => {}
        }
    }

    let Some(flow_token) = flow_token else {
        return html_resp(
            StatusCode::BAD_REQUEST,
            render_authorize_error(&state, "invalid_request", "Missing flow token."),
        );
    };

    let flow_id = match state.auth.verify_flow_id(&flow_token) {
        Ok(id) => id,
        Err(_) => {
            return html_resp(
                StatusCode::BAD_REQUEST,
                render_authorize_error(
                    &state,
                    "invalid_request",
                    "Invalid or expired authorization flow token.",
                ),
            );
        }
    };

    let cookie_name = state.auth.flow_cookie_name(&flow_id);
    let cookies: Vec<&str> = matching_cookies(&headers, &cookie_name).collect();
    if cookies.is_empty() {
        tracing::warn!(
            reason = "missing_flow_cookie",
            action = action.as_deref().unwrap_or(""),
            "oauth poll POST rejected (403)"
        );
        return html_resp(
            StatusCode::FORBIDDEN,
            render_authorize_error(
                &state,
                "access_denied",
                "Missing browser flow cookie for this authorization request.",
            ),
        );
    }

    let now = unix_now();
    match action.as_deref() {
        Some("cancel") => {
            for raw_nonce in cookies {
                match state.auth.cancel_flow(&flow_token, raw_nonce, now) {
                    Ok(cancelled) => {
                        tracing::info!(outcome = "cancelled", "oauth poll POST completed (303)");
                        let resp = see_other(cancelled.redirect_url.as_str());
                        return state.clear_flow_cookie(resp, &cancelled.flow_id);
                    }
                    Err(FlowError::InvalidOrMismatch) => continue,
                    Err(FlowError::ClientNotAuthorized) => {
                        tracing::warn!(
                            reason = "client_not_authorized",
                            action = "cancel",
                            "oauth poll POST rejected (403)"
                        );
                        return html_resp(
                            StatusCode::FORBIDDEN,
                            render_authorize_error(
                                &state,
                                "access_denied",
                                "Client is no longer authorized for this endpoint.",
                            ),
                        );
                    }
                    Err(FlowError::Entropy(msg)) => {
                        tracing::error!(error = %msg, "CSPRNG failure during cancel_flow");
                        return html_resp(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            render_authorize_error(
                                &state,
                                "server_error",
                                "Internal server error.",
                            ),
                        );
                    }
                }
            }
            tracing::warn!(
                reason = "flow_cookie_mismatch",
                action = "cancel",
                "oauth poll POST rejected (403)"
            );
            html_resp(
                StatusCode::FORBIDDEN,
                render_authorize_error(
                    &state,
                    "access_denied",
                    "Flow cookie does not match this authorization request.",
                ),
            )
        }
        Some("continue") => {
            for raw_nonce in cookies {
                match state.auth.redeem_flow(&flow_token, raw_nonce, now) {
                    Ok(PollOutcome::Pending {
                        client_id,
                        endpoint,
                        redirect_uri,
                        confirmation_code,
                        expires_in_secs,
                        ..
                    }) => {
                        // SEC-I10: Re-render pending page with explicit `?f=<urlencoded_flow_token>`
                        // in `<meta http-equiv="refresh">` so the next poll navigates to GET with `?f=`.
                        return poll_pending_response(
                            &state,
                            &flow_token,
                            &client_id,
                            &endpoint,
                            &redirect_uri,
                            &confirmation_code,
                            expires_in_secs,
                            Some(
                                "Waiting for operator approval. Enter the code in the admin UI first.",
                            ),
                        );
                    }
                    Ok(PollOutcome::Approved {
                        flow_id,
                        redirect_url,
                    }) => {
                        tracing::info!(outcome = "approved", "oauth poll POST completed (303)");
                        let resp = see_other(redirect_url.as_str());
                        return state.clear_flow_cookie(resp, &flow_id);
                    }
                    Ok(PollOutcome::Expired {
                        flow_id,
                        redirect_url,
                    }) => {
                        tracing::info!(outcome = "expired", "oauth poll POST completed (303)");
                        let resp = see_other(redirect_url.as_str());
                        return state.clear_flow_cookie(resp, &flow_id);
                    }
                    Err(FlowError::InvalidOrMismatch) => continue,
                    Err(FlowError::ClientNotAuthorized) => {
                        tracing::warn!(
                            reason = "client_not_authorized",
                            action = "continue",
                            "oauth poll POST rejected (403)"
                        );
                        return html_resp(
                            StatusCode::FORBIDDEN,
                            render_authorize_error(
                                &state,
                                "access_denied",
                                "Client is no longer authorized for this endpoint.",
                            ),
                        );
                    }
                    Err(FlowError::Entropy(msg)) => {
                        tracing::error!(error = %msg, "CSPRNG failure during redeem_flow");
                        return html_resp(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            render_authorize_error(
                                &state,
                                "server_error",
                                "Internal server error.",
                            ),
                        );
                    }
                }
            }
            tracing::warn!(
                reason = "flow_cookie_mismatch",
                action = "continue",
                "oauth poll POST rejected (403)"
            );
            html_resp(
                StatusCode::FORBIDDEN,
                render_authorize_error(
                    &state,
                    "access_denied",
                    "Flow cookie does not match this authorization request.",
                ),
            )
        }
        _ => html_resp(
            StatusCode::BAD_REQUEST,
            render_authorize_error(
                &state,
                "invalid_request",
                "Invalid authorization poll action.",
            ),
        ),
    }
}

/// Builds the zero-JS CSP for `/authorize/poll`.
///
/// Chromium enforces `form-action` across every 30x hop following a `<form method="post">`
/// submission; restricting `form-action` to a single `redirect_uri` origin breaks OAuth clients
/// whose callback broker redirects onward to another HTTPS origin (e.g. a dedicated callback
/// host redirecting back to the web app). Because `redirect_uri` is already strictly allowlisted
/// server-side, scheme-scoped `https:` (or `http: https:` for loopback HTTP callbacks) preserves
/// zero-JS isolation while permitting multi-hop callback redirects.
fn poll_form_csp(redirect_uri: &str) -> HeaderValue {
    let is_http =
        url::Url::parse(redirect_uri).is_ok_and(|u| u.scheme().eq_ignore_ascii_case("http"));
    let policy = if is_http {
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' http: https:; frame-ancestors 'none'; base-uri 'none'"
    } else {
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'; base-uri 'none'"
    };
    HeaderValue::from_static(policy)
}

fn finalize_poll_html(markup: Markup, redirect_uri: &str) -> Response {
    let mut resp = html_resp(StatusCode::OK, markup);
    resp.headers_mut()
        .insert(header::CONTENT_SECURITY_POLICY, poll_form_csp(redirect_uri));
    resp.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

#[allow(clippy::too_many_arguments)]
fn poll_pending_response(
    state: &AuthHttpState,
    flow_token: &str,
    client_id: &ClientId,
    endpoint: &EndpointName,
    redirect_uri: &str,
    confirmation_code: &str,
    expires_in_secs: u64,
    notice: Option<&str>,
) -> Response {
    let markup = render_poll_pending(
        state,
        flow_token,
        client_id,
        endpoint,
        redirect_uri,
        confirmation_code,
        expires_in_secs,
        notice,
    );
    finalize_poll_html(markup, redirect_uri)
}

fn poll_approved_response(
    state: &AuthHttpState,
    flow_token: &str,
    client_id: &ClientId,
    endpoint: &EndpointName,
    redirect_uri: &str,
    confirmation_code: &str,
) -> Response {
    let markup = render_poll_approved(
        state,
        flow_token,
        client_id,
        endpoint,
        redirect_uri,
        confirmation_code,
    );
    finalize_poll_html(markup, redirect_uri)
}

fn authorize_error_response(state: &AuthHttpState, err: AuthorizeError) -> Response {
    match err {
        AuthorizeError::Direct { error, description } => {
            tracing::warn!(
                error,
                description = %description,
                "oauth authorize rejected (direct 400)"
            );
            html_resp(
                StatusCode::BAD_REQUEST,
                render_authorize_error(state, error, &description),
            )
        }
        AuthorizeError::Redirect {
            error,
            description,
            redirect_url,
        } => {
            tracing::warn!(
                error,
                description = %description,
                "oauth authorize rejected (redirect 303)"
            );
            see_other(redirect_url.as_str())
        }
        AuthorizeError::Entropy(msg) => {
            tracing::error!(error = %msg, "CSPRNG failure during begin_authorize");
            html_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                render_authorize_error(state, "server_error", "Internal server error."),
            )
        }
    }
}

async fn token_post(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if !valid_host(&headers, &state.expected_host, state.is_https) {
        tracing::warn!(reason = "invalid_host", "oauth token rejected (400)");
        let mut resp = (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_request",
                "error_description": "invalid or missing Host header"
            })),
        )
            .into_response();
        set_no_store_headers(resp.headers_mut());
        return resp;
    }

    let bytes = match read_bounded_body(body, state.max_body_bytes).await {
        Ok(b) => b,
        Err(mut resp) => {
            tracing::warn!(
                status = resp.status().as_u16(),
                reason = "body_read_failed",
                "oauth token rejected"
            );
            set_no_store_headers(resp.headers_mut());
            return resp;
        }
    };

    // Reject duplicate Authorization headers fail-closed.
    let auth_header = match headers.get_all(header::AUTHORIZATION).iter().count() {
        0 => None,
        1 => match single_header_str(&headers, &header::AUTHORIZATION) {
            Some(s) => Some(s),
            None => {
                tracing::warn!(
                    reason = "malformed_authorization_header",
                    "oauth token rejected (401)"
                );
                let mut resp = (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": "invalid_client",
                        "error_description": "malformed Authorization header"
                    })),
                )
                    .into_response();
                set_no_store_headers(resp.headers_mut());
                return resp;
            }
        },
        _ => {
            tracing::warn!(
                reason = "duplicate_authorization_header",
                "oauth token rejected (400)"
            );
            let mut resp = (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "invalid_request",
                    "error_description": "duplicate Authorization header"
                })),
            )
                .into_response();
            set_no_store_headers(resp.headers_mut());
            return resp;
        }
    };

    let token_req = match TokenRequest::from_form_urlencoded(auth_header, &bytes) {
        Ok(req) => req,
        Err(err) => {
            tracing::warn!(
                status = err.status_code(),
                error = err.error_code(),
                detail = %err,
                "oauth token rejected"
            );
            return token_error_response(&err);
        }
    };
    let grant_type = token_req.grant_type.clone();

    match state.auth.exchange_token(token_req, unix_now()) {
        Ok(tok_resp) => {
            tracing::info!(
                grant_type = grant_type.as_deref().unwrap_or("unknown"),
                "oauth token issued (200)"
            );
            let mut resp = (StatusCode::OK, Json(tok_resp)).into_response();
            set_no_store_headers(resp.headers_mut());
            resp
        }
        Err(err) => {
            tracing::warn!(
                grant_type = grant_type.as_deref().unwrap_or("unknown"),
                status = err.status_code(),
                error = err.error_code(),
                detail = %err,
                "oauth token rejected"
            );
            token_error_response(&err)
        }
    }
}

fn token_error_response(err: &TokenError) -> Response {
    let status = StatusCode::from_u16(err.status_code()).unwrap_or(StatusCode::BAD_REQUEST);
    let mut resp = (status, Json(err.to_json_body())).into_response();
    if let Some(www_auth) = err.www_authenticate_header()
        && let Ok(val) = HeaderValue::from_str(www_auth)
    {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
    }
    set_no_store_headers(resp.headers_mut());
    resp
}

fn set_no_store_headers(headers: &mut HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

#[allow(clippy::too_many_arguments)]
fn render_poll_pending(
    state: &AuthHttpState,
    flow_token: &str,
    client_id: &ClientId,
    endpoint: &EndpointName,
    redirect_uri: &str,
    confirmation_code: &str,
    expires_in_secs: u64,
    notice: Option<&str>,
) -> Markup {
    let poll_action = state.path("/authorize/poll");
    let poll_refresh_url = state.poll_url_with_token(flow_token);
    page_with_refresh(
        &state.title,
        Some((POLL_REFRESH_SECS, &poll_refresh_url)),
        html! {
            header { h1 { (&state.title) } }
            div class="card" {
                h2 { "Confirm Authorization in Admin UI" }
                @if let Some(msg) = notice {
                    p class="banner warn" { (msg) }
                }
                p {
                    "Enter the confirmation code below in the private operator Admin UI and select "
                    "the matching client and endpoint to approve this request."
                }
                div class="code-box" { (confirmation_code) }
                dl {
                    dt { "Client" }
                    dd { code { (client_id.as_str()) } }
                    dt { "Target Endpoint" }
                    dd { code { (endpoint.as_str()) } }
                    dt { "Redirect URI" }
                    dd { code { (redirect_uri) } }
                    dt { "Expires In" }
                    dd { (expires_in_secs) " seconds (page refreshes automatically)" }
                }
                form method="post" action=(poll_action) {
                    input type="hidden" name="f" value=(flow_token);
                    div class="actions" {
                        button type="submit" name="action" value="continue" { "Complete Authorization" }
                        button class="danger" type="submit" name="action" value="cancel" { "Cancel" }
                    }
                }
            }
        },
    )
}

fn render_poll_approved(
    state: &AuthHttpState,
    flow_token: &str,
    client_id: &ClientId,
    endpoint: &EndpointName,
    redirect_uri: &str,
    confirmation_code: &str,
) -> Markup {
    let poll_action = state.path("/authorize/poll");
    page(
        &state.title,
        html! {
            header { h1 { (&state.title) } }
            div class="card" {
                h2 { "Authorization Approved" }
                p class="banner ok" {
                    "Operator approval recorded. Click Complete Authorization below to return to the client."
                }
                div class="code-box" { (confirmation_code) }
                dl {
                    dt { "Client" }
                    dd { code { (client_id.as_str()) } }
                    dt { "Target Endpoint" }
                    dd { code { (endpoint.as_str()) } }
                    dt { "Redirect URI" }
                    dd { code { (redirect_uri) } }
                }
                form method="post" action=(poll_action) {
                    input type="hidden" name="f" value=(flow_token);
                    div class="actions" {
                        button class="primary" type="submit" name="action" value="continue" { "Complete Authorization" }
                        button class="danger" type="submit" name="action" value="cancel" { "Cancel" }
                    }
                }
            }
        },
    )
}

fn render_authorize_error(state: &AuthHttpState, code: &str, description: &str) -> Markup {
    page(
        &state.title,
        html! {
            header { h1 { (&state.title) } }
            div class="card" {
                h2 { "Authorization Request Rejected" }
                p class="banner err" {
                    strong { (code) } ": " (description)
                }
                p { "No redirect was performed." }
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_form_csp_permits_multihop_https_and_loopback_http_redirects() {
        let https_csp = poll_form_csp("https://broker.example.com/oauth/callback")
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            https_csp,
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'; base-uri 'none'"
        );

        let http_csp = poll_form_csp("http://127.0.0.1:8765/callback")
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            http_csp,
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' http: https:; frame-ancestors 'none'; base-uri 'none'"
        );

        let ipv6_csp = poll_form_csp("http://[::1]:8765/callback")
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(ipv6_csp, http_csp);
    }
}
