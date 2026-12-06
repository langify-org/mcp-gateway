//! OAuth 2.1 Authorization Server HTTP routes mounted on `mcp_listen`:
//! - `GET /.well-known/oauth-authorization-server` (RFC 8414)
//! - `GET /.well-known/oauth-protected-resource` & `/.well-known/oauth-protected-resource/{*rest}` (RFC 9728)
//! - `GET/POST /authorize` (zero-JS approval form, guarded by `Host` + CSRF + strict CSP)
//! - `POST /token` (RFC 6749 / OAuth 2.1 `client_secret_basic` + `client_secret_post`, PKCE `S256`, refresh)

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{OriginalUri, Request, State};
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use maud::{Markup, html};
use oauth_server::{
    ApproveError, AuthServer, AuthorizeError, AuthorizeParams, PendingAuthorize, TokenRequest,
};
use serde_json::json;

use crate::html::{html_resp, page};
use crate::http_guards::{
    plain_err, read_bounded_body, security_headers, see_other, single_header_str, valid_host,
    valid_post_csrf,
};
use crate::serve::MAX_BODY_BYTES;

const MAX_AUTHORIZE_FORM_BYTES: usize = 256 * 1024;

#[derive(Clone)]
struct AuthHttpState {
    auth: Arc<AuthServer>,
    title: String,
    expected_host: String,
    expected_origin: String,
    is_https: bool,
    base_path: String,
}

impl AuthHttpState {
    fn new(auth: Arc<AuthServer>, title: String) -> Self {
        let base = auth.public_base_url();
        Self {
            expected_host: base.authority(),
            expected_origin: base.origin(),
            is_https: base.is_https(),
            base_path: base.base_path().to_owned(),
            title,
            auth,
        }
    }

    fn path(&self, suffix: &str) -> String {
        if self.base_path.is_empty() {
            suffix.to_owned()
        } else {
            format!("{}{suffix}", self.base_path)
        }
    }
}

/// Builds the OAuth 2.1 AS + metadata router to merge into `mcp_listen`.
pub fn router(auth: Arc<AuthServer>, title: String) -> Router {
    let state = AuthHttpState::new(auth, title);
    let as_meta_path = state.auth.authorization_server_metadata_path();
    let authorize_path = state.path("/authorize");
    let token_path = state.path("/token");

    // Browser-facing `/authorize` gets strict zero-JS CSP, Host, CSRF, and bounded form body guards (G5, G6).
    let authorize_router = Router::new()
        .route(&authorize_path, get(authorize_get).post(authorize_post))
        .with_state(state.clone())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            authorize_host_and_csrf_guard,
        ))
        .layer(middleware::from_fn_with_state(
            state.is_https,
            security_headers,
        ));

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

async fn healthz() -> impl IntoResponse {
    Json(json!({ "status": "ok" }))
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

async fn authorize_host_and_csrf_guard(
    State(state): State<AuthHttpState>,
    req: Request,
    next: Next,
) -> Response {
    if !valid_host(req.headers(), &state.expected_host, state.is_https) {
        return plain_err(StatusCode::BAD_REQUEST, "invalid or missing Host header");
    }
    if !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS)
        && !valid_post_csrf(req.headers(), &state.expected_origin)
    {
        return plain_err(
            StatusCode::FORBIDDEN,
            "CSRF check failed: invalid or missing Origin / Sec-Fetch-Site",
        );
    }
    let (parts, body) = req.into_parts();
    let bytes = match read_bounded_body(body, MAX_AUTHORIZE_FORM_BYTES).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    next.run(Request::from_parts(parts, Body::from(bytes)))
        .await
}

async fn authorize_get(
    State(state): State<AuthHttpState>,
    OriginalUri(uri): OriginalUri,
) -> Response {
    let raw_query = uri.query().unwrap_or("");
    let params = match AuthorizeParams::from_urlencoded(raw_query) {
        Ok(p) => p,
        Err(err) => return authorize_error_response(&state, err),
    };
    match state.auth.parse_authorize(&params) {
        Ok(pending) => approve_form_response(&state, StatusCode::OK, &pending, None),
        Err(err) => authorize_error_response(&state, err),
    }
}

async fn authorize_post(State(state): State<AuthHttpState>, body: Bytes) -> Response {
    let Ok(raw_body) = std::str::from_utf8(&body) else {
        return html_resp(
            StatusCode::BAD_REQUEST,
            render_authorize_error(&state, "invalid_request", "Form body is not valid UTF-8."),
        );
    };

    let params = match AuthorizeParams::from_urlencoded(raw_body) {
        Ok(p) => p,
        Err(err) => return authorize_error_response(&state, err),
    };
    let pending = match state.auth.parse_authorize(&params) {
        Ok(p) => p,
        Err(err) => return authorize_error_response(&state, err),
    };

    let mut approve_token: Option<String> = None;
    let mut decision: Option<String> = None;
    for (k, v) in url::form_urlencoded::parse(raw_body.as_bytes()) {
        match k.as_ref() {
            "approve_token" => approve_token = Some(v.into_owned()),
            "decision" => decision = Some(v.into_owned()),
            _ => {}
        }
    }

    if decision.as_deref() == Some("deny") {
        let loc = state.auth.deny(&pending);
        return see_other(loc.as_str());
    }

    let candidate = approve_token.as_deref().unwrap_or("");
    let proof = match state.auth.verify_approver(candidate) {
        Ok(proof) => proof,
        Err(ApproveError::InvalidToken) => {
            return approve_form_response(
                &state,
                StatusCode::UNAUTHORIZED,
                &pending,
                Some("Invalid approval token."),
            );
        }
        Err(ApproveError::Entropy(msg)) => {
            tracing::error!(error = %msg, "CSPRNG failure during approver verification");
            return html_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                render_authorize_error(&state, "server_error", "Internal server error."),
            );
        }
    };

    match state.auth.approve(&pending, &proof) {
        Ok(loc) => see_other(loc.as_str()),
        Err(err) => {
            tracing::error!(error = %err, "failed to issue authorization code");
            html_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                render_authorize_error(
                    &state,
                    "server_error",
                    "Failed to issue authorization code.",
                ),
            )
        }
    }
}

fn approve_form_csp(pending: &PendingAuthorize) -> HeaderValue {
    let origin = pending.redirect_origin();
    let safe_chars = !origin.is_empty()
        && !origin
            .bytes()
            .any(|b| b <= 0x20 || matches!(b, b';' | b',' | b'\'' | b'"' | 0x7f));
    let target = if origin.starts_with("http://[") {
        // CSP3 host-source does not support IPv6 bracket literals in Chromium/Safari.
        "http:"
    } else if origin.starts_with("https://[") {
        "https:"
    } else if safe_chars && (origin.starts_with("http://") || origin.starts_with("https://")) {
        origin.as_str()
    } else if origin.starts_with("http:") {
        "http:"
    } else {
        "https:"
    };
    let policy = format!(
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' {target}; frame-ancestors 'none'; base-uri 'none'"
    );
    HeaderValue::from_str(&policy).expect("valid CSP header value")
}

fn approve_form_response(
    state: &AuthHttpState,
    status: StatusCode,
    pending: &PendingAuthorize,
    error: Option<&str>,
) -> Response {
    let mut resp = html_resp(status, render_approve_form(state, pending, error));
    resp.headers_mut()
        .insert(header::CONTENT_SECURITY_POLICY, approve_form_csp(pending));
    resp
}

fn authorize_error_response(state: &AuthHttpState, err: AuthorizeError) -> Response {
    match err {
        AuthorizeError::Direct { error, description } => html_resp(
            StatusCode::BAD_REQUEST,
            render_authorize_error(state, error, &description),
        ),
        AuthorizeError::Redirect { redirect_url, .. } => see_other(redirect_url.as_str()),
    }
}

async fn token_post(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let bytes = match read_bounded_body(body, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(mut resp) => {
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
        Err(err) => return token_error_response(&err),
    };

    match state.auth.exchange_token(token_req) {
        Ok(tok_resp) => {
            let mut resp = (StatusCode::OK, Json(tok_resp)).into_response();
            set_no_store_headers(resp.headers_mut());
            resp
        }
        Err(err) => token_error_response(&err),
    }
}

fn token_error_response(err: &oauth_server::TokenError) -> Response {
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

fn render_approve_form(
    state: &AuthHttpState,
    pending: &PendingAuthorize,
    error: Option<&str>,
) -> Markup {
    page(
        &state.title,
        html! {
            header { h1 { (&state.title) } }
            div class="card" {
                h2 { "Authorize MCP Client" }
                @if let Some(err) = error {
                    p class="banner err" { (err) }
                }
                dl {
                    dt { "Client" }
                    dd { code { (pending.client_id().as_str()) } " (" (pending.client_name().as_str()) ")" }
                    dt { "Target Endpoint" }
                    dd { code { (pending.resource().as_str()) } " (" (pending.endpoint().as_str()) ")" }
                    dt { "Redirect URI" }
                    dd { code { (pending.redirect_uri()) } }
                    @if let Some(scope) = pending.scope() {
                        dt { "Scope" }
                        dd { code { (scope) } }
                    }
                }
                form method="post" action=(state.path("/authorize")) {
                    input type="hidden" name="response_type" value="code";
                    input type="hidden" name="client_id" value=(pending.client_id().as_str());
                    input type="hidden" name="redirect_uri" value=(pending.redirect_uri());
                    input type="hidden" name="code_challenge" value=(pending.code_challenge());
                    input type="hidden" name="code_challenge_method" value=(pending.code_challenge_method());
                    input type="hidden" name="resource" value=(pending.resource().as_str());
                    @if let Some(st) = pending.state() {
                        input type="hidden" name="state" value=(st);
                    }
                    @if let Some(sc) = pending.scope() {
                        input type="hidden" name="scope" value=(sc);
                    }
                    label for="approve_token" { "Approval Token" }
                    input id="approve_token" name="approve_token" type="password" autocomplete="current-password" required autofocus;
                    div class="actions" {
                        button class="primary" type="submit" name="decision" value="approve" { "Approve" }
                        button class="danger" type="submit" name="decision" value="deny" formnovalidate { "Deny" }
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
                p { "The redirect URI could not be verified, so no redirect was performed." }
            }
        },
    )
}
