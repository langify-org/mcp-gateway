//! Shared fail-closed HTTP guards (`Host`, CSRF `Sec-Fetch-Site`/`Origin`, strict zero-JS
//! security headers, prefetch detection, MCP `Origin` DNS-rebinding defense, and bounded body reading).

use std::time::Duration;

use axum::Json;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use serde_json::json;

/// Strict zero-JS CSP for HTTPS origins (only inline `<style>`, no script/frames/external loads).
pub const CSP_HTTPS: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'; base-uri 'none'";
/// Strict zero-JS CSP for loopback HTTP origins.
pub const CSP_HTTP: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https: http:; frame-ancestors 'none'; base-uri 'none'";
/// Maximum time allowed to finish receiving a buffered JSON/form request body.
pub const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum buffered body size for browser form submissions (`ui_listen` and `/authorize*`).
pub const MAX_BROWSER_FORM_BYTES: usize = 256 * 1024;

/// Configuration for [`browser_guard`], enforcing `Host` validation, Fetch Metadata /
/// `Origin` CSRF validation on state-changing requests, and bounded form body buffering.
#[derive(Clone, Debug)]
pub struct BrowserGuardConfig {
    pub expected_host: String,
    pub expected_origin: String,
    pub is_https: bool,
    pub max_body_bytes: usize,
    pub exempt_healthz: bool,
    pub healthz_base_path: Option<String>,
}

impl BrowserGuardConfig {
    /// Creates a guard configuration for a browser-facing origin with the standard 256 KiB
    /// form body limit.
    #[must_use]
    pub fn new(expected_host: String, expected_origin: String, is_https: bool) -> Self {
        Self {
            expected_host,
            expected_origin,
            is_https,
            max_body_bytes: MAX_BROWSER_FORM_BYTES,
            exempt_healthz: false,
            healthz_base_path: None,
        }
    }

    /// Exempts `GET`/`HEAD` requests to `/healthz` (and `{base_path}/healthz` when non-empty)
    /// from the `Host` header check so local health probes work without spoofing public hosts.
    #[must_use]
    pub fn with_healthz_host_exemption(mut self, base_path: &str) -> Self {
        self.exempt_healthz = true;
        self.healthz_base_path =
            (!base_path.is_empty()).then(|| join_base_path(base_path, "/healthz"));
        self
    }
}

/// Configuration for [`security_headers`] middleware.
#[derive(Clone, Copy, Debug)]
pub struct SecurityHeadersConfig {
    pub is_https: bool,
    pub referrer_policy: &'static str,
}

impl SecurityHeadersConfig {
    #[must_use]
    pub const fn new(is_https: bool, referrer_policy: &'static str) -> Self {
        Self {
            is_https,
            referrer_policy,
        }
    }
}

/// Joins an optional non-trailing-slash `base_path` (e.g. `""` or `"/admin"`) with a
/// leading-slash `suffix` (e.g. `"/login"`).
#[must_use]
pub fn join_base_path(base_path: &str, suffix: &str) -> String {
    if base_path.is_empty() {
        suffix.to_owned()
    } else {
        format!("{base_path}{suffix}")
    }
}

/// Shared `/healthz` JSON handler mounted on all HTTP listeners.
pub async fn healthz() -> impl IntoResponse {
    Json(json!({ "status": "ok" }))
}

/// Middleware enforcing fail-closed `Host` matching, state-changing CSRF checks
/// (`Sec-Fetch-Site` / `Origin`), and bounded request body buffering.
pub async fn browser_guard(
    State(cfg): State<BrowserGuardConfig>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let is_healthz = cfg.exempt_healthz
        && matches!(*req.method(), Method::GET | Method::HEAD)
        && (path == "/healthz"
            || cfg
                .healthz_base_path
                .as_deref()
                .is_some_and(|hp| path == hp));
    if !is_healthz && !valid_host(req.headers(), &cfg.expected_host, cfg.is_https) {
        tracing::warn!(
            method = %req.method(),
            path,
            "browser guard rejected: invalid Host header (400)"
        );
        return plain_err(StatusCode::BAD_REQUEST, "invalid or missing Host header");
    }
    if !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS)
        && !valid_post_csrf(req.headers(), &cfg.expected_origin)
    {
        tracing::warn!(
            method = %req.method(),
            path,
            origin = ?req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()),
            sec_fetch_site = ?req.headers().get("sec-fetch-site").and_then(|v| v.to_str().ok()),
            "browser guard rejected: CSRF check failed (403)"
        );
        return plain_err(
            StatusCode::FORBIDDEN,
            "CSRF check failed: invalid or missing Origin / Sec-Fetch-Site",
        );
    }
    let (parts, body) = req.into_parts();
    let bytes = match read_bounded_body(body, cfg.max_body_bytes).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    next.run(Request::from_parts(parts, Body::from(bytes)))
        .await
}

/// Applies strict zero-JS security headers to every browser-facing response.
pub async fn security_headers(
    State(cfg): State<SecurityHeadersConfig>,
    req: Request,
    next: Next,
) -> Response {
    let csp = if cfg.is_https { CSP_HTTPS } else { CSP_HTTP };
    let mut resp = next.run(req).await;
    apply_security_headers(resp.headers_mut(), csp, cfg.referrer_policy);
    resp
}

/// Inserts the standard fail-closed browser security headers into `headers`.
///
/// Preserves handler-specific `Content-Security-Policy` and `Referrer-Policy` headers when
/// already set (e.g., `/authorize/poll` choosing scheme-scoped `form-action` for loopback HTTP
/// vs HTTPS callbacks).
pub fn apply_security_headers(
    headers: &mut HeaderMap,
    csp: &'static str,
    referrer_policy: &'static str,
) {
    for (k, v) in [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::CACHE_CONTROL, "no-store"),
    ] {
        headers.insert(k, HeaderValue::from_static(v));
    }
    headers
        .entry(header::REFERRER_POLICY)
        .or_insert_with(|| HeaderValue::from_static(referrer_policy));
    headers
        .entry(header::CONTENT_SECURITY_POLICY)
        .or_insert_with(|| HeaderValue::from_static(csp));
}

/// Checks that the single `Host` header matches `expected` authority (accepting an explicit
/// default `:443`/`:80` port when `expected` omits it).
#[must_use]
pub fn valid_host(headers: &HeaderMap, expected: &str, is_https: bool) -> bool {
    let Some(raw) = single_header_str(headers, &header::HOST) else {
        return false;
    };
    if raw.eq_ignore_ascii_case(expected) {
        return true;
    }
    let has_port = expected.strip_prefix('[').map_or_else(
        || expected.contains(':'),
        |r| r.split_once(']').is_some_and(|(_, a)| a.starts_with(':')),
    );
    let port = if is_https { ":443" } else { ":80" };
    !has_port
        && raw
            .strip_suffix(port)
            .is_some_and(|s| s.eq_ignore_ascii_case(expected))
}

/// Verifies browser provenance on state-changing POST requests using `Sec-Fetch-Site`
/// (with `Origin` fallback for non-Fetch-Metadata clients).
#[must_use]
pub fn valid_post_csrf(headers: &HeaderMap, expected_origin: &str) -> bool {
    let Ok(origin) = at_most_one(headers, &header::ORIGIN) else {
        return false;
    };
    let ours = origin.is_some_and(|o| o.eq_ignore_ascii_case(expected_origin));
    match at_most_one(headers, &HeaderName::from_static("sec-fetch-site")) {
        Ok(Some(site)) => {
            site.eq_ignore_ascii_case("same-origin")
                && (ours || matches!(origin, None | Some("null")))
        }
        Ok(None) => ours,
        Err(HeaderAmbiguous) => false,
    }
}

/// Validates the optional `Origin` header on MCP Streamable HTTP requests (`403` defense
/// against browser DNS rebinding).
#[must_use]
pub fn valid_mcp_origin(
    headers: &HeaderMap,
    expected_origin: &str,
    allowed_origins: &[String],
) -> bool {
    match at_most_one(headers, &header::ORIGIN) {
        Ok(None) => true,
        Ok(Some(origin)) => {
            origin.eq_ignore_ascii_case(expected_origin)
                || allowed_origins
                    .iter()
                    .any(|allowed| origin.eq_ignore_ascii_case(allowed))
        }
        Err(HeaderAmbiguous) => false,
    }
}

/// Returns `true` if `headers` indicate a browser speculative prefetch, prerender, or preview
/// request (`Sec-Purpose`, `Purpose`, or legacy `X-Moz`).
#[must_use]
pub fn is_prefetch_request(headers: &HeaderMap) -> bool {
    for name in ["sec-purpose", "purpose", "x-moz"] {
        for val in headers.get_all(name) {
            if let Ok(s) = val.to_str() {
                let lower = s.to_ascii_lowercase();
                if lower.contains("prefetch")
                    || lower.contains("prerender")
                    || lower.contains("preview")
                {
                    return true;
                }
            }
        }
    }
    false
}

fn is_length_limit_error(err: &(dyn std::error::Error + 'static)) -> bool {
    if err.is::<LengthLimitError>() {
        return true;
    }
    let mut source = err.source();
    while let Some(cause) = source {
        if cause.is::<LengthLimitError>() {
            return true;
        }
        source = cause.source();
    }
    false
}

/// Reads a request body up to `max_bytes` within [`BODY_READ_TIMEOUT`], returning:
/// - `413 Payload Too Large` when the body exceeds `max_bytes`,
/// - `408 Request Timeout` on timeout,
/// - `400 Bad Request` on client I/O or framing errors.
pub async fn read_bounded_body(body: Body, max_bytes: usize) -> Result<Bytes, Response> {
    match tokio::time::timeout(BODY_READ_TIMEOUT, Limited::new(body, max_bytes).collect()).await {
        Ok(Ok(collected)) => Ok(collected.to_bytes()),
        Ok(Err(err)) if is_length_limit_error(err.as_ref()) => Err(plain_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body too large",
        )),
        Ok(Err(_)) => Err(plain_err(
            StatusCode::BAD_REQUEST,
            "failed to read request body",
        )),
        Err(_) => Err(plain_err(
            StatusCode::REQUEST_TIMEOUT,
            "request body not received",
        )),
    }
}

/// Returned by [`at_most_one`] when a header is repeated or contains non-ASCII bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderAmbiguous;

/// Returns the header's value if it occurs once, `None` if absent, or `Err(HeaderAmbiguous)`
/// if repeated or non-ASCII.
pub fn at_most_one<'a>(
    headers: &'a HeaderMap,
    name: &HeaderName,
) -> Result<Option<&'a str>, HeaderAmbiguous> {
    let mut it = headers.get_all(name).iter();
    match (it.next(), it.next()) {
        (None, _) => Ok(None),
        (Some(v), None) => v.to_str().map(Some).map_err(|_| HeaderAmbiguous),
        (Some(_), Some(_)) => Err(HeaderAmbiguous),
    }
}

/// Returns the header's non-empty value if and only if it occurs exactly once and is ASCII.
#[must_use]
pub fn single_header_str<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    let mut it = headers.get_all(name).iter();
    match (it.next(), it.next()) {
        (Some(v), None) => v.to_str().ok().filter(|s| !s.is_empty()),
        _ => None,
    }
}

/// Extracts a `Bearer <token>` credential from a single `Authorization` header.
#[must_use]
pub fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let (scheme, tok) = single_header_str(headers, &header::AUTHORIZATION)?.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then_some(tok.trim())
        .filter(|t| !t.is_empty())
}

/// Yields every non-empty cookie value matching `name` across all `Cookie` headers.
pub fn matching_cookies<'a>(
    headers: &'a HeaderMap,
    name: &'a str,
) -> impl Iterator<Item = &'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|raw| raw.split(';'))
        .filter_map(move |pair| {
            let (k, v) = pair.split_once('=')?;
            (k.trim() == name)
                .then_some(v.trim())
                .filter(|v| !v.is_empty())
        })
}

pub fn plain_err(status: StatusCode, msg: &'static str) -> Response {
    let ct = [(header::CONTENT_TYPE, "text/plain; charset=utf-8")];
    (status, ct, msg).into_response()
}

pub fn see_other(location: &str) -> Response {
    match HeaderValue::from_str(location) {
        Ok(loc) => (StatusCode::SEE_OTHER, [(header::LOCATION, loc)]).into_response(),
        Err(_) => plain_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid redirect location",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn host_validation_accepts_exact_and_default_port_only() {
        assert!(valid_host(
            &hm(&[("host", "admin.example.com")]),
            "admin.example.com",
            true
        ));
        assert!(valid_host(
            &hm(&[("host", "admin.example.com:443")]),
            "admin.example.com",
            true
        ));
        assert!(!valid_host(
            &hm(&[("host", "admin.example.com:80")]),
            "admin.example.com",
            true
        ));
        assert!(!valid_host(
            &hm(&[("host", "evil.example.com")]),
            "admin.example.com",
            true
        ));
        assert!(!valid_host(&HeaderMap::new(), "admin.example.com", true));
        assert!(!valid_host(
            &hm(&[("host", "admin.example.com"), ("host", "admin.example.com")]),
            "admin.example.com",
            true
        ));
    }

    #[test]
    fn csrf_verdict_table_matches_specification() {
        let exp = "https://admin.example.com";
        assert!(valid_post_csrf(
            &hm(&[("sec-fetch-site", "same-origin")]),
            exp
        ));
        assert!(valid_post_csrf(
            &hm(&[("sec-fetch-site", "same-origin"), ("origin", exp)]),
            exp
        ));
        assert!(valid_post_csrf(
            &hm(&[("sec-fetch-site", "same-origin"), ("origin", "null")]),
            exp
        ));
        assert!(!valid_post_csrf(
            &hm(&[
                ("sec-fetch-site", "same-origin"),
                ("origin", "https://evil.example")
            ]),
            exp
        ));
        assert!(!valid_post_csrf(
            &hm(&[("sec-fetch-site", "cross-site")]),
            exp
        ));
        assert!(valid_post_csrf(&hm(&[("origin", exp)]), exp));
        assert!(!valid_post_csrf(&hm(&[("origin", "null")]), exp));
        assert!(!valid_post_csrf(&HeaderMap::new(), exp));
    }

    #[test]
    fn prefetch_detection_catches_standard_and_legacy_headers() {
        assert!(!is_prefetch_request(&HeaderMap::new()));
        assert!(is_prefetch_request(&hm(&[("sec-purpose", "prefetch")])));
        assert!(is_prefetch_request(&hm(&[(
            "sec-purpose",
            "prefetch;prerender"
        )])));
        assert!(is_prefetch_request(&hm(&[("purpose", "prefetch")])));
        assert!(is_prefetch_request(&hm(&[("x-moz", "prefetch")])));
        assert!(!is_prefetch_request(&hm(&[("sec-purpose", "navigate")])));
    }

    #[test]
    fn mcp_origin_blocks_foreign_and_allows_absent_or_trusted() {
        let exp = "https://mcp.example.com";
        let allowed = vec!["https://app.example.com".to_owned()];
        assert!(valid_mcp_origin(&HeaderMap::new(), exp, &allowed));
        assert!(valid_mcp_origin(&hm(&[("origin", exp)]), exp, &allowed));
        assert!(valid_mcp_origin(
            &hm(&[("origin", "https://APP.EXAMPLE.COM")]),
            exp,
            &allowed
        ));
        assert!(!valid_mcp_origin(
            &hm(&[("origin", "https://evil.example")]),
            exp,
            &allowed
        ));
        assert!(!valid_mcp_origin(&hm(&[("origin", "null")]), exp, &allowed));
        assert!(!valid_mcp_origin(
            &hm(&[("origin", exp), ("origin", exp)]),
            exp,
            &allowed
        ));
    }

    #[test]
    fn join_base_path_handles_root_and_subpath() {
        assert_eq!(join_base_path("", "/login"), "/login");
        assert_eq!(join_base_path("", "/"), "/");
        assert_eq!(join_base_path("/admin", "/login"), "/admin/login");
        assert_eq!(join_base_path("/admin", "/"), "/admin/");
    }

    #[tokio::test]
    async fn browser_guard_enforces_host_csrf_and_healthz_exemption() {
        use axum::Router;
        use axum::middleware;
        use axum::routing::{get, post};
        use http_body_util::BodyExt;
        use hyper::service::Service;
        use hyper_util::service::TowerToHyperService;

        let cfg = BrowserGuardConfig::new(
            "admin.example.com".to_owned(),
            "https://admin.example.com".to_owned(),
            true,
        )
        .with_healthz_host_exemption("/admin");

        let app = TowerToHyperService::new(
            Router::new()
                .route("/healthz", get(healthz))
                .route("/admin/healthz", get(healthz))
                .route("/admin/action", post(|| async { StatusCode::OK }))
                .layer(middleware::from_fn_with_state(cfg, browser_guard)),
        );

        let req = Request::builder()
            .method(Method::GET)
            .uri("/admin/healthz")
            .header(header::HOST, "127.0.0.1:8092")
            .body(Body::empty())
            .unwrap();
        let resp = app.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], br#"{"status":"ok"}"#);

        let req = Request::builder()
            .method(Method::POST)
            .uri("/admin/action")
            .header(header::HOST, "evil.example")
            .body(Body::empty())
            .unwrap();
        let resp = app.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let req = Request::builder()
            .method(Method::POST)
            .uri("/admin/action")
            .header(header::HOST, "admin.example.com")
            .body(Body::empty())
            .unwrap();
        let resp = app.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let req = Request::builder()
            .method(Method::POST)
            .uri("/admin/action")
            .header(header::HOST, "admin.example.com")
            .header("sec-fetch-site", "same-origin")
            .body(Body::empty())
            .unwrap();
        let resp = app.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test(start_paused = true)]
    async fn read_bounded_body_distinguishes_413_400_and_408() {
        struct ErrorBody;
        impl http_body::Body for ErrorBody {
            type Data = Bytes;
            type Error = std::io::Error;

            fn poll_frame(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>>
            {
                std::task::Poll::Ready(Some(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "client reset",
                ))))
            }
        }

        struct StallBody;
        impl http_body::Body for StallBody {
            type Data = Bytes;
            type Error = std::io::Error;

            fn poll_frame(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>>
            {
                std::task::Poll::Pending
            }
        }

        // Within limit -> Ok
        let ok = read_bounded_body(Body::from("hello"), 5).await.unwrap();
        assert_eq!(&ok[..], b"hello");

        // Over limit -> 413 Payload Too Large
        let over = read_bounded_body(Body::from("hello!"), 5)
            .await
            .unwrap_err();
        assert_eq!(over.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // Client I/O error -> 400 Bad Request (NOT 413!)
        let io_err = read_bounded_body(Body::new(ErrorBody), 1024)
            .await
            .unwrap_err();
        assert_eq!(io_err.status(), StatusCode::BAD_REQUEST);

        // Stalled body -> 408 Request Timeout
        let timeout_err = read_bounded_body(Body::new(StallBody), 1024)
            .await
            .unwrap_err();
        assert_eq!(timeout_err.status(), StatusCode::REQUEST_TIMEOUT);
    }
}
