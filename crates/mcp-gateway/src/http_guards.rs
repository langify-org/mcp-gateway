//! Shared fail-closed HTTP guards (`Host`, CSRF `Sec-Fetch-Site`/`Origin`, strict zero-JS
//! security headers, MCP `Origin` DNS-rebinding defense, and bounded body reading).

use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;

use crate::serve::MAX_BODY_BYTES;

/// Strict zero-JS CSP for HTTPS origins (only inline `<style>`, no script/frames/external loads).
pub const CSP_HTTPS: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'; base-uri 'none'";
/// Strict zero-JS CSP for loopback HTTP origins.
pub const CSP_HTTP: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https: http:; frame-ancestors 'none'; base-uri 'none'";
/// Maximum time allowed to finish receiving a buffered JSON/form request body.
pub const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Applies strict zero-JS security headers to every browser-facing response.
pub async fn security_headers(State(is_https): State<bool>, req: Request, next: Next) -> Response {
    let csp = if is_https { CSP_HTTPS } else { CSP_HTTP };
    let mut resp = next.run(req).await;
    apply_security_headers(resp.headers_mut(), csp);
    resp
}

/// Inserts the standard fail-closed browser security headers into `headers`.
///
/// Preserves an existing `Content-Security-Policy` header when a handler has already set a
/// request-specific policy (e.g. `/authorize` scoping `form-action` to a validated redirect
/// origin, including RFC 8252 loopback HTTP callbacks).
pub fn apply_security_headers(headers: &mut HeaderMap, csp: &'static str) {
    for (k, v) in [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "same-origin"),
        (header::CACHE_CONTROL, "no-store"),
    ] {
        headers.insert(k, HeaderValue::from_static(v));
    }
    headers
        .entry(header::CONTENT_SECURITY_POLICY)
        .or_insert_with(|| HeaderValue::from_static(csp));
}

/// Checks that the single `Host` header matches `expected` authority (accepting an explicit
/// default `:443`/`:80` port when `expected` omits it).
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
///
/// | `Sec-Fetch-Site` | `Origin`                    | verdict |
/// |------------------|-----------------------------|---------|
/// | `same-origin`    | ours, `null`, or absent     | accept  |
/// | `same-origin`    | any other origin            | reject  |
/// | any other value  | —                           | reject  |
/// | absent           | ours                        | accept  |
/// | absent           | `null`, absent, or foreign  | reject  |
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
///
/// - Absent `Origin`: allowed (standard non-browser MCP clients omit `Origin`).
/// - Present `Origin`: must occur at most once, be valid ASCII, and match either
///   `expected_origin` or one of `allowed_origins` (case-insensitive). `Origin: null` and
///   any foreign origin are rejected.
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

/// Reads a request body up to `max_bytes` (capped at [`MAX_BODY_BYTES`]) within
/// [`BODY_READ_TIMEOUT`], returning `413` on overflow and `408` on timeout.
pub async fn read_bounded_body(body: Body, max_bytes: usize) -> Result<Bytes, Response> {
    let limit = max_bytes.min(MAX_BODY_BYTES);
    match tokio::time::timeout(BODY_READ_TIMEOUT, to_bytes(body, limit)).await {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(_)) => Err(plain_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body too large",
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
pub fn single_header_str<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    let mut it = headers.get_all(name).iter();
    match (it.next(), it.next()) {
        (Some(v), None) => v.to_str().ok().filter(|s| !s.is_empty()),
        _ => None,
    }
}

/// Extracts a `Bearer <token>` credential from a single `Authorization` header.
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

pub fn url_authority(url: &url::Url) -> String {
    let host = url.host_str().unwrap_or("");
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    }
}

pub fn url_origin(url: &url::Url) -> String {
    format!("{}://{}", url.scheme(), url_authority(url))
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
}
