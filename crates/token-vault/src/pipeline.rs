use std::collections::BTreeMap;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body::{Body, Frame, SizeHint};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full};
use tokio::sync::OwnedSemaphorePermit;

use crate::refined::{CleanPath, CredentialId, OutboundUrl, RoutePrefix};

/// Boxed streaming HTTP body compatible with `http`, `axum`, and `mcp-mux`.
pub type VaultBody = UnsyncBoxBody<Bytes, std::io::Error>;

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];
const INBOUND_STRIP: &[&str] = &["authorization", "host"];
const RESPONSE_STRIP: &[&str] = &["www-authenticate", "set-cookie"];

pub fn empty_body() -> VaultBody {
    Empty::<Bytes>::new().map_err(|n| match n {}).boxed_unsync()
}
pub fn full_body(bytes: impl Into<Bytes>) -> VaultBody {
    Full::new(bytes.into())
        .map_err(|n| match n {})
        .boxed_unsync()
}

/// Pre-forwarding request validation rejections (HTTP `401` is unrepresentable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pre {
    MethodNotAllowed,
    NotFound,
    BadPath,
}

impl Pre {
    pub(crate) const fn status(self) -> StatusCode {
        match self {
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::BadPath => StatusCode::BAD_REQUEST,
        }
    }
    pub(crate) fn into_response(self) -> Response<VaultBody> {
        let (code, msg) = match self {
            Self::MethodNotAllowed => ("method_not_allowed", "method forbidden"),
            Self::NotFound => ("not_found", "no matching route"),
            Self::BadPath => ("bad_path", "unsafe request path"),
        };
        json_error(self.status().as_u16(), code, msg, None)
    }
}

/// Forwarding / credential-lifecycle errors (HTTP `401` is unrepresentable by construction).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Post {
    NeedsLogin,
    Refreshing,
    Busy,
    UpstreamUnauthorized,
    UpstreamRedirect,
    UpstreamFailed,
    Backoff,
}

impl Post {
    pub(crate) const fn status(self) -> StatusCode {
        match self {
            Self::NeedsLogin | Self::Refreshing | Self::Busy => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::BAD_GATEWAY,
        }
    }
    pub(crate) fn into_response(self) -> Response<VaultBody> {
        let (code, msg) = match self {
            Self::NeedsLogin => ("needs_login", "credential requires login"),
            Self::Refreshing => ("upstream_token_refreshing", "token refreshing; retry"),
            Self::Busy => ("too_many_requests", "concurrency limit reached"),
            Self::UpstreamUnauthorized => ("upstream_unauthorized", "upstream rejected token"),
            Self::UpstreamRedirect => ("upstream_redirect", "upstream attempted redirect"),
            Self::UpstreamFailed => ("upstream_failed", "upstream request failed"),
            Self::Backoff => ("refresh_backoff", "refresh in backoff"),
        };
        let extra = matches!(self, Self::Refreshing).then_some((header::RETRY_AFTER, "1"));
        json_error(self.status().as_u16(), code, msg, extra)
    }
}

// Theorem T11 — Compile-time proof that NO `Pre` or `Post` error in `token-vault` can ever emit 401.
const _: () = {
    const ALL_PRE: [Pre; 3] = [Pre::MethodNotAllowed, Pre::NotFound, Pre::BadPath];
    let mut i = 0;
    while i < 3 {
        assert!(ALL_PRE[i].status().as_u16() != 401);
        i += 1;
    }
    const ALL_POST: [Post; 7] = [
        Post::NeedsLogin,
        Post::Refreshing,
        Post::Busy,
        Post::UpstreamUnauthorized,
        Post::UpstreamRedirect,
        Post::UpstreamFailed,
        Post::Backoff,
    ];
    let mut j = 0;
    while j < 7 {
        assert!(ALL_POST[j].status().as_u16() != 401);
        j += 1;
    }
};

fn json_error(
    status: u16,
    code: &str,
    msg: &str,
    hdr: Option<(HeaderName, &'static str)>,
) -> Response<VaultBody> {
    let body = serde_json::json!({ "error": code, "message": msg }).to_string();
    let mut b = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some((k, v)) = hdr {
        b = b.header(k, v);
    }
    b.body(full_body(body)).expect("valid error response")
}

/// Unified header sanitizer for BOTH inbound requests and upstream responses.
pub(crate) fn strip_headers(headers: &mut HeaderMap, extra: &[&str], strip_fwd: bool) {
    let nom: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b','))
        .filter_map(|raw| HeaderName::from_bytes(raw.trim_ascii()).ok())
        .collect();
    for &h in HOP_BY_HOP.iter().chain(extra) {
        headers.remove(h);
    }
    for h in &nom {
        headers.remove(h);
    }
    if strip_fwd {
        headers.remove(header::FORWARDED);
        let xf: Vec<_> = headers
            .keys()
            .filter(|k| k.as_str().starts_with("x-forwarded-"))
            .cloned()
            .collect();
        for h in xf {
            headers.remove(&h);
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct RouteEntry {
    pub(crate) prefix: RoutePrefix,
    pub(crate) credential: CredentialId,
    pub(crate) upstream: OutboundUrl,
    pub(crate) upstream_base_path: CleanPath,
    pub(crate) inject_header: HeaderName,
    pub(crate) extra_headers: Vec<(HeaderName, HeaderValue)>,
}

/// Longest-prefix sorted route table with O(log N) exact lookup by `RoutePrefix`.
#[derive(Clone, Debug)]
pub(crate) struct RouteTable {
    entries: Vec<RouteEntry>,
    by_prefix: BTreeMap<RoutePrefix, usize>,
}

impl RouteTable {
    pub(crate) fn new(mut entries: Vec<RouteEntry>) -> Self {
        entries.sort_by(|a, b| {
            b.prefix
                .as_clean_path()
                .len()
                .cmp(&a.prefix.as_clean_path().len())
                .then_with(|| b.prefix.cmp(&a.prefix))
        });
        let by_prefix = entries
            .iter()
            .enumerate()
            .map(|(idx, e)| (e.prefix.clone(), idx))
            .collect();
        Self { entries, by_prefix }
    }
    pub(crate) fn get(&self, prefix: &RoutePrefix) -> Option<&RouteEntry> {
        self.by_prefix.get(prefix).map(|&idx| &self.entries[idx])
    }
    pub(crate) fn match_path(&self, path: &CleanPath) -> Option<(&RouteEntry, CleanPath)> {
        self.entries.iter().find_map(|r| {
            path.strip_prefix(r.prefix.as_clean_path())
                .map(|rem| (r, rem))
        })
    }
}

// =============================================================================
// Typestate Request Pipeline `Req<Raw, B> -> Req<Sanitized, B> -> Req<Routed<'r>, B> -> Armed<'r, B>`
// =============================================================================

pub(crate) struct Raw;
pub(crate) struct Sanitized;
pub(crate) struct Routed<'r>(&'r RouteEntry, CleanPath);

pub(crate) struct Req<S, B> {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: B,
    state: S,
}

impl<B> Req<Raw, B> {
    pub(crate) fn from_http(req: Request<B>) -> Self {
        let (p, body) = req.into_parts();
        Self {
            method: p.method,
            uri: p.uri,
            headers: p.headers,
            body,
            state: Raw,
        }
    }
    /// Rejects `TRACE`/`CONNECT` (`405`), unconditionally strips inbound auth/host/hop-by-hop/forwarded headers.
    pub(crate) fn sanitize(mut self) -> Result<Req<Sanitized, B>, Pre> {
        if matches!(self.method, Method::TRACE | Method::CONNECT) {
            return Err(Pre::MethodNotAllowed);
        }
        strip_headers(&mut self.headers, INBOUND_STRIP, true);
        let Req {
            method,
            uri,
            headers,
            body,
            ..
        } = self;
        Ok(Req {
            method,
            uri,
            headers,
            body,
            state: Sanitized,
        })
    }
}

impl<B> Req<Sanitized, B> {
    /// Resolves `route` in `table` (`404`), validates `CleanPath` (`400`), and strips `inject_header`.
    pub(crate) fn route<'r>(
        mut self,
        route: &RoutePrefix,
        table: &'r RouteTable,
        pre_parsed: Option<CleanPath>,
    ) -> Result<Req<Routed<'r>, B>, Pre> {
        let sub_path = match pre_parsed {
            Some(p) => p,
            None => CleanPath::parse(self.uri.path()).map_err(|_| Pre::BadPath)?,
        };
        let entry = table.get(route).ok_or(Pre::NotFound)?;
        self.headers.remove(&entry.inject_header);
        let Req {
            method,
            uri,
            headers,
            body,
            ..
        } = self;
        Ok(Req {
            method,
            uri,
            headers,
            body,
            state: Routed(entry, sub_path),
        })
    }
}

pub(crate) struct Armed<'r, B> {
    pub(crate) method: Method,
    pub(crate) target: OutboundUrl,
    pub(crate) headers: HeaderMap,
    pub(crate) body: B,
    pub(crate) route: &'r RouteEntry,
}

impl<'r, B> Req<Routed<'r>, B> {
    pub(crate) fn arm(mut self) -> Result<Armed<'r, B>, Post> {
        let Routed(route, rem) = self.state;
        let mut url = route.upstream.as_url().clone();
        url.set_path(&route.upstream_base_path.join(&rem).to_url_path());
        url.set_query(self.uri.query());
        let target = OutboundUrl::new(url).map_err(|_| Post::UpstreamFailed)?;
        for (k, v) in &route.extra_headers {
            self.headers.insert(k.clone(), v.clone());
        }
        let Req {
            method,
            headers,
            body,
            ..
        } = self;
        Ok(Armed {
            method,
            target,
            headers,
            body,
            route,
        })
    }
}

impl<'r, B> Armed<'r, B> {
    pub(crate) fn with_body<B2>(&self, body: B2) -> Armed<'r, B2> {
        let (method, target, headers) = (
            self.method.clone(),
            self.target.clone(),
            self.headers.clone(),
        );
        Armed {
            method,
            target,
            headers,
            body,
            route: self.route,
        }
    }
    pub(crate) fn map_body<B2>(self, f: impl FnOnce(B) -> B2) -> Armed<'r, B2> {
        let Armed {
            method,
            target,
            headers,
            body,
            route,
        } = self;
        Armed {
            method,
            target,
            headers,
            body: f(body),
            route,
        }
    }
}

/// Rejects `401` and `301|302|303|307|308` as `Post` (`502`); passes `304 Not Modified` through.
pub(crate) fn check_upstream_status(status: StatusCode) -> Result<StatusCode, Post> {
    match status.as_u16() {
        401 => Err(Post::UpstreamUnauthorized),
        301 | 302 | 303 | 307 | 308 => Err(Post::UpstreamRedirect),
        _ => Ok(status),
    }
}

/// Holds `OwnedSemaphorePermit` until the streaming response reaches EOF, errors, or drops.
pub(crate) struct PermitBody<B> {
    inner: B,
    permit: Option<OwnedSemaphorePermit>,
}
impl<B> PermitBody<B> {
    pub(crate) fn new(inner: B, permit: OwnedSemaphorePermit) -> Self {
        Self {
            inner,
            permit: Some(permit),
        }
    }
}
impl<B: Body + Unpin> Body for PermitBody<B> {
    type Data = B::Data;
    type Error = B::Error;
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let res = Pin::new(&mut this.inner).poll_frame(cx);
        if matches!(res, Poll::Ready(None | Some(Err(_)))) {
            this.permit = None;
        }
        res
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

pub(crate) fn finalize_upstream_response(
    resp: reqwest::Response,
    permit: OwnedSemaphorePermit,
) -> Response<VaultBody> {
    if let Err(post) = check_upstream_status(resp.status()) {
        return post.into_response();
    }
    let (mut parts, body) = Response::<reqwest::Body>::from(resp).into_parts();
    strip_headers(&mut parts.headers, RESPONSE_STRIP, false);
    let mapped = body.map_err(std::io::Error::other);
    let body = if mapped.is_end_stream() {
        drop(permit);
        mapped.boxed_unsync()
    } else {
        PermitBody::new(mapped, permit).boxed_unsync()
    };
    Response::from_parts(parts, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;
    use std::sync::Arc;
    use tokio::sync::Semaphore;

    fn test_table() -> RouteTable {
        RouteTable::new(vec![RouteEntry {
            prefix: RoutePrefix::from_str("/svc").unwrap(),
            credential: CredentialId::from_str("cred").unwrap(),
            upstream: OutboundUrl::from_str("https://up.example.com/base").unwrap(),
            upstream_base_path: CleanPath::parse("/base").unwrap(),
            inject_header: HeaderName::from_static("x-api-key"),
            extra_headers: vec![(
                HeaderName::from_static("x-gateway"),
                HeaderValue::from_static("1"),
            )],
        }])
    }

    #[test]
    fn pipeline_sanitizes_blocks_traversal_and_strips_headers() {
        let table = test_table();
        let svc = RoutePrefix::from_str("/svc").unwrap();
        let missing = RoutePrefix::from_str("/missing").unwrap();

        assert_eq!(
            Req::from_http(
                Request::builder()
                    .method(Method::TRACE)
                    .uri("/ok")
                    .body(())
                    .unwrap()
            )
            .sanitize()
            .err(),
            Some(Pre::MethodNotAllowed)
        );
        assert_eq!(
            Req::from_http(
                Request::builder()
                    .method(Method::CONNECT)
                    .uri("/ok")
                    .body(())
                    .unwrap()
            )
            .sanitize()
            .err(),
            Some(Pre::MethodNotAllowed)
        );
        assert_eq!(
            Req::from_http(Request::builder().uri("/ok").body(()).unwrap())
                .sanitize()
                .unwrap()
                .route(&missing, &table, None)
                .err(),
            Some(Pre::NotFound)
        );

        for bad in [
            "/%2e%2e/secret",
            "/.%2E/x",
            "/%2e./x",
            "/a%2fb",
            "/..;/secret",
            "/.;/secret",
            "//foo",
        ] {
            let r = Request::builder().uri(bad).body(()).unwrap();
            assert_eq!(
                Req::from_http(r)
                    .sanitize()
                    .unwrap()
                    .route(&svc, &table, None)
                    .err(),
                Some(Pre::BadPath),
                "expected 400 BadPath for {bad}"
            );
        }

        // Sub-path routing (`send`): "/" maps to exact upstream base path.
        for (req_uri, expected_target) in [
            ("/", "https://up.example.com/base"),
            ("/users/", "https://up.example.com/base/users/"),
            ("/items/42?a=1", "https://up.example.com/base/items/42?a=1"),
        ] {
            let r = Request::builder().uri(req_uri).body(()).unwrap();
            let armed = Req::from_http(r)
                .sanitize()
                .unwrap()
                .route(&svc, &table, None)
                .unwrap()
                .arm()
                .unwrap();
            assert_eq!(armed.target.as_str(), expected_target);
        }

        // Prefixed matching (`match_route` + `send_path`) preserves `/svc/` trailing slash!
        let (matched, rem) = table
            .match_path(&CleanPath::parse("/svc/").unwrap())
            .unwrap();
        assert_eq!(matched.prefix, svc);
        let armed_slash = Req::from_http(Request::builder().uri("/svc/").body(()).unwrap())
            .sanitize()
            .unwrap()
            .route(&matched.prefix, &table, Some(rem))
            .unwrap()
            .arm()
            .unwrap();
        assert_eq!(armed_slash.target.as_str(), "https://up.example.com/base/");

        let r = Request::builder()
            .header(header::AUTHORIZATION, "Bearer caller-secret")
            .header("x-api-key", "caller-spoofed-key")
            .header(header::HOST, "proxy.local")
            .header(header::CONNECTION, "x-hop")
            .header("x-hop", "drop-me")
            .header("x-forwarded-for", "1.2.3.4")
            .header("x-forwarded-custom", "drop")
            .header(header::FORWARDED, "for=1.2.3.4")
            .header("x-keep", "yes")
            .uri("/items/42?a=1")
            .body(())
            .unwrap();
        let armed = Req::from_http(r)
            .sanitize()
            .unwrap()
            .route(&svc, &table, None)
            .unwrap()
            .arm()
            .unwrap();
        assert_eq!(
            armed.target.as_str(),
            "https://up.example.com/base/items/42?a=1"
        );
        for gone in [
            "authorization",
            "x-api-key",
            "host",
            "x-hop",
            "x-forwarded-for",
            "x-forwarded-custom",
            "forwarded",
        ] {
            assert!(!armed.headers.contains_key(gone), "header leaked: {gone}");
        }
        assert_eq!(armed.headers.get("x-keep").unwrap(), "yes");
        assert_eq!(armed.headers.get("x-gateway").unwrap(), "1");
    }

    #[test]
    fn route_table_matches_longest_prefix_first_with_canonical_paths() {
        let table = RouteTable::new(vec![
            RouteEntry {
                prefix: RoutePrefix::from_str("/api").unwrap(),
                credential: CredentialId::from_str("cred").unwrap(),
                upstream: OutboundUrl::from_str("https://up.example.com/api").unwrap(),
                upstream_base_path: CleanPath::parse("/api").unwrap(),
                inject_header: header::AUTHORIZATION,
                extra_headers: vec![],
            },
            RouteEntry {
                prefix: RoutePrefix::from_str("/api/admin").unwrap(),
                credential: CredentialId::from_str("cred").unwrap(),
                upstream: OutboundUrl::from_str("https://up.example.com/admin").unwrap(),
                upstream_base_path: CleanPath::parse("/admin").unwrap(),
                inject_header: header::AUTHORIZATION,
                extra_headers: vec![],
            },
        ]);
        let clean = CleanPath::parse("/api/%61dmin/x").unwrap();
        let (entry, rem) = table.match_path(&clean).unwrap();
        assert_eq!(entry.prefix, RoutePrefix::from_str("/api/admin").unwrap());
        assert_eq!(rem.to_url_path(), "/x");
    }

    #[test]
    fn status_check_passes_304_and_rejects_redirects_and_401() {
        assert_eq!(
            check_upstream_status(StatusCode::NOT_MODIFIED),
            Ok(StatusCode::NOT_MODIFIED)
        );
        for code in [301, 302, 303, 307, 308] {
            assert_eq!(
                check_upstream_status(StatusCode::from_u16(code).unwrap()),
                Err(Post::UpstreamRedirect)
            );
        }
        assert_eq!(
            check_upstream_status(StatusCode::UNAUTHORIZED),
            Err(Post::UpstreamUnauthorized)
        );
    }

    #[tokio::test]
    async fn permit_body_holds_permit_until_eof_or_drop() {
        let sem = Arc::new(Semaphore::new(1));
        let mut body =
            PermitBody::new(full_body("hello"), sem.clone().try_acquire_owned().unwrap());
        assert_eq!(sem.available_permits(), 0);
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            Bytes::from_static(b"hello")
        );
        assert_eq!(sem.available_permits(), 0);
        assert!(body.frame().await.is_none());
        assert_eq!(sem.available_permits(), 1);
    }
}
