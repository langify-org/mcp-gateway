use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use gateway_core::{CleanPath, TimeoutKind, TransportError, UpstreamId};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Response, StatusCode, Uri};
use http_body::{Body, Frame, SizeHint};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::Sleep;
use url::Url;

use crate::lifecycle::LifecycleFailure;
use crate::refined::{CredentialId, OutboundUrl};
use crate::secret::{ExtraHeader, Secret};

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
const INBOUND_STRIP: &[&str] = &["authorization", "cookie", "host"];
const RESPONSE_STRIP: &[&str] = &["www-authenticate", "set-cookie"];

/// Creates an empty [`VaultBody`].
#[must_use]
pub fn empty_body() -> VaultBody {
    Empty::<Bytes>::new().map_err(|n| match n {}).boxed_unsync()
}

/// Creates a single-chunk [`VaultBody`] from `bytes`.
#[must_use]
pub fn full_body(bytes: impl Into<Bytes>) -> VaultBody {
    Full::new(bytes.into())
        .map_err(|n| match n {})
        .boxed_unsync()
}

/// Outbound HTTP request targeting a configured [`UpstreamId`].
///
/// Targets the configured upstream URL verbatim (no caller-controlled sub-paths or
/// query strings). Caller-supplied `Authorization`, `Cookie`, `Host`, hop-by-hop,
/// `Forwarded`, `X-Forwarded-*`, and configured auth/extra headers are stripped
/// unconditionally by the typestate pipeline before dispatch.
pub struct OutboundRequest {
    pub method: Method,
    pub headers: HeaderMap,
    pub body: VaultBody,
}

impl OutboundRequest {
    /// Creates an [`OutboundRequest`] with explicit method, headers, and body.
    #[must_use]
    pub fn new(method: Method, headers: HeaderMap, body: VaultBody) -> Self {
        Self {
            method,
            headers,
            body,
        }
    }

    /// Creates a `POST` [`OutboundRequest`].
    #[must_use]
    pub fn post(headers: HeaderMap, body: VaultBody) -> Self {
        Self::new(Method::POST, headers, body)
    }

    /// Creates a `GET` [`OutboundRequest`] with an empty body.
    #[must_use]
    pub fn get(headers: HeaderMap) -> Self {
        Self::new(Method::GET, headers, empty_body())
    }

    /// Creates a `DELETE` [`OutboundRequest`] with an empty body.
    #[must_use]
    pub fn delete(headers: HeaderMap) -> Self {
        Self::new(Method::DELETE, headers, empty_body())
    }
}

impl fmt::Debug for OutboundRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundRequest")
            .field("method", &self.method)
            .field("header_count", &self.headers.len())
            .finish_non_exhaustive()
    }
}

/// Sanitized upstream HTTP response whose body retains its concurrency permit
/// (`rpc_permits` or `stream_permits`) and enforces body timeouts until EOF, error, or drop.
pub struct OutboundResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: VaultBody,
}

impl OutboundResponse {
    #[must_use]
    pub fn status(&self) -> StatusCode {
        self.status
    }

    #[must_use]
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    #[must_use]
    pub fn is_event_stream(&self) -> bool {
        is_event_stream(&self.headers)
    }

    pub fn body_mut(&mut self) -> &mut VaultBody {
        &mut self.body
    }

    #[must_use]
    pub fn into_body(self) -> VaultBody {
        self.body
    }

    /// Converts this response into a standard [`http::Response<VaultBody>`].
    #[must_use]
    pub fn into_http(self) -> Response<VaultBody> {
        let mut builder = Response::builder().status(self.status);
        if let Some(h) = builder.headers_mut() {
            *h = self.headers;
        }
        builder
            .body(self.body)
            .expect("validated OutboundResponse parts always build http::Response")
    }
}

impl From<OutboundResponse> for Response<VaultBody> {
    fn from(resp: OutboundResponse) -> Self {
        resp.into_http()
    }
}

impl fmt::Debug for OutboundResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundResponse")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .finish_non_exhaustive()
    }
}

/// Returns `true` if `Content-Type` has MIME essence `text/event-stream` (ASCII case-insensitive).
pub(crate) fn is_event_stream(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|ct| ct.split(';').next())
        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/event-stream"))
}

// =============================================================================
// Exhaustive Non-401 Pre / Post Classification & TransportError Mapping
// =============================================================================

/// Pre-forwarding request validation rejections (HTTP `401` is unrepresentable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pre {
    MethodNotAllowed,
    UnknownUpstream,
}

impl Pre {
    const FIRST: Self = Self::MethodNotAllowed;

    const fn next(self) -> Option<Self> {
        match self {
            Self::MethodNotAllowed => Some(Self::UnknownUpstream),
            Self::UnknownUpstream => None,
        }
    }

    /// Downstream HTTP status class mapped by Layer 2 / `mcp-mux` (never 401).
    const fn downstream_http_status(self) -> u16 {
        match self {
            Self::MethodNotAllowed => 502,
            Self::UnknownUpstream => 502,
        }
    }

    pub(crate) fn into_transport_error(self, upstream: UpstreamId) -> TransportError {
        match self {
            Self::MethodNotAllowed => TransportError::Protocol {
                upstream,
                detail: "HTTP method forbidden".to_owned(),
            },
            Self::UnknownUpstream => TransportError::Unreachable {
                upstream,
                detail: "unknown upstream".to_owned(),
            },
        }
    }
}

/// Forwarding / credential-lifecycle failure classification (HTTP `401` is unrepresentable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Post {
    NeedsLogin,
    Refreshing,
    Backoff,
    Overloaded,
    ConnectTimeout,
    HeaderTimeout,
    UpstreamUnauthorized,
    UpstreamRedirect,
    UpstreamUnreachable,
    Protocol,
}

impl From<LifecycleFailure> for Post {
    fn from(f: LifecycleFailure) -> Self {
        match f {
            LifecycleFailure::NeedsLogin => Self::NeedsLogin,
            LifecycleFailure::Backoff => Self::Backoff,
            LifecycleFailure::UpstreamUnauthorized => Self::UpstreamUnauthorized,
        }
    }
}

impl Post {
    const FIRST: Self = Self::NeedsLogin;

    /// Exhaustive successor over every `Post` variant (zero hand-maintained arrays;
    /// adding a variant causes a compile-time non-exhaustive `match` error here).
    const fn next(self) -> Option<Self> {
        match self {
            Self::NeedsLogin => Some(Self::Refreshing),
            Self::Refreshing => Some(Self::Backoff),
            Self::Backoff => Some(Self::Overloaded),
            Self::Overloaded => Some(Self::ConnectTimeout),
            Self::ConnectTimeout => Some(Self::HeaderTimeout),
            Self::HeaderTimeout => Some(Self::UpstreamUnauthorized),
            Self::UpstreamUnauthorized => Some(Self::UpstreamRedirect),
            Self::UpstreamRedirect => Some(Self::UpstreamUnreachable),
            Self::UpstreamUnreachable => Some(Self::Protocol),
            Self::Protocol => None,
        }
    }

    /// Downstream HTTP status class per `docs/design.ja.md` §4.5 (strictly in `{502, 503, 504}`).
    const fn downstream_http_status(self) -> u16 {
        match self {
            Self::NeedsLogin | Self::Refreshing | Self::Backoff | Self::Overloaded => 503,
            Self::ConnectTimeout | Self::HeaderTimeout => 504,
            Self::UpstreamUnauthorized
            | Self::UpstreamRedirect
            | Self::UpstreamUnreachable
            | Self::Protocol => 502,
        }
    }

    pub(crate) fn into_transport_error(
        self,
        upstream: UpstreamId,
        retry_after_secs: Option<u64>,
        detail: Option<String>,
    ) -> TransportError {
        match self {
            Self::NeedsLogin => TransportError::AuthRequired { upstream },
            Self::Refreshing => TransportError::Retryable {
                upstream,
                retry_after_secs: Some(retry_after_secs.unwrap_or(1)),
            },
            Self::Backoff => TransportError::Retryable {
                upstream,
                retry_after_secs: Some(retry_after_secs.unwrap_or(1)),
            },
            Self::Overloaded => TransportError::Overloaded { upstream },
            Self::ConnectTimeout => TransportError::Timeout {
                upstream,
                kind: TimeoutKind::Connect,
            },
            Self::HeaderTimeout => TransportError::Timeout {
                upstream,
                kind: TimeoutKind::Header,
            },
            Self::UpstreamUnauthorized => TransportError::Protocol {
                upstream,
                detail: detail
                    .unwrap_or_else(|| "upstream rejected authentication (HTTP 401)".to_owned()),
            },
            Self::UpstreamRedirect => TransportError::Protocol {
                upstream,
                detail: detail.unwrap_or_else(|| "upstream attempted HTTP redirect".to_owned()),
            },
            Self::UpstreamUnreachable => TransportError::Unreachable {
                upstream,
                detail: detail.unwrap_or_else(|| "upstream request failed".to_owned()),
            },
            Self::Protocol => TransportError::Protocol {
                upstream,
                detail: detail.unwrap_or_else(|| "upstream protocol violation".to_owned()),
            },
        }
    }
}

/// Rejects upstream `401` and `301|302|303|307|308` as `Post` (`TransportError::Protocol`);
/// passes `304 Not Modified` and all other status codes through verbatim.
pub(crate) const fn check_upstream_status(status: StatusCode) -> Result<StatusCode, Post> {
    match status.as_u16() {
        401 => Err(Post::UpstreamUnauthorized),
        301 | 302 | 303 | 307 | 308 => Err(Post::UpstreamRedirect),
        _ => Ok(status),
    }
}

/// Compiler-enforced exhaustive proof (T11): NO `Pre` or `Post` classification ever emits
/// downstream HTTP `401`, and `check_upstream_status` unconditionally rejects `401` and
/// redirect statuses (`301|302|303|307|308`) while passing `304`.
///
/// Driven by exhaustive `match` successors (`Pre::next` / `Post::next`, zero hand-maintained arrays).
const fn prove_never_emits_401() -> (usize, usize) {
    let mut pre_count = 0usize;
    let mut cur_pre = Some(Pre::FIRST);
    while let Some(p) = cur_pre {
        let st = p.downstream_http_status();
        assert!(st != 401 && matches!(st, 502..=504));
        pre_count += 1;
        cur_pre = p.next();
    }

    let mut post_count = 0usize;
    let mut cur_post = Some(Post::FIRST);
    while let Some(p) = cur_post {
        let st = p.downstream_http_status();
        assert!(st != 401 && matches!(st, 502..=504));
        post_count += 1;
        cur_post = p.next();
    }

    assert!(matches!(
        check_upstream_status(StatusCode::UNAUTHORIZED),
        Err(Post::UpstreamUnauthorized)
    ));
    assert!(matches!(
        check_upstream_status(StatusCode::MOVED_PERMANENTLY),
        Err(Post::UpstreamRedirect)
    ));
    assert!(matches!(
        check_upstream_status(StatusCode::FOUND),
        Err(Post::UpstreamRedirect)
    ));
    assert!(matches!(
        check_upstream_status(StatusCode::SEE_OTHER),
        Err(Post::UpstreamRedirect)
    ));
    assert!(matches!(
        check_upstream_status(StatusCode::TEMPORARY_REDIRECT),
        Err(Post::UpstreamRedirect)
    ));
    assert!(matches!(
        check_upstream_status(StatusCode::PERMANENT_REDIRECT),
        Err(Post::UpstreamRedirect)
    ));
    assert!(matches!(
        check_upstream_status(StatusCode::NOT_MODIFIED),
        Ok(StatusCode::NOT_MODIFIED)
    ));

    (pre_count, post_count)
}

const _: () = {
    let (pre_count, post_count) = prove_never_emits_401();
    assert!(pre_count == 2 && post_count == 10);
};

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

#[derive(Clone, Copy, Debug)]
pub(crate) struct EffectiveTimeouts {
    pub(crate) header: Duration,
    pub(crate) json_total: Duration,
    pub(crate) stream_idle: Duration,
}

#[derive(Debug)]
pub(crate) struct UpstreamEntry {
    pub(crate) id: UpstreamId,
    pub(crate) upstream: OutboundUrl,
    pub(crate) expected_path: CleanPath,
    pub(crate) credential: Option<CredentialId>,
    pub(crate) inject_header: Option<HeaderName>,
    pub(crate) extra_headers: Vec<(HeaderName, HeaderValue)>,
    pub(crate) extra_header_secrets: Vec<(HeaderName, Secret<ExtraHeader>)>,
    pub(crate) timeouts: EffectiveTimeouts,
}

/// Exact lookup table of configured upstreams keyed by global [`UpstreamId`].
#[derive(Debug)]
pub(crate) struct UpstreamTable {
    entries: BTreeMap<UpstreamId, UpstreamEntry>,
}

impl UpstreamTable {
    pub(crate) fn new(entries: BTreeMap<UpstreamId, UpstreamEntry>) -> Self {
        Self { entries }
    }

    pub(crate) fn get(&self, id: &UpstreamId) -> Option<&UpstreamEntry> {
        self.entries.get(id)
    }

    pub(crate) fn contains(&self, id: &UpstreamId) -> bool {
        self.entries.contains_key(id)
    }

    pub(crate) fn ids(&self) -> Vec<UpstreamId> {
        self.entries.keys().cloned().collect()
    }
}

// =============================================================================
// Typestate Request Pipeline `Req<Raw, B> -> Req<Sanitized, B> -> Req<Routed<'r>, B> -> Armed<'r, B>`
// =============================================================================

pub(crate) struct Raw;
pub(crate) struct Sanitized;
pub(crate) struct Routed<'r>(&'r UpstreamEntry);

pub(crate) struct Req<S, B> {
    method: Method,
    headers: HeaderMap,
    body: B,
    state: S,
}

impl Req<Raw, VaultBody> {
    pub(crate) fn from_outbound(req: OutboundRequest) -> Self {
        Self {
            method: req.method,
            headers: req.headers,
            body: req.body,
            state: Raw,
        }
    }
}

impl<B> Req<Raw, B> {
    #[cfg(test)]
    pub(crate) fn from_parts(method: Method, headers: HeaderMap, body: B) -> Self {
        Self {
            method,
            headers,
            body,
            state: Raw,
        }
    }

    /// Rejects `TRACE`/`CONNECT`, unconditionally strips inbound auth/cookie/host/hop-by-hop/forwarded headers.
    pub(crate) fn sanitize(mut self) -> Result<Req<Sanitized, B>, Pre> {
        if matches!(self.method, Method::TRACE | Method::CONNECT) {
            return Err(Pre::MethodNotAllowed);
        }
        strip_headers(&mut self.headers, INBOUND_STRIP, true);
        let Req {
            method,
            headers,
            body,
            ..
        } = self;
        Ok(Req {
            method,
            headers,
            body,
            state: Sanitized,
        })
    }
}

impl<B> Req<Sanitized, B> {
    /// Resolves `upstream` in `table` and strips any caller-supplied headers colliding with
    /// injected credentials or configured extra/secret headers.
    pub(crate) fn route<'r>(
        mut self,
        upstream: &UpstreamId,
        table: &'r UpstreamTable,
    ) -> Result<Req<Routed<'r>, B>, Pre> {
        let entry = table.get(upstream).ok_or(Pre::UnknownUpstream)?;
        if let Some(ref hdr) = entry.inject_header {
            self.headers.remove(hdr);
        }
        for (hdr, _) in &entry.extra_headers {
            self.headers.remove(hdr);
        }
        for (hdr, _) in &entry.extra_header_secrets {
            self.headers.remove(hdr);
        }
        let Req {
            method,
            headers,
            body,
            ..
        } = self;
        Ok(Req {
            method,
            headers,
            body,
            state: Routed(entry),
        })
    }
}

pub(crate) struct Armed<'r, B> {
    pub(crate) method: Method,
    pub(crate) uri: Uri,
    pub(crate) headers: HeaderMap,
    pub(crate) body: B,
    pub(crate) upstream: &'r UpstreamEntry,
}

/// Fail-closed `arm()` postcondition (`HIGH-01` + `docs/design.ja.md` §6.1):
/// re-parses the built `http::Uri` as a WHATWG `url::Url` and verifies exact path,
/// origin, and canonical string equality with the configured upstream URL.
pub(crate) fn verify_armed_uri_postcondition(
    uri: &Uri,
    expected_url: &OutboundUrl,
    expected_path: &CleanPath,
) -> Result<(), Post> {
    let raw = uri.to_string();
    let reparsed = Url::parse(&raw).map_err(|_| Post::Protocol)?;
    if reparsed.path() != expected_path.as_str()
        || reparsed.as_str() != expected_url.as_str()
        || reparsed.origin() != expected_url.as_url().origin()
        || reparsed.query().is_some()
        || reparsed.fragment().is_some()
    {
        return Err(Post::Protocol);
    }
    Ok(())
}

impl<'r, B> Req<Routed<'r>, B> {
    pub(crate) fn arm(mut self) -> Result<Armed<'r, B>, Post> {
        let Routed(upstream) = self.state;
        let mut url = upstream.upstream.as_url().clone();
        url.set_path(upstream.expected_path.as_str());
        url.set_query(None);
        url.set_fragment(None);
        let uri: Uri = url.as_str().parse().map_err(|_| Post::Protocol)?;
        verify_armed_uri_postcondition(&uri, &upstream.upstream, &upstream.expected_path)?;

        for (k, v) in &upstream.extra_headers {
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
            uri,
            headers,
            body,
            upstream,
        })
    }
}

impl<'r, B> Armed<'r, B> {
    pub(crate) fn with_body<B2>(&self, body: B2) -> Armed<'r, B2> {
        Armed {
            method: self.method.clone(),
            uri: self.uri.clone(),
            headers: self.headers.clone(),
            body,
            upstream: self.upstream,
        }
    }
}

// =============================================================================
// PermitBody — Concurrency Permit Accounting + Total / Idle Body Timeouts
// =============================================================================

#[derive(Clone, Copy, Debug)]
pub(crate) struct BodyTimeouts {
    pub(crate) total_deadline: Option<tokio::time::Instant>,
    pub(crate) idle_timeout: Option<Duration>,
}

#[cfg(test)]
impl BodyTimeouts {
    pub(crate) const fn none() -> Self {
        Self {
            total_deadline: None,
            idle_timeout: None,
        }
    }
}

/// Holds `OwnedSemaphorePermit` until the streaming response reaches EOF, timeout, error,
/// or drop, while enforcing optional absolute total-time and per-chunk idle timeouts.
pub(crate) struct PermitBody<B> {
    inner: B,
    permit: Option<OwnedSemaphorePermit>,
    total_deadline: Option<tokio::time::Instant>,
    total_sleep: Option<Pin<Box<Sleep>>>,
    idle_duration: Option<Duration>,
    idle_sleep: Option<Pin<Box<Sleep>>>,
    timed_out: bool,
}

impl<B> PermitBody<B> {
    pub(crate) fn new(inner: B, permit: OwnedSemaphorePermit, timeouts: BodyTimeouts) -> Self {
        let total_sleep = timeouts
            .total_deadline
            .map(|dl| Box::pin(tokio::time::sleep_until(dl)));
        let idle_sleep = timeouts
            .idle_timeout
            .map(|d| Box::pin(tokio::time::sleep(d)));
        Self {
            inner,
            permit: Some(permit),
            total_deadline: timeouts.total_deadline,
            total_sleep,
            idle_duration: timeouts.idle_timeout,
            idle_sleep,
            timed_out: false,
        }
    }
}

impl<B: Body<Error = std::io::Error> + Unpin> Body for PermitBody<B> {
    type Data = B::Data;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.timed_out {
            return Poll::Ready(None);
        }

        // Enforce absolute total deadline even under slow-drip streams where frames keep arriving.
        if let Some(dl) = this.total_deadline
            && tokio::time::Instant::now() >= dl
        {
            this.timed_out = true;
            this.permit = None;
            return Poll::Ready(Some(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "upstream response total timeout exceeded",
            ))));
        }

        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let (Some(dur), Some(sleep)) = (this.idle_duration, this.idle_sleep.as_mut()) {
                    sleep.as_mut().reset(tokio::time::Instant::now() + dur);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                this.permit = None;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(err))) => {
                this.permit = None;
                Poll::Ready(Some(Err(err)))
            }
            Poll::Pending => {
                if let Some(sleep) = this.total_sleep.as_mut()
                    && sleep.as_mut().poll(cx).is_ready()
                {
                    this.timed_out = true;
                    this.permit = None;
                    return Poll::Ready(Some(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "upstream response total timeout exceeded",
                    ))));
                }
                if let Some(sleep) = this.idle_sleep.as_mut()
                    && sleep.as_mut().poll(cx).is_ready()
                {
                    this.timed_out = true;
                    this.permit = None;
                    return Poll::Ready(Some(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "upstream response idle timeout exceeded",
                    ))));
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.timed_out || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum ResponseTimeoutPolicy {
    /// `send_rpc`: switches off `json_total` when response is `text/event-stream` and applies
    /// `stream_idle` instead; otherwise enforces BOTH `json_total` and `stream_idle`.
    Rpc {
        request_started: tokio::time::Instant,
        json_total: Duration,
        stream_idle: Duration,
    },
    /// `open_stream`: never enforces `json_total`; `idle_timeout` is `None` by default so
    /// quiet `subscriptions/listen` streams remain alive indefinitely.
    Stream { idle_timeout: Option<Duration> },
}

pub(crate) fn finalize_upstream_response(
    resp: Response<hyper::body::Incoming>,
    permit: OwnedSemaphorePermit,
    policy: ResponseTimeoutPolicy,
) -> Result<OutboundResponse, Post> {
    check_upstream_status(resp.status())?;
    let (mut parts, body) = resp.into_parts();
    strip_headers(&mut parts.headers, RESPONSE_STRIP, false);
    let timeouts = match policy {
        ResponseTimeoutPolicy::Rpc {
            request_started,
            json_total,
            stream_idle,
        } => {
            if is_event_stream(&parts.headers) {
                BodyTimeouts {
                    total_deadline: None,
                    idle_timeout: Some(stream_idle),
                }
            } else {
                BodyTimeouts {
                    total_deadline: Some(request_started + json_total),
                    idle_timeout: Some(stream_idle),
                }
            }
        }
        ResponseTimeoutPolicy::Stream { idle_timeout } => BodyTimeouts {
            total_deadline: None,
            idle_timeout,
        },
    };
    let mapped = body.map_err(std::io::Error::other);
    let body = if mapped.is_end_stream() {
        drop(permit);
        mapped.boxed_unsync()
    } else {
        PermitBody::new(mapped, permit, timeouts).boxed_unsync()
    };
    Ok(OutboundResponse {
        status: parts.status,
        headers: parts.headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::sync::{Semaphore, mpsc};

    use super::*;

    fn test_table() -> UpstreamTable {
        let id = UpstreamId::parse("svc").unwrap();
        let entry = UpstreamEntry {
            id: id.clone(),
            upstream: OutboundUrl::parse("https://up.example.com/base/mcp").unwrap(),
            expected_path: CleanPath::parse("/base/mcp").unwrap(),
            credential: Some(CredentialId::parse("cred").unwrap()),
            inject_header: Some(HeaderName::from_static("x-api-key")),
            extra_headers: vec![(
                HeaderName::from_static("x-gateway"),
                HeaderValue::from_static("1"),
            )],
            extra_header_secrets: vec![(
                HeaderName::from_static("x-secret-hdr"),
                Secret::new("hidden-val".to_owned()),
            )],
            timeouts: EffectiveTimeouts {
                header: Duration::from_secs(30),
                json_total: Duration::from_secs(120),
                stream_idle: Duration::from_secs(300),
            },
        };
        UpstreamTable::new(BTreeMap::from([(id, entry)]))
    }

    #[test]
    fn exhaustive_t11_error_classification_never_emits_401() {
        assert_eq!(prove_never_emits_401(), (2, 10));

        // Exhaustively verify every TransportError variant maps strictly to 502/503/504 (never 401).
        let u = UpstreamId::parse("calendar").unwrap();
        let mut cur_pre = Some(Pre::FIRST);
        while let Some(p) = cur_pre {
            let te = p.into_transport_error(u.clone());
            assert_ne!(downstream_status_for_transport_error(&te), 401);
            cur_pre = p.next();
        }
        let mut cur_post = Some(Post::FIRST);
        while let Some(p) = cur_post {
            let te = p.into_transport_error(u.clone(), Some(5), Some("detail".into()));
            assert_eq!(
                downstream_status_for_transport_error(&te),
                p.downstream_http_status()
            );
            cur_post = p.next();
        }
    }

    fn downstream_status_for_transport_error(e: &TransportError) -> u16 {
        match e {
            TransportError::AuthRequired { .. }
            | TransportError::Retryable { .. }
            | TransportError::Overloaded { .. } => 503,
            TransportError::Timeout { .. } => 504,
            TransportError::Unreachable { .. } | TransportError::Protocol { .. } => 502,
        }
    }

    #[test]
    fn pipeline_sanitizes_strips_cookie_auth_secret_headers_and_checks_arm_postcondition() {
        let table = test_table();
        let svc = UpstreamId::parse("svc").unwrap();
        let missing = UpstreamId::parse("missing").unwrap();

        assert_eq!(
            Req::from_parts(Method::TRACE, HeaderMap::new(), ())
                .sanitize()
                .err(),
            Some(Pre::MethodNotAllowed)
        );
        assert_eq!(
            Req::from_parts(Method::CONNECT, HeaderMap::new(), ())
                .sanitize()
                .err(),
            Some(Pre::MethodNotAllowed)
        );
        assert_eq!(
            Req::from_parts(Method::POST, HeaderMap::new(), ())
                .sanitize()
                .unwrap()
                .route(&missing, &table)
                .err(),
            Some(Pre::UnknownUpstream)
        );

        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer caller-secret"),
        );
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("__Host-mcpgw_session=leak"),
        );
        headers.insert(
            HeaderName::from_static("x-api-key"),
            HeaderValue::from_static("caller-spoofed-key"),
        );
        headers.insert(
            HeaderName::from_static("x-secret-hdr"),
            HeaderValue::from_static("caller-spoofed-secret"),
        );
        headers.insert(header::HOST, HeaderValue::from_static("proxy.local"));
        headers.insert(header::CONNECTION, HeaderValue::from_static("x-hop"));
        headers.insert(
            HeaderName::from_static("x-hop"),
            HeaderValue::from_static("drop-me"),
        );
        headers.insert(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_static("1.2.3.4"),
        );
        headers.insert(header::FORWARDED, HeaderValue::from_static("for=1.2.3.4"));
        headers.insert(
            HeaderName::from_static("x-keep"),
            HeaderValue::from_static("yes"),
        );

        let armed = Req::from_parts(Method::POST, headers, ())
            .sanitize()
            .unwrap()
            .route(&svc, &table)
            .unwrap()
            .arm()
            .unwrap();

        assert_eq!(armed.uri.to_string(), "https://up.example.com/base/mcp");
        for gone in [
            "authorization",
            "cookie",
            "x-api-key",
            "x-secret-hdr",
            "host",
            "x-hop",
            "x-forwarded-for",
            "forwarded",
        ] {
            assert!(!armed.headers.contains_key(gone), "header leaked: {gone}");
        }
        assert_eq!(armed.headers.get("x-keep").unwrap(), "yes");
        assert_eq!(armed.headers.get("x-gateway").unwrap(), "1");
    }

    #[test]
    fn arm_postcondition_rejects_divergent_uri_fail_closed() {
        let expected_url = OutboundUrl::parse("https://up.example.com/base/mcp").unwrap();
        let expected_path = CleanPath::parse("/base/mcp").unwrap();

        let good: Uri = "https://up.example.com/base/mcp".parse().unwrap();
        assert!(verify_armed_uri_postcondition(&good, &expected_url, &expected_path).is_ok());

        for bad in [
            "https://up.example.com/base/other",
            "https://up.example.com/base/mcp/",
            "https://up.example.com/base/mcp?injected=1",
            "https://evil.example.com/base/mcp",
            "https://up.example.com/base/../admin",
        ] {
            let uri: Uri = bad.parse().unwrap();
            assert_eq!(
                verify_armed_uri_postcondition(&uri, &expected_url, &expected_path),
                Err(Post::Protocol),
                "postcondition must reject {bad}"
            );
        }
    }

    #[test]
    fn is_event_stream_matches_case_insensitively_with_params() {
        for ok in [
            "text/event-stream",
            "TEXT/EVENT-STREAM",
            "text/event-stream; charset=utf-8",
            " text/event-stream ; charset=UTF-8",
        ] {
            let mut h = HeaderMap::new();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_str(ok).unwrap());
            assert!(is_event_stream(&h), "expected SSE for {ok}");
        }
        for no in ["application/json", "text/event-stream-v2", "text/plain", ""] {
            let mut h = HeaderMap::new();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_str(no).unwrap());
            assert!(!is_event_stream(&h), "expected non-SSE for {no}");
        }
    }

    struct ChannelBody {
        rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
    }

    impl Body for ChannelBody {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(b))) => Poll::Ready(Some(Ok(Frame::data(b)))),
                Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            }
        }
    }

    #[tokio::test]
    async fn permit_body_holds_permit_until_eof_or_drop_and_enforces_timeouts() {
        // 1. Holds permit until EOF.
        let sem = Arc::new(Semaphore::new(1));
        let mut body = PermitBody::new(
            full_body("hello"),
            sem.clone().try_acquire_owned().unwrap(),
            BodyTimeouts::none(),
        );
        assert_eq!(sem.available_permits(), 0);
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            Bytes::from_static(b"hello")
        );
        assert_eq!(sem.available_permits(), 0);
        assert!(body.frame().await.is_none());
        assert_eq!(sem.available_permits(), 1);

        // 2. Idle timeout fires and immediately releases permit.
        let (tx, rx) = mpsc::channel(2);
        tx.send(Ok(Bytes::from_static(b"chunk-1"))).await.unwrap();
        let mut idle_body = PermitBody::new(
            ChannelBody { rx },
            sem.clone().try_acquire_owned().unwrap(),
            BodyTimeouts {
                total_deadline: None,
                idle_timeout: Some(Duration::from_millis(60)),
            },
        );
        assert_eq!(sem.available_permits(), 0);
        assert_eq!(
            idle_body
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap(),
            Bytes::from_static(b"chunk-1")
        );
        let err = idle_body.frame().await.unwrap().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(sem.available_permits(), 1);
        drop(tx);

        // 3. Total timeout fires even if chunks drip faster than idle timeout.
        let (tx2, rx2) = mpsc::channel(4);
        let producer = tokio::spawn(async move {
            for _ in 0..10 {
                if tx2.send(Ok(Bytes::from_static(b"x"))).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        });
        let mut total_body = PermitBody::new(
            ChannelBody { rx: rx2 },
            sem.clone().try_acquire_owned().unwrap(),
            BodyTimeouts {
                total_deadline: Some(tokio::time::Instant::now() + Duration::from_millis(70)),
                idle_timeout: Some(Duration::from_secs(5)),
            },
        );
        let mut saw_timeout = false;
        while let Some(res) = total_body.frame().await {
            if let Err(e) = res {
                assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
                saw_timeout = true;
                break;
            }
        }
        assert!(saw_timeout, "total deadline must abort slow-drip stream");
        assert_eq!(sem.available_permits(), 1);
        producer.abort();
    }
}
