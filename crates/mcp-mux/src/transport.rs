//! Upstream HTTP transport abstraction ([`UpstreamTransport`]), caller context ([`CallContext`]),
//! and exhaustive [`gateway_core::TransportError`] downstream mapping (§4.5).

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use gateway_core::{GrantId, TransportError, UnixSecs, UpstreamId};
use http::{Request, Response, StatusCode};
use serde_json::Value;

use crate::protocol::{
    ERR_INTERNAL_ERROR, ERR_UPSTREAM_AUTH_REQUIRED, ERR_UPSTREAM_OVERLOADED,
    ERR_UPSTREAM_RETRYABLE, ERR_UPSTREAM_TIMEOUT, MuxBody, jsonrpc_error_response_with_headers,
};

/// Heap-allocated `Send` future returned by [`UpstreamTransport`] methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Outbound HTTP request sent to an upstream MCP server (`req.uri()` is `"/"`).
pub type UpstreamRequest = Request<MuxBody>;

/// Outbound HTTP response received from an upstream MCP server.
pub type UpstreamResponse = Response<MuxBody>;

/// Per-request caller context passed from the outer authentication boundary (`mcp-gateway`).
///
/// `mcp-mux` never inspects OAuth tokens or secrets. The outer gateway verifies an
/// inbound access token into a `gateway_auth::EndpointGrant` and extracts its nominal
/// [`GrantId`], expiry timestamp [`UnixSecs`], and admission timestamp [`UnixSecs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallContext {
    /// Nominal 128-bit grant identifier scoping subscription quotas and cancellation.
    pub grant_id: GrantId,
    /// Access token expiry timestamp; bounds `subscriptions/listen` stream lifetime.
    pub grant_exp: UnixSecs,
    /// Admission timestamp injected by the caller (enables deterministic expiry testing).
    pub now: UnixSecs,
}

impl CallContext {
    /// Constructs a new [`CallContext`].
    #[must_use]
    pub const fn new(grant_id: GrantId, grant_exp: UnixSecs, now: UnixSecs) -> Self {
        Self {
            grant_id,
            grant_exp,
            now,
        }
    }

    /// Returns the remaining grant lifetime (`grant_exp - now`), saturating at zero.
    #[must_use]
    pub const fn remaining_lifetime(&self) -> Duration {
        Duration::from_secs(self.grant_exp.elapsed_since(self.now))
    }
}

/// Outbound HTTP port abstracting how `mcp-mux` communicates with upstream MCP servers.
///
/// Separates normal JSON-RPC calls ([`Self::send_rpc`], backed by `rpc_permits` in
/// `token-vault`) from long-lived subscription SSE streams ([`Self::open_stream`],
/// backed by `stream_permits` with no idle timeout).
///
/// Uses [`MuxBody`] (identical to `token_vault::VaultBody`) so `mcp-gateway` can wire
/// `token_vault::VaultClient` directly with zero extra buffering or copies.
pub trait UpstreamTransport: Send + Sync {
    /// Sends a normal MCP JSON-RPC HTTP request (buffered JSON or streaming `tools/call` SSE).
    fn send_rpc<'a>(
        &'a self,
        upstream: &'a UpstreamId,
        req: UpstreamRequest,
    ) -> BoxFuture<'a, Result<UpstreamResponse, TransportError>>;

    /// Opens a long-lived `subscriptions/listen` SSE stream (must NOT apply an idle timeout).
    fn open_stream<'a>(
        &'a self,
        upstream: &'a UpstreamId,
        req: UpstreamRequest,
    ) -> BoxFuture<'a, Result<UpstreamResponse, TransportError>>;
}

/// Downstream HTTP and JSON-RPC mapping derived from a [`TransportError`] (§4.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportErrorMapping {
    pub status: StatusCode,
    pub retry_after_secs: Option<u64>,
    pub jsonrpc_code: i64,
    pub message: String,
}

/// Exhaustively maps [`gateway_core::TransportError`] to its exact downstream HTTP status,
/// optional `Retry-After` header, and JSON-RPC error code per `docs/design.ja.md` §4.5.
///
/// Never emits HTTP `401 Unauthorized`.
#[must_use]
pub fn map_transport_error(err: &TransportError) -> TransportErrorMapping {
    match err {
        TransportError::AuthRequired { .. } => TransportErrorMapping {
            status: StatusCode::SERVICE_UNAVAILABLE,
            retry_after_secs: None,
            jsonrpc_code: ERR_UPSTREAM_AUTH_REQUIRED,
            message: err.to_string(),
        },
        TransportError::Retryable {
            retry_after_secs, ..
        } => TransportErrorMapping {
            status: StatusCode::SERVICE_UNAVAILABLE,
            retry_after_secs: Some(retry_after_secs.unwrap_or(1)),
            jsonrpc_code: ERR_UPSTREAM_RETRYABLE,
            message: err.to_string(),
        },
        TransportError::Overloaded { .. } => TransportErrorMapping {
            status: StatusCode::SERVICE_UNAVAILABLE,
            retry_after_secs: Some(1),
            jsonrpc_code: ERR_UPSTREAM_OVERLOADED,
            message: err.to_string(),
        },
        TransportError::Timeout { .. } => TransportErrorMapping {
            status: StatusCode::GATEWAY_TIMEOUT,
            retry_after_secs: None,
            jsonrpc_code: ERR_UPSTREAM_TIMEOUT,
            message: err.to_string(),
        },
        TransportError::Unreachable { .. } | TransportError::Protocol { .. } => {
            TransportErrorMapping {
                status: StatusCode::BAD_GATEWAY,
                retry_after_secs: None,
                jsonrpc_code: ERR_INTERNAL_ERROR,
                message: err.to_string(),
            }
        }
    }
}

/// Builds the downstream JSON-RPC HTTP response for a [`TransportError`] per §4.5.
#[must_use]
pub fn transport_error_response(id: Value, err: &TransportError) -> Response<MuxBody> {
    let mapped = map_transport_error(err);
    debug_assert_ne!(
        mapped.status,
        StatusCode::UNAUTHORIZED,
        "mcp-mux must never emit HTTP 401"
    );
    jsonrpc_error_response_with_headers(
        mapped.status,
        id,
        mapped.jsonrpc_code,
        mapped.message,
        None,
        mapped.retry_after_secs,
    )
}

#[cfg(test)]
mod tests {
    use gateway_core::TimeoutKind;

    use super::*;

    #[test]
    fn transport_error_mapping_matches_spec_table_and_never_emits_401() {
        let u = UpstreamId::parse("cal").unwrap();

        let cases = [
            (
                TransportError::AuthRequired {
                    upstream: u.clone(),
                },
                StatusCode::SERVICE_UNAVAILABLE,
                None,
                -32001,
            ),
            (
                TransportError::Retryable {
                    upstream: u.clone(),
                    retry_after_secs: None,
                },
                StatusCode::SERVICE_UNAVAILABLE,
                Some(1),
                -32002,
            ),
            (
                TransportError::Retryable {
                    upstream: u.clone(),
                    retry_after_secs: Some(7),
                },
                StatusCode::SERVICE_UNAVAILABLE,
                Some(7),
                -32002,
            ),
            (
                TransportError::Overloaded {
                    upstream: u.clone(),
                },
                StatusCode::SERVICE_UNAVAILABLE,
                Some(1),
                -32003,
            ),
            (
                TransportError::Timeout {
                    upstream: u.clone(),
                    kind: TimeoutKind::Connect,
                },
                StatusCode::GATEWAY_TIMEOUT,
                None,
                -32004,
            ),
            (
                TransportError::Timeout {
                    upstream: u.clone(),
                    kind: TimeoutKind::Header,
                },
                StatusCode::GATEWAY_TIMEOUT,
                None,
                -32004,
            ),
            (
                TransportError::Timeout {
                    upstream: u.clone(),
                    kind: TimeoutKind::Total,
                },
                StatusCode::GATEWAY_TIMEOUT,
                None,
                -32004,
            ),
            (
                TransportError::Timeout {
                    upstream: u.clone(),
                    kind: TimeoutKind::Idle,
                },
                StatusCode::GATEWAY_TIMEOUT,
                None,
                -32004,
            ),
            (
                TransportError::Unreachable {
                    upstream: u.clone(),
                    detail: "refused".to_owned(),
                },
                StatusCode::BAD_GATEWAY,
                None,
                -32603,
            ),
            (
                TransportError::Protocol {
                    upstream: u,
                    detail: "unexpected 401".to_owned(),
                },
                StatusCode::BAD_GATEWAY,
                None,
                -32603,
            ),
        ];

        for (err, exp_status, exp_retry, exp_code) in cases {
            let m = map_transport_error(&err);
            assert_ne!(m.status, StatusCode::UNAUTHORIZED);
            assert_eq!(m.status, exp_status, "status for {err:?}");
            assert_eq!(m.retry_after_secs, exp_retry, "retry_after for {err:?}");
            assert_eq!(m.jsonrpc_code, exp_code, "code for {err:?}");
        }
    }

    #[test]
    fn call_context_remaining_lifetime_is_saturating() {
        let g = GrantId::from_bytes([1u8; 16]);
        let ctx = CallContext::new(g.clone(), UnixSecs(200), UnixSecs(120));
        assert_eq!(ctx.remaining_lifetime(), Duration::from_secs(80));

        let expired = CallContext::new(g, UnixSecs(100), UnixSecs(120));
        assert_eq!(expired.remaining_lifetime(), Duration::ZERO);
    }
}
