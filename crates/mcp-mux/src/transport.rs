//! Upstream HTTP transport abstraction (`UpstreamTransport`).

use std::future::Future;
use std::pin::Pin;

use http::{Request, Response};

use crate::codec::UpstreamId;
use crate::protocol::MuxBody;

/// Heap-allocated `Send` future returned by [`UpstreamTransport::send`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Error returned by [`UpstreamTransport::send`] when an upstream request cannot
/// be dispatched or fails at the transport layer.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("unknown upstream: {0}")]
    UnknownUpstream(UpstreamId),
    #[error("upstream {upstream} unavailable: {message}")]
    Unavailable {
        upstream: UpstreamId,
        message: String,
    },
    #[error("upstream {upstream} transport I/O error: {source}")]
    Io {
        upstream: UpstreamId,
        #[source]
        source: std::io::Error,
    },
}

/// Outbound HTTP port abstracting how `mcp-mux` sends requests to an upstream
/// remote MCP server.
///
/// Uses [`MuxBody`] (identical to `token-vault::VaultBody`) so `mcp-gateway`
/// can wire `token-vault::VaultClient` directly with zero extra buffering or copies.
///
/// `req.uri()` is always `"/"`, matching `VaultClient::send(route, req)` where
/// `"/"` resolves to the exact configured upstream endpoint URL.
pub trait UpstreamTransport: Send + Sync {
    /// Sends an HTTP request to the specified upstream MCP server.
    fn send<'a>(
        &'a self,
        upstream: &'a UpstreamId,
        req: Request<MuxBody>,
    ) -> BoxFuture<'a, Result<Response<MuxBody>, TransportError>>;
}
