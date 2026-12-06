//! Zero-copy bridge from `mcp_mux::UpstreamTransport` to `token_vault::VaultClient`.
//!
//! Enforces per-endpoint upstream confinement as defense-in-depth and forwards
//! `send_rpc` (`rpc_permits`) and `open_stream` (`stream_permits`) directly with
//! typed [`gateway_core::TransportError`] propagation (zero JSON sniffing, zero body copy).

use std::collections::BTreeSet;
use std::sync::Arc;

use gateway_core::{TransportError, UpstreamId};
use mcp_mux::{BoxFuture, UpstreamRequest, UpstreamResponse, UpstreamTransport};
use token_vault::{OutboundRequest, OutboundResponse, VaultClient};

/// Confined per-endpoint bridge implementing [`mcp_mux::UpstreamTransport`] over
/// [`token_vault::VaultClient`].
///
/// `MuxBody` and `VaultBody` are the exact same `UnsyncBoxBody<Bytes, std::io::Error>` type,
/// so both requests and SSE/JSON responses stream zero-copy across the Layer 1 boundary.
#[derive(Clone)]
pub struct VaultTransport {
    vault: VaultClient,
    allowed_upstreams: Arc<BTreeSet<UpstreamId>>,
}

impl VaultTransport {
    /// Creates a transport confined to `allowed_upstreams` for a single MCP endpoint.
    #[must_use]
    pub fn new(vault: VaultClient, allowed_upstreams: BTreeSet<UpstreamId>) -> Self {
        Self {
            vault,
            allowed_upstreams: Arc::new(allowed_upstreams),
        }
    }

    fn check_allowed(&self, upstream: &UpstreamId) -> Result<(), TransportError> {
        if self.allowed_upstreams.contains(upstream) {
            Ok(())
        } else {
            Err(TransportError::Unreachable {
                upstream: upstream.clone(),
                detail: "upstream is not bound to this endpoint".to_owned(),
            })
        }
    }
}

fn into_outbound_request(req: UpstreamRequest) -> OutboundRequest {
    let (parts, body) = req.into_parts();
    OutboundRequest::new(parts.method, parts.headers, body)
}

impl UpstreamTransport for VaultTransport {
    fn send_rpc<'a>(
        &'a self,
        upstream: &'a UpstreamId,
        req: UpstreamRequest,
    ) -> BoxFuture<'a, Result<UpstreamResponse, TransportError>> {
        if let Err(err) = self.check_allowed(upstream) {
            return Box::pin(async move { Err(err) });
        }
        let vault = self.vault.clone();
        let out_req = into_outbound_request(req);
        Box::pin(async move {
            vault
                .send_rpc(upstream, out_req)
                .await
                .map(OutboundResponse::into_http)
        })
    }

    fn open_stream<'a>(
        &'a self,
        upstream: &'a UpstreamId,
        req: UpstreamRequest,
    ) -> BoxFuture<'a, Result<UpstreamResponse, TransportError>> {
        if let Err(err) = self.check_allowed(upstream) {
            return Box::pin(async move { Err(err) });
        }
        let vault = self.vault.clone();
        let out_req = into_outbound_request(req);
        Box::pin(async move {
            vault
                .open_stream(upstream, out_req)
                .await
                .map(OutboundResponse::into_http)
        })
    }
}
