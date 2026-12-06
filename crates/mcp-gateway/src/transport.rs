//! Zero-copy bridge from `mcp_mux::UpstreamTransport` to `token_vault::VaultClient`.

use std::collections::BTreeMap;
use std::sync::Arc;

use mcp_mux::{BoxFuture, MuxBody, TransportError, UpstreamId, UpstreamTransport};
use token_vault::{RoutePrefix, VaultClient};

/// Maps each MCP endpoint's `UpstreamId`s to `token_vault::RoutePrefix`es and forwards
/// outbound requests through `VaultClient::send` with zero body copying (`MuxBody` and
/// `VaultBody` are identical `UnsyncBoxBody<Bytes, std::io::Error>` types).
#[derive(Clone)]
pub struct VaultTransport {
    vault: VaultClient,
    routes: Arc<BTreeMap<UpstreamId, RoutePrefix>>,
}

impl VaultTransport {
    pub fn new(vault: VaultClient, routes: BTreeMap<UpstreamId, RoutePrefix>) -> Self {
        Self {
            vault,
            routes: Arc::new(routes),
        }
    }
}

impl UpstreamTransport for VaultTransport {
    fn send<'a>(
        &'a self,
        upstream: &'a UpstreamId,
        req: http::Request<MuxBody>,
    ) -> BoxFuture<'a, Result<http::Response<MuxBody>, TransportError>> {
        let Some(route) = self.routes.get(upstream).cloned() else {
            let id = upstream.clone();
            return Box::pin(async move { Err(TransportError::UnknownUpstream(id)) });
        };
        let vault = self.vault.clone();
        Box::pin(async move { Ok(vault.send(&route, req).await) })
    }
}
