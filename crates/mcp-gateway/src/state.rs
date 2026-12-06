//! Separation between immutable configuration snapshots ([`GatewayConfigSnapshot`]) and
//! long-lived mutable runtime state ([`GatewayRuntimeState`]) (M-4, C1, C2, §3, §6.2).
//!
//! # Invariant Enforcement
//! - **C1 (`EndToEndMcpAuthorization`)**: Every `Arc<McpMux<VaultTransport>>` lives strictly
//!   inside [`GatewayConfigSnapshot::endpoint_table`] (`gateway_auth::EndpointTable`), never
//!   stored or cached separately.
//! - **C2 (`SingleOperatorAdminBoundary`)**: Bare `token_vault::VaultAdmin` never exists;
//!   `token_vault::open::<OperatorProof>()` returns `Guarded<VaultAdmin, OperatorProof>`
//!   directly, which is stored in [`GatewayRuntimeState::vault_admin`].

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gateway_auth::{
    AuthConfigSnapshot, AuthRuntimeState, AuthServer, EndpointTable, OperatorProof,
};
use gateway_core::{EndpointName, Guarded, UnixSecs};
use mcp_mux::{McpMux, MuxConfigSnapshot, MuxRuntimeState};
use token_vault::{ShutdownHandle, VaultAdmin, VaultClient, VaultConfigSnapshot, VaultRuntime};

use crate::config::{CliError, DomainParts, McpHttpSettings, ServerConfig, UiPublicSettings};
use crate::transport::VaultTransport;

/// Returns the current wall-clock UTC timestamp in whole Unix seconds.
#[must_use]
pub fn unix_now() -> UnixSecs {
    UnixSecs::new(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
}

/// Immutable gateway configuration snapshot (v0.2 `ArcSwap` replacement unit, §3, M-4).
///
/// Owns immutable config snapshots across all three Layer 1 pillars (`AuthConfigSnapshot`,
/// `VaultConfigSnapshot`, and per-endpoint `MuxConfigSnapshot` inside the capability-gated
/// [`EndpointTable`], enforcing Invariant `C1`).
pub struct GatewayConfigSnapshot {
    pub server: ServerConfig,
    pub ui: UiPublicSettings,
    pub mcp_http: McpHttpSettings,
    pub auth_config: Arc<AuthConfigSnapshot>,
    pub vault_config: Arc<VaultConfigSnapshot>,
    pub endpoint_table: Arc<EndpointTable<Arc<McpMux<VaultTransport>>>>,
}

/// Long-lived mutable runtime state preserved across future config reloads (§3, M-4).
///
/// Owns RAM-only auth tables (`ApprovedTable`, `CodeTable`, operator login throttle, monotonic
/// `admin_epoch`), long-lived `VaultRuntime` (sealed OBV1 lock, OAuth slots, permit pools,
/// outbound HTTP client), `Guarded<VaultAdmin, OperatorProof>` (Invariant `C2`), and
/// per-endpoint `MuxRuntimeState` (probe/session slots, active subscription counters,
/// `TaskOwnershipTable`, cancel multimap).
pub struct GatewayRuntimeState {
    pub auth_runtime: Arc<AuthRuntimeState>,
    pub vault_runtime: Arc<VaultRuntime>,
    pub vault_admin: Arc<Guarded<VaultAdmin, OperatorProof>>,
    pub mux_runtimes: BTreeMap<EndpointName, Arc<MuxRuntimeState>>,
}

impl GatewayRuntimeState {
    /// Signals graceful shutdown to every endpoint's [`MuxRuntimeState`], causing active
    /// `subscriptions/listen` streams to emit `SubscriptionsListenResult { resultType: "complete" }`
    /// and close cleanly.
    pub fn trigger_shutdown(&self) {
        for rt in self.mux_runtimes.values() {
            rt.trigger_shutdown();
        }
    }
}

/// Constructs an [`AuthServer`] view composing `snapshot.auth_config` and `runtime.auth_runtime`.
#[must_use]
pub fn auth_server(snapshot: &GatewayConfigSnapshot, runtime: &GatewayRuntimeState) -> AuthServer {
    AuthServer::from_parts(
        Arc::clone(&snapshot.auth_config),
        Arc::clone(&runtime.auth_runtime),
    )
}

/// Constructs a [`VaultClient`] view composing `snapshot.vault_config` and `runtime.vault_runtime`.
#[must_use]
pub fn vault_client(
    snapshot: &GatewayConfigSnapshot,
    runtime: &GatewayRuntimeState,
) -> VaultClient {
    VaultClient::from_parts(
        Arc::clone(&snapshot.vault_config),
        Arc::clone(&runtime.vault_runtime),
    )
}

/// Opens `token-vault`, `gateway-auth`, and all capability-gated `McpMux<VaultTransport>`
/// endpoints into cleanly separated [`GatewayConfigSnapshot`] and [`GatewayRuntimeState`].
pub fn open_gateway(
    parts: DomainParts,
    creds_dir: Option<&Path>,
    now: UnixSecs,
) -> Result<
    (
        Arc<GatewayConfigSnapshot>,
        Arc<GatewayRuntimeState>,
        ShutdownHandle,
    ),
    CliError,
> {
    // C2: Bare `VaultAdmin` never exists outside `Guarded<VaultAdmin, OperatorProof>`.
    let (opened_vault_client, guarded_vault_admin, shutdown_handle) =
        token_vault::open::<OperatorProof>(parts.vault, creds_dir, now)?;
    let vault_config = Arc::clone(opened_vault_client.config());
    let vault_runtime = Arc::clone(opened_vault_client.runtime());
    let initial_admin_epoch = vault_runtime.current_admin_epoch();

    let auth_config = Arc::new(AuthConfigSnapshot::open(parts.auth, creds_dir)?);
    let auth_runtime = Arc::new(AuthRuntimeState::new(initial_admin_epoch)?);

    let mut mux_runtimes = BTreeMap::new();
    let mut table_entries = BTreeMap::new();

    for (ep_name, plan) in parts.endpoints {
        let mux_runtime = MuxRuntimeState::new();
        let mux_snapshot = Arc::new(MuxConfigSnapshot::new(plan.upstreams, plan.mux_config));
        let composed_vault =
            VaultClient::from_parts(Arc::clone(&vault_config), Arc::clone(&vault_runtime));
        let transport = Arc::new(VaultTransport::new(composed_vault, plan.allowed_upstreams));
        let mux = Arc::new(McpMux::from_parts(
            mux_snapshot,
            Arc::clone(&mux_runtime),
            transport,
        ));
        mux_runtimes.insert(ep_name.clone(), mux_runtime);
        table_entries.insert(ep_name, mux);
    }

    // C1: Every `Arc<McpMux<VaultTransport>>` is moved exclusively into `EndpointTable`.
    let endpoint_table = Arc::new(EndpointTable::new(table_entries));

    let snapshot = Arc::new(GatewayConfigSnapshot {
        server: parts.server,
        ui: parts.ui,
        mcp_http: parts.mcp_http,
        auth_config,
        vault_config,
        endpoint_table,
    });
    let runtime = Arc::new(GatewayRuntimeState {
        auth_runtime,
        vault_runtime,
        vault_admin: Arc::new(guarded_vault_admin),
        mux_runtimes,
    });

    Ok((snapshot, runtime, shutdown_handle))
}
