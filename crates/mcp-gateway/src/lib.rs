#![forbid(unsafe_code)]
//! `mcp-gateway` — Layer 2 composition root (CLI, HTTP/1.1 listeners, zero-JS Maud UIs,
//! unified configuration validator, and capability-enforced wiring).
//!
//! Composes the three horizontally isolated Layer 1 crates (`gateway-auth`, `mcp-mux`,
//! `token-vault`) over Layer 0 (`gateway-core`) with zero direct keyed-crypto, TLS, or
//! outbound HTTP client crate dependencies, and zero direct access to secret values.
//!
//! # Cross-Crate Composition Invariants (`C1`–`C4`, `docs/design.ja.md` §7)
//!
//! - **C1 (`EndToEndMcpAuthorization`)**: Every `/mcp` execution passes through
//!   `AuthServer::verify_authorization_header` -> `EndpointTable::enter(&EndpointGrant)`
//!   to obtain `(&Arc<McpMux<VaultTransport>>, &GrantId)`. *Trust assumption*: no
//!   `Arc<McpMux>` is stored or cached outside `EndpointTable`.
//! - **C2 (`SingleOperatorAdminBoundary`)**: All `VaultAdmin` operations and TV-Login
//!   `approve_code` calls require `&OperatorProof`; bare `VaultAdmin` never exists outside
//!   `Guarded<VaultAdmin, OperatorProof>`. *Trust assumption*: Layer 2 never retains
//!   `OperatorProof` beyond the authenticated request scope and production deployments keep
//!   `allow_unauthenticated = false`.
//! - **C3 (`SecretNonLeakageAcrossLayers`)**: `token-vault` and `gateway-auth` have zero
//!   horizontal dependency; neither `mcp-mux` nor `mcp-gateway` directly depends on keyed-crypto
//!   or TLS/HTTP client crates, nor can they construct or inspect TCB secret types.
//! - **C4 (`OfflineConfigSoundness`)**: `mcp-gateway check --offline` is the single validator
//!   shared by CLI and `nix/module.nix`, enforcing cross-reference integrity, UI/MCP host
//!   separation, subscription stream pool sizing (`M-5`), plaintext auth header bans, and
//!   `/nix/store/` secret path rejection.

pub mod auth_http;
pub mod config;
pub mod html;
pub mod http_guards;
pub mod mcp_http;
pub mod serve;
pub mod state;
pub mod transport;
pub mod ui;
