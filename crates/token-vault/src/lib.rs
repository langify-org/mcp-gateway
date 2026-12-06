#![forbid(unsafe_code)]

//! `token-vault` — Layer 1 Outbound Credential Trusted Computing Base.
//!
//! Isolates upstream API credentials inside an AEAD-encrypted `OBV1` vault (`state.sealed`,
//! `VAULT_VERSION = 2`, 100% bidirectionally compatible with `oauth-broker`), handles automatic
//! singleflight token refresh, bounded 1× reactive `401` replay, dual concurrency permit pools
//! (`rpc_permits` / `stream_permits`), SSE-aware timeouts, and typed [`TransportError`]
//! propagation over `hyper-util` + `hyper-rustls` (`ring` + `webpki-roots`, no redirects,
//! no proxy). Knows ZERO about UI titles, browser cookies, operator login, downstream clients,
//! MCP protocol, HTTP servers, or HTML.
//!
//! # Verification Architecture (Category A — Mechanical Theorems)
//!
//! Every safety, isolation, capability, and concurrency invariant states its mechanical witness
//! and explicit trust assumptions (see `docs/design.ja.md` §7):
//!
//! - **Type & Visibility Proofs**:
//!   - `#![forbid(unsafe_code)]` enforced by `rustc`.
//!   - All internal modules (`secret`, `sealed`, `chain`, `lifecycle`, `pipeline`, `oauth`,
//!     `outbound`, `runtime`) and the `Loaded` phase marker are `pub(crate)`.
//!   - [`open::<P>`] returns [`Guarded<VaultAdmin, P>`] directly and [`VaultAdmin`] is `!Clone`
//!     with a private constructor — bare `VaultAdmin` never escapes `token-vault`.
//!   - All secret values (`Secret<K>`, `VaultKey`, `ZeroKey32`, `FlowNonce`) are `!Clone`,
//!     zeroized on drop via `zeroize::Zeroizing`, redact `Debug`, and gate plaintext reads
//!     behind `ExposeWitness` (*trust assumption*: internal `ExposeWitness` call sites do not
//!     log plaintext).
//!   - Dependent 3-stage `Chain` telescope prevents a `Grant` from existing outside its minting
//!     `Issuer`; displaced tokens are returned in `#[must_use] Displaced`; [`VaultAdmin::disconnect`]
//!     returns `#[must_use]` [`RemoteRevocation`].
//!   - Typestate request pipeline (`Req<Raw> -> Req<Sanitized> -> Req<Routed> -> Armed`) enforces
//!     inbound/response header stripping and `arm()`'s fail-closed WHATWG URL postcondition.
//! - **Exhaustive `match` Proofs (`const fn`, zero hand-maintained arrays)**:
//!   - `lifecycle.rs`: 16-cell `lease`, 32-cell `on_401`, and 16-cell `view_state`/`lease`
//!     coherence proven over `Freshness × Repair` via exhaustive `match` successors.
//!   - `pipeline.rs`: non-401 error classification across every `Pre` and `Post` variant plus
//!     `check_upstream_status` rejection of `401` and `301|302|303|307|308` proven via
//!     exhaustive `match` successors.
//! - **Production-Driving BFS Model Check**:
//!   - `lifecycle::tests::bfs_exhaustive_model_check_with_token_conservation` drives production
//!     `Slot::step` directly across 9,937 reachable canonical states and 129,378 transitions
//!     (pinned via `assert_eq!`), checking singleflight, persist-before-publish, token
//!     conservation & linearity, epoch-fenced monotonic disk, RFC 7009 same-grant-scope filter,
//!     and watchdog/late recovery on every transition.
//!
//! # Compile-Time Isolation & Capability Proofs
//!
//! 1. `token_vault::secret` is crate-private and cannot be imported outside `token-vault`:
//! ```compile_fail,E0603
//! use token_vault::secret::Secret;
//! ```
//!
//! 2. `token_vault::sealed` is crate-private and cannot be imported outside `token-vault`:
//! ```compile_fail,E0603
//! use token_vault::sealed::SealedFile;
//! ```
//!
//! 3. `token_vault::Loaded` phase marker is crate-private and cannot be named externally:
//! ```compile_fail,E0432
//! use token_vault::Loaded;
//! ```
//!
//! 4. [`VaultAdmin`] is `!Clone` and cannot be duplicated even after borrowing via [`Guarded::access`]:
//! ```compile_fail,E0277
//! use gateway_core::Guarded;
//! use token_vault::VaultAdmin;
//!
//! struct Proof;
//! fn try_clone_admin(g: &Guarded<VaultAdmin, Proof>, proof: &Proof) -> VaultAdmin {
//!     let admin: &VaultAdmin = g.access(proof);
//!     <VaultAdmin as Clone>::clone(admin)
//! }
//! ```
//!
//! 5. [`VaultAdmin`] cannot be constructed outside `token-vault`:
//! ```compile_fail,E0451
//! use token_vault::VaultAdmin;
//!
//! fn forge_admin() -> VaultAdmin {
//!     VaultAdmin { inner: todo!() }
//! }
//! ```
//!
//! 6. [`Guarded<VaultAdmin, P>`] rejects accessing [`VaultAdmin`] with the wrong proof type:
//! ```compile_fail,E0308
//! use gateway_core::Guarded;
//! use token_vault::VaultAdmin;
//!
//! struct OperatorProof;
//! struct WrongProof;
//! fn wrong_proof(g: &Guarded<VaultAdmin, OperatorProof>, bad: &WrongProof) {
//!     let _ = g.access(bad);
//! }
//! ```
//!
//! 7. `&VaultAdmin` borrowed via [`Guarded::access`] cannot outlive the proof reference:
//! ```compile_fail,E0597
//! use gateway_core::Guarded;
//! use token_vault::VaultAdmin;
//!
//! struct Proof;
//! fn escape_ref<'a>(g: &'a Guarded<VaultAdmin, Proof>) -> &'a VaultAdmin {
//!     let short_lived = Proof;
//!     g.access(&short_lived)
//! }
//! ```

mod chain;
mod lifecycle;
mod oauth;
mod outbound;
mod pipeline;
mod refined;
mod runtime;
mod sealed;
mod secret;
mod spec;
mod time;

pub use gateway_core::{
    Guarded, Parsed, PublicBaseUrl, SecretPath, TimeoutKind, TransportError, UnixSecs, UpstreamId,
};

pub use crate::chain::EndpointsSummary;
pub use crate::lifecycle::{CredentialStateKind, PendingError};
pub use crate::oauth::RemoteRevocation;
pub use crate::pipeline::{OutboundRequest, OutboundResponse, VaultBody, empty_body, full_body};
pub use crate::refined::{
    CredentialId, CredentialIdPred, OutboundUrl, OutboundUrlPred, RefinedError,
    UpstreamCallbackUrl, UpstreamCallbackUrlPred, callback_url,
};
pub use crate::runtime::{
    AUDIT_TARGET, BeginOutcome, CredentialStatus, FlowNonce, FlowNonceError, OpenError,
    ShutdownHandle, StatusReport, VaultAdmin, VaultAdminError, VaultClient, VaultConfigSnapshot,
    VaultRuntime, open, parse_endpoints_fingerprint_hex,
};
pub use crate::spec::{
    ConfigError, CredentialSpec, DEFAULT_CONNECT_TIMEOUT_SECS, DEFAULT_MAX_CONCURRENT_RPC,
    DEFAULT_MAX_CONCURRENT_STREAMS, DEFAULT_REFRESH_MARGIN_SECS, DEFAULT_RPC_HEADER_TIMEOUT_SECS,
    DEFAULT_RPC_JSON_TOTAL_TIMEOUT_SECS, DEFAULT_STREAM_IDLE_TIMEOUT_SECS,
    DEFAULT_UPSTREAM_OAUTH_TTL_SECS, EndpointMode, InjectAs, OAuthCommon, Phase, RuntimeSpec,
    StaticCredential, StorageSpec, UpstreamSpec, UpstreamTimeouts, VaultSpec,
    is_forbidden_plaintext_header,
};
