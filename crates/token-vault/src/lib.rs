#![forbid(unsafe_code)]

//! `token-vault` — Upstream OAuth 2.1 & Static Credential Trusted Computing Base.
//!
//! Isolates upstream API credentials inside an AEAD-encrypted `OBV1` vault (`state.sealed`,
//! `VAULT_VERSION = 2`, 100% binary-compatible with `oauth-broker`), handles automatic
//! singleflight token refresh, bounded 1× reactive `401` replay, and streaming HTTP/SSE
//! forwarding with direct sensitive-header injection. Knows ZERO about downstream clients,
//! MCP, HTTP servers, or HTML.
//!
//! # Lean 4-Style Theorem Ledger (`T1`–`T23`)
//!
//! Every safety, isolation, concurrency, and protocol invariant is tracked explicitly with
//! its mechanical witness:
//!
//! - **T1 (`NoUnsafe`)**: `∀ item ∈ token_vault, ¬uses_unsafe(item)`
//!   — *witness*: `#![forbid(unsafe_code)]` at crate root.
//! - **T2 (`VaultIsolation`)**: All internal modules (`secret`, `sealed`, `chain`, `lifecycle`,
//!   `pipeline`, `oauth`, `outbound`, `runtime`) and the `Loaded` phase marker are crate-private;
//!   per-role `Phase` associated types (`VaultKey`, `OperatorToken`, `StaticToken`,
//!   `OAuthClientSecret`) bind `Loaded` specs to concrete secret types at compile time with zero
//!   runtime variant checks and zero externally nameable secret types
//!   — *witness*: `rustc` visibility + `Phase` associated types + `compile_fail` doctests #1–#3 below.
//! - **T3 (`OperatorCapability`)**: Every state-inspecting or state-mutating [`Operator`] method
//!   (`status`, `begin`, `complete`, `complete_from_url`, `revoke`, `logout`) requires an
//!   unforgeable, `!Clone` `&SessionProof` minted exclusively by `Operator` auth methods
//!   — *witness*: private `SessionProof(())` constructor + `compile_fail` doctest #4 below.
//! - **T4 (`LinearSecretsAndRedaction`)**: `Secret<K>` and `VaultKey` are `!Clone`, zeroized on
//!   drop, redact `Debug` (`[redacted]`), and gate every plaintext read behind `ExposeWitness`;
//!   `Secret<Refresh>` moves by value into `RefreshJob`
//!   — *witness*: `rustc` affine ownership + `secret::tests::secret_redacts_debug_and_parses_all_vault_key_formats`.
//! - **T5 (`DependentChainTelescope`)**: `Grant` cannot exist outside its minting `Issuer`
//!   (`Chain::Unpinned | Pinned | Registered | Granted`); `install_initial_stage12` refuses
//!   `Registered | Granted`; every displaced grant is returned in `#[must_use] Displaced`
//!   — *witness*: ADT + `#[must_use]` + `chain::tests::telescope_laws_*` + BFS + integration test `h3_*`.
//! - **T6 (`RevocationObservationHonesty`)**: `Operator::revoke` returns `#[must_use]`
//!   [`RemoteRevocation`] (`NothingToRevoke < Confirmed < NoEndpoint < Unconfirmed`, folded by `max`;
//!   an in-flight refresh forces `≥ Unconfirmed`)
//!   — *witness*: `#[must_use]` + `Ord` + `oauth::tests` + integration tests `m2_*`, `revoke_reports_*`.
//! - **T7 (`NoHorizontalDeps`)**: Zero workspace crate dependencies, zero HTTP server/HTML/
//!   `reqwest` normal dependencies (outbound transport uses client-only `hyper` + `hyper-util` +
//!   `hyper-rustls` with explicit `ring` provider and `webpki-roots`, HTTP/1.1 + HTTP/2), and
//!   zero downstream-client symbols anywhere in the crate
//!   — *witness*: `crates/token-vault/Cargo.toml` + `cargo tree -p token-vault -e normal --depth 1`.
//! - **T8 (`LeaseTableSoundness`, 16 cells)**: `∀ (f, r) ∈ Freshness × Repair`:
//!   `f ∈ {Missing, Expired} ⇒ lease(f, r) ∉ {Serve, ServeAndSpawn}` and
//!   `r ∈ {Join, Cooling, Impossible} ⇒ lease(f, r) ∉ {ServeAndSpawn, SpawnAndWait}`
//!   — *witness*: `const _: ()` exhaustive proof in `src/lifecycle.rs`.
//! - **T9 (`Replay401TableSoundness`, 32 cells)**: `∀ (f, r, held_cur)`:
//!   `¬held_cur ∧ f ∈ {Fresh, Stale} ⇒ on_401 = RetryNow`;
//!   `on_401 = Then(ld) ⇒ ld ∉ {Serve, ServeAndSpawn} ∧ (r ≠ Spawn ⇒ ld ≠ SpawnAndWait)`
//!   — *witness*: `const _: ()` exhaustive proof in `src/lifecycle.rs`.
//! - **T10 (`ViewLeaseCoherence`, 16 cells)**: `∀ (f, r)`:
//!   `(view_state = NeedsLogin ⇔ lease = NeedsLogin) ∧ (view_state = Backoff ⇔ lease = Backoff)`
//!   — *witness*: `const _: ()` exhaustive proof in `src/lifecycle.rs`.
//! - **T11 (`VaultClientNeverEmits401`, 10 error variants + runtime mapping)**:
//!   `∀ e ∈ Pre(3) ∪ Post(7), e.status() ≠ 401`; upstream `401` and redirects `301|302|303|307|308`
//!   map to `502` (no-redirect, no-proxy `hyper-util` client by construction); `304 Not Modified`
//!   passes through verbatim
//!   — *witness*: `const _: ()` exhaustive proof in `src/pipeline.rs` + unit & integration tests.
//! - **T12 (`SingleflightRefresh`)**: `|active_flights| + |pending_refresh_commits| ≤ 1` and
//!   no two concurrent flights share an epoch or refresh token
//!   — *witness*: 9,937-state / 129,378-transition BFS + 10-seed × 1,000-step fuzzer in `src/lifecycle.rs`.
//! - **T13 (`PersistBeforePublish`)**: Every `Access` token emitted by `Serve` or `RetryNow`
//!   has been durably persisted; failed refresh persist marks the new access token expired
//!   immediately while preserving the surviving refresh token for backoff retry
//!   — *witness*: BFS + fuzzer in `src/lifecycle.rs`.
//! - **T14 (`TokenConservationAndLinearity`)**: Exact disjoint partition of every minted token
//!   across live owners (`Grant ⊔ http_flights ⊔ pending_commits`) vs `{Revoked, Invalidated, SupersededSameIssuer}`
//!   — *witness*: BFS (129,378 conservation checks) + fuzzer in `src/lifecycle.rs`.
//! - **T15 (`EpochFencedMonotonicDisk`)**: `(epoch, txn) ≤ last_written` rejected; I/O failure
//!   rolls back `snap`, `last_written`, and `session_epoch`; disk epoch never regresses
//!   — *witness*: BFS (8,205 fenced, 16,397 failures) + fuzzer + `chain::tests::vault_epoch_fences_*`.
//! - **T16 (`Rfc7009SameGrantScopeFilter`)**: Unified `Slot::step` exit filter drops
//!   `RevokeRemote` items sharing `same_grant_scope` with a live `Granted` chain while preserving
//!   cross-issuer and post-`Revoke`/`InvalidGrant` revocations
//!   — *witness*: BFS (13,682 silent drops, 37,052 revokes) + `lifecycle::tests::unified_exit_filter_*` + integration tests.
//! - **T17 (`WatchdogLivenessAndLateRecovery`)**: Pre-spawn `InFlightGuard` + panic-safe
//!   `RefreshGuard`, 45s watchdog, post-watchdog same-epoch recovery without double backoff,
//!   and `ShutdownHandle::drain` waiting for all detached refresh/operator tasks
//!   — *witness*: BFS (7,033 watchdog, 3,168 late recoveries) + unit & integration tests `m1_*`, `n_m2_*`.
//! - **T18 (`TypestatePipelineAndHeaderIsolation`)**: `Armed` is constructible only via
//!   `Req<Raw> → sanitize() → Req<Sanitized> → route() → Req<Routed> → arm() → Armed`;
//!   `TRACE`/`CONNECT` rejected `405`; inbound auth/host/hop-by-hop/forwarded/`inject_header`
//!   and response `WWW-Authenticate`/`Set-Cookie`/hop-by-hop stripped unconditionally
//!   — *witness*: private typestate constructors + `pipeline::tests` + integration tests.
//! - **T19 (`CleanPathMonoidAndNoTraversal`)**: `CleanPath` rejects traversal, `..;`, `//`,
//!   `%2f`, `%5c`, `\`, `%00`, NUL, control chars, query/fragment, invalid UTF-8; canonicalizes
//!   RFC 3986 unreserved escapes; preserves trailing slashes and monoid/prefix laws
//!   — *witness*: `refined::tests::clean_path_*` + integration test `h1_*`.
//! - **T20 (`BoundedReplayAndPermitBodyLiveness`)**: Reactive `401` buffers only bodies with
//!   `size_hint().exact() ≤ 64 KiB` and replays at most once; `PermitBody` holds its
//!   `OwnedSemaphorePermit` until streaming EOF, error, or drop
//!   — *witness*: `pipeline::tests::permit_body_*` + integration tests `m5_*`, `dcr_persistence_*`.
//! - **T21 (`AeadVaultIntegrityAndCompat`)**: `OBV1 || nonce24 || XChaCha20-Poly1305(json, AAD="oauth-broker/vault/v2")`,
//!   `VAULT_VERSION = 2` fail-closed, `0700` dir, `O_NOFOLLOW` + `fstat` `0600` regular files,
//!   exclusive `try_lock`, atomic `tmp → fsync → rename → dir fsync`, unknown-record preservation,
//!   and byte-identical `binding_hash` (`b"oauth-broker/binding/v2"`)
//!   — *witness*: `sealed::tests` + `chain::tests` + golden `oauth-broker` `OBV1` integration test.
//! - **T22 (`OperatorAuthAndSessionBounds`)**: Zero-lockout boot-salted constant-time
//!   `OperatorVerifier`, `SESSION_TTL_SECS` (12h) enforced on mint & verify, canonical integer
//!   parsing, `operator_token` rotation auto-revocation, and persist-before-publish `logout`
//!   — *witness*: `secret::tests` + integration tests `m3_*`, `fresh_m3_l8_*`.
//! - **T23 (`OAuth21ProtocolAndOverflowSafety`)**: Interactive-only RFC 9728/8414/OIDC
//!   discovery with strict anchor equality & SHA-256 confirmation, mandatory PKCE `S256`,
//!   non-destructive flow-bound `PendingTable` (8/cred, 128 global), strict RFC 9207 `iss`,
//!   transient `invalid_client`, and overflow-safe expiry clamping (`clamp_*` + `safe_mono_add`)
//!   — *witness*: `oauth::tests` + `refined::tests` + `lifecycle::tests` + integration tests `h2_*`, `dcr_persistence_*`.
//!
//! # Compile-Time Isolation & Capability Proofs (T2, T3)
//!
//! 1. `token_vault::secret` is crate-private and cannot be imported outside `token-vault`:
//! ```compile_fail
//! use token_vault::secret::Secret;
//! ```
//!
//! 2. `token_vault::sealed` is crate-private and cannot be imported outside `token-vault`:
//! ```compile_fail
//! use token_vault::sealed::SealedFile;
//! ```
//!
//! 3. `token_vault::Loaded` phase marker is crate-private and cannot be named externally:
//! ```compile_fail
//! use token_vault::Loaded;
//! ```
//!
//! 4. `Operator::revoke` cannot be called without a minted `&SessionProof`:
//! ```compile_fail
//! async fn unauthenticated_revoke(op: &token_vault::Operator, id: &token_vault::CredentialId) {
//!     let _ = op.revoke(id).await;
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

pub use crate::chain::EndpointsSummary;
pub use crate::lifecycle::{CredentialStateKind, PendingError};
pub use crate::oauth::RemoteRevocation;
pub use crate::pipeline::{VaultBody, empty_body, full_body};
pub use crate::refined::{
    CleanPath, CredentialId, IdentPred, MAX_EXPIRY_SECS, OutboundUrl, OutboundUrlPred, PathError,
    Predicate, PublicBaseUrl, PublicBaseUrlPred, RedirectUrl, RedirectUrlPred, Refined,
    RefinedError, RoutePrefix, RoutePrefixPred,
};
pub use crate::runtime::{
    AUDIT_TARGET, BeginOutcome, CredentialStatus, FlowBinding, LoginError, OpenError, Operator,
    OperatorError, SessionProof, ShutdownHandle, StatusReport, UiPublicInfo, VaultClient, open,
    parse_endpoints_fingerprint_hex,
};
pub use crate::secret::SESSION_TTL_SECS;
pub use crate::spec::{
    ConfigError, CredentialSpec, DEFAULT_CONNECT_TIMEOUT_SECS, DEFAULT_MAX_CONCURRENT_REQUESTS,
    DEFAULT_PENDING_AUTH_TTL_SECS, DEFAULT_REFRESH_MARGIN_SECS, EndpointMode, InjectAs,
    OAuthCommon, Parsed, Phase, RouteSpec, RuntimeSpec, SecretPath, Spec, StaticCredential,
    StorageSpec, UiSpec,
};
pub use crate::time::format_unix_rfc3339;
