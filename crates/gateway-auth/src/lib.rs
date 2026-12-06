#![forbid(unsafe_code)]
//! Layer 1 inbound authentication, stateless TV-Login, Token v2 (HKDF-SHA256), and
//! operator authority TCB (`gateway-auth`).
//!
//! # Architectural Boundaries
//! - Zero Layer 1 horizontal dependencies (depends only on `gateway-core` within the workspace).
//! - Zero upstream, MCP, HTTP server/client, TLS, or HTML concepts.
//! - Zero disk persistence (reads secret files on startup only; all runtime tables are RAM-only
//!   and keyed by a startup CSPRNG `boot_table_key`).
//! - Zero test-forging Cargo features.
//! - All secret-bearing modules (`crypto`, `secret`, `token`, `code`, `pkce`) and the `Loaded`
//!   phase marker are strictly `pub(crate)`.
//!
//! # Compile-Time Isolation & Capability Proofs (Theorems C1, C2, C3)
//!
//! 1. Internal secret, crypto, token, and phase modules cannot be named externally:
//! ```compile_fail,E0603
//! use gateway_auth::secret::SigningKey;
//! ```
//!
//! ```compile_fail,E0603
//! use gateway_auth::crypto::DerivedKeySet;
//! ```
//!
//! ```compile_fail,E0603
//! use gateway_auth::token::mint;
//! ```
//!
//! ```compile_fail,E0432
//! use gateway_auth::Loaded;
//! ```
//!
//! ```compile_fail,E0603
//! use gateway_auth::spec::Loaded;
//! ```
//!
//! 2. [`OperatorProof`] cannot be forged and is `!Clone`:
//! ```compile_fail,E0451
//! fn forge_operator_proof() -> gateway_auth::OperatorProof {
//!     gateway_auth::OperatorProof { _private: () }
//! }
//! ```
//!
//! ```compile_fail,E0308
//! fn clone_operator_proof(p: &gateway_auth::OperatorProof) -> gateway_auth::OperatorProof {
//!     p.clone()
//! }
//! ```
//!
//! 3. [`AuthServer::approve_code`] cannot be invoked without `&OperatorProof`:
//! ```compile_fail,E0061
//! use gateway_core::{ClientId, EndpointName, UnixSecs};
//!
//! fn unauthed_approve(
//!     srv: &gateway_auth::AuthServer,
//!     cid: &ClientId,
//!     ep: &EndpointName,
//! ) {
//!     let _ = srv.approve_code("AAAAA-BBBBB", cid, ep, UnixSecs::new(0));
//! }
//! ```
//!
//! 4. [`EndpointGrant`] cannot be forged and is `!Clone`:
//! ```compile_fail,E0451
//! use gateway_core::{ClientId, EndpointName, GrantId, UnixSecs};
//!
//! fn forge_grant() -> gateway_auth::EndpointGrant {
//!     gateway_auth::EndpointGrant {
//!         endpoint: EndpointName::parse("work").unwrap(),
//!         client_id: ClientId::parse("assistant").unwrap(),
//!         grant_id: GrantId::from_bytes([0u8; 16]),
//!         resource: gateway_auth::CanonicalResource::parse("https://mcp.example.com/work").unwrap(),
//!         expires_at: UnixSecs::new(u64::MAX),
//!     }
//! }
//! ```
//!
//! ```compile_fail,E0308
//! fn clone_grant(g: &gateway_auth::EndpointGrant) -> gateway_auth::EndpointGrant {
//!     g.clone()
//! }
//! ```
//!
//! 5. [`EndpointTable`] internal map is private and rejects unauthenticated lookups:
//! ```compile_fail,E0616
//! use gateway_core::EndpointName;
//!
//! fn bypass_table(table: &gateway_auth::EndpointTable<u32>, ep: &EndpointName) {
//!     let _ = table.entries.get(ep);
//! }
//! ```
//!
//! ```compile_fail,E0308
//! use gateway_core::EndpointName;
//!
//! fn enter_with_name(table: &gateway_auth::EndpointTable<u32>, ep: &EndpointName) {
//!     let _ = table.enter(ep);
//! }
//! ```
//!
//! 6. [`RedirectLocation`] cannot be forged outside `gateway-auth` (guarantees RFC 9207 `iss`):
//! ```compile_fail,E0423
//! fn forge_redirect() -> gateway_auth::RedirectLocation {
//!     gateway_auth::RedirectLocation("https://client.example.com/cb?code=x".to_owned())
//! }
//! ```
//!
//! 7. [`FlowNonce`] and [`SessionCookieValue`] are `!Clone`:
//! ```compile_fail,E0308
//! fn clone_nonce(n: &gateway_auth::FlowNonce) -> gateway_auth::FlowNonce {
//!     n.clone()
//! }
//! ```
//!
//! ```compile_fail,E0308
//! fn clone_cookie(c: &gateway_auth::SessionCookieValue) -> gateway_auth::SessionCookieValue {
//!     c.clone()
//! }
//! ```

mod capability;
mod code;
mod crypto;
mod flow;
mod metadata;
mod pkce;
mod secret;
mod server;
mod spec;
mod token;
mod uri;

pub use crate::capability::{
    EndpointGrant, EndpointTable, OperatorProof, RedirectLocation, SessionCookieValue,
};
pub use crate::code::{AUTH_CODE_TTL_SECS, MAX_AUTH_CODES};
pub use crate::flow::{
    APPROVAL_GRACE_TTL_SECS, ApprovalError, ApprovalReceipt, BegunFlow, CancelledFlow, FlowError,
    FlowId, FlowNonce, FlowStatus, MAX_APPROVED_CODES, PollOutcome, normalize_confirmation_code,
};
pub use crate::metadata::{
    AuthorizationServerMetadata, ProtectedResourceMetadata, format_www_authenticate,
};
pub use crate::server::{
    AuthConfigSnapshot, AuthRuntimeState, AuthServer, AuthorizeError, AuthorizeParams, BearerError,
    MAX_OP_AUTH_FAILURES, OAuthErrorBody, OP_AUTH_COOLDOWN_SECS, OP_AUTH_FAILURE_WINDOW_SECS,
    OperatorAuthError, TokenError, TokenRequest, TokenResponse, parse_bearer_header,
    session_cookie_name,
};
pub use crate::spec::{
    AuthSpec, ClientSpec, ConfigError, DEFAULT_ACCESS_TOKEN_TTL_SECS,
    DEFAULT_MAX_GRANT_LIFETIME_SECS, DEFAULT_REFRESH_TOKEN_TTL_SECS, DEFAULT_TV_LOGIN_TTL_SECS,
    EndpointSpec, OpenError, Phase,
};
pub use crate::token::SESSION_TTL_SECS;
pub use crate::uri::{
    AuthUriError, CanonicalResource, EndpointPath, EndpointPathPred, InboundRedirectUri,
    ValidatedRedirectUri, full_endpoint_path, well_known_authorization_server_path,
    well_known_protected_resource_path, well_known_protected_resource_url,
};
