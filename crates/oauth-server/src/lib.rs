#![forbid(unsafe_code)]

//! `oauth-server` — Zero-DB OAuth 2.1 Authorization Server, Bearer Verifier, and Static Bearer
//! Gate (TCB) for `mcp-gateway`.
//!
//! All secret-bearing modules (`secret`, `token`, `code`, `pkce`) and the `Loaded` phase marker
//! (whose per-role [`Phase`] associated types bind `SigningKey`, `Secret<Approve>`,
//! `Secret<OAuthClient>`, and `Secret<StaticBearer>` statically at compile time) are strictly
//! `pub(crate)`. `oauth-server` has zero workspace dependencies, zero disk persistence, and zero
//! knowledge of MCP, upstream HTTP, Axum/hyper, or HTML.
//!
//! # Theorem Ledger (`O1..O13`)
//!
//! Every security and protocol invariant below is stated mathematically and backed by a
//! mechanical witness (`rustc`, `compile_fail` doctests, `const _: ()` assertions, state-machine
//! / adversarial tests, or `Cargo.toml`):
//!
//! - **O1 (`MemorySafety`)**: Zero `unsafe` blocks or unsafe trait implementations anywhere in
//!   `oauth-server`.
//!   *Witness*: `#![forbid(unsafe_code)]` at crate root.
//!
//! - **O2 (`SecretOpacity`)**: `signing_key`, `approve_token`, `client_secret`, and static
//!   client tokens are `pub(crate)`, `!Clone`, zeroize-on-drop, and redact `Debug`; `secret`,
//!   `token`, `code`, `pkce`, and `Loaded` cannot be named externally. [`Phase`] carries per-role
//!   associated types (`SigningKey`, `ApproveToken`, `ClientSecret`, `StaticToken`) — all
//!   `SecretPath` for [`Parsed`] and distinct concrete `pub(crate)` secret types for `Loaded` —
//!   proving at compile time that secret roles cannot be mixed without runtime enum matching or
//!   `unreachable!()` branches.
//!   *Witness*: `Phase` associated-type definitions + `compile_fail` doctests below + `Debug`
//!   redaction unit tests.
//!
//! - **O3 (`ApproveCapability`)**: Authorization code issuance ([`AuthServer::approve`]) is
//!   uncallable without BOTH a validated `&PendingAuthorize` (mintable only via
//!   [`AuthServer::parse_authorize`]) AND an unforgeable `!Clone`, `!Copy` `&ApproveProof`
//!   (private constructor reachable exclusively from constant-time [`AuthServer::verify_approver`]).
//!   *Witness*: `compile_fail` doctests below + unit tests.
//!
//! - **O4 (`TokenDomainSeparation`)**: Stateless HMAC-SHA256 tokens
//!   `<tag>.<b64url(json)>.<b64url(hmac)>` bind `<tag>` (`mg_at_v1` vs `mg_rt_v1`) inside the
//!   HMAC input and decode into distinct phantom-indexed types (`VerifiedToken<AccessTokenKind>`
//!   vs `VerifiedToken<RefreshTokenKind>`). MAC is verified in constant time before JSON parsing;
//!   presenting RT as AT or AT as RT (including tag-swap attacks) is impossible.
//!   *Witness*: distinct types + `const _: ()` tag-inequality proof + `token::tests` & integration
//!   tests.
//!
//! - **O5 (`AudienceBindingAndCanonicalResource`)**: [`CanonicalResource`] enforces RFC 8707
//!   canonical URIs (lowercase scheme+host, default port stripped, no fragment/query/userinfo/
//!   traversal/`\\`/`//`, prefer no trailing slash; accepts uppercase scheme+host input;
//!   idempotent `parse(r.as_str()) == Ok(r)`). Every AT/RT binds `aud` strictly to the endpoint's
//!   canonical URI; cross-endpoint Bearer replay and cross-endpoint refresh escalation are rejected.
//!   [`ClientName`] (`Refined<String, ClientNamePred>`) and [`EndpointName`]
//!   (`Refined<String, EndpointNamePred>`) are distinct nominal types so client names and endpoint
//!   names cannot be swapped at compile time.
//!   *Witness*: [`CanonicalResource`] refined type + nominal [`ClientName`]/[`EndpointName`]
//!   `compile_fail` doctest below + `refined::tests`, `server::tests`, and integration tests.
//!
//! - **O6 (`PkceS256Mandatory`)**: `/authorize` rejects missing or non-`S256`
//!   `code_challenge_method` (including `plain`) and validates 43-char canonical base64url
//!   32-byte `code_challenge`; `/token` validates RFC 7636 §4.1 `code_verifier` syntax and checks
//!   `SHA256(verifier) == decode(challenge)` via `subtle::ConstantTimeEq`.
//!   *Witness*: `const _: ()` metadata proof + RFC 7636 Appendix B & adversarial unit tests.
//!
//! - **O7 (`SingleUseBoundedAuthCode`)**: `CodeTable` maintains `0 <= len <= 32`
//!   ([`MAX_AUTH_CODES`]) and `60s` TTL ([`AUTH_CODE_TTL_SECS`]), stores only boot-salted HMAC
//!   digests, scans in constant time, and unconditionally removes any presented code on EVERY
//!   `/token` `authorization_code` attempt (success OR failure: wrong secret, wrong client, wrong
//!   redirect URI, wrong resource, wrong PKCE, or expired).
//!   *Witness*: `const _: ()` bounds proof + 1,000-step deterministic state-machine model check
//!   in `code::tests` + failure-burn tests in `server::tests`.
//!
//! - **O8 (`StrictRedirectUriValidation`)**: `redirect_uri` is pre-checked BEFORE `Url::parse`
//!   normalization to reject `..`, `.`, `%2e`, `..;`, `%2f`, `%5c`, `\\`, `//`, `%00`, `#`, `@`,
//!   and control/whitespace characters; matched on exact scheme, host, effective port, and
//!   segment-wise [`CleanPath::strip_prefix`] against `redirect_uri_prefixes`; rejects reserved
//!   OAuth callback query parameter collisions. Invalid `client_id`/`redirect_uri` returns
//!   [`AuthorizeError::Direct`] (no redirect URL emitted).
//!   *Witness*: [`RedirectUriPrefix`] / [`ValidatedRedirectUri`] + adversarial open-redirect
//!   unit & deterministic fuzz tests.
//!
//! - **O9 (`Rfc9207IssAlwaysPresent`)**: Every authorization redirect URL — success (`code`),
//!   parse-time protocol error (`error`), and operator denial (`access_denied`) — is minted by a
//!   single private builder constructing [`RedirectLocation`] and unconditionally appending exact
//!   `iss = public_base_url`. RFC 8414 metadata sets
//!   `authorization_response_iss_parameter_supported: true` and
//!   `code_challenge_methods_supported: ["S256"]`.
//!   *Witness*: private [`RedirectLocation`] constructor + `const _: ()` metadata proof + unit &
//!   integration tests.
//!
//! - **O10 (`Rfc9728MetadataAndWwwAuthenticate`)**: Serves path-inserted
//!   `/.well-known/oauth-protected-resource<endpoint_path>` metadata (plus unambiguous root
//!   fallback) with exact canonical `resource` and non-empty `authorization_servers`, formats
//!   `401` and `403 insufficient_scope` `WWW-Authenticate` headers, and NEVER emits
//!   `offline_access`.
//!   *Witness*: `metadata` module + unit & integration tests.
//!
//! - **O11 (`ClientAuthDualSupport`)**: `/token` supports both `client_secret_basic` (RFC 6749
//!   §2.3.1 form-decoded + raw fallback, decoded in-place into pre-sized `Zeroizing` buffers so
//!   plaintext secrets are zeroized even on decode/UTF-8 errors) and `client_secret_post` with
//!   constant-time boot-salted HMAC verification (including dummy check on unknown `client_id`),
//!   rejects dual-method requests, and emits `401` + `WWW-Authenticate: Basic` on Basic auth
//!   failure.
//!   *Witness*: `const _: ()` metadata proof + `server::tests` & integration tests.
//!
//! - **O12 (`StaticBearerGateSoundness`)**: [`StaticBearerGate`] verifies static bearer tokens
//!   via constant-time boot-salted `KeyedVerifier` (rejecting duplicate and `< 32`-byte tokens),
//!   supports pre-routing authentication via [`StaticBearerGate::authenticate`] /
//!   [`StaticBearerGate::authenticate_authorization_header`], enforces [`ClientRoutes`] ACLs, and
//!   runs [`reject_unenforceable_carve_outs`] so any withheld route reachable through an allowed
//!   route (same credential, origin, ancestor path, no distinguishing pinned header) is rejected at
//!   offline validation and startup.
//!   *Witness*: `static_gate::tests` & integration tests.
//!
//! - **O13 (`ZeroHorizontalDeps`)**: Zero workspace dependencies and zero HTTP server/client/HTML
//!   normal dependencies.
//!   *Witness*: `crates/oauth-server/Cargo.toml` (`cargo tree -p oauth-server`).
//!
//! # Compile-Time Isolation & Capability Proofs (Theorems O2 & O3)
//!
//! 1. `oauth_server::secret` is crate-private and cannot be imported externally:
//! ```compile_fail
//! use oauth_server::secret::SigningKey;
//! ```
//!
//! 2. `oauth_server::Loaded` phase marker is crate-private and cannot be named externally:
//! ```compile_fail
//! use oauth_server::Loaded;
//! ```
//!
//! 3. `oauth_server::token` is crate-private and cannot be imported externally:
//! ```compile_fail
//! use oauth_server::token::mint;
//! ```
//!
//! 4. [`AuthServer::approve`] cannot be called without a minted `&ApproveProof`:
//! ```compile_fail
//! fn unapproved(srv: &oauth_server::AuthServer, req: &oauth_server::PendingAuthorize) {
//!     let _ = srv.approve(req);
//! }
//! ```
//!
//! 5. [`ApproveProof`] cannot be forged by external callers:
//! ```compile_fail
//! fn forge_proof() -> oauth_server::ApproveProof {
//!     oauth_server::ApproveProof { _private: () }
//! }
//! ```
//!
//! 6. [`ApproveProof`] is `!Clone`:
//! ```compile_fail
//! fn clone_proof(p: &oauth_server::ApproveProof) -> oauth_server::ApproveProof {
//!     p.clone()
//! }
//! ```
//!
//! 7. [`RedirectLocation`] cannot be forged outside `oauth-server` (Theorem O9):
//! ```compile_fail
//! fn forge_redirect() -> oauth_server::RedirectLocation {
//!     oauth_server::RedirectLocation("https://client.example.com/cb?code=x".to_owned())
//! }
//! ```
//!
//! 8. [`AuthorizedClient`] cannot be forged outside [`AuthServer::verify_bearer`]:
//! ```compile_fail
//! use std::str::FromStr;
//! fn forge_caller() -> oauth_server::AuthorizedClient {
//!     oauth_server::AuthorizedClient {
//!         client_name: oauth_server::ClientName::from_str("a").unwrap(),
//!         client_id: oauth_server::ClientId::from_str("a").unwrap(),
//!         endpoint: oauth_server::EndpointName::from_str("a").unwrap(),
//!         resource: oauth_server::CanonicalResource::parse("https://mcp.example.com/mcp").unwrap(),
//!         expires_at: u64::MAX,
//!     }
//! }
//! ```
//!
//! 9. [`ClientName`] and [`EndpointName`] are distinct nominal types and cannot be swapped
//!    (Theorem O5):
//! ```compile_fail,E0308
//! fn swap_client_and_endpoint(
//!     srv: &oauth_server::AuthServer,
//!     client: &oauth_server::ClientName,
//!     token: &str,
//! ) {
//!     let _ = srv.verify_bearer(client, token);
//! }
//! ```

mod code;
mod metadata;
mod pkce;
mod refined;
mod secret;
mod server;
mod spec;
mod static_gate;
mod time;
mod token;

pub(crate) const fn const_str_eq(a: &str, b: &str) -> bool {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    if ab.len() != bb.len() {
        return false;
    }
    let mut i = 0;
    while i < ab.len() {
        if ab[i] != bb[i] {
            return false;
        }
        i += 1;
    }
    true
}

pub use crate::code::{AUTH_CODE_TTL_SECS, MAX_AUTH_CODES};
pub use crate::metadata::{
    AuthorizationServerMetadata, ProtectedResourceMetadata, format_www_authenticate,
};
pub use crate::refined::{
    CanonicalResource, CleanPath, ClientId, ClientIdPred, ClientName, ClientNamePred, EndpointName,
    EndpointNamePred, EndpointPath, EndpointPathPred, MAX_EXPIRY_SECS, PathError, Predicate,
    PublicBaseUrl, PublicBaseUrlPred, RedirectUriPrefix, Refined, RefinedError, RoutePrefix,
    RoutePrefixPred, ValidatedRedirectUri,
};
pub use crate::server::{
    ApproveError, ApproveProof, AuthServer, AuthorizeError, AuthorizeParams, AuthorizedClient,
    BearerError, OAuthErrorBody, PendingAuthorize, RedirectLocation, TokenError, TokenRequest,
    TokenResponse,
};
pub use crate::spec::{
    ConfigError, DEFAULT_ACCESS_TOKEN_TTL_SECS, DEFAULT_REFRESH_TOKEN_TTL_SECS, EndpointSpec,
    OAuthClientSpec, OpenError, Parsed, Phase, SecretPath, Spec,
};
pub use crate::static_gate::{
    ClientRoutes, RouteAuthority, StaticAuthError, StaticBearerGate, StaticClientSpec,
    StaticGateSpec, reject_unenforceable_carve_outs,
};
