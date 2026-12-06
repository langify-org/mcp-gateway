#![forbid(unsafe_code)]

//! `mcp-mux` — Pure-protocol 1:N Streamable HTTP MCP multiplexer (`2026-07-28` + `2025-xx`).
//!
//! Zero secrets, zero cryptographic crates, zero outbound TLS/HTTP client crates
//! (`hyper-rustls`/`rustls`/`reqwest`), zero workspace dependencies, and zero disk
//! persistence. Authentication and secret injection live outside this crate
//! (`oauth-server` + `token-vault`, wired together by `mcp-gateway`).
//!
//! # Theorem Ledger (`M1`–`M12`)
//!
//! Every algebraic and protocol invariant of `mcp-mux` is stated explicitly below together
//! with its mechanical witness:
//!
//! - **`M1 (MemorySafetyAndZeroSecrets)`**: `#![forbid(unsafe_code)]`; zero cryptographic
//!   crates, zero outbound TLS/HTTP client crates (`hyper-rustls`/`rustls`/`reqwest`),
//!   zero `axum`/`hyper`/`maud` normal dependencies, zero workspace dependencies, and zero
//!   secret handling.
//!   *Witness*: crate root `#![forbid(unsafe_code)]`, `crates/mcp-mux/Cargo.toml`, and
//!   `cargo tree -p mcp-mux`.
//!
//! - **`M2 (UpstreamIdRefinement)`**: Every [`UpstreamId`] satisfies
//!   `1 <= len <= 32`, bytes in `[a-z0-9-]`, and first/last bytes in `[a-z0-9]`, hence
//!   forbids `_`, `/`, and `.` — simultaneously a valid RFC 3986 host label and disjoint
//!   from the `"__"` delimiter.
//!   *Witness*: private inner field in [`codec::UpstreamId`] (enforced by `compile_fail`
//!   doctest below) and exhaustive boundary tests (`codec::tests::m2_upstream_id_exhaustive_boundaries`).
//!
//! - **`M3 (QualifiedNameBijection)`**:
//!   `∀ u: UpstreamId, id: &str (non-empty), decode_name(&encode_name(&u, id)) == Some((u, id))`,
//!   and `decode_name` rejects missing `"__"`, empty `id`, or invalid `UpstreamId`.
//!   *Witness*: `codec::tests::m3_qualified_name_bijection_and_rejections`.
//!
//! - **`M4 (QualifiedUriBijectionAndTemplatePreservation)`**:
//!   `∀ u: UpstreamId, uri: &str (non-empty), decode_uri(&encode_uri(&u, uri)) == Some((u, uri))`;
//!   preserves RFC 3986 URI structure (`mcp://{u}/{uri}`) and commutes with RFC 6570 URI
//!   template expansion: `expand(encode_uri(u, tmpl), vars) == encode_uri(u, expand(tmpl, vars))`.
//!   *Witness*: `codec::tests::m4_qualified_uri_bijection_rfc3986_and_rfc6570_commutativity`.
//!
//! - **`M5 (EmbeddedUriAndTaskIdCommutativity)`**: The recursive response rewriter rewrites
//!   `content[].resource.uri`, `content[].uri` (`resource_link`), `messages[].content`
//!   embedded resource URIs, `contents[].uri`, and `GetTaskResult.result` embedded URIs via
//!   [`codec::encode_uri`], and rewrites both `ext-tasks` v2 flat `result.taskId`
//!   (`resultType: "task"`) and v1 nested `result.task.taskId` (plus `tasks[].taskId`) via
//!   [`codec::encode_name`], so every returned URI or `taskId` commutes directly into
//!   follow-up `resources/read` and `tasks/get|update|cancel|result` requests.
//!   *Witness*: `rewrite::tests::m5_rewrite_embedded_uris_and_task_ids_commute` and
//!   E2E round-trip tests in `tests/e2e_mux.rs`.
//!
//! - **`M6 (McpNameHeaderBase64AndCorrectCodec)`**: The `=?base64?...?=` sentinel codec is
//!   a round-trip bijection for all UTF-8 strings (lowercase, case-sensitive markers);
//!   `Mcp-Name` uses [`codec::QualifiedName`] on `tools/call` & `prompts/get` and
//!   **[`codec::QualifiedUri`]** on `resources/read`; `Mcp-Method`, `Mcp-Name`, and
//!   `MCP-Protocol-Version` are validated against the JSON-RPC body (`-32020 HeaderMismatch`,
//!   HTTP `400` on mismatch); unrecognized `Mcp-Param-*` headers are forwarded unchanged.
//!   *Witness*: `headers::tests::m6_*` and E2E header tests in `tests/e2e_mux.rs`.
//!
//! - **`M7 (CacheHintSemilatticeAndMrtrNonCacheability)`**: [`CacheHint::merge`] forms a
//!   bounded meet-semilattice (`ttlMs = min(upstreams)`, `cacheScope = Private` absorbing,
//!   commutative, associative, idempotent); MRTR interim responses (`resultType: "input_required"`)
//!   and retried MRTR requests (`params.inputResponses`) strip `ttlMs`/`cacheScope`, carry
//!   `Cache-Control: no-store`, and bypass caching.
//!   *Witness*: `cache::tests::m7_*` and MRTR E2E tests in `tests/e2e_mux.rs`.
//!
//! - **`M8 (PartialFailureIsolationAndBoundedPagination)`**: `fan_out` follows `nextCursor`
//!   up to bounded [`MAX_PAGINATION_PAGES`] (`16`) pages per upstream with cursor-cycle
//!   detection, deterministically sorts merged lists, and isolates failing/`503` upstreams
//!   so healthy upstreams still succeed.
//!   *Witness*: pagination, deterministic-order, and partial-failure tests in `tests/e2e_mux.rs`.
//!
//! - **`M9 (SubscriptionsListenProtocolAndCleanup)`**: `subscriptions/listen` accepts
//!   `params.notifications` (`toolsListChanged`, `promptsListChanged`, `resourcesListChanged`,
//!   `resourceSubscriptions`, `taskIds`), emits `notifications/subscriptions/acknowledged`
//!   first with `_meta["io.modelcontextprotocol/subscriptionId"] = req.id` and the honored
//!   subset, rewrites `notifications/resources/updated` URIs & `notifications/tasks` `taskId`,
//!   sends `: keepalive\n\n` every 30s (`X-Accel-Buffering: no`), emits a graceful completion
//!   response on clean stream end, and aborts all upstream tasks immediately on client drop.
//!   *Witness*: paused-clock async integration tests in `tests/e2e_mux.rs`.
//!
//! - **`M10 (CallerScopedCancellationIsolation)`**: Dropping an inbound HTTP future or SSE
//!   body cancels the upstream request immediately; `notifications/cancelled` (`2025-xx`
//!   compat) indexes in-flight requests by `(CallerId, JsonRpcIdKey)` so Caller A can NEVER
//!   cancel Caller B's request.
//!   *Witness*: `cancel::tests::m10_*` and concurrency E2E tests in `tests/e2e_mux.rs`.
//!
//! - **`M11 (ProtocolGenerationBridging)`**: Per-upstream auto-detection of `2026-07-28`
//!   vs `2025-xx` (fallback on `-32601`/HTTP `400`/`404` to `initialize` +
//!   `notifications/initialized` + in-memory `Mcp-Session-Id`, bounded 1x auto re-`initialize`
//!   on HTTP `404`, decoding both JSON & SSE upstream responses, injecting
//!   `"resultType": "complete"` when bridging `2025-xx` upstream -> `2026-07-28` client);
//!   downstream `2025-xx` stateless adapter (`initialize` without `Mcp-Session-Id`,
//!   `subscribe: false`, `listChanged: false`, `notifications/initialized` -> `202`,
//!   `ping` -> `{}`, `GET` -> `405`).
//!   *Witness*: mixed `2026-07-28` + `2025-xx` E2E tests in `tests/e2e_mux.rs`.
//!
//! - **`M12 (Exact2026ErrorCodes)`**: Emits exact MCP `2026-07-28` error codes and HTTP
//!   statuses: `-32020` (`HeaderMismatch`, `400`), `-32021`
//!   (`MissingRequiredClientCapability`, `400` with `{ requiredCapabilities }`), `-32022`
//!   (`UnsupportedProtocolVersion`, `400` with `{ supported, requested }`), `-32601` (`404`),
//!   `-32602` (`400` for missing required `_meta`).
//!   *Witness*: error-code matrix tests in `tests/e2e_mux.rs`.
//!
//! # Compile-Time Refinement Proof (`M2`)
//!
//! [`UpstreamId`]'s inner string is private and cannot be constructed without validation:
//! ```compile_fail
//! use mcp_mux::UpstreamId;
//! let _bad = UpstreamId("not_valid_id".to_owned());
//! ```

pub mod cache;
pub mod cancel;
pub mod codec;
pub mod headers;
pub mod protocol;
pub mod rewrite;
pub mod sse;
pub mod transport;

mod mux;
mod subscriptions;
mod upstream;

pub use crate::cache::{CacheHint, CacheScope};
pub use crate::cancel::CallerId;
pub use crate::codec::{
    CodecError, QualifiedName, QualifiedUri, UpstreamId, decode_name, decode_uri, encode_name,
    encode_uri,
};
pub use crate::headers::{
    HeaderCodecError, MCP_METHOD, MCP_NAME, MCP_PARAM_PREFIX, MCP_PROTOCOL_VERSION, MCP_SESSION_ID,
    X_ACCEL_BUFFERING, decode_header_value, decode_http_header_value, encode_header_value,
    encode_http_header_value,
};
pub use crate::mux::{
    DEFAULT_KEEPALIVE_INTERVAL, DEFAULT_MAX_REQUEST_BODY_BYTES,
    DEFAULT_MAX_UPSTREAM_RESPONSE_BYTES, DEFAULT_SUBSCRIPTION_ACK_TIMEOUT, MAX_PAGINATION_PAGES,
    McpMux, McpMuxConfig, ServerInfo,
};
pub use crate::protocol::{
    ClientProtocol, ERR_HEADER_MISMATCH, ERR_INTERNAL_ERROR, ERR_INVALID_PARAMS,
    ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND, ERR_MISSING_REQUIRED_CLIENT_CAPABILITY,
    ERR_PARSE_ERROR, ERR_REQUEST_CANCELLED, ERR_UNSUPPORTED_PROTOCOL_VERSION, EXT_TASKS_KEY,
    META_CLIENT_CAPABILITIES, META_CLIENT_INFO, META_LOG_LEVEL, META_PROTOCOL_VERSION,
    META_SERVER_INFO, META_SUBSCRIPTION_ID, MuxBody, PROTOCOL_2025_03_26, PROTOCOL_2025_06_18,
    PROTOCOL_2025_11_25, PROTOCOL_2026_07_28, SUPPORTED_VERSIONS, empty_body, full_body,
};
pub use crate::sse::{BodyReadError, SSE_KEEPALIVE, SseEvent, SseParser, format_sse_json};
pub use crate::transport::{BoxFuture, TransportError, UpstreamTransport};
