#![forbid(unsafe_code)]

//! `mcp-mux` — Layer 1 pure-protocol 1:N Streamable HTTP MCP multiplexer (`2026-07-28` + isolated `compat2025/`).
//!
//! # Architectural Boundaries (§1)
//! - `#![forbid(unsafe_code)]`.
//! - Depends ONLY on Layer 0 [`gateway_core`] among workspace crates (zero Layer 1 horizontal deps).
//! - Zero secrets, zero keyed-crypto crates (`hmac`/`hkdf`/`chacha20poly1305`/`ring`),
//!   zero outbound TLS/HTTP client crates (`rustls`/`hyper-rustls`/`reqwest`), zero HTTP server
//!   crates (`axum`/`hyper`), and zero disk persistence.
//! - Consumes typed [`gateway_core::TransportError`] exhaustively per `docs/design.ja.md` §4.5
//!   (zero in-band JSON sniffing, never emits HTTP `401 Unauthorized`).
//!
//! # Compile-Time Refinement Proof
//!
//! [`UpstreamId`] (re-exported from `gateway-core`) cannot be constructed without validation:
//! ```compile_fail,E0423
//! use mcp_mux::UpstreamId;
//! let _bad = UpstreamId("not_valid_id".to_owned());
//! ```
//!
//! [`GrantId`] and [`UpstreamId`] are distinct nominal types and cannot be interchanged:
//! ```compile_fail,E0308
//! use mcp_mux::{GrantId, UpstreamId};
//! fn need_upstream(_u: UpstreamId) {}
//! let g = GrantId::from_bytes([0u8; 16]);
//! need_upstream(g);
//! ```

pub mod cache;
pub mod codec;
pub mod compat2025;
pub mod headers;
pub mod in_flight;
pub mod policy;
pub mod protocol;
pub mod rewrite;
pub mod runtime;
pub mod sse;
pub mod transport;

mod mux;
mod subscriptions;
mod upstream;

pub use gateway_core::{GrantId, IdentError, TimeoutKind, TransportError, UnixSecs, UpstreamId};

pub use crate::cache::{CacheHint, CacheScope};
pub use crate::codec::{
    MAX_UPSTREAM_ID_LEN, NAME_DELIMITER, QualifiedName, QualifiedUri, TOOL_NAME_WARN_LEN,
    URI_SCHEME_PREFIX, decode_name, decode_uri, encode_name, encode_uri,
};
pub use crate::compat2025::{
    DEFAULT_AUTO_PROBE_COMPAT_TTL, DEFAULT_AUTO_PROBE_NEGATIVE_TTL, ProtocolMode, UpstreamDriver,
    filter_2025_capabilities, is_legacy_fallback_signal,
};
pub use crate::headers::{
    HeaderCodecError, MAX_MCP_PARAM_HEADERS, MAX_MCP_PARAM_VALUE_BYTES, MCP_METHOD, MCP_NAME,
    MCP_PARAM_PREFIX, MCP_PROTOCOL_VERSION, MCP_SESSION_ID, X_ACCEL_BUFFERING, decode_header_value,
    decode_http_header_value, encode_header_value, encode_http_header_value, get_single_header,
    validate_and_extract_mcp_param_headers,
};
pub use crate::in_flight::{
    DEFAULT_MAX_IN_FLIGHT_GLOBAL, DEFAULT_MAX_IN_FLIGHT_PER_GRANT, InFlightLimitError,
};
pub use crate::mux::{
    DEFAULT_DOWNSTREAM_SSE_WRITE_TIMEOUT, DEFAULT_KEEPALIVE_INTERVAL,
    DEFAULT_MAX_CONCURRENT_SUBSCRIPTIONS, DEFAULT_MAX_FAN_OUT_BYTES, DEFAULT_MAX_FAN_OUT_ITEMS,
    DEFAULT_MAX_REQUEST_BODY_BYTES, DEFAULT_MAX_RPC_SSE_DURATION, DEFAULT_MAX_SUBSCRIPTION_TARGETS,
    DEFAULT_MAX_SUBSCRIPTIONS_PER_CALLER, DEFAULT_MAX_UPSTREAM_RESPONSE_BYTES,
    DEFAULT_SUBSCRIPTION_ACK_TIMEOUT, DEFAULT_SUBSCRIPTION_MAX_RECONNECT_ATTEMPTS,
    DEFAULT_SUBSCRIPTION_MAX_TOTAL_RECONNECTS, DEFAULT_SUBSCRIPTION_RECONNECT_BASE_BACKOFF,
    DEFAULT_SUBSCRIPTION_RECONNECT_MAX_BACKOFF, DEFAULT_SUBSCRIPTION_RECONNECT_STABILITY_WINDOW,
    MAX_PAGINATION_PAGES, McpMux, McpMuxConfig, MuxConfigSnapshot, ServerInfo, UpstreamSpec,
};
pub use crate::policy::{AllowAllPolicy, PolicyContext, PolicyError, ToolPolicy};
pub use crate::protocol::{
    ClientProtocol, ERR_HEADER_MISMATCH, ERR_INTERNAL_ERROR, ERR_INVALID_PARAMS,
    ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND, ERR_MISSING_REQUIRED_CLIENT_CAPABILITY,
    ERR_PARSE_ERROR, ERR_POLICY_DENIED, ERR_REQUEST_CANCELLED, ERR_UNSUPPORTED_PROTOCOL_VERSION,
    ERR_UPSTREAM_AUTH_REQUIRED, ERR_UPSTREAM_OVERLOADED, ERR_UPSTREAM_RETRYABLE,
    ERR_UPSTREAM_TIMEOUT, EXT_TASKS_KEY, META_CLIENT_CAPABILITIES, META_CLIENT_INFO,
    META_FAILED_UPSTREAMS, META_LOG_LEVEL, META_PROTOCOL_VERSION, META_SERVER_INFO,
    META_SUBSCRIPTION_ID, MuxBody, PROTOCOL_2025_03_26, PROTOCOL_2025_06_18, PROTOCOL_2025_11_25,
    PROTOCOL_2026_07_28, SUPPORTED_VERSIONS, SUPPORTED_VERSIONS_2026_ONLY, empty_body, full_body,
    supported_versions,
};
pub use crate::runtime::{
    DEFAULT_MAX_OWNED_TASKS, MuxRuntimeState, ShutdownSignal, SubscriptionLimitError,
};
pub use crate::sse::{BodyReadError, SSE_KEEPALIVE, SseEvent, SseParser, format_sse_json};
pub use crate::transport::{
    BoxFuture, CallContext, TransportErrorMapping, UpstreamRequest, UpstreamResponse,
    UpstreamTransport, map_transport_error, transport_error_response,
};
