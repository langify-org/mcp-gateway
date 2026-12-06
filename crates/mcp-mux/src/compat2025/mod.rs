//! Isolated MCP `2025-xx` compatibility subsystem (§4.4).
//!
//! All `2025-xx` upstream session state, two-step `AutoProbe` latching, grant-scoped
//! bounded cancellation multimaps, and stateless downstream `2025-xx` adapter logic live
//! strictly inside this module, keeping the primary `2026-07-28` core (`mux/`) stateless
//! and cleanly separated.

pub mod cancel;
pub mod downstream;
pub mod probe;
pub mod session;

pub use self::cancel::{
    DEFAULT_MAX_IN_FLIGHT_GLOBAL, DEFAULT_MAX_IN_FLIGHT_PER_GRANT, InFlightLimitError,
};
pub use self::downstream::filter_2025_capabilities;
pub use self::probe::{
    DEFAULT_AUTO_PROBE_COMPAT_TTL, DEFAULT_AUTO_PROBE_NEGATIVE_TTL, ProtocolMode, UpstreamDriver,
    is_legacy_fallback_signal,
};

pub(crate) use self::cancel::{CancelHandle, InFlightGuard, InFlightRegistry};
pub(crate) use self::downstream::build_initialize_2025_response;
pub(crate) use self::probe::{ProbeLatch, ResolvedUpstream, UpstreamProbeSlot};
pub(crate) use self::session::{
    V2025Session, build_cancelled_v2025, build_request_v2025, decode_jsonrpc_error_object,
    decode_jsonrpc_response,
};
