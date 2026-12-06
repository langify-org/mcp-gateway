//! Two-step singleflight `AutoProbe` latch and unified legacy fallback predicate (§4.4).
//!
//! - Uses a **caller-independent** gateway `server/discover` probe with fixed minimal `_meta`
//!   (`clientCapabilities: {}`), so caller capability errors (`-32021`) or caller param errors
//!   (`-32602`) can NEVER trigger a false downgrade.
//! - Latches `Compat2025` (with positive TTL re-probe, default 300s) ONLY when BOTH:
//!   1. `server/discover` matches [`is_legacy_fallback_signal`], AND
//!   2. Subsequent `2025-xx` `initialize` (with `{}` capabilities) succeeds.
//! - If `initialize` also fails (e.g. mid-deploy 404 or WAF 400), latches a short negative
//!   backoff TTL (default 10s) instead of downgrading for 300s.
//! - After the positive `Compat2025` TTL expires, the next call re-probes `server/discover`
//!   so an upstream upgraded to `2026-07-28` recovers automatically without a restart.

use std::sync::Arc;
use std::time::Duration;

use gateway_core::UpstreamId;
use http::header;
use http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use tokio::sync::{Mutex, RwLock};
use tokio::time::Instant;

use crate::headers::{MCP_METHOD, MCP_PROTOCOL_VERSION};
use crate::protocol::{
    ERR_HEADER_MISMATCH, ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND,
    ERR_MISSING_REQUIRED_CLIENT_CAPABILITY, ERR_UNSUPPORTED_PROTOCOL_VERSION,
    META_CLIENT_CAPABILITIES, META_CLIENT_INFO, META_PROTOCOL_VERSION, PROTOCOL_2026_07_28,
    full_body,
};
use crate::transport::UpstreamTransport;
use crate::upstream::UpstreamCallError;

use super::session::{
    V2025Session, decode_jsonrpc_error_object, decode_jsonrpc_response, handshake_v2025,
};

/// Default positive TTL before re-probing a `Compat2025`-latched upstream for `2026-07-28` recovery.
pub const DEFAULT_AUTO_PROBE_COMPAT_TTL: Duration = Duration::from_secs(300);

/// Default short negative backoff TTL when both `server/discover` and `initialize` fail.
pub const DEFAULT_AUTO_PROBE_NEGATIVE_TTL: Duration = Duration::from_secs(10);

/// Declarative per-upstream protocol mode (§2.2, §4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum ProtocolMode {
    /// Auto-detect `2026-07-28` vs `2025-xx` via two-step singleflight `AutoProbe`.
    #[default]
    #[serde(rename = "auto")]
    Auto,
    /// Pin upstream strictly to MCP `2026-07-28` (never probes or falls back to `2025-xx`).
    #[serde(rename = "2026-07-28")]
    V2026_07_28,
    /// Pin upstream strictly to MCP `2025-11-25` compatibility driver.
    #[serde(rename = "2025-11-25")]
    V2025_11_25,
}

/// Active driver strategy for an upstream (`§4.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamDriver {
    Native2026,
    Compat2025,
    AutoProbe {
        compat_ttl: Duration,
        negative_ttl: Duration,
    },
}

impl UpstreamDriver {
    #[must_use]
    pub const fn from_mode(
        mode: ProtocolMode,
        compat_ttl: Duration,
        negative_ttl: Duration,
    ) -> Self {
        match mode {
            ProtocolMode::V2026_07_28 => Self::Native2026,
            ProtocolMode::V2025_11_25 => Self::Compat2025,
            ProtocolMode::Auto => Self::AutoProbe {
                compat_ttl,
                negative_ttl,
            },
        }
    }
}

/// Per-upstream latched state stored inside long-lived `MuxRuntimeState`.
#[derive(Debug, Clone)]
pub(crate) enum ProbeLatch {
    Undetermined,
    Native2026,
    Compat2025 {
        session: V2025Session,
        expires_at: Option<Instant>,
    },
    NegativeBackoff {
        retry_after: Instant,
    },
}

/// Resolved upstream driver for a single call.
#[derive(Debug, Clone)]
pub(crate) enum ResolvedUpstream {
    Native2026 {
        /// Present when `AutoProbe` just performed `server/discover` on this call.
        discover_result: Option<Value>,
    },
    Compat2025(V2025Session),
}

/// Per-upstream mutable probe/session slot inside `MuxRuntimeState`.
pub(crate) struct UpstreamProbeSlot {
    latch: RwLock<ProbeLatch>,
    probe_lock: Mutex<()>,
}

impl UpstreamProbeSlot {
    pub(crate) fn new() -> Self {
        Self {
            latch: RwLock::new(ProbeLatch::Undetermined),
            probe_lock: Mutex::new(()),
        }
    }

    pub(crate) async fn snapshot_latch(&self) -> ProbeLatch {
        self.latch.read().await.clone()
    }

    /// Returns `true` if the slot is currently actively latched to `Compat2025`
    /// (and its positive TTL has not expired).
    pub(crate) async fn is_active_compat2025(&self) -> bool {
        let now = Instant::now();
        match *self.latch.read().await {
            ProbeLatch::Compat2025 { expires_at, .. } => expires_at.is_none_or(|exp| now < exp),
            _ => false,
        }
    }

    /// Ensures a pinned `Compat2025` session exists (or refreshes it on `404` session expiry).
    ///
    /// If `expected_old_session` is `Some(old)`, skips re-initializing if another concurrent
    /// caller already refreshed the session to a different `session_id`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn ensure_compat2025_session<T: UpstreamTransport>(
        &self,
        transport: &Arc<T>,
        upstream: &UpstreamId,
        alloc_id: impl Fn() -> u64,
        client_name: &str,
        client_version: &str,
        max_response_bytes: usize,
        expires_at: Option<Instant>,
        expected_old_session: Option<&Option<String>>,
    ) -> Result<V2025Session, UpstreamCallError> {
        // Fast path when not refreshing a 404.
        if expected_old_session.is_none()
            && let ProbeLatch::Compat2025 { ref session, .. } = *self.latch.read().await
        {
            return Ok(session.clone());
        }

        let _guard = self.probe_lock.lock().await;

        // Re-check under singleflight lock.
        {
            let current = self.latch.read().await;
            if let ProbeLatch::Compat2025 { ref session, .. } = *current {
                match expected_old_session {
                    None => return Ok(session.clone()),
                    Some(old_sid) if &session.session_id != old_sid => return Ok(session.clone()),
                    Some(_) => {}
                }
            }
        }

        let session = handshake_v2025(
            transport,
            upstream,
            alloc_id(),
            client_name,
            client_version,
            max_response_bytes,
        )
        .await?;

        *self.latch.write().await = ProbeLatch::Compat2025 {
            session: session.clone(),
            expires_at,
        };
        Ok(session)
    }

    /// Resolves an upstream configured in `ProtocolMode::Auto` via the singleflight two-step
    /// `AutoProbe` latch (§4.4).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn resolve_auto<T: UpstreamTransport>(
        &self,
        transport: &Arc<T>,
        upstream: &UpstreamId,
        alloc_id: impl Fn() -> u64,
        client_name: &str,
        client_version: &str,
        max_response_bytes: usize,
        compat_ttl: Duration,
        negative_ttl: Duration,
    ) -> Result<ResolvedUpstream, UpstreamCallError> {
        let now = Instant::now();

        // Fast path without lock.
        if let Some(fast) = self.try_fast_auto(now).await {
            return fast;
        }

        let _guard = self.probe_lock.lock().await;
        let now = Instant::now();

        // Double-checked singleflight re-read.
        if let Some(fast) = self.try_fast_auto(now).await {
            return fast;
        }

        // Step 1: Caller-independent gateway server/discover probe with fixed minimal _meta.
        let probe_id = alloc_id();
        let probe_req = build_minimal_discover_probe(probe_id, client_name, client_version);
        let resp = transport.send_rpc(upstream, probe_req).await?;
        let (status, _headers, msg) = decode_jsonrpc_response(resp, max_response_bytes).await?;

        if status.is_success()
            && let Some(ref val) = msg
            && let Some(result) = val.get("result")
        {
            *self.latch.write().await = ProbeLatch::Native2026;
            return Ok(ResolvedUpstream::Native2026 {
                discover_result: Some(result.clone()),
            });
        }

        // Unified fallback predicate: NEVER downgrade on -32020, -32021, -32602, 5xx, or TransportError!
        if !is_legacy_fallback_signal(status, msg.as_ref()) {
            if let Some(err) = msg
                .as_ref()
                .and_then(|val| decode_jsonrpc_error_object(val, "upstream error"))
            {
                return Err(err);
            }
            return Err(UpstreamCallError::HttpStatus { status });
        }

        // Step 2: Attempt 2025-xx initialize with fixed empty gateway capabilities `{}`.
        // Latch Compat2025 ONLY if BOTH Step 1 matched fallback AND Step 2 succeeds!
        match handshake_v2025(
            transport,
            upstream,
            alloc_id(),
            client_name,
            client_version,
            max_response_bytes,
        )
        .await
        {
            Ok(session) => {
                let expires_at = Instant::now() + compat_ttl;
                *self.latch.write().await = ProbeLatch::Compat2025 {
                    session: session.clone(),
                    expires_at: Some(expires_at),
                };
                Ok(ResolvedUpstream::Compat2025(session))
            }
            Err(init_err) => {
                // Transient deployment 404 / WAF 400 -> short negative backoff TTL, NOT 300s downgrade!
                let retry_after = Instant::now() + negative_ttl;
                *self.latch.write().await = ProbeLatch::NegativeBackoff { retry_after };
                Err(init_err)
            }
        }
    }

    async fn try_fast_auto(
        &self,
        now: Instant,
    ) -> Option<Result<ResolvedUpstream, UpstreamCallError>> {
        match &*self.latch.read().await {
            ProbeLatch::Native2026 => Some(Ok(ResolvedUpstream::Native2026 {
                discover_result: None,
            })),
            ProbeLatch::Compat2025 {
                session,
                expires_at,
            } if expires_at.is_none_or(|exp| now < exp) => {
                Some(Ok(ResolvedUpstream::Compat2025(session.clone())))
            }
            ProbeLatch::NegativeBackoff { retry_after } if now < *retry_after => {
                let remaining = retry_after.saturating_duration_since(now);
                let retry_secs = remaining.as_secs().max(1);
                Some(Err(UpstreamCallError::ProbeBackoff {
                    retry_after_secs: retry_secs,
                }))
            }
            _ => None,
        }
    }
}

/// Builds a caller-independent `2026-07-28` `server/discover` probe with fixed minimal `_meta`.
fn build_minimal_discover_probe(
    probe_id: u64,
    client_name: &str,
    client_version: &str,
) -> Request<crate::protocol::MuxBody> {
    let body_json = json!({
        "jsonrpc": "2.0",
        "id": probe_id,
        "method": "server/discover",
        "params": {
            "_meta": {
                META_PROTOCOL_VERSION: PROTOCOL_2026_07_28,
                META_CLIENT_CAPABILITIES: {},
                META_CLIENT_INFO: {
                    "name": client_name,
                    "version": client_version,
                }
            }
        }
    });
    let bytes = serde_json::to_vec(&body_json).unwrap_or_else(|_| b"{}".to_vec());
    Request::builder()
        .method(Method::POST)
        .uri("/")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(MCP_PROTOCOL_VERSION, PROTOCOL_2026_07_28)
        .header(MCP_METHOD, "server/discover")
        .body(full_body(bytes))
        .expect("valid discover probe request")
}

fn jsonrpc_error_code(val: &Value) -> Option<i64> {
    val.get("error")?.as_object()?.get("code")?.as_i64()
}

/// Single unified legacy fallback predicate (§4.4).
///
/// Returns `true` ONLY when `server/discover` indicates the upstream does not speak `2026-07-28`:
/// - JSON-RPC `-32601` (`Method not found`) or `-32022` (`UnsupportedProtocolVersion`), OR
/// - HTTP `400 Bad Request` or `404 Not Found` without a `2026-07-28` client/param error code.
///
/// Explicitly returns `false` (NEVER downgrades) for:
/// - `-32020` (`HeaderMismatch`), `-32021` (`MissingRequiredClientCapability`), `-32602` (`InvalidParams`)
/// - Any HTTP `5xx` server error (transient failure)
/// - Any HTTP `401`/`403`/`429` or non-400/404 status without `-32601`/`-32022`
#[must_use]
pub fn is_legacy_fallback_signal(status: StatusCode, parsed: Option<&Value>) -> bool {
    if status.is_server_error() {
        return false;
    }

    let err_code = parsed.and_then(jsonrpc_error_code);

    // Explicit 2026-07-28 protocol/capability/param errors prove the server speaks 2026-07-28
    // or rejected caller parameters — NEVER downgrade!
    if matches!(
        err_code,
        Some(ERR_HEADER_MISMATCH | ERR_MISSING_REQUIRED_CLIENT_CAPABILITY | ERR_INVALID_PARAMS)
    ) {
        return false;
    }

    matches!(
        err_code,
        Some(ERR_METHOD_NOT_FOUND | ERR_UNSUPPORTED_PROTOCOL_VERSION)
    ) || matches!(status, StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_fallback_predicate_never_downgrades_on_2026_errors_or_5xx() {
        let err_obj = |code: i64| json!({ "jsonrpc": "2.0", "id": 1, "error": { "code": code, "message": "x" } });

        // Must fallback on -32601, -32022, plain 400, plain 404
        assert!(is_legacy_fallback_signal(
            StatusCode::NOT_FOUND,
            Some(&err_obj(ERR_METHOD_NOT_FOUND))
        ));
        assert!(is_legacy_fallback_signal(
            StatusCode::OK,
            Some(&err_obj(ERR_METHOD_NOT_FOUND))
        ));
        assert!(is_legacy_fallback_signal(
            StatusCode::BAD_REQUEST,
            Some(&err_obj(ERR_UNSUPPORTED_PROTOCOL_VERSION))
        ));
        assert!(is_legacy_fallback_signal(StatusCode::BAD_REQUEST, None));
        assert!(is_legacy_fallback_signal(StatusCode::NOT_FOUND, None));

        // Must NEVER fallback on -32021, -32020, -32602, or 5xx!
        assert!(!is_legacy_fallback_signal(
            StatusCode::BAD_REQUEST,
            Some(&err_obj(ERR_MISSING_REQUIRED_CLIENT_CAPABILITY))
        ));
        assert!(!is_legacy_fallback_signal(
            StatusCode::BAD_REQUEST,
            Some(&err_obj(ERR_HEADER_MISMATCH))
        ));
        assert!(!is_legacy_fallback_signal(
            StatusCode::BAD_REQUEST,
            Some(&err_obj(ERR_INVALID_PARAMS))
        ));
        assert!(!is_legacy_fallback_signal(
            StatusCode::INTERNAL_SERVER_ERROR,
            Some(&err_obj(ERR_METHOD_NOT_FOUND))
        ));
        assert!(!is_legacy_fallback_signal(
            StatusCode::SERVICE_UNAVAILABLE,
            None
        ));
        assert!(!is_legacy_fallback_signal(
            StatusCode::TOO_MANY_REQUESTS,
            None
        ));
        assert!(!is_legacy_fallback_signal(StatusCode::FORBIDDEN, None));
    }
}
