//! Streamable HTTP 1:N MCP multiplexer (`McpMux<T>`), immutable [`MuxConfigSnapshot`],
//! and [`McpMuxConfig`].
//!
//! Coordinates:
//! - Strict MCP `2026-07-28` header & `_meta` validation — [`envelope`]
//! - `server/discover` parallel synthesis — [`discover`]
//! - Bounded-pagination & budget-capped `fan_out` with [`crate::ToolPolicy`] — [`fan_out`]
//! - Single-upstream `dispatch_one` with live SSE validation, MRTR, `ToolPolicy`, and
//!   grant-scoped cancellation — [`dispatch`]
//! - `subscriptions/listen` with quotas, reconnect+synthesis, expiry, slow-reader drop, and
//!   graceful shutdown — [`crate::subscriptions`]
//! - Isolated `2025-xx` compatibility — [`crate::compat2025`]

mod discover;
mod dispatch;
mod envelope;
mod fan_out;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use gateway_core::UpstreamId;
use http::{Method, Request, Response, StatusCode};
use serde_json::{Map, Value, json};

use crate::compat2025::{
    DEFAULT_AUTO_PROBE_COMPAT_TTL, DEFAULT_AUTO_PROBE_NEGATIVE_TTL, ProtocolMode,
};
use crate::headers::is_json_content_type;
use crate::policy::{AllowAllPolicy, ToolPolicy};
use crate::protocol::{
    ERR_INVALID_REQUEST, ERR_PARSE_ERROR, MuxBody, accepted_response, err_method_not_allowed,
    err_method_not_found, jsonrpc_error_response, jsonrpc_result_response,
};
use crate::runtime::MuxRuntimeState;
use crate::sse::{BodyReadError, read_body_bounded};
use crate::subscriptions::{SubscriptionListenConfig, handle_subscriptions_listen};
use crate::transport::{CallContext, UpstreamTransport};
use crate::upstream::UpstreamClient;

use self::fan_out::FanOutKind;

/// Maximum number of `nextCursor` pages followed per upstream in `fan_out` (§4.3).
pub const MAX_PAGINATION_PAGES: usize = 16;

/// Default maximum aggregate items across all upstreams in a `fan_out` list response (§4.3).
pub const DEFAULT_MAX_FAN_OUT_ITEMS: usize = 4096;

/// Default maximum aggregate serialized item bytes in a `fan_out` list response (8 MiB, §4.3).
pub const DEFAULT_MAX_FAN_OUT_BYTES: usize = 8 * 1024 * 1024;

/// Default SSE keepalive interval for `subscriptions/listen` (§4.3).
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Default bounded timeout waiting for each upstream's initial SSE acknowledgment on
/// `subscriptions/listen`.
pub const DEFAULT_SUBSCRIPTION_ACK_TIMEOUT: Duration = Duration::from_secs(10);

/// Default downstream SSE write timeout before dropping a stalled slow reader (§4.3).
pub const DEFAULT_DOWNSTREAM_SSE_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum reconnect attempts per unexpectedly dropped upstream subscription (§4.3).
pub const DEFAULT_SUBSCRIPTION_MAX_RECONNECT_ATTEMPTS: usize = 5;

/// Default stability window after which consecutive subscription reconnect counters reset (`MAJ-02`).
pub const DEFAULT_SUBSCRIPTION_RECONNECT_STABILITY_WINDOW: Duration = Duration::from_secs(60);

/// Default cumulative lifetime reconnect budget per upstream subscription (`MAJ-02`, `SEC-L06`).
pub const DEFAULT_SUBSCRIPTION_MAX_TOTAL_RECONNECTS: usize = 20;

/// Default maximum total targets (`resourceSubscriptions.len() + taskIds.len()`) per
/// `subscriptions/listen` request (`SEC-L06`).
pub const DEFAULT_MAX_SUBSCRIPTION_TARGETS: usize = 256;

/// Default maximum duration of a single `dispatch_one` RPC SSE stream (`SEC-M01`).
pub const DEFAULT_MAX_RPC_SSE_DURATION: Duration = Duration::from_secs(3600);

/// Bounded timeout for best-effort asynchronous `notifications/cancelled` forwarding (`MIN-02`).
const CANCEL_FORWARD_TIMEOUT: Duration = Duration::from_secs(5);

/// Default base exponential backoff delay when reconnecting a dropped upstream subscription.
pub const DEFAULT_SUBSCRIPTION_RECONNECT_BASE_BACKOFF: Duration = Duration::from_millis(500);

/// Default maximum exponential backoff delay when reconnecting a dropped upstream subscription.
pub const DEFAULT_SUBSCRIPTION_RECONNECT_MAX_BACKOFF: Duration = Duration::from_secs(16);

/// Default maximum concurrent `subscriptions/listen` streams per caller (`GrantId`).
pub const DEFAULT_MAX_SUBSCRIPTIONS_PER_CALLER: usize = 4;

/// Default maximum concurrent `subscriptions/listen` streams per endpoint.
pub const DEFAULT_MAX_CONCURRENT_SUBSCRIPTIONS: usize = 16;

/// Default maximum inbound JSON-RPC request body size (1 MiB, §2.2).
pub const DEFAULT_MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;

/// Default maximum buffered upstream JSON-RPC response size (4 MiB, §4.3).
pub const DEFAULT_MAX_UPSTREAM_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Declarative per-upstream entry in a [`MuxConfigSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamSpec {
    pub id: UpstreamId,
    pub protocol: ProtocolMode,
}

impl UpstreamSpec {
    /// Creates an [`UpstreamSpec`] with explicit [`ProtocolMode`].
    #[must_use]
    pub const fn new(id: UpstreamId, protocol: ProtocolMode) -> Self {
        Self { id, protocol }
    }

    /// Creates an [`UpstreamSpec`] with [`ProtocolMode::Auto`].
    #[must_use]
    pub const fn auto(id: UpstreamId) -> Self {
        Self {
            id,
            protocol: ProtocolMode::Auto,
        }
    }
}

impl From<UpstreamId> for UpstreamSpec {
    fn from(id: UpstreamId) -> Self {
        Self::auto(id)
    }
}

/// Server identity reported in `server/discover` `_meta["io.modelcontextprotocol/serverInfo"]`
/// and `2025-xx` `initialize` `serverInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInfo {
    pub name: String,
    pub version: String,
}

impl Default for ServerInfo {
    fn default() -> Self {
        Self {
            name: "mcp-gateway".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

/// Endpoint configuration knobs for [`McpMux`] / [`MuxConfigSnapshot`].
#[derive(Clone)]
pub struct McpMuxConfig {
    pub server_info: ServerInfo,
    /// Whether this endpoint serves legacy `2025-xx` downstream requests (`false` rejects with `-32022`).
    pub allow_legacy_2025: bool,
    pub keepalive_interval: Duration,
    /// Maximum wait for each upstream's initial SSE acknowledgment on `subscriptions/listen`.
    pub subscription_ack_timeout: Duration,
    /// Maximum wait writing an SSE frame to downstream before dropping a stalled slow reader.
    pub downstream_sse_write_timeout: Duration,
    /// Maximum bounded reconnect attempts per dropped upstream subscription stream.
    pub subscription_max_reconnect_attempts: usize,
    /// Stability window a reconnected upstream stream must stay alive before resetting
    /// the consecutive reconnect attempt counter (`MAJ-02`).
    pub subscription_reconnect_stability_window: Duration,
    /// Cumulative lifetime reconnect budget per upstream subscription (`MAJ-02`, `SEC-L06`).
    pub subscription_max_total_reconnects: usize,
    /// Initial backoff delay for upstream subscription reconnection.
    pub subscription_reconnect_base_backoff: Duration,
    /// Maximum capped backoff delay for upstream subscription reconnection.
    pub subscription_reconnect_max_backoff: Duration,
    /// Maximum total target count (`resourceSubscriptions.len() + taskIds.len()`) per
    /// `subscriptions/listen` request (`SEC-L06`).
    pub max_subscription_targets: usize,
    /// Maximum duration of a single `dispatch_one` RPC SSE stream, further bounded by
    /// `CallContext::remaining_lifetime()` (`SEC-M01`).
    pub max_rpc_sse_duration: Duration,
    /// Maximum concurrent `subscriptions/listen` streams per [`gateway_core::GrantId`].
    pub max_subscriptions_per_caller: usize,
    /// Maximum concurrent `subscriptions/listen` streams across the entire endpoint.
    pub max_concurrent_subscriptions: usize,
    /// Maximum `nextCursor` pages followed per upstream in `fan_out` (clamped `1..=16`).
    pub max_pagination_pages: usize,
    /// Fail-closed aggregate item cap across all upstreams in `fan_out` (default 4096).
    pub max_fan_out_items: usize,
    /// Fail-closed aggregate serialized byte cap across all upstreams in `fan_out` (default 8 MiB).
    pub max_fan_out_bytes: usize,
    /// Maximum inbound JSON-RPC request body size (default 1 MiB).
    pub max_request_body_bytes: usize,
    /// Maximum buffered upstream response size (default 4 MiB).
    pub max_upstream_response_bytes: usize,
    /// Positive TTL before re-probing a `Compat2025`-latched `Auto` upstream (default 300s).
    pub auto_probe_compat_ttl: Duration,
    /// Short negative backoff TTL when both `server/discover` and `initialize` fail (default 10s).
    pub auto_probe_negative_ttl: Duration,
    /// Optional client capability requirements enforced on `2026-07-28` requests
    /// (missing capability returns `-32021 MissingRequiredClientCapability`, HTTP `400`).
    pub required_client_capabilities: Option<Map<String, Value>>,
    /// Tool visibility and authorization policy extension port (defaults to [`AllowAllPolicy`]).
    pub tool_policy: Arc<dyn ToolPolicy>,
}

impl fmt::Debug for McpMuxConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpMuxConfig")
            .field("server_info", &self.server_info)
            .field("allow_legacy_2025", &self.allow_legacy_2025)
            .field("keepalive_interval", &self.keepalive_interval)
            .field("subscription_ack_timeout", &self.subscription_ack_timeout)
            .field(
                "downstream_sse_write_timeout",
                &self.downstream_sse_write_timeout,
            )
            .field(
                "subscription_max_reconnect_attempts",
                &self.subscription_max_reconnect_attempts,
            )
            .field(
                "subscription_reconnect_stability_window",
                &self.subscription_reconnect_stability_window,
            )
            .field(
                "subscription_max_total_reconnects",
                &self.subscription_max_total_reconnects,
            )
            .field("max_subscription_targets", &self.max_subscription_targets)
            .field("max_rpc_sse_duration", &self.max_rpc_sse_duration)
            .field(
                "max_subscriptions_per_caller",
                &self.max_subscriptions_per_caller,
            )
            .field(
                "max_concurrent_subscriptions",
                &self.max_concurrent_subscriptions,
            )
            .field("max_pagination_pages", &self.max_pagination_pages)
            .field("max_fan_out_items", &self.max_fan_out_items)
            .field("max_fan_out_bytes", &self.max_fan_out_bytes)
            .field("max_request_body_bytes", &self.max_request_body_bytes)
            .field(
                "max_upstream_response_bytes",
                &self.max_upstream_response_bytes,
            )
            .field("auto_probe_compat_ttl", &self.auto_probe_compat_ttl)
            .field("auto_probe_negative_ttl", &self.auto_probe_negative_ttl)
            .field(
                "required_client_capabilities",
                &self.required_client_capabilities,
            )
            .finish_non_exhaustive()
    }
}

impl Default for McpMuxConfig {
    fn default() -> Self {
        Self {
            server_info: ServerInfo::default(),
            allow_legacy_2025: true,
            keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
            subscription_ack_timeout: DEFAULT_SUBSCRIPTION_ACK_TIMEOUT,
            downstream_sse_write_timeout: DEFAULT_DOWNSTREAM_SSE_WRITE_TIMEOUT,
            subscription_max_reconnect_attempts: DEFAULT_SUBSCRIPTION_MAX_RECONNECT_ATTEMPTS,
            subscription_reconnect_stability_window:
                DEFAULT_SUBSCRIPTION_RECONNECT_STABILITY_WINDOW,
            subscription_max_total_reconnects: DEFAULT_SUBSCRIPTION_MAX_TOTAL_RECONNECTS,
            subscription_reconnect_base_backoff: DEFAULT_SUBSCRIPTION_RECONNECT_BASE_BACKOFF,
            subscription_reconnect_max_backoff: DEFAULT_SUBSCRIPTION_RECONNECT_MAX_BACKOFF,
            max_subscription_targets: DEFAULT_MAX_SUBSCRIPTION_TARGETS,
            max_rpc_sse_duration: DEFAULT_MAX_RPC_SSE_DURATION,
            max_subscriptions_per_caller: DEFAULT_MAX_SUBSCRIPTIONS_PER_CALLER,
            max_concurrent_subscriptions: DEFAULT_MAX_CONCURRENT_SUBSCRIPTIONS,
            max_pagination_pages: MAX_PAGINATION_PAGES,
            max_fan_out_items: DEFAULT_MAX_FAN_OUT_ITEMS,
            max_fan_out_bytes: DEFAULT_MAX_FAN_OUT_BYTES,
            max_request_body_bytes: DEFAULT_MAX_REQUEST_BODY_BYTES,
            max_upstream_response_bytes: DEFAULT_MAX_UPSTREAM_RESPONSE_BYTES,
            auto_probe_compat_ttl: DEFAULT_AUTO_PROBE_COMPAT_TTL,
            auto_probe_negative_ttl: DEFAULT_AUTO_PROBE_NEGATIVE_TTL,
            required_client_capabilities: None,
            tool_policy: Arc::new(AllowAllPolicy),
        }
    }
}

/// Immutable per-endpoint configuration snapshot, cleanly separated from long-lived
/// mutable [`MuxRuntimeState`] so v0.2 `ArcSwap` hot reloads never disrupt live state (§3, M-4).
#[derive(Debug, Clone)]
pub struct MuxConfigSnapshot {
    pub(crate) upstreams: Vec<UpstreamId>,
    pub(crate) protocol_modes: BTreeMap<UpstreamId, ProtocolMode>,
    pub(crate) config: McpMuxConfig,
}

impl MuxConfigSnapshot {
    /// Builds an immutable [`MuxConfigSnapshot`], deduplicating and sorting upstreams
    /// deterministically by [`UpstreamId`] and clamping `max_pagination_pages` to `1..=16`.
    #[must_use]
    pub fn new(
        upstreams: impl IntoIterator<Item = impl Into<UpstreamSpec>>,
        mut config: McpMuxConfig,
    ) -> Self {
        config.max_pagination_pages = config.max_pagination_pages.clamp(1, MAX_PAGINATION_PAGES);
        let mut protocol_modes = BTreeMap::new();
        for item in upstreams {
            let spec = item.into();
            protocol_modes.insert(spec.id, spec.protocol);
        }
        let ordered: Vec<UpstreamId> = protocol_modes.keys().cloned().collect();
        Self {
            upstreams: ordered,
            protocol_modes,
            config,
        }
    }

    /// Returns the sorted list of upstream IDs configured in this snapshot.
    #[must_use]
    pub fn upstreams(&self) -> &[UpstreamId] {
        &self.upstreams
    }

    /// Returns `true` if `upstream` is configured in this snapshot.
    #[must_use]
    pub fn has_upstream(&self, upstream: &UpstreamId) -> bool {
        self.protocol_modes.contains_key(upstream)
    }

    /// Returns the declarative [`ProtocolMode`] for `upstream`, if configured.
    #[must_use]
    pub fn protocol_mode(&self, upstream: &UpstreamId) -> Option<ProtocolMode> {
        self.protocol_modes.get(upstream).copied()
    }

    /// Returns a reference to the underlying [`McpMuxConfig`].
    #[must_use]
    pub fn config(&self) -> &McpMuxConfig {
        &self.config
    }
}

pub(super) struct MuxInner<T> {
    pub(super) snapshot: Arc<MuxConfigSnapshot>,
    pub(super) runtime: Arc<MuxRuntimeState>,
    pub(super) client: UpstreamClient<T>,
}

/// Pure-protocol 1:N Streamable HTTP MCP multiplexer.
///
/// Cheaply [`Clone`]able (`Arc`-backed) and completely free of secrets, keyed crypto,
/// OAuth logic, outbound TLS/HTTP clients, and disk persistence.
pub struct McpMux<T> {
    pub(super) inner: Arc<MuxInner<T>>,
    transport: Arc<T>,
}

impl<T> Clone for McpMux<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            transport: Arc::clone(&self.transport),
        }
    }
}

impl<T: UpstreamTransport + 'static> McpMux<T> {
    /// Creates a new [`McpMux`] with default [`McpMuxConfig`] and a fresh [`MuxRuntimeState`].
    ///
    /// Accepts either [`UpstreamId`] (defaulting to [`ProtocolMode::Auto`]) or [`UpstreamSpec`].
    #[must_use]
    pub fn new(upstreams: impl IntoIterator<Item = impl Into<UpstreamSpec>>, transport: T) -> Self {
        Self::with_config(upstreams, transport, McpMuxConfig::default())
    }

    /// Creates a new [`McpMux`] with explicit [`McpMuxConfig`] and a fresh [`MuxRuntimeState`].
    #[must_use]
    pub fn with_config(
        upstreams: impl IntoIterator<Item = impl Into<UpstreamSpec>>,
        transport: T,
        config: McpMuxConfig,
    ) -> Self {
        let snapshot = Arc::new(MuxConfigSnapshot::new(upstreams, config));
        let runtime = MuxRuntimeState::new();
        Self::from_parts(snapshot, runtime, Arc::new(transport))
    }

    /// Creates a new [`McpMux`] from an explicit immutable [`MuxConfigSnapshot`], shared
    /// long-lived [`MuxRuntimeState`], and shared [`UpstreamTransport`].
    #[must_use]
    pub fn from_parts(
        snapshot: Arc<MuxConfigSnapshot>,
        runtime: Arc<MuxRuntimeState>,
        transport: Arc<T>,
    ) -> Self {
        let client = UpstreamClient::new(
            Arc::clone(&snapshot),
            Arc::clone(&runtime),
            Arc::clone(&transport),
        );
        Self {
            inner: Arc::new(MuxInner {
                snapshot,
                runtime,
                client,
            }),
            transport,
        }
    }

    /// Returns a new [`McpMux`] using a replacement immutable [`MuxConfigSnapshot`] while
    /// preserving the exact same long-lived [`MuxRuntimeState`] and transport (M-4).
    #[must_use]
    pub fn with_snapshot(&self, snapshot: Arc<MuxConfigSnapshot>) -> Self {
        Self::from_parts(
            snapshot,
            Arc::clone(&self.inner.runtime),
            Arc::clone(&self.transport),
        )
    }

    /// Returns the sorted list of upstream IDs managed by this endpoint snapshot.
    #[must_use]
    pub fn upstreams(&self) -> &[UpstreamId] {
        self.inner.snapshot.upstreams()
    }

    /// Returns a reference to this multiplexer's immutable [`MuxConfigSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> &Arc<MuxConfigSnapshot> {
        &self.inner.snapshot
    }

    /// Returns a reference to this multiplexer's long-lived [`MuxRuntimeState`].
    #[must_use]
    pub fn runtime(&self) -> &Arc<MuxRuntimeState> {
        &self.inner.runtime
    }

    /// Handles a single Streamable HTTP MCP request for an authenticated caller [`CallContext`].
    pub async fn handle(&self, ctx: &CallContext, req: Request<MuxBody>) -> Response<MuxBody> {
        // 1. Only POST is allowed on Streamable HTTP MCP (GET/DELETE -> 405).
        if *req.method() != Method::POST {
            return err_method_not_allowed();
        }

        let headers = req.headers().clone();

        // 2. Content-Type must be application/json.
        if !is_json_content_type(&headers) {
            return jsonrpc_error_response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                Value::Null,
                ERR_INVALID_REQUEST,
                "Content-Type must be application/json",
                None,
            );
        }

        // 3. Read bounded request body.
        let body_bytes = match read_body_bounded(
            req.into_body(),
            self.inner.snapshot.config.max_request_body_bytes,
        )
        .await
        {
            Ok(b) => b,
            Err(BodyReadError::TooLarge(limit)) => {
                return jsonrpc_error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    format!("request body exceeds {limit} bytes"),
                    None,
                );
            }
            Err(e) => {
                return jsonrpc_error_response(
                    StatusCode::BAD_REQUEST,
                    Value::Null,
                    ERR_PARSE_ERROR,
                    format!("failed to read request body: {e}"),
                    None,
                );
            }
        };

        // 4. Parse JSON-RPC 2.0 envelope.
        let payload: Value = match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(e) => {
                return jsonrpc_error_response(
                    StatusCode::BAD_REQUEST,
                    Value::Null,
                    ERR_PARSE_ERROR,
                    format!("invalid JSON: {e}"),
                    None,
                );
            }
        };

        let Some(obj) = payload.as_object() else {
            return jsonrpc_error_response(
                StatusCode::BAD_REQUEST,
                Value::Null,
                ERR_INVALID_REQUEST,
                "JSON-RPC payload must be an object",
                None,
            );
        };

        let id_opt = obj.get("id").filter(|v| !v.is_null()).cloned();
        let err_id = id_opt.clone().unwrap_or(Value::Null);

        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return jsonrpc_error_response(
                StatusCode::BAD_REQUEST,
                err_id,
                ERR_INVALID_REQUEST,
                "jsonrpc field must be \"2.0\"",
                None,
            );
        }

        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return jsonrpc_error_response(
                StatusCode::BAD_REQUEST,
                err_id,
                ERR_INVALID_REQUEST,
                "missing string method field",
                None,
            );
        };

        let params = obj.get("params");

        // 5. Validate headers (duplicate rejection, canonical Base64 Mcp-Name, Mcp-Param-* bounds),
        //    protocol version (allow_legacy_2025), and required _meta.
        let envelope::ValidatedEnvelope {
            client_proto,
            mcp_param_headers,
        } = match self.validate_envelope(&headers, method, params, &id_opt) {
            Ok(validated) => validated,
            Err(resp) => return resp,
        };

        // 6. Notifications (no id).
        let Some(req_id) = id_opt else {
            return self.handle_notification(ctx, method, params).await;
        };

        // 7. Dispatch requests by method.
        //    NOTE (§4.2): Mcp-Param-* headers are forwarded ONLY on dispatch_one!
        match method {
            "server/discover" => self.handle_discover(ctx, req_id, params).await,
            "initialize" => {
                if client_proto.is_2026() {
                    err_method_not_found(req_id, method)
                } else {
                    self.handle_initialize_2025(ctx, req_id, params).await
                }
            }
            "ping" => {
                if client_proto.is_2026() {
                    err_method_not_found(req_id, method)
                } else {
                    jsonrpc_result_response(StatusCode::OK, &req_id, json!({}), false)
                }
            }
            "tools/list" => {
                self.handle_fan_out(ctx, FanOutKind::Tools, req_id, params, client_proto)
                    .await
            }
            "prompts/list" => {
                self.handle_fan_out(ctx, FanOutKind::Prompts, req_id, params, client_proto)
                    .await
            }
            "resources/list" => {
                self.handle_fan_out(ctx, FanOutKind::Resources, req_id, params, client_proto)
                    .await
            }
            "resources/templates/list" => {
                self.handle_fan_out(
                    ctx,
                    FanOutKind::ResourceTemplates,
                    req_id,
                    params,
                    client_proto,
                )
                .await
            }
            "tasks/list" => {
                self.handle_fan_out(ctx, FanOutKind::Tasks, req_id, params, client_proto)
                    .await
            }
            "tools/call"
            | "prompts/get"
            | "resources/read"
            | "completion/complete"
            | "tasks/get"
            | "tasks/update"
            | "tasks/cancel"
            | "tasks/result" => {
                self.handle_dispatch_one(
                    ctx,
                    req_id,
                    method,
                    params,
                    mcp_param_headers,
                    client_proto,
                )
                .await
            }
            "subscriptions/listen" => {
                let cfg = &self.inner.snapshot.config;
                handle_subscriptions_listen(
                    ctx,
                    self.inner.snapshot.upstreams(),
                    &self.inner.client,
                    &self.inner.runtime,
                    req_id,
                    params,
                    SubscriptionListenConfig {
                        keepalive_interval: cfg.keepalive_interval,
                        ack_timeout: cfg.subscription_ack_timeout,
                        downstream_sse_write_timeout: cfg.downstream_sse_write_timeout,
                        max_reconnect_attempts: cfg.subscription_max_reconnect_attempts,
                        reconnect_stability_window: cfg.subscription_reconnect_stability_window,
                        max_total_reconnects: cfg.subscription_max_total_reconnects,
                        reconnect_base_backoff: cfg.subscription_reconnect_base_backoff,
                        reconnect_max_backoff: cfg.subscription_reconnect_max_backoff,
                        max_subscriptions_per_caller: cfg.max_subscriptions_per_caller,
                        max_concurrent_subscriptions: cfg.max_concurrent_subscriptions,
                        max_subscription_targets: cfg.max_subscription_targets,
                        max_event_bytes: cfg.max_upstream_response_bytes,
                    },
                )
                .await
            }
            _ => err_method_not_found(req_id, method),
        }
    }

    async fn handle_notification(
        &self,
        ctx: &CallContext,
        method: &str,
        params: Option<&Value>,
    ) -> Response<MuxBody> {
        if method == "notifications/cancelled"
            && let Some(req_id) = params
                .and_then(Value::as_object)
                .and_then(|p| p.get("requestId"))
        {
            let cancelled_targets = self.inner.runtime.in_flight().cancel(&ctx.grant_id, req_id);
            // MIN-02: Forward cancellations asynchronously with a bounded 5s timeout so
            // 202 Accepted returns immediately without stalling on slow upstreams.
            for (upstream, upstream_req_id) in cancelled_targets {
                let client = self.inner.client.clone();
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(
                        CANCEL_FORWARD_TIMEOUT,
                        client.send_cancelled(&upstream, upstream_req_id),
                    )
                    .await;
                });
            }
        }
        accepted_response()
    }
}
