//! Streamable HTTP 1:N MCP multiplexer (`McpMux<T>`).
//!
//! Coordinates:
//! - MCP `2026-07-28` header & `_meta` validation (`M6`, `M12`) — [`envelope`]
//! - `server/discover` parallel synthesis (`M7`, `M8`, `M11`) — [`discover`]
//! - Bounded-pagination `fan_out` (`M7`, `M8`) — [`fan_out`]
//! - Single-upstream `dispatch_one` with live SSE pass-through, MRTR non-cacheability,
//!   and caller-scoped cancellation (`M5`, `M6`, `M7`, `M10`, `M11`) — [`dispatch`]
//! - `subscriptions/listen` (`M9`) — [`crate::subscriptions`]
//! - Downstream `2025-xx` stateless compatibility adapter (`M11`)

mod discover;
mod dispatch;
mod envelope;
mod fan_out;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use http::{Method, Request, Response, StatusCode};
use serde_json::{Map, Value, json};

use crate::cancel::{CallerId, InFlightRegistry};
use crate::codec::UpstreamId;
use crate::headers::{extract_mcp_param_headers, is_json_content_type};
use crate::protocol::{
    ERR_INVALID_REQUEST, ERR_PARSE_ERROR, MuxBody, accepted_response, err_method_not_allowed,
    err_method_not_found, jsonrpc_error_response, jsonrpc_result_response,
};
use crate::sse::{BodyReadError, read_body_bounded};
use crate::subscriptions::{SubscriptionListenConfig, handle_subscriptions_listen};
use crate::transport::UpstreamTransport;
use crate::upstream::UpstreamManager;

use self::fan_out::FanOutKind;

/// Maximum number of `nextCursor` pages followed per upstream in `fan_out` (`M8`).
pub const MAX_PAGINATION_PAGES: usize = 16;

/// Default SSE keepalive interval for `subscriptions/listen` (`M9`).
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Default bounded timeout waiting for each upstream's initial SSE event on
/// `subscriptions/listen` (`M9`).
pub const DEFAULT_SUBSCRIPTION_ACK_TIMEOUT: Duration = Duration::from_secs(10);

/// Default maximum inbound JSON-RPC request body size (1 MiB).
pub const DEFAULT_MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;

/// Default maximum buffered upstream JSON-RPC response size (16 MiB).
pub const DEFAULT_MAX_UPSTREAM_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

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

/// Configuration for [`McpMux`].
#[derive(Debug, Clone)]
pub struct McpMuxConfig {
    pub server_info: ServerInfo,
    pub keepalive_interval: Duration,
    /// Maximum wait for each upstream's initial SSE acknowledgment on `subscriptions/listen`.
    pub subscription_ack_timeout: Duration,
    pub max_pagination_pages: usize,
    pub max_request_body_bytes: usize,
    pub max_upstream_response_bytes: usize,
    /// Optional client capability requirements enforced on `2026-07-28` requests
    /// (missing capability returns `-32021 MissingRequiredClientCapability`, HTTP `400`).
    pub required_client_capabilities: Option<Map<String, Value>>,
}

impl Default for McpMuxConfig {
    fn default() -> Self {
        Self {
            server_info: ServerInfo::default(),
            keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
            subscription_ack_timeout: DEFAULT_SUBSCRIPTION_ACK_TIMEOUT,
            max_pagination_pages: MAX_PAGINATION_PAGES,
            max_request_body_bytes: DEFAULT_MAX_REQUEST_BODY_BYTES,
            max_upstream_response_bytes: DEFAULT_MAX_UPSTREAM_RESPONSE_BYTES,
            required_client_capabilities: None,
        }
    }
}

pub(super) struct MuxInner<T> {
    pub(super) upstreams: Vec<UpstreamId>,
    pub(super) manager: Arc<UpstreamManager<T>>,
    pub(super) in_flight: Arc<InFlightRegistry>,
    pub(super) config: McpMuxConfig,
}

/// Pure-protocol 1:N Streamable HTTP MCP multiplexer.
///
/// Cheaply [`Clone`]able (`Arc`-backed) and completely free of secrets, crypto,
/// OAuth logic, and disk persistence (`M1`).
pub struct McpMux<T> {
    pub(super) inner: Arc<MuxInner<T>>,
}

impl<T> Clone for McpMux<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T: UpstreamTransport + 'static> McpMux<T> {
    /// Creates a new [`McpMux`] with default [`McpMuxConfig`].
    ///
    /// Upstreams are deduplicated and stored in deterministic sorted [`UpstreamId`] order.
    #[must_use]
    pub fn new(upstreams: impl IntoIterator<Item = UpstreamId>, transport: T) -> Self {
        Self::with_config(upstreams, transport, McpMuxConfig::default())
    }

    /// Creates a new [`McpMux`] with explicit [`McpMuxConfig`].
    #[must_use]
    pub fn with_config(
        upstreams: impl IntoIterator<Item = UpstreamId>,
        transport: T,
        mut config: McpMuxConfig,
    ) -> Self {
        // Clamp pagination bound to 1..=MAX_PAGINATION_PAGES to enforce M8.
        config.max_pagination_pages = config.max_pagination_pages.clamp(1, MAX_PAGINATION_PAGES);
        let ordered: Vec<UpstreamId> = upstreams
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let transport = Arc::new(transport);
        let manager = Arc::new(UpstreamManager::new(
            transport,
            &ordered,
            config.max_upstream_response_bytes,
            config.server_info.name.clone(),
            config.server_info.version.clone(),
        ));
        Self {
            inner: Arc::new(MuxInner {
                upstreams: ordered,
                manager,
                in_flight: InFlightRegistry::new(),
                config,
            }),
        }
    }

    /// Returns the sorted list of upstream IDs managed by this endpoint.
    #[must_use]
    pub fn upstreams(&self) -> &[UpstreamId] {
        &self.inner.upstreams
    }

    /// Handles a single Streamable HTTP MCP request for an already-authenticated `caller`.
    pub async fn handle(&self, caller: &CallerId, req: Request<MuxBody>) -> Response<MuxBody> {
        // 1. Only POST is allowed on Streamable HTTP MCP (GET/DELETE -> 405, M11).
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
            self.inner.config.max_request_body_bytes,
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

        // 5. Validate headers, protocol version, and _meta (M6, M12).
        let client_proto = match self.validate_envelope(&headers, method, params, &id_opt) {
            Ok(proto) => proto,
            Err(resp) => return resp,
        };

        // 6. Notifications (no id).
        let Some(req_id) = id_opt else {
            return self.handle_notification(caller, method, params).await;
        };

        let extra_headers = extract_mcp_param_headers(&headers);

        // 7. Dispatch requests by method.
        match method {
            "server/discover" => self.handle_discover(req_id, params).await,
            "initialize" => {
                if client_proto.is_2026() {
                    err_method_not_found(req_id, method)
                } else {
                    self.handle_initialize_2025(req_id, params).await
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
                self.handle_fan_out(
                    FanOutKind::Tools,
                    req_id,
                    params,
                    extra_headers,
                    client_proto,
                )
                .await
            }
            "prompts/list" => {
                self.handle_fan_out(
                    FanOutKind::Prompts,
                    req_id,
                    params,
                    extra_headers,
                    client_proto,
                )
                .await
            }
            "resources/list" => {
                self.handle_fan_out(
                    FanOutKind::Resources,
                    req_id,
                    params,
                    extra_headers,
                    client_proto,
                )
                .await
            }
            "resources/templates/list" => {
                self.handle_fan_out(
                    FanOutKind::ResourceTemplates,
                    req_id,
                    params,
                    extra_headers,
                    client_proto,
                )
                .await
            }
            "tasks/list" => {
                self.handle_fan_out(
                    FanOutKind::Tasks,
                    req_id,
                    params,
                    extra_headers,
                    client_proto,
                )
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
                    caller,
                    req_id,
                    method,
                    params,
                    extra_headers,
                    client_proto,
                )
                .await
            }
            "subscriptions/listen" => {
                handle_subscriptions_listen(
                    &self.inner.upstreams,
                    &self.inner.manager,
                    req_id,
                    params,
                    extra_headers,
                    SubscriptionListenConfig {
                        keepalive_interval: self.inner.config.keepalive_interval,
                        ack_timeout: self.inner.config.subscription_ack_timeout,
                        max_event_bytes: self.inner.config.max_upstream_response_bytes,
                    },
                )
                .await
            }
            _ => err_method_not_found(req_id, method),
        }
    }

    async fn handle_notification(
        &self,
        caller: &CallerId,
        method: &str,
        params: Option<&Value>,
    ) -> Response<MuxBody> {
        if method == "notifications/cancelled"
            && let Some(req_id) = params
                .and_then(Value::as_object)
                .and_then(|p| p.get("requestId"))
            && let Some((upstream, upstream_req_id)) = self.inner.in_flight.cancel(caller, req_id)
        {
            self.inner
                .manager
                .send_cancelled(&upstream, upstream_req_id)
                .await;
        }
        accepted_response()
    }
}
