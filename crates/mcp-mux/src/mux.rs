//! Streamable HTTP 1:N MCP multiplexer (`McpMux<T>`).
//!
//! Coordinates:
//! - MCP `2026-07-28` header & `_meta` validation (`M6`, `M12`)
//! - `server/discover` parallel synthesis (`M7`, `M8`, `M11`)
//! - Bounded-pagination `fan_out` (`M7`, `M8`)
//! - Single-upstream `dispatch_one` with live SSE pass-through, MRTR non-cacheability,
//!   and caller-scoped cancellation (`M5`, `M6`, `M7`, `M10`, `M11`)
//! - `subscriptions/listen` (`M9`)
//! - Downstream `2025-xx` stateless compatibility adapter (`M11`)

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::BodyExt;
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tracing::warn;

use crate::cache::{CacheHint, CacheScope, is_mrtr_retry_request};
use crate::cancel::{CallerId, CancelHandle, InFlightGuard, InFlightRegistry};
use crate::codec::{UpstreamId, decode_name, decode_uri, encode_name, encode_uri};
use crate::headers::{
    MCP_METHOD, MCP_NAME, MCP_PROTOCOL_VERSION, X_ACCEL_BUFFERING, decode_http_header_value,
    expected_mcp_name_from_params, extract_mcp_param_headers, is_json_content_type,
    method_uses_mcp_name,
};
use crate::protocol::{
    ClientProtocol, ERR_INTERNAL_ERROR, ERR_INVALID_REQUEST, ERR_PARSE_ERROR,
    META_CLIENT_CAPABILITIES, META_LOG_LEVEL, META_PROTOCOL_VERSION, META_SERVER_INFO, MuxBody,
    PROTOCOL_2025_03_26, PROTOCOL_2025_11_25, SUPPORTED_VERSIONS, accepted_response,
    client_capabilities_satisfy, err_header_mismatch, err_invalid_params, err_method_not_allowed,
    err_method_not_found, err_missing_required_client_capability, err_unsupported_protocol_version,
    extract_string_error_detail, jsonrpc_error_response, jsonrpc_result_response,
    merge_capabilities, status_for_jsonrpc_error_code,
};
use crate::rewrite::{rewrite_notification, rewrite_single_response_result};
use crate::sse::{
    AbortOnDrop, BodyReadError, SseParser, channel_body, format_sse_json, read_body_bounded,
};
use crate::subscriptions::handle_subscriptions_listen;
use crate::transport::UpstreamTransport;
use crate::upstream::{
    DiscoverOutcome, StreamableOutcome, UpstreamCallError, UpstreamManager, UpstreamRpcSpec,
};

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

struct MuxInner<T> {
    upstreams: Vec<UpstreamId>,
    manager: Arc<UpstreamManager<T>>,
    in_flight: Arc<InFlightRegistry>,
    config: McpMuxConfig,
}

/// Pure-protocol 1:N Streamable HTTP MCP multiplexer.
///
/// Cheaply [`Clone`]able (`Arc`-backed) and completely free of secrets, crypto,
/// OAuth logic, and disk persistence (`M1`).
pub struct McpMux<T> {
    inner: Arc<MuxInner<T>>,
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
            "server/discover" => self.handle_discover(req_id, params, client_proto).await,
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
                    self.inner.config.keepalive_interval,
                    self.inner.config.subscription_ack_timeout,
                    self.inner.config.max_upstream_response_bytes,
                    None,
                )
                .await
            }
            _ => err_method_not_found(req_id, method),
        }
    }

    fn validate_envelope(
        &self,
        headers: &http::HeaderMap,
        method: &str,
        params: Option<&Value>,
        id_opt: &Option<Value>,
    ) -> Result<ClientProtocol, Response<MuxBody>> {
        let err_id = id_opt.clone().unwrap_or(Value::Null);

        let header_version = match headers.get(MCP_PROTOCOL_VERSION) {
            Some(hv) => match hv.to_str() {
                Ok(s) => Some(s),
                Err(_) => {
                    return Err(err_header_mismatch(
                        err_id,
                        "MCP-Protocol-Version header is not valid ASCII",
                    ));
                }
            },
            None => None,
        };

        let header_method = match headers.get(MCP_METHOD) {
            Some(hv) => match hv.to_str() {
                Ok(s) => Some(s),
                Err(_) => {
                    return Err(err_header_mismatch(
                        err_id,
                        "Mcp-Method header is not valid ASCII",
                    ));
                }
            },
            None => None,
        };

        let header_name_raw = headers.get(MCP_NAME);

        let meta_obj = params
            .and_then(Value::as_object)
            .and_then(|p| p.get("_meta"))
            .and_then(Value::as_object);

        let body_version = meta_obj
            .and_then(|m| m.get(META_PROTOCOL_VERSION))
            .and_then(Value::as_str);

        // Determine protocol generation and validate header/body version consistency.
        let client_proto = match (header_version, body_version) {
            (Some(hv), Some(bv)) => {
                if hv != bv {
                    return Err(err_header_mismatch(
                        err_id,
                        format!(
                            "MCP-Protocol-Version header ({hv}) does not match params._meta protocolVersion ({bv})"
                        ),
                    ));
                }
                match ClientProtocol::parse(hv) {
                    Some(p) => p,
                    None => return Err(err_unsupported_protocol_version(err_id, hv)),
                }
            }
            (Some(hv), None) => match ClientProtocol::parse(hv) {
                None => return Err(err_unsupported_protocol_version(err_id, hv)),
                Some(ClientProtocol::V2026_07_28) => {
                    if id_opt.is_some() {
                        return Err(err_invalid_params(
                            err_id,
                            format!("missing required params._meta[\"{META_PROTOCOL_VERSION}\"]"),
                        ));
                    }
                    ClientProtocol::V2026_07_28
                }
                Some(v2025) => v2025,
            },
            (None, Some(bv)) => match ClientProtocol::parse(bv) {
                None => return Err(err_unsupported_protocol_version(err_id, bv)),
                Some(ClientProtocol::V2026_07_28) => {
                    return Err(err_header_mismatch(
                        err_id,
                        "missing required MCP-Protocol-Version header for 2026-07-28 request",
                    ));
                }
                Some(v2025) => v2025,
            },
            (None, None) => {
                if header_method.is_some() || header_name_raw.is_some() {
                    return Err(err_header_mismatch(
                        err_id,
                        "missing required MCP-Protocol-Version header",
                    ));
                }
                ClientProtocol::V2025(PROTOCOL_2025_03_26)
            }
        };

        if client_proto.is_2026() {
            // Mcp-Method MUST match JSON-RPC method (M6).
            if header_method != Some(method) {
                return Err(err_header_mismatch(
                    err_id,
                    format!(
                        "Mcp-Method header ({:?}) does not match body method ({method})",
                        header_method
                    ),
                ));
            }

            // Required _meta fields on 2026-07-28 requests (M12).
            if id_opt.is_some() {
                let Some(client_caps) = meta_obj
                    .and_then(|m| m.get(META_CLIENT_CAPABILITIES))
                    .and_then(Value::as_object)
                else {
                    return Err(err_invalid_params(
                        err_id,
                        format!(
                            "missing required params._meta[\"{META_CLIENT_CAPABILITIES}\"] object"
                        ),
                    ));
                };

                if let Some(ref req_caps) = self.inner.config.required_client_capabilities
                    && !client_capabilities_satisfy(client_caps, req_caps)
                {
                    return Err(err_missing_required_client_capability(
                        err_id,
                        Value::Object(req_caps.clone()),
                    ));
                }
            }

            // Mcp-Name MUST be present and match decoded body target ONLY for
            // tools/call (params.name), prompts/get (params.name), resources/read (params.uri) (M6).
            if method_uses_mcp_name(method) {
                let Some(expected) = expected_mcp_name_from_params(method, params) else {
                    return Err(err_invalid_params(
                        err_id,
                        format!("missing target parameter for {method}"),
                    ));
                };
                let Some(raw_name) = header_name_raw else {
                    return Err(err_header_mismatch(
                        err_id,
                        format!("missing required Mcp-Name header for {method}"),
                    ));
                };
                let decoded = decode_http_header_value(raw_name).map_err(|e| {
                    err_header_mismatch(err_id.clone(), format!("invalid Mcp-Name header: {e}"))
                })?;
                if decoded != expected {
                    return Err(err_header_mismatch(
                        err_id,
                        "Mcp-Name header does not match request body parameter",
                    ));
                }
            } else if header_name_raw.is_some() {
                return Err(err_header_mismatch(
                    err_id,
                    format!("unexpected Mcp-Name header for method {method}"),
                ));
            }
        } else {
            // 2025-xx compat: if Mcp-Method or Mcp-Name is explicitly provided, still enforce match.
            if let Some(hm) = header_method
                && hm != method
            {
                return Err(err_header_mismatch(
                    err_id,
                    format!("Mcp-Method header ({hm}) does not match body method ({method})"),
                ));
            }
            if let Some(raw_name) = header_name_raw
                && method_uses_mcp_name(method)
                && let Some(expected) = expected_mcp_name_from_params(method, params)
            {
                let decoded = decode_http_header_value(raw_name).map_err(|e| {
                    err_header_mismatch(err_id.clone(), format!("invalid Mcp-Name header: {e}"))
                })?;
                if decoded != expected {
                    return Err(err_header_mismatch(
                        err_id,
                        "Mcp-Name header does not match request body parameter",
                    ));
                }
            }
        }

        Ok(client_proto)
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

    /// Aggregates `server/discover` across all configured upstreams in parallel (`M7`, `M8`, `M11`).
    async fn handle_discover(
        &self,
        req_id: Value,
        params: Option<&Value>,
        _client_proto: ClientProtocol,
    ) -> Response<MuxBody> {
        let client_meta = params
            .and_then(Value::as_object)
            .and_then(|p| p.get("_meta"))
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();

        let (capabilities, instructions, hint) = self.aggregate_discover(&client_meta).await;

        let mut result = Map::new();
        result.insert(
            "resultType".to_owned(),
            Value::String("complete".to_owned()),
        );
        result.insert(
            "supportedVersions".to_owned(),
            Value::Array(
                SUPPORTED_VERSIONS
                    .iter()
                    .map(|v| Value::String((*v).to_owned()))
                    .collect(),
            ),
        );
        result.insert("capabilities".to_owned(), capabilities);
        if let Some(instr) = instructions {
            result.insert("instructions".to_owned(), Value::String(instr));
        }
        hint.apply_to_result(&mut result);
        result.insert(
            "_meta".to_owned(),
            json!({
                META_SERVER_INFO: {
                    "name": self.inner.config.server_info.name,
                    "version": self.inner.config.server_info.version,
                }
            }),
        );

        jsonrpc_result_response(StatusCode::OK, &req_id, Value::Object(result), false)
    }

    /// Downstream `2025-xx` stateless `initialize` adapter (`M11`).
    ///
    /// Never issues `Mcp-Session-Id`; forces `subscribe: false` and `listChanged: false`.
    async fn handle_initialize_2025(
        &self,
        req_id: Value,
        params: Option<&Value>,
    ) -> Response<MuxBody> {
        let requested_version = params
            .and_then(Value::as_object)
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str);

        let negotiated_version = match requested_version {
            Some(v) if matches!(ClientProtocol::parse(v), Some(ClientProtocol::V2025(_))) => v,
            _ => PROTOCOL_2025_11_25,
        };

        let mut client_meta = Map::new();
        if let Some(caps) = params
            .and_then(Value::as_object)
            .and_then(|p| p.get("capabilities"))
        {
            client_meta.insert(META_CLIENT_CAPABILITIES.to_owned(), caps.clone());
        }

        let (mut capabilities, instructions, _hint) = self.aggregate_discover(&client_meta).await;

        // Enforce stateless 2025-xx capability invariants: subscribe: false, listChanged: false (M11).
        if let Some(caps_obj) = capabilities.as_object_mut() {
            if let Some(tools) = caps_obj.get_mut("tools").and_then(Value::as_object_mut) {
                tools.insert("listChanged".to_owned(), Value::Bool(false));
            }
            if let Some(prompts) = caps_obj.get_mut("prompts").and_then(Value::as_object_mut) {
                prompts.insert("listChanged".to_owned(), Value::Bool(false));
            }
            let res_entry = caps_obj
                .entry("resources".to_owned())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(resources) = res_entry.as_object_mut() {
                resources.insert("subscribe".to_owned(), Value::Bool(false));
                resources.insert("listChanged".to_owned(), Value::Bool(false));
            }
        }

        let mut result = Map::new();
        result.insert(
            "protocolVersion".to_owned(),
            Value::String(negotiated_version.to_owned()),
        );
        result.insert("capabilities".to_owned(), capabilities);
        result.insert(
            "serverInfo".to_owned(),
            json!({
                "name": self.inner.config.server_info.name,
                "version": self.inner.config.server_info.version,
            }),
        );
        if let Some(instr) = instructions {
            result.insert("instructions".to_owned(), Value::String(instr));
        }

        // Explicitly NO Mcp-Session-Id header (stateless 2025-xx adapter).
        jsonrpc_result_response(StatusCode::OK, &req_id, Value::Object(result), false)
    }

    async fn aggregate_discover(
        &self,
        client_meta: &Map<String, Value>,
    ) -> (Value, Option<String>, CacheHint) {
        // JoinSet aborts all remaining upstream probes immediately if this request is dropped (M10).
        let mut tasks = JoinSet::new();
        for u in &self.inner.upstreams {
            let mgr = Arc::clone(&self.inner.manager);
            let upstream = u.clone();
            let meta = client_meta.clone();
            tasks.spawn(async move {
                let res = mgr.discover(&upstream, &meta).await;
                (upstream, res)
            });
        }

        let mut results = Vec::with_capacity(self.inner.upstreams.len());
        let mut had_failure = false;
        while let Some(res) = tasks.join_next().await {
            match res {
                Ok(item) => results.push(item),
                Err(_) => had_failure = true,
            }
        }
        // Sort by UpstreamId so merged capabilities and instructions are deterministic.
        results.sort_by(|(a, _), (b, _)| a.cmp(b));

        let mut merged_caps = Value::Object(Map::new());
        let mut instr_parts: Vec<String> = Vec::new();
        let mut hints: Vec<CacheHint> = Vec::new();

        for (upstream, outcome) in results {
            match outcome {
                Ok(DiscoverOutcome::V2026(res)) => {
                    if let Some(caps) = res.get("capabilities") {
                        merged_caps = merge_capabilities(&merged_caps, caps);
                    }
                    if let Some(text) = res.get("instructions").and_then(Value::as_str)
                        && !text.is_empty()
                    {
                        instr_parts.push(format!("[{upstream}]\n{text}"));
                    }
                    hints.push(CacheHint::from_result_value(&res));
                }
                Ok(DiscoverOutcome::V2025(sess)) => {
                    merged_caps = merge_capabilities(&merged_caps, &sess.capabilities);
                    if let Some(ref text) = sess.instructions
                        && !text.is_empty()
                    {
                        instr_parts.push(format!("[{upstream}]\n{text}"));
                    }
                    hints.push(CacheHint::CONSERVATIVE);
                }
                Err(e) => {
                    had_failure = true;
                    warn!(upstream = %upstream, error = %e, "upstream failed during server/discover");
                }
            }
        }

        let mut merged_hint = CacheHint::merge_all(hints);
        if had_failure {
            // Partial failure -> ttlMs = 0 so clients do not cache incomplete discovery.
            merged_hint.ttl_ms = 0;
        }
        let instructions = if instr_parts.is_empty() {
            None
        } else {
            Some(instr_parts.join("\n\n"))
        };

        (merged_caps, instructions, merged_hint)
    }

    /// Parallel list aggregation with bounded pagination (`MAX_PAGINATION_PAGES = 16`),
    /// deterministic sorting, partial-failure isolation, and cache-hint semilattice merge (`M7`, `M8`).
    async fn handle_fan_out(
        &self,
        kind: FanOutKind,
        req_id: Value,
        params: Option<&Value>,
        extra_headers: Vec<(HeaderName, HeaderValue)>,
        client_proto: ClientProtocol,
    ) -> Response<MuxBody> {
        let base_meta = params
            .and_then(Value::as_object)
            .and_then(|p| p.get("_meta"))
            .cloned();
        let max_pages = self.inner.config.max_pagination_pages;

        // JoinSet aborts all remaining upstream page fetches immediately if this request is dropped (M10).
        let mut tasks = JoinSet::new();
        for u in &self.inner.upstreams {
            let mgr = Arc::clone(&self.inner.manager);
            let upstream = u.clone();
            let meta = base_meta.clone();
            let extra = extra_headers.clone();
            let id_clone = req_id.clone();

            tasks.spawn(async move {
                fetch_upstream_pages(mgr, upstream, kind, id_clone, meta, extra, max_pages).await
            });
        }

        let mut all_items: Vec<(String, Value)> = Vec::new();
        let mut hints: Vec<CacheHint> = Vec::new();
        let mut had_failure = false;

        while let Some(res) = tasks.join_next().await {
            let Ok((upstream, outcome)) = res else {
                had_failure = true;
                continue;
            };
            match outcome {
                Ok((items, hint)) => {
                    all_items.extend(items);
                    hints.push(hint);
                }
                Err(e) => {
                    had_failure = true;
                    warn!(upstream = %upstream, method = kind.method(), error = %e, "upstream failed during fan_out");
                }
            }
        }

        // Deterministic sort by qualified primary key, breaking ties by canonical JSON string (M8).
        all_items.sort_by(|(ka, va), (kb, vb)| {
            ka.cmp(kb).then_with(|| {
                let sa = serde_json::to_string(va).unwrap_or_default();
                let sb = serde_json::to_string(vb).unwrap_or_default();
                sa.cmp(&sb)
            })
        });

        let items_json: Vec<Value> = all_items.into_iter().map(|(_, v)| v).collect();
        let mut merged_hint = CacheHint::merge_all(hints);
        if had_failure {
            merged_hint.ttl_ms = 0;
        }

        let mut result = Map::new();
        result.insert(kind.array_key().to_owned(), Value::Array(items_json));
        if client_proto.is_2026() {
            result.insert(
                "resultType".to_owned(),
                Value::String("complete".to_owned()),
            );
            merged_hint.apply_to_result(&mut result);
            result.insert(
                "_meta".to_owned(),
                json!({
                    META_SERVER_INFO: {
                        "name": self.inner.config.server_info.name,
                        "version": self.inner.config.server_info.version,
                    }
                }),
            );
        }

        jsonrpc_result_response(StatusCode::OK, &req_id, Value::Object(result), false)
    }

    /// Routes a single-upstream RPC (`tools/call`, `prompts/get`, `resources/read`,
    /// `completion/complete`, `tasks/get|update|cancel|result`) (`M5`, `M6`, `M7`, `M10`, `M11`).
    async fn handle_dispatch_one(
        &self,
        caller: &CallerId,
        req_id: Value,
        method: &str,
        params: Option<&Value>,
        extra_headers: Vec<(HeaderName, HeaderValue)>,
        client_proto: ClientProtocol,
    ) -> Response<MuxBody> {
        let is_mrtr_retry = is_mrtr_retry_request(params);
        let client_allows_log_messages = params
            .and_then(Value::as_object)
            .and_then(|p| p.get("_meta"))
            .and_then(Value::as_object)
            .is_some_and(|m| m.contains_key(META_LOG_LEVEL));

        let SingleTarget {
            upstream,
            params: unwrapped_params,
            mcp_name,
        } = match unwrap_single_target(method, params) {
            Ok(x) => x,
            Err(msg) => return err_invalid_params(req_id, msg),
        };

        if !self.inner.manager.has_upstream(&upstream) {
            return err_invalid_params(req_id, format!("unknown upstream: {upstream}"));
        }

        let spec = UpstreamRpcSpec {
            id: req_id.clone(),
            method: method.to_owned(),
            params: unwrapped_params,
            mcp_name,
            extra_headers,
        };

        // Register in-flight request keyed by (CallerId, req_id) for caller-scoped cancellation (M10).
        let Some((in_flight_guard, cancel_handle)) =
            self.inner
                .in_flight
                .register(caller, &req_id, upstream.clone(), req_id.clone())
        else {
            return err_invalid_params(req_id, "invalid JSON-RPC request id");
        };

        // Race upstream dispatch against caller-scoped cancellation (and HTTP future drop cancels directly).
        let call_outcome = tokio::select! {
            res = self.inner.manager.call_streamable(&upstream, &spec) => res,
            () = cancel_handle.cancelled() => {
                return jsonrpc_error_response(
                    StatusCode::REQUEST_TIMEOUT,
                    req_id,
                    -32800,
                    "request cancelled",
                    None,
                );
            }
        };

        match call_outcome {
            Ok(StreamableOutcome::Sse { response }) => {
                // Live SSE pass-through (notifications/progress, notifications/message, final result).
                self.stream_upstream_sse(
                    upstream,
                    method.to_owned(),
                    req_id,
                    is_mrtr_retry,
                    client_proto,
                    client_allows_log_messages,
                    response,
                    in_flight_guard,
                    cancel_handle,
                )
            }
            Ok(StreamableOutcome::Buffered { status, body }) => {
                drop(in_flight_guard);
                self.rewrite_buffered_single_response(
                    &upstream,
                    method,
                    &req_id,
                    is_mrtr_retry,
                    client_proto,
                    status,
                    &body,
                )
            }
            Err(e) => {
                drop(in_flight_guard);
                let status = match e {
                    UpstreamCallError::HttpStatus { status }
                    | UpstreamCallError::HttpError { status, .. } => status,
                    _ => StatusCode::BAD_GATEWAY,
                };
                jsonrpc_error_response(
                    status,
                    req_id,
                    ERR_INTERNAL_ERROR,
                    format!("upstream request failed: {e}"),
                    None,
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn stream_upstream_sse(
        &self,
        upstream: UpstreamId,
        method: String,
        req_id: Value,
        is_mrtr_retry: bool,
        client_proto: ClientProtocol,
        client_allows_log_messages: bool,
        upstream_resp: Response<MuxBody>,
        in_flight_guard: InFlightGuard,
        cancel_handle: CancelHandle,
    ) -> Response<MuxBody> {
        let max_event_bytes = self.inner.config.max_upstream_response_bytes;
        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(32);

        let handle = tokio::spawn(async move {
            let mut body = upstream_resp.into_body();
            let mut parser = SseParser::new(max_event_bytes);

            loop {
                let frame_opt = tokio::select! {
                    f = body.frame() => f,
                    () = cancel_handle.cancelled() => return,
                };

                let Some(frame_res) = frame_opt else {
                    return;
                };
                let Ok(frame) = frame_res else {
                    return;
                };
                let Ok(data) = frame.into_data() else {
                    continue;
                };
                let Ok(events) = parser.push(&data) else {
                    return;
                };

                for ev in events {
                    let Ok(mut msg) = serde_json::from_str::<Value>(&ev.data) else {
                        continue;
                    };

                    if let Some(notif_method) = msg.get("method").and_then(Value::as_str) {
                        // MCP 2026-07-28: MUST NOT emit notifications/message if client omitted logLevel.
                        if notif_method == "notifications/message"
                            && client_proto.is_2026()
                            && !client_allows_log_messages
                        {
                            continue;
                        }
                        rewrite_notification(&upstream, &mut msg, None);
                        if tx
                            .send(Ok(Frame::data(format_sse_json(&msg))))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    } else if msg.get("id").is_some() {
                        if let Some(obj) = msg.as_object_mut() {
                            obj.insert("id".to_owned(), req_id.clone());
                            if let Some(result) = obj.get_mut("result") {
                                rewrite_single_response_result(
                                    &upstream,
                                    &method,
                                    is_mrtr_retry,
                                    client_proto,
                                    result,
                                );
                            }
                        }
                        let _ = tx.send(Ok(Frame::data(format_sse_json(&msg)))).await;
                    }
                }
            }
        });

        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header(header::CACHE_CONTROL, "no-store")
            .header(X_ACCEL_BUFFERING, "no")
            .body(channel_body(
                rx,
                vec![AbortOnDrop(handle.abort_handle())],
                Some(in_flight_guard),
            ))
            .expect("static SSE response headers are valid")
    }

    #[allow(clippy::too_many_arguments)]
    fn rewrite_buffered_single_response(
        &self,
        upstream: &UpstreamId,
        method: &str,
        req_id: &Value,
        is_mrtr_retry: bool,
        client_proto: ClientProtocol,
        upstream_status: StatusCode,
        body: &[u8],
    ) -> Response<MuxBody> {
        let Ok(mut val) = serde_json::from_slice::<Value>(body) else {
            let status = if upstream_status.is_server_error()
                || upstream_status == StatusCode::SERVICE_UNAVAILABLE
            {
                upstream_status
            } else {
                StatusCode::BAD_GATEWAY
            };
            return jsonrpc_error_response(
                status,
                req_id.clone(),
                ERR_INTERNAL_ERROR,
                format!("upstream returned HTTP {upstream_status} without valid JSON-RPC body"),
                None,
            );
        };

        if let Some(err) = val.get("error").and_then(Value::as_object) {
            let code = err
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or(ERR_INTERNAL_ERROR);
            let message = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("upstream error")
                .to_owned();
            let data = err.get("data").cloned();
            let status = status_for_jsonrpc_error_code(code, upstream_status);
            return jsonrpc_error_response(status, req_id.clone(), code, message, data);
        }

        if let Some(detail) = extract_string_error_detail(&val) {
            let status = if upstream_status.is_client_error() || upstream_status.is_server_error() {
                upstream_status
            } else {
                StatusCode::BAD_GATEWAY
            };
            return jsonrpc_error_response(
                status,
                req_id.clone(),
                ERR_INTERNAL_ERROR,
                detail,
                None,
            );
        }

        if let Some(result) = val.get_mut("result") {
            let no_store = rewrite_single_response_result(
                upstream,
                method,
                is_mrtr_retry,
                client_proto,
                result,
            );
            return jsonrpc_result_response(StatusCode::OK, req_id, result.take(), no_store);
        }

        jsonrpc_error_response(
            StatusCode::BAD_GATEWAY,
            req_id.clone(),
            ERR_INTERNAL_ERROR,
            "upstream JSON-RPC response contained neither result nor error",
            None,
        )
    }
}

#[derive(Debug, Clone, Copy)]
enum FanOutKind {
    Tools,
    Prompts,
    Resources,
    ResourceTemplates,
    Tasks,
}

impl FanOutKind {
    const fn method(self) -> &'static str {
        match self {
            Self::Tools => "tools/list",
            Self::Prompts => "prompts/list",
            Self::Resources => "resources/list",
            Self::ResourceTemplates => "resources/templates/list",
            Self::Tasks => "tasks/list",
        }
    }

    const fn array_key(self) -> &'static str {
        match self {
            Self::Tools => "tools",
            Self::Prompts => "prompts",
            Self::Resources => "resources",
            Self::ResourceTemplates => "resourceTemplates",
            Self::Tasks => "tasks",
        }
    }

    fn rewrite_item(self, upstream: &UpstreamId, item: &mut Value) -> Option<String> {
        let obj = item.as_object_mut()?;
        match self {
            Self::Tools | Self::Prompts => {
                let name = obj.get("name")?.as_str()?;
                let encoded = encode_name(upstream, name);
                obj.insert("name".to_owned(), Value::String(encoded.clone()));
                Some(encoded)
            }
            Self::Resources => {
                let uri = obj.get("uri")?.as_str()?;
                let encoded = encode_uri(upstream, uri);
                obj.insert("uri".to_owned(), Value::String(encoded.clone()));
                Some(encoded)
            }
            Self::ResourceTemplates => {
                let tmpl = obj.get("uriTemplate")?.as_str()?;
                let encoded = encode_uri(upstream, tmpl);
                obj.insert("uriTemplate".to_owned(), Value::String(encoded.clone()));
                Some(encoded)
            }
            Self::Tasks => {
                let tid = obj.get("taskId")?.as_str()?;
                let encoded = encode_name(upstream, tid);
                obj.insert("taskId".to_owned(), Value::String(encoded.clone()));
                Some(encoded)
            }
        }
    }
}

async fn fetch_upstream_pages<T: UpstreamTransport>(
    manager: Arc<UpstreamManager<T>>,
    upstream: UpstreamId,
    kind: FanOutKind,
    req_id: Value,
    base_meta: Option<Value>,
    extra_headers: Vec<(HeaderName, HeaderValue)>,
    max_pages: usize,
) -> (
    UpstreamId,
    Result<(Vec<(String, Value)>, CacheHint), UpstreamCallError>,
) {
    let mut items: Vec<(String, Value)> = Vec::new();
    let mut hint_acc: Option<CacheHint> = None;
    let mut cursor: Option<String> = None;
    let mut seen_cursors: HashSet<String> = HashSet::new();

    for page in 0..max_pages {
        let mut params = Map::new();
        if let Some(ref c) = cursor {
            params.insert("cursor".to_owned(), Value::String(c.clone()));
        }
        if let Some(ref meta) = base_meta {
            params.insert("_meta".to_owned(), meta.clone());
        }

        let spec = UpstreamRpcSpec {
            id: req_id.clone(),
            method: kind.method().to_owned(),
            params,
            mcp_name: None,
            extra_headers: extra_headers.clone(),
        };

        let mut result = match manager.call_jsonrpc(&upstream, &spec).await {
            Ok(r) => r,
            Err(e) => return (upstream, Err(e)),
        };

        let page_hint = CacheHint::from_result_value(&result);
        hint_acc = Some(match hint_acc {
            Some(prev) => prev.merge(page_hint),
            None => page_hint,
        });

        if let Some(arr) = result
            .get_mut(kind.array_key())
            .and_then(Value::as_array_mut)
        {
            for mut item in arr.drain(..) {
                if let Some(key) = kind.rewrite_item(&upstream, &mut item) {
                    items.push((key, item));
                }
            }
        }

        let next_cursor = result
            .get("nextCursor")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        match next_cursor {
            Some(nc) => {
                if page + 1 >= max_pages {
                    warn!(
                        upstream = %upstream,
                        method = kind.method(),
                        max_pages,
                        "bounded pagination limit reached; truncating further pages"
                    );
                    break;
                }
                if !seen_cursors.insert(nc.clone()) {
                    warn!(
                        upstream = %upstream,
                        method = kind.method(),
                        "duplicate nextCursor cycle detected; stopping pagination"
                    );
                    break;
                }
                cursor = Some(nc);
            }
            None => break,
        }
    }

    let final_hint = hint_acc.unwrap_or(CacheHint {
        ttl_ms: 0,
        cache_scope: CacheScope::Private,
    });
    (upstream, Ok((items, final_hint)))
}

struct SingleTarget {
    upstream: UpstreamId,
    params: Map<String, Value>,
    mcp_name: Option<String>,
}

/// Decodes the qualified routing key for a single-upstream RPC and returns
/// [`SingleTarget`] (`M3`, `M4`, `M6`).
fn unwrap_single_target(method: &str, params: Option<&Value>) -> Result<SingleTarget, String> {
    let mut map = params
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(|| format!("missing params object for {method}"))?;

    match method {
        "tools/call" | "prompts/get" => {
            let qualified = map
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("missing string params.name for {method}"))?;
            let (u, inner) = decode_name(qualified)
                .ok_or_else(|| format!("invalid qualified name: {qualified}"))?;
            let inner_owned = inner.to_owned();
            map.insert("name".to_owned(), Value::String(inner_owned.clone()));
            Ok(SingleTarget {
                upstream: u,
                params: map,
                mcp_name: Some(inner_owned),
            })
        }
        "resources/read" => {
            // CRITICAL (M6): resources/read uses QualifiedUri for BOTH params.uri and Mcp-Name!
            let qualified = map
                .get("uri")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing string params.uri for resources/read".to_owned())?;
            let (u, inner) = decode_uri(qualified)
                .ok_or_else(|| format!("invalid qualified URI: {qualified}"))?;
            let inner_owned = inner.to_owned();
            map.insert("uri".to_owned(), Value::String(inner_owned.clone()));
            Ok(SingleTarget {
                upstream: u,
                params: map,
                mcp_name: Some(inner_owned),
            })
        }
        "completion/complete" => {
            let ref_obj = map
                .get_mut("ref")
                .and_then(Value::as_object_mut)
                .ok_or_else(|| "missing params.ref object for completion/complete".to_owned())?;
            let ref_type = ref_obj
                .get("type")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing params.ref.type".to_owned())?
                .to_owned();
            match ref_type.as_str() {
                "ref/prompt" => {
                    let qualified = ref_obj
                        .get("name")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "missing params.ref.name for ref/prompt".to_owned())?;
                    let (u, inner) = decode_name(qualified)
                        .ok_or_else(|| format!("invalid qualified prompt name: {qualified}"))?;
                    let inner_owned = inner.to_owned();
                    ref_obj.insert("name".to_owned(), Value::String(inner_owned));
                    Ok(SingleTarget {
                        upstream: u,
                        params: map,
                        mcp_name: None,
                    })
                }
                "ref/resource" => {
                    let qualified = ref_obj
                        .get("uri")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "missing params.ref.uri for ref/resource".to_owned())?;
                    let (u, inner) = decode_uri(qualified)
                        .ok_or_else(|| format!("invalid qualified resource URI: {qualified}"))?;
                    let inner_owned = inner.to_owned();
                    ref_obj.insert("uri".to_owned(), Value::String(inner_owned));
                    Ok(SingleTarget {
                        upstream: u,
                        params: map,
                        mcp_name: None,
                    })
                }
                other => Err(format!("unsupported completion ref.type: {other}")),
            }
        }
        "tasks/get" | "tasks/update" | "tasks/cancel" | "tasks/result" => {
            let qualified = map
                .get("taskId")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("missing string params.taskId for {method}"))?;
            let (u, inner) = decode_name(qualified)
                .ok_or_else(|| format!("invalid qualified taskId: {qualified}"))?;
            let inner_owned = inner.to_owned();
            map.insert("taskId".to_owned(), Value::String(inner_owned));
            Ok(SingleTarget {
                upstream: u,
                params: map,
                mcp_name: None,
            })
        }
        _ => Err(format!("unsupported single-target method: {method}")),
    }
}
