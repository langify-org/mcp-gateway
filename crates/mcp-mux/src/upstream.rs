//! Per-upstream protocol generation bridge (`2026-07-28` vs `2025-xx`) (`M11`).
//!
//! - Auto-detects `2026-07-28` vs `2025-xx` per [`UpstreamId`].
//! - Falls back to `initialize` + `notifications/initialized` and caches `Mcp-Session-Id`
//!   in memory when an upstream does not support `server/discover`.
//! - Performs bounded 1x automatic re-`initialize` on HTTP `404` (session expiry).
//! - Decodes both `application/json` and `text/event-stream` upstream responses.

use std::collections::HashMap;
use std::sync::Arc;

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use serde_json::{Map, Value, json};
use tokio::sync::{Mutex, RwLock};

use crate::codec::UpstreamId;
use crate::headers::{
    MCP_METHOD, MCP_NAME, MCP_PROTOCOL_VERSION, MCP_SESSION_ID, encode_http_header_value,
    is_sse_content_type,
};
use crate::protocol::{
    ERR_HEADER_MISMATCH, ERR_METHOD_NOT_FOUND, ERR_MISSING_REQUIRED_CLIENT_CAPABILITY,
    ERR_UNSUPPORTED_PROTOCOL_VERSION, META_CLIENT_CAPABILITIES, META_CLIENT_INFO,
    META_PROTOCOL_VERSION, MuxBody, PROTOCOL_2025_11_25, PROTOCOL_2026_07_28,
    extract_string_error_detail, full_body,
};
use crate::sse::{BodyReadError, read_body_bounded, read_first_jsonrpc_from_sse};
use crate::transport::{TransportError, UpstreamTransport};

/// Cached `2025-xx` session state for a legacy upstream (RAM-only, never persisted).
#[derive(Debug, Clone)]
pub(crate) struct V2025Session {
    pub(crate) protocol_version: String,
    pub(crate) session_id: Option<String>,
    pub(crate) capabilities: Value,
    pub(crate) instructions: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) enum UpstreamMode {
    Unknown,
    V2026,
    V2025(V2025Session),
}

struct UpstreamSlot {
    mode: RwLock<UpstreamMode>,
    init_lock: Mutex<()>,
}

impl UpstreamSlot {
    fn new() -> Self {
        Self {
            mode: RwLock::new(UpstreamMode::Unknown),
            init_lock: Mutex::new(()),
        }
    }
}

/// Outbound RPC description before protocol-generation framing is applied.
#[derive(Debug, Clone)]
pub(crate) struct UpstreamRpcSpec {
    pub(crate) id: Value,
    pub(crate) method: String,
    pub(crate) params: Map<String, Value>,
    /// Unwrapped (upstream-local) `Mcp-Name` value for `tools/call`, `prompts/get`,
    /// or `resources/read` (already decoded via `QualifiedName` or `QualifiedUri`).
    pub(crate) mcp_name: Option<String>,
    /// Unrecognized `Mcp-Param-*` headers forwarded verbatim (`M6`).
    pub(crate) extra_headers: Vec<(HeaderName, HeaderValue)>,
}

/// Outcome of a `server/discover` probe on a single upstream.
#[derive(Debug)]
pub(crate) enum DiscoverOutcome {
    V2026(Value),
    V2025(V2025Session),
}

/// Outcome of a streamable upstream call (`dispatch_one`).
pub(crate) enum StreamableOutcome {
    /// Live `text/event-stream` response from the upstream (HTTP 200).
    Sse { response: Response<MuxBody> },
    /// Non-SSE HTTP response collected into bytes.
    Buffered { status: StatusCode, body: Bytes },
}

/// Error communicating with or decoding a single upstream.
#[derive(Debug, thiserror::Error)]
pub(crate) enum UpstreamCallError {
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
    #[error("body read error: {0}")]
    Body(#[from] BodyReadError),
    #[error("upstream returned HTTP {status}")]
    HttpStatus { status: StatusCode },
    #[error("upstream returned HTTP {status}: {detail}")]
    HttpError { status: StatusCode, detail: String },
    #[error("upstream returned invalid JSON-RPC payload")]
    InvalidJsonRpc,
    #[error("upstream returned JSON-RPC error {code}: {message}")]
    JsonRpcError { code: i64, message: String },
}

pub(crate) struct UpstreamManager<T> {
    transport: Arc<T>,
    slots: HashMap<UpstreamId, Arc<UpstreamSlot>>,
    max_response_bytes: usize,
    client_name: String,
    client_version: String,
}

impl<T: UpstreamTransport> UpstreamManager<T> {
    pub(crate) fn new(
        transport: Arc<T>,
        upstreams: &[UpstreamId],
        max_response_bytes: usize,
        client_name: String,
        client_version: String,
    ) -> Self {
        let mut slots = HashMap::with_capacity(upstreams.len());
        for u in upstreams {
            slots.insert(u.clone(), Arc::new(UpstreamSlot::new()));
        }
        Self {
            transport,
            slots,
            max_response_bytes,
            client_name,
            client_version,
        }
    }

    pub(crate) fn has_upstream(&self, upstream: &UpstreamId) -> bool {
        self.slots.contains_key(upstream)
    }

    pub(crate) async fn mode_of(&self, upstream: &UpstreamId) -> Option<UpstreamMode> {
        let slot = self.slots.get(upstream)?;
        Some(slot.mode.read().await.clone())
    }

    fn slot(&self, upstream: &UpstreamId) -> Result<&Arc<UpstreamSlot>, UpstreamCallError> {
        self.slots.get(upstream).ok_or_else(|| {
            UpstreamCallError::Transport(TransportError::UnknownUpstream(upstream.clone()))
        })
    }

    fn build_request_v2026(&self, spec: &UpstreamRpcSpec) -> Request<MuxBody> {
        let mut params = spec.params.clone();
        ensure_2026_meta(&mut params, &self.client_name, &self.client_version);

        let body_json = json!({
            "jsonrpc": "2.0",
            "id": spec.id,
            "method": spec.method,
            "params": Value::Object(params),
        });
        let bytes = serde_json::to_vec(&body_json).unwrap_or_else(|_| b"{}".to_vec());

        let mut builder = Request::builder()
            .method(Method::POST)
            .uri("/")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(MCP_PROTOCOL_VERSION, PROTOCOL_2026_07_28)
            .header(MCP_METHOD, spec.method.as_str());

        if let Some(ref name) = spec.mcp_name {
            builder = builder.header(MCP_NAME, encode_http_header_value(name));
        }
        for (k, v) in &spec.extra_headers {
            builder = builder.header(k.clone(), v.clone());
        }

        builder
            .body(full_body(bytes))
            .expect("valid upstream 2026 request")
    }

    fn build_request_v2025(
        &self,
        spec: &UpstreamRpcSpec,
        session: &V2025Session,
    ) -> Request<MuxBody> {
        // Keep params (including progressToken in _meta), strip 2026-only io.modelcontextprotocol/* keys.
        let mut params = spec.params.clone();
        if let Some(meta) = params.get_mut("_meta").and_then(Value::as_object_mut) {
            meta.retain(|k, _| !k.starts_with("io.modelcontextprotocol/"));
            if meta.is_empty() {
                params.remove("_meta");
            }
        }

        let mut body_obj = Map::new();
        body_obj.insert("jsonrpc".to_owned(), Value::String("2.0".to_owned()));
        body_obj.insert("id".to_owned(), spec.id.clone());
        body_obj.insert("method".to_owned(), Value::String(spec.method.clone()));
        if !params.is_empty() {
            body_obj.insert("params".to_owned(), Value::Object(params));
        }
        let bytes = serde_json::to_vec(&Value::Object(body_obj)).unwrap_or_else(|_| b"{}".to_vec());

        let mut builder = Request::builder()
            .method(Method::POST)
            .uri("/")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(MCP_PROTOCOL_VERSION, session.protocol_version.as_str());

        if let Some(ref sid) = session.session_id
            && let Ok(hv) = HeaderValue::from_str(sid)
        {
            builder = builder.header(MCP_SESSION_ID, hv);
        }
        for (k, v) in &spec.extra_headers {
            builder = builder.header(k.clone(), v.clone());
        }

        builder
            .body(full_body(bytes))
            .expect("valid upstream 2025 request")
    }

    /// Reads a JSON-RPC message from either `application/json` or `text/event-stream` (`M11`).
    async fn decode_jsonrpc_response(
        &self,
        resp: Response<MuxBody>,
    ) -> Result<(StatusCode, HeaderMap, Option<Value>), UpstreamCallError> {
        let status = resp.status();
        let headers = resp.headers().clone();
        let is_sse = is_sse_content_type(&headers);
        let body = resp.into_body();

        if is_sse {
            let msg = read_first_jsonrpc_from_sse(body, self.max_response_bytes).await?;
            Ok((status, headers, msg))
        } else {
            let bytes = read_body_bounded(body, self.max_response_bytes).await?;
            let msg = if bytes.is_empty() {
                None
            } else {
                serde_json::from_slice::<Value>(&bytes).ok()
            };
            Ok((status, headers, msg))
        }
    }

    /// Performs `2025-xx` `initialize` + `notifications/initialized` handshake on `upstream`,
    /// caching `Mcp-Session-Id` in memory (`M11`).
    ///
    /// If `expected_old_session` is `Some(old)`, skips re-initializing if another
    /// concurrent caller already updated the session to a different value.
    pub(crate) async fn initialize_v2025(
        &self,
        upstream: &UpstreamId,
        client_caps: Value,
        expected_old_session: Option<Option<String>>,
    ) -> Result<V2025Session, UpstreamCallError> {
        let slot = self.slot(upstream)?;
        let _guard = slot.init_lock.lock().await;

        // Avoid redundant re-init if another task already refreshed this session.
        if let Some(ref old_sid) = expected_old_session {
            let current = slot.mode.read().await;
            if let UpstreamMode::V2025(ref sess) = *current
                && &sess.session_id != old_sid
            {
                return Ok(sess.clone());
            }
        }

        let init_body = json!({
            "jsonrpc": "2.0",
            "id": "init-2025",
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_2025_11_25,
                "capabilities": client_caps,
                "clientInfo": {
                    "name": self.client_name,
                    "version": self.client_version,
                }
            }
        });
        let init_bytes = serde_json::to_vec(&init_body).unwrap_or_else(|_| b"{}".to_vec());
        let init_req = Request::builder()
            .method(Method::POST)
            .uri("/")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .body(full_body(init_bytes))
            .expect("valid 2025 initialize request");

        let resp = self.transport.send(upstream, init_req).await?;
        let (status, headers, msg) = self.decode_jsonrpc_response(resp).await?;

        if !status.is_success() {
            if let Some(detail) = msg.as_ref().and_then(extract_string_error_detail) {
                return Err(UpstreamCallError::HttpError { status, detail });
            }
            return Err(UpstreamCallError::HttpStatus { status });
        }

        let session_id = headers
            .get(MCP_SESSION_ID)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let val = msg.ok_or(UpstreamCallError::InvalidJsonRpc)?;
        if let Some(err) = val.get("error").and_then(Value::as_object) {
            let code = err.get("code").and_then(Value::as_i64).unwrap_or(-32603);
            let message = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("initialize failed")
                .to_owned();
            return Err(UpstreamCallError::JsonRpcError { code, message });
        }
        if let Some(detail) = extract_string_error_detail(&val) {
            return Err(UpstreamCallError::HttpError { status, detail });
        }

        let result = val.get("result").ok_or(UpstreamCallError::InvalidJsonRpc)?;
        let protocol_version = result
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or(PROTOCOL_2025_11_25)
            .to_owned();
        let capabilities = result
            .get("capabilities")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let instructions = result
            .get("instructions")
            .and_then(Value::as_str)
            .map(str::to_owned);

        // Send notifications/initialized
        let notif_body = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        let notif_bytes = serde_json::to_vec(&notif_body).unwrap_or_else(|_| b"{}".to_vec());
        let mut notif_builder = Request::builder()
            .method(Method::POST)
            .uri("/")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(MCP_PROTOCOL_VERSION, protocol_version.as_str());
        if let Some(ref sid) = session_id
            && let Ok(hv) = HeaderValue::from_str(sid)
        {
            notif_builder = notif_builder.header(MCP_SESSION_ID, hv);
        }
        let notif_req = notif_builder
            .body(full_body(notif_bytes))
            .expect("valid initialized notification");

        if let Ok(notif_resp) = self.transport.send(upstream, notif_req).await {
            // Drain/ignore small response body so connection can be reused cleanly.
            let _ = read_body_bounded(notif_resp.into_body(), 64 * 1024).await;
        }

        let session = V2025Session {
            protocol_version,
            session_id,
            capabilities,
            instructions,
        };
        *slot.mode.write().await = UpstreamMode::V2025(session.clone());
        Ok(session)
    }

    /// Probes a single upstream via `server/discover` (auto-falling back to `2025-xx`
    /// `initialize` + `notifications/initialized` on `-32601` / HTTP 400 / HTTP 404).
    pub(crate) async fn discover(
        &self,
        upstream: &UpstreamId,
        client_meta: &Map<String, Value>,
    ) -> Result<DiscoverOutcome, UpstreamCallError> {
        let slot = self.slot(upstream)?;
        let current = slot.mode.read().await.clone();

        if let UpstreamMode::V2025(sess) = current {
            return Ok(DiscoverOutcome::V2025(sess));
        }

        let mut params = Map::new();
        if !client_meta.is_empty() {
            params.insert("_meta".to_owned(), Value::Object(client_meta.clone()));
        }
        let spec = UpstreamRpcSpec {
            id: Value::String("discover".to_owned()),
            method: "server/discover".to_owned(),
            params,
            mcp_name: None,
            extra_headers: Vec::new(),
        };
        let req = self.build_request_v2026(&spec);
        let resp = self.transport.send(upstream, req).await?;
        let (status, _headers, msg) = self.decode_jsonrpc_response(resp).await?;

        let err_code = msg
            .as_ref()
            .and_then(|v| v.get("error"))
            .and_then(Value::as_object)
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64);

        if status.is_success()
            && let Some(ref val) = msg
            && let Some(result) = val.get("result")
        {
            *slot.mode.write().await = UpstreamMode::V2026;
            return Ok(DiscoverOutcome::V2026(result.clone()));
        }

        // Fallback to 2025-xx when server/discover is unsupported (-32601, -32022, 400, 404).
        let should_fallback = matches!(status, StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND)
            || matches!(
                err_code,
                Some(ERR_METHOD_NOT_FOUND | ERR_UNSUPPORTED_PROTOCOL_VERSION)
            );

        if should_fallback {
            let client_caps = client_meta
                .get(META_CLIENT_CAPABILITIES)
                .cloned()
                .unwrap_or_else(|| json!({}));
            let sess = self.initialize_v2025(upstream, client_caps, None).await?;
            return Ok(DiscoverOutcome::V2025(sess));
        }

        if let Some(code) = err_code {
            let message = msg
                .as_ref()
                .and_then(|v| v.get("error"))
                .and_then(Value::as_object)
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("upstream error")
                .to_owned();
            return Err(UpstreamCallError::JsonRpcError { code, message });
        }

        if let Some(detail) = msg.as_ref().and_then(extract_string_error_detail) {
            return Err(UpstreamCallError::HttpError { status, detail });
        }

        Err(UpstreamCallError::HttpStatus { status })
    }

    /// Sends a buffered JSON-RPC call (used for `fan_out` list methods), handling
    /// `2026-07-28` vs `2025-xx` detection, JSON & SSE decoding, and bounded 1x `404`
    /// session re-initialization (`M11`).
    pub(crate) async fn call_jsonrpc(
        &self,
        upstream: &UpstreamId,
        spec: &UpstreamRpcSpec,
    ) -> Result<Value, UpstreamCallError> {
        let slot = self.slot(upstream)?;
        let mode = slot.mode.read().await.clone();

        match mode {
            UpstreamMode::V2026 => {
                let req = self.build_request_v2026(spec);
                let resp = self.transport.send(upstream, req).await?;
                let (status, _headers, msg) = self.decode_jsonrpc_response(resp).await?;
                extract_result_or_error(status, msg)
            }
            UpstreamMode::V2025(sess) => self.call_jsonrpc_v2025(upstream, spec, sess).await,
            UpstreamMode::Unknown => {
                let req = self.build_request_v2026(spec);
                let resp = self.transport.send(upstream, req).await?;
                let (status, _headers, msg) = self.decode_jsonrpc_response(resp).await?;
                if status.is_success()
                    && let Some(ref val) = msg
                    && val.get("result").is_some()
                {
                    *slot.mode.write().await = UpstreamMode::V2026;
                    return extract_result_or_error(status, msg);
                }

                if should_probe_legacy_generation(status, msg.as_ref()) {
                    let meta = spec
                        .params
                        .get("_meta")
                        .and_then(Value::as_object)
                        .cloned()
                        .unwrap_or_default();
                    if let Ok(DiscoverOutcome::V2025(sess)) = self.discover(upstream, &meta).await {
                        return self.call_jsonrpc_v2025(upstream, spec, sess).await;
                    }
                }
                extract_result_or_error(status, msg)
            }
        }
    }

    async fn call_jsonrpc_v2025(
        &self,
        upstream: &UpstreamId,
        spec: &UpstreamRpcSpec,
        sess: V2025Session,
    ) -> Result<Value, UpstreamCallError> {
        let req = self.build_request_v2025(spec, &sess);
        let resp = self.transport.send(upstream, req).await?;
        if resp.status() == StatusCode::NOT_FOUND {
            // Drain body, re-initialize ONCE, and retry (M11).
            let _ = read_body_bounded(resp.into_body(), 64 * 1024).await;
            let client_caps = spec
                .params
                .get("_meta")
                .and_then(|m| m.get(META_CLIENT_CAPABILITIES))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let refreshed = self
                .initialize_v2025(upstream, client_caps, Some(sess.session_id))
                .await?;
            let retry_req = self.build_request_v2025(spec, &refreshed);
            let retry_resp = self.transport.send(upstream, retry_req).await?;
            let (status, _headers, msg) = self.decode_jsonrpc_response(retry_resp).await?;
            return extract_result_or_error(status, msg);
        }
        let (status, _headers, msg) = self.decode_jsonrpc_response(resp).await?;
        extract_result_or_error(status, msg)
    }

    /// Sends a streamable single-upstream call (`dispatch_one`), preserving live SSE
    /// responses while supporting `2025-xx` auto-fallback and bounded 1x `404` re-init (`M11`).
    pub(crate) async fn call_streamable(
        &self,
        upstream: &UpstreamId,
        spec: &UpstreamRpcSpec,
    ) -> Result<StreamableOutcome, UpstreamCallError> {
        let slot = self.slot(upstream)?;
        let mode = slot.mode.read().await.clone();

        match mode {
            UpstreamMode::V2026 => {
                let req = self.build_request_v2026(spec);
                let resp = self.transport.send(upstream, req).await?;
                self.classify_streamable_response(resp).await
            }
            UpstreamMode::V2025(sess) => self.call_streamable_v2025(upstream, spec, sess).await,
            UpstreamMode::Unknown => {
                let req = self.build_request_v2026(spec);
                let resp = self.transport.send(upstream, req).await?;
                if resp.status().is_success() && is_sse_content_type(resp.headers()) {
                    *slot.mode.write().await = UpstreamMode::V2026;
                    return Ok(StreamableOutcome::Sse { response: resp });
                }

                let status = resp.status();
                let body = read_body_bounded(resp.into_body(), self.max_response_bytes).await?;
                let parsed = serde_json::from_slice::<Value>(&body).ok();

                if status.is_success() && parsed.as_ref().is_some_and(|v| v.get("result").is_some())
                {
                    *slot.mode.write().await = UpstreamMode::V2026;
                    return Ok(StreamableOutcome::Buffered { status, body });
                }

                if should_probe_legacy_generation(status, parsed.as_ref()) {
                    let meta = spec
                        .params
                        .get("_meta")
                        .and_then(Value::as_object)
                        .cloned()
                        .unwrap_or_default();
                    if let Ok(DiscoverOutcome::V2025(sess)) = self.discover(upstream, &meta).await {
                        return self.call_streamable_v2025(upstream, spec, sess).await;
                    }
                }

                Ok(StreamableOutcome::Buffered { status, body })
            }
        }
    }

    async fn call_streamable_v2025(
        &self,
        upstream: &UpstreamId,
        spec: &UpstreamRpcSpec,
        sess: V2025Session,
    ) -> Result<StreamableOutcome, UpstreamCallError> {
        let req = self.build_request_v2025(spec, &sess);
        let resp = self.transport.send(upstream, req).await?;
        if resp.status() == StatusCode::NOT_FOUND {
            // Bounded 1x re-initialize on expired 2025-xx session (M11).
            let _ = read_body_bounded(resp.into_body(), 64 * 1024).await;
            let client_caps = spec
                .params
                .get("_meta")
                .and_then(|m| m.get(META_CLIENT_CAPABILITIES))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let refreshed = self
                .initialize_v2025(upstream, client_caps, Some(sess.session_id))
                .await?;
            let retry_req = self.build_request_v2025(spec, &refreshed);
            let retry_resp = self.transport.send(upstream, retry_req).await?;
            return self.classify_streamable_response(retry_resp).await;
        }
        self.classify_streamable_response(resp).await
    }

    async fn classify_streamable_response(
        &self,
        resp: Response<MuxBody>,
    ) -> Result<StreamableOutcome, UpstreamCallError> {
        if resp.status().is_success() && is_sse_content_type(resp.headers()) {
            return Ok(StreamableOutcome::Sse { response: resp });
        }
        let status = resp.status();
        let body = read_body_bounded(resp.into_body(), self.max_response_bytes).await?;
        Ok(StreamableOutcome::Buffered { status, body })
    }

    /// Opens a `2026-07-28` `subscriptions/listen` SSE stream on a single upstream.
    pub(crate) async fn open_subscription(
        &self,
        upstream: &UpstreamId,
        spec: &UpstreamRpcSpec,
    ) -> Result<Response<MuxBody>, UpstreamCallError> {
        let req = self.build_request_v2026(spec);
        let resp = self.transport.send(upstream, req).await?;
        Ok(resp)
    }

    /// Best-effort forwarding of `notifications/cancelled` to a specific upstream (`M10`).
    pub(crate) async fn send_cancelled(&self, upstream: &UpstreamId, request_id: Value) {
        let Some(slot) = self.slots.get(upstream) else {
            return;
        };
        let mode = slot.mode.read().await.clone();
        let body_json = json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {
                "requestId": request_id,
            }
        });
        let bytes = serde_json::to_vec(&body_json).unwrap_or_else(|_| b"{}".to_vec());

        let mut builder = Request::builder()
            .method(Method::POST)
            .uri("/")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream");

        match mode {
            UpstreamMode::V2025(ref sess) => {
                builder = builder.header(MCP_PROTOCOL_VERSION, sess.protocol_version.as_str());
                if let Some(ref sid) = sess.session_id
                    && let Ok(hv) = HeaderValue::from_str(sid)
                {
                    builder = builder.header(MCP_SESSION_ID, hv);
                }
            }
            UpstreamMode::V2026 | UpstreamMode::Unknown => {
                builder = builder
                    .header(MCP_PROTOCOL_VERSION, PROTOCOL_2026_07_28)
                    .header(MCP_METHOD, "notifications/cancelled");
            }
        }

        let req = builder
            .body(full_body(bytes))
            .expect("valid cancel notification request");
        let _ = self.transport.send(upstream, req).await;
    }
}

fn ensure_2026_meta(params: &mut Map<String, Value>, client_name: &str, client_version: &str) {
    let meta_val = params
        .entry("_meta")
        .or_insert_with(|| Value::Object(Map::new()));
    if !meta_val.is_object() {
        *meta_val = Value::Object(Map::new());
    }
    if let Some(meta) = meta_val.as_object_mut() {
        meta.insert(
            META_PROTOCOL_VERSION.to_owned(),
            Value::String(PROTOCOL_2026_07_28.to_owned()),
        );
        meta.entry(META_CLIENT_CAPABILITIES.to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        meta.entry(META_CLIENT_INFO.to_owned()).or_insert_with(|| {
            json!({
                "name": client_name,
                "version": client_version,
            })
        });
    }
}

fn should_probe_legacy_generation(status: StatusCode, parsed: Option<&Value>) -> bool {
    let err_code = parsed
        .and_then(|v| v.get("error"))
        .and_then(Value::as_object)
        .and_then(|e| e.get("code"))
        .and_then(Value::as_i64);

    // Explicit 2026-07-28 client errors prove the upstream already speaks 2026-07-28.
    if matches!(
        err_code,
        Some(ERR_HEADER_MISMATCH | ERR_MISSING_REQUIRED_CLIENT_CAPABILITY)
    ) {
        return false;
    }

    matches!(status, StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND)
        || matches!(err_code, Some(ERR_UNSUPPORTED_PROTOCOL_VERSION))
}

fn extract_result_or_error(
    status: StatusCode,
    msg: Option<Value>,
) -> Result<Value, UpstreamCallError> {
    if let Some(val) = msg {
        if let Some(err) = val.get("error").and_then(Value::as_object) {
            let code = err.get("code").and_then(Value::as_i64).unwrap_or(-32603);
            let message = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("upstream JSON-RPC error")
                .to_owned();
            return Err(UpstreamCallError::JsonRpcError { code, message });
        }
        if let Some(detail) = extract_string_error_detail(&val) {
            return Err(UpstreamCallError::HttpError { status, detail });
        }
        if status.is_success()
            && let Some(result) = val.get("result")
        {
            return Ok(result.clone());
        }
    }
    if !status.is_success() {
        return Err(UpstreamCallError::HttpStatus { status });
    }
    Err(UpstreamCallError::InvalidJsonRpc)
}
