//! Protocol-dispatching upstream client coordinating `2026-07-28` native transport
//! with the isolated [`crate::compat2025`] driver and [`crate::runtime::MuxRuntimeState`].

use std::sync::Arc;

use bytes::Bytes;
use gateway_core::{TransportError, UpstreamId};
use http::header::{self, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use crate::compat2025::{
    ProbeLatch, ProtocolMode, ResolvedUpstream, UpstreamDriver, V2025Session,
    build_cancelled_v2025, build_request_v2025, decode_jsonrpc_error_object,
    decode_jsonrpc_response,
};
use crate::headers::{
    MCP_METHOD, MCP_NAME, MCP_PROTOCOL_VERSION, encode_http_header_value, is_sse_content_type,
};
use crate::mux::MuxConfigSnapshot;
use crate::protocol::{
    ERR_INTERNAL_ERROR, ERR_UPSTREAM_RETRYABLE, META_CLIENT_CAPABILITIES, META_CLIENT_INFO,
    META_PROTOCOL_VERSION, MuxBody, PROTOCOL_2026_07_28, full_body, jsonrpc_error_response,
    jsonrpc_error_response_with_headers, status_for_jsonrpc_error_code,
};
use crate::runtime::MuxRuntimeState;
use crate::sse::{BodyReadError, read_body_bounded};
use crate::transport::{UpstreamTransport, transport_error_response};

/// Outbound RPC description before protocol-generation framing is applied.
#[derive(Debug, Clone)]
pub(crate) struct UpstreamRpcSpec {
    pub(crate) method: String,
    pub(crate) params: Map<String, Value>,
    /// Unwrapped (upstream-local) `Mcp-Name` value for `tools/call`, `prompts/get`,
    /// or `resources/read` (already decoded via `QualifiedName` or `QualifiedUri`).
    pub(crate) mcp_name: Option<String>,
    /// Unrecognized `Mcp-Param-*` headers forwarded verbatim ONLY on `dispatch_one` (§4.2).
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
///
/// Transport-layer failures arrive exclusively as typed [`gateway_core::TransportError`]
/// (zero in-band JSON sniffing!).
#[derive(Debug, thiserror::Error)]
pub(crate) enum UpstreamCallError {
    #[error("{0}")]
    Transport(#[from] TransportError),
    #[error("body read error: {0}")]
    Body(#[from] BodyReadError),
    #[error("upstream returned HTTP {status}")]
    HttpStatus { status: StatusCode },
    #[error("upstream returned invalid JSON-RPC payload")]
    InvalidJsonRpc,
    #[error("upstream JSON-RPC response id mismatch (expected {expected}, got {got})")]
    ResponseIdMismatch { expected: u64, got: Value },
    #[error("upstream returned JSON-RPC error {code}: {message}")]
    JsonRpcError {
        code: i64,
        message: String,
        data: Option<Value>,
    },
    #[error("upstream protocol probe in temporary negative backoff")]
    ProbeBackoff { retry_after_secs: u64 },
}

impl UpstreamCallError {
    /// Converts this upstream error into a downstream HTTP JSON-RPC error response
    /// per `docs/design.ja.md` §4.5 (NEVER emits HTTP `401`).
    pub(crate) fn into_response(self, req_id: Value) -> Response<MuxBody> {
        match self {
            Self::Transport(ref err) => transport_error_response(req_id, err),
            Self::ProbeBackoff { retry_after_secs } => jsonrpc_error_response_with_headers(
                StatusCode::SERVICE_UNAVAILABLE,
                req_id,
                ERR_UPSTREAM_RETRYABLE,
                "upstream temporarily unavailable during protocol probe backoff",
                None,
                Some(retry_after_secs.max(1)),
            ),
            Self::JsonRpcError {
                code,
                message,
                data,
            } => {
                let status = status_for_jsonrpc_error_code(code, StatusCode::BAD_GATEWAY);
                jsonrpc_error_response(status, req_id, code, message, data)
            }
            Self::HttpStatus { status } => {
                let safe_status = if status == StatusCode::UNAUTHORIZED || status.is_success() {
                    StatusCode::BAD_GATEWAY
                } else {
                    status
                };
                jsonrpc_error_response(
                    safe_status,
                    req_id,
                    ERR_INTERNAL_ERROR,
                    format!("upstream returned HTTP {status}"),
                    None,
                )
            }
            Self::Body(e) => jsonrpc_error_response(
                StatusCode::BAD_GATEWAY,
                req_id,
                ERR_INTERNAL_ERROR,
                format!("upstream body read failed: {e}"),
                None,
            ),
            Self::InvalidJsonRpc => jsonrpc_error_response(
                StatusCode::BAD_GATEWAY,
                req_id,
                ERR_INTERNAL_ERROR,
                "upstream returned invalid JSON-RPC payload",
                None,
            ),
            Self::ResponseIdMismatch { expected, got } => jsonrpc_error_response(
                StatusCode::BAD_GATEWAY,
                req_id,
                ERR_INTERNAL_ERROR,
                format!("upstream JSON-RPC response id mismatch (expected {expected}, got {got})"),
                None,
            ),
        }
    }
}

/// Facade combining an immutable [`MuxConfigSnapshot`], shared [`MuxRuntimeState`],
/// and [`UpstreamTransport`].
pub(crate) struct UpstreamClient<T> {
    snapshot: Arc<MuxConfigSnapshot>,
    runtime: Arc<MuxRuntimeState>,
    transport: Arc<T>,
}

impl<T> Clone for UpstreamClient<T> {
    fn clone(&self) -> Self {
        Self {
            snapshot: Arc::clone(&self.snapshot),
            runtime: Arc::clone(&self.runtime),
            transport: Arc::clone(&self.transport),
        }
    }
}

impl<T: UpstreamTransport> UpstreamClient<T> {
    pub(crate) fn new(
        snapshot: Arc<MuxConfigSnapshot>,
        runtime: Arc<MuxRuntimeState>,
        transport: Arc<T>,
    ) -> Self {
        Self {
            snapshot,
            runtime,
            transport,
        }
    }

    pub(crate) fn allocate_id(&self) -> u64 {
        self.runtime.allocate_upstream_id()
    }

    fn protocol_mode(&self, upstream: &UpstreamId) -> Result<ProtocolMode, UpstreamCallError> {
        self.snapshot.protocol_mode(upstream).ok_or_else(|| {
            UpstreamCallError::Transport(TransportError::Unreachable {
                upstream: upstream.clone(),
                detail: "unknown upstream".to_owned(),
            })
        })
    }

    fn driver_for(&self, mode: ProtocolMode) -> UpstreamDriver {
        UpstreamDriver::from_mode(
            mode,
            self.snapshot.config.auto_probe_compat_ttl,
            self.snapshot.config.auto_probe_negative_ttl,
        )
    }

    /// Returns `true` if `upstream` is pinned to `2025-11-25` or currently actively latched
    /// to `Compat2025` (so `subscriptions/listen` should skip it).
    pub(crate) async fn is_compat2025(&self, upstream: &UpstreamId) -> bool {
        match self.snapshot.protocol_mode(upstream) {
            Some(ProtocolMode::V2025_11_25) => true,
            Some(ProtocolMode::V2026_07_28) | None => false,
            Some(ProtocolMode::Auto) => {
                let slot = self.runtime.upstream_slot(upstream).await;
                slot.is_active_compat2025().await
            }
        }
    }

    fn build_request_v2026(&self, spec: &UpstreamRpcSpec, upstream_id: u64) -> Request<MuxBody> {
        let mut params = spec.params.clone();
        ensure_2026_meta(
            &mut params,
            &self.snapshot.config.server_info.name,
            &self.snapshot.config.server_info.version,
        );

        let body_json = json!({
            "jsonrpc": "2.0",
            "id": upstream_id,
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

    async fn resolve_driver(
        &self,
        upstream: &UpstreamId,
    ) -> Result<ResolvedUpstream, UpstreamCallError> {
        let mode = self.protocol_mode(upstream)?;
        match self.driver_for(mode) {
            UpstreamDriver::Native2026 => Ok(ResolvedUpstream::Native2026 {
                discover_result: None,
            }),
            UpstreamDriver::Compat2025 => {
                let slot = self.runtime.upstream_slot(upstream).await;
                let sess = slot
                    .ensure_compat2025_session(
                        &self.transport,
                        upstream,
                        || self.runtime.allocate_upstream_id(),
                        &self.snapshot.config.server_info.name,
                        &self.snapshot.config.server_info.version,
                        self.snapshot.config.max_upstream_response_bytes,
                        None,
                        None,
                    )
                    .await?;
                Ok(ResolvedUpstream::Compat2025(sess))
            }
            UpstreamDriver::AutoProbe {
                compat_ttl,
                negative_ttl,
            } => {
                let slot = self.runtime.upstream_slot(upstream).await;
                slot.resolve_auto(
                    &self.transport,
                    upstream,
                    || self.runtime.allocate_upstream_id(),
                    &self.snapshot.config.server_info.name,
                    &self.snapshot.config.server_info.version,
                    self.snapshot.config.max_upstream_response_bytes,
                    compat_ttl,
                    negative_ttl,
                )
                .await
            }
        }
    }

    /// Probes or discovers a single upstream (`server/discover` for `2026-07-28`,
    /// or `Compat2025` session summary).
    pub(crate) async fn discover(
        &self,
        upstream: &UpstreamId,
        client_meta: &Map<String, Value>,
    ) -> Result<DiscoverOutcome, UpstreamCallError> {
        match self.resolve_driver(upstream).await? {
            ResolvedUpstream::Compat2025(sess) => Ok(DiscoverOutcome::V2025(sess)),
            ResolvedUpstream::Native2026 {
                discover_result: Some(res),
            } => Ok(DiscoverOutcome::V2026(res)),
            ResolvedUpstream::Native2026 {
                discover_result: None,
            } => {
                let mut params = Map::new();
                if !client_meta.is_empty() {
                    params.insert("_meta".to_owned(), Value::Object(client_meta.clone()));
                }
                let spec = UpstreamRpcSpec {
                    method: "server/discover".to_owned(),
                    params,
                    mcp_name: None,
                    extra_headers: Vec::new(),
                };
                let upstream_id = self.allocate_id();
                let req = self.build_request_v2026(&spec, upstream_id);
                let resp = self.transport.send_rpc(upstream, req).await?;
                let (status, _headers, msg) =
                    decode_jsonrpc_response(resp, self.snapshot.config.max_upstream_response_bytes)
                        .await?;
                let result = extract_result_or_error(status, msg, upstream_id)?;
                Ok(DiscoverOutcome::V2026(result))
            }
        }
    }

    /// Sends a buffered JSON-RPC call (used for `fan_out` list methods) using a
    /// gateway-allocated monotonic `u64` `id` and verifying the response `id`.
    pub(crate) async fn call_jsonrpc(
        &self,
        upstream: &UpstreamId,
        spec: &UpstreamRpcSpec,
    ) -> Result<Value, UpstreamCallError> {
        let upstream_id = self.allocate_id();
        match self.resolve_driver(upstream).await? {
            ResolvedUpstream::Native2026 { .. } => {
                let req = self.build_request_v2026(spec, upstream_id);
                let resp = self.transport.send_rpc(upstream, req).await?;
                let (status, _headers, msg) =
                    decode_jsonrpc_response(resp, self.snapshot.config.max_upstream_response_bytes)
                        .await?;
                extract_result_or_error(status, msg, upstream_id)
            }
            ResolvedUpstream::Compat2025(sess) => {
                let resp = self
                    .send_v2025_with_reinit(upstream, spec, upstream_id, sess)
                    .await?;
                let (status, _headers, msg) =
                    decode_jsonrpc_response(resp, self.snapshot.config.max_upstream_response_bytes)
                        .await?;
                extract_result_or_error(status, msg, upstream_id)
            }
        }
    }

    /// Sends a `2025-xx` request with bounded 1× HTTP `404` drain -> `initialize` -> retry.
    async fn send_v2025_with_reinit(
        &self,
        upstream: &UpstreamId,
        spec: &UpstreamRpcSpec,
        upstream_id: u64,
        sess: V2025Session,
    ) -> Result<Response<MuxBody>, UpstreamCallError> {
        let req = build_request_v2025(spec, upstream_id, &sess);
        let resp = self.transport.send_rpc(upstream, req).await?;
        if resp.status() != StatusCode::NOT_FOUND {
            return Ok(resp);
        }

        // Drain body, re-initialize ONCE with fixed `{}` capabilities, and retry.
        let _ = read_body_bounded(resp.into_body(), 64 * 1024).await;
        let slot = self.runtime.upstream_slot(upstream).await;
        let mode = self.protocol_mode(upstream)?;
        let expires_at = match mode {
            ProtocolMode::Auto => Some(Instant::now() + self.snapshot.config.auto_probe_compat_ttl),
            ProtocolMode::V2025_11_25 | ProtocolMode::V2026_07_28 => None,
        };
        let refreshed = slot
            .ensure_compat2025_session(
                &self.transport,
                upstream,
                || self.runtime.allocate_upstream_id(),
                &self.snapshot.config.server_info.name,
                &self.snapshot.config.server_info.version,
                self.snapshot.config.max_upstream_response_bytes,
                expires_at,
                Some(&sess.session_id),
            )
            .await?;

        let retry_req = build_request_v2025(spec, upstream_id, &refreshed);
        Ok(self.transport.send_rpc(upstream, retry_req).await?)
    }

    /// Sends a streamable single-upstream call (`dispatch_one`) with caller-allocated
    /// monotonic `upstream_id`, preserving live SSE responses.
    pub(crate) async fn call_streamable(
        &self,
        upstream: &UpstreamId,
        spec: &UpstreamRpcSpec,
        upstream_id: u64,
    ) -> Result<StreamableOutcome, UpstreamCallError> {
        let resp = match self.resolve_driver(upstream).await? {
            ResolvedUpstream::Native2026 { .. } => {
                let req = self.build_request_v2026(spec, upstream_id);
                self.transport.send_rpc(upstream, req).await?
            }
            ResolvedUpstream::Compat2025(sess) => {
                self.send_v2025_with_reinit(upstream, spec, upstream_id, sess)
                    .await?
            }
        };

        if resp.status().is_success() && is_sse_content_type(resp.headers()) {
            return Ok(StreamableOutcome::Sse { response: resp });
        }
        let status = resp.status();
        let body = read_body_bounded(
            resp.into_body(),
            self.snapshot.config.max_upstream_response_bytes,
        )
        .await?;
        Ok(StreamableOutcome::Buffered { status, body })
    }

    /// Opens a `2026-07-28` `subscriptions/listen` SSE stream using [`UpstreamTransport::open_stream`].
    pub(crate) async fn open_subscription(
        &self,
        upstream: &UpstreamId,
        spec: &UpstreamRpcSpec,
    ) -> Result<Response<MuxBody>, UpstreamCallError> {
        let upstream_id = self.allocate_id();
        let req = self.build_request_v2026(spec, upstream_id);
        let resp = self.transport.open_stream(upstream, req).await?;
        Ok(resp)
    }

    /// Best-effort forwarding of `notifications/cancelled` carrying the gateway-allocated
    /// monotonic `u64` `upstream_request_id` (`M-10`, `MED-01`).
    pub(crate) async fn send_cancelled(&self, upstream: &UpstreamId, upstream_request_id: u64) {
        if !self.snapshot.has_upstream(upstream) {
            return;
        }
        let slot = self.runtime.upstream_slot(upstream).await;
        let latch = slot.snapshot_latch().await;

        let req = match latch {
            ProbeLatch::Compat2025 { ref session, .. } => {
                build_cancelled_v2025(session, upstream_request_id)
            }
            ProbeLatch::Native2026
            | ProbeLatch::Undetermined
            | ProbeLatch::NegativeBackoff { .. } => {
                let body_json = json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {
                        "requestId": upstream_request_id,
                    }
                });
                let bytes = serde_json::to_vec(&body_json).unwrap_or_else(|_| b"{}".to_vec());
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ACCEPT, "application/json, text/event-stream")
                    .header(MCP_PROTOCOL_VERSION, PROTOCOL_2026_07_28)
                    .header(MCP_METHOD, "notifications/cancelled")
                    .body(full_body(bytes))
                    .expect("valid cancel notification request")
            }
        };

        let _ = self.transport.send_rpc(upstream, req).await;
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

/// Checks whether a JSON-RPC response `id` matches the gateway-allocated `expected_id`.
pub(crate) fn jsonrpc_id_matches(got: Option<&Value>, expected_id: u64) -> bool {
    got.and_then(Value::as_u64) == Some(expected_id)
}

fn extract_result_or_error(
    status: StatusCode,
    msg: Option<Value>,
    expected_id: u64,
) -> Result<Value, UpstreamCallError> {
    if let Some(val) = msg {
        if let Some(err) = decode_jsonrpc_error_object(&val, "upstream JSON-RPC error") {
            if let Some(id_val) = val.get("id")
                && !id_val.is_null()
                && !jsonrpc_id_matches(Some(id_val), expected_id)
            {
                return Err(UpstreamCallError::ResponseIdMismatch {
                    expected: expected_id,
                    got: id_val.clone(),
                });
            }
            return Err(err);
        }
        if status.is_success()
            && let Some(result) = val.get("result")
        {
            if !jsonrpc_id_matches(val.get("id"), expected_id) {
                return Err(UpstreamCallError::ResponseIdMismatch {
                    expected: expected_id,
                    got: val.get("id").cloned().unwrap_or(Value::Null),
                });
            }
            return Ok(result.clone());
        }
    }
    if !status.is_success() {
        return Err(UpstreamCallError::HttpStatus { status });
    }
    Err(UpstreamCallError::InvalidJsonRpc)
}
