//! `Compat2025` upstream session driver (§4.4, `MED-01`).
//!
//! - Initializes shared upstream sessions with **fixed minimal gateway capabilities `{}`**
//!   (zero `elicitation`/`sampling`/`roots`), eliminating server-initiated SSE requests.
//! - Uses gateway-allocated monotonic `u64` JSON-RPC `id`s (never caller-supplied IDs).
//! - Performs bounded 1× automatic re-`initialize` on HTTP `404` session expiry.
//! - Decodes both `application/json` and `text/event-stream` upstream responses.

use std::sync::Arc;

use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use serde_json::{Map, Value, json};

use gateway_core::UpstreamId;

use crate::headers::{MCP_PROTOCOL_VERSION, MCP_SESSION_ID, is_sse_content_type};
use crate::protocol::{ERR_INTERNAL_ERROR, MuxBody, PROTOCOL_2025_11_25, full_body};
use crate::sse::{read_body_bounded, read_first_jsonrpc_from_sse};
use crate::transport::UpstreamTransport;
use crate::upstream::{UpstreamCallError, UpstreamRpcSpec};

/// Cached `2025-xx` session state for a legacy upstream (RAM-only, never persisted).
#[derive(Debug, Clone)]
pub(crate) struct V2025Session {
    pub(crate) protocol_version: String,
    pub(crate) session_id: Option<String>,
    pub(crate) capabilities: Value,
    pub(crate) instructions: Option<String>,
}

/// Builds a `2025-xx` upstream HTTP request using a gateway-allocated `u64` JSON-RPC `id`.
pub(crate) fn build_request_v2025(
    spec: &UpstreamRpcSpec,
    upstream_id: u64,
    session: &V2025Session,
) -> Request<MuxBody> {
    // Preserve params (including progressToken in _meta), strip 2026-only io.modelcontextprotocol/* keys.
    let mut params = spec.params.clone();
    if let Some(meta) = params.get_mut("_meta").and_then(Value::as_object_mut) {
        meta.retain(|k, _| !k.starts_with("io.modelcontextprotocol/"));
        if meta.is_empty() {
            params.remove("_meta");
        }
    }

    let mut body_obj = Map::new();
    body_obj.insert("jsonrpc".to_owned(), Value::String("2.0".to_owned()));
    body_obj.insert("id".to_owned(), Value::from(upstream_id));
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

/// Reads a JSON-RPC message from either `application/json` or `text/event-stream`.
pub(crate) async fn decode_jsonrpc_response(
    resp: Response<MuxBody>,
    max_response_bytes: usize,
) -> Result<(StatusCode, HeaderMap, Option<Value>), UpstreamCallError> {
    let status = resp.status();
    let headers = resp.headers().clone();
    let is_sse = is_sse_content_type(&headers);
    let body = resp.into_body();

    if is_sse {
        let msg = read_first_jsonrpc_from_sse(body, max_response_bytes).await?;
        Ok((status, headers, msg))
    } else {
        let bytes = read_body_bounded(body, max_response_bytes).await?;
        let msg = if bytes.is_empty() {
            None
        } else {
            serde_json::from_slice::<Value>(&bytes).ok()
        };
        Ok((status, headers, msg))
    }
}

/// Performs the `2025-xx` `initialize` + `notifications/initialized` handshake using
/// **fixed empty gateway capabilities `{}`** (zero `elicitation`/`sampling`/`roots`)
/// and a gateway-allocated monotonic `u64` JSON-RPC `id`.
pub(crate) async fn handshake_v2025<T: UpstreamTransport>(
    transport: &Arc<T>,
    upstream: &UpstreamId,
    init_req_id: u64,
    client_name: &str,
    client_version: &str,
    max_response_bytes: usize,
) -> Result<V2025Session, UpstreamCallError> {
    let init_body = json!({
        "jsonrpc": "2.0",
        "id": init_req_id,
        "method": "initialize",
        "params": {
            "protocolVersion": PROTOCOL_2025_11_25,
            "capabilities": {},
            "clientInfo": {
                "name": client_name,
                "version": client_version,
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

    let resp = transport.send_rpc(upstream, init_req).await?;
    let (status, headers, msg) = decode_jsonrpc_response(resp, max_response_bytes).await?;

    if !status.is_success() {
        if let Some(err) = msg
            .as_ref()
            .and_then(|val| decode_jsonrpc_error_object(val, "initialize failed"))
        {
            return Err(err);
        }
        return Err(UpstreamCallError::HttpStatus { status });
    }

    let session_id = headers
        .get(MCP_SESSION_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let val = msg.ok_or(UpstreamCallError::InvalidJsonRpc)?;
    if let Some(err) = decode_jsonrpc_error_object(&val, "initialize failed") {
        return Err(err);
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

    if let Ok(notif_resp) = transport.send_rpc(upstream, notif_req).await {
        let _ = read_body_bounded(notif_resp.into_body(), 64 * 1024).await;
    }

    Ok(V2025Session {
        protocol_version,
        session_id,
        capabilities,
        instructions,
    })
}

/// Builds a `notifications/cancelled` request targeting a `2025-xx` upstream with the
/// gateway-allocated `u64` upstream request ID.
pub(crate) fn build_cancelled_v2025(
    session: &V2025Session,
    upstream_request_id: u64,
) -> Request<MuxBody> {
    let body_json = json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": {
            "requestId": upstream_request_id,
        }
    });
    let bytes = serde_json::to_vec(&body_json).unwrap_or_else(|_| b"{}".to_vec());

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

    builder
        .body(full_body(bytes))
        .expect("valid 2025 cancel notification request")
}

/// Extracts strictly a JSON-RPC 2.0 `error` object (`{ code, message, data? }`).
///
/// Intentionally does NOT sniff non-JSON-RPC string `"error"` fields (e.g. `{"error":"needs_login"}`).
pub(crate) fn decode_jsonrpc_error_object(
    val: &Value,
    default_message: &str,
) -> Option<UpstreamCallError> {
    let err = val.get("error")?.as_object()?;
    let code = err
        .get("code")
        .and_then(Value::as_i64)
        .unwrap_or(ERR_INTERNAL_ERROR);
    let message = err
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or(default_message)
        .to_owned();
    let data = err.get("data").cloned();
    Some(UpstreamCallError::JsonRpcError {
        code,
        message,
        data,
    })
}
