//! Single-upstream RPC routing (`dispatch_one`), live SSE pass-through, MRTR
//! non-cacheability, and caller-scoped cancellation (`M5`, `M6`, `M7`, `M10`, `M11`).

use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::{Response, StatusCode};
use http_body::Frame;
use http_body_util::BodyExt;
use serde_json::{Map, Value};
use tokio::sync::mpsc;

use crate::cache::is_mrtr_retry_request;
use crate::cancel::{CallerId, CancelHandle, InFlightGuard};
use crate::codec::{UpstreamId, decode_name, decode_uri};
use crate::headers::X_ACCEL_BUFFERING;
use crate::protocol::{
    ClientProtocol, ERR_INTERNAL_ERROR, ERR_REQUEST_CANCELLED, META_LOG_LEVEL, MuxBody,
    err_invalid_params, extract_string_error_detail, jsonrpc_error_response,
    jsonrpc_result_response, status_for_jsonrpc_error_code,
};
use crate::rewrite::{rewrite_notification, rewrite_single_response_result};
use crate::sse::{AbortOnDrop, SseParser, channel_body, format_sse_json};
use crate::transport::UpstreamTransport;
use crate::upstream::{StreamableOutcome, UpstreamCallError, UpstreamRpcSpec};

use super::McpMux;

struct DispatchContext {
    upstream: UpstreamId,
    method: String,
    req_id: Value,
    is_mrtr_retry: bool,
    client_proto: ClientProtocol,
    client_allows_log_messages: bool,
}

impl<T: UpstreamTransport + 'static> McpMux<T> {
    /// Routes a single-upstream RPC (`tools/call`, `prompts/get`, `resources/read`,
    /// `completion/complete`, `tasks/get|update|cancel|result`) (`M5`, `M6`, `M7`, `M10`, `M11`).
    pub(super) async fn handle_dispatch_one(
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

        let ctx = DispatchContext {
            upstream,
            method: method.to_owned(),
            req_id,
            is_mrtr_retry,
            client_proto,
            client_allows_log_messages,
        };

        let spec = UpstreamRpcSpec {
            id: ctx.req_id.clone(),
            method: ctx.method.clone(),
            params: unwrapped_params,
            mcp_name,
            extra_headers,
        };

        // Register in-flight request keyed by (CallerId, req_id) for caller-scoped cancellation (M10).
        let Some((in_flight_guard, cancel_handle)) = self.inner.in_flight.register(
            caller,
            &ctx.req_id,
            ctx.upstream.clone(),
            ctx.req_id.clone(),
        ) else {
            return err_invalid_params(ctx.req_id, "invalid JSON-RPC request id");
        };

        // Race upstream dispatch against caller-scoped cancellation (and HTTP future drop cancels directly).
        let call_outcome = tokio::select! {
            res = self.inner.manager.call_streamable(&ctx.upstream, &spec) => res,
            () = cancel_handle.cancelled() => {
                return jsonrpc_error_response(
                    StatusCode::REQUEST_TIMEOUT,
                    ctx.req_id,
                    ERR_REQUEST_CANCELLED,
                    "request cancelled",
                    None,
                );
            }
        };

        match call_outcome {
            Ok(StreamableOutcome::Sse { response }) => {
                // Live SSE pass-through (notifications/progress, notifications/message, final result).
                self.stream_upstream_sse(ctx, response, in_flight_guard, cancel_handle)
            }
            Ok(StreamableOutcome::Buffered { status, body }) => {
                drop(in_flight_guard);
                rewrite_buffered_single_response(&ctx, status, &body)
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
                    ctx.req_id,
                    ERR_INTERNAL_ERROR,
                    format!("upstream request failed: {e}"),
                    None,
                )
            }
        }
    }

    fn stream_upstream_sse(
        &self,
        ctx: DispatchContext,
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
                            && ctx.client_proto.is_2026()
                            && !ctx.client_allows_log_messages
                        {
                            continue;
                        }
                        rewrite_notification(&ctx.upstream, &mut msg, None);
                        if tx
                            .send(Ok(Frame::data(format_sse_json(&msg))))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    } else if msg.get("id").is_some() {
                        if let Some(obj) = msg.as_object_mut() {
                            obj.insert("id".to_owned(), ctx.req_id.clone());
                            if let Some(result) = obj.get_mut("result") {
                                rewrite_single_response_result(
                                    &ctx.upstream,
                                    &ctx.method,
                                    ctx.is_mrtr_retry,
                                    ctx.client_proto,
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
}

fn rewrite_buffered_single_response(
    ctx: &DispatchContext,
    upstream_status: StatusCode,
    body: &[u8],
) -> Response<MuxBody> {
    let Ok(mut val) = serde_json::from_slice::<Value>(body) else {
        let status = if upstream_status.is_server_error() {
            upstream_status
        } else {
            StatusCode::BAD_GATEWAY
        };
        return jsonrpc_error_response(
            status,
            ctx.req_id.clone(),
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
        return jsonrpc_error_response(status, ctx.req_id.clone(), code, message, data);
    }

    if let Some(detail) = extract_string_error_detail(&val) {
        let status = if upstream_status.is_client_error() || upstream_status.is_server_error() {
            upstream_status
        } else {
            StatusCode::BAD_GATEWAY
        };
        return jsonrpc_error_response(
            status,
            ctx.req_id.clone(),
            ERR_INTERNAL_ERROR,
            detail,
            None,
        );
    }

    if let Some(result) = val.get_mut("result") {
        let no_store = rewrite_single_response_result(
            &ctx.upstream,
            &ctx.method,
            ctx.is_mrtr_retry,
            ctx.client_proto,
            result,
        );
        return jsonrpc_result_response(StatusCode::OK, &ctx.req_id, result.take(), no_store);
    }

    jsonrpc_error_response(
        StatusCode::BAD_GATEWAY,
        ctx.req_id.clone(),
        ERR_INTERNAL_ERROR,
        "upstream JSON-RPC response contained neither result nor error",
        None,
    )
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
