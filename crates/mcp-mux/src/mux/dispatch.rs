//! Single-upstream RPC routing (`dispatch_one`), `ToolPolicy` authorization, strict SSE
//! frame validation & error handling (M-6), MRTR non-cacheability, and grant-scoped
//! cancellation (`M-10`, `MED-01`).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use gateway_core::{GrantId, UpstreamId};
use http::header::{self, HeaderName, HeaderValue};
use http::{Response, StatusCode};
use http_body::Frame;
use http_body_util::BodyExt;
use serde_json::{Map, Value};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tracing::warn;

use crate::cache::is_mrtr_retry_request;
use crate::codec::{decode_name, decode_uri};
use crate::headers::X_ACCEL_BUFFERING;
use crate::in_flight::{CancelHandle, InFlightGuard, InFlightLimitError};
use crate::policy::PolicyContext;
use crate::protocol::{
    ClientProtocol, ERR_INTERNAL_ERROR, ERR_POLICY_DENIED, ERR_REQUEST_CANCELLED,
    ERR_UPSTREAM_OVERLOADED, ERR_UPSTREAM_RETRYABLE, ERR_UPSTREAM_TIMEOUT, META_LOG_LEVEL, MuxBody,
    err_invalid_params, jsonrpc_error_response, jsonrpc_error_response_with_headers,
    jsonrpc_error_value, jsonrpc_result_response, status_for_jsonrpc_error_code,
};
use crate::rewrite::{
    extract_created_task_ids, rewrite_notification, rewrite_single_response_result,
};
use crate::runtime::MuxRuntimeState;
use crate::sse::{
    AbortOnDrop, DropCallback, SseJsonRpcEvent, SseParser, channel_body, classify_sse_jsonrpc,
    format_sse_json,
};
use crate::transport::{CallContext, UpstreamTransport};
use crate::upstream::{StreamableOutcome, UpstreamRpcSpec, jsonrpc_id_matches};

use super::McpMux;

struct DispatchContext {
    grant_id: GrantId,
    upstream: UpstreamId,
    method: String,
    req_id: Value,
    upstream_id: u64,
    is_mrtr_retry: bool,
    client_proto: ClientProtocol,
    client_allows_log_messages: bool,
}

#[derive(Clone)]
struct SharedInFlightGuard(Arc<Mutex<Option<InFlightGuard>>>);

impl SharedInFlightGuard {
    fn new(guard: InFlightGuard) -> Self {
        Self(Arc::new(Mutex::new(Some(guard))))
    }

    fn release(&self) {
        if let Some(mut g) = self.0.lock().unwrap_or_else(|e| e.into_inner()).take() {
            g.release();
        }
    }
}

impl<T: UpstreamTransport + 'static> McpMux<T> {
    /// Routes a single-upstream RPC (`tools/call`, `prompts/get`, `resources/read`,
    /// `completion/complete`, `tasks/get|update|cancel|result`) (§4.3).
    pub(super) async fn handle_dispatch_one(
        &self,
        ctx: &CallContext,
        req_id: Value,
        method: &str,
        params: Option<&Value>,
        extra_headers: Vec<(HeaderName, HeaderValue)>,
        client_proto: ClientProtocol,
    ) -> Response<MuxBody> {
        let sse_lifetime = ctx
            .remaining_lifetime()
            .min(self.inner.snapshot.config.max_rpc_sse_duration);
        let sse_deadline = Instant::now() + sse_lifetime;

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
            tool_name,
            task_id,
        } = match unwrap_single_target(method, params) {
            Ok(x) => x,
            Err(msg) => return err_invalid_params(req_id, msg),
        };

        if !self.inner.snapshot.has_upstream(&upstream) {
            return err_invalid_params(req_id, format!("unknown upstream: {upstream}"));
        }

        // SEC-M02: Enforce per-grant task ownership on tasks/get|result|update|cancel
        // BEFORE contacting upstream!
        if let Some(ref inner_task_id) = task_id
            && !self
                .inner
                .runtime
                .is_task_owner(&upstream, inner_task_id, &ctx.grant_id)
        {
            return err_invalid_params(req_id, "unknown or unauthorized taskId");
        }

        // Enforce ToolPolicy::authorize_call on tools/call BEFORE contacting upstream (§4.5).
        if let Some(ref inner_tool) = tool_name {
            let pctx = PolicyContext::from(ctx);
            if let Err(err) = self
                .inner
                .snapshot
                .config
                .tool_policy
                .authorize_call(&pctx, &upstream, inner_tool)
            {
                return jsonrpc_error_response(
                    StatusCode::FORBIDDEN,
                    req_id,
                    ERR_POLICY_DENIED,
                    err.to_string(),
                    None,
                );
            }
        }

        // Allocate a process-global monotonic u64 JSON-RPC id for this outbound call (MED-01, SEC-L05).
        let upstream_id = self.inner.client.allocate_id();

        let dispatch_ctx = DispatchContext {
            grant_id: ctx.grant_id.clone(),
            upstream,
            method: method.to_owned(),
            req_id,
            upstream_id,
            is_mrtr_retry,
            client_proto,
            client_allows_log_messages,
        };

        let spec = UpstreamRpcSpec {
            method: dispatch_ctx.method.clone(),
            params: unwrapped_params,
            mcp_name,
            extra_headers,
        };

        // Register in-flight request in bounded grant-scoped multimap (M-10).
        let (in_flight_guard, cancel_handle) = match self.inner.runtime.in_flight().register(
            &ctx.grant_id,
            &dispatch_ctx.req_id,
            dispatch_ctx.upstream.clone(),
            upstream_id,
        ) {
            Ok(pair) => pair,
            Err(InFlightLimitError::InvalidRequestId) => {
                return err_invalid_params(dispatch_ctx.req_id, "invalid JSON-RPC request id");
            }
            Err(
                e @ (InFlightLimitError::PerGrantLimitExceeded
                | InFlightLimitError::GlobalLimitExceeded),
            ) => {
                return jsonrpc_error_response_with_headers(
                    StatusCode::SERVICE_UNAVAILABLE,
                    dispatch_ctx.req_id,
                    ERR_UPSTREAM_OVERLOADED,
                    e.to_string(),
                    None,
                    Some(1),
                );
            }
        };

        // Race upstream dispatch against grant-scoped cancellation (HTTP future drop cancels directly).
        let call_outcome = tokio::select! {
            res = self.inner.client.call_streamable(&dispatch_ctx.upstream, &spec, upstream_id) => res,
            () = cancel_handle.cancelled() => {
                drop(in_flight_guard);
                return jsonrpc_error_response(
                    StatusCode::REQUEST_TIMEOUT,
                    dispatch_ctx.req_id,
                    ERR_REQUEST_CANCELLED,
                    "request cancelled",
                    None,
                );
            }
        };

        match call_outcome {
            Ok(StreamableOutcome::Sse { response }) => self.stream_upstream_sse(
                dispatch_ctx,
                response,
                in_flight_guard,
                cancel_handle,
                sse_deadline,
            ),
            Ok(StreamableOutcome::Buffered { status, body }) => {
                drop(in_flight_guard);
                rewrite_buffered_single_response(&dispatch_ctx, &self.inner.runtime, status, &body)
            }
            Err(e) => {
                drop(in_flight_guard);
                e.into_response(dispatch_ctx.req_id)
            }
        }
    }

    fn stream_upstream_sse(
        &self,
        ctx: DispatchContext,
        upstream_resp: Response<MuxBody>,
        in_flight_guard: InFlightGuard,
        cancel_handle: CancelHandle,
        sse_deadline: Instant,
    ) -> Response<MuxBody> {
        let max_event_bytes = self.inner.snapshot.config.max_upstream_response_bytes;
        let write_timeout = self.inner.snapshot.config.downstream_sse_write_timeout;
        let runtime = Arc::clone(&self.inner.runtime);
        let mut shutdown = runtime.shutdown_signal();
        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(32);
        let shared_guard = SharedInFlightGuard::new(in_flight_guard);
        let task_guard = shared_guard.clone();

        let handle = tokio::spawn(async move {
            struct GuardDrop(SharedInFlightGuard);
            impl Drop for GuardDrop {
                fn drop(&mut self) {
                    self.0.release();
                }
            }
            let _release_on_exit = GuardDrop(task_guard);

            let mut body = upstream_resp.into_body();
            let mut parser = SseParser::new(max_event_bytes);

            let emit_terminal_error = |tx: &mpsc::Sender<Result<Frame<Bytes>, std::io::Error>>,
                                       req_id: Value,
                                       code: i64,
                                       msg: String| {
                let err_val = jsonrpc_error_value(req_id, code, msg, None);
                let frame = format_sse_json(&err_val);
                let tx = tx.clone();
                async move {
                    let _ = send_sse_with_timeout(&tx, frame, write_timeout).await;
                }
            };

            let expiry = tokio::time::sleep_until(sse_deadline);
            tokio::pin!(expiry);

            loop {
                let frame_opt = tokio::select! {
                    biased;
                    () = shutdown.wait() => {
                        emit_terminal_error(
                            &tx,
                            ctx.req_id.clone(),
                            ERR_UPSTREAM_RETRYABLE,
                            "gateway shutting down before RPC SSE stream completed".to_owned(),
                        )
                        .await;
                        return;
                    }
                    () = &mut expiry => {
                        emit_terminal_error(
                            &tx,
                            ctx.req_id.clone(),
                            ERR_UPSTREAM_TIMEOUT,
                            "RPC SSE stream exceeded grant lifetime or maximum duration".to_owned(),
                        )
                        .await;
                        return;
                    }
                    () = cancel_handle.cancelled() => {
                        emit_terminal_error(
                            &tx,
                            ctx.req_id.clone(),
                            ERR_REQUEST_CANCELLED,
                            "request cancelled".to_owned(),
                        )
                        .await;
                        return;
                    }
                    f = body.frame() => f,
                };

                let Some(frame_res) = frame_opt else {
                    // Unexpected EOF BEFORE final JSON-RPC response -> emit terminal error SSE event!
                    emit_terminal_error(
                        &tx,
                        ctx.req_id.clone(),
                        ERR_INTERNAL_ERROR,
                        "upstream SSE stream closed before final JSON-RPC response".to_owned(),
                    )
                    .await;
                    return;
                };

                let frame = match frame_res {
                    Ok(f) => f,
                    Err(e) => {
                        let code = if e.kind() == std::io::ErrorKind::TimedOut {
                            ERR_UPSTREAM_TIMEOUT
                        } else {
                            ERR_INTERNAL_ERROR
                        };
                        emit_terminal_error(
                            &tx,
                            ctx.req_id.clone(),
                            code,
                            format!("upstream SSE stream I/O error: {e}"),
                        )
                        .await;
                        return;
                    }
                };

                let Ok(data) = frame.into_data() else {
                    continue;
                };

                let events = match parser.push(&data) {
                    Ok(evs) => evs,
                    Err(e) => {
                        emit_terminal_error(
                            &tx,
                            ctx.req_id.clone(),
                            ERR_INTERNAL_ERROR,
                            format!("upstream SSE frame error: {e}"),
                        )
                        .await;
                        return;
                    }
                };

                for ev in events {
                    match classify_sse_jsonrpc(&ev) {
                        // MAJ-01: Skip empty `data:` priming events cleanly (e.g. `id: 1\ndata:\n\n`).
                        SseJsonRpcEvent::Priming => continue,
                        SseJsonRpcEvent::Malformed(reason) => {
                            emit_terminal_error(
                                &tx,
                                ctx.req_id.clone(),
                                ERR_INTERNAL_ERROR,
                                reason.to_owned(),
                            )
                            .await;
                            return;
                        }
                        // M-6: Drop + log any frame having BOTH method and id (server-initiated request).
                        SseJsonRpcEvent::ServerRequest { method } => {
                            warn!(
                                upstream = %ctx.upstream,
                                method = %method,
                                "dropping server-initiated request on dispatch_one SSE stream"
                            );
                            continue;
                        }
                        SseJsonRpcEvent::Notification {
                            method: notif_method,
                            mut message,
                        } => {
                            // M-6: Drop + log forged notifications/subscriptions/acknowledged.
                            if notif_method == "notifications/subscriptions/acknowledged" {
                                warn!(
                                    upstream = %ctx.upstream,
                                    "dropping forged notifications/subscriptions/acknowledged on dispatch_one SSE"
                                );
                                continue;
                            }

                            // M-6: Strict notification allowlist: ONLY notifications/progress and notifications/message!
                            match notif_method.as_str() {
                                "notifications/progress" => {}
                                "notifications/message" => {
                                    // MCP 2026-07-28: MUST NOT emit notifications/message if client omitted logLevel.
                                    if ctx.client_proto.is_2026() && !ctx.client_allows_log_messages
                                    {
                                        continue;
                                    }
                                }
                                other => {
                                    warn!(
                                        upstream = %ctx.upstream,
                                        method = other,
                                        "dropping disallowed notification on dispatch_one SSE stream"
                                    );
                                    continue;
                                }
                            }

                            rewrite_notification(&ctx.upstream, &mut message, None);
                            if !send_sse_with_timeout(&tx, format_sse_json(&message), write_timeout)
                                .await
                            {
                                warn!(upstream = %ctx.upstream, "downstream SSE reader stalled on dispatch_one");
                                return;
                            }
                        }
                        SseJsonRpcEvent::Response {
                            mut message,
                            is_error,
                            ..
                        } => {
                            // M-6: Verify final JSON-RPC response id matches gateway-allocated upstream id!
                            let id_ok = if is_error && message.get("id").is_some_and(Value::is_null)
                            {
                                true
                            } else {
                                jsonrpc_id_matches(message.get("id"), ctx.upstream_id)
                            };
                            if !id_ok {
                                warn!(
                                    upstream = %ctx.upstream,
                                    expected = ctx.upstream_id,
                                    got = ?message.get("id"),
                                    "upstream SSE response id mismatch"
                                );
                                emit_terminal_error(
                                    &tx,
                                    ctx.req_id.clone(),
                                    ERR_INTERNAL_ERROR,
                                    "upstream JSON-RPC response id mismatch".to_owned(),
                                )
                                .await;
                                return;
                            }

                            if let Some(obj) = message.as_object_mut() {
                                obj.insert("id".to_owned(), ctx.req_id.clone());
                                if let Some(result) = obj.get_mut("result") {
                                    for inner_tid in extract_created_task_ids(result) {
                                        runtime.record_task_owner(
                                            ctx.upstream.clone(),
                                            inner_tid,
                                            &ctx.grant_id,
                                        );
                                    }
                                    rewrite_single_response_result(
                                        &ctx.upstream,
                                        &ctx.method,
                                        ctx.is_mrtr_retry,
                                        ctx.client_proto,
                                        result,
                                    );
                                }
                            }
                            let _ = send_sse_with_timeout(
                                &tx,
                                format_sse_json(&message),
                                write_timeout,
                            )
                            .await;
                            return;
                        }
                    }
                }
            }
        });

        let drop_guard = shared_guard;
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header(header::CACHE_CONTROL, "no-store")
            .header(X_ACCEL_BUFFERING, "no")
            .body(channel_body(
                rx,
                vec![AbortOnDrop(handle.abort_handle())],
                Some(DropCallback::new(move || drop_guard.release())),
            ))
            .expect("static SSE response headers are valid")
    }
}

async fn send_sse_with_timeout(
    tx: &mpsc::Sender<Result<Frame<Bytes>, std::io::Error>>,
    data: Bytes,
    timeout: Duration,
) -> bool {
    matches!(
        tokio::time::timeout(timeout, tx.send(Ok(Frame::data(data)))).await,
        Ok(Ok(()))
    )
}

fn rewrite_buffered_single_response(
    ctx: &DispatchContext,
    runtime: &MuxRuntimeState,
    upstream_status: StatusCode,
    body: &[u8],
) -> Response<MuxBody> {
    let safe_fallback_status = if upstream_status.is_server_error() {
        upstream_status
    } else {
        StatusCode::BAD_GATEWAY
    };

    let Ok(mut val) = serde_json::from_slice::<Value>(body) else {
        return jsonrpc_error_response(
            safe_fallback_status,
            ctx.req_id.clone(),
            ERR_INTERNAL_ERROR,
            format!("upstream returned HTTP {upstream_status} without valid JSON-RPC body"),
            None,
        );
    };

    if let Some(err) = val.get("error").and_then(Value::as_object) {
        if let Some(id_val) = val.get("id")
            && !id_val.is_null()
            && !jsonrpc_id_matches(Some(id_val), ctx.upstream_id)
        {
            return jsonrpc_error_response(
                StatusCode::BAD_GATEWAY,
                ctx.req_id.clone(),
                ERR_INTERNAL_ERROR,
                "upstream JSON-RPC error response id mismatch",
                None,
            );
        }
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

    if val.get("result").is_some() {
        if !jsonrpc_id_matches(val.get("id"), ctx.upstream_id) {
            return jsonrpc_error_response(
                StatusCode::BAD_GATEWAY,
                ctx.req_id.clone(),
                ERR_INTERNAL_ERROR,
                "upstream JSON-RPC response id mismatch",
                None,
            );
        }
        let result = val.get_mut("result").expect("checked is_some");
        for inner_tid in extract_created_task_ids(result) {
            runtime.record_task_owner(ctx.upstream.clone(), inner_tid, &ctx.grant_id);
        }
        let no_store = rewrite_single_response_result(
            &ctx.upstream,
            &ctx.method,
            ctx.is_mrtr_retry,
            ctx.client_proto,
            result,
        );
        return jsonrpc_result_response(StatusCode::OK, &ctx.req_id, result.take(), no_store);
    }

    // Zero JSON sniffing of non-JSON-RPC error envelopes (e.g. {"error":"needs_login"})!
    // Upstream auth/retryable/overload faults arrive strictly via gateway_core::TransportError.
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
    /// Upstream-local tool name when `method == "tools/call"` (for `ToolPolicy::authorize_call`).
    tool_name: Option<String>,
    /// Upstream-local task ID when `method` is `tasks/get|update|cancel|result` (`SEC-M02`).
    task_id: Option<String>,
}

/// Decodes the qualified routing key for a single-upstream RPC and returns [`SingleTarget`].
fn unwrap_single_target(method: &str, params: Option<&Value>) -> Result<SingleTarget, String> {
    let mut map = params
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(|| format!("missing params object for {method}"))?;

    match method {
        "tools/call" => {
            let qualified = map
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing string params.name for tools/call".to_owned())?;
            let (u, inner) = decode_name(qualified).ok_or_else(|| {
                format!(
                    "invalid qualified tool name {qualified:?}: expected '<upstream>__<tool_name>'"
                )
            })?;
            let inner_owned = inner.to_owned();
            map.insert("name".to_owned(), Value::String(inner_owned.clone()));
            Ok(SingleTarget {
                upstream: u,
                params: map,
                mcp_name: Some(inner_owned.clone()),
                tool_name: Some(inner_owned),
                task_id: None,
            })
        }
        "prompts/get" => {
            let qualified = map
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing string params.name for prompts/get".to_owned())?;
            let (u, inner) = decode_name(qualified).ok_or_else(|| {
                format!(
                    "invalid qualified prompt name {qualified:?}: expected '<upstream>__<prompt_name>'"
                )
            })?;
            let inner_owned = inner.to_owned();
            map.insert("name".to_owned(), Value::String(inner_owned.clone()));
            Ok(SingleTarget {
                upstream: u,
                params: map,
                mcp_name: Some(inner_owned),
                tool_name: None,
                task_id: None,
            })
        }
        "resources/read" => {
            // resources/read uses QualifiedUri for BOTH params.uri and Mcp-Name!
            let qualified = map
                .get("uri")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing string params.uri for resources/read".to_owned())?;
            let (u, inner) = decode_uri(qualified).ok_or_else(|| {
                format!(
                    "invalid qualified resource URI {qualified:?}: expected prefix 'x-mcpgw:<upstream>/'"
                )
            })?;
            let inner_owned = inner.to_owned();
            map.insert("uri".to_owned(), Value::String(inner_owned.clone()));
            Ok(SingleTarget {
                upstream: u,
                params: map,
                mcp_name: Some(inner_owned),
                tool_name: None,
                task_id: None,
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
                    let (u, inner) = decode_name(qualified).ok_or_else(|| {
                        format!(
                            "invalid qualified prompt name {qualified:?}: expected '<upstream>__<prompt_name>'"
                        )
                    })?;
                    let inner_owned = inner.to_owned();
                    ref_obj.insert("name".to_owned(), Value::String(inner_owned));
                    Ok(SingleTarget {
                        upstream: u,
                        params: map,
                        mcp_name: None,
                        tool_name: None,
                        task_id: None,
                    })
                }
                "ref/resource" => {
                    let qualified = ref_obj
                        .get("uri")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "missing params.ref.uri for ref/resource".to_owned())?;
                    let (u, inner) = decode_uri(qualified).ok_or_else(|| {
                        format!(
                            "invalid qualified resource URI {qualified:?}: expected prefix 'x-mcpgw:<upstream>/'"
                        )
                    })?;
                    let inner_owned = inner.to_owned();
                    ref_obj.insert("uri".to_owned(), Value::String(inner_owned));
                    Ok(SingleTarget {
                        upstream: u,
                        params: map,
                        mcp_name: None,
                        tool_name: None,
                        task_id: None,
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
            let (u, inner) = decode_name(qualified).ok_or_else(|| {
                format!("invalid qualified taskId {qualified:?}: expected '<upstream>__<task_id>'")
            })?;
            let inner_owned = inner.to_owned();
            map.insert("taskId".to_owned(), Value::String(inner_owned.clone()));
            Ok(SingleTarget {
                upstream: u,
                params: map,
                mcp_name: None,
                tool_name: None,
                task_id: Some(inner_owned),
            })
        }
        _ => Err(format!("unsupported single-target method: {method}")),
    }
}
