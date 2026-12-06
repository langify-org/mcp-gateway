//! `subscriptions/listen` SSE multiplexing, resilience, expiry, backpressure, and cleanup (§4.3).
//!
//! Enforces:
//! - Per-caller (`max_subscriptions_per_caller`, default 4) and per-endpoint
//!   (`max_concurrent_subscriptions`, default 16) caps (HTTP `429` when exceeded).
//! - Unqualified URI/taskId rejection with `-32602` (HTTP `400`).
//! - Uses [`crate::UpstreamTransport::open_stream`] — quiet upstreams NEVER idle-timeout.
//! - Emits `notifications/subscriptions/acknowledged` as the strict first frame (never re-acks).
//! - Reconnects unexpectedly dropped upstream streams with bounded exponential backoff and
//!   synthesizes `list_changed` / `resources/updated` recovery notifications upon recovery;
//!   emits terminal JSON-RPC `-32603` error ONLY when recovery exhausts max retries.
//! - Bounds stream lifetime by [`CallContext::grant_exp`] AND graceful shutdown signal,
//!   emitting official `SubscriptionsListenResult { resultType: "complete", _meta: { subscriptionId } }`.
//! - Enforces `downstream_sse_write_timeout` (default 30s) so stalled slow readers drop promptly
//!   and release upstream tasks, `stream_permits`, and subscription quotas immediately.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use bytes::Bytes;
use gateway_core::UpstreamId;
use http::header;
use http::{Response, StatusCode};
use http_body::Frame;
use http_body_util::BodyExt;
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tracing::warn;

use crate::codec::{decode_name, decode_uri, encode_name, encode_uri};
use crate::headers::{X_ACCEL_BUFFERING, is_sse_content_type};
use crate::protocol::{
    ERR_INTERNAL_ERROR, ERR_UPSTREAM_OVERLOADED, META_SUBSCRIPTION_ID, MuxBody, err_invalid_params,
    jsonrpc_error_response, jsonrpc_error_value,
};
use crate::rewrite::rewrite_notification;
use crate::runtime::{MuxRuntimeState, SharedPermitSlot};
use crate::sse::{
    AbortOnDrop, DropCallback, SSE_KEEPALIVE, SseEvent, SseParser, channel_body, format_sse_json,
};
use crate::transport::{CallContext, UpstreamTransport};
use crate::upstream::{UpstreamClient, UpstreamRpcSpec};

/// Bounded downstream SSE buffer capacity (small enough that stalled slow readers trigger
/// `downstream_sse_write_timeout` promptly without unbounded RAM growth).
const DOWNSTREAM_SSE_CHANNEL_CAPACITY: usize = 16;

struct ParsedNotifications {
    tools_list_changed: Option<bool>,
    prompts_list_changed: Option<bool>,
    resources_list_changed: Option<bool>,
    resource_subscriptions: Option<Vec<String>>,
    task_ids: Option<Vec<String>>,
}

fn parse_notifications_param(params: Option<&Value>) -> Result<ParsedNotifications, String> {
    let notif = params
        .and_then(Value::as_object)
        .and_then(|p| p.get("notifications"))
        .and_then(Value::as_object)
        .ok_or_else(|| "missing or invalid params.notifications object".to_owned())?;

    let parse_opt_bool = |key: &str| -> Result<Option<bool>, String> {
        match notif.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(_) => Err(format!("params.notifications.{key} must be a boolean")),
        }
    };

    let parse_opt_str_vec = |key: &str| -> Result<Option<Vec<String>>, String> {
        match notif.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let s = item.as_str().ok_or_else(|| {
                        format!("params.notifications.{key} elements must be strings")
                    })?;
                    out.push(s.to_owned());
                }
                Ok(Some(out))
            }
            Some(_) => Err(format!(
                "params.notifications.{key} must be an array of strings"
            )),
        }
    };

    Ok(ParsedNotifications {
        tools_list_changed: parse_opt_bool("toolsListChanged")?,
        prompts_list_changed: parse_opt_bool("promptsListChanged")?,
        resources_list_changed: parse_opt_bool("resourcesListChanged")?,
        resource_subscriptions: parse_opt_str_vec("resourceSubscriptions")?,
        task_ids: parse_opt_str_vec("taskIds")?,
    })
}

/// Timing, resilience, and quota parameters for `subscriptions/listen`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SubscriptionListenConfig {
    pub(crate) keepalive_interval: Duration,
    pub(crate) ack_timeout: Duration,
    pub(crate) downstream_sse_write_timeout: Duration,
    pub(crate) max_reconnect_attempts: usize,
    pub(crate) reconnect_base_backoff: Duration,
    pub(crate) reconnect_max_backoff: Duration,
    pub(crate) max_subscriptions_per_caller: usize,
    pub(crate) max_concurrent_subscriptions: usize,
    pub(crate) max_event_bytes: usize,
}

#[derive(Default, Clone)]
struct HonoredSubset {
    tools: bool,
    prompts: bool,
    resources: bool,
    resource_uris: Vec<String>,
    task_ids: Vec<String>,
}

impl HonoredSubset {
    fn from_json(upstream: &UpstreamId, map: &Map<String, Value>) -> Self {
        let tools = map
            .get("toolsListChanged")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let prompts = map
            .get("promptsListChanged")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let resources = map
            .get("resourcesListChanged")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let resource_uris = map
            .get("resourceSubscriptions")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|uri| encode_uri(upstream, uri))
                    .collect()
            })
            .unwrap_or_default();
        let task_ids = map
            .get("taskIds")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|tid| encode_name(upstream, tid))
                    .collect()
            })
            .unwrap_or_default();
        Self {
            tools,
            prompts,
            resources,
            resource_uris,
            task_ids,
        }
    }
}

struct ConnectedSubscription {
    upstream: UpstreamId,
    spec: UpstreamRpcSpec,
    body: MuxBody,
    parser: SseParser,
    buffered_events: Vec<SseEvent>,
    honored: HonoredSubset,
}

enum UpstreamSubSignal {
    Notification(Value),
    PermanentFailure {
        upstream: UpstreamId,
        detail: String,
    },
}

enum PumpExit {
    /// Upstream sent a clean JSON-RPC `result` completion frame.
    CleanComplete,
    /// Downstream receiver closed — stop immediately.
    DownstreamClosed,
    /// Unexpected EOF, I/O error, parse/size error, or upstream JSON-RPC error.
    UnexpectedDrop(String),
}

/// Handles MCP `2026-07-28` `subscriptions/listen` (§4.3).
pub(crate) async fn handle_subscriptions_listen<T: UpstreamTransport + 'static>(
    ctx: &CallContext,
    upstreams: &[UpstreamId],
    client: &UpstreamClient<T>,
    runtime: &MuxRuntimeState,
    req_id: Value,
    params: Option<&Value>,
    config: SubscriptionListenConfig,
) -> Response<MuxBody> {
    let parsed = match parse_notifications_param(params) {
        Ok(p) => p,
        Err(msg) => return err_invalid_params(req_id, msg),
    };

    // Validate & partition qualified resourceSubscriptions per upstream.
    // Fail-closed with -32602 when a client passes an unqualified URI (§4.1)!
    let known: BTreeSet<&UpstreamId> = upstreams.iter().collect();
    let mut res_by_upstream: BTreeMap<UpstreamId, Vec<String>> = BTreeMap::new();
    if let Some(ref uris) = parsed.resource_subscriptions {
        for quri in uris {
            let Some((u, inner)) = decode_uri(quri) else {
                return err_invalid_params(
                    req_id,
                    format!(
                        "invalid resource URI {quri:?} in resourceSubscriptions: expected qualified URI with prefix 'x-mcpgw:<upstream>/'"
                    ),
                );
            };
            if known.contains(&u) {
                res_by_upstream.entry(u).or_default().push(inner.to_owned());
            }
        }
    }

    // Validate & partition qualified taskIds per upstream.
    let mut tasks_by_upstream: BTreeMap<UpstreamId, Vec<String>> = BTreeMap::new();
    if let Some(ref tids) = parsed.task_ids {
        for qtid in tids {
            let Some((u, inner)) = decode_name(qtid) else {
                return err_invalid_params(
                    req_id,
                    format!(
                        "invalid taskId {qtid:?} in taskIds: expected qualified taskId '<upstream>__<id>'"
                    ),
                );
            };
            if known.contains(&u) {
                tasks_by_upstream
                    .entry(u)
                    .or_default()
                    .push(inner.to_owned());
            }
        }
    }

    // Pre-admission quota check: per-caller & per-endpoint caps (HTTP 429 on exhaustion).
    let permit = match runtime.subscriptions().try_acquire(
        &ctx.grant_id,
        config.max_subscriptions_per_caller,
        config.max_concurrent_subscriptions,
    ) {
        Ok(p) => p,
        Err(e) => {
            return jsonrpc_error_response(
                StatusCode::TOO_MANY_REQUESTS,
                req_id,
                ERR_UPSTREAM_OVERLOADED,
                e.to_string(),
                None,
            );
        }
    };
    let permit_slot = SharedPermitSlot::new(permit);

    let remaining_lifetime = ctx.remaining_lifetime();
    let mut shutdown = runtime.shutdown_signal();

    // If the grant is already expired or server is already shutting down, emit empty ack +
    // official SubscriptionsListenResult completion without opening upstream streams.
    if remaining_lifetime.is_zero() || shutdown.is_triggered() {
        let ack_msg = build_ack_message(&req_id, &parsed, &[]);
        let complete_msg = build_complete_message(&req_id);
        permit_slot.release();

        let (out_tx, out_rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(4);
        let _ = out_tx.try_send(Ok(Frame::data(format_sse_json(&ack_msg))));
        let _ = out_tx.try_send(Ok(Frame::data(format_sse_json(&complete_msg))));
        drop(out_tx);
        return sse_subscription_response(out_rx, Vec::new(), None);
    }

    let client_meta = params
        .and_then(Value::as_object)
        .and_then(|p| p.get("_meta"))
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    // Build per-upstream subscription specs (NEVER forward Mcp-Param-* headers per §4.2!).
    let mut targets: Vec<(UpstreamId, UpstreamRpcSpec)> = Vec::new();
    for u in upstreams {
        if client.is_compat2025(u).await {
            continue;
        }

        let mut notif_obj = Map::new();
        if parsed.tools_list_changed == Some(true) {
            notif_obj.insert("toolsListChanged".to_owned(), Value::Bool(true));
        }
        if parsed.prompts_list_changed == Some(true) {
            notif_obj.insert("promptsListChanged".to_owned(), Value::Bool(true));
        }
        if parsed.resources_list_changed == Some(true) {
            notif_obj.insert("resourcesListChanged".to_owned(), Value::Bool(true));
        }
        if let Some(uris) = res_by_upstream.get(u)
            && !uris.is_empty()
        {
            notif_obj.insert(
                "resourceSubscriptions".to_owned(),
                Value::Array(uris.iter().cloned().map(Value::String).collect()),
            );
        }
        if let Some(tids) = tasks_by_upstream.get(u)
            && !tids.is_empty()
        {
            notif_obj.insert(
                "taskIds".to_owned(),
                Value::Array(tids.iter().cloned().map(Value::String).collect()),
            );
        }

        if notif_obj.is_empty() {
            continue;
        }

        let mut up_params = Map::new();
        up_params.insert("notifications".to_owned(), Value::Object(notif_obj));
        if !client_meta.is_empty() {
            up_params.insert("_meta".to_owned(), Value::Object(client_meta.clone()));
        }

        targets.push((
            u.clone(),
            UpstreamRpcSpec {
                method: "subscriptions/listen".to_owned(),
                params: up_params,
                mcp_name: None,
                extra_headers: Vec::new(),
            },
        ));
    }

    // Open all target upstream subscriptions in parallel via open_stream with bounded ack timeout.
    // Dropping this future aborts the JoinSet AND drops permit_slot immediately!
    let mut connect_tasks = JoinSet::new();
    for (u, spec) in targets {
        let cli = client.clone();
        connect_tasks.spawn(async move {
            connect_one_subscription(cli, u, spec, config.ack_timeout, config.max_event_bytes).await
        });
    }

    let mut connected: Vec<ConnectedSubscription> = Vec::new();
    while let Some(res) = connect_tasks.join_next().await {
        if let Ok(Some(conn)) = res {
            connected.push(conn);
        }
    }
    connected.sort_by(|a, b| a.upstream.cmp(&b.upstream));

    let ack_msg = build_ack_message(&req_id, &parsed, &connected);

    let (out_tx, out_rx) =
        mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(DOWNSTREAM_SSE_CHANNEL_CAPACITY);
    let (ev_tx, mut ev_rx) = mpsc::channel::<UpstreamSubSignal>(64);

    // Spawn one reader/reconnector task per connected upstream stream.
    // Ownership of `upstream_guards` is moved INTO `driver_handle` so that EITHER:
    // - stalled slow-reader timeout / expiry / shutdown inside `driver_handle`, OR
    // - client drop of `ChannelBody` (which aborts `driver_handle`)
    // aborts ALL upstream streams and releases `stream_permits` immediately!
    let mut upstream_guards: Vec<AbortOnDrop> = Vec::with_capacity(connected.len());
    for conn in connected {
        let tx = ev_tx.clone();
        let sub_id = req_id.clone();
        let cli = client.clone();
        let handle = tokio::spawn(async move {
            pump_upstream_with_reconnect(cli, conn, sub_id, config, tx).await;
        });
        upstream_guards.push(AbortOnDrop(handle.abort_handle()));
    }
    // Drop local sender so `ev_rx.recv()` returns `None` once all upstream tasks complete.
    drop(ev_tx);

    let driver_permit = permit_slot.clone();
    let driver_handle = tokio::spawn(async move {
        // Ensure upstream tasks and permit are always released when driver exits for any reason.
        struct DriverCleanup {
            _upstream_guards: Vec<AbortOnDrop>,
            permit: SharedPermitSlot,
        }
        impl Drop for DriverCleanup {
            fn drop(&mut self) {
                self.permit.release();
            }
        }
        let _cleanup = DriverCleanup {
            _upstream_guards: upstream_guards,
            permit: driver_permit,
        };

        let write_timeout = config.downstream_sse_write_timeout;

        // 1. Emit notifications/subscriptions/acknowledged as the STRICT FIRST SSE event.
        if !send_with_timeout(&out_tx, format_sse_json(&ack_msg), write_timeout).await {
            return;
        }

        // 2. Forward multiplexed notifications, emit keepalives, and honor grant_exp & shutdown.
        let keepalive_interval = config.keepalive_interval;
        let keepalive = tokio::time::sleep(keepalive_interval);
        tokio::pin!(keepalive);

        let expiry = tokio::time::sleep(remaining_lifetime);
        tokio::pin!(expiry);

        loop {
            tokio::select! {
                biased;
                () = shutdown.wait() => {
                    let complete_msg = build_complete_message(&req_id);
                    let _ = send_with_timeout(&out_tx, format_sse_json(&complete_msg), write_timeout).await;
                    return;
                }
                () = &mut expiry => {
                    let complete_msg = build_complete_message(&req_id);
                    let _ = send_with_timeout(&out_tx, format_sse_json(&complete_msg), write_timeout).await;
                    return;
                }
                maybe_sig = ev_rx.recv() => {
                    match maybe_sig {
                        Some(UpstreamSubSignal::Notification(msg)) => {
                            if !send_with_timeout(&out_tx, format_sse_json(&msg), write_timeout).await {
                                warn!("downstream SSE reader stalled; terminating subscription stream");
                                return;
                            }
                            keepalive.as_mut().reset(tokio::time::Instant::now() + keepalive_interval);
                        }
                        Some(UpstreamSubSignal::PermanentFailure { upstream, detail }) => {
                            let err_msg = jsonrpc_error_value(
                                req_id,
                                ERR_INTERNAL_ERROR,
                                format!("subscribed upstream {upstream} failed permanently after reconnect retries: {detail}"),
                                None,
                            );
                            let _ = send_with_timeout(&out_tx, format_sse_json(&err_msg), write_timeout).await;
                            return;
                        }
                        None => {
                            let complete_msg = build_complete_message(&req_id);
                            let _ = send_with_timeout(&out_tx, format_sse_json(&complete_msg), write_timeout).await;
                            return;
                        }
                    }
                }
                () = &mut keepalive => {
                    if !send_with_timeout(&out_tx, Bytes::from_static(SSE_KEEPALIVE), write_timeout).await {
                        warn!("downstream SSE reader stalled during keepalive; terminating subscription stream");
                        return;
                    }
                    keepalive.as_mut().reset(tokio::time::Instant::now() + keepalive_interval);
                }
            }
        }
    });

    let drop_permit = permit_slot;
    sse_subscription_response(
        out_rx,
        vec![AbortOnDrop(driver_handle.abort_handle())],
        Some(DropCallback::new(move || drop_permit.release())),
    )
}

fn sse_subscription_response(
    out_rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>,
    guards: Vec<AbortOnDrop>,
    on_drop: Option<DropCallback>,
) -> Response<MuxBody> {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-store")
        .header(X_ACCEL_BUFFERING, "no")
        .body(channel_body(out_rx, guards, on_drop))
        .expect("static SSE response headers are valid")
}

async fn send_with_timeout(
    out_tx: &mpsc::Sender<Result<Frame<Bytes>, std::io::Error>>,
    data: Bytes,
    timeout: Duration,
) -> bool {
    matches!(
        tokio::time::timeout(timeout, out_tx.send(Ok(Frame::data(data)))).await,
        Ok(Ok(()))
    )
}

fn build_ack_message(
    req_id: &Value,
    parsed: &ParsedNotifications,
    connected: &[ConnectedSubscription],
) -> Value {
    let mut honored_tools = false;
    let mut honored_prompts = false;
    let mut honored_resources = false;
    let mut honored_uris: BTreeSet<String> = BTreeSet::new();
    let mut honored_tasks: BTreeSet<String> = BTreeSet::new();

    for conn in connected {
        honored_tools |= conn.honored.tools;
        honored_prompts |= conn.honored.prompts;
        honored_resources |= conn.honored.resources;
        for u_uri in &conn.honored.resource_uris {
            honored_uris.insert(u_uri.clone());
        }
        for u_tid in &conn.honored.task_ids {
            honored_tasks.insert(u_tid.clone());
        }
    }

    let mut honored_map = Map::new();
    if parsed.tools_list_changed == Some(true) {
        honored_map.insert("toolsListChanged".to_owned(), Value::Bool(honored_tools));
    }
    if parsed.prompts_list_changed == Some(true) {
        honored_map.insert(
            "promptsListChanged".to_owned(),
            Value::Bool(honored_prompts),
        );
    }
    if parsed.resources_list_changed == Some(true) {
        honored_map.insert(
            "resourcesListChanged".to_owned(),
            Value::Bool(honored_resources),
        );
    }
    if parsed.resource_subscriptions.is_some() {
        honored_map.insert(
            "resourceSubscriptions".to_owned(),
            Value::Array(honored_uris.into_iter().map(Value::String).collect()),
        );
    }
    if parsed.task_ids.is_some() {
        honored_map.insert(
            "taskIds".to_owned(),
            Value::Array(honored_tasks.into_iter().map(Value::String).collect()),
        );
    }

    json!({
        "jsonrpc": "2.0",
        "method": "notifications/subscriptions/acknowledged",
        "params": {
            "notifications": Value::Object(honored_map),
            "_meta": {
                META_SUBSCRIPTION_ID: req_id,
            }
        }
    })
}

/// Builds an official MCP `2026-07-28` `SubscriptionsListenResult` completion envelope.
fn build_complete_message(req_id: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "resultType": "complete",
            "_meta": {
                META_SUBSCRIPTION_ID: req_id,
            }
        }
    })
}

async fn connect_one_subscription<T: UpstreamTransport>(
    client: UpstreamClient<T>,
    upstream: UpstreamId,
    spec: UpstreamRpcSpec,
    ack_timeout: Duration,
    max_event_bytes: usize,
) -> Option<ConnectedSubscription> {
    let connect_fut = async {
        let resp = match client.open_subscription(&upstream, &spec).await {
            Ok(r) => r,
            Err(e) => {
                warn!(upstream = %upstream, error = %e, "upstream subscription connect failed");
                return None;
            }
        };

        if !resp.status().is_success() || !is_sse_content_type(resp.headers()) {
            warn!(
                upstream = %upstream,
                status = %resp.status(),
                "upstream rejected subscriptions/listen"
            );
            return None;
        }

        let mut body = resp.into_body();
        let mut parser = SseParser::new(max_event_bytes);
        let mut initial_events: Vec<SseEvent> = Vec::new();

        while initial_events.is_empty() {
            match body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        match parser.push(&data) {
                            Ok(evs) => initial_events.extend(evs),
                            Err(e) => {
                                warn!(upstream = %upstream, error = %e, "malformed SSE in subscription ack");
                                return None;
                            }
                        }
                    }
                }
                Some(Err(e)) => {
                    warn!(upstream = %upstream, error = %e, "I/O error reading subscription ack");
                    return None;
                }
                None => return None,
            }
        }

        Some((body, parser, initial_events))
    };

    let (body, parser, initial_events) = match tokio::time::timeout(ack_timeout, connect_fut).await
    {
        Ok(Some(v)) => v,
        Ok(None) => return None,
        Err(_) => {
            warn!(
                upstream = %upstream,
                timeout_ms = ack_timeout.as_millis(),
                "upstream subscriptions/listen initial ack timed out; skipping upstream"
            );
            return None;
        }
    };

    let mut honored = HonoredSubset::default();
    let mut remaining_events = Vec::new();
    let mut iter = initial_events.into_iter();
    if let Some(first) = iter.next() {
        let mut consumed_as_ack = false;
        if let Ok(val) = serde_json::from_str::<Value>(&first.data)
            && val.get("method").and_then(Value::as_str)
                == Some("notifications/subscriptions/acknowledged")
        {
            consumed_as_ack = true;
            if let Some(notifs) = val
                .get("params")
                .and_then(|p| p.get("notifications"))
                .and_then(Value::as_object)
            {
                honored = HonoredSubset::from_json(&upstream, notifs);
            }
        }
        if !consumed_as_ack {
            if let Some(req_notifs) = spec.params.get("notifications").and_then(Value::as_object) {
                honored = HonoredSubset::from_json(&upstream, req_notifs);
            }
            remaining_events.push(first);
        }
    }
    remaining_events.extend(iter);

    Some(ConnectedSubscription {
        upstream,
        spec,
        body,
        parser,
        buffered_events: remaining_events,
        honored,
    })
}

async fn pump_upstream_with_reconnect<T: UpstreamTransport>(
    client: UpstreamClient<T>,
    mut conn: ConnectedSubscription,
    sub_id: Value,
    config: SubscriptionListenConfig,
    tx: mpsc::Sender<UpstreamSubSignal>,
) {
    // Remember the originally acknowledged contract for this upstream so recovery
    // notifications maintain consistency without sending a non-standard second ack.
    let original_honored = conn.honored.clone();

    loop {
        match pump_once(&mut conn, &sub_id, &tx).await {
            PumpExit::CleanComplete | PumpExit::DownstreamClosed => return,
            PumpExit::UnexpectedDrop(reason) => {
                warn!(
                    upstream = %conn.upstream,
                    reason = %reason,
                    "upstream subscription stream dropped unexpectedly; attempting bounded reconnect"
                );

                let mut reconnected = None;
                for attempt in 0..config.max_reconnect_attempts {
                    let shift = u32::try_from(attempt.min(16)).unwrap_or(16);
                    let factor = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
                    let delay = config
                        .reconnect_base_backoff
                        .saturating_mul(factor)
                        .min(config.reconnect_max_backoff);

                    tokio::select! {
                        () = tokio::time::sleep(delay) => {}
                        () = tx.closed() => return,
                    }

                    if let Some(fresh) = connect_one_subscription(
                        client.clone(),
                        conn.upstream.clone(),
                        conn.spec.clone(),
                        config.ack_timeout,
                        config.max_event_bytes,
                    )
                    .await
                    {
                        reconnected = Some(fresh);
                        break;
                    }
                }

                let Some(fresh) = reconnected else {
                    let _ = tx
                        .send(UpstreamSubSignal::PermanentFailure {
                            upstream: conn.upstream,
                            detail: reason,
                        })
                        .await;
                    return;
                };

                // Synthesize recovery list_changed / resources/updated notifications so
                // the client refreshes state that may have changed during the outage.
                if !emit_recovery_notifications(&original_honored, &sub_id, &tx).await {
                    return;
                }

                conn = fresh;
            }
        }
    }
}

async fn emit_recovery_notifications(
    honored: &HonoredSubset,
    sub_id: &Value,
    tx: &mpsc::Sender<UpstreamSubSignal>,
) -> bool {
    let list_methods = [
        (honored.tools, "notifications/tools/list_changed"),
        (honored.prompts, "notifications/prompts/list_changed"),
        (honored.resources, "notifications/resources/list_changed"),
    ];
    for (enabled, method) in list_methods {
        if enabled {
            let notif = json!({
                "jsonrpc": "2.0",
                "method": method,
                "params": {
                    "_meta": {
                        META_SUBSCRIPTION_ID: sub_id,
                    }
                }
            });
            if tx
                .send(UpstreamSubSignal::Notification(notif))
                .await
                .is_err()
            {
                return false;
            }
        }
    }

    for q_uri in &honored.resource_uris {
        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/resources/updated",
            "params": {
                "uri": q_uri,
                "_meta": {
                    META_SUBSCRIPTION_ID: sub_id,
                }
            }
        });
        if tx
            .send(UpstreamSubSignal::Notification(notif))
            .await
            .is_err()
        {
            return false;
        }
    }

    true
}

async fn pump_once(
    conn: &mut ConnectedSubscription,
    sub_id: &Value,
    tx: &mpsc::Sender<UpstreamSubSignal>,
) -> PumpExit {
    for ev in conn.buffered_events.drain(..) {
        if let Some(exit) = handle_upstream_sub_event(&conn.upstream, sub_id, ev, tx).await {
            return exit;
        }
    }

    loop {
        match conn.body.frame().await {
            Some(Ok(frame)) => {
                let Ok(data) = frame.into_data() else {
                    continue;
                };
                let events = match conn.parser.push(&data) {
                    Ok(evs) => evs,
                    Err(e) => return PumpExit::UnexpectedDrop(format!("SSE parse error: {e}")),
                };
                for ev in events {
                    if let Some(exit) =
                        handle_upstream_sub_event(&conn.upstream, sub_id, ev, tx).await
                    {
                        return exit;
                    }
                }
            }
            Some(Err(e)) => return PumpExit::UnexpectedDrop(format!("I/O error: {e}")),
            None => {
                return PumpExit::UnexpectedDrop(
                    "stream closed without completion result".to_owned(),
                );
            }
        }
    }
}

/// Processes one upstream SSE event on a subscription stream.
/// Returns `Some(PumpExit)` if pumping should stop, or `None` to keep reading.
async fn handle_upstream_sub_event(
    upstream: &UpstreamId,
    sub_id: &Value,
    ev: SseEvent,
    tx: &mpsc::Sender<UpstreamSubSignal>,
) -> Option<PumpExit> {
    let Ok(mut val) = serde_json::from_str::<Value>(&ev.data) else {
        warn!(upstream = %upstream, "dropping malformed JSON event on subscription stream");
        return None;
    };

    let has_method = val.get("method").and_then(Value::as_str).is_some();
    let has_id = val.get("id").is_some();

    // Drop server-initiated requests (frames having BOTH method and id).
    if has_method && has_id {
        warn!(
            upstream = %upstream,
            method = ?val.get("method"),
            "dropping server-initiated request on subscription stream"
        );
        return None;
    }

    // Upstream JSON-RPC response: result -> clean completion, error -> unexpected drop.
    if has_id && !has_method {
        if val.get("result").is_some() {
            return Some(PumpExit::CleanComplete);
        }
        if val.get("error").is_some_and(Value::is_object) {
            return Some(PumpExit::UnexpectedDrop(
                "upstream emitted JSON-RPC error on subscription stream".to_owned(),
            ));
        }
        return None;
    }

    if let Some(method) = val.get("method").and_then(Value::as_str) {
        // Never forward mid-stream notifications/subscriptions/acknowledged!
        if method == "notifications/subscriptions/acknowledged" {
            warn!(upstream = %upstream, "dropping mid-stream notifications/subscriptions/acknowledged");
            return None;
        }
        if !is_allowed_subscription_notification(method) {
            warn!(upstream = %upstream, method, "dropping disallowed notification on subscription stream");
            return None;
        }
        rewrite_notification(upstream, &mut val, Some(sub_id));
        if tx.send(UpstreamSubSignal::Notification(val)).await.is_err() {
            return Some(PumpExit::DownstreamClosed);
        }
    }

    None
}

fn is_allowed_subscription_notification(method: &str) -> bool {
    matches!(
        method,
        "notifications/tools/list_changed"
            | "notifications/prompts/list_changed"
            | "notifications/resources/list_changed"
            | "notifications/resources/updated"
            | "notifications/tasks"
            | "notifications/tasks/status"
    )
}
