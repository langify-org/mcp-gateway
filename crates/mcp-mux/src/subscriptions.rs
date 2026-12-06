//! `subscriptions/listen` SSE multiplexing, acknowledgment, keepalive, and drop cleanup (`M9`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::{Response, StatusCode};
use http_body::Frame;
use http_body_util::BodyExt;
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tracing::warn;

use crate::cancel::InFlightGuard;
use crate::codec::{UpstreamId, decode_name, decode_uri, encode_name, encode_uri};
use crate::headers::{X_ACCEL_BUFFERING, is_sse_content_type};
use crate::protocol::{META_SUBSCRIPTION_ID, MuxBody, err_invalid_params};
use crate::rewrite::rewrite_notification;
use crate::sse::{AbortOnDrop, SSE_KEEPALIVE, SseEvent, SseParser, channel_body, format_sse_json};
use crate::transport::UpstreamTransport;
use crate::upstream::{UpstreamManager, UpstreamMode, UpstreamRpcSpec};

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

struct ConnectedSubscription {
    upstream: UpstreamId,
    body: MuxBody,
    parser: SseParser,
    buffered_events: Vec<SseEvent>,
    honored_tools: bool,
    honored_prompts: bool,
    honored_resources: bool,
    honored_resource_uris: Vec<String>,
    honored_task_ids: Vec<String>,
}

/// Handles MCP `2026-07-28` `subscriptions/listen` (`M9`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_subscriptions_listen<T: UpstreamTransport + 'static>(
    upstreams: &[UpstreamId],
    manager: &Arc<UpstreamManager<T>>,
    req_id: Value,
    params: Option<&Value>,
    extra_headers: Vec<(HeaderName, HeaderValue)>,
    keepalive_interval: Duration,
    ack_timeout: Duration,
    max_event_bytes: usize,
    in_flight_guard: Option<InFlightGuard>,
) -> Response<MuxBody> {
    let parsed = match parse_notifications_param(params) {
        Ok(p) => p,
        Err(msg) => return err_invalid_params(req_id, msg),
    };

    let client_meta = params
        .and_then(Value::as_object)
        .and_then(|p| p.get("_meta"))
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    // Partition qualified resourceSubscriptions and taskIds per upstream.
    let mut res_by_upstream: BTreeMap<UpstreamId, Vec<String>> = BTreeMap::new();
    if let Some(ref uris) = parsed.resource_subscriptions {
        for quri in uris {
            if let Some((u, inner)) = decode_uri(quri)
                && manager.has_upstream(&u)
            {
                res_by_upstream.entry(u).or_default().push(inner.to_owned());
            }
        }
    }

    let mut tasks_by_upstream: BTreeMap<UpstreamId, Vec<String>> = BTreeMap::new();
    if let Some(ref tids) = parsed.task_ids {
        for qtid in tids {
            if let Some((u, inner)) = decode_name(qtid)
                && manager.has_upstream(&u)
            {
                tasks_by_upstream
                    .entry(u)
                    .or_default()
                    .push(inner.to_owned());
            }
        }
    }

    // Build per-upstream subscription specs.
    let mut targets: Vec<(UpstreamId, UpstreamRpcSpec)> = Vec::new();
    for u in upstreams {
        // Skip upstreams already known to be 2025-xx (they do not implement subscriptions/listen).
        if matches!(manager.mode_of(u).await, Some(UpstreamMode::V2025(_))) {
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
                id: req_id.clone(),
                method: "subscriptions/listen".to_owned(),
                params: up_params,
                mcp_name: None,
                extra_headers: extra_headers.clone(),
            },
        ));
    }

    // Open all target upstream subscriptions in parallel with bounded ack timeout.
    // Using JoinSet guarantees all pending upstream connections are aborted immediately
    // if the downstream client disconnects during the connect phase (M9, M10).
    let mut connect_tasks = JoinSet::new();
    for (u, spec) in targets {
        let mgr = Arc::clone(manager);
        connect_tasks.spawn(async move {
            connect_one_subscription(mgr, u, spec, ack_timeout, max_event_bytes).await
        });
    }

    let mut connected: Vec<ConnectedSubscription> = Vec::new();
    while let Some(res) = connect_tasks.join_next().await {
        if let Ok(Some(conn)) = res {
            connected.push(conn);
        }
    }
    connected.sort_by(|a, b| a.upstream.cmp(&b.upstream));

    // Compute merged honored subset for notifications/subscriptions/acknowledged.
    let mut honored_tools = false;
    let mut honored_prompts = false;
    let mut honored_resources = false;
    let mut honored_uris: BTreeSet<String> = BTreeSet::new();
    let mut honored_tasks: BTreeSet<String> = BTreeSet::new();

    for conn in &connected {
        honored_tools |= conn.honored_tools;
        honored_prompts |= conn.honored_prompts;
        honored_resources |= conn.honored_resources;
        for u_uri in &conn.honored_resource_uris {
            honored_uris.insert(u_uri.clone());
        }
        for u_tid in &conn.honored_task_ids {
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

    let ack_msg = json!({
        "jsonrpc": "2.0",
        "method": "notifications/subscriptions/acknowledged",
        "params": {
            "notifications": Value::Object(honored_map),
            "_meta": {
                META_SUBSCRIPTION_ID: req_id,
            }
        }
    });

    let (out_tx, out_rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(64);
    let (ev_tx, mut ev_rx) = mpsc::channel::<Value>(64);

    let mut abort_guards: Vec<AbortOnDrop> = Vec::with_capacity(connected.len() + 1);

    // Spawn one reader task per connected upstream stream. Every handle is attached
    // to `abort_guards` so dropping the downstream HTTP stream cancels ALL upstream
    // subscriptions immediately (M9, M10).
    for conn in connected {
        let tx = ev_tx.clone();
        let sub_id = req_id.clone();
        let handle = tokio::spawn(async move {
            pump_upstream_subscription(conn, sub_id, tx).await;
        });
        abort_guards.push(AbortOnDrop(handle.abort_handle()));
    }
    // Drop the local sender so `ev_rx.recv()` returns `None` once ALL upstream tasks finish.
    drop(ev_tx);

    // Spawn the downstream SSE multiplexer & keepalive driver task.
    let driver_handle = tokio::spawn(async move {
        // 1. Emit notifications/subscriptions/acknowledged as the VERY FIRST SSE event.
        if out_tx
            .send(Ok(Frame::data(format_sse_json(&ack_msg))))
            .await
            .is_err()
        {
            return;
        }

        // 2. Forward multiplexed notifications & send `: keepalive\n\n` every keepalive_interval.
        let keepalive = tokio::time::sleep(keepalive_interval);
        tokio::pin!(keepalive);

        loop {
            tokio::select! {
                maybe_msg = ev_rx.recv() => {
                    match maybe_msg {
                        Some(msg) => {
                            if out_tx.send(Ok(Frame::data(format_sse_json(&msg)))).await.is_err() {
                                return;
                            }
                            keepalive.as_mut().reset(tokio::time::Instant::now() + keepalive_interval);
                        }
                        None => {
                            // All upstream subscription streams ended cleanly -> emit graceful completion response (M9).
                            let complete_msg = json!({
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": {
                                    "resultType": "complete",
                                    "_meta": {
                                        META_SUBSCRIPTION_ID: req_id,
                                    }
                                }
                            });
                            let _ = out_tx.send(Ok(Frame::data(format_sse_json(&complete_msg)))).await;
                            return;
                        }
                    }
                }
                () = &mut keepalive => {
                    if out_tx.send(Ok(Frame::data(Bytes::from_static(SSE_KEEPALIVE)))).await.is_err() {
                        return;
                    }
                    keepalive.as_mut().reset(tokio::time::Instant::now() + keepalive_interval);
                }
            }
        }
    });
    abort_guards.push(AbortOnDrop(driver_handle.abort_handle()));

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .header(X_ACCEL_BUFFERING, "no")
        .body(channel_body(out_rx, abort_guards, in_flight_guard))
        .expect("static SSE response headers are valid")
}

async fn connect_one_subscription<T: UpstreamTransport>(
    manager: Arc<UpstreamManager<T>>,
    upstream: UpstreamId,
    spec: UpstreamRpcSpec,
    ack_timeout: Duration,
    max_event_bytes: usize,
) -> Option<ConnectedSubscription> {
    let connect_fut = async {
        let resp = match manager.open_subscription(&upstream, &spec).await {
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

        // Read until we receive at least one SSE event (expected: notifications/subscriptions/acknowledged)
        // or the stream closes.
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

    let mut honored_tools = false;
    let mut honored_prompts = false;
    let mut honored_resources = false;
    let mut honored_resource_uris = Vec::new();
    let mut honored_task_ids = Vec::new();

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
                honored_tools = notifs
                    .get("toolsListChanged")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                honored_prompts = notifs
                    .get("promptsListChanged")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                honored_resources = notifs
                    .get("resourcesListChanged")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if let Some(arr) = notifs
                    .get("resourceSubscriptions")
                    .and_then(Value::as_array)
                {
                    for item in arr {
                        if let Some(uri) = item.as_str() {
                            honored_resource_uris.push(encode_uri(&upstream, uri));
                        }
                    }
                }
                if let Some(arr) = notifs.get("taskIds").and_then(Value::as_array) {
                    for item in arr {
                        if let Some(tid) = item.as_str() {
                            honored_task_ids.push(encode_name(&upstream, tid));
                        }
                    }
                }
            }
        }
        if !consumed_as_ack {
            // Upstream omitted ack and sent a notification directly; honor requested flags
            // and keep the event for delivery.
            if let Some(req_notifs) = spec.params.get("notifications").and_then(Value::as_object) {
                honored_tools = req_notifs
                    .get("toolsListChanged")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                honored_prompts = req_notifs
                    .get("promptsListChanged")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                honored_resources = req_notifs
                    .get("resourcesListChanged")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if let Some(arr) = req_notifs
                    .get("resourceSubscriptions")
                    .and_then(Value::as_array)
                {
                    for item in arr {
                        if let Some(uri) = item.as_str() {
                            honored_resource_uris.push(encode_uri(&upstream, uri));
                        }
                    }
                }
                if let Some(arr) = req_notifs.get("taskIds").and_then(Value::as_array) {
                    for item in arr {
                        if let Some(tid) = item.as_str() {
                            honored_task_ids.push(encode_name(&upstream, tid));
                        }
                    }
                }
            }
            remaining_events.push(first);
        }
    }
    remaining_events.extend(iter);

    Some(ConnectedSubscription {
        upstream,
        body,
        parser,
        buffered_events: remaining_events,
        honored_tools,
        honored_prompts,
        honored_resources,
        honored_resource_uris,
        honored_task_ids,
    })
}

async fn pump_upstream_subscription(
    mut conn: ConnectedSubscription,
    sub_id: Value,
    tx: mpsc::Sender<Value>,
) {
    // First process any trailing events that arrived in the same chunk as the ack.
    for ev in conn.buffered_events.drain(..) {
        if !handle_upstream_sub_event(&conn.upstream, &sub_id, ev, &tx).await {
            return;
        }
    }

    while let Some(frame_res) = conn.body.frame().await {
        let Ok(frame) = frame_res else {
            return;
        };
        let Ok(data) = frame.into_data() else {
            continue;
        };
        let Ok(events) = conn.parser.push(&data) else {
            return;
        };
        for ev in events {
            if !handle_upstream_sub_event(&conn.upstream, &sub_id, ev, &tx).await {
                return;
            }
        }
    }
}

/// Processes one upstream SSE event. Returns `false` if this upstream stream
/// finished (graceful completion response) or the downstream closed.
async fn handle_upstream_sub_event(
    upstream: &UpstreamId,
    sub_id: &Value,
    ev: SseEvent,
    tx: &mpsc::Sender<Value>,
) -> bool {
    let Ok(mut val) = serde_json::from_str::<Value>(&ev.data) else {
        return true;
    };

    // Upstream graceful completion response -> end this upstream reader cleanly.
    if val.get("id").is_some()
        && (val.get("result").is_some() || val.get("error").is_some_and(Value::is_object))
    {
        return false;
    }

    if let Some(method) = val.get("method").and_then(Value::as_str) {
        if method == "notifications/subscriptions/acknowledged" {
            return true;
        }
        rewrite_notification(upstream, &mut val, Some(sub_id));
        return tx.send(val).await.is_ok();
    }

    true
}
