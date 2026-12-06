//! Comprehensive end-to-end witness suite for `mcp-mux` (`M1`–`M12`).
//!
//! Exercises mixed `2026-07-28` + `2025-xx` mock upstreams, MRTR, `ext-tasks` v2 & v1,
//! `subscriptions/listen` (with paused clock keepalives & drop cleanup), SSE progress,
//! `404` bounded 1x re-init, partial failure isolation, bounded pagination, caller-scoped
//! cancellation isolation, header codecs, and exact MCP `2026-07-28` error codes.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderMap};
use http::{Method, Request, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use serde_json::{Map, Value, json};
use tokio::sync::{Notify, mpsc};

use mcp_mux::{
    BoxFuture, CallerId, DEFAULT_SUBSCRIPTION_ACK_TIMEOUT, ERR_HEADER_MISMATCH, ERR_INTERNAL_ERROR,
    ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND, ERR_MISSING_REQUIRED_CLIENT_CAPABILITY,
    ERR_UNSUPPORTED_PROTOCOL_VERSION, MCP_METHOD, MCP_NAME, MCP_PROTOCOL_VERSION, MCP_SESSION_ID,
    META_CLIENT_CAPABILITIES, META_LOG_LEVEL, META_PROTOCOL_VERSION, META_SUBSCRIPTION_ID, McpMux,
    McpMuxConfig, MuxBody, PROTOCOL_2025_11_25, PROTOCOL_2026_07_28, SSE_KEEPALIVE,
    SUPPORTED_VERSIONS, SseParser, TransportError, UpstreamId, UpstreamTransport,
    X_ACCEL_BUFFERING, decode_http_header_value, empty_body, encode_header_value,
    encode_http_header_value, format_sse_json, full_body,
};

type HandlerFn = Arc<
    dyn Fn(Request<MuxBody>) -> BoxFuture<'static, Result<Response<MuxBody>, TransportError>>
        + Send
        + Sync,
>;

#[derive(Default)]
struct MockTransport {
    handlers: HashMap<UpstreamId, HandlerFn>,
}

impl MockTransport {
    fn new() -> Self {
        Self::default()
    }

    fn with_upstream<F, Fut>(mut self, id: &str, f: F) -> Self
    where
        F: Fn(Request<MuxBody>) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<Response<MuxBody>, TransportError>>
            + Send
            + 'static,
    {
        let uid = UpstreamId::parse(id).unwrap();
        self.handlers
            .insert(uid, Arc::new(move |req| Box::pin(f(req))));
        self
    }
}

impl UpstreamTransport for MockTransport {
    fn send<'a>(
        &'a self,
        upstream: &'a UpstreamId,
        req: Request<MuxBody>,
    ) -> BoxFuture<'a, Result<Response<MuxBody>, TransportError>> {
        match self.handlers.get(upstream) {
            Some(h) => h(req),
            None => {
                let u = upstream.clone();
                Box::pin(async move { Err(TransportError::UnknownUpstream(u)) })
            }
        }
    }
}

/// Streaming body backed by an mpsc channel with an optional drop flag to verify M9/M10 cleanup.
struct TestStreamBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>,
    dropped: Option<Arc<AtomicBool>>,
    drop_notify: Option<Arc<Notify>>,
}

impl Drop for TestStreamBody {
    fn drop(&mut self) {
        if let Some(ref flag) = self.dropped {
            flag.store(true, Ordering::SeqCst);
        }
        if let Some(ref notify) = self.drop_notify {
            notify.notify_waiters();
        }
    }
}

impl Body for TestStreamBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

fn stream_body_with_drop_signal(
    rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>,
) -> (MuxBody, Arc<AtomicBool>, Arc<Notify>) {
    let dropped = Arc::new(AtomicBool::new(false));
    let notify = Arc::new(Notify::new());
    let body = TestStreamBody {
        rx,
        dropped: Some(Arc::clone(&dropped)),
        drop_notify: Some(Arc::clone(&notify)),
    }
    .boxed_unsync();
    (body, dropped, notify)
}

async fn read_body_bytes(mut body: MuxBody) -> Bytes {
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.unwrap();
        if let Ok(data) = frame.into_data() {
            out.extend_from_slice(&data);
        }
    }
    Bytes::from(out)
}

async fn read_json(resp: Response<MuxBody>) -> (StatusCode, HeaderMap, Value) {
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = read_body_bytes(resp.into_body()).await;
    let val = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "expected JSON body (status {status}), got {:?}: {e}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, headers, val)
}

fn json_resp(status: StatusCode, body: Value) -> Response<MuxBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(full_body(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

fn req_2026(
    method: &str,
    id: Value,
    mut params: Value,
    mcp_name: Option<&str>,
) -> Request<MuxBody> {
    if let Some(obj) = params.as_object_mut() {
        let meta = obj
            .entry("_meta")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .unwrap();
        meta.entry(META_PROTOCOL_VERSION)
            .or_insert_with(|| json!(PROTOCOL_2026_07_28));
        meta.entry(META_CLIENT_CAPABILITIES)
            .or_insert_with(|| json!({}));
    }
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    });
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(MCP_PROTOCOL_VERSION, PROTOCOL_2026_07_28)
        .header(MCP_METHOD, method);
    if let Some(name) = mcp_name {
        builder = builder.header(MCP_NAME, encode_http_header_value(name));
    }
    builder
        .body(full_body(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

fn req_2025(version: Option<&str>, body: Value) -> Request<MuxBody> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(v) = version {
        builder = builder.header(MCP_PROTOCOL_VERSION, v);
    }
    builder
        .body(full_body(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

/// Witness M6 + M12: Header validation, base64 sentinel `Mcp-Name`, `QualifiedUri` on
/// `resources/read`, `Mcp-Param-*` verbatim forwarding, and exact 2026-07-28 error codes.
#[tokio::test]
async fn m6_m12_headers_base64_and_exact_error_codes() {
    let captured_headers: Arc<Mutex<Option<HeaderMap>>> = Arc::new(Mutex::new(None));
    let cap_clone = Arc::clone(&captured_headers);

    let transport = MockTransport::new().with_upstream("docs", move |req| {
        let cap = Arc::clone(&cap_clone);
        async move {
            *cap.lock().unwrap() = Some(req.headers().clone());
            let body_bytes = read_body_bytes(req.into_body()).await;
            let body: Value = serde_json::from_slice(&body_bytes).unwrap();
            let id = body["id"].clone();
            match body["method"].as_str().unwrap() {
                "resources/read" => {
                    let uri = body["params"]["uri"].as_str().unwrap();
                    Ok(json_resp(
                        StatusCode::OK,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "resultType": "complete",
                                "contents": [{ "uri": uri, "text": "hello-jp" }],
                                "ttlMs": 15000,
                                "cacheScope": "public"
                            }
                        }),
                    ))
                }
                _ => Ok(json_resp(
                    StatusCode::NOT_FOUND,
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": "not found" } }),
                )),
            }
        }
    });

    let mux = McpMux::new([UpstreamId::parse("docs").unwrap()], transport);
    let caller = CallerId::new("caller-1");

    // 1. resources/read with non-ASCII UTF-8 URI uses QualifiedUri + base64 sentinel in Mcp-Name,
    //    and forwards unrecognized Mcp-Param-* unchanged!
    let q_uri = "mcp://docs/file:///日本語/ガイド.md";
    let mut r = req_2026(
        "resources/read",
        json!(1),
        json!({ "uri": q_uri }),
        Some(q_uri),
    );
    r.headers_mut()
        .insert("mcp-param-tenant", "acme".parse().unwrap());
    r.headers_mut()
        .insert("mcp-param-locale", encode_http_header_value("ja-JP テスト"));

    let (status, _hdrs, val) = read_json(mux.handle(&caller, r).await).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["result"]["contents"][0]["uri"], q_uri);
    assert_eq!(val["result"]["ttlMs"], 15000);
    assert_eq!(val["result"]["cacheScope"], "public");

    // Verify upstream saw UNWRAPPED URI in base64-sentinel Mcp-Name AND verbatim Mcp-Param-*!
    let up_hdrs = captured_headers.lock().unwrap().clone().unwrap();
    let up_mcp_name_raw = up_hdrs.get(MCP_NAME).unwrap();
    assert!(
        up_mcp_name_raw.to_str().unwrap().starts_with("=?base64?"),
        "non-ASCII upstream URI must be base64 sentinel encoded"
    );
    assert_eq!(
        decode_http_header_value(up_mcp_name_raw).unwrap(),
        "file:///日本語/ガイド.md"
    );
    assert_eq!(up_hdrs.get("mcp-param-tenant").unwrap(), "acme");
    assert_eq!(
        up_hdrs.get("mcp-param-locale").unwrap(),
        &encode_header_value("ja-JP テスト")
    );

    // 2. M12: -32020 HeaderMismatch (Mcp-Method != body method) -> HTTP 400
    let mut bad_method_hdr = req_2026("tools/list", json!(2), json!({}), None);
    bad_method_hdr
        .headers_mut()
        .insert(MCP_METHOD, "prompts/list".parse().unwrap());
    let (st, _, v) = read_json(mux.handle(&caller, bad_method_hdr).await).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_HEADER_MISMATCH);

    // 3. M12: -32020 HeaderMismatch (Mcp-Name != body params.uri) -> HTTP 400
    let bad_name_hdr = req_2026(
        "resources/read",
        json!(3),
        json!({ "uri": q_uri }),
        Some("mcp://docs/file:///other.md"),
    );
    let (st, _, v) = read_json(mux.handle(&caller, bad_name_hdr).await).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_HEADER_MISMATCH);

    // 4. M12: -32020 HeaderMismatch (MCP-Protocol-Version header != _meta protocolVersion) -> HTTP 400
    let bad_ver_mismatch = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(MCP_PROTOCOL_VERSION, PROTOCOL_2026_07_28)
        .header(MCP_METHOD, "tools/list")
        .body(full_body(
            serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/list",
                "params": {
                    "_meta": {
                        META_PROTOCOL_VERSION: PROTOCOL_2025_11_25,
                        META_CLIENT_CAPABILITIES: {}
                    }
                }
            }))
            .unwrap(),
        ))
        .unwrap();
    let (st, _, v) = read_json(mux.handle(&caller, bad_ver_mismatch).await).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_HEADER_MISMATCH);

    // 5. M12: -32022 UnsupportedProtocolVersion -> HTTP 400 with { supported, requested }
    let bad_ver = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(MCP_PROTOCOL_VERSION, "2099-01-01")
        .header(MCP_METHOD, "server/discover")
        .body(full_body(
            serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "server/discover",
                "params": {
                    "_meta": {
                        META_PROTOCOL_VERSION: "2099-01-01",
                        META_CLIENT_CAPABILITIES: {}
                    }
                }
            }))
            .unwrap(),
        ))
        .unwrap();
    let (st, _, v) = read_json(mux.handle(&caller, bad_ver).await).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_UNSUPPORTED_PROTOCOL_VERSION);
    assert_eq!(v["error"]["data"]["requested"], "2099-01-01");
    assert_eq!(v["error"]["data"]["supported"], json!(SUPPORTED_VERSIONS));

    // 6. M12: -32602 Invalid params for missing required _meta on 2026-07-28 -> HTTP 400
    let missing_meta = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(MCP_PROTOCOL_VERSION, PROTOCOL_2026_07_28)
        .header(MCP_METHOD, "server/discover")
        .body(full_body(
            serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "server/discover",
                "params": {}
            }))
            .unwrap(),
        ))
        .unwrap();
    let (st, _, v) = read_json(mux.handle(&caller, missing_meta).await).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_INVALID_PARAMS);

    // 7. M12: -32601 Method not found (including ping removed in 2026-07-28) -> HTTP 404
    let ping_2026 = req_2026("ping", json!(7), json!({}), None);
    let (st, _, v) = read_json(mux.handle(&caller, ping_2026).await).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(v["error"]["code"], ERR_METHOD_NOT_FOUND);

    // 8. M12: -32021 MissingRequiredClientCapability -> HTTP 400 with { requiredCapabilities }
    let mut req_caps = Map::new();
    req_caps.insert("elicitation".to_owned(), json!({}));
    let cfg = McpMuxConfig {
        required_client_capabilities: Some(req_caps),
        ..McpMuxConfig::default()
    };
    let mux_strict = McpMux::with_config([], MockTransport::new(), cfg);
    let r_no_cap = req_2026("server/discover", json!(8), json!({}), None);
    let (st, _, v) = read_json(mux_strict.handle(&caller, r_no_cap).await).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_MISSING_REQUIRED_CLIENT_CAPABILITY);
    assert_eq!(
        v["error"]["data"]["requiredCapabilities"],
        json!({ "elicitation": {} })
    );
}

/// Witness M7 + M5: MRTR (`input_required` + retried `inputResponses`) non-cacheability,
/// plus v2 flat `taskId`, v1 nested `task.taskId`, and embedded URI round-trip commutativity.
#[tokio::test]
async fn m5_m7_mrtr_and_tasks_v2_v1_roundtrip() {
    let transport = MockTransport::new().with_upstream("svc", |req| async move {
        let body: Value = serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
        let id = body["id"].clone();
        match body["method"].as_str().unwrap() {
            "tools/call" => {
                let name = body["params"]["name"].as_str().unwrap();
                match name {
                    "mrtr_tool" => {
                        if body["params"].get("inputResponses").is_some() {
                            assert_eq!(body["params"]["requestState"], "opaque-state-1");
                            Ok(json_resp(
                                StatusCode::OK,
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "resultType": "complete",
                                        "content": [
                                            { "type": "resource", "resource": { "uri": "svc://out/1", "text": "confirmed" } }
                                        ],
                                        "ttlMs": 99999,
                                        "cacheScope": "public"
                                    }
                                }),
                            ))
                        } else {
                            // Upstream even erroneously tries to attach ttlMs/cacheScope — mux MUST strip!
                            Ok(json_resp(
                                StatusCode::OK,
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "resultType": "input_required",
                                        "inputRequests": {
                                            "confirm": { "method": "elicitation/create", "params": { "message": "proceed?" } }
                                        },
                                        "requestState": "opaque-state-1",
                                        "ttlMs": 60000,
                                        "cacheScope": "public"
                                    }
                                }),
                            ))
                        }
                    }
                    "start_v2_task" => Ok(json_resp(
                        StatusCode::OK,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "resultType": "task",
                                "taskId": "job-v2-1",
                                "status": "working",
                                "ttlMs": 60000
                            }
                        }),
                    )),
                    "start_v1_task" => Ok(json_resp(
                        StatusCode::OK,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "task": {
                                    "taskId": "job-v1-9",
                                    "status": "working"
                                }
                            }
                        }),
                    )),
                    _ => unreachable!(),
                }
            }
            "tasks/get" => {
                assert_eq!(body["params"]["taskId"], "job-v2-1");
                Ok(json_resp(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "resultType": "complete",
                            "taskId": "job-v2-1",
                            "status": "completed",
                            "result": {
                                "content": [
                                    { "type": "resource_link", "uri": "svc://report/final.pdf", "name": "final" }
                                ]
                            }
                        }
                    }),
                ))
            }
            "tasks/update" => {
                assert_eq!(body["params"]["taskId"], "job-v2-1");
                Ok(json_resp(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "resultType": "complete",
                            "taskId": "job-v2-1",
                            "ttlMs": 12345,
                            "cacheScope": "public"
                        }
                    }),
                ))
            }
            "tasks/result" => {
                assert_eq!(body["params"]["taskId"], "job-v1-9");
                Ok(json_resp(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [
                                { "type": "resource", "resource": { "uri": "svc://legacy/res", "text": "v1" } }
                            ]
                        }
                    }),
                ))
            }
            "resources/read" => {
                let uri = body["params"]["uri"].as_str().unwrap();
                Ok(json_resp(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "resultType": "complete",
                            "contents": [{ "uri": uri, "text": format!("read:{uri}") }],
                            "ttlMs": 5000,
                            "cacheScope": "private"
                        }
                    }),
                ))
            }
            other => panic!("unexpected method {other}"),
        }
    });

    let mux = McpMux::new([UpstreamId::parse("svc").unwrap()], transport);
    let caller = CallerId::new("c1");

    // 1. MRTR interim response MUST strip ttlMs/cacheScope and set Cache-Control: no-store
    let r1 = req_2026(
        "tools/call",
        json!(1),
        json!({ "name": "svc__mrtr_tool", "arguments": {} }),
        Some("svc__mrtr_tool"),
    );
    let (st, hdrs, v) = read_json(mux.handle(&caller, r1).await).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(v["result"]["resultType"], "input_required");
    assert_eq!(v["result"]["requestState"], "opaque-state-1");
    assert!(v["result"].get("ttlMs").is_none());
    assert!(v["result"].get("cacheScope").is_none());

    // 2. MRTR retry with inputResponses MUST also strip cache hints & set Cache-Control: no-store
    let r2 = req_2026(
        "tools/call",
        json!(2),
        json!({
            "name": "svc__mrtr_tool",
            "arguments": {},
            "requestState": "opaque-state-1",
            "inputResponses": { "confirm": { "action": "accept" } }
        }),
        Some("svc__mrtr_tool"),
    );
    let (st, hdrs, v) = read_json(mux.handle(&caller, r2).await).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert!(v["result"].get("ttlMs").is_none());
    assert!(v["result"].get("cacheScope").is_none());
    let returned_uri = v["result"]["content"][0]["resource"]["uri"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(returned_uri, "mcp://svc/svc://out/1");

    // 3. v2 flat CreateTaskResult -> tasks/get -> embedded resource_link URI -> resources/read
    let r_v2 = req_2026(
        "tools/call",
        json!(3),
        json!({ "name": "svc__start_v2_task" }),
        Some("svc__start_v2_task"),
    );
    let (_, _, v) = read_json(mux.handle(&caller, r_v2).await).await;
    let q_task_v2 = v["result"]["taskId"].as_str().unwrap().to_owned();
    assert_eq!(q_task_v2, "svc__job-v2-1");

    // tasks/update (non-cacheable)
    let r_upd = req_2026(
        "tasks/update",
        json!(4),
        json!({ "taskId": q_task_v2, "inputResponses": { "k": {} } }),
        None,
    );
    let (st, hdrs, v) = read_json(mux.handle(&caller, r_upd).await).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert!(v["result"].get("ttlMs").is_none());

    // tasks/get -> GetTaskResult.result embedded URI rewritten -> round-trip into resources/read
    let r_get = req_2026("tasks/get", json!(5), json!({ "taskId": q_task_v2 }), None);
    let (_, _, v) = read_json(mux.handle(&caller, r_get).await).await;
    assert_eq!(v["result"]["taskId"], "svc__job-v2-1");
    let link_uri = v["result"]["result"]["content"][0]["uri"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(link_uri, "mcp://svc/svc://report/final.pdf");

    let r_read = req_2026(
        "resources/read",
        json!(6),
        json!({ "uri": link_uri }),
        Some(&link_uri),
    );
    let (_, _, v) = read_json(mux.handle(&caller, r_read).await).await;
    assert_eq!(v["result"]["contents"][0]["uri"], link_uri);
    assert_eq!(
        v["result"]["contents"][0]["text"],
        "read:svc://report/final.pdf"
    );

    // 4. v1 nested CreateTaskResult -> tasks/result -> embedded URI rewritten
    let r_v1 = req_2026(
        "tools/call",
        json!(7),
        json!({ "name": "svc__start_v1_task" }),
        Some("svc__start_v1_task"),
    );
    let (_, _, v) = read_json(mux.handle(&caller, r_v1).await).await;
    let q_task_v1 = v["result"]["task"]["taskId"].as_str().unwrap().to_owned();
    assert_eq!(q_task_v1, "svc__job-v1-9");

    let r_v1_res = req_2026(
        "tasks/result",
        json!(8),
        json!({ "taskId": q_task_v1 }),
        None,
    );
    let (_, _, v) = read_json(mux.handle(&caller, r_v1_res).await).await;
    assert_eq!(
        v["result"]["content"][0]["resource"]["uri"],
        "mcp://svc/svc://legacy/res"
    );
}

/// Witness M8: Bounded pagination (max 16 pages per upstream), deterministic sort,
/// and partial failure isolation (503 upstream does not break healthy upstreams).
#[tokio::test]
async fn m8_bounded_pagination_deterministic_sort_and_partial_failure() {
    let page_calls = Arc::new(AtomicUsize::new(0));
    let page_calls_clone = Arc::clone(&page_calls);

    let transport = MockTransport::new()
        // Upstream "beta": returns 20 pages of tools (mux MUST cap at 16!)
        .with_upstream("beta", move |req| {
            let calls = Arc::clone(&page_calls_clone);
            async move {
                let body: Value =
                    serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
                let id = body["id"].clone();
                let page_idx = body["params"]
                    .get("cursor")
                    .and_then(Value::as_str)
                    .and_then(|c| c.parse::<usize>().ok())
                    .unwrap_or(0);
                calls.fetch_add(1, Ordering::SeqCst);
                let next_cursor = if page_idx < 25 {
                    Some((page_idx + 1).to_string())
                } else {
                    None
                };
                let mut res = json!({
                    "resultType": "complete",
                    "tools": [{ "name": format!("tool-{page_idx:02}") }],
                    "ttlMs": 30000,
                    "cacheScope": "public"
                });
                if let Some(nc) = next_cursor {
                    res["nextCursor"] = json!(nc);
                }
                Ok(json_resp(
                    StatusCode::OK,
                    json!({ "jsonrpc": "2.0", "id": id, "result": res }),
                ))
            }
        })
        // Upstream "alpha": slower, single page, private cacheScope
        .with_upstream("alpha", |req| async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            let body: Value =
                serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
            let id = body["id"].clone();
            Ok(json_resp(
                StatusCode::OK,
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resultType": "complete",
                        "tools": [{ "name": "z_tool" }, { "name": "a_tool" }],
                        "ttlMs": 10000,
                        "cacheScope": "private"
                    }
                }),
            ))
        })
        // Upstream "gamma": failing with HTTP 503
        .with_upstream("gamma", |_req| async move {
            Ok(Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .body(full_body("upstream unavailable"))
                .unwrap())
        });

    let mux = McpMux::new(
        [
            UpstreamId::parse("gamma").unwrap(),
            UpstreamId::parse("beta").unwrap(),
            UpstreamId::parse("alpha").unwrap(),
        ],
        transport,
    );
    let caller = CallerId::new("c1");

    let (st, _, v) = read_json(
        mux.handle(&caller, req_2026("tools/list", json!(1), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Bounded at exactly 16 pages for beta!
    assert_eq!(page_calls.load(Ordering::SeqCst), 16);

    let names: Vec<&str> = v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 2 + 16);
    // Deterministically sorted even though alpha finished after beta!
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(names, sorted);
    assert_eq!(names[0], "alpha__a_tool");
    assert_eq!(names[1], "alpha__z_tool");
    assert_eq!(names[2], "beta__tool-00");
    assert_eq!(names[17], "beta__tool-15");

    // Partial failure clamps ttlMs = 0 and preserves absorbing Private scope
    assert_eq!(v["result"]["ttlMs"], 0);
    assert_eq!(v["result"]["cacheScope"], "private");
}

/// Witness M9: `subscriptions/listen` ack-first with subscriptionId & honored subset,
/// URI & taskId notification rewriting, 30s `: keepalive\n\n` (paused clock), graceful
/// completion response, and immediate upstream task drop on client disconnect.
#[tokio::test]
async fn m9_subscriptions_listen_keepalive_rewriting_completion_and_drop_cleanup() {
    tokio::time::pause();

    let (up_tx, up_rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(16);
    let up_rx_slot = Arc::new(Mutex::new(Some(up_rx)));
    let up_drop_flag = Arc::new(Mutex::new(None::<(Arc<AtomicBool>, Arc<Notify>)>));
    let up_drop_flag_clone = Arc::clone(&up_drop_flag);

    let transport = MockTransport::new()
        .with_upstream("cal", move |req| {
            let rx_slot = Arc::clone(&up_rx_slot);
            let drop_slot = Arc::clone(&up_drop_flag_clone);
            async move {
                let body: Value =
                    serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
                assert_eq!(body["method"], "subscriptions/listen");
                // Verify unwrapped URI and taskId reached upstream
                assert_eq!(
                    body["params"]["notifications"]["resourceSubscriptions"],
                    json!(["cal://ev/1"])
                );
                assert_eq!(body["params"]["notifications"]["taskIds"], json!(["t-7"]));

                let rx = rx_slot.lock().unwrap().take().unwrap();
                let (body, dropped, notify) = stream_body_with_drop_signal(rx);
                *drop_slot.lock().unwrap() = Some((dropped, notify));

                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "text/event-stream")
                    .header(X_ACCEL_BUFFERING, "no")
                    .body(body)
                    .unwrap())
            }
        })
        // Second upstream rejects subscriptions/listen (e.g. 2025-xx server)
        .with_upstream("legacy", |_req| async move {
            Ok(json_resp(
                StatusCode::NOT_FOUND,
                json!({ "jsonrpc": "2.0", "id": 1, "error": { "code": -32601, "message": "not found" } }),
            ))
        });

    let mux = McpMux::new(
        [
            UpstreamId::parse("cal").unwrap(),
            UpstreamId::parse("legacy").unwrap(),
        ],
        transport,
    );
    let caller = CallerId::new("sub-client");

    // Pre-seed upstream ack event so connect_one_subscription receives it immediately.
    up_tx
        .send(Ok(Frame::data(format_sse_json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/subscriptions/acknowledged",
            "params": {
                "notifications": {
                    "toolsListChanged": true,
                    "resourceSubscriptions": ["cal://ev/1"],
                    "taskIds": ["t-7"]
                },
                "_meta": { META_SUBSCRIPTION_ID: "sub-99" }
            }
        })))))
        .await
        .unwrap();

    let sub_req = req_2026(
        "subscriptions/listen",
        json!("sub-99"),
        json!({
            "notifications": {
                "toolsListChanged": true,
                "resourceSubscriptions": ["mcp://cal/cal://ev/1", "mcp://legacy/x://1"],
                "taskIds": ["cal__t-7"]
            }
        }),
        None,
    );

    let resp = mux.handle(&caller, sub_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get(X_ACCEL_BUFFERING).unwrap(), "no");
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/event-stream"
    );

    let mut body = resp.into_body();
    let mut parser = SseParser::new(1024 * 1024);

    // 1. First SSE event MUST be notifications/subscriptions/acknowledged with honored subset!
    let frame1 = body.frame().await.unwrap().unwrap().into_data().unwrap();
    let evs1 = parser.push(&frame1).unwrap();
    assert_eq!(evs1.len(), 1);
    let ack: Value = serde_json::from_str(&evs1[0].data).unwrap();
    assert_eq!(ack["method"], "notifications/subscriptions/acknowledged");
    assert_eq!(ack["params"]["_meta"][META_SUBSCRIPTION_ID], "sub-99");
    assert_eq!(ack["params"]["notifications"]["toolsListChanged"], true);
    assert_eq!(
        ack["params"]["notifications"]["resourceSubscriptions"],
        json!(["mcp://cal/cal://ev/1"])
    );
    assert_eq!(
        ack["params"]["notifications"]["taskIds"],
        json!(["cal__t-7"])
    );

    // 2. Advance paused clock by 30s -> MUST emit exact `: keepalive\n\n`!
    tokio::time::advance(Duration::from_secs(30)).await;
    let ka_frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(ka_frame.as_ref(), SSE_KEEPALIVE);

    // 3. Push notifications/resources/updated & notifications/tasks -> rewritten + subscriptionId!
    up_tx
        .send(Ok(Frame::data(format_sse_json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/resources/updated",
            "params": { "uri": "cal://ev/1" }
        })))))
        .await
        .unwrap();
    let f_res = body.frame().await.unwrap().unwrap().into_data().unwrap();
    let ev_res: Value = serde_json::from_str(&parser.push(&f_res).unwrap()[0].data).unwrap();
    assert_eq!(ev_res["method"], "notifications/resources/updated");
    assert_eq!(ev_res["params"]["uri"], "mcp://cal/cal://ev/1");
    assert_eq!(ev_res["params"]["_meta"][META_SUBSCRIPTION_ID], "sub-99");

    up_tx
        .send(Ok(Frame::data(format_sse_json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/tasks",
            "params": { "taskId": "t-7", "status": "completed" }
        })))))
        .await
        .unwrap();
    let f_task = body.frame().await.unwrap().unwrap().into_data().unwrap();
    let ev_task: Value = serde_json::from_str(&parser.push(&f_task).unwrap()[0].data).unwrap();
    assert_eq!(ev_task["method"], "notifications/tasks");
    assert_eq!(ev_task["params"]["taskId"], "cal__t-7");
    assert_eq!(ev_task["params"]["_meta"][META_SUBSCRIPTION_ID], "sub-99");

    // 4. Clean end of upstream -> graceful completion JSON-RPC response!
    drop(up_tx);
    let f_done = body.frame().await.unwrap().unwrap().into_data().unwrap();
    let ev_done: Value = serde_json::from_str(&parser.push(&f_done).unwrap()[0].data).unwrap();
    assert_eq!(ev_done["id"], "sub-99");
    assert_eq!(ev_done["result"]["resultType"], "complete");
    assert_eq!(ev_done["result"]["_meta"][META_SUBSCRIPTION_ID], "sub-99");
    assert!(body.frame().await.is_none());

    // 5. Part B: Client stream drop MUST abort upstream subscription tasks immediately!
    let (up_tx2, up_rx2) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(16);
    let up_rx2_slot = Arc::new(Mutex::new(Some(up_rx2)));
    let drop_flag2 = Arc::new(Mutex::new(None::<(Arc<AtomicBool>, Arc<Notify>)>));
    let drop_flag2_clone = Arc::clone(&drop_flag2);

    let transport2 = MockTransport::new().with_upstream("cal", move |_req| {
        let rx_slot = Arc::clone(&up_rx2_slot);
        let d_slot = Arc::clone(&drop_flag2_clone);
        async move {
            let rx = rx_slot.lock().unwrap().take().unwrap();
            let (b, dropped, notify) = stream_body_with_drop_signal(rx);
            *d_slot.lock().unwrap() = Some((dropped, notify));
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(b)
                .unwrap())
        }
    });
    up_tx2
        .send(Ok(Frame::data(format_sse_json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/subscriptions/acknowledged",
            "params": { "notifications": { "toolsListChanged": true } }
        })))))
        .await
        .unwrap();

    let mux2 = McpMux::new([UpstreamId::parse("cal").unwrap()], transport2);
    let resp2 = mux2
        .handle(
            &caller,
            req_2026(
                "subscriptions/listen",
                json!("sub-drop"),
                json!({ "notifications": { "toolsListChanged": true } }),
                None,
            ),
        )
        .await;
    let (dropped_atomic, drop_notify) = drop_flag2.lock().unwrap().clone().unwrap();
    assert!(!dropped_atomic.load(Ordering::SeqCst));

    // Drop downstream HTTP response body -> upstream reader task aborted -> upstream body dropped!
    drop(resp2);
    if !dropped_atomic.load(Ordering::SeqCst) {
        drop_notify.notified().await;
    }
    assert!(dropped_atomic.load(Ordering::SeqCst));
    drop(up_tx2);
}

/// Witness M10: HTTP stream drop cancels upstream future immediately; `notifications/cancelled`
/// is strictly scoped by `(CallerId, request_id)` so Caller B can NEVER cancel Caller A.
#[tokio::test]
async fn m10_caller_scoped_cancellation_and_http_drop() {
    struct DropFlag(Arc<AtomicBool>, Arc<Notify>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
            self.1.notify_waiters();
        }
    }

    let cancelled_forwarded = Arc::new(Mutex::new(Vec::<Value>::new()));
    let cf_clone = Arc::clone(&cancelled_forwarded);

    let started = Arc::new(Notify::new());
    let started_clone = Arc::clone(&started);
    let release_a = Arc::new(Notify::new());
    let release_a_clone = Arc::clone(&release_a);

    let transport = MockTransport::new().with_upstream("slow", move |req| {
        let cf = Arc::clone(&cf_clone);
        let st = Arc::clone(&started_clone);
        let rel = Arc::clone(&release_a_clone);
        async move {
            let body: Value =
                serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
            if body["method"] == "notifications/cancelled" {
                cf.lock().unwrap().push(body["params"]["requestId"].clone());
                return Ok(Response::builder()
                    .status(StatusCode::ACCEPTED)
                    .body(empty_body())
                    .unwrap());
            }
            let id = body["id"].clone();
            st.notify_waiters();
            rel.notified().await;
            Ok(json_resp(
                StatusCode::OK,
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "resultType": "complete", "content": [{ "type": "text", "text": "finished-a" }] }
                }),
            ))
        }
    });

    let mux = McpMux::new([UpstreamId::parse("slow").unwrap()], transport);
    let caller_a = CallerId::new("alice");
    let caller_b = CallerId::new("bob");

    // Start Alice's request id=77
    let mux_a = mux.clone();
    let alice_id = caller_a.clone();
    let task_a = tokio::spawn(async move {
        mux_a
            .handle(
                &alice_id,
                req_2026(
                    "tools/call",
                    json!(77),
                    json!({ "name": "slow__work" }),
                    Some("slow__work"),
                ),
            )
            .await
    });

    started.notified().await;

    // Bob tries to cancel id=77 -> MUST NOT affect Alice or forward to upstream!
    let cancel_from_bob = req_2025(
        Some(PROTOCOL_2025_11_25),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": 77 }
        }),
    );
    let resp_bob = mux.handle(&caller_b, cancel_from_bob).await;
    assert_eq!(resp_bob.status(), StatusCode::ACCEPTED);
    assert!(cancelled_forwarded.lock().unwrap().is_empty());

    // Release Alice -> Alice completes cleanly!
    release_a.notify_waiters();
    let (st, _, v) = read_json(task_a.await.unwrap()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["result"]["content"][0]["text"], "finished-a");

    // Now test HTTP future drop cancels upstream immediately!
    let up_dropped = Arc::new(AtomicBool::new(false));
    let up_drop_notify = Arc::new(Notify::new());
    let up_started = Arc::new(Notify::new());
    let d1 = Arc::clone(&up_dropped);
    let d2 = Arc::clone(&up_drop_notify);
    let s1 = Arc::clone(&up_started);

    let transport_drop = MockTransport::new().with_upstream("hang", move |_req| {
        let _guard = DropFlag(Arc::clone(&d1), Arc::clone(&d2));
        let st = Arc::clone(&s1);
        async move {
            let _keep = _guard;
            st.notify_waiters();
            std::future::pending::<Result<Response<MuxBody>, TransportError>>().await
        }
    });
    let mux_drop = McpMux::new([UpstreamId::parse("hang").unwrap()], transport_drop);
    let handle_task = tokio::spawn(async move {
        mux_drop
            .handle(
                &caller_a,
                req_2026(
                    "tools/call",
                    json!(88),
                    json!({ "name": "hang__forever" }),
                    Some("hang__forever"),
                ),
            )
            .await
    });
    up_started.notified().await;
    handle_task.abort();
    if !up_dropped.load(Ordering::SeqCst) {
        up_drop_notify.notified().await;
    }
    assert!(up_dropped.load(Ordering::SeqCst));
}

/// Witness M11: Mixed `2026-07-28` + `2025-xx` upstreams, auto-detection fallback,
/// in-memory `Mcp-Session-Id`, bounded 1x `404` re-init, SSE upstream responses & progress,
/// `resultType: "complete"` injection, and downstream `2025-xx` stateless adapter.
#[tokio::test]
async fn m11_mixed_generation_bridging_reinit_sse_progress_and_2025_downstream() {
    let init_count = Arc::new(AtomicUsize::new(0));
    let init_count_clone = Arc::clone(&init_count);
    let active_session = Arc::new(Mutex::new(String::new()));
    let active_session_clone = Arc::clone(&active_session);
    let expire_once = Arc::new(AtomicBool::new(true));
    let expire_once_clone = Arc::clone(&expire_once);

    let transport = MockTransport::new()
        // Modern 2026-07-28 upstream with SSE progress + logLevel gating
        .with_upstream("modern", |req| async move {
            let body: Value =
                serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
            let id = body["id"].clone();
            match body["method"].as_str().unwrap() {
                "server/discover" => Ok(json_resp(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "resultType": "complete",
                            "supportedVersions": [PROTOCOL_2026_07_28],
                            "capabilities": {
                                "tools": { "listChanged": true },
                                "extensions": { "io.modelcontextprotocol/tasks": {} }
                            },
                            "instructions": "Modern server ready",
                            "ttlMs": 60000,
                            "cacheScope": "public"
                        }
                    }),
                )),
                "tools/list" => Ok(json_resp(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "resultType": "complete",
                            "tools": [{ "name": "stream_work" }],
                            "ttlMs": 60000,
                            "cacheScope": "public"
                        }
                    }),
                )),
                "tools/call" => {
                    // Stream notifications/progress, notifications/message, and final result over SSE
                    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(8);
                    tokio::spawn(async move {
                        let _ = tx
                            .send(Ok(Frame::data(format_sse_json(&json!({
                                "jsonrpc": "2.0",
                                "method": "notifications/progress",
                                "params": { "progressToken": "p1", "progress": 50, "total": 100 }
                            })))))
                            .await;
                        let _ = tx
                            .send(Ok(Frame::data(format_sse_json(&json!({
                                "jsonrpc": "2.0",
                                "method": "notifications/message",
                                "params": { "level": "info", "data": "log line" }
                            })))))
                            .await;
                        let _ = tx
                            .send(Ok(Frame::data(format_sse_json(&json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "resultType": "complete",
                                    "content": [{ "type": "text", "text": "stream-done" }]
                                }
                            })))))
                            .await;
                    });
                    let (b, _, _) = stream_body_with_drop_signal(rx);
                    Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "text/event-stream")
                        .body(b)
                        .unwrap())
                }
                _ => Ok(json_resp(
                    StatusCode::NOT_FOUND,
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": "not found" } }),
                )),
            }
        })
        // Legacy 2025-11-25 upstream: rejects server/discover (-32601), issues Mcp-Session-Id,
        // responds with SSE on tools/list, expires session once with HTTP 404, omits resultType!
        .with_upstream("legacy", move |req| {
            let inits = Arc::clone(&init_count_clone);
            let sess = Arc::clone(&active_session_clone);
            let exp = Arc::clone(&expire_once_clone);
            async move {
                let hdr_sid = req
                    .headers()
                    .get(MCP_SESSION_ID)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let body: Value =
                    serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
                let id = body.get("id").cloned().unwrap_or(Value::Null);
                match body["method"].as_str().unwrap() {
                    "server/discover" => Ok(json_resp(
                        StatusCode::NOT_FOUND,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32601, "message": "Method not found" }
                        }),
                    )),
                    "initialize" => {
                        let n = inits.fetch_add(1, Ordering::SeqCst) + 1;
                        let new_sid = format!("sess-{n}");
                        *sess.lock().unwrap() = new_sid.clone();
                        // Return initialize over SSE to exercise 2025-xx SSE decoding!
                        let sse_payload = format_sse_json(&json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "protocolVersion": PROTOCOL_2025_11_25,
                                "capabilities": {
                                    "resources": { "subscribe": true, "listChanged": true },
                                    "tools": { "listChanged": false }
                                },
                                "serverInfo": { "name": "legacy-mcp", "version": "1.0" },
                                "instructions": "Legacy server ready"
                            }
                        }));
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "text/event-stream")
                            .header(MCP_SESSION_ID, new_sid)
                            .body(full_body(sse_payload))
                            .unwrap())
                    }
                    "notifications/initialized" => Ok(Response::builder()
                        .status(StatusCode::ACCEPTED)
                        .body(empty_body())
                        .unwrap()),
                    "tools/list" => {
                        let expected = sess.lock().unwrap().clone();
                        assert_eq!(hdr_sid.as_deref(), Some(expected.as_str()));
                        let sse_payload = format_sse_json(&json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "tools": [{ "name": "old_tool" }]
                            }
                        }));
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "text/event-stream")
                            .body(full_body(sse_payload))
                            .unwrap())
                    }
                    "tools/call" => {
                        let expected = sess.lock().unwrap().clone();
                        // Expire the first session once with 404 to test bounded 1x auto re-init!
                        if exp.swap(false, Ordering::SeqCst) {
                            return Ok(Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(full_body("session expired"))
                                .unwrap());
                        }
                        assert_eq!(hdr_sid.as_deref(), Some(expected.as_str()));
                        // Legacy 2025-xx result intentionally omits resultType!
                        Ok(json_resp(
                            StatusCode::OK,
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "content": [{ "type": "text", "text": format!("legacy-ok:{expected}") }]
                                }
                            }),
                        ))
                    }
                    other => panic!("unexpected legacy method {other}"),
                }
            }
        });

    let mux = McpMux::new(
        [
            UpstreamId::parse("modern").unwrap(),
            UpstreamId::parse("legacy").unwrap(),
        ],
        transport,
    );
    let caller = CallerId::new("c1");

    // 1. 2026-07-28 server/discover merges modern + auto-detected legacy 2025-xx!
    let (st, _, disc) = read_json(
        mux.handle(
            &caller,
            req_2026("server/discover", json!(1), json!({}), None),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(disc["result"]["resultType"], "complete");
    assert_eq!(disc["result"]["capabilities"]["tools"]["listChanged"], true);
    assert_eq!(
        disc["result"]["capabilities"]["resources"]["subscribe"],
        true
    );
    assert!(
        disc["result"]["capabilities"]["extensions"]["io.modelcontextprotocol/tasks"].is_object()
    );
    assert!(
        disc["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("Modern server ready")
    );
    assert!(
        disc["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("Legacy server ready")
    );
    // Legacy upstream contributed conservative CacheHint -> merged ttlMs=0, cacheScope="private"
    assert_eq!(disc["result"]["ttlMs"], 0);
    assert_eq!(disc["result"]["cacheScope"], "private");
    assert_eq!(init_count.load(Ordering::SeqCst), 1);

    // 2. 2026-07-28 tools/list merges modern JSON + legacy SSE!
    let (st, _, list) = read_json(
        mux.handle(&caller, req_2026("tools/list", json!(2), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["legacy__old_tool", "modern__stream_work"]);

    // 3. 2026-07-28 tools/call -> legacy 2025-xx hits 404 -> 1x auto re-init -> succeeds
    //    AND injects "resultType": "complete"!
    let (st, _, call_leg) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "tools/call",
                json!(3),
                json!({ "name": "legacy__old_tool" }),
                Some("legacy__old_tool"),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(init_count.load(Ordering::SeqCst), 2);
    assert_eq!(call_leg["result"]["resultType"], "complete");
    assert_eq!(call_leg["result"]["content"][0]["text"], "legacy-ok:sess-2");

    // 4. 2026-07-28 SSE progress pass-through + logLevel gating!
    // Without logLevel -> notifications/message suppressed, notifications/progress forwarded!
    let sse_resp = mux
        .handle(
            &caller,
            req_2026(
                "tools/call",
                json!(4),
                json!({ "name": "modern__stream_work" }),
                Some("modern__stream_work"),
            ),
        )
        .await;
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert_eq!(sse_resp.headers().get(X_ACCEL_BUFFERING).unwrap(), "no");
    let raw_sse = read_body_bytes(sse_resp.into_body()).await;
    let mut parser = SseParser::new(1024 * 1024);
    let evs = parser.push(&raw_sse).unwrap();
    assert_eq!(
        evs.len(),
        2,
        "notifications/message must be suppressed when logLevel omitted"
    );
    let ev0: Value = serde_json::from_str(&evs[0].data).unwrap();
    let ev1: Value = serde_json::from_str(&evs[1].data).unwrap();
    assert_eq!(ev0["method"], "notifications/progress");
    assert_eq!(ev1["result"]["content"][0]["text"], "stream-done");

    // With logLevel -> notifications/message IS forwarded!
    let sse_resp_log = mux
        .handle(
            &caller,
            req_2026(
                "tools/call",
                json!(5),
                json!({
                    "name": "modern__stream_work",
                    "_meta": { META_LOG_LEVEL: "info" }
                }),
                Some("modern__stream_work"),
            ),
        )
        .await;
    let raw_sse_log = read_body_bytes(sse_resp_log.into_body()).await;
    let mut parser2 = SseParser::new(1024 * 1024);
    let evs_log = parser2.push(&raw_sse_log).unwrap();
    assert_eq!(evs_log.len(), 3);
    assert_eq!(
        serde_json::from_str::<Value>(&evs_log[1].data).unwrap()["method"],
        "notifications/message"
    );

    // 5. Downstream 2025-xx stateless adapter:
    //    - GET /mcp -> 405 Method Not Allowed
    let get_req = Request::builder()
        .method(Method::GET)
        .uri("/mcp")
        .body(empty_body())
        .unwrap();
    let get_resp = mux.handle(&caller, get_req).await;
    assert_eq!(get_resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(get_resp.headers().get(header::ALLOW).unwrap(), "POST");

    //    - initialize -> NO Mcp-Session-Id, subscribe: false, listChanged: false
    let init_2025 = req_2025(
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_2025_11_25,
                "capabilities": {},
                "clientInfo": { "name": "old-client", "version": "0.1" }
            }
        }),
    );
    let (st, hdrs, init_v) = read_json(mux.handle(&caller, init_2025).await).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        hdrs.get(MCP_SESSION_ID).is_none(),
        "2025-xx adapter MUST NOT issue Mcp-Session-Id"
    );
    assert_eq!(init_v["result"]["protocolVersion"], PROTOCOL_2025_11_25);
    assert_eq!(
        init_v["result"]["capabilities"]["resources"]["subscribe"],
        false
    );
    assert_eq!(
        init_v["result"]["capabilities"]["resources"]["listChanged"],
        false
    );
    assert_eq!(
        init_v["result"]["capabilities"]["tools"]["listChanged"],
        false
    );

    //    - notifications/initialized -> 202 Accepted
    let notif_init = req_2025(
        Some(PROTOCOL_2025_11_25),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    );
    let notif_resp = mux.handle(&caller, notif_init).await;
    assert_eq!(notif_resp.status(), StatusCode::ACCEPTED);

    //    - ping -> {}
    let ping_2025 = req_2025(
        Some(PROTOCOL_2025_11_25),
        json!({ "jsonrpc": "2.0", "id": 11, "method": "ping" }),
    );
    let (st, _, ping_v) = read_json(mux.handle(&caller, ping_2025).await).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ping_v["result"], json!({}));

    //    - 2025-xx client calling tools/list delegates seamlessly to 2026-07-28 core
    let list_2025 = req_2025(
        Some(PROTOCOL_2025_11_25),
        json!({ "jsonrpc": "2.0", "id": 12, "method": "tools/list" }),
    );
    let (st, _, lv) = read_json(mux.handle(&caller, list_2025).await).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(lv["result"]["tools"].as_array().unwrap().len(), 2);
}

/// Witness M5 + M6 + M7 + M8 + M10 + M11 + M12 additional edge cases:
/// - prompts/list, prompts/get (base64 Mcp-Name + embedded URI round-trip -> resources/read)
/// - resources/list, resources/templates/list, tasks/list (v1), tasks/cancel
/// - completion/complete for BOTH ref/prompt (QualifiedName) and ref/resource (QualifiedUri)
/// - MRTR retry on resources/read strips ttlMs/cacheScope + sets Cache-Control: no-store
/// - cursor cycle detection stops pagination cleanly
/// - same-caller notifications/cancelled aborts in-flight call & forwards to upstream
/// - bounded 1x 404 re-init stops if upstream keeps returning 404
/// - cold-start 2025-xx upstream call before server/discover
/// - upstream -32021 MissingRequiredClientCapability preserved verbatim (HTTP 400)
#[tokio::test]
async fn comprehensive_edge_cases_prompts_completions_cycles_cancel_and_404_bound() {
    let cycle_calls = Arc::new(AtomicUsize::new(0));
    let cycle_calls_c = Arc::clone(&cycle_calls);
    let persistent_404_inits = Arc::new(AtomicUsize::new(0));
    let persistent_404_inits_c = Arc::clone(&persistent_404_inits);

    let transport = MockTransport::new()
        .with_upstream("wiki", move |req| {
            let cycles = Arc::clone(&cycle_calls_c);
            async move {
                let up_name_hdr = req.headers().get(MCP_NAME).cloned();
                let body: Value =
                    serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
                let id = body["id"].clone();
                match body["method"].as_str().unwrap() {
                    "prompts/list" => {
                        cycles.fetch_add(1, Ordering::SeqCst);
                        Ok(json_resp(
                            StatusCode::OK,
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "resultType": "complete",
                                    "prompts": [{ "name": "要約プロンプト" }],
                                    "nextCursor": "stuck-cursor",
                                    "ttlMs": 10000,
                                    "cacheScope": "public"
                                }
                            }),
                        ))
                    }
                    "prompts/get" => {
                        assert_eq!(body["params"]["name"], "要約プロンプト");
                        assert_eq!(
                            decode_http_header_value(up_name_hdr.as_ref().unwrap()).unwrap(),
                            "要約プロンプト"
                        );
                        Ok(json_resp(
                            StatusCode::OK,
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "resultType": "complete",
                                    "messages": [{
                                        "role": "user",
                                        "content": {
                                            "type": "resource",
                                            "resource": { "uri": "wiki://page/1", "text": "doc" }
                                        }
                                    }]
                                }
                            }),
                        ))
                    }
                    "resources/list" => Ok(json_resp(
                        StatusCode::OK,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "resultType": "complete",
                                "resources": [{ "uri": "wiki://page/1", "name": "p1" }],
                                "ttlMs": 20000,
                                "cacheScope": "public"
                            }
                        }),
                    )),
                    "resources/templates/list" => Ok(json_resp(
                        StatusCode::OK,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "resultType": "complete",
                                "resourceTemplates": [{ "uriTemplate": "wiki://page/{id}", "name": "page" }],
                                "ttlMs": 20000,
                                "cacheScope": "public"
                            }
                        }),
                    )),
                    "resources/read" => {
                        let uri = body["params"]["uri"].as_str().unwrap();
                        Ok(json_resp(
                            StatusCode::OK,
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "resultType": "complete",
                                    "contents": [{ "uri": uri, "text": "wiki-body" }],
                                    "ttlMs": 30000,
                                    "cacheScope": "public"
                                }
                            }),
                        ))
                    }
                    "completion/complete" => {
                        let ref_type = body["params"]["ref"]["type"].as_str().unwrap();
                        let val = match ref_type {
                            "ref/prompt" => {
                                assert_eq!(body["params"]["ref"]["name"], "要約プロンプト");
                                "prompt-arg"
                            }
                            "ref/resource" => {
                                assert_eq!(body["params"]["ref"]["uri"], "wiki://page/{id}");
                                "42"
                            }
                            other => panic!("unexpected ref type {other}"),
                        };
                        Ok(json_resp(
                            StatusCode::OK,
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "resultType": "complete",
                                    "completion": { "values": [val] }
                                }
                            }),
                        ))
                    }
                    "tasks/list" => Ok(json_resp(
                        StatusCode::OK,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "tasks": [{ "taskId": "tk-1", "status": "working" }]
                            }
                        }),
                    )),
                    "tasks/cancel" => {
                        assert_eq!(body["params"]["taskId"], "tk-1");
                        Ok(json_resp(
                            StatusCode::OK,
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "resultType": "complete",
                                    "taskId": "tk-1",
                                    "status": "cancelled"
                                }
                            }),
                        ))
                    }
                    "tools/call" => {
                        // Upstream emits -32021 MissingRequiredClientCapability
                        Ok(json_resp(
                            StatusCode::BAD_REQUEST,
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": {
                                    "code": ERR_MISSING_REQUIRED_CLIENT_CAPABILITY,
                                    "message": "need sampling",
                                    "data": { "requiredCapabilities": { "sampling": {} } }
                                }
                            }),
                        ))
                    }
                    other => panic!("unexpected wiki method {other}"),
                }
            }
        })
        // Legacy upstream that ALWAYS returns 404 on tools/call even after re-init (bounded 1x check!)
        .with_upstream("broken404", move |req| {
            let inits = Arc::clone(&persistent_404_inits_c);
            async move {
                let body: Value =
                    serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
                let id = body.get("id").cloned().unwrap_or(Value::Null);
                match body["method"].as_str().unwrap() {
                    "server/discover" => Ok(json_resp(
                        StatusCode::NOT_FOUND,
                        json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": "no" } }),
                    )),
                    "initialize" => {
                        let n = inits.fetch_add(1, Ordering::SeqCst) + 1;
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/json")
                            .header(MCP_SESSION_ID, format!("s-{n}"))
                            .body(full_body(
                                serde_json::to_vec(&json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "protocolVersion": PROTOCOL_2025_11_25,
                                        "capabilities": {},
                                        "serverInfo": { "name": "b404", "version": "1" }
                                    }
                                }))
                                .unwrap(),
                            ))
                            .unwrap())
                    }
                    "notifications/initialized" => Ok(Response::builder()
                        .status(StatusCode::ACCEPTED)
                        .body(empty_body())
                        .unwrap()),
                    _ => Ok(Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(full_body("always gone"))
                        .unwrap()),
                }
            }
        });

    let mux = McpMux::new(
        [
            UpstreamId::parse("wiki").unwrap(),
            UpstreamId::parse("broken404").unwrap(),
        ],
        transport,
    );
    let caller = CallerId::new("c1");

    // 1. prompts/list with repeating nextCursor -> cycle guard stops after 2 calls (not 16)!
    let (st, _, v) = read_json(
        mux.handle(&caller, req_2026("prompts/list", json!(1), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cycle_calls.load(Ordering::SeqCst), 2);
    assert_eq!(v["result"]["prompts"][0]["name"], "wiki__要約プロンプト");

    // 2. prompts/get with non-ASCII base64 Mcp-Name -> embedded URI -> resources/read
    let (st, _, v) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "prompts/get",
                json!(2),
                json!({ "name": "wiki__要約プロンプト" }),
                Some("wiki__要約プロンプト"),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let embedded_uri = v["result"]["messages"][0]["content"]["resource"]["uri"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(embedded_uri, "mcp://wiki/wiki://page/1");

    // 3. resources/read MRTR retry (with inputResponses) MUST strip ttlMs/cacheScope & set no-store!
    let (st, hdrs, v) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "resources/read",
                json!(3),
                json!({
                    "uri": embedded_uri,
                    "inputResponses": { "auth": { "action": "accept" } }
                }),
                Some(&embedded_uri),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert!(v["result"].get("ttlMs").is_none());
    assert!(v["result"].get("cacheScope").is_none());

    // 4. resources/list & resources/templates/list
    let (_, _, rl) = read_json(
        mux.handle(
            &caller,
            req_2026("resources/list", json!(4), json!({}), None),
        )
        .await,
    )
    .await;
    assert_eq!(
        rl["result"]["resources"][0]["uri"],
        "mcp://wiki/wiki://page/1"
    );

    let (_, _, rtl) = read_json(
        mux.handle(
            &caller,
            req_2026("resources/templates/list", json!(5), json!({}), None),
        )
        .await,
    )
    .await;
    assert_eq!(
        rtl["result"]["resourceTemplates"][0]["uriTemplate"],
        "mcp://wiki/wiki://page/{id}"
    );

    // 5. completion/complete for BOTH ref/prompt (QualifiedName) and ref/resource (QualifiedUri)
    let (st, _, cp) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "completion/complete",
                json!(6),
                json!({
                    "ref": { "type": "ref/prompt", "name": "wiki__要約プロンプト" },
                    "argument": { "name": "q", "value": "p" }
                }),
                None,
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cp["result"]["completion"]["values"][0], "prompt-arg");

    let (st, _, cr) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "completion/complete",
                json!(7),
                json!({
                    "ref": { "type": "ref/resource", "uri": "mcp://wiki/wiki://page/{id}" },
                    "argument": { "name": "id", "value": "4" }
                }),
                None,
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cr["result"]["completion"]["values"][0], "42");

    // 6. tasks/list (v1) + tasks/cancel
    let (_, _, tl) = read_json(
        mux.handle(&caller, req_2026("tasks/list", json!(8), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(tl["result"]["tasks"][0]["taskId"], "wiki__tk-1");

    let (st, _, tc) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "tasks/cancel",
                json!(9),
                json!({ "taskId": "wiki__tk-1" }),
                None,
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(tc["result"]["taskId"], "wiki__tk-1");

    // 7. Upstream -32021 MissingRequiredClientCapability preserved with HTTP 400
    let (st, _, cap_err) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "tools/call",
                json!(10),
                json!({ "name": "wiki__needs_sampling" }),
                Some("wiki__needs_sampling"),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        cap_err["error"]["code"],
        ERR_MISSING_REQUIRED_CLIENT_CAPABILITY
    );
    assert_eq!(
        cap_err["error"]["data"]["requiredCapabilities"],
        json!({ "sampling": {} })
    );

    // 8. Bounded 1x 404 re-init on already-V2025 broken404: increments by strictly 1, never loops!
    let before_inits = persistent_404_inits.load(Ordering::SeqCst);
    let (st, _, _) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "tools/call",
                json!(11),
                json!({ "name": "broken404__do" }),
                Some("broken404__do"),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);
    assert_eq!(
        persistent_404_inits.load(Ordering::SeqCst) - before_inits,
        1,
        "404 re-init must be strictly bounded to 1 retry per request"
    );

    // 8b. Cold-start 2025-xx upstream on a fresh mux (no prior server/discover):
    //     triggers 1 cold-start init + 1 bounded 404 re-init = 2 total!
    let cold_inits = Arc::new(AtomicUsize::new(0));
    let cold_inits_c = Arc::clone(&cold_inits);
    let cold_transport = MockTransport::new().with_upstream("cold404", move |req| {
        let inits = Arc::clone(&cold_inits_c);
        async move {
            let body: Value =
                serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
            let id = body.get("id").cloned().unwrap_or(Value::Null);
            match body["method"].as_str().unwrap() {
                "server/discover" => Ok(json_resp(
                    StatusCode::NOT_FOUND,
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": "no" } }),
                )),
                "initialize" => {
                    let n = inits.fetch_add(1, Ordering::SeqCst) + 1;
                    Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(MCP_SESSION_ID, format!("cs-{n}"))
                        .body(full_body(
                            serde_json::to_vec(&json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "protocolVersion": PROTOCOL_2025_11_25,
                                    "capabilities": {},
                                    "serverInfo": { "name": "cold404", "version": "1" }
                                }
                            }))
                            .unwrap(),
                        ))
                        .unwrap())
                }
                "notifications/initialized" => Ok(Response::builder()
                    .status(StatusCode::ACCEPTED)
                    .body(empty_body())
                    .unwrap()),
                _ => Ok(Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(full_body("gone"))
                    .unwrap()),
            }
        }
    });
    let cold_mux = McpMux::new([UpstreamId::parse("cold404").unwrap()], cold_transport);
    let (st, _, _) = read_json(
        cold_mux
            .handle(
                &caller,
                req_2026(
                    "tools/call",
                    json!(12),
                    json!({ "name": "cold404__do" }),
                    Some("cold404__do"),
                ),
            )
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);
    assert_eq!(cold_inits.load(Ordering::SeqCst), 2);

    // 9. Same-caller notifications/cancelled aborts in-flight call AND forwards to upstream!
    let cancel_fwd = Arc::new(Mutex::new(Vec::<Value>::new()));
    let cf_c = Arc::clone(&cancel_fwd);
    let started = Arc::new(Notify::new());
    let started_c = Arc::clone(&started);

    let transport_c = MockTransport::new().with_upstream("work", move |req| {
        let cf = Arc::clone(&cf_c);
        let st = Arc::clone(&started_c);
        async move {
            let body: Value =
                serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
            if body["method"] == "notifications/cancelled" {
                cf.lock().unwrap().push(body["params"]["requestId"].clone());
                return Ok(Response::builder()
                    .status(StatusCode::ACCEPTED)
                    .body(empty_body())
                    .unwrap());
            }
            st.notify_waiters();
            std::future::pending::<Result<Response<MuxBody>, TransportError>>().await
        }
    });
    let mux_c = McpMux::new([UpstreamId::parse("work").unwrap()], transport_c);
    let mux_c2 = mux_c.clone();
    let c1 = caller.clone();
    let inflight = tokio::spawn(async move {
        mux_c2
            .handle(
                &c1,
                req_2026(
                    "tools/call",
                    json!("req-cancel-me"),
                    json!({ "name": "work__long" }),
                    Some("work__long"),
                ),
            )
            .await
    });
    started.notified().await;

    let cancel_req = req_2025(
        Some(PROTOCOL_2025_11_25),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": "req-cancel-me" }
        }),
    );
    let resp_cancel = mux_c.handle(&caller, cancel_req).await;
    assert_eq!(resp_cancel.status(), StatusCode::ACCEPTED);
    assert_eq!(*cancel_fwd.lock().unwrap(), vec![json!("req-cancel-me")]);

    let cancelled_resp = inflight.await.unwrap();
    assert_eq!(cancelled_resp.status(), StatusCode::REQUEST_TIMEOUT);
}

/// Regression witness (M9): stalling upstream returning `200 text/event-stream` without an
/// initial SSE event MUST time out after `subscription_ack_timeout`, drop its open stream,
/// and allow healthy upstreams to acknowledge cleanly.
#[tokio::test]
async fn m9_subscription_ack_timeout_skips_stalling_upstream() {
    tokio::time::pause();

    // Keep sender alive so stalling upstream never closes EOF on its own.
    let (_stall_tx, stall_rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(4);
    let stall_rx_slot = Arc::new(Mutex::new(Some(stall_rx)));
    let stall_drop_slot = Arc::new(Mutex::new(None::<(Arc<AtomicBool>, Arc<Notify>)>));
    let stall_drop_slot_c = Arc::clone(&stall_drop_slot);
    let stall_connected = Arc::new(Notify::new());
    let stall_connected_c = Arc::clone(&stall_connected);

    let (ok_tx, ok_rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(8);
    let ok_rx_slot = Arc::new(Mutex::new(Some(ok_rx)));

    let transport = MockTransport::new()
        .with_upstream("stall", move |_req| {
            let rx_slot = Arc::clone(&stall_rx_slot);
            let d_slot = Arc::clone(&stall_drop_slot_c);
            let conn = Arc::clone(&stall_connected_c);
            async move {
                let rx = rx_slot.lock().unwrap().take().unwrap();
                let (body, dropped, notify) = stream_body_with_drop_signal(rx);
                *d_slot.lock().unwrap() = Some((dropped, notify));
                conn.notify_waiters();
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "text/event-stream")
                    .body(body)
                    .unwrap())
            }
        })
        .with_upstream("healthy", move |_req| {
            let rx_slot = Arc::clone(&ok_rx_slot);
            async move {
                let rx = rx_slot.lock().unwrap().take().unwrap();
                let (body, _, _) = stream_body_with_drop_signal(rx);
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "text/event-stream")
                    .body(body)
                    .unwrap())
            }
        });

    ok_tx
        .send(Ok(Frame::data(format_sse_json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/subscriptions/acknowledged",
            "params": {
                "notifications": {
                    "toolsListChanged": true,
                    "resourceSubscriptions": ["ok://doc/1"]
                }
            }
        })))))
        .await
        .unwrap();

    let mux = McpMux::new(
        [
            UpstreamId::parse("stall").unwrap(),
            UpstreamId::parse("healthy").unwrap(),
        ],
        transport,
    );
    let caller = CallerId::new("c-timeout");
    let mux_handle = mux.clone();
    let handle_task = tokio::spawn(async move {
        mux_handle
            .handle(
                &caller,
                req_2026(
                    "subscriptions/listen",
                    json!("sub-timeout"),
                    json!({
                        "notifications": {
                            "toolsListChanged": true,
                            "resourceSubscriptions": [
                                "mcp://healthy/ok://doc/1",
                                "mcp://stall/bad://doc/2"
                            ]
                        }
                    }),
                    None,
                ),
            )
            .await
    });

    // Wait until stalling upstream has actually handed back its open SSE body.
    stall_connected.notified().await;
    let (stall_dropped, stall_drop_notify) = stall_drop_slot.lock().unwrap().clone().unwrap();
    assert!(!stall_dropped.load(Ordering::SeqCst));

    // Advance paused clock by DEFAULT_SUBSCRIPTION_ACK_TIMEOUT -> stalling upstream times out & drops.
    tokio::time::advance(DEFAULT_SUBSCRIPTION_ACK_TIMEOUT).await;
    let resp = handle_task.await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    if !stall_dropped.load(Ordering::SeqCst) {
        stall_drop_notify.notified().await;
    }
    assert!(
        stall_dropped.load(Ordering::SeqCst),
        "timed-out stalling upstream SSE body must be dropped"
    );

    // First SSE event MUST honor only the healthy upstream!
    let mut body = resp.into_body();
    let mut parser = SseParser::new(1024 * 1024);
    let f1 = body.frame().await.unwrap().unwrap().into_data().unwrap();
    let ack: Value = serde_json::from_str(&parser.push(&f1).unwrap()[0].data).unwrap();
    assert_eq!(ack["method"], "notifications/subscriptions/acknowledged");
    assert_eq!(ack["params"]["_meta"][META_SUBSCRIPTION_ID], "sub-timeout");
    assert_eq!(ack["params"]["notifications"]["toolsListChanged"], true);
    assert_eq!(
        ack["params"]["notifications"]["resourceSubscriptions"],
        json!(["mcp://healthy/ok://doc/1"])
    );
    drop(ok_tx);
}

/// Regression witness (M9/M10): dropping an in-flight request future during `subscriptions/listen`
/// connect phase, `server/discover`, or `tools/list` (`fan_out`) MUST immediately abort all
/// spawned upstream tasks (via `JoinSet`) without leaking open upstream futures/streams.
#[tokio::test]
async fn m10_joinset_drop_cancels_connect_discover_and_fan_out() {
    struct DropSentinel(Arc<AtomicBool>, Arc<Notify>);
    impl Drop for DropSentinel {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
            self.1.notify_waiters();
        }
    }

    // Helper: creates a mux with one hanging upstream and verifies dropping `handle` aborts it.
    async fn assert_drop_aborts_upstream(req: Request<MuxBody>) {
        let started = Arc::new(Notify::new());
        let dropped = Arc::new(AtomicBool::new(false));
        let drop_notify = Arc::new(Notify::new());

        let s_c = Arc::clone(&started);
        let d_c = Arc::clone(&dropped);
        let dn_c = Arc::clone(&drop_notify);

        let transport = MockTransport::new().with_upstream("hang", move |_req| {
            let _sentinel = DropSentinel(Arc::clone(&d_c), Arc::clone(&dn_c));
            let st = Arc::clone(&s_c);
            async move {
                let _keep = _sentinel;
                st.notify_waiters();
                std::future::pending::<Result<Response<MuxBody>, TransportError>>().await
            }
        });

        let mux = McpMux::new([UpstreamId::parse("hang").unwrap()], transport);
        let caller = CallerId::new("c-drop");
        let task = tokio::spawn(async move { mux.handle(&caller, req).await });

        started.notified().await;
        assert!(!dropped.load(Ordering::SeqCst));

        // Drop / abort client request while mux is awaiting upstream JoinSet.
        task.abort();
        if !dropped.load(Ordering::SeqCst) {
            drop_notify.notified().await;
        }
        assert!(dropped.load(Ordering::SeqCst));
    }

    assert_drop_aborts_upstream(req_2026(
        "subscriptions/listen",
        json!("s-drop"),
        json!({ "notifications": { "toolsListChanged": true } }),
        None,
    ))
    .await;
    assert_drop_aborts_upstream(req_2026(
        "server/discover",
        json!("d-drop"),
        json!({}),
        None,
    ))
    .await;
    assert_drop_aborts_upstream(req_2026("tools/list", json!("f-drop"), json!({}), None)).await;
}

/// Regression witness: non-JSON-RPC Vault/HTTP `{"error":"...","message":"..."}` envelopes
/// (e.g. `token-vault`'s `503 {"error":"needs_login","message":"credential requires login"}`)
/// MUST preserve both HTTP status and `"{error}: {message}"` diagnostic text.
#[tokio::test]
async fn vault_string_error_diagnostics_preserved() {
    let transport = MockTransport::new()
        .with_upstream("needslogin", |_req| async move {
            Ok(json_resp(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({
                    "error": "needs_login",
                    "message": "credential requires login"
                }),
            ))
        })
        .with_upstream("ok", |req| async move {
            let body: Value =
                serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
            let id = body["id"].clone();
            Ok(json_resp(
                StatusCode::OK,
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resultType": "complete",
                        "tools": [{ "name": "ping_tool" }],
                        "ttlMs": 5000,
                        "cacheScope": "public"
                    }
                }),
            ))
        });

    let mux = McpMux::new(
        [
            UpstreamId::parse("needslogin").unwrap(),
            UpstreamId::parse("ok").unwrap(),
        ],
        transport,
    );
    let caller = CallerId::new("c-vault");

    // 1. Single-target dispatch_one preserves HTTP 503 AND "needs_login: credential requires login".
    let (st, _, v) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "tools/call",
                json!(1),
                json!({ "name": "needslogin__some_tool" }),
                Some("needslogin__some_tool"),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(v["error"]["code"], ERR_INTERNAL_ERROR);
    assert_eq!(
        v["error"]["message"],
        "needs_login: credential requires login"
    );

    // 2. fan_out isolates the 503 needs_login upstream and still returns healthy upstream's tools.
    let (st, _, list) = read_json(
        mux.handle(&caller, req_2026("tools/list", json!(2), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 1);
    assert_eq!(list["result"]["tools"][0]["name"], "ok__ping_tool");
}
