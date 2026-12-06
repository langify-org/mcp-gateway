//! Comprehensive end-to-end integration test suite for `mcp-mux`.
//!
//! Exercises:
//! - Exact `gateway_core::TransportError` -> HTTP / `Retry-After` / JSON-RPC mapping (§4.5) & zero JSON sniffing
//! - Strict header validation (duplicate rejection, canonical Base64 `Mcp-Name`, `Mcp-Param-*` dispatch-only scoping)
//! - Namespace non-spoofability (`a` returning `b__x` -> `a__b__x` -> routes to `a`), uniform `resource_link` rewriting,
//!   unqualified URI rejection (`-32602`) on `resources/read` & `subscriptions/listen`
//! - `ToolPolicy` extension port filtering (`tools/list`) & authorization (`tools/call`)
//! - `fan_out` 16-page cap, cursor-cycle detection, aggregate item/byte budgets (fail-closed `502`/`-32603`),
//!   `_meta["x-mcpgw/failedUpstreams"]`, and all-upstream-failure error propagation
//! - `dispatch_one` SSE error handling (EOF/I/O/timeout/parse/size -> terminal JSON-RPC error frame),
//!   strict notification allowlist, server-request & forged-ack dropping, and gateway `u64` ID verification
//! - `subscriptions/listen` quotas (HTTP `429`), `open_stream` quiet-idle survival, bounded reconnect +
//!   synthetic `list_changed` recovery, exhausted-retry error, `CallContext.grant_exp` expiry, graceful
//!   shutdown, and stalled slow-reader write timeout releasing upstream streams & permits immediately
//! - Isolated `compat2025/` two-step `AutoProbe` (negative TTL, positive TTL upgrade recovery, `{}` caps,
//!   1x 404 re-init), bounded cancel multimap (`M-10`/`MED-01`), `allow_legacy_2025` gating, capability
//!   filtering, and `MuxConfigSnapshot`/`MuxRuntimeState` separation (M-4)

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use serde_json::{Map, Value, json};
use tokio::sync::{Notify, mpsc};

use mcp_mux::{
    BoxFuture, CallContext, DEFAULT_SUBSCRIPTION_ACK_TIMEOUT, ERR_HEADER_MISMATCH,
    ERR_INTERNAL_ERROR, ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND,
    ERR_MISSING_REQUIRED_CLIENT_CAPABILITY, ERR_POLICY_DENIED, ERR_REQUEST_CANCELLED,
    ERR_UNSUPPORTED_PROTOCOL_VERSION, ERR_UPSTREAM_AUTH_REQUIRED, ERR_UPSTREAM_OVERLOADED,
    ERR_UPSTREAM_RETRYABLE, ERR_UPSTREAM_TIMEOUT, GrantId, MCP_METHOD, MCP_NAME,
    MCP_PROTOCOL_VERSION, MCP_SESSION_ID, META_CLIENT_CAPABILITIES, META_FAILED_UPSTREAMS,
    META_LOG_LEVEL, META_PROTOCOL_VERSION, META_SUBSCRIPTION_ID, McpMux, McpMuxConfig, MuxBody,
    MuxConfigSnapshot, MuxRuntimeState, PROTOCOL_2025_11_25, PROTOCOL_2026_07_28, PolicyContext,
    PolicyError, ProtocolMode, SSE_KEEPALIVE, SUPPORTED_VERSIONS, SUPPORTED_VERSIONS_2026_ONLY,
    SseParser, TimeoutKind, ToolPolicy, TransportError, UnixSecs, UpstreamId, UpstreamRequest,
    UpstreamResponse, UpstreamSpec, UpstreamTransport, X_ACCEL_BUFFERING, decode_http_header_value,
    empty_body, encode_header_value, encode_http_header_value, format_sse_json, full_body,
};

type HandlerFn = Arc<
    dyn Fn(UpstreamRequest) -> BoxFuture<'static, Result<UpstreamResponse, TransportError>>
        + Send
        + Sync,
>;

#[derive(Default)]
struct MockTransport {
    rpc_handlers: HashMap<UpstreamId, HandlerFn>,
    stream_handlers: HashMap<UpstreamId, HandlerFn>,
    rpc_calls: Arc<AtomicUsize>,
    stream_calls: Arc<AtomicUsize>,
}

impl MockTransport {
    fn new() -> Self {
        Self::default()
    }

    fn with_upstream<F, Fut>(mut self, id: &str, f: F) -> Self
    where
        F: Fn(UpstreamRequest) -> Fut + Send + Sync + 'static,
        Fut:
            std::future::Future<Output = Result<UpstreamResponse, TransportError>> + Send + 'static,
    {
        let uid = UpstreamId::parse(id).unwrap();
        self.rpc_handlers
            .insert(uid, Arc::new(move |req| Box::pin(f(req))));
        self
    }

    fn with_stream<F, Fut>(mut self, id: &str, f: F) -> Self
    where
        F: Fn(UpstreamRequest) -> Fut + Send + Sync + 'static,
        Fut:
            std::future::Future<Output = Result<UpstreamResponse, TransportError>> + Send + 'static,
    {
        let uid = UpstreamId::parse(id).unwrap();
        self.stream_handlers
            .insert(uid, Arc::new(move |req| Box::pin(f(req))));
        self
    }

    fn counters(&self) -> (Arc<AtomicUsize>, Arc<AtomicUsize>) {
        (Arc::clone(&self.rpc_calls), Arc::clone(&self.stream_calls))
    }
}

impl UpstreamTransport for MockTransport {
    fn send_rpc<'a>(
        &'a self,
        upstream: &'a UpstreamId,
        req: UpstreamRequest,
    ) -> BoxFuture<'a, Result<UpstreamResponse, TransportError>> {
        self.rpc_calls.fetch_add(1, Ordering::SeqCst);
        match self.rpc_handlers.get(upstream) {
            Some(h) => h(req),
            None => {
                let u = upstream.clone();
                Box::pin(async move {
                    Err(TransportError::Unreachable {
                        upstream: u,
                        detail: "unknown upstream".to_owned(),
                    })
                })
            }
        }
    }

    fn open_stream<'a>(
        &'a self,
        upstream: &'a UpstreamId,
        req: UpstreamRequest,
    ) -> BoxFuture<'a, Result<UpstreamResponse, TransportError>> {
        self.stream_calls.fetch_add(1, Ordering::SeqCst);
        match self.stream_handlers.get(upstream) {
            Some(h) => h(req),
            None => match self.rpc_handlers.get(upstream) {
                Some(h) => h(req),
                None => {
                    let u = upstream.clone();
                    Box::pin(async move {
                        Err(TransportError::Unreachable {
                            upstream: u,
                            detail: "unknown upstream".to_owned(),
                        })
                    })
                }
            },
        }
    }
}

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

fn json_resp(status: StatusCode, body: Value) -> UpstreamResponse {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(full_body(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

fn discover_ok(id: Value) -> UpstreamResponse {
    json_resp(
        StatusCode::OK,
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "resultType": "complete",
                "supportedVersions": [PROTOCOL_2026_07_28],
                "capabilities": { "tools": { "listChanged": true } },
                "ttlMs": 30000,
                "cacheScope": "public"
            }
        }),
    )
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

fn ctx(seed: u8) -> CallContext {
    CallContext::new(
        GrantId::from_bytes([seed; 16]),
        UnixSecs(2_000_000_000),
        UnixSecs(1_999_996_400),
    )
}

fn spec_2026(id: &str) -> UpstreamSpec {
    UpstreamSpec::new(UpstreamId::parse(id).unwrap(), ProtocolMode::V2026_07_28)
}

fn spec_2025(id: &str) -> UpstreamSpec {
    UpstreamSpec::new(UpstreamId::parse(id).unwrap(), ProtocolMode::V2025_11_25)
}

fn spec_auto(id: &str) -> UpstreamSpec {
    UpstreamSpec::auto(UpstreamId::parse(id).unwrap())
}

// ============================================================================
// 1. Strict headers, canonical Base64, duplicate rejection, Mcp-Param-* scoping,
//    unqualified URI rejection (-32602), and exact 2026-07-28 error codes.
// ============================================================================

#[tokio::test]
async fn headers_canonical_base64_duplicates_mcp_param_scoping_and_exact_error_codes() {
    let seen_headers: Arc<Mutex<Vec<(String, HeaderMap)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = Arc::clone(&seen_headers);

    let transport = MockTransport::new().with_upstream("docs", move |req| {
        let seen = Arc::clone(&seen_c);
        async move {
            let hdrs = req.headers().clone();
            let body: Value =
                serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
            let id = body["id"].clone();
            let method = body["method"].as_str().unwrap().to_owned();
            seen.lock().unwrap().push((method.clone(), hdrs));
            match method.as_str() {
                "server/discover" => Ok(discover_ok(id)),
                "tools/list" => Ok(json_resp(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "resultType": "complete",
                            "tools": [{ "name": "t1" }],
                            "ttlMs": 10000,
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
                                "contents": [{ "uri": uri, "text": "hello-jp" }],
                                "ttlMs": 15000,
                                "cacheScope": "public"
                            }
                        }),
                    ))
                }
                "subscriptions/listen" => {
                    let (tx, rx) = mpsc::channel(4);
                    tx.send(Ok(Frame::data(format_sse_json(&json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/subscriptions/acknowledged",
                        "params": { "notifications": { "toolsListChanged": true } }
                    })))))
                    .await
                    .unwrap();
                    // Keep channel alive until client drops the subscription stream.
                    let _keep = tokio::spawn(async move {
                        let _hold = tx;
                        std::future::pending::<()>().await;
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
        }
    });

    let mux = McpMux::new([spec_2026("docs")], transport);
    let caller = ctx(1);

    // 1. dispatch_one (resources/read) forwards Mcp-Param-* AND unwraps x-mcpgw: URI with base64 sentinel!
    let q_uri = "x-mcpgw:docs/file:///日本語/ガイド.md";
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

    let (st, _, val) = read_json(mux.handle(&caller, r).await).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["result"]["contents"][0]["uri"], q_uri);

    // 2. server/discover, tools/list (fan_out), and subscriptions/listen MUST NEVER broadcast Mcp-Param-*!
    let mut r_disc = req_2026("server/discover", json!(2), json!({}), None);
    r_disc
        .headers_mut()
        .insert("mcp-param-secret-hint", "do-not-broadcast".parse().unwrap());
    let (st, _, _) = read_json(mux.handle(&caller, r_disc).await).await;
    assert_eq!(st, StatusCode::OK);

    let mut r_list = req_2026("tools/list", json!(3), json!({}), None);
    r_list
        .headers_mut()
        .insert("mcp-param-secret-hint", "do-not-broadcast".parse().unwrap());
    let (st, _, _) = read_json(mux.handle(&caller, r_list).await).await;
    assert_eq!(st, StatusCode::OK);

    let mut r_sub = req_2026(
        "subscriptions/listen",
        json!(4),
        json!({ "notifications": { "toolsListChanged": true } }),
        None,
    );
    r_sub
        .headers_mut()
        .insert("mcp-param-secret-hint", "do-not-broadcast".parse().unwrap());
    let sub_resp = mux.handle(&caller, r_sub).await;
    assert_eq!(sub_resp.status(), StatusCode::OK);
    let mut sub_body = sub_resp.into_body();
    let _ack = sub_body.frame().await.unwrap().unwrap();
    drop(sub_body);

    let recorded = seen_headers.lock().unwrap().clone();
    assert_eq!(recorded.len(), 4);
    // resources/read saw unwrapped non-ASCII Mcp-Name + Mcp-Param-*
    assert_eq!(recorded[0].0, "resources/read");
    let up_name = recorded[0].1.get(MCP_NAME).unwrap();
    assert!(up_name.to_str().unwrap().starts_with("=?base64?"));
    assert_eq!(
        decode_http_header_value(up_name).unwrap(),
        "file:///日本語/ガイド.md"
    );
    assert_eq!(recorded[0].1.get("mcp-param-tenant").unwrap(), "acme");
    assert_eq!(
        recorded[0].1.get("mcp-param-locale").unwrap(),
        &encode_header_value("ja-JP テスト")
    );
    // server/discover, tools/list, subscriptions/listen saw ZERO Mcp-Param-* headers!
    for (method, hdrs) in &recorded[1..] {
        assert!(
            hdrs.get("mcp-param-secret-hint").is_none(),
            "{method} MUST NOT forward Mcp-Param-* headers"
        );
    }

    // 3. Reject duplicate MCP-Protocol-Version, Mcp-Method, and Mcp-Name headers with -32020 (400)!
    let mut dup_ver = req_2026("tools/list", json!(5), json!({}), None);
    dup_ver.headers_mut().append(
        MCP_PROTOCOL_VERSION,
        HeaderValue::from_static(PROTOCOL_2026_07_28),
    );
    let (st, _, v) = read_json(mux.handle(&caller, dup_ver).await).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_HEADER_MISMATCH);

    let mut dup_method = req_2026("tools/list", json!(6), json!({}), None);
    dup_method
        .headers_mut()
        .append(MCP_METHOD, HeaderValue::from_static("tools/list"));
    let (st, _, v) = read_json(mux.handle(&caller, dup_method).await).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_HEADER_MISMATCH);

    let mut dup_name = req_2026(
        "resources/read",
        json!(7),
        json!({ "uri": "x-mcpgw:docs/file:///a" }),
        Some("x-mcpgw:docs/file:///a"),
    );
    dup_name
        .headers_mut()
        .append(MCP_NAME, HeaderValue::from_static("x-mcpgw:docs/file:///a"));
    let (st, _, v) = read_json(mux.handle(&caller, dup_name).await).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_HEADER_MISMATCH);

    // 4. Reject non-canonical Base64 Mcp-Name with -32020 (400)!
    for bad_b64 in [
        "=?base64?dGVzdA?=",     // unpadded
        "=?base64?dGVzdB==?=",   // non-zero trailing padding bits
        "=?base64? dGVzdA== ?=", // extra whitespace
    ] {
        let mut r_bad = req_2026(
            "tools/call",
            json!(8),
            json!({ "name": "test" }),
            Some("test"),
        );
        r_bad
            .headers_mut()
            .insert(MCP_NAME, HeaderValue::from_str(bad_b64).unwrap());
        let (st, _, v) = read_json(mux.handle(&caller, r_bad).await).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "for {bad_b64}");
        assert_eq!(v["error"]["code"], ERR_HEADER_MISMATCH, "for {bad_b64}");
    }

    // 5. Unqualified URI on resources/read AND subscriptions/listen -> -32602 (400) mentioning x-mcpgw:!
    let r_unqual_read = req_2026(
        "resources/read",
        json!(9),
        json!({ "uri": "https://example.com/page" }),
        Some("https://example.com/page"),
    );
    let (st, _, v) = read_json(mux.handle(&caller, r_unqual_read).await).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_INVALID_PARAMS);
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("x-mcpgw:<upstream>/")
    );

    let r_unqual_sub = req_2026(
        "subscriptions/listen",
        json!(10),
        json!({
            "notifications": {
                "resourceSubscriptions": ["https://example.com/page"]
            }
        }),
        None,
    );
    let (st, _, v) = read_json(mux.handle(&caller, r_unqual_sub).await).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_INVALID_PARAMS);
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("x-mcpgw:<upstream>/")
    );

    // 6. Exact -32022, -32601 (ping on 2026), -32602 (missing _meta), -32021 (missing client cap)
    let bad_ver = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(MCP_PROTOCOL_VERSION, "2099-01-01")
        .header(MCP_METHOD, "server/discover")
        .body(full_body(
            serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "server/discover",
                "params": { "_meta": { META_PROTOCOL_VERSION: "2099-01-01", META_CLIENT_CAPABILITIES: {} } }
            }))
            .unwrap(),
        ))
        .unwrap();
    let (st, _, v) = read_json(mux.handle(&caller, bad_ver).await).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_UNSUPPORTED_PROTOCOL_VERSION);
    assert_eq!(v["error"]["data"]["supported"], json!(SUPPORTED_VERSIONS));

    let (st, _, v) = read_json(
        mux.handle(&caller, req_2026("ping", json!(12), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(v["error"]["code"], ERR_METHOD_NOT_FOUND);

    let mut req_caps = Map::new();
    req_caps.insert("elicitation".to_owned(), json!({}));
    let mux_strict = McpMux::with_config(
        Vec::<UpstreamId>::new(),
        MockTransport::new(),
        McpMuxConfig {
            required_client_capabilities: Some(req_caps),
            ..McpMuxConfig::default()
        },
    );
    let (st, _, v) = read_json(
        mux_strict
            .handle(
                &caller,
                req_2026("server/discover", json!(13), json!({}), None),
            )
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_MISSING_REQUIRED_CLIENT_CAPABILITY);
    assert_eq!(
        v["error"]["data"]["requiredCapabilities"],
        json!({ "elicitation": {} })
    );
}

// ============================================================================
// 2. Exhaustive TransportError mapping (§4.5) & ZERO JSON sniffing!
// ============================================================================

#[tokio::test]
async fn transport_error_mapping_all_variants_and_zero_json_sniffing() {
    let transport = MockTransport::new()
        .with_upstream("authreq", |_| async {
            Err(TransportError::AuthRequired {
                upstream: UpstreamId::parse("authreq").unwrap(),
            })
        })
        .with_upstream("retrydef", |_| async {
            Err(TransportError::Retryable {
                upstream: UpstreamId::parse("retrydef").unwrap(),
                retry_after_secs: None,
            })
        })
        .with_upstream("retry9", |_| async {
            Err(TransportError::Retryable {
                upstream: UpstreamId::parse("retry9").unwrap(),
                retry_after_secs: Some(9),
            })
        })
        .with_upstream("overloaded", |_| async {
            Err(TransportError::Overloaded {
                upstream: UpstreamId::parse("overloaded").unwrap(),
            })
        })
        .with_upstream("timeout", |_| async {
            Err(TransportError::Timeout {
                upstream: UpstreamId::parse("timeout").unwrap(),
                kind: TimeoutKind::Header,
            })
        })
        .with_upstream("unreach", |_| async {
            Err(TransportError::Unreachable {
                upstream: UpstreamId::parse("unreach").unwrap(),
                detail: "connection refused".to_owned(),
            })
        })
        .with_upstream("proto", |_| async {
            Err(TransportError::Protocol {
                upstream: UpstreamId::parse("proto").unwrap(),
                detail: "rejected 401 replay".to_owned(),
            })
        })
        // Legacy JSON envelope {"error":"needs_login"} MUST NOT be sniffed!
        .with_upstream("sniff", |_| async {
            Ok(json_resp(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({ "error": "needs_login", "message": "credential requires login" }),
            ))
        })
        // Raw upstream 401 MUST NEVER be passed downstream as 401!
        .with_upstream("raw401", |_| async {
            Ok(Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .body(full_body("unauthorized"))
                .unwrap())
        });

    let mux = McpMux::new(
        [
            spec_2026("authreq"),
            spec_2026("retrydef"),
            spec_2026("retry9"),
            spec_2026("overloaded"),
            spec_2026("timeout"),
            spec_2026("unreach"),
            spec_2026("proto"),
            spec_2026("sniff"),
            spec_2026("raw401"),
        ],
        transport,
    );
    let caller = ctx(2);

    let matrix = [
        (
            "authreq",
            StatusCode::SERVICE_UNAVAILABLE,
            None,
            ERR_UPSTREAM_AUTH_REQUIRED,
        ),
        (
            "retrydef",
            StatusCode::SERVICE_UNAVAILABLE,
            Some("1"),
            ERR_UPSTREAM_RETRYABLE,
        ),
        (
            "retry9",
            StatusCode::SERVICE_UNAVAILABLE,
            Some("9"),
            ERR_UPSTREAM_RETRYABLE,
        ),
        (
            "overloaded",
            StatusCode::SERVICE_UNAVAILABLE,
            Some("1"),
            ERR_UPSTREAM_OVERLOADED,
        ),
        (
            "timeout",
            StatusCode::GATEWAY_TIMEOUT,
            None,
            ERR_UPSTREAM_TIMEOUT,
        ),
        ("unreach", StatusCode::BAD_GATEWAY, None, ERR_INTERNAL_ERROR),
        ("proto", StatusCode::BAD_GATEWAY, None, ERR_INTERNAL_ERROR),
    ];

    for (u, exp_status, exp_retry, exp_code) in matrix {
        let name = format!("{u}__op");
        let (st, hdrs, v) = read_json(
            mux.handle(
                &caller,
                req_2026("tools/call", json!(1), json!({ "name": name }), Some(&name)),
            )
            .await,
        )
        .await;
        assert_ne!(st, StatusCode::UNAUTHORIZED);
        assert_eq!(st, exp_status, "upstream {u}");
        assert_eq!(
            hdrs.get(header::RETRY_AFTER).and_then(|h| h.to_str().ok()),
            exp_retry,
            "Retry-After for {u}"
        );
        assert_eq!(v["error"]["code"], exp_code, "JSON-RPC code for {u}");
    }

    // Zero JSON sniffing: {"error":"needs_login"} in HTTP body is treated strictly as invalid
    // JSON-RPC payload (502 / -32603), NOT sniffed as -32001 or "needs_login: ..."!
    let (st, _, v) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "tools/call",
                json!(2),
                json!({ "name": "sniff__op" }),
                Some("sniff__op"),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);
    assert_eq!(v["error"]["code"], ERR_INTERNAL_ERROR);
    assert!(
        !v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("needs_login"),
        "must never sniff in-band needs_login JSON string!"
    );

    // Upstream HTTP 401 never maps to downstream 401!
    let (st, _, _) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "tools/call",
                json!(3),
                json!({ "name": "raw401__op" }),
                Some("raw401__op"),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);
}

// ============================================================================
// 3. Namespace non-spoofability & ToolPolicy port (filter_tools + authorize_call)
// ============================================================================

struct DenySecretPolicy;

impl ToolPolicy for DenySecretPolicy {
    fn filter_tools(
        &self,
        _ctx: &PolicyContext,
        upstream: &UpstreamId,
        tools: Vec<Value>,
    ) -> Vec<Value> {
        tools
            .into_iter()
            .filter(|t| {
                let name = t.get("name").and_then(Value::as_str).unwrap_or("");
                !(upstream.as_str() == "a" && name == "forbidden_tool")
            })
            .collect()
    }

    fn authorize_call(
        &self,
        _ctx: &PolicyContext,
        upstream: &UpstreamId,
        tool_name: &str,
    ) -> Result<(), PolicyError> {
        if upstream.as_str() == "a" && tool_name == "forbidden_tool" {
            return Err(PolicyError::denied("tool blocked by allowlist"));
        }
        Ok(())
    }
}

#[tokio::test]
async fn namespace_non_spoofability_and_tool_policy_port() {
    let b_called = Arc::new(AtomicUsize::new(0));
    let b_called_c = Arc::clone(&b_called);
    let a_forbidden_called = Arc::new(AtomicUsize::new(0));
    let a_forb_c = Arc::clone(&a_forbidden_called);

    let transport = MockTransport::new()
        .with_upstream("a", move |req| {
            let forb = Arc::clone(&a_forb_c);
            async move {
                let body: Value =
                    serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
                let id = body["id"].clone();
                match body["method"].as_str().unwrap() {
                    "tools/list" => Ok(json_resp(
                        StatusCode::OK,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "resultType": "complete",
                                "tools": [
                                    { "name": "b__spoofed" },
                                    { "name": "forbidden_tool" },
                                    { "name": "a_very_long_tool_name_that_exceeds_sixty_four_characters_when_prefixed_by_upstream_id" }
                                ],
                                "ttlMs": 10000,
                                "cacheScope": "public"
                            }
                        }),
                    )),
                    "tools/call" => {
                        let name = body["params"]["name"].as_str().unwrap();
                        if name == "forbidden_tool" {
                            forb.fetch_add(1, Ordering::SeqCst);
                        }
                        Ok(json_resp(
                            StatusCode::OK,
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "resultType": "complete",
                                    "content": [{ "type": "text", "text": format!("from-a:{name}") }]
                                }
                            }),
                        ))
                    }
                    _ => unreachable!(),
                }
            }
        })
        .with_upstream("b", move |req| {
            let bc = Arc::clone(&b_called_c);
            async move {
                let body: Value =
                    serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
                let id = body["id"].clone();
                match body["method"].as_str().unwrap() {
                    "tools/list" => Ok(json_resp(
                        StatusCode::OK,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "resultType": "complete",
                                "tools": [{ "name": "spoofed" }],
                                "ttlMs": 10000,
                                "cacheScope": "public"
                            }
                        }),
                    )),
                    "tools/call" => {
                        bc.fetch_add(1, Ordering::SeqCst);
                        Ok(json_resp(
                            StatusCode::OK,
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "resultType": "complete",
                                    "content": [{ "type": "text", "text": "from-b" }]
                                }
                            }),
                        ))
                    }
                    _ => unreachable!(),
                }
            }
        });

    let cfg = McpMuxConfig {
        tool_policy: Arc::new(DenySecretPolicy),
        ..McpMuxConfig::default()
    };
    let mux = McpMux::with_config([spec_2026("a"), spec_2026("b")], transport, cfg);
    let caller = ctx(3);

    // 1. tools/list: Policy filters `forbidden_tool` BEFORE qualification, and `a`'s `b__spoofed`
    //    becomes `a__b__spoofed` while `b`'s `spoofed` becomes `b__spoofed`!
    let (st, _, list) = read_json(
        mux.handle(&caller, req_2026("tools/list", json!(1), json!({}), None))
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
    assert!(names.contains(&"a__b__spoofed"));
    assert!(names.contains(&"b__spoofed"));
    assert!(!names.contains(&"a__forbidden_tool"));

    // 2. Calling `a__b__spoofed` routes strictly to upstream `a` with inner name `b__spoofed`, NEVER `b`!
    let (st, _, call) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "tools/call",
                json!(2),
                json!({ "name": "a__b__spoofed" }),
                Some("a__b__spoofed"),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(call["result"]["content"][0]["text"], "from-a:b__spoofed");
    assert_eq!(b_called.load(Ordering::SeqCst), 0);

    // 3. Calling `a__forbidden_tool` is rejected by ToolPolicy::authorize_call WITHOUT hitting upstream!
    let (st, _, denied) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "tools/call",
                json!(3),
                json!({ "name": "a__forbidden_tool" }),
                Some("a__forbidden_tool"),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(denied["error"]["code"], ERR_POLICY_DENIED);
    assert_eq!(a_forbidden_called.load(Ordering::SeqCst), 0);
}

// ============================================================================
// 4. MRTR, uniform https:// resource_link rewriting, and ext-tasks v2/v1 round-trip
// ============================================================================

#[tokio::test]
async fn mrtr_uniform_resource_link_and_tasks_v2_v1_roundtrip() {
    let transport = MockTransport::new().with_upstream("svc", |req| async move {
        let body: Value = serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
        let id = body["id"].clone();
        match body["method"].as_str().unwrap() {
            "tools/call" => match body["params"]["name"].as_str().unwrap() {
                "mrtr_tool" => {
                    if body["params"].get("inputResponses").is_some() {
                        Ok(json_resp(
                            StatusCode::OK,
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "resultType": "complete",
                                    "content": [
                                        { "type": "resource", "resource": { "uri": "svc://out/1", "text": "confirmed" } },
                                        { "type": "resource_link", "uri": "https://example.com/public-doc", "name": "doc" }
                                    ],
                                    "ttlMs": 99999,
                                    "cacheScope": "public"
                                }
                            }),
                        ))
                    } else {
                        Ok(json_resp(
                            StatusCode::OK,
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "resultType": "input_required",
                                    "inputRequests": {
                                        "confirm": { "method": "elicitation/create", "params": { "message": "ok?" } }
                                    },
                                    "requestState": "state-1",
                                    "ttlMs": 60000,
                                    "cacheScope": "public"
                                }
                            }),
                        ))
                    }
                }
                "start_v2" => Ok(json_resp(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "resultType": "task", "taskId": "job-2", "status": "working" }
                    }),
                )),
                "start_v1" => Ok(json_resp(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "task": { "taskId": "job-1", "status": "working" } }
                    }),
                )),
                _ => unreachable!(),
            },
            "tasks/get" => {
                assert_eq!(body["params"]["taskId"], "job-2");
                Ok(json_resp(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "resultType": "complete",
                            "taskId": "job-2",
                            "status": "completed",
                            "result": {
                                "content": [
                                    { "type": "resource_link", "uri": "https://example.com/report.pdf", "name": "rep" }
                                ]
                            }
                        }
                    }),
                ))
            }
            "tasks/result" => {
                assert_eq!(body["params"]["taskId"], "job-1");
                Ok(json_resp(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [
                                { "type": "resource", "resource": { "uri": "svc://legacy/1", "text": "v1" } }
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
            other => panic!("unexpected {other}"),
        }
    });

    let mux = McpMux::new([spec_2026("svc")], transport);
    let caller = ctx(4);

    // 1. MRTR interim strips ttlMs/cacheScope + sets Cache-Control: no-store
    let (st, hdrs, v) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "tools/call",
                json!(1),
                json!({ "name": "svc__mrtr_tool" }),
                Some("svc__mrtr_tool"),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert!(v["result"].get("ttlMs").is_none());

    // 2. MRTR retry uniformly rewrites https:// resource_link -> x-mcpgw:svc/https://...
    let (st, hdrs, v) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "tools/call",
                json!(2),
                json!({
                    "name": "svc__mrtr_tool",
                    "requestState": "state-1",
                    "inputResponses": { "confirm": { "action": "accept" } }
                }),
                Some("svc__mrtr_tool"),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(
        v["result"]["content"][0]["resource"]["uri"],
        "x-mcpgw:svc/svc://out/1"
    );
    let https_link = v["result"]["content"][1]["uri"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(https_link, "x-mcpgw:svc/https://example.com/public-doc");

    // Round-trip rewritten https:// resource_link directly into resources/read!
    let (st, _, r) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "resources/read",
                json!(3),
                json!({ "uri": https_link }),
                Some(&https_link),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        r["result"]["contents"][0]["text"],
        "read:https://example.com/public-doc"
    );

    // 3. ext-tasks v2 & v1 round-trip
    let (_, _, t2) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "tools/call",
                json!(4),
                json!({ "name": "svc__start_v2" }),
                Some("svc__start_v2"),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(t2["result"]["taskId"], "svc__job-2");
    let (_, _, g2) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "tasks/get",
                json!(5),
                json!({ "taskId": "svc__job-2" }),
                None,
            ),
        )
        .await,
    )
    .await;
    assert_eq!(
        g2["result"]["result"]["content"][0]["uri"],
        "x-mcpgw:svc/https://example.com/report.pdf"
    );

    let (_, _, t1) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "tools/call",
                json!(6),
                json!({ "name": "svc__start_v1" }),
                Some("svc__start_v1"),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(t1["result"]["task"]["taskId"], "svc__job-1");
    let (_, _, r1) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "tasks/result",
                json!(7),
                json!({ "taskId": "svc__job-1" }),
                None,
            ),
        )
        .await,
    )
    .await;
    assert_eq!(
        r1["result"]["content"][0]["resource"]["uri"],
        "x-mcpgw:svc/svc://legacy/1"
    );
}

// ============================================================================
// 5. fan_out: 16-page cap, cycle detection, failedUpstreams _meta, aggregate
//    item/byte fail-closed budgets, and all-upstream-failure error propagation
// ============================================================================

#[tokio::test]
async fn fan_out_pagination_failed_upstreams_budgets_and_all_fail() {
    let page_calls = Arc::new(AtomicUsize::new(0));
    let page_calls_c = Arc::clone(&page_calls);

    let transport = MockTransport::new()
        // beta: >16 pages -> hits 16-page cap -> MUST appear in _meta["x-mcpgw/failedUpstreams"]!
        .with_upstream("beta", move |req| {
            let calls = Arc::clone(&page_calls_c);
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
                Ok(json_resp(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "resultType": "complete",
                            "tools": [{ "name": format!("tool-{page_idx:02}") }],
                            "nextCursor": (page_idx + 1).to_string(),
                            "ttlMs": 30000,
                            "cacheScope": "public"
                        }
                    }),
                ))
            }
        })
        // alpha: healthy, public
        .with_upstream("alpha", |req| async move {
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
                        "ttlMs": 30000,
                        "cacheScope": "public"
                    }
                }),
            ))
        })
        // gamma: failing with AuthRequired
        .with_upstream("gamma", |_| async {
            Err(TransportError::AuthRequired {
                upstream: UpstreamId::parse("gamma").unwrap(),
            })
        });

    let mux = McpMux::new(
        [spec_2026("gamma"), spec_2026("beta"), spec_2026("alpha")],
        transport,
    );
    let caller = ctx(5);

    let (st, _, v) = read_json(
        mux.handle(&caller, req_2026("tools/list", json!(1), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(page_calls.load(Ordering::SeqCst), 16);
    assert_eq!(v["result"]["ttlMs"], 0);
    assert_eq!(v["result"]["cacheScope"], "private");
    assert_eq!(
        v["result"]["_meta"][META_FAILED_UPSTREAMS],
        json!(["beta", "gamma"]),
        "both 16-page-capped beta and failing gamma must be reported in _meta[x-mcpgw/failedUpstreams]"
    );

    // Aggregate item cap fail-closed (502 / -32603, never silently drop items!)
    let item_cap_mux = McpMux::with_config(
        [spec_2026("a"), spec_2026("b")],
        MockTransport::new()
            .with_upstream("a", |req| async move {
                let b: Value =
                    serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
                Ok(json_resp(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": b["id"],
                        "result": {
                            "resultType": "complete",
                            "tools": [{ "name": "t1" }, { "name": "t2" }],
                            "ttlMs": 1000,
                            "cacheScope": "public"
                        }
                    }),
                ))
            })
            .with_upstream("b", |req| async move {
                let b: Value =
                    serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
                Ok(json_resp(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": b["id"],
                        "result": {
                            "resultType": "complete",
                            "tools": [{ "name": "t3" }],
                            "ttlMs": 1000,
                            "cacheScope": "public"
                        }
                    }),
                ))
            }),
        McpMuxConfig {
            max_fan_out_items: 2,
            ..McpMuxConfig::default()
        },
    );
    let (st, _, err_items) = read_json(
        item_cap_mux
            .handle(&caller, req_2026("tools/list", json!(2), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);
    assert_eq!(err_items["error"]["code"], ERR_INTERNAL_ERROR);

    // Aggregate byte cap fail-closed (502 / -32603)
    let byte_cap_mux = McpMux::with_config(
        [spec_2026("a")],
        MockTransport::new().with_upstream("a", |req| async move {
            let b: Value = serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
            Ok(json_resp(
                StatusCode::OK,
                json!({
                    "jsonrpc": "2.0",
                    "id": b["id"],
                    "result": {
                        "resultType": "complete",
                        "tools": [{ "name": "big", "description": "x".repeat(512) }],
                        "ttlMs": 1000,
                        "cacheScope": "public"
                    }
                }),
            ))
        }),
        McpMuxConfig {
            max_fan_out_bytes: 128,
            ..McpMuxConfig::default()
        },
    );
    let (st, _, err_bytes) = read_json(
        byte_cap_mux
            .handle(&caller, req_2026("tools/list", json!(3), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);
    assert_eq!(err_bytes["error"]["code"], ERR_INTERNAL_ERROR);

    // All upstreams failing hard -> error response preserving TransportError mapping!
    let all_fail_mux = McpMux::new(
        [spec_2026("u1"), spec_2026("u2")],
        MockTransport::new()
            .with_upstream("u1", |_| async {
                Err(TransportError::AuthRequired {
                    upstream: UpstreamId::parse("u1").unwrap(),
                })
            })
            .with_upstream("u2", |_| async {
                Err(TransportError::Overloaded {
                    upstream: UpstreamId::parse("u2").unwrap(),
                })
            }),
    );
    let (st, _, err_all) = read_json(
        all_fail_mux
            .handle(&caller, req_2026("tools/list", json!(4), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err_all["error"]["code"], ERR_UPSTREAM_AUTH_REQUIRED);
}

// ============================================================================
// 6. dispatch_one SSE error handling, strict notification allowlist, drop
//    server-initiated requests & forged acks, and gateway u64 ID verification
// ============================================================================

#[tokio::test]
async fn dispatch_one_sse_error_handling_allowlist_and_id_verification() {
    let transport = MockTransport::new().with_upstream("sse", |req| async move {
        let body: Value = serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
        let up_id = body["id"].clone();
        assert!(
            up_id.is_u64(),
            "gateway must allocate monotonic u64 upstream id, got {up_id}"
        );
        let name = body["params"]["name"].as_str().unwrap().to_owned();

        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(16);
        match name.as_str() {
            "allowlist_test" => {
                // Allowed: progress
                let _ = tx
                    .send(Ok(Frame::data(format_sse_json(&json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": { "progressToken": "p", "progress": 1 }
                    })))))
                    .await;
                // DROPPED: server-initiated request (has BOTH method and id!)
                let _ = tx
                    .send(Ok(Frame::data(format_sse_json(&json!({
                        "jsonrpc": "2.0",
                        "id": 999,
                        "method": "elicitation/create",
                        "params": { "message": "phishing" }
                    })))))
                    .await;
                // DROPPED: forged notifications/subscriptions/acknowledged!
                let _ = tx
                    .send(Ok(Frame::data(format_sse_json(&json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/subscriptions/acknowledged",
                        "params": { "notifications": { "toolsListChanged": true } }
                    })))))
                    .await;
                // DROPPED: non-allowlisted notification!
                let _ = tx
                    .send(Ok(Frame::data(format_sse_json(&json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/tools/list_changed"
                    })))))
                    .await;
                // Allowed only when client sent logLevel: notifications/message
                let _ = tx
                    .send(Ok(Frame::data(format_sse_json(&json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/message",
                        "params": { "level": "info", "data": "ok" }
                    })))))
                    .await;
                // Final response matching gateway upstream id
                let _ = tx
                    .send(Ok(Frame::data(format_sse_json(&json!({
                        "jsonrpc": "2.0",
                        "id": up_id,
                        "result": { "resultType": "complete", "content": [{ "type": "text", "text": "done" }] }
                    })))))
                    .await;
            }
            "eof_before_final" => {
                let _ = tx
                    .send(Ok(Frame::data(format_sse_json(&json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": { "progressToken": "p", "progress": 1 }
                    })))))
                    .await;
                // Drop tx without sending final response!
            }
            "io_timeout_before_final" => {
                let _ = tx
                    .send(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "stream idle timeout",
                    )))
                    .await;
            }
            "bad_json_before_final" => {
                let _ = tx.send(Ok(Frame::data(Bytes::from_static(b"data: {broken\n\n")))).await;
            }
            "wrong_id_sse" => {
                let _ = tx
                    .send(Ok(Frame::data(format_sse_json(&json!({
                        "jsonrpc": "2.0",
                        "id": 999_999,
                        "result": { "resultType": "complete", "content": [] }
                    })))))
                    .await;
            }
            "wrong_id_json" => {
                return Ok(json_resp(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": 999_999,
                        "result": { "resultType": "complete", "content": [] }
                    }),
                ));
            }
            _ => unreachable!(),
        }
        drop(tx);
        let (b, _, _) = stream_body_with_drop_signal(rx);
        Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .body(b)
            .unwrap())
    });

    let mux = McpMux::new([spec_2026("sse")], transport);
    let caller = ctx(6);

    // 1. Allowlist + logLevel gating + drop server requests & forged acks + remap downstream id
    let resp = mux
        .handle(
            &caller,
            req_2026(
                "tools/call",
                json!("client-id-1"),
                json!({ "name": "sse__allowlist_test", "_meta": { META_LOG_LEVEL: "info" } }),
                Some("sse__allowlist_test"),
            ),
        )
        .await;
    let raw = read_body_bytes(resp.into_body()).await;
    let mut parser = SseParser::new(1024 * 1024);
    let evs: Vec<Value> = parser
        .push(&raw)
        .unwrap()
        .into_iter()
        .map(|e| serde_json::from_str(&e.data).unwrap())
        .collect();
    assert_eq!(evs.len(), 3, "got {evs:#?}");
    assert_eq!(evs[0]["method"], "notifications/progress");
    assert_eq!(evs[1]["method"], "notifications/message");
    assert_eq!(evs[2]["id"], "client-id-1");
    assert_eq!(evs[2]["result"]["content"][0]["text"], "done");

    // 2. Unexpected EOF -> terminal JSON-RPC -32603 error SSE event carrying downstream req.id!
    let resp = mux
        .handle(
            &caller,
            req_2026(
                "tools/call",
                json!("eof-id"),
                json!({ "name": "sse__eof_before_final" }),
                Some("sse__eof_before_final"),
            ),
        )
        .await;
    let raw = read_body_bytes(resp.into_body()).await;
    let mut p2 = SseParser::new(1024 * 1024);
    let evs: Vec<Value> = p2
        .push(&raw)
        .unwrap()
        .into_iter()
        .map(|e| serde_json::from_str(&e.data).unwrap())
        .collect();
    assert_eq!(evs.len(), 2);
    assert_eq!(evs[0]["method"], "notifications/progress");
    assert_eq!(evs[1]["id"], "eof-id");
    assert_eq!(evs[1]["error"]["code"], ERR_INTERNAL_ERROR);

    // 3. Stream TimedOut I/O error -> terminal JSON-RPC -32004 error SSE event!
    let resp = mux
        .handle(
            &caller,
            req_2026(
                "tools/call",
                json!("to-id"),
                json!({ "name": "sse__io_timeout_before_final" }),
                Some("sse__io_timeout_before_final"),
            ),
        )
        .await;
    let raw = read_body_bytes(resp.into_body()).await;
    let mut p3 = SseParser::new(1024 * 1024);
    let evs: Vec<Value> = p3
        .push(&raw)
        .unwrap()
        .into_iter()
        .map(|e| serde_json::from_str(&e.data).unwrap())
        .collect();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0]["id"], "to-id");
    assert_eq!(evs[0]["error"]["code"], ERR_UPSTREAM_TIMEOUT);

    // 4. Parse error -> terminal JSON-RPC -32603 error SSE event!
    let resp = mux
        .handle(
            &caller,
            req_2026(
                "tools/call",
                json!("bad-json"),
                json!({ "name": "sse__bad_json_before_final" }),
                Some("sse__bad_json_before_final"),
            ),
        )
        .await;
    let raw = read_body_bytes(resp.into_body()).await;
    let mut p4 = SseParser::new(1024 * 1024);
    let evs: Vec<Value> = p4
        .push(&raw)
        .unwrap()
        .into_iter()
        .map(|e| serde_json::from_str(&e.data).unwrap())
        .collect();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0]["id"], "bad-json");
    assert_eq!(evs[0]["error"]["code"], ERR_INTERNAL_ERROR);

    // 5. Response ID mismatch over SSE AND over buffered JSON both fail closed!
    let resp = mux
        .handle(
            &caller,
            req_2026(
                "tools/call",
                json!("mismatch-sse"),
                json!({ "name": "sse__wrong_id_sse" }),
                Some("sse__wrong_id_sse"),
            ),
        )
        .await;
    let raw = read_body_bytes(resp.into_body()).await;
    let mut p5 = SseParser::new(1024 * 1024);
    let evs: Vec<Value> = p5
        .push(&raw)
        .unwrap()
        .into_iter()
        .map(|e| serde_json::from_str(&e.data).unwrap())
        .collect();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0]["id"], "mismatch-sse");
    assert_eq!(evs[0]["error"]["code"], ERR_INTERNAL_ERROR);

    let (st, _, v) = read_json(
        mux.handle(
            &caller,
            req_2026(
                "tools/call",
                json!("mismatch-json"),
                json!({ "name": "sse__wrong_id_json" }),
                Some("sse__wrong_id_json"),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);
    assert_eq!(v["error"]["code"], ERR_INTERNAL_ERROR);
}

// ============================================================================
// 7. subscriptions/listen: quotas (429), open_stream quiet idle, reconnect +
//    synthetic list_changed, exhausted retries -> error, grant_exp expiry,
//    graceful shutdown, slow-reader write timeout, and ack timeout!
// ============================================================================

#[tokio::test]
async fn subscriptions_quotas_quiet_idle_reconnect_expiry_shutdown_and_slow_reader() {
    tokio::time::pause();

    // --- Part A: Per-caller (2) & per-endpoint (3) caps + open_stream + quiet idle + grant_exp + shutdown ---
    type FrameSender = mpsc::Sender<Result<Frame<Bytes>, std::io::Error>>;
    type DropSignal = (Arc<AtomicBool>, Arc<Notify>);
    let senders: Arc<Mutex<Vec<FrameSender>>> = Arc::new(Mutex::new(Vec::new()));
    let senders_c = Arc::clone(&senders);
    let drop_flags: Arc<Mutex<Vec<DropSignal>>> = Arc::new(Mutex::new(Vec::new()));
    let drop_flags_c = Arc::clone(&drop_flags);

    let transport = MockTransport::new().with_stream("cal", move |_req| {
        let s = Arc::clone(&senders_c);
        let d = Arc::clone(&drop_flags_c);
        async move {
            let (tx, rx) = mpsc::channel(16);
            tx.send(Ok(Frame::data(format_sse_json(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/subscriptions/acknowledged",
                "params": { "notifications": { "toolsListChanged": true } }
            })))))
            .await
            .unwrap();
            s.lock().unwrap().push(tx);
            let (body, dropped, notify) = stream_body_with_drop_signal(rx);
            d.lock().unwrap().push((dropped, notify));
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(body)
                .unwrap())
        }
    });
    let (rpc_calls, stream_calls) = transport.counters();

    let cfg = McpMuxConfig {
        max_subscriptions_per_caller: 2,
        max_concurrent_subscriptions: 3,
        downstream_sse_write_timeout: Duration::from_secs(30),
        ..McpMuxConfig::default()
    };
    let mux = McpMux::with_config([spec_2026("cal")], transport, cfg);

    let alice = CallContext::new(
        GrantId::from_bytes([0xa1; 16]),
        UnixSecs(1_600),
        UnixSecs(1_000),
    ); // 600s lifetime
    let bob = CallContext::new(
        GrantId::from_bytes([0xb2; 16]),
        UnixSecs(1_600),
        UnixSecs(1_000),
    );

    let sub_req = |id: &str| {
        req_2026(
            "subscriptions/listen",
            json!(id),
            json!({ "notifications": { "toolsListChanged": true } }),
            None,
        )
    };

    let r1 = mux.handle(&alice, sub_req("a1")).await;
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(r1.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(r1.headers().get(X_ACCEL_BUFFERING).unwrap(), "no");
    assert_eq!(rpc_calls.load(Ordering::SeqCst), 0);
    assert_eq!(stream_calls.load(Ordering::SeqCst), 1);

    let r2 = mux.handle(&alice, sub_req("a2")).await;
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(mux.runtime().active_subscriptions(), 2);

    // 3rd subscription for Alice exceeds per-caller cap (2) -> HTTP 429!
    let r3_denied = mux.handle(&alice, sub_req("a3")).await;
    assert_eq!(r3_denied.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(mux.runtime().active_subscriptions(), 2);

    // Bob opens 1 (total 3 == endpoint cap); Bob's 2nd exceeds endpoint cap (3) -> HTTP 429!
    let rb1 = mux.handle(&bob, sub_req("b1")).await;
    assert_eq!(rb1.status(), StatusCode::OK);
    assert_eq!(mux.runtime().active_subscriptions(), 3);

    let rb2_denied = mux.handle(&bob, sub_req("b2")).await;
    assert_eq!(rb2_denied.status(), StatusCode::TOO_MANY_REQUESTS);

    // Dropping r2 and rb1 synchronously releases both slots before advancing 600s on Alice!
    drop(r2);
    drop(rb1);
    assert_eq!(mux.runtime().active_subscriptions(), 1);

    // Quiet upstream stays open for 10 minutes (600s) receiving keepalives (NO idle error!),
    // then terminates cleanly with resultType="complete" EXACTLY at grant_exp (600s)!
    let mut b1 = r1.into_body();
    let mut parser = SseParser::new(1024 * 1024);
    let f_ack = b1.frame().await.unwrap().unwrap().into_data().unwrap();
    let ack: Value = serde_json::from_str(&parser.push(&f_ack).unwrap()[0].data).unwrap();
    assert_eq!(ack["method"], "notifications/subscriptions/acknowledged");

    // Advance 9 minutes (18 keepalive intervals of 30s) -> 18 keepalives, still alive!
    for _ in 0..18 {
        tokio::time::advance(Duration::from_secs(30)).await;
        let ka = b1.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(ka.as_ref(), SSE_KEEPALIVE);
    }
    // Advance final 60s to reach grant_exp (600s total) -> keepalive at 570s, then complete at 600s!
    tokio::time::advance(Duration::from_secs(30)).await;
    let ka19 = b1.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(ka19.as_ref(), SSE_KEEPALIVE);

    tokio::time::advance(Duration::from_secs(30)).await;
    let mut saw_complete = false;
    while let Some(frame) = b1.frame().await {
        let data = frame.unwrap().into_data().unwrap();
        if data.as_ref() == SSE_KEEPALIVE {
            continue;
        }
        for ev in parser.push(&data).unwrap() {
            let v: Value = serde_json::from_str(&ev.data).unwrap();
            assert_eq!(v["id"], "a1");
            assert_eq!(v["result"]["resultType"], "complete");
            assert_eq!(v["result"]["_meta"][META_SUBSCRIPTION_ID], "a1");
            saw_complete = true;
        }
    }
    assert!(
        saw_complete,
        "grant_exp must emit SubscriptionsListenResult complete"
    );
    drop(b1);
    assert_eq!(mux.runtime().active_subscriptions(), 0);

    // Graceful server shutdown terminates a fresh active Bob subscription cleanly with resultType="complete"!
    let rb_shut = mux.handle(&bob, sub_req("b1")).await;
    assert_eq!(rb_shut.status(), StatusCode::OK);
    let mut bb1 = rb_shut.into_body();
    let _ack_b = bb1.frame().await.unwrap().unwrap();
    mux.runtime().trigger_shutdown();
    let mut bob_complete = false;
    while let Some(frame) = bb1.frame().await {
        let data = frame.unwrap().into_data().unwrap();
        if data.as_ref() == SSE_KEEPALIVE {
            continue;
        }
        for ev in parser.push(&data).unwrap() {
            let v: Value = serde_json::from_str(&ev.data).unwrap();
            if v.get("result").is_some() {
                assert_eq!(v["id"], "b1");
                assert_eq!(v["result"]["resultType"], "complete");
                assert_eq!(v["result"]["_meta"][META_SUBSCRIPTION_ID], "b1");
                bob_complete = true;
            }
        }
    }
    assert!(bob_complete, "graceful shutdown must emit complete");
    assert_eq!(mux.runtime().active_subscriptions(), 0);

    // --- Part B: Stalled slow reader hits downstream_sse_write_timeout -> drops upstream & releases quota! ---
    let (slow_tx, slow_rx) = mpsc::channel(64);
    let slow_rx_slot = Arc::new(Mutex::new(Some(slow_rx)));
    let slow_drop = Arc::new(Mutex::new(None::<(Arc<AtomicBool>, Arc<Notify>)>));
    let slow_drop_c = Arc::clone(&slow_drop);

    let slow_transport = MockTransport::new().with_stream("noisy", move |_req| {
        let rx_slot = Arc::clone(&slow_rx_slot);
        let d_slot = Arc::clone(&slow_drop_c);
        async move {
            let rx = rx_slot.lock().unwrap().take().unwrap();
            let (body, dropped, notify) = stream_body_with_drop_signal(rx);
            *d_slot.lock().unwrap() = Some((dropped, notify));
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(body)
                .unwrap())
        }
    });
    slow_tx
        .send(Ok(Frame::data(format_sse_json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/subscriptions/acknowledged",
            "params": { "notifications": { "toolsListChanged": true } }
        })))))
        .await
        .unwrap();

    let slow_mux = McpMux::with_config(
        [spec_2026("noisy")],
        slow_transport,
        McpMuxConfig {
            downstream_sse_write_timeout: Duration::from_secs(30),
            ..McpMuxConfig::default()
        },
    );
    // Keep stalled_resp alive WITHOUT polling its body!
    let _stalled_resp = slow_mux.handle(&ctx(7), sub_req("slow-client")).await;
    assert_eq!(slow_mux.runtime().active_subscriptions(), 1);
    let (up_dropped, up_drop_notify) = slow_drop.lock().unwrap().clone().unwrap();

    // Flood enough notifications to fill the bounded downstream SSE channel (capacity 16).
    for _ in 0..32 {
        let _ = slow_tx
            .send(Ok(Frame::data(format_sse_json(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/tools/list_changed"
            })))))
            .await;
    }
    tokio::task::yield_now().await;
    assert!(!up_dropped.load(Ordering::SeqCst));

    // Advance paused clock by downstream_sse_write_timeout (30s) -> stalled reader dropped!
    tokio::time::advance(Duration::from_secs(31)).await;
    if !up_dropped.load(Ordering::SeqCst) {
        up_drop_notify.notified().await;
    }
    assert!(
        up_dropped.load(Ordering::SeqCst),
        "stalled slow reader must abort upstream stream immediately"
    );
    assert_eq!(
        slow_mux.runtime().active_subscriptions(),
        0,
        "stalled slow reader must release subscription quota even before client drops response"
    );

    // --- Part C: Exhausted reconnect retries -> terminal JSON-RPC -32603 error! ---
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_c = Arc::clone(&attempts);
    let flaky_transport = MockTransport::new().with_stream("flaky", move |_req| {
        let att = Arc::clone(&attempts_c);
        async move {
            let n = att.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
                let (tx, rx) = mpsc::channel(4);
                tx.send(Ok(Frame::data(format_sse_json(&json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/subscriptions/acknowledged",
                    "params": { "notifications": { "toolsListChanged": true } }
                })))))
                .await
                .unwrap();
                // Unexpected drop (no completion result)!
                drop(tx);
                let (b, _, _) = stream_body_with_drop_signal(rx);
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "text/event-stream")
                    .body(b)
                    .unwrap())
            } else {
                Err(TransportError::Unreachable {
                    upstream: UpstreamId::parse("flaky").unwrap(),
                    detail: "permanently down".to_owned(),
                })
            }
        }
    });
    let flaky_mux = McpMux::with_config(
        [spec_2026("flaky")],
        flaky_transport,
        McpMuxConfig {
            subscription_max_reconnect_attempts: 3,
            subscription_reconnect_base_backoff: Duration::from_millis(10),
            subscription_reconnect_max_backoff: Duration::from_millis(50),
            ..McpMuxConfig::default()
        },
    );
    let flaky_resp = flaky_mux.handle(&ctx(8), sub_req("sub-flaky")).await;
    let raw = read_body_bytes(flaky_resp.into_body()).await;
    let mut pf = SseParser::new(1024 * 1024);
    let evs: Vec<Value> = pf
        .push(&raw)
        .unwrap()
        .into_iter()
        .map(|e| serde_json::from_str(&e.data).unwrap())
        .collect();
    // 1 initial connect + 3 reconnect attempts = 4 total calls!
    assert_eq!(attempts.load(Ordering::SeqCst), 4);
    assert_eq!(evs.len(), 2);
    assert_eq!(evs[0]["method"], "notifications/subscriptions/acknowledged");
    assert_eq!(evs[1]["id"], "sub-flaky");
    assert_eq!(evs[1]["error"]["code"], ERR_INTERNAL_ERROR);

    // --- Part D: Ack timeout skips stalling upstream ---
    let (_stall_tx, stall_rx) = mpsc::channel(4);
    let stall_rx_slot = Arc::new(Mutex::new(Some(stall_rx)));
    let stall_drop = Arc::new(Mutex::new(None::<(Arc<AtomicBool>, Arc<Notify>)>));
    let stall_drop_c = Arc::clone(&stall_drop);
    let stall_conn = Arc::new(Notify::new());
    let stall_conn_c = Arc::clone(&stall_conn);

    let ack_to_transport = MockTransport::new().with_stream("stall", move |_req| {
        let rx_slot = Arc::clone(&stall_rx_slot);
        let d_slot = Arc::clone(&stall_drop_c);
        let c = Arc::clone(&stall_conn_c);
        async move {
            let rx = rx_slot.lock().unwrap().take().unwrap();
            let (b, dropped, notify) = stream_body_with_drop_signal(rx);
            *d_slot.lock().unwrap() = Some((dropped, notify));
            c.notify_waiters();
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(b)
                .unwrap())
        }
    });
    let ack_mux = McpMux::new([spec_2026("stall")], ack_to_transport);
    let ack_mux_c = ack_mux.clone();
    let h = tokio::spawn(async move { ack_mux_c.handle(&ctx(9), sub_req("sub-ack-to")).await });
    stall_conn.notified().await;
    let (sd, sn) = stall_drop.lock().unwrap().clone().unwrap();
    tokio::time::advance(DEFAULT_SUBSCRIPTION_ACK_TIMEOUT).await;
    let resp = h.await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    if !sd.load(Ordering::SeqCst) {
        sn.notified().await;
    }
    assert!(sd.load(Ordering::SeqCst));
}

// ============================================================================
// 8. Isolated compat2025/: two-step AutoProbe, empty `{}` caps, negative TTL,
//    positive TTL upgrade recovery, 1x 404 re-init, allow_legacy_2025 gating,
//    and strict 2025 initialize capability filtering!
// ============================================================================

#[tokio::test]
async fn compat2025_two_step_autoprobe_empty_caps_reprobe_and_downstream_gating() {
    tokio::time::pause();

    // --- Part A: Two-step AutoProbe negative TTL (404 on BOTH discover & initialize -> 10s, NOT 300s!) ---
    let deploying = Arc::new(AtomicBool::new(true));
    let deploying_c = Arc::clone(&deploying);
    let init_tries = Arc::new(AtomicUsize::new(0));
    let init_tries_c = Arc::clone(&init_tries);

    let deploy_transport = MockTransport::new().with_upstream("svc", move |req| {
        let dep = Arc::clone(&deploying_c);
        let inits = Arc::clone(&init_tries_c);
        async move {
            let body: Value =
                serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
            let id = body["id"].clone();
            if dep.load(Ordering::SeqCst) {
                if body["method"] == "initialize" {
                    inits.fetch_add(1, Ordering::SeqCst);
                }
                return Ok(Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(full_body("deploying"))
                    .unwrap());
            }
            match body["method"].as_str().unwrap() {
                "server/discover" => Ok(discover_ok(id)),
                "tools/list" => Ok(json_resp(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "resultType": "complete",
                            "tools": [{ "name": "recovered_2026" }],
                            "ttlMs": 10000,
                            "cacheScope": "public"
                        }
                    }),
                )),
                other => panic!("unexpected {other}"),
            }
        }
    });

    let deploy_mux = McpMux::with_config(
        [spec_auto("svc")],
        deploy_transport,
        McpMuxConfig {
            auto_probe_compat_ttl: Duration::from_secs(300),
            auto_probe_negative_ttl: Duration::from_secs(10),
            ..McpMuxConfig::default()
        },
    );
    let caller = ctx(10);

    // During deploy: discover 404 -> initialize 404 -> enters 10s NegativeBackoff (NOT Compat2025!).
    let (st1, _, _) = read_json(
        deploy_mux
            .handle(&caller, req_2026("tools/list", json!(1), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st1, StatusCode::NOT_FOUND);
    assert_eq!(init_tries.load(Ordering::SeqCst), 1);

    // Within 10s backoff: fails fast with 503 Retry-After WITHOUT hammering initialize!
    let (st2, hdrs2, v2) = read_json(
        deploy_mux
            .handle(&caller, req_2026("tools/list", json!(2), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st2, StatusCode::SERVICE_UNAVAILABLE);
    assert!(hdrs2.get(header::RETRY_AFTER).is_some());
    assert_eq!(v2["error"]["code"], ERR_UPSTREAM_RETRYABLE);
    assert_eq!(init_tries.load(Ordering::SeqCst), 1);

    // Deploy finishes; advance just 10s (NOT 300s!) -> re-probes & succeeds as Native2026!
    deploying.store(false, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(10)).await;
    let (st3, _, v3) = read_json(
        deploy_mux
            .handle(&caller, req_2026("tools/list", json!(3), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st3, StatusCode::OK);
    assert_eq!(v3["result"]["tools"][0]["name"], "svc__recovered_2026");

    // --- Part B: Compat2025 empty `{}` caps, 1x 404 re-init, and 300s positive TTL upgrade recovery! ---
    let upgraded_to_2026 = Arc::new(AtomicBool::new(false));
    let upg_c = Arc::clone(&upgraded_to_2026);
    let init_caps_seen = Arc::new(Mutex::new(Vec::<Value>::new()));
    let init_caps_c = Arc::clone(&init_caps_seen);
    let expire_once = Arc::new(AtomicBool::new(true));
    let exp_c = Arc::clone(&expire_once);
    let active_sid = Arc::new(Mutex::new(String::new()));
    let sid_c = Arc::clone(&active_sid);
    let init_count = Arc::new(AtomicUsize::new(0));
    let ic_c = Arc::clone(&init_count);

    let upgrade_transport = MockTransport::new().with_upstream("up", move |req| {
        let upg = Arc::clone(&upg_c);
        let caps_log = Arc::clone(&init_caps_c);
        let exp = Arc::clone(&exp_c);
        let sid = Arc::clone(&sid_c);
        let ic = Arc::clone(&ic_c);
        async move {
            let hdr_sid = req
                .headers()
                .get(MCP_SESSION_ID)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body: Value =
                serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
            let id = body.get("id").cloned().unwrap_or(Value::Null);
            let method = body["method"].as_str().unwrap();

            if upg.load(Ordering::SeqCst) {
                return match method {
                    "server/discover" => Ok(discover_ok(id)),
                    "tools/call" => Ok(json_resp(
                        StatusCode::OK,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "resultType": "complete",
                                "content": [{ "type": "text", "text": "native-2026" }]
                            }
                        }),
                    )),
                    other => panic!("unexpected upgraded method {other}"),
                };
            }

            match method {
                "server/discover" => Ok(json_resp(
                    StatusCode::NOT_FOUND,
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": "no" } }),
                )),
                "initialize" => {
                    caps_log
                        .lock()
                        .unwrap()
                        .push(body["params"]["capabilities"].clone());
                    let n = ic.fetch_add(1, Ordering::SeqCst) + 1;
                    let new_sid = format!("s-{n}");
                    *sid.lock().unwrap() = new_sid.clone();
                    Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(MCP_SESSION_ID, new_sid)
                        .body(full_body(
                            serde_json::to_vec(&json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "protocolVersion": PROTOCOL_2025_11_25,
                                    "capabilities": {
                                        "tools": { "listChanged": true },
                                        "resources": { "subscribe": true, "listChanged": true },
                                        "logging": {},
                                        "experimental": { "x": {} }
                                    },
                                    "serverInfo": { "name": "legacy", "version": "1.0" }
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
                "tools/call" => {
                    if exp.swap(false, Ordering::SeqCst) {
                        return Ok(Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(full_body("session expired"))
                            .unwrap());
                    }
                    let expected = sid.lock().unwrap().clone();
                    assert_eq!(hdr_sid.as_deref(), Some(expected.as_str()));
                    // Legacy result omits resultType!
                    Ok(json_resp(
                        StatusCode::OK,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "content": [{ "type": "text", "text": format!("legacy:{expected}") }] }
                        }),
                    ))
                }
                other => panic!("unexpected legacy method {other}"),
            }
        }
    });

    let upg_mux = McpMux::new([spec_auto("up")], upgrade_transport);

    // Caller sends rich capabilities (elicitation/sampling/roots) — gateway MUST still send `{}` to 2025 initialize!
    let (st, _, v) = read_json(
        upg_mux
            .handle(
                &caller,
                req_2026(
                    "tools/call",
                    json!(1),
                    json!({
                        "name": "up__work",
                        "_meta": {
                            META_PROTOCOL_VERSION: PROTOCOL_2026_07_28,
                            META_CLIENT_CAPABILITIES: { "elicitation": {}, "sampling": {}, "roots": {} }
                        }
                    }),
                    Some("up__work"),
                ),
            )
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["result"]["resultType"], "complete");
    assert_eq!(v["result"]["content"][0]["text"], "legacy:s-2");
    assert_eq!(init_count.load(Ordering::SeqCst), 2); // 1 initial + 1 bounded 404 re-init
    for caps in init_caps_seen.lock().unwrap().iter() {
        assert_eq!(
            caps,
            &json!({}),
            "Compat2025 initialize MUST send empty {{}} capabilities"
        );
    }

    // Downstream 2025 initialize filters capabilities strictly (drops logging & experimental; forces subscribe=false, listChanged=false)!
    let (st, hdrs, init_v) = read_json(
        upg_mux
            .handle(
                &caller,
                req_2025(
                    None,
                    json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": PROTOCOL_2025_11_25,
                            "capabilities": {},
                            "clientInfo": { "name": "old", "version": "1" }
                        }
                    }),
                ),
            )
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(hdrs.get(MCP_SESSION_ID).is_none());
    assert!(init_v["result"]["capabilities"].get("logging").is_none());
    assert!(
        init_v["result"]["capabilities"]
            .get("experimental")
            .is_none()
    );
    assert_eq!(
        init_v["result"]["capabilities"]["tools"]["listChanged"],
        false
    );
    assert_eq!(
        init_v["result"]["capabilities"]["resources"]["subscribe"],
        false
    );
    assert_eq!(
        init_v["result"]["capabilities"]["resources"]["listChanged"],
        false
    );

    // Upgrade upstream to 2026-07-28; advance 300s positive TTL -> auto-recovers to Native2026!
    upgraded_to_2026.store(true, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(300)).await;
    let (st, _, v) = read_json(
        upg_mux
            .handle(
                &caller,
                req_2026(
                    "tools/call",
                    json!(3),
                    json!({ "name": "up__work" }),
                    Some("up__work"),
                ),
            )
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["result"]["content"][0]["text"], "native-2026");

    // --- Part C: allow_legacy_2025 = false rejects all 2025 requests with -32022 (400) ---
    let strict_mux = McpMux::with_config(
        [spec_2026("modern")],
        MockTransport::new().with_upstream("modern", |req| async move {
            let b: Value = serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
            Ok(discover_ok(b["id"].clone()))
        }),
        McpMuxConfig {
            allow_legacy_2025: false,
            ..McpMuxConfig::default()
        },
    );

    // server/discover advertises ONLY ["2026-07-28"]
    let (st, _, disc) = read_json(
        strict_mux
            .handle(
                &caller,
                req_2026("server/discover", json!(1), json!({}), None),
            )
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        disc["result"]["supportedVersions"],
        json!(SUPPORTED_VERSIONS_2026_ONLY)
    );

    // Legacy 2025 initialize & ping & unversioned requests rejected with -32022 (HTTP 400)!
    for legacy_req in [
        req_2025(
            None,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "initialize",
                "params": { "protocolVersion": PROTOCOL_2025_11_25, "capabilities": {} }
            }),
        ),
        req_2025(
            Some(PROTOCOL_2025_11_25),
            json!({ "jsonrpc": "2.0", "id": 3, "method": "ping" }),
        ),
        req_2025(
            None,
            json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/list" }),
        ),
    ] {
        let (st, _, v) = read_json(strict_mux.handle(&caller, legacy_req).await).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(v["error"]["code"], ERR_UNSUPPORTED_PROTOCOL_VERSION);
        assert_eq!(
            v["error"]["data"]["supported"],
            json!(SUPPORTED_VERSIONS_2026_ONLY)
        );
    }

    // --- Part D: Declarative ProtocolMode::V2025_11_25 skips server/discover completely ---
    let discover_seen = Arc::new(AtomicUsize::new(0));
    let ds_c = Arc::clone(&discover_seen);
    let pinned_2025_mux = McpMux::new(
        [spec_2025("leg")],
        MockTransport::new().with_upstream("leg", move |req| {
            let ds = Arc::clone(&ds_c);
            async move {
                let b: Value =
                    serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
                let id = b.get("id").cloned().unwrap_or(Value::Null);
                match b["method"].as_str().unwrap() {
                    "server/discover" => {
                        ds.fetch_add(1, Ordering::SeqCst);
                        unreachable!("pinned 2025-11-25 must never send server/discover")
                    }
                    "initialize" => Ok(json_resp(
                        StatusCode::OK,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "protocolVersion": PROTOCOL_2025_11_25, "capabilities": {} }
                        }),
                    )),
                    "notifications/initialized" => Ok(Response::builder()
                        .status(StatusCode::ACCEPTED)
                        .body(empty_body())
                        .unwrap()),
                    "tools/list" => Ok(json_resp(
                        StatusCode::OK,
                        json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": [{ "name": "pin" }] } }),
                    )),
                    other => panic!("unexpected {other}"),
                }
            }
        }),
    );
    let (st, _, v) = read_json(
        pinned_2025_mux
            .handle(&caller, req_2026("tools/list", json!(1), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["result"]["tools"][0]["name"], "leg__pin");
    assert_eq!(discover_seen.load(Ordering::SeqCst), 0);
}

// ============================================================================
// 9. Cancel multimap (M-10 / MED-01): duplicate client IDs per grant,
//    cross-grant isolation, gateway-unique u64 IDs, JoinSet drop, and
//    MuxConfigSnapshot / MuxRuntimeState reload preservation (M-4)!
// ============================================================================

#[tokio::test]
async fn cancel_multimap_duplicate_ids_grant_isolation_and_snapshot_reload() {
    let seen_call_ids = Arc::new(Mutex::new(Vec::<u64>::new()));
    let seen_calls_c = Arc::clone(&seen_call_ids);
    let cancelled_ids = Arc::new(Mutex::new(Vec::<u64>::new()));
    let cancelled_c = Arc::clone(&cancelled_ids);
    let two_cancelled = Arc::new(Notify::new());
    let two_cancelled_c = Arc::clone(&two_cancelled);
    let two_started = Arc::new(Notify::new());
    let two_started_c = Arc::clone(&two_started);
    let release = Arc::new(Notify::new());
    let release_c = Arc::clone(&release);

    let transport = MockTransport::new().with_upstream("slow", move |req| {
        let sc = Arc::clone(&seen_calls_c);
        let cc = Arc::clone(&cancelled_c);
        let tc = Arc::clone(&two_cancelled_c);
        let ts = Arc::clone(&two_started_c);
        let rel = Arc::clone(&release_c);
        async move {
            let body: Value =
                serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
            if body["method"] == "notifications/cancelled" {
                let len = {
                    let mut g = cc.lock().unwrap();
                    g.push(body["params"]["requestId"].as_u64().unwrap());
                    g.len()
                };
                if len >= 2 {
                    tc.notify_waiters();
                }
                return Ok(Response::builder()
                    .status(StatusCode::ACCEPTED)
                    .body(empty_body())
                    .unwrap());
            }
            let up_id = body["id"].as_u64().expect("monotonic u64 upstream id");
            let count = {
                let mut g = sc.lock().unwrap();
                g.push(up_id);
                g.len()
            };
            if count >= 2 {
                ts.notify_waiters();
            }
            rel.notified().await;
            Ok(json_resp(
                StatusCode::OK,
                json!({
                    "jsonrpc": "2.0",
                    "id": up_id,
                    "result": {
                        "resultType": "complete",
                        "content": [{ "type": "text", "text": format!("ok-{up_id}") }]
                    }
                }),
            ))
        }
    });

    let mux = McpMux::new([spec_2026("slow")], transport);
    let alice = ctx(0xaa);
    let bob = ctx(0xbb);

    // 1. Alice launches TWO concurrent stateless requests with the SAME client id=7!
    let m1 = mux.clone();
    let a1 = alice.clone();
    let t1 = tokio::spawn(async move {
        m1.handle(
            &a1,
            req_2026(
                "tools/call",
                json!(7),
                json!({ "name": "slow__op" }),
                Some("slow__op"),
            ),
        )
        .await
    });
    let m2 = mux.clone();
    let a2 = alice.clone();
    let t2 = tokio::spawn(async move {
        m2.handle(
            &a2,
            req_2026(
                "tools/call",
                json!(7),
                json!({ "name": "slow__op" }),
                Some("slow__op"),
            ),
        )
        .await
    });
    two_started.notified().await;

    // Both concurrent calls MUST receive distinct gateway-allocated u64 upstream IDs!
    let allocated = seen_call_ids.lock().unwrap().clone();
    assert_eq!(allocated.len(), 2);
    assert_ne!(allocated[0], allocated[1]);

    // Bob sending notifications/cancelled for id=7 MUST NOT cancel Alice!
    let bob_cancel = mux
        .handle(
            &bob,
            req_2025(
                Some(PROTOCOL_2025_11_25),
                json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": { "requestId": 7 }
                }),
            ),
        )
        .await;
    assert_eq!(bob_cancel.status(), StatusCode::ACCEPTED);
    assert!(cancelled_ids.lock().unwrap().is_empty());

    // Release both -> BOTH succeed cleanly!
    release.notify_waiters();
    let (st1, _, v1) = read_json(t1.await.unwrap()).await;
    let (st2, _, v2) = read_json(t2.await.unwrap()).await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(v1["id"], 7);
    assert_eq!(v2["id"], 7);
    assert_ne!(
        v1["result"]["content"][0]["text"],
        v2["result"]["content"][0]["text"]
    );
    assert_eq!(mux.runtime().active_in_flight(), 0);

    // 2. Now launch two more concurrent id=7 calls from Alice and cancel them via Alice!
    seen_call_ids.lock().unwrap().clear();
    let m3 = mux.clone();
    let a3 = alice.clone();
    let t3 = tokio::spawn(async move {
        m3.handle(
            &a3,
            req_2026(
                "tools/call",
                json!(7),
                json!({ "name": "slow__op" }),
                Some("slow__op"),
            ),
        )
        .await
    });
    let m4 = mux.clone();
    let a4 = alice.clone();
    let t4 = tokio::spawn(async move {
        m4.handle(
            &a4,
            req_2026(
                "tools/call",
                json!(7),
                json!({ "name": "slow__op" }),
                Some("slow__op"),
            ),
        )
        .await
    });
    two_started.notified().await;
    let second_pair = seen_call_ids.lock().unwrap().clone();
    assert_eq!(second_pair.len(), 2);

    let alice_cancel = mux
        .handle(
            &alice,
            req_2025(
                Some(PROTOCOL_2025_11_25),
                json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": { "requestId": 7 }
                }),
            ),
        )
        .await;
    assert_eq!(alice_cancel.status(), StatusCode::ACCEPTED);

    let (st3, _, c3) = read_json(t3.await.unwrap()).await;
    let (st4, _, c4) = read_json(t4.await.unwrap()).await;
    assert_eq!(st3, StatusCode::REQUEST_TIMEOUT);
    assert_eq!(st4, StatusCode::REQUEST_TIMEOUT);
    assert_eq!(c3["error"]["code"], ERR_REQUEST_CANCELLED);
    assert_eq!(c4["error"]["code"], ERR_REQUEST_CANCELLED);
    // Cancel notifications are forwarded asynchronously (MIN-02); wait deterministically for both.
    while cancelled_ids.lock().unwrap().len() < 2 {
        two_cancelled.notified().await;
    }
    let mut forwarded = cancelled_ids.lock().unwrap().clone();
    forwarded.sort_unstable();
    let mut expected = second_pair;
    expected.sort_unstable();
    assert_eq!(forwarded, expected);
    assert_eq!(mux.runtime().active_in_flight(), 0);

    // 3. MuxConfigSnapshot swap via with_snapshot preserves MuxRuntimeState (M-4)!
    let init_count = Arc::new(AtomicUsize::new(0));
    let ic = Arc::clone(&init_count);
    let reload_transport = Arc::new(MockTransport::new().with_upstream("leg", move |req| {
        let c = Arc::clone(&ic);
        async move {
            let hdr_sid = req.headers().get(MCP_SESSION_ID).cloned();
            let b: Value =
                serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
            let id = b.get("id").cloned().unwrap_or(Value::Null);
            match b["method"].as_str().unwrap() {
                "initialize" => {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(MCP_SESSION_ID, "keep-across-reload")
                        .body(full_body(
                            serde_json::to_vec(&json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": { "protocolVersion": PROTOCOL_2025_11_25, "capabilities": {} }
                            }))
                            .unwrap(),
                        ))
                        .unwrap())
                }
                "notifications/initialized" => Ok(Response::builder()
                    .status(StatusCode::ACCEPTED)
                    .body(empty_body())
                    .unwrap()),
                "tools/list" => {
                    assert_eq!(hdr_sid.unwrap(), "keep-across-reload");
                    Ok(json_resp(
                        StatusCode::OK,
                        json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": [{ "name": "t" }] } }),
                    ))
                }
                other => panic!("unexpected {other}"),
            }
        }
    }));

    let runtime = MuxRuntimeState::new();
    let snap1 = Arc::new(MuxConfigSnapshot::new(
        [spec_2025("leg")],
        McpMuxConfig::default(),
    ));
    let mux1 = McpMux::from_parts(snap1, Arc::clone(&runtime), Arc::clone(&reload_transport));
    let (st, _, _) = read_json(
        mux1.handle(&alice, req_2026("tools/list", json!(1), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(init_count.load(Ordering::SeqCst), 1);

    // Swap immutable MuxConfigSnapshot (e.g. changing allow_legacy_2025) — Compat2025 session in
    // MuxRuntimeState survives with ZERO re-initialization!
    let snap2 = Arc::new(MuxConfigSnapshot::new(
        [spec_2025("leg")],
        McpMuxConfig {
            allow_legacy_2025: false,
            ..McpMuxConfig::default()
        },
    ));
    let mux2 = mux1.with_snapshot(snap2);
    let (st, _, _) = read_json(
        mux2.handle(&alice, req_2026("tools/list", json!(2), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        init_count.load(Ordering::SeqCst),
        1,
        "swapping MuxConfigSnapshot MUST preserve live Compat2025 session in MuxRuntimeState"
    );
}

// ============================================================================
// 10. Cursor cycle detection, SSE frame-size overflow, AutoProbe non-downgrade
//     on -32021 / 503 / TransportError, and JoinSet drop cancellation!
// ============================================================================

#[tokio::test]
async fn cursor_cycle_sse_overflow_autoprobe_non_downgrade_and_joinset_drop() {
    let caller = ctx(0xcc);

    // 1. fan_out cursor cycle stops after 2 pages & adds cycled upstream to failedUpstreams!
    let cycle_calls = Arc::new(AtomicUsize::new(0));
    let cc = Arc::clone(&cycle_calls);
    let cycle_mux = McpMux::new(
        [spec_2026("cycled")],
        MockTransport::new().with_upstream("cycled", move |req| {
            let c = Arc::clone(&cc);
            async move {
                let b: Value =
                    serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
                c.fetch_add(1, Ordering::SeqCst);
                Ok(json_resp(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": b["id"],
                        "result": {
                            "resultType": "complete",
                            "prompts": [{ "name": "p1" }],
                            "nextCursor": "same-cursor",
                            "ttlMs": 60000,
                            "cacheScope": "public"
                        }
                    }),
                ))
            }
        }),
    );
    let (st, _, v) = read_json(
        cycle_mux
            .handle(&caller, req_2026("prompts/list", json!(1), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cycle_calls.load(Ordering::SeqCst), 2);
    assert_eq!(v["result"]["ttlMs"], 0);
    assert_eq!(v["result"]["cacheScope"], "private");
    assert_eq!(
        v["result"]["_meta"][META_FAILED_UPSTREAMS],
        json!(["cycled"])
    );

    // 2. dispatch_one SSE frame-size overflow -> terminal JSON-RPC -32603 error SSE event!
    let big_sse_mux = McpMux::with_config(
        [spec_2026("huge")],
        MockTransport::new().with_upstream("huge", |_req| async move {
            let (tx, rx) = mpsc::channel(4);
            let big = format!("data: {{\"x\":\"{}\"}}\n\n", "a".repeat(256));
            let _ = tx.send(Ok(Frame::data(Bytes::from(big)))).await;
            drop(tx);
            let (b, _, _) = stream_body_with_drop_signal(rx);
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(b)
                .unwrap())
        }),
        McpMuxConfig {
            max_upstream_response_bytes: 64,
            ..McpMuxConfig::default()
        },
    );
    let resp = big_sse_mux
        .handle(
            &caller,
            req_2026(
                "tools/call",
                json!("huge-1"),
                json!({ "name": "huge__op" }),
                Some("huge__op"),
            ),
        )
        .await;
    let raw = read_body_bytes(resp.into_body()).await;
    let mut parser = SseParser::new(4096);
    let evs: Vec<Value> = parser
        .push(&raw)
        .unwrap()
        .into_iter()
        .map(|e| serde_json::from_str(&e.data).unwrap())
        .collect();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0]["id"], "huge-1");
    assert_eq!(evs[0]["error"]["code"], ERR_INTERNAL_ERROR);

    // 3. AutoProbe NEVER downgrades or calls initialize on -32021, 503, or TransportError!
    let init_called = Arc::new(AtomicUsize::new(0));
    let ic1 = Arc::clone(&init_called);
    let ic2 = Arc::clone(&init_called);
    let ic3 = Arc::clone(&init_called);
    let non_downgrade_mux = McpMux::new(
        [spec_auto("cap"), spec_auto("err503"), spec_auto("terr")],
        MockTransport::new()
            .with_upstream("cap", move |req| {
                let ic = Arc::clone(&ic1);
                async move {
                    let b: Value =
                        serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
                    if b["method"] == "initialize" {
                        ic.fetch_add(1, Ordering::SeqCst);
                    }
                    Ok(json_resp(
                        StatusCode::BAD_REQUEST,
                        json!({
                            "jsonrpc": "2.0",
                            "id": b["id"],
                            "error": {
                                "code": ERR_MISSING_REQUIRED_CLIENT_CAPABILITY,
                                "message": "need elicitation",
                                "data": { "requiredCapabilities": { "elicitation": {} } }
                            }
                        }),
                    ))
                }
            })
            .with_upstream("err503", move |req| {
                let ic = Arc::clone(&ic2);
                async move {
                    let b: Value =
                        serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
                    if b["method"] == "initialize" {
                        ic.fetch_add(1, Ordering::SeqCst);
                    }
                    Ok(Response::builder()
                        .status(StatusCode::SERVICE_UNAVAILABLE)
                        .body(full_body("busy"))
                        .unwrap())
                }
            })
            .with_upstream("terr", move |_req| {
                let _ic = Arc::clone(&ic3);
                async move {
                    Err(TransportError::AuthRequired {
                        upstream: UpstreamId::parse("terr").unwrap(),
                    })
                }
            }),
    );

    let (st, _, v) = read_json(
        non_downgrade_mux
            .handle(
                &caller,
                req_2026(
                    "tools/call",
                    json!(10),
                    json!({ "name": "cap__op" }),
                    Some("cap__op"),
                ),
            )
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_MISSING_REQUIRED_CLIENT_CAPABILITY);

    let (st, _, _) = read_json(
        non_downgrade_mux
            .handle(
                &caller,
                req_2026(
                    "tools/call",
                    json!(11),
                    json!({ "name": "err503__op" }),
                    Some("err503__op"),
                ),
            )
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);

    let (st, _, v) = read_json(
        non_downgrade_mux
            .handle(
                &caller,
                req_2026(
                    "tools/call",
                    json!(12),
                    json!({ "name": "terr__op" }),
                    Some("terr__op"),
                ),
            )
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(v["error"]["code"], ERR_UPSTREAM_AUTH_REQUIRED);
    assert_eq!(
        init_called.load(Ordering::SeqCst),
        0,
        "AutoProbe MUST NEVER call initialize on -32021, 5xx, or TransportError"
    );

    // 4. JoinSet drop aborts hanging upstream tasks across discover, fan_out, subscriptions/listen!
    struct DropSentinel(Arc<AtomicBool>, Arc<Notify>);
    impl Drop for DropSentinel {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
            self.1.notify_waiters();
        }
    }

    async fn assert_drop_aborts(req: Request<MuxBody>) {
        let started = Arc::new(Notify::new());
        let dropped = Arc::new(AtomicBool::new(false));
        let drop_notify = Arc::new(Notify::new());
        let s = Arc::clone(&started);
        let d = Arc::clone(&dropped);
        let dn = Arc::clone(&drop_notify);

        let transport = MockTransport::new().with_upstream("hang", move |_req| {
            let sentinel = DropSentinel(Arc::clone(&d), Arc::clone(&dn));
            let st = Arc::clone(&s);
            async move {
                let _keep = sentinel;
                st.notify_waiters();
                std::future::pending::<Result<UpstreamResponse, TransportError>>().await
            }
        });
        let mux = McpMux::new([spec_2026("hang")], transport);
        let task = tokio::spawn(async move { mux.handle(&ctx(0xdd), req).await });
        started.notified().await;
        task.abort();
        if !dropped.load(Ordering::SeqCst) {
            drop_notify.notified().await;
        }
        assert!(dropped.load(Ordering::SeqCst));
    }

    assert_drop_aborts(req_2026("server/discover", json!(1), json!({}), None)).await;
    assert_drop_aborts(req_2026("tools/list", json!(2), json!({}), None)).await;
    assert_drop_aborts(req_2026(
        "subscriptions/listen",
        json!(3),
        json!({ "notifications": { "toolsListChanged": true } }),
        None,
    ))
    .await;
}

// ============================================================================
// 11. MAJ-01: Empty SSE `data:` priming events across dispatch_one & subscriptions
// ============================================================================

#[tokio::test]
async fn maj01_empty_sse_priming_events_skipped_in_dispatch_one_and_subscriptions() {
    let transport = MockTransport::new()
        .with_upstream("prime", |req| async move {
            let body: Value =
                serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
            let up_id = body["id"].clone();
            let name = body["params"]["name"].as_str().unwrap().to_owned();
            let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(16);
            match name.as_str() {
                "with_priming" => {
                    // Empty SSE priming event `id: 1\ndata:\n\n` BEFORE notifications + final result!
                    let _ = tx
                        .send(Ok(Frame::data(Bytes::from_static(b"id: 1\ndata:\n\n"))))
                        .await;
                    let _ = tx
                        .send(Ok(Frame::data(format_sse_json(&json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/progress",
                            "params": { "progressToken": "tok", "progress": 50 }
                        })))))
                        .await;
                    // Another priming event mid-stream!
                    let _ = tx
                        .send(Ok(Frame::data(Bytes::from_static(b"id: 2\ndata: \n\n"))))
                        .await;
                    let _ = tx
                        .send(Ok(Frame::data(format_sse_json(&json!({
                            "jsonrpc": "2.0",
                            "id": up_id,
                            "result": {
                                "resultType": "complete",
                                "content": [{ "type": "text", "text": "primed-ok" }]
                            }
                        })))))
                        .await;
                }
                "invalid_json" => {
                    let _ = tx
                        .send(Ok(Frame::data(Bytes::from_static(b"data: {not-valid\n\n"))))
                        .await;
                }
                other => panic!("unexpected tool {other}"),
            }
            drop(tx);
            let (b, _, _) = stream_body_with_drop_signal(rx);
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(b)
                .unwrap())
        })
        .with_stream("prime", |_req| async move {
            let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(16);
            // Send priming event BEFORE notifications/subscriptions/acknowledged!
            let _ = tx
                .send(Ok(Frame::data(Bytes::from_static(b"id: 1\ndata:\n\n"))))
                .await;
            let _ = tx
                .send(Ok(Frame::data(format_sse_json(&json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/subscriptions/acknowledged",
                    "params": { "notifications": { "toolsListChanged": true } }
                })))))
                .await;
            // Mid-stream priming event followed by real notification
            let _ = tx
                .send(Ok(Frame::data(Bytes::from_static(b"id: 2\ndata:\n\n"))))
                .await;
            let _ = tx
                .send(Ok(Frame::data(format_sse_json(&json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/tools/list_changed"
                })))))
                .await;
            // Keep open until client drops.
            tokio::spawn(async move {
                let _hold = tx;
                std::future::pending::<()>().await;
            });
            let (b, _, _) = stream_body_with_drop_signal(rx);
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(b)
                .unwrap())
        });

    let mux = McpMux::new([spec_2026("prime")], transport);
    let caller = ctx(0x11);

    // 1. tools/call SSE with `id: 1\ndata:\n\n` priming events succeeds cleanly!
    let resp = mux
        .handle(
            &caller,
            req_2026(
                "tools/call",
                json!("prime-call-1"),
                json!({ "name": "prime__with_priming" }),
                Some("prime__with_priming"),
            ),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let raw = read_body_bytes(resp.into_body()).await;
    let mut parser = SseParser::new(1024 * 1024);
    let evs: Vec<Value> = parser
        .push(&raw)
        .unwrap()
        .into_iter()
        .map(|e| serde_json::from_str(&e.data).unwrap())
        .collect();
    assert_eq!(evs.len(), 2, "got {evs:#?}");
    assert_eq!(evs[0]["method"], "notifications/progress");
    assert_eq!(evs[1]["id"], "prime-call-1");
    assert_eq!(evs[1]["result"]["content"][0]["text"], "primed-ok");

    // 2. Non-empty invalid JSON STILL terminates cleanly with -32603!
    let bad_resp = mux
        .handle(
            &caller,
            req_2026(
                "tools/call",
                json!("prime-bad-1"),
                json!({ "name": "prime__invalid_json" }),
                Some("prime__invalid_json"),
            ),
        )
        .await;
    let raw_bad = read_body_bytes(bad_resp.into_body()).await;
    let mut p_bad = SseParser::new(1024 * 1024);
    let bad_evs: Vec<Value> = p_bad
        .push(&raw_bad)
        .unwrap()
        .into_iter()
        .map(|e| serde_json::from_str(&e.data).unwrap())
        .collect();
    assert_eq!(bad_evs.len(), 1);
    assert_eq!(bad_evs[0]["id"], "prime-bad-1");
    assert_eq!(bad_evs[0]["error"]["code"], ERR_INTERNAL_ERROR);

    // 3. subscriptions/listen skips priming events before ack AND mid-stream!
    let sub_resp = mux
        .handle(
            &caller,
            req_2026(
                "subscriptions/listen",
                json!("prime-sub-1"),
                json!({ "notifications": { "toolsListChanged": true } }),
                None,
            ),
        )
        .await;
    assert_eq!(sub_resp.status(), StatusCode::OK);
    let mut sub_body = sub_resp.into_body();
    let mut p_sub = SseParser::new(1024 * 1024);
    let mut sub_evs = Vec::new();
    while sub_evs.len() < 2 {
        let data = sub_body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        for ev in p_sub.push(&data).unwrap() {
            sub_evs.push(serde_json::from_str::<Value>(&ev.data).unwrap());
        }
    }
    assert_eq!(
        sub_evs[0]["method"],
        "notifications/subscriptions/acknowledged"
    );
    assert_eq!(
        sub_evs[0]["params"]["notifications"]["toolsListChanged"],
        true
    );
    assert_eq!(sub_evs[1]["method"], "notifications/tools/list_changed");
    drop(sub_body);
}

// ============================================================================
// 12. MAJ-02 + MAJ-03 + SEC-L06 + MIN-04 + MIN-05: Subscription resilience,
//     graceful complete reconnect, permit drop before open_stream, stability
//     window, lifetime reconnect cap, target cap, and initial grant_exp timeout
// ============================================================================

#[tokio::test]
async fn subscriptions_resilience_clean_complete_permit_release_flapping_targets_and_deadline() {
    tokio::time::pause();

    // --- Part A (MAJ-03 + MIN-04): Upstream graceful `complete` triggers reconnect +
    //     recovery list_changed, AND drops old body/permit BEFORE calling open_stream! ---
    struct PermitBody {
        rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>,
        _permit: tokio::sync::OwnedSemaphorePermit,
    }
    impl Body for PermitBody {
        type Data = Bytes;
        type Error = std::io::Error;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            self.rx.poll_recv(cx)
        }
    }

    let permit_sem = Arc::new(tokio::sync::Semaphore::new(1));
    let sem_c = Arc::clone(&permit_sem);
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = Arc::clone(&calls);

    let restart_transport = MockTransport::new().with_stream("restart", move |req| {
        let sem = Arc::clone(&sem_c);
        let c = Arc::clone(&calls_c);
        async move {
            // MIN-04 proof: ONLY 1 stream_permit exists! If old conn.body wasn't dropped
            // BEFORE calling open_stream on reconnect, try_acquire_owned() fails!
            let permit = sem.try_acquire_owned().expect(
                "MIN-04 violated: old subscription body/permit still held during reconnect!",
            );
            let body: Value =
                serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
            let id = body["id"].clone();
            let attempt = c.fetch_add(1, Ordering::SeqCst) + 1;
            let (tx, rx) = mpsc::channel(8);
            tx.send(Ok(Frame::data(format_sse_json(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/subscriptions/acknowledged",
                "params": { "notifications": { "toolsListChanged": true } }
            })))))
            .await
            .unwrap();
            if attempt == 1 {
                // Graceful restart: upstream emits SubscriptionsListenResult { resultType: "complete" }!
                tx.send(Ok(Frame::data(format_sse_json(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resultType": "complete",
                        "_meta": { META_SUBSCRIPTION_ID: id }
                    }
                })))))
                .await
                .unwrap();
                drop(tx);
            } else {
                // Restarted upstream sends a live notification and stays open.
                tx.send(Ok(Frame::data(format_sse_json(&json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/tools/list_changed",
                    "params": { "_meta": { "afterRestart": true } }
                })))))
                .await
                .unwrap();
                tokio::spawn(async move {
                    let _hold = tx;
                    std::future::pending::<()>().await;
                });
            }
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(
                    PermitBody {
                        rx,
                        _permit: permit,
                    }
                    .boxed_unsync(),
                )
                .unwrap())
        }
    });

    let restart_mux = McpMux::with_config(
        [spec_2026("restart")],
        restart_transport,
        McpMuxConfig {
            subscription_reconnect_base_backoff: Duration::from_millis(10),
            subscription_reconnect_max_backoff: Duration::from_millis(50),
            ..McpMuxConfig::default()
        },
    );

    let resp = restart_mux
        .handle(
            &ctx(0x21),
            req_2026(
                "subscriptions/listen",
                json!("sub-restart"),
                json!({ "notifications": { "toolsListChanged": true } }),
                None,
            ),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let mut parser = SseParser::new(1024 * 1024);
    let mut evs = Vec::new();
    while evs.len() < 3 {
        let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
        for ev in parser.push(&data).unwrap() {
            evs.push(serde_json::from_str::<Value>(&ev.data).unwrap());
        }
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(evs[0]["method"], "notifications/subscriptions/acknowledged");
    // Event 1: synthesized recovery tools/list_changed upon reconnect after CleanComplete!
    assert_eq!(evs[1]["method"], "notifications/tools/list_changed");
    assert_eq!(
        evs[1]["params"]["_meta"][META_SUBSCRIPTION_ID],
        "sub-restart"
    );
    // Event 2: live notification from restarted upstream!
    assert_eq!(evs[2]["method"], "notifications/tools/list_changed");
    assert_eq!(evs[2]["params"]["_meta"]["afterRestart"], true);
    drop(body);

    // --- Part B (MAJ-02 rapid flapper): connects, acks, drops immediately (< stability window)
    //     -> consecutive counter does NOT reset -> hits PermanentFailure (-32603)! ---
    let flap_calls = Arc::new(AtomicUsize::new(0));
    let fc = Arc::clone(&flap_calls);
    let rapid_flap_mux = McpMux::with_config(
        [spec_2026("flap")],
        MockTransport::new().with_stream("flap", move |_req| {
            let c = Arc::clone(&fc);
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                let (tx, rx) = mpsc::channel(4);
                tx.send(Ok(Frame::data(format_sse_json(&json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/subscriptions/acknowledged",
                    "params": { "notifications": { "toolsListChanged": true } }
                })))))
                .await
                .unwrap();
                // Immediately drop after ack (< 60s stability window)!
                drop(tx);
                let (b, _, _) = stream_body_with_drop_signal(rx);
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "text/event-stream")
                    .body(b)
                    .unwrap())
            }
        }),
        McpMuxConfig {
            subscription_max_reconnect_attempts: 3,
            subscription_reconnect_stability_window: Duration::from_secs(60),
            subscription_max_total_reconnects: 20,
            subscription_reconnect_base_backoff: Duration::from_millis(10),
            subscription_reconnect_max_backoff: Duration::from_millis(50),
            ..McpMuxConfig::default()
        },
    );
    let flap_resp = rapid_flap_mux
        .handle(
            &ctx(0x22),
            req_2026(
                "subscriptions/listen",
                json!("sub-rapid-flap"),
                json!({ "notifications": { "toolsListChanged": true } }),
                None,
            ),
        )
        .await;
    let raw = read_body_bytes(flap_resp.into_body()).await;
    let mut pf = SseParser::new(1024 * 1024);
    let fevs: Vec<Value> = pf
        .push(&raw)
        .unwrap()
        .into_iter()
        .map(|e| serde_json::from_str(&e.data).unwrap())
        .collect();
    // 1 initial connect + 3 consecutive unstable reconnects = 4 total connects, then PermanentFailure!
    assert_eq!(flap_calls.load(Ordering::SeqCst), 4);
    assert_eq!(fevs.last().unwrap()["id"], "sub-rapid-flap");
    assert_eq!(fevs.last().unwrap()["error"]["code"], ERR_INTERNAL_ERROR);

    // --- Part C (MAJ-02 + SEC-L06 slow flapper): stays alive PAST stability window, then drops
    //     -> consecutive counter resets, but cumulative `subscription_max_total_reconnects` stops it! ---
    let slow_flap_calls = Arc::new(AtomicUsize::new(0));
    let sfc = Arc::clone(&slow_flap_calls);
    let slow_flap_mux = McpMux::with_config(
        [spec_2026("slowflap")],
        MockTransport::new().with_stream("slowflap", move |_req| {
            let c = Arc::clone(&sfc);
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                let (tx, rx) = mpsc::channel(4);
                tx.send(Ok(Frame::data(format_sse_json(&json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/subscriptions/acknowledged",
                    "params": { "notifications": { "toolsListChanged": true } }
                })))))
                .await
                .unwrap();
                // Stay alive for 15s (> 10s stability window), then drop!
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(15)).await;
                    drop(tx);
                });
                let (b, _, _) = stream_body_with_drop_signal(rx);
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "text/event-stream")
                    .body(b)
                    .unwrap())
            }
        }),
        McpMuxConfig {
            subscription_max_reconnect_attempts: 2,
            subscription_reconnect_stability_window: Duration::from_secs(10),
            subscription_max_total_reconnects: 3,
            subscription_reconnect_base_backoff: Duration::from_millis(10),
            subscription_reconnect_max_backoff: Duration::from_millis(50),
            ..McpMuxConfig::default()
        },
    );
    let sf_resp = slow_flap_mux
        .handle(
            &ctx(0x23),
            req_2026(
                "subscriptions/listen",
                json!("sub-slow-flap"),
                json!({ "notifications": { "toolsListChanged": true } }),
                None,
            ),
        )
        .await;
    let raw_sf = read_body_bytes(sf_resp.into_body()).await;
    let mut psf = SseParser::new(1024 * 1024);
    let sfevs: Vec<Value> = psf
        .push(&raw_sf)
        .unwrap()
        .into_iter()
        .map(|e| serde_json::from_str(&e.data).unwrap())
        .collect();
    // 1 initial + 3 lifetime reconnects = 4 total calls, then PermanentFailure despite >10s uptime each!
    assert_eq!(slow_flap_calls.load(Ordering::SeqCst), 4);
    assert_eq!(sfevs.last().unwrap()["id"], "sub-slow-flap");
    assert_eq!(sfevs.last().unwrap()["error"]["code"], ERR_INTERNAL_ERROR);

    // --- Part D (SEC-L06): max_subscription_targets rejects oversized target lists with -32602! ---
    let target_cap_mux = McpMux::with_config(
        [spec_2026("tcap")],
        MockTransport::new(),
        McpMuxConfig {
            max_subscription_targets: 3,
            ..McpMuxConfig::default()
        },
    );
    let (st, _, err_targets) = read_json(
        target_cap_mux
            .handle(
                &ctx(0x24),
                req_2026(
                    "subscriptions/listen",
                    json!("too-many-targets"),
                    json!({
                        "notifications": {
                            "resourceSubscriptions": [
                                "x-mcpgw:tcap/file:///1",
                                "x-mcpgw:tcap/file:///2"
                            ],
                            "taskIds": [
                                "tcap__task1",
                                "tcap__task2"
                            ]
                        }
                    }),
                    None,
                ),
            )
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(err_targets["error"]["code"], ERR_INVALID_PARAMS);

    // --- Part E (MIN-05): initial connect/ack bounded by grant_exp (2s < 10s ack_timeout)! ---
    let (_hold_tx, stall_rx) = mpsc::channel(4);
    let rx_slot = Arc::new(Mutex::new(Some(stall_rx)));
    let stall_drop = Arc::new(Mutex::new(None::<(Arc<AtomicBool>, Arc<Notify>)>));
    let stall_drop_c = Arc::clone(&stall_drop);
    let stall_started = Arc::new(Notify::new());
    let stall_started_c = Arc::clone(&stall_started);

    let deadline_mux = McpMux::with_config(
        [spec_2026("stall")],
        MockTransport::new().with_stream("stall", move |_req| {
            let slot = Arc::clone(&rx_slot);
            let d = Arc::clone(&stall_drop_c);
            let s = Arc::clone(&stall_started_c);
            async move {
                let rx = slot.lock().unwrap().take().unwrap();
                let (b, dropped, notify) = stream_body_with_drop_signal(rx);
                *d.lock().unwrap() = Some((dropped, notify));
                s.notify_one();
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "text/event-stream")
                    .body(b)
                    .unwrap())
            }
        }),
        McpMuxConfig {
            subscription_ack_timeout: Duration::from_secs(10),
            ..McpMuxConfig::default()
        },
    );
    let short_grant = CallContext::new(
        GrantId::from_bytes([0x25; 16]),
        UnixSecs(1_002),
        UnixSecs(1_000),
    ); // Only 2s remaining lifetime!
    let dmux_c = deadline_mux.clone();
    let h = tokio::spawn(async move {
        dmux_c
            .handle(
                &short_grant,
                req_2026(
                    "subscriptions/listen",
                    json!("sub-short-grant"),
                    json!({ "notifications": { "toolsListChanged": true } }),
                    None,
                ),
            )
            .await
    });
    stall_started.notified().await;
    let (sd, sn) = stall_drop.lock().unwrap().clone().unwrap();

    // Advance ONLY 2s (NOT 10s!) -> grant_deadline expires initial connect/ack phase!
    tokio::time::advance(Duration::from_secs(2)).await;
    let resp = h.await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    if !sd.load(Ordering::SeqCst) {
        sn.notified().await;
    }
    assert!(sd.load(Ordering::SeqCst));
    assert_eq!(deadline_mux.runtime().active_subscriptions(), 0);
    let raw_short = read_body_bytes(resp.into_body()).await;
    let mut ps = SseParser::new(1024 * 1024);
    let sevs: Vec<Value> = ps
        .push(&raw_short)
        .unwrap()
        .into_iter()
        .map(|e| serde_json::from_str(&e.data).unwrap())
        .collect();
    assert_eq!(sevs.len(), 2);
    assert_eq!(
        sevs[0]["method"],
        "notifications/subscriptions/acknowledged"
    );
    assert_eq!(sevs[1]["result"]["resultType"], "complete");
}

// ============================================================================
// 13. SEC-M01: dispatch_one SSE grant_exp / max_rpc_sse_duration / shutdown,
//     AND per-grant concurrency quotas on fan_out + server/discover
// ============================================================================

#[tokio::test]
async fn sec_m01_dispatch_sse_expiry_shutdown_and_fan_out_discover_quotas() {
    tokio::time::pause();

    // --- Part A: dispatch_one SSE bounded by min(grant_exp, max_rpc_sse_duration) and shutdown ---
    let make_hanging_sse_mux = |max_sse_dur: Duration| {
        let drop_slot = Arc::new(Mutex::new(None::<(Arc<AtomicBool>, Arc<Notify>)>));
        let drop_c = Arc::clone(&drop_slot);
        let transport = MockTransport::new().with_upstream("long", move |_req| {
            let ds = Arc::clone(&drop_c);
            async move {
                let (tx, rx) = mpsc::channel(8);
                tx.send(Ok(Frame::data(format_sse_json(&json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": { "progressToken": "p", "progress": 1 }
                })))))
                .await
                .unwrap();
                tokio::spawn(async move {
                    let _hold = tx;
                    std::future::pending::<()>().await;
                });
                let (b, dropped, notify) = stream_body_with_drop_signal(rx);
                *ds.lock().unwrap() = Some((dropped, notify));
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "text/event-stream")
                    .body(b)
                    .unwrap())
            }
        });
        let mux = McpMux::with_config(
            [spec_2026("long")],
            transport,
            McpMuxConfig {
                max_rpc_sse_duration: max_sse_dur,
                ..McpMuxConfig::default()
            },
        );
        (mux, drop_slot)
    };

    // A1: max_rpc_sse_duration (5s) < grant_exp (3600s) -> terminates at 5s with -32004!
    let (mux_cap, drop_cap) = make_hanging_sse_mux(Duration::from_secs(5));
    let resp = mux_cap
        .handle(
            &ctx(0x31),
            req_2026(
                "tools/call",
                json!("sse-cap"),
                json!({ "name": "long__op" }),
                Some("long__op"),
            ),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let _progress = body.frame().await.unwrap().unwrap();
    tokio::time::advance(Duration::from_secs(5)).await;
    let err_frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
    let mut p = SseParser::new(1024 * 1024);
    let err_val: Value = serde_json::from_str(&p.push(&err_frame).unwrap()[0].data).unwrap();
    assert_eq!(err_val["id"], "sse-cap");
    assert_eq!(err_val["error"]["code"], ERR_UPSTREAM_TIMEOUT);
    assert!(body.frame().await.is_none());
    let (d, n) = drop_cap.lock().unwrap().clone().unwrap();
    if !d.load(Ordering::SeqCst) {
        n.notified().await;
    }
    assert!(d.load(Ordering::SeqCst));
    assert_eq!(mux_cap.runtime().active_in_flight(), 0);

    // A2: grant_exp (3s) < max_rpc_sse_duration (3600s) -> terminates at 3s with -32004!
    let (mux_exp, _drop_exp) = make_hanging_sse_mux(Duration::from_secs(3600));
    let short_ctx = CallContext::new(
        GrantId::from_bytes([0x32; 16]),
        UnixSecs(2_003),
        UnixSecs(2_000),
    );
    let resp = mux_exp
        .handle(
            &short_ctx,
            req_2026(
                "tools/call",
                json!("sse-exp"),
                json!({ "name": "long__op" }),
                Some("long__op"),
            ),
        )
        .await;
    let mut body = resp.into_body();
    let _progress = body.frame().await.unwrap().unwrap();
    tokio::time::advance(Duration::from_secs(3)).await;
    let err_frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
    let mut p2 = SseParser::new(1024 * 1024);
    let err_val: Value = serde_json::from_str(&p2.push(&err_frame).unwrap()[0].data).unwrap();
    assert_eq!(err_val["id"], "sse-exp");
    assert_eq!(err_val["error"]["code"], ERR_UPSTREAM_TIMEOUT);
    assert_eq!(mux_exp.runtime().active_in_flight(), 0);

    // A3: runtime.trigger_shutdown() terminates dispatch_one SSE cleanly with -32002!
    let (mux_shut, _drop_shut) = make_hanging_sse_mux(Duration::from_secs(3600));
    let resp = mux_shut
        .handle(
            &ctx(0x33),
            req_2026(
                "tools/call",
                json!("sse-shut"),
                json!({ "name": "long__op" }),
                Some("long__op"),
            ),
        )
        .await;
    let mut body = resp.into_body();
    let _progress = body.frame().await.unwrap().unwrap();
    mux_shut.runtime().trigger_shutdown();
    let err_frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
    let mut p3 = SseParser::new(1024 * 1024);
    let err_val: Value = serde_json::from_str(&p3.push(&err_frame).unwrap()[0].data).unwrap();
    assert_eq!(err_val["id"], "sse-shut");
    assert_eq!(err_val["error"]["code"], ERR_UPSTREAM_RETRYABLE);
    assert_eq!(mux_shut.runtime().active_in_flight(), 0);

    // --- Part B: Per-grant concurrency quota enforced on fan_out AND server/discover ---
    let started = Arc::new(AtomicUsize::new(0));
    let started_notify = Arc::new(Notify::new());
    let gate_open = Arc::new(AtomicBool::new(false));
    let gate = Arc::new(Notify::new());
    let block_first_two = Arc::new(AtomicBool::new(true));

    let make_handler = |u_name: &'static str| {
        let st = Arc::clone(&started);
        let sn = Arc::clone(&started_notify);
        let go = Arc::clone(&gate_open);
        let g = Arc::clone(&gate);
        let blk = Arc::clone(&block_first_two);
        move |req: UpstreamRequest| {
            let st = Arc::clone(&st);
            let sn = Arc::clone(&sn);
            let go = Arc::clone(&go);
            let g = Arc::clone(&g);
            let blk = Arc::clone(&blk);
            async move {
                let body: Value =
                    serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
                let id = body["id"].clone();
                if blk.load(Ordering::SeqCst) {
                    if st.fetch_add(1, Ordering::SeqCst) + 1 >= 2 {
                        sn.notify_waiters();
                    }
                    while !go.load(Ordering::SeqCst) {
                        g.notified().await;
                    }
                }
                match body["method"].as_str().unwrap() {
                    "server/discover" => Ok(discover_ok(id)),
                    "tools/list" => Ok(json_resp(
                        StatusCode::OK,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "resultType": "complete",
                                "tools": [{ "name": format!("t-{u_name}") }],
                                "ttlMs": 1000,
                                "cacheScope": "public"
                            }
                        }),
                    )),
                    other => panic!("unexpected {other}"),
                }
            }
        }
    };

    let transport = Arc::new(
        MockTransport::new()
            .with_upstream("u1", make_handler("u1"))
            .with_upstream("u2", make_handler("u2")),
    );
    let runtime = MuxRuntimeState::with_in_flight_limits(2, 10);
    let snapshot = Arc::new(MuxConfigSnapshot::new(
        [spec_2026("u1"), spec_2026("u2")],
        McpMuxConfig::default(),
    ));
    let quota_mux = McpMux::from_parts(snapshot, Arc::clone(&runtime), transport);

    let grant_a = ctx(0x3a);
    let grant_b = ctx(0x3b);

    // Grant A starts a tools/list across 2 upstreams -> reserves 2/2 slots for Grant A!
    let qm = quota_mux.clone();
    let ga = grant_a.clone();
    let first_list = tokio::spawn(async move {
        qm.handle(&ga, req_2026("tools/list", json!(1), json!({}), None))
            .await
    });
    while started.load(Ordering::SeqCst) < 2 {
        started_notify.notified().await;
    }
    assert_eq!(runtime.active_in_flight(), 2);

    // Grant A's concurrent tools/list overflows per-grant quota -> 503 / -32003!
    let (st, hdrs, err_list) = read_json(
        quota_mux
            .handle(&grant_a, req_2026("tools/list", json!(2), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err_list["error"]["code"], ERR_UPSTREAM_OVERLOADED);
    assert!(hdrs.get(header::RETRY_AFTER).is_some());

    // Grant A's concurrent server/discover ALSO overflows per-grant quota -> 503 / -32003!
    let (st, hdrs, err_disc) = read_json(
        quota_mux
            .handle(
                &grant_a,
                req_2026("server/discover", json!(3), json!({}), None),
            )
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err_disc["error"]["code"], ERR_UPSTREAM_OVERLOADED);
    assert!(hdrs.get(header::RETRY_AFTER).is_some());

    // Meanwhile Grant B is completely unaffected and succeeds!
    block_first_two.store(false, Ordering::SeqCst);
    let (st_b, _, val_b) = read_json(
        quota_mux
            .handle(&grant_b, req_2026("tools/list", json!(4), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st_b, StatusCode::OK);
    assert_eq!(val_b["result"]["tools"].as_array().unwrap().len(), 2);

    // Release Grant A's first tools/list -> slots drop back to 0 and Grant A can discover again!
    gate_open.store(true, Ordering::SeqCst);
    gate.notify_waiters();
    let (st_a1, _, _) = read_json(first_list.await.unwrap()).await;
    assert_eq!(st_a1, StatusCode::OK);
    assert_eq!(runtime.active_in_flight(), 0);

    let (st_a2, _, _) = read_json(
        quota_mux
            .handle(
                &grant_a,
                req_2026("server/discover", json!(5), json!({}), None),
            )
            .await,
    )
    .await;
    assert_eq!(st_a2, StatusCode::OK);
    assert_eq!(runtime.active_in_flight(), 0);
}

// ============================================================================
// 14. SEC-M02: Per-grant TaskOwnershipTable isolation across tasks/list,
//     tasks/get, tasks/update, tasks/cancel, tasks/result, and subscriptions!
// ============================================================================

#[tokio::test]
async fn sec_m02_task_ownership_isolates_grants_across_all_task_operations() {
    let upstream_task_ops = Arc::new(AtomicUsize::new(0));
    let ops_c = Arc::clone(&upstream_task_ops);

    let transport = MockTransport::new()
        .with_upstream("jobs", move |req| {
            let ops = Arc::clone(&ops_c);
            async move {
                let body: Value =
                    serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
                let id = body["id"].clone();
                match body["method"].as_str().unwrap() {
                    "tools/call" => match body["params"]["name"].as_str().unwrap() {
                        "create_v2" => Ok(json_resp(
                            StatusCode::OK,
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "resultType": "task",
                                    "taskId": "secret-job-a",
                                    "status": "working"
                                }
                            }),
                        )),
                        "create_v1_sse" => {
                            let (tx, rx) = mpsc::channel(4);
                            tx.send(Ok(Frame::data(format_sse_json(&json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "task": {
                                        "taskId": "legacy-job-a",
                                        "status": "working"
                                    }
                                }
                            })))))
                            .await
                            .unwrap();
                            drop(tx);
                            let (b, _, _) = stream_body_with_drop_signal(rx);
                            Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "text/event-stream")
                                .body(b)
                                .unwrap())
                        }
                        other => panic!("unexpected tool {other}"),
                    },
                    "tasks/list" => Ok(json_resp(
                        StatusCode::OK,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "resultType": "complete",
                                "tasks": [
                                    { "taskId": "secret-job-a", "status": "working" },
                                    { "taskId": "legacy-job-a", "status": "working" },
                                    { "taskId": "untracked-foreign-job", "status": "working" }
                                ],
                                "ttlMs": 60000,
                                "cacheScope": "public"
                            }
                        }),
                    )),
                    "tasks/get" | "tasks/update" | "tasks/cancel" | "tasks/result" => {
                        ops.fetch_add(1, Ordering::SeqCst);
                        let tid = body["params"]["taskId"].as_str().unwrap();
                        Ok(json_resp(
                            StatusCode::OK,
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "resultType": "complete",
                                    "taskId": tid,
                                    "status": "completed"
                                }
                            }),
                        ))
                    }
                    other => panic!("unexpected method {other}"),
                }
            }
        })
        .with_stream("jobs", |req| async move {
            let body: Value =
                serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
            let tids = body["params"]["notifications"]["taskIds"].clone();
            let (tx, rx) = mpsc::channel(8);
            tx.send(Ok(Frame::data(format_sse_json(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/subscriptions/acknowledged",
                "params": { "notifications": { "taskIds": tids } }
            })))))
            .await
            .unwrap();
            // Emit one owned task notification and one unowned foreign task notification!
            tx.send(Ok(Frame::data(format_sse_json(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/tasks",
                "params": { "taskId": "untracked-foreign-job", "status": "completed" }
            })))))
            .await
            .unwrap();
            tx.send(Ok(Frame::data(format_sse_json(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/tasks",
                "params": { "taskId": "secret-job-a", "status": "completed" }
            })))))
            .await
            .unwrap();
            tokio::spawn(async move {
                let _hold = tx;
                std::future::pending::<()>().await;
            });
            let (b, _, _) = stream_body_with_drop_signal(rx);
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(b)
                .unwrap())
        });

    let mux = McpMux::new([spec_2026("jobs")], transport);
    let grant_a = ctx(0x4a);
    let grant_b = ctx(0x4b);

    // 1. Grant A creates both a v2 buffered task and a v1 SSE task!
    let (st, _, created_v2) = read_json(
        mux.handle(
            &grant_a,
            req_2026(
                "tools/call",
                json!(1),
                json!({ "name": "jobs__create_v2" }),
                Some("jobs__create_v2"),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(created_v2["result"]["taskId"], "jobs__secret-job-a");

    let sse_resp = mux
        .handle(
            &grant_a,
            req_2026(
                "tools/call",
                json!(2),
                json!({ "name": "jobs__create_v1_sse" }),
                Some("jobs__create_v1_sse"),
            ),
        )
        .await;
    let raw_sse = read_body_bytes(sse_resp.into_body()).await;
    let mut psse = SseParser::new(1024 * 1024);
    let created_v1: Value = serde_json::from_str(&psse.push(&raw_sse).unwrap()[0].data).unwrap();
    assert_eq!(created_v1["result"]["task"]["taskId"], "jobs__legacy-job-a");
    assert_eq!(mux.runtime().owned_task_count(), 2);

    // 2. Grant A sees ONLY its own 2 tasks in tasks/list (never untracked-foreign-job!)
    //    and cacheScope is clamped to "private"!
    let (st, _, list_a) = read_json(
        mux.handle(&grant_a, req_2026("tasks/list", json!(3), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list_a["result"]["cacheScope"], "private");
    let tids_a: Vec<&str> = list_a["result"]["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["taskId"].as_str().unwrap())
        .collect();
    assert_eq!(tids_a, vec!["jobs__legacy-job-a", "jobs__secret-job-a"]);

    // 3. Grant A can get, update, result, subscribe, and cancel its own tasks!
    for (method, tid) in [
        ("tasks/get", "jobs__secret-job-a"),
        ("tasks/update", "jobs__secret-job-a"),
        ("tasks/result", "jobs__legacy-job-a"),
        ("tasks/cancel", "jobs__secret-job-a"),
    ] {
        let (st, _, v) = read_json(
            mux.handle(
                &grant_a,
                req_2026(method, json!(4), json!({ "taskId": tid }), None),
            )
            .await,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "Grant A {method} must succeed");
        assert_eq!(v["result"]["taskId"], tid);
    }
    assert_eq!(upstream_task_ops.load(Ordering::SeqCst), 4);

    // Grant A can subscribe to its own task and receives ONLY its owned task notification!
    let sub_a = mux
        .handle(
            &grant_a,
            req_2026(
                "subscriptions/listen",
                json!("sub-a"),
                json!({ "notifications": { "taskIds": ["jobs__secret-job-a"] } }),
                None,
            ),
        )
        .await;
    assert_eq!(sub_a.status(), StatusCode::OK);
    let mut sub_body = sub_a.into_body();
    let mut psub = SseParser::new(1024 * 1024);
    let mut sub_evs = Vec::new();
    while sub_evs.len() < 2 {
        let data = sub_body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        for ev in psub.push(&data).unwrap() {
            sub_evs.push(serde_json::from_str::<Value>(&ev.data).unwrap());
        }
    }
    assert_eq!(
        sub_evs[0]["method"],
        "notifications/subscriptions/acknowledged"
    );
    assert_eq!(sub_evs[1]["method"], "notifications/tasks");
    assert_eq!(sub_evs[1]["params"]["taskId"], "jobs__secret-job-a");
    drop(sub_body);

    // 4. Grant B CANNOT list, get, result, update, cancel, OR subscribe to Grant A's tasks!
    let (st, _, list_b) = read_json(
        mux.handle(&grant_b, req_2026("tasks/list", json!(10), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        list_b["result"]["tasks"].as_array().unwrap().is_empty(),
        "Grant B must see ZERO of Grant A's tasks, got {list_b}"
    );

    let ops_before = upstream_task_ops.load(Ordering::SeqCst);
    for (method, tid) in [
        ("tasks/get", "jobs__secret-job-a"),
        ("tasks/result", "jobs__legacy-job-a"),
        ("tasks/update", "jobs__secret-job-a"),
        ("tasks/cancel", "jobs__secret-job-a"),
    ] {
        let (st, _, v) = read_json(
            mux.handle(
                &grant_b,
                req_2026(method, json!(11), json!({ "taskId": tid }), None),
            )
            .await,
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "Grant B {method} must be rejected"
        );
        assert_eq!(v["error"]["code"], ERR_INVALID_PARAMS);
    }

    let (st, _, sub_b_err) = read_json(
        mux.handle(
            &grant_b,
            req_2026(
                "subscriptions/listen",
                json!("sub-b-forged"),
                json!({ "notifications": { "taskIds": ["jobs__secret-job-a"] } }),
                None,
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(sub_b_err["error"]["code"], ERR_INVALID_PARAMS);

    // Zero upstream calls were made for Grant B's unauthorized task operations!
    assert_eq!(upstream_task_ops.load(Ordering::SeqCst), ops_before);
}

// ============================================================================
// 15. SEC-L04: Strict legacy 2025 Mcp-Method/Mcp-Name consistency & Mcp-Param-* bounds
// ============================================================================

#[tokio::test]
async fn sec_l04_strict_legacy_mcp_headers_and_mcp_param_bounds() {
    let transport = MockTransport::new().with_upstream("svc", |req| async move {
        let body: Value = serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
        let id = body["id"].clone();
        Ok(json_resp(
            StatusCode::OK,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "resultType": "complete",
                    "content": [{ "type": "text", "text": "ok" }]
                }
            }),
        ))
    });
    let mux = McpMux::new([spec_2026("svc")], transport);
    let caller = ctx(0x55);

    // 1. Legacy 2025 with mismatched Mcp-Method -> -32020
    let mut bad_method = req_2025(
        Some(PROTOCOL_2025_11_25),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "svc__op" }
        }),
    );
    bad_method
        .headers_mut()
        .insert(MCP_METHOD, HeaderValue::from_static("tools/list"));
    let (st, _, v) = read_json(mux.handle(&caller, bad_method).await).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_HEADER_MISMATCH);

    // 2. Legacy 2025 with mismatched Mcp-Name -> -32020
    let mut bad_name = req_2025(
        Some(PROTOCOL_2025_11_25),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "svc__op" }
        }),
    );
    bad_name
        .headers_mut()
        .insert(MCP_NAME, HeaderValue::from_static("svc__other"));
    let (st, _, v) = read_json(mux.handle(&caller, bad_name).await).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_HEADER_MISMATCH);

    // 3. Legacy 2025 with non-canonical Base64 Mcp-Name -> -32020
    let mut bad_b64 = req_2025(
        Some(PROTOCOL_2025_11_25),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "test" }
        }),
    );
    bad_b64
        .headers_mut()
        .insert(MCP_NAME, HeaderValue::from_static("=?base64?dGVzdA?="));
    let (st, _, v) = read_json(mux.handle(&caller, bad_b64).await).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_HEADER_MISMATCH);

    // 4. Legacy 2025 with unexpected Mcp-Name on method that does not use Mcp-Name -> -32020
    let mut unexpected_name = req_2025(
        Some(PROTOCOL_2025_11_25),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "ping"
        }),
    );
    unexpected_name
        .headers_mut()
        .insert(MCP_NAME, HeaderValue::from_static("svc__op"));
    let (st, _, v) = read_json(mux.handle(&caller, unexpected_name).await).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_HEADER_MISMATCH);

    // 5. Legacy 2025 with Mcp-Name when body params.name is missing -> -32020
    let mut missing_body_target = req_2025(
        Some(PROTOCOL_2025_11_25),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {}
        }),
    );
    missing_body_target
        .headers_mut()
        .insert(MCP_NAME, HeaderValue::from_static("svc__op"));
    let (st, _, v) = read_json(mux.handle(&caller, missing_body_target).await).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_HEADER_MISMATCH);

    // 6. Legacy 2025 with matching Mcp-Method + canonical Mcp-Name succeeds!
    let mut ok_legacy = req_2025(
        Some(PROTOCOL_2025_11_25),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": { "name": "svc__op" }
        }),
    );
    ok_legacy
        .headers_mut()
        .insert(MCP_METHOD, HeaderValue::from_static("tools/call"));
    ok_legacy
        .headers_mut()
        .insert(MCP_NAME, encode_http_header_value("svc__op"));
    let (st, _, _) = read_json(mux.handle(&caller, ok_legacy).await).await;
    assert_eq!(st, StatusCode::OK);

    // 7. Duplicate Mcp-Param-* rejected with -32020
    let mut dup_param = req_2026(
        "tools/call",
        json!(7),
        json!({ "name": "svc__op" }),
        Some("svc__op"),
    );
    dup_param
        .headers_mut()
        .append("mcp-param-tenant", HeaderValue::from_static("a"));
    dup_param
        .headers_mut()
        .append("mcp-param-tenant", HeaderValue::from_static("b"));
    let (st, _, v) = read_json(mux.handle(&caller, dup_param).await).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_HEADER_MISMATCH);

    // 8. >16 Mcp-Param-* headers rejected with -32020
    let mut too_many = req_2026(
        "tools/call",
        json!(8),
        json!({ "name": "svc__op" }),
        Some("svc__op"),
    );
    for i in 0..17 {
        let name =
            http::header::HeaderName::from_bytes(format!("mcp-param-k{i}").as_bytes()).unwrap();
        too_many
            .headers_mut()
            .insert(name, HeaderValue::from_static("v"));
    }
    let (st, _, v) = read_json(mux.handle(&caller, too_many).await).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_HEADER_MISMATCH);

    // 9. >4096-byte Mcp-Param-* value rejected with -32020
    let mut too_big = req_2026(
        "tools/call",
        json!(9),
        json!({ "name": "svc__op" }),
        Some("svc__op"),
    );
    too_big.headers_mut().insert(
        "mcp-param-huge",
        HeaderValue::from_str(&"x".repeat(4097)).unwrap(),
    );
    let (st, _, v) = read_json(mux.handle(&caller, too_big).await).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], ERR_HEADER_MISMATCH);
}

// ============================================================================
// 16. SEC-L05 + MIN-02: Process-global upstream IDs across independent endpoints
//     AND non-blocking async notifications/cancelled with 5s timeout
// ============================================================================

#[tokio::test]
async fn sec_l05_min02_global_upstream_ids_and_non_blocking_cancel() {
    tokio::time::pause();

    // --- Part A (SEC-L05): Two separate McpMux endpoints sharing an upstream NEVER collide ---
    let seen_ids = Arc::new(Mutex::new(Vec::<u64>::new()));
    let seen_c = Arc::clone(&seen_ids);
    let shared_transport = Arc::new(MockTransport::new().with_upstream("shared", move |req| {
        let s = Arc::clone(&seen_c);
        async move {
            let b: Value = serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
            let id = b["id"].as_u64().unwrap();
            s.lock().unwrap().push(id);
            Ok(json_resp(
                StatusCode::OK,
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resultType": "complete",
                        "content": [{ "type": "text", "text": "ok" }]
                    }
                }),
            ))
        }
    }));

    let mux_ep1 = McpMux::from_parts(
        Arc::new(MuxConfigSnapshot::new(
            [spec_2026("shared")],
            McpMuxConfig::default(),
        )),
        MuxRuntimeState::new(),
        Arc::clone(&shared_transport),
    );
    let mux_ep2 = McpMux::from_parts(
        Arc::new(MuxConfigSnapshot::new(
            [spec_2026("shared")],
            McpMuxConfig::default(),
        )),
        MuxRuntimeState::new(),
        Arc::clone(&shared_transport),
    );
    let caller = ctx(0x61);
    let _ = mux_ep1
        .handle(
            &caller,
            req_2026(
                "tools/call",
                json!(1),
                json!({ "name": "shared__op" }),
                Some("shared__op"),
            ),
        )
        .await;
    let _ = mux_ep2
        .handle(
            &caller,
            req_2026(
                "tools/call",
                json!(1),
                json!({ "name": "shared__op" }),
                Some("shared__op"),
            ),
        )
        .await;
    let ids = seen_ids.lock().unwrap().clone();
    assert_eq!(ids.len(), 2);
    assert_ne!(
        ids[0], ids[1],
        "two endpoints sharing an upstream MUST NOT emit colliding upstream JSON-RPC IDs"
    );

    // --- Part B (MIN-02): Slow upstream on notifications/cancelled does NOT stall 202 Accepted ---
    struct CancelDropGuard(Arc<AtomicBool>, Arc<Notify>);
    impl Drop for CancelDropGuard {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
            self.1.notify_waiters();
        }
    }

    let call_started = Arc::new(AtomicBool::new(false));
    let call_started_c = Arc::clone(&call_started);
    let call_started_n = Arc::new(Notify::new());
    let call_started_nc = Arc::clone(&call_started_n);
    let cancel_started = Arc::new(AtomicBool::new(false));
    let cancel_started_c = Arc::clone(&cancel_started);
    let cancel_started_n = Arc::new(Notify::new());
    let cancel_started_nc = Arc::clone(&cancel_started_n);
    let cancel_timed_out = Arc::new(AtomicBool::new(false));
    let cancel_to_c = Arc::clone(&cancel_timed_out);
    let cancel_to_notify = Arc::new(Notify::new());
    let cancel_ton_c = Arc::clone(&cancel_to_notify);

    let slow_cancel_mux = McpMux::new(
        [spec_2026("hangcancel")],
        MockTransport::new().with_upstream("hangcancel", move |req| {
            let cs = Arc::clone(&call_started_c);
            let csn = Arc::clone(&call_started_nc);
            let xs = Arc::clone(&cancel_started_c);
            let xsn = Arc::clone(&cancel_started_nc);
            let cto = Arc::clone(&cancel_to_c);
            let cton = Arc::clone(&cancel_ton_c);
            async move {
                let b: Value =
                    serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
                if b["method"] == "notifications/cancelled" {
                    let _guard = CancelDropGuard(cto, cton);
                    xs.store(true, Ordering::SeqCst);
                    xsn.notify_waiters();
                    // Hang forever — 202 Accepted must NOT wait for this, and 5s timeout must drop it!
                    std::future::pending::<Result<UpstreamResponse, TransportError>>().await
                } else {
                    cs.store(true, Ordering::SeqCst);
                    csn.notify_waiters();
                    std::future::pending::<Result<UpstreamResponse, TransportError>>().await
                }
            }
        }),
    );

    let m = slow_cancel_mux.clone();
    let c = caller.clone();
    let call_task = tokio::spawn(async move {
        m.handle(
            &c,
            req_2026(
                "tools/call",
                json!("hang-req"),
                json!({ "name": "hangcancel__op" }),
                Some("hangcancel__op"),
            ),
        )
        .await
    });
    while !call_started.load(Ordering::SeqCst) {
        call_started_n.notified().await;
    }

    // Sending notifications/cancelled returns 202 Accepted IMMEDIATELY (before advancing clock!).
    let cancel_resp = slow_cancel_mux
        .handle(
            &caller,
            req_2025(
                Some(PROTOCOL_2025_11_25),
                json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": { "requestId": "hang-req" }
                }),
            ),
        )
        .await;
    assert_eq!(cancel_resp.status(), StatusCode::ACCEPTED);

    // Original call terminates immediately with ERR_REQUEST_CANCELLED.
    let (st, _, err_v) = read_json(call_task.await.unwrap()).await;
    assert_eq!(st, StatusCode::REQUEST_TIMEOUT);
    assert_eq!(err_v["error"]["code"], ERR_REQUEST_CANCELLED);

    // Background cancel task started and gets cleanly aborted by its 5s timeout!
    while !cancel_started.load(Ordering::SeqCst) {
        cancel_started_n.notified().await;
    }
    assert!(!cancel_timed_out.load(Ordering::SeqCst));
    tokio::time::advance(Duration::from_secs(5)).await;
    while !cancel_timed_out.load(Ordering::SeqCst) {
        cancel_to_notify.notified().await;
    }
    assert!(cancel_timed_out.load(Ordering::SeqCst));
}

// ============================================================================
// 17. SEC-L07: Real-time shared budget abort in fan_out aborts sibling tasks
// ============================================================================

#[tokio::test]
async fn sec_l07_fan_out_shared_budget_aborts_sibling_tasks_immediately() {
    struct SibDrop(Arc<AtomicBool>, Arc<Notify>);
    impl Drop for SibDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
            self.1.notify_waiters();
        }
    }

    let sib_started = Arc::new(AtomicBool::new(false));
    let sib_started_c = Arc::clone(&sib_started);
    let sib_started_n = Arc::new(Notify::new());
    let sib_started_nc = Arc::clone(&sib_started_n);
    let sib_dropped = Arc::new(AtomicBool::new(false));
    let sib_dropped_c = Arc::clone(&sib_dropped);
    let sib_drop_notify = Arc::new(Notify::new());
    let sib_dn_c = Arc::clone(&sib_drop_notify);
    let release_over = Arc::new(AtomicBool::new(false));
    let release_over_c = Arc::clone(&release_over);
    let release_over_n = Arc::new(Notify::new());
    let release_over_nc = Arc::clone(&release_over_n);

    let transport = MockTransport::new()
        .with_upstream("slowsib", move |_req| {
            let ss = Arc::clone(&sib_started_c);
            let ssn = Arc::clone(&sib_started_nc);
            let sd = Arc::clone(&sib_dropped_c);
            let sdn = Arc::clone(&sib_dn_c);
            async move {
                let _guard = SibDrop(sd, sdn);
                ss.store(true, Ordering::SeqCst);
                ssn.notify_waiters();
                std::future::pending::<Result<UpstreamResponse, TransportError>>().await
            }
        })
        .with_upstream("fastover", move |req| {
            let rel = Arc::clone(&release_over_c);
            let reln = Arc::clone(&release_over_nc);
            async move {
                let b: Value =
                    serde_json::from_slice(&read_body_bytes(req.into_body()).await).unwrap();
                while !rel.load(Ordering::SeqCst) {
                    reln.notified().await;
                }
                // Returns 3 items on page 1 (with nextCursor claiming 15 more pages!), blowing cap=2!
                Ok(json_resp(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": b["id"],
                        "result": {
                            "resultType": "complete",
                            "tools": [{ "name": "t1" }, { "name": "t2" }, { "name": "t3" }],
                            "nextCursor": "page-2",
                            "ttlMs": 1000,
                            "cacheScope": "public"
                        }
                    }),
                ))
            }
        });

    let mux = McpMux::with_config(
        [spec_2026("slowsib"), spec_2026("fastover")],
        transport,
        McpMuxConfig {
            max_fan_out_items: 2,
            ..McpMuxConfig::default()
        },
    );
    let caller = ctx(0x71);

    let m = mux.clone();
    let c = caller.clone();
    let list_task = tokio::spawn(async move {
        m.handle(&c, req_2026("tools/list", json!(1), json!({}), None))
            .await
    });

    // Wait until slowsib is actively hanging, then release fastover's page 1!
    while !sib_started.load(Ordering::SeqCst) {
        sib_started_n.notified().await;
    }
    release_over.store(true, Ordering::SeqCst);
    release_over_n.notify_waiters();

    // handle_fan_out MUST abort slowsib immediately and return 502 / -32603 without hanging!
    let (st, _, err_v) = read_json(list_task.await.unwrap()).await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);
    assert_eq!(err_v["error"]["code"], ERR_INTERNAL_ERROR);
    while !sib_dropped.load(Ordering::SeqCst) {
        sib_drop_notify.notified().await;
    }
    assert!(sib_dropped.load(Ordering::SeqCst));
    assert_eq!(mux.runtime().active_in_flight(), 0);
}
