//! Official MCP `2026-07-28` JSON Schema conformance tests (§7(C)).
//!
//! Validates ACTUAL serialized responses and SSE events produced by [`mcp_mux::McpMux`]
//! against the vendored official MCP `2026-07-28` JSON Schema
//! (`tests/schemas/mcp-2026-07-28.schema.json`, Draft 2020-12) with **format assertions
//! enabled** (`boon::Compiler::enable_format_assertions`), 100% offline.
//!
//! # Scope Notes
//! - `ext-tasks` (`tasks/list`, `tasks/get`, `tasks/update`, `tasks/cancel`, `resultType: "task"`,
//!   `notifications/tasks`) is an MCP extension defined outside the core `2026-07-28` `schema.json`
//!   and is therefore validated separately against JSON-RPC 2.0 envelope + `ext-tasks` assertions
//!   rather than core `$defs`.
//! - `format: "uri"` enforces strict RFC 3986 URI syntax via `fluent-uri`. `x-mcpgw:{u}/{uri}`
//!   passes strict `format: "uri"` for all RFC 3986 ASCII URIs (`file:///...`, `https://...`,
//!   `urn:...`, multi-hop `x-mcpgw:...`), whereas inner IPv6 literals (`x-mcpgw:svc/http://[::1]/x`)
//!   place `[` and `]` inside `path-rootless` where RFC 3986 forbids `gen-delims`; this known
//!   boundary (§4.1, §7(C)) is explicitly tested below.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use boon::{Compiler, Draft, SchemaIndex, Schemas};
use bytes::Bytes;
use http::header;
use http::{Method, Request, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use mcp_mux::{
    BoxFuture, CallContext, GrantId, MCP_METHOD, MCP_NAME, MCP_PROTOCOL_VERSION,
    META_CLIENT_CAPABILITIES, META_FAILED_UPSTREAMS, META_PROTOCOL_VERSION, META_SUBSCRIPTION_ID,
    McpMux, McpMuxConfig, MuxBody, PROTOCOL_2026_07_28, ProtocolMode, SseParser, TimeoutKind,
    TransportError, UnixSecs, UpstreamId, UpstreamRequest, UpstreamResponse, UpstreamSpec,
    UpstreamTransport, encode_http_header_value, encode_uri, format_sse_json, full_body,
};

const SCHEMA_URI: &str = "urn:mcp:2026-07-28/schema.json";
const OFFICIAL_SCHEMA_RAW: &str = include_str!("schemas/mcp-2026-07-28.schema.json");

struct SchemaValidator {
    schemas: Schemas,
    defs: HashMap<&'static str, SchemaIndex>,
}

impl SchemaValidator {
    fn new(assert_format: bool) -> Self {
        let schema_json: Value =
            serde_json::from_str(OFFICIAL_SCHEMA_RAW).expect("vendored schema is valid JSON");
        let mut schemas = Schemas::new();
        let mut compiler = Compiler::new();
        compiler.set_default_draft(Draft::V2020_12);
        if assert_format {
            compiler.enable_format_assertions();
        }
        compiler
            .add_resource(SCHEMA_URI, schema_json)
            .expect("register vendored schema offline");

        let def_names = [
            "JSONRPCResultResponse",
            "JSONRPCErrorResponse",
            "DiscoverRequest",
            "DiscoverResult",
            "ListToolsRequest",
            "ListToolsResult",
            "CallToolRequest",
            "CallToolResult",
            "InputRequiredResult",
            "ResourceLink",
            "Resource",
            "ListResourcesResult",
            "ListResourceTemplatesResult",
            "ReadResourceRequest",
            "ReadResourceResult",
            "ListPromptsResult",
            "GetPromptResult",
            "CompleteResult",
            "SubscriptionsListenRequest",
            "SubscriptionsListenResult",
            "SubscriptionsAcknowledgedNotification",
            "ResourceUpdatedNotification",
            "ToolListChangedNotification",
            "PromptListChangedNotification",
            "ResourceListChangedNotification",
            "CancelledNotification",
        ];

        let mut defs = HashMap::with_capacity(def_names.len());
        for name in def_names {
            let loc = format!("{SCHEMA_URI}#/$defs/{name}");
            let idx = compiler
                .compile(&loc, &mut schemas)
                .unwrap_or_else(|e| panic!("failed to compile {loc}: {e:#}"));
            defs.insert(name, idx);
        }

        Self { schemas, defs }
    }

    fn validate(&self, def: &str, instance: &Value) -> Result<(), String> {
        let idx = *self
            .defs
            .get(def)
            .unwrap_or_else(|| panic!("unknown compiled def {def}"));
        self.schemas
            .validate(instance, idx)
            .map_err(|e| format!("{def} validation failed:\n{e:#}\ninstance={instance}"))
    }

    fn assert_valid(&self, def: &str, instance: &Value) {
        if let Err(msg) = self.validate(def, instance) {
            panic!("{msg}");
        }
    }
}

type RpcHandler = Arc<
    dyn Fn(UpstreamRequest) -> BoxFuture<'static, Result<UpstreamResponse, TransportError>>
        + Send
        + Sync,
>;

#[derive(Default)]
struct SchemaMockTransport {
    rpc: HashMap<UpstreamId, RpcHandler>,
    stream: HashMap<UpstreamId, RpcHandler>,
}

impl SchemaMockTransport {
    fn with_rpc<F, Fut>(mut self, id: &str, f: F) -> Self
    where
        F: Fn(UpstreamRequest) -> Fut + Send + Sync + 'static,
        Fut:
            std::future::Future<Output = Result<UpstreamResponse, TransportError>> + Send + 'static,
    {
        let u = UpstreamId::parse(id).unwrap();
        self.rpc.insert(u, Arc::new(move |req| Box::pin(f(req))));
        self
    }

    fn with_stream<F, Fut>(mut self, id: &str, f: F) -> Self
    where
        F: Fn(UpstreamRequest) -> Fut + Send + Sync + 'static,
        Fut:
            std::future::Future<Output = Result<UpstreamResponse, TransportError>> + Send + 'static,
    {
        let u = UpstreamId::parse(id).unwrap();
        self.stream.insert(u, Arc::new(move |req| Box::pin(f(req))));
        self
    }
}

impl UpstreamTransport for SchemaMockTransport {
    fn send_rpc<'a>(
        &'a self,
        upstream: &'a UpstreamId,
        req: UpstreamRequest,
    ) -> BoxFuture<'a, Result<UpstreamResponse, TransportError>> {
        match self.rpc.get(upstream) {
            Some(h) => h(req),
            None => {
                let u = upstream.clone();
                Box::pin(async move {
                    Err(TransportError::Unreachable {
                        upstream: u,
                        detail: "unknown".to_owned(),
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
        match self.stream.get(upstream) {
            Some(h) => h(req),
            None => self.send_rpc(upstream, req),
        }
    }
}

type SseFrameSender = mpsc::Sender<Result<Frame<Bytes>, std::io::Error>>;

struct VecBody(mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>);

impl Body for VecBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.0.poll_recv(cx)
    }
}

async fn read_bytes(mut body: MuxBody) -> Bytes {
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.unwrap().into_data() {
            out.extend_from_slice(&data);
        }
    }
    Bytes::from(out)
}

async fn read_json(resp: Response<MuxBody>) -> (StatusCode, Value) {
    let st = resp.status();
    let bytes = read_bytes(resp.into_body()).await;
    let val = serde_json::from_slice(&bytes).expect("response is valid JSON");
    (st, val)
}

fn json_ok(body: Value) -> UpstreamResponse {
    Response::builder()
        .status(StatusCode::OK)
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
    let mut b = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(MCP_PROTOCOL_VERSION, PROTOCOL_2026_07_28)
        .header(MCP_METHOD, method);
    if let Some(name) = mcp_name {
        b = b.header(MCP_NAME, encode_http_header_value(name));
    }
    b.body(full_body(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

fn test_ctx() -> CallContext {
    CallContext::new(
        GrantId::from_bytes([0x42; 16]),
        UnixSecs(2_000_000_000),
        UnixSecs(1_999_999_000),
    )
}

/// Validates ALL core `2026-07-28` MCP responses produced by `mcp-mux` against the
/// vendored official `mcp-2026-07-28.schema.json` with strict RFC 3986 format assertions.
#[tokio::test]
async fn official_2026_07_28_schema_conformance_all_core_results_and_errors() {
    let validator = SchemaValidator::new(true);

    let transport = SchemaMockTransport::default()
        .with_rpc("docs", |req| async move {
            let body: Value = serde_json::from_slice(&read_bytes(req.into_body()).await).unwrap();
            let id = body["id"].clone();
            match body["method"].as_str().unwrap() {
                "server/discover" => Ok(json_ok(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resultType": "complete",
                        "supportedVersions": [PROTOCOL_2026_07_28],
                        "capabilities": {
                            "tools": { "listChanged": true },
                            "prompts": { "listChanged": true },
                            "resources": { "subscribe": true, "listChanged": true },
                            "completions": {}
                        },
                        "instructions": "Docs upstream ready",
                        "ttlMs": 30000,
                        "cacheScope": "public"
                    }
                }))),
                "tools/list" => Ok(json_ok(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resultType": "complete",
                        "tools": [{
                            "name": "search",
                            "description": "Search documentation",
                            "inputSchema": {
                                "type": "object",
                                "properties": { "q": { "type": "string" } },
                                "required": ["q"]
                            }
                        }],
                        "ttlMs": 30000,
                        "cacheScope": "public"
                    }
                }))),
                "tools/call" => match body["params"]["name"].as_str().unwrap() {
                    "search" => Ok(json_ok(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "resultType": "complete",
                            "content": [
                                { "type": "text", "text": "Found 2 items" },
                                {
                                    "type": "resource",
                                    "resource": {
                                        "uri": "file:///docs/guide.md",
                                        "mimeType": "text/markdown",
                                        "text": "# Guide"
                                    }
                                },
                                {
                                    "type": "resource_link",
                                    "uri": "https://example.com/docs/spec?v=1#top",
                                    "name": "spec",
                                    "mimeType": "text/html"
                                }
                            ]
                        }
                    }))),
                    "mrtr" => Ok(json_ok(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "resultType": "input_required",
                            "requestState": "opaque-tok",
                            "inputRequests": {
                                "approve": {
                                    "method": "elicitation/create",
                                    "params": {
                                        "message": "Confirm action",
                                        "requestedSchema": {
                                            "type": "object",
                                            "properties": { "ok": { "type": "boolean" } }
                                        }
                                    }
                                }
                            }
                        }
                    }))),
                    _ => unreachable!(),
                },
                "resources/list" => Ok(json_ok(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resultType": "complete",
                        "resources": [{
                            "uri": "file:///docs/guide.md",
                            "name": "guide",
                            "mimeType": "text/markdown"
                        }],
                        "ttlMs": 15000,
                        "cacheScope": "public"
                    }
                }))),
                "resources/templates/list" => Ok(json_ok(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resultType": "complete",
                        "resourceTemplates": [{
                            "uriTemplate": "https://example.com/docs/{slug}",
                            "name": "doc-template"
                        }],
                        "ttlMs": 15000,
                        "cacheScope": "public"
                    }
                }))),
                "resources/read" => {
                    let uri = body["params"]["uri"].as_str().unwrap();
                    Ok(json_ok(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "resultType": "complete",
                            "contents": [{
                                "uri": uri,
                                "mimeType": "text/markdown",
                                "text": "# Guide"
                            }],
                            "ttlMs": 10000,
                            "cacheScope": "private"
                        }
                    })))
                }
                "prompts/list" => Ok(json_ok(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resultType": "complete",
                        "prompts": [{ "name": "summarize", "description": "Summarize doc" }],
                        "ttlMs": 30000,
                        "cacheScope": "public"
                    }
                }))),
                "prompts/get" => Ok(json_ok(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resultType": "complete",
                        "messages": [{
                            "role": "user",
                            "content": {
                                "type": "resource_link",
                                "uri": "https://example.com/docs/guide",
                                "name": "guide"
                            }
                        }]
                    }
                }))),
                "completion/complete" => Ok(json_ok(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resultType": "complete",
                        "completion": { "values": ["intro", "api"], "hasMore": false }
                    }
                }))),
                other => panic!("unexpected method {other}"),
            }
        })
        // Failing upstream to also verify _meta["x-mcpgw/failedUpstreams"] conforms to ResultMetaObject!
        .with_rpc("down", |_req| async move {
            Err(TransportError::AuthRequired {
                upstream: UpstreamId::parse("down").unwrap(),
            })
        });

    let mux = McpMux::new(
        [
            UpstreamSpec::new(
                UpstreamId::parse("docs").unwrap(),
                ProtocolMode::V2026_07_28,
            ),
            UpstreamSpec::new(
                UpstreamId::parse("down").unwrap(),
                ProtocolMode::V2026_07_28,
            ),
        ],
        transport,
    );
    let ctx = test_ctx();

    // 1. server/discover (with partial failure -> _meta["x-mcpgw/failedUpstreams"])
    let (st, disc) = read_json(
        mux.handle(&ctx, req_2026("server/discover", json!(1), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    validator.assert_valid("JSONRPCResultResponse", &disc);
    validator.assert_valid("DiscoverResult", &disc["result"]);
    assert_eq!(
        disc["result"]["_meta"][META_FAILED_UPSTREAMS],
        json!(["down"])
    );

    // 2. tools/list (with partial failure -> _meta["x-mcpgw/failedUpstreams"])
    let (st, tools) = read_json(
        mux.handle(&ctx, req_2026("tools/list", json!(2), json!({}), None))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    validator.assert_valid("JSONRPCResultResponse", &tools);
    validator.assert_valid("ListToolsResult", &tools["result"]);

    // 3. tools/call with embedded resource & rewritten https:// resource_link
    let (st, call) = read_json(
        mux.handle(
            &ctx,
            req_2026(
                "tools/call",
                json!(3),
                json!({ "name": "docs__search", "arguments": { "q": "mcp" } }),
                Some("docs__search"),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    validator.assert_valid("JSONRPCResultResponse", &call);
    validator.assert_valid("CallToolResult", &call["result"]);
    validator.assert_valid("ResourceLink", &call["result"]["content"][2]);
    assert_eq!(
        call["result"]["content"][2]["uri"],
        "x-mcpgw:docs/https://example.com/docs/spec?v=1#top"
    );

    // 4. tools/call MRTR InputRequiredResult
    let (st, mrtr) = read_json(
        mux.handle(
            &ctx,
            req_2026(
                "tools/call",
                json!(4),
                json!({ "name": "docs__mrtr", "arguments": {} }),
                Some("docs__mrtr"),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    validator.assert_valid("JSONRPCResultResponse", &mrtr);
    validator.assert_valid("InputRequiredResult", &mrtr["result"]);

    // 5. resources/list, resources/templates/list, resources/read
    let (_, res_list) = read_json(
        mux.handle(&ctx, req_2026("resources/list", json!(5), json!({}), None))
            .await,
    )
    .await;
    validator.assert_valid("JSONRPCResultResponse", &res_list);
    validator.assert_valid("ListResourcesResult", &res_list["result"]);

    let (_, tmpl_list) = read_json(
        mux.handle(
            &ctx,
            req_2026("resources/templates/list", json!(6), json!({}), None),
        )
        .await,
    )
    .await;
    validator.assert_valid("JSONRPCResultResponse", &tmpl_list);
    validator.assert_valid("ListResourceTemplatesResult", &tmpl_list["result"]);

    let quri = "x-mcpgw:docs/file:///docs/guide.md";
    let (_, res_read) = read_json(
        mux.handle(
            &ctx,
            req_2026(
                "resources/read",
                json!(7),
                json!({ "uri": quri }),
                Some(quri),
            ),
        )
        .await,
    )
    .await;
    validator.assert_valid("JSONRPCResultResponse", &res_read);
    validator.assert_valid("ReadResourceResult", &res_read["result"]);

    // 6. prompts/list & prompts/get
    let (_, pr_list) = read_json(
        mux.handle(&ctx, req_2026("prompts/list", json!(8), json!({}), None))
            .await,
    )
    .await;
    validator.assert_valid("JSONRPCResultResponse", &pr_list);
    validator.assert_valid("ListPromptsResult", &pr_list["result"]);

    let (_, pr_get) = read_json(
        mux.handle(
            &ctx,
            req_2026(
                "prompts/get",
                json!(9),
                json!({ "name": "docs__summarize" }),
                Some("docs__summarize"),
            ),
        )
        .await,
    )
    .await;
    validator.assert_valid("JSONRPCResultResponse", &pr_get);
    validator.assert_valid("GetPromptResult", &pr_get["result"]);

    // 7. completion/complete
    let (_, comp) = read_json(
        mux.handle(
            &ctx,
            req_2026(
                "completion/complete",
                json!(10),
                json!({
                    "ref": { "type": "ref/resource", "uri": "x-mcpgw:docs/https://example.com/docs/{slug}" },
                    "argument": { "name": "slug", "value": "i" }
                }),
                None,
            ),
        )
        .await,
    )
    .await;
    validator.assert_valid("JSONRPCResultResponse", &comp);
    validator.assert_valid("CompleteResult", &comp["result"]);

    // 8. Error responses (including TransportError mappings & parse error without id)
    let (_, auth_err) = read_json(
        mux.handle(
            &ctx,
            req_2026(
                "tools/call",
                json!(11),
                json!({ "name": "down__x" }),
                Some("down__x"),
            ),
        )
        .await,
    )
    .await;
    validator.assert_valid("JSONRPCErrorResponse", &auth_err);

    // Unqualified URI -> -32602 error conforms to JSONRPCErrorResponse
    let (_, unqual_err) = read_json(
        mux.handle(
            &ctx,
            req_2026(
                "resources/read",
                json!(12),
                json!({ "uri": "https://example.com/raw" }),
                Some("https://example.com/raw"),
            ),
        )
        .await,
    )
    .await;
    validator.assert_valid("JSONRPCErrorResponse", &unqual_err);

    // Parse error (no request id) -> JSONRPCErrorResponse omits null id!
    let bad_json_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .body(full_body("{not-json"))
        .unwrap();
    let (_, parse_err) = read_json(mux.handle(&ctx, bad_json_req).await).await;
    validator.assert_valid("JSONRPCErrorResponse", &parse_err);
    assert!(parse_err.get("id").is_none());

    // Transport timeout error -> JSONRPCErrorResponse
    let timeout_mux = McpMux::new(
        [UpstreamSpec::new(
            UpstreamId::parse("slow").unwrap(),
            ProtocolMode::V2026_07_28,
        )],
        SchemaMockTransport::default().with_rpc("slow", |_req| async move {
            Err(TransportError::Timeout {
                upstream: UpstreamId::parse("slow").unwrap(),
                kind: TimeoutKind::Total,
            })
        }),
    );
    let (_, to_err) = read_json(
        timeout_mux
            .handle(
                &ctx,
                req_2026(
                    "tools/call",
                    json!("t-1"),
                    json!({ "name": "slow__op" }),
                    Some("slow__op"),
                ),
            )
            .await,
    )
    .await;
    validator.assert_valid("JSONRPCErrorResponse", &to_err);
}

/// Validates `subscriptions/listen` SSE frames (`SubscriptionsAcknowledgedNotification`,
/// `ResourceUpdatedNotification`, synthesized `ToolListChangedNotification`,
/// `PromptListChangedNotification`, `ResourceListChangedNotification`, and terminal
/// `SubscriptionsListenResult`) against the vendored official `2026-07-28` JSON Schema!
#[tokio::test]
async fn official_2026_07_28_schema_conformance_subscriptions_frames() {
    tokio::time::pause();
    let validator = SchemaValidator::new(true);

    // Two-attempt mock: attempt 1 sends ack + 1 update then drops unexpectedly;
    // attempt 2 reconnects (triggering synthetic list_changed + resources/updated) and stays open
    // until graceful gateway shutdown emits terminal SubscriptionsListenResult (complete)!
    let attempt = Arc::new(Mutex::new(0usize));
    let attempt_c = Arc::clone(&attempt);
    let keep_open_tx: Arc<Mutex<Vec<SseFrameSender>>> = Arc::new(Mutex::new(Vec::new()));
    let keep_open_c = Arc::clone(&keep_open_tx);

    let transport = SchemaMockTransport::default().with_stream("cal", move |req| {
        let att = Arc::clone(&attempt_c);
        let hold = Arc::clone(&keep_open_c);
        async move {
            let body: Value = serde_json::from_slice(&read_bytes(req.into_body()).await).unwrap();
            let id = body["id"].clone();
            let n = {
                let mut g = att.lock().unwrap();
                *g += 1;
                *g
            };

            let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(16);
            tx.send(Ok(Frame::data(format_sse_json(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/subscriptions/acknowledged",
                "params": {
                    "notifications": {
                        "toolsListChanged": true,
                        "promptsListChanged": true,
                        "resourcesListChanged": true,
                        "resourceSubscriptions": ["file:///cal/events.ics"]
                    },
                    "_meta": { META_SUBSCRIPTION_ID: id }
                }
            })))))
            .await
            .unwrap();

            if n == 1 {
                tx.send(Ok(Frame::data(format_sse_json(&json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/resources/updated",
                    "params": { "uri": "file:///cal/events.ics" }
                })))))
                .await
                .unwrap();
                // Unexpected drop (EOF without completion frame) -> triggers reconnect + synthesis!
                drop(tx);
            } else {
                // Keep reconnected stream open until gateway shutdown triggers terminal complete!
                hold.lock().unwrap().push(tx);
            }

            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(VecBody(rx).boxed_unsync())
                .unwrap())
        }
    });

    let cfg = McpMuxConfig {
        subscription_reconnect_base_backoff: Duration::from_millis(10),
        subscription_reconnect_max_backoff: Duration::from_millis(50),
        ..McpMuxConfig::default()
    };
    let mux = McpMux::with_config(
        [UpstreamSpec::new(
            UpstreamId::parse("cal").unwrap(),
            ProtocolMode::V2026_07_28,
        )],
        transport,
        cfg,
    );

    let resp = mux
        .handle(
            &test_ctx(),
            req_2026(
                "subscriptions/listen",
                json!("sub-schema-1"),
                json!({
                    "notifications": {
                        "toolsListChanged": true,
                        "promptsListChanged": true,
                        "resourcesListChanged": true,
                        "resourceSubscriptions": ["x-mcpgw:cal/file:///cal/events.ics"]
                    }
                }),
                None,
            ),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let mut body = resp.into_body();
    let mut parser = SseParser::new(1024 * 1024);
    let mut events = Vec::new();
    let mut shutdown_triggered = false;
    while let Some(frame) = body.frame().await {
        let data = frame.unwrap().into_data().unwrap();
        for ev in parser.push(&data).unwrap() {
            events.push(serde_json::from_str::<Value>(&ev.data).unwrap());
        }
        if events.len() == 6 && !shutdown_triggered {
            shutdown_triggered = true;
            mux.runtime().trigger_shutdown();
        }
    }

    // Expected exact sequence:
    // 0: notifications/subscriptions/acknowledged
    // 1: live notifications/resources/updated
    // 2: synthetic notifications/tools/list_changed
    // 3: synthetic notifications/prompts/list_changed
    // 4: synthetic notifications/resources/list_changed
    // 5: synthetic notifications/resources/updated
    // 6: terminal SubscriptionsListenResult (resultType: "complete")
    assert_eq!(events.len(), 7, "events={events:#?}");

    validator.assert_valid("SubscriptionsAcknowledgedNotification", &events[0]);
    validator.assert_valid("ResourceUpdatedNotification", &events[1]);
    validator.assert_valid("ToolListChangedNotification", &events[2]);
    validator.assert_valid("PromptListChangedNotification", &events[3]);
    validator.assert_valid("ResourceListChangedNotification", &events[4]);
    validator.assert_valid("ResourceUpdatedNotification", &events[5]);
    validator.assert_valid("JSONRPCResultResponse", &events[6]);
    validator.assert_valid("SubscriptionsListenResult", &events[6]["result"]);
    assert_eq!(events[6]["result"]["resultType"], "complete");
    assert_eq!(
        events[6]["result"]["_meta"][META_SUBSCRIPTION_ID],
        "sub-schema-1"
    );
}

/// Explicitly witnesses the RFC 3986 `format: "uri"` boundary documented in `docs/design.ja.md`
/// §4.1 and §7(C):
/// - Standard URIs wrapped in `x-mcpgw:{u}/{uri}` PASS strict RFC 3986 `format: "uri"`.
/// - Inner IPv6 bracket literals (`x-mcpgw:svc/http://[::1]/x`) place `[` `]` inside the opaque
///   path where strict RFC 3986 `path-rootless` forbids `gen-delims`, so strict `format: "uri"`
///   rejects them while structural (annotation-only) Draft 2020-12 validation accepts them.
#[test]
fn official_schema_uri_format_ipv6_bracket_boundary() {
    let strict = SchemaValidator::new(true);
    let structural_only = SchemaValidator::new(false);
    let u = UpstreamId::parse("svc").unwrap();

    for ok_inner in [
        "file:///etc/hosts",
        "https://api.example.com/v1/items?a=1&b=2#frag",
        "https://example.com/a/../b/./c",
        "urn:isbn:0451450523",
        "x-mcpgw:nested/https://example.com/resource",
    ] {
        let resource = json!({
            "name": "r",
            "uri": encode_uri(&u, ok_inner),
        });
        strict.assert_valid("Resource", &resource);
    }

    // Known RFC 3986 boundary: raw '[' / ']' in path-rootless fails strict format: "uri",
    // while passing structural Draft 2020-12 schema validation.
    let ipv6_resource = json!({
        "name": "loopback-v6",
        "uri": encode_uri(&u, "http://[::1]:8080/x"),
    });
    assert!(
        strict.validate("Resource", &ipv6_resource).is_err(),
        "strict RFC 3986 format: uri must reject unencoded '[' ']' in opaque path"
    );
    structural_only.assert_valid("Resource", &ipv6_resource);
}

/// Explicitly documents and validates `ext-tasks` outside core `mcp-2026-07-28.schema.json`:
/// `io.modelcontextprotocol/tasks` defines `resultType: "task"`, `tasks/get`, `tasks/update`,
/// `tasks/cancel`, and `notifications/tasks` as an extension schema separate from core `schema.json`.
/// Here we verify its JSON-RPC 2.0 response envelope conforms to core `JSONRPCResultResponse`
/// AND its qualified `taskId` / embedded `ResourceLink` URIs conform to core `ResourceLink`!
#[tokio::test]
async fn ext_tasks_separate_from_core_schema_validates_envelope_and_embedded_links() {
    let validator = SchemaValidator::new(true);

    let transport = SchemaMockTransport::default().with_rpc("jobs", |req| async move {
        let body: Value = serde_json::from_slice(&read_bytes(req.into_body()).await).unwrap();
        let id = body["id"].clone();
        match body["method"].as_str().unwrap() {
            "tools/call" => Ok(json_ok(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "resultType": "task",
                    "taskId": "job-42",
                    "status": "working"
                }
            }))),
            "tasks/get" => Ok(json_ok(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "resultType": "complete",
                    "taskId": "job-42",
                    "status": "completed",
                    "result": {
                        "content": [{
                            "type": "resource_link",
                            "uri": "https://example.com/artifacts/job-42.json",
                            "name": "output"
                        }]
                    }
                }
            }))),
            other => panic!("unexpected {other}"),
        }
    });

    let mux = McpMux::new(
        [UpstreamSpec::new(
            UpstreamId::parse("jobs").unwrap(),
            ProtocolMode::V2026_07_28,
        )],
        transport,
    );
    let ctx = test_ctx();

    let (st, created) = read_json(
        mux.handle(
            &ctx,
            req_2026(
                "tools/call",
                json!(1),
                json!({ "name": "jobs__run" }),
                Some("jobs__run"),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    validator.assert_valid("JSONRPCResultResponse", &created);
    assert_eq!(created["result"]["resultType"], "task");
    assert_eq!(created["result"]["taskId"], "jobs__job-42");

    let (st, fetched) = read_json(
        mux.handle(
            &ctx,
            req_2026(
                "tasks/get",
                json!(2),
                json!({ "taskId": "jobs__job-42" }),
                None,
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    validator.assert_valid("JSONRPCResultResponse", &fetched);
    assert_eq!(fetched["result"]["taskId"], "jobs__job-42");
    validator.assert_valid("ResourceLink", &fetched["result"]["result"]["content"][0]);
    assert_eq!(
        fetched["result"]["result"]["content"][0]["uri"],
        "x-mcpgw:jobs/https://example.com/artifacts/job-42.json"
    );
}

/// Minimal FIPS 180-4 SHA-256 helper (zero extra crate dependencies) used to verify
/// vendored schema provenance offline (`MIN-11`).
fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (acc, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *acc = acc.wrapping_add(v);
        }
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{word:08x}");
    }
    hex
}

/// Asserts exact SHA-256 digest, byte length, `$schema`, and `$defs` count of the vendored
/// official MCP `2026-07-28` schema (`MIN-11`).
#[test]
fn vendored_schema_provenance_sha256_and_metadata() {
    // Self-check FIPS 180-4 NIST test vectors.
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    const EXPECTED_SHA256: &str =
        "2e3a8972df2154523045cd33e388f8856b3505cbcd7d38d048f3cd3cf6c5d937";
    assert_eq!(
        sha256_hex(OFFICIAL_SCHEMA_RAW.as_bytes()),
        EXPECTED_SHA256,
        "vendored mcp-2026-07-28.schema.json SHA-256 mismatch (update tests/schemas/README.md if intentionally refreshed)"
    );
    assert_eq!(OFFICIAL_SCHEMA_RAW.len(), 182_025);

    let parsed: Value = serde_json::from_str(OFFICIAL_SCHEMA_RAW).unwrap();
    assert_eq!(
        parsed["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(parsed["$defs"].as_object().unwrap().len(), 155);
}

/// Validates ACTUAL inbound AND outbound JSON-RPC requests generated by [`mcp_mux::McpMux`]
/// (`DiscoverRequest`, `ListToolsRequest`, `CallToolRequest`, `ReadResourceRequest`,
/// `SubscriptionsListenRequest`, `CancelledNotification`) against the vendored official
/// `mcp-2026-07-28.schema.json` with strict RFC 3986 format assertions (`MIN-11`).
#[tokio::test]
async fn official_2026_07_28_schema_conformance_inbound_and_outbound_requests() {
    let validator = SchemaValidator::new(true);

    let captured_outbound: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_rpc = Arc::clone(&captured_outbound);
    let cap_stream = Arc::clone(&captured_outbound);
    let cancel_started = Arc::new(tokio::sync::Notify::new());
    let cancel_started_c = Arc::clone(&cancel_started);
    let cancel_seen = Arc::new(tokio::sync::Notify::new());
    let cancel_seen_c = Arc::clone(&cancel_seen);
    let keep_sub_tx: Arc<Mutex<Vec<SseFrameSender>>> = Arc::new(Mutex::new(Vec::new()));
    let keep_sub_c = Arc::clone(&keep_sub_tx);

    let transport = SchemaMockTransport::default()
        .with_rpc("docs", move |req| {
            let cap = Arc::clone(&cap_rpc);
            let started = Arc::clone(&cancel_started_c);
            let seen = Arc::clone(&cancel_seen_c);
            async move {
                let body: Value =
                    serde_json::from_slice(&read_bytes(req.into_body()).await).unwrap();
                let method = body["method"].as_str().unwrap().to_owned();
                let id = body.get("id").cloned().unwrap_or(Value::Null);
                cap.lock().unwrap().push((method.clone(), body.clone()));
                match method.as_str() {
                    "server/discover" => Ok(json_ok(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "resultType": "complete",
                            "supportedVersions": [PROTOCOL_2026_07_28],
                            "capabilities": { "tools": { "listChanged": true } },
                            "ttlMs": 30000,
                            "cacheScope": "public"
                        }
                    }))),
                    "tools/list" => {
                        let cursor = body["params"].get("cursor").and_then(Value::as_str);
                        if cursor.is_none() {
                            Ok(json_ok(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "resultType": "complete",
                                    "tools": [{ "name": "search", "inputSchema": { "type": "object" } }],
                                    "nextCursor": "page-2",
                                    "ttlMs": 10000,
                                    "cacheScope": "public"
                                }
                            })))
                        } else {
                            Ok(json_ok(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "resultType": "complete",
                                    "tools": [{ "name": "slow", "inputSchema": { "type": "object" } }],
                                    "ttlMs": 10000,
                                    "cacheScope": "public"
                                }
                            })))
                        }
                    }
                    "tools/call" => match body["params"]["name"].as_str().unwrap() {
                        "search" => Ok(json_ok(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "resultType": "complete",
                                "content": [{ "type": "text", "text": "ok" }]
                            }
                        }))),
                        "slow" => {
                            started.notify_one();
                            std::future::pending::<Result<UpstreamResponse, TransportError>>().await
                        }
                        other => panic!("unexpected tool {other}"),
                    },
                    "resources/read" => Ok(json_ok(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "resultType": "complete",
                            "contents": [{ "uri": body["params"]["uri"], "text": "body" }],
                            "ttlMs": 10000,
                            "cacheScope": "private"
                        }
                    }))),
                    "notifications/cancelled" => {
                        seen.notify_one();
                        Ok(Response::builder()
                            .status(StatusCode::ACCEPTED)
                            .body(mcp_mux::empty_body())
                            .unwrap())
                    }
                    other => panic!("unexpected rpc method {other}"),
                }
            }
        })
        .with_stream("docs", move |req| {
            let cap = Arc::clone(&cap_stream);
            let hold = Arc::clone(&keep_sub_c);
            async move {
                let body: Value =
                    serde_json::from_slice(&read_bytes(req.into_body()).await).unwrap();
                let method = body["method"].as_str().unwrap().to_owned();
                let id = body["id"].clone();
                cap.lock().unwrap().push((method, body));
                let (tx, rx) = mpsc::channel(4);
                tx.send(Ok(Frame::data(format_sse_json(&json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/subscriptions/acknowledged",
                    "params": {
                        "notifications": {
                            "toolsListChanged": true,
                            "resourceSubscriptions": ["file:///docs/guide.md"]
                        },
                        "_meta": { META_SUBSCRIPTION_ID: id }
                    }
                })))))
                .await
                .unwrap();
                hold.lock().unwrap().push(tx);
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "text/event-stream")
                    .body(VecBody(rx).boxed_unsync())
                    .unwrap())
            }
        });

    let mux = McpMux::new(
        [UpstreamSpec::new(
            UpstreamId::parse("docs").unwrap(),
            ProtocolMode::V2026_07_28,
        )],
        transport,
    );
    let ctx = test_ctx();

    // Helper: validate inbound JSON body before sending to McpMux.
    let build_and_validate_inbound =
        |def: &str, method: &str, id: Option<Value>, mut params: Value, mcp_name: Option<&str>| {
            if id.is_some()
                && let Some(obj) = params.as_object_mut()
            {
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
            let mut envelope = serde_json::Map::new();
            envelope.insert("jsonrpc".to_owned(), json!("2.0"));
            if let Some(req_id) = id {
                envelope.insert("id".to_owned(), req_id);
            }
            envelope.insert("method".to_owned(), json!(method));
            envelope.insert("params".to_owned(), params);
            let body = Value::Object(envelope);
            validator.assert_valid(def, &body);

            let mut b = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .header(MCP_PROTOCOL_VERSION, PROTOCOL_2026_07_28)
                .header(MCP_METHOD, method);
            if let Some(name) = mcp_name {
                b = b.header(MCP_NAME, encode_http_header_value(name));
            }
            b.body(full_body(serde_json::to_vec(&body).unwrap()))
                .unwrap()
        };

    // 1. DiscoverRequest
    let (st, _) = read_json(
        mux.handle(
            &ctx,
            build_and_validate_inbound(
                "DiscoverRequest",
                "server/discover",
                Some(json!(1)),
                json!({}),
                None,
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 2. ListToolsRequest (exercises both initial and paginated outbound ListToolsRequest!)
    let (st, _) = read_json(
        mux.handle(
            &ctx,
            build_and_validate_inbound(
                "ListToolsRequest",
                "tools/list",
                Some(json!(2)),
                json!({}),
                None,
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 3. CallToolRequest
    let (st, _) = read_json(
        mux.handle(
            &ctx,
            build_and_validate_inbound(
                "CallToolRequest",
                "tools/call",
                Some(json!(3)),
                json!({ "name": "docs__search", "arguments": { "q": "mcp" } }),
                Some("docs__search"),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 4. ReadResourceRequest
    let quri = "x-mcpgw:docs/file:///docs/guide.md";
    let (st, _) = read_json(
        mux.handle(
            &ctx,
            build_and_validate_inbound(
                "ReadResourceRequest",
                "resources/read",
                Some(json!(4)),
                json!({ "uri": quri }),
                Some(quri),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 5. SubscriptionsListenRequest
    let sub_resp = mux
        .handle(
            &ctx,
            build_and_validate_inbound(
                "SubscriptionsListenRequest",
                "subscriptions/listen",
                Some(json!("sub-req-1")),
                json!({
                    "notifications": {
                        "toolsListChanged": true,
                        "resourceSubscriptions": [quri]
                    }
                }),
                None,
            ),
        )
        .await;
    assert_eq!(sub_resp.status(), StatusCode::OK);
    drop(sub_resp);

    // 6. CancelledNotification (cancel an in-flight CallToolRequest to trigger outbound CancelledNotification!)
    let mux_c = mux.clone();
    let ctx_c = ctx.clone();
    let slow_req = build_and_validate_inbound(
        "CallToolRequest",
        "tools/call",
        Some(json!("cancel-me")),
        json!({ "name": "docs__slow", "arguments": {} }),
        Some("docs__slow"),
    );
    let slow_task = tokio::spawn(async move { mux_c.handle(&ctx_c, slow_req).await });
    cancel_started.notified().await;

    let cancel_resp = mux
        .handle(
            &ctx,
            build_and_validate_inbound(
                "CancelledNotification",
                "notifications/cancelled",
                None,
                json!({ "requestId": "cancel-me", "reason": "user aborted" }),
                None,
            ),
        )
        .await;
    assert_eq!(cancel_resp.status(), StatusCode::ACCEPTED);
    cancel_seen.notified().await;
    let _ = slow_task.await.unwrap();

    // Validate EVERY actual outbound JSON-RPC request emitted by McpMux against official schema!
    let outbound = captured_outbound.lock().unwrap().clone();
    let mut validated_counts: HashMap<&str, usize> = HashMap::new();
    for (method, payload) in &outbound {
        let def = match method.as_str() {
            "server/discover" => "DiscoverRequest",
            "tools/list" => "ListToolsRequest",
            "tools/call" => "CallToolRequest",
            "resources/read" => "ReadResourceRequest",
            "subscriptions/listen" => "SubscriptionsListenRequest",
            "notifications/cancelled" => "CancelledNotification",
            other => panic!("unexpected outbound method {other}"),
        };
        validator.assert_valid(def, payload);
        *validated_counts.entry(def).or_insert(0) += 1;
    }

    assert_eq!(validated_counts.get("DiscoverRequest"), Some(&1));
    assert_eq!(validated_counts.get("ListToolsRequest"), Some(&2)); // page 1 + cursor page 2
    assert_eq!(validated_counts.get("CallToolRequest"), Some(&2)); // search + slow
    assert_eq!(validated_counts.get("ReadResourceRequest"), Some(&1));
    assert_eq!(validated_counts.get("SubscriptionsListenRequest"), Some(&1));
    assert_eq!(validated_counts.get("CancelledNotification"), Some(&1));
}
