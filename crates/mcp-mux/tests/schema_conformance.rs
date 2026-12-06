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
            "DiscoverResult",
            "ListToolsResult",
            "CallToolResult",
            "InputRequiredResult",
            "ResourceLink",
            "Resource",
            "ListResourcesResult",
            "ListResourceTemplatesResult",
            "ReadResourceResult",
            "ListPromptsResult",
            "GetPromptResult",
            "CompleteResult",
            "SubscriptionsListenResult",
            "SubscriptionsAcknowledgedNotification",
            "ResourceUpdatedNotification",
            "ToolListChangedNotification",
            "PromptListChangedNotification",
            "ResourceListChangedNotification",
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
    // attempt 2 reconnects (triggering synthetic list_changed + resources/updated) then completes cleanly!
    let attempt = Arc::new(Mutex::new(0usize));
    let attempt_c = Arc::clone(&attempt);

    let transport = SchemaMockTransport::default().with_stream("cal", move |req| {
        let att = Arc::clone(&attempt_c);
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
                // Clean upstream completion!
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
    while let Some(frame) = body.frame().await {
        let data = frame.unwrap().into_data().unwrap();
        for ev in parser.push(&data).unwrap() {
            events.push(serde_json::from_str::<Value>(&ev.data).unwrap());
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
