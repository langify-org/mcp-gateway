use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, post};
use bytes::Bytes;
use mcp_gateway::{config, mcp_http, proxy, serve, ui};
use oauth_server::{AuthServer, StaticBearerGate};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

// Secret fixtures (>= 32 bytes for all tokens/secrets, 64 hex chars for 32-byte keys).
const VAULT_KEY_HEX: &str = "abababababababababababababababababababababababababababababababab";
const MCP_SIGNING_KEY_HEX: &str =
    "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
const OPERATOR_TOKEN: &str = "operator-secret-token-0123456789abcdef";
const APPROVE_TOKEN: &str = "approve-secret-token-0123456789abcdef0";
const CLIENT_SECRET: &str = "mcp-client-secret-0123456789abcdef0123";
const PROXY_CLIENT_TOKEN: &str = "proxy-client-token-0123456789abcdef012";
const UPSTREAM_MODERN_KEY: &str = "real-upstream-modern-api-key-987654321";
const UPSTREAM_LEGACY_BEARER: &str = "real-upstream-legacy-bearer-token-12345";

// RFC 7636 Appendix B exact S256 test vector (zero crypto crates needed in mcp-gateway tests).
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

// Standard base64("demo-client:mcp-client-secret-0123456789abcdef0123") computed via tiny helper below.
fn encode_basic_auth(id: &str, secret: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let input = format!("{id}:{secret}");
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    format!("Basic {out}")
}

fn write_creds(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    for (name, val) in [
        ("storage.key", VAULT_KEY_HEX),
        ("operator.token", OPERATOR_TOKEN),
        ("mcp_signing.key", MCP_SIGNING_KEY_HEX),
        ("mcp_approve.token", APPROVE_TOKEN),
        ("client.secret", CLIENT_SECRET),
        ("proxy.token", PROXY_CLIENT_TOKEN),
        ("modern.key", UPSTREAM_MODERN_KEY),
        ("legacy.token", UPSTREAM_LEGACY_BEARER),
    ] {
        std::fs::write(dir.join(name), val).unwrap();
    }
}

// -----------------------------------------------------------------------------
// Minimal raw HTTP/1.1 wire client (no outbound TLS/HTTP client crates in mcp-gateway!)
// -----------------------------------------------------------------------------

struct RawResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RawResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn all_headers(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    fn set_cookie_value(&self, cookie_name: &str) -> Option<String> {
        self.all_headers("set-cookie").into_iter().find_map(|hdr| {
            let (name, val) = hdr.split(';').next()?.split_once('=')?;
            (name.trim() == cookie_name).then(|| val.trim().to_owned())
        })
    }

    fn body_str(&self) -> &str {
        std::str::from_utf8(&self.body).expect("utf-8 body")
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("valid json body")
    }
}

fn decode_chunked(mut raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") {
        let size_str = std::str::from_utf8(&raw[..pos]).unwrap().trim();
        let size = usize::from_str_radix(size_str.split(';').next().unwrap(), 16).unwrap();
        raw = &raw[pos + 2..];
        if size == 0 {
            break;
        }
        out.extend_from_slice(&raw[..size]);
        raw = &raw[size + 2..];
    }
    out
}

async fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> RawResp {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let has_host = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
    let mut wire = format!("{method} {path} HTTP/1.1\r\n");
    if !has_host {
        wire.push_str(&format!("Host: {addr}\r\n"));
    }
    wire.push_str("Connection: close\r\n");
    if !body.is_empty() {
        wire.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (k, v) in headers {
        wire.push_str(&format!("{k}: {v}\r\n"));
    }
    wire.push_str("\r\n");
    stream.write_all(wire.as_bytes()).await.unwrap();
    if !body.is_empty() {
        stream.write_all(body).await.unwrap();
    }
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw).await;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("complete HTTP response head");
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut resp_headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_headers.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }
    let body_raw = &raw[split + 4..];
    let is_chunked = resp_headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let resp_body = if is_chunked {
        decode_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    RawResp {
        status,
        headers: resp_headers,
        body: resp_body,
    }
}

fn form_encode(pairs: &[(&str, &str)]) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        s.append_pair(k, v);
    }
    s.finish()
}

fn query_map(url_str: &str) -> BTreeMap<String, String> {
    let u = url::Url::parse(url_str).expect("valid redirect url");
    u.query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

// -----------------------------------------------------------------------------
// Mock Upstream MCP Servers (2026-07-28 Modern + 2025-11-25 Legacy)
// -----------------------------------------------------------------------------

#[derive(Clone, Default)]
struct ModernState {
    last_tenant_param: Arc<std::sync::Mutex<Option<String>>>,
}

async fn modern_mcp_handler(
    State(state): State<ModernState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // Verify token-vault injected X-Upstream-Key and stripped downstream Authorization.
    let key_ok =
        headers.get("x-upstream-key").and_then(|v| v.to_str().ok()) == Some(UPSTREAM_MODERN_KEY);
    if !key_ok || headers.contains_key(header::AUTHORIZATION) {
        return (StatusCode::UNAUTHORIZED, "bad upstream auth").into_response();
    }

    let req: Value = serde_json::from_slice(&body).unwrap();
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req["method"].as_str().unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    if let Some(tenant) = headers
        .get("mcp-param-tenant")
        .and_then(|v| v.to_str().ok())
    {
        *state.last_tenant_param.lock().unwrap() = Some(tenant.to_owned());
    }

    match method {
        "server/discover" => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "resultType": "complete",
                    "supportedVersions": ["2026-07-28"],
                    "capabilities": {
                        "tools": { "listChanged": true },
                        "resources": { "subscribe": true, "listChanged": true },
                        "prompts": { "listChanged": true },
                        "extensions": { "io.modelcontextprotocol/tasks": {} }
                    },
                    "instructions": "Use modern calendar tools.",
                    "ttlMs": 60_000,
                    "cacheScope": "public",
                    "_meta": { "io.modelcontextprotocol/serverInfo": { "name": "modern-up", "version": "1.0" } }
                }
            }))
            .unwrap(),
        )
            .into_response(),

        "tools/list" => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "resultType": "complete",
                    "tools": [
                        { "name": "cal_list", "description": "List events", "inputSchema": { "type": "object" } },
                        { "name": "mrtr_tool", "description": "Needs input", "inputSchema": { "type": "object" } },
                        { "name": "task_tool", "description": "Starts v2 task", "inputSchema": { "type": "object" } }
                    ],
                    "ttlMs": 30_000,
                    "cacheScope": "private"
                }
            }))
            .unwrap(),
        )
            .into_response(),

        "tools/call" => {
            let name = params["name"].as_str().unwrap_or("");
            // Verify Mcp-Name header was decoded to the inner name.
            assert_eq!(
                headers.get("mcp-name").and_then(|v| v.to_str().ok()),
                Some(name),
                "modern upstream expects decoded Mcp-Name header on tools/call"
            );
            match name {
                "cal_list" => (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    serde_json::to_string(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "resultType": "complete",
                            "content": [
                                { "type": "text", "text": "event-1" },
                                { "type": "resource", "resource": { "uri": "cal://evt-1", "text": "standup" } }
                            ]
                        }
                    }))
                    .unwrap(),
                )
                    .into_response(),
                "mrtr_tool" => {
                    if params.get("inputResponses").is_none() {
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/json")],
                            serde_json::to_string(&json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "resultType": "input_required",
                                    "inputRequests": {
                                        "confirm": { "method": "elicitation/create", "params": { "message": "Confirm?" } }
                                    },
                                    "requestState": "opaque-mrtr-state-1"
                                }
                            }))
                            .unwrap(),
                        )
                            .into_response()
                    } else {
                        assert_eq!(params["requestState"], "opaque-mrtr-state-1");
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/json")],
                            serde_json::to_string(&json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "resultType": "complete",
                                    "content": [{ "type": "text", "text": "mrtr-confirmed" }]
                                }
                            }))
                            .unwrap(),
                        )
                            .into_response()
                    }
                }
                "task_tool" => (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    serde_json::to_string(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "resultType": "task",
                            "taskId": "t-42",
                            "status": "working",
                            "createdAt": "2026-12-06T00:00:00Z",
                            "lastUpdatedAt": "2026-12-06T00:00:00Z",
                            "ttlMs": 60_000
                        }
                    }))
                    .unwrap(),
                )
                    .into_response(),
                other => panic!("unexpected modern tool call: {other}"),
            }
        }

        "tasks/get" => {
            assert_eq!(params["taskId"], "t-42");
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_string(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resultType": "complete",
                        "taskId": "t-42",
                        "status": "completed",
                        "createdAt": "2026-12-06T00:00:00Z",
                        "lastUpdatedAt": "2026-12-06T00:00:01Z",
                        "ttlMs": 60_000,
                        "result": {
                            "content": [
                                { "type": "resource_link", "uri": "cal://task-out-42", "name": "out" }
                            ]
                        }
                    }
                }))
                .unwrap(),
            )
                .into_response()
        }

        "resources/list" => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "resultType": "complete",
                    "resources": [{ "uri": "cal://evt-1", "name": "Standup" }],
                    "ttlMs": 30_000,
                    "cacheScope": "public"
                }
            }))
            .unwrap(),
        )
            .into_response(),

        "resources/read" => {
            let uri = params["uri"].as_str().unwrap_or("");
            assert_eq!(uri, "cal://evt-1");
            // Critical 2026-07-28 check: Mcp-Name on resources/read decoded via QualifiedUri!
            assert_eq!(
                headers.get("mcp-name").and_then(|v| v.to_str().ok()),
                Some("cal://evt-1"),
                "modern upstream expects decoded QualifiedUri in Mcp-Name on resources/read"
            );
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_string(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resultType": "complete",
                        "contents": [{ "uri": "cal://evt-1", "text": "Daily standup at 10:00" }],
                        "ttlMs": 5_000,
                        "cacheScope": "private"
                    }
                }))
                .unwrap(),
            )
                .into_response()
        }

        "prompts/list" => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "resultType": "complete",
                    "prompts": [{ "name": "briefing", "description": "Morning brief" }],
                    "ttlMs": 30_000,
                    "cacheScope": "public"
                }
            }))
            .unwrap(),
        )
            .into_response(),

        "prompts/get" => {
            assert_eq!(params["name"], "briefing");
            assert_eq!(
                headers.get("mcp-name").and_then(|v| v.to_str().ok()),
                Some("briefing")
            );
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_string(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resultType": "complete",
                        "messages": [{
                            "role": "user",
                            "content": {
                                "type": "resource",
                                "resource": { "uri": "cal://brief-1", "text": "Agenda" }
                            }
                        }]
                    }
                }))
                .unwrap(),
            )
                .into_response()
        }

        "subscriptions/listen" => {
            let subs = params["notifications"]["resourceSubscriptions"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            assert_eq!(subs, vec![json!("cal://evt-1")]);
            let ack = json!({
                "jsonrpc": "2.0",
                "method": "notifications/subscriptions/acknowledged",
                "params": {
                    "_meta": { "io.modelcontextprotocol/subscriptionId": id },
                    "notifications": { "resourceSubscriptions": ["cal://evt-1"] }
                }
            });
            let notif = json!({
                "jsonrpc": "2.0",
                "method": "notifications/resources/updated",
                "params": {
                    "_meta": { "io.modelcontextprotocol/subscriptionId": id },
                    "uri": "cal://evt-1"
                }
            });
            let done = json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "resultType": "complete",
                    "_meta": { "io.modelcontextprotocol/subscriptionId": id }
                }
            });
            let sse = format!("data: {ack}\n\ndata: {notif}\n\ndata: {done}\n\n");
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "text/event-stream"),
                    (header::HeaderName::from_static("x-accel-buffering"), "no"),
                ],
                sse,
            )
                .into_response()
        }

        other => (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, "application/json")],
            serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("unknown method {other}") }
            }))
            .unwrap(),
        )
            .into_response(),
    }
}

async fn modern_raw_proxy_handler(headers: HeaderMap) -> Response {
    let key_ok =
        headers.get("x-upstream-key").and_then(|v| v.to_str().ok()) == Some(UPSTREAM_MODERN_KEY);
    if !key_ok || headers.contains_key(header::AUTHORIZATION) {
        return (StatusCode::UNAUTHORIZED, "bad proxy upstream auth").into_response();
    }
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        r#"{"proxied":"modern-ok"}"#,
    )
        .into_response()
}

#[derive(Clone, Default)]
struct LegacyState {
    init_count: Arc<AtomicUsize>,
}

async fn legacy_mcp_handler(
    State(state): State<LegacyState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let expected_auth = format!("Bearer {UPSTREAM_LEGACY_BEARER}");
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        != Some(expected_auth.as_str())
    {
        return (StatusCode::UNAUTHORIZED, "bad legacy upstream auth").into_response();
    }

    let req: Value = serde_json::from_slice(&body).unwrap();
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req["method"].as_str().unwrap_or("");

    match method {
        "server/discover" => (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, "application/json")],
            serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": "method not found" }
            }))
            .unwrap(),
        )
            .into_response(),

        "initialize" => {
            state.init_count.fetch_add(1, Ordering::Relaxed);
            let mut resp = (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_string(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "legacy-up", "version": "0.9" }
                    }
                }))
                .unwrap(),
            )
                .into_response();
            resp.headers_mut().insert(
                header::HeaderName::from_static("mcp-session-id"),
                HeaderValue::from_static("legacy-sess-1"),
            );
            resp
        }

        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),

        "tools/list" => {
            assert_eq!(
                headers.get("mcp-session-id").and_then(|v| v.to_str().ok()),
                Some("legacy-sess-1")
            );
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_string(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": [
                            { "name": "legacy_echo", "description": "Echo from 2025-11-25", "inputSchema": { "type": "object" } }
                        ]
                    }
                }))
                .unwrap(),
            )
                .into_response()
        }

        "tools/call" => {
            assert_eq!(
                headers.get("mcp-session-id").and_then(|v| v.to_str().ok()),
                Some("legacy-sess-1")
            );
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_string(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": "echo-from-legacy" }]
                    }
                }))
                .unwrap(),
            )
                .into_response()
        }

        other => (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, "application/json")],
            serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("unknown legacy method {other}") }
            }))
            .unwrap(),
        )
            .into_response(),
    }
}

async fn spawn_router(router: Router) -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(serve::serve(
        listener,
        router,
        rx,
        serve::HEADER_READ_TIMEOUT,
    ));
    (addr, tx)
}

fn build_gateway_toml(
    vault_dir: &Path,
    ui_base: &str,
    mcp_base: &str,
    modern_url: &str,
    legacy_url: &str,
    include_proxy: bool,
) -> String {
    let (proxy_line, clients_block) = if include_proxy {
        (
            "proxy_listen = \"127.0.0.1:0\"",
            r#"
[clients.legacy_proxy]
token_file = "proxy.token"
routes = ["/modern"]
"#,
        )
    } else {
        ("", "")
    };
    format!(
        r#"
[server]
mcp_listen = "127.0.0.1:0"
ui_listen = "127.0.0.1:0"
{proxy_line}

[storage]
dir = "{vault}"
key_file = "storage.key"

[ui]
public_base_url = "{ui_base}"
title = "Gateway Admin"
operator_token_file = "operator.token"

[credentials.modern_cred]
type = "static"
token_file = "modern.key"
header = "x-upstream-key"
prefix = ""

[credentials.legacy_cred]
type = "static"
token_file = "legacy.token"

[routes."/modern"]
credential = "modern_cred"
upstream = "{modern_url}"

[routes."/legacy"]
credential = "legacy_cred"
upstream = "{legacy_url}"
{clients_block}
[mcp]
public_base_url = "{mcp_base}"
signing_key_file = "mcp_signing.key"
approve_token_file = "mcp_approve.token"
access_token_ttl_secs = 3600
refresh_token_ttl_secs = 86400
allowed_origins = ["https://trusted-app.example"]

[mcp.clients.demo]
client_id = "demo-client"
client_secret_file = "client.secret"
redirect_uri_prefixes = ["https://client.example.com/oauth/callback"]

[mcp.endpoints.default]
path = "/mcp"
clients = ["demo"]
[mcp.endpoints.default.upstreams]
modern = "/modern"
legacy = "/legacy"

[mcp.endpoints.secondary]
path = "/mcp-other"
clients = ["demo"]
[mcp.endpoints.secondary.upstreams]
modern = "/modern"
"#,
        vault = vault_dir.display(),
    )
}

// -----------------------------------------------------------------------------
// Test 1: CLI `check --offline`, `check` (online), and G2/G3 failure exits
// -----------------------------------------------------------------------------

#[test]
fn cli_check_offline_online_and_policy_rejections() {
    let bin = env!("CARGO_BIN_EXE_mcp-gateway");
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    let vault_dir = tmp.path().join("vault");
    let creds_dir = tmp.path().join("creds");

    let valid_toml = build_gateway_toml(
        &vault_dir,
        "https://admin.example.com",
        "https://mcp.example.com",
        "https://modern.example.com/mcp",
        "https://legacy.example.com/mcp",
        true,
    );
    std::fs::write(&cfg_path, &valid_toml).unwrap();

    // 1. Offline check succeeds with zero secret files on disk.
    let out = Command::new(bin)
        .args(["check", "--config"])
        .arg(&cfg_path)
        .arg("--offline")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "offline check failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok (offline)"));

    // 2. Online check fails when secret files do not exist.
    let out = Command::new(bin)
        .args(["check", "--config"])
        .arg(&cfg_path)
        .env("CREDENTIALS_DIRECTORY", &creds_dir)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "online check must fail without secrets"
    );

    // 3. Online check succeeds once secrets (>= 32B) exist in CREDENTIALS_DIRECTORY.
    write_creds(&creds_dir);
    let out = Command::new(bin)
        .args(["check", "--config"])
        .arg(&cfg_path)
        .env("CREDENTIALS_DIRECTORY", &creds_dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "online check failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok (online)"));

    // 4. G2: same hostname between UI and MCP fails offline check.
    let same_host_path = tmp.path().join("same-host.toml");
    std::fs::write(
        &same_host_path,
        valid_toml.replace("https://admin.example.com", "https://mcp.example.com"),
    )
    .unwrap();
    let out = Command::new(bin)
        .args(["check", "--config"])
        .arg(&same_host_path)
        .arg("--offline")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("same hostname"));

    // 5. G3: unknown upstream route fails offline check.
    let bad_route_path = tmp.path().join("bad-route.toml");
    std::fs::write(
        &bad_route_path,
        valid_toml.replace("legacy = \"/legacy\"", "legacy = \"/nope\""),
    )
    .unwrap();
    let out = Command::new(bin)
        .args(["check", "--config"])
        .arg(&bad_route_path)
        .arg("--offline")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown route"));
}

// -----------------------------------------------------------------------------
// Test 2: Full E2E OAuth 2.1 + MCP 2026-07-28 + 2025-xx + UI + proxy_listen
// -----------------------------------------------------------------------------

#[tokio::test]
async fn e2e_oauth21_mcp_2026_and_2025_ui_and_proxy() {
    let tmp = TempDir::new().unwrap();
    let vault_dir = tmp.path().join("vault");
    let creds_dir = tmp.path().join("creds");
    write_creds(&creds_dir);

    // Start mock modern (2026-07-28) and legacy (2025-11-25) upstream MCP servers.
    let modern_state = ModernState::default();
    let modern_router = Router::new()
        .route("/mcp", post(modern_mcp_handler))
        .route("/mcp/raw", any(modern_raw_proxy_handler))
        .with_state(modern_state.clone());
    let (modern_addr, _modern_stop) = spawn_router(modern_router).await;

    let legacy_state = LegacyState::default();
    let legacy_router = Router::new()
        .route("/mcp", post(legacy_mcp_handler))
        .with_state(legacy_state.clone());
    let (legacy_addr, _legacy_stop) = spawn_router(legacy_router).await;

    // Bind gateway listeners first so public_base_url ports match exact hostnames
    // (127.0.0.1 for UI vs [::1] for MCP — distinct hostnames per Theorem G2!).
    let mcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mcp_addr = mcp_listener.local_addr().unwrap();
    let ui_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_listener.local_addr().unwrap();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();

    let ui_host = format!("127.0.0.1:{}", ui_addr.port());
    let ui_base = format!("http://{ui_host}");
    let mcp_host = format!("[::1]:{}", mcp_addr.port());
    let mcp_base = format!("http://{mcp_host}");

    let toml_str = build_gateway_toml(
        &vault_dir,
        &ui_base,
        &mcp_base,
        &format!("http://{modern_addr}/mcp"),
        &format!("http://{legacy_addr}/mcp"),
        true,
    );
    let cfg = config::parse_config_str(&toml_str).unwrap();
    let (parts, _) = cfg.into_validated_parts(Some(&creds_dir)).unwrap();

    let (vault_client, operator, shutdown_handle) =
        token_vault::open(parts.vault, Some(&creds_dir)).unwrap();
    let auth_server = Arc::new(AuthServer::open(parts.oauth, Some(&creds_dir)).unwrap());
    let static_gate = Arc::new(
        StaticBearerGate::open(
            parts.static_gate.unwrap(),
            &parts.static_routes,
            Some(&creds_dir),
        )
        .unwrap(),
    );

    let (stop_tx, _) = watch::channel(false);
    let mcp_task = tokio::spawn(serve::serve(
        mcp_listener,
        mcp_http::router(
            Arc::clone(&auth_server),
            vault_client.clone(),
            parts.endpoint_upstreams,
            parts.mcp_http,
        ),
        stop_tx.subscribe(),
        serve::HEADER_READ_TIMEOUT,
    ));
    let ui_task = tokio::spawn(serve::serve(
        ui_listener,
        ui::router(operator),
        stop_tx.subscribe(),
        serve::HEADER_READ_TIMEOUT,
    ));
    let proxy_task = tokio::spawn(serve::serve(
        proxy_listener,
        proxy::router(vault_client, static_gate, parts.proxy_route_prefixes),
        stop_tx.subscribe(),
        serve::HEADER_READ_TIMEOUT,
    ));

    // -------------------------------------------------------------------------
    // 1. G4: Unauthenticated POST /mcp -> 401 + RFC 9728 WWW-Authenticate
    // -------------------------------------------------------------------------
    let unauthed = http_req(mcp_addr, "POST", "/mcp", &[], b"{}").await;
    assert_eq!(unauthed.status, 401);
    let www = unauthed.header("www-authenticate").unwrap();
    assert!(
        www.contains(&format!(
            "resource_metadata=\"{mcp_base}/.well-known/oauth-protected-resource/mcp\""
        )),
        "unexpected WWW-Authenticate: {www}"
    );
    assert!(!www.contains("offline_access"));

    // -------------------------------------------------------------------------
    // 2. RFC 9728 Protected Resource Metadata & RFC 8414 AS Metadata
    // -------------------------------------------------------------------------
    let prm = http_req(
        mcp_addr,
        "GET",
        "/.well-known/oauth-protected-resource/mcp",
        &[],
        b"",
    )
    .await;
    assert_eq!(prm.status, 200);
    let prm_json = prm.json();
    assert_eq!(prm_json["resource"], format!("{mcp_base}/mcp"));
    assert_eq!(prm_json["authorization_servers"], json!([mcp_base]));
    assert!(!prm.body_str().contains("offline_access"));

    let asm = http_req(
        mcp_addr,
        "GET",
        "/.well-known/oauth-authorization-server",
        &[],
        b"",
    )
    .await;
    assert_eq!(asm.status, 200);
    let asm_json = asm.json();
    assert_eq!(asm_json["issuer"], mcp_base);
    assert_eq!(
        asm_json["code_challenge_methods_supported"],
        json!(["S256"])
    );
    assert_eq!(
        asm_json["authorization_response_iss_parameter_supported"],
        json!(true)
    );

    // -------------------------------------------------------------------------
    // 3. OAuth 2.1 /authorize: Host/CSRF/CSP guards, RFC 9207 iss, Approve/Deny
    // -------------------------------------------------------------------------
    let resource_mcp = format!("{mcp_base}/mcp");
    let redirect_uri = "https://client.example.com/oauth/callback";
    let auth_query = form_encode(&[
        ("response_type", "code"),
        ("client_id", "demo-client"),
        ("redirect_uri", redirect_uri),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
        ("resource", &resource_mcp),
        ("state", "st-xyz-123"),
    ]);

    // Wrong Host rejected (G5).
    let bad_host = http_req(
        mcp_addr,
        "GET",
        &format!("/authorize?{auth_query}"),
        &[("Host", "evil.example.com")],
        b"",
    )
    .await;
    assert_eq!(bad_host.status, 400);

    // Invalid redirect_uri returns 400 directly with NO Location redirect.
    let bad_redir_q = form_encode(&[
        ("response_type", "code"),
        ("client_id", "demo-client"),
        ("redirect_uri", "https://attacker.example/steal"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
        ("resource", &resource_mcp),
    ]);
    let bad_redir = http_req(
        mcp_addr,
        "GET",
        &format!("/authorize?{bad_redir_q}"),
        &[("Host", &mcp_host)],
        b"",
    )
    .await;
    assert_eq!(bad_redir.status, 400);
    assert!(bad_redir.header("location").is_none());

    // PKCE plain rejected via 303 error redirect carrying exact RFC 9207 `iss` + `state`.
    let plain_pkce_q = form_encode(&[
        ("response_type", "code"),
        ("client_id", "demo-client"),
        ("redirect_uri", redirect_uri),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "plain"),
        ("resource", &resource_mcp),
        ("state", "st-err-1"),
    ]);
    let plain_resp = http_req(
        mcp_addr,
        "GET",
        &format!("/authorize?{plain_pkce_q}"),
        &[("Host", &mcp_host)],
        b"",
    )
    .await;
    assert_eq!(plain_resp.status, 303);
    let err_q = query_map(plain_resp.header("location").unwrap());
    assert_eq!(
        err_q.get("error").map(String::as_str),
        Some("invalid_request")
    );
    assert_eq!(
        err_q.get("iss").map(String::as_str),
        Some(mcp_base.as_str())
    );
    assert_eq!(err_q.get("state").map(String::as_str), Some("st-err-1"));

    // Valid GET /authorize renders zero-JS form with strict CSP + Referrer-Policy (G5).
    let get_auth = http_req(
        mcp_addr,
        "GET",
        &format!("/authorize?{auth_query}"),
        &[("Host", &mcp_host)],
        b"",
    )
    .await;
    assert_eq!(get_auth.status, 200);
    assert!(
        get_auth
            .header("content-security-policy")
            .unwrap()
            .contains("default-src 'none'")
    );
    assert_eq!(get_auth.header("referrer-policy"), Some("same-origin"));
    assert_eq!(get_auth.header("x-frame-options"), Some("DENY"));
    assert!(!get_auth.body_str().contains("<script"));

    // POST /authorize without CSRF headers -> 403 (G5).
    let approve_body = form_encode(&[
        ("response_type", "code"),
        ("client_id", "demo-client"),
        ("redirect_uri", redirect_uri),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
        ("resource", &resource_mcp),
        ("state", "st-xyz-123"),
        ("approve_token", APPROVE_TOKEN),
        ("decision", "approve"),
    ]);
    let no_csrf = http_req(
        mcp_addr,
        "POST",
        "/authorize",
        &[
            ("Host", &mcp_host),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        approve_body.as_bytes(),
    )
    .await;
    assert_eq!(no_csrf.status, 403);

    // POST /authorize with wrong approve token -> 401.
    let bad_tok_body = approve_body.replace(APPROVE_TOKEN, "wrong-approve-token");
    let bad_tok = http_req(
        mcp_addr,
        "POST",
        "/authorize",
        &[
            ("Host", &mcp_host),
            ("Sec-Fetch-Site", "same-origin"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        bad_tok_body.as_bytes(),
    )
    .await;
    assert_eq!(bad_tok.status, 401);

    // POST /authorize with decision=deny -> 303 carrying error=access_denied AND RFC 9207 iss.
    let deny_body = form_encode(&[
        ("response_type", "code"),
        ("client_id", "demo-client"),
        ("redirect_uri", redirect_uri),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
        ("resource", &resource_mcp),
        ("state", "st-deny"),
        ("decision", "deny"),
    ]);
    let deny_resp = http_req(
        mcp_addr,
        "POST",
        "/authorize",
        &[
            ("Host", &mcp_host),
            ("Sec-Fetch-Site", "same-origin"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        deny_body.as_bytes(),
    )
    .await;
    assert_eq!(deny_resp.status, 303);
    let deny_q = query_map(deny_resp.header("location").unwrap());
    assert_eq!(
        deny_q.get("error").map(String::as_str),
        Some("access_denied")
    );
    assert_eq!(
        deny_q.get("iss").map(String::as_str),
        Some(mcp_base.as_str())
    );
    assert_eq!(deny_q.get("state").map(String::as_str), Some("st-deny"));

    // POST /authorize with valid approve_token -> 303 carrying code + state + RFC 9207 iss!
    let ok_auth = http_req(
        mcp_addr,
        "POST",
        "/authorize",
        &[
            ("Host", &mcp_host),
            ("Sec-Fetch-Site", "same-origin"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        approve_body.as_bytes(),
    )
    .await;
    assert_eq!(ok_auth.status, 303);
    let ok_q = query_map(ok_auth.header("location").unwrap());
    assert_eq!(ok_q.get("iss").map(String::as_str), Some(mcp_base.as_str()));
    assert_eq!(ok_q.get("state").map(String::as_str), Some("st-xyz-123"));
    let auth_code = ok_q.get("code").expect("authorization code").clone();

    // -------------------------------------------------------------------------
    // 4. OAuth 2.1 /token: Basic exchange, single-use replay reject, Post refresh
    // -------------------------------------------------------------------------
    let basic_hdr = encode_basic_auth("demo-client", CLIENT_SECRET);
    let tok_form = form_encode(&[
        ("grant_type", "authorization_code"),
        ("code", &auth_code),
        ("redirect_uri", redirect_uri),
        ("code_verifier", PKCE_VERIFIER),
        ("resource", &resource_mcp),
    ]);
    let tok_resp = http_req(
        mcp_addr,
        "POST",
        "/token",
        &[
            ("Authorization", &basic_hdr),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        tok_form.as_bytes(),
    )
    .await;
    assert_eq!(tok_resp.status, 200, "token error: {}", tok_resp.body_str());
    assert_eq!(tok_resp.header("cache-control"), Some("no-store"));
    let tok_json = tok_resp.json();
    let access_token = tok_json["access_token"].as_str().unwrap().to_owned();
    let refresh_token = tok_json["refresh_token"].as_str().unwrap().to_owned();
    assert!(access_token.starts_with("mg_at_v1."));
    assert!(refresh_token.starts_with("mg_rt_v1."));

    // Single-use code replay rejected.
    let replay = http_req(
        mcp_addr,
        "POST",
        "/token",
        &[
            ("Authorization", &basic_hdr),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        tok_form.as_bytes(),
    )
    .await;
    assert_eq!(replay.status, 400);
    assert_eq!(replay.json()["error"], "invalid_grant");

    // Refresh token exchange via client_secret_post.
    let refresh_form = form_encode(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", &refresh_token),
        ("client_id", "demo-client"),
        ("client_secret", CLIENT_SECRET),
        ("resource", &resource_mcp),
    ]);
    let ref_resp = http_req(
        mcp_addr,
        "POST",
        "/token",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        refresh_form.as_bytes(),
    )
    .await;
    assert_eq!(
        ref_resp.status,
        200,
        "refresh failed: {}",
        ref_resp.body_str()
    );
    let access_token_2 = ref_resp.json()["access_token"].as_str().unwrap().to_owned();
    let bearer = format!("Bearer {access_token_2}");

    // -------------------------------------------------------------------------
    // 5. G4 cross-endpoint audience isolation & G5 MCP Origin DNS-rebinding guard
    // -------------------------------------------------------------------------
    let cross_ep = http_req(
        mcp_addr,
        "POST",
        "/mcp-other",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
        ],
        b"{}",
    )
    .await;
    assert_eq!(cross_ep.status, 401);
    assert!(
        cross_ep
            .header("www-authenticate")
            .unwrap()
            .contains("oauth-protected-resource/mcp-other")
    );

    let evil_origin = http_req(
        mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &bearer),
            ("Origin", "https://evil.example"),
            ("Content-Type", "application/json"),
        ],
        b"{}",
    )
    .await;
    assert_eq!(evil_origin.status, 403);

    // -------------------------------------------------------------------------
    // 6. Full MCP 2026-07-28 through real token-vault + mcp-mux
    // -------------------------------------------------------------------------
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": { "name": "e2e-client", "version": "1.0" }
    });

    // 6a. server/discover (with trusted Origin from allowed_origins)
    let disc_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "server/discover",
        "params": { "_meta": meta }
    }))
    .unwrap();
    let disc = http_req(
        mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &bearer),
            ("Origin", "https://trusted-app.example"),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "server/discover"),
        ],
        &disc_body,
    )
    .await;
    assert_eq!(disc.status, 200, "discover failed: {}", disc.body_str());
    let disc_j = disc.json();
    assert_eq!(disc_j["result"]["resultType"], "complete");
    assert_eq!(
        disc_j["result"]["capabilities"]["resources"]["subscribe"],
        true
    );
    assert!(
        disc_j["result"]["capabilities"]["extensions"]["io.modelcontextprotocol/tasks"].is_object()
    );
    assert_eq!(legacy_state.init_count.load(Ordering::Relaxed), 1);

    // 6b. tools/list aggregates modern (2026-07-28) + legacy (2025-11-25)
    let list_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": { "_meta": meta }
    }))
    .unwrap();
    let tools = http_req(
        mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/list"),
        ],
        &list_body,
    )
    .await;
    assert_eq!(tools.status, 200, "tools/list: {}", tools.body_str());
    let tools_json = tools.json();
    let tool_names: Vec<&str> = tools_json["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tool_names,
        vec![
            "legacy__legacy_echo",
            "modern__cal_list",
            "modern__mrtr_tool",
            "modern__task_tool",
        ]
    );

    // 6c. tools/call on modern (Mcp-Name decode + Mcp-Param-* pass-through + embedded URI rewrite)
    let call_modern = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "_meta": meta, "name": "modern__cal_list", "arguments": {} }
    }))
    .unwrap();
    let call_r = http_req(
        mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "modern__cal_list"),
            ("Mcp-Param-Tenant", "acme"),
        ],
        &call_modern,
    )
    .await;
    assert_eq!(
        call_r.status,
        200,
        "tools/call modern: {}",
        call_r.body_str()
    );
    assert_eq!(
        call_r.json()["result"]["content"][1]["resource"]["uri"],
        "mcp://modern/cal://evt-1"
    );
    assert_eq!(
        modern_state.last_tenant_param.lock().unwrap().as_deref(),
        Some("acme")
    );

    // 6d. tools/call on legacy 2025-11-25 upstream (auto resultType="complete" injection)
    let call_legacy = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "_meta": meta, "name": "legacy__legacy_echo", "arguments": {} }
    }))
    .unwrap();
    let call_l = http_req(
        mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "legacy__legacy_echo"),
        ],
        &call_legacy,
    )
    .await;
    assert_eq!(
        call_l.status,
        200,
        "tools/call legacy: {}",
        call_l.body_str()
    );
    let call_lj = call_l.json();
    assert_eq!(call_lj["result"]["resultType"], "complete");
    assert_eq!(call_lj["result"]["content"][0]["text"], "echo-from-legacy");

    // 6e. MRTR (input_required -> retry with inputResponses + requestState)
    let mrtr_1_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": { "_meta": meta, "name": "modern__mrtr_tool", "arguments": {} }
    }))
    .unwrap();
    let mrtr_1 = http_req(
        mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "modern__mrtr_tool"),
        ],
        &mrtr_1_body,
    )
    .await;
    assert_eq!(mrtr_1.status, 200);
    assert_eq!(mrtr_1.header("cache-control"), Some("no-store"));
    let mrtr_1j = mrtr_1.json();
    assert_eq!(mrtr_1j["result"]["resultType"], "input_required");
    assert_eq!(mrtr_1j["result"]["requestState"], "opaque-mrtr-state-1");

    let mrtr_2_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "_meta": meta,
            "name": "modern__mrtr_tool",
            "arguments": {},
            "requestState": "opaque-mrtr-state-1",
            "inputResponses": { "confirm": { "action": "accept" } }
        }
    }))
    .unwrap();
    let mrtr_2 = http_req(
        mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "modern__mrtr_tool"),
        ],
        &mrtr_2_body,
    )
    .await;
    assert_eq!(mrtr_2.status, 200);
    assert_eq!(mrtr_2.header("cache-control"), Some("no-store"));
    assert_eq!(
        mrtr_2.json()["result"]["content"][0]["text"],
        "mrtr-confirmed"
    );

    // 6f. ext-tasks v2 flat result.taskId + tasks/get embedded URI rewrite
    let task_start_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": { "_meta": meta, "name": "modern__task_tool", "arguments": {} }
    }))
    .unwrap();
    let task_start = http_req(
        mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "modern__task_tool"),
        ],
        &task_start_body,
    )
    .await;
    assert_eq!(task_start.status, 200);
    let task_start_j = task_start.json();
    assert_eq!(task_start_j["result"]["resultType"], "task");
    assert_eq!(task_start_j["result"]["taskId"], "modern__t-42");

    let task_get_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tasks/get",
        "params": { "_meta": meta, "taskId": "modern__t-42" }
    }))
    .unwrap();
    let task_get = http_req(
        mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tasks/get"),
        ],
        &task_get_body,
    )
    .await;
    assert_eq!(task_get.status, 200, "tasks/get: {}", task_get.body_str());
    let task_get_j = task_get.json();
    assert_eq!(task_get_j["result"]["taskId"], "modern__t-42");
    assert_eq!(
        task_get_j["result"]["result"]["content"][0]["uri"],
        "mcp://modern/cal://task-out-42"
    );

    // 6g. resources/read (Mcp-Name uses QualifiedUri!)
    let res_read_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "resources/read",
        "params": { "_meta": meta, "uri": "mcp://modern/cal://evt-1" }
    }))
    .unwrap();
    let res_read = http_req(
        mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "resources/read"),
            ("Mcp-Name", "mcp://modern/cal://evt-1"),
        ],
        &res_read_body,
    )
    .await;
    assert_eq!(
        res_read.status,
        200,
        "resources/read: {}",
        res_read.body_str()
    );
    assert_eq!(
        res_read.json()["result"]["contents"][0]["uri"],
        "mcp://modern/cal://evt-1"
    );

    // 6h. prompts/get (Mcp-Name uses QualifiedName + embedded URI rewrite)
    let prompt_get_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "prompts/get",
        "params": { "_meta": meta, "name": "modern__briefing" }
    }))
    .unwrap();
    let prompt_get = http_req(
        mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "prompts/get"),
            ("Mcp-Name", "modern__briefing"),
        ],
        &prompt_get_body,
    )
    .await;
    assert_eq!(
        prompt_get.status,
        200,
        "prompts/get: {}",
        prompt_get.body_str()
    );
    assert_eq!(
        prompt_get.json()["result"]["messages"][0]["content"]["resource"]["uri"],
        "mcp://modern/cal://brief-1"
    );

    // 6i. subscriptions/listen (SSE with acknowledged + rewritten resource notification + completion)
    let sub_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": "sub-1",
        "method": "subscriptions/listen",
        "params": {
            "_meta": meta,
            "notifications": { "resourceSubscriptions": ["mcp://modern/cal://evt-1"] }
        }
    }))
    .unwrap();
    let sub_resp = http_req(
        mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "subscriptions/listen"),
        ],
        &sub_body,
    )
    .await;
    assert_eq!(
        sub_resp.status,
        200,
        "subscriptions/listen: {}",
        sub_resp.body_str()
    );
    assert_eq!(sub_resp.header("x-accel-buffering"), Some("no"));
    let sse_text = sub_resp.body_str();
    assert!(sse_text.contains("notifications/subscriptions/acknowledged"));
    assert!(sse_text.contains("\"io.modelcontextprotocol/subscriptionId\":\"sub-1\""));
    assert!(sse_text.contains("notifications/resources/updated"));
    assert!(sse_text.contains("mcp://modern/cal://evt-1"));

    // -------------------------------------------------------------------------
    // 7. MCP 2025-xx downstream stateless compatibility & G6 >1 MiB body limit
    // -------------------------------------------------------------------------
    let init_2025 = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "old-client", "version": "1.0" }
        }
    }))
    .unwrap();
    let init_r = http_req(
        mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
        ],
        &init_2025,
    )
    .await;
    assert_eq!(init_r.status, 200);
    assert!(init_r.header("mcp-session-id").is_none());
    assert_eq!(
        init_r.json()["result"]["capabilities"]["resources"]["subscribe"],
        false
    );

    let get_mcp = http_req(mcp_addr, "GET", "/mcp", &[("Authorization", &bearer)], b"").await;
    assert_eq!(get_mcp.status, 405);

    // G6: > 1 MiB body rejected with 413 Payload Too Large.
    let huge = vec![b'a'; serve::MAX_BODY_BYTES + 128];
    let too_big = http_req(
        mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        &huge,
    )
    .await;
    assert_eq!(too_big.status, 413);

    // -------------------------------------------------------------------------
    // 8. Operator UI (`ui_listen`): zero-JS login, CSRF, cookie, /api/status, logout
    // -------------------------------------------------------------------------
    let ui_health = http_req(ui_addr, "GET", "/healthz", &[], b"").await;
    assert_eq!(ui_health.status, 200);

    let login_page = http_req(ui_addr, "GET", "/login", &[("Host", &ui_host)], b"").await;
    assert_eq!(login_page.status, 200);
    assert!(
        login_page
            .header("content-security-policy")
            .unwrap()
            .contains("default-src 'none'")
    );
    assert_eq!(login_page.header("referrer-policy"), Some("same-origin"));

    let login_form = form_encode(&[("token", OPERATOR_TOKEN)]);
    let login_no_csrf = http_req(
        ui_addr,
        "POST",
        "/login",
        &[
            ("Host", &ui_host),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        login_form.as_bytes(),
    )
    .await;
    assert_eq!(login_no_csrf.status, 403);

    let login_ok = http_req(
        ui_addr,
        "POST",
        "/login",
        &[
            ("Host", &ui_host),
            ("Sec-Fetch-Site", "same-origin"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        login_form.as_bytes(),
    )
    .await;
    assert_eq!(login_ok.status, 303);
    let session_cookie = login_ok
        .set_cookie_value("gateway_session")
        .expect("gateway_session cookie");
    let cookie_hdr = format!("gateway_session={session_cookie}");

    let dash = http_req(
        ui_addr,
        "GET",
        "/",
        &[("Host", &ui_host), ("Cookie", &cookie_hdr)],
        b"",
    )
    .await;
    assert_eq!(dash.status, 200);
    assert!(dash.body_str().contains("modern_cred"));
    assert!(dash.body_str().contains("legacy_cred"));

    let status_api = http_req(
        ui_addr,
        "GET",
        "/api/status",
        &[
            ("Host", &ui_host),
            ("Authorization", &format!("Bearer {OPERATOR_TOKEN}")),
        ],
        b"",
    )
    .await;
    assert_eq!(status_api.status, 200);
    assert_eq!(
        status_api.json()["credentials"].as_array().unwrap().len(),
        2
    );

    let logout = http_req(
        ui_addr,
        "POST",
        "/logout",
        &[
            ("Host", &ui_host),
            ("Sec-Fetch-Site", "same-origin"),
            ("Cookie", &cookie_hdr),
        ],
        b"",
    )
    .await;
    assert_eq!(logout.status, 303);

    // -------------------------------------------------------------------------
    // 9. Optional `proxy_listen` (StaticBearerGate + VaultClient)
    // -------------------------------------------------------------------------
    // Unauthenticated request to unknown route -> 401 (no route oracle leak).
    let proxy_unauth = http_req(proxy_addr, "GET", "/unknown", &[], b"").await;
    assert_eq!(proxy_unauth.status, 401);
    assert_eq!(proxy_unauth.header("www-authenticate"), Some("Bearer"));

    let proxy_bearer = format!("Bearer {PROXY_CLIENT_TOKEN}");
    // Allowed route `/modern/raw` -> 200 with upstream X-Upstream-Key injected.
    let proxy_ok = http_req(
        proxy_addr,
        "GET",
        "/modern/raw",
        &[("Authorization", &proxy_bearer)],
        b"",
    )
    .await;
    assert_eq!(proxy_ok.status, 200, "proxy ok: {}", proxy_ok.body_str());
    assert_eq!(proxy_ok.json()["proxied"], "modern-ok");

    // Disallowed route `/legacy` -> 403 Forbidden.
    let proxy_forbid = http_req(
        proxy_addr,
        "POST",
        "/legacy",
        &[("Authorization", &proxy_bearer)],
        b"{}",
    )
    .await;
    assert_eq!(proxy_forbid.status, 403);

    // Authenticated unknown route -> 404 Not Found.
    let proxy_404 = http_req(
        proxy_addr,
        "GET",
        "/unknown",
        &[("Authorization", &proxy_bearer)],
        b"",
    )
    .await;
    assert_eq!(proxy_404.status, 404);

    // Graceful shutdown of all listeners & vault drain.
    let _ = stop_tx.send(true);
    mcp_task.await.unwrap().unwrap();
    ui_task.await.unwrap().unwrap();
    proxy_task.await.unwrap().unwrap();
    shutdown_handle
        .drain(std::time::Duration::from_secs(5))
        .await;
}

// -----------------------------------------------------------------------------
// Test 3: HTTPS /authorize CSP allows RFC 8252 loopback HTTP redirects
// -----------------------------------------------------------------------------

#[tokio::test]
async fn e2e_https_authorize_csp_allows_loopback_http_redirects() {
    let tmp = TempDir::new().unwrap();
    let vault_dir = tmp.path().join("vault");
    let creds_dir = tmp.path().join("creds");
    write_creds(&creds_dir);

    let toml_str = format!(
        r#"
[server]
mcp_listen = "127.0.0.1:0"
ui_listen = "127.0.0.1:0"

[storage]
dir = "{vault}"
key_file = "storage.key"

[ui]
public_base_url = "https://admin.example.com"
operator_token_file = "operator.token"

[credentials.modern_cred]
type = "static"
token_file = "modern.key"

[routes."/modern"]
credential = "modern_cred"
upstream = "https://modern.example.com/mcp"

[mcp]
public_base_url = "https://mcp.example.com"
signing_key_file = "mcp_signing.key"
approve_token_file = "mcp_approve.token"

[mcp.clients.cli]
client_id = "local-cli"
client_secret_file = "client.secret"
redirect_uri_prefixes = [
    "https://client.example.com/oauth/callback",
    "http://127.0.0.1:43210/cb",
    "http://[::1]:43210/cb",
]

[mcp.endpoints.default]
path = "/mcp"
clients = ["cli"]
[mcp.endpoints.default.upstreams]
modern = "/modern"
"#,
        vault = vault_dir.display(),
    );

    let cfg = config::parse_config_str(&toml_str).unwrap();
    let (parts, _) = cfg.into_validated_parts(Some(&creds_dir)).unwrap();
    let (vault_client, _operator, shutdown_handle) =
        token_vault::open(parts.vault, Some(&creds_dir)).unwrap();
    let auth_server = Arc::new(AuthServer::open(parts.oauth, Some(&creds_dir)).unwrap());

    let mcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mcp_addr = mcp_listener.local_addr().unwrap();
    let (stop_tx, _) = watch::channel(false);
    let mcp_task = tokio::spawn(serve::serve(
        mcp_listener,
        mcp_http::router(
            auth_server,
            vault_client,
            parts.endpoint_upstreams,
            parts.mcp_http,
        ),
        stop_tx.subscribe(),
        serve::HEADER_READ_TIMEOUT,
    ));

    let cases = [
        (
            "https://client.example.com/oauth/callback",
            "form-action 'self' https://client.example.com;",
        ),
        (
            "http://127.0.0.1:43210/cb",
            "form-action 'self' http://127.0.0.1:43210;",
        ),
        ("http://[::1]:43210/cb", "form-action 'self' http:;"),
    ];

    for (redir, expected_form_action) in cases {
        let q = form_encode(&[
            ("response_type", "code"),
            ("client_id", "local-cli"),
            ("redirect_uri", redir),
            ("code_challenge", PKCE_CHALLENGE),
            ("code_challenge_method", "S256"),
            ("resource", "https://mcp.example.com/mcp"),
            ("state", "st-csp"),
        ]);
        let resp = http_req(
            mcp_addr,
            "GET",
            &format!("/authorize?{q}"),
            &[("Host", "mcp.example.com")],
            b"",
        )
        .await;
        assert_eq!(resp.status, 200);
        let csp = resp.header("content-security-policy").unwrap();
        assert!(csp.contains("default-src 'none';"), "csp={csp}");
        assert!(
            csp.contains(expected_form_action),
            "expected `{expected_form_action}` for `{redir}`, got `{csp}`"
        );
        assert_eq!(resp.header("referrer-policy"), Some("same-origin"));
    }

    // Wrong approve_token (401 re-render) must ALSO keep the loopback form-action CSP.
    let bad_post = form_encode(&[
        ("response_type", "code"),
        ("client_id", "local-cli"),
        ("redirect_uri", "http://127.0.0.1:43210/cb"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
        ("resource", "https://mcp.example.com/mcp"),
        ("state", "st-csp"),
        ("approve_token", "wrong-token"),
        ("decision", "approve"),
    ]);
    let retry_resp = http_req(
        mcp_addr,
        "POST",
        "/authorize",
        &[
            ("Host", "mcp.example.com"),
            ("Sec-Fetch-Site", "same-origin"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        bad_post.as_bytes(),
    )
    .await;
    assert_eq!(retry_resp.status, 401);
    assert!(
        retry_resp
            .header("content-security-policy")
            .unwrap()
            .contains("form-action 'self' http://127.0.0.1:43210;")
    );

    // Valid approval redirects 303 to loopback HTTP callback with RFC 9207 iss.
    let ok_post = bad_post.replace("wrong-token", APPROVE_TOKEN);
    let ok_resp = http_req(
        mcp_addr,
        "POST",
        "/authorize",
        &[
            ("Host", "mcp.example.com"),
            ("Sec-Fetch-Site", "same-origin"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        ok_post.as_bytes(),
    )
    .await;
    assert_eq!(ok_resp.status, 303);
    let loc = ok_resp.header("location").unwrap();
    assert!(loc.starts_with("http://127.0.0.1:43210/cb?"));
    let q = query_map(loc);
    assert_eq!(
        q.get("iss").map(String::as_str),
        Some("https://mcp.example.com")
    );
    assert!(q.contains_key("code"));

    let _ = stop_tx.send(true);
    mcp_task.await.unwrap().unwrap();
    shutdown_handle
        .drain(std::time::Duration::from_secs(5))
        .await;
}

// -----------------------------------------------------------------------------
// Test 4: Multi-segment RFC 9728 path-inserted metadata & single-endpoint fallback
// -----------------------------------------------------------------------------

#[tokio::test]
async fn e2e_rfc9728_multisegment_and_root_fallback() {
    let tmp = TempDir::new().unwrap();
    let vault_dir = tmp.path().join("vault");
    let creds_dir = tmp.path().join("creds");
    write_creds(&creds_dir);

    let mcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mcp_addr = mcp_listener.local_addr().unwrap();
    let mcp_base = format!("http://[::1]:{}", mcp_addr.port());

    let toml_str = format!(
        r#"
[server]
mcp_listen = "127.0.0.1:0"
ui_listen = "127.0.0.1:0"

[storage]
dir = "{vault}"
key_file = "storage.key"

[ui]
public_base_url = "http://127.0.0.1:18092"
operator_token_file = "operator.token"

[credentials.modern_cred]
type = "static"
token_file = "modern.key"

[routes."/modern"]
credential = "modern_cred"
upstream = "https://modern.example.com/mcp"

[mcp]
public_base_url = "{mcp_base}"
signing_key_file = "mcp_signing.key"
approve_token_file = "mcp_approve.token"

[mcp.clients.demo]
client_id = "demo-client"
client_secret_file = "client.secret"
redirect_uri_prefixes = ["https://client.example.com/oauth/callback"]

[mcp.endpoints.personal]
path = "/mcp/personal"
clients = ["demo"]
[mcp.endpoints.personal.upstreams]
modern = "/modern"
"#,
        vault = vault_dir.display(),
    );

    let cfg = config::parse_config_str(&toml_str).unwrap();
    let (parts, _) = cfg.into_validated_parts(Some(&creds_dir)).unwrap();
    let (vault_client, _operator, shutdown_handle) =
        token_vault::open(parts.vault, Some(&creds_dir)).unwrap();
    let auth_server = Arc::new(AuthServer::open(parts.oauth, Some(&creds_dir)).unwrap());

    let (stop_tx, _) = watch::channel(false);
    let mcp_task = tokio::spawn(serve::serve(
        mcp_listener,
        mcp_http::router(
            auth_server,
            vault_client,
            parts.endpoint_upstreams,
            parts.mcp_http,
        ),
        stop_tx.subscribe(),
        serve::HEADER_READ_TIMEOUT,
    ));

    // Unauthenticated POST /mcp/personal -> 401 pointing to exact path-inserted metadata URL.
    let unauthed = http_req(mcp_addr, "POST", "/mcp/personal", &[], b"{}").await;
    assert_eq!(unauthed.status, 401);
    let expected_meta_url = format!("{mcp_base}/.well-known/oauth-protected-resource/mcp/personal");
    let www = unauthed.header("www-authenticate").unwrap();
    assert!(
        www.contains(&format!("resource_metadata=\"{expected_meta_url}\"")),
        "unexpected WWW-Authenticate: {www}"
    );
    assert!(!www.contains("offline_access"));

    // Path-inserted multi-segment RFC 9728 metadata returns exact canonical resource.
    let prm = http_req(
        mcp_addr,
        "GET",
        "/.well-known/oauth-protected-resource/mcp/personal",
        &[],
        b"",
    )
    .await;
    assert_eq!(prm.status, 200);
    let prm_j = prm.json();
    assert_eq!(prm_j["resource"], format!("{mcp_base}/mcp/personal"));
    assert_eq!(prm_j["authorization_servers"], json!([mcp_base]));
    assert!(!prm.body_str().contains("offline_access"));

    // Single-endpoint root fallback `/.well-known/oauth-protected-resource` resolves cleanly.
    let root_prm = http_req(
        mcp_addr,
        "GET",
        "/.well-known/oauth-protected-resource",
        &[],
        b"",
    )
    .await;
    assert_eq!(root_prm.status, 200);
    assert_eq!(root_prm.json(), prm_j);

    // Unknown path under well-known returns 404.
    let unknown_prm = http_req(
        mcp_addr,
        "GET",
        "/.well-known/oauth-protected-resource/mcp/other",
        &[],
        b"",
    )
    .await;
    assert_eq!(unknown_prm.status, 404);

    let _ = stop_tx.send(true);
    mcp_task.await.unwrap().unwrap();
    shutdown_handle
        .drain(std::time::Duration::from_secs(5))
        .await;
}
