//! Category (C) Cross-Crate End-to-End Integration Tests (`docs/design.ja.md` §7(C)).
//!
//! Exercises the real HTTP/1.1 wire protocol (`serve::serve`, `mcp_http::router`, `ui::router`),
//! real `token-vault` OBV1 AEAD vault & dual permit pools, real `gateway-auth` stateless TV-Login
//! & Token v2, real `mcp-mux` (`2026-07-28` + `compat2025/`), and real `mcp-gateway` CLI binary
//! without importing any outbound TLS/HTTP client or crypto crate.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use bytes::Bytes;
use mcp_gateway::{config, mcp_http, serve, state, ui};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify, mpsc, watch};

// Secret fixtures (>= 32 bytes for all tokens/secrets, 64 hex chars for 32-byte keys).
const VAULT_KEY_HEX: &str = "abababababababababababababababababababababababababababababababab";
const SIGNING_KEY_V1_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const SIGNING_KEY_V2_HEX: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const OPERATOR_TOKEN: &str = "operator-secret-token-0123456789abcdef";
const CLIENT_SECRET: &str = "mcp-client-secret-0123456789abcdef0123";
const UPSTREAM_MODERN_KEY: &str = "real-upstream-modern-api-key-987654321";
const UPSTREAM_LEGACY_BEARER: &str = "real-upstream-legacy-bearer-token-12345";

// RFC 7636 Appendix B exact S256 test vector (zero crypto crates in mcp-gateway).
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

const UI_HOST: &str = "admin.example.com";
const UI_ORIGIN: &str = "https://admin.example.com";
const MCP_HOST: &str = "mcp.example.com";
const MCP_ORIGIN: &str = "https://mcp.example.com";
const REDIRECT_URI: &str = "https://client.example.com/oauth/callback";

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
        ("signing_v1.key", SIGNING_KEY_V1_HEX),
        ("signing_v2.key", SIGNING_KEY_V2_HEX),
        ("client.secret", CLIENT_SECRET),
        ("modern.key", UPSTREAM_MODERN_KEY),
        ("legacy.token", UPSTREAM_LEGACY_BEARER),
    ] {
        let path = dir.join(name);
        std::fs::write(&path, val).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
}

// -----------------------------------------------------------------------------
// Minimal raw HTTP/1.1 wire client (zero outbound HTTP/TLS client crates)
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

    fn set_cookie_header(&self, cookie_name: &str) -> Option<&str> {
        self.all_headers("set-cookie").into_iter().find(|hdr| {
            hdr.split(';')
                .next()
                .and_then(|kv| kv.split_once('='))
                .is_some_and(|(k, _)| k.trim() == cookie_name)
        })
    }

    fn set_cookie_pair(&self) -> Option<(String, String)> {
        self.all_headers("set-cookie").into_iter().find_map(|hdr| {
            let (name, val) = hdr.split(';').next()?.split_once('=')?;
            Some((name.trim().to_owned(), val.trim().to_owned()))
        })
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
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!("invalid json body ({e}): {}", self.body_str());
        })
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

/// Opens a streaming HTTP/1.1 SSE connection and reads the status line + headers, returning
/// a buffered reader positioned at the start of the chunked/raw SSE body.
async fn open_sse_stream(
    addr: SocketAddr,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, BufReader<TcpStream>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let has_host = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
    let mut wire = format!("POST {path} HTTP/1.1\r\n");
    if !has_host {
        wire.push_str(&format!("Host: {addr}\r\n"));
    }
    wire.push_str("Connection: close\r\n");
    wire.push_str(&format!("Content-Length: {}\r\n", body.len()));
    for (k, v) in headers {
        wire.push_str(&format!("{k}: {v}\r\n"));
    }
    wire.push_str("\r\n");
    stream.write_all(wire.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
    }
    (status, reader)
}

/// Reads lines from an SSE stream until a `data: <json>` line is found, returning the parsed JSON.
async fn read_next_sse_json(reader: &mut BufReader<TcpStream>, timeout: Duration) -> Option<Value> {
    tokio::time::timeout(timeout, async {
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.unwrap();
            if n == 0 {
                return None;
            }
            let trimmed = line.trim();
            if let Some(payload) = trimmed.strip_prefix("data:") {
                let json_str = payload.trim();
                if let Ok(v) = serde_json::from_str::<Value>(json_str) {
                    return Some(v);
                }
            }
        }
    })
    .await
    .expect("timed out waiting for SSE data frame")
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

/// Extracts the 50-bit confirmation code `XXXXX-XXXXX` rendered inside `<div class="code-box">...</div>`.
fn extract_confirmation_code(html: &str) -> String {
    let marker = "class=\"code-box\">";
    let start = html.find(marker).expect("code-box in poll HTML") + marker.len();
    let end = html[start..].find("</div>").expect("closing code-box div");
    html[start..start + end].trim().to_owned()
}

// -----------------------------------------------------------------------------
// Gateway Test Harness
// -----------------------------------------------------------------------------

struct RunningGateway {
    mcp_addr: SocketAddr,
    ui_addr: SocketAddr,
    tx: watch::Sender<bool>,
    mcp_task: tokio::task::JoinHandle<std::io::Result<()>>,
    ui_task: tokio::task::JoinHandle<std::io::Result<()>>,
    runtime: Arc<state::GatewayRuntimeState>,
    shutdown_handle: token_vault::ShutdownHandle,
}

impl RunningGateway {
    async fn start(toml_str: &str, creds_dir: &Path) -> Self {
        let cfg = config::parse_config_str(toml_str).expect("valid gateway TOML");
        let (parts, _) = cfg
            .into_validated_parts(Some(creds_dir))
            .expect("valid gateway parts");
        let header_timeout = Duration::from_secs(parts.server.header_read_timeout_secs);
        let max_mcp = parts.server.max_mcp_connections;
        let max_ui = parts.server.max_ui_connections;

        let (snapshot, runtime, shutdown_handle) =
            state::open_gateway(parts, Some(creds_dir), state::unix_now()).expect("open gateway");

        let mcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mcp_addr = mcp_listener.local_addr().unwrap();
        let ui_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ui_addr = ui_listener.local_addr().unwrap();

        let (tx, _) = watch::channel(false);
        let mcp_router = mcp_http::router(Arc::clone(&snapshot), Arc::clone(&runtime));
        let ui_router = ui::router(Arc::clone(&snapshot), Arc::clone(&runtime));

        let mcp_task = tokio::spawn(serve::serve(
            mcp_listener,
            mcp_router,
            tx.subscribe(),
            header_timeout,
            max_mcp,
        ));
        let ui_task = tokio::spawn(serve::serve(
            ui_listener,
            ui_router,
            tx.subscribe(),
            header_timeout,
            max_ui,
        ));

        Self {
            mcp_addr,
            ui_addr,
            tx,
            mcp_task,
            ui_task,
            runtime,
            shutdown_handle,
        }
    }

    async fn stop(self) {
        self.runtime.trigger_shutdown();
        let _ = self.tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            let _ = tokio::join!(self.mcp_task, self.ui_task);
        })
        .await;
        self.shutdown_handle.drain(Duration::from_secs(5)).await;
    }

    /// Logs in to the private Admin UI and returns the `__Host-mcpgw_session` cookie value.
    async fn login_admin(&self) -> String {
        let body = form_encode(&[("token", OPERATOR_TOKEN)]);
        let resp = http_req(
            self.ui_addr,
            "POST",
            "/login",
            &[
                ("Host", UI_HOST),
                ("Sec-Fetch-Site", "same-origin"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body.as_bytes(),
        )
        .await;
        assert_eq!(resp.status, 303, "admin login should redirect");
        resp.set_cookie_value("__Host-mcpgw_session")
            .expect("__Host-mcpgw_session cookie")
    }

    /// Executes a complete TV-Login + Admin approval + `/token` exchange and returns `(at, rt)`.
    async fn authorize_and_mint_tokens(
        &self,
        admin_session: &str,
        client_id: &str,
        endpoint: &str,
        resource: &str,
    ) -> (String, String) {
        let auth_query = form_encode(&[
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", REDIRECT_URI),
            ("code_challenge", PKCE_CHALLENGE),
            ("code_challenge_method", "S256"),
            ("resource", resource),
            ("state", "s-auto"),
        ]);
        let r1 = http_req(
            self.mcp_addr,
            "GET",
            &format!("/authorize?{auth_query}"),
            &[("Host", MCP_HOST)],
            b"",
        )
        .await;
        assert_eq!(r1.status, 303, "GET /authorize: {}", r1.body_str());
        let (cookie_name, cookie_val) = r1.set_cookie_pair().expect("flow cookie");
        let poll_path = r1.header("location").expect("poll location").to_owned();
        let flow_token = poll_path.split_once("?f=").expect("poll ?f=").1.to_owned();
        let cookie_hdr = format!("{cookie_name}={cookie_val}");

        let r2 = http_req(
            self.mcp_addr,
            "GET",
            &poll_path,
            &[("Host", MCP_HOST), ("Cookie", &cookie_hdr)],
            b"",
        )
        .await;
        assert_eq!(r2.status, 200);
        let code_display = extract_confirmation_code(r2.body_str());

        let ui_cookie = format!("__Host-mcpgw_session={admin_session}");
        let approve_body = form_encode(&[
            ("code", &code_display),
            ("client_id", client_id),
            ("endpoint", endpoint),
        ]);
        let r3 = http_req(
            self.ui_addr,
            "POST",
            "/approvals",
            &[
                ("Host", UI_HOST),
                ("Cookie", &ui_cookie),
                ("Sec-Fetch-Site", "same-origin"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            approve_body.as_bytes(),
        )
        .await;
        assert_eq!(r3.status, 303, "approve failed: {}", r3.body_str());

        let cont_body = form_encode(&[("f", &flow_token), ("action", "continue")]);
        let r4 = http_req(
            self.mcp_addr,
            "POST",
            "/authorize/poll",
            &[
                ("Host", MCP_HOST),
                ("Cookie", &cookie_hdr),
                ("Sec-Fetch-Site", "same-origin"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            cont_body.as_bytes(),
        )
        .await;
        assert_eq!(r4.status, 303, "continue failed: {}", r4.body_str());
        let redir = r4.header("location").expect("redirect location");
        let q = query_map(redir);
        let auth_code = q.get("code").expect("code in redirect").clone();

        let tok_body = form_encode(&[
            ("grant_type", "authorization_code"),
            ("code", &auth_code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", PKCE_VERIFIER),
        ]);
        let basic = encode_basic_auth(client_id, CLIENT_SECRET);
        let r5 = http_req(
            self.mcp_addr,
            "POST",
            "/token",
            &[
                ("Host", MCP_HOST),
                ("Authorization", &basic),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            tok_body.as_bytes(),
        )
        .await;
        assert_eq!(r5.status, 200, "token exchange failed: {}", r5.body_str());
        let j = r5.json();
        (
            j["access_token"].as_str().unwrap().to_owned(),
            j["refresh_token"].as_str().unwrap().to_owned(),
        )
    }
}

async fn spawn_mock_router(router: Router) -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(serve::serve(
        listener,
        router,
        rx,
        serve::HEADER_READ_TIMEOUT,
        64,
    ));
    (addr, tx)
}

// -----------------------------------------------------------------------------
// Mock Upstreams: 2026-07-28 Modern + 2025-11-25 Legacy
// -----------------------------------------------------------------------------

async fn modern_mcp_handler(headers: HeaderMap, body: Bytes) -> Response {
    let key_ok =
        headers.get("x-upstream-key").and_then(|v| v.to_str().ok()) == Some(UPSTREAM_MODERN_KEY);
    if !key_ok || headers.contains_key(header::AUTHORIZATION) {
        return (StatusCode::UNAUTHORIZED, "bad upstream auth").into_response();
    }

    let req: Value = serde_json::from_slice(&body).unwrap();
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req["method"].as_str().unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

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
                        "prompts": { "listChanged": true }
                    },
                    "instructions": "Modern calendar upstream.",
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
                        { "name": "cal_list", "description": "List events", "inputSchema": { "type": "object" } }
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
            assert_eq!(
                headers.get("mcp-name").and_then(|v| v.to_str().ok()),
                Some(name)
            );
            (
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
                .into_response()
        }

        "resources/read" => {
            assert_eq!(params["uri"], "cal://evt-1");
            assert_eq!(
                headers.get("mcp-name").and_then(|v| v.to_str().ok()),
                Some("cal://evt-1")
            );
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_string(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resultType": "complete",
                        "contents": [{ "uri": "cal://evt-1", "text": "Daily standup at 10:00" }]
                    }
                }))
                .unwrap(),
            )
                .into_response()
        }

        "subscriptions/listen" => {
            // Send ack frame immediately, then stay quietly open until downstream drops or expires.
            let ack = json!({
                "jsonrpc": "2.0",
                "method": "notifications/subscriptions/acknowledged",
                "params": {
                    "_meta": { "io.modelcontextprotocol/subscriptionId": id },
                    "notifications": {
                        "toolsListChanged": true
                    }
                }
            });
            let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
            let _ = tx.try_send(Ok(Bytes::from(format!("data: {ack}\n\n"))));
            tokio::spawn(async move {
                let _hold = tx;
                tokio::time::sleep(Duration::from_secs(60)).await;
            });
            let stream = async_stream_body(rx);
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "text/event-stream"),
                    (header::HeaderName::from_static("x-accel-buffering"), "no"),
                ],
                stream,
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

/// Minimal `http_body::Body` wrapper over an `mpsc::Receiver` (avoids pulling `futures` / `async-stream`).
fn async_stream_body(rx: mpsc::Receiver<Result<Bytes, std::io::Error>>) -> Body {
    struct ChanBody(mpsc::Receiver<Result<Bytes, std::io::Error>>);
    impl http_body::Body for ChanBody {
        type Data = Bytes;
        type Error = std::io::Error;
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, std::io::Error>>> {
            self.0
                .poll_recv(cx)
                .map(|opt| opt.map(|res| res.map(http_body::Frame::data)))
        }
    }
    Body::new(ChanBody(rx))
}

async fn legacy_mcp_handler(headers: HeaderMap, body: Bytes) -> Response {
    let expected_auth = format!("Bearer {UPSTREAM_LEGACY_BEARER}");
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        != Some(expected_auth.as_str())
    {
        return (StatusCode::UNAUTHORIZED, "bad legacy auth").into_response();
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
                "error": { "code": -32601, "message": "not found" }
            }))
            .unwrap(),
        )
            .into_response(),
        "initialize" => {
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
                            { "name": "legacy_echo", "description": "Legacy echo", "inputSchema": { "type": "object" } }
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
                "error": { "code": -32601, "message": format!("unknown {other}") }
            }))
            .unwrap(),
        )
            .into_response(),
    }
}

fn base_gateway_toml(vault_dir: &Path, modern_url: &str, legacy_url: &str) -> String {
    format!(
        r#"
[server]
mcp_listen = "127.0.0.1:0"
ui_listen = "127.0.0.1:0"
max_concurrent_rpc = 16
max_concurrent_streams = 64

[storage]
dir = "{vault}"
vault_key_file = "storage.key"

[ui]
public_base_url = "{UI_ORIGIN}"
title = "Gateway Admin"
operator_token_file = "operator.token"

[mcp]
public_base_url = "{MCP_ORIGIN}"
signing_key_file = "signing_v1.key"
access_token_ttl_secs = 3600
refresh_token_ttl_secs = 86400
max_grant_lifetime_secs = 86400
allowed_origins = ["https://trusted-app.example"]

[credentials.modern-cred]
type = "static"
token_file = "modern.key"
header = "x-upstream-key"
prefix = ""

[credentials.legacy-cred]
type = "static"
token_file = "legacy.token"

[upstreams.modern]
url = "{modern_url}"
credential = "modern-cred"
protocol = "auto"

[upstreams.legacy]
url = "{legacy_url}"
credential = "legacy-cred"
protocol = "auto"

[clients.assistant]
client_secret_file = "client.secret"
redirect_uris = ["{REDIRECT_URI}"]

[endpoints.default]
path = "/mcp"
upstreams = ["modern", "legacy"]
clients = ["assistant"]
max_concurrent_subscriptions = 16
"#,
        vault = vault_dir.display(),
    )
}

fn mcp_2026_envelope(id: Value, method: &str, mut params: Value) -> Vec<u8> {
    params.as_object_mut().unwrap().insert(
        "_meta".to_owned(),
        json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}
        }),
    );
    serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params
    }))
    .unwrap()
}

// =============================================================================
// E2E 1: Full TV-Login with 2 parallel flows + prefetch immunity + non-destructive
//        unknown flow_id + Admin UI approval -> POST [Complete Authorization] (action=continue) -> /token -> /mcp
// =============================================================================

#[tokio::test]
async fn e2e_tv_login_parallel_flows_prefetch_immunity_and_full_mcp_flow() {
    let tmp = TempDir::new().unwrap();
    let creds_dir = tmp.path().join("creds");
    let vault_dir = tmp.path().join("vault");
    write_creds(&creds_dir);

    let (modern_addr, _m_tx) =
        spawn_mock_router(Router::new().route("/mcp", post(modern_mcp_handler))).await;
    let (legacy_addr, _l_tx) =
        spawn_mock_router(Router::new().route("/mcp", post(legacy_mcp_handler))).await;

    let toml = base_gateway_toml(
        &vault_dir,
        &format!("http://{modern_addr}/mcp"),
        &format!("http://{legacy_addr}/mcp"),
    );
    let gw = RunningGateway::start(&toml, &creds_dir).await;

    // RFC 8414 & RFC 9728 metadata
    let as_meta = http_req(
        gw.mcp_addr,
        "GET",
        "/.well-known/oauth-authorization-server",
        &[("Host", MCP_HOST)],
        b"",
    )
    .await;
    assert_eq!(as_meta.status, 200);
    assert_eq!(
        as_meta.json()["authorization_response_iss_parameter_supported"],
        json!(true)
    );

    let pr_meta = http_req(
        gw.mcp_addr,
        "GET",
        "/.well-known/oauth-protected-resource/mcp",
        &[("Host", MCP_HOST)],
        b"",
    )
    .await;
    assert_eq!(pr_meta.status, 200);
    assert_eq!(
        pr_meta.json()["resource"],
        json!("https://mcp.example.com/mcp")
    );
    assert!(
        !pr_meta.body_str().contains("offline_access"),
        "RFC 9728 metadata must not emit offline_access"
    );

    // Start 2 parallel flows in the SAME browser!
    let mk_auth_path = |st: &str| {
        let q = form_encode(&[
            ("response_type", "code"),
            ("client_id", "assistant"),
            ("redirect_uri", REDIRECT_URI),
            ("code_challenge", PKCE_CHALLENGE),
            ("code_challenge_method", "S256"),
            ("resource", "https://mcp.example.com/mcp"),
            ("state", st),
            ("scope", "untrusted-freeform-scope-string"),
        ]);
        format!("/authorize?{q}")
    };

    let f1 = http_req(
        gw.mcp_addr,
        "GET",
        &mk_auth_path("st-1"),
        &[("Host", MCP_HOST)],
        b"",
    )
    .await;
    assert_eq!(f1.status, 303);
    assert_eq!(f1.header("referrer-policy"), Some("no-referrer"));
    let (c1_name, c1_val) = f1.set_cookie_pair().expect("flow 1 cookie");
    let c1_hdr = f1.set_cookie_header(&c1_name).unwrap();
    assert!(c1_name.starts_with("__Host-mcpgw_flow."));
    assert!(c1_hdr.contains("Path=/"));
    assert!(c1_hdr.contains("HttpOnly"));
    assert!(c1_hdr.contains("SameSite=Lax"));
    assert!(c1_hdr.contains("Secure"));
    let poll1_loc = f1.header("location").unwrap().to_owned();
    let tok1 = poll1_loc.split_once("?f=").unwrap().1.to_owned();

    let f2 = http_req(
        gw.mcp_addr,
        "GET",
        &mk_auth_path("st-2"),
        &[("Host", MCP_HOST)],
        b"",
    )
    .await;
    assert_eq!(f2.status, 303);
    let (c2_name, c2_val) = f2.set_cookie_pair().expect("flow 2 cookie");
    assert!(c2_name.starts_with("__Host-mcpgw_flow."));
    assert_ne!(
        c1_name, c2_name,
        "parallel flows must use distinct per-flow cookies"
    );
    let poll2_loc = f2.header("location").unwrap().to_owned();
    let tok2 = poll2_loc.split_once("?f=").unwrap().1.to_owned();

    // Browser jar holding BOTH cookies simultaneously.
    let both_cookies = format!("{c1_name}={c1_val}; {c2_name}={c2_val}");

    // Unknown/invalid flow_id MUST NOT delete or touch ANY cookie!
    let bad_poll = http_req(
        gw.mcp_addr,
        "GET",
        "/authorize/poll?f=mg_flow_v1.bogus.sig",
        &[("Host", MCP_HOST), ("Cookie", &both_cookies)],
        b"",
    )
    .await;
    assert_eq!(bad_poll.status, 400);
    assert!(
        bad_poll.all_headers("set-cookie").is_empty(),
        "unknown flow_id must never emit Set-Cookie"
    );

    // Wrong cookie (only flow 2 cookie sent for flow 1) MUST NOT delete ANY cookie!
    let wrong_cookie = format!("{c2_name}={c2_val}");
    let mismatch_poll = http_req(
        gw.mcp_addr,
        "GET",
        &poll1_loc,
        &[("Host", MCP_HOST), ("Cookie", &wrong_cookie)],
        b"",
    )
    .await;
    assert_eq!(mismatch_poll.status, 403);
    assert!(
        mismatch_poll.all_headers("set-cookie").is_empty(),
        "cookie mismatch must never emit Set-Cookie"
    );

    // Legitimate GET /authorize/poll for Flow 1 shows waiting HTML + 50-bit confirmation code
    // AND includes explicit `?f=<flow_token>` in `<meta http-equiv="refresh">`.
    let wait1 = http_req(
        gw.mcp_addr,
        "GET",
        &poll1_loc,
        &[("Host", MCP_HOST), ("Cookie", &both_cookies)],
        b"",
    )
    .await;
    assert_eq!(wait1.status, 200);
    assert_eq!(wait1.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(wait1.header("x-frame-options"), Some("DENY"));
    assert_eq!(wait1.header("cache-control"), Some("no-store"));
    let expected_meta = format!("content=\"3;url={poll1_loc}\"");
    assert!(
        wait1.body_str().contains("http-equiv=\"refresh\"")
            && wait1.body_str().contains(&expected_meta),
        "pending GET must refresh to exact poll URL with ?f=, got: {}",
        wait1.body_str()
    );
    let code1 = extract_confirmation_code(wait1.body_str());
    assert_eq!(code1.len(), 11);
    assert_eq!(&code1[5..6], "-");

    // SEC-I10: Clicking POST [Complete Authorization] early (while still pending) MUST re-render
    // the pending page WITH explicit `?f=<flow_token>` in `<meta http-equiv="refresh">`!
    let early_body = form_encode(&[("f", &tok1), ("action", "continue")]);
    let early_resp = http_req(
        gw.mcp_addr,
        "POST",
        "/authorize/poll",
        &[
            ("Host", MCP_HOST),
            ("Cookie", &both_cookies),
            ("Sec-Fetch-Site", "same-origin"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        early_body.as_bytes(),
    )
    .await;
    assert_eq!(early_resp.status, 200);
    assert!(early_resp.all_headers("set-cookie").is_empty());
    assert!(
        early_resp.body_str().contains(&expected_meta),
        "early POST pending re-render must include ?f= in meta-refresh, got: {}",
        early_resp.body_str()
    );

    // Admin UI login & verify zero freeform scope/state leakage.
    let admin_sess = gw.login_admin().await;
    let ui_cookie = format!("__Host-mcpgw_session={admin_sess}");
    let dash = http_req(
        gw.ui_addr,
        "GET",
        "/",
        &[("Host", UI_HOST), ("Cookie", &ui_cookie)],
        b"",
    )
    .await;
    assert_eq!(dash.status, 200);
    assert!(dash.body_str().contains("Pending: 0 / 16"));
    assert!(!dash.body_str().contains("untrusted-freeform-scope-string"));
    assert!(!dash.body_str().contains("st-1"));

    // Approve code1 in Admin UI.
    let approve_body = form_encode(&[
        ("code", &code1),
        ("client_id", "assistant"),
        ("endpoint", "default"),
    ]);
    let app_resp = http_req(
        gw.ui_addr,
        "POST",
        "/approvals",
        &[
            ("Host", UI_HOST),
            ("Cookie", &ui_cookie),
            ("Sec-Fetch-Site", "same-origin"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        approve_body.as_bytes(),
    )
    .await;
    assert_eq!(app_resp.status, 303);

    // SEC-L03: Normal GET /authorize/poll after approval MUST be strictly read-only!
    // It must NOT consume the approval, must NOT emit Set-Cookie, must NOT redirect,
    // and must render the prominent POST [Complete Authorization] button (with no meta-refresh).
    let approved_get = http_req(
        gw.mcp_addr,
        "GET",
        &poll1_loc,
        &[("Host", MCP_HOST), ("Cookie", &both_cookies)],
        b"",
    )
    .await;
    assert_eq!(
        approved_get.status, 200,
        "normal GET after approval must NOT consume or redirect"
    );
    assert!(approved_get.all_headers("set-cookie").is_empty());
    assert!(
        approved_get.body_str().contains("Complete Authorization"),
        "approved GET must render Complete Authorization POST button"
    );
    assert!(
        !approved_get.body_str().contains("http-equiv=\"refresh\""),
        "approved GET page should stop meta-refresh while waiting for POST click"
    );

    // Verify Sec-Purpose: prefetch ALSO does NOT consume the approval!
    let prefetch_resp = http_req(
        gw.mcp_addr,
        "GET",
        &poll1_loc,
        &[
            ("Host", MCP_HOST),
            ("Cookie", &both_cookies),
            ("Sec-Purpose", "prefetch"),
        ],
        b"",
    )
    .await;
    assert_eq!(
        prefetch_resp.status, 200,
        "prefetch must NOT consume approval or redirect"
    );
    assert!(prefetch_resp.all_headers("set-cookie").is_empty());

    // Admin UI still sees Pending: 1 / 16 after BOTH normal GET and prefetch GET!
    let dash_after_gets = http_req(
        gw.ui_addr,
        "GET",
        "/",
        &[("Host", UI_HOST), ("Cookie", &ui_cookie)],
        b"",
    )
    .await;
    assert!(dash_after_gets.body_str().contains("Pending: 1 / 16"));

    // Redeem Flow 1 exclusively via CSRF-protected POST /authorize/poll [Complete Authorization].
    let cont_body = form_encode(&[("f", &tok1), ("action", "continue")]);
    let cont_resp = http_req(
        gw.mcp_addr,
        "POST",
        "/authorize/poll",
        &[
            ("Host", MCP_HOST),
            ("Cookie", &both_cookies),
            ("Sec-Fetch-Site", "same-origin"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        cont_body.as_bytes(),
    )
    .await;
    assert_eq!(cont_resp.status, 303);
    // Clears ONLY Flow 1's cookie, NEVER Flow 2's cookie!
    let cleared = cont_resp
        .set_cookie_header(&c1_name)
        .expect("flow 1 cookie cleared");
    assert!(cleared.contains("Max-Age=0"));
    assert!(
        cont_resp.set_cookie_header(&c2_name).is_none(),
        "Flow 1 completion must NOT touch Flow 2's cookie"
    );

    let loc1 = cont_resp.header("location").unwrap();
    let q1 = query_map(loc1);
    assert_eq!(q1.get("state").map(String::as_str), Some("st-1"));
    assert_eq!(q1.get("iss").map(String::as_str), Some(MCP_ORIGIN));
    let auth_code = q1.get("code").expect("auth code").clone();

    // Flow 2 is still alive and can be cancelled cleanly via POST [Cancel].
    let cancel_body = form_encode(&[("f", &tok2), ("action", "cancel")]);
    let cancel_resp = http_req(
        gw.mcp_addr,
        "POST",
        "/authorize/poll",
        &[
            ("Host", MCP_HOST),
            ("Cookie", &both_cookies),
            ("Sec-Fetch-Site", "same-origin"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        cancel_body.as_bytes(),
    )
    .await;
    assert_eq!(cancel_resp.status, 303);
    assert!(
        cancel_resp
            .set_cookie_header(&c2_name)
            .unwrap()
            .contains("Max-Age=0")
    );
    let q2 = query_map(cancel_resp.header("location").unwrap());
    assert_eq!(q2.get("error").map(String::as_str), Some("access_denied"));
    assert_eq!(q2.get("state").map(String::as_str), Some("st-2"));
    assert_eq!(q2.get("iss").map(String::as_str), Some(MCP_ORIGIN));

    // Exchange auth_code at POST /token -> get AT + RT.
    let tok_body = form_encode(&[
        ("grant_type", "authorization_code"),
        ("code", &auth_code),
        ("redirect_uri", REDIRECT_URI),
        ("code_verifier", PKCE_VERIFIER),
    ]);
    let basic = encode_basic_auth("assistant", CLIENT_SECRET);
    let tok_resp = http_req(
        gw.mcp_addr,
        "POST",
        "/token",
        &[
            ("Host", MCP_HOST),
            ("Authorization", &basic),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        tok_body.as_bytes(),
    )
    .await;
    assert_eq!(tok_resp.status, 200);
    let at = tok_resp.json()["access_token"].as_str().unwrap().to_owned();
    let bearer = format!("Bearer {at}");

    // Call /mcp tools/list -> aggregates modern (2026-07-28) + legacy (2025-11-25).
    let list_body = mcp_2026_envelope(json!(1), "tools/list", json!({}));
    let list_resp = http_req(
        gw.mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Host", MCP_HOST),
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/list"),
        ],
        &list_body,
    )
    .await;
    assert_eq!(
        list_resp.status,
        200,
        "tools/list: {}",
        list_resp.body_str()
    );
    let tools = list_resp.json()["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(tools, vec!["legacy__legacy_echo", "modern__cal_list"]);

    // Call /mcp tools/call on modern__cal_list -> verifies QualifiedUri x-mcpgw:modern/cal://evt-1
    let call_body = mcp_2026_envelope(
        json!(2),
        "tools/call",
        json!({ "name": "modern__cal_list", "arguments": {} }),
    );
    let call_resp = http_req(
        gw.mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Host", MCP_HOST),
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "modern__cal_list"),
        ],
        &call_body,
    )
    .await;
    assert_eq!(
        call_resp.status,
        200,
        "tools/call: {}",
        call_resp.body_str()
    );
    assert_eq!(
        call_resp.json()["result"]["content"][1]["resource"]["uri"],
        json!("x-mcpgw:modern/cal://evt-1")
    );

    // Call /mcp tools/call on legacy__legacy_echo
    let leg_body = mcp_2026_envelope(
        json!(3),
        "tools/call",
        json!({ "name": "legacy__legacy_echo", "arguments": {} }),
    );
    let leg_resp = http_req(
        gw.mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Host", MCP_HOST),
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "legacy__legacy_echo"),
        ],
        &leg_body,
    )
    .await;
    assert_eq!(leg_resp.status, 200);
    assert_eq!(
        leg_resp.json()["result"]["content"][0]["text"],
        json!("echo-from-legacy")
    );

    gw.stop().await;
}

// =============================================================================
// E2E 2: POST /logout bumps admin_epoch in OBV1 vault -> stolen UI session
//        cookie immediately returns 401/redirect (and persists across restart!)
// =============================================================================

#[tokio::test]
async fn e2e_logout_bumps_admin_epoch_and_revokes_stolen_session_across_restart() {
    let tmp = TempDir::new().unwrap();
    let creds_dir = tmp.path().join("creds");
    let vault_dir = tmp.path().join("vault");
    write_creds(&creds_dir);

    let (modern_addr, _m_tx) =
        spawn_mock_router(Router::new().route("/mcp", post(modern_mcp_handler))).await;
    let toml = base_gateway_toml(
        &vault_dir,
        &format!("http://{modern_addr}/mcp"),
        &format!("http://{modern_addr}/mcp"),
    );

    let gw1 = RunningGateway::start(&toml, &creds_dir).await;
    let stolen_cookie = gw1.login_admin().await;
    let stolen_hdr = format!("__Host-mcpgw_session={stolen_cookie}");

    // Stolen cookie initially works on /api/status and /
    let st0 = http_req(
        gw1.ui_addr,
        "GET",
        "/api/status",
        &[("Host", UI_HOST), ("Cookie", &stolen_hdr)],
        b"",
    )
    .await;
    assert_eq!(st0.status, 200);
    let initial_epoch = st0.json()["admin_epoch"].as_u64().unwrap();
    assert!(initial_epoch >= 1, "initial OBV1 admin_epoch starts at 1");

    // Legitimate POST /logout bumps admin_epoch in OBV1 state.sealed and updates AuthServer!
    let lo = http_req(
        gw1.ui_addr,
        "POST",
        "/logout",
        &[
            ("Host", UI_HOST),
            ("Cookie", &stolen_hdr),
            ("Sec-Fetch-Site", "same-origin"),
        ],
        b"",
    )
    .await;
    assert_eq!(lo.status, 303);
    assert_eq!(lo.header("location"), Some("/login"));
    assert!(
        lo.set_cookie_header("__Host-mcpgw_session")
            .unwrap()
            .contains("Max-Age=0")
    );

    // Replaying stolen cookie immediately fails (303 /login on /, 401 on /api/status)!
    let replay_dash = http_req(
        gw1.ui_addr,
        "GET",
        "/",
        &[("Host", UI_HOST), ("Cookie", &stolen_hdr)],
        b"",
    )
    .await;
    assert_eq!(replay_dash.status, 303);
    assert_eq!(replay_dash.header("location"), Some("/login"));

    let replay_api = http_req(
        gw1.ui_addr,
        "GET",
        "/api/status",
        &[("Host", UI_HOST), ("Cookie", &stolen_hdr)],
        b"",
    )
    .await;
    assert_eq!(replay_api.status, 401);

    // Operator Bearer token confirms admin_epoch incremented by 1.
    let op_bearer = format!("Bearer {OPERATOR_TOKEN}");
    let st1 = http_req(
        gw1.ui_addr,
        "GET",
        "/api/status",
        &[("Host", UI_HOST), ("Authorization", &op_bearer)],
        b"",
    )
    .await;
    assert_eq!(st1.status, 200);
    assert_eq!(st1.json()["admin_epoch"], json!(initial_epoch + 1));

    // Restart gateway on the exact same vault_dir -> admin_epoch persists across restart!
    gw1.stop().await;
    let gw2 = RunningGateway::start(&toml, &creds_dir).await;

    let replay_after_restart = http_req(
        gw2.ui_addr,
        "GET",
        "/api/status",
        &[("Host", UI_HOST), ("Cookie", &stolen_hdr)],
        b"",
    )
    .await;
    assert_eq!(
        replay_after_restart.status, 401,
        "stolen cookie must stay revoked after restart"
    );

    let st2 = http_req(
        gw2.ui_addr,
        "GET",
        "/api/status",
        &[("Host", UI_HOST), ("Authorization", &op_bearer)],
        b"",
    )
    .await;
    assert_eq!(st2.status, 200);
    assert_eq!(st2.json()["admin_epoch"], json!(initial_epoch + 1));

    // MAJ-04: Login again, send POST /logout and immediately drop the TCP connection before
    // reading any response. The detached spawn MUST still persist the bumped admin_epoch AND
    // synchronize AuthServer's in-memory admin_epoch lower bound!
    let sess2 = gw2.login_admin().await;
    let sess2_hdr = format!("__Host-mcpgw_session={sess2}");
    {
        let mut raw_stream = TcpStream::connect(gw2.ui_addr).await.unwrap();
        let req = format!(
            "POST /logout HTTP/1.1\r\nHost: {UI_HOST}\r\nCookie: {sess2_hdr}\r\n\
             Sec-Fetch-Site: same-origin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        raw_stream.write_all(req.as_bytes()).await.unwrap();
        raw_stream.flush().await.unwrap();
        // Drop immediately without waiting for response!
    }

    let mut synced = false;
    for _ in 0..80 {
        let probe = http_req(
            gw2.ui_addr,
            "GET",
            "/api/status",
            &[("Host", UI_HOST), ("Cookie", &sess2_hdr)],
            b"",
        )
        .await;
        if probe.status == 401 {
            synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        synced,
        "abruptly disconnected POST /logout must still revoke session via detached admin_epoch sync"
    );
    let st3 = http_req(
        gw2.ui_addr,
        "GET",
        "/api/status",
        &[("Host", UI_HOST), ("Authorization", &op_bearer)],
        b"",
    )
    .await;
    assert_eq!(st3.status, 200);
    assert_eq!(st3.json()["admin_epoch"], json!(initial_epoch + 2));

    gw2.stop().await;
}

// =============================================================================
// E2E 3: previous_signing_key_file rotation + revocation_epoch + max_grant_lifetime_secs
// =============================================================================

#[tokio::test]
async fn e2e_key_rotation_revocation_epoch_and_max_grant_lifetime() {
    let tmp = TempDir::new().unwrap();
    let creds_dir = tmp.path().join("creds");
    let vault_dir = tmp.path().join("vault");
    write_creds(&creds_dir);

    let (modern_addr, _m_tx) =
        spawn_mock_router(Router::new().route("/mcp", post(modern_mcp_handler))).await;
    let up_url = format!("http://{modern_addr}/mcp");

    let mk_toml = |signing: &str, prev: Option<&str>, rev_epoch: u64, ttl: u64, max_life: u64| {
        let prev_line = prev
            .map(|p| format!("previous_signing_key_file = \"{p}\""))
            .unwrap_or_default();
        format!(
            r#"
[server]
mcp_listen = "127.0.0.1:0"
ui_listen = "127.0.0.1:0"

[storage]
dir = "{vault}"
vault_key_file = "storage.key"

[ui]
public_base_url = "{UI_ORIGIN}"
operator_token_file = "operator.token"

[mcp]
public_base_url = "{MCP_ORIGIN}"
signing_key_file = "{signing}"
{prev_line}
access_token_ttl_secs = {ttl}
refresh_token_ttl_secs = {max_life}
max_grant_lifetime_secs = {max_life}

[credentials.modern-cred]
type = "static"
token_file = "modern.key"
header = "x-upstream-key"
prefix = ""

[upstreams.modern]
url = "{up_url}"
credential = "modern-cred"
protocol = "2026-07-28"

[clients.assistant]
client_secret_file = "client.secret"
redirect_uris = ["{REDIRECT_URI}"]
revocation_epoch = {rev_epoch}

[endpoints.default]
path = "/mcp"
upstreams = ["modern"]
clients = ["assistant"]
max_concurrent_subscriptions = 16
"#,
            vault = vault_dir.display(),
        )
    };

    let call_tools_list = |addr: SocketAddr, at: &str| {
        let bearer = format!("Bearer {at}");
        let body = mcp_2026_envelope(json!(1), "tools/list", json!({}));
        async move {
            http_req(
                addr,
                "POST",
                "/mcp",
                &[
                    ("Host", MCP_HOST),
                    ("Authorization", &bearer),
                    ("Content-Type", "application/json"),
                    ("Accept", "application/json"),
                    ("MCP-Protocol-Version", "2026-07-28"),
                    ("Mcp-Method", "tools/list"),
                ],
                &body,
            )
            .await
        }
    };

    // Phase 1: Mint (at_v1, rt_v1) with signing_v1.key.
    let gw1 =
        RunningGateway::start(&mk_toml("signing_v1.key", None, 0, 3600, 7200), &creds_dir).await;
    let admin1 = gw1.login_admin().await;
    let (at_v1, rt_v1) = gw1
        .authorize_and_mint_tokens(
            &admin1,
            "assistant",
            "default",
            "https://mcp.example.com/mcp",
        )
        .await;
    assert_eq!(call_tools_list(gw1.mcp_addr, &at_v1).await.status, 200);
    gw1.stop().await;

    // Phase 2: Rotate primary to signing_v2.key, keep signing_v1.key as previous_signing_key_file.
    let gw2 = RunningGateway::start(
        &mk_toml("signing_v2.key", Some("signing_v1.key"), 0, 3600, 7200),
        &creds_dir,
    )
    .await;
    assert_eq!(
        call_tools_list(gw2.mcp_addr, &at_v1).await.status,
        200,
        "old AT must verify via previous_signing_key_file"
    );

    // Refresh rt_v1 -> new (at_v2, rt_v2) signed with primary signing_v2.key!
    let basic = encode_basic_auth("assistant", CLIENT_SECRET);
    let ref_body = form_encode(&[("grant_type", "refresh_token"), ("refresh_token", &rt_v1)]);
    let ref_resp = http_req(
        gw2.mcp_addr,
        "POST",
        "/token",
        &[
            ("Host", MCP_HOST),
            ("Authorization", &basic),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        ref_body.as_bytes(),
    )
    .await;
    assert_eq!(ref_resp.status, 200);
    let at_v2 = ref_resp.json()["access_token"].as_str().unwrap().to_owned();
    let rt_v2 = ref_resp.json()["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();
    gw2.stop().await;

    // Phase 3: Remove previous_signing_key_file -> v1 rejected, v2 still valid!
    let gw3 =
        RunningGateway::start(&mk_toml("signing_v2.key", None, 0, 3600, 7200), &creds_dir).await;
    assert_eq!(call_tools_list(gw3.mcp_addr, &at_v1).await.status, 401);
    assert_eq!(call_tools_list(gw3.mcp_addr, &at_v2).await.status, 200);
    gw3.stop().await;

    // Phase 4: Bump revocation_epoch = 1 -> at_v2 & rt_v2 both revoked!
    let gw4 =
        RunningGateway::start(&mk_toml("signing_v2.key", None, 1, 3600, 7200), &creds_dir).await;
    assert_eq!(call_tools_list(gw4.mcp_addr, &at_v2).await.status, 401);
    let ref2_body = form_encode(&[("grant_type", "refresh_token"), ("refresh_token", &rt_v2)]);
    let ref2_resp = http_req(
        gw4.mcp_addr,
        "POST",
        "/token",
        &[
            ("Host", MCP_HOST),
            ("Authorization", &basic),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        ref2_body.as_bytes(),
    )
    .await;
    assert_eq!(ref2_resp.status, 400);
    assert_eq!(ref2_resp.json()["error"], json!("invalid_grant"));
    gw4.stop().await;

    // Phase 5: Enforce max_grant_lifetime_secs (short 2s grant cannot refresh past orig_iat + 2s).
    let gw5 = RunningGateway::start(&mk_toml("signing_v2.key", None, 0, 2, 2), &creds_dir).await;
    let admin5 = gw5.login_admin().await;
    let (at_short, rt_short) = gw5
        .authorize_and_mint_tokens(
            &admin5,
            "assistant",
            "default",
            "https://mcp.example.com/mcp",
        )
        .await;
    assert_eq!(call_tools_list(gw5.mcp_addr, &at_short).await.status, 200);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(call_tools_list(gw5.mcp_addr, &at_short).await.status, 401);
    let ref_exp_body = form_encode(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", &rt_short),
    ]);
    let ref_exp_resp = http_req(
        gw5.mcp_addr,
        "POST",
        "/token",
        &[
            ("Host", MCP_HOST),
            ("Authorization", &basic),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        ref_exp_body.as_bytes(),
    )
    .await;
    assert_eq!(ref_exp_resp.status, 400);
    assert_eq!(ref_exp_resp.json()["error"], json!("invalid_grant"));
    gw5.stop().await;
}

// =============================================================================
// E2E 4: Endpoint -> Upstream confinement (endpoint A cannot call endpoint B's upstream)
// =============================================================================

#[tokio::test]
async fn e2e_endpoint_to_upstream_confinement() {
    let tmp = TempDir::new().unwrap();
    let creds_dir = tmp.path().join("creds");
    let vault_dir = tmp.path().join("vault");
    write_creds(&creds_dir);

    let (modern_addr, _m_tx) =
        spawn_mock_router(Router::new().route("/mcp", post(modern_mcp_handler))).await;
    let (legacy_addr, _l_tx) =
        spawn_mock_router(Router::new().route("/mcp", post(legacy_mcp_handler))).await;

    let toml = format!(
        r#"
[server]
mcp_listen = "127.0.0.1:0"
ui_listen = "127.0.0.1:0"

[storage]
dir = "{vault}"
vault_key_file = "storage.key"

[ui]
public_base_url = "{UI_ORIGIN}"
operator_token_file = "operator.token"

[mcp]
public_base_url = "{MCP_ORIGIN}"
signing_key_file = "signing_v1.key"

[credentials.modern-cred]
type = "static"
token_file = "modern.key"
header = "x-upstream-key"
prefix = ""

[credentials.legacy-cred]
type = "static"
token_file = "legacy.token"

[upstreams.modern]
url = "http://{modern_addr}/mcp"
credential = "modern-cred"
protocol = "2026-07-28"

[upstreams.legacy]
url = "http://{legacy_addr}/mcp"
credential = "legacy-cred"
protocol = "2025-11-25"

[clients.assistant]
client_secret_file = "client.secret"
redirect_uris = ["{REDIRECT_URI}"]

[endpoints.ep-a]
path = "/mcp/a"
upstreams = ["modern"]
clients = ["assistant"]
max_concurrent_subscriptions = 16

[endpoints.ep-b]
path = "/mcp/b"
upstreams = ["legacy"]
clients = ["assistant"]
max_concurrent_subscriptions = 16
"#,
        vault = vault_dir.display(),
    );

    let gw = RunningGateway::start(&toml, &creds_dir).await;
    let admin = gw.login_admin().await;
    let (tok_a, _) = gw
        .authorize_and_mint_tokens(&admin, "assistant", "ep-a", "https://mcp.example.com/mcp/a")
        .await;
    let bearer_a = format!("Bearer {tok_a}");

    // Token A cannot be replayed on Endpoint B (RFC 8707 audience/endpoint binding).
    let replay_b = http_req(
        gw.mcp_addr,
        "POST",
        "/mcp/b",
        &[
            ("Host", MCP_HOST),
            ("Authorization", &bearer_a),
            ("Content-Type", "application/json"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/list"),
        ],
        &mcp_2026_envelope(json!(1), "tools/list", json!({})),
    )
    .await;
    assert_eq!(replay_b.status, 401);
    assert!(
        replay_b
            .header("www-authenticate")
            .unwrap()
            .contains("/.well-known/oauth-protected-resource/mcp/b")
    );

    // Token A on Endpoint A cannot invoke `legacy__legacy_echo` (confinement!).
    let cross_call = http_req(
        gw.mcp_addr,
        "POST",
        "/mcp/a",
        &[
            ("Host", MCP_HOST),
            ("Authorization", &bearer_a),
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "legacy__legacy_echo"),
        ],
        &mcp_2026_envelope(
            json!(2),
            "tools/call",
            json!({ "name": "legacy__legacy_echo", "arguments": {} }),
        ),
    )
    .await;
    assert_eq!(cross_call.status, 400);
    assert_eq!(cross_call.json()["error"]["code"], json!(-32602));

    // Token A CAN invoke `modern__cal_list` on Endpoint A.
    let ok_call = http_req(
        gw.mcp_addr,
        "POST",
        "/mcp/a",
        &[
            ("Host", MCP_HOST),
            ("Authorization", &bearer_a),
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "modern__cal_list"),
        ],
        &mcp_2026_envelope(
            json!(3),
            "tools/call",
            json!({ "name": "modern__cal_list", "arguments": {} }),
        ),
    )
    .await;
    assert_eq!(ok_call.status, 200);

    gw.stop().await;
}

// =============================================================================
// E2E 5: RPC vs Stream permit isolation + grant_exp terminating subscriptions/listen
// =============================================================================

#[tokio::test]
async fn e2e_rpc_vs_stream_permit_isolation_and_grant_exp_terminates_subscription() {
    let tmp = TempDir::new().unwrap();
    let creds_dir = tmp.path().join("creds");
    let vault_dir = tmp.path().join("vault");
    write_creds(&creds_dir);

    let (modern_addr, _m_tx) =
        spawn_mock_router(Router::new().route("/mcp", post(modern_mcp_handler))).await;

    let toml = format!(
        r#"
[server]
mcp_listen = "127.0.0.1:0"
ui_listen = "127.0.0.1:0"
max_concurrent_rpc = 4
max_concurrent_streams = 2

[storage]
dir = "{vault}"
vault_key_file = "storage.key"

[ui]
public_base_url = "{UI_ORIGIN}"
operator_token_file = "operator.token"

[mcp]
public_base_url = "{MCP_ORIGIN}"
signing_key_file = "signing_v1.key"
access_token_ttl_secs = 2
refresh_token_ttl_secs = 60
max_grant_lifetime_secs = 60

[credentials.modern-cred]
type = "static"
token_file = "modern.key"
header = "x-upstream-key"
prefix = ""

[upstreams.modern]
url = "http://{modern_addr}/mcp"
credential = "modern-cred"
protocol = "2026-07-28"

[clients.assistant]
client_secret_file = "client.secret"
redirect_uris = ["{REDIRECT_URI}"]

[endpoints.default]
path = "/mcp"
upstreams = ["modern"]
clients = ["assistant"]
max_concurrent_subscriptions = 2
max_subscriptions_per_caller = 2
"#,
        vault = vault_dir.display(),
    );

    let gw = RunningGateway::start(&toml, &creds_dir).await;
    let admin = gw.login_admin().await;
    let (at1, rt1) = gw
        .authorize_and_mint_tokens(
            &admin,
            "assistant",
            "default",
            "https://mcp.example.com/mcp",
        )
        .await;
    let bearer1 = format!("Bearer {at1}");

    let sub_body = mcp_2026_envelope(
        json!("sub-1"),
        "subscriptions/listen",
        json!({ "notifications": { "toolsListChanged": true } }),
    );
    let sub_headers = [
        ("Host", MCP_HOST),
        ("Authorization", bearer1.as_str()),
        ("Content-Type", "application/json"),
        ("Accept", "text/event-stream"),
        ("MCP-Protocol-Version", "2026-07-28"),
        ("Mcp-Method", "subscriptions/listen"),
    ];

    // Open 2 concurrent subscriptions saturating BOTH stream_permits (2/2)!
    let (s1, mut r1) = open_sse_stream(gw.mcp_addr, "/mcp", &sub_headers, &sub_body).await;
    assert_eq!(s1, 200);
    let ack1 = read_next_sse_json(&mut r1, Duration::from_secs(3))
        .await
        .expect("ack1");
    assert_eq!(
        ack1["method"],
        json!("notifications/subscriptions/acknowledged")
    );

    let (s2, mut r2) = open_sse_stream(gw.mcp_addr, "/mcp", &sub_headers, &sub_body).await;
    assert_eq!(s2, 200);
    let ack2 = read_next_sse_json(&mut r2, Duration::from_secs(3))
        .await
        .expect("ack2");
    assert_eq!(
        ack2["method"],
        json!("notifications/subscriptions/acknowledged")
    );

    // While ALL stream_permits are saturated, normal RPC tools/list STILL succeeds via rpc_permits!
    let rpc_resp = http_req(
        gw.mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Host", MCP_HOST),
            ("Authorization", &bearer1),
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/list"),
        ],
        &mcp_2026_envelope(json!(99), "tools/list", json!({})),
    )
    .await;
    assert_eq!(
        rpc_resp.status, 200,
        "RPC permits must remain isolated from saturated stream permits"
    );

    // Wait for grant_exp (2s) to automatically terminate BOTH active streams with resultType: complete!
    let term1 = read_next_sse_json(&mut r1, Duration::from_secs(5))
        .await
        .expect("grant_exp termination frame 1");
    assert_eq!(term1["result"]["resultType"], json!("complete"));

    let term2 = read_next_sse_json(&mut r2, Duration::from_secs(5))
        .await
        .expect("grant_exp termination frame 2");
    assert_eq!(term2["result"]["resultType"], json!("complete"));

    drop(r1);
    drop(r2);

    // Refresh a fresh AT and verify stream permits were released immediately!
    let basic = encode_basic_auth("assistant", CLIENT_SECRET);
    let ref_body = form_encode(&[("grant_type", "refresh_token"), ("refresh_token", &rt1)]);
    let ref_resp = http_req(
        gw.mcp_addr,
        "POST",
        "/token",
        &[
            ("Host", MCP_HOST),
            ("Authorization", &basic),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        ref_body.as_bytes(),
    )
    .await;
    assert_eq!(ref_resp.status, 200);
    let at2 = ref_resp.json()["access_token"].as_str().unwrap().to_owned();
    let bearer2 = format!("Bearer {at2}");

    let (s3, mut r3) = open_sse_stream(
        gw.mcp_addr,
        "/mcp",
        &[
            ("Host", MCP_HOST),
            ("Authorization", bearer2.as_str()),
            ("Content-Type", "application/json"),
            ("Accept", "text/event-stream"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "subscriptions/listen"),
        ],
        &sub_body,
    )
    .await;
    assert_eq!(s3, 200, "stream permits must be freed after grant_exp");
    let ack3 = read_next_sse_json(&mut r3, Duration::from_secs(3))
        .await
        .expect("ack3");
    assert_eq!(
        ack3["method"],
        json!("notifications/subscriptions/acknowledged")
    );

    drop(r3);
    gw.stop().await;
}

// =============================================================================
// E2E 6: Shared 2025-xx upstream with two grants sending identical JSON-RPC id=1
//        -> gateway-allocated upstream IDs prevent cross-grant cancel/collision
// =============================================================================

#[derive(Clone)]
struct SharedLegacyMockState {
    in_flight_ids: Arc<Mutex<BTreeMap<String, u64>>>,
    cancelled_ids: Arc<Mutex<Vec<u64>>>,
    two_arrived: Arc<Notify>,
    cancel_seen: Arc<Notify>,
    release_b: Arc<Notify>,
    arrived_count: Arc<AtomicUsize>,
}

async fn shared_legacy_cancel_handler(
    State(st): State<SharedLegacyMockState>,
    body: Bytes,
) -> Response {
    let req: Value = serde_json::from_slice(&body).unwrap();
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req["method"].as_str().unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => {
            let mut resp = (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_string(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "shared-legacy", "version": "1.0" }
                    }
                }))
                .unwrap(),
            )
                .into_response();
            resp.headers_mut().insert(
                header::HeaderName::from_static("mcp-session-id"),
                HeaderValue::from_static("shared-sess-1"),
            );
            resp
        }
        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
        "notifications/cancelled" => {
            if let Some(req_id) = params["requestId"].as_u64() {
                st.cancelled_ids.lock().await.push(req_id);
                st.cancel_seen.notify_waiters();
            }
            StatusCode::ACCEPTED.into_response()
        }
        "tools/call" => {
            let up_id = id.as_u64().expect("gateway-allocated monotonic u64 id");
            let tag = params["arguments"]["tag"]
                .as_str()
                .unwrap_or("unknown")
                .to_owned();
            st.in_flight_ids.lock().await.insert(tag.clone(), up_id);
            if st.arrived_count.fetch_add(1, Ordering::AcqRel) + 1 >= 2 {
                st.two_arrived.notify_waiters();
            }
            if tag == "grant-a" {
                // Stay in-flight until cancelled or timeout.
                let _ =
                    tokio::time::timeout(Duration::from_secs(5), st.cancel_seen.notified()).await;
            } else {
                // Wait until test confirms grant-a was cancelled, then return grant-b's result.
                let _ = tokio::time::timeout(Duration::from_secs(5), st.release_b.notified()).await;
            }
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_string(&json!({
                    "jsonrpc": "2.0",
                    "id": up_id,
                    "result": {
                        "content": [{ "type": "text", "text": format!("ok-{tag}") }]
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
                "error": { "code": -32601, "message": format!("unknown {other}") }
            }))
            .unwrap(),
        )
            .into_response(),
    }
}

#[tokio::test]
async fn e2e_shared_2025_upstream_concurrent_same_id_and_isolated_cancel() {
    let tmp = TempDir::new().unwrap();
    let creds_dir = tmp.path().join("creds");
    let vault_dir = tmp.path().join("vault");
    write_creds(&creds_dir);

    let mock_state = SharedLegacyMockState {
        in_flight_ids: Arc::new(Mutex::new(BTreeMap::new())),
        cancelled_ids: Arc::new(Mutex::new(Vec::new())),
        two_arrived: Arc::new(Notify::new()),
        cancel_seen: Arc::new(Notify::new()),
        release_b: Arc::new(Notify::new()),
        arrived_count: Arc::new(AtomicUsize::new(0)),
    };
    let (legacy_addr, _l_tx) = spawn_mock_router(
        Router::new()
            .route("/mcp", post(shared_legacy_cancel_handler))
            .with_state(mock_state.clone()),
    )
    .await;

    let toml = format!(
        r#"
[server]
mcp_listen = "127.0.0.1:0"
ui_listen = "127.0.0.1:0"

[storage]
dir = "{vault}"
vault_key_file = "storage.key"

[ui]
public_base_url = "{UI_ORIGIN}"
operator_token_file = "operator.token"

[mcp]
public_base_url = "{MCP_ORIGIN}"
signing_key_file = "signing_v1.key"

[upstreams.legacy]
url = "http://{legacy_addr}/mcp"
protocol = "2025-11-25"

[clients.assistant]
client_secret_file = "client.secret"
redirect_uris = ["{REDIRECT_URI}"]

[endpoints.default]
path = "/mcp"
upstreams = ["legacy"]
clients = ["assistant"]
max_concurrent_subscriptions = 16
"#,
        vault = vault_dir.display(),
    );

    let gw = RunningGateway::start(&toml, &creds_dir).await;
    let admin = gw.login_admin().await;

    // Mint TWO distinct grants (two separate authorizations -> distinct GrantIds!).
    let (at_a, _) = gw
        .authorize_and_mint_tokens(
            &admin,
            "assistant",
            "default",
            "https://mcp.example.com/mcp",
        )
        .await;
    let (at_b, _) = gw
        .authorize_and_mint_tokens(
            &admin,
            "assistant",
            "default",
            "https://mcp.example.com/mcp",
        )
        .await;

    let mcp_addr = gw.mcp_addr;
    let call_a = tokio::spawn({
        let bearer = format!("Bearer {at_a}");
        async move {
            let body = mcp_2026_envelope(
                json!(1),
                "tools/call",
                json!({ "name": "legacy__slow", "arguments": { "tag": "grant-a" } }),
            );
            http_req(
                mcp_addr,
                "POST",
                "/mcp",
                &[
                    ("Host", MCP_HOST),
                    ("Authorization", &bearer),
                    ("Content-Type", "application/json"),
                    ("Accept", "application/json"),
                    ("MCP-Protocol-Version", "2026-07-28"),
                    ("Mcp-Method", "tools/call"),
                    ("Mcp-Name", "legacy__slow"),
                ],
                &body,
            )
            .await
        }
    });
    let call_b = tokio::spawn({
        let bearer = format!("Bearer {at_b}");
        async move {
            let body = mcp_2026_envelope(
                json!(1),
                "tools/call",
                json!({ "name": "legacy__slow", "arguments": { "tag": "grant-b" } }),
            );
            http_req(
                mcp_addr,
                "POST",
                "/mcp",
                &[
                    ("Host", MCP_HOST),
                    ("Authorization", &bearer),
                    ("Content-Type", "application/json"),
                    ("Accept", "application/json"),
                    ("MCP-Protocol-Version", "2026-07-28"),
                    ("Mcp-Method", "tools/call"),
                    ("Mcp-Name", "legacy__slow"),
                ],
                &body,
            )
            .await
        }
    });

    // Wait until BOTH concurrent id=1 requests have arrived at the shared 2025-11-25 upstream.
    while mock_state.arrived_count.load(Ordering::Acquire) < 2 {
        tokio::time::timeout(Duration::from_secs(5), mock_state.two_arrived.notified())
            .await
            .expect("both calls arrived at shared 2025 upstream");
    }

    let seen_ids = mock_state.in_flight_ids.lock().await.clone();
    let up_id_a = *seen_ids.get("grant-a").expect("grant-a upstream id");
    let up_id_b = *seen_ids.get("grant-b").expect("grant-b upstream id");
    assert_ne!(
        up_id_a, up_id_b,
        "gateway must allocate distinct upstream JSON-RPC IDs for identical downstream id=1"
    );

    // Grant A cancels its own id=1 -> must NOT cancel Grant B's id=1!
    let cancel_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": {
            "requestId": 1,
            "reason": "user aborted",
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}
            }
        }
    }))
    .unwrap();
    let cancel_resp = http_req(
        gw.mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Host", MCP_HOST),
            ("Authorization", &format!("Bearer {at_a}")),
            ("Content-Type", "application/json"),
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "notifications/cancelled"),
        ],
        &cancel_body,
    )
    .await;
    assert_eq!(cancel_resp.status, 202);

    while mock_state.cancelled_ids.lock().await.is_empty() {
        tokio::time::timeout(Duration::from_secs(3), mock_state.cancel_seen.notified())
            .await
            .expect("upstream received grant-a cancel");
    }
    let cancelled = mock_state.cancelled_ids.lock().await.clone();
    assert_eq!(
        cancelled,
        vec![up_id_a],
        "only grant-a's exact upstream ID must be cancelled (never grant-b's)"
    );

    // Release grant-b and verify grant-b completes cleanly with downstream id=1!
    mock_state.release_b.notify_waiters();
    let resp_b = call_b.await.unwrap();
    assert_eq!(resp_b.status, 200, "grant-b failed: {}", resp_b.body_str());
    let jb = resp_b.json();
    assert_eq!(jb["id"], json!(1), "downstream id=1 must be restored");
    assert_eq!(jb["result"]["content"][0]["text"], json!("ok-grant-b"));

    let _ = call_a.await;
    gw.stop().await;
}

// =============================================================================
// E2E 7: CLI `check --offline` & `check` (online) rejections and warnings
// =============================================================================

#[test]
fn e2e_cli_check_offline_online_rejections_and_warnings() {
    let bin = env!("CARGO_BIN_EXE_mcp-gateway");
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    let vault_dir = tmp.path().join("vault");
    let creds_dir = tmp.path().join("creds");
    write_creds(&creds_dir);

    let valid = base_gateway_toml(
        &vault_dir,
        "https://modern.example.com/mcp",
        "https://legacy.example.com/mcp",
    );
    std::fs::write(&cfg_path, &valid).unwrap();

    // 1. Valid offline check -> exit 0, no warnings.
    let out = Command::new(bin)
        .args(["check", "--offline", "--config"])
        .arg(&cfg_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("ok (offline): 2 credentials, 2 upstreams"),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // 2. Online check with 0600 files -> exit 0, zero permission warnings.
    let out_online = Command::new(bin)
        .env("CREDENTIALS_DIRECTORY", &creds_dir)
        .args(["check", "--config"])
        .arg(&cfg_path)
        .output()
        .unwrap();
    assert!(
        out_online.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_online.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&out_online.stderr).contains("secret_file_permissions"),
        "0600 files must not warn, stderr: {}",
        String::from_utf8_lossy(&out_online.stderr)
    );

    // 3. Online check with permissive 0644 secret file -> warns (INFO-03)!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            creds_dir.join("operator.token"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let out_perm = Command::new(bin)
            .env("CREDENTIALS_DIRECTORY", &creds_dir)
            .args(["check", "--config"])
            .arg(&cfg_path)
            .output()
            .unwrap();
        assert!(out_perm.status.success());
        let stderr = String::from_utf8_lossy(&out_perm.stderr);
        assert!(
            stderr.contains("secret_file_permissions") && stderr.contains("operator.token"),
            "expected permission warning on stderr, got: {stderr}"
        );
    }

    // 4. Rejects /nix/store/ secret path.
    let nix_store_bad = valid.replace(
        r#"signing_key_file = "signing_v1.key""#,
        r#"signing_key_file = "/nix/store/abcdef-signing.key""#,
    );
    std::fs::write(&cfg_path, &nix_store_bad).unwrap();
    let out_nix = Command::new(bin)
        .args(["check", "--offline", "--config"])
        .arg(&cfg_path)
        .output()
        .unwrap();
    assert!(!out_nix.status.success());
    assert!(String::from_utf8_lossy(&out_nix.stderr).contains("/nix/store/"));

    // 5. Rejects forbidden plaintext extra_headers pointing to extra_header_files.
    let mut bad_hdr = valid.clone();
    bad_hdr.push_str("\n[upstreams.modern.extra_headers]\nX-Api-Key = \"plaintext\"\n");
    std::fs::write(&cfg_path, &bad_hdr).unwrap();
    let out_hdr = Command::new(bin)
        .args(["check", "--offline", "--config"])
        .arg(&cfg_path)
        .output()
        .unwrap();
    assert!(!out_hdr.status.success());
    assert!(String::from_utf8_lossy(&out_hdr.stderr).contains("extra_header_files"));

    // 6. Rejects UI/MCP host collision with local dev loopback guidance.
    let host_coll = valid.replace(UI_ORIGIN, MCP_ORIGIN);
    std::fs::write(&cfg_path, &host_coll).unwrap();
    let out_host = Command::new(bin)
        .args(["check", "--offline", "--config"])
        .arg(&cfg_path)
        .output()
        .unwrap();
    assert!(!out_host.status.success());
    let stderr_host = String::from_utf8_lossy(&out_host.stderr);
    assert!(stderr_host.contains("same hostname") && stderr_host.contains("[::1]"));

    // 7. Rejects subscription oversubscription (M-5).
    let oversub = valid.replace("max_concurrent_streams = 64", "max_concurrent_streams = 10");
    std::fs::write(&cfg_path, &oversub).unwrap();
    let out_sub = Command::new(bin)
        .args(["check", "--offline", "--config"])
        .arg(&cfg_path)
        .output()
        .unwrap();
    assert!(!out_sub.status.success());
    assert!(String::from_utf8_lossy(&out_sub.stderr).contains("max_concurrent_streams"));

    // 8. Emits warnings for multi-endpoint shared upstream + cross-origin OAuth credential.
    let warn_cfg = format!(
        r#"
[server]
max_concurrent_streams = 128

[storage]
dir = "{vault}"
vault_key_file = "storage.key"

[ui]
public_base_url = "{UI_ORIGIN}"
operator_token_file = "operator.token"

[mcp]
public_base_url = "{MCP_ORIGIN}"
signing_key_file = "signing_v1.key"

[credentials.oauth-shared]
type = "oauth_static"
auth_server = "https://accounts.example.com"
client_id = "cid"
client_secret_file = "client.secret"

[upstreams.cal]
url = "https://cal.example.com/mcp"
credential = "oauth-shared"

[upstreams.drive]
url = "https://drive.example.com/mcp"
credential = "oauth-shared"

[clients.assistant]
client_secret_file = "client.secret"
redirect_uris = ["{REDIRECT_URI}"]

[endpoints.ep1]
path = "/mcp/1"
upstreams = ["cal", "drive"]
clients = ["assistant"]
max_concurrent_subscriptions = 16

[endpoints.ep2]
path = "/mcp/2"
upstreams = ["cal"]
clients = ["assistant"]
max_concurrent_subscriptions = 16
"#,
        vault = vault_dir.display(),
    );
    std::fs::write(&cfg_path, &warn_cfg).unwrap();
    let out_warn = Command::new(bin)
        .args(["check", "--offline", "--config"])
        .arg(&cfg_path)
        .output()
        .unwrap();
    assert!(out_warn.status.success());
    let stderr_warn = String::from_utf8_lossy(&out_warn.stderr);
    assert!(
        stderr_warn.contains("shared_upstream") && stderr_warn.contains("cross_origin_credential"),
        "expected both topology warnings, got: {stderr_warn}"
    );

    // 9. allow_unauthenticated = true on loopback emits dual-surface warning on stderr.
    let unauth_cfg = valid
        .replace(UI_ORIGIN, "http://127.0.0.1:8092")
        .replace(MCP_ORIGIN, "http://[::1]:8080")
        .replace(
            r#"operator_token_file = "operator.token""#,
            "allow_unauthenticated = true",
        );
    std::fs::write(&cfg_path, &unauth_cfg).unwrap();
    let out_unauth = Command::new(bin)
        .args(["check", "--offline", "--config"])
        .arg(&cfg_path)
        .output()
        .unwrap();
    assert!(out_unauth.status.success());
    let stderr_unauth = String::from_utf8_lossy(&out_unauth.stderr);
    assert!(
        stderr_unauth.contains("unauthenticated_ui")
            && stderr_unauth.contains("Vault")
            && stderr_unauth.contains("TV-Login"),
        "expected dual-surface unauthenticated_ui warning, got: {stderr_unauth}"
    );
}

// =============================================================================
// E2E 8: HTTP Security Guards & Independent Listener Connection Semaphores
// =============================================================================

#[tokio::test]
async fn e2e_http_security_guards_and_independent_listener_semaphores() {
    let tmp = TempDir::new().unwrap();
    let creds_dir = tmp.path().join("creds");
    let vault_dir = tmp.path().join("vault");
    write_creds(&creds_dir);

    let (modern_addr, _m_tx) =
        spawn_mock_router(Router::new().route("/mcp", post(modern_mcp_handler))).await;
    let toml = base_gateway_toml(
        &vault_dir,
        &format!("http://{modern_addr}/mcp"),
        &format!("http://{modern_addr}/mcp"),
    )
    .replace(
        "max_concurrent_rpc = 16",
        "max_mcp_connections = 2\nmax_ui_connections = 2\nmax_concurrent_rpc = 16",
    );

    let gw = RunningGateway::start(&toml, &creds_dir).await;

    // Foreign Origin on /mcp -> 403 Forbidden (DNS-rebinding defense)
    let bad_origin = http_req(
        gw.mcp_addr,
        "POST",
        "/mcp",
        &[("Host", MCP_HOST), ("Origin", "https://evil.example")],
        b"{}",
    )
    .await;
    assert_eq!(bad_origin.status, 403);

    // Duplicate Authorization header on /mcp -> 401 with RFC 9728 WWW-Authenticate
    let dup_auth = http_req(
        gw.mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Host", MCP_HOST),
            ("Authorization", "Bearer a"),
            ("Authorization", "Bearer b"),
        ],
        b"{}",
    )
    .await;
    assert_eq!(dup_auth.status, 401);
    assert!(dup_auth.header("www-authenticate").is_some());

    // Bad Host on /authorize -> 400
    let bad_host = http_req(
        gw.mcp_addr,
        "GET",
        "/authorize",
        &[("Host", "evil.example")],
        b"",
    )
    .await;
    assert_eq!(bad_host.status, 400);

    // Missing CSRF on POST /authorize/poll -> 403
    let bad_csrf = http_req(
        gw.mcp_addr,
        "POST",
        "/authorize/poll",
        &[("Host", MCP_HOST)],
        b"f=x&action=cancel",
    )
    .await;
    assert_eq!(bad_csrf.status, 403);

    // Saturate mcp_listen connection semaphore (2/2) -> ui_listen remains completely responsive!
    let mut s1 = TcpStream::connect(gw.mcp_addr).await.unwrap();
    let mut s2 = TcpStream::connect(gw.mcp_addr).await.unwrap();
    s1.write_all(b"GET /healthz HTTP/1.1\r\nHost: x")
        .await
        .unwrap();
    s2.write_all(b"GET /healthz HTTP/1.1\r\nHost: x")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let ui_health = http_req(gw.ui_addr, "GET", "/healthz", &[("Host", UI_HOST)], b"").await;
    assert_eq!(
        ui_health.status, 200,
        "saturating mcp_listen must never starve ui_listen"
    );

    drop(s1);
    drop(s2);
    gw.stop().await;
}

// =============================================================================
// E2E 9: SEC-L02 Flow Cookie Pruning (cap at 4) + Expired Flow GET/Prefetch
// =============================================================================

#[tokio::test]
async fn e2e_flow_cookie_pruning_caps_at_four_and_expired_flow_clears_only_self() {
    let tmp = TempDir::new().unwrap();
    let creds_dir = tmp.path().join("creds");
    let vault_dir = tmp.path().join("vault");
    write_creds(&creds_dir);

    let (modern_addr, _m_tx) =
        spawn_mock_router(Router::new().route("/mcp", post(modern_mcp_handler))).await;
    let toml = base_gateway_toml(
        &vault_dir,
        &format!("http://{modern_addr}/mcp"),
        &format!("http://{modern_addr}/mcp"),
    )
    .replace(
        "access_token_ttl_secs = 3600",
        "tv_login_ttl_secs = 2\naccess_token_ttl_secs = 3600",
    );

    let gw = RunningGateway::start(&toml, &creds_dir).await;
    let mk_auth_path = |st: &str| {
        let q = form_encode(&[
            ("response_type", "code"),
            ("client_id", "assistant"),
            ("redirect_uri", REDIRECT_URI),
            ("code_challenge", PKCE_CHALLENGE),
            ("code_challenge_method", "S256"),
            ("resource", "https://mcp.example.com/mcp"),
            ("state", st),
        ]);
        format!("/authorize?{q}")
    };

    // Simulate a browser cookie jar across 6 consecutive GET /authorize calls.
    let mut jar: Vec<(String, String)> = Vec::new();
    let mut all_names: Vec<String> = Vec::new();
    let mut last_poll_loc = String::new();

    for i in 1..=6 {
        let cookie_hdr = jar
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        let mut req_headers = vec![("Host", MCP_HOST)];
        if !cookie_hdr.is_empty() {
            req_headers.push(("Cookie", cookie_hdr.as_str()));
        }
        let resp = http_req(
            gw.mcp_addr,
            "GET",
            &mk_auth_path(&format!("st-{i}")),
            &req_headers,
            b"",
        )
        .await;
        assert_eq!(resp.status, 303);
        last_poll_loc = resp.header("location").unwrap().to_owned();

        let set_cookies = resp.all_headers("set-cookie");
        if i <= 4 {
            assert_eq!(
                set_cookies.len(),
                1,
                "flow {i} should only set its own cookie (no pruning yet): {set_cookies:?}"
            );
        } else {
            // Flow 5 clears flow 1; flow 6 clears flow 2.
            assert_eq!(
                set_cookies.len(),
                2,
                "flow {i} should clear 1 oldest cookie and set 1 new cookie: {set_cookies:?}"
            );
            let evicted = &all_names[i - 5];
            let clear_hdr = resp
                .set_cookie_header(evicted)
                .unwrap_or_else(|| panic!("expected {evicted} to be cleared on flow {i}"));
            assert!(clear_hdr.contains("Max-Age=0"));
            assert!(clear_hdr.contains("Path=/"));
            jar.retain(|(k, _)| k != evicted);
        }

        // Record the newly set non-empty flow cookie in jar.
        let (new_name, new_val) = set_cookies
            .iter()
            .find_map(|hdr| {
                let (k, v) = hdr.split(';').next()?.split_once('=')?;
                (!v.trim().is_empty()).then(|| (k.trim().to_owned(), v.trim().to_owned()))
            })
            .expect("new flow cookie");
        assert!(new_name.starts_with("__Host-mcpgw_flow."));
        all_names.push(new_name.clone());
        jar.push((new_name, new_val));
        assert!(jar.len() <= 4, "jar must be capped at 4 flow cookies");
    }
    assert_eq!(jar.len(), 4);

    // Sending 6 flow cookies + a malformed flow cookie name in one request must clear 3 valid
    // excess cookies, ignore the malformed name safely, and set 1 new cookie.
    let mut bloated = jar
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>();
    bloated.push("__Host-mcpgw_flow.0123456789abcdef0123456789abcdef=v1".to_owned());
    bloated.push("__Host-mcpgw_flow.fedcba9876543210fedcba9876543210=v2".to_owned());
    bloated.push("__Host-mcpgw_flow.not-hex-name=v3".to_owned());
    let bloated_hdr = bloated.join("; ");
    let r_bloat = http_req(
        gw.mcp_addr,
        "GET",
        &mk_auth_path("st-bloat"),
        &[("Host", MCP_HOST), ("Cookie", &bloated_hdr)],
        b"",
    )
    .await;
    assert_eq!(r_bloat.status, 303);
    let bloat_sc = r_bloat.all_headers("set-cookie");
    let cleared_count = bloat_sc.iter().filter(|h| h.contains("Max-Age=0")).count();
    assert_eq!(
        cleared_count, 3,
        "6 existing valid flow cookies -> must clear 3 excess (leaving 3 + 1 new = 4): {bloat_sc:?}"
    );
    assert!(
        bloat_sc.iter().all(|h| !h.contains("not-hex-name")),
        "malformed cookie name must never be reflected into Set-Cookie"
    );

    // Wait for flow 6 (`tv_login_ttl_secs = 2`) to expire.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let jar_hdr = jar
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    let flow6_cookie = &all_names[5];

    // Prefetch on expired flow stays side-effect-free (200 OK, no Set-Cookie).
    let exp_prefetch = http_req(
        gw.mcp_addr,
        "GET",
        &last_poll_loc,
        &[
            ("Host", MCP_HOST),
            ("Cookie", &jar_hdr),
            ("Sec-Purpose", "prefetch"),
        ],
        b"",
    )
    .await;
    assert_eq!(exp_prefetch.status, 200);
    assert!(exp_prefetch.all_headers("set-cookie").is_empty());

    // Normal GET on expired flow clears ONLY flow 6's cookie and redirects 303 with access_denied + iss!
    let exp_get = http_req(
        gw.mcp_addr,
        "GET",
        &last_poll_loc,
        &[("Host", MCP_HOST), ("Cookie", &jar_hdr)],
        b"",
    )
    .await;
    assert_eq!(exp_get.status, 303);
    assert_eq!(exp_get.all_headers("set-cookie").len(), 1);
    assert!(
        exp_get
            .set_cookie_header(flow6_cookie)
            .unwrap()
            .contains("Max-Age=0")
    );
    let q_exp = query_map(exp_get.header("location").unwrap());
    assert_eq!(
        q_exp.get("error").map(String::as_str),
        Some("access_denied")
    );
    assert_eq!(q_exp.get("state").map(String::as_str), Some("st-6"));
    assert_eq!(q_exp.get("iss").map(String::as_str), Some(MCP_ORIGIN));

    gw.stop().await;
}

// =============================================================================
// E2E 10: SEC-I03 Per-Credential Parallel Upstream OAuth Cookies Do Not Collide
// =============================================================================

async fn mock_upstream_oauth_token_handler(body: Bytes) -> Response {
    let raw = std::str::from_utf8(&body).unwrap_or("");
    let code = url::form_urlencoded::parse(raw.as_bytes())
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| "unknown".to_owned());
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_string(&json!({
            "access_token": format!("upstream-access-token-for-{code}"),
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": format!("upstream-refresh-token-for-{code}")
        }))
        .unwrap(),
    )
        .into_response()
}

#[tokio::test]
async fn e2e_parallel_upstream_oauth_cookies_do_not_collide() {
    let tmp = TempDir::new().unwrap();
    let creds_dir = tmp.path().join("creds");
    let vault_dir = tmp.path().join("vault");
    write_creds(&creds_dir);

    let (oauth_as_addr, _as_tx) =
        spawn_mock_router(Router::new().route("/token", post(mock_upstream_oauth_token_handler)))
            .await;
    let (modern_addr, _m_tx) =
        spawn_mock_router(Router::new().route("/mcp", post(modern_mcp_handler))).await;

    let toml = format!(
        r#"
[server]
mcp_listen = "127.0.0.1:0"
ui_listen = "127.0.0.1:0"

[storage]
dir = "{vault}"
vault_key_file = "storage.key"

[ui]
public_base_url = "{UI_ORIGIN}"
operator_token_file = "operator.token"

[mcp]
public_base_url = "{MCP_ORIGIN}"
signing_key_file = "signing_v1.key"

[credentials.oauth-alpha]
type = "oauth_static"
auth_url = "http://{oauth_as_addr}/authorize"
token_url = "http://{oauth_as_addr}/token"
client_id = "alpha-client"
client_secret_file = "client.secret"

[credentials.oauth-beta]
type = "oauth_static"
auth_url = "http://{oauth_as_addr}/authorize"
token_url = "http://{oauth_as_addr}/token"
client_id = "beta-client"
client_secret_file = "client.secret"

[upstreams.alpha-svc]
url = "http://{modern_addr}/mcp"
credential = "oauth-alpha"

[upstreams.beta-svc]
url = "http://{modern_addr}/mcp"
credential = "oauth-beta"

[clients.assistant]
client_secret_file = "client.secret"
redirect_uris = ["{REDIRECT_URI}"]

[endpoints.default]
path = "/mcp"
upstreams = ["alpha-svc", "beta-svc"]
clients = ["assistant"]
max_concurrent_subscriptions = 8
"#,
        vault = vault_dir.display(),
    );

    let gw = RunningGateway::start(&toml, &creds_dir).await;
    let admin_sess = gw.login_admin().await;
    let ui_session_cookie = format!("__Host-mcpgw_session={admin_sess}");

    // Start BOTH upstream OAuth flows concurrently BEFORE completing either one!
    let start_a = http_req(
        gw.ui_addr,
        "POST",
        "/auth/start/oauth-alpha",
        &[
            ("Host", UI_HOST),
            ("Cookie", &ui_session_cookie),
            ("Sec-Fetch-Site", "same-origin"),
        ],
        b"",
    )
    .await;
    assert_eq!(start_a.status, 303, "start alpha: {}", start_a.body_str());
    let (cookie_a_name, cookie_a_val) = start_a.set_cookie_pair().expect("alpha flow cookie");
    assert_eq!(cookie_a_name, "__Host-mcpgw_oauth_flow.oauth-alpha");
    let state_a = query_map(start_a.header("location").unwrap())
        .get("state")
        .expect("state_a")
        .clone();

    let start_b = http_req(
        gw.ui_addr,
        "POST",
        "/auth/start/oauth-beta",
        &[
            ("Host", UI_HOST),
            ("Cookie", &ui_session_cookie),
            ("Sec-Fetch-Site", "same-origin"),
        ],
        b"",
    )
    .await;
    assert_eq!(start_b.status, 303, "start beta: {}", start_b.body_str());
    let (cookie_b_name, cookie_b_val) = start_b.set_cookie_pair().expect("beta flow cookie");
    assert_eq!(cookie_b_name, "__Host-mcpgw_oauth_flow.oauth-beta");
    let state_b = query_map(start_b.header("location").unwrap())
        .get("state")
        .expect("state_b")
        .clone();

    // Browser jar holds session + BOTH per-credential OAuth flow cookies simultaneously!
    let combined_jar = format!(
        "{ui_session_cookie}; {cookie_a_name}={cookie_a_val}; {cookie_b_name}={cookie_b_val}"
    );

    // Complete oauth-alpha first -> clears ONLY oauth-alpha's flow cookie!
    let cb_a_q = form_encode(&[("code", "code-alpha"), ("state", &state_a)]);
    let cb_a = http_req(
        gw.ui_addr,
        "GET",
        &format!("/auth/callback/oauth-alpha?{cb_a_q}"),
        &[("Host", UI_HOST), ("Cookie", &combined_jar)],
        b"",
    )
    .await;
    assert_eq!(cb_a.status, 303, "callback alpha: {}", cb_a.body_str());
    assert_eq!(cb_a.header("location"), Some("/?notice=connected"));
    assert!(
        cb_a.set_cookie_header(&cookie_a_name)
            .unwrap()
            .contains("Max-Age=0")
    );
    assert!(
        cb_a.set_cookie_header(&cookie_b_name).is_none(),
        "completing oauth-alpha must NOT clear oauth-beta's cookie"
    );

    // Complete oauth-beta second -> succeeds using its intact per-credential flow cookie!
    let jar_after_a = format!("{ui_session_cookie}; {cookie_b_name}={cookie_b_val}");
    let cb_b_q = form_encode(&[("code", "code-beta"), ("state", &state_b)]);
    let cb_b = http_req(
        gw.ui_addr,
        "GET",
        &format!("/auth/callback/oauth-beta?{cb_b_q}"),
        &[("Host", UI_HOST), ("Cookie", &jar_after_a)],
        b"",
    )
    .await;
    assert_eq!(cb_b.status, 303, "callback beta: {}", cb_b.body_str());
    assert_eq!(cb_b.header("location"), Some("/?notice=connected"));
    assert!(
        cb_b.set_cookie_header(&cookie_b_name)
            .unwrap()
            .contains("Max-Age=0")
    );

    // Verify BOTH credentials are now Active in /api/status.
    let status = http_req(
        gw.ui_addr,
        "GET",
        "/api/status",
        &[("Host", UI_HOST), ("Cookie", &ui_session_cookie)],
        b"",
    )
    .await;
    assert_eq!(status.status, 200);
    let creds = status.json()["credentials"].as_array().unwrap().clone();
    assert_eq!(creds.len(), 2);
    for c in &creds {
        assert_eq!(c["state"], json!("active"), "credential not active: {c}");
    }

    gw.stop().await;
}

// =============================================================================
// E2E 11: SEC-L09 Operator Login Rate Limiting Returns 429 + Retry-After
// =============================================================================

#[tokio::test]
async fn e2e_operator_login_rate_limiting_returns_429_with_retry_after() {
    let tmp = TempDir::new().unwrap();
    let creds_dir = tmp.path().join("creds");
    let vault_dir = tmp.path().join("vault");
    write_creds(&creds_dir);

    let (modern_addr, _m_tx) =
        spawn_mock_router(Router::new().route("/mcp", post(modern_mcp_handler))).await;
    let toml = base_gateway_toml(
        &vault_dir,
        &format!("http://{modern_addr}/mcp"),
        &format!("http://{modern_addr}/mcp"),
    );
    let gw = RunningGateway::start(&toml, &creds_dir).await;

    let wrong_body = form_encode(&[("token", "wrong-operator-token-000000000000000000000")]);
    for attempt in 1..=gateway_auth::MAX_OP_AUTH_FAILURES {
        let resp = http_req(
            gw.ui_addr,
            "POST",
            "/login",
            &[
                ("Host", UI_HOST),
                ("Sec-Fetch-Site", "same-origin"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            wrong_body.as_bytes(),
        )
        .await;
        assert_eq!(
            resp.status, 401,
            "failed attempt {attempt} before lockout should return 401"
        );
    }

    // Next POST /login MUST return 429 Too Many Requests + Retry-After header + friendly error!
    let limited_login = http_req(
        gw.ui_addr,
        "POST",
        "/login",
        &[
            ("Host", UI_HOST),
            ("Sec-Fetch-Site", "same-origin"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        wrong_body.as_bytes(),
    )
    .await;
    assert_eq!(limited_login.status, 429);
    let retry_after: u64 = limited_login
        .header("retry-after")
        .expect("Retry-After header on 429 /login")
        .parse()
        .expect("numeric Retry-After");
    assert!(
        (1..=gateway_auth::OP_AUTH_COOLDOWN_SECS).contains(&retry_after),
        "unexpected Retry-After: {retry_after}"
    );
    assert!(
        limited_login
            .body_str()
            .contains("Too many failed login attempts"),
        "expected friendly throttle message, got: {}",
        limited_login.body_str()
    );

    // Bearer auth to GET /api/status during cooldown MUST ALSO return 429 + Retry-After!
    let limited_api = http_req(
        gw.ui_addr,
        "GET",
        "/api/status",
        &[
            ("Host", UI_HOST),
            ("Authorization", &format!("Bearer {OPERATOR_TOKEN}")),
        ],
        b"",
    )
    .await;
    assert_eq!(limited_api.status, 429);
    let api_retry: u64 = limited_api
        .header("retry-after")
        .expect("Retry-After header on 429 /api/status")
        .parse()
        .expect("numeric Retry-After");
    assert!((1..=gateway_auth::OP_AUTH_COOLDOWN_SECS).contains(&api_retry));
    assert_eq!(limited_api.json()["error"], json!("rate_limited"));

    gw.stop().await;
}
