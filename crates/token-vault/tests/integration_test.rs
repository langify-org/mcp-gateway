use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Form, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use token_vault::{
    BeginOutcome, CredentialId, CredentialStateKind, FlowNonce, Guarded, OutboundRequest,
    OutboundResponse, Parsed, PendingError, RemoteRevocation, ShutdownHandle, TimeoutKind,
    TransportError, UnixSecs, UpstreamId, VaultAdmin, VaultAdminError, VaultClient,
    VaultConfigSnapshot, VaultSpec, empty_body, full_body, open, parse_endpoints_fingerprint_hex,
};
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc};
use url::Url;

/// Dummy Layer 2 capability proof type for integration tests (mirrors `gateway_auth::OperatorProof`).
struct TestOperatorProof;

const TEST_NOW: UnixSecs = UnixSecs::new(1_750_000_000);

// =============================================================================
// Mock Authorization Server + Mock Upstream
// =============================================================================

#[derive(Clone)]
struct MockAsState {
    base_url: String,
    alt_token_path: Arc<AtomicBool>,
    dcr_hits: Arc<AtomicUsize>,
    v1_token_hits: Arc<AtomicUsize>,
    v2_token_hits: Arc<AtomicUsize>,
    revoked_tokens: Arc<Mutex<Vec<(String, String)>>>,
    pending_codes: Arc<Mutex<BTreeMap<String, String>>>,
    next_tok: Arc<AtomicUsize>,
    issue_refresh: Arc<AtomicBool>,
    rotate_refresh: Arc<AtomicBool>,
    huge_expires_in: Arc<AtomicBool>,
    refresh_error: Arc<Mutex<Option<&'static str>>>,
    refresh_delay_ms: Arc<AtomicUsize>,
    refresh_entered: Arc<Notify>,
    refresh_release: Arc<Notify>,
    hold_refresh: Arc<AtomicBool>,
    revoke_entered: Arc<Notify>,
    revoke_release: Arc<Notify>,
    hold_revoke: Arc<AtomicBool>,
    fail_revoke: Arc<AtomicBool>,
    hide_revocation_endpoint: Arc<AtomicBool>,
}

impl MockAsState {
    fn new(base_url: String) -> Self {
        Self {
            base_url,
            alt_token_path: Arc::new(AtomicBool::new(false)),
            dcr_hits: Arc::new(AtomicUsize::new(0)),
            v1_token_hits: Arc::new(AtomicUsize::new(0)),
            v2_token_hits: Arc::new(AtomicUsize::new(0)),
            revoked_tokens: Arc::new(Mutex::new(Vec::new())),
            pending_codes: Arc::new(Mutex::new(BTreeMap::new())),
            next_tok: Arc::new(AtomicUsize::new(1)),
            issue_refresh: Arc::new(AtomicBool::new(true)),
            rotate_refresh: Arc::new(AtomicBool::new(false)),
            huge_expires_in: Arc::new(AtomicBool::new(false)),
            refresh_error: Arc::new(Mutex::new(None)),
            refresh_delay_ms: Arc::new(AtomicUsize::new(0)),
            refresh_entered: Arc::new(Notify::new()),
            refresh_release: Arc::new(Notify::new()),
            hold_refresh: Arc::new(AtomicBool::new(false)),
            revoke_entered: Arc::new(Notify::new()),
            revoke_release: Arc::new(Notify::new()),
            hold_revoke: Arc::new(AtomicBool::new(false)),
            fail_revoke: Arc::new(AtomicBool::new(false)),
            hide_revocation_endpoint: Arc::new(AtomicBool::new(false)),
        }
    }

    fn issue_auth_code(&self, authorize_url: &str) -> (String, String) {
        let u = Url::parse(authorize_url).expect("valid authorize_url");
        let params: BTreeMap<String, String> = u
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(
            params.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        let challenge = params
            .get("code_challenge")
            .expect("pkce challenge")
            .clone();
        let state = params.get("state").expect("state").clone();
        let code = format!("code-{}", self.next_tok.fetch_add(1, Ordering::SeqCst));
        self.pending_codes
            .lock()
            .unwrap()
            .insert(code.clone(), challenge);
        (code, state)
    }
}

async fn as_metadata(State(st): State<MockAsState>) -> Json<Value> {
    let token_ep = if st.alt_token_path.load(Ordering::SeqCst) {
        format!("{}/token-v2", st.base_url)
    } else {
        format!("{}/token", st.base_url)
    };
    let mut meta = json!({
        "issuer": st.base_url,
        "authorization_endpoint": format!("{}/authorize", st.base_url),
        "token_endpoint": token_ep,
        "revocation_endpoint": format!("{}/revoke", st.base_url),
        "registration_endpoint": format!("{}/register", st.base_url),
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": true
    });
    if st.hide_revocation_endpoint.load(Ordering::SeqCst) {
        meta.as_object_mut().unwrap().remove("revocation_endpoint");
    }
    Json(meta)
}

async fn as_register(State(st): State<MockAsState>, Json(_body): Json<Value>) -> Response {
    let n = st.dcr_hits.fetch_add(1, Ordering::SeqCst) + 1;
    (
        StatusCode::CREATED,
        Json(json!({ "client_id": format!("dcr-client-{n}") })),
    )
        .into_response()
}

async fn as_token_v1(
    State(st): State<MockAsState>,
    Form(form): Form<BTreeMap<String, String>>,
) -> Response {
    st.v1_token_hits.fetch_add(1, Ordering::SeqCst);
    handle_token_exchange(st, form).await
}

async fn as_token_v2(
    State(st): State<MockAsState>,
    Form(form): Form<BTreeMap<String, String>>,
) -> Response {
    st.v2_token_hits.fetch_add(1, Ordering::SeqCst);
    handle_token_exchange(st, form).await
}

async fn handle_token_exchange(st: MockAsState, form: BTreeMap<String, String>) -> Response {
    let grant_type = form.get("grant_type").map(String::as_str).unwrap_or("");
    match grant_type {
        "authorization_code" => {
            let code = form.get("code").cloned().unwrap_or_default();
            let verifier = form.get("code_verifier").cloned().unwrap_or_default();
            let expected = st.pending_codes.lock().unwrap().remove(&code);
            let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            if expected.as_deref() != Some(computed.as_str()) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "invalid_grant", "error_description": "bad pkce" })),
                )
                    .into_response();
            }
            let n = st.next_tok.fetch_add(1, Ordering::SeqCst);
            let exp: u64 = if st.huge_expires_in.load(Ordering::SeqCst) {
                u64::MAX
            } else {
                3600
            };
            let mut body = json!({
                "access_token": format!("acc-{n}"),
                "token_type": "Bearer",
                "expires_in": exp,
            });
            if st.issue_refresh.load(Ordering::SeqCst) {
                body["refresh_token"] = json!(format!("ref-{n}"));
            }
            Json(body).into_response()
        }
        "refresh_token" => {
            if st.hold_refresh.load(Ordering::SeqCst) {
                st.refresh_entered.notify_waiters();
                st.refresh_release.notified().await;
            }
            let delay = st.refresh_delay_ms.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay as u64)).await;
            }
            if let Some(err) = *st.refresh_error.lock().unwrap() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": err, "error_description": "mock error" })),
                )
                    .into_response();
            }
            let n = st.next_tok.fetch_add(1, Ordering::SeqCst);
            let mut body = json!({
                "access_token": format!("acc-refreshed-{n}"),
                "token_type": "Bearer",
                "expires_in": 3600,
            });
            if st.rotate_refresh.load(Ordering::SeqCst) {
                body["refresh_token"] = json!(format!("ref-rotated-{n}"));
            }
            Json(body).into_response()
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "unsupported_grant_type" })),
        )
            .into_response(),
    }
}

async fn as_revoke(
    State(st): State<MockAsState>,
    Form(form): Form<BTreeMap<String, String>>,
) -> StatusCode {
    if st.hold_revoke.load(Ordering::SeqCst) {
        st.revoke_entered.notify_waiters();
        st.revoke_release.notified().await;
    }
    if st.fail_revoke.load(Ordering::SeqCst) {
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    let tok = form.get("token").cloned().unwrap_or_default();
    let hint = form.get("token_type_hint").cloned().unwrap_or_default();
    st.revoked_tokens.lock().unwrap().push((hint, tok));
    StatusCode::OK
}

async fn spawn_mock_as() -> (MockAsState, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = MockAsState::new(format!("http://{addr}"));
    let app = Router::new()
        .route("/.well-known/oauth-authorization-server", get(as_metadata))
        .route("/register", post(as_register))
        .route("/token", post(as_token_v1))
        .route("/token-v2", post(as_token_v2))
        .route("/revoke", post(as_revoke))
        .with_state(st.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (st, addr)
}

#[derive(Clone)]
struct MockUpstreamState {
    hits: Arc<AtomicUsize>,
    reject_first_token: Arc<Mutex<Option<String>>>,
    sse_release: Arc<Notify>,
    stream_release: Arc<Notify>,
}

impl MockUpstreamState {
    fn new() -> Self {
        Self {
            hits: Arc::new(AtomicUsize::new(0)),
            reject_first_token: Arc::new(Mutex::new(None)),
            sse_release: Arc::new(Notify::new()),
            stream_release: Arc::new(Notify::new()),
        }
    }
}

async fn upstream_handler(
    State(st): State<MockUpstreamState>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    body: Bytes,
) -> Response {
    st.hits.fetch_add(1, Ordering::SeqCst);
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let mode = headers
        .get("x-test-mode")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    if let Some(bad_tok) = st.reject_first_token.lock().unwrap().clone()
        && auth.as_deref() == Some(format!("Bearer {bad_tok}").as_str())
    {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"up\"")],
            "unauthorized",
        )
            .into_response();
    }

    match mode.as_deref() {
        Some("304") => StatusCode::NOT_MODIFIED.into_response(),
        Some("302") => (
            StatusCode::FOUND,
            [(header::LOCATION, "https://evil.example.com/")],
        )
            .into_response(),
        Some("401") => (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"up\"")],
            "unauthorized",
        )
            .into_response(),
        Some("500") => (
            StatusCode::INTERNAL_SERVER_ERROR,
            [
                (header::SET_COOKIE, "err_sess=leak"),
                (header::WWW_AUTHENTICATE, "Bearer error=\"server\""),
            ],
            Json(json!({ "error": "upstream_boom" })),
        )
            .into_response(),
        Some("slow-header") => {
            tokio::time::sleep(Duration::from_millis(2_000)).await;
            StatusCode::OK.into_response()
        }
        Some("sse-gated") => {
            let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
            let release = Arc::clone(&st.sse_release);
            tokio::spawn(async move {
                let _ = tx.send(Ok(Bytes::from_static(b"data: hello\n\n"))).await;
                release.notified().await;
                let _ = tx.send(Ok(Bytes::from_static(b"data: bye\n\n"))).await;
            });
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .header(header::SET_COOKIE, "up_sess=leak")
                .body(Body::new(ChannelBody { rx }))
                .unwrap()
        }
        Some("stream-gated") => {
            let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
            let release = Arc::clone(&st.stream_release);
            tokio::spawn(async move {
                let _ = tx.send(Ok(Bytes::from_static(b"data: sub-ack\n\n"))).await;
                release.notified().await;
                let _ = tx.send(Ok(Bytes::from_static(b"data: sub-end\n\n"))).await;
            });
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
                .body(Body::new(ChannelBody { rx }))
                .unwrap()
        }
        Some("sse-long-progress") => {
            // Sends chunks at 0ms, 600ms, 1300ms — exceeds 1s rpc_json_total_timeout_secs
            // while staying well under 4s stream_idle_timeout_secs!
            let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
            tokio::spawn(async move {
                let _ = tx.send(Ok(Bytes::from_static(b"data: p1\n\n"))).await;
                tokio::time::sleep(Duration::from_millis(600)).await;
                let _ = tx.send(Ok(Bytes::from_static(b"data: p2\n\n"))).await;
                tokio::time::sleep(Duration::from_millis(700)).await;
                let _ = tx.send(Ok(Bytes::from_static(b"data: done\n\n"))).await;
            });
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
                .body(Body::new(ChannelBody { rx }))
                .unwrap()
        }
        Some("sse-quiet-1300ms") => {
            // Sends chunk 1, stays quiet for 1300ms, then sends chunk 2.
            let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
            tokio::spawn(async move {
                let _ = tx.send(Ok(Bytes::from_static(b"data: q1\n\n"))).await;
                tokio::time::sleep(Duration::from_millis(1_300)).await;
                let _ = tx.send(Ok(Bytes::from_static(b"data: q2\n\n"))).await;
            });
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(Body::new(ChannelBody { rx }))
                .unwrap()
        }
        Some("json-slow-body") => {
            // Non-SSE JSON response whose body stalls past 1s rpc_json_total_timeout_secs.
            let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
            tokio::spawn(async move {
                let _ = tx.send(Ok(Bytes::from_static(b"{\"part\":1,"))).await;
                tokio::time::sleep(Duration::from_millis(1_500)).await;
                let _ = tx.send(Ok(Bytes::from_static(b"\"part\":2}"))).await;
            });
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::new(ChannelBody { rx }))
                .unwrap()
        }
        _ => (
            StatusCode::OK,
            [(header::SET_COOKIE, "up_cookie=should_strip")],
            Json(json!({
                "path": uri.path(),
                "auth": auth,
                "cookie": headers.get(header::COOKIE).and_then(|v| v.to_str().ok()),
                "api_key": headers.get("x-api-key").and_then(|v| v.to_str().ok()),
                "env": headers.get("x-env").and_then(|v| v.to_str().ok()),
                "body_len": body.len(),
            })),
        )
            .into_response(),
    }
}

struct ChannelBody {
    rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
}

impl http_body::Body for ChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(Ok(b))) => {
                std::task::Poll::Ready(Some(Ok(http_body::Frame::data(b))))
            }
            std::task::Poll::Ready(Some(Err(e))) => std::task::Poll::Ready(Some(Err(e))),
            std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

async fn spawn_mock_upstream() -> (MockUpstreamState, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = MockUpstreamState::new();
    let app = Router::new()
        .route("/{*rest}", any(upstream_handler))
        .route("/", any(upstream_handler))
        .with_state(st.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (st, addr)
}

// =============================================================================
// Fixture Builder
// =============================================================================

struct Fixture {
    _tmp: TempDir,
    toml_cfg: String,
}

impl Fixture {
    fn new(
        as_url: &str,
        up_url: &str,
        max_rpc: usize,
        max_streams: usize,
        cred_extra: &str,
    ) -> Self {
        let tmp = TempDir::new().unwrap();
        let secrets_dir = tmp.path().join("secrets");
        fs::create_dir_all(&secrets_dir).unwrap();
        let key_file = secrets_dir.join("vault.key");
        fs::write(&key_file, [0x42u8; 32]).unwrap();
        let vault_dir = tmp.path().join("vault");

        let toml_cfg = format!(
            r#"
callback_base_url = "http://127.0.0.1:18092"

[runtime]
max_concurrent_rpc = {max_rpc}
max_concurrent_streams = {max_streams}

[storage]
dir = "{vault}"
vault_key_file = "{key}"

[credentials.oauth]
type = "oauth_dcr"
auth_server = "{as_url}"
scopes = ["read"]
{cred_extra}

[upstreams.svc]
url = "{up_url}/mcp"
credential = "oauth"
"#,
            vault = vault_dir.display(),
            key = key_file.display(),
        );
        Self {
            _tmp: tmp,
            toml_cfg,
        }
    }

    fn open(
        &self,
    ) -> (
        VaultClient,
        Guarded<VaultAdmin, TestOperatorProof>,
        ShutdownHandle,
    ) {
        let spec: VaultSpec<Parsed> = toml::from_str(&self.toml_cfg).unwrap();
        open::<TestOperatorProof>(spec, None, TEST_NOW).unwrap()
    }
}

fn svc_id() -> UpstreamId {
    UpstreamId::parse("svc").unwrap()
}

fn mode_req(method: Method, mode: Option<&str>) -> OutboundRequest {
    let mut h = HeaderMap::new();
    if let Some(m) = mode {
        h.insert(
            HeaderName::from_static("x-test-mode"),
            HeaderValue::from_str(m).unwrap(),
        );
    }
    OutboundRequest::new(method, h, empty_body())
}

async fn resp_json(resp: OutboundResponse) -> (StatusCode, HeaderMap, Value) {
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, val)
}

async fn complete_dcr_login(admin: &VaultAdmin, as_st: &MockAsState, id: &CredentialId) {
    let (authorize_url, flow_nonce) = match admin.begin_connect(id, None).await.unwrap() {
        BeginOutcome::Confirm {
            fingerprint_hex, ..
        } => {
            let fp = parse_endpoints_fingerprint_hex(&fingerprint_hex).unwrap();
            match admin.begin_connect(id, Some(fp)).await.unwrap() {
                BeginOutcome::Redirect {
                    authorize_url,
                    flow_nonce,
                    ..
                } => (authorize_url, flow_nonce),
                other => panic!("expected Redirect after confirm, got {other:?}"),
            }
        }
        BeginOutcome::Redirect {
            authorize_url,
            flow_nonce,
            ..
        } => (authorize_url, flow_nonce),
    };
    // Simulate Layer 2 cookie round-trip via FlowNonce::encode / FlowNonce::decode.
    let cookie_val = flow_nonce.encode();
    let decoded_nonce = FlowNonce::decode(&cookie_val).unwrap();
    let (code, state) = as_st.issue_auth_code(&authorize_url);
    admin
        .finish_connect(id, &code, &state, Some(&as_st.base_url), &decoded_nonce)
        .await
        .unwrap();
}

// =============================================================================
// E2E Tests Covering Stage 2A Requirements & Preserved Vault Invariants
// =============================================================================

#[tokio::test]
async fn unknown_upstream_forbidden_methods_headers_and_typed_transport_errors() {
    let (as_st, _) = spawn_mock_as().await;
    let (up_st, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 8, 4, "");
    let (vc, guarded_admin, _) = fix.open();
    let proof = TestOperatorProof;
    let admin = guarded_admin.access(&proof);
    let id = CredentialId::parse("oauth").unwrap();
    let svc = svc_id();

    // Unconnected OAuth credential returns typed TransportError::AuthRequired (zero JSON sniffing!).
    assert_eq!(
        vc.send_rpc(&svc, mode_req(Method::POST, None))
            .await
            .unwrap_err(),
        TransportError::AuthRequired {
            upstream: svc.clone()
        }
    );

    complete_dcr_login(admin, &as_st, &id).await;
    assert_eq!(vc.upstreams(), vec![svc.clone()]);
    assert!(vc.has_upstream(&svc));

    // Unknown upstream -> TransportError::Unreachable (never 401).
    let unknown = UpstreamId::parse("nonexistent").unwrap();
    assert!(matches!(
        vc.send_rpc(&unknown, mode_req(Method::POST, None)).await,
        Err(TransportError::Unreachable { upstream, .. }) if upstream == unknown
    ));

    // TRACE / CONNECT -> TransportError::Protocol (never 401).
    assert!(matches!(
        vc.send_rpc(&svc, mode_req(Method::TRACE, None)).await,
        Err(TransportError::Protocol { upstream, .. }) if upstream == svc
    ));
    assert!(matches!(
        vc.send_rpc(&svc, mode_req(Method::CONNECT, None)).await,
        Err(TransportError::Protocol { upstream, .. }) if upstream == svc
    ));
    assert_eq!(up_st.hits.load(Ordering::SeqCst), 0);

    // Upstream 304 passes through; 302 maps to TransportError::Protocol (no redirect follow).
    let r304 = vc
        .send_rpc(&svc, mode_req(Method::GET, Some("304")))
        .await
        .unwrap();
    assert_eq!(r304.status(), StatusCode::NOT_MODIFIED);
    assert!(matches!(
        vc.send_rpc(&svc, mode_req(Method::GET, Some("302"))).await,
        Err(TransportError::Protocol { upstream, .. }) if upstream == svc
    ));

    // Upstream 500 passes through with Set-Cookie and WWW-Authenticate stripped.
    let (s500, h500, j500) = resp_json(
        vc.send_rpc(&svc, mode_req(Method::POST, Some("500")))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(s500, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!h500.contains_key(header::SET_COOKIE));
    assert!(!h500.contains_key(header::WWW_AUTHENTICATE));
    assert_eq!(j500["error"], "upstream_boom");

    // Caller-supplied Authorization & Cookie stripped; upstream path exact; Set-Cookie stripped.
    let mut spoof_headers = HeaderMap::new();
    spoof_headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer caller-spoofed"),
    );
    spoof_headers.insert(
        header::COOKIE,
        HeaderValue::from_static("__Host-mcpgw_session=leak"),
    );
    let (st, resp_hdrs, body) = resp_json(
        vc.send_rpc(&svc, OutboundRequest::post(spoof_headers, empty_body()))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!resp_hdrs.contains_key(header::SET_COOKIE));
    assert_eq!(body["path"], "/mcp");
    assert!(body["cookie"].is_null(), "Cookie header must be stripped");
    assert_ne!(body["auth"], "Bearer caller-spoofed");
    assert!(body["auth"].as_str().unwrap().starts_with("Bearer acc-"));
}

#[tokio::test]
async fn unauthenticated_upstream_and_extra_header_files_work_without_credentials() {
    let (_, up_addr) = spawn_mock_upstream().await;
    let tmp = TempDir::new().unwrap();
    let sec = tmp.path().join("sec");
    fs::create_dir_all(&sec).unwrap();
    fs::write(sec.join("vault.key"), [0x61u8; 32]).unwrap();
    fs::write(sec.join("docs.key"), "secret-docs-api-key-999").unwrap();

    let cfg = format!(
        r#"
callback_base_url = "http://127.0.0.1:18092"

[storage]
dir = "{vault}"
vault_key_file = "vault.key"

[upstreams.public-docs]
url = "http://{up_addr}/public-mcp"
extra_headers = {{ "X-Env" = "prod" }}
extra_header_files = {{ "X-Api-Key" = "docs.key" }}
"#,
        vault = tmp.path().join("vault").display(),
    );
    let spec: VaultSpec<Parsed> = toml::from_str(&cfg).unwrap();
    let (vc, guarded_admin, _) = open::<TestOperatorProof>(spec, Some(&sec), TEST_NOW).unwrap();
    let proof = TestOperatorProof;
    let admin = guarded_admin.access(&proof);
    assert!(admin.list_credentials().is_empty());
    assert_eq!(admin.admin_epoch(), 1);

    let uid = UpstreamId::parse("public-docs").unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer caller-token"),
    );
    headers.insert(header::COOKIE, HeaderValue::from_static("sid=leak"));
    headers.insert(
        HeaderName::from_static("x-api-key"),
        HeaderValue::from_static("spoofed-key"),
    );

    let (st, resp_hdrs, body) = resp_json(
        vc.send_rpc(&uid, OutboundRequest::post(headers, full_body("{}")))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!resp_hdrs.contains_key(header::SET_COOKIE));
    assert_eq!(body["path"], "/public-mcp");
    assert!(
        body["auth"].is_null(),
        "unauthenticated upstream must not leak caller Authorization"
    );
    assert!(body["cookie"].is_null());
    assert_eq!(body["api_key"], "secret-docs-api-key-999");
    assert_eq!(body["env"], "prod");

    // Upstream 401 on unauthenticated upstream still maps to TransportError::Protocol (never 401).
    assert!(matches!(
        vc.send_rpc(&uid, mode_req(Method::POST, Some("401"))).await,
        Err(TransportError::Protocol { upstream, .. }) if upstream == uid
    ));
}

#[tokio::test]
async fn dual_permit_pool_isolation_rpc_and_stream_do_not_starve_each_other() {
    let (as_st, _) = spawn_mock_as().await;
    let (up_st, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 1, 1, "");
    let (vc, guarded_admin, _) = fix.open();
    let proof = TestOperatorProof;
    let id = CredentialId::parse("oauth").unwrap();
    complete_dcr_login(guarded_admin.access(&proof), &as_st, &id).await;
    let svc = svc_id();

    // 1. Exhaust stream_permits (1/1): second open_stream -> Overloaded, but send_rpc SUCCEEDS!
    let mut sub_resp = vc
        .open_stream(&svc, mode_req(Method::POST, Some("stream-gated")))
        .await
        .unwrap();
    assert_eq!(sub_resp.status(), StatusCode::OK);
    let first = sub_resp.body_mut().frame().await.unwrap().unwrap();
    assert_eq!(
        first.into_data().unwrap(),
        Bytes::from_static(b"data: sub-ack\n\n")
    );

    assert_eq!(
        vc.open_stream(&svc, mode_req(Method::POST, None))
            .await
            .unwrap_err(),
        TransportError::Overloaded {
            upstream: svc.clone()
        }
    );

    // send_rpc MUST NOT be blocked by saturated stream_permits!
    let (rpc_st, _, _) = resp_json(
        vc.send_rpc(&svc, mode_req(Method::POST, None))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(rpc_st, StatusCode::OK);

    // Release stream permit -> open_stream works again.
    up_st.stream_release.notify_waiters();
    let _ = sub_resp.into_body().collect().await.unwrap();

    // 2. Exhaust rpc_permits (1/1) with SSE tools/call: second send_rpc -> Overloaded,
    //    but open_stream STILL SUCCEEDS!
    let mut rpc_sse = vc
        .send_rpc(&svc, mode_req(Method::POST, Some("sse-gated")))
        .await
        .unwrap();
    assert_eq!(rpc_sse.status(), StatusCode::OK);
    let sse_first = rpc_sse.body_mut().frame().await.unwrap().unwrap();
    assert_eq!(
        sse_first.into_data().unwrap(),
        Bytes::from_static(b"data: hello\n\n")
    );

    assert_eq!(
        vc.send_rpc(&svc, mode_req(Method::POST, None))
            .await
            .unwrap_err(),
        TransportError::Overloaded {
            upstream: svc.clone()
        }
    );

    // open_stream MUST NOT be blocked by saturated rpc_permits!
    let sub_ok = vc
        .open_stream(&svc, mode_req(Method::POST, None))
        .await
        .unwrap();
    assert_eq!(sub_ok.status(), StatusCode::OK);
    let _ = sub_ok.into_body().collect().await.unwrap();

    // Release rpc SSE stream -> send_rpc succeeds again!
    up_st.sse_release.notify_waiters();
    let _ = rpc_sse.into_body().collect().await.unwrap();
    let rpc_after = vc
        .send_rpc(&svc, mode_req(Method::POST, None))
        .await
        .unwrap();
    assert_eq!(rpc_after.status(), StatusCode::OK);
}

#[tokio::test]
async fn sse_rpc_survives_json_total_timeout_while_json_aborts_and_open_stream_survives_idle() {
    let (_, up_addr) = spawn_mock_upstream().await;
    let tmp = TempDir::new().unwrap();
    let sec = tmp.path().join("sec");
    fs::create_dir_all(&sec).unwrap();
    fs::write(sec.join("vault.key"), [0x71u8; 32]).unwrap();

    let cfg = format!(
        r#"
callback_base_url = "http://127.0.0.1:18092"

[runtime]
rpc_header_timeout_secs = 5
rpc_json_total_timeout_secs = 1
stream_idle_timeout_secs = 4
max_concurrent_rpc = 1
max_concurrent_streams = 1

[storage]
dir = "{vault}"
vault_key_file = "{key}"

[upstreams.long-sse]
url = "http://{up_addr}/mcp"

[upstreams.short-idle]
url = "http://{up_addr}/mcp"
[upstreams.short-idle.timeouts]
rpc_header_timeout_secs = 1
stream_idle_timeout_secs = 1
"#,
        vault = tmp.path().join("vault").display(),
        key = sec.join("vault.key").display(),
    );
    let spec: VaultSpec<Parsed> = toml::from_str(&cfg).unwrap();
    let (vc, _, _) = open::<TestOperatorProof>(spec, None, TEST_NOW).unwrap();
    let long_sse = UpstreamId::parse("long-sse").unwrap();
    let short_idle = UpstreamId::parse("short-idle").unwrap();

    // A. SSE tools/call on send_rpc lasts 1.3s (> rpc_json_total_timeout_secs=1s) and SUCCEEDS!
    let resp = vc
        .send_rpc(&long_sse, mode_req(Method::POST, Some("sse-long-progress")))
        .await
        .unwrap();
    assert!(resp.is_event_stream());
    let all = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        all,
        Bytes::from_static(b"data: p1\n\ndata: p2\n\ndata: done\n\n")
    );

    // B. Non-SSE application/json body taking 1.5s IS aborted by rpc_json_total_timeout_secs=1s
    //    AND releases the single rpc_permit immediately!
    let json_resp = vc
        .send_rpc(&long_sse, mode_req(Method::POST, Some("json-slow-body")))
        .await
        .unwrap();
    assert!(!json_resp.is_event_stream());
    let err = json_resp.into_body().collect().await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    // Permit was immediately released (max_concurrent_rpc = 1):
    assert_eq!(
        vc.send_rpc(&long_sse, mode_req(Method::POST, None))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // C. SSE send_rpc exceeding per-upstream stream_idle_timeout_secs=1s IS aborted with TimedOut!
    let idle_resp = vc
        .send_rpc(
            &short_idle,
            mode_req(Method::POST, Some("sse-quiet-1300ms")),
        )
        .await
        .unwrap();
    let idle_err = idle_resp.into_body().collect().await.unwrap_err();
    assert_eq!(idle_err.kind(), std::io::ErrorKind::TimedOut);

    // D. open_stream on the SAME short-idle upstream stays alive across 1.3s silence (M-7)!
    let stream_resp = vc
        .open_stream(
            &short_idle,
            mode_req(Method::POST, Some("sse-quiet-1300ms")),
        )
        .await
        .unwrap();
    let stream_bytes = stream_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        stream_bytes,
        Bytes::from_static(b"data: q1\n\ndata: q2\n\n")
    );

    // E. Per-upstream rpc_header_timeout_secs=1 triggers TransportError::Timeout(Header)!
    assert_eq!(
        vc.send_rpc(&short_idle, mode_req(Method::POST, Some("slow-header")))
            .await
            .unwrap_err(),
        TransportError::Timeout {
            upstream: short_idle,
            kind: TimeoutKind::Header,
        }
    );
}

#[tokio::test]
async fn h2_huge_expires_in_clamps_persists_and_reloads_cleanly() {
    let (as_st, _) = spawn_mock_as().await;
    as_st.huge_expires_in.store(true, Ordering::SeqCst);
    let (_, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 8, 4, "");
    let id = CredentialId::parse("oauth").unwrap();
    let svc = svc_id();
    let proof = TestOperatorProof;

    {
        let (vc, guarded_admin, _) = fix.open();
        complete_dcr_login(guarded_admin.access(&proof), &as_st, &id).await;
        let r = vc
            .send_rpc(&svc, mode_req(Method::POST, None))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    let (vc2, guarded_admin2, _) = fix.open();
    let st = guarded_admin2.access(&proof).status();
    assert_eq!(st.credentials[0].state, CredentialStateKind::Active);
    let r2 = vc2
        .send_rpc(&svc, mode_req(Method::POST, None))
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
}

#[tokio::test]
async fn h3_abandoned_relogin_with_changed_endpoints_never_mutates_live_grant() {
    let (as_st, _) = spawn_mock_as().await;
    let (up_st, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 8, 4, "");
    let (vc, guarded_admin, _) = fix.open();
    let proof = TestOperatorProof;
    let admin = guarded_admin.access(&proof);
    let id = CredentialId::parse("oauth").unwrap();
    let svc = svc_id();

    complete_dcr_login(admin, &as_st, &id).await;
    assert_eq!(as_st.v1_token_hits.load(Ordering::SeqCst), 1);

    as_st.alt_token_path.store(true, Ordering::SeqCst);
    let fp = match admin.begin_connect(&id, None).await.unwrap() {
        BeginOutcome::Confirm {
            changed,
            fingerprint_hex,
            ..
        } => {
            assert!(changed);
            parse_endpoints_fingerprint_hex(&fingerprint_hex).unwrap()
        }
        other => panic!("expected Confirm(changed=true), got {other:?}"),
    };
    assert!(matches!(
        admin.begin_connect(&id, Some(fp)).await.unwrap(),
        BeginOutcome::Redirect { .. }
    ));

    *up_st.reject_first_token.lock().unwrap() = Some("acc-2".into());
    let (status, _, _) = resp_json(
        vc.send_rpc(&svc, mode_req(Method::POST, None))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(as_st.v1_token_hits.load(Ordering::SeqCst), 2);
    assert_eq!(as_st.v2_token_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn m1_watchdog_recovers_wedged_refresh_slot_cleanly() {
    let (as_st, _) = spawn_mock_as().await;
    let (up_st, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 8, 4, "");
    let (vc, guarded_admin, _) = fix.open();
    vc.set_refresh_timeout(Duration::from_secs(1));

    let proof = TestOperatorProof;
    let admin = guarded_admin.access(&proof);
    let id = CredentialId::parse("oauth").unwrap();
    complete_dcr_login(admin, &as_st, &id).await;

    as_st.refresh_delay_ms.store(5_000, Ordering::SeqCst);
    *up_st.reject_first_token.lock().unwrap() = Some("acc-2".into());

    let start = tokio::time::Instant::now();
    let err = vc
        .send_rpc(&svc_id(), mode_req(Method::POST, None))
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            TransportError::Retryable { .. } | TransportError::Protocol { .. }
        ),
        "expected typed Retryable/Protocol on refresh timeout, got {err:?}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "watchdog took too long: {:?}",
        start.elapsed()
    );

    let report = admin.status();
    assert_ne!(report.credentials[0].state, CredentialStateKind::Refreshing);
    assert!(report.credentials[0].backoff_active);
    assert!(report.credentials[0].last_error.is_some());
}

#[tokio::test]
async fn m2_disconnect_during_non_rotating_refresh_and_relogin_supersede_revoke() {
    let (as_st, _) = spawn_mock_as().await;
    let (up_st, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 8, 4, "");
    let (vc, guarded_admin, shutdown) = fix.open();
    let proof = TestOperatorProof;
    let admin = guarded_admin.access(&proof);
    let id = CredentialId::parse("oauth").unwrap();
    let svc = svc_id();

    complete_dcr_login(admin, &as_st, &id).await;
    complete_dcr_login(admin, &as_st, &id).await;
    assert!(
        as_st.revoked_tokens.lock().unwrap().is_empty(),
        "same-issuer re-login must not self-revoke superseded grant"
    );

    as_st.alt_token_path.store(true, Ordering::SeqCst);
    complete_dcr_login(admin, &as_st, &id).await;
    {
        let revoked = as_st.revoked_tokens.lock().unwrap();
        assert!(
            revoked
                .iter()
                .any(|(h, t)| h == "refresh_token" && t == "ref-4")
        );
        assert!(
            revoked
                .iter()
                .any(|(h, t)| h == "access_token" && t == "acc-4")
        );
    }
    as_st.revoked_tokens.lock().unwrap().clear();

    as_st.hold_refresh.store(true, Ordering::SeqCst);
    *up_st.reject_first_token.lock().unwrap() = Some("acc-6".into());

    let vc_clone = vc.clone();
    let svc_clone = svc.clone();
    let req_task = tokio::spawn(async move {
        vc_clone
            .send_rpc(&svc_clone, mode_req(Method::POST, None))
            .await
    });
    as_st.refresh_entered.notified().await;

    assert_eq!(
        admin.disconnect(&id).await.unwrap(),
        RemoteRevocation::Unconfirmed
    );
    as_st.refresh_release.notify_waiters();
    let _ = req_task.await.unwrap();
    shutdown.drain(Duration::from_secs(5)).await;

    let revoked = as_st.revoked_tokens.lock().unwrap();
    assert!(
        revoked
            .iter()
            .any(|(h, t)| h == "access_token" && t == "acc-6"),
        "expected explicit revoke of live access acc-6: {revoked:?}"
    );
    assert!(
        revoked
            .iter()
            .any(|(h, t)| h == "refresh_token" && t == "ref-6"),
        "expected kept non-rotating refresh ref-6 to be revoked: {revoked:?}"
    );
    assert!(
        revoked
            .iter()
            .any(|(h, t)| h == "access_token" && t.starts_with("acc-refreshed-")),
        "expected orphaned refreshed access token to be revoked: {revoked:?}"
    );
    assert_eq!(
        admin.status().credentials[0].state,
        CredentialStateKind::NeedsLogin
    );
}

#[tokio::test]
async fn dcr_persistence_1click_manual_paste_flow_nonce_mismatch_strict_iss_and_reactive_401() {
    let (as_st, _) = spawn_mock_as().await;
    let (up_st, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(
        &as_st.base_url,
        &format!("http://{up_addr}"),
        8,
        4,
        r#"redirect_uri = "http://localhost:3118/oauth/callback""#,
    );
    let (vc, guarded_admin, shutdown) = fix.open();
    let proof = TestOperatorProof;
    let admin = guarded_admin.access(&proof);
    let id = CredentialId::parse("oauth").unwrap();
    let svc = svc_id();

    let fp = match admin.begin_connect(&id, None).await.unwrap() {
        BeginOutcome::Confirm {
            changed: false,
            fingerprint_hex,
            ..
        } => parse_endpoints_fingerprint_hex(&fingerprint_hex).unwrap(),
        other => panic!("expected first Confirm, got {other:?}"),
    };
    let (authorize_url, flow_nonce) = match admin.begin_connect(&id, Some(fp)).await.unwrap() {
        BeginOutcome::Redirect {
            authorize_url,
            flow_nonce,
            manual_paste_redirect_uri: Some(redir),
        } => {
            assert_eq!(redir, "http://localhost:3118/oauth/callback");
            (authorize_url, flow_nonce)
        }
        other => panic!("expected manual-paste Redirect, got {other:?}"),
    };
    assert_eq!(as_st.dcr_hits.load(Ordering::SeqCst), 1);

    let (code, state) = as_st.issue_auth_code(&authorize_url);
    assert!(matches!(
        admin
            .finish_connect_from_url(&id, "not-a-url-or-query", &flow_nonce)
            .await,
        Err(VaultAdminError::InvalidCallback(_))
    ));
    assert!(matches!(
        admin
            .finish_connect_from_url(
                &id,
                "http://localhost:3118/oauth/callback?error=access_denied&error_description=cancelled",
                &flow_nonce,
            )
            .await,
        Err(VaultAdminError::AuthorizationDenied(_))
    ));

    // Wrong FlowNonce MUST be rejected non-destructively (PendingError::FlowNonceMismatch).
    let wrong_nonce = FlowNonce::decode(&URL_SAFE_NO_PAD.encode([0x99u8; 32])).unwrap();
    assert!(matches!(
        admin
            .finish_connect(&id, &code, &state, Some(&as_st.base_url), &wrong_nonce)
            .await,
        Err(VaultAdminError::Pending(PendingError::FlowNonceMismatch))
    ));
    assert!(matches!(
        admin
            .finish_connect(
                &id,
                &code,
                "unknown-state",
                Some(&as_st.base_url),
                &flow_nonce
            )
            .await,
        Err(VaultAdminError::Pending(PendingError::UnknownState))
    ));

    // Original flow entry is STILL intact after wrong FlowNonce; strict iss mismatch rejects it.
    let bad_iss_url = format!(
        "http://localhost:3118/oauth/callback?code={code}&state={state}&iss={}/",
        as_st.base_url
    );
    assert!(matches!(
        admin
            .finish_connect_from_url(&id, &bad_iss_url, &flow_nonce)
            .await,
        Err(VaultAdminError::OAuth(_))
    ));

    // 1-click Redirect reusing pinned endpoints & DCR registration.
    let (authorize_url2, flow_nonce2) = match admin.begin_connect(&id, None).await.unwrap() {
        BeginOutcome::Redirect {
            authorize_url,
            flow_nonce,
            ..
        } => (authorize_url, flow_nonce),
        other => panic!("expected 1-click Redirect, got {other:?}"),
    };
    assert_eq!(as_st.dcr_hits.load(Ordering::SeqCst), 1);
    let (code2, state2) = as_st.issue_auth_code(&authorize_url2);
    let good_paste = format!(
        "http://localhost:3118/oauth/callback?code={code2}&state={state2}&iss={}",
        as_st.base_url
    );
    admin
        .finish_connect_from_url(&id, &good_paste, &flow_nonce2)
        .await
        .unwrap();

    assert_eq!(
        admin.disconnect(&id).await.unwrap(),
        RemoteRevocation::Confirmed
    );
    let (authorize_url3, flow_nonce3) = match admin.begin_connect(&id, None).await.unwrap() {
        BeginOutcome::Redirect {
            authorize_url,
            flow_nonce,
            ..
        } => (authorize_url, flow_nonce),
        other => panic!("expected 1-click Redirect after disconnect, got {other:?}"),
    };
    assert_eq!(as_st.dcr_hits.load(Ordering::SeqCst), 1);
    let (code3, state3) = as_st.issue_auth_code(&authorize_url3);
    admin
        .finish_connect(&id, &code3, &state3, Some(&as_st.base_url), &flow_nonce3)
        .await
        .unwrap();

    // Reactive 401 on exact <= 64 KiB buffered body -> refreshes & replays -> 200 OK!
    let (_, _, j_init) = resp_json(
        vc.send_rpc(&svc, mode_req(Method::POST, None))
            .await
            .unwrap(),
    )
    .await;
    let tok1 = j_init["auth"]
        .as_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap()
        .to_owned();
    *up_st.reject_first_token.lock().unwrap() = Some(tok1);

    let post_req = OutboundRequest::post(HeaderMap::new(), full_body("buffered-payload"));
    let (s_rep, _, j_rep) = resp_json(vc.send_rpc(&svc, post_req).await.unwrap()).await;
    assert_eq!(s_rep, StatusCode::OK);
    assert_eq!(j_rep["body_len"], 16);

    // Reactive 401 on streaming body (unknown exact size hint) -> TransportError::Retryable!
    complete_dcr_login(admin, &as_st, &id).await;
    let (_, _, j_init2) = resp_json(
        vc.send_rpc(&svc, mode_req(Method::POST, None))
            .await
            .unwrap(),
    )
    .await;
    let tok2 = j_init2["auth"]
        .as_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap()
        .to_owned();
    *up_st.reject_first_token.lock().unwrap() = Some(tok2);

    let (tx, rx) = mpsc::channel(2);
    tx.send(Ok(Bytes::from_static(b"streamed"))).await.unwrap();
    drop(tx);
    let stream_req = OutboundRequest::post(HeaderMap::new(), ChannelBody { rx }.boxed_unsync());
    assert_eq!(
        vc.send_rpc(&svc, stream_req).await.unwrap_err(),
        TransportError::Retryable {
            upstream: svc.clone(),
            retry_after_secs: Some(1),
        }
    );
    shutdown.drain(Duration::from_secs(5)).await;

    // `invalid_client` on refresh is treated as transient (does NOT wipe live grant).
    complete_dcr_login(admin, &as_st, &id).await;
    let (_, _, j_l2) = resp_json(
        vc.send_rpc(&svc, mode_req(Method::POST, None))
            .await
            .unwrap(),
    )
    .await;
    let tok_l2 = j_l2["auth"]
        .as_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap()
        .to_owned();
    *as_st.refresh_error.lock().unwrap() = Some("invalid_client");
    *up_st.reject_first_token.lock().unwrap() = Some(tok_l2);
    let _ = vc.send_rpc(&svc, mode_req(Method::POST, None)).await;
    shutdown.drain(Duration::from_secs(5)).await;
    assert_ne!(
        admin.status().credentials[0].state,
        CredentialStateKind::NeedsLogin
    );
    *as_st.refresh_error.lock().unwrap() = None;

    // Unrefreshable grant (no refresh_token) hitting upstream 401 -> TransportError::AuthRequired!
    as_st.issue_refresh.store(false, Ordering::SeqCst);
    complete_dcr_login(admin, &as_st, &id).await;
    let (_, _, j_nr) = resp_json(
        vc.send_rpc(&svc, mode_req(Method::POST, None))
            .await
            .unwrap(),
    )
    .await;
    let tok_nr = j_nr["auth"]
        .as_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap()
        .to_owned();
    *up_st.reject_first_token.lock().unwrap() = Some(tok_nr);
    assert_eq!(
        vc.send_rpc(&svc, mode_req(Method::POST, None))
            .await
            .unwrap_err(),
        TransportError::AuthRequired {
            upstream: svc.clone(),
        }
    );

    // `invalid_grant` clears Stage 3 -> NeedsLogin while preserving Stage 1 & 2 DCR registration!
    as_st.issue_refresh.store(true, Ordering::SeqCst);
    complete_dcr_login(admin, &as_st, &id).await;
    let (_, _, j_ig) = resp_json(
        vc.send_rpc(&svc, mode_req(Method::POST, None))
            .await
            .unwrap(),
    )
    .await;
    let tok_ig = j_ig["auth"]
        .as_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap()
        .to_owned();
    *as_st.refresh_error.lock().unwrap() = Some("invalid_grant");
    *up_st.reject_first_token.lock().unwrap() = Some(tok_ig);
    assert_eq!(
        vc.send_rpc(&svc, mode_req(Method::POST, None))
            .await
            .unwrap_err(),
        TransportError::AuthRequired {
            upstream: svc.clone(),
        }
    );
    shutdown.drain(Duration::from_secs(5)).await;
    let st_ig = &admin.status().credentials[0];
    assert_eq!(st_ig.state, CredentialStateKind::NeedsLogin);
    assert!(st_ig.has_dcr_registration);
    assert!(st_ig.pinned_endpoints.is_some());
    assert_eq!(as_st.dcr_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn static_credential_forwarding_maps_upstream_401_to_protocol_error() {
    let (_, up_addr) = spawn_mock_upstream().await;
    let tmp = TempDir::new().unwrap();
    let sec = tmp.path().join("sec");
    fs::create_dir_all(&sec).unwrap();
    fs::write(sec.join("vault.key"), [0x55u8; 32]).unwrap();
    fs::write(sec.join("api.key"), "static-secret-999").unwrap();
    let cfg = format!(
        r#"
callback_base_url = "http://127.0.0.1:18192"

[storage]
dir = "{vault}"
vault_key_file = "{key}"

[credentials.api]
type = "static"
token_file = "{api}"
header = "authorization"
prefix = "Token "

[upstreams.static-up]
url = "http://{up_addr}/v2"
credential = "api"
"#,
        vault = tmp.path().join("vault").display(),
        key = sec.join("vault.key").display(),
        api = sec.join("api.key").display(),
    );
    let spec: VaultSpec<Parsed> = toml::from_str(&cfg).unwrap();
    let (vc, guarded_admin, _) = open::<TestOperatorProof>(spec, None, TEST_NOW).unwrap();
    let proof = TestOperatorProof;
    let admin = guarded_admin.access(&proof);
    let uid = UpstreamId::parse("static-up").unwrap();

    let rep = admin.status();
    assert_eq!(rep.credentials[0].state, CredentialStateKind::Static);
    assert_eq!(rep.credentials[0].upstreams, vec![uid.clone()]);

    let (st, _, j) = resp_json(
        vc.send_rpc(&uid, mode_req(Method::POST, None))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(j["path"], "/v2");
    assert_eq!(j["auth"], "Token static-secret-999");

    // Upstream 401 on static credential maps to TransportError::Protocol (never 401!).
    assert!(matches!(
        vc.send_rpc(&uid, mode_req(Method::POST, Some("401"))).await,
        Err(TransportError::Protocol { upstream, .. }) if upstream == uid
    ));

    // Static credential rejects OAuth begin_connect().
    let api_id = CredentialId::parse("api").unwrap();
    assert!(matches!(
        admin.begin_connect(&api_id, None).await,
        Err(VaultAdminError::NotOAuthCredential(_))
    ));
}

#[tokio::test]
async fn n_m2_cancelled_admin_disconnect_still_persists_and_drains_cleanly() {
    let (as_st, _) = spawn_mock_as().await;
    let (_, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 8, 4, "");
    let id = CredentialId::parse("oauth").unwrap();

    {
        let (_vc, guarded_admin, shutdown) = fix.open();
        let guarded_admin = Arc::new(guarded_admin);
        {
            let proof = TestOperatorProof;
            complete_dcr_login(guarded_admin.access(&proof), &as_st, &id).await;
        }

        as_st.hold_revoke.store(true, Ordering::SeqCst);
        let admin_arc = Arc::clone(&guarded_admin);
        let id_clone = id.clone();
        let caller = tokio::spawn(async move {
            let proof = TestOperatorProof;
            let _ = admin_arc.access(&proof).disconnect(&id_clone).await;
        });
        as_st.revoke_entered.notified().await;
        caller.abort();
        let _ = caller.await;

        as_st.hold_revoke.store(false, Ordering::SeqCst);
        as_st.revoke_release.notify_waiters();
        shutdown.drain(Duration::from_secs(5)).await;

        let revoked = as_st.revoked_tokens.lock().unwrap();
        assert_eq!(
            revoked.len(),
            2,
            "expected both tokens revoked: {revoked:?}"
        );
    }

    let (_vc2, guarded_admin2, _) = fix.open();
    let proof2 = TestOperatorProof;
    assert_eq!(
        guarded_admin2.access(&proof2).status().credentials[0].state,
        CredentialStateKind::NeedsLogin
    );
}

#[tokio::test]
async fn fresh_l3_same_issuer_relogin_drops_stale_refresh_orphan_without_rfc7009() {
    let (as_st, _) = spawn_mock_as().await;
    let (up_st, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 8, 4, "");
    let (vc, guarded_admin, shutdown) = fix.open();
    let proof = TestOperatorProof;
    let admin = guarded_admin.access(&proof);
    let id = CredentialId::parse("oauth").unwrap();
    let svc = svc_id();

    complete_dcr_login(admin, &as_st, &id).await;

    as_st.hold_refresh.store(true, Ordering::SeqCst);
    *up_st.reject_first_token.lock().unwrap() = Some("acc-2".into());
    let vc_clone = vc.clone();
    let svc_clone = svc.clone();
    let req_task = tokio::spawn(async move {
        vc_clone
            .send_rpc(&svc_clone, mode_req(Method::POST, None))
            .await
    });
    as_st.refresh_entered.notified().await;

    complete_dcr_login(admin, &as_st, &id).await;

    as_st.hold_refresh.store(false, Ordering::SeqCst);
    as_st.refresh_release.notify_waiters();
    let _ = req_task.await.unwrap();
    shutdown.drain(Duration::from_secs(5)).await;

    assert!(
        as_st.revoked_tokens.lock().unwrap().is_empty(),
        "stale-epoch refresh orphan after same-issuer re-login must NOT hit RFC 7009: {:?}",
        as_st.revoked_tokens.lock().unwrap()
    );
    assert_eq!(
        admin.status().credentials[0].state,
        CredentialStateKind::Active
    );
}

#[tokio::test]
async fn disconnect_reports_what_the_provider_confirmed_not_what_was_attempted() {
    let id = CredentialId::parse("oauth").unwrap();
    let needs_login =
        |admin: &VaultAdmin| admin.status().credentials[0].state == CredentialStateKind::NeedsLogin;
    let proof = TestOperatorProof;

    let (as_st, _) = spawn_mock_as().await;
    let (_, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 8, 4, "");
    let (_vc, guarded_admin, _shutdown) = fix.open();
    let admin = guarded_admin.access(&proof);

    assert_eq!(
        admin.disconnect(&id).await.unwrap(),
        RemoteRevocation::NothingToRevoke
    );
    assert!(as_st.revoked_tokens.lock().unwrap().is_empty());

    complete_dcr_login(admin, &as_st, &id).await;
    assert_eq!(
        admin.disconnect(&id).await.unwrap(),
        RemoteRevocation::Confirmed
    );
    assert_eq!(as_st.revoked_tokens.lock().unwrap().len(), 2);
    assert!(needs_login(admin));

    complete_dcr_login(admin, &as_st, &id).await;
    as_st.fail_revoke.store(true, Ordering::SeqCst);
    assert_eq!(
        admin.disconnect(&id).await.unwrap(),
        RemoteRevocation::Unconfirmed
    );
    assert_eq!(as_st.revoked_tokens.lock().unwrap().len(), 2);
    assert!(needs_login(admin));

    let (as_st, _) = spawn_mock_as().await;
    as_st.hide_revocation_endpoint.store(true, Ordering::SeqCst);
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 8, 4, "");
    let (_vc, guarded_admin, _shutdown) = fix.open();
    let admin = guarded_admin.access(&proof);
    complete_dcr_login(admin, &as_st, &id).await;
    assert_eq!(
        admin.disconnect(&id).await.unwrap(),
        RemoteRevocation::NoEndpoint
    );
    assert!(as_st.revoked_tokens.lock().unwrap().is_empty());
    assert!(needs_login(admin));
}

/// Golden bidirectional OBV1 compatibility + `bump_admin_epoch()` persistence & rollback test:
/// - Reads an exact `oauth-broker` `OBV1` `state.sealed` (`VAULT_VERSION = 2`,
///   `AAD = "oauth-broker/vault/v2"`, `session_key = [0x33; 32]`, `session_epoch = 5`,
///   `binding_hash` with default `client_name = "oauth-broker"`).
/// - Hydrates immediately into `Active` with zero re-login.
/// - Verifies `bump_admin_epoch()` rolls back atomically when disk save fails.
/// - Verifies `bump_admin_epoch()` persists `session_epoch = 6` while preserving `session_key`
///   and existing records verbatim on raw OBV1 decryption and reopen!
#[tokio::test]
async fn golden_oauth_broker_obv1_bidirectional_compat_and_bump_admin_epoch() {
    let (_, up_addr) = spawn_mock_upstream().await;
    let tmp = TempDir::new().unwrap();
    let sec = tmp.path().join("sec");
    fs::create_dir_all(&sec).unwrap();
    let raw_key = [0x7bu8; 32];
    fs::write(sec.join("vault.key"), raw_key).unwrap();
    let vault_dir = tmp.path().join("vault");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&vault_dir)
        .unwrap();

    let cfg = format!(
        r#"
callback_base_url = "http://127.0.0.1:18392"

[storage]
dir = "{vault}"
vault_key_file = "{key}"

[credentials.notion]
type = "oauth_dcr"
resource = "https://mcp.notion.com/mcp"

[upstreams.notion]
url = "http://{up_addr}/mcp"
credential = "notion"
"#,
        vault = vault_dir.display(),
        key = sec.join("vault.key").display(),
    );
    let spec: VaultSpec<Parsed> = toml::from_str(&cfg).unwrap();
    let cred_id = CredentialId::parse("notion").unwrap();
    let binding_hash = spec.credentials[&cred_id].binding_hash(&spec.callback_base_url, &cred_id);

    // Craft exact oauth-broker OBV1 JSON snapshot & encrypt with AAD = "oauth-broker/vault/v2".
    let session_key = [0x33u8; 32];
    let snapshot_json = json!({
        "version": 2u32,
        "session_key": session_key,
        "session_epoch": 5u64,
        "records": {
            "notion": {
                "binding_hash": binding_hash,
                "endpoints": {
                    "issuer": "https://idp.notion.example",
                    "authorization_endpoint": "https://idp.notion.example/authorize",
                    "token_endpoint": "https://idp.notion.example/token",
                    "revocation_endpoint": "https://idp.notion.example/revoke",
                    "registration_endpoint": "https://idp.notion.example/register",
                    "iss_param_supported": true
                },
                "registration": {
                    "client_id": "migrated-dcr-client",
                    "redirect_uri": "http://127.0.0.1:18392/auth/callback/notion"
                },
                "grant": {
                    "access_token": "migrated-access-token-from-oauth-broker",
                    "refresh_token": "migrated-refresh-token",
                    "expires_at": 1_750_003_600u64,
                    "lifetime_secs": 3600u64
                }
            }
        }
    });
    let pt = serde_json::to_vec(&snapshot_json).unwrap();
    let nonce = [0x5cu8; 24];
    let cipher = XChaCha20Poly1305::new((&raw_key).into());
    let ct = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &pt,
                aad: b"oauth-broker/vault/v2",
            },
        )
        .unwrap();
    let mut env = Vec::new();
    env.extend_from_slice(b"OBV1");
    env.extend_from_slice(&nonce);
    env.extend_from_slice(&ct);
    let state_path = vault_dir.join("state.sealed");
    fs::write(&state_path, &env).unwrap();
    fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Open migrated vault with token-vault at TEST_NOW (1h before expires_at): hydrates Active!
    {
        let (vc, guarded_admin, _) = open::<TestOperatorProof>(spec, None, TEST_NOW).unwrap();
        let proof = TestOperatorProof;
        let admin = guarded_admin.access(&proof);

        assert_eq!(vc.current_admin_epoch(), 5);
        assert_eq!(admin.admin_epoch(), 5);
        let report = admin.status();
        assert_eq!(report.admin_epoch, 5);
        let st = &report.credentials[0];
        assert_eq!(st.state, CredentialStateKind::Active);
        assert!(st.has_dcr_registration);
        assert!(st.has_refresh_token);
        assert_eq!(
            st.pinned_endpoints.as_ref().unwrap().issuer.as_deref(),
            Some("https://idp.notion.example")
        );

        // Forward immediately with migrated token (zero re-login!).
        let uid = UpstreamId::parse("notion").unwrap();
        let (code, _, body) = resp_json(
            vc.send_rpc(&uid, mode_req(Method::POST, None))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body["path"], "/mcp");
        assert_eq!(
            body["auth"],
            "Bearer migrated-access-token-from-oauth-broker"
        );

        // Atomic rollback check: symlinked state.sealed.tmp fails bump_admin_epoch cleanly.
        let decoy = tmp.path().join("decoy");
        fs::write(&decoy, b"x").unwrap();
        let tmp_file = vault_dir.join("state.sealed.tmp");
        symlink(&decoy, &tmp_file).unwrap();
        assert!(admin.bump_admin_epoch().await.is_err());
        assert_eq!(admin.admin_epoch(), 5);
        assert_eq!(vc.current_admin_epoch(), 5);
        fs::remove_file(&tmp_file).unwrap();

        // Successful bump persists session_epoch = 6 and updates in-memory admin_epoch.
        assert_eq!(admin.bump_admin_epoch().await.unwrap(), 6);
        assert_eq!(admin.admin_epoch(), 6);
        assert_eq!(vc.current_admin_epoch(), 6);
    }

    // Raw-decrypt OBV1 file from disk and prove bidirectional compatibility!
    let raw_disk = fs::read(&state_path).unwrap();
    assert_eq!(&raw_disk[..4], b"OBV1");
    let disk_nonce: [u8; 24] = raw_disk[4..28].try_into().unwrap();
    let disk_pt = cipher
        .decrypt(
            &XNonce::from(disk_nonce),
            Payload {
                msg: &raw_disk[28..],
                aad: b"oauth-broker/vault/v2",
            },
        )
        .unwrap();
    let disk_val: Value = serde_json::from_slice(&disk_pt).unwrap();
    assert_eq!(disk_val["version"], 2);
    assert_eq!(disk_val["session_epoch"], 6);
    assert_eq!(
        disk_val["session_key"],
        json!(session_key),
        "legacy OBV1 session_key MUST round-trip verbatim"
    );
    assert_eq!(
        disk_val["records"]["notion"]["grant"]["access_token"],
        "migrated-access-token-from-oauth-broker"
    );

    // Reopen vault: admin_epoch = 6 persists across restarts!
    let spec2: VaultSpec<Parsed> = toml::from_str(&cfg).unwrap();
    let (vc2, guarded_admin2, _) = open::<TestOperatorProof>(spec2, None, TEST_NOW).unwrap();
    let proof2 = TestOperatorProof;
    assert_eq!(vc2.current_admin_epoch(), 6);
    assert_eq!(guarded_admin2.access(&proof2).admin_epoch(), 6);
}

#[tokio::test]
async fn with_config_hot_swaps_upstreams_and_static_creds_while_preserving_oauth_slot_and_permits()
{
    let (as_st, _) = spawn_mock_as().await;
    let (up_st, up_addr) = spawn_mock_upstream().await;
    let tmp = TempDir::new().unwrap();
    let sec = tmp.path().join("sec");
    fs::create_dir_all(&sec).unwrap();
    fs::write(sec.join("vault.key"), [0x66u8; 32]).unwrap();
    fs::write(sec.join("api-v1.key"), "static-v1-secret").unwrap();
    fs::write(sec.join("api-v2.key"), "static-v2-secret").unwrap();
    let vault_dir = tmp.path().join("vault");

    let cfg1 = format!(
        r#"
callback_base_url = "http://127.0.0.1:18092"

[runtime]
max_concurrent_rpc = 1
max_concurrent_streams = 1

[storage]
dir = "{vault}"
vault_key_file = "vault.key"

[credentials.oauth]
type = "oauth_dcr"
auth_server = "{as_url}"
scopes = ["read"]

[credentials.static-api]
type = "static"
token_file = "api-v1.key"
header = "X-Api-Key"
prefix = ""

[upstreams.oauth-up]
url = "http://{up_addr}/v1/oauth"
credential = "oauth"

[upstreams.static-up]
url = "http://{up_addr}/v1/static"
credential = "static-api"
"#,
        vault = vault_dir.display(),
        as_url = as_st.base_url,
    );

    let spec1: VaultSpec<Parsed> = toml::from_str(&cfg1).unwrap();
    let (vc1, guarded_admin, _) = open::<TestOperatorProof>(spec1, Some(&sec), TEST_NOW).unwrap();
    let proof = TestOperatorProof;
    let oauth_id = CredentialId::parse("oauth").unwrap();
    complete_dcr_login(guarded_admin.access(&proof), &as_st, &oauth_id).await;

    let oauth_up = UpstreamId::parse("oauth-up").unwrap();
    let static_up = UpstreamId::parse("static-up").unwrap();
    let new_up = UpstreamId::parse("new-up").unwrap();

    // Baseline traffic on vc1.
    let (st1, _, j1) = resp_json(
        vc1.send_rpc(&static_up, mode_req(Method::POST, None))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(j1["path"], "/v1/static");
    assert_eq!(j1["api_key"], "static-v1-secret");

    // Build swapped VaultConfigSnapshot: rotated static token, new upstream path + extra_headers,
    // identical OAuth credential binding (so live OAuth grant continues uninterrupted!).
    let cfg2 = format!(
        r#"
callback_base_url = "http://127.0.0.1:18092"

[runtime]
max_concurrent_rpc = 8
max_concurrent_streams = 8

[storage]
dir = "{vault}"
vault_key_file = "vault.key"

[credentials.oauth]
type = "oauth_dcr"
auth_server = "{as_url}"
scopes = ["read"]

[credentials.static-api]
type = "static"
token_file = "api-v2.key"
header = "X-Api-Key"
prefix = ""

[upstreams.oauth-up]
url = "http://{up_addr}/v2/oauth"
credential = "oauth"
extra_headers = {{ "X-Env" = "reloaded" }}

[upstreams.new-up]
url = "http://{up_addr}/v2/new"
credential = "static-api"
"#,
        vault = vault_dir.display(),
        as_url = as_st.base_url,
    );
    let spec2: VaultSpec<Parsed> = toml::from_str(&cfg2).unwrap();
    let snap2 = Arc::new(VaultConfigSnapshot::load(spec2, Some(&sec)).unwrap());
    let vc2 = vc1.with_config(snap2);
    assert!(Arc::ptr_eq(vc1.runtime(), vc2.runtime()));

    // 1. Live OAuth slot is preserved across `with_config` AND hits the new `/v2/oauth` path!
    let (st_o, _, j_o) = resp_json(
        vc2.send_rpc(&oauth_up, mode_req(Method::POST, None))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_o, StatusCode::OK);
    assert_eq!(j_o["path"], "/v2/oauth");
    assert_eq!(j_o["env"], "reloaded");
    assert!(j_o["auth"].as_str().unwrap().starts_with("Bearer acc-"));

    // 2. Rotated static credential & brand-new upstream route work immediately!
    let (st_n, _, j_n) = resp_json(
        vc2.send_rpc(&new_up, mode_req(Method::POST, None))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_n, StatusCode::OK);
    assert_eq!(j_n["path"], "/v2/new");
    assert_eq!(j_n["api_key"], "static-v2-secret");

    // 3. Shared permit pool: holding the single `rpc_permits` via `vc1` blocks `vc2` with Overloaded!
    let mut rpc_sse = vc1
        .send_rpc(&oauth_up, mode_req(Method::POST, Some("sse-gated")))
        .await
        .unwrap();
    let _ = rpc_sse.body_mut().frame().await.unwrap().unwrap();
    assert_eq!(
        vc2.send_rpc(&new_up, mode_req(Method::POST, None))
            .await
            .unwrap_err(),
        TransportError::Overloaded {
            upstream: new_up.clone(),
        }
    );
    up_st.sse_release.notify_waiters();
    let _ = rpc_sse.into_body().collect().await.unwrap();

    // 4. Changing OAuth credential parameters (different binding_hash) fails closed with AuthRequired!
    let cfg3 = cfg2.replace(r#"scopes = ["read"]"#, r#"scopes = ["read", "write"]"#);
    let spec3: VaultSpec<Parsed> = toml::from_str(&cfg3).unwrap();
    let vc3 = vc1.with_config(Arc::new(
        VaultConfigSnapshot::load(spec3, Some(&sec)).unwrap(),
    ));
    assert_eq!(
        vc3.send_rpc(&oauth_up, mode_req(Method::POST, None))
            .await
            .unwrap_err(),
        TransportError::AuthRequired { upstream: oauth_up }
    );
}
