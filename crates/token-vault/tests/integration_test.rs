use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Form, Query, State};
use axum::http::header::{self, HeaderMap};
use axum::http::{Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use http_body_util::BodyExt;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use token_vault::{
    BeginOutcome, CleanPath, CredentialId, CredentialStateKind, LoginError, Operator, Parsed,
    RemoteRevocation, RoutePrefix, Spec, VaultBody, VaultClient, empty_body, full_body, open,
    parse_endpoints_fingerprint_hex,
};
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc};
use url::Url;

const OP_TOKEN: &str = "operator-secret-token-0123456789abcd";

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
    pending_codes: Arc<Mutex<BTreeMap<String, String>>>, // code -> code_challenge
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
    last_auth: Arc<Mutex<Option<String>>>,
    last_path: Arc<Mutex<Option<String>>>,
    reject_first_token: Arc<Mutex<Option<String>>>,
    sse_release: Arc<Notify>,
}

impl MockUpstreamState {
    fn new() -> Self {
        Self {
            hits: Arc::new(AtomicUsize::new(0)),
            last_auth: Arc::new(Mutex::new(None)),
            last_path: Arc::new(Mutex::new(None)),
            reject_first_token: Arc::new(Mutex::new(None)),
            sse_release: Arc::new(Notify::new()),
        }
    }
}

#[derive(Deserialize, Default)]
struct UpQuery {
    mode: Option<String>,
}

async fn upstream_handler(
    State(st): State<MockUpstreamState>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    Query(q): Query<UpQuery>,
    body: Bytes,
) -> Response {
    st.hits.fetch_add(1, Ordering::SeqCst);
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    *st.last_auth.lock().unwrap() = auth.clone();
    *st.last_path.lock().unwrap() = Some(uri.path().to_owned());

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

    match q.mode.as_deref() {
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
        Some("sse") => {
            let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
            let release = Arc::clone(&st.sse_release);
            tokio::spawn(async move {
                let _ = tx.send(Ok(Bytes::from_static(b"data: hello\n\n"))).await;
                release.notified().await;
                let _ = tx.send(Ok(Bytes::from_static(b"data: bye\n\n"))).await;
            });
            let stream = async_stream_body(rx);
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .header(header::SET_COOKIE, "up_sess=leak")
                .body(Body::new(stream))
                .unwrap()
        }
        _ => (
            StatusCode::OK,
            [(header::SET_COOKIE, "up_cookie=should_strip")],
            Json(json!({
                "path": uri.path(),
                "auth": auth,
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

fn async_stream_body(rx: mpsc::Receiver<Result<Bytes, std::io::Error>>) -> ChannelBody {
    ChannelBody { rx }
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
    vault_dir: std::path::PathBuf,
    op_file: std::path::PathBuf,
    toml_cfg: String,
}

impl Fixture {
    fn new(as_url: &str, up_url: &str, max_concurrent: usize, cred_extra: &str) -> Self {
        let tmp = TempDir::new().unwrap();
        let secrets_dir = tmp.path().join("secrets");
        fs::create_dir_all(&secrets_dir).unwrap();
        let key_file = secrets_dir.join("vault.key");
        let op_file = secrets_dir.join("op.tok");
        fs::write(&key_file, [0x42u8; 32]).unwrap();
        fs::write(&op_file, OP_TOKEN).unwrap();
        let vault_dir = tmp.path().join("vault");

        let toml_cfg = format!(
            r#"
[runtime]
max_concurrent_requests = {max_concurrent}

[storage]
dir = "{vault}"
key_file = "{key}"

[ui]
public_base_url = "http://127.0.0.1:18092"
operator_token_file = "{op}"

[credentials.oauth]
type = "oauth_dcr"
auth_server = "{as_url}"
scopes = ["read"]
{cred_extra}

[routes."/svc"]
credential = "oauth"
upstream = "{up_url}/api/v1"
"#,
            vault = vault_dir.display(),
            key = key_file.display(),
            op = op_file.display(),
        );
        Self {
            _tmp: tmp,
            vault_dir,
            op_file,
            toml_cfg,
        }
    }

    fn open(&self) -> (VaultClient, Operator, token_vault::ShutdownHandle) {
        let spec: Spec<Parsed> = toml::from_str(&self.toml_cfg).unwrap();
        open(spec, None).unwrap()
    }
}

fn svc_route() -> RoutePrefix {
    RoutePrefix::from_str("/svc").unwrap()
}

async fn complete_dcr_login(
    op: &Operator,
    proof: &token_vault::SessionProof,
    as_st: &MockAsState,
    id: &CredentialId,
) {
    let (_, flow) = op.mint_flow_cookie().unwrap();
    let authorize_url = match op.begin(proof, id, &flow, None).await.unwrap() {
        BeginOutcome::Confirm {
            fingerprint_hex, ..
        } => {
            let fp = parse_endpoints_fingerprint_hex(&fingerprint_hex).unwrap();
            match op.begin(proof, id, &flow, Some(fp)).await.unwrap() {
                BeginOutcome::Redirect { authorize_url, .. } => authorize_url,
                other => panic!("expected Redirect after confirm, got {other:?}"),
            }
        }
        BeginOutcome::Redirect { authorize_url, .. } => authorize_url,
    };
    let (code, state) = as_st.issue_auth_code(&authorize_url);
    op.complete(proof, id, &flow, &code, &state, Some(&as_st.base_url))
        .await
        .unwrap();
}

fn get_req(uri: &str) -> Request<VaultBody> {
    Request::builder()
        .method(Method::GET)
        .uri(uri)
        .body(empty_body())
        .unwrap()
}

async fn resp_json(resp: Response<VaultBody>) -> (StatusCode, HeaderMap, Value) {
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, val)
}

// =============================================================================
// E2E Tests Covering All Theorems (T1–T23) & Audit Invariants
// =============================================================================

#[tokio::test]
async fn h1_m4_path_traversal_no_401_unknown_route_and_status_codes() {
    let (as_st, _) = spawn_mock_as().await;
    let (up_st, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 8, "");
    let (vc, op, _) = fix.open();
    let (_, proof) = op.login(OP_TOKEN).unwrap();
    let id = CredentialId::from_str("oauth").unwrap();
    complete_dcr_login(&op, &proof, &as_st, &id).await;
    let svc = svc_route();

    // T11: Unknown route returns 404 (never 401), TRACE returns 405 (never 401).
    let unknown = RoutePrefix::from_str("/nonexistent").unwrap();
    let r404 = vc.send(&unknown, get_req("/")).await;
    assert_eq!(r404.status(), StatusCode::NOT_FOUND);
    let r405 = vc
        .send(
            &svc,
            Request::builder()
                .method(Method::TRACE)
                .uri("/")
                .body(empty_body())
                .unwrap(),
        )
        .await;
    assert_eq!(r405.status(), StatusCode::METHOD_NOT_ALLOWED);

    // T19: Encoded traversal, `..;`, `//`, separator variants ALL rejected 400.
    for bad in [
        "/%2e%2e/secret",
        "/.%2E/secret",
        "/%2e./secret",
        "/..%5csecret",
        "/a%2fb",
        "/..;/secret",
        "/.;/secret",
        "//foo",
    ] {
        let r = vc.send(&svc, get_req(bad)).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "failed for {bad}");
    }
    assert_eq!(up_st.hits.load(Ordering::SeqCst), 0);

    // T11: Upstream 304 passes through 304; 302 becomes 502 upstream_redirect.
    let r304 = vc.send(&svc, get_req("/doc?mode=304")).await;
    assert_eq!(r304.status(), StatusCode::NOT_MODIFIED);
    let (s302, _, j302) = resp_json(vc.send(&svc, get_req("/doc?mode=302")).await).await;
    assert_eq!(s302, StatusCode::BAD_GATEWAY);
    assert_eq!(j302["error"], "upstream_redirect");

    // T18: Caller-supplied Authorization is stripped and replaced; Set-Cookie stripped;
    // "/" targets exact upstream base path `/api/v1` (ideal for mcp-mux).
    let req_with_spoof = Request::builder()
        .method(Method::GET)
        .uri("/")
        .header(header::AUTHORIZATION, "Bearer caller-spoofed")
        .body(empty_body())
        .unwrap();
    let (s_root, h_root, j_root) = resp_json(vc.send(&svc, req_with_spoof).await).await;
    assert_eq!(s_root, StatusCode::OK);
    assert!(!h_root.contains_key(header::SET_COOKIE));
    assert_eq!(j_root["path"], "/api/v1");
    assert_ne!(j_root["auth"], "Bearer caller-spoofed");

    let (s200, _, j200) = resp_json(vc.send(&svc, get_req("/items/7")).await).await;
    assert_eq!(s200, StatusCode::OK);
    assert_eq!(j200["path"], "/api/v1/items/7");

    let (s_slash, _, j_slash) = resp_json(vc.send(&svc, get_req("/users/")).await).await;
    assert_eq!(s_slash, StatusCode::OK);
    assert_eq!(j_slash["path"], "/api/v1/users/");

    // Companion match_route + send_path preserves `/svc/` -> `/api/v1/` trailing slash.
    let clean = CleanPath::parse("/svc/").unwrap();
    let (matched_route, rem) = vc.match_route(&clean).unwrap();
    assert_eq!(matched_route, &svc);
    let (s_root_slash, _, j_root_slash) =
        resp_json(vc.send_path(matched_route, rem, get_req("/svc/")).await).await;
    assert_eq!(s_root_slash, StatusCode::OK);
    assert_eq!(j_root_slash["path"], "/api/v1/");
}

#[tokio::test]
async fn h2_huge_expires_in_clamps_persists_and_reloads_cleanly() {
    let (as_st, _) = spawn_mock_as().await;
    as_st.huge_expires_in.store(true, Ordering::SeqCst);
    let (_, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 8, "");
    let id = CredentialId::from_str("oauth").unwrap();
    let svc = svc_route();

    {
        let (vc, op, _) = fix.open();
        let (_, proof) = op.login(OP_TOKEN).unwrap();
        complete_dcr_login(&op, &proof, &as_st, &id).await;
        let r = vc.send(&svc, get_req("/ok")).await;
        assert_eq!(r.status(), StatusCode::OK);
    }

    let (vc2, op2, _) = fix.open();
    let (_, proof2) = op2.login(OP_TOKEN).unwrap();
    let st = op2.status(&proof2);
    assert_eq!(st.credentials[0].state, CredentialStateKind::Active);
    let r2 = vc2.send(&svc, get_req("/reloaded")).await;
    assert_eq!(r2.status(), StatusCode::OK);
}

#[tokio::test]
async fn h3_abandoned_relogin_with_changed_endpoints_never_mutates_live_grant() {
    let (as_st, _) = spawn_mock_as().await;
    let (up_st, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 8, "");
    let (vc, op, _) = fix.open();
    let (_, proof) = op.login(OP_TOKEN).unwrap();
    let id = CredentialId::from_str("oauth").unwrap();
    let svc = svc_route();

    complete_dcr_login(&op, &proof, &as_st, &id).await;
    assert_eq!(as_st.v1_token_hits.load(Ordering::SeqCst), 1);

    as_st.alt_token_path.store(true, Ordering::SeqCst);
    let (_, flow) = op.mint_flow_cookie().unwrap();
    let fp = match op.begin(&proof, &id, &flow, None).await.unwrap() {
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
        op.begin(&proof, &id, &flow, Some(fp)).await.unwrap(),
        BeginOutcome::Redirect { .. }
    ));

    *up_st.reject_first_token.lock().unwrap() = Some("acc-2".into());
    let (status, _, _) = resp_json(vc.send(&svc, get_req("/refresh-me")).await).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(as_st.v1_token_hits.load(Ordering::SeqCst), 2);
    assert_eq!(as_st.v2_token_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn m1_watchdog_recovers_wedged_refresh_slot_cleanly() {
    let (as_st, _) = spawn_mock_as().await;
    let (up_st, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 8, "");
    let (vc, op, _) = fix.open();
    vc.set_refresh_timeout(Duration::from_secs(1));

    let (_, proof) = op.login(OP_TOKEN).unwrap();
    let id = CredentialId::from_str("oauth").unwrap();
    complete_dcr_login(&op, &proof, &as_st, &id).await;

    as_st.refresh_delay_ms.store(5_000, Ordering::SeqCst);
    *up_st.reject_first_token.lock().unwrap() = Some("acc-2".into());

    let start = tokio::time::Instant::now();
    let (status, _, _) = resp_json(vc.send(&svc_route(), get_req("/hang")).await).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "watchdog took too long: {:?}",
        start.elapsed()
    );

    let report = op.status(&proof);
    assert_ne!(report.credentials[0].state, CredentialStateKind::Refreshing);
    assert!(report.credentials[0].backoff_active);
    assert!(report.credentials[0].last_error.is_some());
}

#[tokio::test]
async fn m2_revoke_during_non_rotating_refresh_and_relogin_supersede_revoke() {
    let (as_st, _) = spawn_mock_as().await;
    let (up_st, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 8, "");
    let (vc, op, shutdown) = fix.open();
    let (_, proof) = op.login(OP_TOKEN).unwrap();
    let id = CredentialId::from_str("oauth").unwrap();
    let svc = svc_route();

    complete_dcr_login(&op, &proof, &as_st, &id).await;
    complete_dcr_login(&op, &proof, &as_st, &id).await;
    assert!(
        as_st.revoked_tokens.lock().unwrap().is_empty(),
        "same-issuer re-login must not self-revoke superseded grant"
    );

    as_st.alt_token_path.store(true, Ordering::SeqCst);
    complete_dcr_login(&op, &proof, &as_st, &id).await;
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
    let req_task = tokio::spawn(async move { vc_clone.send(&svc_clone, get_req("/wait")).await });
    as_st.refresh_entered.notified().await;

    assert_eq!(
        op.revoke(&proof, &id).await.unwrap(),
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
        op.status(&proof).credentials[0].state,
        CredentialStateKind::NeedsLogin
    );
}

#[tokio::test]
async fn m3_operator_auth_never_locks_out_and_logout_epoch_revocation() {
    let (as_st, _) = spawn_mock_as().await;
    let (_, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 8, "");

    let old_cookie = {
        let (_, op, _) = fix.open();
        assert_eq!(op.ui_config().session_cookie_name, "gateway_session");
        assert_eq!(op.ui_config().flow_cookie_name, "gateway_flow");
        for _ in 0..50 {
            assert_eq!(
                op.check_operator_bearer("wrong-token").unwrap_err(),
                LoginError::InvalidToken
            );
            assert_eq!(
                op.login("wrong-token").unwrap_err(),
                LoginError::InvalidToken
            );
        }
        assert!(op.check_operator_bearer(OP_TOKEN).is_ok());
        let (cookie, proof) = op.login(OP_TOKEN).unwrap();
        assert!(op.check_session(&cookie).is_some());

        op.logout(&proof).await.unwrap();
        assert!(op.check_session(&cookie).is_none());
        cookie
    };

    let (_, op2, _) = fix.open();
    assert!(op2.check_session(&old_cookie).is_none());
}

#[tokio::test]
async fn m5_sse_stream_holds_concurrency_permit_until_closed() {
    let (as_st, _) = spawn_mock_as().await;
    let (up_st, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 1, "");
    let (vc, op, _) = fix.open();
    let (_, proof) = op.login(OP_TOKEN).unwrap();
    let id = CredentialId::from_str("oauth").unwrap();
    complete_dcr_login(&op, &proof, &as_st, &id).await;
    let svc = svc_route();

    let mut sse_resp = vc.send(&svc, get_req("/events?mode=sse")).await;
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let first = sse_resp.body_mut().frame().await.unwrap().unwrap();
    assert_eq!(
        first.into_data().unwrap(),
        Bytes::from_static(b"data: hello\n\n")
    );

    let (s_busy, _, j_busy) = resp_json(vc.send(&svc, get_req("/other")).await).await;
    assert_eq!(s_busy, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(j_busy["error"], "too_many_requests");

    up_st.sse_release.notify_waiters();
    let _ = sse_resp.into_body().collect().await.unwrap();
    let r_after = vc.send(&svc, get_req("/other")).await;
    assert_eq!(r_after.status(), StatusCode::OK);
}

#[tokio::test]
async fn dcr_persistence_1click_manual_paste_strict_iss_and_reactive_401_modes() {
    let (as_st, _) = spawn_mock_as().await;
    let (up_st, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(
        &as_st.base_url,
        &format!("http://{up_addr}"),
        8,
        r#"redirect_uri = "http://localhost:3118/oauth/callback""#,
    );
    let (vc, op, shutdown) = fix.open();
    let (_, proof) = op.login(OP_TOKEN).unwrap();
    let id = CredentialId::from_str("oauth").unwrap();
    let svc = svc_route();

    let (_, flow) = op.mint_flow_cookie().unwrap();
    let fp = match op.begin(&proof, &id, &flow, None).await.unwrap() {
        BeginOutcome::Confirm {
            changed: false,
            fingerprint_hex,
            ..
        } => parse_endpoints_fingerprint_hex(&fingerprint_hex).unwrap(),
        other => panic!("expected first Confirm, got {other:?}"),
    };
    let authorize_url = match op.begin(&proof, &id, &flow, Some(fp)).await.unwrap() {
        BeginOutcome::Redirect {
            authorize_url,
            manual_paste_redirect_uri: Some(redir),
        } => {
            assert_eq!(redir, "http://localhost:3118/oauth/callback");
            authorize_url
        }
        other => panic!("expected manual-paste Redirect, got {other:?}"),
    };
    assert_eq!(as_st.dcr_hits.load(Ordering::SeqCst), 1);

    let (code, state) = as_st.issue_auth_code(&authorize_url);
    assert!(matches!(
        op.complete_from_url(&proof, &id, &flow, "not-a-url-or-query")
            .await,
        Err(token_vault::OperatorError::InvalidCallback(_))
    ));
    assert!(matches!(
        op.complete_from_url(
            &proof,
            &id,
            &flow,
            "http://localhost:3118/oauth/callback?error=access_denied&error_description=cancelled"
        )
        .await,
        Err(token_vault::OperatorError::AuthorizationDenied(_))
    ));
    let (_, other_flow) = op.mint_flow_cookie().unwrap();
    assert!(matches!(
        op.complete(
            &proof,
            &id,
            &other_flow,
            &code,
            &state,
            Some(&as_st.base_url)
        )
        .await,
        Err(token_vault::OperatorError::Pending(
            token_vault::PendingError::FlowCookieMismatch
        ))
    ));
    assert!(matches!(
        op.complete(
            &proof,
            &id,
            &flow,
            &code,
            "unknown-state",
            Some(&as_st.base_url)
        )
        .await,
        Err(token_vault::OperatorError::Pending(
            token_vault::PendingError::UnknownState
        ))
    ));

    let bad_iss_url = format!(
        "http://localhost:3118/oauth/callback?code={code}&state={state}&iss={}/",
        as_st.base_url
    );
    assert!(matches!(
        op.complete_from_url(&proof, &id, &flow, &bad_iss_url).await,
        Err(token_vault::OperatorError::OAuth(_))
    ));

    let authorize_url2 = match op.begin(&proof, &id, &flow, None).await.unwrap() {
        BeginOutcome::Redirect { authorize_url, .. } => authorize_url,
        other => panic!("expected 1-click Redirect, got {other:?}"),
    };
    assert_eq!(as_st.dcr_hits.load(Ordering::SeqCst), 1);
    let (code2, state2) = as_st.issue_auth_code(&authorize_url2);
    let good_paste = format!(
        "http://localhost:3118/oauth/callback?code={code2}&state={state2}&iss={}",
        as_st.base_url
    );
    op.complete_from_url(&proof, &id, &flow, &good_paste)
        .await
        .unwrap();

    assert_eq!(
        op.revoke(&proof, &id).await.unwrap(),
        RemoteRevocation::Confirmed
    );
    let authorize_url3 = match op.begin(&proof, &id, &flow, None).await.unwrap() {
        BeginOutcome::Redirect { authorize_url, .. } => authorize_url,
        other => panic!("expected 1-click Redirect after revoke, got {other:?}"),
    };
    assert_eq!(as_st.dcr_hits.load(Ordering::SeqCst), 1);
    let (code3, state3) = as_st.issue_auth_code(&authorize_url3);
    op.complete(&proof, &id, &flow, &code3, &state3, Some(&as_st.base_url))
        .await
        .unwrap();

    // Reactive 401 on exact <= 64 KiB buffered body -> refreshes & replays -> 200!
    let (_, _, j_init) = resp_json(vc.send(&svc, get_req("/probe")).await).await;
    let tok1 = j_init["auth"]
        .as_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap()
        .to_owned();
    *up_st.reject_first_token.lock().unwrap() = Some(tok1);

    let post_req = Request::builder()
        .method(Method::POST)
        .uri("/echo")
        .body(full_body("buffered-payload"))
        .unwrap();
    let (s_rep, _, j_rep) = resp_json(vc.send(&svc, post_req).await).await;
    assert_eq!(s_rep, StatusCode::OK);
    assert_eq!(j_rep["body_len"], 16);

    // Reactive 401 on streaming body (unknown size hint) -> 503 + Retry-After: 1!
    complete_dcr_login(&op, &proof, &as_st, &id).await;
    let (_, _, j_init2) = resp_json(vc.send(&svc, get_req("/probe2")).await).await;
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
    let stream_req = Request::builder()
        .method(Method::POST)
        .uri("/stream")
        .body(async_stream_body(rx).boxed_unsync())
        .unwrap();
    let (s_str, h_str, j_str) = resp_json(vc.send(&svc, stream_req).await).await;
    assert_eq!(s_str, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(h_str.get(header::RETRY_AFTER).unwrap(), "1");
    assert_eq!(j_str["error"], "upstream_token_refreshing");
    shutdown.drain(Duration::from_secs(5)).await;

    // `invalid_client` on refresh is treated as transient (does NOT wipe live grant).
    complete_dcr_login(&op, &proof, &as_st, &id).await;
    let (_, _, j_l2) = resp_json(vc.send(&svc, get_req("/l2")).await).await;
    let tok_l2 = j_l2["auth"]
        .as_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap()
        .to_owned();
    *as_st.refresh_error.lock().unwrap() = Some("invalid_client");
    *up_st.reject_first_token.lock().unwrap() = Some(tok_l2);
    let _ = vc.send(&svc, get_req("/l2-trigger")).await;
    shutdown.drain(Duration::from_secs(5)).await;
    assert_ne!(
        op.status(&proof).credentials[0].state,
        CredentialStateKind::NeedsLogin
    );
    *as_st.refresh_error.lock().unwrap() = None;

    // Unrefreshable grant (no refresh_token) hitting upstream 401 -> 503 needs_login!
    as_st.issue_refresh.store(false, Ordering::SeqCst);
    complete_dcr_login(&op, &proof, &as_st, &id).await;
    let (_, _, j_nr) = resp_json(vc.send(&svc, get_req("/nr")).await).await;
    let tok_nr = j_nr["auth"]
        .as_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap()
        .to_owned();
    *up_st.reject_first_token.lock().unwrap() = Some(tok_nr);
    let (s_nr, _, j_nr_err) = resp_json(vc.send(&svc, get_req("/nr-401")).await).await;
    assert_eq!(s_nr, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(j_nr_err["error"], "needs_login");

    // `invalid_grant` clears Stage 3 -> NeedsLogin while preserving Stage 1 & 2 DCR registration!
    as_st.issue_refresh.store(true, Ordering::SeqCst);
    complete_dcr_login(&op, &proof, &as_st, &id).await;
    let (_, _, j_ig) = resp_json(vc.send(&svc, get_req("/ig")).await).await;
    let tok_ig = j_ig["auth"]
        .as_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap()
        .to_owned();
    *as_st.refresh_error.lock().unwrap() = Some("invalid_grant");
    *up_st.reject_first_token.lock().unwrap() = Some(tok_ig);
    let (s_ig, _, _) = resp_json(vc.send(&svc, get_req("/ig-401")).await).await;
    assert_eq!(s_ig, StatusCode::SERVICE_UNAVAILABLE);
    shutdown.drain(Duration::from_secs(5)).await;
    let st_ig = &op.status(&proof).credentials[0];
    assert_eq!(st_ig.state, CredentialStateKind::NeedsLogin);
    assert!(st_ig.has_dcr_registration);
    assert!(st_ig.pinned_endpoints.is_some());
    assert_eq!(as_st.dcr_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn static_credential_forwarding_maps_upstream_401_to_502_and_unauthenticated_mode() {
    let (_, up_addr) = spawn_mock_upstream().await;
    let tmp = TempDir::new().unwrap();
    let sec = tmp.path().join("sec");
    fs::create_dir_all(&sec).unwrap();
    fs::write(sec.join("vault.key"), [0x55u8; 32]).unwrap();
    fs::write(sec.join("api.key"), "static-secret-999").unwrap();
    let cfg = format!(
        r#"
[storage]
dir = "{vault}"
key_file = "{key}"

[ui]
public_base_url = "http://127.0.0.1:18192"
allow_unauthenticated = true

[credentials.api]
type = "static"
token_file = "{api}"
header = "authorization"
prefix = "Token "

[routes."/static"]
credential = "api"
upstream = "http://{up_addr}/v2"
"#,
        vault = tmp.path().join("vault").display(),
        key = sec.join("vault.key").display(),
        api = sec.join("api.key").display(),
    );
    let spec: Spec<Parsed> = toml::from_str(&cfg).unwrap();
    let (vc, op, _) = open(spec, None).unwrap();
    let route = RoutePrefix::from_str("/static").unwrap();

    let proof = op.unauthenticated_proof().expect("unauthenticated proof");
    assert_eq!(
        op.login("anything").unwrap_err(),
        LoginError::UnauthenticatedMode
    );
    let rep = op.status(&proof);
    assert_eq!(rep.credentials[0].state, CredentialStateKind::Static);

    let (st, _, j) = resp_json(vc.send(&route, get_req("/hello")).await).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(j["path"], "/v2/hello");
    assert_eq!(j["auth"], "Token static-secret-999");

    // T11: Upstream 401 on static credential maps to 502 upstream_unauthorized (never 401!).
    let (s401, h401, j401) = resp_json(vc.send(&route, get_req("/deny?mode=401")).await).await;
    assert_eq!(s401, StatusCode::BAD_GATEWAY);
    assert_eq!(j401["error"], "upstream_unauthorized");
    assert!(!h401.contains_key(header::WWW_AUTHENTICATE));

    // Static credential rejects OAuth begin().
    let (_, flow) = op.mint_flow_cookie().unwrap();
    let api_id = CredentialId::from_str("api").unwrap();
    assert!(matches!(
        op.begin(&proof, &api_id, &flow, None).await,
        Err(token_vault::OperatorError::NotOAuthCredential(_))
    ));
}

#[tokio::test]
async fn n_m2_cancelled_operator_revoke_still_persists_and_drains_cleanly() {
    let (as_st, _) = spawn_mock_as().await;
    let (_, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 8, "");
    let id = CredentialId::from_str("oauth").unwrap();

    {
        let (_vc, op, shutdown) = fix.open();
        let (_, proof) = op.login(OP_TOKEN).unwrap();
        complete_dcr_login(&op, &proof, &as_st, &id).await;

        as_st.hold_revoke.store(true, Ordering::SeqCst);
        let op_clone = op.clone();
        let id_clone = id.clone();
        let caller = tokio::spawn(async move {
            let _ = op_clone.revoke(&proof, &id_clone).await;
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

    let (_vc2, op2, _) = fix.open();
    let (_, proof2) = op2.login(OP_TOKEN).unwrap();
    assert_eq!(
        op2.status(&proof2).credentials[0].state,
        CredentialStateKind::NeedsLogin
    );
}

#[tokio::test]
async fn fresh_m3_l8_rotation_invalidates_cookie_logout_persists_first_and_rejects_malleable_ints()
{
    use std::os::unix::fs::symlink;

    let (as_st, _) = spawn_mock_as().await;
    let (_, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 8, "");

    let cookie = {
        let (_, op, _) = fix.open();
        let (cookie, proof) = op.login(OP_TOKEN).unwrap();
        assert!(op.check_session(&cookie).is_some());

        let parts: Vec<&str> = cookie.split('.').collect();
        assert_eq!(parts.len(), 4);
        for bad in [
            format!("v1.+{}.{}.{}", parts[1], parts[2], parts[3]),
            format!("v1.0{}.{}.{}", parts[1], parts[2], parts[3]),
            format!("v1.{}.+{}.{}", parts[1], parts[2], parts[3]),
        ] {
            assert!(
                op.check_session(&bad).is_none(),
                "non-canonical session cookie must be rejected: {bad}"
            );
        }

        let decoy = fix._tmp.path().join("logout-decoy");
        fs::write(&decoy, b"x").unwrap();
        let tmp_file = fix.vault_dir.join("state.sealed.tmp");
        symlink(&decoy, &tmp_file).unwrap();

        assert!(
            op.logout(&proof).await.is_err(),
            "logout must fail when vault save fails"
        );
        assert!(
            op.check_session(&cookie).is_some(),
            "AuthGate epoch must NOT advance when vault persistence fails"
        );

        fs::remove_file(&tmp_file).unwrap();
        cookie
    };

    {
        let (_, op_same, _) = fix.open();
        assert!(op_same.check_session(&cookie).is_some());
    }

    let rotated_op_token = "rotated-operator-secret-token-9876543210";
    fs::write(&fix.op_file, rotated_op_token).unwrap();
    {
        let (_, op_rot, _) = fix.open();
        assert!(
            op_rot.check_session(&cookie).is_none(),
            "rotating operator_token_file MUST invalidate existing session cookies"
        );
        let (new_cookie, new_proof) = op_rot.login(rotated_op_token).unwrap();
        assert!(op_rot.check_session(&new_cookie).is_some());

        op_rot.logout(&new_proof).await.unwrap();
        assert!(op_rot.check_session(&new_cookie).is_none());
    }
    let (_, op_after, _) = fix.open();
    assert!(op_after.check_session(&cookie).is_none());
}

#[tokio::test]
async fn fresh_l3_same_issuer_relogin_drops_stale_refresh_orphan_without_rfc7009() {
    let (as_st, _) = spawn_mock_as().await;
    let (up_st, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 8, "");
    let (vc, op, shutdown) = fix.open();
    let (_, proof) = op.login(OP_TOKEN).unwrap();
    let id = CredentialId::from_str("oauth").unwrap();
    let svc = svc_route();

    complete_dcr_login(&op, &proof, &as_st, &id).await;

    as_st.hold_refresh.store(true, Ordering::SeqCst);
    *up_st.reject_first_token.lock().unwrap() = Some("acc-2".into());
    let vc_clone = vc.clone();
    let svc_clone = svc.clone();
    let req_task = tokio::spawn(async move { vc_clone.send(&svc_clone, get_req("/race")).await });
    as_st.refresh_entered.notified().await;

    complete_dcr_login(&op, &proof, &as_st, &id).await;

    as_st.hold_refresh.store(false, Ordering::SeqCst);
    as_st.refresh_release.notify_waiters();
    let _ = req_task.await.unwrap();
    shutdown.drain(Duration::from_secs(5)).await;

    assert!(
        as_st.revoked_tokens.lock().unwrap().is_empty(),
        "T16: stale-epoch refresh orphan after same-issuer re-login must NOT hit RFC 7009: {:?}",
        as_st.revoked_tokens.lock().unwrap()
    );
    assert_eq!(
        op.status(&proof).credentials[0].state,
        CredentialStateKind::Active
    );
}

#[tokio::test]
async fn revoke_reports_what_the_provider_confirmed_not_what_was_attempted() {
    let id = CredentialId::from_str("oauth").unwrap();
    let needs_login = |op: &Operator, proof: &token_vault::SessionProof| {
        op.status(proof).credentials[0].state == CredentialStateKind::NeedsLogin
    };

    let (as_st, _) = spawn_mock_as().await;
    let (_, up_addr) = spawn_mock_upstream().await;
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 8, "");
    let (_vc, op, _shutdown) = fix.open();
    let (_, proof) = op.login(OP_TOKEN).unwrap();

    assert_eq!(
        op.revoke(&proof, &id).await.unwrap(),
        RemoteRevocation::NothingToRevoke
    );
    assert!(as_st.revoked_tokens.lock().unwrap().is_empty());

    complete_dcr_login(&op, &proof, &as_st, &id).await;
    assert_eq!(
        op.revoke(&proof, &id).await.unwrap(),
        RemoteRevocation::Confirmed
    );
    assert_eq!(as_st.revoked_tokens.lock().unwrap().len(), 2);
    assert!(needs_login(&op, &proof));

    complete_dcr_login(&op, &proof, &as_st, &id).await;
    as_st.fail_revoke.store(true, Ordering::SeqCst);
    assert_eq!(
        op.revoke(&proof, &id).await.unwrap(),
        RemoteRevocation::Unconfirmed
    );
    assert_eq!(as_st.revoked_tokens.lock().unwrap().len(), 2);
    assert!(needs_login(&op, &proof));

    let (as_st, _) = spawn_mock_as().await;
    as_st.hide_revocation_endpoint.store(true, Ordering::SeqCst);
    let fix = Fixture::new(&as_st.base_url, &format!("http://{up_addr}"), 8, "");
    let (_vc, op, _shutdown) = fix.open();
    let (_, proof) = op.login(OP_TOKEN).unwrap();
    complete_dcr_login(&op, &proof, &as_st, &id).await;
    assert_eq!(
        op.revoke(&proof, &id).await.unwrap(),
        RemoteRevocation::NoEndpoint
    );
    assert!(as_st.revoked_tokens.lock().unwrap().is_empty());
    assert!(needs_login(&op, &proof));
}

/// T21: Golden binary compatibility test against an `oauth-broker` `OBV1` `state.sealed`
/// (`VAULT_VERSION = 2`, `AAD = "oauth-broker/vault/v2"`, `binding_hash` with default
/// `client_name = "oauth-broker"`). Must hydrate into `Active` with zero re-login!
#[tokio::test]
async fn t21_golden_oauth_broker_obv1_vault_binary_compat() {
    let (_, up_addr) = spawn_mock_upstream().await;
    let tmp = TempDir::new().unwrap();
    let sec = tmp.path().join("sec");
    fs::create_dir_all(&sec).unwrap();
    let raw_key = [0x7bu8; 32];
    fs::write(sec.join("vault.key"), raw_key).unwrap();
    fs::write(sec.join("op.tok"), OP_TOKEN).unwrap();
    let vault_dir = tmp.path().join("vault");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&vault_dir)
        .unwrap();

    let cfg = format!(
        r#"
[storage]
dir = "{vault}"
key_file = "{key}"

[ui]
public_base_url = "http://127.0.0.1:18392"
operator_token_file = "{op}"

[credentials.notion]
type = "oauth_dcr"
resource = "https://mcp.notion.com/mcp"

[routes."/notion"]
credential = "notion"
upstream = "http://{up_addr}/mcp"
"#,
        vault = vault_dir.display(),
        key = sec.join("vault.key").display(),
        op = sec.join("op.tok").display(),
    );
    let spec: Spec<Parsed> = toml::from_str(&cfg).unwrap();
    let cred_id = CredentialId::from_str("notion").unwrap();
    let binding_hash = spec.credentials[&cred_id].binding_hash(&spec.ui.public_base_url, &cred_id);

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
                    "expires_at": 4_100_000_000u64,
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

    // Open migrated vault with token-vault: MUST hydrate immediately into Active!
    let (vc, op, _) = open(spec, None).unwrap();
    let (_, proof) = op.login(OP_TOKEN).unwrap();
    let st = &op.status(&proof).credentials[0];
    assert_eq!(st.state, CredentialStateKind::Active);
    assert!(st.has_dcr_registration);
    assert!(st.has_refresh_token);
    assert_eq!(
        st.pinned_endpoints.as_ref().unwrap().issuer.as_deref(),
        Some("https://idp.notion.example")
    );

    // Forward immediately with migrated token (zero re-login!).
    let route = RoutePrefix::from_str("/notion").unwrap();
    let (code, _, body) = resp_json(vc.send(&route, get_req("/")).await).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["path"], "/mcp");
    assert_eq!(
        body["auth"],
        "Bearer migrated-access-token-from-oauth-broker"
    );
}
