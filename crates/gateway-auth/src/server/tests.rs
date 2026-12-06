use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use gateway_core::{ClientId, EndpointName, Parsed, UnixSecs};
use url::Url;

use crate::capability::EndpointTable;
use crate::code::AUTH_CODE_TTL_SECS;
use crate::flow::{
    APPROVAL_GRACE_TTL_SECS, ApprovalError, FlowError, FlowStatus, MAX_APPROVED_CODES, PollOutcome,
};
use crate::spec::AuthSpec;
use crate::token::SESSION_TTL_SECS;

use super::{
    AuthConfigSnapshot, AuthRuntimeState, AuthServer, AuthorizeError, AuthorizeParams, BearerError,
    MAX_OP_AUTH_FAILURES, OP_AUTH_COOLDOWN_SECS, OP_AUTH_FAILURE_WINDOW_SECS, OperatorAuthError,
    TokenError, TokenRequest, session_cookie_name,
};

const TEST_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const TEST_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const OP_SECRET_1: &str = "operator-token-v1-minimum-32-bytes-00001";
const OP_SECRET_2: &str = "operator-token-v2-minimum-32-bytes-00002";
const CLIENT_A_SECRET: &str = "client-a-secret+with/special=chars-0001";
const CLIENT_B_SECRET: &str = "client-b-secret-minimum-32-bytes-000002";

fn write_default_secrets(dir: &std::path::Path) {
    std::fs::write(dir.join("signing_1.key"), "1".repeat(48)).unwrap();
    std::fs::write(dir.join("signing_2.key"), "2".repeat(48)).unwrap();
    std::fs::write(dir.join("operator_1.token"), OP_SECRET_1).unwrap();
    std::fs::write(dir.join("operator_2.token"), OP_SECRET_2).unwrap();
    std::fs::write(dir.join("client_a.secret"), CLIENT_A_SECRET).unwrap();
    std::fs::write(dir.join("client_b.secret"), CLIENT_B_SECRET).unwrap();
}

struct FixtureOpts<'a> {
    base_url: &'a str,
    signing_key: &'a str,
    prev_signing_key: Option<&'a str>,
    operator_token: Option<&'a str>,
    allow_unauthenticated: bool,
    at_ttl: u64,
    rt_ttl: u64,
    max_grant: u64,
    alpha_rev: u64,
    work_alpha_rev: u64,
}

impl Default for FixtureOpts<'_> {
    fn default() -> Self {
        Self {
            base_url: "https://mcp.example.com",
            signing_key: "signing_1.key",
            prev_signing_key: None,
            operator_token: Some("operator_1.token"),
            allow_unauthenticated: false,
            at_ttl: 3_600,
            rt_ttl: 86_400,
            max_grant: 90 * 86_400,
            alpha_rev: 0,
            work_alpha_rev: 0,
        }
    }
}

fn fixture_toml(opts: &FixtureOpts<'_>) -> String {
    let prev_line = opts
        .prev_signing_key
        .map(|p| format!("previous_signing_key_file = \"{p}\"\n"))
        .unwrap_or_default();
    let op_line = opts
        .operator_token
        .map(|p| format!("operator_token_file = \"{p}\"\n"))
        .unwrap_or_default();

    format!(
        r#"
public_base_url = "{base_url}"
signing_key_file = "{signing_key}"
{prev_line}{op_line}allow_unauthenticated = {allow_unauthenticated}
tv_login_ttl_secs = 300
access_token_ttl_secs = {at_ttl}
refresh_token_ttl_secs = {rt_ttl}
max_grant_lifetime_secs = {max_grant}

[clients.client-alpha]
client_secret_file = "client_a.secret"
redirect_uris = [
    "https://client-a.example.com/oauth/callback",
    "http://127.0.0.1/cb",
    "http://[::1]/cb",
    "http://localhost/cb"
]
revocation_epoch = {alpha_rev}

[clients.client-beta]
client_secret_file = "client_b.secret"
redirect_uris = ["https://client-b.example.com/cb"]
revocation_epoch = 0

[endpoints.work]
path = "/mcp/work"
clients = ["client-alpha", "client-beta"]
client_revocation_epochs = {{ client-alpha = {work_alpha_rev} }}

[endpoints.personal]
path = "/mcp/personal"
clients = ["client-alpha"]
"#,
        base_url = opts.base_url,
        signing_key = opts.signing_key,
        allow_unauthenticated = opts.allow_unauthenticated,
        at_ttl = opts.at_ttl,
        rt_ttl = opts.rt_ttl,
        max_grant = opts.max_grant,
        alpha_rev = opts.alpha_rev,
        work_alpha_rev = opts.work_alpha_rev,
    )
}

fn fixture_server() -> (tempfile::TempDir, AuthServer) {
    let tmp = tempfile::tempdir().unwrap();
    write_default_secrets(tmp.path());
    let toml_s = fixture_toml(&FixtureOpts::default());
    let spec: AuthSpec<Parsed> = toml::from_str(&toml_s).unwrap();
    let srv = AuthServer::open(spec, Some(tmp.path()), 0).unwrap();
    (tmp, srv)
}

fn query_map(url_str: &str) -> BTreeMap<String, String> {
    let u = Url::parse(url_str).unwrap();
    u.query_pairs().into_owned().collect()
}

fn auth_params(client_id: &str, redirect_uri: &str, resource: Option<&str>) -> AuthorizeParams {
    AuthorizeParams {
        response_type: Some("code".to_owned()),
        client_id: Some(client_id.to_owned()),
        redirect_uri: Some(redirect_uri.to_owned()),
        code_challenge: Some(TEST_CHALLENGE.to_owned()),
        code_challenge_method: Some("S256".to_owned()),
        state: Some("st-123".to_owned()),
        resource: resource.map(ToOwned::to_owned),
        scope: None,
    }
}

#[test]
fn full_tv_login_oauth21_flow_rfc8252_rfc8707_rfc9207_and_endpoint_table() {
    let (_tmp, srv) = fixture_server();
    let t0 = UnixSecs::new(1_750_000_000);
    let work = EndpointName::parse("work").unwrap();
    let personal = EndpointName::parse("personal").unwrap();
    let cid_a = ClientId::parse("client-alpha").unwrap();

    // 1. RFC 8414 & RFC 9728 metadata (2 endpoints -> no root fallback)
    let as_meta = srv.authorization_server_metadata();
    assert_eq!(as_meta.issuer, "https://mcp.example.com");
    assert!(as_meta.authorization_response_iss_parameter_supported);
    assert_eq!(as_meta.code_challenge_methods_supported, vec!["S256"]);
    assert!(
        srv.protected_resource_metadata_by_well_known_path("/.well-known/oauth-protected-resource")
            .is_none()
    );
    let pr_work = srv
        .protected_resource_metadata_by_well_known_path(
            "/.well-known/oauth-protected-resource/mcp/work",
        )
        .unwrap();
    assert_eq!(pr_work.resource, "https://mcp.example.com/mcp/work");

    // 2. Multi-endpoint client omitting resource -> Redirect error=invalid_target + iss
    let err_missing_res = srv
        .begin_authorize(
            &auth_params(
                "client-alpha",
                "https://client-a.example.com/oauth/callback",
                None,
            ),
            t0,
        )
        .unwrap_err();
    let AuthorizeError::Redirect {
        error,
        redirect_url,
        ..
    } = err_missing_res
    else {
        panic!("expected Redirect error");
    };
    assert_eq!(error, "invalid_target");
    let q = query_map(redirect_url.as_str());
    assert_eq!(
        q.get("iss").map(String::as_str),
        Some("https://mcp.example.com")
    );
    assert_eq!(q.get("state").map(String::as_str), Some("st-123"));

    // 3. Single-endpoint client (beta) omitting resource defaults cleanly to /mcp/work
    let beta_flow = srv
        .begin_authorize(
            &auth_params("client-beta", "https://client-b.example.com/cb", None),
            t0,
        )
        .unwrap();
    assert_eq!(beta_flow.endpoint, work);
    assert_eq!(srv.raw_approved_count(), 0);
    assert_eq!(srv.pending_code_count(), 0);

    // 4. Alpha starts TV-Login with RFC 8252 dynamic loopback port + uppercase RFC 8707 resource
    let dynamic_redir = "http://127.0.0.1:54321/cb";
    let flow = srv
        .begin_authorize(
            &auth_params(
                "client-alpha",
                dynamic_redir,
                Some("HTTPS://MCP.EXAMPLE.COM/mcp/work/"),
            ),
            t0,
        )
        .unwrap();
    assert_eq!(flow.endpoint, work);
    assert_eq!(flow.cookie_max_age_secs, 300 + APPROVAL_GRACE_TTL_SECS);
    assert!(flow.cookie_name.starts_with("__Host-mcpgw_flow."));
    assert_eq!(srv.verify_flow_id(&flow.flow_token).unwrap(), flow.flow_id);
    // ZERO RAM written!
    assert_eq!(srv.raw_approved_count(), 0);
    assert_eq!(srv.pending_code_count(), 0);

    // 5. Poll while pending returns Pending with identical confirmation code
    let pending = srv
        .redeem_flow(
            &flow.flow_token,
            flow.flow_nonce.as_str(),
            t0.saturating_add(10),
        )
        .unwrap();
    match pending {
        PollOutcome::Pending {
            confirmation_code,
            expires_in_secs,
            ..
        } => {
            assert_eq!(confirmation_code, flow.confirmation_code);
            assert_eq!(expires_in_secs, 290);
        }
        other => panic!("expected Pending, got {other:?}"),
    }

    // 6. Operator authenticates and approves with lowercase/hyphenless/I-L-O-variant code
    let (op_proof, session_cookie) = srv
        .verify_operator_token(OP_SECRET_1, t0.saturating_add(20))
        .unwrap();
    assert!(
        srv.verify_operator_session(session_cookie.as_str(), t0.saturating_add(20))
            .is_ok()
    );
    let messy_code = flow
        .confirmation_code
        .to_ascii_lowercase()
        .replace('-', " ")
        .replace('0', "o")
        .replace('1', "l");
    let receipt = srv
        .approve_code(
            &op_proof,
            &messy_code,
            &cid_a,
            &work,
            t0.saturating_add(295),
        )
        .unwrap();
    assert_eq!(
        receipt.expires_at,
        t0.saturating_add(295 + APPROVAL_GRACE_TTL_SECS)
    );

    // 7. Speculative prefetch (peek_flow) at t0 + 305 (inside 120s grace window after flow_exp=300!)
    //    returns ApprovedReady WITHOUT consuming the approval!
    let peeked = srv
        .peek_flow(
            &flow.flow_token,
            flow.flow_nonce.as_str(),
            t0.saturating_add(305),
        )
        .unwrap();
    assert!(matches!(peeked, FlowStatus::ApprovedReady { .. }));
    assert_eq!(
        srv.pending_approval_count(&op_proof, t0.saturating_add(305)),
        1
    );
    assert_eq!(srv.pending_code_count(), 0);

    // 8. Real redeem_flow at t0 + 305 atomically consumes ApprovedTable and mints AuthCode!
    let PollOutcome::Approved { redirect_url, .. } = srv
        .redeem_flow(
            &flow.flow_token,
            flow.flow_nonce.as_str(),
            t0.saturating_add(305),
        )
        .unwrap()
    else {
        panic!("expected Approved");
    };
    assert_eq!(
        srv.pending_approval_count(&op_proof, t0.saturating_add(305)),
        0
    );
    assert_eq!(srv.pending_code_count(), 1);
    let q = query_map(redirect_url.as_str());
    assert_eq!(
        q.get("iss").map(String::as_str),
        Some("https://mcp.example.com")
    );
    assert_eq!(q.get("state").map(String::as_str), Some("st-123"));
    let code = q.get("code").unwrap().clone();

    // 9. Exchange using RFC 6749 §2.3.1 form-encoded HTTP Basic + exact dynamic redirect_uri
    let enc_secret: String =
        url::form_urlencoded::byte_serialize(CLIENT_A_SECRET.as_bytes()).collect();
    let basic = format!(
        "Basic {}",
        STANDARD.encode(format!("client-alpha:{enc_secret}"))
    );
    let tok_resp = srv
        .exchange_token(
            TokenRequest::new()
                .with_authorization_header(basic.clone())
                .with_grant_type("authorization_code")
                .with_code(code.clone())
                .with_redirect_uri(dynamic_redir)
                .with_code_verifier(TEST_VERIFIER)
                .with_resource("HTTPS://MCP.EXAMPLE.COM/mcp/work"),
            t0.saturating_add(310),
        )
        .unwrap();
    assert_eq!(tok_resp.token_type(), "Bearer");
    assert_eq!(tok_resp.expires_in(), 3_600);
    assert!(tok_resp.access_token().starts_with("mg_at_v2."));
    assert!(tok_resp.refresh_token().starts_with("mg_rt_v2."));

    // Replay of auth code MUST fail
    assert!(matches!(
        srv.exchange_token(
            TokenRequest::new()
                .with_authorization_header(basic)
                .with_grant_type("authorization_code")
                .with_code(code)
                .with_redirect_uri(dynamic_redir)
                .with_code_verifier(TEST_VERIFIER),
            t0.saturating_add(311),
        ),
        Err(TokenError::InvalidGrant { .. })
    ));

    // 10. Verify Bearer AT v2 -> EndpointGrant -> EndpointTable::enter
    let grant = srv
        .verify_authorization_header(
            &work,
            Some(&format!("Bearer {}", tok_resp.access_token())),
            t0.saturating_add(320),
        )
        .unwrap();
    assert_eq!(grant.client_id(), &cid_a);
    assert_eq!(grant.endpoint(), &work);
    assert_eq!(grant.expires_at(), t0.saturating_add(310 + 3_600));
    let orig_gid = grant.grant_id().clone();

    let table = EndpointTable::new(BTreeMap::from([
        (work.clone(), "mux-work"),
        (personal.clone(), "mux-personal"),
    ]));
    let (mux, gid) = table.enter(&grant).unwrap();
    assert_eq!(*mux, "mux-work");
    assert_eq!(gid, &orig_gid);

    // Cross-endpoint Bearer replay MUST fail
    assert_eq!(
        srv.verify_bearer(&personal, tok_resp.access_token(), t0.saturating_add(320))
            .unwrap_err(),
        BearerError::AudienceMismatch
    );

    // Presenting RT as Bearer AT or AT as RT MUST fail
    assert_eq!(
        srv.verify_bearer(&work, tok_resp.refresh_token(), t0.saturating_add(320))
            .unwrap_err(),
        BearerError::InvalidToken
    );
    assert!(matches!(
        srv.exchange_token(
            TokenRequest::new()
                .with_grant_type("refresh_token")
                .with_refresh_token(tok_resp.access_token())
                .with_client_id("client-alpha")
                .with_client_secret(CLIENT_A_SECRET),
            t0.saturating_add(320),
        ),
        Err(TokenError::InvalidGrant { .. })
    ));

    // Cross-endpoint refresh escalation MUST fail
    assert!(matches!(
        srv.exchange_token(
            TokenRequest::new()
                .with_grant_type("refresh_token")
                .with_refresh_token(tok_resp.refresh_token())
                .with_resource("https://mcp.example.com/mcp/personal")
                .with_client_id("client-alpha")
                .with_client_secret(CLIENT_A_SECRET),
            t0.saturating_add(320),
        ),
        Err(TokenError::InvalidTarget { .. })
    ));

    // Refresh preserves GrantId and orig_iat!
    let refreshed = srv
        .exchange_token(
            TokenRequest::new()
                .with_grant_type("refresh_token")
                .with_refresh_token(tok_resp.refresh_token())
                .with_client_id("client-alpha")
                .with_client_secret(CLIENT_A_SECRET),
            t0.saturating_add(5_000),
        )
        .unwrap();
    let grant2 = srv
        .verify_bearer(&work, refreshed.access_token(), t0.saturating_add(5_001))
        .unwrap();
    assert_eq!(grant2.grant_id(), &orig_gid);
}

#[test]
fn key_rotation_ttl_shrinking_grant_ceiling_revocation_epoch_and_admin_epoch() {
    let tmp = tempfile::tempdir().unwrap();
    write_default_secrets(tmp.path());
    let t0 = UnixSecs::new(1_750_000_000);
    let work = EndpointName::parse("work").unwrap();
    let cid_a = ClientId::parse("client-alpha").unwrap();

    // Start on signing_1.key with 1h AT, 30d RT, 90d max grant lifetime, initial admin_epoch = 2
    let spec1: AuthSpec<Parsed> = toml::from_str(&fixture_toml(&FixtureOpts {
        rt_ttl: 30 * 86_400,
        ..FixtureOpts::default()
    }))
    .unwrap();
    let srv1 = AuthServer::open(spec1, Some(tmp.path()), 2).unwrap();
    assert_eq!(srv1.admin_epoch(), 2);

    // Mint UI session, TV-Login flow_token, and AT/RT under signing_1.key
    let (op_proof, session_1) = srv1.verify_operator_token(OP_SECRET_1, t0).unwrap();
    assert!(session_1.as_str().starts_with("v2.2."));

    let flow_for_rotation = srv1
        .begin_authorize(
            &auth_params(
                "client-alpha",
                "https://client-a.example.com/oauth/callback",
                Some("https://mcp.example.com/mcp/work"),
            ),
            t0,
        )
        .unwrap();

    // Also obtain AT + RT under signing_1.key
    let flow_init = srv1
        .begin_authorize(
            &auth_params(
                "client-alpha",
                "https://client-a.example.com/oauth/callback",
                Some("https://mcp.example.com/mcp/work"),
            ),
            t0,
        )
        .unwrap();
    srv1.approve_code(&op_proof, &flow_init.confirmation_code, &cid_a, &work, t0)
        .unwrap();
    let PollOutcome::Approved { redirect_url, .. } = srv1
        .redeem_flow(&flow_init.flow_token, flow_init.flow_nonce.as_str(), t0)
        .unwrap()
    else {
        panic!("expected Approved");
    };
    let code = query_map(redirect_url.as_str()).remove("code").unwrap();
    let tok1 = srv1
        .exchange_token(
            TokenRequest::new()
                .with_grant_type("authorization_code")
                .with_code(code)
                .with_redirect_uri("https://client-a.example.com/oauth/callback")
                .with_code_verifier(TEST_VERIFIER)
                .with_client_id("client-alpha")
                .with_client_secret(CLIENT_A_SECRET),
            t0,
        )
        .unwrap();

    // Rotate to signing_2.key with previous_signing_key_file = signing_1.key,
    // AND shrink AT TTL to 600s and RT TTL to 3600s!
    let spec2: AuthSpec<Parsed> = toml::from_str(&fixture_toml(&FixtureOpts {
        signing_key: "signing_2.key",
        prev_signing_key: Some("signing_1.key"),
        at_ttl: 600,
        rt_ttl: 3_600,
        ..FixtureOpts::default()
    }))
    .unwrap();
    let cfg2 = Arc::new(AuthConfigSnapshot::open(spec2, Some(tmp.path())).unwrap());
    let srv2 = srv1.with_config(cfg2);

    // 1. Already-issued AT (3600s TTL) & RT (30d TTL) from signing_1.key STILL verify cleanly!
    //    Shrinking TTLs MUST NOT invalidate already-issued valid tokens!
    let g1 = srv2
        .verify_bearer(&work, tok1.access_token(), t0.saturating_add(1_000))
        .unwrap();
    let orig_gid = g1.grant_id().clone();

    // 2. Old UI session cookie from signing_1.key STILL verifies!
    let op_proof2 = srv2
        .verify_operator_session(session_1.as_str(), t0.saturating_add(1_000))
        .unwrap();

    // 3. Old flow_token from signing_1.key STILL derives the EXACT SAME confirmation code & redeems!
    srv2.approve_code(
        &op_proof2,
        &flow_for_rotation.confirmation_code,
        &cid_a,
        &work,
        t0.saturating_add(50),
    )
    .unwrap();
    assert!(matches!(
        srv2.redeem_flow(
            &flow_for_rotation.flow_token,
            flow_for_rotation.flow_nonce.as_str(),
            t0.saturating_add(60),
        )
        .unwrap(),
        PollOutcome::Approved { .. }
    ));

    // 4. Refresh old RT -> mints new AT/RT signed with PRIMARY signing_2.key and NEW shrunk TTL (600s)!
    let tok2 = srv2
        .exchange_token(
            TokenRequest::new()
                .with_grant_type("refresh_token")
                .with_refresh_token(tok1.refresh_token())
                .with_client_id("client-alpha")
                .with_client_secret(CLIENT_A_SECRET),
            t0.saturating_add(1_000),
        )
        .unwrap();
    assert_eq!(tok2.expires_in(), 600);
    let g2 = srv2
        .verify_bearer(&work, tok2.access_token(), t0.saturating_add(1_100))
        .unwrap();
    assert_eq!(g2.grant_id(), &orig_gid);
    assert_eq!(g2.expires_at(), t0.saturating_add(1_600));

    // 5. Remove previous_signing_key -> signing_1.key tokens immediately invalid, signing_2.key tokens valid!
    let spec3: AuthSpec<Parsed> = toml::from_str(&fixture_toml(&FixtureOpts {
        signing_key: "signing_2.key",
        at_ttl: 600,
        rt_ttl: 3_600,
        ..FixtureOpts::default()
    }))
    .unwrap();
    let srv3 = srv2.with_config(Arc::new(
        AuthConfigSnapshot::open(spec3, Some(tmp.path())).unwrap(),
    ));
    assert_eq!(
        srv3.verify_bearer(&work, tok1.access_token(), t0.saturating_add(1_100))
            .unwrap_err(),
        BearerError::InvalidToken
    );
    assert!(
        srv3.verify_bearer(&work, tok2.access_token(), t0.saturating_add(1_100))
            .is_ok()
    );
    assert_eq!(
        srv3.verify_operator_session(session_1.as_str(), t0.saturating_add(1_100))
            .unwrap_err(),
        OperatorAuthError::InvalidSession
    );

    // 6. Rotate operator_token_file -> UI sessions invalidated, downstream AT/RT unaffected (§2.3)!
    let (_, session_2) = srv3
        .verify_operator_token(OP_SECRET_1, t0.saturating_add(1_100))
        .unwrap();
    assert!(
        srv3.verify_operator_session(session_2.as_str(), t0.saturating_add(1_100))
            .is_ok()
    );
    let spec_op_rot: AuthSpec<Parsed> = toml::from_str(&fixture_toml(&FixtureOpts {
        signing_key: "signing_2.key",
        operator_token: Some("operator_2.token"),
        at_ttl: 600,
        rt_ttl: 3_600,
        ..FixtureOpts::default()
    }))
    .unwrap();
    let srv_op_rot = srv3.with_config(Arc::new(
        AuthConfigSnapshot::open(spec_op_rot, Some(tmp.path())).unwrap(),
    ));
    assert_eq!(
        srv_op_rot
            .verify_operator_session(session_2.as_str(), t0.saturating_add(1_100))
            .unwrap_err(),
        OperatorAuthError::InvalidSession
    );
    assert!(
        srv_op_rot
            .verify_bearer(&work, tok2.access_token(), t0.saturating_add(1_100))
            .is_ok()
    );

    // 7. admin_epoch bump (POST /logout) immediately revokes UI session and is strictly monotonic!
    let (_, session_3) = srv_op_rot
        .verify_operator_token(OP_SECRET_2, t0.saturating_add(1_100))
        .unwrap();
    assert!(
        srv_op_rot
            .verify_operator_session(session_3.as_str(), t0.saturating_add(1_100))
            .is_ok()
    );
    srv_op_rot.set_admin_epoch(3);
    srv_op_rot.set_admin_epoch(1); // MUST NOT decrease
    assert_eq!(srv_op_rot.admin_epoch(), 3);
    assert_eq!(
        srv_op_rot
            .verify_operator_session(session_3.as_str(), t0.saturating_add(1_100))
            .unwrap_err(),
        OperatorAuthError::SessionRevoked
    );

    // 8. Grant ceiling (90d): sliding refresh clamps near ceiling and fails at ceiling!
    let spec_short_life: AuthSpec<Parsed> = toml::from_str(&fixture_toml(&FixtureOpts {
        signing_key: "signing_2.key",
        operator_token: Some("operator_2.token"),
        max_grant: 100_000,
        ..FixtureOpts::default()
    }))
    .unwrap();
    let srv_cap = srv_op_rot.with_config(Arc::new(
        AuthConfigSnapshot::open(spec_short_life, Some(tmp.path())).unwrap(),
    ));
    // tok2 had orig_iat = t0, rt_exp = t0 + 1000 + 3600 = t0 + 4600. Refresh in steps to near t0 + 100_000.
    // First refresh at t0 + 4_500 -> rt_exp = t0 + 4_500 + 86_400 = t0 + 90_900
    let tok_step1 = srv_cap
        .exchange_token(
            TokenRequest::new()
                .with_grant_type("refresh_token")
                .with_refresh_token(tok2.refresh_token())
                .with_client_id("client-alpha")
                .with_client_secret(CLIENT_A_SECRET),
            t0.saturating_add(4_500),
        )
        .unwrap();
    // Next refresh at t0 + 90_000 -> clamped to grant_ceiling = t0 + 100_000 (10_000s left, AT is 3_600s, RT clamped to 10_000s)
    let tok_step2 = srv_cap
        .exchange_token(
            TokenRequest::new()
                .with_grant_type("refresh_token")
                .with_refresh_token(tok_step1.refresh_token())
                .with_client_id("client-alpha")
                .with_client_secret(CLIENT_A_SECRET),
            t0.saturating_add(90_000),
        )
        .unwrap();
    assert_eq!(tok_step2.expires_in(), 3_600);
    // Refresh at t0 + 99_500 -> only 500s left before ceiling! AT expires_in clamped to 500s!
    let tok_step3 = srv_cap
        .exchange_token(
            TokenRequest::new()
                .with_grant_type("refresh_token")
                .with_refresh_token(tok_step2.refresh_token())
                .with_client_id("client-alpha")
                .with_client_secret(CLIENT_A_SECRET),
            t0.saturating_add(99_500),
        )
        .unwrap();
    assert_eq!(tok_step3.expires_in(), 500);
    // At t0 + 100_000 (exact ceiling), refresh fails with invalid_grant!
    assert!(matches!(
        srv_cap.exchange_token(
            TokenRequest::new()
                .with_grant_type("refresh_token")
                .with_refresh_token(tok_step3.refresh_token())
                .with_client_id("client-alpha")
                .with_client_secret(CLIENT_A_SECRET),
            t0.saturating_add(100_000),
        ),
        Err(TokenError::InvalidGrant { .. })
    ));

    // 9. Revocation epoch: max(client.revocation_epoch, endpoint.client_revocation_epochs[cid])
    let spec_rev: AuthSpec<Parsed> = toml::from_str(&fixture_toml(&FixtureOpts {
        signing_key: "signing_2.key",
        operator_token: Some("operator_2.token"),
        max_grant: 100_000,
        work_alpha_rev: 1, // work endpoint revokes client-alpha epoch < 1
        ..FixtureOpts::default()
    }))
    .unwrap();
    let srv_rev = srv_cap.with_config(Arc::new(
        AuthConfigSnapshot::open(spec_rev, Some(tmp.path())).unwrap(),
    ));
    assert_eq!(
        srv_rev
            .verify_bearer(&work, tok_step3.access_token(), t0.saturating_add(99_600))
            .unwrap_err(),
        BearerError::Revoked
    );
    assert!(matches!(
        srv_rev.exchange_token(
            TokenRequest::new()
                .with_grant_type("refresh_token")
                .with_refresh_token(tok_step3.refresh_token())
                .with_client_id("client-alpha")
                .with_client_secret(CLIENT_A_SECRET),
            t0.saturating_add(99_600),
        ),
        Err(TokenError::InvalidGrant { .. })
    ));
}

#[test]
fn auth_code_burned_on_any_failure_and_basic_post_edge_cases() {
    let (_tmp, srv) = fixture_server();
    let t0 = UnixSecs::new(1_750_000_000);
    let work = EndpointName::parse("work").unwrap();
    let cid_a = ClientId::parse("client-alpha").unwrap();
    let (proof, _) = srv.verify_operator_token(OP_SECRET_1, t0).unwrap();

    let mint_code = |redir: &str| {
        let f = srv
            .begin_authorize(
                &auth_params(
                    "client-alpha",
                    redir,
                    Some("https://mcp.example.com/mcp/work"),
                ),
                t0,
            )
            .unwrap();
        srv.approve_code(&proof, &f.confirmation_code, &cid_a, &work, t0)
            .unwrap();
        let PollOutcome::Approved { redirect_url, .. } = srv
            .redeem_flow(&f.flow_token, f.flow_nonce.as_str(), t0)
            .unwrap()
        else {
            panic!("expected Approved");
        };
        query_map(redirect_url.as_str()).remove("code").unwrap()
    };

    // 1. Wrong PKCE burns code
    let c1 = mint_code("https://client-a.example.com/oauth/callback");
    assert!(matches!(
        srv.exchange_token(
            TokenRequest::new()
                .with_grant_type("authorization_code")
                .with_code(c1.clone())
                .with_redirect_uri("https://client-a.example.com/oauth/callback")
                .with_code_verifier("wrong-verifier-padded-to-at-least-43-characters")
                .with_client_id("client-alpha")
                .with_client_secret(CLIENT_A_SECRET),
            t0.saturating_add(1),
        ),
        Err(TokenError::InvalidGrant { .. })
    ));
    assert_eq!(srv.pending_code_count(), 0);

    // 2. Wrong Basic client secret burns code & returns 401 + WWW-Authenticate: Basic
    let c2 = mint_code("https://client-a.example.com/oauth/callback");
    let bad_basic = format!("Basic {}", STANDARD.encode("client-alpha:wrong-secret"));
    let err = srv
        .exchange_token(
            TokenRequest::new()
                .with_authorization_header(bad_basic)
                .with_grant_type("authorization_code")
                .with_code(c2)
                .with_redirect_uri("https://client-a.example.com/oauth/callback")
                .with_code_verifier(TEST_VERIFIER),
            t0.saturating_add(1),
        )
        .unwrap_err();
    assert_eq!(err.status_code(), 401);
    assert_eq!(err.www_authenticate_header(), Some("Basic realm=\"oauth\""));
    assert_eq!(srv.pending_code_count(), 0);

    // 3. RFC 8252 dynamic port MUST match EXACTLY on /token (different port burns code & fails!)
    let c3 = mint_code("http://127.0.0.1:54321/cb");
    assert!(matches!(
        srv.exchange_token(
            TokenRequest::new()
                .with_grant_type("authorization_code")
                .with_code(c3)
                .with_redirect_uri("http://127.0.0.1:54322/cb")
                .with_code_verifier(TEST_VERIFIER)
                .with_client_id("client-alpha")
                .with_client_secret(CLIENT_A_SECRET),
            t0.saturating_add(1),
        ),
        Err(TokenError::InvalidGrant { .. })
    ));
    assert_eq!(srv.pending_code_count(), 0);

    // 4. Dual auth rejected with 400 invalid_request; raw Basic with special chars accepted
    let raw_basic = format!(
        "Basic {}",
        STANDARD.encode(format!("client-alpha:{CLIENT_A_SECRET}"))
    );
    let c4 = mint_code("https://client-a.example.com/oauth/callback");
    let dual_err = srv
        .exchange_token(
            TokenRequest::new()
                .with_authorization_header(raw_basic.clone())
                .with_grant_type("authorization_code")
                .with_code(c4)
                .with_redirect_uri("https://client-a.example.com/oauth/callback")
                .with_code_verifier(TEST_VERIFIER)
                .with_client_id("client-alpha")
                .with_client_secret(CLIENT_A_SECRET),
            t0.saturating_add(1),
        )
        .unwrap_err();
    assert_eq!(dual_err.status_code(), 400);
    assert_eq!(dual_err.error_code(), "invalid_request");

    let c5 = mint_code("https://client-a.example.com/oauth/callback");
    assert!(
        srv.exchange_token(
            TokenRequest::new()
                .with_authorization_header(raw_basic)
                .with_grant_type("authorization_code")
                .with_code(c5)
                .with_redirect_uri("https://client-a.example.com/oauth/callback")
                .with_code_verifier(TEST_VERIFIER),
            t0.saturating_add(AUTH_CODE_TTL_SECS - 1),
        )
        .is_ok()
    );

    // 5. Duplicate form/query parameters rejected
    assert!(AuthorizeParams::from_urlencoded("client_id=a&client_id=b").is_err());
    assert!(TokenRequest::from_form_urlencoded(None, b"grant_type=a&grant_type=b").is_err());
    assert!(TokenRequest::from_form_urlencoded(None, &[0xff, 0xfe]).is_err());
}

#[test]
fn unauthenticated_dev_mode_and_loopback_cookie_names() {
    let tmp = tempfile::tempdir().unwrap();
    write_default_secrets(tmp.path());
    let t0 = UnixSecs::new(1_750_000_000);

    // Authenticated mode forbids issue_unauthenticated_operator_proof
    let (_, auth_srv) = fixture_server();
    assert!(!auth_srv.allow_unauthenticated());
    assert_eq!(
        auth_srv.issue_unauthenticated_operator_proof().unwrap_err(),
        OperatorAuthError::AuthenticationRequired
    );
    assert_eq!(session_cookie_name(true), "__Host-mcpgw_session");
    assert_eq!(session_cookie_name(false), "mcpgw_session");

    // Dev mode (allow_unauthenticated = true, no operator_token_file, loopback HTTP)
    let dev_toml = fixture_toml(&FixtureOpts {
        base_url: "http://[::1]:8080",
        operator_token: None,
        allow_unauthenticated: true,
        ..FixtureOpts::default()
    });
    let dev_spec: AuthSpec<Parsed> = toml::from_str(&dev_toml).unwrap();
    let dev_srv = AuthServer::open(dev_spec, Some(tmp.path()), 0).unwrap();
    assert!(dev_srv.allow_unauthenticated());

    let dev_proof = dev_srv.issue_unauthenticated_operator_proof().unwrap();
    assert_eq!(
        dev_srv.verify_operator_token("anything", t0).unwrap_err(),
        OperatorAuthError::TokenAuthDisabled
    );
    assert_eq!(
        dev_srv
            .verify_operator_session("v2.0.9999999999.abc", t0)
            .unwrap_err(),
        OperatorAuthError::TokenAuthDisabled
    );

    // Loopback HTTP flow cookie omits `__Host-` prefix (§5.3)
    let f = dev_srv
        .begin_authorize(
            &auth_params("client-beta", "https://client-b.example.com/cb", None),
            t0,
        )
        .unwrap();
    assert!(f.cookie_name.starts_with("mcpgw_flow."));
    assert!(!f.cookie_name.starts_with("__Host-"));

    // Dev proof can approve TV-Login flows
    let work = EndpointName::parse("work").unwrap();
    let cid_b = ClientId::parse("client-beta").unwrap();
    dev_srv
        .approve_code(&dev_proof, &f.confirmation_code, &cid_b, &work, t0)
        .unwrap();
    assert!(matches!(
        dev_srv
            .redeem_flow(&f.flow_token, f.flow_nonce.as_str(), t0)
            .unwrap(),
        PollOutcome::Approved { .. }
    ));

    // Session expiry check in authenticated mode
    let (_, sess) = auth_srv.verify_operator_token(OP_SECRET_1, t0).unwrap();
    assert_eq!(
        auth_srv
            .verify_operator_session(sess.as_str(), t0.saturating_add(SESSION_TTL_SECS))
            .unwrap_err(),
        OperatorAuthError::SessionExpired
    );
}

#[test]
fn approved_table_capacity_operator_clear_and_reload_preservation() {
    let tmp = tempfile::tempdir().unwrap();
    write_default_secrets(tmp.path());
    let t0 = UnixSecs::new(1_750_000_000);
    let work = EndpointName::parse("work").unwrap();
    let cid_a = ClientId::parse("client-alpha").unwrap();

    let spec: AuthSpec<Parsed> = toml::from_str(&fixture_toml(&FixtureOpts::default())).unwrap();
    let srv = AuthServer::open(spec, Some(tmp.path()), 0).unwrap();
    let (proof, _) = srv.verify_operator_token(OP_SECRET_1, t0).unwrap();

    // Fill 16 distinct entries
    let mut flows = Vec::new();
    for _ in 0..17 {
        flows.push(
            srv.begin_authorize(
                &auth_params(
                    "client-alpha",
                    "https://client-a.example.com/oauth/callback",
                    Some("https://mcp.example.com/mcp/work"),
                ),
                t0,
            )
            .unwrap(),
        );
    }
    for f in &flows[..MAX_APPROVED_CODES] {
        srv.approve_code(&proof, &f.confirmation_code, &cid_a, &work, t0)
            .unwrap();
    }
    assert_eq!(srv.pending_approval_count(&proof, t0), MAX_APPROVED_CODES);

    // 17th entry returns TableFull without evicting existing entries
    assert_eq!(
        srv.approve_code(&proof, &flows[16].confirmation_code, &cid_a, &work, t0),
        Err(ApprovalError::TableFull)
    );

    // Config snapshot swap preserves AuthRuntimeState (all 16 approvals stay live!)
    let spec2: AuthSpec<Parsed> = toml::from_str(&fixture_toml(&FixtureOpts {
        signing_key: "signing_2.key",
        prev_signing_key: Some("signing_1.key"),
        ..FixtureOpts::default()
    }))
    .unwrap();
    let srv_reloaded = srv.with_config(Arc::new(
        AuthConfigSnapshot::open(spec2, Some(tmp.path())).unwrap(),
    ));
    assert_eq!(
        srv_reloaded.pending_approval_count(&proof, t0),
        MAX_APPROVED_CODES
    );
    assert!(matches!(
        srv_reloaded
            .peek_flow(&flows[0].flow_token, flows[0].flow_nonce.as_str(), t0)
            .unwrap(),
        FlowStatus::ApprovedReady { .. }
    ));

    // Operator clear removes all 16 pending approvals cleanly
    assert_eq!(
        srv_reloaded.clear_pending_approvals(&proof),
        MAX_APPROVED_CODES
    );
    assert_eq!(srv_reloaded.pending_approval_count(&proof, t0), 0);
    srv_reloaded
        .approve_code(&proof, &flows[16].confirmation_code, &cid_a, &work, t0)
        .unwrap();
    assert_eq!(srv_reloaded.pending_approval_count(&proof, t0), 1);
}

/// Production-driving deterministic BFS model check for the stateless TV-Login state machine
/// (§7(A), B-1, B-2, M-1).
///
/// Drives the ACTUAL production methods `begin_authorize`, `approve_code`, `peek_flow`,
/// `redeem_flow`, `cancel_flow`, and `exchange_token` across all reachable interleavings
/// of two concurrent flows (`flow_0` on `(client-alpha, work)` and `flow_1` on
/// `(client-alpha, personal)`), wrong-client/wrong-endpoint approvals, mismatched nonces,
/// prefetch peeks, cancellations, and critical TTL boundaries (`t = 0, 299, 300, 350, 420`).
#[test]
fn tv_login_production_bfs_model_check() {
    let tmp = tempfile::tempdir().unwrap();
    write_default_secrets(tmp.path());
    let spec: AuthSpec<Parsed> = toml::from_str(&fixture_toml(&FixtureOpts::default())).unwrap();
    let cfg = Arc::new(AuthConfigSnapshot::open(spec, Some(tmp.path())).unwrap());
    let runtime = Arc::new(AuthRuntimeState::new(0).unwrap());
    let srv = AuthServer::from_parts(cfg, runtime);

    let t0 = UnixSecs::new(1_750_000_000);
    let cid_a = ClientId::parse("client-alpha").unwrap();
    let cid_b = ClientId::parse("client-beta").unwrap();
    let ep_work = EndpointName::parse("work").unwrap();
    let ep_personal = EndpointName::parse("personal").unwrap();
    let (op_proof, _) = srv.verify_operator_token(OP_SECRET_1, t0).unwrap();

    // Two concurrent real production TV-Login flows begun at t0 (flow_exp = t0 + 300, hard_exp = t0 + 420)
    let flow0 = srv
        .begin_authorize(
            &auth_params(
                "client-alpha",
                "https://client-a.example.com/oauth/callback",
                Some("https://mcp.example.com/mcp/work"),
            ),
            t0,
        )
        .unwrap();
    let flow1 = srv
        .begin_authorize(
            &auth_params(
                "client-alpha",
                "https://client-a.example.com/oauth/callback",
                Some("https://mcp.example.com/mcp/personal"),
            ),
            t0,
        )
        .unwrap();

    // Parallel flow cookie isolation (B-2): distinct flow_ids and cookie names
    assert_ne!(flow0.flow_id, flow1.flow_id);
    assert_ne!(flow0.cookie_name, flow1.cookie_name);
    assert_ne!(flow0.confirmation_code, flow1.confirmation_code);

    // Critical time offsets: 0 (start), 299 (pre-exp), 300 (flow_exp), 350 (grace window), 420 (hard_exp)
    const TIME_POINTS: [u64; 5] = [0, 299, 300, 350, 420];

    // Abstract ghost state uniquely characterizing reachable production state:
    // - time_idx: index in TIME_POINTS (monotonic 0..=4)
    // - app0_exp: Option<u64> approval expiry offset for flow0 (code0, client-alpha, work)
    // - app1_exp: Option<u64> approval expiry offset for flow1 (code1, client-alpha, personal)
    // - wrong_ep_app: Option<u64> approval expiry offset for (code0, client-alpha, personal)
    // - wrong_cid_app: Option<u64> approval expiry offset for (code0, client-beta, work)
    // - flow0_redeemed: bool, flow1_redeemed: bool
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct GhostState {
        time_idx: usize,
        app0_exp: Option<u64>,
        app1_exp: Option<u64>,
        wrong_ep_exp: Option<u64>,
        wrong_cid_exp: Option<u64>,
        flow0_redeemed: bool,
        flow1_redeemed: bool,
    }

    let init_ghost = GhostState {
        time_idx: 0,
        app0_exp: None,
        app1_exp: None,
        wrong_ep_exp: None,
        wrong_cid_exp: None,
        flow0_redeemed: false,
        flow1_redeemed: false,
    };
    let (init_approved, init_codes) = srv.runtime.snapshot_for_test();

    let mut visited: BTreeSet<GhostState> = BTreeSet::new();
    let mut queue: VecDeque<(
        GhostState,
        crate::flow::ApprovedTable,
        crate::code::CodeTable,
    )> = VecDeque::new();
    visited.insert(init_ghost);
    queue.push_back((init_ghost, init_approved, init_codes));

    let mut checked_transitions: usize = 0;

    while let Some((g, snap_app, snap_codes)) = queue.pop_front() {
        let now_off = TIME_POINTS[g.time_idx];
        let now = t0.saturating_add(now_off);

        // Restore exact production runtime tables for this BFS node
        srv.runtime
            .restore_for_test(snap_app.clone(), snap_codes.clone());

        // Invariant 0: ApprovedTable bound never exceeded
        assert!(srv.raw_approved_count() <= MAX_APPROVED_CODES);

        // Invariant 1 (B-1): Unauthenticated begin_authorize writes ZERO server RAM
        let app_before = srv.raw_approved_count();
        let codes_before = srv.pending_code_count();
        let _probe = srv
            .begin_authorize(
                &auth_params(
                    "client-alpha",
                    "https://client-a.example.com/oauth/callback",
                    Some("https://mcp.example.com/mcp/work"),
                ),
                now,
            )
            .unwrap();
        assert_eq!(srv.raw_approved_count(), app_before);
        assert_eq!(srv.pending_code_count(), codes_before);

        // Invariant 2: Mismatched cookie nonce NEVER yields an auth code and NEVER mutates RAM
        for (tok, bad_nonce) in [
            (&flow0.flow_token, flow1.flow_nonce.as_str()),
            (&flow0.flow_token, "forged-wrong-nonce"),
            (&flow1.flow_token, flow0.flow_nonce.as_str()),
        ] {
            assert_eq!(
                srv.peek_flow(tok, bad_nonce, now),
                Err(FlowError::InvalidOrMismatch)
            );
            assert_eq!(
                srv.redeem_flow(tok, bad_nonce, now),
                Err(FlowError::InvalidOrMismatch)
            );
            assert_eq!(
                srv.cancel_flow(tok, bad_nonce, now),
                Err(FlowError::InvalidOrMismatch)
            );
        }
        assert_eq!(srv.raw_approved_count(), app_before);
        assert_eq!(srv.pending_code_count(), codes_before);

        // Invariant 3: Read-only peek_flow (prefetch) NEVER consumes approval or mints auth code
        let f0_should_be_approved =
            g.app0_exp.is_some_and(|exp| now_off < exp) && now_off < 300 + APPROVAL_GRACE_TTL_SECS;
        let f1_should_be_approved =
            g.app1_exp.is_some_and(|exp| now_off < exp) && now_off < 300 + APPROVAL_GRACE_TTL_SECS;

        let peek0 = srv
            .peek_flow(&flow0.flow_token, flow0.flow_nonce.as_str(), now)
            .unwrap();
        match peek0 {
            FlowStatus::ApprovedReady { .. } => assert!(f0_should_be_approved),
            FlowStatus::Pending { .. } => assert!(!f0_should_be_approved && now_off < 300),
            FlowStatus::Expired { redirect_url, .. } => {
                assert!(!f0_should_be_approved && now_off >= 300);
                let q = query_map(redirect_url.as_str());
                assert_eq!(q.get("error").map(String::as_str), Some("access_denied"));
                assert_eq!(
                    q.get("iss").map(String::as_str),
                    Some("https://mcp.example.com")
                );
            }
        }
        let peek1 = srv
            .peek_flow(&flow1.flow_token, flow1.flow_nonce.as_str(), now)
            .unwrap();
        match peek1 {
            FlowStatus::ApprovedReady { .. } => assert!(f1_should_be_approved),
            FlowStatus::Pending { .. } => assert!(!f1_should_be_approved && now_off < 300),
            FlowStatus::Expired { .. } => assert!(!f1_should_be_approved && now_off >= 300),
        }
        assert_eq!(srv.raw_approved_count(), app_before);
        assert_eq!(srv.pending_code_count(), codes_before);

        let prune_opt = |opt: Option<u64>, t: u64| opt.filter(|&exp| t < exp);

        // Explore all 8 production state transitions from this node:
        // 0: approve flow0 (correct client & endpoint)
        // 1: approve flow1 (correct client & endpoint)
        // 2: approve code0 with WRONG endpoint (personal instead of work)
        // 3: approve code0 with WRONG client (client-beta instead of client-alpha)
        // 4: redeem flow0 (and assert strict single-use + exchange_token once)
        // 5: redeem flow1 (and assert strict single-use)
        // 6: cancel flow0 (and assert never mints auth code + cleans pending approval)
        // 7: advance time to next critical boundary
        for action in 0..8u8 {
            if action == 7 && g.time_idx + 1 >= TIME_POINTS.len() {
                continue;
            }
            srv.runtime
                .restore_for_test(snap_app.clone(), snap_codes.clone());
            checked_transitions += 1;

            let next_g = match action {
                0 => {
                    srv.approve_code(&op_proof, &flow0.confirmation_code, &cid_a, &ep_work, now)
                        .unwrap();
                    GhostState {
                        app0_exp: Some(now_off + APPROVAL_GRACE_TTL_SECS),
                        app1_exp: prune_opt(g.app1_exp, now_off),
                        wrong_ep_exp: prune_opt(g.wrong_ep_exp, now_off),
                        wrong_cid_exp: prune_opt(g.wrong_cid_exp, now_off),
                        ..g
                    }
                }
                1 => {
                    srv.approve_code(
                        &op_proof,
                        &flow1.confirmation_code,
                        &cid_a,
                        &ep_personal,
                        now,
                    )
                    .unwrap();
                    GhostState {
                        app0_exp: prune_opt(g.app0_exp, now_off),
                        app1_exp: Some(now_off + APPROVAL_GRACE_TTL_SECS),
                        wrong_ep_exp: prune_opt(g.wrong_ep_exp, now_off),
                        wrong_cid_exp: prune_opt(g.wrong_cid_exp, now_off),
                        ..g
                    }
                }
                2 => {
                    // Wrong endpoint for code0 -> MUST NOT satisfy flow0!
                    srv.approve_code(
                        &op_proof,
                        &flow0.confirmation_code,
                        &cid_a,
                        &ep_personal,
                        now,
                    )
                    .unwrap();
                    GhostState {
                        app0_exp: prune_opt(g.app0_exp, now_off),
                        app1_exp: prune_opt(g.app1_exp, now_off),
                        wrong_ep_exp: Some(now_off + APPROVAL_GRACE_TTL_SECS),
                        wrong_cid_exp: prune_opt(g.wrong_cid_exp, now_off),
                        ..g
                    }
                }
                3 => {
                    // Wrong client for code0 -> MUST NOT satisfy flow0!
                    srv.approve_code(&op_proof, &flow0.confirmation_code, &cid_b, &ep_work, now)
                        .unwrap();
                    GhostState {
                        app0_exp: prune_opt(g.app0_exp, now_off),
                        app1_exp: prune_opt(g.app1_exp, now_off),
                        wrong_ep_exp: prune_opt(g.wrong_ep_exp, now_off),
                        wrong_cid_exp: Some(now_off + APPROVAL_GRACE_TTL_SECS),
                        ..g
                    }
                }
                4 => {
                    let codes_pre = srv.pending_code_count();
                    let outcome = srv
                        .redeem_flow(&flow0.flow_token, flow0.flow_nonce.as_str(), now)
                        .unwrap();
                    match outcome {
                        PollOutcome::Approved { redirect_url, .. } => {
                            assert!(
                                f0_should_be_approved,
                                "flow0 yielded auth code without valid live approval!"
                            );
                            let q = query_map(redirect_url.as_str());
                            let code = q.get("code").expect("code must be present");
                            assert_eq!(
                                q.get("iss").map(String::as_str),
                                Some("https://mcp.example.com")
                            );
                            assert_eq!(srv.pending_code_count(), codes_pre + 1);

                            // Strictly single-use: immediate replay MUST NOT yield Approved
                            let replay = srv
                                .redeem_flow(&flow0.flow_token, flow0.flow_nonce.as_str(), now)
                                .unwrap();
                            assert!(!matches!(replay, PollOutcome::Approved { .. }));

                            // Auth code exchanges cleanly once, then replay fails
                            let tok = srv
                                .exchange_token(
                                    TokenRequest::new()
                                        .with_grant_type("authorization_code")
                                        .with_code(code.clone())
                                        .with_redirect_uri(
                                            "https://client-a.example.com/oauth/callback",
                                        )
                                        .with_code_verifier(TEST_VERIFIER)
                                        .with_client_id("client-alpha")
                                        .with_client_secret(CLIENT_A_SECRET),
                                    now,
                                )
                                .unwrap();
                            assert!(srv.verify_bearer(&ep_work, tok.access_token(), now).is_ok());
                            assert!(matches!(
                                srv.exchange_token(
                                    TokenRequest::new()
                                        .with_grant_type("authorization_code")
                                        .with_code(code.clone())
                                        .with_redirect_uri(
                                            "https://client-a.example.com/oauth/callback",
                                        )
                                        .with_code_verifier(TEST_VERIFIER)
                                        .with_client_id("client-alpha")
                                        .with_client_secret(CLIENT_A_SECRET),
                                    now,
                                ),
                                Err(TokenError::InvalidGrant { .. })
                            ));

                            GhostState {
                                app0_exp: None,
                                app1_exp: prune_opt(g.app1_exp, now_off),
                                wrong_ep_exp: prune_opt(g.wrong_ep_exp, now_off),
                                wrong_cid_exp: prune_opt(g.wrong_cid_exp, now_off),
                                flow0_redeemed: true,
                                ..g
                            }
                        }
                        PollOutcome::Pending { .. } => {
                            assert!(!f0_should_be_approved && now_off < 300);
                            assert_eq!(srv.pending_code_count(), codes_pre);
                            GhostState {
                                app0_exp: prune_opt(g.app0_exp, now_off),
                                app1_exp: prune_opt(g.app1_exp, now_off),
                                wrong_ep_exp: prune_opt(g.wrong_ep_exp, now_off),
                                wrong_cid_exp: prune_opt(g.wrong_cid_exp, now_off),
                                ..g
                            }
                        }
                        PollOutcome::Expired { redirect_url, .. } => {
                            assert!(!f0_should_be_approved && now_off >= 300);
                            assert_eq!(srv.pending_code_count(), codes_pre);
                            let q = query_map(redirect_url.as_str());
                            assert_eq!(q.get("error").map(String::as_str), Some("access_denied"));
                            assert_eq!(
                                q.get("iss").map(String::as_str),
                                Some("https://mcp.example.com")
                            );
                            GhostState {
                                app0_exp: prune_opt(g.app0_exp, now_off),
                                app1_exp: prune_opt(g.app1_exp, now_off),
                                wrong_ep_exp: prune_opt(g.wrong_ep_exp, now_off),
                                wrong_cid_exp: prune_opt(g.wrong_cid_exp, now_off),
                                ..g
                            }
                        }
                    }
                }
                5 => {
                    let codes_pre = srv.pending_code_count();
                    let outcome = srv
                        .redeem_flow(&flow1.flow_token, flow1.flow_nonce.as_str(), now)
                        .unwrap();
                    match outcome {
                        PollOutcome::Approved { redirect_url, .. } => {
                            assert!(
                                f1_should_be_approved,
                                "flow1 yielded auth code without valid live approval!"
                            );
                            let q = query_map(redirect_url.as_str());
                            let code = q.get("code").expect("code must be present");
                            assert_eq!(srv.pending_code_count(), codes_pre + 1);
                            // Consume the auth code immediately so CodeTable stays clean across BFS states
                            let tok = srv
                                .exchange_token(
                                    TokenRequest::new()
                                        .with_grant_type("authorization_code")
                                        .with_code(code.clone())
                                        .with_redirect_uri(
                                            "https://client-a.example.com/oauth/callback",
                                        )
                                        .with_code_verifier(TEST_VERIFIER)
                                        .with_client_id("client-alpha")
                                        .with_client_secret(CLIENT_A_SECRET),
                                    now,
                                )
                                .unwrap();
                            assert!(
                                srv.verify_bearer(&ep_personal, tok.access_token(), now)
                                    .is_ok()
                            );
                            assert_eq!(
                                srv.verify_bearer(&ep_work, tok.access_token(), now)
                                    .unwrap_err(),
                                BearerError::AudienceMismatch
                            );
                            GhostState {
                                app0_exp: prune_opt(g.app0_exp, now_off),
                                app1_exp: None,
                                wrong_ep_exp: prune_opt(g.wrong_ep_exp, now_off),
                                wrong_cid_exp: prune_opt(g.wrong_cid_exp, now_off),
                                flow1_redeemed: true,
                                ..g
                            }
                        }
                        PollOutcome::Pending { .. } => {
                            assert!(!f1_should_be_approved && now_off < 300);
                            assert_eq!(srv.pending_code_count(), codes_pre);
                            GhostState {
                                app0_exp: prune_opt(g.app0_exp, now_off),
                                app1_exp: prune_opt(g.app1_exp, now_off),
                                wrong_ep_exp: prune_opt(g.wrong_ep_exp, now_off),
                                wrong_cid_exp: prune_opt(g.wrong_cid_exp, now_off),
                                ..g
                            }
                        }
                        PollOutcome::Expired { .. } => {
                            assert!(!f1_should_be_approved && now_off >= 300);
                            assert_eq!(srv.pending_code_count(), codes_pre);
                            GhostState {
                                app0_exp: prune_opt(g.app0_exp, now_off),
                                app1_exp: prune_opt(g.app1_exp, now_off),
                                wrong_ep_exp: prune_opt(g.wrong_ep_exp, now_off),
                                wrong_cid_exp: prune_opt(g.wrong_cid_exp, now_off),
                                ..g
                            }
                        }
                    }
                }
                6 => {
                    let codes_pre = srv.pending_code_count();
                    let cancelled = srv
                        .cancel_flow(&flow0.flow_token, flow0.flow_nonce.as_str(), now)
                        .unwrap();
                    let q = query_map(cancelled.redirect_url.as_str());
                    assert_eq!(q.get("error").map(String::as_str), Some("access_denied"));
                    assert_eq!(
                        q.get("iss").map(String::as_str),
                        Some("https://mcp.example.com")
                    );
                    assert!(!q.contains_key("code"));
                    assert_eq!(srv.pending_code_count(), codes_pre);
                    // flow1 approval is untouched by cancelling flow0!
                    GhostState {
                        app0_exp: None,
                        app1_exp: prune_opt(g.app1_exp, now_off),
                        wrong_ep_exp: prune_opt(g.wrong_ep_exp, now_off),
                        wrong_cid_exp: prune_opt(g.wrong_cid_exp, now_off),
                        ..g
                    }
                }
                _ => {
                    let next_idx = g.time_idx + 1;
                    let next_t = TIME_POINTS[next_idx];
                    GhostState {
                        time_idx: next_idx,
                        app0_exp: prune_opt(g.app0_exp, next_t),
                        app1_exp: prune_opt(g.app1_exp, next_t),
                        wrong_ep_exp: prune_opt(g.wrong_ep_exp, next_t),
                        wrong_cid_exp: prune_opt(g.wrong_cid_exp, next_t),
                        ..g
                    }
                }
            };

            if visited.insert(next_g) {
                let (next_app, next_codes) = srv.runtime.snapshot_for_test();
                queue.push_back((next_g, next_app, next_codes));
            }
        }
    }

    // Confirm both flows reached redemption across interleavings (non-vacuous coverage!)
    assert!(visited.iter().any(|s| s.flow0_redeemed && s.flow1_redeemed));
    assert!(
        visited.iter().any(|s| s.time_idx == 3 && s.flow0_redeemed),
        "BFS must cover approval-grace redemption at t=350 after flow_exp=300"
    );
    assert!(
        visited
            .iter()
            .any(|s| s.wrong_ep_exp.is_some() && s.wrong_cid_exp.is_some()),
        "BFS must cover wrong-client and wrong-endpoint adversarial approvals"
    );

    // Deterministic regression pins (§7(A)): exact reachable state and transition counts.
    assert_eq!(visited.len(), 1_800);
    assert_eq!(checked_transitions, 14_076);
}

#[test]
fn single_endpoint_root_prm_fallback_and_subpath_mounting() {
    let tmp = tempfile::tempdir().unwrap();
    write_default_secrets(tmp.path());
    let toml_s = r#"
public_base_url = "https://mcp.example.com/gw"
signing_key_file = "signing_1.key"
operator_token_file = "operator_1.token"

[clients.assistant]
client_secret_file = "client_a.secret"
redirect_uris = ["https://client-a.example.com/cb"]

[endpoints.main]
path = "/mcp"
clients = ["assistant"]
"#;
    let spec: AuthSpec<Parsed> = toml::from_str(toml_s).unwrap();
    let srv = AuthServer::open(spec, Some(tmp.path()), 0).unwrap();
    let ep = EndpointName::parse("main").unwrap();

    assert_eq!(
        srv.authorization_server_metadata_path(),
        "/.well-known/oauth-authorization-server/gw"
    );
    assert_eq!(
        srv.endpoint_resource(&ep).unwrap().as_str(),
        "https://mcp.example.com/gw/mcp"
    );
    assert_eq!(srv.endpoint_full_path(&ep).unwrap().as_str(), "/gw/mcp");
    assert_eq!(srv.endpoint_for_path("/mcp"), Some(&ep));
    assert_eq!(srv.endpoint_for_path("/gw/mcp"), Some(&ep));

    // Path-inserted RFC 9728 metadata
    let prm_path = srv
        .protected_resource_metadata_by_well_known_path(
            "/.well-known/oauth-protected-resource/gw/mcp",
        )
        .unwrap();
    assert_eq!(prm_path.resource, "https://mcp.example.com/gw/mcp");

    // Unambiguous root fallback when endpoints.len() == 1
    let prm_root = srv
        .protected_resource_metadata_by_well_known_path("/.well-known/oauth-protected-resource")
        .unwrap();
    assert_eq!(prm_root, prm_path);
}

#[test]
fn authorize_direct_vs_redirect_errors_enforce_rfc9207_iss() {
    let (_tmp, srv) = fixture_server();
    let t0 = UnixSecs::new(1_750_000_000);

    // Unknown client_id or disallowed redirect_uri MUST return Direct (NEVER redirect!)
    assert!(matches!(
        srv.begin_authorize(
            &auth_params(
                "unknown-client",
                "https://client-a.example.com/oauth/callback",
                Some("https://mcp.example.com/mcp/work"),
            ),
            t0
        ),
        Err(AuthorizeError::Direct { .. })
    ));
    assert!(matches!(
        srv.begin_authorize(
            &auth_params(
                "client-alpha",
                "https://evil.example.com/oauth/callback",
                Some("https://mcp.example.com/mcp/work"),
            ),
            t0
        ),
        Err(AuthorizeError::Direct { .. })
    ));
    // Prefix-match attempt on registered exact URI MUST return Direct (no prefix matching!)
    assert!(matches!(
        srv.begin_authorize(
            &auth_params(
                "client-alpha",
                "https://client-a.example.com/oauth/callback/sub",
                Some("https://mcp.example.com/mcp/work"),
            ),
            t0
        ),
        Err(AuthorizeError::Direct { .. })
    ));

    // Post-validation errors (plain PKCE, unsupported response_type, bad scope, unauthorized resource)
    // MUST return Redirect with RFC 9207 `iss`!
    let mut bad_pkce = auth_params(
        "client-alpha",
        "https://client-a.example.com/oauth/callback",
        Some("https://mcp.example.com/mcp/work"),
    );
    bad_pkce.code_challenge_method = Some("plain".to_owned());
    let AuthorizeError::Redirect {
        error,
        redirect_url,
        ..
    } = srv.begin_authorize(&bad_pkce, t0).unwrap_err()
    else {
        panic!("expected Redirect for plain PKCE");
    };
    assert_eq!(error, "invalid_request");
    assert_eq!(
        query_map(redirect_url.as_str())
            .get("iss")
            .map(String::as_str),
        Some("https://mcp.example.com")
    );

    let mut bad_rt = auth_params(
        "client-alpha",
        "https://client-a.example.com/oauth/callback",
        Some("https://mcp.example.com/mcp/work"),
    );
    bad_rt.response_type = Some("token".to_owned());
    let AuthorizeError::Redirect {
        error,
        redirect_url,
        ..
    } = srv.begin_authorize(&bad_rt, t0).unwrap_err()
    else {
        panic!("expected Redirect for response_type=token");
    };
    assert_eq!(error, "unsupported_response_type");
    assert_eq!(
        query_map(redirect_url.as_str())
            .get("iss")
            .map(String::as_str),
        Some("https://mcp.example.com")
    );
}

#[test]
fn operator_token_failure_throttling_locks_out_cools_down_and_resets_deterministically() {
    let (tmp, srv) = fixture_server();
    let t0 = UnixSecs::new(1_750_000_000);

    // 1. Five consecutive failures within the 60s window return InvalidToken, then trigger RateLimited
    for i in 0..MAX_OP_AUTH_FAILURES {
        let err = srv
            .verify_operator_token("wrong-operator-token-guess", t0.saturating_add(i as u64))
            .unwrap_err();
        assert_eq!(err, OperatorAuthError::InvalidToken);
        assert!(!err.to_string().contains(OP_SECRET_1));
    }

    // Lockout starts at t_lock = t0 + 4 for OP_AUTH_COOLDOWN_SECS (30s):
    // even the valid operator token is rejected until cooldown elapses.
    let t_lock = t0.saturating_add((MAX_OP_AUTH_FAILURES - 1) as u64);
    let err_at_0 = srv.verify_operator_token(OP_SECRET_1, t_lock).unwrap_err();
    assert_eq!(
        err_at_0,
        OperatorAuthError::RateLimited {
            retry_after_secs: OP_AUTH_COOLDOWN_SECS,
        }
    );
    assert!(!err_at_0.to_string().contains(OP_SECRET_1));

    // Countdown decreases deterministically as `now` advances
    assert_eq!(
        srv.verify_operator_token("another-wrong-guess", t_lock.saturating_add(10))
            .unwrap_err(),
        OperatorAuthError::RateLimited {
            retry_after_secs: OP_AUTH_COOLDOWN_SECS - 10,
        }
    );
    assert_eq!(
        srv.verify_operator_token(
            OP_SECRET_1,
            t_lock.saturating_add(OP_AUTH_COOLDOWN_SECS - 1)
        )
        .unwrap_err(),
        OperatorAuthError::RateLimited {
            retry_after_secs: 1,
        }
    );

    // Config reload preserves active lockout (owned by AuthRuntimeState)
    let spec2: AuthSpec<Parsed> = toml::from_str(&fixture_toml(&FixtureOpts {
        signing_key: "signing_2.key",
        prev_signing_key: Some("signing_1.key"),
        ..FixtureOpts::default()
    }))
    .unwrap();
    let srv_reloaded = srv.with_config(Arc::new(
        AuthConfigSnapshot::open(spec2, Some(tmp.path())).unwrap(),
    ));
    assert_eq!(
        srv_reloaded
            .verify_operator_token(
                OP_SECRET_1,
                t_lock.saturating_add(OP_AUTH_COOLDOWN_SECS - 1)
            )
            .unwrap_err(),
        OperatorAuthError::RateLimited {
            retry_after_secs: 1,
        }
    );

    // 2. Once cooldown elapses, valid token succeeds AND resets the failure counter
    let t_after = t_lock.saturating_add(OP_AUTH_COOLDOWN_SECS);
    let (_proof, cookie) = srv_reloaded
        .verify_operator_token(OP_SECRET_1, t_after)
        .unwrap();
    assert!(
        srv_reloaded
            .verify_operator_session(cookie.as_str(), t_after)
            .is_ok()
    );

    // 4 failures after reset do NOT trigger RateLimited; a valid login resets again
    for i in 0..(MAX_OP_AUTH_FAILURES - 1) {
        assert_eq!(
            srv_reloaded
                .verify_operator_token("bad", t_after.saturating_add(1 + i as u64))
                .unwrap_err(),
            OperatorAuthError::InvalidToken
        );
    }
    assert!(
        srv_reloaded
            .verify_operator_token(OP_SECRET_1, t_after.saturating_add(10))
            .is_ok()
    );

    // After that successful reset, another 4 failures still do NOT lock out
    let t_mid = t_after.saturating_add(11);
    for i in 0..(MAX_OP_AUTH_FAILURES - 1) {
        assert_eq!(
            srv_reloaded
                .verify_operator_token("bad", t_mid.saturating_add(i as u64))
                .unwrap_err(),
            OperatorAuthError::InvalidToken
        );
    }
    // 5th failure triggers lockout again
    assert_eq!(
        srv_reloaded
            .verify_operator_token("bad", t_mid.saturating_add(4))
            .unwrap_err(),
        OperatorAuthError::InvalidToken
    );
    assert_eq!(
        srv_reloaded
            .verify_operator_token(OP_SECRET_1, t_mid.saturating_add(4))
            .unwrap_err(),
        OperatorAuthError::RateLimited {
            retry_after_secs: OP_AUTH_COOLDOWN_SECS,
        }
    );

    // Backward clock jump during lockout stays bounded by OP_AUTH_COOLDOWN_SECS
    assert_eq!(
        srv_reloaded
            .verify_operator_token(OP_SECRET_1, t_mid.saturating_sub(3_600))
            .unwrap_err(),
        OperatorAuthError::RateLimited {
            retry_after_secs: OP_AUTH_COOLDOWN_SECS,
        }
    );
}

#[test]
fn operator_token_throttle_uses_sliding_window_across_boundaries() {
    let (_tmp, srv) = fixture_server();
    let t0 = UnixSecs::new(1_750_000_000);

    // 1. Spread-out failures (1 every 20s) prune stale timestamps and never lock out
    for step in 0..8u64 {
        assert_eq!(
            srv.verify_operator_token("bad", t0.saturating_add(step * 20))
                .unwrap_err(),
            OperatorAuthError::InvalidToken
        );
    }
    assert!(
        srv.verify_operator_token(OP_SECRET_1, t0.saturating_add(161))
            .is_ok()
    );

    // 2. Boundary-straddling burst: 1 at t_b, 3 at t_b+55..57, 2 at t_b+61..62
    //    (5 failures within 7s -> MUST trigger RateLimited!)
    let t_b = t0.saturating_add(500);
    for off in [
        0u64,
        OP_AUTH_FAILURE_WINDOW_SECS - 5,
        OP_AUTH_FAILURE_WINDOW_SECS - 4,
        OP_AUTH_FAILURE_WINDOW_SECS - 3,
        OP_AUTH_FAILURE_WINDOW_SECS + 1,
        OP_AUTH_FAILURE_WINDOW_SECS + 2,
    ] {
        assert_eq!(
            srv.verify_operator_token("bad", t_b.saturating_add(off))
                .unwrap_err(),
            OperatorAuthError::InvalidToken
        );
    }
    assert_eq!(
        srv.verify_operator_token(
            OP_SECRET_1,
            t_b.saturating_add(OP_AUTH_FAILURE_WINDOW_SECS + 2)
        )
        .unwrap_err(),
        OperatorAuthError::RateLimited {
            retry_after_secs: OP_AUTH_COOLDOWN_SECS,
        }
    );
}
