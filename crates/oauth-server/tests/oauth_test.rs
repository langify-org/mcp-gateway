use std::collections::BTreeMap;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use oauth_server::{
    ApproveError, AuthServer, AuthorizeError, AuthorizeParams, BearerError, CanonicalResource,
    ClientName, EndpointName, Parsed, RedirectUriPrefix, RouteAuthority, RoutePrefix, SecretPath,
    Spec, StaticAuthError, StaticBearerGate, StaticGateSpec, TokenError, TokenRequest,
    format_www_authenticate,
};
use sha2::{Digest, Sha256};
use url::Url;

const APPROVE_TOK: &str = "approve-secret-token-at-least-32-bytes-long";
const SIGNING_KEY_1: &str = "signing-key-v1-at-least-32-bytes-long-00001";
const SIGNING_KEY_2: &str = "signing-key-v2-rotated-at-least-32-bytes-02";
const CLIENT_A_SECRET: &str = "client-a-secret-at-least-32-bytes-long-0001";
const CLIENT_B_SECRET: &str = "client-b-secret-at-least-32-bytes-long-0002";

fn pkce_pair(verifier: &str) -> (String, String) {
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier.to_owned(), challenge)
}

fn query_pairs(url: &str) -> BTreeMap<String, String> {
    Url::parse(url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

fn setup_multi_endpoint_dir() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("signing.key"), SIGNING_KEY_1).unwrap();
    std::fs::write(tmp.path().join("approve.token"), APPROVE_TOK).unwrap();
    std::fs::write(tmp.path().join("client_a.secret"), CLIENT_A_SECRET).unwrap();
    std::fs::write(tmp.path().join("client_b.secret"), CLIENT_B_SECRET).unwrap();
    tmp
}

fn multi_endpoint_spec_toml(signing_key_file: &str, personal_clients: &str) -> String {
    format!(
        r#"
public_base_url = "https://mcp.example.com"
signing_key_file = "{signing_key_file}"
approve_token_file = "approve.token"
access_token_ttl_secs = 3600
refresh_token_ttl_secs = 2592000

[clients.alpha]
client_id = "alpha-client"
client_secret_file = "client_a.secret"
redirect_uri_prefixes = [
    "https://alpha.example.com/oauth/callback",
    "http://127.0.0.1:41234/cb",
]

[clients.beta]
client_id = "beta-client"
client_secret_file = "client_b.secret"
redirect_uri_prefixes = ["https://beta.example.com/cb"]

[endpoints.work]
path = "/mcp/work"
clients = ["alpha", "beta"]

[endpoints.personal]
path = "/mcp/personal"
clients = [{personal_clients}]
"#
    )
}

#[test]
fn end_to_end_public_api_oauth21_flow_rotation_and_acl_revocation() {
    let tmp = setup_multi_endpoint_dir();
    let spec: Spec<Parsed> =
        toml::from_str(&multi_endpoint_spec_toml("signing.key", "\"alpha\"")).unwrap();
    spec.validate().unwrap();
    spec.check_secret_files(Some(tmp.path())).unwrap();

    let srv = AuthServer::open(spec, Some(tmp.path())).unwrap();
    let as_meta = srv.authorization_server_metadata();
    assert_eq!(as_meta.issuer, "https://mcp.example.com");
    assert_eq!(as_meta.code_challenge_methods_supported, vec!["S256"]);
    assert!(as_meta.authorization_response_iss_parameter_supported);
    assert_eq!(
        srv.authorization_server_metadata_path(),
        "/.well-known/oauth-authorization-server"
    );

    // 1. Parse /authorize from raw query string with uppercase scheme+host resource (O5)
    let (verifier, challenge) = pkce_pair("integration-test-verifier-0123456789abcdef0123456");
    let raw_query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", "alpha-client")
        .append_pair("redirect_uri", "https://alpha.example.com/oauth/callback")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("resource", "HTTPS://MCP.EXAMPLE.COM:443/mcp/work/")
        .append_pair("state", "csrf-xyz")
        .finish();
    let params = AuthorizeParams::from_urlencoded(&raw_query).unwrap();
    let pending = srv.parse_authorize(&params).unwrap();
    assert_eq!(pending.client_name().as_str(), "alpha");
    assert_eq!(pending.endpoint().as_str(), "work");
    assert_eq!(
        pending.resource().as_str(),
        "https://mcp.example.com/mcp/work"
    );

    // 2. Verify approver & mint authorization code (O3, O9)
    assert_eq!(
        srv.verify_approver("bad-approve-token").unwrap_err(),
        ApproveError::InvalidToken
    );
    let proof = srv.verify_approver(APPROVE_TOK).unwrap();
    let redirect = srv.approve(&pending, &proof).unwrap();
    let q = query_pairs(redirect.as_str());
    // RFC 9207 exact string comparison (RFC 3986 §6.2.1)
    assert_eq!(q.get("iss").unwrap(), &as_meta.issuer);
    assert_eq!(q.get("state").unwrap(), "csrf-xyz");
    let code = q.get("code").unwrap().clone();

    // 3. Exchange authorization code via form_urlencoded + Basic auth (O6, O7, O11)
    let form_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &code)
        .append_pair("redirect_uri", "https://alpha.example.com/oauth/callback")
        .append_pair("code_verifier", &verifier)
        .append_pair("resource", "https://mcp.example.com/mcp/work")
        .finish();
    let basic_hdr = format!(
        "Basic {}",
        STANDARD.encode(format!("alpha-client:{CLIENT_A_SECRET}"))
    );
    let tok_req =
        TokenRequest::from_form_urlencoded(Some(&basic_hdr), form_body.as_bytes()).unwrap();
    // Theorem O2: Debug redaction of TokenRequest & TokenResponse
    let req_dbg = format!("{tok_req:?}");
    assert!(!req_dbg.contains(CLIENT_A_SECRET));
    assert!(!req_dbg.contains(&code));
    assert!(!req_dbg.contains(&verifier));

    let tok_resp = srv.exchange_token(tok_req).unwrap();
    let resp_dbg = format!("{tok_resp:?}");
    assert!(!resp_dbg.contains(tok_resp.access_token()));
    assert!(!resp_dbg.contains(tok_resp.refresh_token()));

    // 4. Verify Bearer token on authorized endpoint & reject cross-endpoint replay (O4, O5)
    let work = EndpointName::from_str("work").unwrap();
    let personal = EndpointName::from_str("personal").unwrap();
    let caller = srv
        .verify_authorization_header(&work, Some(&format!("Bearer {}", tok_resp.access_token())))
        .unwrap();
    assert_eq!(caller.client_id().as_str(), "alpha-client");
    assert_eq!(
        caller.resource().as_str(),
        "https://mcp.example.com/mcp/work"
    );

    assert_eq!(
        srv.verify_bearer(&personal, tok_resp.access_token()),
        Err(BearerError::AudienceMismatch)
    );
    assert_eq!(
        srv.verify_bearer(&work, tok_resp.refresh_token()),
        Err(BearerError::InvalidToken)
    );

    // 5. Tag-swap attack (mg_rt_v1 -> mg_at_v1) MUST fail HMAC verification (O4)
    let swapped = tok_resp
        .refresh_token()
        .replacen("mg_rt_v1.", "mg_at_v1.", 1);
    assert_eq!(
        srv.verify_bearer(&work, &swapped),
        Err(BearerError::InvalidToken)
    );

    // 6. Signing key rotation immediately invalidates all prior ATs and RTs
    std::fs::write(tmp.path().join("signing_v2.key"), SIGNING_KEY_2).unwrap();
    let rotated_spec: Spec<Parsed> =
        toml::from_str(&multi_endpoint_spec_toml("signing_v2.key", "\"alpha\"")).unwrap();
    let rotated_srv = AuthServer::open(rotated_spec, Some(tmp.path())).unwrap();
    assert_eq!(
        rotated_srv.verify_bearer(&work, tok_resp.access_token()),
        Err(BearerError::InvalidToken)
    );
    assert!(matches!(
        rotated_srv.exchange_token(
            TokenRequest::new()
                .with_grant_type("refresh_token")
                .with_refresh_token(tok_resp.refresh_token())
                .with_client_id("alpha-client")
                .with_client_secret(CLIENT_A_SECRET),
        ),
        Err(TokenError::InvalidGrant { .. })
    ));

    // 7. Removing client from endpoint ACL revokes previously issued ATs & RTs immediately
    let reduced_spec: Spec<Parsed> = toml::from_str(
        r#"
public_base_url = "https://mcp.example.com"
signing_key_file = "signing.key"
approve_token_file = "approve.token"

[clients.alpha]
client_id = "alpha-client"
client_secret_file = "client_a.secret"
redirect_uri_prefixes = ["https://alpha.example.com/oauth/callback"]

[clients.beta]
client_id = "beta-client"
client_secret_file = "client_b.secret"
redirect_uri_prefixes = ["https://beta.example.com/cb"]

[endpoints.work]
path = "/mcp/work"
clients = ["beta"]
"#,
    )
    .unwrap();
    let reduced_srv = AuthServer::open(reduced_spec, Some(tmp.path())).unwrap();
    assert_eq!(
        reduced_srv.verify_bearer(&work, tok_resp.access_token()),
        Err(BearerError::ClientNotAuthorized)
    );
    assert!(matches!(
        reduced_srv.exchange_token(
            TokenRequest::new()
                .with_grant_type("refresh_token")
                .with_refresh_token(tok_resp.refresh_token())
                .with_client_id("alpha-client")
                .with_client_secret(CLIENT_A_SECRET),
        ),
        Err(TokenError::InvalidGrant { .. })
    ));
}

#[test]
fn adversarial_redirect_uri_fuzz_never_redirects_on_bypass_tricks() {
    let tmp = setup_multi_endpoint_dir();
    let spec: Spec<Parsed> =
        toml::from_str(&multi_endpoint_spec_toml("signing.key", "\"alpha\"")).unwrap();
    let srv = AuthServer::open(spec, Some(tmp.path())).unwrap();
    let (_v, challenge) = pkce_pair("fuzz-verifier-0123456789abcdef0123456789abcdef");

    let evil_redirect_uris = [
        // Scheme downgrade / non-http(s)
        "http://alpha.example.com/oauth/callback",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "ftp://alpha.example.com/oauth/callback",
        // Host / subdomain / userinfo confusion
        "https://alpha.example.com.evil.com/oauth/callback",
        "https://evil-alpha.example.com/oauth/callback",
        "https://alpha.example.com@evil.com/oauth/callback",
        "https://user:pass@alpha.example.com/oauth/callback",
        "https://evil.com/https://alpha.example.com/oauth/callback",
        "//alpha.example.com/oauth/callback",
        // Port mismatch
        "https://alpha.example.com:8443/oauth/callback",
        "http://127.0.0.1:41235/cb",
        "http://localhost:41234/cb",
        "http://[::1]:41234/cb",
        // Segment boundary confusion
        "https://alpha.example.com/oauth/callback-evil",
        "https://alpha.example.com/oauth/callback.evil",
        "https://alpha.example.com/oauth/callback2",
        "https://alpha.example.com/oauth",
        // Traversal / encoding / matrix params / slashes / backslashes
        "https://alpha.example.com/oauth/callback/../evil",
        "https://alpha.example.com/oauth/callback/..",
        "https://alpha.example.com/oauth/callback/.",
        "https://alpha.example.com/oauth/callback/%2e%2e/evil",
        "https://alpha.example.com/oauth/callback/%2E%2E/evil",
        "https://alpha.example.com/oauth/callback/.%2e/evil",
        "https://alpha.example.com/oauth/callback/%2e./evil",
        "https://alpha.example.com/oauth/callback/%2e/evil",
        "https://alpha.example.com/oauth/callback/..;/evil",
        "https://alpha.example.com/oauth/callback/.;/evil",
        "https://alpha.example.com/oauth/callback/%2e%2e%3b/evil",
        "https://alpha.example.com/oauth/callback\\evil",
        "https://alpha.example.com/oauth/callback\\..\\evil",
        "https://alpha.example.com/oauth/callback//evil",
        "https://alpha.example.com/oauth/callback%2f..%2fevil",
        "https://alpha.example.com/oauth/callback%2Fevil",
        "https://alpha.example.com/oauth/callback%5cevil",
        "https://alpha.example.com/oauth/callback%00",
        "https://alpha.example.com/oauth/callback/%ff",
        // Fragment / CRLF / whitespace / reserved query collision
        "https://alpha.example.com/oauth/callback#frag",
        "https://alpha.example.com/oauth/callback\r\nLocation: https://evil.com",
        "https://alpha.example.com/oauth/callback?iss=https://evil.com",
        "https://alpha.example.com/oauth/callback?code=stolen",
        "https://alpha.example.com/oauth/callback?state=override",
        "https://alpha.example.com/oauth/callback?error=fake",
        "https://alpha.example.com/oauth/callback?error_description=fake",
        "https://alpha.example.com/oauth/callback?error_uri=https://evil.com",
    ];

    for bad_uri in evil_redirect_uris {
        let res = srv.parse_authorize(&AuthorizeParams {
            response_type: Some("code".to_owned()),
            client_id: Some("alpha-client".to_owned()),
            redirect_uri: Some(bad_uri.to_owned()),
            code_challenge: Some(challenge.clone()),
            code_challenge_method: Some("S256".to_owned()),
            state: Some("s1".to_owned()),
            resource: Some("https://mcp.example.com/mcp/work".to_owned()),
            scope: None,
        });
        assert!(
            matches!(res, Err(AuthorizeError::Direct { .. })),
            "adversarial redirect_uri MUST yield Direct error (never Redirect): {bad_uri:?}, got {res:?}"
        );
    }

    // Deterministic generated open-redirect fuzz permutations
    let prefix = RedirectUriPrefix::parse("https://alpha.example.com/oauth/callback").unwrap();
    let path_payloads = [
        "..", "%2e%2e", "%2E.", ".", "%2e", "..;", "%2f", "%5c", "\\", "//", "#", "%00", " ", "\t",
        "\n",
    ];
    for p1 in path_payloads {
        for p2 in path_payloads {
            let candidate = format!("https://alpha.example.com/oauth/callback/{p1}/{p2}");
            assert!(
                prefix.matches(&candidate).is_err(),
                "path fuzz candidate should be rejected: {candidate:?}"
            );
        }
    }
    let auth_payloads = [
        "@evil.com",
        ".evil.com",
        ":8443",
        ":444",
        "%40evil.com",
        "\\@evil.com",
    ];
    for a in auth_payloads {
        let candidate = format!("https://alpha.example.com{a}/oauth/callback");
        assert!(
            prefix.matches(&candidate).is_err(),
            "authority fuzz candidate should be rejected: {candidate:?}"
        );
    }
}

#[test]
fn rfc9207_iss_always_present_across_all_redirectable_errors() {
    let tmp = setup_multi_endpoint_dir();
    let spec: Spec<Parsed> =
        toml::from_str(&multi_endpoint_spec_toml("signing.key", "\"alpha\"")).unwrap();
    let srv = AuthServer::open(spec, Some(tmp.path())).unwrap();
    let (_v, challenge) = pkce_pair("iss-completeness-verifier-0123456789abcdef012345");
    let issuer = srv.authorization_server_metadata().issuer;

    let base = || AuthorizeParams {
        response_type: Some("code".to_owned()),
        client_id: Some("alpha-client".to_owned()),
        redirect_uri: Some("https://alpha.example.com/oauth/callback".to_owned()),
        code_challenge: Some(challenge.clone()),
        code_challenge_method: Some("S256".to_owned()),
        state: Some("st-9207".to_owned()),
        resource: Some("https://mcp.example.com/mcp/work".to_owned()),
        scope: None,
    };

    let cases: Vec<(&str, AuthorizeParams)> = vec![
        ("invalid_request", {
            let mut p = base();
            p.response_type = None;
            p
        }),
        ("unsupported_response_type", {
            let mut p = base();
            p.response_type = Some("token".to_owned());
            p
        }),
        ("invalid_request", {
            let mut p = base();
            p.code_challenge_method = Some("plain".to_owned());
            p
        }),
        ("invalid_request", {
            let mut p = base();
            p.code_challenge_method = None;
            p
        }),
        ("invalid_request", {
            let mut p = base();
            p.code_challenge = None;
            p
        }),
        ("invalid_request", {
            let mut p = base();
            p.code_challenge = Some("not-a-valid-s256-challenge".to_owned());
            p
        }),
        ("invalid_target", {
            let mut p = base();
            p.resource = Some("https://mcp.example.com/mcp/unknown".to_owned());
            p
        }),
        ("invalid_target", {
            let mut p = base();
            p.resource = Some("https://mcp.example.com/mcp/work#frag".to_owned());
            p
        }),
        ("invalid_target", {
            let mut p = base();
            p.resource = None; // alpha has 2 endpoints -> ambiguous
            p
        }),
        ("invalid_target", {
            // beta is NOT allowed on /mcp/personal
            let mut p = base();
            p.client_id = Some("beta-client".to_owned());
            p.redirect_uri = Some("https://beta.example.com/cb".to_owned());
            p.resource = Some("https://mcp.example.com/mcp/personal".to_owned());
            p
        }),
        ("invalid_scope", {
            let mut p = base();
            p.scope = Some("bad\r\nscope".to_owned());
            p
        }),
        ("invalid_request", {
            let mut p = base();
            p.state = Some("bad\nstate".to_owned());
            p
        }),
    ];

    for (expected_err, params) in cases {
        let Err(AuthorizeError::Redirect {
            error,
            redirect_url,
            ..
        }) = srv.parse_authorize(&params)
        else {
            panic!("expected Redirect error for {expected_err}");
        };
        assert_eq!(error, expected_err);
        let q = query_pairs(redirect_url.as_str());
        assert_eq!(q.get("error").map(String::as_str), Some(expected_err));
        assert_eq!(q.get("iss").map(String::as_str), Some(issuer.as_str()));
    }
}

#[test]
fn parameter_pollution_rejected_on_authorize_and_token() {
    assert!(matches!(
        AuthorizeParams::from_urlencoded("client_id=a&client_id=b"),
        Err(AuthorizeError::Direct {
            error: "invalid_request",
            ..
        })
    ));
    assert!(matches!(
        TokenRequest::from_form_urlencoded(
            None,
            b"grant_type=authorization_code&grant_type=refresh_token"
        ),
        Err(TokenError::InvalidRequest { .. })
    ));
    assert!(matches!(
        TokenRequest::from_form_urlencoded(None, &[0xff, 0xfe]),
        Err(TokenError::InvalidRequest { .. })
    ));
}

#[test]
fn rfc9728_base_path_and_www_authenticate_never_emit_offline_access() {
    let tmp = setup_multi_endpoint_dir();
    let spec: Spec<Parsed> = toml::from_str(
        r#"
public_base_url = "https://mcp.example.com/gw/"
signing_key_file = "signing.key"
approve_token_file = "approve.token"

[clients.alpha]
client_id = "alpha-client"
client_secret_file = "client_a.secret"
redirect_uri_prefixes = ["https://alpha.example.com/cb"]

[endpoints.default]
path = "/mcp"
clients = ["alpha"]
"#,
    )
    .unwrap();
    let srv = AuthServer::open(spec, Some(tmp.path())).unwrap();
    let ep = EndpointName::from_str("default").unwrap();

    assert_eq!(
        srv.authorization_server_metadata_path(),
        "/.well-known/oauth-authorization-server/gw"
    );
    assert_eq!(
        srv.endpoint_resource(&ep).unwrap().as_str(),
        "https://mcp.example.com/gw/mcp"
    );
    assert_eq!(
        srv.endpoint_resource_metadata_url(&ep).unwrap(),
        "https://mcp.example.com/.well-known/oauth-protected-resource/gw/mcp"
    );
    let pr = srv
        .protected_resource_metadata_by_well_known_path(
            "/.well-known/oauth-protected-resource/gw/mcp",
        )
        .unwrap();
    assert_eq!(pr.resource, "https://mcp.example.com/gw/mcp");
    assert_eq!(pr.authorization_servers, vec!["https://mcp.example.com/gw"]);

    let h401 = srv.www_authenticate(&ep).unwrap();
    assert_eq!(
        h401,
        "Bearer resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource/gw/mcp\""
    );
    let h401_bad = srv
        .www_authenticate_for_error(&ep, &BearerError::InvalidToken)
        .unwrap();
    assert!(h401_bad.contains("error=\"invalid_token\""));
    let h403 = srv
        .www_authenticate_insufficient_scope(&ep, &["offline_access", "mcp:tools"])
        .unwrap();
    assert!(!h403.contains("offline_access"));
    assert!(h403.contains("error=\"insufficient_scope\""));
    assert!(h403.contains("scope=\"mcp:tools\""));

    let direct = format_www_authenticate("https://mcp.example.com/m", None, &["offline_access"]);
    assert!(!direct.contains("offline_access"));
    assert!(!direct.contains("scope="));
}

#[test]
fn static_bearer_gate_absolute_path_and_carve_out_integration() {
    let tmp = tempfile::tempdir().unwrap();
    let abs_tok_path = tmp.path().join("abs.tok");
    let tok = "absolute-path-static-bearer-token-0123456789";
    std::fs::write(&abs_tok_path, format!("{tok}\n")).unwrap();

    let routes = BTreeMap::from([
        (
            RoutePrefix::from_str("/github").unwrap(),
            RouteAuthority::from_upstream_url(
                "github",
                "https://api.github.com/repos",
                BTreeMap::new(),
            )
            .unwrap(),
        ),
        (
            RoutePrefix::from_str("/calendar").unwrap(),
            RouteAuthority::from_upstream_url(
                "google",
                "https://calendarmcp.googleapis.com/mcp/v1self",
                BTreeMap::new(),
            )
            .unwrap(),
        ),
    ]);

    let spec = StaticGateSpec::<Parsed> {
        clients: BTreeMap::from([(
            ClientName::from_str("agent").unwrap(),
            oauth_server::StaticClientSpec {
                token_file: SecretPath::new(&abs_tok_path),
                routes: oauth_server::ClientRoutes::Only(
                    [RoutePrefix::from_str("/github").unwrap()]
                        .into_iter()
                        .collect(),
                ),
            },
        )]),
    };

    // Works with creds_dir = None when absolute path is provided
    spec.check_secret_files(&routes, None).unwrap();
    let gate = StaticBearerGate::open(spec, &routes, None).unwrap();

    let gh = RoutePrefix::from_str("/github").unwrap();
    let cal = RoutePrefix::from_str("/calendar").unwrap();
    assert_eq!(
        gate.verify_authorization_header(Some(&format!("bearer {tok}")), &gh)
            .unwrap()
            .as_str(),
        "agent"
    );
    assert_eq!(
        gate.verify(tok, &cal),
        Err(StaticAuthError::Forbidden {
            client: ClientName::from_str("agent").unwrap()
        })
    );
    assert_eq!(
        gate.verify_authorization_header(None, &gh),
        Err(StaticAuthError::Unauthorized)
    );
    assert_eq!(gate.authenticate(tok).unwrap().as_str(), "agent");
    assert_eq!(
        gate.authenticate_authorization_header(Some(&format!("Bearer {tok}")))
            .unwrap()
            .as_str(),
        "agent"
    );
    assert_eq!(
        gate.authenticate_authorization_header(None),
        Err(StaticAuthError::Unauthorized)
    );
    assert_eq!(
        gate.authenticate_authorization_header(Some("Bearer wrong")),
        Err(StaticAuthError::Unauthorized)
    );

    // CanonicalResource property: case-insensitive scheme/host, idempotent
    let r1 = CanonicalResource::parse("HTTPS://API.EXAMPLE.COM:443/mcp/").unwrap();
    let r2 = CanonicalResource::parse("https://api.example.com/mcp").unwrap();
    assert_eq!(r1, r2);
}
