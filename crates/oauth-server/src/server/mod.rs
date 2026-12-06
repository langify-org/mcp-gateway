mod authorize;
mod token;
mod types;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::sync::Mutex;

use crate::code::CodeTable;
use crate::metadata::{
    AuthorizationServerMetadata, ProtectedResourceMetadata, format_www_authenticate,
};
use crate::refined::{
    CanonicalResource, ClientId, ClientName, EndpointName, EndpointPath, PublicBaseUrl,
    RedirectUriPrefix,
};
use crate::secret::{ExposeWitness, SigningKey, SingleVerifier};
use crate::spec::{Loaded, OpenError, Parsed, Spec};
use crate::static_gate::parse_bearer_header;
use crate::time::unix_now;
use crate::token::{self as wire_token, AccessTokenKind};

pub use self::types::{
    ApproveError, ApproveProof, AuthorizeError, AuthorizeParams, AuthorizedClient, BearerError,
    OAuthErrorBody, PendingAuthorize, RedirectLocation, TokenError, TokenRequest, TokenResponse,
};

pub(super) struct RegisteredClient {
    pub(super) name: ClientName,
    pub(super) client_id: ClientId,
    pub(super) secret_verifier: SingleVerifier,
    pub(super) redirect_uri_prefixes: Vec<RedirectUriPrefix>,
}

pub(super) struct RegisteredEndpoint {
    pub(super) name: EndpointName,
    pub(super) path: EndpointPath,
    pub(super) full_path: String,
    pub(super) well_known_path: String,
    pub(super) resource: CanonicalResource,
    pub(super) allowed_clients: BTreeSet<ClientName>,
}

/// Stateless-token OAuth 2.1 Authorization Server and Bearer verifier (TCB).
///
/// Holds zero disk state and exposes zero secret types outside `oauth-server`.
pub struct AuthServer {
    pub(super) public_base_url: PublicBaseUrl,
    pub(super) signing_key: SigningKey,
    pub(super) approve_verifier: SingleVerifier,
    pub(super) dummy_client_verifier: SingleVerifier,
    pub(super) access_token_ttl_secs: u64,
    pub(super) refresh_token_ttl_secs: u64,
    pub(super) clients_by_id: BTreeMap<ClientId, RegisteredClient>,
    pub(super) endpoints: BTreeMap<EndpointName, RegisteredEndpoint>,
    pub(super) codes: Mutex<CodeTable>,
}

impl AuthServer {
    pub fn open(spec: Spec<Parsed>, creds_dir: Option<&Path>) -> Result<Self, OpenError> {
        let loaded = spec.load(creds_dir)?;
        Self::from_loaded(loaded)
    }

    fn from_loaded(loaded: Spec<Loaded>) -> Result<Self, OpenError> {
        let signing_key = loaded.signing_key_file;
        let approve_verifier = SingleVerifier::new(
            loaded
                .approve_token_file
                .expose(ExposeWitness::for_verifier())
                .as_bytes(),
        )?;
        let dummy_client_verifier = SingleVerifier::dummy()?;

        let mut clients_by_id = BTreeMap::new();
        for (name, c) in loaded.clients {
            let secret_verifier = SingleVerifier::new(
                c.client_secret_file
                    .expose(ExposeWitness::for_verifier())
                    .as_bytes(),
            )?;
            clients_by_id.insert(
                c.client_id.clone(),
                RegisteredClient {
                    name,
                    client_id: c.client_id,
                    secret_verifier,
                    redirect_uri_prefixes: c.redirect_uri_prefixes,
                },
            );
        }

        let mut endpoints = BTreeMap::new();
        for (name, ep) in loaded.endpoints {
            let full_path = loaded.public_base_url.full_endpoint_path(&ep.path);
            let well_known_path = loaded
                .public_base_url
                .well_known_protected_resource_path(&ep.path);
            let resource = loaded.public_base_url.endpoint_resource(&ep.path);
            endpoints.insert(
                name.clone(),
                RegisteredEndpoint {
                    name,
                    path: ep.path,
                    full_path,
                    well_known_path,
                    resource,
                    allowed_clients: ep.clients,
                },
            );
        }

        Ok(Self {
            public_base_url: loaded.public_base_url,
            signing_key,
            approve_verifier,
            dummy_client_verifier,
            access_token_ttl_secs: loaded.access_token_ttl_secs,
            refresh_token_ttl_secs: loaded.refresh_token_ttl_secs,
            clients_by_id,
            endpoints,
            codes: Mutex::new(CodeTable::new()?),
        })
    }

    pub fn public_base_url(&self) -> &PublicBaseUrl {
        &self.public_base_url
    }

    /// Exact RFC 8414 / RFC 9207 issuer string (no trailing slash).
    pub fn issuer(&self) -> &str {
        self.public_base_url.as_str()
    }

    /// RFC 8414 Authorization Server Metadata (Theorems O6, O9, O11).
    pub fn authorization_server_metadata(&self) -> AuthorizationServerMetadata {
        AuthorizationServerMetadata::for_base_url(&self.public_base_url)
    }

    /// Path where RFC 8414 Authorization Server Metadata should be served.
    pub fn authorization_server_metadata_path(&self) -> String {
        self.public_base_url.well_known_authorization_server_path()
    }

    /// RFC 9728 Protected Resource Metadata for a named endpoint (Theorem O10).
    pub fn protected_resource_metadata(
        &self,
        endpoint: &EndpointName,
    ) -> Option<ProtectedResourceMetadata> {
        let ep = self.endpoints.get(endpoint)?;
        Some(ProtectedResourceMetadata::for_endpoint(
            &self.public_base_url,
            &ep.path,
        ))
    }

    /// Resolves RFC 9728 Protected Resource Metadata by HTTP request path, supporting both
    /// path-inserted `/.well-known/oauth-protected-resource<endpoint_path>` AND unambiguous
    /// root fallback `/.well-known/oauth-protected-resource` (Theorem O10).
    pub fn protected_resource_metadata_by_well_known_path(
        &self,
        request_path: &str,
    ) -> Option<ProtectedResourceMetadata> {
        let normalized = if request_path.len() > 1 {
            request_path.trim_end_matches('/')
        } else {
            request_path
        };
        if let Some(ep) = self
            .endpoints
            .values()
            .find(|ep| ep.well_known_path == normalized)
        {
            return Some(ProtectedResourceMetadata::for_endpoint(
                &self.public_base_url,
                &ep.path,
            ));
        }
        // Root fallback `/.well-known/oauth-protected-resource` when exactly one endpoint exists.
        if normalized == "/.well-known/oauth-protected-resource" && self.endpoints.len() == 1 {
            let ep = self.endpoints.values().next()?;
            return Some(ProtectedResourceMetadata::for_endpoint(
                &self.public_base_url,
                &ep.path,
            ));
        }
        None
    }

    pub fn endpoint_resource(&self, endpoint: &EndpointName) -> Option<&CanonicalResource> {
        self.endpoints.get(endpoint).map(|ep| &ep.resource)
    }

    pub fn endpoint_path(&self, endpoint: &EndpointName) -> Option<&EndpointPath> {
        self.endpoints.get(endpoint).map(|ep| &ep.path)
    }

    pub fn endpoint_resource_metadata_url(&self, endpoint: &EndpointName) -> Option<String> {
        let ep = self.endpoints.get(endpoint)?;
        Some(
            self.public_base_url
                .well_known_protected_resource_url(&ep.path),
        )
    }

    /// Looks up a configured endpoint by its configured relative path (e.g. `"/mcp"`) or full path.
    pub fn endpoint_for_path(&self, path: &str) -> Option<&EndpointName> {
        self.endpoints
            .values()
            .find(|ep| ep.path.to_url_path() == path || ep.full_path == path)
            .map(|ep| &ep.name)
    }

    /// Formats a `401 Unauthorized` `WWW-Authenticate` header for an unauthenticated request to
    /// `endpoint` (Theorem O10).
    pub fn www_authenticate(&self, endpoint: &EndpointName) -> Option<String> {
        let meta_url = self.endpoint_resource_metadata_url(endpoint)?;
        Some(format_www_authenticate(&meta_url, None, &[]))
    }

    /// Formats a `401 Unauthorized` `WWW-Authenticate` header appropriate for `err` (Theorem O10).
    pub fn www_authenticate_for_error(
        &self,
        endpoint: &EndpointName,
        err: &BearerError,
    ) -> Option<String> {
        let meta_url = self.endpoint_resource_metadata_url(endpoint)?;
        let oauth_err = match err {
            BearerError::MissingToken => None,
            BearerError::MalformedHeader
            | BearerError::InvalidToken
            | BearerError::AudienceMismatch
            | BearerError::ClientNotAuthorized
            | BearerError::UnknownEndpoint => Some("invalid_token"),
        };
        Some(format_www_authenticate(&meta_url, oauth_err, &[]))
    }

    /// Formats a `403 Forbidden` `WWW-Authenticate` header for insufficient scope (Theorem O10).
    /// Guaranteed never to emit `offline_access`.
    pub fn www_authenticate_insufficient_scope(
        &self,
        endpoint: &EndpointName,
        scopes: &[&str],
    ) -> Option<String> {
        let meta_url = self.endpoint_resource_metadata_url(endpoint)?;
        Some(format_www_authenticate(
            &meta_url,
            Some("insufficient_scope"),
            scopes,
        ))
    }

    /// Verifies a raw Bearer access token (`mg_at_v1`) against `endpoint` (Theorems O4, O5).
    pub fn verify_bearer(
        &self,
        endpoint: &EndpointName,
        bearer_token: &str,
    ) -> Result<AuthorizedClient, BearerError> {
        self.verify_bearer_at(endpoint, bearer_token, unix_now())
    }

    pub(crate) fn verify_bearer_at(
        &self,
        endpoint: &EndpointName,
        bearer_token: &str,
        now_unix: u64,
    ) -> Result<AuthorizedClient, BearerError> {
        let ep = self
            .endpoints
            .get(endpoint)
            .ok_or(BearerError::UnknownEndpoint)?;

        let claims = wire_token::verify::<AccessTokenKind>(
            &self.signing_key,
            bearer_token,
            now_unix,
            self.access_token_ttl_secs,
        )
        .map_err(|_| BearerError::InvalidToken)?;

        if claims.aud != ep.resource {
            return Err(BearerError::AudienceMismatch);
        }

        let client = self
            .clients_by_id
            .get(&claims.cid)
            .ok_or(BearerError::ClientNotAuthorized)?;
        if !ep.allowed_clients.contains(&client.name) {
            return Err(BearerError::ClientNotAuthorized);
        }

        Ok(AuthorizedClient {
            client_name: client.name.clone(),
            client_id: claims.cid,
            endpoint: ep.name.clone(),
            resource: claims.aud,
            expires_at: claims.exp,
        })
    }

    /// Parses an HTTP `Authorization: Bearer <token>` header and verifies it against `endpoint`.
    pub fn verify_authorization_header(
        &self,
        endpoint: &EndpointName,
        auth_header: Option<&str>,
    ) -> Result<AuthorizedClient, BearerError> {
        self.verify_authorization_header_at(endpoint, auth_header, unix_now())
    }

    pub(crate) fn verify_authorization_header_at(
        &self,
        endpoint: &EndpointName,
        auth_header: Option<&str>,
        now_unix: u64,
    ) -> Result<AuthorizedClient, BearerError> {
        let raw = auth_header.ok_or(BearerError::MissingToken)?;
        let tok = parse_bearer_header(raw).ok_or(BearerError::MalformedHeader)?;
        self.verify_bearer_at(endpoint, tok, now_unix)
    }

    #[cfg(test)]
    pub(crate) fn pending_code_count(&self) -> usize {
        self.codes.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

impl fmt::Debug for AuthServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthServer")
            .field("issuer", &self.issuer())
            .field("client_count", &self.clients_by_id.len())
            .field("endpoint_count", &self.endpoints.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    use url::Url;

    use super::*;

    const TEST_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const TEST_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const APPROVE_SECRET: &str = "approve-token-minimum-32-bytes-00001";
    const CLIENT_A_SECRET: &str = "client-a-secret+with/special=chars-0001";
    const CLIENT_B_SECRET: &str = "client-b-secret-minimum-32-bytes-000002";

    fn fixture_server() -> (tempfile::TempDir, AuthServer) {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("signing.key"), "k".repeat(48)).unwrap();
        std::fs::write(tmp.path().join("approve.token"), APPROVE_SECRET).unwrap();
        std::fs::write(tmp.path().join("client_a.secret"), CLIENT_A_SECRET).unwrap();
        std::fs::write(tmp.path().join("client_b.secret"), CLIENT_B_SECRET).unwrap();

        let spec: Spec<Parsed> = toml::from_str(
            r#"
public_base_url = "https://mcp.example.com"
signing_key_file = "signing.key"
approve_token_file = "approve.token"
access_token_ttl_secs = 3600
refresh_token_ttl_secs = 86400

[clients.alpha]
client_id = "client-alpha"
client_secret_file = "client_a.secret"
redirect_uri_prefixes = ["https://client-a.example.com/oauth/callback"]

[clients.beta]
client_id = "client-beta"
client_secret_file = "client_b.secret"
redirect_uri_prefixes = ["https://client-b.example.com/cb"]

[endpoints.work]
path = "/mcp/work"
clients = ["alpha", "beta"]

[endpoints.personal]
path = "/mcp/personal"
clients = ["alpha"]
"#,
        )
        .unwrap();

        let server = AuthServer::open(spec, Some(tmp.path())).unwrap();
        (tmp, server)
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
    fn full_oauth21_flow_with_basic_post_refresh_and_cross_endpoint_isolation() {
        let (_tmp, srv) = fixture_server();
        let t0 = 1_750_000_000u64;

        // Alpha has 2 endpoints -> omitting resource MUST redirect with error=invalid_target + iss
        let err_missing_res = srv
            .parse_authorize(&auth_params(
                "client-alpha",
                "https://client-a.example.com/oauth/callback",
                None,
            ))
            .unwrap_err();
        let AuthorizeError::Redirect {
            error,
            redirect_url,
            ..
        } = err_missing_res
        else {
            panic!("expected redirect error");
        };
        assert_eq!(error, "invalid_target");
        let q = query_map(redirect_url.as_str());
        assert_eq!(q.get("error").map(String::as_str), Some("invalid_target"));
        assert_eq!(q.get("state").map(String::as_str), Some("st-123"));
        assert_eq!(
            q.get("iss").map(String::as_str),
            Some("https://mcp.example.com")
        );

        // Beta has ONLY 1 endpoint -> omitting resource defaults to /mcp/work
        let pending_beta = srv
            .parse_authorize(&auth_params(
                "client-beta",
                "https://client-b.example.com/cb",
                None,
            ))
            .unwrap();
        assert_eq!(
            pending_beta.resource().as_str(),
            "https://mcp.example.com/mcp/work"
        );

        // Alpha authorizes for /mcp/work using UPPERCASE scheme+host + trailing slash (O5)
        let pending = srv
            .parse_authorize(&auth_params(
                "client-alpha",
                "https://client-a.example.com/oauth/callback",
                Some("HTTPS://MCP.EXAMPLE.COM/mcp/work/"),
            ))
            .unwrap();
        assert_eq!(
            pending.resource().as_str(),
            "https://mcp.example.com/mcp/work"
        );

        // Wrong approve token fails (O3)
        assert_eq!(
            srv.verify_approver("wrong-token").unwrap_err(),
            ApproveError::InvalidToken
        );
        let proof = srv.verify_approver(APPROVE_SECRET).unwrap();
        let redir = srv.approve_at(&pending, &proof, t0).unwrap();
        let q = query_map(redir.as_str());
        assert_eq!(
            q.get("iss").map(String::as_str),
            Some("https://mcp.example.com")
        );
        assert_eq!(q.get("state").map(String::as_str), Some("st-123"));
        let code = q.get("code").unwrap().clone();

        // Exchange using RFC 6749 §2.3.1 form-encoded HTTP Basic (O11)
        let enc_secret: String =
            url::form_urlencoded::byte_serialize(CLIENT_A_SECRET.as_bytes()).collect();
        let basic = format!(
            "Basic {}",
            STANDARD.encode(format!("client-alpha:{enc_secret}"))
        );
        let tok_resp = srv
            .exchange_token_at(
                TokenRequest::new()
                    .with_authorization_header(basic.clone())
                    .with_grant_type("authorization_code")
                    .with_code(code.clone())
                    .with_redirect_uri("https://client-a.example.com/oauth/callback")
                    .with_code_verifier(TEST_VERIFIER)
                    .with_resource("HTTPS://MCP.EXAMPLE.COM/mcp/work"),
                t0 + 10,
            )
            .unwrap();
        assert_eq!(tok_resp.token_type(), "Bearer");
        assert_eq!(tok_resp.expires_in(), 3600);
        assert!(tok_resp.access_token().starts_with("mg_at_v1."));
        assert!(tok_resp.refresh_token().starts_with("mg_rt_v1."));

        // Replay of the same auth code fails (O7)
        assert!(matches!(
            srv.exchange_token_at(
                TokenRequest::new()
                    .with_authorization_header(basic.clone())
                    .with_grant_type("authorization_code")
                    .with_code(code)
                    .with_redirect_uri("https://client-a.example.com/oauth/callback")
                    .with_code_verifier(TEST_VERIFIER),
                t0 + 11,
            ),
            Err(TokenError::InvalidGrant { .. })
        ));

        let work = EndpointName::from_str("work").unwrap();
        let personal = EndpointName::from_str("personal").unwrap();

        // Verify AT on authorized /mcp/work succeeds
        let caller = srv
            .verify_bearer_at(&work, tok_resp.access_token(), t0 + 20)
            .unwrap();
        assert_eq!(caller.client_id().as_str(), "client-alpha");
        assert_eq!(
            caller.resource().as_str(),
            "https://mcp.example.com/mcp/work"
        );

        // Cross-endpoint replay on /mcp/personal MUST be rejected (O5)
        assert_eq!(
            srv.verify_bearer_at(&personal, tok_resp.access_token(), t0 + 20),
            Err(BearerError::AudienceMismatch)
        );

        // Presenting RT as Bearer AT MUST be rejected (O4)
        assert_eq!(
            srv.verify_bearer_at(&work, tok_resp.refresh_token(), t0 + 20),
            Err(BearerError::InvalidToken)
        );

        // Presenting AT as refresh_token MUST be rejected (O4)
        assert!(matches!(
            srv.exchange_token_at(
                TokenRequest::new()
                    .with_grant_type("refresh_token")
                    .with_refresh_token(tok_resp.access_token())
                    .with_client_id("client-alpha")
                    .with_client_secret(CLIENT_A_SECRET),
                t0 + 30,
            ),
            Err(TokenError::InvalidGrant { .. })
        ));

        // Cross-endpoint refresh escalation MUST be rejected (O5)
        assert!(matches!(
            srv.exchange_token_at(
                TokenRequest::new()
                    .with_grant_type("refresh_token")
                    .with_refresh_token(tok_resp.refresh_token())
                    .with_resource("https://mcp.example.com/mcp/personal")
                    .with_client_id("client-alpha")
                    .with_client_secret(CLIENT_A_SECRET),
                t0 + 30,
            ),
            Err(TokenError::InvalidTarget { .. })
        ));

        // Client B trying to refresh Client A's RT MUST be rejected
        assert!(matches!(
            srv.exchange_token_at(
                TokenRequest::new()
                    .with_grant_type("refresh_token")
                    .with_refresh_token(tok_resp.refresh_token())
                    .with_client_id("client-beta")
                    .with_client_secret(CLIENT_B_SECRET),
                t0 + 30,
            ),
            Err(TokenError::InvalidGrant { .. })
        ));

        // Refresh using client_secret_post succeeds and rolls both AT & RT (O11)
        let refreshed = srv
            .exchange_token_at(
                TokenRequest::new()
                    .with_grant_type("refresh_token")
                    .with_refresh_token(tok_resp.refresh_token())
                    .with_client_id("client-alpha")
                    .with_client_secret(CLIENT_A_SECRET),
                t0 + 4000,
            )
            .unwrap();
        // Old AT expired at t0 + 3610, new AT valid at t0 + 4000
        assert_eq!(
            srv.verify_bearer_at(&work, tok_resp.access_token(), t0 + 4000),
            Err(BearerError::InvalidToken)
        );
        assert!(
            srv.verify_bearer_at(&work, refreshed.access_token(), t0 + 4000)
                .is_ok()
        );
    }

    #[test]
    fn auth_code_burned_on_any_failure_mode() {
        let (_tmp, srv) = fixture_server();
        let t0 = 1_750_000_000u64;
        let proof = srv.verify_approver(APPROVE_SECRET).unwrap();

        let mint_code = || {
            let pending = srv
                .parse_authorize(&auth_params(
                    "client-alpha",
                    "https://client-a.example.com/oauth/callback",
                    Some("https://mcp.example.com/mcp/work"),
                ))
                .unwrap();
            let redir = srv.approve_at(&pending, &proof, t0).unwrap();
            query_map(redir.as_str()).remove("code").unwrap()
        };

        // 1. Wrong PKCE verifier burns the code
        let c1 = mint_code();
        assert_eq!(srv.pending_code_count(), 1);
        assert!(matches!(
            srv.exchange_token_at(
                TokenRequest::new()
                    .with_grant_type("authorization_code")
                    .with_code(c1.clone())
                    .with_redirect_uri("https://client-a.example.com/oauth/callback")
                    .with_code_verifier("wrong-verifier-padded-to-at-least-43-characters")
                    .with_client_id("client-alpha")
                    .with_client_secret(CLIENT_A_SECRET),
                t0 + 1,
            ),
            Err(TokenError::InvalidGrant { .. })
        ));
        assert_eq!(srv.pending_code_count(), 0);
        // Subsequent attempt with RIGHT verifier still fails because c1 was burned!
        assert!(matches!(
            srv.exchange_token_at(
                TokenRequest::new()
                    .with_grant_type("authorization_code")
                    .with_code(c1)
                    .with_redirect_uri("https://client-a.example.com/oauth/callback")
                    .with_code_verifier(TEST_VERIFIER)
                    .with_client_id("client-alpha")
                    .with_client_secret(CLIENT_A_SECRET),
                t0 + 2,
            ),
            Err(TokenError::InvalidGrant { .. })
        ));

        // 2. Wrong client_secret burns the code too (and returns 401 + WWW-Authenticate: Basic)
        let c2 = mint_code();
        let bad_basic = format!("Basic {}", STANDARD.encode("client-alpha:wrong-secret"));
        let err = srv
            .exchange_token_at(
                TokenRequest::new()
                    .with_authorization_header(bad_basic)
                    .with_grant_type("authorization_code")
                    .with_code(c2)
                    .with_redirect_uri("https://client-a.example.com/oauth/callback")
                    .with_code_verifier(TEST_VERIFIER),
                t0 + 1,
            )
            .unwrap_err();
        assert_eq!(err.status_code(), 401);
        assert_eq!(err.www_authenticate_header(), Some("Basic realm=\"oauth\""));
        assert_eq!(srv.pending_code_count(), 0);

        // 3. Wrong client (beta presenting alpha's code) burns the code
        let c3 = mint_code();
        assert!(matches!(
            srv.exchange_token_at(
                TokenRequest::new()
                    .with_grant_type("authorization_code")
                    .with_code(c3)
                    .with_redirect_uri("https://client-a.example.com/oauth/callback")
                    .with_code_verifier(TEST_VERIFIER)
                    .with_client_id("client-beta")
                    .with_client_secret(CLIENT_B_SECRET),
                t0 + 1,
            ),
            Err(TokenError::InvalidGrant { .. })
        ));
        assert_eq!(srv.pending_code_count(), 0);

        // 4. Wrong redirect_uri burns the code
        let c4 = mint_code();
        assert!(matches!(
            srv.exchange_token_at(
                TokenRequest::new()
                    .with_grant_type("authorization_code")
                    .with_code(c4)
                    .with_redirect_uri("https://client-a.example.com/oauth/callback/other")
                    .with_code_verifier(TEST_VERIFIER)
                    .with_client_id("client-alpha")
                    .with_client_secret(CLIENT_A_SECRET),
                t0 + 1,
            ),
            Err(TokenError::InvalidGrant { .. })
        ));
        assert_eq!(srv.pending_code_count(), 0);

        // 5. Wrong resource burns the code
        let c5 = mint_code();
        assert!(matches!(
            srv.exchange_token_at(
                TokenRequest::new()
                    .with_grant_type("authorization_code")
                    .with_code(c5)
                    .with_redirect_uri("https://client-a.example.com/oauth/callback")
                    .with_code_verifier(TEST_VERIFIER)
                    .with_resource("https://mcp.example.com/mcp/personal")
                    .with_client_id("client-alpha")
                    .with_client_secret(CLIENT_A_SECRET),
                t0 + 1,
            ),
            Err(TokenError::InvalidTarget { .. })
        ));
        assert_eq!(srv.pending_code_count(), 0);
    }

    #[test]
    fn raw_basic_auth_and_dual_auth_rejection() {
        let (_tmp, srv) = fixture_server();
        let t0 = 1_750_000_000u64;
        let proof = srv.verify_approver(APPROVE_SECRET).unwrap();

        let pending = srv
            .parse_authorize(&auth_params(
                "client-alpha",
                "https://client-a.example.com/oauth/callback",
                Some("https://mcp.example.com/mcp/work"),
            ))
            .unwrap();
        let code = query_map(srv.approve_at(&pending, &proof, t0).unwrap().as_str())
            .remove("code")
            .unwrap();

        // Dual auth (both Basic header AND body client_secret) MUST be rejected with 400 invalid_request
        let raw_basic = format!(
            "Basic {}",
            STANDARD.encode(format!("client-alpha:{CLIENT_A_SECRET}"))
        );
        let dual_err = srv
            .exchange_token_at(
                TokenRequest::new()
                    .with_authorization_header(raw_basic.clone())
                    .with_grant_type("authorization_code")
                    .with_code(code)
                    .with_redirect_uri("https://client-a.example.com/oauth/callback")
                    .with_code_verifier(TEST_VERIFIER)
                    .with_client_id("client-alpha")
                    .with_client_secret(CLIENT_A_SECRET),
                t0 + 1,
            )
            .unwrap_err();
        assert_eq!(dual_err.status_code(), 400);
        assert_eq!(dual_err.error_code(), "invalid_request");

        // Fresh code with raw (non-form-encoded) HTTP Basic containing '+', '/', '=' works!
        let code2 = query_map(srv.approve_at(&pending, &proof, t0).unwrap().as_str())
            .remove("code")
            .unwrap();
        let ok = srv
            .exchange_token_at(
                TokenRequest::new()
                    .with_authorization_header(raw_basic)
                    .with_grant_type("authorization_code")
                    .with_code(code2)
                    .with_redirect_uri("https://client-a.example.com/oauth/callback")
                    .with_code_verifier(TEST_VERIFIER),
                t0 + 2,
            )
            .unwrap();
        assert!(ok.access_token().starts_with("mg_at_v1."));
    }

    #[test]
    fn rfc9207_iss_present_on_all_error_and_deny_redirects_and_direct_on_bad_redirect_uri() {
        let (_tmp, srv) = fixture_server();

        // Bad client_id or bad redirect_uri -> Direct error (NO redirect!)
        assert!(matches!(
            srv.parse_authorize(&auth_params(
                "unknown",
                "https://client-a.example.com/oauth/callback",
                Some("https://mcp.example.com/mcp/work"),
            )),
            Err(AuthorizeError::Direct { .. })
        ));
        assert!(matches!(
            srv.parse_authorize(&auth_params(
                "client-alpha",
                "https://evil.example.com/oauth/callback",
                Some("https://mcp.example.com/mcp/work"),
            )),
            Err(AuthorizeError::Direct { .. })
        ));

        // Bad PKCE method (plain) -> Redirect with error=invalid_request + iss + state
        let mut p = auth_params(
            "client-alpha",
            "https://client-a.example.com/oauth/callback",
            Some("https://mcp.example.com/mcp/work"),
        );
        p.code_challenge_method = Some("plain".to_owned());
        let Err(AuthorizeError::Redirect {
            error,
            redirect_url,
            ..
        }) = srv.parse_authorize(&p)
        else {
            panic!("expected redirect error for plain PKCE");
        };
        assert_eq!(error, "invalid_request");
        let q = query_map(redirect_url.as_str());
        assert_eq!(
            q.get("iss").map(String::as_str),
            Some("https://mcp.example.com")
        );
        assert_eq!(q.get("state").map(String::as_str), Some("st-123"));

        // Operator denial -> Redirect with error=access_denied + iss + state
        let verifier = "another-valid-verifier-012345678901234567890123";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut valid_p = auth_params(
            "client-alpha",
            "https://client-a.example.com/oauth/callback?app=1",
            Some("https://mcp.example.com/mcp/work"),
        );
        valid_p.code_challenge = Some(challenge);
        let pending = srv.parse_authorize(&valid_p).unwrap();
        let denied = srv.deny(&pending);
        let q = query_map(denied.as_str());
        assert_eq!(q.get("app").map(String::as_str), Some("1"));
        assert_eq!(q.get("error").map(String::as_str), Some("access_denied"));
        assert_eq!(q.get("state").map(String::as_str), Some("st-123"));
        assert_eq!(
            q.get("iss").map(String::as_str),
            Some("https://mcp.example.com")
        );
    }

    #[test]
    fn rfc9728_well_known_lookup_and_root_fallback_behavior() {
        let (_tmp, srv) = fixture_server();
        // Multi-endpoint server: path-inserted lookup succeeds, ambiguous root fallback returns None
        let work_meta = srv
            .protected_resource_metadata_by_well_known_path(
                "/.well-known/oauth-protected-resource/mcp/work",
            )
            .unwrap();
        assert_eq!(work_meta.resource, "https://mcp.example.com/mcp/work");
        assert!(
            srv.protected_resource_metadata_by_well_known_path(
                "/.well-known/oauth-protected-resource"
            )
            .is_none()
        );

        // Single-endpoint server: root fallback returns the single endpoint's metadata
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("signing.key"), "k".repeat(32)).unwrap();
        std::fs::write(tmp.path().join("approve.token"), "a".repeat(32)).unwrap();
        std::fs::write(tmp.path().join("client.secret"), "c".repeat(32)).unwrap();
        let single_spec: Spec<Parsed> = toml::from_str(
            r#"
public_base_url = "https://mcp.example.com"
signing_key_file = "signing.key"
approve_token_file = "approve.token"

[clients.example]
client_id = "my-mcp-client"
client_secret_file = "client.secret"
redirect_uri_prefixes = ["https://client.example.com/oauth/callback"]

[endpoints.default]
path = "/mcp"
clients = ["example"]
"#,
        )
        .unwrap();
        let single = AuthServer::open(single_spec, Some(tmp.path())).unwrap();
        assert_eq!(
            single
                .protected_resource_metadata_by_well_known_path(
                    "/.well-known/oauth-protected-resource/mcp"
                )
                .unwrap()
                .resource,
            "https://mcp.example.com/mcp"
        );
        assert_eq!(
            single
                .protected_resource_metadata_by_well_known_path(
                    "/.well-known/oauth-protected-resource"
                )
                .unwrap()
                .resource,
            "https://mcp.example.com/mcp"
        );
    }
}
