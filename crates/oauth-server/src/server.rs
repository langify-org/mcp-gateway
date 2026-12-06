use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::code::{AuthCodeRecord, CodeTable, CodeTakeError};
use crate::metadata::{
    AuthorizationServerMetadata, ProtectedResourceMetadata, format_www_authenticate,
};
use crate::pkce::{CodeChallenge, PKCE_METHOD_S256};
use crate::refined::{
    CanonicalResource, ClientId, ClientName, EndpointName, EndpointPath, PublicBaseUrl,
    RedirectUriPrefix, ValidatedRedirectUri,
};
use crate::secret::{ExposeWitness, SigningKey, SingleVerifier};
use crate::spec::{Loaded, LoadedSecret, OpenError, Parsed, Spec};
use crate::static_gate::parse_bearer_header;
use crate::time::unix_now;
use crate::token::{self, AccessTokenKind, RefreshTokenKind};

const MAX_STATE_BYTES: usize = 1024;
const MAX_SCOPE_BYTES: usize = 512;

/// Unforgeable, `!Clone`, `!Copy` capability minted exclusively by
/// [`AuthServer::verify_approver`] via constant-time verification of `approve_token`
/// (Theorem O3). Required to invoke [`AuthServer::approve`].
pub struct ApproveProof {
    _private: (),
}

impl fmt::Debug for ApproveProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApproveProof([verified])")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApproveError {
    #[error("invalid approve token")]
    InvalidToken,
    #[error("CSPRNG failure: {0}")]
    Entropy(String),
}

/// Redirect URL emitted by `/authorize` (success, error, or operator denial).
/// Private constructor guarantees every `RedirectLocation` is built by
/// `AuthServer::build_authorize_redirect` and ALWAYS carries RFC 9207 `iss` (Theorem O9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectLocation(String);

impl RedirectLocation {
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn into_string(self) -> String {
        self.0
    }
}

impl AsRef<str> for RedirectLocation {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RedirectLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Raw OAuth 2.1 `/authorize` parameters parsed from query string or approval form body.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthorizeParams {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub state: Option<String>,
    pub resource: Option<String>,
    pub scope: Option<String>,
}

impl AuthorizeParams {
    /// Parses `application/x-www-form-urlencoded` query or form bytes, rejecting duplicate
    /// OAuth parameters per RFC 6749 §3.1.
    pub fn from_urlencoded(raw: &str) -> Result<Self, AuthorizeError> {
        let mut out = Self::default();
        let mut seen = BTreeSet::new();
        for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
            let key = k.as_ref();
            let slot = match key {
                "response_type" => &mut out.response_type,
                "client_id" => &mut out.client_id,
                "redirect_uri" => &mut out.redirect_uri,
                "code_challenge" => &mut out.code_challenge,
                "code_challenge_method" => &mut out.code_challenge_method,
                "state" => &mut out.state,
                "resource" => &mut out.resource,
                "scope" => &mut out.scope,
                _ => continue,
            };
            if !seen.insert(key.to_owned()) {
                return Err(AuthorizeError::Direct {
                    error: "invalid_request",
                    description: format!("duplicate parameter '{key}'"),
                });
            }
            if !v.is_empty() {
                *slot = Some(v.into_owned());
            }
        }
        Ok(out)
    }
}

/// Validated `/authorize` request (private constructor; mintable only by
/// [`AuthServer::parse_authorize`]). Safe to display on the zero-JS approval screen and
/// pass to [`AuthServer::approve`] or [`AuthServer::deny`].
#[derive(Clone, Debug)]
pub struct PendingAuthorize {
    client_name: ClientName,
    client_id: ClientId,
    endpoint: EndpointName,
    resource: CanonicalResource,
    redirect_uri: ValidatedRedirectUri,
    code_challenge: CodeChallenge,
    state: Option<String>,
    scope: Option<String>,
}

impl PendingAuthorize {
    pub fn client_name(&self) -> &ClientName {
        &self.client_name
    }
    pub fn client_id(&self) -> &ClientId {
        &self.client_id
    }
    pub fn endpoint(&self) -> &EndpointName {
        &self.endpoint
    }
    pub fn resource(&self) -> &CanonicalResource {
        &self.resource
    }
    pub fn redirect_uri(&self) -> &str {
        self.redirect_uri.raw()
    }
    pub fn redirect_origin(&self) -> String {
        self.redirect_uri.origin()
    }
    pub fn code_challenge(&self) -> &str {
        self.code_challenge.as_str()
    }
    pub fn code_challenge_method(&self) -> &'static str {
        PKCE_METHOD_S256
    }
    pub fn state(&self) -> Option<&str> {
        self.state.as_deref()
    }
    pub fn scope(&self) -> Option<&str> {
        self.scope.as_deref()
    }
}

/// Error returned by [`AuthServer::parse_authorize`].
///
/// Split structurally so unvalidated `client_id`/`redirect_uri` errors CANNOT redirect
/// (Theorem O8), while post-validation errors ALWAYS include an RFC 9207 `iss`-tagged
/// [`RedirectLocation`] (Theorem O9).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthorizeError {
    /// `client_id` or `redirect_uri` failed validation — HTTP layer MUST return `400` directly
    /// and MUST NOT redirect.
    #[error("{error}: {description}")]
    Direct {
        error: &'static str,
        description: String,
    },
    /// `client_id` and `redirect_uri` passed validation — HTTP layer SHOULD redirect `303` to
    /// `redirect_url` (which carries `error`, `error_description`, optional `state`, and
    /// mandatory RFC 9207 `iss`).
    #[error("{error}: {description}")]
    Redirect {
        error: &'static str,
        description: String,
        redirect_url: RedirectLocation,
    },
}

/// `POST /token` request inputs (zeroizes sensitive fields on drop; redacts `Debug`).
#[derive(Default)]
pub struct TokenRequest {
    pub authorization_header: Option<String>,
    pub grant_type: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub resource: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

impl TokenRequest {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_authorization_header(mut self, v: impl Into<String>) -> Self {
        self.authorization_header = Some(v.into());
        self
    }
    pub fn with_grant_type(mut self, v: impl Into<String>) -> Self {
        self.grant_type = Some(v.into());
        self
    }
    pub fn with_code(mut self, v: impl Into<String>) -> Self {
        self.code = Some(v.into());
        self
    }
    pub fn with_redirect_uri(mut self, v: impl Into<String>) -> Self {
        self.redirect_uri = Some(v.into());
        self
    }
    pub fn with_code_verifier(mut self, v: impl Into<String>) -> Self {
        self.code_verifier = Some(v.into());
        self
    }
    pub fn with_refresh_token(mut self, v: impl Into<String>) -> Self {
        self.refresh_token = Some(v.into());
        self
    }
    pub fn with_resource(mut self, v: impl Into<String>) -> Self {
        self.resource = Some(v.into());
        self
    }
    pub fn with_client_id(mut self, v: impl Into<String>) -> Self {
        self.client_id = Some(v.into());
        self
    }
    pub fn with_client_secret(mut self, v: impl Into<String>) -> Self {
        self.client_secret = Some(v.into());
        self
    }

    /// Parses an HTTP `Authorization` header and `application/x-www-form-urlencoded` body,
    /// rejecting invalid UTF-8 and duplicate OAuth parameters.
    pub fn from_form_urlencoded(
        authorization_header: Option<&str>,
        form_body: &[u8],
    ) -> Result<Self, TokenError> {
        if std::str::from_utf8(form_body).is_err() {
            return Err(TokenError::InvalidRequest {
                description: "form body is not valid UTF-8",
            });
        }
        let mut req = Self::default();
        req.authorization_header = authorization_header.map(ToOwned::to_owned);
        let mut seen = BTreeSet::new();
        for (k, v) in url::form_urlencoded::parse(form_body) {
            let key = k.as_ref();
            let slot = match key {
                "grant_type" => &mut req.grant_type,
                "code" => &mut req.code,
                "redirect_uri" => &mut req.redirect_uri,
                "code_verifier" => &mut req.code_verifier,
                "refresh_token" => &mut req.refresh_token,
                "resource" => &mut req.resource,
                "client_id" => &mut req.client_id,
                "client_secret" => &mut req.client_secret,
                _ => continue,
            };
            if !seen.insert(key.to_owned()) {
                return Err(TokenError::InvalidRequest {
                    description: "duplicate form parameter",
                });
            }
            if !v.is_empty() {
                *slot = Some(v.into_owned());
            }
        }
        Ok(req)
    }
}

impl Drop for TokenRequest {
    fn drop(&mut self) {
        if let Some(s) = &mut self.authorization_header {
            s.zeroize();
        }
        if let Some(s) = &mut self.code {
            s.zeroize();
        }
        if let Some(s) = &mut self.code_verifier {
            s.zeroize();
        }
        if let Some(s) = &mut self.refresh_token {
            s.zeroize();
        }
        if let Some(s) = &mut self.client_secret {
            s.zeroize();
        }
    }
}

impl fmt::Debug for TokenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenRequest")
            .field(
                "authorization_header",
                &self.authorization_header.as_ref().map(|_| "[redacted]"),
            )
            .field("grant_type", &self.grant_type)
            .field("code", &self.code.as_ref().map(|_| "[redacted]"))
            .field("redirect_uri", &self.redirect_uri)
            .field(
                "code_verifier",
                &self.code_verifier.as_ref().map(|_| "[redacted]"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[redacted]"),
            )
            .field("resource", &self.resource)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

fn serialize_zeroizing_str<S: serde::Serializer>(
    v: &Zeroizing<String>,
    s: S,
) -> Result<S::Ok, S::Error> {
    s.serialize_str(v.as_str())
}

/// OAuth 2.1 `POST /token` JSON response (zeroizes tokens on drop; redacts `Debug`).
#[derive(Serialize)]
pub struct TokenResponse {
    #[serde(serialize_with = "serialize_zeroizing_str")]
    access_token: Zeroizing<String>,
    token_type: &'static str,
    expires_in: u64,
    #[serde(serialize_with = "serialize_zeroizing_str")]
    refresh_token: Zeroizing<String>,
}

impl TokenResponse {
    pub fn access_token(&self) -> &str {
        self.access_token.as_str()
    }
    pub fn token_type(&self) -> &'static str {
        self.token_type
    }
    pub fn expires_in(&self) -> u64 {
        self.expires_in
    }
    pub fn refresh_token(&self) -> &str {
        self.refresh_token.as_str()
    }
}

impl fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenResponse")
            .field("access_token", &"[redacted]")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("refresh_token", &"[redacted]")
            .finish()
    }
}

/// Standard RFC 6749 §5.2 JSON error response body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthErrorBody {
    pub error: String,
    pub error_description: String,
}

/// Error returned by [`AuthServer::exchange_token`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    #[error("invalid_client: {description}")]
    InvalidClient {
        description: &'static str,
        used_basic_auth: bool,
    },
    #[error("invalid_request: {description}")]
    InvalidRequest { description: &'static str },
    #[error("invalid_grant: {description}")]
    InvalidGrant { description: &'static str },
    #[error("unsupported_grant_type: {description}")]
    UnsupportedGrantType { description: &'static str },
    #[error("invalid_target: {description}")]
    InvalidTarget { description: &'static str },
}

impl TokenError {
    pub fn status_code(&self) -> u16 {
        match self {
            Self::InvalidClient { .. } => 401,
            Self::InvalidRequest { .. }
            | Self::InvalidGrant { .. }
            | Self::UnsupportedGrantType { .. }
            | Self::InvalidTarget { .. } => 400,
        }
    }

    pub fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidClient { .. } => "invalid_client",
            Self::InvalidRequest { .. } => "invalid_request",
            Self::InvalidGrant { .. } => "invalid_grant",
            Self::UnsupportedGrantType { .. } => "unsupported_grant_type",
            Self::InvalidTarget { .. } => "invalid_target",
        }
    }

    pub fn error_description(&self) -> &'static str {
        match self {
            Self::InvalidClient { description, .. }
            | Self::InvalidRequest { description }
            | Self::InvalidGrant { description }
            | Self::UnsupportedGrantType { description }
            | Self::InvalidTarget { description } => description,
        }
    }

    /// RFC 6749 §5.2: if the client attempted HTTP Basic authentication and failed, the `401`
    /// response MUST include a `WWW-Authenticate: Basic` header.
    pub fn www_authenticate_header(&self) -> Option<&'static str> {
        match self {
            Self::InvalidClient {
                used_basic_auth: true,
                ..
            } => Some("Basic realm=\"oauth\""),
            _ => None,
        }
    }

    pub fn to_json_body(&self) -> OAuthErrorBody {
        OAuthErrorBody {
            error: self.error_code().to_owned(),
            error_description: self.error_description().to_owned(),
        }
    }
}

/// Authenticated resource caller proven by [`AuthServer::verify_bearer`] (private constructor).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedClient {
    client_name: ClientName,
    client_id: ClientId,
    endpoint: EndpointName,
    resource: CanonicalResource,
    expires_at: u64,
}

impl AuthorizedClient {
    pub fn client_name(&self) -> &ClientName {
        &self.client_name
    }
    pub fn client_id(&self) -> &ClientId {
        &self.client_id
    }
    pub fn endpoint(&self) -> &EndpointName {
        &self.endpoint
    }
    pub fn resource(&self) -> &CanonicalResource {
        &self.resource
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BearerError {
    #[error("missing bearer token")]
    MissingToken,
    #[error("malformed authorization header")]
    MalformedHeader,
    #[error("invalid or expired access token")]
    InvalidToken,
    #[error("token audience does not match target endpoint")]
    AudienceMismatch,
    #[error("client is not authorized for target endpoint")]
    ClientNotAuthorized,
    #[error("unknown endpoint")]
    UnknownEndpoint,
}

struct RegisteredClient {
    name: ClientName,
    client_id: ClientId,
    secret_verifier: SingleVerifier,
    redirect_uri_prefixes: Vec<RedirectUriPrefix>,
}

struct RegisteredEndpoint {
    name: EndpointName,
    path: EndpointPath,
    full_path: String,
    well_known_path: String,
    resource: CanonicalResource,
    allowed_clients: BTreeSet<ClientName>,
}

/// Stateless-token OAuth 2.1 Authorization Server and Bearer verifier (TCB).
///
/// Holds zero disk state and exposes zero secret types outside `oauth-server`.
pub struct AuthServer {
    public_base_url: PublicBaseUrl,
    signing_key: SigningKey,
    approve_verifier: SingleVerifier,
    dummy_client_verifier: SingleVerifier,
    access_token_ttl_secs: u64,
    refresh_token_ttl_secs: u64,
    clients_by_id: BTreeMap<ClientId, RegisteredClient>,
    endpoints: BTreeMap<EndpointName, RegisteredEndpoint>,
    codes: Mutex<CodeTable>,
}

impl AuthServer {
    pub fn open(spec: Spec<Parsed>, creds_dir: Option<&Path>) -> Result<Self, OpenError> {
        let loaded = spec.load(creds_dir)?;
        Self::from_loaded(loaded)
    }

    fn from_loaded(loaded: Spec<Loaded>) -> Result<Self, OpenError> {
        let signing_key = match loaded.signing_key_file {
            LoadedSecret::SigningKey(k) => k,
            _ => unreachable!("Spec<Loaded> signing_key_file must be SigningKey"),
        };
        let approve_verifier = match loaded.approve_token_file {
            LoadedSecret::ApproveToken(s) => {
                SingleVerifier::new(s.expose(ExposeWitness::for_verifier()).as_bytes())?
            }
            _ => unreachable!("Spec<Loaded> approve_token_file must be ApproveToken"),
        };
        let dummy_client_verifier = SingleVerifier::dummy()?;

        let mut clients_by_id = BTreeMap::new();
        for (name, c) in loaded.clients {
            let secret_verifier = match c.client_secret_file {
                LoadedSecret::OAuthClientSecret(s) => {
                    SingleVerifier::new(s.expose(ExposeWitness::for_verifier()).as_bytes())?
                }
                _ => unreachable!("Spec<Loaded> client_secret_file must be OAuthClientSecret"),
            };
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

    /// Single canonical redirect builder enforcing Theorem O9: EVERY authorization response
    /// redirect (success `code` OR `error`) unconditionally appends exact `iss = public_base_url`.
    fn build_authorize_redirect(
        &self,
        redirect_uri: &ValidatedRedirectUri,
        params: &[(&str, &str)],
        state: Option<&str>,
    ) -> RedirectLocation {
        let mut url = redirect_uri.as_url().clone();
        {
            let mut pairs = url.query_pairs_mut();
            for &(k, v) in params {
                pairs.append_pair(k, v);
            }
            if let Some(s) = state {
                pairs.append_pair("state", s);
            }
            pairs.append_pair("iss", self.issuer());
        }
        RedirectLocation(url.into())
    }

    /// Validates an OAuth 2.1 `/authorize` request (Theorems O5, O6, O8, O9).
    ///
    /// - Unknown `client_id` or disallowed/invalid `redirect_uri` returns
    ///   [`AuthorizeError::Direct`] (MUST NOT redirect).
    /// - Any subsequent protocol error (`response_type`, PKCE `S256`, RFC 8707 `resource`,
    ///   `state`, `scope`) returns [`AuthorizeError::Redirect`] with a redirect URL that
    ///   already includes `error`, `error_description`, optional `state`, and mandatory `iss`.
    pub fn parse_authorize(
        &self,
        params: &AuthorizeParams,
    ) -> Result<PendingAuthorize, AuthorizeError> {
        let raw_client_id = params
            .client_id
            .as_deref()
            .ok_or_else(|| AuthorizeError::Direct {
                error: "invalid_request",
                description: "missing client_id".to_owned(),
            })?;
        let client_id =
            ClientId::new(raw_client_id.to_owned()).map_err(|_| AuthorizeError::Direct {
                error: "invalid_request",
                description: "invalid client_id".to_owned(),
            })?;
        let client = self
            .clients_by_id
            .get(&client_id)
            .ok_or_else(|| AuthorizeError::Direct {
                error: "invalid_request",
                description: "unknown client_id".to_owned(),
            })?;

        let raw_redirect =
            params
                .redirect_uri
                .as_deref()
                .ok_or_else(|| AuthorizeError::Direct {
                    error: "invalid_request",
                    description: "missing redirect_uri".to_owned(),
                })?;
        let redirect_uri = client
            .redirect_uri_prefixes
            .iter()
            .find_map(|prefix| prefix.matches(raw_redirect).ok())
            .ok_or_else(|| AuthorizeError::Direct {
                error: "invalid_request",
                description: "redirect_uri is not allowed for this client".to_owned(),
            })?;

        let redirect_err = |error: &'static str, description: &str, state: Option<&str>| {
            AuthorizeError::Redirect {
                error,
                description: description.to_owned(),
                redirect_url: self.build_authorize_redirect(
                    &redirect_uri,
                    &[("error", error), ("error_description", description)],
                    state,
                ),
            }
        };

        // Validate `state` before echoing it into any redirect URL.
        let state = match params.state.as_deref() {
            Some(s) => {
                if s.len() > MAX_STATE_BYTES || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    return Err(redirect_err(
                        "invalid_request",
                        "invalid state parameter",
                        None,
                    ));
                }
                Some(s.to_owned())
            }
            None => None,
        };
        let state_ref = state.as_deref();

        match params.response_type.as_deref() {
            Some("code") => {}
            None => {
                return Err(redirect_err(
                    "invalid_request",
                    "missing response_type",
                    state_ref,
                ));
            }
            Some(_) => {
                return Err(redirect_err(
                    "unsupported_response_type",
                    "only response_type=code is supported",
                    state_ref,
                ));
            }
        }

        let code_challenge = CodeChallenge::parse(
            params.code_challenge_method.as_deref(),
            params.code_challenge.as_deref(),
        )
        .map_err(|e| redirect_err("invalid_request", &e.to_string(), state_ref))?;

        let endpoint = self
            .resolve_authorize_endpoint(client, params.resource.as_deref())
            .map_err(|desc| redirect_err("invalid_target", desc, state_ref))?;

        let scope = match params.scope.as_deref() {
            Some(s) => {
                if s.len() > MAX_SCOPE_BYTES || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    return Err(redirect_err(
                        "invalid_scope",
                        "invalid scope parameter",
                        state_ref,
                    ));
                }
                Some(s.to_owned())
            }
            None => None,
        };

        Ok(PendingAuthorize {
            client_name: client.name.clone(),
            client_id: client.client_id.clone(),
            endpoint: endpoint.name.clone(),
            resource: endpoint.resource.clone(),
            redirect_uri,
            code_challenge,
            state,
            scope,
        })
    }

    fn resolve_authorize_endpoint<'a>(
        &'a self,
        client: &RegisteredClient,
        raw_resource: Option<&str>,
    ) -> Result<&'a RegisteredEndpoint, &'static str> {
        if let Some(raw) = raw_resource {
            let canon =
                CanonicalResource::parse(raw).map_err(|_| "invalid RFC 8707 resource parameter")?;
            let ep = self
                .endpoints
                .values()
                .find(|ep| ep.resource == canon)
                .ok_or("unknown resource target")?;
            if !ep.allowed_clients.contains(&client.name) {
                return Err("client is not permitted for the requested resource");
            }
            return Ok(ep);
        }

        let mut permitted = self
            .endpoints
            .values()
            .filter(|ep| ep.allowed_clients.contains(&client.name));
        let Some(first) = permitted.next() else {
            return Err("client has no permitted endpoints");
        };
        if permitted.next().is_some() {
            return Err("resource parameter is required when client has multiple endpoints");
        }
        Ok(first)
    }

    /// Constant-time verification of `approve_token` minting the unforgeable [`ApproveProof`]
    /// capability required by [`AuthServer::approve`] (Theorem O3).
    pub fn verify_approver(&self, candidate_token: &str) -> Result<ApproveProof, ApproveError> {
        if self.approve_verifier.verify(candidate_token.as_bytes()) {
            Ok(ApproveProof { _private: () })
        } else {
            Err(ApproveError::InvalidToken)
        }
    }

    /// Issues a single-use bounded authorization code and returns the redirect URL containing
    /// `code`, optional `state`, and mandatory RFC 9207 `iss` (Theorems O3, O7, O9).
    pub fn approve(
        &self,
        pending: &PendingAuthorize,
        proof: &ApproveProof,
    ) -> Result<RedirectLocation, ApproveError> {
        self.approve_at(pending, proof, unix_now())
    }

    pub(crate) fn approve_at(
        &self,
        pending: &PendingAuthorize,
        _proof: &ApproveProof,
        now_unix: u64,
    ) -> Result<RedirectLocation, ApproveError> {
        let record = AuthCodeRecord {
            client_name: pending.client_name.clone(),
            client_id: pending.client_id.clone(),
            endpoint: pending.endpoint.clone(),
            resource: pending.resource.clone(),
            redirect_uri: pending.redirect_uri.raw().to_owned(),
            code_challenge: pending.code_challenge.clone(),
            expires_at: 0,
        };
        let code = self
            .codes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .issue(record, now_unix)
            .map_err(|e| ApproveError::Entropy(e.to_string()))?;

        Ok(self.build_authorize_redirect(
            &pending.redirect_uri,
            &[("code", code.as_str())],
            pending.state.as_deref(),
        ))
    }

    /// Builds an `access_denied` error redirect URL with optional `state` and mandatory
    /// RFC 9207 `iss` when the operator declines authorization (Theorem O9).
    pub fn deny(&self, pending: &PendingAuthorize) -> RedirectLocation {
        self.build_authorize_redirect(
            &pending.redirect_uri,
            &[
                ("error", "access_denied"),
                ("error_description", "authorization denied by operator"),
            ],
            pending.state.as_deref(),
        )
    }

    fn take_code(&self, code: &str, now_unix: u64) -> Result<AuthCodeRecord, CodeTakeError> {
        self.codes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take(code, now_unix)
    }

    /// Executes OAuth 2.1 `POST /token` (`authorization_code` and `refresh_token` grants)
    /// with dual client auth (`client_secret_basic` / `client_secret_post`), unconditional
    /// single-use code consumption, PKCE `S256` verification, and RFC 8707 audience binding
    /// (Theorems O4, O5, O6, O7, O11).
    pub fn exchange_token(&self, req: TokenRequest) -> Result<TokenResponse, TokenError> {
        self.exchange_token_at(req, unix_now())
    }

    pub(crate) fn exchange_token_at(
        &self,
        req: TokenRequest,
        now_unix: u64,
    ) -> Result<TokenResponse, TokenError> {
        // Theorem O7: Unconditionally burn any presented authorization code on EVERY
        // authorization_code attempt before any check can fail, making replay or brute-force
        // impossible even on invalid_client / PKCE / redirect_uri / resource failures.
        let consumed_code = if req.grant_type.as_deref() == Some("authorization_code") {
            req.code
                .as_deref()
                .filter(|c| !c.is_empty())
                .map(|c| self.take_code(c, now_unix))
        } else {
            None
        };

        let client = self.authenticate_token_client(&req)?;

        match req.grant_type.as_deref() {
            Some("authorization_code") => {
                self.exchange_authorization_code(client, &req, consumed_code, now_unix)
            }
            Some("refresh_token") => self.exchange_refresh_token(client, &req, now_unix),
            None => Err(TokenError::InvalidRequest {
                description: "missing grant_type",
            }),
            Some(_) => Err(TokenError::UnsupportedGrantType {
                description: "supported grant types: authorization_code, refresh_token",
            }),
        }
    }

    fn authenticate_token_client(
        &self,
        req: &TokenRequest,
    ) -> Result<&RegisteredClient, TokenError> {
        match (
            req.authorization_header.as_deref(),
            req.client_secret.as_deref(),
        ) {
            // RFC 6749 §2.3: client MUST NOT use more than one authentication method.
            (Some(_), Some(_)) => Err(TokenError::InvalidRequest {
                description: "multiple client authentication methods provided",
            }),
            (Some(auth_hdr), None) => {
                let creds = parse_basic_auth(auth_hdr).ok_or(TokenError::InvalidClient {
                    description: "invalid HTTP Basic client credentials",
                    used_basic_auth: true,
                })?;

                // If body also contains client_id, it must match Basic client_id.
                if let Some(body_cid) = req.client_id.as_deref()
                    && body_cid != creds.decoded_id.as_str()
                    && body_cid != creds.raw_id.as_str()
                {
                    return Err(TokenError::InvalidRequest {
                        description: "client_id in body does not match Basic auth client_id",
                    });
                }

                // Prefer RFC 6749 §2.3.1 form-decoded pair; allow raw Basic pair fallback if
                // encoding differs (e.g. standard base64 secret sent via curl -u).
                let client = self
                    .clients_by_id
                    .get(creds.decoded_id.as_str())
                    .or_else(|| self.clients_by_id.get(creds.raw_id.as_str()));

                let verified = match client {
                    Some(c) => {
                        let dec_ok = c.secret_verifier.verify(creds.decoded_secret.as_bytes());
                        let raw_ok = if creds.raw_secret.as_str() != creds.decoded_secret.as_str() {
                            c.secret_verifier.verify(creds.raw_secret.as_bytes())
                        } else {
                            false
                        };
                        dec_ok || raw_ok
                    }
                    None => {
                        let _ = self
                            .dummy_client_verifier
                            .verify(creds.decoded_secret.as_bytes());
                        false
                    }
                };

                if verified {
                    Ok(client.expect("verified implies registered client"))
                } else {
                    Err(TokenError::InvalidClient {
                        description: "invalid client credentials",
                        used_basic_auth: true,
                    })
                }
            }
            (None, Some(secret)) => {
                let cid = req.client_id.as_deref().filter(|s| !s.is_empty()).ok_or(
                    TokenError::InvalidClient {
                        description: "missing client_id",
                        used_basic_auth: false,
                    },
                )?;
                let client = self.clients_by_id.get(cid);
                let verified = match client {
                    Some(c) => c.secret_verifier.verify(secret.as_bytes()),
                    None => {
                        let _ = self.dummy_client_verifier.verify(secret.as_bytes());
                        false
                    }
                };
                if verified {
                    Ok(client.expect("verified implies registered client"))
                } else {
                    Err(TokenError::InvalidClient {
                        description: "invalid client credentials",
                        used_basic_auth: false,
                    })
                }
            }
            (None, None) => Err(TokenError::InvalidClient {
                description: "missing client authentication",
                used_basic_auth: false,
            }),
        }
    }

    fn exchange_authorization_code(
        &self,
        client: &RegisteredClient,
        req: &TokenRequest,
        consumed_code: Option<Result<AuthCodeRecord, CodeTakeError>>,
        now_unix: u64,
    ) -> Result<TokenResponse, TokenError> {
        let code_res = consumed_code.ok_or(TokenError::InvalidRequest {
            description: "missing code",
        })?;
        let redirect_uri = req
            .redirect_uri
            .as_deref()
            .ok_or(TokenError::InvalidRequest {
                description: "missing redirect_uri",
            })?;
        let code_verifier = req
            .code_verifier
            .as_deref()
            .ok_or(TokenError::InvalidRequest {
                description: "missing code_verifier",
            })?;

        let record = code_res.map_err(|_| TokenError::InvalidGrant {
            description: "invalid, expired, or already-used authorization code",
        })?;

        if record.client_id != client.client_id {
            return Err(TokenError::InvalidGrant {
                description: "authorization code was issued to another client",
            });
        }
        if record.redirect_uri != redirect_uri {
            return Err(TokenError::InvalidGrant {
                description: "redirect_uri mismatch",
            });
        }
        if let Some(raw_res) = req.resource.as_deref() {
            let requested =
                CanonicalResource::parse(raw_res).map_err(|_| TokenError::InvalidTarget {
                    description: "invalid RFC 8707 resource parameter",
                })?;
            if requested != record.resource {
                return Err(TokenError::InvalidTarget {
                    description: "resource does not match authorized target",
                });
            }
        }
        if !record.code_challenge.verify_verifier(code_verifier) {
            return Err(TokenError::InvalidGrant {
                description: "PKCE code_verifier verification failed",
            });
        }
        let ep = self
            .endpoints
            .get(&record.endpoint)
            .filter(|ep| {
                ep.resource == record.resource && ep.allowed_clients.contains(&client.name)
            })
            .ok_or(TokenError::InvalidTarget {
                description: "client is no longer authorized for this resource",
            })?;

        Ok(self.mint_token_pair(&client.client_id, &ep.resource, now_unix))
    }

    fn exchange_refresh_token(
        &self,
        client: &RegisteredClient,
        req: &TokenRequest,
        now_unix: u64,
    ) -> Result<TokenResponse, TokenError> {
        let raw_rt = req
            .refresh_token
            .as_deref()
            .ok_or(TokenError::InvalidRequest {
                description: "missing refresh_token",
            })?;

        let rt = token::verify::<RefreshTokenKind>(
            &self.signing_key,
            raw_rt,
            now_unix,
            self.refresh_token_ttl_secs,
        )
        .map_err(|_| TokenError::InvalidGrant {
            description: "invalid or expired refresh_token",
        })?;

        if rt.cid != client.client_id {
            return Err(TokenError::InvalidGrant {
                description: "refresh_token was issued to another client",
            });
        }

        if let Some(raw_res) = req.resource.as_deref() {
            let requested =
                CanonicalResource::parse(raw_res).map_err(|_| TokenError::InvalidTarget {
                    description: "invalid RFC 8707 resource parameter",
                })?;
            if requested != rt.aud {
                return Err(TokenError::InvalidTarget {
                    description: "resource does not match refresh_token audience",
                });
            }
        }

        let ep = self
            .endpoints
            .values()
            .find(|ep| ep.resource == rt.aud)
            .filter(|ep| ep.allowed_clients.contains(&client.name))
            .ok_or(TokenError::InvalidGrant {
                description: "client is no longer authorized for this endpoint",
            })?;

        Ok(self.mint_token_pair(&client.client_id, &ep.resource, now_unix))
    }

    fn mint_token_pair(
        &self,
        cid: &ClientId,
        aud: &CanonicalResource,
        now_unix: u64,
    ) -> TokenResponse {
        let access_token = token::mint::<AccessTokenKind>(
            &self.signing_key,
            cid,
            aud,
            now_unix,
            self.access_token_ttl_secs,
        );
        let refresh_token = token::mint::<RefreshTokenKind>(
            &self.signing_key,
            cid,
            aud,
            now_unix,
            self.refresh_token_ttl_secs,
        );
        TokenResponse {
            access_token,
            token_type: "Bearer",
            expires_in: self.access_token_ttl_secs,
            refresh_token,
        }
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

        let claims = token::verify::<AccessTokenKind>(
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

struct BasicCredentials {
    raw_id: Zeroizing<String>,
    raw_secret: Zeroizing<String>,
    decoded_id: Zeroizing<String>,
    decoded_secret: Zeroizing<String>,
}

fn form_urldecode_component(raw: &str) -> Zeroizing<String> {
    // RFC 6749 §2.3.1 uses application/x-www-form-urlencoded decoding ('+' -> ' ', %XX -> byte).
    let decoded = url::form_urlencoded::parse(format!("v={raw}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    Zeroizing::new(decoded)
}

fn parse_basic_auth(header: &str) -> Option<BasicCredentials> {
    let (scheme, rest) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let b64 = rest.trim_start_matches(' ');
    if b64.is_empty() || b64.bytes().any(|b| b.is_ascii_whitespace() || b < 0x21) {
        return None;
    }
    let decoded_bytes = Zeroizing::new(STANDARD.decode(b64).ok()?);
    let decoded_str = Zeroizing::new(String::from_utf8(decoded_bytes.to_vec()).ok()?);
    let (raw_id_s, raw_secret_s) = decoded_str.split_once(':')?;
    if raw_id_s.is_empty() || raw_secret_s.is_empty() {
        return None;
    }
    let decoded_id = form_urldecode_component(raw_id_s);
    let decoded_secret = form_urldecode_component(raw_secret_s);
    if decoded_id.is_empty() || decoded_secret.is_empty() {
        return None;
    }
    Some(BasicCredentials {
        raw_id: Zeroizing::new(raw_id_s.to_owned()),
        raw_secret: Zeroizing::new(raw_secret_s.to_owned()),
        decoded_id,
        decoded_secret,
    })
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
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
