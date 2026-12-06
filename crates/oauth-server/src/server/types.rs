use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

#[cfg(doc)]
use super::AuthServer;
use crate::pkce::{CodeChallenge, PKCE_METHOD_S256};
use crate::refined::{CanonicalResource, ClientId, ClientName, EndpointName, ValidatedRedirectUri};

/// Unforgeable, `!Clone`, `!Copy` capability minted exclusively by
/// [`AuthServer::verify_approver`] via constant-time verification of `approve_token`
/// (Theorem O3). Required to invoke [`AuthServer::approve`].
pub struct ApproveProof {
    _private: (),
}

impl ApproveProof {
    pub(super) fn new() -> Self {
        Self { _private: () }
    }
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
    pub(super) fn new(url: String) -> Self {
        Self(url)
    }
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
        let mut seen: BTreeSet<&'static str> = BTreeSet::new();
        for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
            let (canonical_key, slot) = match k.as_ref() {
                "response_type" => ("response_type", &mut out.response_type),
                "client_id" => ("client_id", &mut out.client_id),
                "redirect_uri" => ("redirect_uri", &mut out.redirect_uri),
                "code_challenge" => ("code_challenge", &mut out.code_challenge),
                "code_challenge_method" => {
                    ("code_challenge_method", &mut out.code_challenge_method)
                }
                "state" => ("state", &mut out.state),
                "resource" => ("resource", &mut out.resource),
                "scope" => ("scope", &mut out.scope),
                _ => continue,
            };
            if !seen.insert(canonical_key) {
                return Err(AuthorizeError::Direct {
                    error: "invalid_request",
                    description: format!("duplicate parameter '{canonical_key}'"),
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
    pub(super) client_name: ClientName,
    pub(super) client_id: ClientId,
    pub(super) endpoint: EndpointName,
    pub(super) resource: CanonicalResource,
    pub(super) redirect_uri: ValidatedRedirectUri,
    pub(super) code_challenge: CodeChallenge,
    pub(super) state: Option<String>,
    pub(super) scope: Option<String>,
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
        let mut seen: BTreeSet<&'static str> = BTreeSet::new();
        for (k, v) in url::form_urlencoded::parse(form_body) {
            let (canonical_key, slot) = match k.as_ref() {
                "grant_type" => ("grant_type", &mut req.grant_type),
                "code" => ("code", &mut req.code),
                "redirect_uri" => ("redirect_uri", &mut req.redirect_uri),
                "code_verifier" => ("code_verifier", &mut req.code_verifier),
                "refresh_token" => ("refresh_token", &mut req.refresh_token),
                "resource" => ("resource", &mut req.resource),
                "client_id" => ("client_id", &mut req.client_id),
                "client_secret" => ("client_secret", &mut req.client_secret),
                _ => continue,
            };
            if !seen.insert(canonical_key) {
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
    pub(super) fn new(
        access_token: Zeroizing<String>,
        expires_in: u64,
        refresh_token: Zeroizing<String>,
    ) -> Self {
        Self {
            access_token,
            token_type: "Bearer",
            expires_in,
            refresh_token,
        }
    }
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
    pub(super) client_name: ClientName,
    pub(super) client_id: ClientId,
    pub(super) endpoint: EndpointName,
    pub(super) resource: CanonicalResource,
    pub(super) expires_at: u64,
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
