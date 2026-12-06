//! Public request, response, and error types for [`super::AuthServer`].

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::capability::RedirectLocation;

/// Raw OAuth 2.1 `/authorize` query parameters.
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
    /// Parses `application/x-www-form-urlencoded` query bytes, rejecting duplicate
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

/// Error returned by [`super::AuthServer::begin_authorize`].
///
/// Split structurally so unvalidated `client_id` or `redirect_uri` failures NEVER produce
/// a redirect URL, while post-validation protocol errors ALWAYS include an RFC 9207 `iss`-tagged
/// [`RedirectLocation`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthorizeError {
    /// `client_id` or `redirect_uri` failed validation — Layer 2 MUST return `400` directly
    /// and MUST NOT redirect.
    #[error("{error}: {description}")]
    Direct {
        error: &'static str,
        description: String,
    },
    /// `client_id` and `redirect_uri` passed validation — Layer 2 SHOULD redirect `303` to
    /// `redirect_url` (which carries `error`, `error_description`, optional `state`, and
    /// mandatory RFC 9207 `iss`).
    #[error("{error}: {description}")]
    Redirect {
        error: &'static str,
        description: String,
        redirect_url: RedirectLocation,
    },
    /// Internal CSPRNG failure when generating `flow_id` / `flow_nonce`.
    #[error("CSPRNG failure: {0}")]
    Entropy(String),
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
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    #[must_use]
    pub fn with_authorization_header(mut self, v: impl Into<String>) -> Self {
        self.authorization_header = Some(v.into());
        self
    }
    #[must_use]
    pub fn with_grant_type(mut self, v: impl Into<String>) -> Self {
        self.grant_type = Some(v.into());
        self
    }
    #[must_use]
    pub fn with_code(mut self, v: impl Into<String>) -> Self {
        self.code = Some(v.into());
        self
    }
    #[must_use]
    pub fn with_redirect_uri(mut self, v: impl Into<String>) -> Self {
        self.redirect_uri = Some(v.into());
        self
    }
    #[must_use]
    pub fn with_code_verifier(mut self, v: impl Into<String>) -> Self {
        self.code_verifier = Some(v.into());
        self
    }
    #[must_use]
    pub fn with_refresh_token(mut self, v: impl Into<String>) -> Self {
        self.refresh_token = Some(v.into());
        self
    }
    #[must_use]
    pub fn with_resource(mut self, v: impl Into<String>) -> Self {
        self.resource = Some(v.into());
        self
    }
    #[must_use]
    pub fn with_client_id(mut self, v: impl Into<String>) -> Self {
        self.client_id = Some(v.into());
        self
    }
    #[must_use]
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

    #[must_use]
    pub fn access_token(&self) -> &str {
        self.access_token.as_str()
    }
    #[must_use]
    pub fn token_type(&self) -> &'static str {
        self.token_type
    }
    #[must_use]
    pub fn expires_in(&self) -> u64 {
        self.expires_in
    }
    #[must_use]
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

/// Error returned by [`super::AuthServer::exchange_token`].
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
    #[error("server_error: {description}")]
    ServerError { description: String },
}

impl TokenError {
    #[must_use]
    pub fn status_code(&self) -> u16 {
        match self {
            Self::InvalidClient { .. } => 401,
            Self::InvalidRequest { .. }
            | Self::InvalidGrant { .. }
            | Self::UnsupportedGrantType { .. }
            | Self::InvalidTarget { .. } => 400,
            Self::ServerError { .. } => 500,
        }
    }

    #[must_use]
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidClient { .. } => "invalid_client",
            Self::InvalidRequest { .. } => "invalid_request",
            Self::InvalidGrant { .. } => "invalid_grant",
            Self::UnsupportedGrantType { .. } => "unsupported_grant_type",
            Self::InvalidTarget { .. } => "invalid_target",
            Self::ServerError { .. } => "server_error",
        }
    }

    #[must_use]
    pub fn error_description(&self) -> &str {
        match self {
            Self::InvalidClient { description, .. }
            | Self::InvalidRequest { description }
            | Self::InvalidGrant { description }
            | Self::UnsupportedGrantType { description }
            | Self::InvalidTarget { description } => description,
            Self::ServerError { description } => description.as_str(),
        }
    }

    /// RFC 6749 §5.2: if HTTP Basic client authentication failed, `401` responses MUST
    /// carry `WWW-Authenticate: Basic`.
    #[must_use]
    pub fn www_authenticate_header(&self) -> Option<&'static str> {
        match self {
            Self::InvalidClient {
                used_basic_auth: true,
                ..
            } => Some("Basic realm=\"oauth\""),
            _ => None,
        }
    }

    #[must_use]
    pub fn to_json_body(&self) -> OAuthErrorBody {
        OAuthErrorBody {
            error: self.error_code().to_owned(),
            error_description: self.error_description().to_owned(),
        }
    }
}

/// Error returned by [`super::AuthServer::verify_bearer`] /
/// [`super::AuthServer::verify_authorization_header`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BearerError {
    #[error("missing bearer token")]
    MissingToken,
    #[error("malformed authorization header")]
    MalformedHeader,
    #[error("invalid or expired access token")]
    InvalidToken,
    #[error("token has been revoked")]
    Revoked,
    #[error("token audience or endpoint does not match target endpoint")]
    AudienceMismatch,
    #[error("client is not authorized for target endpoint")]
    ClientNotAuthorized,
    #[error("unknown endpoint")]
    UnknownEndpoint,
}

/// Error returned by operator authentication methods on [`super::AuthServer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OperatorAuthError {
    #[error("invalid operator token")]
    InvalidToken,
    #[error("too many failed operator authentication attempts; retry after {retry_after_secs}s")]
    RateLimited { retry_after_secs: u64 },
    #[error("invalid operator session cookie")]
    InvalidSession,
    #[error("operator session has expired")]
    SessionExpired,
    #[error("operator session has been revoked")]
    SessionRevoked,
    #[error("operator authentication is required (allow_unauthenticated is false)")]
    AuthenticationRequired,
    #[error("operator token authentication is not configured")]
    TokenAuthDisabled,
}
