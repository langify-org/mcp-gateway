//! Configuration specs, local `Phase`/`Loaded` secret typestate, and offline/online validation.
//!
//! `Loaded` and all loaded secret types are strictly `pub(crate)` so secrets cannot be named
//! or constructed outside `gateway-auth`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use gateway_core::{ClientId, EndpointName, MAX_EXPIRY_SECS, Parsed, PublicBaseUrl, SecretPath};
use serde::Deserialize;

use crate::crypto::CryptoError;
use crate::secret::{
    OAuthClient, OperatorToken, Secret, SecretError, SigningKey, read_secret_text_min,
    read_signing_key,
};
use crate::uri::{EndpointPath, InboundRedirectUri};

/// Default stateless TV-Login `flow_token` lifetime in seconds (5 minutes, §2.2).
pub const DEFAULT_TV_LOGIN_TTL_SECS: u64 = 300;
/// Default access token lifetime in seconds (1 hour, §2.2).
pub const DEFAULT_ACCESS_TOKEN_TTL_SECS: u64 = 3_600;
/// Default refresh token sliding-window lifetime in seconds (30 days, §2.2).
pub const DEFAULT_REFRESH_TOKEN_TTL_SECS: u64 = 30 * 86_400;
/// Default absolute maximum grant lifetime in seconds (90 days, §2.2).
pub const DEFAULT_MAX_GRANT_LIFETIME_SECS: u64 = 90 * 86_400;

fn default_tv_login_ttl_secs() -> u64 {
    DEFAULT_TV_LOGIN_TTL_SECS
}
fn default_access_token_ttl_secs() -> u64 {
    DEFAULT_ACCESS_TOKEN_TTL_SECS
}
fn default_refresh_token_ttl_secs() -> u64 {
    DEFAULT_REFRESH_TOKEN_TTL_SECS
}
fn default_max_grant_lifetime_secs() -> u64 {
    DEFAULT_MAX_GRANT_LIFETIME_SECS
}

/// Configuration validation or secret-file loading error.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("configuration validation failed: {0}")]
    Invalid(String),
    #[error("secret loading failed for {field}: {message}")]
    Secret { field: String, message: String },
}

/// Startup initialization error for [`crate::AuthConfigSnapshot`], [`crate::AuthRuntimeState`],
/// and [`crate::AuthServer`].
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("CSPRNG initialization failed: {0}")]
    Entropy(String),
}

impl From<SecretError> for OpenError {
    fn from(e: SecretError) -> Self {
        Self::Entropy(e.to_string())
    }
}

impl From<CryptoError> for OpenError {
    fn from(e: CryptoError) -> Self {
        Self::Entropy(e.to_string())
    }
}

fn ensure(cond: bool, msg: impl Into<String>) -> Result<(), ConfigError> {
    cond.then_some(())
        .ok_or_else(|| ConfigError::Invalid(msg.into()))
}

fn sec_err(field: impl Into<String>) -> impl FnOnce(SecretError) -> ConfigError {
    move |e| ConfigError::Secret {
        field: field.into(),
        message: e.to_string(),
    }
}

/// Pillar-local phase trait indexing [`AuthSpec<P>`] and [`ClientSpec<P>`]:
/// - [`gateway_core::Parsed`] (public) holds [`SecretPath`] references for offline validation.
/// - `Loaded` (`pub(crate)`) holds distinct per-role zeroized secret types that cannot be
///   named outside `gateway-auth`.
pub trait Phase {
    type SigningKey: fmt::Debug;
    type OperatorToken: fmt::Debug;
    type ClientSecret: fmt::Debug;
}

impl Phase for Parsed {
    type SigningKey = SecretPath;
    type OperatorToken = SecretPath;
    type ClientSecret = SecretPath;
}

#[derive(Debug)]
pub(crate) struct Loaded;

impl Phase for Loaded {
    type SigningKey = SigningKey;
    type OperatorToken = Secret<OperatorToken>;
    type ClientSecret = Secret<OAuthClient>;
}

/// Phase-verified operator authentication configuration carried into `AuthConfigSnapshot`.
pub(crate) enum LoadedOperatorAuth {
    Authenticated {
        token: Secret<OperatorToken>,
    },
    UnauthenticatedDev {
        token: Option<Secret<OperatorToken>>,
    },
}

pub(crate) struct LoadedAuthSpec {
    pub(crate) public_base_url: PublicBaseUrl,
    pub(crate) signing_key: SigningKey,
    pub(crate) previous_signing_key: Option<SigningKey>,
    pub(crate) operator_auth: LoadedOperatorAuth,
    pub(crate) tv_login_ttl_secs: u64,
    pub(crate) access_token_ttl_secs: u64,
    pub(crate) refresh_token_ttl_secs: u64,
    pub(crate) max_grant_lifetime_secs: u64,
    pub(crate) clients: BTreeMap<ClientId, ClientSpec<Loaded>>,
    pub(crate) endpoints: BTreeMap<EndpointName, EndpointSpec>,
}

/// Configuration specification for `gateway-auth` (`AuthConfigSnapshot` / `AuthServer`).
#[derive(Debug, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(
        deserialize = "P::SigningKey: Deserialize<'de>, P::OperatorToken: Deserialize<'de>, P::ClientSecret: Deserialize<'de>"
    )
)]
pub struct AuthSpec<P: Phase> {
    pub public_base_url: PublicBaseUrl,
    pub signing_key_file: P::SigningKey,
    #[serde(default)]
    pub previous_signing_key_file: Option<P::SigningKey>,
    #[serde(default)]
    pub operator_token_file: Option<P::OperatorToken>,
    #[serde(default)]
    pub allow_unauthenticated: bool,
    #[serde(default = "default_tv_login_ttl_secs")]
    pub tv_login_ttl_secs: u64,
    #[serde(default = "default_access_token_ttl_secs")]
    pub access_token_ttl_secs: u64,
    #[serde(default = "default_refresh_token_ttl_secs")]
    pub refresh_token_ttl_secs: u64,
    #[serde(default = "default_max_grant_lifetime_secs")]
    pub max_grant_lifetime_secs: u64,
    pub clients: BTreeMap<ClientId, ClientSpec<P>>,
    pub endpoints: BTreeMap<EndpointName, EndpointSpec>,
}

/// Registered OAuth 2.1 confidential client configuration keyed by [`ClientId`].
#[derive(Debug, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "P::ClientSecret: Deserialize<'de>")
)]
pub struct ClientSpec<P: Phase> {
    pub client_secret_file: P::ClientSecret,
    pub redirect_uris: Vec<InboundRedirectUri>,
    #[serde(default)]
    pub revocation_epoch: u64,
}

/// Protected MCP endpoint registration binding a canonical [`EndpointPath`] to authorized clients
/// and optional per-client revocation epoch overrides.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointSpec {
    pub path: EndpointPath,
    pub clients: BTreeSet<ClientId>,
    #[serde(default)]
    pub client_revocation_epochs: BTreeMap<ClientId, u64>,
}

impl AuthSpec<Parsed> {
    /// Performs offline schema and cross-reference validation (ZERO filesystem I/O).
    pub fn validate(&self) -> Result<(), ConfigError> {
        ensure(
            self.allow_unauthenticated || self.operator_token_file.is_some(),
            "ui.operator_token_file is required unless ui.allow_unauthenticated = true",
        )?;
        ensure(
            (1..=MAX_EXPIRY_SECS).contains(&self.tv_login_ttl_secs),
            format!("mcp.tv_login_ttl_secs must be in 1..={MAX_EXPIRY_SECS}"),
        )?;
        ensure(
            (1..=MAX_EXPIRY_SECS).contains(&self.access_token_ttl_secs),
            format!("mcp.access_token_ttl_secs must be in 1..={MAX_EXPIRY_SECS}"),
        )?;
        ensure(
            (self.access_token_ttl_secs..=MAX_EXPIRY_SECS).contains(&self.refresh_token_ttl_secs),
            format!(
                "mcp.refresh_token_ttl_secs must be in {}..={MAX_EXPIRY_SECS}",
                self.access_token_ttl_secs
            ),
        )?;
        ensure(
            (self.refresh_token_ttl_secs..=MAX_EXPIRY_SECS).contains(&self.max_grant_lifetime_secs),
            format!(
                "mcp.max_grant_lifetime_secs must be in {}..={MAX_EXPIRY_SECS}",
                self.refresh_token_ttl_secs
            ),
        )?;
        ensure(!self.clients.is_empty(), "clients must not be empty")?;
        ensure(!self.endpoints.is_empty(), "endpoints must not be empty")?;

        for (cid, client) in &self.clients {
            ensure(
                !client.redirect_uris.is_empty(),
                format!("clients.{cid}.redirect_uris must not be empty"),
            )?;
        }

        let mut seen_paths = BTreeSet::new();
        for (ep_name, ep) in &self.endpoints {
            ensure(
                !ep.clients.is_empty(),
                format!("endpoints.{ep_name}.clients must not be empty"),
            )?;
            for cid in &ep.clients {
                ensure(
                    self.clients.contains_key(cid),
                    format!("endpoints.{ep_name}: unknown client '{cid}'"),
                )?;
            }
            for cid in ep.client_revocation_epochs.keys() {
                ensure(
                    self.clients.contains_key(cid),
                    format!("endpoints.{ep_name}.client_revocation_epochs: unknown client '{cid}'"),
                )?;
            }
            ensure(
                seen_paths.insert(ep.path.clone()),
                format!("endpoints.{ep_name}: duplicate path '{}'", ep.path),
            )?;
        }

        Ok(())
    }

    /// Returns all configured secret file paths with diagnostic field labels (for Layer 2
    /// `/nix/store/` offline checks).
    #[must_use]
    pub fn secret_paths(&self) -> Vec<(String, &SecretPath)> {
        let mut out = vec![("mcp.signing_key_file".to_owned(), &self.signing_key_file)];
        if let Some(prev) = &self.previous_signing_key_file {
            out.push(("mcp.previous_signing_key_file".to_owned(), prev));
        }
        if let Some(op) = &self.operator_token_file {
            out.push(("ui.operator_token_file".to_owned(), op));
        }
        for (cid, c) in &self.clients {
            out.push((
                format!("clients.{cid}.client_secret_file"),
                &c.client_secret_file,
            ));
        }
        out
    }

    /// Pre-flight check: runs offline [`Self::validate`] and verifies every configured secret
    /// file exists, is readable, and meets minimum length requirements (`>= 32` bytes).
    pub fn check_secret_files(&self, creds_dir: Option<&Path>) -> Result<(), ConfigError> {
        self.validate()?;
        let _ = load_secrets(self, creds_dir)?;
        Ok(())
    }

    pub(crate) fn load(self, creds_dir: Option<&Path>) -> Result<LoadedAuthSpec, ConfigError> {
        self.validate()?;
        load_secrets(&self, creds_dir)
    }
}

fn load_secrets(
    parsed: &AuthSpec<Parsed>,
    creds_dir: Option<&Path>,
) -> Result<LoadedAuthSpec, ConfigError> {
    let signing_key = read_signing_key(&parsed.signing_key_file, creds_dir)
        .map_err(sec_err("mcp.signing_key_file"))?;

    let previous_signing_key = match &parsed.previous_signing_key_file {
        Some(path) => Some(
            read_signing_key(path, creds_dir).map_err(sec_err("mcp.previous_signing_key_file"))?,
        ),
        None => None,
    };

    let operator_auth = if parsed.allow_unauthenticated {
        let token = match &parsed.operator_token_file {
            Some(path) => Some(Secret::new(
                read_secret_text_min(path, creds_dir).map_err(sec_err("ui.operator_token_file"))?,
            )),
            None => None,
        };
        LoadedOperatorAuth::UnauthenticatedDev { token }
    } else {
        let path = parsed
            .operator_token_file
            .as_ref()
            .ok_or_else(|| ConfigError::Invalid("missing ui.operator_token_file".to_owned()))?;
        let token = Secret::new(
            read_secret_text_min(path, creds_dir).map_err(sec_err("ui.operator_token_file"))?,
        );
        LoadedOperatorAuth::Authenticated { token }
    };

    let mut clients = BTreeMap::new();
    for (cid, c) in &parsed.clients {
        let secret = read_secret_text_min(&c.client_secret_file, creds_dir)
            .map_err(sec_err(format!("clients.{cid}.client_secret_file")))?;
        clients.insert(
            cid.clone(),
            ClientSpec {
                client_secret_file: Secret::new(secret),
                redirect_uris: c.redirect_uris.clone(),
                revocation_epoch: c.revocation_epoch,
            },
        );
    }

    Ok(LoadedAuthSpec {
        public_base_url: parsed.public_base_url.clone(),
        signing_key,
        previous_signing_key,
        operator_auth,
        tv_login_ttl_secs: parsed.tv_login_ttl_secs,
        access_token_ttl_secs: parsed.access_token_ttl_secs,
        refresh_token_ttl_secs: parsed.refresh_token_ttl_secs,
        max_grant_lifetime_secs: parsed.max_grant_lifetime_secs,
        clients,
        endpoints: parsed.endpoints.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_toml() -> &'static str {
        r#"
public_base_url = "https://mcp.example.com"
signing_key_file = "signing.key"
previous_signing_key_file = "signing.prev.key"
operator_token_file = "operator.token"
tv_login_ttl_secs = 300
access_token_ttl_secs = 3600
refresh_token_ttl_secs = 2592000
max_grant_lifetime_secs = 7776000

[clients.assistant]
client_secret_file = "client.secret"
redirect_uris = ["https://client.example.com/oauth/callback", "http://127.0.0.1/cb"]
revocation_epoch = 1

[endpoints.work]
path = "/mcp/work"
clients = ["assistant"]
client_revocation_epochs = { assistant = 2 }
"#
    }

    #[test]
    fn offline_validation_and_secret_file_checks() {
        let parsed: AuthSpec<Parsed> = toml::from_str(sample_toml()).unwrap();
        parsed.validate().unwrap();
        assert_eq!(parsed.secret_paths().len(), 4);

        // Missing files fail online check
        assert!(parsed.check_secret_files(None).is_err());

        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("signing.key"), "s".repeat(32)).unwrap();
        std::fs::write(tmp.path().join("signing.prev.key"), "p".repeat(32)).unwrap();
        std::fs::write(tmp.path().join("operator.token"), "o".repeat(32)).unwrap();
        std::fs::write(tmp.path().join("client.secret"), "c".repeat(32)).unwrap();
        parsed.check_secret_files(Some(tmp.path())).unwrap();

        // Short operator_token rejected
        std::fs::write(tmp.path().join("operator.token"), "short").unwrap();
        assert!(matches!(
            parsed.check_secret_files(Some(tmp.path())),
            Err(ConfigError::Secret { field, .. }) if field == "ui.operator_token_file"
        ));
    }

    #[test]
    fn validate_rejects_missing_operator_token_bad_ttls_and_unknown_clients() {
        // Missing operator_token_file when allow_unauthenticated = false
        let no_op = r#"
public_base_url = "https://mcp.example.com"
signing_key_file = "signing.key"

[clients.assistant]
client_secret_file = "client.secret"
redirect_uris = ["https://client.example.com/cb"]

[endpoints.work]
path = "/mcp"
clients = ["assistant"]
"#;
        let parsed: AuthSpec<Parsed> = toml::from_str(no_op).unwrap();
        assert!(parsed.validate().is_err());

        // Allowed when allow_unauthenticated = true
        let dev_no_op = format!("allow_unauthenticated = true\n{no_op}");
        let parsed_dev: AuthSpec<Parsed> = toml::from_str(&dev_no_op).unwrap();
        parsed_dev.validate().unwrap();

        // Unknown client in client_revocation_epochs
        let bad_rev = r#"
public_base_url = "https://mcp.example.com"
signing_key_file = "signing.key"
operator_token_file = "operator.token"

[clients.assistant]
client_secret_file = "client.secret"
redirect_uris = ["https://client.example.com/cb"]

[endpoints.work]
path = "/mcp"
clients = ["assistant"]
client_revocation_epochs = { ghost = 1 }
"#;
        let parsed_rev: AuthSpec<Parsed> = toml::from_str(bad_rev).unwrap();
        assert!(parsed_rev.validate().is_err());

        // max_grant_lifetime_secs < refresh_token_ttl_secs
        let bad_life = r#"
public_base_url = "https://mcp.example.com"
signing_key_file = "signing.key"
operator_token_file = "operator.token"
access_token_ttl_secs = 3600
refresh_token_ttl_secs = 86400
max_grant_lifetime_secs = 7200

[clients.assistant]
client_secret_file = "client.secret"
redirect_uris = ["https://client.example.com/cb"]

[endpoints.work]
path = "/mcp"
clients = ["assistant"]
"#;
        let parsed_life: AuthSpec<Parsed> = toml::from_str(bad_life).unwrap();
        assert!(parsed_life.validate().is_err());
    }
}
