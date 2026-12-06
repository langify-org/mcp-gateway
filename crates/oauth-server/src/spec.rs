use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::refined::{
    ClientId, ClientName, EndpointName, EndpointPath, MAX_EXPIRY_SECS, PublicBaseUrl,
    RedirectUriPrefix,
};
use crate::secret::{
    Approve, OAuthClient, Secret, SecretError, SigningKey, StaticBearer, read_secret_text_min,
    read_signing_key,
};

pub const DEFAULT_ACCESS_TOKEN_TTL_SECS: u64 = 3_600;
pub const DEFAULT_REFRESH_TOKEN_TTL_SECS: u64 = 30 * 86_400;

fn default_access_token_ttl_secs() -> u64 {
    DEFAULT_ACCESS_TOKEN_TTL_SECS
}
fn default_refresh_token_ttl_secs() -> u64 {
    DEFAULT_REFRESH_TOKEN_TTL_SECS
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("configuration validation failed: {0}")]
    Invalid(String),
    #[error("secret loading failed for {field}: {message}")]
    Secret { field: String, message: String },
}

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

pub(crate) fn ensure(cond: bool, msg: impl Into<String>) -> Result<(), ConfigError> {
    cond.then_some(())
        .ok_or_else(|| ConfigError::Invalid(msg.into()))
}

pub(crate) fn non_empty_path(p: &Path, field: &str) -> Result<(), ConfigError> {
    ensure(!p.as_os_str().is_empty(), format!("{field}: empty path"))
}

pub(crate) fn sec_err(field: impl Into<String>) -> impl FnOnce(SecretError) -> ConfigError {
    move |e| ConfigError::Secret {
        field: field.into(),
        message: e.to_string(),
    }
}

/// Phase marker indexing `Spec<P>` and `StaticGateSpec<P>`:
/// - [`Parsed`] (public) holds [`SecretPath`] references and supports offline validation.
/// - `Loaded` (`pub(crate)`) holds per-role in-memory zeroized secrets and cannot be named
///   externally, proving at compile time that secret roles can never be mixed.
pub trait Phase {
    type SigningKey: fmt::Debug;
    type ApproveToken: fmt::Debug;
    type ClientSecret: fmt::Debug;
    type StaticToken: fmt::Debug;
}

#[derive(Clone, Debug)]
pub struct Parsed;
impl Phase for Parsed {
    type SigningKey = SecretPath;
    type ApproveToken = SecretPath;
    type ClientSecret = SecretPath;
    type StaticToken = SecretPath;
}

#[derive(Debug)]
pub(crate) struct Loaded;
impl Phase for Loaded {
    type SigningKey = SigningKey;
    type ApproveToken = Secret<Approve>;
    type ClientSecret = Secret<OAuthClient>;
    type StaticToken = Secret<StaticBearer>;
}

/// File path to a secret (resolved against `$CREDENTIALS_DIRECTORY` when relative).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretPath(PathBuf);

impl SecretPath {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(path.into())
    }
    pub fn as_path(&self) -> &Path {
        &self.0
    }
    pub fn resolve(&self, creds_dir: Option<&Path>) -> PathBuf {
        match creds_dir {
            Some(dir) if self.0.is_relative() => dir.join(&self.0),
            _ => self.0.clone(),
        }
    }
}

/// Configuration for the downstream OAuth 2.1 Authorization Server (`AuthServer`).
#[derive(Debug, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(
        deserialize = "P::SigningKey: Deserialize<'de>, P::ApproveToken: Deserialize<'de>, P::ClientSecret: Deserialize<'de>"
    )
)]
pub struct Spec<P: Phase> {
    pub public_base_url: PublicBaseUrl,
    pub signing_key_file: P::SigningKey,
    pub approve_token_file: P::ApproveToken,
    #[serde(default = "default_access_token_ttl_secs")]
    pub access_token_ttl_secs: u64,
    #[serde(default = "default_refresh_token_ttl_secs")]
    pub refresh_token_ttl_secs: u64,
    pub clients: BTreeMap<ClientName, OAuthClientSpec<P>>,
    pub endpoints: BTreeMap<EndpointName, EndpointSpec>,
}

/// Registered OAuth 2.1 confidential client configuration.
#[derive(Debug, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "P::ClientSecret: Deserialize<'de>")
)]
pub struct OAuthClientSpec<P: Phase> {
    pub client_id: ClientId,
    pub client_secret_file: P::ClientSecret,
    pub redirect_uri_prefixes: Vec<RedirectUriPrefix>,
}

/// Protected MCP endpoint registration binding a canonical path to allowed clients.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointSpec {
    pub path: EndpointPath,
    pub clients: BTreeSet<ClientName>,
}

impl Spec<Parsed> {
    /// Offline schema and cross-reference validation (performs ZERO filesystem I/O).
    pub fn validate(&self) -> Result<(), ConfigError> {
        non_empty_path(self.signing_key_file.as_path(), "mcp.signing_key_file")?;
        non_empty_path(self.approve_token_file.as_path(), "mcp.approve_token_file")?;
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
        ensure(!self.clients.is_empty(), "mcp.clients must not be empty")?;
        ensure(
            !self.endpoints.is_empty(),
            "mcp.endpoints must not be empty",
        )?;

        let mut seen_client_ids = BTreeSet::new();
        for (name, client) in &self.clients {
            non_empty_path(
                client.client_secret_file.as_path(),
                &format!("mcp.clients.{name}.client_secret_file"),
            )?;
            ensure(
                !client.redirect_uri_prefixes.is_empty(),
                format!("mcp.clients.{name}.redirect_uri_prefixes must not be empty"),
            )?;
            ensure(
                seen_client_ids.insert(client.client_id.clone()),
                format!(
                    "mcp.clients.{name}: duplicate client_id '{}'",
                    client.client_id
                ),
            )?;
        }

        let mut seen_paths = BTreeSet::new();
        for (ep_name, ep) in &self.endpoints {
            ensure(
                !ep.clients.is_empty(),
                format!("mcp.endpoints.{ep_name}.clients must not be empty"),
            )?;
            for client_name in &ep.clients {
                ensure(
                    self.clients.contains_key(client_name),
                    format!("mcp.endpoints.{ep_name}: unknown client '{client_name}'"),
                )?;
            }
            ensure(
                seen_paths.insert(ep.path.clone()),
                format!("mcp.endpoints.{ep_name}: duplicate path '{}'", ep.path),
            )?;
        }

        Ok(())
    }

    /// Full pre-flight validation: runs offline `validate()` and loads every secret file
    /// (enforcing `>= 32` bytes), resolving relative paths against `creds_dir`.
    pub fn check_secret_files(&self, creds_dir: Option<&Path>) -> Result<(), ConfigError> {
        self.validate()?;
        let _ = load_auth_secrets(self, creds_dir)?;
        Ok(())
    }

    pub(crate) fn load(self, creds_dir: Option<&Path>) -> Result<Spec<Loaded>, ConfigError> {
        self.validate()?;
        load_auth_secrets(&self, creds_dir)
    }
}

fn load_auth_secrets(
    parsed: &Spec<Parsed>,
    creds_dir: Option<&Path>,
) -> Result<Spec<Loaded>, ConfigError> {
    let signing_key = read_signing_key(&parsed.signing_key_file, creds_dir)
        .map_err(sec_err("mcp.signing_key_file"))?;
    let approve_token = read_secret_text_min(&parsed.approve_token_file, creds_dir)
        .map_err(sec_err("mcp.approve_token_file"))?;

    let mut clients = BTreeMap::new();
    for (name, c) in &parsed.clients {
        let secret = read_secret_text_min(&c.client_secret_file, creds_dir)
            .map_err(sec_err(format!("mcp.clients.{name}.client_secret_file")))?;
        clients.insert(
            name.clone(),
            OAuthClientSpec {
                client_id: c.client_id.clone(),
                client_secret_file: Secret::new(secret),
                redirect_uri_prefixes: c.redirect_uri_prefixes.clone(),
            },
        );
    }

    Ok(Spec {
        public_base_url: parsed.public_base_url.clone(),
        signing_key_file: signing_key,
        approve_token_file: Secret::new(approve_token),
        access_token_ttl_secs: parsed.access_token_ttl_secs,
        refresh_token_ttl_secs: parsed.refresh_token_ttl_secs,
        clients,
        endpoints: parsed.endpoints.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_toml() -> &'static str {
        r#"
public_base_url = "https://mcp.example.com"
signing_key_file = "signing.key"
approve_token_file = "approve.token"
access_token_ttl_secs = 3600
refresh_token_ttl_secs = 2592000

[clients.example]
client_id = "my-mcp-client"
client_secret_file = "client.secret"
redirect_uri_prefixes = ["https://client.example.com/oauth/callback"]

[endpoints.default]
path = "/mcp"
clients = ["example"]
"#
    }

    #[test]
    fn spec_offline_validation_and_full_secret_check() {
        let parsed: Spec<Parsed> = toml::from_str(valid_toml()).unwrap();
        // Offline validate succeeds even when secret files do not exist
        parsed.validate().unwrap();

        // Full check fails when files are missing
        assert!(parsed.check_secret_files(None).is_err());

        // Populate >= 32 byte secret files in temp CREDENTIALS_DIRECTORY
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("signing.key"), "s".repeat(32)).unwrap();
        std::fs::write(tmp.path().join("approve.token"), "a".repeat(32)).unwrap();
        std::fs::write(tmp.path().join("client.secret"), "c".repeat(32)).unwrap();
        parsed.check_secret_files(Some(tmp.path())).unwrap();

        // Short secret (< 32 bytes) rejected on full check
        std::fs::write(tmp.path().join("approve.token"), "too-short").unwrap();
        assert!(matches!(
            parsed.check_secret_files(Some(tmp.path())),
            Err(ConfigError::Secret { field, .. }) if field == "mcp.approve_token_file"
        ));
    }

    #[test]
    fn spec_validate_rejects_duplicates_unknown_clients_and_bad_ttls() {
        // Duplicate client_id across two client keys
        let dup_cid = r#"
public_base_url = "https://mcp.example.com"
signing_key_file = "s"
approve_token_file = "a"

[clients.a]
client_id = "same-id"
client_secret_file = "c1"
redirect_uri_prefixes = ["https://a.example.com/cb"]

[clients.b]
client_id = "same-id"
client_secret_file = "c2"
redirect_uri_prefixes = ["https://b.example.com/cb"]

[endpoints.default]
path = "/mcp"
clients = ["a"]
"#;
        let parsed: Spec<Parsed> = toml::from_str(dup_cid).unwrap();
        assert!(parsed.validate().is_err());

        // Unknown client referenced by endpoint
        let unknown_client = r#"
public_base_url = "https://mcp.example.com"
signing_key_file = "s"
approve_token_file = "a"

[clients.a]
client_id = "id-a"
client_secret_file = "c1"
redirect_uri_prefixes = ["https://a.example.com/cb"]

[endpoints.default]
path = "/mcp"
clients = ["ghost"]
"#;
        let parsed: Spec<Parsed> = toml::from_str(unknown_client).unwrap();
        assert!(parsed.validate().is_err());

        // Duplicate endpoint path
        let dup_ep = r#"
public_base_url = "https://mcp.example.com"
signing_key_file = "s"
approve_token_file = "a"

[clients.a]
client_id = "id-a"
client_secret_file = "c1"
redirect_uri_prefixes = ["https://a.example.com/cb"]

[endpoints.e1]
path = "/mcp"
clients = ["a"]

[endpoints.e2]
path = "/mcp"
clients = ["a"]
"#;
        let parsed: Spec<Parsed> = toml::from_str(dup_ep).unwrap();
        assert!(parsed.validate().is_err());

        // refresh_token_ttl_secs < access_token_ttl_secs
        let bad_ttl = r#"
public_base_url = "https://mcp.example.com"
signing_key_file = "s"
approve_token_file = "a"
access_token_ttl_secs = 3600
refresh_token_ttl_secs = 1800

[clients.a]
client_id = "id-a"
client_secret_file = "c1"
redirect_uri_prefixes = ["https://a.example.com/cb"]

[endpoints.default]
path = "/mcp"
clients = ["a"]
"#;
        let parsed: Spec<Parsed> = toml::from_str(bad_ttl).unwrap();
        assert!(parsed.validate().is_err());
    }
}
