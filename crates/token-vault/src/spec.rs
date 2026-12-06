use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

use http::header::{AUTHORIZATION, HeaderName, HeaderValue};
use serde::{Deserialize, Deserializer, Serialize};

use crate::refined::{
    CleanPath, CredentialId, OutboundUrl, PublicBaseUrl, RedirectUrl, RoutePrefix, canonical_sha256,
};
use crate::secret::{
    OAuthClient, Operator, Secret, SecretError, Static, VaultKey, parse_vault_key,
    read_secret_file, read_secret_text,
};

const MIN_TOKEN_BYTES: usize = 32;
pub(crate) const RESERVED_AUTH_PARAMS: &[&str] = &[
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "code_challenge",
    "code_challenge_method",
    "scope",
    "resource",
];
const FORBIDDEN_INJECT_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("configuration validation failed: {0}")]
    Invalid(String),
    #[error("secret loading failed for {field}: {message}")]
    Secret { field: String, message: String },
}

fn ensure(cond: bool, msg: impl Into<String>) -> Result<(), ConfigError> {
    cond.then_some(())
        .ok_or_else(|| ConfigError::Invalid(msg.into()))
}
fn non_empty_path(p: &Path, field: &str) -> Result<(), ConfigError> {
    ensure(!p.as_os_str().is_empty(), format!("{field}: empty path"))
}
fn sec_err(field: impl Into<String>) -> impl FnOnce(SecretError) -> ConfigError {
    move |e| ConfigError::Secret {
        field: field.into(),
        message: e.to_string(),
    }
}

/// Phase marker indexing `Spec<P>` (`Parsed` holds paths; `Loaded` holds typed in-memory secrets).
pub trait Phase {
    type VaultKey: fmt::Debug;
    type OperatorToken: fmt::Debug;
    type StaticToken: fmt::Debug;
    type OAuthClientSecret: fmt::Debug;
}
#[derive(Clone, Debug)]
pub struct Parsed;
impl Phase for Parsed {
    type VaultKey = SecretPath;
    type OperatorToken = SecretPath;
    type StaticToken = SecretPath;
    type OAuthClientSecret = SecretPath;
}
#[derive(Debug)]
pub(crate) struct Loaded;
impl Phase for Loaded {
    type VaultKey = VaultKey;
    type OperatorToken = Secret<Operator>;
    type StaticToken = Secret<Static>;
    type OAuthClientSecret = Secret<OAuthClient>;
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

#[derive(Debug, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(
        deserialize = "P::VaultKey: Deserialize<'de>, P::OperatorToken: Deserialize<'de>, P::StaticToken: Deserialize<'de>, P::OAuthClientSecret: Deserialize<'de>"
    )
)]
pub struct Spec<P: Phase> {
    #[serde(default)]
    pub runtime: RuntimeSpec,
    pub storage: StorageSpec<P>,
    pub ui: UiSpec<P>,
    pub credentials: BTreeMap<CredentialId, CredentialSpec<P>>,
    pub routes: BTreeMap<RoutePrefix, RouteSpec>,
}

pub const DEFAULT_REFRESH_MARGIN_SECS: u64 = 300;
pub const DEFAULT_PENDING_AUTH_TTL_SECS: u64 = 600;
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 256;

/// Vault runtime tuning parameters (strictly transport/lifecycle — zero HTTP listeners).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RuntimeSpec {
    pub refresh_margin_secs: u64,
    pub pending_auth_ttl_secs: u64,
    pub connect_timeout_secs: u64,
    #[serde(alias = "max_concurrent_proxy_requests")]
    pub max_concurrent_requests: usize,
}
impl Default for RuntimeSpec {
    fn default() -> Self {
        Self {
            refresh_margin_secs: DEFAULT_REFRESH_MARGIN_SECS,
            pending_auth_ttl_secs: DEFAULT_PENDING_AUTH_TTL_SECS,
            connect_timeout_secs: DEFAULT_CONNECT_TIMEOUT_SECS,
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "P::VaultKey: Deserialize<'de>")
)]
pub struct StorageSpec<P: Phase> {
    pub dir: PathBuf,
    pub key_file: P::VaultKey,
}

fn default_ui_title() -> String {
    "MCP Gateway".to_owned()
}
fn default_auth_header() -> HeaderName {
    AUTHORIZATION
}
/// Kept as `"oauth-broker"` because `client_name` feeds into `CredentialSpec::binding_hash`,
/// ensuring zero-relogin drop-in compatibility for migrated `oauth_dcr` credentials that omit
/// an explicit `client_name` in their config.
fn default_dcr_client_name() -> String {
    "oauth-broker".to_owned()
}
fn de_header_name<'de, D: Deserializer<'de>>(d: D) -> Result<HeaderName, D::Error> {
    HeaderName::from_bytes(String::deserialize(d)?.as_bytes()).map_err(serde::de::Error::custom)
}

#[derive(Debug, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "P::OperatorToken: Deserialize<'de>")
)]
pub struct UiSpec<P: Phase> {
    pub public_base_url: PublicBaseUrl,
    #[serde(default = "default_ui_title")]
    pub title: String,
    #[serde(default)]
    pub operator_token_file: Option<P::OperatorToken>,
    #[serde(default)]
    pub allow_unauthenticated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InjectAs {
    pub header: HeaderName,
    pub prefix: String,
}

#[derive(Debug, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "P::StaticToken: Deserialize<'de>")
)]
pub struct StaticCredential<P: Phase> {
    pub token_file: P::StaticToken,
    #[serde(default = "default_auth_header", deserialize_with = "de_header_name")]
    pub header: HeaderName,
    #[serde(default)]
    pub prefix: Option<String>,
}
impl<P: Phase> StaticCredential<P> {
    pub fn effective_prefix(&self) -> &str {
        self.prefix
            .as_deref()
            .unwrap_or(if self.header == AUTHORIZATION {
                "Bearer "
            } else {
                ""
            })
    }
    pub fn inject_as(&self) -> InjectAs {
        InjectAs {
            header: self.header.clone(),
            prefix: self.effective_prefix().to_owned(),
        }
    }
}

/// Captures any leftover keys from `#[serde(flatten)]` and fails deserialization.
#[derive(Clone, Copy, Debug, Default)]
struct DenyUnknown;
impl<'de> Deserialize<'de> for DenyUnknown {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = DenyUnknown;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("no unknown fields")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut m: A,
            ) -> Result<Self::Value, A::Error> {
                match m.next_key::<String>()? {
                    Some(k) => Err(serde::de::Error::unknown_field(&k, &[])),
                    None => Ok(DenyUnknown),
                }
            }
        }
        d.deserialize_map(V)
    }
}

/// Shared OAuth 2.1 credential parameters.
///
/// Struct and field names are hashed by `canonical_sha256` inside `CredentialSpec::binding_hash`
/// and MUST stay identical to `oauth-broker` for drop-in `state.sealed` compatibility.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OAuthCommon {
    #[serde(alias = "authorization_endpoint")]
    pub auth_url: Option<OutboundUrl>,
    #[serde(alias = "token_endpoint")]
    pub token_url: Option<OutboundUrl>,
    #[serde(alias = "revocation_endpoint")]
    pub revocation_url: Option<OutboundUrl>,
    #[serde(alias = "registration_endpoint")]
    pub registration_url: Option<OutboundUrl>,
    pub auth_server: Option<OutboundUrl>,
    pub resource: Option<OutboundUrl>,
    pub scopes: Vec<String>,
    pub redirect_uri: Option<RedirectUrl>,
    pub extra_auth_params: BTreeMap<String, String>,
    #[serde(flatten, skip_serializing)]
    _deny_unknown: DenyUnknown,
}

#[derive(Clone, Copy, Debug)]
pub enum EndpointMode<'a> {
    AuthServer(&'a OutboundUrl),
    Resource(&'a OutboundUrl),
    Explicit {
        auth_url: &'a OutboundUrl,
        token_url: &'a OutboundUrl,
        revocation_url: Option<&'a OutboundUrl>,
        registration_url: Option<&'a OutboundUrl>,
    },
}
impl OAuthCommon {
    pub fn endpoint_mode(&self) -> Option<EndpointMode<'_>> {
        if let Some(u) = &self.auth_server {
            return Some(EndpointMode::AuthServer(u));
        }
        if let Some(u) = &self.resource {
            return Some(EndpointMode::Resource(u));
        }
        Some(EndpointMode::Explicit {
            auth_url: self.auth_url.as_ref()?,
            token_url: self.token_url.as_ref()?,
            revocation_url: self.revocation_url.as_ref(),
            registration_url: self.registration_url.as_ref(),
        })
    }
    pub fn effective_redirect_uri(&self, base: &PublicBaseUrl, id: &CredentialId) -> RedirectUrl {
        self.redirect_uri
            .clone()
            .unwrap_or_else(|| base.callback_url(id))
    }
    pub fn is_manual_paste(&self) -> bool {
        self.redirect_uri.is_some()
    }
}

#[derive(Debug, Deserialize)]
#[serde(
    tag = "type",
    bound(
        deserialize = "P::StaticToken: Deserialize<'de>, P::OAuthClientSecret: Deserialize<'de>"
    )
)]
pub enum CredentialSpec<P: Phase> {
    #[serde(rename = "static")]
    Static(StaticCredential<P>),
    #[serde(rename = "oauth_static")]
    OAuthStatic {
        #[serde(flatten)]
        common: OAuthCommon,
        client_id: String,
        #[serde(default)]
        client_secret_file: Option<P::OAuthClientSecret>,
    },
    #[serde(rename = "oauth_dcr")]
    OAuthDcr {
        #[serde(flatten)]
        common: OAuthCommon,
        #[serde(default = "default_dcr_client_name")]
        client_name: String,
    },
}

impl<P: Phase> CredentialSpec<P> {
    pub fn inject_as(&self) -> InjectAs {
        match self {
            Self::Static(s) => s.inject_as(),
            _ => InjectAs {
                header: AUTHORIZATION,
                prefix: "Bearer ".to_owned(),
            },
        }
    }
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::Static(_) => "static",
            Self::OAuthStatic { .. } => "oauth_static",
            Self::OAuthDcr { .. } => "oauth_dcr",
        }
    }
    /// Deterministic SHA-256 hash binding vault state to credential config (incl. `extra_auth_params`).
    ///
    /// Domain `"oauth-broker/binding/v2"` and enum/struct layout are preserved verbatim for
    /// 100% drop-in binary compatibility with `oauth-broker`'s `OBV1` `state.sealed`.
    pub fn binding_hash(&self, base: &PublicBaseUrl, id: &CredentialId) -> [u8; 32] {
        #[derive(Serialize)]
        enum Input<'a> {
            Static(&'a CredentialId, &'a str, &'a str),
            OAuthStatic(
                &'a CredentialId,
                &'a str,
                bool,
                &'a OAuthCommon,
                RedirectUrl,
            ),
            OAuthDcr(&'a CredentialId, &'a str, &'a OAuthCommon, RedirectUrl),
        }
        let input = match self {
            Self::Static(s) => Input::Static(id, s.header.as_str(), s.effective_prefix()),
            Self::OAuthStatic {
                common,
                client_id,
                client_secret_file,
            } => Input::OAuthStatic(
                id,
                client_id,
                client_secret_file.is_some(),
                common,
                common.effective_redirect_uri(base, id),
            ),
            Self::OAuthDcr {
                common,
                client_name,
            } => Input::OAuthDcr(
                id,
                client_name,
                common,
                common.effective_redirect_uri(base, id),
            ),
        };
        canonical_sha256(b"oauth-broker/binding/v2", &input)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSpec {
    pub credential: CredentialId,
    pub upstream: OutboundUrl,
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
    };
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    let lex = normalize_lexical(path);
    let (mut cur, mut tail) = (lex.as_path(), Vec::new());
    loop {
        if let Ok(mut canon) = fs::canonicalize(cur) {
            tail.into_iter().rev().for_each(|part| canon.push(part));
            return canon;
        }
        match (cur.file_name(), cur.parent()) {
            (Some(n), Some(p)) => {
                tail.push(n.to_os_string());
                cur = p;
            }
            _ => return lex,
        }
    }
}

fn path_inside_dir(dir: &Path, cand: &Path) -> bool {
    normalize_lexical(cand).starts_with(normalize_lexical(dir))
        || canonicalize_best_effort(cand).starts_with(canonicalize_best_effort(dir))
}

fn validate_oauth(
    id: &CredentialId,
    c: &OAuthCommon,
    dcr: bool,
    conf: bool,
) -> Result<(), ConfigError> {
    let exp = c.auth_url.is_some()
        || c.token_url.is_some()
        || c.revocation_url.is_some()
        || c.registration_url.is_some();
    let n =
        usize::from(c.auth_server.is_some()) + usize::from(c.resource.is_some()) + usize::from(exp);
    ensure(
        n == 1,
        format!("credentials.{id}: set exactly one endpoint mode"),
    )?;
    ensure(
        !(c.resource.is_some() && conf),
        format!("credentials.{id}: secret forbidden with resource"),
    )?;
    if exp {
        ensure(
            c.auth_url.is_some() && c.token_url.is_some(),
            format!("credentials.{id}: need auth_url+token_url"),
        )?;
        ensure(
            !dcr || c.registration_url.is_some(),
            format!("credentials.{id}: dcr needs registration_url"),
        )?;
        ensure(
            dcr || c.registration_url.is_none(),
            format!("credentials.{id}: static forbids registration_url"),
        )?;
    }
    for s in &c.scopes {
        let ok = !s.is_empty() && !s.chars().any(|ch| ch.is_whitespace() || ch.is_control());
        ensure(ok, format!("credentials.{id}: invalid scope '{s}'"))?;
    }
    for k in c.extra_auth_params.keys() {
        let reserved = RESERVED_AUTH_PARAMS
            .iter()
            .any(|r| r.eq_ignore_ascii_case(k));
        ensure(
            !k.trim().is_empty() && !reserved,
            format!("credentials.{id}: invalid param '{k}'"),
        )?;
    }
    Ok(())
}

impl Spec<Parsed> {
    pub fn validate(&self, creds_dir: Option<&Path>) -> Result<(), ConfigError> {
        let r = &self.runtime;
        ensure(
            r.refresh_margin_secs >= 1,
            "refresh_margin_secs must be >= 1",
        )?;
        ensure(
            (30..=3600).contains(&r.pending_auth_ttl_secs),
            "pending_auth_ttl_secs not in 30..=3600",
        )?;
        ensure(
            r.connect_timeout_secs >= 1,
            "connect_timeout_secs must be >= 1",
        )?;
        ensure(
            r.max_concurrent_requests >= 1,
            "max_concurrent_requests < 1",
        )?;
        non_empty_path(&self.storage.dir, "storage.dir")?;
        non_empty_path(self.storage.key_file.as_path(), "storage.key_file")?;
        let key_res = self.storage.key_file.resolve(creds_dir);
        let inside = path_inside_dir(&self.storage.dir, &key_res)
            || path_inside_dir(&self.storage.dir, self.storage.key_file.as_path());
        ensure(
            !inside,
            "storage.key_file must be strictly outside storage.dir",
        )?;
        ensure(
            !self.ui.title.trim().is_empty(),
            "ui.title must not be blank",
        )?;
        match (&self.ui.operator_token_file, self.ui.allow_unauthenticated) {
            (Some(p), false) => non_empty_path(p.as_path(), "ui.operator_token_file")?,
            (None, true) => ensure(
                self.ui.public_base_url.is_loopback_http(),
                "allow_unauthenticated requires loopback http public_base_url",
            )?,
            _ => {
                return Err(ConfigError::Invalid(
                    "ui: XOR operator_token_file / allow_unauthenticated".into(),
                ));
            }
        }
        ensure(!self.routes.is_empty(), "routes must not be empty")?;
        for (id, cred) in &self.credentials {
            match cred {
                CredentialSpec::Static(st) => {
                    non_empty_path(
                        st.token_file.as_path(),
                        &format!("credentials.{id}.token_file"),
                    )?;
                    ensure(
                        !FORBIDDEN_INJECT_HEADERS.contains(&st.header.as_str()),
                        format!("credentials.{id}: forbidden header"),
                    )?;
                    HeaderValue::from_str(&format!("{}x", st.effective_prefix())).map_err(
                        |_| ConfigError::Invalid(format!("credentials.{id}: invalid prefix")),
                    )?;
                }
                CredentialSpec::OAuthStatic {
                    common,
                    client_id,
                    client_secret_file,
                } => {
                    ensure(
                        !client_id.trim().is_empty(),
                        format!("credentials.{id}: blank client_id"),
                    )?;
                    if let Some(p) = client_secret_file {
                        non_empty_path(
                            p.as_path(),
                            &format!("credentials.{id}.client_secret_file"),
                        )?;
                    }
                    validate_oauth(id, common, false, client_secret_file.is_some())?;
                }
                CredentialSpec::OAuthDcr {
                    common,
                    client_name,
                } => {
                    ensure(
                        !client_name.trim().is_empty(),
                        format!("credentials.{id}: blank client_name"),
                    )?;
                    validate_oauth(id, common, true, false)?;
                }
            }
        }
        for (prefix, route) in &self.routes {
            let cred = self.credentials.get(&route.credential).ok_or_else(|| {
                ConfigError::Invalid(format!("routes.{prefix}: unknown credential"))
            })?;
            ensure(
                route.upstream.as_url().query().is_none(),
                format!("routes.{prefix}: upstream URL must not contain a query string"),
            )?;
            CleanPath::parse(route.upstream.as_url().path()).map_err(|e| {
                ConfigError::Invalid(format!("routes.{prefix}: bad upstream path: {e}"))
            })?;
            let inject_hdr = cred.inject_as().header;
            for (k, v) in &route.extra_headers {
                let name = HeaderName::from_bytes(k.as_bytes()).map_err(|_| {
                    ConfigError::Invalid(format!("routes.{prefix}: bad header '{k}'"))
                })?;
                HeaderValue::from_str(v).map_err(|_| {
                    ConfigError::Invalid(format!("routes.{prefix}: bad header value"))
                })?;
                let bad = FORBIDDEN_INJECT_HEADERS.contains(&name.as_str())
                    || matches!(name.as_str(), "authorization" | "cookie")
                    || name == inject_hdr;
                ensure(
                    !bad,
                    format!("routes.{prefix}: forbidden extra_header '{name}'"),
                )?;
            }
        }
        Ok(())
    }

    /// Non-destructively verifies `storage.dir` (if present) and every secret file
    /// without opening `state.sealed` or acquiring `vault.lock`.
    pub fn check_secret_files(&self, creds_dir: Option<&Path>) -> Result<(), ConfigError> {
        match fs::symlink_metadata(&self.storage.dir) {
            Ok(m) => ensure(
                !m.file_type().is_symlink() && m.is_dir(),
                "storage.dir must be non-symlink dir",
            )?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(ConfigError::Invalid(format!(
                    "cannot inspect storage.dir: {e}"
                )));
            }
        }
        let _ = load_secrets(self, creds_dir)?;
        Ok(())
    }

    pub(crate) fn load(self, creds_dir: Option<&Path>) -> Result<Spec<Loaded>, ConfigError> {
        self.validate(creds_dir)?;
        load_secrets(&self, creds_dir)
    }
}

fn load_min_token(
    p: &SecretPath,
    dir: Option<&Path>,
    field: &str,
) -> Result<zeroize::Zeroizing<String>, ConfigError> {
    let tok = read_secret_text(p, dir).map_err(sec_err(field))?;
    ensure(
        tok.len() >= MIN_TOKEN_BYTES,
        format!("{field}: must be >= {MIN_TOKEN_BYTES} bytes"),
    )?;
    Ok(tok)
}

fn load_secrets(parsed: &Spec<Parsed>, dir: Option<&Path>) -> Result<Spec<Loaded>, ConfigError> {
    let raw_key =
        read_secret_file(&parsed.storage.key_file, dir).map_err(sec_err("storage.key_file"))?;
    let vault_key = parse_vault_key(&raw_key).map_err(sec_err("storage.key_file"))?;
    let op_tok = parsed
        .ui
        .operator_token_file
        .as_ref()
        .map(|p| load_min_token(p, dir, "ui.operator_token_file").map(Secret::new))
        .transpose()?;

    let mut credentials = BTreeMap::new();
    for (id, cred) in &parsed.credentials {
        let loaded = match cred {
            CredentialSpec::Static(s) => {
                let f = format!("credentials.{id}.token_file");
                let tok = read_secret_text(&s.token_file, dir).map_err(sec_err(&f))?;
                HeaderValue::from_str(&format!("{}{}", s.effective_prefix(), tok.as_str()))
                    .map_err(|_| ConfigError::Invalid(format!("{f}: invalid HTTP header value")))?;
                CredentialSpec::Static(StaticCredential {
                    token_file: Secret::new(tok),
                    header: s.header.clone(),
                    prefix: s.prefix.clone(),
                })
            }
            CredentialSpec::OAuthStatic {
                common,
                client_id,
                client_secret_file,
            } => {
                let sec = client_secret_file
                    .as_ref()
                    .map(|p| {
                        read_secret_text(p, dir)
                            .map_err(sec_err(format!("credentials.{id}.client_secret_file")))
                            .map(Secret::new)
                    })
                    .transpose()?;
                CredentialSpec::OAuthStatic {
                    common: common.clone(),
                    client_id: client_id.clone(),
                    client_secret_file: sec,
                }
            }
            CredentialSpec::OAuthDcr {
                common,
                client_name,
            } => CredentialSpec::OAuthDcr {
                common: common.clone(),
                client_name: client_name.clone(),
            },
        };
        credentials.insert(id.clone(), loaded);
    }

    Ok(Spec {
        runtime: parsed.runtime.clone(),
        storage: StorageSpec {
            dir: parsed.storage.dir.clone(),
            key_file: vault_key,
        },
        ui: UiSpec {
            public_base_url: parsed.ui.public_base_url.clone(),
            title: parsed.ui.title.clone(),
            operator_token_file: op_tok,
            allow_unauthenticated: parsed.ui.allow_unauthenticated,
        },
        credentials,
        routes: parsed.routes.clone(),
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::str::FromStr;

    use tempfile::tempdir;

    use super::*;

    const SAMPLE_TOML: &str = r#"
[runtime]
refresh_margin_secs = 300
pending_auth_ttl_secs = 600
connect_timeout_secs = 10
max_concurrent_requests = 256

[storage]
dir = "/var/lib/mcp-gateway/vault"
key_file = "storage.key"

[ui]
public_base_url = "https://admin.example.com"
title = "Example MCP Gateway"
operator_token_file = "operator.token"

[credentials.static-api]
type = "static"
token_file = "static-api.token"
header = "X-API-Key"
prefix = ""

[credentials.google-personal]
type = "oauth_static"
auth_server = "https://accounts.google.com"
client_id = "google-client-id"
client_secret_file = "google.client_secret"
scopes = ["https://www.googleapis.com/auth/drive.readonly"]
extra_auth_params = { access_type = "offline", prompt = "consent" }

[credentials.slack-work]
type = "oauth_static"
resource = "https://mcp.slack.com/mcp"
client_id = "slack-client-id"
redirect_uri = "http://localhost:3118/oauth/callback"

[credentials.notion-work]
type = "oauth_dcr"
resource = "https://mcp.notion.com/mcp"
client_name = "example-oauth-broker"

[routes."/static"]
credential = "static-api"
upstream = "https://static.example.com/api"
extra_headers = { "X-Forwarded-Service" = "static-api" }

[routes."/google-personal/drive"]
credential = "google-personal"
upstream = "https://drivemcp.googleapis.com/mcp/v1self"

[routes."/slack-work"]
credential = "slack-work"
upstream = "https://mcp.slack.com/mcp"

[routes."/notion-work"]
credential = "notion-work"
upstream = "https://mcp.notion.com/mcp"
"#;

    fn sample() -> Spec<Parsed> {
        toml::from_str(SAMPLE_TOML).unwrap()
    }

    #[test]
    fn parses_and_validates_sample_and_explicit_alias_configs() {
        let spec = sample();
        spec.validate(None).unwrap();
        assert_eq!(spec.credentials.len(), 4);
        assert_eq!(spec.routes.len(), 4);
        let slack_id = CredentialId::from_str("slack-work").unwrap();
        let CredentialSpec::OAuthStatic { common, .. } = &spec.credentials[&slack_id] else {
            panic!("expected oauth_static");
        };
        assert!(common.is_manual_paste());

        let explicit_toml = r#"
[storage]
dir = "/var/lib/mcp-gateway/vault"
key_file = "storage.key"
[ui]
public_base_url = "http://127.0.0.1:8092"
allow_unauthenticated = true
[credentials.dcr]
type = "oauth_dcr"
authorization_endpoint = "https://idp.example.com/authorize"
token_endpoint = "https://idp.example.com/token"
registration_endpoint = "https://idp.example.com/register"
[credentials.bearer]
type = "static"
token_file = "b.token"
[credentials.key]
type = "static"
token_file = "k.token"
header = "X-API-Key"
[routes."/dcr"]
credential = "dcr"
upstream = "https://api.example.com/v1"
"#;
        let exp: Spec<Parsed> = toml::from_str(explicit_toml).unwrap();
        exp.validate(None).unwrap();
        let dcr_id = CredentialId::from_str("dcr").unwrap();
        let CredentialSpec::OAuthDcr { client_name, .. } = &exp.credentials[&dcr_id] else {
            panic!("expected oauth_dcr");
        };
        assert_eq!(client_name, "oauth-broker");
        assert_eq!(
            exp.credentials[&CredentialId::from_str("bearer").unwrap()]
                .inject_as()
                .prefix,
            "Bearer "
        );
        assert_eq!(
            exp.credentials[&CredentialId::from_str("key").unwrap()]
                .inject_as()
                .prefix,
            ""
        );
    }

    #[test]
    fn denies_unknown_fields_in_every_section_and_credential_variant() {
        for (needle, replacement) in [
            (
                "connect_timeout_secs = 10",
                "connect_timeout_secs = 10\nbogus = 1",
            ),
            (
                "key_file = \"storage.key\"",
                "key_file = \"storage.key\"\nbogus = 1",
            ),
            (
                "title = \"Example MCP Gateway\"",
                "title = \"Example MCP Gateway\"\nbogus = 1",
            ),
            (
                "header = \"X-API-Key\"",
                "header = \"X-API-Key\"\nbogus = 1",
            ),
            (
                "client_id = \"google-client-id\"",
                "client_id = \"google-client-id\"\nbogus = 1",
            ),
            (
                "client_name = \"example-oauth-broker\"",
                "client_name = \"example-oauth-broker\"\nbogus = 1",
            ),
            (
                "upstream = \"https://mcp.notion.com/mcp\"",
                "upstream = \"https://mcp.notion.com/mcp\"\nbogus = 1",
            ),
        ] {
            let mutated = SAMPLE_TOML.replace(needle, replacement);
            assert!(
                toml::from_str::<Spec<Parsed>>(&mutated).is_err(),
                "expected unknown field rejection near {needle}"
            );
        }
    }

    #[test]
    fn enforces_cross_field_validation_invariants() {
        let mut s = sample();
        s.runtime.pending_auth_ttl_secs = 3601;
        assert!(s.validate(None).is_err());

        // allow_unauthenticated = true MUST reject non-loopback public_base_url.
        let mut s = sample();
        s.ui.operator_token_file = None;
        s.ui.allow_unauthenticated = true;
        s.ui.public_base_url = PublicBaseUrl::from_str("https://admin.example.com").unwrap();
        assert!(s.validate(None).is_err());

        let mut s = sample();
        let slack_id = CredentialId::from_str("slack-work").unwrap();
        if let CredentialSpec::OAuthStatic {
            client_secret_file, ..
        } = s.credentials.get_mut(&slack_id).unwrap()
        {
            *client_secret_file = Some(SecretPath::new("secret.txt"));
        }
        assert!(s.validate(None).is_err());

        let mut s = sample();
        let notion_id = CredentialId::from_str("notion-work").unwrap();
        if let CredentialSpec::OAuthDcr { common, .. } = s.credentials.get_mut(&notion_id).unwrap()
        {
            common.resource = None;
            common.auth_url = Some(OutboundUrl::from_str("https://a.example.com/auth").unwrap());
            common.token_url = Some(OutboundUrl::from_str("https://a.example.com/token").unwrap());
        }
        assert!(s.validate(None).is_err());

        for reserved in ["scope", "resource", "state", "code_challenge"] {
            let mut s = sample();
            let gid = CredentialId::from_str("google-personal").unwrap();
            if let CredentialSpec::OAuthStatic { common, .. } = s.credentials.get_mut(&gid).unwrap()
            {
                common.extra_auth_params.insert(reserved.into(), "x".into());
            }
            assert!(s.validate(None).is_err(), "should reject {reserved}");
        }

        for hdr in ["X-API-Key", "Authorization", "Cookie", "Connection"] {
            let mut s = sample();
            let p = RoutePrefix::from_str("/static").unwrap();
            s.routes
                .get_mut(&p)
                .unwrap()
                .extra_headers
                .insert(hdr.into(), "x".into());
            assert!(s.validate(None).is_err(), "should reject header {hdr}");
        }

        // OAuth endpoint mode ambiguity (0 modes or 2 modes) rejected.
        let mut s = sample();
        let gid = CredentialId::from_str("google-personal").unwrap();
        if let CredentialSpec::OAuthStatic { common, .. } = s.credentials.get_mut(&gid).unwrap() {
            common.resource = Some(OutboundUrl::from_str("https://api.example.com").unwrap());
        }
        assert!(s.validate(None).is_err());

        let mut s = sample();
        if let CredentialSpec::OAuthStatic { common, .. } = s.credentials.get_mut(&gid).unwrap() {
            common.scopes.push("bad scope".into());
        }
        assert!(s.validate(None).is_err());

        // Upstream URLs with query strings are rejected.
        let mut s = sample();
        let p = RoutePrefix::from_str("/static").unwrap();
        s.routes.get_mut(&p).unwrap().upstream =
            OutboundUrl::from_str("https://static.example.com/api?tenant=1").unwrap();
        assert!(s.validate(None).is_err());

        // Empty routes rejected.
        let mut s = sample();
        s.routes.clear();
        assert!(s.validate(None).is_err());
    }

    #[test]
    fn key_file_inside_storage_dir_rejected_lexically_and_canonically() {
        let tmp = tempdir().unwrap();
        let vault_dir = tmp.path().join("vault");
        fs::create_dir(&vault_dir).unwrap();
        let alias = tmp.path().join("alias");
        symlink(&vault_dir, &alias).unwrap();

        let mut s = sample();
        s.storage.dir = vault_dir.clone();
        s.storage.key_file = SecretPath::new(vault_dir.join("../vault/storage.key"));
        assert!(s.validate(None).is_err());
        s.storage.key_file = SecretPath::new(alias.join("storage.key"));
        assert!(s.validate(None).is_err());
    }

    #[test]
    fn binding_hash_includes_extra_auth_params() {
        let mut s = sample();
        let gid = CredentialId::from_str("google-personal").unwrap();
        let h1 = s.credentials[&gid].binding_hash(&s.ui.public_base_url, &gid);
        if let CredentialSpec::OAuthStatic { common, .. } = s.credentials.get_mut(&gid).unwrap() {
            common
                .extra_auth_params
                .insert("hd".into(), "example.com".into());
        }
        let h2 = s.credentials[&gid].binding_hash(&s.ui.public_base_url, &gid);
        assert_ne!(h1, h2);
    }

    #[test]
    fn check_secret_files_and_load_validate_lengths() {
        let tmp = tempdir().unwrap();
        let creds = tmp.path().join("creds");
        fs::create_dir(&creds).unwrap();
        fs::write(creds.join("storage.key"), "a".repeat(64)).unwrap();
        fs::write(creds.join("operator.token"), "o".repeat(32)).unwrap();
        fs::write(creds.join("static-api.token"), "api-secret-key").unwrap();
        fs::write(creds.join("google.client_secret"), "google-secret").unwrap();

        let mut s = sample();
        s.storage.dir = tmp.path().join("vault");
        s.validate(Some(&creds)).unwrap();
        s.check_secret_files(Some(&creds)).unwrap();
        assert!(!s.storage.dir.exists());

        fs::write(creds.join("operator.token"), "too-short").unwrap();
        assert!(s.check_secret_files(Some(&creds)).is_err());
        fs::write(creds.join("operator.token"), "o".repeat(32)).unwrap();

        let loaded = s.load(Some(&creds)).unwrap();
        assert_eq!(loaded.credentials.len(), 4);
    }
}
