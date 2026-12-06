use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

use gateway_core::{CleanPath, Parsed, PublicBaseUrl, SecretPath, UpstreamId};
use http::header::{AUTHORIZATION, HeaderName, HeaderValue};
use serde::{Deserialize, Deserializer, Serialize};

use crate::refined::{
    CredentialId, OutboundUrl, UpstreamCallbackUrl, callback_url, canonical_sha256,
};
use crate::secret::{
    ExtraHeader, OAuthClient, Secret, SecretError, Static, VaultKey, parse_vault_key,
    read_secret_file, read_secret_text,
};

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

/// Structural and hop-by-hop headers forbidden in both `extra_headers` and `extra_header_files`
/// as well as static credential `header` targets.
const FORBIDDEN_STRUCTURAL_HEADERS: &[&str] = &[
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
    "forwarded",
];

/// Case-insensitive substrings identifying sensitive or credential-bearing header names
/// forbidden in plaintext `upstreams.<id>.extra_headers` (operators must use
/// `[credentials.<id>]` or `upstreams.<id>.extra_header_files` instead).
const FORBIDDEN_PLAINTEXT_SENSITIVE_SUBSTRINGS: &[&str] = &[
    "key",
    "token",
    "secret",
    "auth",
    "password",
    "cookie",
    "credential",
    "bearer",
    "session",
    "signature",
];

fn is_forbidden_structural_header(header_name: &str) -> bool {
    let lower = header_name.to_ascii_lowercase();
    FORBIDDEN_STRUCTURAL_HEADERS.contains(&lower.as_str()) || lower.starts_with("x-forwarded-")
}

/// Returns `true` if `header_name` (matched ASCII case-insensitively) is forbidden in
/// plaintext `extra_headers`: hop-by-hop, structural (`host`, `forwarded`, `x-forwarded-*`),
/// or any header name containing a sensitive/auth-bearing substring (`key`, `token`, `secret`,
/// `auth`, `password`, `cookie`, `credential`, `bearer`, `session`, `signature`).
///
/// Operators supplying secret headers must use `[credentials.<id>]` or `extra_header_files`.
#[must_use]
pub fn is_forbidden_plaintext_header(header_name: &str) -> bool {
    let lower = header_name.to_ascii_lowercase();
    FORBIDDEN_STRUCTURAL_HEADERS.contains(&lower.as_str())
        || lower.starts_with("x-forwarded-")
        || FORBIDDEN_PLAINTEXT_SENSITIVE_SUBSTRINGS
            .iter()
            .any(|&sub| lower.contains(sub))
}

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

/// Phase marker indexing [`VaultSpec<P>`] (`gateway_core::Parsed` holds [`SecretPath`]
/// references; crate-private `Loaded` holds typed in-memory secrets).
pub trait Phase {
    type VaultKey: fmt::Debug;
    type StaticToken: fmt::Debug;
    type OAuthClientSecret: fmt::Debug;
    type HeaderSecret: fmt::Debug;
}

impl Phase for Parsed {
    type VaultKey = SecretPath;
    type StaticToken = SecretPath;
    type OAuthClientSecret = SecretPath;
    type HeaderSecret = SecretPath;
}

#[derive(Debug)]
pub(crate) struct Loaded;

impl Phase for Loaded {
    type VaultKey = VaultKey;
    type StaticToken = Secret<Static>;
    type OAuthClientSecret = Secret<OAuthClient>;
    type HeaderSecret = Secret<ExtraHeader>;
}

pub const DEFAULT_REFRESH_MARGIN_SECS: u64 = 300;
pub const DEFAULT_UPSTREAM_OAUTH_TTL_SECS: u64 = 600;
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_RPC_HEADER_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_RPC_JSON_TOTAL_TIMEOUT_SECS: u64 = 120;
pub const DEFAULT_STREAM_IDLE_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_MAX_CONCURRENT_RPC: usize = 256;
pub const DEFAULT_MAX_CONCURRENT_STREAMS: usize = 64;

/// Vault runtime transport and lifecycle tuning parameters (zero listeners, zero UI settings).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RuntimeSpec {
    pub refresh_margin_secs: u64,
    #[serde(alias = "pending_auth_ttl_secs")]
    pub upstream_oauth_ttl_secs: u64,
    pub connect_timeout_secs: u64,
    pub rpc_header_timeout_secs: u64,
    pub rpc_json_total_timeout_secs: u64,
    pub stream_idle_timeout_secs: u64,
    pub max_concurrent_rpc: usize,
    pub max_concurrent_streams: usize,
}

impl Default for RuntimeSpec {
    fn default() -> Self {
        Self {
            refresh_margin_secs: DEFAULT_REFRESH_MARGIN_SECS,
            upstream_oauth_ttl_secs: DEFAULT_UPSTREAM_OAUTH_TTL_SECS,
            connect_timeout_secs: DEFAULT_CONNECT_TIMEOUT_SECS,
            rpc_header_timeout_secs: DEFAULT_RPC_HEADER_TIMEOUT_SECS,
            rpc_json_total_timeout_secs: DEFAULT_RPC_JSON_TOTAL_TIMEOUT_SECS,
            stream_idle_timeout_secs: DEFAULT_STREAM_IDLE_TIMEOUT_SECS,
            max_concurrent_rpc: DEFAULT_MAX_CONCURRENT_RPC,
            max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
        }
    }
}

/// Vault AEAD storage location and key file (`[storage]`).
#[derive(Debug, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "P::VaultKey: Deserialize<'de>")
)]
pub struct StorageSpec<P: Phase> {
    pub dir: PathBuf,
    #[serde(alias = "key_file")]
    pub vault_key_file: P::VaultKey,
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
    #[must_use]
    pub fn effective_prefix(&self) -> &str {
        self.prefix
            .as_deref()
            .unwrap_or(if self.header == AUTHORIZATION {
                "Bearer "
            } else {
                ""
            })
    }

    #[must_use]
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
/// Struct and field names are hashed by `canonical_sha256` inside [`CredentialSpec::binding_hash`]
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
    pub redirect_uri: Option<UpstreamCallbackUrl>,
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
    #[must_use]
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

    #[must_use]
    pub fn effective_redirect_uri(
        &self,
        base: &PublicBaseUrl,
        id: &CredentialId,
    ) -> UpstreamCallbackUrl {
        self.redirect_uri
            .clone()
            .unwrap_or_else(|| callback_url(base, id))
    }

    #[must_use]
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
    #[must_use]
    pub fn inject_as(&self) -> InjectAs {
        match self {
            Self::Static(s) => s.inject_as(),
            _ => InjectAs {
                header: AUTHORIZATION,
                prefix: "Bearer ".to_owned(),
            },
        }
    }

    #[must_use]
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
    #[must_use]
    pub fn binding_hash(&self, base: &PublicBaseUrl, id: &CredentialId) -> [u8; 32] {
        #[derive(Serialize)]
        enum Input<'a> {
            Static(&'a CredentialId, &'a str, &'a str),
            OAuthStatic(
                &'a CredentialId,
                &'a str,
                bool,
                &'a OAuthCommon,
                UpstreamCallbackUrl,
            ),
            OAuthDcr(
                &'a CredentialId,
                &'a str,
                &'a OAuthCommon,
                UpstreamCallbackUrl,
            ),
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

/// Optional per-upstream timeout overrides (`[upstreams.<id>.timeouts]`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UpstreamTimeouts {
    pub rpc_header_timeout_secs: Option<u64>,
    pub rpc_json_total_timeout_secs: Option<u64>,
    pub stream_idle_timeout_secs: Option<u64>,
}

/// Upstream MCP target configuration keyed by global [`UpstreamId`].
#[derive(Debug, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "P::HeaderSecret: Deserialize<'de>")
)]
pub struct UpstreamSpec<P: Phase> {
    pub url: OutboundUrl,
    #[serde(default)]
    pub credential: Option<CredentialId>,
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub extra_header_files: BTreeMap<String, P::HeaderSecret>,
    #[serde(default)]
    pub timeouts: UpstreamTimeouts,
}

/// Top-level `token-vault` specification (zero UI titles, cookies, or operator login fields).
#[derive(Debug, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(
        deserialize = "P::VaultKey: Deserialize<'de>, P::StaticToken: Deserialize<'de>, P::OAuthClientSecret: Deserialize<'de>, P::HeaderSecret: Deserialize<'de>"
    )
)]
pub struct VaultSpec<P: Phase> {
    #[serde(default)]
    pub runtime: RuntimeSpec,
    pub storage: StorageSpec<P>,
    /// Public base URL used strictly for computing default OAuth callback URIs and
    /// byte-identical `OBV1` `binding_hash` digests.
    pub callback_base_url: PublicBaseUrl,
    #[serde(default)]
    pub credentials: BTreeMap<CredentialId, CredentialSpec<P>>,
    pub upstreams: BTreeMap<UpstreamId, UpstreamSpec<P>>,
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

impl VaultSpec<Parsed> {
    pub fn validate(&self, creds_dir: Option<&Path>) -> Result<(), ConfigError> {
        let r = &self.runtime;
        ensure(
            r.refresh_margin_secs >= 1,
            "refresh_margin_secs must be >= 1",
        )?;
        ensure(
            (30..=3600).contains(&r.upstream_oauth_ttl_secs),
            "upstream_oauth_ttl_secs not in 30..=3600",
        )?;
        ensure(
            r.connect_timeout_secs >= 1,
            "connect_timeout_secs must be >= 1",
        )?;
        ensure(
            r.rpc_header_timeout_secs >= 1,
            "rpc_header_timeout_secs must be >= 1",
        )?;
        ensure(
            r.rpc_json_total_timeout_secs >= 1,
            "rpc_json_total_timeout_secs must be >= 1",
        )?;
        ensure(
            r.stream_idle_timeout_secs >= 1,
            "stream_idle_timeout_secs must be >= 1",
        )?;
        ensure(r.max_concurrent_rpc >= 1, "max_concurrent_rpc must be >= 1")?;
        ensure(
            r.max_concurrent_streams >= 1,
            "max_concurrent_streams must be >= 1",
        )?;

        non_empty_path(&self.storage.dir, "storage.dir")?;
        non_empty_path(
            self.storage.vault_key_file.as_path(),
            "storage.vault_key_file",
        )?;
        let key_res = self.storage.vault_key_file.resolve(creds_dir);
        let inside = path_inside_dir(&self.storage.dir, &key_res)
            || path_inside_dir(&self.storage.dir, self.storage.vault_key_file.as_path());
        ensure(
            !inside,
            "storage.vault_key_file must be strictly outside storage.dir",
        )?;

        ensure(!self.upstreams.is_empty(), "upstreams must not be empty")?;

        for (id, cred) in &self.credentials {
            match cred {
                CredentialSpec::Static(st) => {
                    non_empty_path(
                        st.token_file.as_path(),
                        &format!("credentials.{id}.token_file"),
                    )?;
                    ensure(
                        !is_forbidden_structural_header(st.header.as_str()),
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

        for (uid, up) in &self.upstreams {
            let inject_hdr = match &up.credential {
                Some(cid) => {
                    let cred = self.credentials.get(cid).ok_or_else(|| {
                        ConfigError::Invalid(format!("upstreams.{uid}: unknown credential '{cid}'"))
                    })?;
                    Some(cred.inject_as().header)
                }
                None => None,
            };
            ensure(
                up.url.as_url().query().is_none(),
                format!("upstreams.{uid}: upstream URL must not contain a query string"),
            )?;
            CleanPath::parse(up.url.as_url().path()).map_err(|e| {
                ConfigError::Invalid(format!("upstreams.{uid}: bad upstream path: {e}"))
            })?;

            if let Some(secs) = up.timeouts.rpc_header_timeout_secs {
                ensure(
                    secs >= 1,
                    format!("upstreams.{uid}.timeouts.rpc_header_timeout_secs must be >= 1"),
                )?;
            }
            if let Some(secs) = up.timeouts.rpc_json_total_timeout_secs {
                ensure(
                    secs >= 1,
                    format!("upstreams.{uid}.timeouts.rpc_json_total_timeout_secs must be >= 1"),
                )?;
            }
            if let Some(secs) = up.timeouts.stream_idle_timeout_secs {
                ensure(
                    secs >= 1,
                    format!("upstreams.{uid}.timeouts.stream_idle_timeout_secs must be >= 1"),
                )?;
            }

            let mut seen_headers = BTreeSet::new();
            for (k, v) in &up.extra_headers {
                let name = HeaderName::from_bytes(k.as_bytes()).map_err(|_| {
                    ConfigError::Invalid(format!("upstreams.{uid}: bad extra_header '{k}'"))
                })?;
                HeaderValue::from_str(v).map_err(|_| {
                    ConfigError::Invalid(format!(
                        "upstreams.{uid}: bad extra_header value for '{k}'"
                    ))
                })?;
                let bad = is_forbidden_plaintext_header(name.as_str())
                    || inject_hdr.as_ref().is_some_and(|ih| ih == name);
                ensure(
                    !bad,
                    format!(
                        "upstreams.{uid}: forbidden plaintext extra_header '{name}' \
                         (use [credentials.<id>] or upstreams.{uid}.extra_header_files instead)"
                    ),
                )?;
                ensure(
                    seen_headers.insert(name.as_str().to_owned()),
                    format!("upstreams.{uid}: duplicate extra_header '{name}'"),
                )?;
            }

            for (k, path) in &up.extra_header_files {
                let name = HeaderName::from_bytes(k.as_bytes()).map_err(|_| {
                    ConfigError::Invalid(format!("upstreams.{uid}: bad extra_header_file '{k}'"))
                })?;
                non_empty_path(
                    path.as_path(),
                    &format!("upstreams.{uid}.extra_header_files.{k}"),
                )?;
                let bad = is_forbidden_structural_header(name.as_str())
                    || inject_hdr.as_ref().is_some_and(|ih| ih == name);
                ensure(
                    !bad,
                    format!("upstreams.{uid}: forbidden extra_header_file '{name}'"),
                )?;
                ensure(
                    seen_headers.insert(name.as_str().to_owned()),
                    format!(
                        "upstreams.{uid}: header '{name}' duplicated across extra_headers/extra_header_files"
                    ),
                )?;
            }
        }
        Ok(())
    }

    /// Returns every configured secret file path paired with its config field label
    /// (for offline checks such as `/nix/store/` path rejection in Layer 2).
    #[must_use]
    pub fn secret_paths(&self) -> Vec<(String, &SecretPath)> {
        let mut out = vec![(
            "storage.vault_key_file".to_owned(),
            &self.storage.vault_key_file,
        )];
        for (id, cred) in &self.credentials {
            match cred {
                CredentialSpec::Static(st) => {
                    out.push((format!("credentials.{id}.token_file"), &st.token_file));
                }
                CredentialSpec::OAuthStatic {
                    client_secret_file: Some(p),
                    ..
                } => {
                    out.push((format!("credentials.{id}.client_secret_file"), p));
                }
                CredentialSpec::OAuthStatic {
                    client_secret_file: None,
                    ..
                }
                | CredentialSpec::OAuthDcr { .. } => {}
            }
        }
        for (uid, up) in &self.upstreams {
            for (hdr, p) in &up.extra_header_files {
                out.push((format!("upstreams.{uid}.extra_header_files.{hdr}"), p));
            }
        }
        out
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

    pub(crate) fn load(self, creds_dir: Option<&Path>) -> Result<VaultSpec<Loaded>, ConfigError> {
        self.validate(creds_dir)?;
        load_secrets(&self, creds_dir)
    }

    pub(crate) fn load_config(
        &self,
        creds_dir: Option<&Path>,
    ) -> Result<LoadedConfig, ConfigError> {
        self.validate(creds_dir)?;
        let (credentials, upstreams) = load_credentials_and_upstreams(self, creds_dir)?;
        Ok(LoadedConfig {
            runtime: self.runtime.clone(),
            callback_base_url: self.callback_base_url.clone(),
            credentials,
            upstreams,
        })
    }
}

pub(crate) struct LoadedConfig {
    pub(crate) runtime: RuntimeSpec,
    pub(crate) callback_base_url: PublicBaseUrl,
    pub(crate) credentials: BTreeMap<CredentialId, CredentialSpec<Loaded>>,
    pub(crate) upstreams: BTreeMap<UpstreamId, UpstreamSpec<Loaded>>,
}

type LoadedCredsAndUpstreams = (
    BTreeMap<CredentialId, CredentialSpec<Loaded>>,
    BTreeMap<UpstreamId, UpstreamSpec<Loaded>>,
);

fn load_credentials_and_upstreams(
    parsed: &VaultSpec<Parsed>,
    dir: Option<&Path>,
) -> Result<LoadedCredsAndUpstreams, ConfigError> {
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

    let mut upstreams = BTreeMap::new();
    for (uid, up) in &parsed.upstreams {
        let mut extra_header_files = BTreeMap::new();
        for (hdr, path) in &up.extra_header_files {
            let field = format!("upstreams.{uid}.extra_header_files.{hdr}");
            let tok = read_secret_text(path, dir).map_err(sec_err(&field))?;
            HeaderValue::from_str(tok.as_str())
                .map_err(|_| ConfigError::Invalid(format!("{field}: invalid HTTP header value")))?;
            extra_header_files.insert(hdr.clone(), Secret::<ExtraHeader>::new(tok));
        }
        upstreams.insert(
            uid.clone(),
            UpstreamSpec {
                url: up.url.clone(),
                credential: up.credential.clone(),
                extra_headers: up.extra_headers.clone(),
                extra_header_files,
                timeouts: up.timeouts.clone(),
            },
        );
    }

    Ok((credentials, upstreams))
}

fn load_secrets(
    parsed: &VaultSpec<Parsed>,
    dir: Option<&Path>,
) -> Result<VaultSpec<Loaded>, ConfigError> {
    let raw_key = read_secret_file(&parsed.storage.vault_key_file, dir)
        .map_err(sec_err("storage.vault_key_file"))?;
    let vault_key = parse_vault_key(&raw_key).map_err(sec_err("storage.vault_key_file"))?;
    let (credentials, upstreams) = load_credentials_and_upstreams(parsed, dir)?;

    Ok(VaultSpec {
        runtime: parsed.runtime.clone(),
        storage: StorageSpec {
            dir: parsed.storage.dir.clone(),
            vault_key_file: vault_key,
        },
        callback_base_url: parsed.callback_base_url.clone(),
        credentials,
        upstreams,
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use tempfile::tempdir;

    use super::*;

    const SAMPLE_TOML: &str = r#"
callback_base_url = "https://admin.example.com"

[runtime]
refresh_margin_secs = 300
upstream_oauth_ttl_secs = 600
connect_timeout_secs = 10
rpc_header_timeout_secs = 30
rpc_json_total_timeout_secs = 120
stream_idle_timeout_secs = 300
max_concurrent_rpc = 256
max_concurrent_streams = 64

[storage]
dir = "/var/lib/mcp-gateway/vault"
vault_key_file = "storage.key"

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

[upstreams.static-svc]
url = "https://static.example.com/api"
credential = "static-api"
extra_headers = { "X-Gateway-Service" = "static-api" }

[upstreams.drive]
url = "https://drivemcp.googleapis.com/mcp/v1self"
credential = "google-personal"

[upstreams.slack]
url = "https://mcp.slack.com/mcp"
credential = "slack-work"

[upstreams.notion]
url = "https://mcp.notion.com/mcp"
credential = "notion-work"

[upstreams.public-docs]
url = "https://docs.example.com/mcp"
extra_header_files = { "X-Api-Key" = "docs.key" }
"#;

    fn sample() -> VaultSpec<Parsed> {
        toml::from_str(SAMPLE_TOML).unwrap()
    }

    #[test]
    fn parses_and_validates_sample_unauthenticated_and_explicit_alias_configs() {
        let spec = sample();
        spec.validate(None).unwrap();
        assert_eq!(spec.credentials.len(), 4);
        assert_eq!(spec.upstreams.len(), 5);
        let slack_id = CredentialId::parse("slack-work").unwrap();
        let CredentialSpec::OAuthStatic { common, .. } = &spec.credentials[&slack_id] else {
            panic!("expected oauth_static");
        };
        assert!(common.is_manual_paste());
        assert!(
            spec.upstreams[&UpstreamId::parse("public-docs").unwrap()]
                .credential
                .is_none()
        );

        let explicit_toml = r#"
callback_base_url = "http://127.0.0.1:8092"
[storage]
dir = "/var/lib/mcp-gateway/vault"
key_file = "storage.key"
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
[upstreams.dcr-up]
url = "https://api.example.com/v1"
credential = "dcr"
"#;
        let exp: VaultSpec<Parsed> = toml::from_str(explicit_toml).unwrap();
        exp.validate(None).unwrap();
        let dcr_id = CredentialId::parse("dcr").unwrap();
        let CredentialSpec::OAuthDcr { client_name, .. } = &exp.credentials[&dcr_id] else {
            panic!("expected oauth_dcr");
        };
        assert_eq!(client_name, "oauth-broker");
        assert_eq!(
            exp.credentials[&CredentialId::parse("bearer").unwrap()]
                .inject_as()
                .prefix,
            "Bearer "
        );
        assert_eq!(
            exp.credentials[&CredentialId::parse("key").unwrap()]
                .inject_as()
                .prefix,
            ""
        );

        // Zero credentials with unauthenticated upstream only is valid.
        let no_creds = r#"
callback_base_url = "http://127.0.0.1:8092"
[storage]
dir = "/var/lib/mcp-gateway/vault"
vault_key_file = "storage.key"
[upstreams.open-mcp]
url = "https://open.example.com/mcp"
"#;
        let parsed: VaultSpec<Parsed> = toml::from_str(no_creds).unwrap();
        parsed.validate(None).unwrap();
        assert!(parsed.credentials.is_empty());
    }

    #[test]
    fn denies_unknown_fields_in_every_section_and_credential_variant() {
        for (needle, replacement) in [
            (
                "connect_timeout_secs = 10",
                "connect_timeout_secs = 10\nbogus = 1",
            ),
            (
                "vault_key_file = \"storage.key\"",
                "vault_key_file = \"storage.key\"\nbogus = 1",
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
                "url = \"https://mcp.notion.com/mcp\"",
                "url = \"https://mcp.notion.com/mcp\"\nbogus = 1",
            ),
        ] {
            let mutated = SAMPLE_TOML.replace(needle, replacement);
            assert!(
                toml::from_str::<VaultSpec<Parsed>>(&mutated).is_err(),
                "expected unknown field rejection near {needle}"
            );
        }
    }

    #[test]
    fn enforces_cross_field_validation_invariants() {
        let mut s = sample();
        s.runtime.upstream_oauth_ttl_secs = 3601;
        assert!(s.validate(None).is_err());

        let mut s = sample();
        s.runtime.max_concurrent_streams = 0;
        assert!(s.validate(None).is_err());

        let mut s = sample();
        let slack_id = CredentialId::parse("slack-work").unwrap();
        if let CredentialSpec::OAuthStatic {
            client_secret_file, ..
        } = s.credentials.get_mut(&slack_id).unwrap()
        {
            *client_secret_file = Some(SecretPath::new("secret.txt").unwrap());
        }
        assert!(s.validate(None).is_err());

        let mut s = sample();
        let notion_id = CredentialId::parse("notion-work").unwrap();
        if let CredentialSpec::OAuthDcr { common, .. } = s.credentials.get_mut(&notion_id).unwrap()
        {
            common.resource = None;
            common.auth_url = Some(OutboundUrl::parse("https://a.example.com/auth").unwrap());
            common.token_url = Some(OutboundUrl::parse("https://a.example.com/token").unwrap());
        }
        assert!(s.validate(None).is_err());

        for reserved in ["scope", "resource", "state", "code_challenge"] {
            let mut s = sample();
            let gid = CredentialId::parse("google-personal").unwrap();
            if let CredentialSpec::OAuthStatic { common, .. } = s.credentials.get_mut(&gid).unwrap()
            {
                common.extra_auth_params.insert(reserved.into(), "x".into());
            }
            assert!(s.validate(None).is_err(), "should reject {reserved}");
        }

        // Plaintext auth/hop-by-hop headers MUST be rejected in extra_headers.
        for hdr in [
            "X-API-Key",
            "Authorization",
            "Proxy-Authorization",
            "Cookie",
            "Connection",
            "Host",
            "X-Auth-Token",
        ] {
            let mut s = sample();
            let uid = UpstreamId::parse("static-svc").unwrap();
            s.upstreams
                .get_mut(&uid)
                .unwrap()
                .extra_headers
                .insert(hdr.into(), "x".into());
            assert!(
                s.validate(None).is_err(),
                "should reject plaintext header {hdr}"
            );
        }

        // extra_header_files colliding with credential inject header MUST be rejected.
        let mut s = sample();
        let uid = UpstreamId::parse("static-svc").unwrap();
        s.upstreams
            .get_mut(&uid)
            .unwrap()
            .extra_header_files
            .insert("x-api-key".into(), SecretPath::new("dup.key").unwrap());
        assert!(s.validate(None).is_err());

        // Per-upstream timeout override of 0 MUST be rejected.
        let mut s = sample();
        let uid = UpstreamId::parse("drive").unwrap();
        s.upstreams
            .get_mut(&uid)
            .unwrap()
            .timeouts
            .rpc_header_timeout_secs = Some(0);
        assert!(s.validate(None).is_err());

        // Upstream URLs with query strings are rejected at parse/deserialize time by OutboundUrl.
        assert!(OutboundUrl::parse("https://static.example.com/api?tenant=1").is_err());
        let with_query = SAMPLE_TOML.replace(
            "url = \"https://static.example.com/api\"",
            "url = \"https://static.example.com/api?tenant=1\"",
        );
        assert!(toml::from_str::<VaultSpec<Parsed>>(&with_query).is_err());

        // Unknown credential reference is rejected.
        let mut s = sample();
        let uid = UpstreamId::parse("public-docs").unwrap();
        s.upstreams.get_mut(&uid).unwrap().credential = Some(CredentialId::parse("ghost").unwrap());
        assert!(s.validate(None).is_err());

        // Empty upstreams rejected.
        let mut s = sample();
        s.upstreams.clear();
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
        s.storage.vault_key_file = SecretPath::new(vault_dir.join("storage.key")).unwrap();
        assert!(s.validate(None).is_err());
        s.storage.vault_key_file = SecretPath::new(alias.join("storage.key")).unwrap();
        assert!(s.validate(None).is_err());
    }

    #[test]
    fn binding_hash_includes_extra_auth_params() {
        let mut s = sample();
        let gid = CredentialId::parse("google-personal").unwrap();
        let h1 = s.credentials[&gid].binding_hash(&s.callback_base_url, &gid);
        if let CredentialSpec::OAuthStatic { common, .. } = s.credentials.get_mut(&gid).unwrap() {
            common
                .extra_auth_params
                .insert("hd".into(), "example.com".into());
        }
        let h2 = s.credentials[&gid].binding_hash(&s.callback_base_url, &gid);
        assert_ne!(h1, h2);
    }

    #[test]
    fn check_secret_files_and_load_validate_headers() {
        let tmp = tempdir().unwrap();
        let creds = tmp.path().join("creds");
        fs::create_dir(&creds).unwrap();
        fs::write(creds.join("storage.key"), "a".repeat(64)).unwrap();
        fs::write(creds.join("static-api.token"), "api-secret-key").unwrap();
        fs::write(creds.join("google.client_secret"), "google-secret").unwrap();
        fs::write(creds.join("docs.key"), "docs-api-secret").unwrap();

        let mut s = sample();
        s.storage.dir = tmp.path().join("vault");
        s.validate(Some(&creds)).unwrap();
        s.check_secret_files(Some(&creds)).unwrap();
        assert!(!s.storage.dir.exists());

        // Invalid HTTP header value in extra_header_files fails load.
        fs::write(creds.join("docs.key"), "bad\x00header").unwrap();
        assert!(s.check_secret_files(Some(&creds)).is_err());
        fs::write(creds.join("docs.key"), "docs-api-secret").unwrap();

        let loaded = s.load(Some(&creds)).unwrap();
        assert_eq!(loaded.credentials.len(), 4);
        assert_eq!(loaded.upstreams.len(), 5);

        let paths = sample();
        let labels: Vec<String> = paths.secret_paths().into_iter().map(|(l, _)| l).collect();
        assert_eq!(
            labels,
            vec![
                "storage.vault_key_file",
                "credentials.google-personal.client_secret_file",
                "credentials.static-api.token_file",
                "upstreams.public-docs.extra_header_files.X-Api-Key",
            ]
        );
    }

    #[test]
    fn sec_l08_forbidden_plaintext_headers_reject_sensitive_substrings_and_allow_header_files() {
        // Sensitive vendor/custom header names MUST be rejected in plaintext extra_headers
        // (with guidance pointing to extra_header_files), while allowed in extra_header_files.
        let sensitive_custom = [
            "X-Goog-Api-Key",
            "Private-Token",
            "Ocp-Apim-Subscription-Key",
            "X-Session-Id",
            "X-Signature",
            "X-Webhook-Secret",
            "X-Custom-Auth",
            "X-DB-Password",
            "X-Client-Credential",
            "X-Bearer-Hint",
            "X-Cookie-Override",
        ];

        for hdr in sensitive_custom {
            assert!(
                is_forbidden_plaintext_header(hdr),
                "is_forbidden_plaintext_header must reject {hdr}"
            );
            assert!(
                is_forbidden_plaintext_header(&hdr.to_ascii_lowercase()),
                "lowercase match must reject {hdr}"
            );
            assert!(
                is_forbidden_plaintext_header(&hdr.to_ascii_uppercase()),
                "uppercase match must reject {hdr}"
            );

            // Rejected in plaintext extra_headers with error pointing to extra_header_files.
            let mut s = sample();
            let uid = UpstreamId::parse("public-docs").unwrap();
            s.upstreams
                .get_mut(&uid)
                .unwrap()
                .extra_headers
                .insert(hdr.into(), "plaintext-value".into());
            let err = s
                .validate(None)
                .expect_err(&format!("plaintext extra_headers must reject {hdr}"));
            let msg = err.to_string();
            assert!(
                msg.contains("extra_header_files"),
                "rejection for {hdr} must direct users to extra_header_files, got: {msg}"
            );

            // Allowed in extra_header_files (secret loaded from file).
            let mut s_file = sample();
            s_file
                .upstreams
                .get_mut(&uid)
                .unwrap()
                .extra_header_files
                .insert(hdr.into(), SecretPath::new("custom.secret").unwrap());
            s_file.validate(None).unwrap_or_else(|e| {
                panic!("extra_header_files must allow {hdr}, got error: {e}");
            });
        }

        // Hop-by-hop, Host, Forwarded, and X-Forwarded-* MUST be rejected in BOTH
        // plaintext extra_headers AND extra_header_files.
        for structural in [
            "Host",
            "Connection",
            "Transfer-Encoding",
            "Forwarded",
            "X-Forwarded-For",
            "X-Forwarded-Host",
            "X-Forwarded-Proto",
        ] {
            assert!(is_forbidden_plaintext_header(structural));

            let mut s_plain = sample();
            let uid = UpstreamId::parse("public-docs").unwrap();
            s_plain
                .upstreams
                .get_mut(&uid)
                .unwrap()
                .extra_headers
                .insert(structural.into(), "v".into());
            assert!(
                s_plain.validate(None).is_err(),
                "extra_headers must reject structural header {structural}"
            );

            let mut s_file = sample();
            s_file
                .upstreams
                .get_mut(&uid)
                .unwrap()
                .extra_header_files
                .insert(structural.into(), SecretPath::new("s.txt").unwrap());
            assert!(
                s_file.validate(None).is_err(),
                "extra_header_files must reject structural header {structural}"
            );
        }

        // Benign non-sensitive headers remain allowed in plaintext extra_headers,
        // and non-ASCII inputs never panic.
        for ok in [
            "X-Gateway-Service",
            "X-Env",
            "X-Tenant-Id",
            "Accept-Language",
            "User-Agent",
        ] {
            assert!(
                !is_forbidden_plaintext_header(ok),
                "benign header {ok} must remain allowed"
            );
        }
        assert!(!is_forbidden_plaintext_header("日本語ヘッダー"));
    }
}
