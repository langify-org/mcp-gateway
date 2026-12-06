//! Unified flat MCP-only TOML configuration loader and offline/online validator (`docs/design.ja.md` §2).
//!
//! Never reads secret file contents directly — online secret loading and minimum-length
//! verification are delegated entirely to `token-vault` and `gateway-auth` (Invariant `C3`).
//! Enforces Invariant `C4` (`OfflineConfigSoundness`) as the single source of truth shared
//! by the CLI (`check --offline` / `check` / `serve`) and `nix/module.nix`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use gateway_auth::{
    AuthSpec, ClientSpec, DEFAULT_ACCESS_TOKEN_TTL_SECS, DEFAULT_MAX_GRANT_LIFETIME_SECS,
    DEFAULT_REFRESH_TOKEN_TTL_SECS, DEFAULT_TV_LOGIN_TTL_SECS, EndpointPath, EndpointSpec,
};
use gateway_core::{ClientId, EndpointName, Parsed, PublicBaseUrl, SecretPath, UpstreamId};
use mcp_mux::{
    DEFAULT_MAX_CONCURRENT_SUBSCRIPTIONS, DEFAULT_MAX_FAN_OUT_BYTES, DEFAULT_MAX_FAN_OUT_ITEMS,
    DEFAULT_MAX_SUBSCRIPTIONS_PER_CALLER, McpMuxConfig, ProtocolMode, ServerInfo,
};
use serde::Deserialize;
use thiserror::Error;
use token_vault::{
    CredentialId, CredentialSpec, DEFAULT_CONNECT_TIMEOUT_SECS, DEFAULT_MAX_CONCURRENT_RPC,
    DEFAULT_MAX_CONCURRENT_STREAMS, DEFAULT_REFRESH_MARGIN_SECS, DEFAULT_RPC_HEADER_TIMEOUT_SECS,
    DEFAULT_RPC_JSON_TOTAL_TIMEOUT_SECS, DEFAULT_STREAM_IDLE_TIMEOUT_SECS,
    DEFAULT_UPSTREAM_OAUTH_TTL_SECS, OutboundUrl, RuntimeSpec, StorageSpec, UpstreamTimeouts,
    VaultSpec, is_forbidden_plaintext_header,
};
use url::Url;

pub const DEFAULT_MAX_MCP_CONNECTIONS: usize = 512;
pub const DEFAULT_MAX_UI_CONNECTIONS: usize = 64;
pub const DEFAULT_GRACEFUL_SHUTDOWN_SECS: u64 = 10;
pub const DEFAULT_HEADER_READ_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;
pub const DEFAULT_DOWNSTREAM_SSE_WRITE_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_UI_TITLE: &str = "mcp-gateway";
pub const DEFAULT_MCP_AUTH_TITLE: &str = "MCP Gateway Authorization";

/// Threshold at which `UpstreamId` length warns about qualified tool names risking >64 chars.
const LONG_UPSTREAM_ID_WARN_THRESHOLD: usize = 24;

#[derive(Debug, Error)]
pub enum CliError {
    #[error("failed to read config `{path}`: {source}")]
    ReadConfig {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML config: {0}")]
    ParseToml(#[from] toml::de::Error),
    #[error("gateway configuration error: {0}")]
    GatewayConfig(String),
    #[error("vault configuration error: {0}")]
    VaultConfig(#[from] token_vault::ConfigError),
    #[error("vault open error: {0}")]
    VaultOpen(#[from] token_vault::OpenError),
    #[error("auth configuration error: {0}")]
    AuthConfig(#[from] gateway_auth::ConfigError),
    #[error("auth open error: {0}")]
    AuthOpen(#[from] gateway_auth::OpenError),
    #[error("I/O error ({context}): {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{server} server exited unexpectedly: {detail}")]
    ServerExited {
        server: &'static str,
        detail: String,
    },
}

/// Structured non-fatal configuration diagnostic emitted on `stderr` during `check` and
/// via `tracing::warn!` during `serve`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigWarning {
    pub code: &'static str,
    pub message: String,
}

impl ConfigWarning {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for ConfigWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

fn default_mcp_listen() -> SocketAddr {
    "127.0.0.1:8080".parse().expect("valid default socket addr")
}
fn default_ui_listen() -> SocketAddr {
    "127.0.0.1:8092".parse().expect("valid default socket addr")
}
fn default_max_mcp_connections() -> usize {
    DEFAULT_MAX_MCP_CONNECTIONS
}
fn default_max_ui_connections() -> usize {
    DEFAULT_MAX_UI_CONNECTIONS
}
fn default_graceful_shutdown_secs() -> u64 {
    DEFAULT_GRACEFUL_SHUTDOWN_SECS
}
fn default_header_read_timeout_secs() -> u64 {
    DEFAULT_HEADER_READ_TIMEOUT_SECS
}
fn default_max_request_body_bytes() -> usize {
    DEFAULT_MAX_REQUEST_BODY_BYTES
}
fn default_refresh_margin_secs() -> u64 {
    DEFAULT_REFRESH_MARGIN_SECS
}
fn default_upstream_oauth_ttl_secs() -> u64 {
    DEFAULT_UPSTREAM_OAUTH_TTL_SECS
}
fn default_connect_timeout_secs() -> u64 {
    DEFAULT_CONNECT_TIMEOUT_SECS
}
fn default_rpc_header_timeout_secs() -> u64 {
    DEFAULT_RPC_HEADER_TIMEOUT_SECS
}
fn default_rpc_json_total_timeout_secs() -> u64 {
    DEFAULT_RPC_JSON_TOTAL_TIMEOUT_SECS
}
fn default_stream_idle_timeout_secs() -> u64 {
    DEFAULT_STREAM_IDLE_TIMEOUT_SECS
}
fn default_downstream_sse_write_timeout_secs() -> u64 {
    DEFAULT_DOWNSTREAM_SSE_WRITE_TIMEOUT_SECS
}
fn default_max_concurrent_rpc() -> usize {
    DEFAULT_MAX_CONCURRENT_RPC
}
fn default_max_concurrent_streams() -> usize {
    DEFAULT_MAX_CONCURRENT_STREAMS
}
fn default_ui_title() -> String {
    DEFAULT_UI_TITLE.to_owned()
}
fn default_mcp_title() -> String {
    DEFAULT_MCP_AUTH_TITLE.to_owned()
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
fn default_true() -> bool {
    true
}
fn default_max_concurrent_subscriptions() -> usize {
    DEFAULT_MAX_CONCURRENT_SUBSCRIPTIONS
}
fn default_max_subscriptions_per_caller() -> usize {
    DEFAULT_MAX_SUBSCRIPTIONS_PER_CALLER
}
fn default_max_fan_out_items() -> usize {
    DEFAULT_MAX_FAN_OUT_ITEMS
}
fn default_max_fan_out_bytes() -> usize {
    DEFAULT_MAX_FAN_OUT_BYTES
}

/// `[server]` listener addresses, connection limits, and outbound transport tuning (§2.2).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_mcp_listen")]
    pub mcp_listen: SocketAddr,
    #[serde(default = "default_ui_listen")]
    pub ui_listen: SocketAddr,
    #[serde(default = "default_max_mcp_connections")]
    pub max_mcp_connections: usize,
    #[serde(default = "default_max_ui_connections")]
    pub max_ui_connections: usize,
    #[serde(default = "default_graceful_shutdown_secs")]
    pub graceful_shutdown_secs: u64,
    #[serde(default = "default_header_read_timeout_secs")]
    pub header_read_timeout_secs: u64,
    #[serde(default = "default_max_request_body_bytes")]
    pub max_request_body_bytes: usize,
    #[serde(default = "default_refresh_margin_secs")]
    pub refresh_margin_secs: u64,
    #[serde(default)]
    pub tv_login_ttl_secs: Option<u64>,
    #[serde(default = "default_upstream_oauth_ttl_secs")]
    pub upstream_oauth_ttl_secs: u64,
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    #[serde(default = "default_rpc_header_timeout_secs")]
    pub rpc_header_timeout_secs: u64,
    #[serde(default = "default_rpc_json_total_timeout_secs")]
    pub rpc_json_total_timeout_secs: u64,
    #[serde(default = "default_stream_idle_timeout_secs")]
    pub stream_idle_timeout_secs: u64,
    #[serde(default = "default_downstream_sse_write_timeout_secs")]
    pub downstream_sse_write_timeout_secs: u64,
    #[serde(default = "default_max_concurrent_rpc")]
    pub max_concurrent_rpc: usize,
    #[serde(default = "default_max_concurrent_streams")]
    pub max_concurrent_streams: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            mcp_listen: default_mcp_listen(),
            ui_listen: default_ui_listen(),
            max_mcp_connections: default_max_mcp_connections(),
            max_ui_connections: default_max_ui_connections(),
            graceful_shutdown_secs: default_graceful_shutdown_secs(),
            header_read_timeout_secs: default_header_read_timeout_secs(),
            max_request_body_bytes: default_max_request_body_bytes(),
            refresh_margin_secs: default_refresh_margin_secs(),
            tv_login_ttl_secs: None,
            upstream_oauth_ttl_secs: default_upstream_oauth_ttl_secs(),
            connect_timeout_secs: default_connect_timeout_secs(),
            rpc_header_timeout_secs: default_rpc_header_timeout_secs(),
            rpc_json_total_timeout_secs: default_rpc_json_total_timeout_secs(),
            stream_idle_timeout_secs: default_stream_idle_timeout_secs(),
            downstream_sse_write_timeout_secs: default_downstream_sse_write_timeout_secs(),
            max_concurrent_rpc: default_max_concurrent_rpc(),
            max_concurrent_streams: default_max_concurrent_streams(),
        }
    }
}

impl ServerConfig {
    #[must_use]
    pub fn runtime_spec(&self) -> RuntimeSpec {
        RuntimeSpec {
            refresh_margin_secs: self.refresh_margin_secs,
            upstream_oauth_ttl_secs: self.upstream_oauth_ttl_secs,
            connect_timeout_secs: self.connect_timeout_secs,
            rpc_header_timeout_secs: self.rpc_header_timeout_secs,
            rpc_json_total_timeout_secs: self.rpc_json_total_timeout_secs,
            stream_idle_timeout_secs: self.stream_idle_timeout_secs,
            max_concurrent_rpc: self.max_concurrent_rpc,
            max_concurrent_streams: self.max_concurrent_streams,
        }
    }
}

/// `[ui]` private operator admin UI configuration (§2.2).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiConfig {
    pub public_base_url: PublicBaseUrl,
    #[serde(default)]
    pub operator_token_file: Option<SecretPath>,
    #[serde(default)]
    pub allow_unauthenticated: bool,
    #[serde(default = "default_ui_title")]
    pub title: String,
}

/// `[mcp]` public downstream OAuth 2.1 AS & MCP surface configuration (§2.2).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpConfig {
    pub public_base_url: PublicBaseUrl,
    pub signing_key_file: SecretPath,
    #[serde(default)]
    pub previous_signing_key_file: Option<SecretPath>,
    #[serde(default)]
    pub tv_login_ttl_secs: Option<u64>,
    #[serde(default = "default_access_token_ttl_secs")]
    pub access_token_ttl_secs: u64,
    #[serde(default = "default_refresh_token_ttl_secs")]
    pub refresh_token_ttl_secs: u64,
    #[serde(default = "default_max_grant_lifetime_secs")]
    pub max_grant_lifetime_secs: u64,
    #[serde(default = "default_mcp_title")]
    pub title: String,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
}

/// `[upstreams.<id>]` first-class global upstream MCP definition (§2.2).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayUpstreamConfig {
    pub url: OutboundUrl,
    #[serde(default)]
    pub credential: Option<CredentialId>,
    #[serde(default)]
    pub protocol: ProtocolMode,
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub extra_header_files: BTreeMap<String, SecretPath>,
    #[serde(default)]
    pub timeouts: UpstreamTimeouts,
}

/// `[endpoints.<name>]` OAuth-protected MCP endpoint definition (§2.2).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayEndpointConfig {
    pub path: EndpointPath,
    pub upstreams: Vec<UpstreamId>,
    pub clients: BTreeSet<ClientId>,
    #[serde(default)]
    pub client_revocation_epochs: BTreeMap<ClientId, u64>,
    #[serde(default = "default_true")]
    pub allow_legacy_2025: bool,
    #[serde(default = "default_max_concurrent_subscriptions")]
    pub max_concurrent_subscriptions: usize,
    #[serde(default = "default_max_subscriptions_per_caller")]
    pub max_subscriptions_per_caller: usize,
    #[serde(default = "default_max_fan_out_items")]
    pub max_fan_out_items: usize,
    #[serde(default = "default_max_fan_out_bytes")]
    pub max_fan_out_bytes: usize,
}

/// Top-level flat MCP-only `config.toml` document (§2.1, §2.2).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    #[serde(default)]
    pub server: ServerConfig,
    pub storage: StorageSpec<Parsed>,
    pub ui: UiConfig,
    pub mcp: McpConfig,
    #[serde(default)]
    pub credentials: BTreeMap<CredentialId, CredentialSpec<Parsed>>,
    pub upstreams: BTreeMap<UpstreamId, GatewayUpstreamConfig>,
    pub clients: BTreeMap<ClientId, ClientSpec<Parsed>>,
    pub endpoints: BTreeMap<EndpointName, GatewayEndpointConfig>,
}

/// Non-secret UI display and routing settings carried into [`crate::state::GatewayConfigSnapshot`].
#[derive(Clone, Debug)]
pub struct UiPublicSettings {
    pub public_base_url: PublicBaseUrl,
    pub title: String,
    pub allow_unauthenticated: bool,
    pub upstream_oauth_ttl_secs: u64,
}

/// Non-secret MCP/OAuth HTTP settings carried into [`crate::state::GatewayConfigSnapshot`].
#[derive(Clone, Debug)]
pub struct McpHttpSettings {
    pub title: String,
    pub allowed_origins: Vec<String>,
}

/// Validated per-endpoint mux plan ready to build a [`mcp_mux::MuxConfigSnapshot`] and
/// confined [`crate::transport::VaultTransport`].
#[derive(Clone, Debug)]
pub struct EndpointMuxPlan {
    pub upstreams: Vec<mcp_mux::UpstreamSpec>,
    pub allowed_upstreams: BTreeSet<UpstreamId>,
    pub mux_config: McpMuxConfig,
}

/// Validated domain specs projected cleanly into each isolated Layer 1 crate.
pub struct DomainParts {
    pub server: ServerConfig,
    pub ui: UiPublicSettings,
    pub mcp_http: McpHttpSettings,
    pub vault: VaultSpec<Parsed>,
    pub auth: AuthSpec<Parsed>,
    pub endpoints: BTreeMap<EndpointName, EndpointMuxPlan>,
}

/// Summary and non-fatal diagnostics produced by `mcp-gateway check`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckSummary {
    pub credentials: usize,
    pub upstreams: usize,
    pub clients: usize,
    pub endpoints: usize,
    pub warnings: Vec<ConfigWarning>,
}

/// Reads `$CREDENTIALS_DIRECTORY` (systemd `LoadCredential=`), if set and non-empty.
#[must_use]
pub fn credentials_directory() -> Option<PathBuf> {
    std::env::var_os("CREDENTIALS_DIRECTORY")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Reads and deserializes a TOML config file into [`GatewayConfig`].
pub fn load_config(path: &Path) -> Result<GatewayConfig, CliError> {
    let raw = std::fs::read_to_string(path).map_err(|source| CliError::ReadConfig {
        path: path.to_path_buf(),
        source,
    })?;
    parse_config_str(&raw)
}

/// Deserializes a TOML string into [`GatewayConfig`].
pub fn parse_config_str(toml_str: &str) -> Result<GatewayConfig, CliError> {
    Ok(toml::from_str(toml_str)?)
}

fn validate_allowed_origin(raw: &str) -> Result<String, CliError> {
    let u = Url::parse(raw).map_err(|e| {
        CliError::GatewayConfig(format!(
            "mcp.allowed_origins entry '{raw}' is not a valid URL: {e}"
        ))
    })?;
    if !matches!(u.scheme(), "https" | "http") {
        return Err(CliError::GatewayConfig(format!(
            "mcp.allowed_origins entry '{raw}' must use http or https scheme"
        )));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(CliError::GatewayConfig(format!(
            "mcp.allowed_origins entry '{raw}' must not contain userinfo"
        )));
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err(CliError::GatewayConfig(format!(
            "mcp.allowed_origins entry '{raw}' must not contain query or fragment"
        )));
    }
    if u.path() != "/" || raw.ends_with('/') {
        return Err(CliError::GatewayConfig(format!(
            "mcp.allowed_origins entry '{raw}' must be an origin without a path or trailing slash"
        )));
    }
    Ok(u.origin().ascii_serialization())
}

fn validate_server_config(server: &ServerConfig) -> Result<(), CliError> {
    if server.mcp_listen.port() != 0 && server.mcp_listen == server.ui_listen {
        return Err(CliError::GatewayConfig(format!(
            "server.mcp_listen and server.ui_listen cannot share address {}",
            server.mcp_listen
        )));
    }
    if server.max_mcp_connections == 0 {
        return Err(CliError::GatewayConfig(
            "server.max_mcp_connections must be >= 1".to_owned(),
        ));
    }
    if server.max_ui_connections == 0 {
        return Err(CliError::GatewayConfig(
            "server.max_ui_connections must be >= 1".to_owned(),
        ));
    }
    if server.graceful_shutdown_secs == 0 {
        return Err(CliError::GatewayConfig(
            "server.graceful_shutdown_secs must be >= 1".to_owned(),
        ));
    }
    if server.header_read_timeout_secs == 0 {
        return Err(CliError::GatewayConfig(
            "server.header_read_timeout_secs must be >= 1".to_owned(),
        ));
    }
    if server.max_request_body_bytes == 0 {
        return Err(CliError::GatewayConfig(
            "server.max_request_body_bytes must be >= 1".to_owned(),
        ));
    }
    if server.downstream_sse_write_timeout_secs == 0 {
        return Err(CliError::GatewayConfig(
            "server.downstream_sse_write_timeout_secs must be >= 1".to_owned(),
        ));
    }
    Ok(())
}

fn resolve_tv_login_ttl_secs(
    server_ttl: Option<u64>,
    mcp_ttl: Option<u64>,
) -> Result<u64, CliError> {
    match (server_ttl, mcp_ttl) {
        (Some(a), Some(b)) if a != b => Err(CliError::GatewayConfig(format!(
            "conflicting tv_login_ttl_secs in [server] ({a}) and [mcp] ({b}); set it in [mcp] only"
        ))),
        (Some(v), _) | (_, Some(v)) => Ok(v),
        (None, None) => Ok(DEFAULT_TV_LOGIN_TTL_SECS),
    }
}

impl GatewayConfig {
    /// Splits the flat configuration into validated Layer 1 specs and runs all unified
    /// offline checks and topology diagnostics (Invariant `C4`).
    pub fn into_validated_parts(
        self,
        creds_dir: Option<&Path>,
    ) -> Result<(DomainParts, CheckSummary), CliError> {
        let mut warnings = Vec::new();

        // 1. Cookie-scope host separation between private UI and public MCP/OAuth origins (§2.4).
        if self.ui.public_base_url.host_normalized() == self.mcp.public_base_url.host_normalized() {
            return Err(CliError::GatewayConfig(format!(
                "ui.public_base_url ('{}') and mcp.public_base_url ('{}') must not share the \
                 same hostname (RFC 6265 cookie scope isolation). For local development, use \
                 distinct loopback hosts such as http://127.0.0.1:8092 (ui) and \
                 http://[::1]:8080 (mcp).",
                self.ui.public_base_url, self.mcp.public_base_url,
            )));
        }

        // 2. Unauthenticated dev mode guard + explicit dual-surface warning (§2.2, §2.4).
        if self.ui.allow_unauthenticated {
            if !self.ui.public_base_url.is_loopback_http() {
                return Err(CliError::GatewayConfig(format!(
                    "ui.allow_unauthenticated = true requires ui.public_base_url to be loopback \
                     HTTP (http://127.0.0.1 or http://[::1]), got '{}'",
                    self.ui.public_base_url
                )));
            }
            if !self.server.ui_listen.ip().is_loopback() {
                return Err(CliError::GatewayConfig(format!(
                    "ui.allow_unauthenticated = true requires server.ui_listen to bind a loopback \
                     address, got {}",
                    self.server.ui_listen
                )));
            }
            warnings.push(ConfigWarning::new(
                "unauthenticated_ui",
                "ui.allow_unauthenticated = true disables authentication for BOTH upstream Vault \
                 admin operations AND downstream TV-Login approvals (unified OperatorProof); \
                 use for local loopback development only",
            ));
        }

        validate_server_config(&self.server)?;
        let tv_login_ttl_secs =
            resolve_tv_login_ttl_secs(self.server.tv_login_ttl_secs, self.mcp.tv_login_ttl_secs)?;

        let mut normalized_origins = Vec::with_capacity(self.mcp.allowed_origins.len());
        for origin in &self.mcp.allowed_origins {
            normalized_origins.push(validate_allowed_origin(origin)?);
        }

        // 3. Reject forbidden plaintext auth/structural headers with actionable guidance (§2.4).
        let mut vault_upstreams = BTreeMap::new();
        let mut upstream_protocols = BTreeMap::new();
        let mut upstream_origins: BTreeMap<UpstreamId, String> = BTreeMap::new();
        let mut oauth_cred_origins: BTreeMap<CredentialId, BTreeMap<String, Vec<UpstreamId>>> =
            BTreeMap::new();

        for (uid, up) in self.upstreams {
            for header_name in up.extra_headers.keys() {
                if is_forbidden_plaintext_header(header_name) {
                    return Err(CliError::GatewayConfig(format!(
                        "upstreams.{uid}.extra_headers.{header_name}: auth-bearing or structural \
                         header is forbidden in plaintext extra_headers; use [credentials.<id>] \
                         or upstreams.{uid}.extra_header_files instead"
                    )));
                }
            }

            if uid.as_str().len() >= LONG_UPSTREAM_ID_WARN_THRESHOLD {
                warnings.push(ConfigWarning::new(
                    "long_upstream_id",
                    format!(
                        "upstreams.{uid} has length {}; qualified tool names '{uid}__<tool>' may \
                         exceed 64 characters",
                        uid.as_str().len()
                    ),
                ));
            }

            let origin = up.url.origin();
            upstream_origins.insert(uid.clone(), origin.clone());

            if let Some(cid) = &up.credential
                && let Some(CredentialSpec::OAuthStatic { .. } | CredentialSpec::OAuthDcr { .. }) =
                    self.credentials.get(cid)
            {
                oauth_cred_origins
                    .entry(cid.clone())
                    .or_default()
                    .entry(origin)
                    .or_default()
                    .push(uid.clone());
            }

            upstream_protocols.insert(uid.clone(), up.protocol);
            vault_upstreams.insert(
                uid,
                token_vault::UpstreamSpec {
                    url: up.url,
                    credential: up.credential,
                    extra_headers: up.extra_headers,
                    extra_header_files: up.extra_header_files,
                    timeouts: up.timeouts,
                },
            );
        }

        // 4. Validate [endpoints.*] cross-references, per-endpoint bounds, and M-5 stream budget.
        let mut auth_endpoints = BTreeMap::new();
        let mut endpoint_plans = BTreeMap::new();
        let mut upstream_to_endpoints: BTreeMap<UpstreamId, Vec<EndpointName>> = BTreeMap::new();
        let mut required_streams: usize = 0;

        for (ep_name, ep) in self.endpoints {
            if ep.upstreams.is_empty() {
                return Err(CliError::GatewayConfig(format!(
                    "endpoints.{ep_name}.upstreams must not be empty"
                )));
            }
            if ep.max_subscriptions_per_caller == 0 {
                return Err(CliError::GatewayConfig(format!(
                    "endpoints.{ep_name}.max_subscriptions_per_caller must be >= 1"
                )));
            }
            if ep.max_concurrent_subscriptions == 0 {
                return Err(CliError::GatewayConfig(format!(
                    "endpoints.{ep_name}.max_concurrent_subscriptions must be >= 1"
                )));
            }
            if ep.max_fan_out_items == 0 {
                return Err(CliError::GatewayConfig(format!(
                    "endpoints.{ep_name}.max_fan_out_items must be >= 1"
                )));
            }
            if ep.max_fan_out_bytes == 0 {
                return Err(CliError::GatewayConfig(format!(
                    "endpoints.{ep_name}.max_fan_out_bytes must be >= 1"
                )));
            }

            let mut allowed_upstreams = BTreeSet::new();
            let mut mux_upstreams = Vec::with_capacity(ep.upstreams.len());
            for uid in &ep.upstreams {
                let Some(&protocol) = upstream_protocols.get(uid) else {
                    return Err(CliError::GatewayConfig(format!(
                        "endpoints.{ep_name}.upstreams: unknown upstream '{uid}'"
                    )));
                };
                if !allowed_upstreams.insert(uid.clone()) {
                    return Err(CliError::GatewayConfig(format!(
                        "endpoints.{ep_name}.upstreams: duplicate upstream '{uid}'"
                    )));
                }
                upstream_to_endpoints
                    .entry(uid.clone())
                    .or_default()
                    .push(ep_name.clone());
                mux_upstreams.push(mcp_mux::UpstreamSpec::new(uid.clone(), protocol));
            }

            // M-5: sum(endpoint.max_concurrent_subscriptions * endpoint.upstreams.len()) <= max_concurrent_streams
            let ep_stream_demand = ep
                .max_concurrent_subscriptions
                .saturating_mul(mux_upstreams.len());
            required_streams = required_streams.saturating_add(ep_stream_demand);

            let mux_config = McpMuxConfig {
                server_info: ServerInfo {
                    name: "mcp-gateway".to_owned(),
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                },
                allow_legacy_2025: ep.allow_legacy_2025,
                downstream_sse_write_timeout: Duration::from_secs(
                    self.server.downstream_sse_write_timeout_secs,
                ),
                max_subscriptions_per_caller: ep.max_subscriptions_per_caller,
                max_concurrent_subscriptions: ep.max_concurrent_subscriptions,
                max_fan_out_items: ep.max_fan_out_items,
                max_fan_out_bytes: ep.max_fan_out_bytes,
                max_request_body_bytes: self.server.max_request_body_bytes,
                ..McpMuxConfig::default()
            };

            auth_endpoints.insert(
                ep_name.clone(),
                EndpointSpec {
                    path: ep.path,
                    clients: ep.clients,
                    client_revocation_epochs: ep.client_revocation_epochs,
                },
            );
            endpoint_plans.insert(
                ep_name,
                EndpointMuxPlan {
                    upstreams: mux_upstreams,
                    allowed_upstreams,
                    mux_config,
                },
            );
        }

        if required_streams > self.server.max_concurrent_streams {
            return Err(CliError::GatewayConfig(format!(
                "total worst-case subscription stream demand ({required_streams} = sum of \
                 endpoint.max_concurrent_subscriptions * endpoint.upstreams.len()) exceeds \
                 server.max_concurrent_streams ({}); increase server.max_concurrent_streams or \
                 lower endpoint.max_concurrent_subscriptions",
                self.server.max_concurrent_streams
            )));
        }

        // 5. Project into isolated Layer 1 specs.
        let vault = VaultSpec {
            runtime: self.server.runtime_spec(),
            storage: self.storage,
            callback_base_url: self.ui.public_base_url.clone(),
            credentials: self.credentials,
            upstreams: vault_upstreams,
        };

        let auth = AuthSpec {
            public_base_url: self.mcp.public_base_url,
            signing_key_file: self.mcp.signing_key_file,
            previous_signing_key_file: self.mcp.previous_signing_key_file,
            operator_token_file: self.ui.operator_token_file,
            allow_unauthenticated: self.ui.allow_unauthenticated,
            tv_login_ttl_secs,
            access_token_ttl_secs: self.mcp.access_token_ttl_secs,
            refresh_token_ttl_secs: self.mcp.refresh_token_ttl_secs,
            max_grant_lifetime_secs: self.mcp.max_grant_lifetime_secs,
            clients: self.clients,
            endpoints: auth_endpoints,
        };

        // 6. Reject any secret path pointing into the world-readable /nix/store/ (§2.4).
        for (field, path) in vault.secret_paths().into_iter().chain(auth.secret_paths()) {
            if path.is_in_nix_store() || path.resolves_into_nix_store(creds_dir) {
                return Err(CliError::GatewayConfig(format!(
                    "{field} ('{path}') must not point into /nix/store/ (world-readable Nix store)"
                )));
            }
        }

        // 7. Delegate domain-specific offline checks to each isolated Layer 1 crate.
        vault.validate(creds_dir)?;
        auth.validate()?;

        // 8. Topology diagnostics (warnings, §2.4 & §4.5).
        for (uid, eps) in &upstream_to_endpoints {
            if eps.len() > 1 {
                let names: Vec<&str> = eps.iter().map(EndpointName::as_str).collect();
                warnings.push(ConfigWarning::new(
                    "shared_upstream",
                    format!(
                        "upstream '{uid}' is shared across {} endpoints ({}); Compat2025 \
                         sessions are isolated per (endpoint, upstream) and tasks/* are isolated \
                         per GrantId via TaskOwnershipTable, while upstream credentials and \
                         upstream-side state remain shared across these endpoints",
                        eps.len(),
                        names.join(", ")
                    ),
                ));
            }
        }

        for (ep_name, ep_spec) in &auth.endpoints {
            if ep_spec.clients.len() > 1 {
                let names: Vec<&str> = ep_spec.clients.iter().map(ClientId::as_str).collect();
                warnings.push(ConfigWarning::new(
                    "multi_client_endpoint",
                    format!(
                        "endpoint '{ep_name}' authorizes {} clients ({}); these clients share \
                         upstream credentials and Compat2025 sessions on this endpoint (while \
                         tasks/* are isolated per GrantId via TaskOwnershipTable)",
                        ep_spec.clients.len(),
                        names.join(", ")
                    ),
                ));
            }
        }

        for (cid, by_origin) in &oauth_cred_origins {
            if by_origin.len() > 1 {
                let origins: Vec<String> = by_origin
                    .iter()
                    .map(|(orig, uids)| {
                        let list: Vec<&str> = uids.iter().map(UpstreamId::as_str).collect();
                        format!("{orig} [{}]", list.join(", "))
                    })
                    .collect();
                warnings.push(ConfigWarning::new(
                    "cross_origin_credential",
                    format!(
                        "OAuth credential '{cid}' is shared across upstreams with different \
                         origins ({}); bearer tokens will be sent to multiple origins",
                        origins.join("; ")
                    ),
                ));
            }
        }

        let summary = CheckSummary {
            credentials: vault.credentials.len(),
            upstreams: vault.upstreams.len(),
            clients: auth.clients.len(),
            endpoints: auth.endpoints.len(),
            warnings,
        };

        let parts = DomainParts {
            ui: UiPublicSettings {
                public_base_url: self.ui.public_base_url,
                title: self.ui.title,
                allow_unauthenticated: self.ui.allow_unauthenticated,
                upstream_oauth_ttl_secs: self.server.upstream_oauth_ttl_secs,
            },
            mcp_http: McpHttpSettings {
                title: self.mcp.title,
                allowed_origins: normalized_origins,
            },
            server: self.server,
            vault,
            auth,
            endpoints: endpoint_plans,
        };
        Ok((parts, summary))
    }
}

/// Inspects metadata (never file contents!) of all configured secret files on Unix and warns
/// if any file grants group or world access (`mode & 0o077 != 0`, `INFO-03`).
#[must_use]
pub fn collect_secret_permission_warnings(
    parts: &DomainParts,
    creds_dir: Option<&Path>,
) -> Vec<ConfigWarning> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mut warnings = Vec::new();
        for (field, secret_path) in parts
            .vault
            .secret_paths()
            .into_iter()
            .chain(parts.auth.secret_paths())
        {
            let resolved = secret_path.resolve(creds_dir);
            if let Ok(meta) = std::fs::metadata(&resolved) {
                let mode = meta.permissions().mode() & 0o7777;
                if mode & 0o077 != 0 {
                    warnings.push(ConfigWarning::new(
                        "secret_file_permissions",
                        format!(
                            "{field} ('{}') has permissive Unix mode 0o{mode:04o} \
                             (group/other bits set); tighten to 0600 or 0400",
                            resolved.display()
                        ),
                    ));
                }
            }
        }
        warnings
    }
    #[cfg(not(unix))]
    {
        let _ = (parts, creds_dir);
        Vec::new()
    }
}

/// Validates a parsed [`GatewayConfig`] in either `--offline` (build-time safe, zero secret
/// file reads) or online mode (delegates secret file readability/length checks to Layer 1
/// crates and checks Unix file permissions).
pub fn check_config(
    cfg: GatewayConfig,
    creds_dir: Option<&Path>,
    offline: bool,
) -> Result<CheckSummary, CliError> {
    let (parts, mut summary) = cfg.into_validated_parts(creds_dir)?;
    if !offline {
        parts.vault.check_secret_files(creds_dir)?;
        parts.auth.check_secret_files(creds_dir)?;
        summary
            .warnings
            .extend(collect_secret_permission_warnings(&parts, creds_dir));
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_base_toml() -> String {
        r#"
[server]
mcp_listen = "127.0.0.1:8080"
ui_listen = "127.0.0.1:8092"

[storage]
dir = "/var/lib/mcp-gateway/vault"
vault_key_file = "storage.key"

[ui]
public_base_url = "https://admin.example.com"
operator_token_file = "operator.token"

[mcp]
public_base_url = "https://mcp.example.com"
signing_key_file = "mcp_signing.key"

[credentials.api]
type = "static"
token_file = "api.token"

[upstreams.cal]
url = "https://cal.example.com/mcp"
credential = "api"
protocol = "auto"

[clients.assistant]
client_secret_file = "assistant.secret"
redirect_uris = ["https://client.example.com/callback"]

[endpoints.default]
path = "/mcp"
upstreams = ["cal"]
clients = ["assistant"]
"#
        .to_owned()
    }

    #[test]
    fn valid_config_passes_offline_check_with_zero_warnings() {
        let cfg = parse_config_str(&valid_base_toml()).unwrap();
        let summary = check_config(cfg, None, true).unwrap();
        assert_eq!(summary.credentials, 1);
        assert_eq!(summary.upstreams, 1);
        assert_eq!(summary.clients, 1);
        assert_eq!(summary.endpoints, 1);
        assert!(summary.warnings.is_empty(), "got: {:?}", summary.warnings);
    }

    #[test]
    fn allows_unauthenticated_upstreams_with_no_credentials_section() {
        let toml = r#"
[storage]
dir = "/var/lib/mcp-gateway/vault"
vault_key_file = "storage.key"

[ui]
public_base_url = "https://admin.example.com"
operator_token_file = "operator.token"

[mcp]
public_base_url = "https://mcp.example.com"
signing_key_file = "mcp_signing.key"

[upstreams.public-docs]
url = "https://docs.example.com/mcp"

[clients.assistant]
client_secret_file = "assistant.secret"
redirect_uris = ["https://client.example.com/callback"]

[endpoints.default]
path = "/mcp"
upstreams = ["public-docs"]
clients = ["assistant"]
"#;
        let cfg = parse_config_str(toml).unwrap();
        let summary = check_config(cfg, None, true).unwrap();
        assert_eq!(summary.credentials, 0);
        assert_eq!(summary.upstreams, 1);
    }

    #[test]
    fn rejects_same_hostname_between_ui_and_mcp_with_loopback_guidance() {
        for (ui, mcp) in [
            ("https://shared.example.com", "https://shared.example.com"),
            (
                "https://shared.example.com:8443",
                "https://SHARED.EXAMPLE.COM:9443",
            ),
            ("https://shared.example.com.", "https://shared.example.com"),
            ("http://127.0.0.1:8092", "http://127.0.0.1:8080"),
            ("http://[::1]:8092", "http://[0:0:0:0:0:0:0:1]:8080"),
        ] {
            let toml = valid_base_toml()
                .replace("https://admin.example.com", ui)
                .replace("https://mcp.example.com", mcp);
            let cfg = parse_config_str(&toml).unwrap();
            let err = check_config(cfg, None, true).unwrap_err().to_string();
            assert!(err.contains("same hostname"), "got: {err}");
            assert!(
                err.contains("127.0.0.1") && err.contains("[::1]"),
                "expected loopback dev guidance, got: {err}"
            );
        }
    }

    #[test]
    fn allows_distinct_loopback_hosts_and_warns_on_unauthenticated_ui() {
        let toml = valid_base_toml()
            .replace("https://admin.example.com", "http://127.0.0.1:8092")
            .replace("https://mcp.example.com", "http://[::1]:8080")
            .replace(
                r#"operator_token_file = "operator.token""#,
                "allow_unauthenticated = true",
            );
        let cfg = parse_config_str(&toml).unwrap();
        let summary = check_config(cfg, None, true).unwrap();
        assert!(
            summary
                .warnings
                .iter()
                .any(|w| w.code == "unauthenticated_ui"
                    && w.message.contains("Vault")
                    && w.message.contains("TV-Login")),
            "expected dual-surface warning, got: {:?}",
            summary.warnings
        );
    }

    #[test]
    fn rejects_unauthenticated_ui_on_non_loopback_listen_or_https_url() {
        let non_loopback_listen = valid_base_toml()
            .replace(
                r#"ui_listen = "127.0.0.1:8092""#,
                r#"ui_listen = "0.0.0.0:8092""#,
            )
            .replace("https://admin.example.com", "http://127.0.0.1:8092")
            .replace(
                r#"operator_token_file = "operator.token""#,
                "allow_unauthenticated = true",
            );
        let err = check_config(parse_config_str(&non_loopback_listen).unwrap(), None, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("loopback"), "got: {err}");

        let https_unauth = valid_base_toml().replace(
            r#"operator_token_file = "operator.token""#,
            "allow_unauthenticated = true",
        );
        let err = check_config(parse_config_str(&https_unauth).unwrap(), None, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("loopback"), "got: {err}");
    }

    #[test]
    fn rejects_nix_store_secret_paths() {
        let toml = valid_base_toml().replace(
            r#"signing_key_file = "mcp_signing.key""#,
            r#"signing_key_file = "/nix/store/0000-secret.key""#,
        );
        let err = check_config(parse_config_str(&toml).unwrap(), None, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("/nix/store/"), "got: {err}");

        // Also catches relative secret paths when creds_dir itself is inside /nix/store/
        let cfg = parse_config_str(&valid_base_toml()).unwrap();
        let err = check_config(cfg, Some(Path::new("/nix/store/abc-creds")), true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("/nix/store/"), "got: {err}");
    }

    #[test]
    fn rejects_forbidden_plaintext_extra_headers_pointing_to_extra_header_files() {
        let mut toml = valid_base_toml();
        toml.push_str(
            r#"
[upstreams.cal.extra_headers]
Authorization = "Bearer leaked"
"#,
        );
        let err = check_config(parse_config_str(&toml).unwrap(), None, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("extra_header_files"), "got: {err}");
    }

    #[test]
    fn enforces_m5_subscription_stream_budget() {
        assert_eq!(DEFAULT_MAX_CONCURRENT_SUBSCRIPTIONS, 16);

        let toml = valid_base_toml().replace(
            r#"ui_listen = "127.0.0.1:8092""#,
            "ui_listen = \"127.0.0.1:8092\"\nmax_concurrent_streams = 10",
        );
        // Default endpoint max_concurrent_subscriptions = 16 * 1 upstream = 16 > 10.
        let err = check_config(parse_config_str(&toml).unwrap(), None, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("max_concurrent_streams"), "got: {err}");

        // With default max_concurrent_streams = 64 and default max_concurrent_subscriptions = 16,
        // up to 4 upstreams fit cleanly (16 * 4 = 64 <= 64), while 5 exceed the budget (80 > 64).
        let four_upstreams = valid_base_toml()
            .replace(
                "[upstreams.cal]\nurl = \"https://cal.example.com/mcp\"\ncredential = \"api\"\nprotocol = \"auto\"",
                "[upstreams.u1]\nurl = \"https://u1.example.com/mcp\"\n[upstreams.u2]\nurl = \"https://u2.example.com/mcp\"\n[upstreams.u3]\nurl = \"https://u3.example.com/mcp\"\n[upstreams.u4]\nurl = \"https://u4.example.com/mcp\"",
            )
            .replace(
                r#"upstreams = ["cal"]"#,
                r#"upstreams = ["u1", "u2", "u3", "u4"]"#,
            );
        check_config(parse_config_str(&four_upstreams).unwrap(), None, true)
            .expect("4 upstreams * default 16 subscriptions = 64 <= default 64 streams");

        let five_upstreams = four_upstreams
            .replace(
                "[upstreams.u4]\nurl = \"https://u4.example.com/mcp\"",
                "[upstreams.u4]\nurl = \"https://u4.example.com/mcp\"\n[upstreams.u5]\nurl = \"https://u5.example.com/mcp\"",
            )
            .replace(
                r#"upstreams = ["u1", "u2", "u3", "u4"]"#,
                r#"upstreams = ["u1", "u2", "u3", "u4", "u5"]"#,
            );
        let err = check_config(parse_config_str(&five_upstreams).unwrap(), None, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("max_concurrent_streams"), "got: {err}");
    }

    #[test]
    fn emits_warnings_for_shared_upstream_and_cross_origin_oauth_credential() {
        let toml = r#"
[server]
max_concurrent_streams = 128

[storage]
dir = "/var/lib/mcp-gateway/vault"
vault_key_file = "storage.key"

[ui]
public_base_url = "https://admin.example.com"
operator_token_file = "operator.token"

[mcp]
public_base_url = "https://mcp.example.com"
signing_key_file = "mcp_signing.key"

[credentials.oauth-shared]
type = "oauth_static"
auth_server = "https://accounts.example.com"
client_id = "cid"
client_secret_file = "oauth.secret"

[upstreams.cal]
url = "https://cal.example.com/mcp"
credential = "oauth-shared"

[upstreams.drive]
url = "https://drive.example.com/mcp"
credential = "oauth-shared"

[clients.assistant]
client_secret_file = "assistant.secret"
redirect_uris = ["https://client.example.com/callback"]

[endpoints.ep-a]
path = "/mcp/a"
upstreams = ["cal", "drive"]
clients = ["assistant"]
max_concurrent_subscriptions = 16

[endpoints.ep-b]
path = "/mcp/b"
upstreams = ["cal"]
clients = ["assistant"]
max_concurrent_subscriptions = 16
"#;
        let summary = check_config(parse_config_str(toml).unwrap(), None, true).unwrap();
        assert!(
            summary.warnings.iter().any(|w| w.code == "shared_upstream"
                && w.message.contains("cal")
                && w.message.contains("isolated per (endpoint, upstream)")
                && w.message.contains("upstream credentials")),
            "expected accurate shared_upstream warning, got: {:?}",
            summary.warnings
        );
        assert!(
            summary
                .warnings
                .iter()
                .any(|w| w.code == "cross_origin_credential" && w.message.contains("oauth-shared")),
            "expected cross_origin_credential warning, got: {:?}",
            summary.warnings
        );
    }

    #[test]
    fn emits_warning_when_endpoint_authorizes_multiple_clients() {
        let mut toml = valid_base_toml().replace(
            r#"clients = ["assistant"]"#,
            r#"clients = ["assistant", "ide-client"]"#,
        );
        toml.push_str(
            r#"
[clients.ide-client]
client_secret_file = "ide.secret"
redirect_uris = ["https://ide.example.com/callback"]
"#,
        );
        let summary = check_config(parse_config_str(&toml).unwrap(), None, true).unwrap();
        assert!(
            summary
                .warnings
                .iter()
                .any(|w| w.code == "multi_client_endpoint"
                    && w.message.contains("default")
                    && w.message.contains("TaskOwnershipTable")
                    && w.message.contains("upstream credentials")),
            "expected multi_client_endpoint warning, got: {:?}",
            summary.warnings
        );
    }

    #[test]
    fn rejects_unknown_upstream_and_legacy_proxy_fields() {
        let bad_up =
            valid_base_toml().replace(r#"upstreams = ["cal"]"#, r#"upstreams = ["ghost"]"#);
        let err = check_config(parse_config_str(&bad_up).unwrap(), None, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown upstream"), "got: {err}");

        let legacy_proxy = valid_base_toml().replace(
            r#"ui_listen = "127.0.0.1:8092""#,
            "ui_listen = \"127.0.0.1:8092\"\nproxy_listen = \"127.0.0.1:8090\"",
        );
        assert!(parse_config_str(&legacy_proxy).is_err());
    }
}
