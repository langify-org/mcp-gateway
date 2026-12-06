//! Unified TOML configuration loader and cross-domain offline/online validator.
//!
//! Never reads secret files directly — online secret checks and loading are delegated
//! entirely to `token_vault` and `oauth_server` (Theorem `G1`).
//!
//! Enforces Theorems `G2` (`HostIsolationCheckedOffline`) and `G3`
//! (`CrossRefIntegrityCheckedOffline`) during `check --offline`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use mcp_mux::UpstreamId;
use oauth_server::{
    ClientName, DEFAULT_ACCESS_TOKEN_TTL_SECS, DEFAULT_REFRESH_TOKEN_TTL_SECS, EndpointName,
    EndpointPath, EndpointSpec, OAuthClientSpec, RouteAuthority, StaticClientSpec, StaticGateSpec,
};
use serde::Deserialize;
use thiserror::Error;
use token_vault::{
    CredentialId, CredentialSpec, DEFAULT_CONNECT_TIMEOUT_SECS, DEFAULT_MAX_CONCURRENT_REQUESTS,
    DEFAULT_PENDING_AUTH_TTL_SECS, DEFAULT_REFRESH_MARGIN_SECS, RoutePrefix, RouteSpec,
    RuntimeSpec, StorageSpec, UiSpec,
};
use url::{Host, Url};

const DEFAULT_MCP_AUTH_TITLE: &str = "MCP Gateway Authorization";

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
    #[error("oauth-server configuration error: {0}")]
    OAuthConfig(#[from] oauth_server::ConfigError),
    #[error("oauth-server open error: {0}")]
    OAuthOpen(#[from] oauth_server::OpenError),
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

fn default_mcp_listen() -> SocketAddr {
    "127.0.0.1:8080".parse().expect("valid default socket addr")
}

fn default_ui_listen() -> SocketAddr {
    "127.0.0.1:8092".parse().expect("valid default socket addr")
}

fn default_refresh_margin_secs() -> u64 {
    DEFAULT_REFRESH_MARGIN_SECS
}

fn default_pending_auth_ttl_secs() -> u64 {
    DEFAULT_PENDING_AUTH_TTL_SECS
}

fn default_connect_timeout_secs() -> u64 {
    DEFAULT_CONNECT_TIMEOUT_SECS
}

fn default_max_concurrent_requests() -> usize {
    DEFAULT_MAX_CONCURRENT_REQUESTS
}

fn default_access_token_ttl_secs() -> u64 {
    DEFAULT_ACCESS_TOKEN_TTL_SECS
}

fn default_refresh_token_ttl_secs() -> u64 {
    DEFAULT_REFRESH_TOKEN_TTL_SECS
}

fn default_mcp_title() -> String {
    DEFAULT_MCP_AUTH_TITLE.to_owned()
}

/// `[server]` listener and runtime transport tuning settings.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_mcp_listen")]
    pub mcp_listen: SocketAddr,
    #[serde(default = "default_ui_listen")]
    pub ui_listen: SocketAddr,
    #[serde(default)]
    pub proxy_listen: Option<SocketAddr>,
    #[serde(default = "default_refresh_margin_secs")]
    pub refresh_margin_secs: u64,
    #[serde(default = "default_pending_auth_ttl_secs")]
    pub pending_auth_ttl_secs: u64,
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    #[serde(
        default = "default_max_concurrent_requests",
        alias = "max_concurrent_proxy_requests"
    )]
    pub max_concurrent_requests: usize,
}

impl ServerConfig {
    pub fn runtime_spec(&self) -> RuntimeSpec {
        RuntimeSpec {
            refresh_margin_secs: self.refresh_margin_secs,
            pending_auth_ttl_secs: self.pending_auth_ttl_secs,
            connect_timeout_secs: self.connect_timeout_secs,
            max_concurrent_requests: self.max_concurrent_requests,
        }
    }
}

/// `[mcp.endpoints.<name>]` binding an OAuth-protected path + client allowlist to upstream routes.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpEndpointConfig {
    pub path: EndpointPath,
    pub clients: BTreeSet<ClientName>,
    pub upstreams: BTreeMap<UpstreamId, RoutePrefix>,
}

/// `[mcp]` downstream OAuth 2.1 AS + MCP endpoint aggregation configuration.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpConfig {
    pub public_base_url: oauth_server::PublicBaseUrl,
    pub signing_key_file: oauth_server::SecretPath,
    pub approve_token_file: oauth_server::SecretPath,
    #[serde(default = "default_access_token_ttl_secs")]
    pub access_token_ttl_secs: u64,
    #[serde(default = "default_refresh_token_ttl_secs")]
    pub refresh_token_ttl_secs: u64,
    #[serde(default = "default_mcp_title")]
    pub title: String,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    pub clients: BTreeMap<ClientName, OAuthClientSpec<oauth_server::Parsed>>,
    pub endpoints: BTreeMap<EndpointName, McpEndpointConfig>,
}

/// Top-level `config.toml` document for `mcp-gateway`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    pub server: ServerConfig,
    pub storage: StorageSpec<token_vault::Parsed>,
    pub ui: UiSpec<token_vault::Parsed>,
    pub credentials: BTreeMap<CredentialId, CredentialSpec<token_vault::Parsed>>,
    pub routes: BTreeMap<RoutePrefix, RouteSpec>,
    #[serde(default)]
    pub clients: BTreeMap<ClientName, StaticClientSpec<oauth_server::Parsed>>,
    pub mcp: McpConfig,
}

/// Gateway-local HTTP settings for `mcp_listen` (`title` for `/authorize` UI and optional
/// extra browser `allowed_origins` for `/mcp` DNS-rebinding defense).
#[derive(Clone, Debug)]
pub struct McpHttpSettings {
    pub title: String,
    pub allowed_origins: Vec<String>,
}

/// Validated domain specs projected cleanly into each isolated library crate.
pub struct DomainParts {
    pub server: ServerConfig,
    pub vault: token_vault::Spec<token_vault::Parsed>,
    pub oauth: oauth_server::Spec<oauth_server::Parsed>,
    pub static_gate: Option<StaticGateSpec<oauth_server::Parsed>>,
    pub static_routes: BTreeMap<oauth_server::RoutePrefix, RouteAuthority>,
    pub proxy_route_prefixes: BTreeMap<RoutePrefix, oauth_server::RoutePrefix>,
    pub endpoint_upstreams: BTreeMap<EndpointName, BTreeMap<UpstreamId, RoutePrefix>>,
    pub mcp_http: McpHttpSettings,
}

/// Summary printed by `mcp-gateway check`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckSummary {
    pub credentials: usize,
    pub routes: usize,
    pub mcp_clients: usize,
    pub mcp_endpoints: usize,
    pub proxy_clients: usize,
}

/// Reads `$CREDENTIALS_DIRECTORY` (systemd `LoadCredential=`), if set and non-empty.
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

/// Normalizes a URL's host for cookie-scope equivalence comparison (Theorem `G2`).
fn hosts_match(ui_url: &Url, mcp_url: &Url) -> bool {
    match (ui_url.host(), mcp_url.host()) {
        (Some(Host::Domain(a)), Some(Host::Domain(b))) => a
            .trim_end_matches('.')
            .eq_ignore_ascii_case(b.trim_end_matches('.')),
        (Some(Host::Ipv4(a)), Some(Host::Ipv4(b))) => a == b,
        (Some(Host::Ipv6(a)), Some(Host::Ipv6(b))) => a == b,
        _ => false,
    }
}

/// Validates an entry in `mcp.allowed_origins` as a strict `scheme://host[:port]` origin.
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

fn check_listen_conflicts(server: &ServerConfig) -> Result<(), CliError> {
    let conflict = |a: SocketAddr, b: SocketAddr| a.port() != 0 && a == b;
    if conflict(server.mcp_listen, server.ui_listen) {
        return Err(CliError::GatewayConfig(format!(
            "server.mcp_listen and server.ui_listen cannot share address {}",
            server.mcp_listen
        )));
    }
    if let Some(proxy) = server.proxy_listen {
        if conflict(proxy, server.mcp_listen) {
            return Err(CliError::GatewayConfig(format!(
                "server.proxy_listen and server.mcp_listen cannot share address {proxy}"
            )));
        }
        if conflict(proxy, server.ui_listen) {
            return Err(CliError::GatewayConfig(format!(
                "server.proxy_listen and server.ui_listen cannot share address {proxy}"
            )));
        }
    }
    Ok(())
}

impl GatewayConfig {
    /// Splits the unified configuration into validated per-crate specs and runs all
    /// cross-domain offline checks (Theorems `G2` and `G3`).
    pub fn into_validated_parts(
        self,
        creds_dir: Option<&Path>,
    ) -> Result<(DomainParts, CheckSummary), CliError> {
        // G2 (HostIsolationCheckedOffline): UI and MCP origins MUST NOT share a hostname.
        if hosts_match(
            self.ui.public_base_url.as_url(),
            self.mcp.public_base_url.as_url(),
        ) {
            return Err(CliError::GatewayConfig(format!(
                "ui.public_base_url ('{}') and mcp.public_base_url ('{}') must not share the \
                 same hostname (cookie scope isolation)",
                self.ui.public_base_url.as_str(),
                self.mcp.public_base_url.as_str(),
            )));
        }

        // G3: Unauthenticated UI requires loopback ui_listen (in addition to loopback public_base_url).
        if self.ui.allow_unauthenticated && !self.server.ui_listen.ip().is_loopback() {
            return Err(CliError::GatewayConfig(format!(
                "ui.allow_unauthenticated = true requires server.ui_listen to bind a loopback \
                 address, got {}",
                self.server.ui_listen
            )));
        }

        check_listen_conflicts(&self.server)?;

        let mut normalized_origins = Vec::with_capacity(self.mcp.allowed_origins.len());
        for origin in &self.mcp.allowed_origins {
            normalized_origins.push(validate_allowed_origin(origin)?);
        }

        // G3: Validate [mcp.endpoints.*.upstreams] references against [routes.*].
        let mut oauth_endpoints = BTreeMap::new();
        let mut endpoint_upstreams = BTreeMap::new();
        for (ep_name, ep) in self.mcp.endpoints {
            if ep.upstreams.is_empty() {
                return Err(CliError::GatewayConfig(format!(
                    "mcp.endpoints.{ep_name}.upstreams must not be empty"
                )));
            }
            for (upstream_id, route_prefix) in &ep.upstreams {
                if !self.routes.contains_key(route_prefix) {
                    return Err(CliError::GatewayConfig(format!(
                        "mcp.endpoints.{ep_name}.upstreams.{upstream_id}: unknown route '{route_prefix}'"
                    )));
                }
            }
            oauth_endpoints.insert(
                ep_name.clone(),
                EndpointSpec {
                    path: ep.path,
                    clients: ep.clients,
                },
            );
            endpoint_upstreams.insert(ep_name, ep.upstreams);
        }

        // Build RouteAuthority projection and precomputed prefix map for optional proxy_listen StaticBearerGate.
        let mut static_routes = BTreeMap::new();
        let mut proxy_route_prefixes = BTreeMap::new();
        for (prefix, route) in &self.routes {
            let prefix_str = prefix.to_string();
            let oauth_prefix = oauth_server::RoutePrefix::from_str(&prefix_str).map_err(|e| {
                CliError::GatewayConfig(format!("invalid route prefix '{prefix}': {e}"))
            })?;
            let authority = RouteAuthority::from_upstream_url(
                route.credential.as_str(),
                route.upstream.as_str(),
                route.extra_headers.clone(),
            )
            .map_err(|e| {
                CliError::GatewayConfig(format!("invalid upstream URL for route '{prefix}': {e}"))
            })?;
            proxy_route_prefixes.insert(prefix.clone(), oauth_prefix.clone());
            static_routes.insert(oauth_prefix, authority);
        }

        // Consistency between server.proxy_listen and [clients].
        let static_gate = match (self.server.proxy_listen, self.clients.is_empty()) {
            (None, true) => None,
            (None, false) => {
                return Err(CliError::GatewayConfig(
                    "[clients] is configured but server.proxy_listen is not set".to_owned(),
                ));
            }
            (Some(_), _) => Some(StaticGateSpec {
                clients: self.clients,
            }),
        };

        let vault = token_vault::Spec {
            runtime: self.server.runtime_spec(),
            storage: self.storage,
            ui: self.ui,
            credentials: self.credentials,
            routes: self.routes,
        };

        let oauth = oauth_server::Spec {
            public_base_url: self.mcp.public_base_url,
            signing_key_file: self.mcp.signing_key_file,
            approve_token_file: self.mcp.approve_token_file,
            access_token_ttl_secs: self.mcp.access_token_ttl_secs,
            refresh_token_ttl_secs: self.mcp.refresh_token_ttl_secs,
            clients: self.mcp.clients,
            endpoints: oauth_endpoints,
        };

        // Delegate domain-specific offline checks to each isolated library crate.
        vault.validate(creds_dir)?;
        oauth.validate()?;
        if let Some(gate) = &static_gate {
            gate.validate(&static_routes)?;
        }

        let summary = CheckSummary {
            credentials: vault.credentials.len(),
            routes: vault.routes.len(),
            mcp_clients: oauth.clients.len(),
            mcp_endpoints: oauth.endpoints.len(),
            proxy_clients: static_gate.as_ref().map_or(0, |g| g.clients.len()),
        };

        let parts = DomainParts {
            server: self.server,
            vault,
            oauth,
            static_gate,
            static_routes,
            proxy_route_prefixes,
            endpoint_upstreams,
            mcp_http: McpHttpSettings {
                title: self.mcp.title,
                allowed_origins: normalized_origins,
            },
        };
        Ok((parts, summary))
    }
}

/// Validates a parsed [`GatewayConfig`] in either `--offline` (build-time safe, zero secret
/// file reads) or online mode (checks secret files >= 32 B via library crates).
pub fn check_config(
    cfg: GatewayConfig,
    creds_dir: Option<&Path>,
    offline: bool,
) -> Result<CheckSummary, CliError> {
    let (parts, summary) = cfg.into_validated_parts(creds_dir)?;
    if !offline {
        parts.vault.check_secret_files(creds_dir)?;
        parts.oauth.check_secret_files(creds_dir)?;
        if let Some(gate) = &parts.static_gate {
            gate.check_secret_files(&parts.static_routes, creds_dir)?;
        }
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
key_file = "storage.key"

[ui]
public_base_url = "https://admin.example.com"
operator_token_file = "operator.token"

[credentials.api]
type = "static"
token_file = "api.token"

[routes."/svc"]
credential = "api"
upstream = "https://upstream.example.com/mcp"

[mcp]
public_base_url = "https://mcp.example.com"
signing_key_file = "mcp_signing.key"
approve_token_file = "mcp_approve.token"

[mcp.clients.demo]
client_id = "demo-client"
client_secret_file = "demo.secret"
redirect_uri_prefixes = ["https://client.example.com/callback"]

[mcp.endpoints.default]
path = "/mcp"
clients = ["demo"]
[mcp.endpoints.default.upstreams]
svc = "/svc"
"#
        .to_owned()
    }

    #[test]
    fn valid_config_passes_offline_check() {
        let cfg = parse_config_str(&valid_base_toml()).unwrap();
        let summary = check_config(cfg, None, true).unwrap();
        assert_eq!(summary.credentials, 1);
        assert_eq!(summary.routes, 1);
        assert_eq!(summary.mcp_clients, 1);
        assert_eq!(summary.mcp_endpoints, 1);
        assert_eq!(summary.proxy_clients, 0);
    }

    #[test]
    fn g2_rejects_same_hostname_between_ui_and_mcp() {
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
            let err = check_config(cfg, None, true).unwrap_err();
            assert!(
                err.to_string().contains("same hostname"),
                "expected G2 same-hostname rejection for ({ui}, {mcp}), got: {err}"
            );
        }
    }

    #[test]
    fn g2_allows_distinct_loopback_hosts() {
        let toml = valid_base_toml()
            .replace("https://admin.example.com", "http://127.0.0.1:8092")
            .replace("https://mcp.example.com", "http://[::1]:8080");
        let cfg = parse_config_str(&toml).unwrap();
        check_config(cfg, None, true).unwrap();
    }

    #[test]
    fn g3_rejects_unknown_upstream_route() {
        let toml = valid_base_toml().replace(r#"svc = "/svc""#, r#"svc = "/missing""#);
        let cfg = parse_config_str(&toml).unwrap();
        let err = check_config(cfg, None, true).unwrap_err();
        assert!(err.to_string().contains("unknown route"), "got: {err}");
    }

    #[test]
    fn g3_rejects_unknown_mcp_client() {
        let toml = valid_base_toml().replace(r#"clients = ["demo"]"#, r#"clients = ["ghost"]"#);
        let cfg = parse_config_str(&toml).unwrap();
        let err = check_config(cfg, None, true).unwrap_err();
        assert!(err.to_string().contains("unknown client"), "got: {err}");
    }

    #[test]
    fn g3_rejects_duplicate_endpoint_paths() {
        let mut toml = valid_base_toml();
        toml.push_str(
            r#"
[mcp.endpoints.dup]
path = "/mcp"
clients = ["demo"]
[mcp.endpoints.dup.upstreams]
svc = "/svc"
"#,
        );
        let cfg = parse_config_str(&toml).unwrap();
        let err = check_config(cfg, None, true).unwrap_err();
        assert!(err.to_string().contains("duplicate path"), "got: {err}");
    }

    #[test]
    fn g3_rejects_unauthenticated_ui_on_non_loopback_listen() {
        let toml = valid_base_toml()
            .replace(
                r#"ui_listen = "127.0.0.1:8092""#,
                r#"ui_listen = "0.0.0.0:8092""#,
            )
            .replace("https://admin.example.com", "http://127.0.0.1:8092")
            .replace(
                r#"operator_token_file = "operator.token""#,
                "allow_unauthenticated = true",
            );
        let cfg = parse_config_str(&toml).unwrap();
        let err = check_config(cfg, None, true).unwrap_err();
        assert!(err.to_string().contains("loopback"), "got: {err}");
    }

    #[test]
    fn g3_rejects_unenforceable_proxy_carve_out() {
        let mut toml = valid_base_toml().replace(
            r#"ui_listen = "127.0.0.1:8092""#,
            "ui_listen = \"127.0.0.1:8092\"\nproxy_listen = \"127.0.0.1:8090\"",
        );
        toml.push_str(
            r#"
[routes."/svc/sub"]
credential = "api"
upstream = "https://upstream.example.com/mcp/sub"

[clients.legacy]
token_file = "legacy.token"
routes = ["/svc"]
"#,
        );
        let cfg = parse_config_str(&toml).unwrap();
        let err = check_config(cfg, None, true).unwrap_err();
        assert!(
            err.to_string().contains("withheld") || err.to_string().contains("access boundary"),
            "got: {err}"
        );
    }

    #[test]
    fn g3_rejects_proxy_clients_without_proxy_listen() {
        let mut toml = valid_base_toml();
        toml.push_str(
            r#"
[clients.legacy]
token_file = "legacy.token"
routes = ["/svc"]
"#,
        );
        let cfg = parse_config_str(&toml).unwrap();
        let err = check_config(cfg, None, true).unwrap_err();
        assert!(err.to_string().contains("proxy_listen"), "got: {err}");
    }
}
