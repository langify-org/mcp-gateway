//! Core inbound TCB types: [`AuthConfigSnapshot`], [`AuthRuntimeState`], and [`AuthServer`].

mod authorize;
#[cfg(test)]
mod tests;
mod token;
mod types;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use gateway_core::{CleanPath, ClientId, EndpointName, Parsed, PublicBaseUrl, UnixSecs};
use zeroize::Zeroizing;

use crate::capability::{EndpointGrant, OperatorProof, SessionCookieValue};
use crate::code::CodeTable;
use crate::crypto::{DerivedKeySet, derive_operator_salt, random_bytes};
use crate::flow::{ApprovedTable, FlowId};
use crate::metadata::{
    AuthorizationServerMetadata, ProtectedResourceMetadata, format_www_authenticate,
};
use crate::secret::{ExposeWitness, SingleVerifier};
use crate::spec::{AuthSpec, LoadedAuthSpec, LoadedOperatorAuth, OpenError};
use crate::token::{self as wire_token, AccessTokenKind, SessionVerifyError};
use crate::uri::{
    CanonicalResource, EndpointPath, InboundRedirectUri, full_endpoint_path,
    well_known_authorization_server_path, well_known_protected_resource_path,
    well_known_protected_resource_url,
};

pub use self::types::{
    AuthorizeError, AuthorizeParams, BearerError, OAuthErrorBody, OperatorAuthError, TokenError,
    TokenRequest, TokenResponse,
};

/// Maximum consecutive failed operator token verification attempts within
/// [`OP_AUTH_FAILURE_WINDOW_SECS`] before enforcing a bounded cooldown lockout (`SEC-L09`).
pub const MAX_OP_AUTH_FAILURES: usize = 5;
/// Rolling window in seconds during which failed operator token attempts accumulate (`SEC-L09`).
pub const OP_AUTH_FAILURE_WINDOW_SECS: u64 = 60;
/// Bounded lockout cooldown duration in seconds after [`MAX_OP_AUTH_FAILURES`] failures (`SEC-L09`).
pub const OP_AUTH_COOLDOWN_SECS: u64 = 30;

/// Returns the operator UI session cookie name per RFC 6265bis (§5.3):
/// `"__Host-mcpgw_session"` for HTTPS origins, or `"mcpgw_session"` for loopback HTTP dev mode.
#[must_use]
pub const fn session_cookie_name(is_https: bool) -> &'static str {
    if is_https {
        "__Host-mcpgw_session"
    } else {
        "mcpgw_session"
    }
}

pub(super) struct RegisteredClient {
    pub(super) client_id: ClientId,
    pub(super) secret_verifier: SingleVerifier,
    pub(super) redirect_uris: Vec<InboundRedirectUri>,
    pub(super) revocation_epoch: u64,
}

pub(super) struct RegisteredEndpoint {
    pub(super) name: EndpointName,
    pub(super) path: EndpointPath,
    pub(super) full_path: CleanPath,
    pub(super) well_known_path: String,
    pub(super) resource: CanonicalResource,
    pub(super) allowed_clients: BTreeSet<ClientId>,
    pub(super) client_revocation_epochs: BTreeMap<ClientId, u64>,
}

pub(super) enum OperatorAuthConfig {
    Authenticated { verifier: SingleVerifier },
    UnauthenticatedDev { verifier: Option<SingleVerifier> },
}

/// Immutable authentication configuration, HKDF-derived key sets, client verifiers,
/// and endpoint ACLs (M-4, §3).
///
/// Designed to be swapped cleanly via `Arc` / `ArcSwap` (v0.2) without disturbing
/// long-lived [`AuthRuntimeState`] (`ApprovedTable`, `CodeTable`, `admin_epoch`).
pub struct AuthConfigSnapshot {
    pub(super) public_base_url: PublicBaseUrl,
    pub(super) primary_keys: DerivedKeySet,
    pub(super) previous_keys: Option<DerivedKeySet>,
    pub(super) operator_auth: OperatorAuthConfig,
    pub(super) dummy_client_verifier: SingleVerifier,
    pub(super) tv_login_ttl_secs: u64,
    pub(super) access_token_ttl_secs: u64,
    pub(super) refresh_token_ttl_secs: u64,
    pub(super) max_grant_lifetime_secs: u64,
    pub(super) clients: BTreeMap<ClientId, RegisteredClient>,
    pub(super) endpoints: BTreeMap<EndpointName, RegisteredEndpoint>,
}

impl AuthConfigSnapshot {
    /// Validates `spec`, loads all configured secret files, derives HKDF-SHA256 subkeys
    /// (including optional `previous_signing_key`), and returns an immutable snapshot.
    pub fn open(spec: AuthSpec<Parsed>, creds_dir: Option<&Path>) -> Result<Self, OpenError> {
        let loaded = spec.load(creds_dir)?;
        Self::from_loaded(loaded)
    }

    fn from_loaded(loaded: LoadedAuthSpec) -> Result<Self, OpenError> {
        let (operator_salt, operator_auth) = match &loaded.operator_auth {
            LoadedOperatorAuth::Authenticated { token } => {
                let raw = token.expose(ExposeWitness::for_hkdf()).as_bytes();
                let salt = derive_operator_salt(raw);
                let verifier =
                    SingleVerifier::new(token.expose(ExposeWitness::for_verifier()).as_bytes())?;
                (Some(salt), OperatorAuthConfig::Authenticated { verifier })
            }
            LoadedOperatorAuth::UnauthenticatedDev { token } => match token {
                Some(tok) => {
                    let raw = tok.expose(ExposeWitness::for_hkdf()).as_bytes();
                    let salt = derive_operator_salt(raw);
                    let verifier =
                        SingleVerifier::new(tok.expose(ExposeWitness::for_verifier()).as_bytes())?;
                    (
                        Some(salt),
                        OperatorAuthConfig::UnauthenticatedDev {
                            verifier: Some(verifier),
                        },
                    )
                }
                None => (
                    None,
                    OperatorAuthConfig::UnauthenticatedDev { verifier: None },
                ),
            },
        };

        let primary_keys = DerivedKeySet::derive(
            loaded.signing_key.expose(ExposeWitness::for_hkdf()),
            operator_salt.as_deref(),
        );
        let previous_keys = loaded.previous_signing_key.as_ref().map(|prev| {
            DerivedKeySet::derive(
                prev.expose(ExposeWitness::for_hkdf()),
                operator_salt.as_deref(),
            )
        });
        let dummy_client_verifier = SingleVerifier::dummy()?;

        let mut clients = BTreeMap::new();
        for (cid, c) in loaded.clients {
            let secret_verifier = SingleVerifier::new(
                c.client_secret_file
                    .expose(ExposeWitness::for_verifier())
                    .as_bytes(),
            )?;
            clients.insert(
                cid.clone(),
                RegisteredClient {
                    client_id: cid,
                    secret_verifier,
                    redirect_uris: c.redirect_uris,
                    revocation_epoch: c.revocation_epoch,
                },
            );
        }

        let mut endpoints = BTreeMap::new();
        for (name, ep) in loaded.endpoints {
            let full_path = full_endpoint_path(&loaded.public_base_url, &ep.path);
            let well_known_path =
                well_known_protected_resource_path(&loaded.public_base_url, &ep.path);
            let resource =
                CanonicalResource::from_base_and_endpoint(&loaded.public_base_url, &ep.path);
            endpoints.insert(
                name.clone(),
                RegisteredEndpoint {
                    name,
                    path: ep.path,
                    full_path,
                    well_known_path,
                    resource,
                    allowed_clients: ep.clients,
                    client_revocation_epochs: ep.client_revocation_epochs,
                },
            );
        }

        Ok(Self {
            public_base_url: loaded.public_base_url,
            primary_keys,
            previous_keys,
            operator_auth,
            dummy_client_verifier,
            tv_login_ttl_secs: loaded.tv_login_ttl_secs,
            access_token_ttl_secs: loaded.access_token_ttl_secs,
            refresh_token_ttl_secs: loaded.refresh_token_ttl_secs,
            max_grant_lifetime_secs: loaded.max_grant_lifetime_secs,
            clients,
            endpoints,
        })
    }

    #[must_use]
    pub fn public_base_url(&self) -> &PublicBaseUrl {
        &self.public_base_url
    }

    /// Exact RFC 8414 / RFC 9207 issuer URL (no trailing slash).
    #[must_use]
    pub fn issuer(&self) -> &str {
        self.public_base_url.as_str()
    }

    #[must_use]
    pub fn allow_unauthenticated(&self) -> bool {
        matches!(
            self.operator_auth,
            OperatorAuthConfig::UnauthenticatedDev { .. }
        )
    }

    #[must_use]
    pub fn tv_login_ttl_secs(&self) -> u64 {
        self.tv_login_ttl_secs
    }

    #[must_use]
    pub fn access_token_ttl_secs(&self) -> u64 {
        self.access_token_ttl_secs
    }

    #[must_use]
    pub fn refresh_token_ttl_secs(&self) -> u64 {
        self.refresh_token_ttl_secs
    }

    #[must_use]
    pub fn max_grant_lifetime_secs(&self) -> u64 {
        self.max_grant_lifetime_secs
    }

    /// Returns `max(client.revocation_epoch, endpoint.client_revocation_epochs[client_id])` (§5.4).
    #[must_use]
    pub fn effective_revocation_epoch(&self, client_id: &ClientId, endpoint: &EndpointName) -> u64 {
        let client_epoch = self
            .clients
            .get(client_id)
            .map_or(0, |c| c.revocation_epoch);
        let ep_epoch = self
            .endpoints
            .get(endpoint)
            .and_then(|e| e.client_revocation_epochs.get(client_id).copied())
            .unwrap_or(0);
        client_epoch.max(ep_epoch)
    }

    /// Returns the per-flow cookie name (`__Host-mcpgw_flow.<fid>` over HTTPS, or
    /// `mcpgw_flow.<fid>` over loopback HTTP dev mode, §5.3).
    #[must_use]
    pub fn flow_cookie_name(&self, flow_id: &FlowId) -> String {
        if self.public_base_url.is_https() {
            format!("__Host-mcpgw_flow.{}", flow_id.as_str())
        } else {
            format!("mcpgw_flow.{}", flow_id.as_str())
        }
    }

    /// Iterates over configured client IDs (sorted deterministically).
    pub fn client_ids(&self) -> impl Iterator<Item = &ClientId> {
        self.clients.keys()
    }

    /// Iterates over configured endpoint names (sorted deterministically).
    pub fn endpoint_names(&self) -> impl Iterator<Item = &EndpointName> {
        self.endpoints.keys()
    }

    /// Returns the set of clients permitted on `endpoint`.
    #[must_use]
    pub fn clients_for_endpoint(&self, endpoint: &EndpointName) -> Option<&BTreeSet<ClientId>> {
        self.endpoints.get(endpoint).map(|e| &e.allowed_clients)
    }

    /// Returns all endpoints that `client_id` is authorized to access.
    #[must_use]
    pub fn endpoints_for_client(&self, client_id: &ClientId) -> Vec<&EndpointName> {
        self.endpoints
            .values()
            .filter(|e| e.allowed_clients.contains(client_id))
            .map(|e| &e.name)
            .collect()
    }

    /// RFC 8414 Authorization Server Metadata.
    #[must_use]
    pub fn authorization_server_metadata(&self) -> AuthorizationServerMetadata {
        AuthorizationServerMetadata::for_base_url(&self.public_base_url)
    }

    /// RFC 8414 path (`/.well-known/oauth-authorization-server[<base_path>]`).
    #[must_use]
    pub fn authorization_server_metadata_path(&self) -> String {
        well_known_authorization_server_path(&self.public_base_url)
    }

    /// RFC 9728 Protected Resource Metadata for a named endpoint.
    #[must_use]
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
    /// root fallback `/.well-known/oauth-protected-resource` when exactly one endpoint exists.
    #[must_use]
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
        if normalized == "/.well-known/oauth-protected-resource" && self.endpoints.len() == 1 {
            let ep = self.endpoints.values().next()?;
            return Some(ProtectedResourceMetadata::for_endpoint(
                &self.public_base_url,
                &ep.path,
            ));
        }
        None
    }

    #[must_use]
    pub fn endpoint_resource(&self, endpoint: &EndpointName) -> Option<&CanonicalResource> {
        self.endpoints.get(endpoint).map(|ep| &ep.resource)
    }

    #[must_use]
    pub fn endpoint_path(&self, endpoint: &EndpointName) -> Option<&EndpointPath> {
        self.endpoints.get(endpoint).map(|ep| &ep.path)
    }

    #[must_use]
    pub fn endpoint_full_path(&self, endpoint: &EndpointName) -> Option<&CleanPath> {
        self.endpoints.get(endpoint).map(|ep| &ep.full_path)
    }

    #[must_use]
    pub fn endpoint_resource_metadata_url(&self, endpoint: &EndpointName) -> Option<String> {
        let ep = self.endpoints.get(endpoint)?;
        Some(well_known_protected_resource_url(
            &self.public_base_url,
            &ep.path,
        ))
    }

    /// Resolves an endpoint name by its relative or full mount path.
    #[must_use]
    pub fn endpoint_for_path(&self, path: &str) -> Option<&EndpointName> {
        self.endpoints
            .values()
            .find(|ep| ep.path.as_str() == path || ep.full_path.as_str() == path)
            .map(|ep| &ep.name)
    }

    /// Formats a `401 Unauthorized` `WWW-Authenticate` Bearer challenge header.
    #[must_use]
    pub fn www_authenticate(&self, endpoint: &EndpointName) -> Option<String> {
        let meta_url = self.endpoint_resource_metadata_url(endpoint)?;
        Some(format_www_authenticate(&meta_url, None, &[]))
    }

    /// Formats a `401 Unauthorized` `WWW-Authenticate` challenge appropriate for `err`.
    #[must_use]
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
            | BearerError::Revoked
            | BearerError::AudienceMismatch
            | BearerError::ClientNotAuthorized
            | BearerError::UnknownEndpoint => Some("invalid_token"),
        };
        Some(format_www_authenticate(&meta_url, oauth_err, &[]))
    }

    /// Formats a `403 Forbidden` `WWW-Authenticate` header for `insufficient_scope`
    /// (guaranteed never to emit `offline_access`).
    #[must_use]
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
}

impl fmt::Debug for AuthConfigSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthConfigSnapshot")
            .field("issuer", &self.issuer())
            .field("allow_unauthenticated", &self.allow_unauthenticated())
            .field("has_previous_signing_key", &self.previous_keys.is_some())
            .field("client_count", &self.clients.len())
            .field("endpoint_count", &self.endpoints.len())
            .finish()
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct OpAuthThrottle {
    recent_failures: [UnixSecs; MAX_OP_AUTH_FAILURES],
    failure_len: usize,
    locked_until: Option<UnixSecs>,
}

impl OpAuthThrottle {
    fn check_lockout(&mut self, now: UnixSecs) -> Option<u64> {
        let until = self.locked_until?;
        if now < until {
            let remaining = until.elapsed_since(now);
            if remaining > OP_AUTH_COOLDOWN_SECS {
                // Defensive bound against backward wall-clock jumps.
                self.locked_until = Some(now.saturating_add(OP_AUTH_COOLDOWN_SECS));
                return Some(OP_AUTH_COOLDOWN_SECS);
            }
            return Some(remaining);
        }
        self.reset();
        None
    }

    fn record_failure(&mut self, now: UnixSecs) {
        let mut kept = 0usize;
        for i in 0..self.failure_len {
            let ts = self.recent_failures[i];
            if ts <= now && now.elapsed_since(ts) < OP_AUTH_FAILURE_WINDOW_SECS {
                self.recent_failures[kept] = ts;
                kept += 1;
            }
        }
        self.failure_len = kept;

        if self.failure_len < MAX_OP_AUTH_FAILURES {
            self.recent_failures[self.failure_len] = now;
            self.failure_len += 1;
        }
        if self.failure_len >= MAX_OP_AUTH_FAILURES {
            self.locked_until = Some(now.saturating_add(OP_AUTH_COOLDOWN_SECS));
        }
    }

    fn reset(&mut self) {
        self.failure_len = 0;
        self.locked_until = None;
    }
}

/// Long-lived mutable runtime state owned by `gateway-auth` (M-4, §3).
///
/// Separate from [`AuthConfigSnapshot`] so future config reloads preserve in-flight
/// approvals (`ApprovedTable`), authorization codes (`CodeTable`), startup table key,
/// operator login failure throttling, and the monotonic `admin_epoch` lower bound.
pub struct AuthRuntimeState {
    pub(super) boot_table_key: Zeroizing<[u8; 32]>,
    pub(super) approved: Mutex<ApprovedTable>,
    pub(super) codes: Mutex<CodeTable>,
    pub(super) op_auth_throttle: Mutex<OpAuthThrottle>,
    pub(super) admin_epoch: AtomicU64,
}

impl AuthRuntimeState {
    /// Initializes fresh RAM-only tables with a startup 256-bit CSPRNG `boot_table_key`
    /// (NOT derived from `signing_key`) and `initial_admin_epoch` (loaded from vault).
    pub fn new(initial_admin_epoch: u64) -> Result<Self, OpenError> {
        Ok(Self {
            boot_table_key: Zeroizing::new(random_bytes::<32>()?),
            approved: Mutex::new(ApprovedTable::new()),
            codes: Mutex::new(CodeTable::new()),
            op_auth_throttle: Mutex::new(OpAuthThrottle::default()),
            admin_epoch: AtomicU64::new(initial_admin_epoch),
        })
    }

    /// Returns the current monotonic `admin_epoch` lower bound enforced on operator UI sessions.
    #[must_use]
    pub fn admin_epoch(&self) -> u64 {
        self.admin_epoch.load(Ordering::Acquire)
    }

    /// Monotonically raises the in-memory `admin_epoch` lower bound (called by Layer 2
    /// immediately after `VaultAdmin::bump_admin_epoch()` on `POST /logout`, M-3).
    pub fn set_admin_epoch(&self, epoch: u64) {
        self.admin_epoch.fetch_max(epoch, Ordering::AcqRel);
    }

    #[cfg(test)]
    pub(crate) fn snapshot_for_test(&self) -> (ApprovedTable, CodeTable) {
        let approved = self
            .approved
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let codes = self.codes.lock().unwrap_or_else(|e| e.into_inner()).clone();
        (approved, codes)
    }

    #[cfg(test)]
    pub(crate) fn restore_for_test(&self, approved: ApprovedTable, codes: CodeTable) {
        *self.approved.lock().unwrap_or_else(|e| e.into_inner()) = approved;
        *self.codes.lock().unwrap_or_else(|e| e.into_inner()) = codes;
    }
}

impl fmt::Debug for AuthRuntimeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthRuntimeState")
            .field("admin_epoch", &self.admin_epoch())
            .finish_non_exhaustive()
    }
}

/// Inbound OAuth 2.1 Authorization Server, Bearer verifier, stateless TV-Login engine,
/// and operator authority TCB (`gateway-auth`).
///
/// Composes an immutable [`Arc<AuthConfigSnapshot>`] with a long-lived [`Arc<AuthRuntimeState>`],
/// holds zero disk state, and exposes zero secret types outside `gateway-auth`.
#[derive(Clone)]
pub struct AuthServer {
    pub(super) config: Arc<AuthConfigSnapshot>,
    pub(super) runtime: Arc<AuthRuntimeState>,
}

impl AuthServer {
    /// Opens a fresh `AuthServer` by loading `spec` into an [`AuthConfigSnapshot`] and
    /// creating a new [`AuthRuntimeState`] initialized with `initial_admin_epoch`.
    pub fn open(
        spec: AuthSpec<Parsed>,
        creds_dir: Option<&Path>,
        initial_admin_epoch: u64,
    ) -> Result<Self, OpenError> {
        let config = Arc::new(AuthConfigSnapshot::open(spec, creds_dir)?);
        let runtime = Arc::new(AuthRuntimeState::new(initial_admin_epoch)?);
        Ok(Self { config, runtime })
    }

    /// Composes an `AuthServer` from an existing config snapshot and runtime state.
    #[must_use]
    pub fn from_parts(config: Arc<AuthConfigSnapshot>, runtime: Arc<AuthRuntimeState>) -> Self {
        Self { config, runtime }
    }

    /// Returns a view bound to `new_config` while preserving the exact same [`AuthRuntimeState`].
    #[must_use]
    pub fn with_config(&self, new_config: Arc<AuthConfigSnapshot>) -> Self {
        Self {
            config: new_config,
            runtime: Arc::clone(&self.runtime),
        }
    }

    #[must_use]
    pub fn config(&self) -> &Arc<AuthConfigSnapshot> {
        &self.config
    }

    #[must_use]
    pub fn runtime(&self) -> &Arc<AuthRuntimeState> {
        &self.runtime
    }

    // ---- Metadata & Discovery delegates ----

    #[must_use]
    pub fn public_base_url(&self) -> &PublicBaseUrl {
        self.config.public_base_url()
    }

    #[must_use]
    pub fn issuer(&self) -> &str {
        self.config.issuer()
    }

    #[must_use]
    pub fn allow_unauthenticated(&self) -> bool {
        self.config.allow_unauthenticated()
    }

    #[must_use]
    pub fn flow_cookie_name(&self, flow_id: &FlowId) -> String {
        self.config.flow_cookie_name(flow_id)
    }

    pub fn client_ids(&self) -> impl Iterator<Item = &ClientId> {
        self.config.client_ids()
    }

    pub fn endpoint_names(&self) -> impl Iterator<Item = &EndpointName> {
        self.config.endpoint_names()
    }

    #[must_use]
    pub fn clients_for_endpoint(&self, endpoint: &EndpointName) -> Option<&BTreeSet<ClientId>> {
        self.config.clients_for_endpoint(endpoint)
    }

    #[must_use]
    pub fn endpoints_for_client(&self, client_id: &ClientId) -> Vec<&EndpointName> {
        self.config.endpoints_for_client(client_id)
    }

    #[must_use]
    pub fn authorization_server_metadata(&self) -> AuthorizationServerMetadata {
        self.config.authorization_server_metadata()
    }

    #[must_use]
    pub fn authorization_server_metadata_path(&self) -> String {
        self.config.authorization_server_metadata_path()
    }

    #[must_use]
    pub fn protected_resource_metadata(
        &self,
        endpoint: &EndpointName,
    ) -> Option<ProtectedResourceMetadata> {
        self.config.protected_resource_metadata(endpoint)
    }

    #[must_use]
    pub fn protected_resource_metadata_by_well_known_path(
        &self,
        request_path: &str,
    ) -> Option<ProtectedResourceMetadata> {
        self.config
            .protected_resource_metadata_by_well_known_path(request_path)
    }

    #[must_use]
    pub fn endpoint_resource(&self, endpoint: &EndpointName) -> Option<&CanonicalResource> {
        self.config.endpoint_resource(endpoint)
    }

    #[must_use]
    pub fn endpoint_path(&self, endpoint: &EndpointName) -> Option<&EndpointPath> {
        self.config.endpoint_path(endpoint)
    }

    #[must_use]
    pub fn endpoint_full_path(&self, endpoint: &EndpointName) -> Option<&CleanPath> {
        self.config.endpoint_full_path(endpoint)
    }

    #[must_use]
    pub fn endpoint_resource_metadata_url(&self, endpoint: &EndpointName) -> Option<String> {
        self.config.endpoint_resource_metadata_url(endpoint)
    }

    #[must_use]
    pub fn endpoint_for_path(&self, path: &str) -> Option<&EndpointName> {
        self.config.endpoint_for_path(path)
    }

    #[must_use]
    pub fn www_authenticate(&self, endpoint: &EndpointName) -> Option<String> {
        self.config.www_authenticate(endpoint)
    }

    #[must_use]
    pub fn www_authenticate_for_error(
        &self,
        endpoint: &EndpointName,
        err: &BearerError,
    ) -> Option<String> {
        self.config.www_authenticate_for_error(endpoint, err)
    }

    #[must_use]
    pub fn www_authenticate_insufficient_scope(
        &self,
        endpoint: &EndpointName,
        scopes: &[&str],
    ) -> Option<String> {
        self.config
            .www_authenticate_insufficient_scope(endpoint, scopes)
    }

    // ---- Operator Authentication & admin_epoch (M-3, C2) ----

    /// Returns the current monotonic `admin_epoch` lower bound.
    #[must_use]
    pub fn admin_epoch(&self) -> u64 {
        self.runtime.admin_epoch()
    }

    /// Monotonically raises `admin_epoch` (called after `VaultAdmin::bump_admin_epoch()`).
    pub fn set_admin_epoch(&self, epoch: u64) {
        self.runtime.set_admin_epoch(epoch);
    }

    /// Constant-time verification of `operator_token`, returning an unforgeable [`OperatorProof`]
    /// and a freshly signed 12-hour UI session cookie (`v2.<admin_epoch>.<exp>.<sig>`).
    ///
    /// Enforces deterministic failure throttling (`SEC-L09`): after [`MAX_OP_AUTH_FAILURES`]
    /// failed attempts within [`OP_AUTH_FAILURE_WINDOW_SECS`], subsequent attempts are rejected
    /// with [`OperatorAuthError::RateLimited`] for [`OP_AUTH_COOLDOWN_SECS`]. A successful login
    /// resets the failure counter.
    pub fn verify_operator_token(
        &self,
        candidate: &str,
        now: UnixSecs,
    ) -> Result<(OperatorProof, SessionCookieValue), OperatorAuthError> {
        let verifier = match &self.config.operator_auth {
            OperatorAuthConfig::Authenticated { verifier } => verifier,
            OperatorAuthConfig::UnauthenticatedDev {
                verifier: Some(verifier),
            } => verifier,
            OperatorAuthConfig::UnauthenticatedDev { verifier: None } => {
                return Err(OperatorAuthError::TokenAuthDisabled);
            }
        };

        {
            let mut throttle = self
                .runtime
                .op_auth_throttle
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(retry_after_secs) = throttle.check_lockout(now) {
                return Err(OperatorAuthError::RateLimited { retry_after_secs });
            }
            if !verifier.verify(candidate.as_bytes()) {
                throttle.record_failure(now);
                return Err(OperatorAuthError::InvalidToken);
            }
            throttle.reset();
        }

        let epoch = self.runtime.admin_epoch();
        let cookie = wire_token::mint_ui_session(&self.config.primary_keys, epoch, now)
            .ok_or(OperatorAuthError::TokenAuthDisabled)?;
        Ok((OperatorProof::new(), cookie))
    }

    /// Constant-time verification of an operator UI session cookie (`v2.<epoch>.<exp>.<sig>`),
    /// accepting primary or optional previous `k_ui` and enforcing `now < exp` AND
    /// `cookie_epoch >= self.admin_epoch()`.
    pub fn verify_operator_session(
        &self,
        cookie: &str,
        now: UnixSecs,
    ) -> Result<OperatorProof, OperatorAuthError> {
        wire_token::verify_ui_session(
            &self.config.primary_keys,
            self.config.previous_keys.as_ref(),
            cookie,
            self.runtime.admin_epoch(),
            now,
        )
        .map(|()| OperatorProof::new())
        .map_err(|e| match e {
            SessionVerifyError::Disabled => OperatorAuthError::TokenAuthDisabled,
            SessionVerifyError::Malformed | SessionVerifyError::BadSignature => {
                OperatorAuthError::InvalidSession
            }
            SessionVerifyError::Expired => OperatorAuthError::SessionExpired,
            SessionVerifyError::Revoked => OperatorAuthError::SessionRevoked,
        })
    }

    /// Issues an [`OperatorProof`] without credentials ONLY when `allow_unauthenticated == true`
    /// (verified via the config `Parsed -> Loaded` phase).
    pub fn issue_unauthenticated_operator_proof(&self) -> Result<OperatorProof, OperatorAuthError> {
        match &self.config.operator_auth {
            OperatorAuthConfig::UnauthenticatedDev { .. } => Ok(OperatorProof::new()),
            OperatorAuthConfig::Authenticated { .. } => {
                Err(OperatorAuthError::AuthenticationRequired)
            }
        }
    }

    // ---- Bearer Access Token v2 Verification (C1, M-3, M-4, M-8) ----

    /// Verifies a raw Bearer Access Token v2 (`mg_at_v2`) against `endpoint` and mints an
    /// unforgeable [`EndpointGrant`] required to enter [`crate::EndpointTable::enter`].
    pub fn verify_bearer(
        &self,
        endpoint: &EndpointName,
        bearer_token: &str,
        now: UnixSecs,
    ) -> Result<EndpointGrant, BearerError> {
        let cfg = &self.config;
        let ep = cfg
            .endpoints
            .get(endpoint)
            .ok_or(BearerError::UnknownEndpoint)?;

        let claims = wire_token::verify::<AccessTokenKind>(
            &cfg.primary_keys,
            cfg.previous_keys.as_ref(),
            bearer_token,
            now,
            cfg.max_grant_lifetime_secs,
        )
        .map_err(|_| BearerError::InvalidToken)?;

        if claims.ep != *endpoint || claims.aud != ep.resource {
            return Err(BearerError::AudienceMismatch);
        }

        if !cfg.clients.contains_key(&claims.cid) || !ep.allowed_clients.contains(&claims.cid) {
            return Err(BearerError::ClientNotAuthorized);
        }

        let eff_epoch = cfg.effective_revocation_epoch(&claims.cid, endpoint);
        if claims.generation < eff_epoch {
            return Err(BearerError::Revoked);
        }

        Ok(EndpointGrant::new(
            ep.name.clone(),
            claims.cid,
            claims.gid,
            claims.aud,
            claims.exp,
        ))
    }

    /// Parses an HTTP `Authorization: Bearer <token>` header and verifies it against `endpoint`.
    pub fn verify_authorization_header(
        &self,
        endpoint: &EndpointName,
        auth_header: Option<&str>,
        now: UnixSecs,
    ) -> Result<EndpointGrant, BearerError> {
        let raw = auth_header.ok_or(BearerError::MissingToken)?;
        let tok = parse_bearer_header(raw).ok_or(BearerError::MalformedHeader)?;
        self.verify_bearer(endpoint, tok, now)
    }

    #[cfg(test)]
    pub(crate) fn pending_code_count(&self) -> usize {
        self.runtime
            .codes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    #[cfg(test)]
    pub(crate) fn raw_approved_count(&self) -> usize {
        self.runtime
            .approved
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .raw_len()
    }
}

impl fmt::Debug for AuthServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthServer")
            .field("config", &self.config)
            .field("runtime", &self.runtime)
            .finish()
    }
}

/// Parses an RFC 6750 `Authorization: Bearer <token>` header strictly (case-insensitive scheme,
/// printable non-whitespace ASCII token).
#[must_use]
pub fn parse_bearer_header(header: &str) -> Option<&str> {
    let (scheme, rest) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim_start_matches(' ');
    if token.is_empty()
        || token
            .bytes()
            .any(|b| b < 0x21 || b == 0x7f || b.is_ascii_whitespace())
    {
        return None;
    }
    Some(token)
}
