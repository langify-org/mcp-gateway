use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use gateway_core::{
    CleanPath, Guarded, Parsed, PublicBaseUrl, TransportError, UnixSecs, UpstreamId,
};
use http::StatusCode;
use http::header::{HeaderName, HeaderValue};
use http_body::Body;
use http_body_util::{BodyExt, Limited};
use serde::Serialize;
use subtle::ConstantTimeEq;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use zeroize::Zeroizing;

use crate::chain::{
    Chain, Displaced, EndpointsSummary, Issuer, PinnedEndpoints, VaultOpenError, VaultStore,
};
use crate::lifecycle::{
    CredentialStateKind, Effect, Event, HandshakeResult, LeaseEffect, LifecycleFailure,
    MAX_PENDING_GLOBAL, PendingEntry, PendingError, PendingTable, RefreshHttpOutcome, RefreshJob,
    ReplayEffect, Slot,
};
use crate::oauth::{
    self, AuthorizeUrlParams, CallbackParseError, ExchangeCodeParams, OAuthError,
    RefreshTokenParams, RemoteRevocation,
};
use crate::outbound::{OutboundClient, OutboundError, UpstreamAuthRef};
use crate::pipeline::{
    Armed, EffectiveTimeouts, OutboundRequest, OutboundResponse, Post, Req, ResponseTimeoutPolicy,
    UpstreamEntry, UpstreamTable, VaultBody, finalize_upstream_response, full_body,
};
use crate::refined::CredentialId;
use crate::secret::{
    Access, OAuthClient, Secret, SecretError, Static, hex_decode_32, hmac_sha256, random_key_bytes,
    random_urlsafe,
};
use crate::spec::{
    ConfigError, CredentialSpec, EndpointMode, InjectAs, Loaded, OAuthCommon, VaultSpec,
};
use crate::time::unix_now;

const REPLAY_MAX_BYTES: u64 = 65_536;
const WATCH_TIMEOUT: Duration = Duration::from_secs(35);
const FLOW_NONCE_ENCODED_LEN: usize = 43;

/// `tracing` target of the audit trail: one `INFO` event per forwarded request and per
/// admin action. Events carry upstream/credential IDs and outcomes — never tokens,
/// header values, query strings, or bodies.
pub const AUDIT_TARGET: &str = "token_vault::audit";

/// Parses a 64-character hexadecimal endpoints fingerprint (returned in [`BeginOutcome::Confirm`]).
#[must_use]
pub fn parse_endpoints_fingerprint_hex(hex: &str) -> Option<[u8; 32]> {
    hex_decode_32(hex).ok()
}

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("unsupported vault format version {found} (expected {expected})")]
    UnsupportedVaultVersion { found: u32, expected: u32 },
    #[error("vault open failed: {0}")]
    Vault(String),
    #[error("outbound HTTP client failed: {0}")]
    Outbound(String),
    #[error("secret initialization failed: {0}")]
    Secret(String),
}

impl From<VaultOpenError> for OpenError {
    fn from(e: VaultOpenError) -> Self {
        match e {
            VaultOpenError::UnsupportedVersion { found, expected } => {
                Self::UnsupportedVaultVersion { found, expected }
            }
            VaultOpenError::Sealed(s) => Self::Vault(s.to_string()),
            VaultOpenError::Rng(r) => Self::Secret(r.to_string()),
        }
    }
}

impl From<OutboundError> for OpenError {
    fn from(e: OutboundError) -> Self {
        Self::Outbound(e.to_string())
    }
}

impl From<SecretError> for OpenError {
    fn from(e: SecretError) -> Self {
        Self::Secret(e.to_string())
    }
}

/// Error decoding an opaque [`FlowNonce`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FlowNonceError {
    #[error("invalid flow nonce (expected canonical 43-char base64url encoding of 32 bytes)")]
    InvalidFormat,
}

/// Opaque 256-bit CSPRNG token binding an upstream OAuth connect initiation
/// ([`VaultAdmin::begin_connect`]) to its callback completion ([`VaultAdmin::finish_connect`]).
///
/// Layer 2 (`mcp-gateway`) stores [`FlowNonce::encode`] in an `HttpOnly` cookie
/// (`__Host-mcpgw_oauth_flow` / `mcpgw_oauth_flow`) and reconstructs it with
/// [`FlowNonce::decode`]; `token-vault` itself has zero cookie logic.
///
/// `!Clone`, zeroized on drop, redacted in `Debug`, and compared in constant time.
pub struct FlowNonce(Zeroizing<[u8; 32]>);

impl FlowNonce {
    pub(crate) fn generate() -> Result<Self, SecretError> {
        Ok(Self(random_key_bytes::<32>()?))
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encodes the 256-bit nonce as a canonical 43-character unpadded URL-safe Base64 string.
    #[must_use]
    pub fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0.as_slice())
    }

    /// Strictly decodes a canonical 43-character unpadded URL-safe Base64 string into a [`FlowNonce`].
    pub fn decode(raw: &str) -> Result<Self, FlowNonceError> {
        if raw.len() != FLOW_NONCE_ENCODED_LEN {
            return Err(FlowNonceError::InvalidFormat);
        }
        let decoded = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(raw)
                .map_err(|_| FlowNonceError::InvalidFormat)?,
        );
        if decoded.len() != 32 {
            return Err(FlowNonceError::InvalidFormat);
        }
        let mut buf = Zeroizing::new([0u8; 32]);
        buf.copy_from_slice(&decoded);
        if URL_SAFE_NO_PAD.encode(buf.as_slice()) != raw {
            return Err(FlowNonceError::InvalidFormat);
        }
        Ok(Self(buf))
    }
}

impl PartialEq for FlowNonce {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&*other.0).into()
    }
}

impl Eq for FlowNonce {}

impl fmt::Debug for FlowNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FlowNonce([redacted])")
    }
}

impl FromStr for FlowNonce {
    type Err = FlowNonceError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::decode(s)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum VaultAdminError {
    #[error("unknown credential `{0}`")]
    UnknownCredential(CredentialId),
    #[error("credential `{0}` is static")]
    NotOAuthCredential(CredentialId),
    #[error("DCR requires a registration_endpoint")]
    MissingRegistrationEndpoint,
    #[error("OAuth error: {0}")]
    OAuth(String),
    #[error("{0}")]
    InvalidCallback(String),
    #[error("authorization denied: {0}")]
    AuthorizationDenied(String),
    #[error("pending authorization error: {0}")]
    Pending(#[source] PendingError),
    #[error("authorization flow superseded")]
    StaleFlow,
    #[error("vault error: {0}")]
    Vault(String),
    #[error("entropy error: {0}")]
    Entropy(String),
}

impl From<OAuthError> for VaultAdminError {
    fn from(e: OAuthError) -> Self {
        Self::OAuth(e.to_string())
    }
}

impl From<CallbackParseError> for VaultAdminError {
    fn from(e: CallbackParseError) -> Self {
        match e {
            CallbackParseError::Invalid(m) => Self::InvalidCallback(m),
            CallbackParseError::Denied(m) => Self::AuthorizationDenied(m),
        }
    }
}

impl From<PendingError> for VaultAdminError {
    fn from(e: PendingError) -> Self {
        match e {
            PendingError::StaleEpoch => Self::StaleFlow,
            other => Self::Pending(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CredentialStatus {
    pub id: CredentialId,
    pub kind: &'static str,
    pub upstreams: Vec<UpstreamId>,
    pub state: CredentialStateKind,
    pub expires_at: Option<String>,
    pub has_refresh_token: bool,
    pub has_dcr_registration: bool,
    pub pinned_endpoints: Option<EndpointsSummary>,
    pub last_error: Option<String>,
    pub backoff_active: bool,
    pub manual_paste: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatusReport {
    pub admin_epoch: u64,
    pub credentials: Vec<CredentialStatus>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum BeginOutcome {
    Confirm {
        endpoints: EndpointsSummary,
        changed: bool,
        fingerprint_hex: String,
    },
    Redirect {
        authorize_url: String,
        flow_nonce: FlowNonce,
        manual_paste_redirect_uri: Option<String>,
    },
}

// =============================================================================
// Shared Slot, Unified Effect Interpreter & Detached Refresh Tracker
// =============================================================================

struct StaticCred {
    secret: Secret<Static>,
    inject: InjectAs,
}

enum ClientKind {
    Static(String, Option<Secret<OAuthClient>>),
    Dcr(String),
}

struct SlotHandle {
    id: CredentialId,
    slot: Mutex<Slot>,
    watch_tx: watch::Sender<u64>,
    kind: &'static str,
    common: OAuthCommon,
    client: ClientKind,
    redir: String,
    manual_paste: bool,
    upstreams: Vec<UpstreamId>,
}

impl SlotHandle {
    fn lock(&self) -> MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn step(&self, ev: Event) -> Vec<Effect> {
        self.lock().step(Instant::now(), unix_now().as_u64(), ev)
    }
    fn notify(&self) {
        self.watch_tx.send_modify(|v| *v = v.wrapping_add(1));
    }
    fn static_cid(&self) -> Option<&str> {
        if let ClientKind::Static(id, _) = &self.client {
            Some(id)
        } else {
            None
        }
    }
    fn secret(&self) -> Option<&Secret<OAuthClient>> {
        if let ClientKind::Static(_, s) = &self.client {
            s.as_ref()
        } else {
            None
        }
    }
    fn cid<'a>(&'a self, iss: &'a Issuer) -> Option<&'a str> {
        iss.registration
            .as_ref()
            .map(|r| r.client_id.as_str())
            .or_else(|| self.static_cid())
    }
}

struct RefreshTracker {
    in_flight: AtomicUsize,
    drained: Notify,
}

impl RefreshTracker {
    fn track(self: &Arc<Self>) -> InFlightGuard {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        InFlightGuard(Arc::clone(self))
    }
}

/// Pre-spawn RAII guard keeping `ShutdownHandle::drain` blocked until detached work exits.
struct InFlightGuard(Arc<RefreshTracker>);
impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.0.in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.drained.notify_waiters();
        }
    }
}

/// Unified RAII guard: fires `Event::Watchdog` on panic/abort, then releases `InFlightGuard`.
struct RefreshGuard {
    slot: Arc<SlotHandle>,
    _in_flight: InFlightGuard,
    epoch: u64,
    disarmed: bool,
}

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            for eff in self.slot.step(Event::Watchdog(self.epoch)) {
                if matches!(eff, Effect::WakeWaiters) {
                    self.slot.notify();
                }
            }
        }
    }
}

struct RefreshSink {
    vault: VaultStore,
    outbound: OutboundClient,
    tracker: Arc<RefreshTracker>,
}

impl RefreshSink {
    fn spawn(&self, slot: Arc<SlotHandle>, job: RefreshJob) {
        let (vault, out) = (self.vault.clone(), self.outbound.clone());
        let in_flight = self.tracker.track();
        tokio::spawn(async move {
            let mut guard = RefreshGuard {
                slot: Arc::clone(&slot),
                _in_flight: in_flight,
                epoch: job.flight_epoch,
                disarmed: false,
            };
            let outcome = match slot.cid(&job.issuer).map(str::to_owned) {
                Some(cid) => {
                    let t = job
                        .deadline
                        .saturating_duration_since(Instant::now())
                        .max(Duration::from_millis(10));
                    let res = slot.common.resource.as_ref();
                    oauth::refresh_token(
                        &out,
                        RefreshTokenParams {
                            endpoints: &job.issuer.endpoints,
                            client_id: &cid,
                            client_secret: slot.secret(),
                            refresh: job.refresh,
                            resource: res,
                            timeout: t,
                        },
                    )
                    .await
                }
                None => RefreshHttpOutcome::Transient("missing client_id".into(), job.refresh),
            };
            guard.disarmed = true;
            let ev = Event::RefreshHttpDone {
                flight_epoch: job.flight_epoch,
                issuer: job.issuer,
                outcome,
            };
            let _report = interpret_effects(&slot, &vault, &out, slot.step(ev), true).await;
        });
    }
}

/// Everything the effect interpreter observed, so callers report facts rather than intent.
struct EffectReport {
    handshake: Option<HandshakeResult>,
    vault_error: Option<String>,
    revocation: RemoteRevocation,
}

async fn interpret_effects(
    slot: &Arc<SlotHandle>,
    vault: &VaultStore,
    out: &OutboundClient,
    effects: Vec<Effect>,
    feed_persisted: bool,
) -> EffectReport {
    let (mut revokes, mut persists, mut hs, mut verr) =
        (Displaced::default(), Vec::new(), None, None);
    for eff in effects {
        match eff {
            Effect::Persist { epoch, txn, record } => persists.push((epoch, txn, *record)),
            Effect::RevokeRemote(d) => revokes.0.extend(d.0),
            Effect::HandshakeReply(_, r) => hs = Some(r),
            Effect::WakeWaiters => slot.notify(),
            _ => {}
        }
    }
    for (epoch, txn, rec) in persists {
        let res = vault.save_record(slot.id.clone(), epoch, txn, rec).await;
        if let Err(ref e) = res {
            verr = Some(e.to_string());
        }
        if feed_persisted {
            let ok = matches!(res, Ok(true));
            for f in slot.step(Event::Persisted { txn, ok }) {
                match f {
                    Effect::RevokeRemote(d) => revokes.0.extend(d.0),
                    Effect::WakeWaiters => slot.notify(),
                    Effect::HandshakeReply(Some(t), r) if t == txn => hs = Some(r),
                    _ => {}
                }
            }
        }
    }
    let revocation = oauth::revoke_displaced(out, revokes, slot.static_cid(), slot.secret()).await;
    if matches!(
        revocation,
        RemoteRevocation::NoEndpoint | RemoteRevocation::Unconfirmed
    ) {
        tracing::warn!(
            target: AUDIT_TARGET,
            credential = %slot.id,
            outcome = ?revocation,
            "displaced tokens were forgotten locally but NOT confirmed revoked at the provider"
        );
    }
    EffectReport {
        handshake: hs,
        vault_error: verr,
        revocation,
    }
}

// =============================================================================
// Public Disjoint Handles: `ShutdownHandle`, `VaultClient`, `VaultAdmin` (!Clone)
// =============================================================================

#[derive(Clone)]
pub struct ShutdownHandle(Arc<RefreshTracker>);

impl ShutdownHandle {
    pub async fn drain(&self, timeout: Duration) {
        let dl = tokio::time::Instant::now() + timeout;
        while self.0.in_flight.load(Ordering::Acquire) > 0 {
            let n = self.0.drained.notified();
            if self.0.in_flight.load(Ordering::Acquire) == 0 {
                break;
            }
            if tokio::time::timeout_at(dl, n).await.is_err() {
                break;
            }
        }
    }
}

/// Outbound HTTP/SSE transport handle keyed by global [`UpstreamId`].
///
/// Supports authenticated (OAuth 2.1 or static) and unauthenticated (`credential = None`)
/// upstreams with separate [`rpc_permits`](Self::send_rpc) and
/// [`stream_permits`](Self::open_stream) concurrency pools and typed
/// [`gateway_core::TransportError`] returns (never emits HTTP `401` or synthetic JSON errors).
#[derive(Clone)]
pub struct VaultClient(Arc<VaultClientInner>);

struct VaultClientInner {
    upstreams: UpstreamTable,
    static_creds: BTreeMap<CredentialId, StaticCred>,
    slots: BTreeMap<CredentialId, Arc<SlotHandle>>,
    outbound: OutboundClient,
    rpc_permits: Arc<Semaphore>,
    stream_permits: Arc<Semaphore>,
    margin: u64,
    refresher: Arc<RefreshSink>,
    admin_epoch: Arc<AtomicU64>,
}

impl fmt::Debug for VaultClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultClient")
            .field("upstreams", &self.0.upstreams.ids())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
enum DispatchPool {
    Rpc,
    Stream { idle_timeout: Option<Duration> },
}

fn map_outbound_err(err: OutboundError, upstream: UpstreamId) -> TransportError {
    match err {
        OutboundError::ConnectTimeout => {
            Post::ConnectTimeout.into_transport_error(upstream, None, None)
        }
        OutboundError::HeaderTimeout | OutboundError::Timeout => {
            Post::HeaderTimeout.into_transport_error(upstream, None, None)
        }
        OutboundError::InvalidAuthHeader => Post::Protocol.into_transport_error(
            upstream,
            None,
            Some("invalid upstream auth header".to_owned()),
        ),
        OutboundError::Build(msg) => Post::Protocol.into_transport_error(upstream, None, Some(msg)),
        OutboundError::Request(e) => {
            Post::UpstreamUnreachable.into_transport_error(upstream, None, Some(e.to_string()))
        }
        OutboundError::Body(e) => {
            Post::UpstreamUnreachable.into_transport_error(upstream, None, Some(e.to_string()))
        }
        OutboundError::ResponseTooLarge(n) => Post::Protocol.into_transport_error(
            upstream,
            None,
            Some(format!("response exceeded {n} bytes")),
        ),
        OutboundError::HttpStatus(st) => Post::Protocol.into_transport_error(
            upstream,
            None,
            Some(format!("unexpected HTTP {st}")),
        ),
        OutboundError::Json(e) => {
            Post::Protocol.into_transport_error(upstream, None, Some(e.to_string()))
        }
    }
}

fn map_lifecycle_failure(
    slot: &SlotHandle,
    fail: LifecycleFailure,
    upstream: UpstreamId,
) -> TransportError {
    let post = Post::from(fail);
    let retry_after = match fail {
        LifecycleFailure::Backoff => slot.lock().backoff_remaining_secs(Instant::now()),
        LifecycleFailure::NeedsLogin | LifecycleFailure::UpstreamUnauthorized => None,
    };
    post.into_transport_error(upstream, retry_after, None)
}

impl VaultClient {
    #[doc(hidden)]
    pub fn set_refresh_timeout(&self, timeout: Duration) {
        let d = timeout.clamp(Duration::from_secs(1), Duration::from_secs(300));
        for s in self.0.slots.values() {
            s.lock().set_watchdog_timeout(d);
        }
    }

    /// Returns `true` if `upstream` is configured in this vault.
    #[must_use]
    pub fn has_upstream(&self, upstream: &UpstreamId) -> bool {
        self.0.upstreams.contains(upstream)
    }

    /// Returns all configured [`UpstreamId`]s in deterministic sorted order.
    #[must_use]
    pub fn upstreams(&self) -> Vec<UpstreamId> {
        self.0.upstreams.ids()
    }

    /// Returns the current persisted vault `admin_epoch` (read-only bootstrap helper so
    /// Layer 2 can initialize `gateway-auth` session verification at startup without
    /// requiring an `OperatorProof`). Mutating `admin_epoch` requires
    /// `Guarded<VaultAdmin, P>::access(&proof).bump_admin_epoch()`.
    #[must_use]
    pub fn current_admin_epoch(&self) -> u64 {
        self.0.admin_epoch.load(Ordering::Acquire)
    }

    /// Sends an RPC request using the dedicated `rpc_permits` pool.
    ///
    /// - Enforces `connect_timeout` and `rpc_header_timeout` (with optional per-upstream override).
    /// - If the upstream responds with `Content-Type: text/event-stream`, switches body reading
    ///   to `stream_idle_timeout` and lifts `rpc_json_total_timeout` so long-running SSE
    ///   `tools/call` progress streams are not prematurely aborted.
    /// - Otherwise enforces both `rpc_json_total_timeout` and `stream_idle_timeout`.
    pub async fn send_rpc(
        &self,
        upstream: &UpstreamId,
        req: OutboundRequest,
    ) -> Result<OutboundResponse, TransportError> {
        self.send_inner(upstream, req, DispatchPool::Rpc).await
    }

    /// Opens a long-lived upstream stream (e.g. `subscriptions/listen`) using the dedicated
    /// `stream_permits` pool (isolated from `rpc_permits`).
    ///
    /// Enforces `connect_timeout` and `rpc_header_timeout`, and does **not** enforce total or
    /// idle timeouts so quiet subscription streams stay alive until closed or dropped.
    pub async fn open_stream(
        &self,
        upstream: &UpstreamId,
        req: OutboundRequest,
    ) -> Result<OutboundResponse, TransportError> {
        self.open_stream_with_idle_timeout(upstream, req, None)
            .await
    }

    /// Like [`VaultClient::open_stream`], with an optional per-call idle timeout.
    pub async fn open_stream_with_idle_timeout(
        &self,
        upstream: &UpstreamId,
        req: OutboundRequest,
        idle_timeout: Option<Duration>,
    ) -> Result<OutboundResponse, TransportError> {
        self.send_inner(upstream, req, DispatchPool::Stream { idle_timeout })
            .await
    }

    async fn send_inner(
        &self,
        upstream: &UpstreamId,
        req: OutboundRequest,
        pool: DispatchPool,
    ) -> Result<OutboundResponse, TransportError> {
        let sem = match pool {
            DispatchPool::Rpc => Arc::clone(&self.0.rpc_permits),
            DispatchPool::Stream { .. } => Arc::clone(&self.0.stream_permits),
        };
        let Ok(permit) = sem.try_acquire_owned() else {
            return Err(Post::Overloaded.into_transport_error(upstream.clone(), None, None));
        };

        let started = Instant::now();
        let request_started = tokio::time::Instant::now();
        let method = req.method.clone();
        let pool_name = match pool {
            DispatchPool::Rpc => "rpc",
            DispatchPool::Stream { .. } => "stream",
        };

        let armed = Req::from_outbound(req)
            .sanitize()
            .map_err(|pre| pre.into_transport_error(upstream.clone()))?
            .route(upstream, &self.0.upstreams)
            .map_err(|pre| pre.into_transport_error(upstream.clone()))?
            .arm()
            .map_err(|post| {
                post.into_transport_error(
                    upstream.clone(),
                    None,
                    Some("armed URI failed canonical postcondition".to_owned()),
                )
            })?;

        let entry = armed.upstream;
        let policy = match pool {
            DispatchPool::Rpc => ResponseTimeoutPolicy::Rpc {
                request_started,
                json_total: entry.timeouts.json_total,
                stream_idle: entry.timeouts.stream_idle,
            },
            DispatchPool::Stream { idle_timeout } => ResponseTimeoutPolicy::Stream { idle_timeout },
        };
        let cred_id = entry.credential.clone();
        let result = self.forward_armed(armed, permit, policy).await;

        match &result {
            Ok(resp) => {
                tracing::info!(
                    target: AUDIT_TARGET,
                    %method,
                    %upstream,
                    pool = pool_name,
                    credential = cred_id.as_ref().map(tracing::field::display),
                    status = resp.status.as_u16(),
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "vault upstream request"
                );
            }
            Err(err) => {
                tracing::info!(
                    target: AUDIT_TARGET,
                    %method,
                    %upstream,
                    pool = pool_name,
                    credential = cred_id.as_ref().map(tracing::field::display),
                    error = %err,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "vault upstream request failed"
                );
            }
        }
        result
    }

    async fn dispatch_upstream(
        &self,
        req: Armed<'_, VaultBody>,
        auth: Option<UpstreamAuthRef<'_>>,
    ) -> Result<http::Response<hyper::body::Incoming>, TransportError> {
        let upstream = req.upstream.id.clone();
        let header_timeout = req.upstream.timeouts.header;
        self.0
            .outbound
            .send_upstream_request(req, auth, header_timeout)
            .await
            .map_err(|e| map_outbound_err(e, upstream))
    }

    fn step_slot(&self, slot: &Arc<SlotHandle>, ev: Event) -> Vec<Effect> {
        let mut rest = Vec::new();
        for eff in slot.step(ev) {
            match eff {
                Effect::SpawnRefresh(job) => self.0.refresher.spawn(Arc::clone(slot), job),
                Effect::WakeWaiters => slot.notify(),
                other => rest.push(other),
            }
        }
        rest
    }

    async fn forward_armed(
        &self,
        armed: Armed<'_, VaultBody>,
        permit: OwnedSemaphorePermit,
        policy: ResponseTimeoutPolicy,
    ) -> Result<OutboundResponse, TransportError> {
        let upstream_id = armed.upstream.id.clone();
        let Some(cred_id) = armed.upstream.credential.as_ref() else {
            let resp = self.dispatch_upstream(armed, None).await?;
            return finalize_upstream_response(resp, permit, policy)
                .map_err(|post| post.into_transport_error(upstream_id, None, None));
        };
        if let Some(sc) = self.0.static_creds.get(cred_id) {
            let auth = UpstreamAuthRef::Static {
                secret: &sc.secret,
                inject: &sc.inject,
            };
            let resp = self.dispatch_upstream(armed, Some(auth)).await?;
            return finalize_upstream_response(resp, permit, policy)
                .map_err(|post| post.into_transport_error(upstream_id, None, None));
        }
        let slot = self.0.slots.get(cred_id).ok_or_else(|| {
            Post::UpstreamUnreachable.into_transport_error(
                upstream_id.clone(),
                None,
                Some("configured credential missing at runtime".to_owned()),
            )
        })?;

        if armed
            .body
            .size_hint()
            .exact()
            .is_none_or(|n| n > REPLAY_MAX_BYTES)
        {
            let (acc, token_gen) = self.lease_oauth(slot, &upstream_id).await?;
            let resp = self
                .dispatch_upstream(armed, Some(UpstreamAuthRef::Bearer(&acc)))
                .await?;
            if resp.status() == StatusCode::UNAUTHORIZED {
                return Err(match self.dispatch_401(slot, token_gen) {
                    ReplayEffect::RetryNow(_) | ReplayEffect::WaitFlight => {
                        Post::Refreshing.into_transport_error(upstream_id, Some(1), None)
                    }
                    ReplayEffect::Fail(f) => map_lifecycle_failure(slot, f, upstream_id),
                });
            }
            return finalize_upstream_response(resp, permit, policy)
                .map_err(|post| post.into_transport_error(upstream_id, None, None));
        }

        let tmpl = armed.with_body(());
        let lim = Limited::new(armed.body, REPLAY_MAX_BYTES as usize);
        let bytes = lim
            .collect()
            .await
            .map_err(|e| {
                Post::UpstreamUnreachable.into_transport_error(
                    upstream_id.clone(),
                    None,
                    Some(format!("failed to buffer replayable request body: {e}")),
                )
            })?
            .to_bytes();
        let (acc, token_gen) = self.lease_oauth(slot, &upstream_id).await?;
        let r1 = self
            .dispatch_upstream(
                tmpl.with_body(full_body(bytes.clone())),
                Some(UpstreamAuthRef::Bearer(&acc)),
            )
            .await?;
        if r1.status() != StatusCode::UNAUTHORIZED {
            return finalize_upstream_response(r1, permit, policy)
                .map_err(|post| post.into_transport_error(upstream_id, None, None));
        }
        drop(r1);
        let acc2 = self.resolve_401(slot, token_gen, &upstream_id).await?;
        let r2 = self
            .dispatch_upstream(
                tmpl.with_body(full_body(bytes)),
                Some(UpstreamAuthRef::Bearer(&acc2)),
            )
            .await?;
        finalize_upstream_response(r2, permit, policy)
            .map_err(|post| post.into_transport_error(upstream_id, None, None))
    }

    async fn lease_oauth(
        &self,
        slot: &Arc<SlotHandle>,
        upstream: &UpstreamId,
    ) -> Result<(Arc<Secret<Access>>, u64), TransportError> {
        let mut rx = slot.watch_tx.subscribe();
        let dl = tokio::time::Instant::now() + WATCH_TIMEOUT;
        loop {
            let reply = self
                .step_slot(slot, Event::Lease(self.0.margin))
                .into_iter()
                .find_map(|e| {
                    if let Effect::LeaseReply(r) = e {
                        Some(r)
                    } else {
                        None
                    }
                });
            match reply {
                Some(LeaseEffect::Serve(a, g)) => return Ok((a, g)),
                Some(LeaseEffect::Fail(f)) => {
                    return Err(map_lifecycle_failure(slot, f, upstream.clone()));
                }
                Some(LeaseEffect::WaitFlight) => {
                    let _ = tokio::time::timeout_at(dl, rx.changed())
                        .await
                        .map_err(|_| {
                            Post::Backoff.into_transport_error(upstream.clone(), Some(1), None)
                        })?;
                }
                None => {
                    return Err(Post::NeedsLogin.into_transport_error(
                        upstream.clone(),
                        None,
                        None,
                    ));
                }
            }
        }
    }

    fn dispatch_401(&self, slot: &Arc<SlotHandle>, held_gen: u64) -> ReplayEffect {
        let ev = Event::Upstream401 {
            held_gen,
            margin: self.0.margin,
        };
        self.step_slot(slot, ev)
            .into_iter()
            .find_map(|e| {
                if let Effect::ReplayReply(r) = e {
                    Some(r)
                } else {
                    None
                }
            })
            .unwrap_or(ReplayEffect::Fail(LifecycleFailure::UpstreamUnauthorized))
    }

    async fn resolve_401(
        &self,
        slot: &Arc<SlotHandle>,
        held_gen: u64,
        upstream: &UpstreamId,
    ) -> Result<Arc<Secret<Access>>, TransportError> {
        let mut rx = slot.watch_tx.subscribe();
        match self.dispatch_401(slot, held_gen) {
            ReplayEffect::RetryNow(a) => Ok(a),
            ReplayEffect::Fail(f) => Err(map_lifecycle_failure(slot, f, upstream.clone())),
            ReplayEffect::WaitFlight => {
                let _ = tokio::time::timeout(WATCH_TIMEOUT, rx.changed())
                    .await
                    .map_err(|_| {
                        Post::UpstreamUnauthorized.into_transport_error(
                            upstream.clone(),
                            None,
                            None,
                        )
                    })?;
                let (a, g) = self.lease_oauth(slot, upstream).await?;
                if g != held_gen {
                    Ok(a)
                } else {
                    Err(Post::UpstreamUnauthorized.into_transport_error(
                        upstream.clone(),
                        None,
                        None,
                    ))
                }
            }
        }
    }
}

/// Control-plane handle for managing upstream credentials and vault `admin_epoch`.
///
/// # Capability Security
/// - **`!Clone` and private constructor**: returned exclusively inside
///   [`Guarded<VaultAdmin, P>`] by [`open::<P>`], so bare `VaultAdmin` never escapes
///   outside `token-vault` and every call requires presenting `&P` (e.g. `&OperatorProof`).
/// - **Zero UI/cookie/downstream-auth logic**: `begin_connect` returns an opaque
///   [`FlowNonce`] + `authorize_url`, and `finish_connect` verifies `&FlowNonce` in
///   constant time; Layer 2 (`mcp-gateway`) manages browser cookies.
pub struct VaultAdmin {
    inner: Arc<VaultAdminInner>,
}

struct VaultAdminInner {
    callback_base_url: PublicBaseUrl,
    admin_epoch: Arc<AtomicU64>,
    flow_key: Zeroizing<[u8; 32]>,
    pending: Mutex<BTreeMap<CredentialId, PendingTable>>,
    static_upstreams: BTreeMap<CredentialId, Vec<UpstreamId>>,
    slots: BTreeMap<CredentialId, Arc<SlotHandle>>,
    vault: VaultStore,
    outbound: OutboundClient,
    tracker: Arc<RefreshTracker>,
    margin: u64,
    pending_ttl: u64,
}

impl fmt::Debug for VaultAdmin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultAdmin").finish_non_exhaustive()
    }
}

impl VaultAdmin {
    /// Returns the public base URL used for computing default OAuth callback URIs.
    #[must_use]
    pub fn callback_base_url(&self) -> &PublicBaseUrl {
        &self.inner.callback_base_url
    }

    /// Returns the current persisted neutral `admin_epoch` (backed by OBV1 `session_epoch`).
    #[must_use]
    pub fn admin_epoch(&self) -> u64 {
        self.inner.admin_epoch.load(Ordering::Acquire)
    }

    /// Atomically increments and persists `admin_epoch` (`OBV1` `session_epoch`) to
    /// `state.sealed` before updating the in-memory epoch, enabling server-side UI
    /// session revocation on `POST /logout` across restarts.
    pub async fn bump_admin_epoch(&self) -> Result<u64, VaultAdminError> {
        let in_flight = self.inner.tracker.track();
        let inner = Arc::clone(&self.inner);
        let new_epoch = tokio::spawn(async move {
            let _guard = in_flight;
            let new_ep = inner.vault.bump_and_save_admin_epoch().await?;
            inner.admin_epoch.fetch_max(new_ep, Ordering::AcqRel);
            tracing::info!(
                target: AUDIT_TARGET,
                admin_epoch = new_ep,
                "vault admin_epoch bumped"
            );
            Ok::<u64, crate::sealed::SealedError>(new_ep)
        })
        .await
        .map_err(|e| VaultAdminError::Vault(format!("admin_epoch bump task join failed: {e}")))?
        .map_err(|e| VaultAdminError::Vault(e.to_string()))?;
        Ok(new_epoch)
    }

    /// Returns the full credential status report and current `admin_epoch`.
    #[must_use]
    pub fn status(&self) -> StatusReport {
        StatusReport {
            admin_epoch: self.admin_epoch(),
            credentials: self.list_credentials(),
        }
    }

    /// Lists all configured credentials and their current status in deterministic ID order.
    #[must_use]
    pub fn list_credentials(&self) -> Vec<CredentialStatus> {
        let now = Instant::now();
        let mut creds =
            Vec::with_capacity(self.inner.static_upstreams.len() + self.inner.slots.len());
        for (id, upstreams) in &self.inner.static_upstreams {
            creds.push(CredentialStatus {
                id: id.clone(),
                kind: "static",
                upstreams: upstreams.clone(),
                state: CredentialStateKind::Static,
                expires_at: None,
                has_refresh_token: false,
                has_dcr_registration: false,
                pinned_endpoints: None,
                last_error: None,
                backoff_active: false,
                manual_paste: false,
            });
        }
        for (id, h) in &self.inner.slots {
            let mut s = h.lock();
            let woke = s.check_watchdog(now);
            let st = CredentialStatus {
                id: id.clone(),
                kind: h.kind,
                upstreams: h.upstreams.clone(),
                state: s.state_kind(now, self.inner.margin),
                expires_at: s
                    .chain()
                    .grant()
                    .and_then(|g| g.expires_at)
                    .map(|secs| UnixSecs::new(secs).format_rfc3339()),
                has_refresh_token: s.has_refresh_capability(),
                has_dcr_registration: s.chain().registration().is_some(),
                pinned_endpoints: s.chain().endpoints().map(PinnedEndpoints::summary),
                last_error: s.last_error().map(str::to_owned),
                backoff_active: s.backoff_active(now),
                manual_paste: h.manual_paste,
            };
            drop(s);
            if woke {
                h.notify();
            }
            creds.push(st);
        }
        creds.sort_by(|a, b| a.id.cmp(&b.id));
        creds
    }

    fn oauth_slot(&self, id: &CredentialId) -> Result<&Arc<SlotHandle>, VaultAdminError> {
        self.inner.slots.get(id).ok_or_else(|| {
            if self.inner.static_upstreams.contains_key(id) {
                VaultAdminError::NotOAuthCredential(id.clone())
            } else {
                VaultAdminError::UnknownCredential(id.clone())
            }
        })
    }

    fn flow_digest(&self, nonce: &FlowNonce) -> [u8; 32] {
        hmac_sha256(&*self.inner.flow_key, nonce.as_bytes())
    }

    async fn run_effects(
        &self,
        slot: &Arc<SlotHandle>,
        effects: Vec<Effect>,
        feed_persisted: bool,
    ) -> Result<EffectReport, VaultAdminError> {
        let in_flight = self.inner.tracker.track();
        let (slot, vault, out) = (
            Arc::clone(slot),
            self.inner.vault.clone(),
            self.inner.outbound.clone(),
        );
        tokio::spawn(async move {
            let _guard = in_flight;
            interpret_effects(&slot, &vault, &out, effects, feed_persisted).await
        })
        .await
        .map_err(|e| VaultAdminError::Vault(format!("effect task join failed: {e}")))
    }

    /// Initiates an upstream OAuth 2.1 authorization flow for `id`.
    ///
    /// On unpinned or changed discovered endpoints without a matching `confirmed_fp`,
    /// returns [`BeginOutcome::Confirm`]. Otherwise generates a fresh 256-bit CSPRNG
    /// [`FlowNonce`] and returns [`BeginOutcome::Redirect`] containing `authorize_url`
    /// and `flow_nonce` for Layer 2 to store in its flow-binding cookie.
    pub async fn begin_connect(
        &self,
        id: &CredentialId,
        confirmed_fp: Option<[u8; 32]>,
    ) -> Result<BeginOutcome, VaultAdminError> {
        let slot = Arc::clone(self.oauth_slot(id)?);
        let (cur_ep, cur_reg, has_grant, birth_epoch) = {
            let s = slot.lock();
            (
                s.chain().endpoints().cloned(),
                s.chain().registration().cloned(),
                s.chain().grant().is_some(),
                s.epoch(),
            )
        };
        let is_disc = !matches!(
            slot.common.endpoint_mode(),
            Some(EndpointMode::Explicit { .. })
        );
        let ep = oauth::discover(&self.inner.outbound, &slot.common).await?;
        let fp = ep.fingerprint();
        let same = cur_ep.as_ref().is_some_and(|e| e.fingerprint() == fp);
        if is_disc && !same && confirmed_fp != Some(fp) {
            return Ok(BeginOutcome::Confirm {
                endpoints: ep.summary(),
                changed: cur_ep.is_some(),
                fingerprint_hex: ep.fingerprint_hex(),
            });
        }
        let reg = match &slot.client {
            ClientKind::Static(..) => None,
            ClientKind::Dcr(name) => Some(
                match cur_reg.filter(|r| same && r.redirect_uri == slot.redir) {
                    Some(r) => r,
                    None => {
                        let url = ep
                            .registration_endpoint
                            .as_ref()
                            .ok_or(VaultAdminError::MissingRegistrationEndpoint)?;
                        oauth::register_client(
                            &self.inner.outbound,
                            url,
                            name,
                            &slot.redir,
                            &slot.common.scopes,
                        )
                        .await?
                    }
                },
            ),
        };
        let issuer = Arc::new(Issuer {
            endpoints: ep,
            registration: reg,
        });
        // Persist initial Stage 1/2 ONLY when no live grant exists (Chain refuses Granted).
        if !has_grant {
            let effs = slot.step(Event::InstallInitialStage12(Arc::clone(&issuer)));
            if let Some(e) = self.run_effects(&slot, effs, false).await?.vault_error {
                return Err(VaultAdminError::Vault(e));
            }
        }
        let cid = slot
            .cid(&issuer)
            .ok_or(VaultAdminError::MissingRegistrationEndpoint)?
            .to_owned();
        let state = random_urlsafe(32).map_err(|e| VaultAdminError::Entropy(e.to_string()))?;
        let flow_nonce =
            FlowNonce::generate().map_err(|e| VaultAdminError::Entropy(e.to_string()))?;
        let flow_hash = self.flow_digest(&flow_nonce);
        let (pkce_verifier, ch) = oauth::generate_pkce()?;
        let c = &slot.common;
        let authorize_url = oauth::build_authorize_url(&AuthorizeUrlParams {
            endpoints: &issuer.endpoints,
            client_id: &cid,
            redirect_uri: &slot.redir,
            state: &state,
            code_challenge: &ch,
            scopes: &c.scopes,
            resource: c.resource.as_ref(),
            extra_params: &c.extra_auth_params,
        });
        let now = Instant::now();
        {
            let mut map = self.inner.pending.lock().unwrap_or_else(|e| e.into_inner());
            map.values_mut().for_each(|t| t.prune(now));
            if map.values().map(PendingTable::len).sum::<usize>() >= MAX_PENDING_GLOBAL {
                return Err(PendingError::TooManyPending.into());
            }
            let entry = PendingEntry {
                state,
                pkce_verifier,
                flow_hash,
                issuer,
                redirect_uri: slot.redir.clone(),
                birth_epoch,
                expires_mono: now + Duration::from_secs(self.inner.pending_ttl),
            };
            map.entry(id.clone()).or_default().insert(entry, now);
        }
        tracing::info!(target: AUDIT_TARGET, credential = %id, "admin started upstream OAuth connect");
        Ok(BeginOutcome::Redirect {
            authorize_url,
            flow_nonce,
            manual_paste_redirect_uri: slot.manual_paste.then(|| slot.redir.clone()),
        })
    }

    /// Completes an upstream OAuth 2.1 authorization flow, verifying `flow_nonce` and `state`
    /// in constant time (non-destructively on nonce mismatch) and checking RFC 9207 `iss`.
    pub async fn finish_connect(
        &self,
        id: &CredentialId,
        code: &str,
        state: &str,
        iss: Option<&str>,
        flow_nonce: &FlowNonce,
    ) -> Result<(), VaultAdminError> {
        let slot = Arc::clone(self.oauth_slot(id)?);
        let cur_epoch = slot.lock().epoch();
        let flow_hash = self.flow_digest(flow_nonce);
        let entry = {
            let mut map = self.inner.pending.lock().unwrap_or_else(|e| e.into_inner());
            map.entry(id.clone()).or_default().take_matching(
                state,
                &flow_hash,
                cur_epoch,
                Instant::now(),
            )?
        };
        oauth::verify_callback_iss(&entry.issuer.endpoints, iss)?;
        let cid = slot
            .cid(&entry.issuer)
            .ok_or(VaultAdminError::MissingRegistrationEndpoint)?
            .to_owned();
        let res = slot.common.resource.as_ref();
        let tokens = oauth::exchange_code(
            &self.inner.outbound,
            ExchangeCodeParams {
                endpoints: &entry.issuer.endpoints,
                client_id: &cid,
                client_secret: slot.secret(),
                code,
                redirect_uri: &entry.redirect_uri,
                pkce: entry.pkce_verifier,
                resource: res,
            },
        )
        .await?;
        let ev = Event::HandshakeCommit {
            start_epoch: entry.birth_epoch,
            issuer: entry.issuer,
            tokens,
        };
        let effs = slot.step(ev);
        let report = self.run_effects(&slot, effs, true).await?;
        match (report.handshake, report.vault_error) {
            (Some(HandshakeResult::Committed), _) => {
                tracing::info!(target: AUDIT_TARGET, credential = %id, "admin connected upstream credential");
                Ok(())
            }
            (Some(HandshakeResult::StaleFlow), _) | (None, None) => Err(VaultAdminError::StaleFlow),
            (_, Some(e)) => Err(VaultAdminError::Vault(e)),
            _ => Err(VaultAdminError::Vault("vault commit failed".into())),
        }
    }

    /// Parses a manual-paste callback URL/query and completes the OAuth flow via [`Self::finish_connect`].
    pub async fn finish_connect_from_url(
        &self,
        id: &CredentialId,
        pasted: &str,
        flow_nonce: &FlowNonce,
    ) -> Result<(), VaultAdminError> {
        let cb = oauth::parse_pasted_callback(pasted)?;
        self.finish_connect(id, &cb.code, &cb.state, cb.iss.as_deref(), flow_nonce)
            .await
    }

    /// Clears the local grant for `id` (preserving pinned endpoints & DCR registration) and
    /// reports honestly what the upstream provider confirmed via RFC 7009.
    ///
    /// `Ok(_)` means the grant is removed from the vault. Callers must not claim provider-side
    /// revocation unless the returned [`RemoteRevocation`] is [`RemoteRevocation::Confirmed`].
    pub async fn disconnect(&self, id: &CredentialId) -> Result<RemoteRevocation, VaultAdminError> {
        let slot = Arc::clone(self.oauth_slot(id)?);
        let (refresh_in_flight, effs) = {
            let mut s = slot.lock();
            let in_flight = s.is_refresh_in_flight();
            (
                in_flight,
                s.step(Instant::now(), unix_now().as_u64(), Event::Revoke),
            )
        };
        let report = self.run_effects(&slot, effs, false).await?;
        let remote = if refresh_in_flight {
            report.revocation.max(RemoteRevocation::Unconfirmed)
        } else {
            report.revocation
        };
        tracing::info!(
            target: AUDIT_TARGET,
            credential = %id,
            ?remote,
            vault_persisted = report.vault_error.is_none(),
            "admin disconnected upstream credential"
        );
        match report.vault_error {
            Some(e) => Err(VaultAdminError::Vault(e)),
            None => Ok(remote),
        }
    }
}

// =============================================================================
// Top-Level Runtime Construction: `open::<P>()`
// =============================================================================

type CredUpstreams = BTreeMap<CredentialId, Vec<UpstreamId>>;

fn build_upstreams(
    loaded: &mut VaultSpec<Loaded>,
) -> Result<(UpstreamTable, CredUpstreams), ConfigError> {
    let mut by_cred = CredUpstreams::new();
    let mut entries = BTreeMap::new();
    let bad = |e: &dyn fmt::Display| ConfigError::Invalid(e.to_string());

    let default_header = Duration::from_secs(loaded.runtime.rpc_header_timeout_secs);
    let default_json_total = Duration::from_secs(loaded.runtime.rpc_json_total_timeout_secs);
    let default_stream_idle = Duration::from_secs(loaded.runtime.stream_idle_timeout_secs);

    let raw_upstreams = std::mem::take(&mut loaded.upstreams);
    for (uid, up) in raw_upstreams {
        let inject_header = match &up.credential {
            Some(cid) => {
                by_cred.entry(cid.clone()).or_default().push(uid.clone());
                Some(loaded.credentials[cid].inject_as().header)
            }
            None => None,
        };
        let expected_path = CleanPath::parse(up.url.as_url().path()).map_err(|e| bad(&e))?;
        let extra_headers = up
            .extra_headers
            .iter()
            .map(|(k, v)| {
                let n = HeaderName::from_bytes(k.as_bytes()).map_err(|e| bad(&e))?;
                let val = HeaderValue::from_str(v).map_err(|e| bad(&e))?;
                Ok((n, val))
            })
            .collect::<Result<Vec<_>, ConfigError>>()?;
        let extra_header_secrets = up
            .extra_header_files
            .into_iter()
            .map(|(k, sec)| {
                let n = HeaderName::from_bytes(k.as_bytes()).map_err(|e| bad(&e))?;
                Ok((n, sec))
            })
            .collect::<Result<Vec<_>, ConfigError>>()?;

        let timeouts = EffectiveTimeouts {
            header: up
                .timeouts
                .rpc_header_timeout_secs
                .map_or(default_header, Duration::from_secs),
            json_total: up
                .timeouts
                .rpc_json_total_timeout_secs
                .map_or(default_json_total, Duration::from_secs),
            stream_idle: up
                .timeouts
                .stream_idle_timeout_secs
                .map_or(default_stream_idle, Duration::from_secs),
        };

        entries.insert(
            uid.clone(),
            UpstreamEntry {
                id: uid,
                upstream: up.url,
                expected_path,
                credential: up.credential,
                inject_header,
                extra_headers,
                extra_header_secrets,
                timeouts,
            },
        );
    }
    Ok((UpstreamTable::new(entries), by_cred))
}

/// Opens the AEAD-sealed `OBV1` token vault, loads all configured upstream secrets from
/// `creds_dir`, hydrates stored OAuth grants relative to `now`, and returns the disjoint
/// runtime handles:
///
/// - [`VaultClient`]: outbound `send_rpc` / `open_stream` data plane
/// - [`Guarded<VaultAdmin, P>`]: capability-gated control plane (bare `VaultAdmin` is `!Clone`
///   and never escapes `token-vault`)
/// - [`ShutdownHandle`]: drains detached background refreshes and vault writes on shutdown
pub fn open<P>(
    spec: VaultSpec<Parsed>,
    creds_dir: Option<&Path>,
    now: UnixSecs,
) -> Result<(VaultClient, Guarded<VaultAdmin, P>, ShutdownHandle), OpenError> {
    let mut loaded = spec.load(creds_dir)?;
    let outbound = OutboundClient::new(Duration::from_secs(loaded.runtime.connect_timeout_secs))?;
    let (upstreams, mut by_cred) = build_upstreams(&mut loaded)?;
    let base = &loaded.callback_base_url;
    let bindings: BTreeMap<_, _> = loaded
        .credentials
        .iter()
        .filter(|(_, c)| !matches!(c, CredentialSpec::Static(_)))
        .map(|(id, c)| (id.clone(), c.binding_hash(base, id)))
        .collect();
    let vkey = loaded.storage.vault_key_file;
    let (vault, initial_admin_epoch, mut chains) =
        VaultStore::open(loaded.storage.dir, &vkey, &bindings, Instant::now(), now)?;

    let (mut static_creds, mut static_upstreams, mut slots) =
        (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    for (id, cred) in loaded.credentials {
        let ulist = by_cred.remove(&id).unwrap_or_default();
        let (kind, common, client) = match cred {
            CredentialSpec::Static(st) => {
                let inject = st.inject_as();
                static_creds.insert(
                    id.clone(),
                    StaticCred {
                        secret: st.token_file,
                        inject,
                    },
                );
                static_upstreams.insert(id, ulist);
                continue;
            }
            CredentialSpec::OAuthStatic {
                common,
                client_id,
                client_secret_file,
            } => (
                "oauth_static",
                common,
                ClientKind::Static(client_id, client_secret_file),
            ),
            CredentialSpec::OAuthDcr {
                common,
                client_name,
            } => ("oauth_dcr", common, ClientKind::Dcr(client_name)),
        };
        let chain = chains.remove(&id).unwrap_or(Chain::Unpinned);
        let redir = common.effective_redirect_uri(base, &id).as_str().to_owned();
        let manual_paste = common.is_manual_paste();
        let (watch_tx, _) = watch::channel(0u64);
        let handle = SlotHandle {
            slot: Mutex::new(Slot::new(bindings[&id], chain)),
            watch_tx,
            id: id.clone(),
            kind,
            common,
            client,
            redir,
            manual_paste,
            upstreams: ulist,
        };
        slots.insert(id, Arc::new(handle));
    }

    let tracker = Arc::new(RefreshTracker {
        in_flight: AtomicUsize::new(0),
        drained: Notify::new(),
    });
    let refresher = Arc::new(RefreshSink {
        vault: vault.clone(),
        outbound: outbound.clone(),
        tracker: Arc::clone(&tracker),
    });
    let admin_epoch = Arc::new(AtomicU64::new(initial_admin_epoch));
    let rpc_permits = Arc::new(Semaphore::new(loaded.runtime.max_concurrent_rpc.max(1)));
    let stream_permits = Arc::new(Semaphore::new(loaded.runtime.max_concurrent_streams.max(1)));

    let client = VaultClient(Arc::new(VaultClientInner {
        upstreams,
        static_creds,
        slots: slots.clone(),
        outbound: outbound.clone(),
        rpc_permits,
        stream_permits,
        margin: loaded.runtime.refresh_margin_secs,
        refresher,
        admin_epoch: Arc::clone(&admin_epoch),
    }));

    let admin = VaultAdmin {
        inner: Arc::new(VaultAdminInner {
            callback_base_url: loaded.callback_base_url,
            admin_epoch,
            flow_key: random_key_bytes::<32>()?,
            pending: Mutex::new(BTreeMap::new()),
            static_upstreams,
            slots,
            vault,
            outbound,
            tracker: Arc::clone(&tracker),
            margin: loaded.runtime.refresh_margin_secs,
            pending_ttl: loaded.runtime.upstream_oauth_ttl_secs,
        }),
    };

    Ok((client, Guarded::new(admin), ShutdownHandle(tracker)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_nonce_encodes_decodes_canonically_redacts_debug_and_compares_ct() {
        let a = FlowNonce::generate().unwrap();
        let b = FlowNonce::generate().unwrap();
        assert_ne!(a, b);
        assert_eq!(format!("{a:?}"), "FlowNonce([redacted])");

        let encoded = a.encode();
        assert_eq!(encoded.len(), FLOW_NONCE_ENCODED_LEN);
        let decoded = FlowNonce::decode(&encoded).unwrap();
        assert_eq!(decoded, a);
        assert_eq!(encoded.parse::<FlowNonce>().unwrap(), a);

        for bad in [
            "",
            "short",
            &format!("{encoded}="),
            &format!("{encoded}x"),
            // Non-canonical trailing bits (last base64url char of 32 bytes can only have low 2 bits = 0)
            &format!("{}B", &encoded[..42]),
            &"!".repeat(43),
        ] {
            assert_eq!(
                FlowNonce::decode(bad),
                Err(FlowNonceError::InvalidFormat),
                "should reject FlowNonce {bad:?}"
            );
        }
    }
}
