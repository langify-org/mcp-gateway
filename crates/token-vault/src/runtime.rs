use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use http::header::{HeaderName, HeaderValue};
use http::{Request, Response, StatusCode};
use http_body::Body;
use http_body_util::{BodyExt, Limited};
use serde::Serialize;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use zeroize::Zeroizing;

use crate::chain::{
    Chain, Displaced, EndpointsSummary, Issuer, PinnedEndpoints, VaultOpenError, VaultStore,
};
use crate::lifecycle::{
    CredentialStateKind, Effect, Event, HandshakeResult, LeaseEffect, MAX_PENDING_GLOBAL,
    PendingEntry, PendingError, PendingTable, RefreshHttpOutcome, RefreshJob, ReplayEffect, Slot,
};
use crate::oauth::{self, OAuthError, RemoteRevocation};
use crate::outbound::{OutboundClient, OutboundError, UpstreamAuthRef};
use crate::pipeline::{
    Armed, Post, Req, RouteEntry, RouteTable, VaultBody, finalize_upstream_response,
};
use crate::refined::{CleanPath, CredentialId, PublicBaseUrl, RoutePrefix};
use crate::secret::{
    Access, AuthGate, ExposeWitness, OAuthClient, OperatorVerifier, Secret, SecretError, Static,
    hex_decode_32, hmac_sha256, random_bytes, random_urlsafe,
};
use crate::spec::{
    ConfigError, CredentialSpec, EndpointMode, InjectAs, Loaded, LoadedSecret, OAuthCommon, Parsed,
    Spec,
};
use crate::time::{format_unix_rfc3339, unix_now};

const REPLAY_MAX_BYTES: u64 = 65_536;
const WATCH_TIMEOUT: Duration = Duration::from_secs(35);

/// `tracing` target of the audit trail: one `INFO` event per forwarded request and per
/// operator action. Events carry route/credential names, queryless paths, and outcomes —
/// never tokens, header values, query strings, or bodies.
pub const AUDIT_TARGET: &str = "token_vault::audit";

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LoginError {
    #[error("UI is in unauthenticated mode")]
    UnauthenticatedMode,
    #[error("invalid operator token")]
    InvalidToken,
}

#[derive(Debug, thiserror::Error)]
pub enum OperatorError {
    #[error("unknown credential `{0}`")]
    UnknownCredential(CredentialId),
    #[error("credential `{0}` is static")]
    NotOAuthCredential(CredentialId),
    #[error("DCR requires a registration_endpoint")]
    MissingRegistrationEndpoint,
    #[error("OAuth error: {0}")]
    OAuth(String),
    #[error("pending authorization error: {0}")]
    Pending(&'static str),
    #[error("authorization flow superseded")]
    StaleFlow,
    #[error("vault error: {0}")]
    Vault(String),
    #[error("entropy error: {0}")]
    Entropy(String),
}
impl From<OAuthError> for OperatorError {
    fn from(e: OAuthError) -> Self {
        Self::OAuth(e.to_string())
    }
}
impl From<PendingError> for OperatorError {
    fn from(e: PendingError) -> Self {
        match e {
            PendingError::UnknownState => Self::Pending("unknown state"),
            PendingError::FlowCookieMismatch => Self::Pending("flow cookie mismatch"),
            PendingError::Expired => Self::Pending("authorization state expired"),
            PendingError::StaleEpoch => Self::StaleFlow,
            PendingError::TooManyPending => Self::Pending("too many pending flows"),
        }
    }
}

/// Unforgeable proof of authenticated operator access (private constructor, `!Clone`).
#[derive(Debug)]
pub struct SessionProof(());

/// Opaque flow-cookie binding token (never exposes raw HMAC bytes publicly).
#[derive(Clone)]
pub struct FlowBinding([u8; 32]);
impl fmt::Debug for FlowBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FlowBinding([redacted])")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiPublicInfo {
    pub title: String,
    pub public_base_url: PublicBaseUrl,
    pub is_https: bool,
    pub is_unauthenticated: bool,
    pub flow_cookie_name: &'static str,
    pub session_cookie_name: &'static str,
    /// `Path` attribute of both cookies: `/`, or the `public_base_url` subpath so that other
    /// applications sharing the origin do not receive them.
    pub cookie_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CredentialStatus {
    pub id: CredentialId,
    pub kind: &'static str,
    pub routes: Vec<RoutePrefix>,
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
    pub credentials: Vec<CredentialStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BeginOutcome {
    Confirm {
        endpoints: EndpointsSummary,
        changed: bool,
        fingerprint_hex: String,
    },
    Redirect {
        authorize_url: String,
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
    routes: Vec<RoutePrefix>,
}
impl SlotHandle {
    fn lock(&self) -> MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn step(&self, ev: Event) -> Vec<Effect> {
        self.lock().step(Instant::now(), unix_now(), ev)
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
                        &job.issuer.endpoints,
                        &cid,
                        slot.secret(),
                        job.refresh,
                        res,
                        t,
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
// Public Disjoint Handles: `ShutdownHandle`, `VaultClient`, `Operator`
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

/// Outbound authenticated HTTP/SSE forwarding handle.
///
/// Knows zero about downstream clients, OAuth servers, MCP, or operator UI state.
/// Never emits HTTP `401` (upstream `401` is mapped to `502` after at most one replay).
#[derive(Clone)]
pub struct VaultClient(Arc<VaultClientInner>);

struct VaultClientInner {
    routes: RouteTable,
    static_creds: BTreeMap<CredentialId, StaticCred>,
    slots: BTreeMap<CredentialId, Arc<SlotHandle>>,
    outbound: OutboundClient,
    concurrency: Arc<Semaphore>,
    margin: u64,
    refresher: Arc<RefreshSink>,
}

impl VaultClient {
    #[doc(hidden)]
    pub fn set_refresh_timeout(&self, timeout: Duration) {
        let d = timeout.clamp(Duration::from_secs(1), Duration::from_secs(300));
        for s in self.0.slots.values() {
            s.lock().set_watchdog_timeout(d);
        }
    }

    /// Matches a validated incoming path against registered routes (longest-prefix first),
    /// returning the matched `&RoutePrefix` and the stripped relative `CleanPath` remainder
    /// (preserving trailing slashes, e.g. `/svc/` vs `/svc`).
    pub fn match_route(&self, path: &CleanPath) -> Option<(&RoutePrefix, CleanPath)> {
        self.0
            .routes
            .match_path(path)
            .map(|(entry, rem)| (&entry.prefix, rem))
    }

    /// Sends `req` to the registered `route`, interpreting `req.uri().path()` as a sub-path
    /// appended to `route.upstream` (e.g. `"/"` targets `route.upstream` verbatim).
    ///
    /// Performs `CleanPath` validation, inbound/response header sanitization, upstream
    /// credential injection (`set_sensitive(true)`), bounded 1× reactive `401` replay, and
    /// `PermitBody` concurrency accounting.
    pub async fn send(&self, route: &RoutePrefix, req: Request<VaultBody>) -> Response<VaultBody> {
        self.send_inner(route, None, req).await
    }

    /// Companion to [`VaultClient::match_route`] for raw HTTP proxies that already parsed
    /// and stripped a `CleanPath` remainder (preserving `/prefix/` trailing slashes).
    pub async fn send_path(
        &self,
        route: &RoutePrefix,
        sub_path: CleanPath,
        req: Request<VaultBody>,
    ) -> Response<VaultBody> {
        self.send_inner(route, Some(sub_path), req).await
    }

    async fn send_inner(
        &self,
        route: &RoutePrefix,
        pre_parsed: Option<CleanPath>,
        req: Request<VaultBody>,
    ) -> Response<VaultBody> {
        let Ok(permit) = Arc::clone(&self.0.concurrency).try_acquire_owned() else {
            return Post::Busy.into_response();
        };
        let started = Instant::now();
        let method = req.method().clone();
        let path = pre_parsed
            .as_ref()
            .map_or_else(|| req.uri().path().to_owned(), CleanPath::to_url_path);
        let (entry, resp) = match Req::from_http(req).sanitize() {
            Err(pre) => (None, pre.into_response()),
            Ok(sanitized) => match sanitized.route(route, &self.0.routes, pre_parsed) {
                Err(pre) => (None, pre.into_response()),
                Ok(routed) => match routed.arm() {
                    Err(post) => (None, post.into_response()),
                    Ok(armed) => {
                        let entry = armed.route;
                        let resp = self.forward_armed(armed, permit).await;
                        (Some(entry), resp.unwrap_or_else(Post::into_response))
                    }
                },
            },
        };
        tracing::info!(
            target: AUDIT_TARGET,
            %method,
            path,
            route = %route,
            credential = entry.map(|r| tracing::field::display(&r.credential)),
            status = resp.status().as_u16(),
            elapsed_ms = started.elapsed().as_millis() as u64,
            "vault upstream request"
        );
        resp
    }

    async fn dispatch_upstream(
        &self,
        req: Armed<'_, reqwest::Body>,
        auth: UpstreamAuthRef<'_>,
    ) -> Result<reqwest::Response, Post> {
        let ob = &self.0.outbound;
        ob.send_upstream_request(req, auth)
            .await
            .map_err(|_| Post::UpstreamFailed)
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

    /// Outbound forwarder: return type `Result<_, Post>` makes HTTP `401` unrepresentable.
    async fn forward_armed(
        &self,
        armed: Armed<'_, VaultBody>,
        permit: OwnedSemaphorePermit,
    ) -> Result<Response<VaultBody>, Post> {
        if let Some(sc) = self.0.static_creds.get(&armed.route.credential) {
            let req = armed.map_body(|b| reqwest::Body::wrap_stream(b.into_data_stream()));
            let auth = UpstreamAuthRef::Static {
                secret: &sc.secret,
                inject: &sc.inject,
            };
            return Ok(finalize_upstream_response(
                self.dispatch_upstream(req, auth).await?,
                permit,
            ));
        }
        let slot = self
            .0
            .slots
            .get(&armed.route.credential)
            .ok_or(Post::UpstreamFailed)?;
        if armed
            .body
            .size_hint()
            .exact()
            .is_none_or(|n| n > REPLAY_MAX_BYTES)
        {
            let (acc, token_gen) = self.lease_oauth(slot).await?;
            let req = armed.map_body(|b| reqwest::Body::wrap_stream(b.into_data_stream()));
            let resp = self
                .dispatch_upstream(req, UpstreamAuthRef::Bearer(&acc))
                .await?;
            if resp.status() == StatusCode::UNAUTHORIZED {
                return Err(match self.dispatch_401(slot, token_gen) {
                    ReplayEffect::RetryNow(_) | ReplayEffect::WaitFlight => Post::Refreshing,
                    ReplayEffect::Fail(p) => p,
                });
            }
            return Ok(finalize_upstream_response(resp, permit));
        }
        let tmpl = armed.with_body(());
        let lim = Limited::new(armed.body, REPLAY_MAX_BYTES as usize);
        let bytes = lim
            .collect()
            .await
            .map_err(|_| Post::UpstreamFailed)?
            .to_bytes();
        let (acc, token_gen) = self.lease_oauth(slot).await?;
        let r1 = self
            .dispatch_upstream(
                tmpl.with_body(reqwest::Body::from(bytes.clone())),
                UpstreamAuthRef::Bearer(&acc),
            )
            .await?;
        if r1.status() != StatusCode::UNAUTHORIZED {
            return Ok(finalize_upstream_response(r1, permit));
        }
        let acc2 = self.resolve_401(slot, token_gen).await?;
        let r2 = self
            .dispatch_upstream(
                tmpl.with_body(reqwest::Body::from(bytes)),
                UpstreamAuthRef::Bearer(&acc2),
            )
            .await?;
        Ok(finalize_upstream_response(r2, permit))
    }

    async fn lease_oauth(
        &self,
        slot: &Arc<SlotHandle>,
    ) -> Result<(Arc<Secret<Access>>, u64), Post> {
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
                Some(LeaseEffect::Fail(p)) => return Err(p),
                Some(LeaseEffect::WaitFlight) => {
                    let _ = tokio::time::timeout_at(dl, rx.changed())
                        .await
                        .map_err(|_| Post::Backoff)?;
                }
                None => return Err(Post::NeedsLogin),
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
            .unwrap_or(ReplayEffect::Fail(Post::UpstreamUnauthorized))
    }

    async fn resolve_401(
        &self,
        slot: &Arc<SlotHandle>,
        held_gen: u64,
    ) -> Result<Arc<Secret<Access>>, Post> {
        let mut rx = slot.watch_tx.subscribe();
        match self.dispatch_401(slot, held_gen) {
            ReplayEffect::RetryNow(a) => Ok(a),
            ReplayEffect::Fail(p) => Err(p),
            ReplayEffect::WaitFlight => {
                let _ = tokio::time::timeout(WATCH_TIMEOUT, rx.changed())
                    .await
                    .map_err(|_| Post::UpstreamUnauthorized)?;
                let (a, g) = self.lease_oauth(slot).await?;
                if g != held_gen {
                    Ok(a)
                } else {
                    Err(Post::UpstreamUnauthorized)
                }
            }
        }
    }
}

/// Control-plane handle (ZERO secret/header returns; `&SessionProof` required for all actions).
#[derive(Clone)]
pub struct Operator(Arc<OperatorInner>);

struct OperatorInner {
    ui_info: UiPublicInfo,
    auth_gate: AuthGate,
    last_auth_failure_log: AtomicU64,
    flow_key: Zeroizing<[u8; 32]>,
    pending: Mutex<BTreeMap<CredentialId, PendingTable>>,
    static_routes: BTreeMap<CredentialId, Vec<RoutePrefix>>,
    slots: BTreeMap<CredentialId, Arc<SlotHandle>>,
    vault: VaultStore,
    outbound: OutboundClient,
    tracker: Arc<RefreshTracker>,
    margin: u64,
    pending_ttl: u64,
}

impl Operator {
    pub fn ui_config(&self) -> &UiPublicInfo {
        &self.0.ui_info
    }
    pub fn login(&self, token: &str) -> Result<(String, SessionProof), LoginError> {
        if self.0.auth_gate.is_unauthenticated() {
            return Err(LoginError::UnauthenticatedMode);
        }
        self.verify_operator(token, "login")?;
        tracing::info!(target: AUDIT_TARGET, "operator logged in");
        Ok((self.0.auth_gate.mint_session(unix_now()), SessionProof(())))
    }
    fn verify_operator(&self, candidate: &str, via: &'static str) -> Result<(), LoginError> {
        if self.0.auth_gate.verify_operator(candidate) {
            return Ok(());
        }
        // At most one line per second: leaves evidence of guessing without letting an
        // anonymous peer flood the log.
        let now = unix_now();
        if self.0.last_auth_failure_log.swap(now, Ordering::AcqRel) != now {
            tracing::warn!(target: AUDIT_TARGET, via, "operator authentication failed");
        }
        Err(LoginError::InvalidToken)
    }
    pub fn check_session(&self, cookie: &str) -> Option<SessionProof> {
        self.0
            .auth_gate
            .verify_session(cookie, unix_now())
            .then_some(SessionProof(()))
    }
    pub fn check_operator_bearer(&self, bearer: &str) -> Result<SessionProof, LoginError> {
        self.verify_operator(bearer, "bearer")?;
        Ok(SessionProof(()))
    }
    pub fn unauthenticated_proof(&self) -> Option<SessionProof> {
        self.0
            .auth_gate
            .is_unauthenticated()
            .then_some(SessionProof(()))
    }
    pub fn mint_flow_cookie(&self) -> Result<(String, FlowBinding), OperatorError> {
        let raw = random_urlsafe(32).map_err(|e| OperatorError::Entropy(e.to_string()))?;
        let binding = self.parse_flow_cookie(&raw);
        Ok((raw, binding))
    }
    pub fn parse_flow_cookie(&self, raw: &str) -> FlowBinding {
        FlowBinding(hmac_sha256(&*self.0.flow_key, raw.as_bytes()))
    }
    async fn run_effects(
        &self,
        slot: &Arc<SlotHandle>,
        effects: Vec<Effect>,
        feed_persisted: bool,
    ) -> Result<EffectReport, OperatorError> {
        let in_flight = self.0.tracker.track();
        let (slot, vault, out) = (
            Arc::clone(slot),
            self.0.vault.clone(),
            self.0.outbound.clone(),
        );
        tokio::spawn(async move {
            let _guard = in_flight;
            interpret_effects(&slot, &vault, &out, effects, feed_persisted).await
        })
        .await
        .map_err(|e| OperatorError::Vault(format!("effect task join failed: {e}")))
    }
    pub async fn logout(&self, _: &SessionProof) -> Result<(), OperatorError> {
        let in_flight = self.0.tracker.track();
        let inner = Arc::clone(&self.0);
        tokio::spawn(async move {
            let _guard = in_flight;
            let new_ep = inner.vault.bump_and_save_session_epoch().await?;
            inner.auth_gate.set_session_epoch(new_ep);
            tracing::info!(target: AUDIT_TARGET, "operator logged out; all sessions revoked");
            Ok::<(), crate::sealed::SealedError>(())
        })
        .await
        .map_err(|e| OperatorError::Vault(format!("logout task join failed: {e}")))?
        .map_err(|e| OperatorError::Vault(e.to_string()))
    }
    pub fn status(&self, _: &SessionProof) -> StatusReport {
        let now = Instant::now();
        let mut creds = Vec::with_capacity(self.0.static_routes.len() + self.0.slots.len());
        for (id, routes) in &self.0.static_routes {
            creds.push(CredentialStatus {
                id: id.clone(),
                kind: "static",
                routes: routes.clone(),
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
        for (id, h) in &self.0.slots {
            let mut s = h.lock();
            let woke = s.check_watchdog(now);
            let st = CredentialStatus {
                id: id.clone(),
                kind: h.kind,
                routes: h.routes.clone(),
                state: s.state_kind(now, self.0.margin),
                expires_at: s
                    .chain()
                    .grant()
                    .and_then(|g| g.expires_at)
                    .map(format_unix_rfc3339),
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
        StatusReport { credentials: creds }
    }
    fn oauth_slot(&self, id: &CredentialId) -> Result<&Arc<SlotHandle>, OperatorError> {
        self.0.slots.get(id).ok_or_else(|| {
            if self.0.static_routes.contains_key(id) {
                OperatorError::NotOAuthCredential(id.clone())
            } else {
                OperatorError::UnknownCredential(id.clone())
            }
        })
    }
    pub async fn begin(
        &self,
        _: &SessionProof,
        id: &CredentialId,
        flow: &FlowBinding,
        confirmed_fp: Option<[u8; 32]>,
    ) -> Result<BeginOutcome, OperatorError> {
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
        let ep = oauth::discover(&self.0.outbound, &slot.common).await?;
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
                            .ok_or(OperatorError::MissingRegistrationEndpoint)?;
                        oauth::register_client(
                            &self.0.outbound,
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
                return Err(OperatorError::Vault(e));
            }
        }
        let cid = slot
            .cid(&issuer)
            .ok_or(OperatorError::MissingRegistrationEndpoint)?
            .to_owned();
        let state = random_urlsafe(32).map_err(|e| OperatorError::Entropy(e.to_string()))?;
        let (pkce_verifier, ch) = oauth::generate_pkce()?;
        let c = &slot.common;
        let authorize_url = oauth::build_authorize_url(
            &issuer.endpoints,
            &cid,
            &slot.redir,
            &state,
            &ch,
            &c.scopes,
            c.resource.as_ref(),
            &c.extra_auth_params,
        );
        let now = Instant::now();
        {
            let mut map = self.0.pending.lock().unwrap_or_else(|e| e.into_inner());
            map.values_mut().for_each(|t| t.prune(now));
            if map.values().map(PendingTable::len).sum::<usize>() >= MAX_PENDING_GLOBAL {
                return Err(PendingError::TooManyPending.into());
            }
            let entry = PendingEntry {
                state,
                pkce_verifier,
                flow_hash: flow.0,
                issuer,
                redirect_uri: slot.redir.clone(),
                birth_epoch,
                expires_mono: now + Duration::from_secs(self.0.pending_ttl),
            };
            map.entry(id.clone()).or_default().insert(entry, now);
        }
        tracing::info!(target: AUDIT_TARGET, credential = %id, "operator started authorization");
        Ok(BeginOutcome::Redirect {
            authorize_url,
            manual_paste_redirect_uri: slot.manual_paste.then(|| slot.redir.clone()),
        })
    }
    pub async fn complete(
        &self,
        _: &SessionProof,
        id: &CredentialId,
        flow: &FlowBinding,
        code: &str,
        state: &str,
        iss: Option<&str>,
    ) -> Result<(), OperatorError> {
        let slot = Arc::clone(self.oauth_slot(id)?);
        let cur_epoch = slot.lock().epoch();
        let entry = {
            let mut map = self.0.pending.lock().unwrap_or_else(|e| e.into_inner());
            map.entry(id.clone()).or_default().take_matching(
                state,
                &flow.0,
                cur_epoch,
                Instant::now(),
            )?
        };
        oauth::verify_callback_iss(&entry.issuer.endpoints, iss)?;
        let cid = slot
            .cid(&entry.issuer)
            .ok_or(OperatorError::MissingRegistrationEndpoint)?
            .to_owned();
        let res = slot.common.resource.as_ref();
        let tokens = oauth::exchange_code(
            &self.0.outbound,
            &entry.issuer.endpoints,
            &cid,
            slot.secret(),
            code,
            &entry.redirect_uri,
            entry.pkce_verifier,
            res,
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
                tracing::info!(target: AUDIT_TARGET, credential = %id, "operator connected credential");
                Ok(())
            }
            (Some(HandshakeResult::StaleFlow), _) | (None, None) => Err(OperatorError::StaleFlow),
            (_, Some(e)) => Err(OperatorError::Vault(e)),
            _ => Err(OperatorError::Vault("vault commit failed".into())),
        }
    }
    pub async fn complete_from_url(
        &self,
        proof: &SessionProof,
        id: &CredentialId,
        flow: &FlowBinding,
        pasted: &str,
    ) -> Result<(), OperatorError> {
        let cb = oauth::parse_pasted_callback(pasted)?;
        self.complete(proof, id, flow, &cb.code, &cb.state, cb.iss.as_deref())
            .await
    }
    /// Clears the local grant and reports what the provider confirmed.
    ///
    /// `Ok(_)` means the grant is gone from the vault. Whether the tokens are also dead
    /// at the provider is a separate fact, carried by the returned [`RemoteRevocation`] —
    /// callers must not say "revoked" on anything but `Confirmed`.
    pub async fn revoke(
        &self,
        _: &SessionProof,
        id: &CredentialId,
    ) -> Result<RemoteRevocation, OperatorError> {
        let slot = Arc::clone(self.oauth_slot(id)?);
        let (refresh_in_flight, effs) = {
            let mut s = slot.lock();
            let in_flight = s.is_refresh_in_flight();
            (in_flight, s.step(Instant::now(), unix_now(), Event::Revoke))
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
            "operator revoked credential"
        );
        match report.vault_error {
            Some(e) => Err(OperatorError::Vault(e)),
            None => Ok(remote),
        }
    }
}

// =============================================================================
// Top-Level Runtime Construction: `open()`
// =============================================================================

type CredRoutes = BTreeMap<CredentialId, Vec<RoutePrefix>>;

/// Cookie names and `Path` attribute for the operator UI: `(flow, session, path)`.
fn ui_cookie_scope(is_https: bool, base_path: &str) -> (&'static str, &'static str, String) {
    let scoped = !base_path.is_empty()
        && base_path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'_' | b'~'));
    let path = if scoped { base_path } else { "/" }.to_owned();
    match (is_https, scoped) {
        (true, false) => ("__Host-gateway_flow", "__Host-gateway_session", path),
        (true, true) => ("__Secure-gateway_flow", "__Secure-gateway_session", path),
        (false, _) => ("gateway_flow", "gateway_session", path),
    }
}

fn build_routes(loaded: &Spec<Loaded>) -> Result<(RouteTable, CredRoutes), ConfigError> {
    let (mut by_cred, mut routes) = (CredRoutes::new(), Vec::with_capacity(loaded.routes.len()));
    let bad = |e: &dyn fmt::Display| ConfigError::Invalid(e.to_string());
    for (prefix, r) in &loaded.routes {
        by_cred
            .entry(r.credential.clone())
            .or_default()
            .push(prefix.clone());
        let inject_header = loaded.credentials[&r.credential].inject_as().header;
        let upstream_base_path =
            CleanPath::parse(r.upstream.as_url().path()).map_err(|e| bad(&e))?;
        let extra_headers = r
            .extra_headers
            .iter()
            .map(|(k, v)| {
                let n = HeaderName::from_bytes(k.as_bytes()).map_err(|e| bad(&e))?;
                let val = HeaderValue::from_str(v).map_err(|e| bad(&e))?;
                Ok((n, val))
            })
            .collect::<Result<Vec<_>, ConfigError>>()?;
        routes.push(RouteEntry {
            prefix: prefix.clone(),
            credential: r.credential.clone(),
            upstream: r.upstream.clone(),
            upstream_base_path,
            inject_header,
            extra_headers,
        });
    }
    Ok((RouteTable::new(routes), by_cred))
}

pub fn open(
    spec: Spec<Parsed>,
    creds_dir: Option<&Path>,
) -> Result<(VaultClient, Operator, ShutdownHandle), OpenError> {
    let loaded = spec.load(creds_dir)?;
    let outbound = OutboundClient::new(Duration::from_secs(loaded.runtime.connect_timeout_secs))?;
    let (routes, mut by_cred) = build_routes(&loaded)?;
    let base = &loaded.ui.public_base_url;
    let bindings: BTreeMap<_, _> = loaded
        .credentials
        .iter()
        .filter(|(_, c)| !matches!(c, CredentialSpec::Static(_)))
        .map(|(id, c)| (id.clone(), c.binding_hash(base, id)))
        .collect();
    let LoadedSecret::VaultKey(vkey) = loaded.storage.key_file else {
        return Err(OpenError::Secret("missing vault key".into()));
    };
    let (vault, skey, sepoch, mut chains) = VaultStore::open(
        loaded.storage.dir,
        &vkey,
        &bindings,
        Instant::now(),
        unix_now(),
    )?;
    let skey = Zeroizing::new(skey);
    let (op_v, effective_skey) = match loaded.ui.operator_token_file {
        Some(LoadedSecret::Operator(s)) => {
            let bytes = s.expose(ExposeWitness::for_wire()).as_bytes();
            let v = OperatorVerifier::new(bytes)?;
            (Some(v), hmac_sha256(&*skey, bytes))
        }
        None => (None, *skey),
        _ => return Err(OpenError::Secret("invalid operator secret".into())),
    };
    let auth_gate = AuthGate::new(op_v, effective_skey, sepoch);
    let (mut static_creds, mut static_routes, mut slots) =
        (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    for (id, cred) in loaded.credentials {
        let rlist = by_cred.remove(&id).unwrap_or_default();
        let (kind, common, client) = match cred {
            CredentialSpec::Static(st) => {
                let inject = st.inject_as();
                let LoadedSecret::StaticToken(secret) = st.token_file else {
                    return Err(OpenError::Secret("invalid static secret".into()));
                };
                static_creds.insert(id.clone(), StaticCred { secret, inject });
                static_routes.insert(id, rlist);
                continue;
            }
            CredentialSpec::OAuthStatic {
                common,
                client_id,
                client_secret_file,
            } => {
                let secret = match client_secret_file {
                    Some(LoadedSecret::OAuthClientSecret(s)) => Some(s),
                    None => None,
                    _ => return Err(OpenError::Secret("invalid oauth secret".into())),
                };
                (
                    "oauth_static",
                    common,
                    ClientKind::Static(client_id, secret),
                )
            }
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
            routes: rlist,
        };
        slots.insert(id, Arc::new(handle));
    }
    let is_https = loaded.ui.public_base_url.is_https();
    let (flow_cookie_name, session_cookie_name, cookie_path) =
        ui_cookie_scope(is_https, loaded.ui.public_base_url.base_path());
    let ui_info = UiPublicInfo {
        title: loaded.ui.title,
        public_base_url: loaded.ui.public_base_url,
        is_https,
        is_unauthenticated: loaded.ui.allow_unauthenticated,
        flow_cookie_name,
        session_cookie_name,
        cookie_path,
    };
    let tracker = Arc::new(RefreshTracker {
        in_flight: AtomicUsize::new(0),
        drained: Notify::new(),
    });
    let refresher = Arc::new(RefreshSink {
        vault: vault.clone(),
        outbound: outbound.clone(),
        tracker: Arc::clone(&tracker),
    });
    let sem = Arc::new(Semaphore::new(
        loaded.runtime.max_concurrent_requests.max(1),
    ));
    let client = VaultClient(Arc::new(VaultClientInner {
        routes,
        static_creds,
        slots: slots.clone(),
        outbound: outbound.clone(),
        concurrency: sem,
        margin: loaded.runtime.refresh_margin_secs,
        refresher,
    }));
    let op = Operator(Arc::new(OperatorInner {
        ui_info,
        auth_gate,
        last_auth_failure_log: AtomicU64::new(0),
        flow_key: Zeroizing::new(random_bytes::<32>()?),
        pending: Mutex::new(BTreeMap::new()),
        static_routes,
        slots,
        vault,
        outbound,
        tracker: Arc::clone(&tracker),
        margin: loaded.runtime.refresh_margin_secs,
        pending_ttl: loaded.runtime.pending_auth_ttl_secs,
    }));
    Ok((client, op, ShutdownHandle(tracker)))
}
