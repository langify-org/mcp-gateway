use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gateway_core::clamp_token_lifetime_secs;
use serde::Serialize;

use crate::chain::{Chain, Displaced, Grant, Issuer, StoredRecord};
use crate::refined::safe_mono_add;
use crate::secret::{Access, Pkce, Refresh, Secret, ct_eq_bytes};

pub(crate) const FORCED_REFRESH_COOLDOWN: Duration = Duration::from_secs(60);
pub(crate) const DEFAULT_WATCHDOG_TIMEOUT: Duration = Duration::from_secs(45);
pub(crate) const MAX_PENDING_PER_CRED: usize = 8;
pub(crate) const MAX_PENDING_GLOBAL: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialStateKind {
    Static,
    Active,
    Refreshing,
    NeedsLogin,
    Backoff,
}

/// Lifecycle failure reasons emitted by [`Slot::step`] (mapped exhaustively to
/// `gateway_core::TransportError` in `pipeline.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LifecycleFailure {
    NeedsLogin,
    Backoff,
    UpstreamUnauthorized,
}

// =============================================================================
// Total 16-Cell `lease`, 32-Cell `on_401`, 16-Cell `view_state`
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Freshness {
    Missing,
    Fresh,
    Stale,
    Expired,
}

impl Freshness {
    const FIRST: Self = Self::Missing;

    /// Exhaustive successor over every `Freshness` variant (compiler rejects adding
    /// a variant without updating the exhaustive proof below).
    const fn next(self) -> Option<Self> {
        match self {
            Self::Missing => Some(Self::Fresh),
            Self::Fresh => Some(Self::Stale),
            Self::Stale => Some(Self::Expired),
            Self::Expired => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Repair {
    Spawn,
    Join,
    Cooling,
    Impossible,
}

impl Repair {
    const FIRST: Self = Self::Spawn;

    /// Exhaustive successor over every `Repair` variant (compiler rejects adding
    /// a variant without updating the exhaustive proof below).
    const fn next(self) -> Option<Self> {
        match self {
            Self::Spawn => Some(Self::Join),
            Self::Join => Some(Self::Cooling),
            Self::Cooling => Some(Self::Impossible),
            Self::Impossible => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeaseDecision {
    Serve,
    ServeAndSpawn,
    SpawnAndWait,
    Join,
    Backoff,
    NeedsLogin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplayDecision {
    RetryNow,
    Then(LeaseDecision),
}

pub(crate) const fn lease(f: Freshness, r: Repair) -> LeaseDecision {
    match (f, r) {
        (Freshness::Missing, _) => LeaseDecision::NeedsLogin,
        (Freshness::Fresh, _) => LeaseDecision::Serve,
        (Freshness::Stale, Repair::Spawn) => LeaseDecision::ServeAndSpawn,
        (Freshness::Stale, _) => LeaseDecision::Serve,
        (Freshness::Expired, Repair::Spawn) => LeaseDecision::SpawnAndWait,
        (Freshness::Expired, Repair::Join) => LeaseDecision::Join,
        (Freshness::Expired, Repair::Cooling) => LeaseDecision::Backoff,
        (Freshness::Expired, Repair::Impossible) => LeaseDecision::NeedsLogin,
    }
}

pub(crate) const fn observe_401(f: Freshness, held_cur: bool) -> Freshness {
    match (f, held_cur) {
        (Freshness::Missing, _) => Freshness::Missing,
        (_, true) => Freshness::Expired,
        (other, false) => other,
    }
}

pub(crate) const fn on_401(f: Freshness, r: Repair, held_cur: bool) -> ReplayDecision {
    if !held_cur && matches!(f, Freshness::Fresh | Freshness::Stale) {
        return ReplayDecision::RetryNow;
    }
    ReplayDecision::Then(lease(observe_401(f, held_cur), r))
}

pub(crate) const fn view_state(f: Freshness, r: Repair) -> CredentialStateKind {
    match (f, r) {
        (Freshness::Missing, _) | (Freshness::Expired, Repair::Impossible) => {
            CredentialStateKind::NeedsLogin
        }
        (Freshness::Expired, Repair::Cooling) => CredentialStateKind::Backoff,
        (_, Repair::Join) => CredentialStateKind::Refreshing,
        _ => CredentialStateKind::Active,
    }
}

/// Compiler-enforced exhaustive proof over every `(Freshness, Repair)` pair (16 cells),
/// every `(Freshness, Repair, held_cur)` triple (32 cells), and `view_state`/`lease`
/// coherence (16 cells), driven by exhaustive `match` successors (`Freshness::next` /
/// `Repair::next`, zero hand-maintained arrays).
const fn prove_decision_tables() -> (usize, usize) {
    use {CredentialStateKind as CS, Freshness as F, LeaseDecision as LD, Repair as R};

    let mut lease_cells = 0usize;
    let mut replay_cells = 0usize;
    let mut cur_f = Some(F::FIRST);
    while let Some(f) = cur_f {
        let mut cur_r = Some(R::FIRST);
        while let Some(r) = cur_r {
            let d = lease(f, r);
            let vs = view_state(f, r);

            // Lease soundness: never serve a Missing or Expired grant.
            match f {
                F::Missing | F::Expired => assert!(!matches!(d, LD::Serve | LD::ServeAndSpawn)),
                F::Fresh | F::Stale => {}
            }
            // Singleflight / repair soundness: never spawn unless Repair::Spawn.
            match r {
                R::Join | R::Impossible | R::Cooling => {
                    assert!(!matches!(d, LD::ServeAndSpawn | LD::SpawnAndWait));
                }
                R::Spawn => {}
            }
            // View/lease coherence: operator status agrees with lease fail states.
            assert!(matches!(vs, CS::NeedsLogin) == matches!(d, LD::NeedsLogin));
            assert!(matches!(vs, CS::Backoff) == matches!(d, LD::Backoff));
            lease_cells += 1;

            let mut bi = 0u8;
            while bi < 2 {
                let held_cur = bi == 1;
                let rd = on_401(f, r, held_cur);
                if !held_cur && matches!(f, F::Fresh | F::Stale) {
                    assert!(matches!(rd, ReplayDecision::RetryNow));
                }
                if let ReplayDecision::Then(ld) = rd {
                    assert!(!matches!(ld, LD::Serve | LD::ServeAndSpawn));
                    match r {
                        R::Join | R::Impossible | R::Cooling => {
                            assert!(!matches!(ld, LD::SpawnAndWait));
                        }
                        R::Spawn => {}
                    }
                }
                replay_cells += 1;
                bi += 1;
            }
            cur_r = r.next();
        }
        cur_f = f.next();
    }
    (lease_cells, replay_cells)
}

const _: () = {
    let (lease_cells, replay_cells) = prove_decision_tables();
    assert!(lease_cells == 16 && replay_cells == 32);
};

// =============================================================================
// Pure Synchronous Mealy Machine `Slot::step`
// =============================================================================

#[derive(Debug)]
pub(crate) struct OAuthTokens {
    pub(crate) access: Secret<Access>,
    pub(crate) refresh: Option<Secret<Refresh>>,
    pub(crate) expires_in: Option<u64>,
}

#[derive(Debug)]
pub(crate) enum RefreshHttpOutcome {
    Ok(OAuthTokens),
    InvalidGrant(String, Secret<Refresh>),
    Transient(String, Secret<Refresh>),
}

#[derive(Debug)]
pub(crate) enum Event {
    Lease(u64),
    Upstream401 {
        held_gen: u64,
        margin: u64,
    },
    RefreshHttpDone {
        flight_epoch: u64,
        issuer: Arc<Issuer>,
        outcome: RefreshHttpOutcome,
    },
    HandshakeCommit {
        start_epoch: u64,
        issuer: Arc<Issuer>,
        tokens: OAuthTokens,
    },
    InstallInitialStage12(Arc<Issuer>),
    Persisted {
        txn: u64,
        ok: bool,
    },
    Revoke,
    Watchdog(u64),
}

#[derive(Debug)]
pub(crate) enum LeaseEffect {
    Serve(Arc<Secret<Access>>, u64),
    WaitFlight,
    Fail(LifecycleFailure),
}

#[derive(Debug)]
pub(crate) enum ReplayEffect {
    RetryNow(Arc<Secret<Access>>),
    WaitFlight,
    Fail(LifecycleFailure),
}

#[derive(Debug)]
pub(crate) struct RefreshJob {
    pub(crate) flight_epoch: u64,
    pub(crate) issuer: Arc<Issuer>,
    pub(crate) refresh: Secret<Refresh>,
    pub(crate) deadline: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HandshakeResult {
    Committed,
    StaleFlow,
    PersistFailed,
}

#[derive(Debug)]
pub(crate) enum Effect {
    LeaseReply(LeaseEffect),
    ReplayReply(ReplayEffect),
    SpawnRefresh(RefreshJob),
    Persist {
        epoch: u64,
        txn: u64,
        record: Box<StoredRecord>,
    },
    RevokeRemote(Displaced),
    HandshakeReply(Option<u64>, HandshakeResult),
    WakeWaiters,
}

#[derive(Debug)]
struct ActiveFlight {
    epoch: u64,
    deadline: Instant,
}

#[derive(Debug)]
struct PendingCommit {
    txn: u64,
    epoch: u64,
    issuer: Arc<Issuer>,
    grant: Grant,
    is_handshake: bool,
}

#[derive(Debug)]
pub(crate) struct Slot {
    binding: [u8; 32],
    chain: Chain,
    flight: Option<ActiveFlight>,
    pending_commits: Vec<PendingCommit>,
    epoch: u64,
    next_gen: u64,
    next_txn: u64,
    backoff_until: Option<Instant>,
    backoff_failures: u32,
    last_forced_refresh: Option<Instant>,
    last_error: Option<String>,
    watchdog_timeout: Duration,
}

fn push_revoke(effects: &mut Vec<Effect>, d: Displaced) {
    if !d.0.is_empty() {
        effects.push(Effect::RevokeRemote(d));
    }
}

impl Slot {
    pub(crate) fn new(binding: [u8; 32], chain: Chain) -> Self {
        let next_gen = chain.grant().map_or(1, |g| g.token_gen + 1);
        Self {
            binding,
            chain,
            flight: None,
            pending_commits: Vec::new(),
            epoch: 0,
            next_gen,
            next_txn: 1,
            backoff_until: None,
            backoff_failures: 0,
            last_forced_refresh: None,
            last_error: None,
            watchdog_timeout: DEFAULT_WATCHDOG_TIMEOUT,
        }
    }
    pub(crate) fn set_watchdog_timeout(&mut self, d: Duration) {
        self.watchdog_timeout = d.clamp(Duration::from_secs(1), Duration::from_secs(300));
    }
    pub(crate) fn chain(&self) -> &Chain {
        &self.chain
    }
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }
    pub(crate) fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }
    pub(crate) fn backoff_active(&self, now: Instant) -> bool {
        self.backoff_until.is_some_and(|u| now < u)
    }
    pub(crate) fn backoff_remaining_secs(&self, now: Instant) -> Option<u64> {
        self.backoff_until
            .filter(|&u| now < u)
            .map(|u| u.saturating_duration_since(now).as_secs().max(1))
    }
    pub(crate) fn is_refresh_in_flight(&self) -> bool {
        self.flight.is_some() || self.pending_commits.iter().any(|c| !c.is_handshake)
    }
    pub(crate) fn freshness(&self, now: Instant, margin: u64) -> Freshness {
        self.chain
            .grant()
            .map_or(Freshness::Missing, |g| grant_freshness(g, now, margin))
    }
    pub(crate) fn repair(&self, now: Instant, check_forced: bool) -> Repair {
        if self.is_refresh_in_flight() {
            return Repair::Join;
        }
        if self.chain.grant().is_none_or(|g| g.refresh.is_none()) {
            return Repair::Impossible;
        }
        let forced = check_forced
            && self
                .last_forced_refresh
                .is_some_and(|t| now.saturating_duration_since(t) < FORCED_REFRESH_COOLDOWN);
        if self.backoff_active(now) || forced {
            Repair::Cooling
        } else {
            Repair::Spawn
        }
    }
    pub(crate) fn state_kind(&self, now: Instant, margin: u64) -> CredentialStateKind {
        view_state(self.freshness(now, margin), self.repair(now, false))
    }
    pub(crate) fn has_refresh_capability(&self) -> bool {
        self.is_refresh_in_flight() || self.chain.grant().is_some_and(|g| g.refresh.is_some())
    }
    pub(crate) fn check_watchdog(&mut self, now: Instant) -> bool {
        if self.flight.as_ref().is_some_and(|f| now >= f.deadline) {
            self.flight = None;
            self.record_backoff(now, "token refresh timed out".into());
            return true;
        }
        false
    }

    fn alloc_txn(&mut self) -> u64 {
        let t = self.next_txn;
        self.next_txn += 1;
        t
    }
    fn take_chain(&mut self) -> Chain {
        std::mem::replace(&mut self.chain, Chain::Unpinned)
    }
    fn record_backoff(&mut self, now: Instant, msg: String) {
        self.backoff_failures = self.backoff_failures.saturating_add(1);
        let secs = 5u64
            .saturating_mul(1u64 << (self.backoff_failures - 1).min(6))
            .min(300);
        self.backoff_until = Some(safe_mono_add(now, secs));
        self.last_error = Some(msg);
    }
    fn clear_errors(&mut self) {
        self.backoff_until = None;
        self.backoff_failures = 0;
        self.last_error = None;
    }
    fn spawn_refresh(&mut self, now: Instant, forced: bool) -> Option<RefreshJob> {
        let Chain::Granted(issuer, g) = &mut self.chain else {
            return None;
        };
        let refresh = g.refresh.take()?;
        let deadline = safe_mono_add(now, self.watchdog_timeout.as_secs().clamp(1, 300));
        self.flight = Some(ActiveFlight {
            epoch: self.epoch,
            deadline,
        });
        if forced {
            self.last_forced_refresh = Some(now);
        }
        Some(RefreshJob {
            flight_epoch: self.epoch,
            issuer: Arc::clone(issuer),
            refresh,
            deadline,
        })
    }
    fn drain_stale_commits(&mut self, d: &mut Displaced, eff: &mut Vec<Effect>) {
        let cur = self.epoch;
        let mut kept = Vec::new();
        for c in self.pending_commits.drain(..) {
            if c.epoch != cur {
                d.0.extend(Displaced::from_grant(c.issuer, c.grant).0);
                if c.is_handshake {
                    eff.push(Effect::HandshakeReply(
                        Some(c.txn),
                        HandshakeResult::StaleFlow,
                    ));
                }
            } else {
                kept.push(c);
            }
        }
        self.pending_commits = kept;
    }
    fn stage_commit(
        &mut self,
        issuer: Arc<Issuer>,
        t: OAuthTokens,
        is_hs: bool,
        now_m: Instant,
        now_u: u64,
    ) -> Effect {
        let token_gen = self.next_gen;
        self.next_gen += 1;
        let life = t.expires_in.map(clamp_token_lifetime_secs);
        let grant = Grant {
            access: Arc::new(t.access),
            expires_at: life.map(|s| now_u.saturating_add(s)),
            expires_mono: life.map(|s| safe_mono_add(now_m, s)),
            lifetime_secs: life,
            token_gen,
            refresh: t.refresh,
        };
        let rec = StoredRecord::from_grant(self.binding, &issuer, &grant);
        let txn = self.alloc_txn();
        let persist_epoch = if is_hs { self.epoch + 1 } else { self.epoch };
        self.pending_commits.push(PendingCommit {
            txn,
            epoch: self.epoch,
            issuer,
            grant,
            is_handshake: is_hs,
        });
        Effect::Persist {
            epoch: persist_epoch,
            txn,
            record: Box::new(rec),
        }
    }
    /// Shared Stage-3 wipe preserving Stage 1 & 2 identically for `Revoke` and `InvalidGrant`.
    fn clear_and_persist(
        &mut self,
        err: Option<String>,
        extra: Option<(Arc<Issuer>, Secret<Refresh>)>,
        eff: &mut Vec<Effect>,
    ) {
        self.epoch += 1;
        self.flight = None;
        self.clear_errors();
        self.last_error = err;
        self.last_forced_refresh = None;
        let (next, mut d) = self.take_chain().clear_grant();
        self.chain = next;
        if let Some((iss, r)) = extra {
            d.0.extend(Displaced::from_parts(iss, None, Some(r)).0);
        }
        self.drain_stale_commits(&mut d, eff);
        let txn = self.alloc_txn();
        eff.push(Effect::Persist {
            epoch: self.epoch,
            txn,
            record: Box::new(self.chain.to_stored(self.binding)),
        });
        push_revoke(eff, d);
        eff.push(Effect::WakeWaiters);
    }

    /// Pure deterministic transition function shared identically by `runtime.rs` and BFS.
    pub(crate) fn step(&mut self, now_m: Instant, now_u: u64, ev: Event) -> Vec<Effect> {
        let mut eff = Vec::new();
        match ev {
            Event::Lease(margin) => {
                if self.check_watchdog(now_m) {
                    eff.push(Effect::WakeWaiters);
                }
                let d = lease(self.freshness(now_m, margin), self.repair(now_m, false));
                let cur = self
                    .chain
                    .grant()
                    .map(|g| (Arc::clone(&g.access), g.token_gen));
                let r = match d {
                    LeaseDecision::Serve => cur
                        .map_or(LeaseEffect::Fail(LifecycleFailure::NeedsLogin), |(a, g)| {
                            LeaseEffect::Serve(a, g)
                        }),
                    LeaseDecision::ServeAndSpawn => {
                        if let Some(job) = self.spawn_refresh(now_m, false) {
                            eff.push(Effect::SpawnRefresh(job));
                        }
                        cur.map_or(LeaseEffect::Fail(LifecycleFailure::NeedsLogin), |(a, g)| {
                            LeaseEffect::Serve(a, g)
                        })
                    }
                    LeaseDecision::SpawnAndWait => match self.spawn_refresh(now_m, false) {
                        Some(job) => {
                            eff.push(Effect::SpawnRefresh(job));
                            LeaseEffect::WaitFlight
                        }
                        None => LeaseEffect::Fail(LifecycleFailure::NeedsLogin),
                    },
                    LeaseDecision::Join => LeaseEffect::WaitFlight,
                    LeaseDecision::Backoff => LeaseEffect::Fail(LifecycleFailure::Backoff),
                    LeaseDecision::NeedsLogin => LeaseEffect::Fail(LifecycleFailure::NeedsLogin),
                };
                eff.push(Effect::LeaseReply(r));
            }
            Event::Upstream401 { held_gen, margin } => {
                if self.check_watchdog(now_m) {
                    eff.push(Effect::WakeWaiters);
                }
                let held_cur = self.chain.grant().is_some_and(|g| g.token_gen == held_gen);
                let rd = on_401(
                    self.freshness(now_m, margin),
                    self.repair(now_m, true),
                    held_cur,
                );
                let r = match rd {
                    ReplayDecision::RetryNow => self
                        .chain
                        .grant()
                        .map_or(ReplayEffect::Fail(LifecycleFailure::NeedsLogin), |g| {
                            ReplayEffect::RetryNow(Arc::clone(&g.access))
                        }),
                    ReplayDecision::Then(LeaseDecision::SpawnAndWait) => {
                        match self.spawn_refresh(now_m, true) {
                            Some(job) => {
                                eff.push(Effect::SpawnRefresh(job));
                                ReplayEffect::WaitFlight
                            }
                            None => ReplayEffect::Fail(LifecycleFailure::NeedsLogin),
                        }
                    }
                    ReplayDecision::Then(LeaseDecision::Join) => ReplayEffect::WaitFlight,
                    ReplayDecision::Then(LeaseDecision::Backoff) => {
                        ReplayEffect::Fail(LifecycleFailure::Backoff)
                    }
                    ReplayDecision::Then(LeaseDecision::NeedsLogin) => {
                        ReplayEffect::Fail(LifecycleFailure::NeedsLogin)
                    }
                    ReplayDecision::Then(_) => {
                        ReplayEffect::Fail(LifecycleFailure::UpstreamUnauthorized)
                    }
                };
                eff.push(Effect::ReplayReply(r));
            }
            Event::RefreshHttpDone {
                flight_epoch,
                issuer,
                outcome,
            } => {
                let matched = self
                    .flight
                    .as_ref()
                    .is_some_and(|f| f.epoch == flight_epoch && self.epoch == flight_epoch);
                let late_same_epoch = !matched
                    && self.flight.is_none()
                    && self.epoch == flight_epoch
                    && !self.pending_commits.iter().any(|c| !c.is_handshake)
                    && self.chain.grant().is_some_and(|g| g.refresh.is_none());
                let accepted = matched || late_same_epoch;
                match outcome {
                    RefreshHttpOutcome::Ok(t) if !accepted => {
                        push_revoke(
                            &mut eff,
                            Displaced::from_parts(issuer, Some(Arc::new(t.access)), t.refresh),
                        );
                    }
                    RefreshHttpOutcome::Ok(t) => {
                        self.flight = None;
                        let p = self.stage_commit(issuer, t, false, now_m, now_u);
                        eff.push(p);
                    }
                    RefreshHttpOutcome::InvalidGrant(_, r) if !accepted => {
                        push_revoke(&mut eff, Displaced::from_parts(issuer, None, Some(r)));
                    }
                    RefreshHttpOutcome::InvalidGrant(msg, r) => {
                        self.clear_and_persist(Some(msg), Some((issuer, r)), &mut eff);
                    }
                    RefreshHttpOutcome::Transient(_, r) if !accepted => {
                        push_revoke(&mut eff, Displaced::from_parts(issuer, None, Some(r)));
                    }
                    RefreshHttpOutcome::Transient(msg, r) => {
                        if matched {
                            self.flight = None;
                            self.record_backoff(now_m, msg);
                        }
                        if let Some(g) = self.chain.grant_mut() {
                            if g.refresh.is_none() {
                                g.refresh = Some(r);
                            } else {
                                push_revoke(&mut eff, Displaced::from_parts(issuer, None, Some(r)));
                            }
                        } else {
                            push_revoke(&mut eff, Displaced::from_parts(issuer, None, Some(r)));
                        }
                        eff.push(Effect::WakeWaiters);
                    }
                }
            }
            Event::HandshakeCommit {
                start_epoch,
                issuer,
                tokens,
            } => {
                if start_epoch != self.epoch || self.pending_commits.iter().any(|c| c.is_handshake)
                {
                    push_revoke(
                        &mut eff,
                        Displaced::from_parts(
                            issuer,
                            Some(Arc::new(tokens.access)),
                            tokens.refresh,
                        ),
                    );
                    eff.push(Effect::HandshakeReply(None, HandshakeResult::StaleFlow));
                } else {
                    let p = self.stage_commit(issuer, tokens, true, now_m, now_u);
                    eff.push(p);
                }
            }
            Event::InstallInitialStage12(issuer) => {
                if self.pending_commits.is_empty() {
                    match self.take_chain().install_initial_stage12(issuer) {
                        Ok(next) => {
                            self.chain = next;
                            let txn = self.alloc_txn();
                            eff.push(Effect::Persist {
                                epoch: self.epoch,
                                txn,
                                record: Box::new(self.chain.to_stored(self.binding)),
                            });
                        }
                        Err(kept) => self.chain = kept,
                    }
                }
            }
            Event::Persisted { txn, ok } => {
                let Some(pos) = self.pending_commits.iter().position(|c| c.txn == txn) else {
                    return eff;
                };
                let mut c = self.pending_commits.remove(pos);
                if c.epoch != self.epoch {
                    push_revoke(&mut eff, Displaced::from_grant(c.issuer, c.grant));
                    if c.is_handshake {
                        eff.push(Effect::HandshakeReply(
                            Some(txn),
                            HandshakeResult::StaleFlow,
                        ));
                    }
                    eff.push(Effect::WakeWaiters);
                } else if !c.is_handshake {
                    if ok {
                        self.chain = Chain::Granted(c.issuer, c.grant);
                        self.clear_errors();
                    } else {
                        // Never serve unpersisted access token; retain surviving refresh token for retry.
                        (
                            c.grant.expires_mono,
                            c.grant.expires_at,
                            c.grant.lifetime_secs,
                        ) = (Some(now_m), Some(now_u), Some(0));
                        self.chain = Chain::Granted(c.issuer, c.grant);
                        self.record_backoff(now_m, "vault persist failed".into());
                    }
                    eff.push(Effect::WakeWaiters);
                } else if !ok {
                    push_revoke(&mut eff, Displaced::from_grant(c.issuer, c.grant));
                    eff.push(Effect::HandshakeReply(
                        Some(txn),
                        HandshakeResult::PersistFailed,
                    ));
                } else {
                    self.epoch += 1;
                    self.flight = None;
                    self.clear_errors();
                    self.last_forced_refresh = None;
                    let (next, mut d) = self.take_chain().rebase_grant(c.issuer, c.grant);
                    self.chain = next;
                    self.drain_stale_commits(&mut d, &mut eff);
                    push_revoke(&mut eff, d);
                    eff.push(Effect::WakeWaiters);
                    eff.push(Effect::HandshakeReply(
                        Some(txn),
                        HandshakeResult::Committed,
                    ));
                }
            }
            Event::Revoke => self.clear_and_persist(None, None, &mut eff),
            Event::Watchdog(ep) => {
                if self.flight.as_ref().is_some_and(|f| f.epoch == ep) {
                    self.flight = None;
                    self.record_backoff(now_m, "token refresh timed out".into());
                    eff.push(Effect::WakeWaiters);
                }
            }
        }
        // Unified RFC 7009 §2.1 safety filter: never remotely revoke any token whose
        // issuer shares grant scope with the live grant (prevents grant-wide self-revocation
        // across re-login, failed persist, drained stale commits, and stale-epoch orphans).
        if let Chain::Granted(live_iss, _) = &self.chain {
            eff.retain_mut(|e| match e {
                Effect::RevokeRemote(d) => {
                    d.0.retain(|item| !item.issuer.same_grant_scope(live_iss));
                    !d.0.is_empty()
                }
                _ => true,
            });
        }
        eff
    }
}

pub(crate) fn grant_freshness(g: &Grant, now: Instant, margin: u64) -> Freshness {
    let Some(exp) = g.expires_mono else {
        return Freshness::Fresh;
    };
    if now >= exp {
        return Freshness::Expired;
    }
    let eff = g.lifetime_secs.map_or(margin, |l| margin.min(l / 2));
    if exp.saturating_duration_since(now) <= Duration::from_secs(eff) {
        Freshness::Stale
    } else {
        Freshness::Fresh
    }
}

// =============================================================================
// Non-Destructive Flow-Bound PendingTable (Owned Exclusively by VaultAdmin)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PendingError {
    #[error("unknown state")]
    UnknownState,
    #[error("flow nonce mismatch")]
    FlowNonceMismatch,
    #[error("authorization state expired")]
    Expired,
    #[error("authorization flow superseded")]
    StaleEpoch,
    #[error("too many pending flows")]
    TooManyPending,
}

#[derive(Debug)]
pub(crate) struct PendingEntry {
    pub(crate) state: String,
    pub(crate) pkce_verifier: Secret<Pkce>,
    pub(crate) flow_hash: [u8; 32],
    pub(crate) issuer: Arc<Issuer>,
    pub(crate) redirect_uri: String,
    pub(crate) birth_epoch: u64,
    pub(crate) expires_mono: Instant,
}

#[derive(Debug, Default)]
pub(crate) struct PendingTable(VecDeque<PendingEntry>);

impl PendingTable {
    pub(crate) fn prune(&mut self, now: Instant) {
        self.0.retain(|e| now < e.expires_mono);
    }
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
    pub(crate) fn insert(&mut self, entry: PendingEntry, now: Instant) {
        self.prune(now);
        while self.0.len() >= MAX_PENDING_PER_CRED {
            self.0.pop_front();
        }
        self.0.push_back(entry);
    }
    pub(crate) fn take_matching(
        &mut self,
        state: &str,
        flow: &[u8; 32],
        epoch: u64,
        now: Instant,
    ) -> Result<PendingEntry, PendingError> {
        let mut idx = None;
        for (i, e) in self.0.iter().enumerate() {
            if ct_eq_bytes(e.state.as_bytes(), state.as_bytes()) {
                idx = Some(i);
            }
        }
        let Some(i) = idx else {
            self.prune(now);
            return Err(PendingError::UnknownState);
        };
        if now >= self.0[i].expires_mono {
            self.0.remove(i);
            self.prune(now);
            return Err(PendingError::Expired);
        }
        if !ct_eq_bytes(&self.0[i].flow_hash, flow) {
            return Err(PendingError::FlowNonceMismatch);
        }
        if self.0[i].birth_epoch != epoch {
            self.0.remove(i);
            return Err(PendingError::StaleEpoch);
        }
        let entry = self.0.remove(i).ok_or(PendingError::UnknownState)?;
        self.prune(now);
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

    use gateway_core::UnixSecs;
    use zeroize::Zeroizing;

    use super::*;
    use crate::chain::{PinnedEndpoints, RegisteredClient, RevokeSecret};
    use crate::refined::OutboundUrl;
    use crate::secret::ExposeWitness;

    const TEST_MARGIN: u64 = 300;
    const TEST_LIFETIME: u64 = 1000;

    #[test]
    fn exhaustive_decision_table_proof_covers_all_cells() {
        assert_eq!(prove_decision_tables(), (16, 32));
    }

    fn test_issuer(id: u8) -> Arc<Issuer> {
        Arc::new(Issuer {
            endpoints: PinnedEndpoints {
                issuer: Some(format!("https://idp{id}.example.com")),
                authorization_endpoint: OutboundUrl::parse(&format!(
                    "https://idp{id}.example.com/auth"
                ))
                .unwrap(),
                token_endpoint: OutboundUrl::parse(&format!("https://idp{id}.example.com/token"))
                    .unwrap(),
                revocation_endpoint: Some(
                    OutboundUrl::parse(&format!("https://idp{id}.example.com/revoke")).unwrap(),
                ),
                registration_endpoint: None,
                iss_param_supported: true,
            },
            registration: Some(RegisteredClient {
                client_id: format!("cid-{id}"),
                redirect_uri: "https://gateway.example.com/cb".into(),
            }),
        })
    }

    fn issuer_id(iss: &Issuer) -> u8 {
        iss.registration
            .as_ref()
            .and_then(|r| r.client_id.strip_prefix("cid-"))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum TokenState {
        Live,
        Revoked,
        Invalidated,
        SupersededSameIssuer,
    }

    #[derive(Clone, Debug)]
    struct GhostDisk {
        last_epoch: u64,
        last_txn: u64,
        has_grant: bool,
        has_refresh: bool,
        access_id: Option<String>,
        has_endpoints: bool,
        issuer_id: Option<u8>,
    }
    #[derive(Clone, Debug)]
    struct GhostPersistJob {
        epoch: u64,
        txn: u64,
        has_grant: bool,
        has_refresh: bool,
        grant_access: Option<String>,
        has_endpoints: bool,
        issuer_id: Option<u8>,
    }
    #[derive(Clone, Debug)]
    struct GhostRefreshFlight {
        flight_epoch: u64,
        issuer_id: u8,
        refresh_tok: String,
    }
    #[derive(Clone, Debug)]
    struct GhostHandshake {
        start_epoch: u64,
        issuer_id: u8,
        has_refresh: bool,
    }

    struct World {
        slot: Slot,
        now_mono: Instant,
        now_unix: u64,
        next_tok_id: u64,
        disk: Option<GhostDisk>,
        committed_disk_epoch: u64,
        pending_persists: Vec<GhostPersistJob>,
        http_flights: Vec<GhostRefreshFlight>,
        handshakes: Vec<GhostHandshake>,
        ledger: BTreeMap<String, TokenState>,
        persisted_accesses: BTreeSet<String>,
    }

    impl World {
        fn new(base: Instant) -> Self {
            Self {
                slot: Slot::new([0x42; 32], Chain::Unpinned),
                now_mono: base,
                now_unix: 1_750_000_000,
                next_tok_id: 1,
                disk: None,
                committed_disk_epoch: 0,
                pending_persists: Vec::new(),
                http_flights: Vec::new(),
                handshakes: Vec::new(),
                ledger: BTreeMap::new(),
                persisted_accesses: BTreeSet::new(),
            }
        }
        fn mint(&mut self, prefix: char) -> String {
            let id = self.next_tok_id;
            self.next_tok_id += 1;
            let s = format!("{prefix}:{id}");
            self.ledger.insert(s.clone(), TokenState::Live);
            s
        }
        fn snapshot_clone(&self) -> Self {
            let clone_grant = |issuer: &Arc<Issuer>, g: &Grant| {
                let rec = StoredRecord::from_grant(self.slot.binding, issuer, g);
                let Chain::Granted(_, mut cloned) = rec.hydrate_chain(
                    self.slot.binding,
                    self.now_mono,
                    UnixSecs::new(self.now_unix),
                ) else {
                    panic!("hydrate_chain must preserve Granted");
                };
                cloned.expires_mono = g.expires_mono;
                cloned.token_gen = g.token_gen;
                cloned
            };
            let chain = match &self.slot.chain {
                Chain::Unpinned => Chain::Unpinned,
                Chain::Pinned(ep) => Chain::Pinned(ep.clone()),
                Chain::Registered(i) => Chain::Registered(Arc::clone(i)),
                Chain::Granted(i, g) => Chain::Granted(Arc::clone(i), clone_grant(i, g)),
            };
            let pending_commits = self
                .slot
                .pending_commits
                .iter()
                .map(|c| PendingCommit {
                    txn: c.txn,
                    epoch: c.epoch,
                    issuer: Arc::clone(&c.issuer),
                    grant: clone_grant(&c.issuer, &c.grant),
                    is_handshake: c.is_handshake,
                })
                .collect();
            Self {
                slot: Slot {
                    binding: self.slot.binding,
                    chain,
                    flight: self.slot.flight.as_ref().map(|f| ActiveFlight {
                        epoch: f.epoch,
                        deadline: f.deadline,
                    }),
                    pending_commits,
                    epoch: self.slot.epoch,
                    next_gen: self.slot.next_gen,
                    next_txn: self.slot.next_txn,
                    backoff_until: self.slot.backoff_until,
                    backoff_failures: self.slot.backoff_failures,
                    last_forced_refresh: self.slot.last_forced_refresh,
                    last_error: self.slot.last_error.clone(),
                    watchdog_timeout: self.slot.watchdog_timeout,
                },
                now_mono: self.now_mono,
                now_unix: self.now_unix,
                next_tok_id: self.next_tok_id,
                disk: self.disk.clone(),
                committed_disk_epoch: self.committed_disk_epoch,
                pending_persists: self.pending_persists.clone(),
                http_flights: self.http_flights.clone(),
                handshakes: self.handshakes.clone(),
                ledger: self.ledger.clone(),
                persisted_accesses: self.persisted_accesses.clone(),
            }
        }
        fn record_same_scope_drop(
            &mut self,
            dropped_issuer: &Issuer,
            toks: impl IntoIterator<Item = String>,
            metrics: &mut BfsMetrics,
        ) {
            if let Chain::Granted(live_iss, _) = &self.slot.chain
                && dropped_issuer.same_grant_scope(live_iss)
            {
                let mut any = false;
                for tok in toks {
                    self.ledger.insert(tok, TokenState::SupersededSameIssuer);
                    any = true;
                }
                if any {
                    metrics.same_issuer_silent_drops += 1;
                }
            }
        }
        fn apply_effects(&mut self, effects: Vec<Effect>, metrics: &mut BfsMetrics) {
            for eff in effects {
                match eff {
                    Effect::LeaseReply(LeaseEffect::Serve(access, _))
                    | Effect::ReplayReply(ReplayEffect::RetryNow(access)) => {
                        let tok = access.expose(ExposeWitness::for_wire());
                        assert!(
                            self.persisted_accesses.contains(tok),
                            "persist-before-publish violated: {tok}"
                        );
                        if !self.slot.pending_commits.iter().any(|c| !c.is_handshake)
                            && let Some(d) = &self.disk
                            && d.last_epoch == self.slot.epoch
                        {
                            assert_eq!(
                                d.access_id.as_deref(),
                                Some(tok),
                                "disk access diverged from served live grant"
                            );
                        }
                    }
                    Effect::SpawnRefresh(job) => {
                        let tok = job.refresh.expose(ExposeWitness::for_wire()).to_owned();
                        assert!(
                            !self
                                .http_flights
                                .iter()
                                .any(|f| f.flight_epoch == job.flight_epoch
                                    || f.refresh_tok == tok),
                            "singleflight violated"
                        );
                        self.http_flights.push(GhostRefreshFlight {
                            flight_epoch: job.flight_epoch,
                            issuer_id: issuer_id(&job.issuer),
                            refresh_tok: tok,
                        });
                    }
                    Effect::Persist { epoch, txn, record } => {
                        let grant_access = record
                            .grant
                            .as_ref()
                            .map(|g| g.access_token.as_str().to_owned());
                        let has_refresh = record
                            .grant
                            .as_ref()
                            .is_some_and(|g| g.refresh_token.is_some());
                        let iss_id = record
                            .registration
                            .as_ref()
                            .and_then(|r| r.client_id.strip_prefix("cid-"))
                            .and_then(|s| s.parse().ok());
                        self.pending_persists.push(GhostPersistJob {
                            epoch,
                            txn,
                            has_grant: record.grant.is_some(),
                            has_refresh,
                            grant_access,
                            has_endpoints: record.endpoints.is_some(),
                            issuer_id: iss_id,
                        });
                    }
                    Effect::RevokeRemote(displaced) => {
                        for item in displaced.0 {
                            if let Chain::Granted(live_iss, _) = &self.slot.chain {
                                assert!(
                                    !item.issuer.same_grant_scope(live_iss),
                                    "RFC 7009 same-grant filter violated: RevokeRemote shares live grant scope"
                                );
                            }
                            let tok = match item.token {
                                RevokeSecret::Access(a) => {
                                    a.expose(ExposeWitness::for_wire()).to_owned()
                                }
                                RevokeSecret::Refresh(r) => {
                                    r.expose(ExposeWitness::for_wire()).to_owned()
                                }
                            };
                            assert_ne!(
                                self.ledger.get(&tok),
                                Some(&TokenState::SupersededSameIssuer),
                                "RFC 7009 filter violated: same-issuer superseded token {tok} sent to revoke"
                            );
                            self.ledger.insert(tok, TokenState::Revoked);
                            metrics.orphan_or_displaced_revokes += 1;
                        }
                    }
                    _ => {}
                }
            }
        }
        fn check_invariants(&self, metrics: &mut BfsMetrics) {
            metrics.conservation_checks += 1;
            let mut live_found = Vec::new();
            if let Some(g) = self.slot.chain.grant() {
                live_found.push(g.access.expose(ExposeWitness::for_wire()).to_owned());
                if let Some(r) = &g.refresh {
                    live_found.push(r.expose(ExposeWitness::for_wire()).to_owned());
                }
            }
            for fl in &self.http_flights {
                live_found.push(fl.refresh_tok.clone());
            }
            for pc in &self.slot.pending_commits {
                live_found.push(pc.grant.access.expose(ExposeWitness::for_wire()).to_owned());
                if let Some(r) = &pc.grant.refresh {
                    live_found.push(r.expose(ExposeWitness::for_wire()).to_owned());
                }
            }
            let unique_live: BTreeSet<String> = live_found.iter().cloned().collect();
            assert_eq!(
                unique_live.len(),
                live_found.len(),
                "token linearity violated: {live_found:?}"
            );
            for (tok, st) in &self.ledger {
                match st {
                    TokenState::Live => assert!(
                        unique_live.contains(tok),
                        "TOKEN CONSERVATION VIOLATED: {tok} leaked"
                    ),
                    TokenState::Revoked
                    | TokenState::Invalidated
                    | TokenState::SupersededSameIssuer => {
                        assert!(!unique_live.contains(tok), "stale {tok} still live")
                    }
                }
            }
            if let Some(d) = &self.disk {
                assert!(!d.has_grant || d.has_endpoints, "disk telescope violated");
                assert!(
                    d.last_epoch >= self.committed_disk_epoch,
                    "epoch monotonicity violated: disk epoch {} regressed below committed {}",
                    d.last_epoch,
                    self.committed_disk_epoch
                );
                if d.last_epoch == self.slot.epoch
                    && !self.slot.pending_commits.iter().any(|c| !c.is_handshake)
                    && let Chain::Granted(iss, g) = &self.slot.chain
                {
                    let live_acc = g.access.expose(ExposeWitness::for_wire());
                    if self.persisted_accesses.contains(live_acc) {
                        assert!(d.has_grant, "disk lost committed grant at current epoch");
                        assert_eq!(
                            d.access_id.as_deref(),
                            Some(live_acc),
                            "epoch fence violated: stale persist overwrote committed grant on disk"
                        );
                        assert_eq!(d.issuer_id, Some(issuer_id(iss)));
                    }
                }
            }
            let pending_ref = self
                .slot
                .pending_commits
                .iter()
                .filter(|c| !c.is_handshake)
                .count();
            assert!(
                usize::from(self.slot.flight.is_some()) + pending_ref <= 1,
                "singleflight violated"
            );
        }
        fn canonical_key(&self) -> CanonicalKey {
            let (chain_tag, grant_issuer_id, has_refresh, freshness) = match &self.slot.chain {
                Chain::Unpinned => (0u8, 0u8, false, Freshness::Missing),
                Chain::Pinned(_) => (1, 0, false, Freshness::Missing),
                Chain::Registered(i) => (2, issuer_id(i), false, Freshness::Missing),
                Chain::Granted(i, g) => (
                    3,
                    issuer_id(i),
                    g.refresh.is_some(),
                    grant_freshness(g, self.now_mono, TEST_MARGIN),
                ),
            };
            let mut http_rel: Vec<_> = self
                .http_flights
                .iter()
                .map(|f| (f.flight_epoch == self.slot.epoch, f.issuer_id))
                .collect();
            http_rel.sort();
            let mut commits: Vec<_> = self
                .slot
                .pending_commits
                .iter()
                .map(|c| {
                    (
                        c.is_handshake,
                        c.epoch == self.slot.epoch,
                        issuer_id(&c.issuer),
                        c.grant.refresh.is_some(),
                    )
                })
                .collect();
            commits.sort();
            let mut pending_persists: Vec<_> = self
                .pending_persists
                .iter()
                .map(|p| {
                    let epoch_ge_disk = self
                        .disk
                        .as_ref()
                        .is_none_or(|d| (p.epoch, p.txn) > (d.last_epoch, d.last_txn));
                    (
                        epoch_ge_disk,
                        p.has_grant,
                        p.has_refresh,
                        p.issuer_id.unwrap_or(0),
                    )
                })
                .collect();
            pending_persists.sort();
            let mut hs: Vec<_> = self
                .handshakes
                .iter()
                .map(|h| (h.start_epoch == self.slot.epoch, h.issuer_id, h.has_refresh))
                .collect();
            hs.sort();
            CanonicalKey {
                chain_tag,
                grant_issuer_id,
                has_refresh,
                freshness,
                flight_rel: self
                    .slot
                    .flight
                    .as_ref()
                    .map(|f| (f.epoch == self.slot.epoch, f.deadline <= self.now_mono)),
                http_rel,
                commits,
                pending_persists,
                hs,
                backoff_active: self.slot.backoff_active(self.now_mono),
                cooldown_active: self.slot.last_forced_refresh.is_some_and(|t| {
                    self.now_mono.saturating_duration_since(t) < FORCED_REFRESH_COOLDOWN
                }),
                disk_key: self.disk.as_ref().map(|d| {
                    let ep_cmp = match d.last_epoch.cmp(&self.slot.epoch) {
                        std::cmp::Ordering::Less => -1i8,
                        std::cmp::Ordering::Equal => 0,
                        std::cmp::Ordering::Greater => 1,
                    };
                    (
                        d.has_endpoints,
                        d.has_grant,
                        d.has_refresh,
                        d.issuer_id.unwrap_or(0),
                        ep_cmp,
                    )
                }),
            }
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    struct CanonicalKey {
        chain_tag: u8,
        grant_issuer_id: u8,
        has_refresh: bool,
        freshness: Freshness,
        flight_rel: Option<(bool, bool)>,
        http_rel: Vec<(bool, u8)>,
        commits: Vec<(bool, bool, u8, bool)>,
        pending_persists: Vec<(bool, bool, bool, u8)>,
        hs: Vec<(bool, u8, bool)>,
        backoff_active: bool,
        cooldown_active: bool,
        disk_key: Option<(bool, bool, bool, u8, i8)>,
    }

    #[derive(Default, Debug, PartialEq, Eq)]
    struct BfsMetrics {
        states: usize,
        transitions: usize,
        active_no_refresh: usize,
        visited_issuer2_granted: usize,
        visited_refreshless_handshake_committed: usize,
        watchdog_recoveries: usize,
        post_watchdog_refresh_recoveries: usize,
        persist_failures: usize,
        stale_persist_fenced: usize,
        same_issuer_silent_drops: usize,
        orphan_or_displaced_revokes: usize,
        conservation_checks: usize,
    }

    #[derive(Clone, Copy, Debug)]
    enum Action {
        Lease,
        Upstream401Current,
        Upstream401Stale,
        StartHandshake { issuer: u8, has_refresh: bool },
        CommitHandshake(usize),
        InstallStage12(u8),
        RefreshOk { idx: usize, rotated: bool },
        RefreshInvalidGrant(usize),
        RefreshTransient(usize),
        WatchdogPanic(usize),
        PersistDone { idx: usize, ok: bool },
        Revoke,
        TickWatchdog,
        TickToStale,
        TickToExpired,
        TickCooldownAndBackoff,
    }

    fn apply_action(w: &mut World, act: Action, m: &mut BfsMetrics) {
        match act {
            Action::Lease => {
                let e = w
                    .slot
                    .step(w.now_mono, w.now_unix, Event::Lease(TEST_MARGIN));
                w.apply_effects(e, m);
            }
            Action::Upstream401Current => {
                let g = w.slot.chain.grant().map_or(0, |g| g.token_gen);
                let e = w.slot.step(
                    w.now_mono,
                    w.now_unix,
                    Event::Upstream401 {
                        held_gen: g,
                        margin: TEST_MARGIN,
                    },
                );
                w.apply_effects(e, m);
            }
            Action::Upstream401Stale => {
                let g = w
                    .slot
                    .chain
                    .grant()
                    .map_or(0, |g| g.token_gen.saturating_sub(1));
                let e = w.slot.step(
                    w.now_mono,
                    w.now_unix,
                    Event::Upstream401 {
                        held_gen: g,
                        margin: TEST_MARGIN,
                    },
                );
                w.apply_effects(e, m);
            }
            Action::StartHandshake {
                issuer,
                has_refresh,
            } => {
                if w.handshakes.len() < 2 {
                    w.handshakes.push(GhostHandshake {
                        start_epoch: w.slot.epoch,
                        issuer_id: issuer,
                        has_refresh,
                    });
                }
            }
            Action::CommitHandshake(idx) => {
                let hs = w.handshakes.remove(idx);
                let (acc, refr) = (w.mint('a'), hs.has_refresh.then(|| w.mint('r')));
                let hs_iss = test_issuer(hs.issuer_id);
                let mut hs_toks = vec![acc.clone()];
                if let Some(ref r) = refr {
                    hs_toks.push(r.clone());
                }
                let e = w.slot.step(
                    w.now_mono,
                    w.now_unix,
                    Event::HandshakeCommit {
                        start_epoch: hs.start_epoch,
                        issuer: Arc::clone(&hs_iss),
                        tokens: OAuthTokens {
                            access: Secret::new(Zeroizing::new(acc)),
                            refresh: refr.map(|r| Secret::new(Zeroizing::new(r))),
                            expires_in: Some(TEST_LIFETIME),
                        },
                    },
                );
                if e.iter()
                    .any(|x| matches!(x, Effect::HandshakeReply(_, HandshakeResult::StaleFlow)))
                {
                    w.record_same_scope_drop(&hs_iss, hs_toks, m);
                }
                w.apply_effects(e, m);
            }
            Action::InstallStage12(iss) => {
                let e = w.slot.step(
                    w.now_mono,
                    w.now_unix,
                    Event::InstallInitialStage12(test_issuer(iss)),
                );
                w.apply_effects(e, m);
            }
            Action::RefreshOk { idx, rotated } => {
                let fl = w.http_flights.remove(idx);
                if w.slot.flight.is_none()
                    && fl.flight_epoch == w.slot.epoch
                    && !w.slot.pending_commits.iter().any(|c| !c.is_handshake)
                    && w.slot.chain.grant().is_some_and(|g| g.refresh.is_none())
                {
                    m.post_watchdog_refresh_recoveries += 1;
                }
                let new_acc = w.mint('a');
                let new_ref = if rotated {
                    w.ledger.insert(fl.refresh_tok, TokenState::Invalidated);
                    w.mint('r')
                } else {
                    fl.refresh_tok
                };
                let fl_iss = test_issuer(fl.issuer_id);
                let toks = [new_acc.clone(), new_ref.clone()];
                let e = w.slot.step(
                    w.now_mono,
                    w.now_unix,
                    Event::RefreshHttpDone {
                        flight_epoch: fl.flight_epoch,
                        issuer: Arc::clone(&fl_iss),
                        outcome: RefreshHttpOutcome::Ok(OAuthTokens {
                            access: Secret::new(Zeroizing::new(new_acc)),
                            refresh: Some(Secret::new(Zeroizing::new(new_ref))),
                            expires_in: Some(TEST_LIFETIME),
                        }),
                    },
                );
                if !e.iter().any(|x| matches!(x, Effect::Persist { .. })) {
                    w.record_same_scope_drop(&fl_iss, toks, m);
                }
                w.apply_effects(e, m);
            }
            Action::RefreshInvalidGrant(idx) => {
                let fl = w.http_flights.remove(idx);
                if w.slot.flight.is_none()
                    && fl.flight_epoch == w.slot.epoch
                    && !w.slot.pending_commits.iter().any(|c| !c.is_handshake)
                    && w.slot.chain.grant().is_some_and(|g| g.refresh.is_none())
                {
                    m.post_watchdog_refresh_recoveries += 1;
                }
                let fl_iss = test_issuer(fl.issuer_id);
                let tok = fl.refresh_tok.clone();
                let e = w.slot.step(
                    w.now_mono,
                    w.now_unix,
                    Event::RefreshHttpDone {
                        flight_epoch: fl.flight_epoch,
                        issuer: Arc::clone(&fl_iss),
                        outcome: RefreshHttpOutcome::InvalidGrant(
                            "invalid_grant".into(),
                            Secret::new(Zeroizing::new(fl.refresh_tok)),
                        ),
                    },
                );
                if !e.iter().any(|x| matches!(x, Effect::Persist { .. })) {
                    w.record_same_scope_drop(&fl_iss, [tok], m);
                }
                w.apply_effects(e, m);
            }
            Action::RefreshTransient(idx) => {
                let fl = w.http_flights.remove(idx);
                if w.slot.flight.is_none()
                    && fl.flight_epoch == w.slot.epoch
                    && !w.slot.pending_commits.iter().any(|c| !c.is_handshake)
                    && w.slot.chain.grant().is_some_and(|g| g.refresh.is_none())
                {
                    m.post_watchdog_refresh_recoveries += 1;
                }
                let fl_iss = test_issuer(fl.issuer_id);
                let tok = fl.refresh_tok.clone();
                let e = w.slot.step(
                    w.now_mono,
                    w.now_unix,
                    Event::RefreshHttpDone {
                        flight_epoch: fl.flight_epoch,
                        issuer: Arc::clone(&fl_iss),
                        outcome: RefreshHttpOutcome::Transient(
                            "network".into(),
                            Secret::new(Zeroizing::new(fl.refresh_tok)),
                        ),
                    },
                );
                if !e.iter().any(|x| matches!(x, Effect::WakeWaiters)) {
                    w.record_same_scope_drop(&fl_iss, [tok], m);
                }
                w.apply_effects(e, m);
            }
            Action::WatchdogPanic(idx) => {
                let fl = w.http_flights.remove(idx);
                w.ledger.insert(fl.refresh_tok, TokenState::Invalidated);
                let e = w
                    .slot
                    .step(w.now_mono, w.now_unix, Event::Watchdog(fl.flight_epoch));
                m.watchdog_recoveries += 1;
                w.apply_effects(e, m);
            }
            Action::PersistDone { idx, ok } => {
                let job = w.pending_persists.remove(idx);
                let mut effective_ok = false;
                if ok {
                    let fence_ok = w
                        .disk
                        .as_ref()
                        .is_none_or(|d| (job.epoch, job.txn) > (d.last_epoch, d.last_txn));
                    if fence_ok {
                        if let Some(prev) = &w.disk {
                            assert!(
                                job.epoch >= prev.last_epoch,
                                "epoch fence violated: lower-epoch write passed fence"
                            );
                        }
                        effective_ok = true;
                        if let Some(ref acc) = job.grant_access {
                            w.persisted_accesses.insert(acc.clone());
                        }
                        w.committed_disk_epoch = w.committed_disk_epoch.max(job.epoch);
                        w.disk = Some(GhostDisk {
                            last_epoch: job.epoch,
                            last_txn: job.txn,
                            has_grant: job.has_grant,
                            has_refresh: job.has_refresh,
                            access_id: job.grant_access,
                            has_endpoints: job.has_endpoints,
                            issuer_id: job.issuer_id,
                        });
                    } else {
                        m.stale_persist_fenced += 1;
                    }
                } else {
                    m.persist_failures += 1;
                }
                let grant_toks = |g: &Grant| {
                    let mut v = vec![g.access.expose(ExposeWitness::for_wire()).to_owned()];
                    if let Some(r) = &g.refresh {
                        v.push(r.expose(ExposeWitness::for_wire()).to_owned());
                    }
                    v
                };
                let commit_info = w
                    .slot
                    .pending_commits
                    .iter()
                    .find(|c| c.txn == job.txn)
                    .map(|c| {
                        (
                            c.is_handshake,
                            c.epoch == w.slot.epoch,
                            Arc::clone(&c.issuer),
                            c.grant.refresh.is_some(),
                            grant_toks(&c.grant),
                        )
                    });
                let cur_grant_info = match &w.slot.chain {
                    Chain::Granted(cur_iss, cur_g) => {
                        Some((Arc::clone(cur_iss), grant_toks(cur_g)))
                    }
                    _ => None,
                };
                let other_pending: Vec<_> = w
                    .slot
                    .pending_commits
                    .iter()
                    .filter(|c| c.txn != job.txn)
                    .map(|c| (Arc::clone(&c.issuer), grant_toks(&c.grant)))
                    .collect();
                let e = w.slot.step(
                    w.now_mono,
                    w.now_unix,
                    Event::Persisted {
                        txn: job.txn,
                        ok: effective_ok,
                    },
                );
                if let Some((is_hs, epoch_match, c_iss, has_ref, c_toks)) = commit_info {
                    if !epoch_match {
                        w.record_same_scope_drop(&c_iss, c_toks, m);
                    } else if !is_hs {
                        if let Some((_, cur_toks)) = cur_grant_info {
                            w.ledger
                                .insert(cur_toks[0].clone(), TokenState::Invalidated);
                        }
                    } else if effective_ok {
                        if !has_ref {
                            m.visited_refreshless_handshake_committed += 1;
                        }
                        if let Some((cur_iss, cur_toks)) = cur_grant_info {
                            w.record_same_scope_drop(&cur_iss, cur_toks, m);
                        }
                        for (pc_iss, pc_toks) in other_pending {
                            w.record_same_scope_drop(&pc_iss, pc_toks, m);
                        }
                    } else {
                        w.record_same_scope_drop(&c_iss, c_toks, m);
                    }
                }
                w.apply_effects(e, m);
            }
            Action::Revoke => {
                let e = w.slot.step(w.now_mono, w.now_unix, Event::Revoke);
                w.apply_effects(e, m);
            }
            Action::TickWatchdog => {
                w.now_mono += Duration::from_secs(46);
                w.now_unix += 46;
            }
            Action::TickToStale => {
                w.now_mono += Duration::from_secs(TEST_LIFETIME - TEST_MARGIN + 1);
                w.now_unix += TEST_LIFETIME - TEST_MARGIN + 1;
            }
            Action::TickToExpired => {
                w.now_mono += Duration::from_secs(TEST_LIFETIME + 1);
                w.now_unix += TEST_LIFETIME + 1;
            }
            Action::TickCooldownAndBackoff => {
                w.now_mono += Duration::from_secs(305);
                w.now_unix += 305;
            }
        }
    }

    fn enabled_actions(w: &World) -> Vec<Action> {
        let mut acts = vec![
            Action::Lease,
            Action::Upstream401Current,
            Action::Upstream401Stale,
        ];
        if w.pending_persists.len() < 3 {
            acts.push(Action::Revoke);
        }
        if w.handshakes.is_empty() && w.http_flights.len() < 2 && w.pending_persists.len() < 2 {
            acts.push(Action::StartHandshake {
                issuer: 1,
                has_refresh: true,
            });
            acts.push(Action::StartHandshake {
                issuer: 2,
                has_refresh: false,
            });
        }
        for i in 0..w.handshakes.len() {
            acts.push(Action::CommitHandshake(i));
        }
        if matches!(w.slot.chain, Chain::Unpinned) {
            acts.push(Action::InstallStage12(1));
        } else if matches!(w.slot.chain, Chain::Granted(_, _)) {
            acts.push(Action::InstallStage12(2));
        }
        for i in 0..w.http_flights.len().min(2) {
            acts.extend([
                Action::RefreshOk {
                    idx: i,
                    rotated: true,
                },
                Action::RefreshOk {
                    idx: i,
                    rotated: false,
                },
                Action::RefreshInvalidGrant(i),
                Action::RefreshTransient(i),
                Action::WatchdogPanic(i),
            ]);
        }
        for i in 0..w.pending_persists.len() {
            acts.extend([
                Action::PersistDone { idx: i, ok: true },
                Action::PersistDone { idx: i, ok: false },
            ]);
        }
        if w.slot
            .flight
            .as_ref()
            .is_some_and(|f| w.now_mono < f.deadline)
            || w.slot.backoff_active(w.now_mono)
            || w.slot
                .last_forced_refresh
                .is_some_and(|t| w.now_mono.saturating_duration_since(t) < FORCED_REFRESH_COOLDOWN)
        {
            acts.push(Action::TickWatchdog);
        }
        match w.slot.freshness(w.now_mono, TEST_MARGIN) {
            Freshness::Fresh => acts.push(Action::TickToStale),
            Freshness::Stale => acts.push(Action::TickToExpired),
            _ => {}
        }
        if w.slot.backoff_active(w.now_mono)
            || w.slot
                .last_forced_refresh
                .is_some_and(|t| w.now_mono.saturating_duration_since(t) < FORCED_REFRESH_COOLDOWN)
        {
            acts.push(Action::TickCooldownAndBackoff);
        }
        acts
    }

    /// Production-driving deterministic BFS over [`Slot::step`].
    ///
    /// Invariants mechanically checked at EVERY reachable state & transition:
    /// 1. Singleflight refresh: `|active_flights| + |pending_refresh_commits| <= 1` and no two
    ///    concurrent HTTP flights share an epoch or refresh token.
    /// 2. Persist-before-publish: every served access token (`Serve` / `RetryNow`) is already
    ///    durably persisted and matches the current epoch's disk snapshot.
    /// 3. Token conservation & linearity: every minted token belongs to exactly one live owner
    ///    (`Grant ⊔ http_flights ⊔ pending_commits`) OR `{Revoked, Invalidated, SupersededSameIssuer}`.
    /// 4. Epoch-fenced monotonic disk: `(epoch, txn) <= last_written` is fenced; committed disk
    ///    epoch never regresses; disk preserves `has_grant => has_endpoints`.
    /// 5. RFC 7009 §2.1 same-grant-scope exit filter: `RevokeRemote` never targets any token
    ///    whose issuer shares grant scope with the live grant.
    /// 6. Watchdog & late same-epoch recovery: timed-out refreshes clear flights without losing
    ///    linear refresh tokens or double-backing off on late recovery.
    #[test]
    fn bfs_exhaustive_model_check_with_token_conservation() {
        let mut metrics = BfsMetrics::default();
        let init = World::new(Instant::now());
        let mut visited = HashSet::from([init.canonical_key()]);
        let mut queue = VecDeque::from([init]);
        while let Some(w) = queue.pop_front() {
            metrics.states += 1;
            if let Chain::Granted(iss, g) = &w.slot.chain {
                if issuer_id(iss) == 2 {
                    metrics.visited_issuer2_granted += 1;
                }
                if g.refresh.is_none() && !w.slot.is_refresh_in_flight() {
                    metrics.active_no_refresh += 1;
                }
            }
            for act in enabled_actions(&w) {
                metrics.transitions += 1;
                let mut next = w.snapshot_clone();
                apply_action(&mut next, act, &mut metrics);
                next.check_invariants(&mut metrics);
                if visited.insert(next.canonical_key()) {
                    queue.push_back(next);
                }
            }
        }
        // Regression-detection pins for exact explored state space of production `Slot::step`.
        assert_eq!(metrics.states, 9_937);
        assert_eq!(metrics.transitions, 129_378);
        assert_eq!(metrics.conservation_checks, 129_378);
        assert_eq!(metrics.active_no_refresh, 2_208);
        assert_eq!(metrics.visited_issuer2_granted, 288);
        assert_eq!(metrics.visited_refreshless_handshake_committed, 1_293);
        assert_eq!(metrics.watchdog_recoveries, 7_033);
        assert_eq!(metrics.post_watchdog_refresh_recoveries, 3_168);
        assert_eq!(metrics.persist_failures, 16_397);
        assert_eq!(metrics.stale_persist_fenced, 8_205);
        assert_eq!(metrics.same_issuer_silent_drops, 13_682);
        assert_eq!(metrics.orphan_or_displaced_revokes, 37_052);
    }

    #[test]
    fn post_watchdog_same_epoch_refresh_recovers_cleanly_without_double_backoff() {
        let t0 = Instant::now();
        let u0 = 1_750_000_000u64;
        let iss = test_issuer(1);

        let mk_slot = || {
            let mut slot = Slot::new([0x11; 32], Chain::Unpinned);
            let e = slot.step(
                t0,
                u0,
                Event::HandshakeCommit {
                    start_epoch: 0,
                    issuer: Arc::clone(&iss),
                    tokens: OAuthTokens {
                        access: Secret::new(Zeroizing::new("a0".into())),
                        refresh: Some(Secret::new(Zeroizing::new("r0".into()))),
                        expires_in: Some(0),
                    },
                },
            );
            let txn = match &e[0] {
                Effect::Persist { epoch: 1, txn, .. } => *txn,
                other => panic!("expected Persist at post-commit epoch 1, got {other:?}"),
            };
            slot.step(t0, u0, Event::Persisted { txn, ok: true });
            assert_eq!(slot.freshness(t0, TEST_MARGIN), Freshness::Fresh);
            assert_eq!(slot.chain.grant().unwrap().lifetime_secs, Some(1));
            slot
        };

        // Case 1: Late Ok after check_watchdog -> accepted cleanly, NOT self-revoked!
        let mut s1 = mk_slot();
        let t_exp = t0 + Duration::from_secs(2);
        let e = s1.step(t_exp, u0 + 2, Event::Lease(TEST_MARGIN));
        let job = e
            .into_iter()
            .find_map(|x| match x {
                Effect::SpawnRefresh(j) => Some(j),
                _ => None,
            })
            .expect("spawn refresh");
        let t_late = t_exp + Duration::from_secs(46);
        assert!(s1.check_watchdog(t_late));
        assert_eq!(s1.backoff_failures, 1);
        let e = s1.step(
            t_late,
            u0 + 48,
            Event::RefreshHttpDone {
                flight_epoch: job.flight_epoch,
                issuer: Arc::clone(&iss),
                outcome: RefreshHttpOutcome::Ok(OAuthTokens {
                    access: Secret::new(Zeroizing::new("a1".into())),
                    refresh: Some(job.refresh),
                    expires_in: Some(3600),
                }),
            },
        );
        assert!(!e.iter().any(|x| matches!(x, Effect::RevokeRemote(_))));
        let txn = e
            .iter()
            .find_map(|x| match x {
                Effect::Persist { epoch, txn, .. } => Some((*epoch, *txn)),
                _ => None,
            })
            .expect("staged persist");
        assert_eq!(txn.0, 1);
        s1.step(
            t_late,
            u0 + 48,
            Event::Persisted {
                txn: txn.1,
                ok: true,
            },
        );
        assert!(s1.chain.grant().unwrap().refresh.is_some());
        assert_eq!(s1.backoff_failures, 0);

        // Case 2: Late Transient after check_watchdog -> restores refresh WITHOUT double backoff!
        let mut s2 = mk_slot();
        let e = s2.step(t_exp, u0 + 2, Event::Lease(TEST_MARGIN));
        let job = e
            .into_iter()
            .find_map(|x| match x {
                Effect::SpawnRefresh(j) => Some(j),
                _ => None,
            })
            .unwrap();
        assert!(s2.check_watchdog(t_late));
        assert_eq!(s2.backoff_failures, 1);
        let e = s2.step(
            t_late,
            u0 + 48,
            Event::RefreshHttpDone {
                flight_epoch: job.flight_epoch,
                issuer: Arc::clone(&iss),
                outcome: RefreshHttpOutcome::Transient("timeout".into(), job.refresh),
            },
        );
        assert!(!e.iter().any(|x| matches!(x, Effect::RevokeRemote(_))));
        assert!(s2.chain.grant().unwrap().refresh.is_some());
        assert_eq!(s2.backoff_failures, 1, "must not double-increment backoff");

        // Case 3: Late InvalidGrant after check_watchdog -> clears Stage 3 & persists!
        let mut s3 = mk_slot();
        let e = s3.step(t_exp, u0 + 2, Event::Lease(TEST_MARGIN));
        let job = e
            .into_iter()
            .find_map(|x| match x {
                Effect::SpawnRefresh(j) => Some(j),
                _ => None,
            })
            .unwrap();
        assert!(s3.check_watchdog(t_late));
        let e = s3.step(
            t_late,
            u0 + 48,
            Event::RefreshHttpDone {
                flight_epoch: job.flight_epoch,
                issuer: Arc::clone(&iss),
                outcome: RefreshHttpOutcome::InvalidGrant("invalid_grant".into(), job.refresh),
            },
        );
        assert!(s3.chain.grant().is_none());
        assert!(
            e.iter()
                .any(|x| matches!(x, Effect::Persist { epoch: 2, .. }))
        );
    }

    #[test]
    fn multi_seed_schedule_fuzzer_verifies_token_conservation() {
        let base = Instant::now();
        let (mut metrics, mut steps) = (BfsMetrics::default(), 0usize);
        for seed in 1u64..=10 {
            let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A_F0F0_0F0F;
            let mut w = World::new(base);
            for _ in 0..1_000 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let acts = enabled_actions(&w);
                apply_action(&mut w, acts[(rng as usize) % acts.len()], &mut metrics);
                w.check_invariants(&mut metrics);
                steps += 1;
            }
        }
        assert_eq!(steps, 10_000);
        assert!(
            metrics.orphan_or_displaced_revokes > 0
                && metrics.watchdog_recoveries > 0
                && metrics.persist_failures > 0
        );
    }

    #[test]
    fn pending_table_is_non_destructive_and_checks_epoch_and_ttl() {
        let now = Instant::now();
        let mut tbl = PendingTable::default();
        tbl.insert(
            PendingEntry {
                state: "state-aaa".into(),
                pkce_verifier: Secret::new(Zeroizing::new("pkce".into())),
                flow_hash: [0x11; 32],
                issuer: test_issuer(1),
                redirect_uri: "https://gateway.example.com/cb".into(),
                birth_epoch: 5,
                expires_mono: now + Duration::from_secs(60),
            },
            now,
        );
        assert_eq!(
            tbl.take_matching("state-aaa", &[0x22; 32], 5, now)
                .unwrap_err(),
            PendingError::FlowNonceMismatch
        );
        assert_eq!(tbl.len(), 1);
        assert_eq!(
            tbl.take_matching("state-aaa", &[0x11; 32], 6, now)
                .unwrap_err(),
            PendingError::StaleEpoch
        );
        assert_eq!(tbl.len(), 0);
    }

    #[test]
    fn unified_exit_filter_drops_same_scope_stale_orphans_but_revokes_after_explicit_revoke() {
        let t0 = Instant::now();
        let u0 = 1_750_000_000u64;
        let iss1 = test_issuer(1);
        let iss2 = test_issuer(2);

        let commit = |slot: &mut Slot, iss: &Arc<Issuer>, a: &str, r: &str| {
            let ep = slot.epoch();
            let e = slot.step(
                t0,
                u0,
                Event::HandshakeCommit {
                    start_epoch: ep,
                    issuer: Arc::clone(iss),
                    tokens: OAuthTokens {
                        access: Secret::new(Zeroizing::new(a.into())),
                        refresh: Some(Secret::new(Zeroizing::new(r.into()))),
                        expires_in: Some(10),
                    },
                },
            );
            let txn = e
                .iter()
                .find_map(|x| match x {
                    Effect::Persist { txn, .. } => Some(*txn),
                    _ => None,
                })
                .unwrap();
            slot.step(t0, u0, Event::Persisted { txn, ok: true })
        };

        // 1. In-flight refresh superseded by same-issuer re-login -> stale orphan silently dropped!
        let mut s_same = Slot::new([0xaa; 32], Chain::Unpinned);
        commit(&mut s_same, &iss1, "a1", "r1");
        let e = s_same.step(
            t0 + Duration::from_secs(20),
            u0 + 20,
            Event::Lease(TEST_MARGIN),
        );
        let job = e
            .into_iter()
            .find_map(|x| match x {
                Effect::SpawnRefresh(j) => Some(j),
                _ => None,
            })
            .unwrap();
        let relog_effs = commit(&mut s_same, &iss1, "a2", "r2");
        assert!(
            !relog_effs
                .iter()
                .any(|x| matches!(x, Effect::RevokeRemote(_))),
            "same-issuer re-login must not emit RevokeRemote"
        );
        let orphan_effs = s_same.step(
            t0 + Duration::from_secs(21),
            u0 + 21,
            Event::RefreshHttpDone {
                flight_epoch: job.flight_epoch,
                issuer: Arc::clone(&iss1),
                outcome: RefreshHttpOutcome::Ok(OAuthTokens {
                    access: Secret::new(Zeroizing::new("a1-late".into())),
                    refresh: Some(job.refresh),
                    expires_in: Some(3600),
                }),
            },
        );
        assert!(
            !orphan_effs
                .iter()
                .any(|x| matches!(x, Effect::RevokeRemote(_))),
            "stale-epoch refresh orphan for same live grant scope MUST be silently dropped"
        );

        // 2. In-flight refresh superseded by explicit Revoke -> stale orphan STILL hits RFC 7009!
        let mut s_rev = Slot::new([0xbb; 32], Chain::Unpinned);
        commit(&mut s_rev, &iss1, "a1", "r1");
        let e = s_rev.step(
            t0 + Duration::from_secs(20),
            u0 + 20,
            Event::Lease(TEST_MARGIN),
        );
        let job = e
            .into_iter()
            .find_map(|x| match x {
                Effect::SpawnRefresh(j) => Some(j),
                _ => None,
            })
            .unwrap();
        let rev_effs = s_rev.step(t0 + Duration::from_secs(21), u0 + 21, Event::Revoke);
        assert!(
            rev_effs
                .iter()
                .any(|x| matches!(x, Effect::RevokeRemote(_)))
        );
        let orphan_after_rev = s_rev.step(
            t0 + Duration::from_secs(22),
            u0 + 22,
            Event::RefreshHttpDone {
                flight_epoch: job.flight_epoch,
                issuer: Arc::clone(&iss1),
                outcome: RefreshHttpOutcome::Ok(OAuthTokens {
                    access: Secret::new(Zeroizing::new("a1-late".into())),
                    refresh: Some(job.refresh),
                    expires_in: Some(3600),
                }),
            },
        );
        let revoked_count: usize = orphan_after_rev
            .iter()
            .filter_map(|x| match x {
                Effect::RevokeRemote(d) => Some(d.0.len()),
                _ => None,
            })
            .sum();
        assert_eq!(
            revoked_count, 2,
            "stale-epoch refresh orphan after explicit Revoke MUST still hit RFC 7009"
        );

        // 3. In-flight refresh superseded by cross-issuer re-login -> stale orphan STILL hits RFC 7009!
        let mut s_cross = Slot::new([0xcc; 32], Chain::Unpinned);
        commit(&mut s_cross, &iss1, "a1", "r1");
        let e = s_cross.step(
            t0 + Duration::from_secs(20),
            u0 + 20,
            Event::Lease(TEST_MARGIN),
        );
        let job = e
            .into_iter()
            .find_map(|x| match x {
                Effect::SpawnRefresh(j) => Some(j),
                _ => None,
            })
            .unwrap();
        let cross_relog = commit(&mut s_cross, &iss2, "a2", "r2");
        assert!(
            cross_relog
                .iter()
                .any(|x| matches!(x, Effect::RevokeRemote(_)))
        );
        let orphan_cross = s_cross.step(
            t0 + Duration::from_secs(21),
            u0 + 21,
            Event::RefreshHttpDone {
                flight_epoch: job.flight_epoch,
                issuer: Arc::clone(&iss1),
                outcome: RefreshHttpOutcome::Ok(OAuthTokens {
                    access: Secret::new(Zeroizing::new("a1-late".into())),
                    refresh: Some(job.refresh),
                    expires_in: Some(3600),
                }),
            },
        );
        let cross_revoked: usize = orphan_cross
            .iter()
            .filter_map(|x| match x {
                Effect::RevokeRemote(d) => Some(d.0.len()),
                _ => None,
            })
            .sum();
        assert_eq!(cross_revoked, 2);
    }
}
