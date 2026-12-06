//! Long-lived mutable runtime state ([`MuxRuntimeState`]), separated from immutable
//! configuration snapshots ([`crate::MuxConfigSnapshot`]) (§3, M-4).
//!
//! Keeping probe/session slots, active subscription quotas, in-flight concurrency &
//! cancellation registries, per-grant task ownership tables, and graceful shutdown
//! channels inside [`MuxRuntimeState`] ensures future `ArcSwap<MuxConfigSnapshot>`
//! hot reloads never reset active subscriptions, drop `Compat2025` sessions, lose
//! task ownership, or corrupt concurrency counters.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use gateway_core::{GrantId, UpstreamId};
use tokio::sync::{RwLock, watch};

use crate::compat2025::UpstreamProbeSlot;
use crate::in_flight::{
    DEFAULT_MAX_IN_FLIGHT_GLOBAL, DEFAULT_MAX_IN_FLIGHT_PER_GRANT, InFlightRegistry,
};

/// Process-global monotonic JSON-RPC request `id` counter for outbound upstream calls (`SEC-L05`).
///
/// Using a process-global counter guarantees that two endpoints sharing an upstream
/// NEVER emit colliding upstream JSON-RPC `id`s.
static NEXT_UPSTREAM_ID: AtomicU64 = AtomicU64::new(1);

/// Default maximum number of `(UpstreamId, inner_task_id) -> GrantId` task ownership
/// records retained in memory per endpoint runtime before FIFO eviction (`SEC-M02`).
pub const DEFAULT_MAX_OWNED_TASKS: usize = 4096;

/// Error returned when admitting a new `subscriptions/listen` stream would exceed configured limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SubscriptionLimitError {
    #[error("per-caller concurrent subscription limit exceeded")]
    PerCallerLimitExceeded,
    #[error("endpoint concurrent subscription limit exceeded")]
    EndpointLimitExceeded,
}

struct SubscriptionCounts {
    per_grant: HashMap<GrantId, usize>,
    total: usize,
}

/// Tracks active `subscriptions/listen` streams per [`GrantId`] and across the endpoint.
pub(crate) struct SubscriptionTracker {
    counts: Mutex<SubscriptionCounts>,
}

impl SubscriptionTracker {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            counts: Mutex::new(SubscriptionCounts {
                per_grant: HashMap::new(),
                total: 0,
            }),
        })
    }

    pub(crate) fn try_acquire(
        self: &Arc<Self>,
        grant_id: &GrantId,
        max_per_caller: usize,
        max_total: usize,
    ) -> Result<SubscriptionPermit, SubscriptionLimitError> {
        let mut guard = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if guard.total >= max_total {
            return Err(SubscriptionLimitError::EndpointLimitExceeded);
        }
        let caller_count = guard.per_grant.get(grant_id).copied().unwrap_or(0);
        if caller_count >= max_per_caller {
            return Err(SubscriptionLimitError::PerCallerLimitExceeded);
        }
        guard.total += 1;
        *guard.per_grant.entry(grant_id.clone()).or_insert(0) += 1;

        Ok(SubscriptionPermit {
            tracker: Arc::clone(self),
            grant_id: grant_id.clone(),
            released: false,
        })
    }

    pub(crate) fn active_total(&self) -> usize {
        self.counts.lock().unwrap_or_else(|e| e.into_inner()).total
    }

    pub(crate) fn active_for_grant(&self, grant_id: &GrantId) -> usize {
        self.counts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .per_grant
            .get(grant_id)
            .copied()
            .unwrap_or(0)
    }
}

/// RAII permit decrementing active subscription counters immediately when dropped or released.
pub(crate) struct SubscriptionPermit {
    tracker: Arc<SubscriptionTracker>,
    grant_id: GrantId,
    released: bool,
}

impl SubscriptionPermit {
    pub(crate) fn release(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let mut guard = self
            .tracker
            .counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.total = guard.total.saturating_sub(1);
        if let Some(cnt) = guard.per_grant.get_mut(&self.grant_id) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                guard.per_grant.remove(&self.grant_id);
            }
        }
    }
}

impl Drop for SubscriptionPermit {
    fn drop(&mut self) {
        self.release();
    }
}

/// Shared once-releasable slot allowing either the driver task (on write timeout/expiry/shutdown)
/// or `ChannelBody::drop` (on client disconnect) to release a [`SubscriptionPermit`] immediately.
#[derive(Clone)]
pub(crate) struct SharedPermitSlot {
    inner: Arc<Mutex<Option<SubscriptionPermit>>>,
}

impl SharedPermitSlot {
    pub(crate) fn new(permit: SubscriptionPermit) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Some(permit))),
        }
    }

    pub(crate) fn release(&self) {
        if let Some(mut permit) = self.inner.lock().unwrap_or_else(|e| e.into_inner()).take() {
            permit.release();
        }
    }
}

struct TaskOwnershipInner {
    owners: HashMap<(UpstreamId, String), GrantId>,
    order: VecDeque<(UpstreamId, String)>,
}

/// Bounded FIFO table binding `(UpstreamId, inner_task_id)` to the creating [`GrantId`] (`SEC-M02`).
pub(crate) struct TaskOwnershipTable {
    max_entries: usize,
    inner: Mutex<TaskOwnershipInner>,
}

impl TaskOwnershipTable {
    pub(crate) fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            inner: Mutex::new(TaskOwnershipInner {
                owners: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    pub(crate) fn record(&self, upstream: UpstreamId, inner_task_id: String, owner: &GrantId) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let key = (upstream, inner_task_id);
        if let Some(existing) = guard.owners.get_mut(&key) {
            *existing = owner.clone();
            return;
        }
        while guard.owners.len() >= self.max_entries {
            if let Some(oldest) = guard.order.pop_front() {
                guard.owners.remove(&oldest);
            } else {
                break;
            }
        }
        guard.order.push_back(key.clone());
        guard.owners.insert(key, owner.clone());
    }

    pub(crate) fn is_owner(
        &self,
        upstream: &UpstreamId,
        inner_task_id: &str,
        grant_id: &GrantId,
    ) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .owners
            .get(&(upstream.clone(), inner_task_id.to_owned()))
            .is_some_and(|owner| owner == grant_id)
    }

    pub(crate) fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .owners
            .len()
    }
}

/// Cloneable receiver notified when graceful server shutdown begins.
#[derive(Clone)]
pub struct ShutdownSignal {
    rx: watch::Receiver<bool>,
}

impl ShutdownSignal {
    /// Returns `true` if graceful shutdown has already been triggered.
    #[must_use]
    pub fn is_triggered(&self) -> bool {
        *self.rx.borrow()
    }

    /// Waits asynchronously until graceful shutdown is triggered.
    pub async fn wait(&mut self) {
        if *self.rx.borrow() {
            return;
        }
        while self.rx.changed().await.is_ok() {
            if *self.rx.borrow() {
                return;
            }
        }
        // Sender dropped -> treat as shutdown.
    }
}

/// Long-lived mutable runtime state shared across [`crate::MuxConfigSnapshot`] instances (§3).
pub struct MuxRuntimeState {
    upstream_slots: RwLock<HashMap<UpstreamId, Arc<UpstreamProbeSlot>>>,
    in_flight: Arc<InFlightRegistry>,
    subscriptions: Arc<SubscriptionTracker>,
    task_owners: TaskOwnershipTable,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
}

impl MuxRuntimeState {
    /// Creates a fresh [`MuxRuntimeState`] with default in-flight and task-ownership bounds.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Self::with_in_flight_limits(
            DEFAULT_MAX_IN_FLIGHT_PER_GRANT,
            DEFAULT_MAX_IN_FLIGHT_GLOBAL,
        )
    }

    /// Creates a fresh [`MuxRuntimeState`] with explicit per-grant and global in-flight
    /// concurrency limits.
    #[must_use]
    pub fn with_in_flight_limits(
        max_in_flight_per_grant: usize,
        max_in_flight_global: usize,
    ) -> Arc<Self> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Arc::new(Self {
            upstream_slots: RwLock::new(HashMap::new()),
            in_flight: InFlightRegistry::new(max_in_flight_per_grant, max_in_flight_global),
            subscriptions: SubscriptionTracker::new(),
            task_owners: TaskOwnershipTable::new(DEFAULT_MAX_OWNED_TASKS),
            shutdown_tx,
            shutdown_rx,
        })
    }

    /// Allocates a process-global monotonic `u64` JSON-RPC `id` for an outbound upstream call
    /// (`MED-01`, `SEC-L05`).
    #[must_use]
    pub(crate) fn allocate_upstream_id(&self) -> u64 {
        NEXT_UPSTREAM_ID.fetch_add(1, Ordering::Relaxed)
    }

    /// Returns (or lazily initializes) the per-upstream probe/session slot.
    pub(crate) async fn upstream_slot(&self, upstream: &UpstreamId) -> Arc<UpstreamProbeSlot> {
        if let Some(slot) = self.upstream_slots.read().await.get(upstream) {
            return Arc::clone(slot);
        }
        let mut write = self.upstream_slots.write().await;
        Arc::clone(
            write
                .entry(upstream.clone())
                .or_insert_with(|| Arc::new(UpstreamProbeSlot::new())),
        )
    }

    pub(crate) fn in_flight(&self) -> &Arc<InFlightRegistry> {
        &self.in_flight
    }

    pub(crate) fn subscriptions(&self) -> &Arc<SubscriptionTracker> {
        &self.subscriptions
    }

    /// Records that `owner` created `(upstream, inner_task_id)` (`SEC-M02`).
    pub fn record_task_owner(
        &self,
        upstream: UpstreamId,
        inner_task_id: impl Into<String>,
        owner: &GrantId,
    ) {
        self.task_owners
            .record(upstream, inner_task_id.into(), owner);
    }

    /// Returns `true` iff `(upstream, inner_task_id)` is recorded as owned by `grant_id` (`SEC-M02`).
    #[must_use]
    pub fn is_task_owner(
        &self,
        upstream: &UpstreamId,
        inner_task_id: &str,
        grant_id: &GrantId,
    ) -> bool {
        self.task_owners.is_owner(upstream, inner_task_id, grant_id)
    }

    /// Returns the number of currently tracked task ownership entries.
    #[must_use]
    pub fn owned_task_count(&self) -> usize {
        self.task_owners.len()
    }

    /// Signals graceful shutdown to all active `subscriptions/listen` and `dispatch_one` SSE
    /// streams so they terminate cleanly.
    pub fn trigger_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Returns a [`ShutdownSignal`] subscribed to this runtime's shutdown trigger.
    #[must_use]
    pub fn shutdown_signal(&self) -> ShutdownSignal {
        ShutdownSignal {
            rx: self.shutdown_rx.clone(),
        }
    }

    /// Returns the total number of currently active `subscriptions/listen` streams.
    #[must_use]
    pub fn active_subscriptions(&self) -> usize {
        self.subscriptions.active_total()
    }

    /// Returns the number of currently active `subscriptions/listen` streams for `grant_id`.
    #[must_use]
    pub fn active_subscriptions_for(&self, grant_id: &GrantId) -> usize {
        self.subscriptions.active_for_grant(grant_id)
    }

    /// Returns the number of currently tracked in-flight requests and reserved fan-out/discover slots.
    #[must_use]
    pub fn active_in_flight(&self) -> usize {
        self.in_flight.len()
    }
}

impl Default for MuxRuntimeState {
    fn default() -> Self {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Self {
            upstream_slots: RwLock::new(HashMap::new()),
            in_flight: InFlightRegistry::new(
                DEFAULT_MAX_IN_FLIGHT_PER_GRANT,
                DEFAULT_MAX_IN_FLIGHT_GLOBAL,
            ),
            subscriptions: SubscriptionTracker::new(),
            task_owners: TaskOwnershipTable::new(DEFAULT_MAX_OWNED_TASKS),
            shutdown_tx,
            shutdown_rx,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_ids_are_process_global_across_independent_runtimes() {
        let rt1 = MuxRuntimeState::new();
        let rt2 = MuxRuntimeState::new();
        let a = rt1.allocate_upstream_id();
        let b = rt2.allocate_upstream_id();
        let c = rt1.allocate_upstream_id();
        assert!(a < b);
        assert!(b < c);
    }

    #[test]
    fn task_ownership_table_isolates_grants_and_evicts_fifo() {
        let table = TaskOwnershipTable::new(2);
        let u = UpstreamId::parse("jobs").unwrap();
        let g1 = GrantId::from_bytes([1u8; 16]);
        let g2 = GrantId::from_bytes([2u8; 16]);

        table.record(u.clone(), "t1".to_owned(), &g1);
        table.record(u.clone(), "t2".to_owned(), &g2);
        assert_eq!(table.len(), 2);
        assert!(table.is_owner(&u, "t1", &g1));
        assert!(!table.is_owner(&u, "t1", &g2));
        assert!(table.is_owner(&u, "t2", &g2));

        // Updating existing entry does not grow or evict.
        table.record(u.clone(), "t1".to_owned(), &g1);
        assert_eq!(table.len(), 2);

        // Recording a 3rd entry evicts oldest FIFO ("t1").
        table.record(u.clone(), "t3".to_owned(), &g1);
        assert_eq!(table.len(), 2);
        assert!(!table.is_owner(&u, "t1", &g1));
        assert!(table.is_owner(&u, "t2", &g2));
        assert!(table.is_owner(&u, "t3", &g1));
    }
}
