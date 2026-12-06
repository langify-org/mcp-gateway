//! Long-lived mutable runtime state ([`MuxRuntimeState`]), separated from immutable
//! configuration snapshots ([`crate::MuxConfigSnapshot`]) (§3, M-4).
//!
//! Keeping probe/session slots, active subscription quotas, in-flight cancellation entries,
//! monotonic upstream IDs, and graceful shutdown channels inside [`MuxRuntimeState`] ensures
//! future `ArcSwap<MuxConfigSnapshot>` hot reloads never reset active subscriptions, drop
//! `Compat2025` sessions, or corrupt concurrency counters.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use gateway_core::{GrantId, UpstreamId};
use tokio::sync::{RwLock, watch};

use crate::compat2025::{
    DEFAULT_MAX_IN_FLIGHT_GLOBAL, DEFAULT_MAX_IN_FLIGHT_PER_GRANT, InFlightRegistry,
    UpstreamProbeSlot,
};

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
    next_upstream_id: AtomicU64,
    upstream_slots: RwLock<HashMap<UpstreamId, Arc<UpstreamProbeSlot>>>,
    in_flight: Arc<InFlightRegistry>,
    subscriptions: Arc<SubscriptionTracker>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
}

impl MuxRuntimeState {
    /// Creates a fresh [`MuxRuntimeState`] with default in-flight cancellation bounds.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Self::with_in_flight_limits(
            DEFAULT_MAX_IN_FLIGHT_PER_GRANT,
            DEFAULT_MAX_IN_FLIGHT_GLOBAL,
        )
    }

    /// Creates a fresh [`MuxRuntimeState`] with explicit per-grant and global in-flight
    /// cancellation multimap limits.
    #[must_use]
    pub fn with_in_flight_limits(
        max_in_flight_per_grant: usize,
        max_in_flight_global: usize,
    ) -> Arc<Self> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Arc::new(Self {
            next_upstream_id: AtomicU64::new(1),
            upstream_slots: RwLock::new(HashMap::new()),
            in_flight: InFlightRegistry::new(max_in_flight_per_grant, max_in_flight_global),
            subscriptions: SubscriptionTracker::new(),
            shutdown_tx,
            shutdown_rx,
        })
    }

    /// Allocates a gateway-unique monotonic `u64` JSON-RPC `id` for an outbound upstream call (`MED-01`).
    #[must_use]
    pub(crate) fn allocate_upstream_id(&self) -> u64 {
        self.next_upstream_id.fetch_add(1, Ordering::Relaxed)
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

    /// Signals graceful shutdown to all active `subscriptions/listen` streams, causing them
    /// to emit `SubscriptionsListenResult { resultType: "complete" }` and close cleanly.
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

    /// Returns the number of currently tracked in-flight single-upstream calls.
    #[must_use]
    pub fn active_in_flight(&self) -> usize {
        self.in_flight.len()
    }
}

impl Default for MuxRuntimeState {
    fn default() -> Self {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Self {
            next_upstream_id: AtomicU64::new(1),
            upstream_slots: RwLock::new(HashMap::new()),
            in_flight: InFlightRegistry::new(
                DEFAULT_MAX_IN_FLIGHT_PER_GRANT,
                DEFAULT_MAX_IN_FLIGHT_GLOBAL,
            ),
            subscriptions: SubscriptionTracker::new(),
            shutdown_tx,
            shutdown_rx,
        }
    }
}
