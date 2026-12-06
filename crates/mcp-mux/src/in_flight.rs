//! Bounded grant-scoped in-flight request registry and cancellation multimap (`M-10`, `MED-01`, `SEC-M01`, `MIN-01`).
//!
//! Tracks concurrency across single-upstream calls (`dispatch_one`), list aggregations
//! (`fan_out`), and discovery probes (`server/discover`), enforcing both per-grant and
//! global limits:
//! - Single-upstream calls are indexed in a **bounded multimap**
//!   `(GrantId, JsonRpcIdKey) -> Vec<InFlightEntry>` so concurrent stateless requests
//!   from the same `GrantId` carrying the same downstream JSON-RPC `id` BOTH succeed,
//!   each with its own gateway-allocated monotonic `u64` upstream JSON-RPC `id` (`MED-01`).
//! - `notifications/cancelled` cancels ALL matching in-flight entries belonging to that
//!   `(GrantId, requestId)` and NEVER touches entries belonging to any other `GrantId`.
//! - Multi-upstream operations (`fan_out`, `server/discover`) reserve per-grant/global
//!   slots via `InFlightRegistry::acquire_slots` so a single authenticated grant cannot
//!   saturate shared upstream RPC pools.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use gateway_core::{GrantId, UpstreamId};
use serde_json::Value;
use tokio::sync::Notify;

/// Default maximum in-flight tracked requests per [`GrantId`].
pub const DEFAULT_MAX_IN_FLIGHT_PER_GRANT: usize = 64;

/// Default maximum total in-flight tracked requests across the endpoint.
pub const DEFAULT_MAX_IN_FLIGHT_GLOBAL: usize = 1024;

/// Error returned when registering an in-flight call or reserving concurrency slots
/// would exceed bounded limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InFlightLimitError {
    #[error("invalid JSON-RPC request id")]
    InvalidRequestId,
    #[error("per-grant in-flight request limit exceeded")]
    PerGrantLimitExceeded,
    #[error("global in-flight request limit exceeded")]
    GlobalLimitExceeded,
}

/// Typed key for JSON-RPC 2.0 `id` values (`string` vs `number`), avoiding
/// collisions between `"1"` and `1`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum JsonRpcIdKey {
    Str(String),
    Int(i64),
    Uint(u64),
    RawNum(String),
}

impl JsonRpcIdKey {
    pub(crate) fn from_value(v: &Value) -> Option<Self> {
        match v {
            Value::String(s) => Some(Self::Str(s.clone())),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Some(Self::Int(i))
                } else if let Some(u) = n.as_u64() {
                    Some(Self::Uint(u))
                } else {
                    Some(Self::RawNum(n.to_string()))
                }
            }
            _ => None,
        }
    }
}

struct InFlightEntry {
    token: u64,
    upstream: UpstreamId,
    upstream_request_id: u64,
    cancelled: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

struct RegistryInner {
    entries: HashMap<(GrantId, JsonRpcIdKey), Vec<InFlightEntry>>,
    per_grant: HashMap<GrantId, usize>,
    total: usize,
}

/// Bounded in-memory concurrency tracker and cancellation multimap, keyed by `(GrantId, JsonRpcIdKey)`.
///
/// Entries and slot reservations live strictly for the duration of an in-flight call
/// and are removed synchronously on completion, error, or stream drop via [`InFlightGuard`]
/// or [`InFlightSlotsGuard`].
pub(crate) struct InFlightRegistry {
    next_token: AtomicU64,
    max_per_grant: usize,
    max_global: usize,
    inner: Mutex<RegistryInner>,
}

/// Cancellation listener held by the executing request future.
pub(crate) struct CancelHandle {
    cancelled: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl CancelHandle {
    /// Resolves as soon as this request is cancelled via `notifications/cancelled`.
    pub(crate) async fn cancelled(&self) {
        loop {
            let notified = self.notify.notified();
            if self.cancelled.load(Ordering::Acquire) {
                return;
            }
            notified.await;
            if self.cancelled.load(Ordering::Acquire) {
                return;
            }
        }
    }
}

/// RAII guard that removes this exact in-flight entry (identified by `token`) when dropped.
pub(crate) struct InFlightGuard {
    registry: Arc<InFlightRegistry>,
    key: (GrantId, JsonRpcIdKey),
    token: u64,
    released: bool,
}

impl InFlightGuard {
    pub(crate) fn release(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        self.registry.remove_entry(&self.key, self.token);
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.release();
    }
}

/// RAII guard reserving per-grant & global concurrency slots for multi-upstream RPC
/// operations (`fan_out`, `server/discover`).
///
/// Individual slots may be released early via [`Self::release_one`] as each upstream
/// task finishes; any remaining slots are released synchronously on [`Drop`].
pub(crate) struct InFlightSlotsGuard {
    registry: Arc<InFlightRegistry>,
    grant_id: GrantId,
    remaining: usize,
}

impl InFlightSlotsGuard {
    pub(crate) fn release_one(&mut self) {
        if self.remaining == 0 {
            return;
        }
        self.remaining -= 1;
        self.registry.release_slots(&self.grant_id, 1);
    }

    pub(crate) fn release_all(&mut self) {
        if self.remaining == 0 {
            return;
        }
        let n = self.remaining;
        self.remaining = 0;
        self.registry.release_slots(&self.grant_id, n);
    }
}

impl Drop for InFlightSlotsGuard {
    fn drop(&mut self) {
        self.release_all();
    }
}

impl InFlightRegistry {
    pub(crate) fn new(max_per_grant: usize, max_global: usize) -> Arc<Self> {
        Arc::new(Self {
            next_token: AtomicU64::new(1),
            max_per_grant: max_per_grant.max(1),
            max_global: max_global.max(1),
            inner: Mutex::new(RegistryInner {
                entries: HashMap::new(),
                per_grant: HashMap::new(),
                total: 0,
            }),
        })
    }

    fn release_slots(&self, grant_id: &GrantId, count: usize) {
        if count == 0 {
            return;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.total = guard.total.saturating_sub(count);
        if let Some(cnt) = guard.per_grant.get_mut(grant_id) {
            *cnt = cnt.saturating_sub(count);
            if *cnt == 0 {
                guard.per_grant.remove(grant_id);
            }
        }
    }

    fn remove_entry(&self, key: &(GrantId, JsonRpcIdKey), token: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut removed = false;
        let mut remove_bucket = false;
        if let Some(vec) = guard.entries.get_mut(key) {
            let before = vec.len();
            vec.retain(|e| e.token != token);
            if vec.len() < before {
                removed = true;
            }
            if vec.is_empty() {
                remove_bucket = true;
            }
        }
        if remove_bucket {
            guard.entries.remove(key);
        }
        if removed {
            guard.total = guard.total.saturating_sub(1);
            if let Some(cnt) = guard.per_grant.get_mut(&key.0) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    guard.per_grant.remove(&key.0);
                }
            }
        }
    }

    /// Atomically reserves `count` per-grant & global concurrency slots for multi-upstream
    /// operations (`fan_out`, `server/discover`) without registering cancellation entries.
    pub(crate) fn acquire_slots(
        self: &Arc<Self>,
        grant_id: &GrantId,
        count: usize,
    ) -> Result<InFlightSlotsGuard, InFlightLimitError> {
        if count == 0 {
            return Ok(InFlightSlotsGuard {
                registry: Arc::clone(self),
                grant_id: grant_id.clone(),
                remaining: 0,
            });
        }

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard
            .total
            .checked_add(count)
            .is_none_or(|t| t > self.max_global)
        {
            return Err(InFlightLimitError::GlobalLimitExceeded);
        }
        let grant_count = guard.per_grant.get(grant_id).copied().unwrap_or(0);
        if grant_count
            .checked_add(count)
            .is_none_or(|c| c > self.max_per_grant)
        {
            return Err(InFlightLimitError::PerGrantLimitExceeded);
        }
        guard.total += count;
        *guard.per_grant.entry(grant_id.clone()).or_insert(0) += count;

        Ok(InFlightSlotsGuard {
            registry: Arc::clone(self),
            grant_id: grant_id.clone(),
            remaining: count,
        })
    }

    /// Registers an in-flight request for `(grant_id, req_id)` with its gateway-allocated
    /// monotonic `upstream_request_id`.
    pub(crate) fn register(
        self: &Arc<Self>,
        grant_id: &GrantId,
        req_id: &Value,
        upstream: UpstreamId,
        upstream_request_id: u64,
    ) -> Result<(InFlightGuard, CancelHandle), InFlightLimitError> {
        let id_key =
            JsonRpcIdKey::from_value(req_id).ok_or(InFlightLimitError::InvalidRequestId)?;
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        let cancelled = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let key = (grant_id.clone(), id_key);

        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.total >= self.max_global {
                return Err(InFlightLimitError::GlobalLimitExceeded);
            }
            let grant_count = guard.per_grant.get(grant_id).copied().unwrap_or(0);
            if grant_count >= self.max_per_grant {
                return Err(InFlightLimitError::PerGrantLimitExceeded);
            }
            guard.total += 1;
            *guard.per_grant.entry(grant_id.clone()).or_insert(0) += 1;
            guard
                .entries
                .entry(key.clone())
                .or_default()
                .push(InFlightEntry {
                    token,
                    upstream,
                    upstream_request_id,
                    cancelled: Arc::clone(&cancelled),
                    notify: Arc::clone(&notify),
                });
        }

        let guard = InFlightGuard {
            registry: Arc::clone(self),
            key,
            token,
            released: false,
        };
        let handle = CancelHandle { cancelled, notify };
        Ok((guard, handle))
    }

    /// Cancels ALL in-flight requests owned by `grant_id` matching `req_id` (`M-10`).
    ///
    /// Returns the list of `(UpstreamId, gateway_allocated_upstream_id)` pairs that were
    /// cancelled, or an empty `Vec` if no matching entries exist for this `GrantId`.
    /// NEVER touches entries belonging to any other `GrantId`.
    pub(crate) fn cancel(&self, grant_id: &GrantId, req_id: &Value) -> Vec<(UpstreamId, u64)> {
        let Some(id_key) = JsonRpcIdKey::from_value(req_id) else {
            return Vec::new();
        };
        let key = (grant_id.clone(), id_key);
        let removed_entries = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(vec) = guard.entries.remove(&key) else {
                return Vec::new();
            };
            let n = vec.len();
            guard.total = guard.total.saturating_sub(n);
            if let Some(cnt) = guard.per_grant.get_mut(grant_id) {
                *cnt = cnt.saturating_sub(n);
                if *cnt == 0 {
                    guard.per_grant.remove(grant_id);
                }
            }
            vec
        };

        let mut targets = Vec::with_capacity(removed_entries.len());
        for entry in removed_entries {
            entry.cancelled.store(true, Ordering::Release);
            entry.notify.notify_waiters();
            targets.push((entry.upstream, entry.upstream_request_id));
        }
        targets
    }

    /// Returns total active in-flight entries and reserved slots across all grants.
    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).total
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn multimap_supports_duplicate_client_ids_per_grant_and_isolates_grants() {
        let reg = InFlightRegistry::new(4, 8);
        let grant_a = GrantId::from_bytes([0x0a; 16]);
        let grant_b = GrantId::from_bytes([0x0b; 16]);
        let grant_c = GrantId::from_bytes([0x0c; 16]);
        let u = UpstreamId::parse("svc").unwrap();

        let (guard_a1, cancel_a1) = reg.register(&grant_a, &json!(42), u.clone(), 101).unwrap();
        let (guard_a2, cancel_a2) = reg.register(&grant_a, &json!(42), u.clone(), 102).unwrap();
        let (guard_b, cancel_b) = reg.register(&grant_b, &json!(42), u.clone(), 103).unwrap();
        assert_eq!(reg.len(), 3);

        assert!(reg.cancel(&grant_c, &json!(42)).is_empty());
        assert_eq!(reg.len(), 3);

        assert!(reg.cancel(&grant_a, &json!("42")).is_empty());
        assert_eq!(reg.len(), 3);

        assert_eq!(reg.cancel(&grant_b, &json!(42)), vec![(u.clone(), 103)]);
        cancel_b.cancelled().await;
        drop(guard_b);
        assert_eq!(reg.len(), 2);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(15), cancel_a1.cancelled())
                .await
                .is_err()
        );

        drop(guard_a1);
        assert_eq!(reg.len(), 1);

        let (guard_a3, cancel_a3) = reg.register(&grant_a, &json!(42), u.clone(), 104).unwrap();
        assert_eq!(reg.len(), 2);

        let cancelled = reg.cancel(&grant_a, &json!(42));
        assert_eq!(cancelled, vec![(u.clone(), 102), (u, 104)]);
        cancel_a2.cancelled().await;
        cancel_a3.cancelled().await;
        drop(guard_a2);
        drop(guard_a3);
        assert_eq!(reg.len(), 0);
    }

    #[test]
    fn multimap_enforces_per_grant_and_global_bounds() {
        let reg = InFlightRegistry::new(2, 3);
        let g1 = GrantId::from_bytes([1u8; 16]);
        let g2 = GrantId::from_bytes([2u8; 16]);
        let u = UpstreamId::parse("svc").unwrap();

        let _a1 = reg.register(&g1, &json!(1), u.clone(), 1).unwrap();
        let _a2 = reg.register(&g1, &json!(1), u.clone(), 2).unwrap();
        assert_eq!(
            reg.register(&g1, &json!(2), u.clone(), 3).err(),
            Some(InFlightLimitError::PerGrantLimitExceeded)
        );

        let _b1 = reg.register(&g2, &json!(1), u.clone(), 4).unwrap();
        assert_eq!(
            reg.register(&g2, &json!(2), u, 5).err(),
            Some(InFlightLimitError::GlobalLimitExceeded)
        );
        assert_eq!(reg.len(), 3);
    }

    #[test]
    fn acquire_slots_shares_limits_releases_incrementally_and_on_drop() {
        let reg = InFlightRegistry::new(3, 4);
        let g1 = GrantId::from_bytes([0x11; 16]);
        let g2 = GrantId::from_bytes([0x22; 16]);

        let mut s1 = reg.acquire_slots(&g1, 3).unwrap();
        assert_eq!(reg.len(), 3);
        assert_eq!(
            reg.acquire_slots(&g1, 1).err(),
            Some(InFlightLimitError::PerGrantLimitExceeded)
        );
        assert_eq!(
            reg.acquire_slots(&g2, 2).err(),
            Some(InFlightLimitError::GlobalLimitExceeded)
        );

        s1.release_one();
        assert_eq!(reg.len(), 2);
        let s2 = reg.acquire_slots(&g2, 2).unwrap();
        assert_eq!(reg.len(), 4);

        drop(s1);
        assert_eq!(reg.len(), 2);
        drop(s2);
        assert_eq!(reg.len(), 0);
    }
}
