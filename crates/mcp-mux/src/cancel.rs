//! Caller-scoped in-flight cancellation registry (`M10`).
//!
//! `CallerId` is an opaque identifier supplied by the caller (e.g. `mcp-gateway`
//! after verifying OAuth). `mcp-mux` knows nothing about authentication or secrets.
//! Indexing in-flight requests by `(CallerId, JsonRpcIdKey)` guarantees Caller A
//! can NEVER cancel Caller B's request via `notifications/cancelled`.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::Value;
use tokio::sync::Notify;

use crate::codec::UpstreamId;

/// Opaque caller identifier used strictly to scope in-flight request cancellation (`M10`).
///
/// `mcp-mux` never inspects or logs secrets; `CallerId` is typically the verified
/// OAuth `client_id` / subject supplied by the outer HTTP gateway.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CallerId(String);

impl CallerId {
    /// Creates a new opaque `CallerId`.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for CallerId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for CallerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<String> for CallerId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for CallerId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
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
    upstream_request_id: Value,
    cancelled: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

/// In-memory map of currently executing requests, keyed by `(CallerId, JsonRpcIdKey)`.
///
/// Entries live strictly for the duration of an in-flight call and are removed
/// synchronously on completion or stream drop via [`InFlightGuard`].
#[derive(Default)]
pub(crate) struct InFlightRegistry {
    next_token: AtomicU64,
    entries: Mutex<HashMap<(CallerId, JsonRpcIdKey), InFlightEntry>>,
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

/// RAII guard that removes the in-flight entry immediately when dropped.
pub(crate) struct InFlightGuard {
    registry: Arc<InFlightRegistry>,
    key: (CallerId, JsonRpcIdKey),
    token: u64,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut map = self
            .registry
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get(&self.key)
            && entry.token == self.token
        {
            map.remove(&self.key);
        }
    }
}

impl InFlightRegistry {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Registers an in-flight request for `(caller, req_id)`.
    pub(crate) fn register(
        self: &Arc<Self>,
        caller: &CallerId,
        req_id: &Value,
        upstream: UpstreamId,
        upstream_request_id: Value,
    ) -> Option<(InFlightGuard, CancelHandle)> {
        let id_key = JsonRpcIdKey::from_value(req_id)?;
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        let cancelled = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let key = (caller.clone(), id_key);

        {
            let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(
                key.clone(),
                InFlightEntry {
                    token,
                    upstream,
                    upstream_request_id,
                    cancelled: Arc::clone(&cancelled),
                    notify: Arc::clone(&notify),
                },
            );
        }

        let guard = InFlightGuard {
            registry: Arc::clone(self),
            key,
            token,
        };
        let handle = CancelHandle { cancelled, notify };
        Some((guard, handle))
    }

    /// Cancels an in-flight request ONLY if owned by `caller` with matching `req_id` (`M10`).
    ///
    /// Returns `Some((upstream, upstream_request_id))` when a matching entry existed,
    /// or `None` if no such entry exists for this caller (including when another
    /// caller owns the same `req_id`).
    pub(crate) fn cancel(&self, caller: &CallerId, req_id: &Value) -> Option<(UpstreamId, Value)> {
        let id_key = JsonRpcIdKey::from_value(req_id)?;
        let key = (caller.clone(), id_key);
        let entry = {
            let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&key)?
        };
        entry.cancelled.store(true, Ordering::Release);
        entry.notify.notify_waiters();
        Some((entry.upstream, entry.upstream_request_id))
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn m10_caller_scoped_cancellation_isolation() {
        let reg = InFlightRegistry::new();
        let caller_a = CallerId::new("client-a");
        let caller_b = CallerId::new("client-b");
        let u = UpstreamId::parse("svc").unwrap();

        let (guard_a, cancel_a) = reg
            .register(&caller_a, &json!(42), u.clone(), json!(42))
            .unwrap();
        let (_guard_b, _cancel_b) = reg
            .register(&caller_b, &json!(42), u.clone(), json!(42))
            .unwrap();
        assert_eq!(reg.len(), 2);

        // Caller B cannot cancel Caller A's request even with identical request_id,
        // and Caller C with no request gets None without touching A or B.
        let caller_c = CallerId::new("client-c");
        assert!(reg.cancel(&caller_c, &json!(42)).is_none());
        assert_eq!(reg.len(), 2);

        // String "42" does not collide with integer 42.
        assert!(reg.cancel(&caller_a, &json!("42")).is_none());
        assert_eq!(reg.len(), 2);

        // Caller B cancels only its own request; Caller A remains alive.
        let res_b = reg.cancel(&caller_b, &json!(42));
        assert_eq!(res_b, Some((u.clone(), json!(42))));
        assert_eq!(reg.len(), 1);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), cancel_a.cancelled())
                .await
                .is_err(),
            "Caller A must NOT be cancelled when Caller B cancels id 42"
        );

        // Caller A cancels its own request -> immediately wakes cancel_a.
        let res_a = reg.cancel(&caller_a, &json!(42));
        assert_eq!(res_a, Some((u, json!(42))));
        cancel_a.cancelled().await;
        drop(guard_a);
        assert_eq!(reg.len(), 0);
    }

    #[test]
    fn m10_guard_drop_cleans_up_immediately() {
        let reg = InFlightRegistry::new();
        let caller = CallerId::new("client-a");
        let u = UpstreamId::parse("svc").unwrap();

        {
            let (_g, _c) = reg
                .register(&caller, &json!("req-1"), u, json!("req-1"))
                .unwrap();
            assert_eq!(reg.len(), 1);
        }
        assert_eq!(reg.len(), 0);
    }
}
