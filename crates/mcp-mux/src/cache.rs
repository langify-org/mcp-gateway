//! Bounded semilattice for MCP `2026-07-28` cache hints and MRTR non-cacheability (`M7`).

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// MCP `2026-07-28` cache scope (`"public"` | `"private"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CacheScope {
    Public,
    Private,
}

impl CacheScope {
    /// Meet in the 2-element lattice where `Private < Public` (`Private` is absorbing).
    #[must_use]
    pub const fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Public, Self::Public) => Self::Public,
            _ => Self::Private,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Private => "private",
        }
    }
}

/// Aggregated cache hint (`ttlMs`, `cacheScope`) forming a bounded meet-semilattice (`M7`).
///
/// - `ttl_ms`: `min(a.ttl_ms, b.ttl_ms)`
/// - `cache_scope`: `Private` if either is `Private`, else `Public`
/// - Top (identity): [`CacheHint::TOP`] (`u64::MAX`, `Public`)
/// - Bottom (absorbing): [`CacheHint::CONSERVATIVE`] (`0`, `Private`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CacheHint {
    pub ttl_ms: u64,
    pub cache_scope: CacheScope,
}

impl CacheHint {
    /// Identity (top) element for semilattice folding.
    pub const TOP: Self = Self {
        ttl_ms: u64::MAX,
        cache_scope: CacheScope::Public,
    };

    /// Most conservative (bottom / absorbing) hint: uncacheable & private.
    pub const CONSERVATIVE: Self = Self {
        ttl_ms: 0,
        cache_scope: CacheScope::Private,
    };

    /// Semilattice meet of two hints.
    #[must_use]
    pub const fn merge(self, other: Self) -> Self {
        let ttl_ms = if self.ttl_ms < other.ttl_ms {
            self.ttl_ms
        } else {
            other.ttl_ms
        };
        Self {
            ttl_ms,
            cache_scope: self.cache_scope.merge(other.cache_scope),
        }
    }

    /// Folds an iterator of cache hints; returns [`CacheHint::CONSERVATIVE`] if empty.
    #[must_use]
    pub fn merge_all(iter: impl IntoIterator<Item = Self>) -> Self {
        let mut acc: Option<Self> = None;
        for hint in iter {
            acc = Some(match acc {
                Some(prev) => prev.merge(hint),
                None => hint,
            });
        }
        acc.unwrap_or(Self::CONSERVATIVE)
    }

    /// Extracts `(ttlMs, cacheScope)` from a JSON `result` object map without cloning,
    /// falling back to [`CacheHint::CONSERVATIVE`] for any missing or invalid field.
    #[must_use]
    pub fn from_result_map(result: &serde_json::Map<String, Value>) -> Self {
        let ttl_ms = result.get("ttlMs").and_then(Value::as_u64).unwrap_or(0);
        let cache_scope = match result.get("cacheScope").and_then(Value::as_str) {
            Some("public") => CacheScope::Public,
            _ => CacheScope::Private,
        };
        Self {
            ttl_ms,
            cache_scope,
        }
    }

    /// Extracts `(ttlMs, cacheScope)` from a JSON `result` value, falling back
    /// to [`CacheHint::CONSERVATIVE`] for any missing or invalid field.
    #[must_use]
    pub fn from_result_value(result: &Value) -> Self {
        result
            .as_object()
            .map_or(Self::CONSERVATIVE, Self::from_result_map)
    }

    /// Writes `ttlMs` and `cacheScope` onto a JSON `result` object.
    pub fn apply_to_result(self, result: &mut serde_json::Map<String, Value>) {
        result.insert("ttlMs".to_owned(), Value::from(self.ttl_ms));
        result.insert(
            "cacheScope".to_owned(),
            Value::from(self.cache_scope.as_str()),
        );
    }
}

/// Returns `true` if a JSON-RPC request is an MRTR retry (contains `params.inputResponses`).
#[must_use]
pub fn is_mrtr_retry_request(params: Option<&Value>) -> bool {
    params
        .and_then(Value::as_object)
        .is_some_and(|obj| obj.contains_key("inputResponses"))
}

/// Returns `true` if a JSON-RPC `result` object is an MRTR interim response
/// (`resultType == "input_required"`).
#[must_use]
pub fn is_mrtr_input_required_result(result: &Value) -> bool {
    result.get("resultType").and_then(Value::as_str) == Some("input_required")
}

/// Strips `ttlMs` and `cacheScope` from a JSON `result` object so MRTR responses
/// and retried MRTR responses never advertise cacheable hints (`M7`).
pub fn strip_cache_hints(result: &mut Value) {
    if let Some(obj) = result.as_object_mut() {
        obj.remove("ttlMs");
        obj.remove("cacheScope");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn m7_cache_hint_semilattice_laws() {
        let samples = [
            CacheHint {
                ttl_ms: 0,
                cache_scope: CacheScope::Public,
            },
            CacheHint {
                ttl_ms: 0,
                cache_scope: CacheScope::Private,
            },
            CacheHint {
                ttl_ms: 1_000,
                cache_scope: CacheScope::Public,
            },
            CacheHint {
                ttl_ms: 1_000,
                cache_scope: CacheScope::Private,
            },
            CacheHint {
                ttl_ms: 60_000,
                cache_scope: CacheScope::Public,
            },
            CacheHint {
                ttl_ms: 60_000,
                cache_scope: CacheScope::Private,
            },
            CacheHint::TOP,
            CacheHint::CONSERVATIVE,
        ];

        for &a in &samples {
            // Idempotency
            assert_eq!(a.merge(a), a);
            // Identity (TOP)
            assert_eq!(a.merge(CacheHint::TOP), a);
            assert_eq!(CacheHint::TOP.merge(a), a);
            // Bottom / absorbing element (CONSERVATIVE)
            assert_eq!(a.merge(CacheHint::CONSERVATIVE), CacheHint::CONSERVATIVE);
            assert_eq!(CacheHint::CONSERVATIVE.merge(a), CacheHint::CONSERVATIVE);
            // Private is absorbing for cache_scope
            assert_eq!(
                a.cache_scope.merge(CacheScope::Private),
                CacheScope::Private
            );
            assert_eq!(
                CacheScope::Private.merge(a.cache_scope),
                CacheScope::Private
            );

            for &b in &samples {
                // Commutativity
                assert_eq!(a.merge(b), b.merge(a));
                for &c in &samples {
                    // Associativity
                    assert_eq!(a.merge(b).merge(c), a.merge(b.merge(c)));
                }
            }
        }

        // Empty merge yields conservative
        assert_eq!(
            CacheHint::merge_all(std::iter::empty()),
            CacheHint::CONSERVATIVE
        );
    }

    #[test]
    fn m7_mrtr_detection_and_stripping() {
        let retry_params = serde_json::json!({
            "name": "u__tool",
            "inputResponses": { "k": { "action": "accept" } },
            "requestState": "opaque"
        });
        assert!(is_mrtr_retry_request(Some(&retry_params)));
        assert!(!is_mrtr_retry_request(Some(
            &serde_json::json!({"name": "u__tool"})
        )));
        assert!(!is_mrtr_retry_request(None));

        let mut interim = serde_json::json!({
            "resultType": "input_required",
            "requestState": "tok",
            "ttlMs": 60000,
            "cacheScope": "public"
        });
        assert!(is_mrtr_input_required_result(&interim));
        strip_cache_hints(&mut interim);
        assert!(interim.get("ttlMs").is_none());
        assert!(interim.get("cacheScope").is_none());
    }

    #[test]
    fn from_result_map_matches_from_result_value() {
        let cases = [
            serde_json::json!({ "ttlMs": 5000, "cacheScope": "public" }),
            serde_json::json!({ "ttlMs": 5000, "cacheScope": "private" }),
            serde_json::json!({ "ttlMs": 5000 }),
            serde_json::json!({ "cacheScope": "public" }),
            serde_json::json!({ "ttlMs": "bad", "cacheScope": "unknown" }),
            serde_json::json!({}),
        ];
        for val in &cases {
            let map = val.as_object().unwrap();
            assert_eq!(
                CacheHint::from_result_map(map),
                CacheHint::from_result_value(val)
            );
        }
        assert_eq!(
            CacheHint::from_result_value(&serde_json::json!(null)),
            CacheHint::CONSERVATIVE
        );
    }
}
