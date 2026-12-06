use std::collections::VecDeque;

use zeroize::Zeroizing;

use crate::pkce::CodeChallenge;
use crate::refined::{CanonicalResource, ClientId, ClientName, EndpointName};
use crate::secret::{SecretError, ct_eq_bytes, hmac_sha256, random_bytes, random_urlsafe};

/// Maximum number of live in-memory authorization codes (Theorem O7).
pub const MAX_AUTH_CODES: usize = 32;
/// Lifetime of an authorization code in seconds (Theorem O7).
pub const AUTH_CODE_TTL_SECS: u64 = 60;

const _: () = {
    assert!(MAX_AUTH_CODES == 32);
    assert!(AUTH_CODE_TTL_SECS == 60);
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthCodeRecord {
    pub(crate) client_name: ClientName,
    pub(crate) client_id: ClientId,
    pub(crate) endpoint: EndpointName,
    pub(crate) resource: CanonicalResource,
    pub(crate) redirect_uri: String,
    pub(crate) code_challenge: CodeChallenge,
    pub(crate) expires_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CodeTakeError {
    NotFound,
    Expired,
}

/// Bounded (`<= 32` entries), short-lived (`60s` TTL), single-use, boot-salted authorization code
/// table (Theorem O7).
///
/// Stores only boot-salted HMAC-SHA256 digests of codes (no plaintext codes in RAM), scans all
/// entries in constant time, and unconditionally removes any matched code on `take()`.
pub(crate) struct CodeTable {
    salt: Zeroizing<[u8; 32]>,
    entries: VecDeque<([u8; 32], AuthCodeRecord)>,
}

impl CodeTable {
    pub(crate) fn new() -> Result<Self, SecretError> {
        Ok(Self {
            salt: Zeroizing::new(random_bytes::<32>()?),
            entries: VecDeque::with_capacity(MAX_AUTH_CODES),
        })
    }

    fn prune(&mut self, now_unix: u64) {
        self.entries.retain(|(_, rec)| now_unix < rec.expires_at);
    }

    pub(crate) fn issue(
        &mut self,
        mut record: AuthCodeRecord,
        now_unix: u64,
    ) -> Result<Zeroizing<String>, SecretError> {
        self.prune(now_unix);
        while self.entries.len() >= MAX_AUTH_CODES {
            self.entries.pop_front();
        }
        let code = Zeroizing::new(random_urlsafe(32)?);
        let digest = hmac_sha256(&*self.salt, code.as_bytes());
        record.expires_at = now_unix.saturating_add(AUTH_CODE_TTL_SECS);
        self.entries.push_back((digest, record));
        debug_assert!(self.entries.len() <= MAX_AUTH_CODES);
        Ok(code)
    }

    /// Unconditionally removes a matching code from the table on ANY attempt (expired or valid).
    pub(crate) fn take(
        &mut self,
        code: &str,
        now_unix: u64,
    ) -> Result<AuthCodeRecord, CodeTakeError> {
        let digest = hmac_sha256(&*self.salt, code.as_bytes());
        let mut matched_idx = None;
        for (i, (stored_digest, _)) in self.entries.iter().enumerate() {
            if ct_eq_bytes(stored_digest, &digest) {
                matched_idx = Some(i);
            }
        }
        let Some(idx) = matched_idx else {
            self.prune(now_unix);
            return Err(CodeTakeError::NotFound);
        };
        let (_, rec) = self.entries.remove(idx).expect("matched index in bounds");
        self.prune(now_unix);
        if now_unix >= rec.expires_at {
            return Err(CodeTakeError::Expired);
        }
        Ok(rec)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::str::FromStr;

    use super::*;

    fn sample_record(tag: usize) -> AuthCodeRecord {
        AuthCodeRecord {
            client_name: ClientName::from_str("example").unwrap(),
            client_id: ClientId::from_str("client-1").unwrap(),
            endpoint: EndpointName::from_str("default").unwrap(),
            resource: CanonicalResource::parse("https://mcp.example.com/mcp").unwrap(),
            redirect_uri: format!("https://client.example.com/cb/{tag}"),
            code_challenge: CodeChallenge::parse(
                Some("S256"),
                Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
            )
            .unwrap(),
            expires_at: 0,
        }
    }

    #[test]
    fn code_table_enforces_capacity_ttl_and_single_use() {
        let mut table = CodeTable::new().unwrap();
        let t0 = 1_750_000_000u64;

        // Issue 40 codes -> bound holds at 32; oldest 8 evicted
        let mut issued = Vec::new();
        for i in 0..40 {
            let code = table.issue(sample_record(i), t0).unwrap();
            assert!(table.len() <= MAX_AUTH_CODES);
            issued.push(code);
        }
        assert_eq!(table.len(), MAX_AUTH_CODES);

        // Oldest 8 were evicted
        for c in &issued[..8] {
            assert_eq!(table.take(c, t0), Err(CodeTakeError::NotFound));
        }

        // Code at index 8 succeeds at t0 + 59, then replay fails immediately
        let rec = table.take(&issued[8], t0 + AUTH_CODE_TTL_SECS - 1).unwrap();
        assert_eq!(rec.redirect_uri, "https://client.example.com/cb/8");
        assert_eq!(
            table.take(&issued[8], t0 + AUTH_CODE_TTL_SECS - 1),
            Err(CodeTakeError::NotFound)
        );
        assert_eq!(table.len(), 31);

        // At t0 + 60, remaining codes expire and take removes them
        assert_eq!(
            table.take(&issued[9], t0 + AUTH_CODE_TTL_SECS),
            Err(CodeTakeError::Expired)
        );
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn code_table_state_machine_invariants_over_1000_steps() {
        // Deterministic LCG driving an exhaustive model-checked trace of CodeTable
        let mut state: u64 = 0x5eed_c0de_1234_5678;
        let mut next_u64 = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state
        };

        let mut table = CodeTable::new().unwrap();
        let mut now = 1_750_000_000u64;
        // Ghost state: code -> (expires_at, tag)
        let mut live: BTreeMap<String, (u64, usize)> = BTreeMap::new();
        let mut order: VecDeque<String> = VecDeque::new();
        let mut redeemed: BTreeSet<String> = BTreeSet::new();

        for step in 0..1000usize {
            match next_u64() % 5 {
                0 | 1 => {
                    // Issue a code
                    let code = table.issue(sample_record(step), now).unwrap();
                    // Mirror ghost pruning & eviction
                    order.retain(|c| {
                        let keep = live.get(c).is_some_and(|&(exp, _)| now < exp);
                        if !keep {
                            live.remove(c);
                        }
                        keep
                    });
                    while order.len() >= MAX_AUTH_CODES {
                        if let Some(old) = order.pop_front() {
                            live.remove(&old);
                        }
                    }
                    assert!(!live.contains_key(code.as_str()));
                    live.insert(code.to_string(), (now + AUTH_CODE_TTL_SECS, step));
                    order.push_back(code.to_string());
                }
                2 => {
                    // Advance clock by 0..=25s
                    now += next_u64() % 26;
                }
                3 => {
                    // Attempt to take an existing (possibly expired) code from ghost history
                    if let Some(cand) = order.front().cloned() {
                        let expected = live.remove(&cand);
                        order.retain(|c| c != &cand);
                        match table.take(&cand, now) {
                            Ok(rec) => {
                                let (exp, tag) = expected.expect("live code must exist in ghost");
                                assert!(now < exp, "redeemed expired code");
                                assert_eq!(
                                    rec.redirect_uri,
                                    format!("https://client.example.com/cb/{tag}")
                                );
                                assert!(redeemed.insert(cand.clone()), "code redeemed twice!");
                                // Immediate replay MUST fail
                                assert_eq!(table.take(&cand, now), Err(CodeTakeError::NotFound));
                            }
                            Err(CodeTakeError::Expired) => {
                                let (exp, _) = expected.expect("expired code was tracked");
                                assert!(now >= exp);
                            }
                            Err(CodeTakeError::NotFound) => {
                                // Already pruned by an earlier step
                                assert!(expected.is_none_or(|(exp, _)| now >= exp));
                            }
                        }
                    }
                }
                _ => {
                    // Attempt to take an unknown/already-redeemed code
                    let probe = redeemed
                        .iter()
                        .next()
                        .cloned()
                        .unwrap_or_else(|| format!("unknown-{step}"));
                    assert_eq!(table.take(&probe, now), Err(CodeTakeError::NotFound));
                }
            }
            assert!(table.len() <= MAX_AUTH_CODES);
        }
    }
}
