//! Bounded, single-use, RAM-only OAuth 2.1 authorization code table (`pub(crate)`).
//!
//! Stores only boot-salted HMAC-SHA256 digests keyed by the startup CSPRNG `boot_table_key`
//! (never derived from `signing_key`), scans in constant time, and unconditionally burns any
//! presented code on every redemption attempt.

use std::collections::VecDeque;

use gateway_core::{ClientId, EndpointName, UnixSecs};
use zeroize::Zeroizing;

use crate::crypto::{CryptoError, ct_eq_bytes, hmac_sha256_chunks, random_urlsafe};
use crate::pkce::CodeChallenge;
use crate::uri::CanonicalResource;

/// Maximum number of live in-memory authorization codes (§3).
pub const MAX_AUTH_CODES: usize = 32;
/// Lifetime of an issued authorization code in seconds (§3).
pub const AUTH_CODE_TTL_SECS: u64 = 60;

const AUTH_CODE_DIGEST_DOMAIN: &[u8] = b"mcpgw/v2/auth-code\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthCodeRecord {
    pub(crate) client_id: ClientId,
    pub(crate) endpoint: EndpointName,
    pub(crate) resource: CanonicalResource,
    pub(crate) redirect_uri: String,
    pub(crate) code_challenge: CodeChallenge,
    pub(crate) expires_at: UnixSecs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CodeTakeError {
    NotFound,
    Expired,
}

#[cfg_attr(test, derive(Clone))]
pub(crate) struct CodeTable {
    entries: VecDeque<([u8; 32], AuthCodeRecord)>,
}

impl CodeTable {
    pub(crate) fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(MAX_AUTH_CODES),
        }
    }

    fn digest(boot_table_key: &[u8; 32], code: &str) -> [u8; 32] {
        hmac_sha256_chunks(boot_table_key, &[AUTH_CODE_DIGEST_DOMAIN, code.as_bytes()])
    }

    fn prune(&mut self, now: UnixSecs) {
        self.entries.retain(|(_, rec)| now < rec.expires_at);
    }

    pub(crate) fn issue(
        &mut self,
        boot_table_key: &[u8; 32],
        mut record: AuthCodeRecord,
        now: UnixSecs,
    ) -> Result<Zeroizing<String>, CryptoError> {
        self.prune(now);
        while self.entries.len() >= MAX_AUTH_CODES {
            self.entries.pop_front();
        }
        let code = random_urlsafe(32)?;
        let digest = Self::digest(boot_table_key, code.as_str());
        record.expires_at = now.saturating_add(AUTH_CODE_TTL_SECS);
        self.entries.push_back((digest, record));
        debug_assert!(self.entries.len() <= MAX_AUTH_CODES);
        Ok(code)
    }

    /// Unconditionally removes any matched code on EVERY attempt (expired or live).
    pub(crate) fn take(
        &mut self,
        boot_table_key: &[u8; 32],
        code: &str,
        now: UnixSecs,
    ) -> Result<AuthCodeRecord, CodeTakeError> {
        let digest = Self::digest(boot_table_key, code);
        let mut matched_idx = None;
        for (i, (stored, _)) in self.entries.iter().enumerate() {
            if ct_eq_bytes(stored, &digest) {
                matched_idx = Some(i);
            }
        }
        let Some(idx) = matched_idx else {
            self.prune(now);
            return Err(CodeTakeError::NotFound);
        };
        let (_, rec) = self.entries.remove(idx).expect("matched index in bounds");
        self.prune(now);
        if now >= rec.expires_at {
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
    use super::*;

    fn sample_record(tag: usize) -> AuthCodeRecord {
        AuthCodeRecord {
            client_id: ClientId::parse("client-1").unwrap(),
            endpoint: EndpointName::parse("work").unwrap(),
            resource: CanonicalResource::parse("https://mcp.example.com/work").unwrap(),
            redirect_uri: format!("https://client.example.com/cb/{tag}"),
            code_challenge: CodeChallenge::parse(
                Some("S256"),
                Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
            )
            .unwrap(),
            expires_at: UnixSecs::EPOCH,
        }
    }

    #[test]
    fn code_table_enforces_capacity_ttl_and_single_use() {
        let key = [0x77u8; 32];
        let mut table = CodeTable::new();
        let t0 = UnixSecs::new(1_750_000_000);

        let mut issued = Vec::new();
        for i in 0..40 {
            let code = table.issue(&key, sample_record(i), t0).unwrap();
            assert!(table.len() <= MAX_AUTH_CODES);
            issued.push(code);
        }
        assert_eq!(table.len(), MAX_AUTH_CODES);

        for old in &issued[..8] {
            assert_eq!(table.take(&key, old, t0), Err(CodeTakeError::NotFound));
        }

        let rec = table
            .take(&key, &issued[8], t0.saturating_add(AUTH_CODE_TTL_SECS - 1))
            .unwrap();
        assert_eq!(rec.redirect_uri, "https://client.example.com/cb/8");
        assert_eq!(
            table.take(&key, &issued[8], t0.saturating_add(AUTH_CODE_TTL_SECS - 1)),
            Err(CodeTakeError::NotFound)
        );
        assert_eq!(table.len(), 31);

        // At t0 + 60, remaining codes expire and take removes them
        assert_eq!(
            table.take(&key, &issued[9], t0.saturating_add(AUTH_CODE_TTL_SECS)),
            Err(CodeTakeError::Expired)
        );
        assert_eq!(table.len(), 0);
    }
}
