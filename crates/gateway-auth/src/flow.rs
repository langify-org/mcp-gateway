//! Stateless TV-Login flow token, 50-bit Crockford Base32 confirmation code derivation,
//! and bounded RAM-only `ApprovedTable` (B-1, B-2, M-1, §5.3).

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use gateway_core::{ClientId, EndpointName, UnixSecs};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::capability::RedirectLocation;
use crate::crypto::{DerivedKeySet, ct_eq_bytes, hmac_sha256, hmac_sha256_chunks};

/// Maximum number of live operator approvals held in `ApprovedTable` (§3, §5.3).
pub const MAX_APPROVED_CODES: usize = 16;
/// Fresh redemption grace TTL (in seconds) granted from the moment an operator approves a code (§5.3).
pub const APPROVAL_GRACE_TTL_SECS: u64 = 120;

pub(crate) const FLOW_TOKEN_TAG: &str = "mg_flow_v1";
const USER_CODE_DOMAIN: &[u8] = b"mcpgw/v2/user-code\0";
const APPROVED_DIGEST_DOMAIN: &[u8] = b"mcpgw/v2/approved\0";
const MAX_FLOW_TOKEN_BYTES: usize = 8192;
const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Validated 128-bit CSPRNG TV-Login flow identifier (32 lowercase hex chars, safe in cookie names).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlowId(String);

impl FlowId {
    pub(crate) fn from_hex32(raw: String) -> Option<Self> {
        let ok = raw.len() == 32
            && raw
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        ok.then_some(Self(raw))
    }

    /// Returns the 32-character lowercase hex identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for FlowId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for FlowId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// 256-bit CSPRNG browser-bound TV-Login flow nonce stored in the per-flow cookie.
///
/// `!Clone`, zeroize-on-drop, and `Debug`-redacted.
pub struct FlowNonce(Zeroizing<String>);

impl FlowNonce {
    pub(crate) fn new(val: Zeroizing<String>) -> Self {
        Self(val)
    }

    /// Returns the base64url-encoded nonce value for the per-flow cookie.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for FlowNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FlowNonce([redacted])")
    }
}

/// Output of stateless [`crate::AuthServer::begin_authorize`].
///
/// Zero server RAM is written when this struct is created. Layer 2 sets cookie
/// `{cookie_name}={flow_nonce}` with `Max-Age={cookie_max_age_secs}` and redirects
/// `303 /authorize/poll?f={flow_token}` with `Referrer-Policy: no-referrer`.
pub struct BegunFlow {
    pub flow_id: FlowId,
    pub flow_nonce: FlowNonce,
    pub flow_token: String,
    pub confirmation_code: String,
    pub cookie_name: String,
    pub cookie_max_age_secs: u64,
    pub client_id: ClientId,
    pub endpoint: EndpointName,
    pub redirect_uri: String,
    pub expires_at: UnixSecs,
}

impl fmt::Debug for BegunFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BegunFlow")
            .field("flow_id", &self.flow_id)
            .field("flow_nonce", &"[redacted]")
            .field("cookie_name", &self.cookie_name)
            .field("cookie_max_age_secs", &self.cookie_max_age_secs)
            .field("client_id", &self.client_id)
            .field("endpoint", &self.endpoint)
            .field("redirect_uri", &self.redirect_uri)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Non-consuming TV-Login inspection outcome returned by [`crate::AuthServer::peek_flow`].
///
/// Safe for speculative prefetch/prerender `GET` requests: NEVER consumes `ApprovedTable`
/// or mints an authorization code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlowStatus {
    Pending {
        flow_id: FlowId,
        client_id: ClientId,
        endpoint: EndpointName,
        redirect_uri: String,
        confirmation_code: String,
        expires_in_secs: u64,
    },
    ApprovedReady {
        flow_id: FlowId,
        client_id: ClientId,
        endpoint: EndpointName,
        redirect_uri: String,
        confirmation_code: String,
    },
    Expired {
        flow_id: FlowId,
        redirect_url: RedirectLocation,
    },
}

/// Consuming TV-Login poll outcome returned by [`crate::AuthServer::redeem_flow`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PollOutcome {
    Pending {
        flow_id: FlowId,
        client_id: ClientId,
        endpoint: EndpointName,
        redirect_uri: String,
        confirmation_code: String,
        expires_in_secs: u64,
    },
    Approved {
        flow_id: FlowId,
        redirect_url: RedirectLocation,
    },
    Expired {
        flow_id: FlowId,
        redirect_url: RedirectLocation,
    },
}

/// Output of [`crate::AuthServer::cancel_flow`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CancelledFlow {
    pub flow_id: FlowId,
    pub redirect_url: RedirectLocation,
}

/// Receipt returned when an operator records an approval in `ApprovedTable`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalReceipt {
    pub client_id: ClientId,
    pub endpoint: EndpointName,
    pub expires_at: UnixSecs,
}

/// Error returned by [`crate::AuthServer::approve_code`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalError {
    #[error(
        "invalid confirmation code format (expected 10 Crockford Base32 characters, e.g. XXXXX-XXXXX)"
    )]
    InvalidCodeFormat,
    #[error("unknown client_id")]
    UnknownClient,
    #[error("unknown endpoint")]
    UnknownEndpoint,
    #[error("client is not authorized for the selected endpoint")]
    ClientNotAuthorized,
    #[error("pending approval table is full (max {MAX_APPROVED_CODES} live entries)")]
    TableFull,
}

/// Error returned by TV-Login flow verification/polling methods.
///
/// On [`FlowError::InvalidOrMismatch`], Layer 2 MUST NOT delete or modify any browser cookies.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FlowError {
    #[error("invalid flow_token or mismatched flow cookie nonce")]
    InvalidOrMismatch,
    #[error("client is no longer authorized for this endpoint")]
    ClientNotAuthorized,
    #[error("CSPRNG failure: {0}")]
    Entropy(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FlowPayload {
    pub(crate) fid: String,
    pub(crate) cid: ClientId,
    pub(crate) ep: EndpointName,
    pub(crate) redir: String,
    pub(crate) chal: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) state: Option<String>,
    pub(crate) exp: u64,
    pub(crate) nonce_hash: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MatchedKey {
    Primary,
    Previous,
}

/// Computes `base64url(SHA256(flow_nonce))` embedded inside the signed `flow_token`.
pub(crate) fn hash_flow_nonce(flow_nonce: &str) -> String {
    let digest: [u8; 32] = Sha256::digest(flow_nonce.as_bytes()).into();
    URL_SAFE_NO_PAD.encode(digest)
}

/// Constant-time verification that `SHA256(cookie_flow_nonce) == decode(payload.nonce_hash)`.
pub(crate) fn verify_flow_nonce(payload: &FlowPayload, cookie_flow_nonce: &str) -> bool {
    let Ok(expected) = URL_SAFE_NO_PAD.decode(&payload.nonce_hash) else {
        return false;
    };
    if expected.len() != 32 {
        return false;
    }
    let actual: [u8; 32] = Sha256::digest(cookie_flow_nonce.as_bytes()).into();
    ct_eq_bytes(&expected, &actual)
}

/// Mints a signed `mg_flow_v1.<b64url(payload)>.<b64url(mac)>` token using primary `k_flow`.
pub(crate) fn mint_flow_token(k_flow: &[u8; 32], payload: &FlowPayload) -> String {
    let json = serde_json::to_vec(payload).expect("FlowPayload serialization is infallible");
    let payload_b64 = URL_SAFE_NO_PAD.encode(&json);
    let signing_input = format!("{FLOW_TOKEN_TAG}.{payload_b64}");
    let mac = hmac_sha256(k_flow, signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac);
    format!("{signing_input}.{sig_b64}")
}

/// Verifies `flow_token` MAC (primary or optional previous `k_flow`) strictly BEFORE JSON parsing.
pub(crate) fn verify_flow_token(
    primary: &DerivedKeySet,
    previous: Option<&DerivedKeySet>,
    raw: &str,
) -> Result<(FlowPayload, FlowId, MatchedKey), FlowError> {
    if raw.len() > MAX_FLOW_TOKEN_BYTES
        || raw
            .bytes()
            .any(|b| b < 0x21 || b == 0x7f || b.is_ascii_whitespace())
    {
        return Err(FlowError::InvalidOrMismatch);
    }

    let mut parts = raw.split('.');
    let (Some(tag), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(FlowError::InvalidOrMismatch);
    };
    if tag != FLOW_TOKEN_TAG || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(FlowError::InvalidOrMismatch);
    }

    let sig = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| FlowError::InvalidOrMismatch)?;
    if sig.len() != 32 {
        return Err(FlowError::InvalidOrMismatch);
    }

    let signing_input = format!("{tag}.{payload_b64}");
    let primary_mac = hmac_sha256(primary.k_flow(), signing_input.as_bytes());
    let primary_ok = ct_eq_bytes(&sig, &primary_mac);
    let prev_ok = match previous {
        Some(prev) => {
            let prev_mac = hmac_sha256(prev.k_flow(), signing_input.as_bytes());
            ct_eq_bytes(&sig, &prev_mac)
        }
        None => false,
    };

    let matched_key = if primary_ok {
        MatchedKey::Primary
    } else if prev_ok {
        MatchedKey::Previous
    } else {
        return Err(FlowError::InvalidOrMismatch);
    };

    let json = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| FlowError::InvalidOrMismatch)?;
    let payload: FlowPayload =
        serde_json::from_slice(&json).map_err(|_| FlowError::InvalidOrMismatch)?;
    let flow_id = FlowId::from_hex32(payload.fid.clone()).ok_or(FlowError::InvalidOrMismatch)?;

    Ok((payload, flow_id, matched_key))
}

/// Derives the 50-bit Crockford Base32 confirmation code `XXXXX-XXXXX` from
/// `HMAC(k_flow, "mcpgw/v2/user-code\0" || flow_token || "\0" || flow_nonce)`.
///
/// The confirmation code is NEVER stored inside `flow_token`; it is deterministically
/// re-derived only when a caller presents BOTH the valid `flow_token` AND matching `flow_nonce`.
pub(crate) fn derive_confirmation_code(
    k_flow: &[u8; 32],
    flow_token: &str,
    flow_nonce: &str,
) -> String {
    let mac = hmac_sha256_chunks(
        k_flow,
        &[
            USER_CODE_DOMAIN,
            flow_token.as_bytes(),
            b"\0",
            flow_nonce.as_bytes(),
        ],
    );
    let top50 = u64::from_be_bytes([
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], mac[6], mac[7],
    ]) >> 14;

    let mut out = String::with_capacity(11);
    for i in 0..10 {
        if i == 5 {
            out.push('-');
        }
        let shift = 45 - 5 * i;
        let idx = ((top50 >> shift) & 0x1f) as usize;
        out.push(CROCKFORD_ALPHABET[idx] as char);
    }
    out
}

/// Normalizes operator-entered Crockford Base32 confirmation codes into canonical `XXXXX-XXXXX`.
///
/// Rules (standard Crockford Base32 human-entry ergonomics):
/// - Strips ASCII whitespace (` `, `\t`, `\r`, `\n`) and hyphens (`-`).
/// - Case-insensitive (`a-z` uppercased).
/// - Maps visually similar characters: `O -> 0`, `I -> 1`, `L -> 1`.
/// - Rejects `U` (excluded from Crockford Base32) and any non-alphabet character.
/// - Requires exactly 10 symbols (50 bits of entropy).
pub fn normalize_confirmation_code(raw: &str) -> Result<String, ApprovalError> {
    let mut symbols = [0u8; 10];
    let mut len = 0usize;

    for b in raw.bytes() {
        if b.is_ascii_whitespace() || b == b'-' {
            continue;
        }
        let mapped = match b.to_ascii_uppercase() {
            b'O' => b'0',
            b'I' | b'L' => b'1',
            c if CROCKFORD_ALPHABET.contains(&c) => c,
            _ => return Err(ApprovalError::InvalidCodeFormat),
        };
        if len >= 10 {
            return Err(ApprovalError::InvalidCodeFormat);
        }
        symbols[len] = mapped;
        len += 1;
    }

    if len != 10 {
        return Err(ApprovalError::InvalidCodeFormat);
    }

    let mut out = String::with_capacity(11);
    for (i, &ch) in symbols.iter().enumerate() {
        if i == 5 {
            out.push('-');
        }
        out.push(ch as char);
    }
    Ok(out)
}

/// Computes the boot-salted digest keying `(canonical_code, client_id, endpoint)` in `ApprovedTable`.
pub(crate) fn approved_digest(
    boot_table_key: &[u8; 32],
    canonical_code: &str,
    client_id: &ClientId,
    endpoint: &EndpointName,
) -> [u8; 32] {
    hmac_sha256_chunks(
        boot_table_key,
        &[
            APPROVED_DIGEST_DOMAIN,
            canonical_code.as_bytes(),
            b"\0",
            client_id.as_str().as_bytes(),
            b"\0",
            endpoint.as_str().as_bytes(),
        ],
    )
}

#[derive(Clone, Debug)]
struct ApprovedEntry {
    digest: [u8; 32],
    expires_at: UnixSecs,
}

/// Bounded (`<= 16`), operator-gated RAM table of pending TV-Login approvals (§3, §5.3).
///
/// Stores only boot-salted HMAC digests + expiry timestamp; never evicts live entries when full.
#[cfg_attr(test, derive(Clone))]
pub(crate) struct ApprovedTable {
    entries: Vec<ApprovedEntry>,
}

impl ApprovedTable {
    pub(crate) fn new() -> Self {
        Self {
            entries: Vec::with_capacity(MAX_APPROVED_CODES),
        }
    }

    fn prune(&mut self, now: UnixSecs) {
        self.entries.retain(|e| now < e.expires_at);
    }

    /// Inserts or refreshes an approval digest with a fresh `APPROVAL_GRACE_TTL_SECS` (120s) TTL.
    /// Rejects with [`ApprovalError::TableFull`] if 16 distinct live entries already exist.
    pub(crate) fn insert(
        &mut self,
        digest: [u8; 32],
        now: UnixSecs,
    ) -> Result<UnixSecs, ApprovalError> {
        self.prune(now);
        let expires_at = now.saturating_add(APPROVAL_GRACE_TTL_SECS);

        // Constant-time scan for existing identical approval (idempotent refresh).
        let mut existing_idx = None;
        for (i, e) in self.entries.iter().enumerate() {
            if ct_eq_bytes(&e.digest, &digest) {
                existing_idx = Some(i);
            }
        }
        if let Some(idx) = existing_idx {
            self.entries[idx].expires_at = expires_at;
            return Ok(expires_at);
        }

        if self.entries.len() >= MAX_APPROVED_CODES {
            return Err(ApprovalError::TableFull);
        }
        self.entries.push(ApprovedEntry { digest, expires_at });
        debug_assert!(self.entries.len() <= MAX_APPROVED_CODES);
        Ok(expires_at)
    }

    /// Read-only constant-time check whether a live approval exists (for `peek_flow` / prefetch).
    pub(crate) fn contains(&self, digest: &[u8; 32], now: UnixSecs) -> bool {
        let mut found = false;
        for e in &self.entries {
            let eq = ct_eq_bytes(&e.digest, digest);
            let live = now < e.expires_at;
            found |= eq & live;
        }
        found
    }

    /// Atomically removes any matching entry and returns `true` iff it existed and was unexpired.
    pub(crate) fn take(&mut self, digest: &[u8; 32], now: UnixSecs) -> bool {
        let mut matched_idx = None;
        for (i, e) in self.entries.iter().enumerate() {
            if ct_eq_bytes(&e.digest, digest) {
                matched_idx = Some(i);
            }
        }
        let Some(idx) = matched_idx else {
            self.prune(now);
            return false;
        };
        let entry = self.entries.swap_remove(idx);
        self.prune(now);
        now < entry.expires_at
    }

    /// Clears all pending approvals and returns how many entries were removed.
    pub(crate) fn clear(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        n
    }

    /// Returns the number of currently live (unexpired) entries.
    pub(crate) fn live_count(&self, now: UnixSecs) -> usize {
        self.entries.iter().filter(|e| now < e.expires_at).count()
    }

    #[cfg(test)]
    pub(crate) fn raw_len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crockford_normalization_and_derivation_rules() {
        // Normalization: lowercase, hyphens, spaces, O->0, I/L->1
        assert_eq!(
            normalize_confirmation_code("abcde-fghjk").unwrap(),
            "ABCDE-FGHJK"
        );
        assert_eq!(
            normalize_confirmation_code("  o i l 2 3 - 4 5 6 7 8  ").unwrap(),
            "01123-45678"
        );
        assert_eq!(
            normalize_confirmation_code("0123456789").unwrap(),
            "01234-56789"
        );

        // Reject 'U', wrong length, symbols, non-ASCII
        for bad in [
            "",
            "12345-6789",   // 9 chars
            "12345-678901", // 11 chars
            "ABCDE-FGHJU",  // U excluded from Crockford Base32
            "ABCDE-FGHJ!",  // invalid symbol
            "ABCDE-FGHJé",  // non-ASCII
        ] {
            assert_eq!(
                normalize_confirmation_code(bad),
                Err(ApprovalError::InvalidCodeFormat),
                "should reject code {bad:?}"
            );
        }

        // Derived code always round-trips through normalize_confirmation_code verbatim
        let k_flow = [0x33u8; 32];
        for i in 0..32u8 {
            let tok = format!("mg_flow_v1.payload_{i}.sig");
            let nonce = format!("nonce_{i}");
            let code = derive_confirmation_code(&k_flow, &tok, &nonce);
            assert_eq!(code.len(), 11);
            assert_eq!(code.as_bytes()[5], b'-');
            assert_eq!(normalize_confirmation_code(&code).unwrap(), code);
            assert!(!code.contains(['I', 'L', 'O', 'U']));
        }

        // Different nonce yields different code
        let c1 = derive_confirmation_code(&k_flow, "mg_flow_v1.p.s", "nonce-a");
        let c2 = derive_confirmation_code(&k_flow, "mg_flow_v1.p.s", "nonce-b");
        assert_ne!(c1, c2);
    }

    #[test]
    fn approved_table_enforces_bound_no_eviction_and_single_use() {
        let key = [0x99u8; 32];
        let cid = ClientId::parse("assistant").unwrap();
        let ep = EndpointName::parse("work").unwrap();
        let mut table = ApprovedTable::new();
        let t0 = UnixSecs::new(1_750_000_000);

        let digests: Vec<[u8; 32]> = (0..17u8)
            .map(|i| {
                let code = format!("00000-000{:02}", i);
                approved_digest(&key, &code, &cid, &ep)
            })
            .collect();

        // Fill 16 slots cleanly
        for d in &digests[..16] {
            let exp = table.insert(*d, t0).unwrap();
            assert_eq!(exp, t0.saturating_add(APPROVAL_GRACE_TTL_SECS));
        }
        assert_eq!(table.live_count(t0), MAX_APPROVED_CODES);

        // Idempotent refresh of an existing entry succeeds without overflowing
        assert!(table.insert(digests[0], t0.saturating_add(10)).is_ok());
        assert_eq!(table.live_count(t0.saturating_add(10)), MAX_APPROVED_CODES);

        // 17th distinct live entry fails with TableFull (never evicts!)
        assert_eq!(
            table.insert(digests[16], t0.saturating_add(10)),
            Err(ApprovalError::TableFull)
        );
        assert!(table.contains(&digests[0], t0.saturating_add(10)));
        assert!(table.contains(&digests[15], t0.saturating_add(10)));

        // Peek does not consume; take consumes strictly once
        assert!(table.contains(&digests[1], t0.saturating_add(10)));
        assert!(table.take(&digests[1], t0.saturating_add(10)));
        assert!(!table.take(&digests[1], t0.saturating_add(10)));

        // Now 17th entry fits
        assert!(table.insert(digests[16], t0.saturating_add(10)).is_ok());
        assert_eq!(table.live_count(t0.saturating_add(10)), MAX_APPROVED_CODES);

        // After expiry, old entries prune cleanly
        assert_eq!(
            table.live_count(t0.saturating_add(APPROVAL_GRACE_TTL_SECS + 10)),
            0
        );
        assert!(
            table
                .insert(digests[1], t0.saturating_add(APPROVAL_GRACE_TTL_SECS + 10))
                .is_ok()
        );
        assert_eq!(table.raw_len(), 1);
    }
}
