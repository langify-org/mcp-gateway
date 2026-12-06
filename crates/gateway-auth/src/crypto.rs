//! Pure-Rust RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256, constant-time comparison,
//! CSPRNG helpers, and HKDF-derived key sets (`pub(crate)` — never exposed externally).

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(crate) const HKDF_INFO_AT: &[u8] = b"mcpgw/v2/access-token";
pub(crate) const HKDF_INFO_RT: &[u8] = b"mcpgw/v2/refresh-token";
pub(crate) const HKDF_INFO_UI: &[u8] = b"mcpgw/v2/ui-session";
pub(crate) const HKDF_INFO_FLOW: &[u8] = b"mcpgw/v2/tv-flow";
pub(crate) const OP_SALT_PREFIX: &[u8] = b"mcpgw/v2/op-salt";

const SHA256_BLOCK_LEN: usize = 64;
const SHA256_HASH_LEN: usize = 32;
const HKDF_MAX_OUTPUT_LEN: usize = 255 * SHA256_HASH_LEN;
const LOWER_HEX: &[u8; 16] = b"0123456789abcdef";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum CryptoError {
    #[error("HKDF output length exceeds RFC 5869 limit (8160 bytes)")]
    HkdfOutputTooLong,
    #[error("CSPRNG failure: {0}")]
    Rng(String),
}

/// Constant-time byte slice equality via `subtle::ConstantTimeEq`.
#[inline]
pub(crate) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// RFC 2104 HMAC-SHA256 over a single message slice.
pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    hmac_sha256_chunks(key, &[msg])
}

/// RFC 2104 HMAC-SHA256 over multiple message chunks without intermediate concatenation.
pub(crate) fn hmac_sha256_chunks(key: &[u8], chunks: &[&[u8]]) -> [u8; 32] {
    let mut block = Zeroizing::new([0u8; SHA256_BLOCK_LEN]);
    if key.len() > SHA256_BLOCK_LEN {
        block[..SHA256_HASH_LEN].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; SHA256_BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5cu8; SHA256_BLOCK_LEN]);
    for i in 0..SHA256_BLOCK_LEN {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad.as_slice());
    for chunk in chunks {
        inner.update(chunk);
    }
    let inner_digest: Zeroizing<[u8; 32]> = Zeroizing::new(inner.finalize().into());

    let mut outer = Sha256::new();
    outer.update(opad.as_slice());
    outer.update(inner_digest.as_slice());
    outer.finalize().into()
}

/// RFC 5869 §2.2 `HKDF-Extract(salt, IKM) -> PRK` using SHA-256.
///
/// When `salt` is empty, RFC 5869 sets it to `HashLen` (32) zero bytes.
pub(crate) fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let effective_salt = if salt.is_empty() {
        &[0u8; SHA256_HASH_LEN][..]
    } else {
        salt
    };
    Zeroizing::new(hmac_sha256(effective_salt, ikm))
}

/// RFC 5869 §2.3 `HKDF-Expand(PRK, info, L) -> OKM` using SHA-256.
pub(crate) fn hkdf_expand_sha256(
    prk: &[u8; 32],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    if out.len() > HKDF_MAX_OUTPUT_LEN {
        return Err(CryptoError::HkdfOutputTooLong);
    }
    if out.is_empty() {
        return Ok(());
    }

    let mut prev = Zeroizing::new([0u8; SHA256_HASH_LEN]);
    let mut has_prev = false;
    let mut offset = 0usize;
    let mut counter: u8 = 1;

    while offset < out.len() {
        let ctr_buf = [counter];
        let next = if has_prev {
            hmac_sha256_chunks(prk, &[prev.as_slice(), info, &ctr_buf])
        } else {
            hmac_sha256_chunks(prk, &[info, &ctr_buf])
        };
        let take = (out.len() - offset).min(SHA256_HASH_LEN);
        out[offset..offset + take].copy_from_slice(&next[..take]);
        prev.copy_from_slice(&next);
        has_prev = true;
        offset += take;
        counter = counter.wrapping_add(1);
    }

    Ok(())
}

/// Derives a 32-byte key via RFC 5869 HKDF-SHA256 (`Extract` + `Expand`).
pub(crate) fn hkdf_sha256_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let prk = hkdf_extract_sha256(salt, ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hkdf_expand_sha256(&prk, info, &mut *okm).expect("32 bytes is always within RFC 5869 limit");
    okm
}

/// Computes `SHA256("mcpgw/v2/op-salt" || operator_token)` used as HKDF salt for `k_ui`.
pub(crate) fn derive_operator_salt(operator_token: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(OP_SALT_PREFIX);
    hasher.update(operator_token);
    Zeroizing::new(hasher.finalize().into())
}

/// Domain-separated 32-byte HKDF-SHA256 subkeys derived from one signing key (M-3, §5.4).
///
/// `!Clone`, `!Copy`, all key material stored in `Zeroizing<[u8; 32]>`, `Debug` redacted.
pub(crate) struct DerivedKeySet {
    k_at: Zeroizing<[u8; 32]>,
    k_rt: Zeroizing<[u8; 32]>,
    k_flow: Zeroizing<[u8; 32]>,
    k_ui: Option<Zeroizing<[u8; 32]>>,
}

impl DerivedKeySet {
    pub(crate) fn derive(signing_key_ikm: &[u8], operator_salt: Option<&[u8; 32]>) -> Self {
        let k_at = hkdf_sha256_32(b"", signing_key_ikm, HKDF_INFO_AT);
        let k_rt = hkdf_sha256_32(b"", signing_key_ikm, HKDF_INFO_RT);
        let k_flow = hkdf_sha256_32(b"", signing_key_ikm, HKDF_INFO_FLOW);
        let k_ui = operator_salt.map(|salt| hkdf_sha256_32(salt, signing_key_ikm, HKDF_INFO_UI));
        Self {
            k_at,
            k_rt,
            k_flow,
            k_ui,
        }
    }

    pub(crate) fn k_at(&self) -> &[u8; 32] {
        &self.k_at
    }

    pub(crate) fn k_rt(&self) -> &[u8; 32] {
        &self.k_rt
    }

    pub(crate) fn k_flow(&self) -> &[u8; 32] {
        &self.k_flow
    }

    pub(crate) fn k_ui(&self) -> Option<&[u8; 32]> {
        self.k_ui.as_deref()
    }
}

impl fmt::Debug for DerivedKeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DerivedKeySet([redacted])")
    }
}

pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| CryptoError::Rng(e.to_string()))?;
    Ok(buf)
}

pub(crate) fn random_urlsafe(n_bytes: usize) -> Result<Zeroizing<String>, CryptoError> {
    let mut buf = Zeroizing::new(vec![0u8; n_bytes]);
    getrandom::fill(&mut buf).map_err(|e| CryptoError::Rng(e.to_string()))?;
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(&*buf)))
}

pub(crate) fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LOWER_HEX[usize::from(b >> 4)] as char);
        out.push(LOWER_HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_all_rfc4231_vectors() {
        // Test Case 1
        assert_eq!(
            encode_lower_hex(&hmac_sha256(&[0x0bu8; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // Test Case 2
        assert_eq!(
            encode_lower_hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test Case 3
        assert_eq!(
            encode_lower_hex(&hmac_sha256(&[0xaau8; 20], &[0xddu8; 50])),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
        // Test Case 4
        let k4: [u8; 25] = core::array::from_fn(|i| (i + 1) as u8);
        assert_eq!(
            encode_lower_hex(&hmac_sha256(&k4, &[0xcdu8; 50])),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
        );
        // Test Case 5 (128-bit truncated prefix matches official RFC 4231 §4.6)
        let mac5 = hmac_sha256(&[0x0cu8; 20], b"Test With Truncation");
        assert_eq!(
            encode_lower_hex(&mac5),
            "a3b6167473100ee06e0c796c2955552bfa6f7c0a6a8aef8b93f860aab0cd20c5"
        );
        assert_eq!(
            encode_lower_hex(&mac5[..16]),
            "a3b6167473100ee06e0c796c2955552b"
        );
        // Test Case 6 (key > 64-byte SHA-256 block size)
        assert_eq!(
            encode_lower_hex(&hmac_sha256(
                &[0xaau8; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        // Test Case 7 (both key and data > block size; also verify chunked equivalence)
        let msg7 = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
        let expected7 = "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2";
        assert_eq!(
            encode_lower_hex(&hmac_sha256(&[0xaau8; 131], msg7)),
            expected7
        );
        assert_eq!(
            encode_lower_hex(&hmac_sha256_chunks(
                &[0xaau8; 131],
                &[&msg7[..17], &msg7[17..80], &msg7[80..]]
            )),
            expected7
        );
    }

    #[test]
    fn hkdf_sha256_matches_rfc5869_appendix_a1_a2_a3() {
        // RFC 5869 Appendix A.1 — Basic test case with SHA-256
        let ikm1 = [0x0bu8; 22];
        let salt1: [u8; 13] = core::array::from_fn(|i| i as u8);
        let info1: [u8; 10] = core::array::from_fn(|i| (0xf0 + i) as u8);
        let prk1 = hkdf_extract_sha256(&salt1, &ikm1);
        assert_eq!(
            encode_lower_hex(prk1.as_slice()),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let mut okm1 = [0u8; 42];
        hkdf_expand_sha256(&prk1, &info1, &mut okm1).unwrap();
        assert_eq!(
            encode_lower_hex(&okm1),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );

        // RFC 5869 Appendix A.2 — Test with SHA-256 and longer inputs/outputs (L = 82)
        let ikm2: [u8; 80] = core::array::from_fn(|i| i as u8);
        let salt2: [u8; 80] = core::array::from_fn(|i| (0x60 + i) as u8);
        let info2: [u8; 80] = core::array::from_fn(|i| (0xb0 + i) as u8);
        let prk2 = hkdf_extract_sha256(&salt2, &ikm2);
        assert_eq!(
            encode_lower_hex(prk2.as_slice()),
            "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"
        );
        let mut okm2 = [0u8; 82];
        hkdf_expand_sha256(&prk2, &info2, &mut okm2).unwrap();
        assert_eq!(
            encode_lower_hex(&okm2),
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c\
             59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71\
             cc30c58179ec3e87c14c01d5c1f3434f1d87"
        );

        // RFC 5869 Appendix A.3 — Test with SHA-256 and zero-length salt/info
        let ikm3 = [0x0bu8; 22];
        let prk3 = hkdf_extract_sha256(b"", &ikm3);
        assert_eq!(
            encode_lower_hex(prk3.as_slice()),
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
        );
        let mut okm3 = [0u8; 42];
        hkdf_expand_sha256(&prk3, b"", &mut okm3).unwrap();
        assert_eq!(
            encode_lower_hex(&okm3),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );

        // Reject output length > 255 * 32
        let mut too_long = vec![0u8; HKDF_MAX_OUTPUT_LEN + 1];
        assert_eq!(
            hkdf_expand_sha256(&prk3, b"", &mut too_long),
            Err(CryptoError::HkdfOutputTooLong)
        );
    }

    #[test]
    fn derived_key_set_is_domain_separated_and_redacts_debug() {
        let ikm = [0x42u8; 32];
        let salt_a = derive_operator_salt(b"operator-token-aaaa-0123456789abcdef");
        let salt_b = derive_operator_salt(b"operator-token-bbbb-0123456789abcdef");

        let ks_a = DerivedKeySet::derive(&ikm, Some(&salt_a));
        let ks_b = DerivedKeySet::derive(&ikm, Some(&salt_b));
        let ks_none = DerivedKeySet::derive(&ikm, None);

        assert_eq!(format!("{ks_a:?}"), "DerivedKeySet([redacted])");

        // All 4 subkeys are mutually distinct
        let k_at = ks_a.k_at();
        let k_rt = ks_a.k_rt();
        let k_flow = ks_a.k_flow();
        let k_ui_a = ks_a.k_ui().unwrap();
        let k_ui_b = ks_b.k_ui().unwrap();
        assert_ne!(k_at, k_rt);
        assert_ne!(k_at, k_flow);
        assert_ne!(k_at, k_ui_a);
        assert_ne!(k_rt, k_flow);
        assert_ne!(k_rt, k_ui_a);
        assert_ne!(k_flow, k_ui_a);

        // Rotating operator_token changes ONLY k_ui, keeping k_at/k_rt/k_flow intact (§2.3)
        assert_eq!(ks_a.k_at(), ks_b.k_at());
        assert_eq!(ks_a.k_rt(), ks_b.k_rt());
        assert_eq!(ks_a.k_flow(), ks_b.k_flow());
        assert_ne!(k_ui_a, k_ui_b);
        assert!(ks_none.k_ui().is_none());
    }
}
