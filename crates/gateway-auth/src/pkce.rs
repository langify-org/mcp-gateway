//! RFC 7636 PKCE `S256` challenge validation and constant-time verifier check (`pub(crate)`).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use crate::crypto::ct_eq_bytes;

pub(crate) const PKCE_METHOD_S256: &str = "S256";
const S256_CHALLENGE_LEN: usize = 43;
const MIN_VERIFIER_LEN: usize = 43;
const MAX_VERIFIER_LEN: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum PkceError {
    #[error("code_challenge_method must be 'S256'")]
    UnsupportedMethod,
    #[error("missing code_challenge")]
    MissingChallenge,
    #[error("invalid S256 code_challenge (expected 43-char base64url of 32 bytes)")]
    InvalidChallenge,
}

/// Validated PKCE `S256` challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CodeChallenge {
    encoded: String,
    digest: [u8; 32],
}

impl CodeChallenge {
    pub(crate) fn parse(method: Option<&str>, challenge: Option<&str>) -> Result<Self, PkceError> {
        if method != Some(PKCE_METHOD_S256) {
            return Err(PkceError::UnsupportedMethod);
        }
        let raw = challenge.ok_or(PkceError::MissingChallenge)?;
        Self::parse_s256_challenge(raw)
    }

    pub(crate) fn parse_s256_challenge(raw: &str) -> Result<Self, PkceError> {
        if raw.len() != S256_CHALLENGE_LEN {
            return Err(PkceError::InvalidChallenge);
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(raw)
            .map_err(|_| PkceError::InvalidChallenge)?;
        let digest: [u8; 32] = decoded
            .try_into()
            .map_err(|_| PkceError::InvalidChallenge)?;
        if URL_SAFE_NO_PAD.encode(digest) != raw {
            return Err(PkceError::InvalidChallenge);
        }
        Ok(Self {
            encoded: raw.to_owned(),
            digest,
        })
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.encoded
    }

    /// Constant-time verification of `SHA256(code_verifier) == decode(code_challenge)` after
    /// validating RFC 7636 §4.1 syntax (`43..=128` unreserved ASCII characters).
    pub(crate) fn verify_verifier(&self, verifier: &str) -> bool {
        if !is_valid_code_verifier(verifier) {
            return false;
        }
        let computed: [u8; 32] = Sha256::digest(verifier.as_bytes()).into();
        ct_eq_bytes(&computed, &self.digest)
    }
}

pub(crate) fn is_valid_code_verifier(verifier: &str) -> bool {
    (MIN_VERIFIER_LEN..=MAX_VERIFIER_LEN).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_matches_rfc7636_appendix_b_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        let parsed = CodeChallenge::parse(Some("S256"), Some(challenge)).unwrap();
        assert_eq!(parsed.as_str(), challenge);
        assert!(parsed.verify_verifier(verifier));
        assert!(!parsed.verify_verifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXl"));
    }

    #[test]
    fn pkce_rejects_plain_missing_and_malformed_inputs() {
        let valid = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(
            CodeChallenge::parse(None, Some(valid)),
            Err(PkceError::UnsupportedMethod)
        );
        assert_eq!(
            CodeChallenge::parse(Some("plain"), Some(valid)),
            Err(PkceError::UnsupportedMethod)
        );
        assert_eq!(
            CodeChallenge::parse(Some("s256"), Some(valid)),
            Err(PkceError::UnsupportedMethod)
        );
        assert_eq!(
            CodeChallenge::parse(Some("S256"), None),
            Err(PkceError::MissingChallenge)
        );
        for bad in [
            "",
            "short",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM=",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw+cM",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN",
        ] {
            assert_eq!(
                CodeChallenge::parse(Some("S256"), Some(bad)),
                Err(PkceError::InvalidChallenge),
                "should reject challenge {bad:?}"
            );
        }

        let parsed = CodeChallenge::parse(Some("S256"), Some(valid)).unwrap();
        assert!(!is_valid_code_verifier(&"a".repeat(42)));
        assert!(is_valid_code_verifier(&"a".repeat(43)));
        assert!(is_valid_code_verifier(&"a".repeat(128)));
        assert!(!is_valid_code_verifier(&"a".repeat(129)));
        assert!(!is_valid_code_verifier(&format!("{}!", "a".repeat(43))));
        assert!(!parsed.verify_verifier(&"a".repeat(42)));
        assert!(!parsed.verify_verifier(&"a".repeat(129)));
    }
}
