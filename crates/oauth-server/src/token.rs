use std::marker::PhantomData;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::refined::{CanonicalResource, ClientId};
use crate::secret::{ExposeWitness, SigningKey, ct_eq_bytes, hmac_sha256};

pub(crate) const AT_TAG: &str = "mg_at_v1";
pub(crate) const RT_TAG: &str = "mg_rt_v1";
const MAX_WIRE_TOKEN_BYTES: usize = 4096;

const fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

// Compile-time witness for Theorem O4: AT and RT domain tags are strictly distinct and non-empty.
const _: () = {
    assert!(!AT_TAG.is_empty());
    assert!(!RT_TAG.is_empty());
    assert!(!bytes_eq(AT_TAG.as_bytes(), RT_TAG.as_bytes()));
};

/// Domain-separation phantom marker trait for stateless HMAC tokens (Theorem O4).
pub(crate) trait TokenKind: Sized {
    const TAG: &'static str;
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct AccessTokenKind;
impl TokenKind for AccessTokenKind {
    const TAG: &'static str = AT_TAG;
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RefreshTokenKind;
impl TokenKind for RefreshTokenKind {
    const TAG: &'static str = RT_TAG;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenVerifyError {
    Malformed,
    WrongDomain,
    BadSignature,
    Expired,
    LifetimeExceedsLimit,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePayload {
    cid: ClientId,
    aud: CanonicalResource,
    exp: u64,
    iat: u64,
}

/// Verified token claims statically indexed by [`TokenKind`] (`AccessTokenKind` vs
/// `RefreshTokenKind`) so AT and RT claims can never be confused (Theorem O4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedToken<K: TokenKind> {
    pub(crate) cid: ClientId,
    pub(crate) aud: CanonicalResource,
    pub(crate) exp: u64,
    pub(crate) iat: u64,
    _kind: PhantomData<fn() -> K>,
}

/// Mints a domain-separated HMAC-SHA256 token `<tag>.<b64url(json)>.<b64url(hmac)>`.
/// The domain tag `<tag>` is included in the HMAC input (`"{tag}.{payload_b64}"`).
pub(crate) fn mint<K: TokenKind>(
    key: &SigningKey,
    cid: &ClientId,
    aud: &CanonicalResource,
    now_unix: u64,
    ttl_secs: u64,
) -> Zeroizing<String> {
    let payload = WirePayload {
        cid: cid.clone(),
        aud: aud.clone(),
        exp: now_unix.saturating_add(ttl_secs),
        iat: now_unix,
    };
    let json = serde_json::to_vec(&payload).expect("WirePayload serialization is infallible");
    let payload_b64 = URL_SAFE_NO_PAD.encode(&json);
    let signing_input = format!("{}.{payload_b64}", K::TAG);
    let mac = hmac_sha256(
        key.expose(ExposeWitness::for_hmac()),
        signing_input.as_bytes(),
    );
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac);
    Zeroizing::new(format!("{signing_input}.{sig_b64}"))
}

/// Verifies a domain-separated token in strict order:
/// 1. Wire syntax & exact 3 segments
/// 2. Domain tag equality (`K::TAG`)
/// 3. Constant-time HMAC-SHA256 verification BEFORE JSON parsing
/// 4. Strict JSON decode (`deny_unknown_fields`)
/// 5. Time bounds (`iat <= exp`, `now < exp`, `exp - iat <= max_ttl_secs`)
pub(crate) fn verify<K: TokenKind>(
    key: &SigningKey,
    raw: &str,
    now_unix: u64,
    max_ttl_secs: u64,
) -> Result<VerifiedToken<K>, TokenVerifyError> {
    if raw.len() > MAX_WIRE_TOKEN_BYTES
        || raw
            .bytes()
            .any(|b| b < 0x21 || b == 0x7f || b.is_ascii_whitespace())
    {
        return Err(TokenVerifyError::Malformed);
    }
    let mut parts = raw.split('.');
    let (Some(tag), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(TokenVerifyError::Malformed);
    };
    if payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(TokenVerifyError::Malformed);
    }
    if tag != K::TAG {
        return Err(TokenVerifyError::WrongDomain);
    }
    let sig = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| TokenVerifyError::Malformed)?;
    if sig.len() != 32 {
        return Err(TokenVerifyError::Malformed);
    }
    let signing_input = format!("{tag}.{payload_b64}");
    let expected_mac = hmac_sha256(
        key.expose(ExposeWitness::for_hmac()),
        signing_input.as_bytes(),
    );
    if !ct_eq_bytes(&sig, &expected_mac) {
        return Err(TokenVerifyError::BadSignature);
    }
    let json = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| TokenVerifyError::Malformed)?;
    let payload: WirePayload =
        serde_json::from_slice(&json).map_err(|_| TokenVerifyError::Malformed)?;

    if payload.iat > payload.exp {
        return Err(TokenVerifyError::Malformed);
    }
    if now_unix >= payload.exp {
        return Err(TokenVerifyError::Expired);
    }
    if payload.exp - payload.iat > max_ttl_secs {
        return Err(TokenVerifyError::LifetimeExceedsLimit);
    }

    Ok(VerifiedToken {
        cid: payload.cid,
        aud: payload.aud,
        exp: payload.exp,
        iat: payload.iat,
        _kind: PhantomData,
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::str::FromStr;

    use super::*;

    fn test_key(byte: u8) -> SigningKey {
        SigningKey::from_bytes(Zeroizing::new(vec![byte; 32]), Path::new("test.key")).unwrap()
    }

    #[test]
    fn token_domain_separation_and_tamper_resistance() {
        let key = test_key(0x5a);
        let cid = ClientId::from_str("my-mcp-client").unwrap();
        let aud = CanonicalResource::parse("https://mcp.example.com/mcp").unwrap();
        let now = 1_750_000_000;

        let at = mint::<AccessTokenKind>(&key, &cid, &aud, now, 3600);
        let rt = mint::<RefreshTokenKind>(&key, &cid, &aud, now, 86_400);

        assert!(at.starts_with("mg_at_v1."));
        assert!(rt.starts_with("mg_rt_v1."));

        // Valid verification into distinct nominal types
        let at_claims: VerifiedToken<AccessTokenKind> =
            verify::<AccessTokenKind>(&key, &at, now, 3600).unwrap();
        let rt_claims: VerifiedToken<RefreshTokenKind> =
            verify::<RefreshTokenKind>(&key, &rt, now, 86_400).unwrap();
        assert_eq!(at_claims.cid, cid);
        assert_eq!(at_claims.aud, aud);
        assert_eq!(at_claims.exp, now + 3600);
        assert_eq!(rt_claims.exp, now + 86_400);

        // Cross-presentation MUST fail (O4)
        assert_eq!(
            verify::<AccessTokenKind>(&key, &rt, now, 86_400),
            Err(TokenVerifyError::WrongDomain)
        );
        assert_eq!(
            verify::<RefreshTokenKind>(&key, &at, now, 86_400),
            Err(TokenVerifyError::WrongDomain)
        );

        // Tag-swap attack (replacing mg_rt_v1 prefix with mg_at_v1 keeping payload+sig) MUST fail MAC!
        let swapped = rt.replacen("mg_rt_v1.", "mg_at_v1.", 1);
        assert_eq!(
            verify::<AccessTokenKind>(&key, &swapped, now, 86_400),
            Err(TokenVerifyError::BadSignature)
        );

        // Key rotation invalidates all tokens
        let rotated_key = test_key(0x99);
        assert_eq!(
            verify::<AccessTokenKind>(&rotated_key, &at, now, 3600),
            Err(TokenVerifyError::BadSignature)
        );

        // Expiry boundary & TTL tightening
        assert!(verify::<AccessTokenKind>(&key, &at, now + 3599, 3600).is_ok());
        assert_eq!(
            verify::<AccessTokenKind>(&key, &at, now + 3600, 3600),
            Err(TokenVerifyError::Expired)
        );
        assert_eq!(
            verify::<AccessTokenKind>(&key, &at, now, 1800),
            Err(TokenVerifyError::LifetimeExceedsLimit)
        );

        // Bit-flip in payload or signature fails MAC
        let parts: Vec<&str> = at.split('.').collect();
        let mut flipped_sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        flipped_sig[0] ^= 0x01;
        let bad_sig_tok = format!(
            "{}.{}.{}",
            parts[0],
            parts[1],
            URL_SAFE_NO_PAD.encode(flipped_sig)
        );
        assert_eq!(
            verify::<AccessTokenKind>(&key, &bad_sig_tok, now, 3600),
            Err(TokenVerifyError::BadSignature)
        );

        // Unknown fields in JSON rejected even with valid signature
        let bad_json = r#"{"cid":"my-mcp-client","aud":"https://mcp.example.com/mcp","exp":1750003600,"iat":1750000000,"admin":true}"#;
        let bad_b64 = URL_SAFE_NO_PAD.encode(bad_json.as_bytes());
        let bad_input = format!("mg_at_v1.{bad_b64}");
        let bad_mac = URL_SAFE_NO_PAD.encode(hmac_sha256(
            key.expose(ExposeWitness::for_hmac()),
            bad_input.as_bytes(),
        ));
        assert_eq!(
            verify::<AccessTokenKind>(&key, &format!("{bad_input}.{bad_mac}"), now, 3600),
            Err(TokenVerifyError::Malformed)
        );

        // Structural fuzz: extra dot, missing segment, whitespace
        let at_str = at.as_str();
        for bad in [
            format!("{at_str}."),
            format!(" {at_str}"),
            format!("{at_str}\n"),
            "mg_at_v1.onlytwo".to_owned(),
            "mg_at_v1..abc".to_owned(),
        ] {
            assert!(verify::<AccessTokenKind>(&key, &bad, now, 3600).is_err());
        }
    }
}
