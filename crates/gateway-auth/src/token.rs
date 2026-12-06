//! Stateless Token v2 (`mg_at_v2` / `mg_rt_v2`) and operator UI session cookies (`v2`)
//! backed by HKDF-SHA256 derived subkeys with optional `previous_signing_key` rotation (`pub(crate)`).

use std::marker::PhantomData;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use gateway_core::{ClientId, EndpointName, GrantId, UnixSecs};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::capability::SessionCookieValue;
use crate::crypto::{DerivedKeySet, ct_eq_bytes, hmac_sha256};
use crate::uri::CanonicalResource;

pub(crate) const AT_TAG: &str = "mg_at_v2";
pub(crate) const RT_TAG: &str = "mg_rt_v2";
pub(crate) const SESSION_TAG: &str = "v2";
/// Operator UI session cookie lifetime (12 hours, §3 / §5.4).
pub const SESSION_TTL_SECS: u64 = 12 * 3_600;

const MAX_WIRE_TOKEN_BYTES: usize = 4096;
const MAX_SESSION_COOKIE_BYTES: usize = 256;

/// Phantom marker trait pairing each token type with its wire tag AND distinct HKDF subkey.
pub(crate) trait TokenKind: Sized {
    const TAG: &'static str;
    fn subkey(keys: &DerivedKeySet) -> &[u8; 32];
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct AccessTokenKind;

impl TokenKind for AccessTokenKind {
    const TAG: &'static str = AT_TAG;
    fn subkey(keys: &DerivedKeySet) -> &[u8; 32] {
        keys.k_at()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RefreshTokenKind;

impl TokenKind for RefreshTokenKind {
    const TAG: &'static str = RT_TAG;
    fn subkey(keys: &DerivedKeySet) -> &[u8; 32] {
        keys.k_rt()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenVerifyError {
    Malformed,
    WrongDomain,
    BadSignature,
    Expired,
    GrantLifetimeExceeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionVerifyError {
    Disabled,
    Malformed,
    BadSignature,
    Expired,
    Revoked,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePayloadV2 {
    cid: ClientId,
    ep: EndpointName,
    aud: String,
    #[serde(rename = "gen")]
    generation: u64,
    gid: GrantId,
    iat: u64,
    orig_iat: u64,
    exp: u64,
}

pub(crate) struct TokenMintParams<'a> {
    pub(crate) cid: &'a ClientId,
    pub(crate) ep: &'a EndpointName,
    pub(crate) aud: &'a CanonicalResource,
    pub(crate) generation: u64,
    pub(crate) gid: &'a GrantId,
    pub(crate) iat: UnixSecs,
    pub(crate) orig_iat: UnixSecs,
    pub(crate) exp: UnixSecs,
}

/// Verified Token v2 claims indexed by [`TokenKind`] (`AccessTokenKind` vs `RefreshTokenKind`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedToken<K: TokenKind> {
    pub(crate) cid: ClientId,
    pub(crate) ep: EndpointName,
    pub(crate) aud: CanonicalResource,
    pub(crate) generation: u64,
    pub(crate) gid: GrantId,
    pub(crate) iat: UnixSecs,
    pub(crate) orig_iat: UnixSecs,
    pub(crate) exp: UnixSecs,
    _kind: PhantomData<fn() -> K>,
}

/// Mints a Token v2 (`<tag>.<b64url(json)>.<b64url(hmac)>`), ALWAYS signing with `primary`.
pub(crate) fn mint<K: TokenKind>(
    primary: &DerivedKeySet,
    params: TokenMintParams<'_>,
) -> Zeroizing<String> {
    let payload = WirePayloadV2 {
        cid: params.cid.clone(),
        ep: params.ep.clone(),
        aud: params.aud.as_str().to_owned(),
        generation: params.generation,
        gid: params.gid.clone(),
        iat: params.iat.as_u64(),
        orig_iat: params.orig_iat.as_u64(),
        exp: params.exp.as_u64(),
    };
    let json = serde_json::to_vec(&payload).expect("WirePayloadV2 serialization is infallible");
    let payload_b64 = URL_SAFE_NO_PAD.encode(&json);
    let signing_input = format!("{}.{payload_b64}", K::TAG);
    let mac = hmac_sha256(K::subkey(primary), signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac);
    Zeroizing::new(format!("{signing_input}.{sig_b64}"))
}

/// Verifies a Token v2 in strict fail-closed order (§5.4):
/// 1. Wire syntax & exact 3 segments
/// 2. Domain tag equality (`K::TAG`)
/// 3. Constant-time HMAC-SHA256 verification (primary key, plus optional `previous` key)
///    strictly BEFORE JSON parsing
/// 4. Strict JSON decode (`deny_unknown_fields`) & exact canonical `aud` verification
/// 5. Time checks: `orig_iat <= iat <= exp`, `now < exp`,
///    `exp <= orig_iat.saturating_add(max_grant_lifetime_secs)`
///    (shrinking per-token AT/RT TTLs never invalidates already-issued valid tokens).
pub(crate) fn verify<K: TokenKind>(
    primary: &DerivedKeySet,
    previous: Option<&DerivedKeySet>,
    raw: &str,
    now: UnixSecs,
    max_grant_lifetime_secs: u64,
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
    let primary_mac = hmac_sha256(K::subkey(primary), signing_input.as_bytes());
    let mut mac_ok = ct_eq_bytes(&sig, &primary_mac);
    if let Some(prev) = previous {
        let prev_mac = hmac_sha256(K::subkey(prev), signing_input.as_bytes());
        mac_ok |= ct_eq_bytes(&sig, &prev_mac);
    }
    if !mac_ok {
        return Err(TokenVerifyError::BadSignature);
    }

    let json = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| TokenVerifyError::Malformed)?;
    let payload: WirePayloadV2 =
        serde_json::from_slice(&json).map_err(|_| TokenVerifyError::Malformed)?;

    let aud = CanonicalResource::parse(&payload.aud).map_err(|_| TokenVerifyError::Malformed)?;
    if aud.as_str() != payload.aud {
        return Err(TokenVerifyError::Malformed);
    }

    if payload.orig_iat > payload.iat || payload.iat > payload.exp {
        return Err(TokenVerifyError::Malformed);
    }
    if now.as_u64() >= payload.exp {
        return Err(TokenVerifyError::Expired);
    }
    if payload.exp > payload.orig_iat.saturating_add(max_grant_lifetime_secs) {
        return Err(TokenVerifyError::GrantLifetimeExceeded);
    }

    Ok(VerifiedToken {
        cid: payload.cid,
        ep: payload.ep,
        aud,
        generation: payload.generation,
        gid: payload.gid,
        iat: UnixSecs::new(payload.iat),
        orig_iat: UnixSecs::new(payload.orig_iat),
        exp: UnixSecs::new(payload.exp),
        _kind: PhantomData,
    })
}

/// Mints an operator UI session cookie `v2.<admin_epoch>.<exp>.<sig>` signed with primary `k_ui`.
pub(crate) fn mint_ui_session(
    primary: &DerivedKeySet,
    admin_epoch: u64,
    now: UnixSecs,
) -> Option<SessionCookieValue> {
    let k_ui = primary.k_ui()?;
    let exp = now.saturating_add(SESSION_TTL_SECS);
    let signing_input = format!("{SESSION_TAG}.{admin_epoch}.{}", exp.as_u64());
    let mac = hmac_sha256(k_ui, signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac);
    Some(SessionCookieValue::new(
        Zeroizing::new(format!("{signing_input}.{sig_b64}")),
        exp,
        SESSION_TTL_SECS,
    ))
}

/// Verifies an operator UI session cookie `v2.<admin_epoch>.<exp>.<sig>` in constant time
/// (primary or optional previous `k_ui`), checking `now < exp` AND `cookie_epoch >= min_admin_epoch`.
pub(crate) fn verify_ui_session(
    primary: &DerivedKeySet,
    previous: Option<&DerivedKeySet>,
    cookie: &str,
    min_admin_epoch: u64,
    now: UnixSecs,
) -> Result<(), SessionVerifyError> {
    let Some(primary_k_ui) = primary.k_ui() else {
        return Err(SessionVerifyError::Disabled);
    };

    if cookie.len() > MAX_SESSION_COOKIE_BYTES
        || cookie
            .bytes()
            .any(|b| b < 0x21 || b == 0x7f || b.is_ascii_whitespace())
    {
        return Err(SessionVerifyError::Malformed);
    }

    let mut parts = cookie.split('.');
    let (Some(tag), Some(epoch_str), Some(exp_str), Some(sig_b64), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(SessionVerifyError::Malformed);
    };
    if tag != SESSION_TAG || epoch_str.is_empty() || exp_str.is_empty() || sig_b64.is_empty() {
        return Err(SessionVerifyError::Malformed);
    }

    let sig = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| SessionVerifyError::Malformed)?;
    if sig.len() != 32 {
        return Err(SessionVerifyError::Malformed);
    }

    let signing_input = format!("{tag}.{epoch_str}.{exp_str}");
    let primary_mac = hmac_sha256(primary_k_ui, signing_input.as_bytes());
    let mut mac_ok = ct_eq_bytes(&sig, &primary_mac);
    if let Some(prev_k_ui) = previous.and_then(DerivedKeySet::k_ui) {
        let prev_mac = hmac_sha256(prev_k_ui, signing_input.as_bytes());
        mac_ok |= ct_eq_bytes(&sig, &prev_mac);
    }
    if !mac_ok {
        return Err(SessionVerifyError::BadSignature);
    }

    let cookie_epoch = UnixSecs::parse_decimal(epoch_str)
        .map_err(|_| SessionVerifyError::Malformed)?
        .as_u64();
    let exp = UnixSecs::parse_decimal(exp_str).map_err(|_| SessionVerifyError::Malformed)?;

    if now >= exp {
        return Err(SessionVerifyError::Expired);
    }
    if cookie_epoch < min_admin_epoch {
        return Err(SessionVerifyError::Revoked);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::derive_operator_salt;

    fn keys(seed: u8, op_tok: Option<&[u8]>) -> DerivedKeySet {
        let salt = op_tok.map(derive_operator_salt);
        DerivedKeySet::derive(&[seed; 32], salt.as_deref())
    }

    #[test]
    fn token_v2_domain_separation_rotation_and_time_invariants() {
        let k1 = keys(0x11, Some(b"operator-token-0123456789012345678901"));
        let k2 = keys(0x22, Some(b"operator-token-0123456789012345678901"));
        let cid = ClientId::parse("assistant").unwrap();
        let ep = EndpointName::parse("work").unwrap();
        let aud = CanonicalResource::parse("https://mcp.example.com/work").unwrap();
        let gid = GrantId::from_bytes([0xab; 16]);
        let now = UnixSecs::new(1_750_000_000);
        let max_life = 90 * 86_400;

        let at = mint::<AccessTokenKind>(
            &k1,
            TokenMintParams {
                cid: &cid,
                ep: &ep,
                aud: &aud,
                generation: 2,
                gid: &gid,
                iat: now,
                orig_iat: now,
                exp: now.saturating_add(3600),
            },
        );
        let rt = mint::<RefreshTokenKind>(
            &k1,
            TokenMintParams {
                cid: &cid,
                ep: &ep,
                aud: &aud,
                generation: 2,
                gid: &gid,
                iat: now,
                orig_iat: now,
                exp: now.saturating_add(86_400),
            },
        );

        assert!(at.starts_with("mg_at_v2."));
        assert!(rt.starts_with("mg_rt_v2."));

        // Valid verification with k1
        let at_c = verify::<AccessTokenKind>(&k1, None, &at, now, max_life).unwrap();
        assert_eq!(at_c.cid, cid);
        assert_eq!(at_c.ep, ep);
        assert_eq!(at_c.aud, aud);
        assert_eq!(at_c.generation, 2);
        assert_eq!(at_c.gid, gid);
        assert_eq!(at_c.orig_iat, now);

        // Cross-presentation fails WrongDomain
        assert_eq!(
            verify::<AccessTokenKind>(&k1, None, &rt, now, max_life),
            Err(TokenVerifyError::WrongDomain)
        );
        assert_eq!(
            verify::<RefreshTokenKind>(&k1, None, &at, now, max_life),
            Err(TokenVerifyError::WrongDomain)
        );

        // Tag-swap attack fails BadSignature (both tag AND distinct HKDF subkey differ!)
        let swapped = rt.replacen("mg_rt_v2.", "mg_at_v2.", 1);
        assert_eq!(
            verify::<AccessTokenKind>(&k1, None, &swapped, now, max_life),
            Err(TokenVerifyError::BadSignature)
        );

        // Rotation: primary=k2, previous=Some(k1) verifies k1 tokens, while k2 without previous rejects
        assert!(verify::<AccessTokenKind>(&k2, Some(&k1), &at, now, max_life).is_ok());
        assert!(verify::<RefreshTokenKind>(&k2, Some(&k1), &rt, now, max_life).is_ok());
        assert_eq!(
            verify::<AccessTokenKind>(&k2, None, &at, now, max_life),
            Err(TokenVerifyError::BadSignature)
        );

        // Expiry boundary & max grant lifetime cap
        assert!(
            verify::<AccessTokenKind>(&k1, None, &at, now.saturating_add(3599), max_life).is_ok()
        );
        assert_eq!(
            verify::<AccessTokenKind>(&k1, None, &at, now.saturating_add(3600), max_life),
            Err(TokenVerifyError::Expired)
        );
        assert_eq!(
            verify::<AccessTokenKind>(&k1, None, &at, now, 1800),
            Err(TokenVerifyError::GrantLifetimeExceeded)
        );

        // Unknown JSON field rejected even under a valid signature
        let bad_json = r#"{"cid":"assistant","ep":"work","aud":"https://mcp.example.com/work","gen":0,"gid":"abababababababababababababababab","iat":1750000000,"orig_iat":1750000000,"exp":1750003600,"extra":1}"#;
        let b64 = URL_SAFE_NO_PAD.encode(bad_json.as_bytes());
        let input = format!("mg_at_v2.{b64}");
        let sig = URL_SAFE_NO_PAD.encode(hmac_sha256(k1.k_at(), input.as_bytes()));
        assert_eq!(
            verify::<AccessTokenKind>(&k1, None, &format!("{input}.{sig}"), now, max_life),
            Err(TokenVerifyError::Malformed)
        );
    }

    #[test]
    fn ui_session_cookie_enforces_epoch_expiry_rotation_and_operator_salt() {
        let op1 = b"operator-token-1-01234567890123456789";
        let op2 = b"operator-token-2-01234567890123456789";
        let k1 = keys(0x11, Some(op1));
        let k2_same_op = keys(0x22, Some(op1));
        let k1_rotated_op = keys(0x11, Some(op2));
        let now = UnixSecs::new(1_750_000_000);

        let cookie = mint_ui_session(&k1, 3, now).unwrap();
        assert!(cookie.as_str().starts_with("v2.3."));

        // Valid at epoch <= 3 and before 12h expiry
        assert!(verify_ui_session(&k1, None, cookie.as_str(), 0, now).is_ok());
        assert!(
            verify_ui_session(
                &k1,
                None,
                cookie.as_str(),
                3,
                now.saturating_add(SESSION_TTL_SECS - 1)
            )
            .is_ok()
        );

        // Bumped admin_epoch immediately revokes cookie!
        assert_eq!(
            verify_ui_session(&k1, None, cookie.as_str(), 4, now),
            Err(SessionVerifyError::Revoked)
        );

        // Expired at now + 12h
        assert_eq!(
            verify_ui_session(
                &k1,
                None,
                cookie.as_str(),
                3,
                now.saturating_add(SESSION_TTL_SECS)
            ),
            Err(SessionVerifyError::Expired)
        );

        // Signing key rotation with previous_signing_key keeps UI session valid
        assert!(verify_ui_session(&k2_same_op, Some(&k1), cookie.as_str(), 3, now).is_ok());
        assert_eq!(
            verify_ui_session(&k2_same_op, None, cookie.as_str(), 3, now),
            Err(SessionVerifyError::BadSignature)
        );

        // Rotating operator_token invalidates UI sessions even with same signing_key (§2.3)
        assert_eq!(
            verify_ui_session(&k1_rotated_op, None, cookie.as_str(), 3, now),
            Err(SessionVerifyError::BadSignature)
        );

        // Leading-zero non-canonical decimal epoch is rejected even if signed
        let non_canon_input = format!("v2.03.{}", now.saturating_add(100).as_u64());
        let non_canon_sig =
            URL_SAFE_NO_PAD.encode(hmac_sha256(k1.k_ui().unwrap(), non_canon_input.as_bytes()));
        assert_eq!(
            verify_ui_session(
                &k1,
                None,
                &format!("{non_canon_input}.{non_canon_sig}"),
                0,
                now
            ),
            Err(SessionVerifyError::Malformed)
        );
    }
}
