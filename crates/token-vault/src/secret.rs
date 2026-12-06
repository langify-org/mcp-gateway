use std::fmt;
use std::fs::File;
use std::io::Read;
use std::marker::PhantomData;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::spec::SecretPath;

pub(crate) const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;
/// Operator session lifetime. Deliberately short: the UI is used episodically (connect,
/// re-login, revoke) and browsers send the session cookie to every service on the same
/// host regardless of port, so a long-lived cookie is a long-lived leak window.
pub const SESSION_TTL_SECS: u64 = 12 * 3600;

#[derive(Debug, thiserror::Error)]
pub(crate) enum SecretError {
    #[error("failed to read secret file '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("secret file '{0}' is empty")]
    Empty(PathBuf),
    #[error("secret file '{0}' exceeds 64 KiB")]
    TooLarge(PathBuf),
    #[error("secret file '{0}' is not valid UTF-8")]
    InvalidUtf8(PathBuf),
    #[error("relative secret path '{0}' must not contain '..' when CREDENTIALS_DIRECTORY is set")]
    ParentTraversal(PathBuf),
    #[error("invalid vault key (expected 32 raw bytes, 64 hex, or 43/44 base64 chars)")]
    InvalidVaultKey,
    #[error("CSPRNG failure: {0}")]
    Rng(String),
}

pub(crate) trait SecretKind {}
macro_rules! secret_kinds {
    ($($k:ident),*) => { $(pub(crate) struct $k; impl SecretKind for $k {})* };
}
// Note: `OAuthClient` is strictly the upstream OAuth confidential client_secret.
secret_kinds!(Access, Refresh, OAuthClient, Static, Pkce, Operator);

/// Capability token gating every plaintext secret read for auditability.
pub(crate) struct ExposeWitness(());
impl ExposeWitness {
    pub(crate) fn for_wire() -> Self {
        Self(())
    }
    pub(crate) fn for_vault() -> Self {
        Self(())
    }
    pub(crate) fn for_pkce() -> Self {
        Self(())
    }
}

/// Phantom-indexed, non-Clone, zeroize-on-drop secret string.
pub(crate) struct Secret<K: SecretKind>(Zeroizing<String>, PhantomData<fn() -> K>);
impl<K: SecretKind> Secret<K> {
    pub(crate) fn new(val: impl Into<Zeroizing<String>>) -> Self {
        Self(val.into(), PhantomData)
    }
    pub(crate) fn expose(&self, _: ExposeWitness) -> &str {
        self.0.as_str()
    }
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}
impl<K: SecretKind> fmt::Debug for Secret<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// 32-byte XChaCha20-Poly1305 vault key (`!Clone`, zeroize-on-drop).
pub(crate) struct VaultKey(Zeroizing<[u8; 32]>);
impl VaultKey {
    pub(crate) fn expose(&self, _: ExposeWitness) -> &[u8; 32] {
        &self.0
    }
}
impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

pub(crate) fn parse_vault_key(raw: &[u8]) -> Result<VaultKey, SecretError> {
    if raw.len() == 32 {
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(raw);
        return Ok(VaultKey(key));
    }
    let trimmed = std::str::from_utf8(raw)
        .map_err(|_| SecretError::InvalidVaultKey)?
        .trim_end_matches(['\r', '\n']);
    if trimmed.len() == 64 {
        return Ok(VaultKey(Zeroizing::new(hex_decode_32(trimmed)?)));
    }
    if matches!(trimmed.len(), 43 | 44) {
        let decoded = URL_SAFE_NO_PAD
            .decode(trimmed)
            .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
            .or_else(|_| URL_SAFE.decode(trimmed))
            .or_else(|_| STANDARD.decode(trimmed))
            .map(Zeroizing::new)
            .map_err(|_| SecretError::InvalidVaultKey)?;
        if decoded.len() == 32 {
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(&decoded);
            return Ok(VaultKey(key));
        }
    }
    Err(SecretError::InvalidVaultKey)
}

pub(crate) fn read_secret_file(
    path: &SecretPath,
    creds_dir: Option<&Path>,
) -> Result<Zeroizing<Vec<u8>>, SecretError> {
    if creds_dir.is_some()
        && path.as_path().is_relative()
        && path
            .as_path()
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(SecretError::ParentTraversal(path.as_path().to_path_buf()));
    }
    let resolved = path.resolve(creds_dir);
    let io_err = |source| SecretError::Io {
        path: resolved.clone(),
        source,
    };
    let mut buf = Zeroizing::new(Vec::new());
    File::open(&resolved)
        .map_err(io_err)?
        .take(MAX_SECRET_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(io_err)?;
    if buf.len() as u64 > MAX_SECRET_FILE_BYTES {
        return Err(SecretError::TooLarge(resolved));
    }
    if buf.is_empty() {
        return Err(SecretError::Empty(resolved));
    }
    Ok(buf)
}

pub(crate) fn read_secret_text(
    path: &SecretPath,
    creds_dir: Option<&Path>,
) -> Result<Zeroizing<String>, SecretError> {
    let resolved = path.resolve(creds_dir);
    let bytes = read_secret_file(path, creds_dir)?;
    let s = std::str::from_utf8(&bytes).map_err(|_| SecretError::InvalidUtf8(resolved.clone()))?;
    let text = Zeroizing::new(s.trim_end_matches(['\r', '\n']).to_owned());
    if text.is_empty() {
        return Err(SecretError::Empty(resolved));
    }
    Ok(text)
}

pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N], SecretError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| SecretError::Rng(e.to_string()))?;
    Ok(buf)
}

pub(crate) fn random_urlsafe(n_bytes: usize) -> Result<String, SecretError> {
    let mut buf = Zeroizing::new(vec![0u8; n_bytes]);
    getrandom::fill(&mut buf).map_err(|e| SecretError::Rng(e.to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(&*buf))
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn hex_decode_32(s: &str) -> Result<[u8; 32], SecretError> {
    if s.len() != 64 {
        return Err(SecretError::InvalidVaultKey);
    }
    let nib = |b: u8| match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(SecretError::InvalidVaultKey),
    };
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
        *slot = (nib(pair[0])? << 4) | nib(pair[1])?;
    }
    Ok(out)
}

/// RFC 2104 HMAC-SHA256 over `sha2::Sha256`.
pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let (mut ipad, mut opad) = (Zeroizing::new([0x36u8; 64]), Zeroizing::new([0x5cu8; 64]));
    for i in 0..64 {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }
    let inner = Sha256::new()
        .chain_update(ipad.as_slice())
        .chain_update(msg)
        .finalize();
    Sha256::new()
        .chain_update(opad.as_slice())
        .chain_update(inner)
        .finalize()
        .into()
}

pub(crate) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Boot-salted, constant-time single-token verifier solely for operator authentication.
pub(crate) struct OperatorVerifier {
    salt: Zeroizing<[u8; 32]>,
    digest: [u8; 32],
}

impl OperatorVerifier {
    pub(crate) fn new(token: &[u8]) -> Result<Self, SecretError> {
        let salt = Zeroizing::new(random_bytes::<32>()?);
        let digest = hmac_sha256(&*salt, token);
        Ok(Self { salt, digest })
    }
    pub(crate) fn verify(&self, candidate: &[u8]) -> bool {
        let cand = hmac_sha256(&*self.salt, candidate);
        ct_eq_bytes(&self.digest, &cand)
    }
}

/// Operator token verifier and vault-backed revocable HMAC session gate.
///
/// There is deliberately no failure limiter. One that keeps verifying while it rejects
/// slows no guess down; one that stops verifying lets any anonymous peer lock the operator
/// out. Guessing resistance is therefore the entropy of the operator token alone.
pub(crate) struct AuthGate {
    verifier: Option<OperatorVerifier>,
    session_key: Zeroizing<[u8; 32]>,
    session_epoch: AtomicU64,
}

impl AuthGate {
    pub(crate) fn new(
        verifier: Option<OperatorVerifier>,
        session_key: [u8; 32],
        epoch: u64,
    ) -> Self {
        Self {
            verifier,
            session_key: Zeroizing::new(session_key),
            session_epoch: AtomicU64::new(epoch),
        }
    }
    pub(crate) fn is_unauthenticated(&self) -> bool {
        self.verifier.is_none()
    }
    /// Constant-time operator token check (always `true` in unauthenticated loopback mode).
    pub(crate) fn verify_operator(&self, candidate: &str) -> bool {
        self.verifier
            .as_ref()
            .is_none_or(|v| v.verify(candidate.as_bytes()))
    }
    pub(crate) fn mint_session(&self, now_unix: u64) -> String {
        let epoch = self.session_epoch.load(Ordering::Acquire);
        let payload = format!("v1.{epoch}.{}", now_unix.saturating_add(SESSION_TTL_SECS));
        let sig = URL_SAFE_NO_PAD.encode(hmac_sha256(&*self.session_key, payload.as_bytes()));
        format!("{payload}.{sig}")
    }
    pub(crate) fn verify_session(&self, cookie: &str, now_unix: u64) -> bool {
        let mut p = cookie.split('.');
        let (Some("v1"), Some(ep), Some(exp), Some(sig_s), None) =
            (p.next(), p.next(), p.next(), p.next(), p.next())
        else {
            return false;
        };
        let (Ok(epoch), Ok(exp_unix)) = (ep.parse::<u64>(), exp.parse::<u64>()) else {
            return false;
        };
        // The lifetime bound is checked here as well as at minting, so no cookie — including
        // one minted under an earlier, longer TTL — outlives `SESSION_TTL_SECS` from now.
        let live = now_unix < exp_unix && exp_unix - now_unix <= SESSION_TTL_SECS;
        if epoch != self.session_epoch.load(Ordering::Acquire) || !live {
            return false;
        }
        let Ok(sig) = URL_SAFE_NO_PAD.decode(sig_s) else {
            return false;
        };
        sig.len() == 32
            && ct_eq_bytes(
                &sig,
                &hmac_sha256(&*self.session_key, format!("v1.{ep}.{exp}").as_bytes()),
            )
    }
    pub(crate) fn set_session_epoch(&self, epoch: u64) {
        self.session_epoch.fetch_max(epoch, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_redacts_debug_and_parses_all_vault_key_formats() {
        let s: Secret<Access> = Secret::new("top-secret".to_owned());
        assert_eq!(format!("{s:?}"), "[redacted]");
        assert_eq!(s.expose(ExposeWitness::for_wire()), "top-secret");

        let raw = [0x42u8; 32];
        assert_eq!(
            parse_vault_key(&raw)
                .unwrap()
                .expose(ExposeWitness::for_vault()),
            &raw
        );
        for encoded in [
            format!("{}\n", hex_encode(&raw)),
            format!("{}\r\n", URL_SAFE_NO_PAD.encode(raw)),
            STANDARD.encode(raw),
        ] {
            assert_eq!(
                parse_vault_key(encoded.as_bytes())
                    .unwrap()
                    .expose(ExposeWitness::for_vault()),
                &raw
            );
        }
        assert!(parse_vault_key(b"too-short").is_err());
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_test_vector_2() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_encode(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn operator_verifier_matches_exact_token_only() {
        let v = OperatorVerifier::new(b"operator-token-000000000000000000").unwrap();
        assert!(v.verify(b"operator-token-000000000000000000"));
        assert!(!v.verify(b"operator-token-000000000000000001"));
        assert!(!v.verify(b"wrong"));
    }

    #[test]
    fn auth_gate_verifies_operator_token_and_never_locks_out() {
        let valid_tok = "operator-secret-token-32-bytes-minimum-ok";
        let gate = AuthGate::new(
            Some(OperatorVerifier::new(valid_tok.as_bytes()).unwrap()),
            [0x11u8; 32],
            1,
        );
        for _ in 0..100 {
            assert!(!gate.verify_operator("wrong"));
        }
        assert!(gate.verify_operator(valid_tok));
        assert!(!gate.is_unauthenticated());

        let open = AuthGate::new(None, [0x11u8; 32], 1);
        assert!(open.is_unauthenticated() && open.verify_operator("anything"));
    }

    #[test]
    fn auth_gate_session_mint_verify_expiry_and_epoch_logout() {
        let gate = AuthGate::new(None, [0x22u8; 32], 3);
        let now = 1_750_000_000u64;
        let cookie = gate.mint_session(now);
        assert!(cookie.starts_with("v1.3."));
        assert!(gate.verify_session(&cookie, now));
        assert!(gate.verify_session(&cookie, now + SESSION_TTL_SECS - 1));
        assert!(!gate.verify_session(&cookie, now + SESSION_TTL_SECS));
        assert!(!gate.verify_session(&format!("{cookie}x"), now));
        assert!(!gate.verify_session(&cookie, now - 1));
        assert!(gate.verify_session(&gate.mint_session(now + 60), now + 60));
        assert!(!gate.verify_session(&gate.mint_session(now + 60), now));

        let parts: Vec<&str> = cookie.split('.').collect();
        assert_eq!(parts.len(), 4);
        for bad in [
            format!("v1.+{}.{}.{}", parts[1], parts[2], parts[3]),
            format!("v1.0{}.{}.{}", parts[1], parts[2], parts[3]),
            format!("v1.{}.+{}.{}", parts[1], parts[2], parts[3]),
            format!("v1.{}.0{}.{}", parts[1], parts[2], parts[3]),
        ] {
            assert!(
                !gate.verify_session(&bad, now),
                "non-canonical cookie should fail: {bad}"
            );
        }

        gate.set_session_epoch(4);
        gate.set_session_epoch(2);
        assert!(!gate.verify_session(&cookie, now));
        let next_cookie = gate.mint_session(now);
        assert!(next_cookie.starts_with("v1.4."));
        assert!(gate.verify_session(&next_cookie, now));
    }

    #[test]
    fn read_secret_file_enforces_size_cap_non_empty_and_utf8() {
        let tmp = tempfile::tempdir().unwrap();
        let empty = tmp.path().join("empty");
        std::fs::write(&empty, b"").unwrap();
        assert!(matches!(
            read_secret_file(&SecretPath::new(&empty), None),
            Err(SecretError::Empty(_))
        ));

        let big = tmp.path().join("big");
        std::fs::write(&big, vec![b'x'; MAX_SECRET_FILE_BYTES as usize + 1]).unwrap();
        assert!(matches!(
            read_secret_file(&SecretPath::new(&big), None),
            Err(SecretError::TooLarge(_))
        ));

        let bad_utf8 = tmp.path().join("bin");
        std::fs::write(&bad_utf8, [0xff, 0xfe]).unwrap();
        assert!(matches!(
            read_secret_text(&SecretPath::new(&bad_utf8), None),
            Err(SecretError::InvalidUtf8(_))
        ));

        let crlf = tmp.path().join("tok");
        std::fs::write(&crlf, "secret-value\r\n").unwrap();
        assert_eq!(
            read_secret_text(&SecretPath::new("tok"), Some(tmp.path()))
                .unwrap()
                .as_str(),
            "secret-value"
        );
    }

    #[test]
    fn read_secret_file_rejects_relative_parent_traversal_with_creds_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let creds = tmp.path().join("creds");
        std::fs::create_dir(&creds).unwrap();
        let outside = tmp.path().join("outside");
        std::fs::write(&outside, "escaped-secret\n").unwrap();

        for bad in ["../outside", "sub/../../outside", ".."] {
            assert!(
                matches!(
                    read_secret_file(&SecretPath::new(bad), Some(&creds)),
                    Err(SecretError::ParentTraversal(_))
                ),
                "expected ParentTraversal for {bad}"
            );
            assert!(
                matches!(
                    read_secret_text(&SecretPath::new(bad), Some(&creds)),
                    Err(SecretError::ParentTraversal(_))
                ),
                "expected ParentTraversal via read_secret_text for {bad}"
            );
        }

        // Absolute paths remain allowed even when creds_dir is set.
        assert_eq!(
            read_secret_text(&SecretPath::new(&outside), Some(&creds))
                .unwrap()
                .as_str(),
            "escaped-secret"
        );
    }
}
