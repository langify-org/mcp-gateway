use std::fmt;
use std::fs::File;
use std::io::Read;
use std::marker::PhantomData;
use std::path::{Component, Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::spec::SecretPath;

pub(crate) const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;
pub(crate) const MIN_SECRET_BYTES: usize = 32;

const _: () = {
    assert!(MIN_SECRET_BYTES == 32);
    assert!(MAX_SECRET_FILE_BYTES >= MIN_SECRET_BYTES as u64);
};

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
    #[error("secret file '{path}' is shorter than {min} bytes")]
    TooShort { path: PathBuf, min: usize },
    #[error("secret file '{0}' is not valid UTF-8")]
    InvalidUtf8(PathBuf),
    #[error("relative secret path '{0}' must not contain '..' when CREDENTIALS_DIRECTORY is set")]
    ParentTraversal(PathBuf),
    #[error("CSPRNG failure: {0}")]
    Rng(String),
    #[error("duplicate secret token detected")]
    DuplicateToken,
}

pub(crate) trait SecretKind {}
macro_rules! secret_kinds {
    ($($k:ident),*) => {
        $(
            pub(crate) struct $k;
            impl SecretKind for $k {}
        )*
    };
}
secret_kinds!(Approve, OAuthClient, StaticBearer);

/// Capability token gating every plaintext secret read inside `oauth-server` for auditability.
pub(crate) struct ExposeWitness(());
impl ExposeWitness {
    pub(crate) fn for_hmac() -> Self {
        Self(())
    }
    pub(crate) fn for_verifier() -> Self {
        Self(())
    }
}

/// Phantom-indexed, `!Clone`, zeroize-on-drop secret string.
pub(crate) struct Secret<K: SecretKind>(Zeroizing<String>, PhantomData<fn() -> K>);

impl<K: SecretKind> Secret<K> {
    pub(crate) fn new(val: impl Into<Zeroizing<String>>) -> Self {
        Self(val.into(), PhantomData)
    }
    pub(crate) fn expose(&self, _: ExposeWitness) -> &str {
        self.0.as_str()
    }
}

impl<K: SecretKind> fmt::Debug for Secret<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// HMAC-SHA256 signing key (`>= 32` bytes, `!Clone`, zeroize-on-drop).
pub(crate) struct SigningKey(Zeroizing<Vec<u8>>);

impl SigningKey {
    pub(crate) fn from_bytes(raw: Zeroizing<Vec<u8>>, path: &Path) -> Result<Self, SecretError> {
        if raw.len() < MIN_SECRET_BYTES {
            return Err(SecretError::TooShort {
                path: path.to_path_buf(),
                min: MIN_SECRET_BYTES,
            });
        }
        Ok(Self(raw))
    }
    pub(crate) fn expose(&self, _: ExposeWitness) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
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

/// Reads a UTF-8 secret file, strips trailing `\r`/`\n`, and enforces `>= 32` bytes.
pub(crate) fn read_secret_text_min(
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
    if text.len() < MIN_SECRET_BYTES {
        return Err(SecretError::TooShort {
            path: resolved,
            min: MIN_SECRET_BYTES,
        });
    }
    Ok(text)
}

/// Reads an HMAC signing key (raw binary or UTF-8 text with trailing `\r`/`\n` stripped),
/// enforcing `>= 32` bytes after trimming UTF-8 line endings.
pub(crate) fn read_signing_key(
    path: &SecretPath,
    creds_dir: Option<&Path>,
) -> Result<SigningKey, SecretError> {
    let resolved = path.resolve(creds_dir);
    let raw = read_secret_file(path, creds_dir)?;
    let key_bytes = match std::str::from_utf8(&raw) {
        Ok(s) => {
            let trimmed = s.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                return Err(SecretError::Empty(resolved));
            }
            Zeroizing::new(trimmed.as_bytes().to_vec())
        }
        Err(_) => raw,
    };
    SigningKey::from_bytes(key_bytes, &resolved)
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

/// RFC 2104 HMAC-SHA256 directly over `sha2::Sha256` (zero `hmac` crate dependency).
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

/// Boot-salted, constant-time verifier for a single secret (holds zero plaintext in RAM).
pub(crate) struct SingleVerifier {
    salt: Zeroizing<[u8; 32]>,
    digest: [u8; 32],
}

impl SingleVerifier {
    pub(crate) fn new(secret: &[u8]) -> Result<Self, SecretError> {
        let salt = Zeroizing::new(random_bytes::<32>()?);
        let digest = hmac_sha256(&*salt, secret);
        Ok(Self { salt, digest })
    }

    /// Creates a verifier backed by a fresh 256-bit random dummy secret so unknown-client
    /// lookups can still run an identical HMAC + constant-time compare path.
    pub(crate) fn dummy() -> Result<Self, SecretError> {
        let salt = Zeroizing::new(random_bytes::<32>()?);
        let digest = random_bytes::<32>()?;
        Ok(Self { salt, digest })
    }

    pub(crate) fn verify(&self, candidate: &[u8]) -> bool {
        let cand = hmac_sha256(&*self.salt, candidate);
        ct_eq_bytes(&self.digest, &cand)
    }
}

impl fmt::Debug for SingleVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// Boot-salted, constant-time multi-token verifier that rejects duplicate tokens at startup
/// and scans every entry without short-circuiting.
pub(crate) struct KeyedVerifier {
    salt: Zeroizing<[u8; 32]>,
    entries: Vec<(String, [u8; 32])>,
}

impl KeyedVerifier {
    pub(crate) fn new<'a>(
        items: impl IntoIterator<Item = (String, &'a [u8])>,
    ) -> Result<Self, SecretError> {
        let salt = Zeroizing::new(random_bytes::<32>()?);
        let mut entries: Vec<(String, [u8; 32])> = Vec::new();
        for (label, token) in items {
            let digest = hmac_sha256(&*salt, token);
            if entries.iter().any(|(_, d)| ct_eq_bytes(d, &digest)) {
                return Err(SecretError::DuplicateToken);
            }
            entries.push((label, digest));
        }
        Ok(Self { salt, entries })
    }

    pub(crate) fn verify(&self, candidate: &[u8]) -> Option<&str> {
        let cand = hmac_sha256(&*self.salt, candidate);
        let mut matched = None;
        for (label, digest) in &self.entries {
            if ct_eq_bytes(digest, &cand) {
                matched = Some(label.as_str());
            }
        }
        matched
    }
}

impl fmt::Debug for KeyedVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_vectors() {
        // RFC 4231 Test Case 1
        let mac1 = hmac_sha256(&[0x0bu8; 20], b"Hi There");
        assert_eq!(
            hex_encode(&mac1),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // RFC 4231 Test Case 2
        let mac2 = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_encode(&mac2),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // RFC 4231 Test Case 6 (key length 131 > 64-byte SHA-256 block size)
        let mac6 = hmac_sha256(
            &[0xaau8; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        );
        assert_eq!(
            hex_encode(&mac6),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn secret_and_verifiers_redact_debug() {
        let s: Secret<Approve> = Secret::new("super-secret-value-0123456789abcdef".to_owned());
        assert_eq!(format!("{s:?}"), "[redacted]");
        assert_eq!(
            s.expose(ExposeWitness::for_verifier()),
            "super-secret-value-0123456789abcdef"
        );

        let key = SigningKey::from_bytes(Zeroizing::new(vec![0x42; 32]), Path::new("k")).unwrap();
        assert_eq!(format!("{key:?}"), "[redacted]");

        let sv = SingleVerifier::new(b"secret-12345678901234567890123456789012").unwrap();
        assert_eq!(format!("{sv:?}"), "[redacted]");
        assert!(sv.verify(b"secret-12345678901234567890123456789012"));
        assert!(!sv.verify(b"wrong"));

        let kv = KeyedVerifier::new([(
            "c1".to_owned(),
            b"secret-12345678901234567890123456789012".as_slice(),
        )])
        .unwrap();
        assert_eq!(format!("{kv:?}"), "[redacted]");
    }

    #[test]
    fn keyed_verifier_rejects_duplicates_and_verifies_distinct() {
        let dup = KeyedVerifier::new([
            (
                "a".to_owned(),
                b"duplicate-token-00000000000000000".as_slice(),
            ),
            (
                "b".to_owned(),
                b"duplicate-token-00000000000000000".as_slice(),
            ),
        ]);
        assert!(matches!(dup, Err(SecretError::DuplicateToken)));

        let v = KeyedVerifier::new([
            (
                "alpha".to_owned(),
                b"token-alpha-000000000000000000000".as_slice(),
            ),
            (
                "beta".to_owned(),
                b"token-beta-0000000000000000000000".as_slice(),
            ),
        ])
        .unwrap();
        assert_eq!(
            v.verify(b"token-alpha-000000000000000000000"),
            Some("alpha")
        );
        assert_eq!(v.verify(b"token-beta-0000000000000000000000"), Some("beta"));
        assert_eq!(v.verify(b"unknown"), None);
    }

    #[test]
    fn secret_file_loading_enforces_length_utf8_binary_and_creds_dir_confinement() {
        let tmp = tempfile::tempdir().unwrap();

        // 31 bytes + '\n' = 32 raw bytes, but trimmed UTF-8 is 31 bytes -> MUST fail!
        let short_nl = tmp.path().join("short_nl");
        std::fs::write(&short_nl, format!("{}\n", "a".repeat(31))).unwrap();
        assert!(matches!(
            read_secret_text_min(&SecretPath::new(&short_nl), None),
            Err(SecretError::TooShort { min: 32, .. })
        ));
        assert!(matches!(
            read_signing_key(&SecretPath::new(&short_nl), None),
            Err(SecretError::TooShort { min: 32, .. })
        ));

        // 32 bytes + '\r\n' -> trimmed to 32 bytes -> OK
        let exact = tmp.path().join("exact");
        std::fs::write(&exact, format!("{}\r\n", "b".repeat(32))).unwrap();
        assert_eq!(
            read_secret_text_min(&SecretPath::new("exact"), Some(tmp.path()))
                .unwrap()
                .len(),
            32
        );
        assert_eq!(
            read_signing_key(&SecretPath::new("exact"), Some(tmp.path()))
                .unwrap()
                .expose(ExposeWitness::for_hmac())
                .len(),
            32
        );

        // 32 raw non-UTF-8 bytes -> valid signing key, rejected as UTF-8 text secret
        let bin = tmp.path().join("bin32");
        let raw_bin = [0xffu8; 32];
        std::fs::write(&bin, raw_bin).unwrap();
        assert_eq!(
            read_signing_key(&SecretPath::new(&bin), None)
                .unwrap()
                .expose(ExposeWitness::for_hmac()),
            &raw_bin
        );
        assert!(matches!(
            read_secret_text_min(&SecretPath::new(&bin), None),
            Err(SecretError::InvalidUtf8(_))
        ));

        // 31 raw non-UTF-8 bytes -> rejected as signing key
        let bin31 = tmp.path().join("bin31");
        std::fs::write(&bin31, [0xffu8; 31]).unwrap();
        assert!(matches!(
            read_signing_key(&SecretPath::new(&bin31), None),
            Err(SecretError::TooShort { min: 32, .. })
        ));

        // Empty and oversized files -> rejected
        let empty = tmp.path().join("empty");
        std::fs::write(&empty, b"\n").unwrap();
        assert!(matches!(
            read_secret_text_min(&SecretPath::new(&empty), None),
            Err(SecretError::Empty(_))
        ));
        let big = tmp.path().join("big");
        std::fs::write(&big, vec![b'x'; MAX_SECRET_FILE_BYTES as usize + 1]).unwrap();
        assert!(matches!(
            read_secret_file(&SecretPath::new(&big), None),
            Err(SecretError::TooLarge(_))
        ));

        // Relative '..' traversal under CREDENTIALS_DIRECTORY -> rejected
        assert!(matches!(
            read_secret_file(&SecretPath::new("../escape"), Some(tmp.path())),
            Err(SecretError::ParentTraversal(_))
        ));
    }
}
