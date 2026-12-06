//! Crate-private secret types, file loaders, and boot-salted constant-time verifiers
//! (`pub(crate)` — never exposed externally).

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::marker::PhantomData;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use gateway_core::SecretPath;
use zeroize::Zeroizing;

use crate::crypto::{CryptoError, ct_eq_bytes, hmac_sha256, random_bytes};

pub(crate) const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;
pub(crate) const MIN_SECRET_BYTES: usize = 32;

#[cfg(all(
    unix,
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    )
))]
const O_NOFOLLOW: i32 = 0o400_000;
#[cfg(all(
    unix,
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
const O_NOFOLLOW: i32 = 0o100_000;
#[cfg(all(
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )
))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    unix,
    not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "loongarch64",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))
))]
compile_error!("unsupported Unix target architecture for O_NOFOLLOW");

#[cfg(all(
    unix,
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
const O_NONBLOCK: i32 = 0o4000;
#[cfg(all(
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )
))]
const O_NONBLOCK: i32 = 0x0004;

#[derive(Debug, thiserror::Error)]
pub(crate) enum SecretError {
    #[error("failed to read secret file '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("secret file '{0}' must not be a symlink")]
    Symlink(PathBuf),
    #[error("secret file '{0}' must be a regular file")]
    NotRegularFile(PathBuf),
    #[error("secret file '{0}' is empty")]
    Empty(PathBuf),
    #[error("secret file '{0}' exceeds 64 KiB")]
    TooLarge(PathBuf),
    #[error("secret file '{path}' is shorter than {min} bytes")]
    TooShort { path: PathBuf, min: usize },
    #[error("secret file '{0}' is not valid UTF-8")]
    InvalidUtf8(PathBuf),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

pub(crate) trait SecretKind {}

pub(crate) struct OperatorToken;
impl SecretKind for OperatorToken {}

pub(crate) struct OAuthClient;
impl SecretKind for OAuthClient {}

/// Audit witness gating every plaintext secret read inside `gateway-auth`.
pub(crate) struct ExposeWitness(());

impl ExposeWitness {
    pub(crate) fn for_hkdf() -> Self {
        Self(())
    }

    pub(crate) fn for_verifier() -> Self {
        Self(())
    }
}

/// Phantom-indexed, `!Clone`, `!Copy`, zeroize-on-drop secret string.
pub(crate) struct Secret<K: SecretKind>(Zeroizing<String>, PhantomData<fn() -> K>);

impl<K: SecretKind> Secret<K> {
    pub(crate) fn new(val: impl Into<Zeroizing<String>>) -> Self {
        Self(val.into(), PhantomData)
    }

    pub(crate) fn expose(&self, _witness: ExposeWitness) -> &str {
        self.0.as_str()
    }
}

impl<K: SecretKind> fmt::Debug for Secret<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// HKDF-SHA256 input keying material (`>= 32` bytes, `!Clone`, `!Copy`, zeroize-on-drop).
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

    pub(crate) fn expose(&self, _witness: ExposeWitness) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

#[cfg(unix)]
fn open_secret_file(resolved: &Path) -> Result<File, SecretError> {
    OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(resolved)
        .map_err(|source| {
            // `open(O_NOFOLLOW)` already rejected the path atomically; inspect `symlink_metadata`
            // only in the error path to surface a clear cross-Unix diagnostic (Linux ELOOP,
            // FreeBSD EMLINK, NetBSD EFTYPE).
            if std::fs::symlink_metadata(resolved).is_ok_and(|meta| meta.file_type().is_symlink()) {
                SecretError::Symlink(resolved.to_path_buf())
            } else {
                SecretError::Io {
                    path: resolved.to_path_buf(),
                    source,
                }
            }
        })
}

#[cfg(not(unix))]
fn open_secret_file(resolved: &Path) -> Result<File, SecretError> {
    OpenOptions::new()
        .read(true)
        .open(resolved)
        .map_err(|source| SecretError::Io {
            path: resolved.to_path_buf(),
            source,
        })
}

/// Reads a regular, non-symlink secret file with bounded size (`<= 64 KiB`), resolving relative
/// paths via `creds_dir` (`SEC-I04`).
pub(crate) fn read_secret_file(
    path: &SecretPath,
    creds_dir: Option<&Path>,
) -> Result<Zeroizing<Vec<u8>>, SecretError> {
    let resolved = path.resolve(creds_dir);
    let io_err = |source| SecretError::Io {
        path: resolved.clone(),
        source,
    };
    let file = open_secret_file(&resolved)?;
    let meta = file.metadata().map_err(io_err)?;
    if !meta.is_file() {
        return Err(SecretError::NotRegularFile(resolved));
    }
    if meta.len() > MAX_SECRET_FILE_BYTES {
        return Err(SecretError::TooLarge(resolved));
    }
    let cap = usize::try_from(meta.len())
        .unwrap_or(MAX_SECRET_FILE_BYTES as usize)
        .saturating_add(32);
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    file.take(MAX_SECRET_FILE_BYTES + 1)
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

/// Reads a signing key file (raw binary or UTF-8 with trailing `\r`/`\n` stripped),
/// enforcing `>= 32` bytes.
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
    /// lookups execute an identical HMAC + constant-time comparison path.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_and_verifiers_redact_debug() {
        let s: Secret<OperatorToken> =
            Secret::new("operator-secret-token-0123456789abcdef".to_owned());
        assert_eq!(format!("{s:?}"), "[redacted]");
        assert_eq!(
            s.expose(ExposeWitness::for_verifier()),
            "operator-secret-token-0123456789abcdef"
        );

        let key = SigningKey::from_bytes(Zeroizing::new(vec![0x11; 32]), Path::new("k")).unwrap();
        assert_eq!(format!("{key:?}"), "[redacted]");

        let sv = SingleVerifier::new(b"secret-value-01234567890123456789012").unwrap();
        assert_eq!(format!("{sv:?}"), "[redacted]");
        assert!(sv.verify(b"secret-value-01234567890123456789012"));
        assert!(!sv.verify(b"wrong"));

        let dummy = SingleVerifier::dummy().unwrap();
        assert_eq!(format!("{dummy:?}"), "[redacted]");
        assert!(!dummy.verify(b"anything"));
    }

    #[test]
    fn secret_file_loading_enforces_min_length_utf8_binary_and_size_limit() {
        let tmp = tempfile::tempdir().unwrap();

        // 31 bytes + '\n' = 32 raw bytes, but trimmed UTF-8 is 31 bytes -> rejected
        let short_nl = tmp.path().join("short_nl");
        std::fs::write(&short_nl, format!("{}\n", "a".repeat(31))).unwrap();
        assert!(matches!(
            read_secret_text_min(&SecretPath::new(&short_nl).unwrap(), None),
            Err(SecretError::TooShort { min: 32, .. })
        ));
        assert!(matches!(
            read_signing_key(&SecretPath::new(&short_nl).unwrap(), None),
            Err(SecretError::TooShort { min: 32, .. })
        ));

        // 32 bytes + '\r\n' -> OK via creds_dir
        let exact = tmp.path().join("exact");
        std::fs::write(&exact, format!("{}\r\n", "b".repeat(32))).unwrap();
        assert_eq!(
            read_secret_text_min(&SecretPath::new("exact").unwrap(), Some(tmp.path()))
                .unwrap()
                .len(),
            32
        );
        assert_eq!(
            read_signing_key(&SecretPath::new("exact").unwrap(), Some(tmp.path()))
                .unwrap()
                .expose(ExposeWitness::for_hkdf())
                .len(),
            32
        );

        // 32 raw non-UTF-8 bytes -> valid signing key, rejected as UTF-8 text secret
        let bin = tmp.path().join("bin32");
        let raw_bin = [0xffu8; 32];
        std::fs::write(&bin, raw_bin).unwrap();
        assert_eq!(
            read_signing_key(&SecretPath::new(&bin).unwrap(), None)
                .unwrap()
                .expose(ExposeWitness::for_hkdf()),
            &raw_bin
        );
        assert!(matches!(
            read_secret_text_min(&SecretPath::new(&bin).unwrap(), None),
            Err(SecretError::InvalidUtf8(_))
        ));

        // Empty and oversized files -> rejected
        let empty = tmp.path().join("empty");
        std::fs::write(&empty, b"\n").unwrap();
        assert!(matches!(
            read_secret_text_min(&SecretPath::new(&empty).unwrap(), None),
            Err(SecretError::Empty(_))
        ));

        let big = tmp.path().join("big");
        std::fs::write(&big, vec![b'x'; MAX_SECRET_FILE_BYTES as usize + 1]).unwrap();
        assert!(matches!(
            read_secret_file(&SecretPath::new(&big).unwrap(), None),
            Err(SecretError::TooLarge(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn secret_file_loading_rejects_symlinks_directories_and_devices_on_unix() {
        let tmp = tempfile::tempdir().unwrap();

        let target = tmp.path().join("real.secret");
        std::fs::write(&target, "s".repeat(40)).unwrap();

        // Symlink to a valid secret file MUST be rejected via O_NOFOLLOW
        let link = tmp.path().join("link.secret");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(
            matches!(
                read_secret_file(&SecretPath::new(&link).unwrap(), None),
                Err(SecretError::Symlink(_))
            ),
            "symlink secret file must be rejected"
        );
        assert!(read_secret_text_min(&SecretPath::new(&link).unwrap(), None).is_err());
        assert!(read_signing_key(&SecretPath::new(&link).unwrap(), None).is_err());

        // Directory MUST be rejected via fstat is_file()
        let dir = tmp.path().join("subdir");
        std::fs::create_dir(&dir).unwrap();
        assert!(matches!(
            read_secret_file(&SecretPath::new(&dir).unwrap(), None),
            Err(SecretError::NotRegularFile(_))
        ));

        // Character device (/dev/null) MUST be rejected via fstat is_file()
        assert!(matches!(
            read_secret_file(&SecretPath::new("/dev/null").unwrap(), None),
            Err(SecretError::NotRegularFile(_))
        ));
    }
}
