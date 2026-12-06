use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::marker::PhantomData;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::secret::{ExposeWitness, SecretError, VaultKey, random_bytes};

/// Binary envelope magic and AAD preserved verbatim for 100% drop-in compatibility
/// with `oauth-broker`'s `OBV1` `state.sealed` (`VAULT_VERSION = 2`).
const MAGIC: &[u8; 4] = b"OBV1";
const AAD: &[u8] = b"oauth-broker/vault/v2";
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const MAX_VAULT_BYTES: u64 = 16 * 1024 * 1024;
/// Minimum pre-allocated plaintext JSON buffer capacity for `SealedFile::save` (`SEC-I05`),
/// preventing `Vec` growth reallocations from leaving unzeroized heap fragments of secrets.
const MIN_PLAINTEXT_BUF_CAPACITY: usize = 8192;
const LOCK_FILE: &str = "vault.lock";
const STATE_FILE: &str = "state.sealed";
const TMP_FILE: &str = "state.sealed.tmp";

#[cfg(all(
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
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
const O_NOFOLLOW: i32 = 0o100_000;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(not(any(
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
)))]
compile_error!("unsupported Unix target architecture for O_NOFOLLOW");

#[derive(Debug, thiserror::Error)]
pub(crate) enum SealedError {
    #[error("vault I/O error at '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("vault path '{0}' must not be a symlink")]
    Symlink(PathBuf),
    #[error("vault path '{path}' has insecure permissions {found:#o} (expected {expected:#o})")]
    InsecurePermissions {
        path: PathBuf,
        found: u32,
        expected: u32,
    },
    #[error("vault path '{0}' has unexpected file type")]
    WrongFileType(PathBuf),
    #[error("vault is already locked by another process")]
    Locked,
    #[error("vault file exceeds maximum size")]
    TooLarge,
    #[error("vault ciphertext is corrupt, truncated, or tampered")]
    CorruptOrTampered,
    #[error("vault serialization error: {0}")]
    Json(String),
    #[error("CSPRNG error: {0}")]
    Rng(#[from] SecretError),
    #[error("vault background save failed: {0}")]
    Join(String),
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> SealedError + '_ {
    move |source| SealedError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn check_mode(path: &Path, mode: u32, expected: u32) -> Result<(), SealedError> {
    let found = mode & 0o777;
    (found == expected)
        .then_some(())
        .ok_or_else(|| SealedError::InsecurePermissions {
            path: path.to_path_buf(),
            found,
            expected,
        })
}

fn ensure_dir_0700(dir: &Path) -> Result<(), SealedError> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() => Err(SealedError::Symlink(dir.to_path_buf())),
        Ok(m) if !m.is_dir() => Err(SealedError::WrongFileType(dir.to_path_buf())),
        Ok(m) => check_mode(dir, m.mode(), 0o700),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(io_err(dir))?;
            ensure_dir_0700(dir)
        }
        Err(e) => Err(io_err(dir)(e)),
    }
}

fn reject_symlink(path: &Path) -> Result<bool, SealedError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(SealedError::Symlink(path.to_path_buf())),
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_err(path)(e)),
    }
}

fn verify_regular_0600(file: &File, path: &Path) -> Result<(), SealedError> {
    let meta = file.metadata().map_err(io_err(path))?;
    if !meta.is_file() {
        return Err(SealedError::WrongFileType(path.to_path_buf()));
    }
    check_mode(path, meta.mode(), 0o600)
}

/// Domain-agnostic XChaCha20-Poly1305 AEAD file backed by an exclusive `vault.lock`.
pub(crate) struct SealedFile<T> {
    dir: PathBuf,
    cipher: XChaCha20Poly1305,
    _lock_file: File,
    _marker: PhantomData<fn() -> T>,
}

impl<T> SealedFile<T> {
    pub(crate) fn open(dir: PathBuf, key: &VaultKey) -> Result<(Self, Option<T>), SealedError>
    where
        T: DeserializeOwned,
    {
        ensure_dir_0700(&dir)?;
        let lock_path = dir.join(LOCK_FILE);
        reject_symlink(&lock_path)?;
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW)
            .open(&lock_path)
            .map_err(io_err(&lock_path))?;
        verify_regular_0600(&lock_file, &lock_path)?;
        lock_file.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => SealedError::Locked,
            TryLockError::Error(src) => io_err(&lock_path)(src),
        })?;

        let cipher = XChaCha20Poly1305::new(key.expose(ExposeWitness::for_vault()).into());
        let state_path = dir.join(STATE_FILE);
        let loaded = if reject_symlink(&state_path)? {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(O_NOFOLLOW)
                .open(&state_path)
                .map_err(io_err(&state_path))?;
            verify_regular_0600(&file, &state_path)?;
            let mut raw = Vec::new();
            file.take(MAX_VAULT_BYTES + 1)
                .read_to_end(&mut raw)
                .map_err(io_err(&state_path))?;
            if raw.len() as u64 > MAX_VAULT_BYTES {
                return Err(SealedError::TooLarge);
            }
            Some(decrypt_json(&cipher, &raw)?)
        } else {
            None
        };
        Ok((
            Self {
                dir,
                cipher,
                _lock_file: lock_file,
                _marker: PhantomData,
            },
            loaded,
        ))
    }

    pub(crate) fn save(&mut self, value: &T) -> Result<(), SealedError>
    where
        T: Serialize,
    {
        ensure_dir_0700(&self.dir)?;
        let pt = serialize_json_zeroizing(value)?;
        let nonce = random_bytes::<NONCE_LEN>()?;
        let xnonce = XNonce::from(nonce);
        let ct = self
            .cipher
            .encrypt(&xnonce, Payload { msg: &pt, aad: AAD })
            .map_err(|_| SealedError::CorruptOrTampered)?;

        let mut env = Vec::with_capacity(MAGIC.len() + NONCE_LEN + ct.len());
        env.extend_from_slice(MAGIC);
        env.extend_from_slice(&nonce);
        env.extend_from_slice(&ct);

        let tmp = self.dir.join(TMP_FILE);
        if reject_symlink(&tmp)? {
            fs::remove_file(&tmp).map_err(io_err(&tmp))?;
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW)
            .open(&tmp)
            .map_err(io_err(&tmp))?;
        verify_regular_0600(&f, &tmp)?;
        f.write_all(&env)
            .and_then(|()| f.sync_all())
            .map_err(io_err(&tmp))?;
        drop(f);

        let state = self.dir.join(STATE_FILE);
        reject_symlink(&state)?;
        fs::rename(&tmp, &state).map_err(io_err(&state))?;
        OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(&self.dir)
            .and_then(|d| d.sync_all())
            .map_err(io_err(&self.dir))
    }
}

struct CountingWriter(usize);

impl Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Serializes `value` into a single pre-allocated [`Zeroizing<Vec<u8>>`] (`>= 8192` bytes,
/// sized to the exact serialized byte length via a zero-copy counting pass when larger) so
/// `serde_json` never reallocates and leaves unzeroized heap fragments of secret material.
fn serialize_json_zeroizing<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>, SealedError> {
    let mut counter = CountingWriter(0);
    serde_json::to_writer(&mut counter, value).map_err(|e| SealedError::Json(e.to_string()))?;
    let cap = counter.0.max(MIN_PLAINTEXT_BUF_CAPACITY);
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    serde_json::to_writer(&mut *buf, value).map_err(|e| SealedError::Json(e.to_string()))?;
    Ok(buf)
}

fn decrypt_json<T: DeserializeOwned>(
    cipher: &XChaCha20Poly1305,
    raw: &[u8],
) -> Result<T, SealedError> {
    if raw.len() < MAGIC.len() + NONCE_LEN + TAG_LEN || &raw[..4] != MAGIC {
        return Err(SealedError::CorruptOrTampered);
    }
    let nonce_arr: [u8; NONCE_LEN] = raw[4..4 + NONCE_LEN]
        .try_into()
        .map_err(|_| SealedError::CorruptOrTampered)?;
    let xnonce = XNonce::from(nonce_arr);
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                &xnonce,
                Payload {
                    msg: &raw[4 + NONCE_LEN..],
                    aad: AAD,
                },
            )
            .map_err(|_| SealedError::CorruptOrTampered)?,
    );
    serde_json::from_slice(&pt).map_err(|e| SealedError::Json(e.to_string()))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use serde::{Deserialize, Serialize};
    use tempfile::tempdir;

    use super::*;
    use crate::secret::parse_vault_key;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct DummyState {
        epoch: u64,
        note: String,
    }

    fn test_key(byte: u8) -> VaultKey {
        parse_vault_key(&[byte; 32]).unwrap()
    }

    #[test]
    fn roundtrip_save_and_reopen() {
        let tmp = tempdir().unwrap();
        let vault_dir = tmp.path().join("vault");
        let key = test_key(0x5a);

        let (mut vault, initial) = SealedFile::<DummyState>::open(vault_dir.clone(), &key).unwrap();
        assert!(initial.is_none());
        let st = DummyState {
            epoch: 7,
            note: "hello".into(),
        };
        vault.save(&st).unwrap();
        drop(vault);

        let (_vault2, loaded) = SealedFile::<DummyState>::open(vault_dir, &key).unwrap();
        assert_eq!(loaded, Some(st));
    }

    #[test]
    fn enforces_0600_on_read_and_detects_tamper_and_wrong_key() {
        let tmp = tempdir().unwrap();
        let vault_dir = tmp.path().join("vault");
        let key = test_key(0xaa);

        let (mut vault, _) = SealedFile::<DummyState>::open(vault_dir.clone(), &key).unwrap();
        vault
            .save(&DummyState {
                epoch: 1,
                note: "ok".into(),
            })
            .unwrap();
        drop(vault);

        let state_path = vault_dir.join(STATE_FILE);
        fs::set_permissions(&state_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            SealedFile::<DummyState>::open(vault_dir.clone(), &key).err(),
            Some(SealedError::InsecurePermissions {
                expected: 0o600,
                ..
            })
        ));

        fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            SealedFile::<DummyState>::open(vault_dir.clone(), &test_key(0xbb)).err(),
            Some(SealedError::CorruptOrTampered)
        ));

        let mut bytes = fs::read(&state_path).unwrap();
        *bytes.last_mut().unwrap() ^= 0x01;
        fs::write(&state_path, &bytes).unwrap();
        fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            SealedFile::<DummyState>::open(vault_dir, &key).err(),
            Some(SealedError::CorruptOrTampered)
        ));
    }

    #[test]
    fn rejects_symlinks_and_concurrent_try_lock() {
        let tmp = tempdir().unwrap();
        let real_dir = tmp.path().join("real");
        DirBuilder::new().mode(0o700).create(&real_dir).unwrap();
        let link_dir = tmp.path().join("link");
        symlink(&real_dir, &link_dir).unwrap();
        let key = test_key(0x33);
        assert!(matches!(
            SealedFile::<DummyState>::open(link_dir, &key).err(),
            Some(SealedError::Symlink(_))
        ));

        let target = tmp.path().join("target.bin");
        fs::write(&target, b"x").unwrap();
        let dir2 = tmp.path().join("v2");
        DirBuilder::new().mode(0o700).create(&dir2).unwrap();
        symlink(&target, dir2.join(STATE_FILE)).unwrap();
        assert!(matches!(
            SealedFile::<DummyState>::open(dir2, &key).err(),
            Some(SealedError::Symlink(_))
        ));

        let dir3 = tmp.path().join("v3");
        let (mut v1, _) = SealedFile::<DummyState>::open(dir3.clone(), &key).unwrap();
        assert!(matches!(
            SealedFile::<DummyState>::open(dir3.clone(), &key).err(),
            Some(SealedError::Locked)
        ));

        symlink(&target, dir3.join(TMP_FILE)).unwrap();
        assert!(matches!(
            v1.save(&DummyState {
                epoch: 2,
                note: "x".into()
            }),
            Err(SealedError::Symlink(_))
        ));
    }

    #[test]
    fn rejects_insecure_dir_and_lock_permissions() {
        let tmp = tempdir().unwrap();
        let key = test_key(0x44);

        let wide_dir = tmp.path().join("wide");
        DirBuilder::new().mode(0o755).create(&wide_dir).unwrap();
        assert!(matches!(
            SealedFile::<DummyState>::open(wide_dir, &key).err(),
            Some(SealedError::InsecurePermissions {
                expected: 0o700,
                ..
            })
        ));

        let lock_dir = tmp.path().join("badlock");
        DirBuilder::new().mode(0o700).create(&lock_dir).unwrap();
        let lock_path = lock_dir.join(LOCK_FILE);
        fs::write(&lock_path, b"").unwrap();
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            SealedFile::<DummyState>::open(lock_dir, &key).err(),
            Some(SealedError::InsecurePermissions {
                expected: 0o600,
                ..
            })
        ));
    }

    #[test]
    fn golden_oauth_broker_obv1_envelope_compatibility() {
        // Construct a raw OBV1 envelope with the exact oauth-broker wire layout:
        // "OBV1" || nonce(24) || XChaCha20-Poly1305(json, AAD="oauth-broker/vault/v2")
        let tmp = tempdir().unwrap();
        let dir = tmp.path().join("compat");
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let raw_key = [0x99u8; 32];
        let nonce = [0x12u8; 24];
        let pt = br#"{"epoch":42,"note":"migrated-from-oauth-broker"}"#;
        let cipher = XChaCha20Poly1305::new((&raw_key).into());
        let ct = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: pt,
                    aad: b"oauth-broker/vault/v2",
                },
            )
            .unwrap();
        let mut raw = Vec::new();
        raw.extend_from_slice(b"OBV1");
        raw.extend_from_slice(&nonce);
        raw.extend_from_slice(&ct);
        let state_path = dir.join(STATE_FILE);
        fs::write(&state_path, &raw).unwrap();
        fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).unwrap();

        let key = parse_vault_key(&raw_key).unwrap();
        let (_vault, loaded) = SealedFile::<DummyState>::open(dir, &key).unwrap();
        assert_eq!(
            loaded,
            Some(DummyState {
                epoch: 42,
                note: "migrated-from-oauth-broker".into(),
            })
        );
    }

    #[test]
    fn serialize_json_zeroizing_preallocates_without_reallocation_for_small_and_large_snapshots() {
        let small = DummyState {
            epoch: 1,
            note: "short-token".into(),
        };
        let small_buf = serialize_json_zeroizing(&small).unwrap();
        assert!(
            small_buf.capacity() >= MIN_PLAINTEXT_BUF_CAPACITY,
            "small snapshot buffer must pre-allocate at least {MIN_PLAINTEXT_BUF_CAPACITY} bytes"
        );
        assert_eq!(
            serde_json::from_slice::<DummyState>(&small_buf).unwrap(),
            small
        );

        let large = DummyState {
            epoch: 2,
            note: "x".repeat(20_000),
        };
        let large_buf = serialize_json_zeroizing(&large).unwrap();
        assert!(large_buf.len() > 20_000);
        // Exact pre-sizing via CountingWriter avoids Vec doubling/reallocation.
        assert_eq!(large_buf.capacity(), large_buf.len());
        assert_eq!(
            serde_json::from_slice::<DummyState>(&large_buf).unwrap(),
            large
        );
    }
}
