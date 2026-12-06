//! Shared configuration phase marker ([`Parsed`]) and validated secret file path
//! ([`SecretPath`]).
//!
//! `SecretPath::resolve` takes `creds_dir: Option<&Path>` explicitly and never reads
//! process environment variables (`std::env` is forbidden in `gateway-core`).

use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Shared configuration phase marker indicating that specs hold [`SecretPath`] references
/// prior to secret loading.
///
/// Each Layer 1 TCB crate (`gateway-auth`, `token-vault`) defines its own local `Phase`
/// trait and `pub(crate) struct Loaded` marker so secret types stay confined to their
/// owning crate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Parsed;

/// Validation error for [`SecretPath`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecretPathError {
    #[error("secret path must not be empty")]
    Empty,
    #[error("secret path must not contain NUL bytes")]
    NullByte,
    #[error("secret path must not contain '..' parent directory traversal")]
    ParentTraversal,
}

/// Validated filesystem path to a secret file.
///
/// Invariants enforced at construction and deserialization:
/// - Non-empty
/// - Contains no NUL byte
/// - Contains no `..` ([`Component::ParentDir`]) traversal component
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretPath(PathBuf);

impl SecretPath {
    /// Validates and constructs a [`SecretPath`].
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, SecretPathError> {
        let path = path.into();
        if path.as_os_str().is_empty() {
            return Err(SecretPathError::Empty);
        }
        if path.as_os_str().as_encoded_bytes().contains(&0) {
            return Err(SecretPathError::NullByte);
        }
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(SecretPathError::ParentTraversal);
        }
        Ok(Self(path))
    }

    /// Borrows the underlying validated [`Path`].
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Consumes the wrapper and returns the underlying [`PathBuf`].
    #[must_use]
    pub fn into_path_buf(self) -> PathBuf {
        self.0
    }

    /// Resolves a relative secret path against an explicitly supplied credentials directory
    /// (such as systemd's `CREDENTIALS_DIRECTORY`), returning absolute paths unchanged.
    #[must_use]
    pub fn resolve(&self, creds_dir: Option<&Path>) -> PathBuf {
        match creds_dir {
            Some(dir) if self.0.is_relative() => dir.join(&self.0),
            _ => self.0.clone(),
        }
    }

    /// Returns `true` if this path points inside the world-readable `/nix/store/` tree.
    #[must_use]
    pub fn is_in_nix_store(&self) -> bool {
        self.0.starts_with("/nix/store")
    }

    /// Returns `true` if the resolved path (with `creds_dir`) points inside `/nix/store/`.
    #[must_use]
    pub fn resolves_into_nix_store(&self, creds_dir: Option<&Path>) -> bool {
        self.resolve(creds_dir).starts_with("/nix/store")
    }
}

impl AsRef<Path> for SecretPath {
    fn as_ref(&self) -> &Path {
        self.as_path()
    }
}

impl fmt::Display for SecretPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.display().fmt(f)
    }
}

impl FromStr for SecretPath {
    type Err = SecretPathError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(PathBuf::from(s))
    }
}

impl TryFrom<PathBuf> for SecretPath {
    type Error = SecretPathError;

    fn try_from(value: PathBuf) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<&Path> for SecretPath {
    type Error = SecretPathError;

    fn try_from(value: &Path) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<&str> for SecretPath {
    type Error = SecretPathError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::from_str(value)
    }
}

impl Serialize for SecretPath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SecretPath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let path = PathBuf::deserialize(deserializer)?;
        Self::new(path).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_rejects_traversal_and_resolves_explicitly() {
        let rel = SecretPath::new("vault.key").unwrap();
        assert_eq!(rel.resolve(None), PathBuf::from("vault.key"));
        assert_eq!(
            rel.resolve(Some(Path::new("/run/credentials/svc"))),
            PathBuf::from("/run/credentials/svc/vault.key")
        );
        assert!(!rel.is_in_nix_store());

        let abs = SecretPath::new("/run/secrets/vault.key").unwrap();
        assert_eq!(
            abs.resolve(Some(Path::new("/run/credentials/svc"))),
            PathBuf::from("/run/secrets/vault.key")
        );
        assert!(!abs.is_in_nix_store());

        // Filenames containing ".." as substring (not a ParentDir component) are valid
        assert!(SecretPath::new("secret..v2.key").is_ok());

        // Empty, NUL, and `..` traversal are rejected
        assert_eq!(SecretPath::new(""), Err(SecretPathError::Empty));
        assert_eq!(SecretPath::new("a\0b"), Err(SecretPathError::NullByte));
        for bad in [
            "..",
            "../vault.key",
            "a/../b",
            "a/..",
            "/run/secrets/../etc/shadow",
        ] {
            assert_eq!(
                SecretPath::new(bad),
                Err(SecretPathError::ParentTraversal),
                "should reject {bad:?}"
            );
        }
    }

    #[test]
    fn detects_nix_store_prefix_precisely() {
        assert!(
            SecretPath::new("/nix/store/abc-secret")
                .unwrap()
                .is_in_nix_store()
        );
        assert!(SecretPath::new("/nix/store").unwrap().is_in_nix_store());
        assert!(
            SecretPath::new("/nix//store/abc")
                .unwrap()
                .is_in_nix_store()
        );
        assert!(
            SecretPath::new("/nix/./store/abc")
                .unwrap()
                .is_in_nix_store()
        );
        assert!(
            !SecretPath::new("/nix/store-backup/abc")
                .unwrap()
                .is_in_nix_store()
        );
        assert!(
            !SecretPath::new("/var/nix/store/abc")
                .unwrap()
                .is_in_nix_store()
        );

        let rel = SecretPath::new("vault.key").unwrap();
        assert!(rel.resolves_into_nix_store(Some(Path::new("/nix/store/abc-creds"))));
        assert!(!rel.resolves_into_nix_store(Some(Path::new("/run/credentials/svc"))));
    }

    #[test]
    fn serde_enforces_validation_on_deserialize() {
        let p = SecretPath::new("/run/secrets/signing.key").unwrap();
        let json = serde_json::to_string(&p).unwrap();
        let back: SecretPath = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p);

        assert!(serde_json::from_str::<SecretPath>("\"\"").is_err());
        assert!(serde_json::from_str::<SecretPath>("\"../secret\"").is_err());
        assert!(serde_json::from_str::<SecretPath>("\"a/../b\"").is_err());
    }
}
