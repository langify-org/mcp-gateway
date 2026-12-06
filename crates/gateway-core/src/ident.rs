//! Nominal identifier types shared across two or more workspace crates.
//!
//! Each identifier is a distinct type alias over [`Refined<String, P>`] with its own
//! zero-sized predicate marker so mixing them is a compile-time type error:
//!
//! ```compile_fail
//! use gateway_core::{EndpointName, UpstreamId};
//!
//! fn take_upstream(_u: UpstreamId) {}
//!
//! let ep = EndpointName::parse("work").unwrap();
//! take_upstream(ep);
//! ```
//!
//! ```compile_fail
//! use gateway_core::{ClientId, GrantId};
//!
//! fn take_client(_c: ClientId) {}
//!
//! let grant = GrantId::from_bytes([0u8; 16]);
//! take_client(grant);
//! ```

use std::convert::Infallible;

use crate::refined::{Predicate, Refined};

/// Maximum length of an [`UpstreamId`] in bytes/characters.
pub const MAX_UPSTREAM_ID_LEN: usize = 32;

/// Maximum length of an [`EndpointName`] in bytes/characters.
pub const MAX_ENDPOINT_NAME_LEN: usize = 64;

/// Maximum length of a [`ClientId`] in bytes/characters.
pub const MAX_CLIENT_ID_LEN: usize = 128;

const LOWER_HEX: &[u8; 16] = b"0123456789abcdef";

/// Validation error for nominal identifier types.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentError {
    #[error(
        "invalid upstream id (expected 1..={MAX_UPSTREAM_ID_LEN} ASCII [a-z0-9-], starting and ending with [a-z0-9])"
    )]
    InvalidUpstreamId,
    #[error("invalid endpoint name (expected 1..={MAX_ENDPOINT_NAME_LEN} ASCII [a-zA-Z0-9_-])")]
    InvalidEndpointName,
    #[error(
        "invalid client_id (expected 1..={MAX_CLIENT_ID_LEN} printable ASCII 0x21..=0x7E without whitespace)"
    )]
    InvalidClientId,
    #[error("invalid grant id (expected 32 lowercase hex chars or 22 base64url chars)")]
    InvalidGrantId,
}

impl From<Infallible> for IdentError {
    fn from(never: Infallible) -> Self {
        match never {}
    }
}

/// Predicate for [`UpstreamId`]: `1..=32` ASCII `[a-z0-9-]`, starting and ending with `[a-z0-9]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpstreamIdPred;

/// Predicate for [`EndpointName`]: `1..=64` ASCII `[a-zA-Z0-9_-]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EndpointNamePred;

/// Predicate for [`ClientId`]: `1..=128` printable ASCII (`0x21..=0x7E`, no whitespace).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientIdPred;

/// Predicate for [`GrantId`]: nominal 128-bit identifier encoded as 32 lowercase hex chars
/// or 22 unpadded base64url chars.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GrantIdPred;

/// First-class global upstream identifier.
///
/// Invariants:
/// - Length in `1..=32`
/// - Every byte in `[a-z0-9-]`
/// - First and last bytes in `[a-z0-9]`
///
/// Because `_`, `/`, `:`, and `.` are forbidden, `UpstreamId` separates cleanly from
/// `__` in `QualifiedName` (`"{u}__{id}"`) and from `/` in `QualifiedUri` (`"x-mcpgw:{u}/{uri}"`).
pub type UpstreamId = Refined<String, UpstreamIdPred>;

/// Logical MCP endpoint name (`[endpoints.<name>]` key and token `ep` claim).
///
/// Invariants: length in `1..=64`, ASCII `[a-zA-Z0-9_-]`.
pub type EndpointName = Refined<String, EndpointNamePred>;

/// OAuth 2.1 `client_id` and `[clients.<client_id>]` configuration key.
///
/// Invariants: length in `1..=128`, printable non-whitespace ASCII (`0x21..=0x7E`).
pub type ClientId = Refined<String, ClientIdPred>;

/// Nominal 128-bit identifier for a downstream OAuth 2.1 grant.
///
/// # Security Notice
/// `GrantId` is a **nominal identifier**, NOT an unforgeable authorization capability:
/// any caller can construct a `GrantId` from bytes or a string. It exists purely to key
/// per-grant runtime bookkeeping (such as `subscriptions/listen` caller quotas and
/// `Compat2025` cancellation multimaps). Authorization and endpoint access control are
/// enforced exclusively by `gateway_auth::EndpointGrant`.
pub type GrantId = Refined<String, GrantIdPred>;

impl Predicate<String> for UpstreamIdPred {
    type Error = IdentError;

    fn validate(value: String) -> Result<String, Self::Error> {
        let bytes = value.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_UPSTREAM_ID_LEN {
            return Err(IdentError::InvalidUpstreamId);
        }
        let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if !is_alnum(bytes[0]) || !is_alnum(bytes[bytes.len() - 1]) {
            return Err(IdentError::InvalidUpstreamId);
        }
        if bytes.iter().all(|&b| is_alnum(b) || b == b'-') {
            Ok(value)
        } else {
            Err(IdentError::InvalidUpstreamId)
        }
    }
}

impl Predicate<String> for EndpointNamePred {
    type Error = IdentError;

    fn validate(value: String) -> Result<String, Self::Error> {
        let ok = (1..=MAX_ENDPOINT_NAME_LEN).contains(&value.len())
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
        ok.then_some(value).ok_or(IdentError::InvalidEndpointName)
    }
}

impl Predicate<String> for ClientIdPred {
    type Error = IdentError;

    fn validate(value: String) -> Result<String, Self::Error> {
        let ok = (1..=MAX_CLIENT_ID_LEN).contains(&value.len())
            && value.bytes().all(|b| (0x21..=0x7e).contains(&b));
        ok.then_some(value).ok_or(IdentError::InvalidClientId)
    }
}

impl Predicate<String> for GrantIdPred {
    type Error = IdentError;

    fn validate(value: String) -> Result<String, Self::Error> {
        let bytes = value.as_bytes();
        let is_hex128 = bytes.len() == 32
            && bytes
                .iter()
                .all(|&b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let is_b64url128 = bytes.len() == 22
            && bytes
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        if is_hex128 || is_b64url128 {
            Ok(value)
        } else {
            Err(IdentError::InvalidGrantId)
        }
    }
}

impl GrantId {
    /// Encodes 16 random bytes (128 bits) as a canonical 32-character lowercase hex [`GrantId`].
    #[must_use]
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        let mut s = String::with_capacity(32);
        for b in bytes {
            s.push(LOWER_HEX[usize::from(b >> 4)] as char);
            s.push(LOWER_HEX[usize::from(b & 0x0f)] as char);
        }
        Self::new(s).expect("32 lowercase hex digits always satisfy GrantIdPred")
    }
}

#[cfg(test)]
mod tests {
    use std::any::TypeId;

    use super::*;

    #[test]
    fn nominal_identifier_types_are_distinct() {
        let ids = [
            TypeId::of::<UpstreamId>(),
            TypeId::of::<EndpointName>(),
            TypeId::of::<ClientId>(),
            TypeId::of::<GrantId>(),
        ];
        for i in 0..ids.len() {
            for j in (i + 1)..ids.len() {
                assert_ne!(ids[i], ids[j]);
            }
        }
    }

    #[test]
    fn upstream_id_validation() {
        for good in ["a", "0", "google-calendar-1", &"a".repeat(32)] {
            assert_eq!(UpstreamId::parse(good).unwrap().as_str(), good);
        }
        for bad in [
            "",
            "-a",
            "a-",
            "-",
            "Upper",
            "has_underscore",
            "has/slash",
            "has:colon",
            "has.dot",
            "has space",
            &"a".repeat(33),
        ] {
            assert_eq!(
                UpstreamId::parse(bad),
                Err(IdentError::InvalidUpstreamId),
                "should reject UpstreamId {bad:?}"
            );
        }
    }

    #[test]
    fn endpoint_name_validation() {
        for good in ["work", "Team_1-prod", "A", &"z".repeat(64)] {
            assert_eq!(EndpointName::parse(good).unwrap().as_str(), good);
        }
        for bad in [
            "",
            "bad/name",
            "bad.name",
            "bad:name",
            "bad name",
            &"a".repeat(65),
        ] {
            assert_eq!(
                EndpointName::parse(bad),
                Err(IdentError::InvalidEndpointName),
                "should reject EndpointName {bad:?}"
            );
        }
    }

    #[test]
    fn client_id_validation() {
        for good in [
            "assistant",
            "com.example.mcp:client_1",
            "!",
            &"c".repeat(128),
        ] {
            assert_eq!(ClientId::parse(good).unwrap().as_str(), good);
        }
        for bad in [
            "",
            "has space",
            "has\ttab",
            "has\nnewline",
            "non-ascii-é",
            &"c".repeat(129),
        ] {
            assert_eq!(
                ClientId::parse(bad),
                Err(IdentError::InvalidClientId),
                "should reject ClientId {bad:?}"
            );
        }
    }

    #[test]
    fn grant_id_validation_and_from_bytes() {
        let g = GrantId::from_bytes([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ]);
        assert_eq!(g.as_str(), "0123456789abcdeffedcba9876543210");
        assert_eq!(GrantId::parse(g.as_str()), Ok(g));

        // 22-char base64url form
        let b64 = "AbCdEfGhIjKlMnOpQrSt-_";
        assert_eq!(GrantId::parse(b64).unwrap().as_str(), b64);

        for bad in [
            "",
            "short",
            "0123456789abcdeffedcba987654321",   // 31 hex
            "0123456789abcdeffedcba98765432100", // 33 hex
            "0123456789ABCDEFFEDCBA9876543210",  // uppercase hex rejected
            "AbCdEfGhIjKlMnOpQrSt=",             // padding rejected
            "AbCdEfGhIjKlMnOpQrSt+/",            // standard b64 rejected
            "AbCdEfGhIjKlMnOpQrSt1",             // 21 chars
            "AbCdEfGhIjKlMnOpQrSt123",           // 23 chars
        ] {
            assert_eq!(
                GrantId::parse(bad),
                Err(IdentError::InvalidGrantId),
                "should reject GrantId {bad:?}"
            );
        }
    }
}
