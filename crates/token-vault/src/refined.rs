use std::borrow::Borrow;
use std::convert::Infallible;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::time::{Duration, Instant};

use gateway_core::{CleanPath, PathError, Predicate, PublicBaseUrl, Refined, clamp_expiry_secs};
use serde::ser::{
    self, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple,
    SerializeTupleStruct, SerializeTupleVariant,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use url::{Host, Url};

/// Validation error for `token-vault`-specific refined value types.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RefinedError {
    #[error("invalid credential id (expected 1..=64 ASCII [a-zA-Z0-9_-])")]
    InvalidCredentialId,
    #[error("invalid URL: {0}")]
    InvalidUrl(&'static str),
    #[error("invalid URL syntax: {0}")]
    UrlParse(#[from] url::ParseError),
    #[error("invalid path: {0}")]
    Path(#[from] PathError),
}

impl From<Infallible> for RefinedError {
    fn from(never: Infallible) -> Self {
        match never {}
    }
}

/// Predicate for [`CredentialId`]: `1..=64` ASCII `[a-zA-Z0-9_-]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialIdPred;

/// Predicate for [`OutboundUrl`]: `https://` or exact loopback IP (`http://127.0.0.1` / `http://[::1]`),
/// no userinfo, no fragment, no port `0`, and [`CleanPath`]-validated path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutboundUrlPred;

/// Predicate for [`RedirectUrl`]: `https://` or loopback (`127.0.0.1`, `[::1]`, `localhost`),
/// no userinfo, no fragment, no port `0`, and [`CleanPath`]-validated path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectUrlPred;

/// Nominal identifier for an upstream credential (`[credentials.<id>]`).
pub type CredentialId = Refined<String, CredentialIdPred>;

impl Predicate<String> for CredentialIdPred {
    type Error = RefinedError;

    fn validate(v: String) -> Result<String, Self::Error> {
        let ok = (1..=64).contains(&v.len())
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
        ok.then_some(v).ok_or(RefinedError::InvalidCredentialId)
    }
}

fn check_parsed_url(u: &Url, allow_localhost: bool) -> Result<(), RefinedError> {
    if !u.username().is_empty() || u.password().is_some() {
        return Err(RefinedError::InvalidUrl("userinfo forbidden"));
    }
    if u.fragment().is_some() {
        return Err(RefinedError::InvalidUrl("fragment forbidden"));
    }
    if u.port() == Some(0) {
        return Err(RefinedError::InvalidUrl("port 0 forbidden"));
    }
    let host = u.host().ok_or(RefinedError::InvalidUrl("host required"))?;
    match u.scheme() {
        "https" => Ok(()),
        "http" => match host {
            Host::Ipv4(ip) if ip == Ipv4Addr::LOCALHOST => Ok(()),
            Host::Ipv6(ip) if ip == Ipv6Addr::LOCALHOST => Ok(()),
            Host::Domain(d) if allow_localhost && d.eq_ignore_ascii_case("localhost") => Ok(()),
            _ => Err(RefinedError::InvalidUrl("http requires loopback host")),
        },
        _ => Err(RefinedError::InvalidUrl("scheme must be https or http")),
    }
}

/// Validates raw URL syntax BEFORE `url::Url::parse` runs WHATWG normalization,
/// enforcing a strict `https://` or `http://` scheme prefix and validating the raw
/// path via `gateway_core::CleanPath` so traversal segments and malformed `%` escapes
/// cannot be silently collapsed.
fn parse_raw_http_url(raw: &str, allow_localhost: bool) -> Result<Url, RefinedError> {
    if raw.is_empty() {
        return Err(RefinedError::InvalidUrl("empty URL"));
    }
    if raw
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\\' || b == b'#' || b.is_ascii_whitespace())
    {
        return Err(RefinedError::InvalidUrl("forbidden character in URL"));
    }
    let rest = if raw.len() >= 8 && raw[..8].eq_ignore_ascii_case("https://") {
        &raw[8..]
    } else if raw.len() >= 7 && raw[..7].eq_ignore_ascii_case("http://") {
        &raw[7..]
    } else {
        return Err(RefinedError::InvalidUrl(
            "scheme must be https:// or http://",
        ));
    };
    let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty() {
        return Err(RefinedError::InvalidUrl("host required"));
    }
    if authority.contains('@') {
        return Err(RefinedError::InvalidUrl("userinfo forbidden"));
    }
    let after_auth = &rest[auth_end..];
    let raw_path = match after_auth.find('?') {
        Some(q) => &after_auth[..q],
        None => after_auth,
    };
    let clean_path = if raw_path.is_empty() {
        CleanPath::root()
    } else {
        CleanPath::parse(raw_path)?
    };
    let mut u = Url::parse(raw)?;
    check_parsed_url(&u, allow_localhost)?;
    u.set_path(clean_path.as_str());
    if u.path() != clean_path.as_str() {
        return Err(RefinedError::InvalidUrl("path failed canonical round-trip"));
    }
    Ok(u)
}

fn validate_parsed_http_url(mut v: Url, allow_localhost: bool) -> Result<Url, RefinedError> {
    check_parsed_url(&v, allow_localhost)?;
    let clean = CleanPath::parse(v.path())?;
    v.set_path(clean.as_str());
    if v.path() != clean.as_str() {
        return Err(RefinedError::InvalidUrl("path failed canonical round-trip"));
    }
    Ok(v)
}

impl Predicate<Url> for OutboundUrlPred {
    type Error = RefinedError;

    fn validate(v: Url) -> Result<Url, Self::Error> {
        validate_parsed_http_url(v, false)
    }

    fn parse_raw(raw: &str) -> Result<Url, Self::Error> {
        parse_raw_http_url(raw, false)
    }
}

impl Predicate<Url> for RedirectUrlPred {
    type Error = RefinedError;

    fn validate(v: Url) -> Result<Url, Self::Error> {
        validate_parsed_http_url(v, true)
    }

    fn parse_raw(raw: &str) -> Result<Url, Self::Error> {
        parse_raw_http_url(raw, true)
    }
}

/// Strictly validated outbound upstream or OAuth server URL (`https://`, `http://127.0.0.1`,
/// or `http://[::1]`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutboundUrl(Refined<Url, OutboundUrlPred>);

impl OutboundUrl {
    /// Parses and validates an [`OutboundUrl`] from a raw string.
    pub fn parse(raw: &str) -> Result<Self, RefinedError> {
        Refined::parse(raw).map(Self)
    }

    /// Validates an already-parsed [`url::Url`] as an [`OutboundUrl`].
    pub fn new(url: Url) -> Result<Self, RefinedError> {
        Refined::new(url).map(Self)
    }

    #[must_use]
    pub fn as_url(&self) -> &Url {
        self.0.inner()
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.inner().as_str()
    }

    #[must_use]
    pub fn is_https(&self) -> bool {
        self.0.inner().scheme() == "https"
    }

    #[must_use]
    pub fn is_loopback_http(&self) -> bool {
        self.0.inner().scheme() == "http"
    }

    #[must_use]
    pub fn authority(&self) -> String {
        let u = self.0.inner();
        let host = u.host_str().unwrap_or_default();
        u.port()
            .map_or_else(|| host.to_owned(), |p| format!("{host}:{p}"))
    }

    #[must_use]
    pub fn origin(&self) -> String {
        self.0.inner().origin().ascii_serialization()
    }
}

impl AsRef<str> for OutboundUrl {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for OutboundUrl {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for OutboundUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for OutboundUrl {
    type Err = RefinedError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for OutboundUrl {
    type Error = RefinedError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for OutboundUrl {
    type Error = RefinedError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

/// Serializes identically to `Url::Display` (`serialize_str`) to preserve byte-identical
/// `OBV1` `binding_hash` digests.
impl Serialize for OutboundUrl {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self.as_url())
    }
}

impl<'de> Deserialize<'de> for OutboundUrl {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Strictly validated upstream OAuth redirect URI (`https://`, `http://127.0.0.1`,
/// `http://[::1]`, or `http://localhost`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectUrl(Refined<Url, RedirectUrlPred>);

impl RedirectUrl {
    /// Parses and validates a [`RedirectUrl`] from a raw string.
    pub fn parse(raw: &str) -> Result<Self, RefinedError> {
        Refined::parse(raw).map(Self)
    }

    /// Validates an already-parsed [`url::Url`] as a [`RedirectUrl`].
    pub fn new(url: Url) -> Result<Self, RefinedError> {
        Refined::new(url).map(Self)
    }

    #[must_use]
    pub fn as_url(&self) -> &Url {
        self.0.inner()
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.inner().as_str()
    }

    #[must_use]
    pub fn is_https(&self) -> bool {
        self.0.inner().scheme() == "https"
    }

    #[must_use]
    pub fn is_loopback_http(&self) -> bool {
        self.0.inner().scheme() == "http"
    }

    #[must_use]
    pub fn authority(&self) -> String {
        let u = self.0.inner();
        let host = u.host_str().unwrap_or_default();
        u.port()
            .map_or_else(|| host.to_owned(), |p| format!("{host}:{p}"))
    }

    #[must_use]
    pub fn origin(&self) -> String {
        self.0.inner().origin().ascii_serialization()
    }
}

impl AsRef<str> for RedirectUrl {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for RedirectUrl {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for RedirectUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for RedirectUrl {
    type Err = RefinedError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for RedirectUrl {
    type Error = RefinedError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for RedirectUrl {
    type Error = RefinedError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

/// Serializes identically to `Url::Display` (`serialize_str`) to preserve byte-identical
/// `OBV1` `binding_hash` digests.
impl Serialize for RedirectUrl {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self.as_url())
    }
}

impl<'de> Deserialize<'de> for RedirectUrl {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Computes the default upstream OAuth callback URI (`{base}/auth/callback/{id}`),
/// matching `oauth-broker` `OBV1` `binding_hash` byte-for-byte.
#[must_use]
pub fn callback_url(base: &PublicBaseUrl, id: &CredentialId) -> RedirectUrl {
    let raw = format!(
        "{}{}/auth/callback/{id}",
        base.origin(),
        base.base_path_prefix()
    );
    RedirectUrl::parse(&raw).expect("PublicBaseUrl + CredentialId always forms a valid RedirectUrl")
}

pub(crate) fn safe_mono_add(base: Instant, secs: u64) -> Instant {
    base.checked_add(Duration::from_secs(clamp_expiry_secs(secs)))
        .unwrap_or(base)
}

/// Domain-separated, type-tagged, length-prefixed canonical SHA-256 over any `Serialize`.
pub(crate) fn canonical_sha256<T: Serialize>(domain: &[u8], val: &T) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update((domain.len() as u64).to_be_bytes());
    h.update(domain);
    val.serialize(&mut CanonicalHasher(&mut h))
        .expect("canonical SHA-256 is infallible");
    h.finalize().into()
}

#[derive(Debug)]
struct HashErr(String);
impl fmt::Display for HashErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for HashErr {}
impl ser::Error for HashErr {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

struct CanonicalHasher<'a>(&'a mut Sha256);
impl CanonicalHasher<'_> {
    fn tag(&mut self, b: u8) {
        self.0.update([b]);
    }
    fn bytes(&mut self, d: &[u8]) {
        self.0.update((d.len() as u64).to_be_bytes());
        self.0.update(d);
    }
    fn var(&mut self, tag: u8, n: &str, i: u32, v: &str) {
        self.tag(tag);
        self.bytes(n.as_bytes());
        self.0.update(i.to_be_bytes());
        self.bytes(v.as_bytes());
    }
}

macro_rules! ser_be {
    ($($m:ident($t:ty, $tag:expr $(, $c:ident)?)),*) => {
        $(fn $m(self, v: $t) -> Result<(), HashErr> {
            self.tag($tag); self.0.update((v$(.$c())?).to_be_bytes()); Ok(())
        })*
    };
}
macro_rules! ser_compound {
    ($($tr:ident::$m:ident),*) => {
        $(impl $tr for &mut CanonicalHasher<'_> {
            type Ok = (); type Error = HashErr;
            fn $m<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), HashErr> {
                self.tag(0xfe); v.serialize(&mut **self)
            }
            fn end(self) -> Result<(), HashErr> { self.tag(0xff); Ok(()) }
        })*
    };
}
macro_rules! ser_struct {
    ($($tr:ident),*) => {
        $(impl $tr for &mut CanonicalHasher<'_> {
            type Ok = (); type Error = HashErr;
            fn serialize_field<T: ?Sized + Serialize>(&mut self, k: &'static str, v: &T) -> Result<(), HashErr> {
                self.tag(0xfe); self.bytes(k.as_bytes()); v.serialize(&mut **self)
            }
            fn end(self) -> Result<(), HashErr> { self.tag(0xff); Ok(()) }
        })*
    };
}

impl Serializer for &mut CanonicalHasher<'_> {
    type Ok = ();
    type Error = HashErr;
    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Self;
    type SerializeStruct = Self;
    type SerializeStructVariant = Self;

    fn serialize_bool(self, v: bool) -> Result<(), HashErr> {
        self.0.update([0x01, u8::from(v)]);
        Ok(())
    }
    ser_be!(
        serialize_i8(i8, 0x02),
        serialize_i16(i16, 0x03),
        serialize_i32(i32, 0x04),
        serialize_i64(i64, 0x05),
        serialize_i128(i128, 0x06),
        serialize_u8(u8, 0x07),
        serialize_u16(u16, 0x08),
        serialize_u32(u32, 0x09),
        serialize_u64(u64, 0x0a),
        serialize_u128(u128, 0x0b),
        serialize_f32(f32, 0x10, to_bits),
        serialize_f64(f64, 0x11, to_bits)
    );
    fn serialize_char(self, v: char) -> Result<(), HashErr> {
        self.tag(0x12);
        self.0.update((v as u32).to_be_bytes());
        Ok(())
    }
    fn serialize_str(self, v: &str) -> Result<(), HashErr> {
        self.tag(0x13);
        self.bytes(v.as_bytes());
        Ok(())
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<(), HashErr> {
        self.tag(0x14);
        self.bytes(v);
        Ok(())
    }
    fn serialize_none(self) -> Result<(), HashErr> {
        self.tag(0x15);
        Ok(())
    }
    fn serialize_some<T: ?Sized + Serialize>(self, v: &T) -> Result<(), HashErr> {
        self.tag(0x16);
        v.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), HashErr> {
        self.tag(0x17);
        Ok(())
    }
    fn serialize_unit_struct(self, n: &'static str) -> Result<(), HashErr> {
        self.tag(0x18);
        self.bytes(n.as_bytes());
        Ok(())
    }
    fn serialize_unit_variant(
        self,
        n: &'static str,
        i: u32,
        v: &'static str,
    ) -> Result<(), HashErr> {
        self.var(0x19, n, i, v);
        Ok(())
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        n: &'static str,
        v: &T,
    ) -> Result<(), HashErr> {
        self.tag(0x1a);
        self.bytes(n.as_bytes());
        v.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        n: &'static str,
        i: u32,
        vr: &'static str,
        v: &T,
    ) -> Result<(), HashErr> {
        self.var(0x1b, n, i, vr);
        v.serialize(self)
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self, HashErr> {
        self.tag(0x1c);
        Ok(self)
    }
    fn serialize_tuple(self, l: usize) -> Result<Self, HashErr> {
        self.tag(0x1d);
        self.0.update((l as u64).to_be_bytes());
        Ok(self)
    }
    fn serialize_tuple_struct(self, n: &'static str, l: usize) -> Result<Self, HashErr> {
        self.tag(0x1e);
        self.bytes(n.as_bytes());
        self.0.update((l as u64).to_be_bytes());
        Ok(self)
    }
    fn serialize_tuple_variant(
        self,
        n: &'static str,
        i: u32,
        vr: &'static str,
        l: usize,
    ) -> Result<Self, HashErr> {
        self.var(0x1f, n, i, vr);
        self.0.update((l as u64).to_be_bytes());
        Ok(self)
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self, HashErr> {
        self.tag(0x20);
        Ok(self)
    }
    fn serialize_struct(self, n: &'static str, _: usize) -> Result<Self, HashErr> {
        self.tag(0x21);
        self.bytes(n.as_bytes());
        Ok(self)
    }
    fn serialize_struct_variant(
        self,
        n: &'static str,
        i: u32,
        vr: &'static str,
        _: usize,
    ) -> Result<Self, HashErr> {
        self.var(0x22, n, i, vr);
        Ok(self)
    }
}

ser_compound!(
    SerializeSeq::serialize_element,
    SerializeTuple::serialize_element,
    SerializeTupleStruct::serialize_field,
    SerializeTupleVariant::serialize_field
);
ser_struct!(SerializeStruct, SerializeStructVariant);

impl SerializeMap for &mut CanonicalHasher<'_> {
    type Ok = ();
    type Error = HashErr;
    fn serialize_key<T: ?Sized + Serialize>(&mut self, k: &T) -> Result<(), HashErr> {
        self.tag(0xfe);
        k.serialize(&mut **self)
    }
    fn serialize_value<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), HashErr> {
        self.tag(0xfd);
        v.serialize(&mut **self)
    }
    fn end(self) -> Result<(), HashErr> {
        self.tag(0xff);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use gateway_core::MAX_EXPIRY_SECS;

    use super::*;

    #[test]
    fn credential_id_accepts_and_rejects() {
        assert!(CredentialId::parse("google-work_1").is_ok());
        assert!(CredentialId::parse(&"a".repeat(64)).is_ok());
        for bad in ["", &"a".repeat(65), "bad/id", "bad id", "bad.id"] {
            assert!(CredentialId::parse(bad).is_err());
        }
    }

    #[test]
    fn outbound_and_redirect_urls_enforce_scheme_loopback_path_and_no_userinfo_or_fragment() {
        let https = OutboundUrl::parse("https://api.example.com/v1").unwrap();
        assert!(https.is_https() && !https.is_loopback_http());
        assert_eq!(https.authority(), "api.example.com");
        assert_eq!(https.origin(), "https://api.example.com");

        let v4 = OutboundUrl::parse("http://127.0.0.1:8080/mcp").unwrap();
        assert!(v4.is_loopback_http() && v4.authority() == "127.0.0.1:8080");
        let v6 = OutboundUrl::parse("http://[::1]:8080/mcp").unwrap();
        assert!(v6.is_loopback_http() && v6.authority() == "[::1]:8080");

        for bad in [
            "",
            "http://localhost:8080/mcp",
            "http://127.0.0.2:8080",
            "http://example.com",
            "https://user:pass@example.com",
            "https://example.com/#frag",
            "https://example.com:0/mcp",
            "https://example.com/a/../b",
            "https://example.com/a/%2e%2e/b",
            "https://example.com/a/%%32e%%32e/b",
            "https://example.com/a/..;/b",
            "https://example.com/a//b",
            "https://example.com/a\\b",
            "javascript://https://example.com",
            "ftp://example.com",
        ] {
            assert!(OutboundUrl::parse(bad).is_err(), "should reject {bad}");
        }

        assert!(RedirectUrl::parse("http://localhost:3118/oauth/callback").is_ok());
        assert!(RedirectUrl::parse("http://127.0.0.1:3118/cb").is_ok());
        assert!(RedirectUrl::parse("http://[::1]:3118/cb").is_ok());
        assert!(RedirectUrl::parse("http://evil.example.com/cb").is_err());
        assert!(RedirectUrl::parse("https://user@example.com/cb").is_err());
        assert!(RedirectUrl::parse("https://example.com/cb#f").is_err());
        assert!(RedirectUrl::parse("https://example.com:0/cb").is_err());
        assert!(RedirectUrl::parse("https://example.com/a/../cb").is_err());

        let id = CredentialId::parse("google").unwrap();
        let root = PublicBaseUrl::parse("https://auth.example.com/").unwrap();
        assert_eq!(
            callback_url(&root, &id).as_str(),
            "https://auth.example.com/auth/callback/google"
        );
        let sub = PublicBaseUrl::parse("https://auth.example.com/broker/").unwrap();
        assert_eq!(
            callback_url(&sub, &id).as_str(),
            "https://auth.example.com/broker/auth/callback/google"
        );
    }

    #[test]
    fn safe_mono_add_clamps_without_panicking() {
        let now = Instant::now();
        let deadline = safe_mono_add(now, u64::MAX);
        assert_eq!(deadline.duration_since(now).as_secs(), MAX_EXPIRY_SECS);
    }

    #[test]
    fn canonical_sha256_is_collision_free_and_deterministic() {
        assert_ne!(
            canonical_sha256(b"test/v1", &("ab", "c")),
            canonical_sha256(b"test/v1", &("a", "bc"))
        );
        assert_ne!(
            canonical_sha256(b"domain-a", &"same"),
            canonical_sha256(b"domain-b", &"same")
        );
        assert_ne!(
            canonical_sha256(b"test/v1", &Some("")),
            canonical_sha256(b"test/v1", &None::<&str>)
        );
        let m1 = BTreeMap::from([("b", "2"), ("a", "1")]);
        let m2 = BTreeMap::from([("a", "1"), ("b", "2")]);
        assert_eq!(
            canonical_sha256(b"map/v1", &m1),
            canonical_sha256(b"map/v1", &m2)
        );
    }
}
