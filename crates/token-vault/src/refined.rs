use std::borrow::Borrow;
use std::convert::Infallible;
use std::fmt;
use std::str::FromStr;
use std::time::{Duration, Instant};

use gateway_core::{
    HttpUrlPolicy, ParsedHttpUrl, PathError, Predicate, PublicBaseUrl, Refined, UrlError,
    clamp_expiry_secs, parse_http_url,
};
use serde::ser::{
    self, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple,
    SerializeTupleStruct, SerializeTupleVariant,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use url::Url;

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

impl From<UrlError> for RefinedError {
    fn from(err: UrlError) -> Self {
        match err {
            UrlError::Invalid(msg) => Self::InvalidUrl(msg),
            UrlError::Parse(e) => Self::UrlParse(e),
            UrlError::Path(e) => Self::Path(e),
        }
    }
}

/// Predicate for [`CredentialId`]: `1..=64` ASCII `[a-zA-Z0-9_-]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialIdPred;

/// Predicate for [`OutboundUrl`]: `https://` or exact loopback IP (`http://127.0.0.1` / `http://[::1]`),
/// no userinfo, no query, no fragment, no port `0`, canonical IPv4/IPv6 host, and
/// `gateway_core::CleanPath`-validated path via [`gateway_core::parse_http_url`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutboundUrlPred;

/// Predicate for [`UpstreamCallbackUrl`]: `https://` or loopback (`127.0.0.1`, `[::1]`, `localhost`),
/// no userinfo, no query, no fragment, no port `0`, canonical IPv4/IPv6 host, and
/// `gateway_core::CleanPath`-validated path via [`gateway_core::parse_http_url`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpstreamCallbackUrlPred;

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

const OUTBOUND_URL_POLICY: HttpUrlPolicy = HttpUrlPolicy {
    allow_http_loopback_ip: true,
    allow_http_localhost: false,
    allow_query: false,
    allow_trailing_slash: true,
    forbid_localhost: false,
};

const UPSTREAM_CALLBACK_URL_POLICY: HttpUrlPolicy = HttpUrlPolicy {
    allow_http_loopback_ip: true,
    allow_http_localhost: true,
    allow_query: false,
    allow_trailing_slash: true,
    forbid_localhost: false,
};

fn parse_with_policy(raw: &str, policy: HttpUrlPolicy) -> Result<Url, RefinedError> {
    parse_http_url(raw, policy)
        .map(ParsedHttpUrl::into_url)
        .map_err(Into::into)
}

impl Predicate<Url> for OutboundUrlPred {
    type Error = RefinedError;

    fn validate(v: Url) -> Result<Url, Self::Error> {
        parse_with_policy(v.as_str(), OUTBOUND_URL_POLICY)
    }

    fn parse_raw(raw: &str) -> Result<Url, Self::Error> {
        parse_with_policy(raw, OUTBOUND_URL_POLICY)
    }
}

impl Predicate<Url> for UpstreamCallbackUrlPred {
    type Error = RefinedError;

    fn validate(v: Url) -> Result<Url, Self::Error> {
        parse_with_policy(v.as_str(), UPSTREAM_CALLBACK_URL_POLICY)
    }

    fn parse_raw(raw: &str) -> Result<Url, Self::Error> {
        parse_with_policy(raw, UPSTREAM_CALLBACK_URL_POLICY)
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

/// Strictly validated upstream OAuth callback URL (`https://`, `http://127.0.0.1`,
/// `http://[::1]`, or `http://localhost`), normalized via [`gateway_core::parse_http_url`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpstreamCallbackUrl(Refined<Url, UpstreamCallbackUrlPred>);

impl UpstreamCallbackUrl {
    /// Parses and validates an [`UpstreamCallbackUrl`] from a raw string.
    pub fn parse(raw: &str) -> Result<Self, RefinedError> {
        Refined::parse(raw).map(Self)
    }

    /// Validates an already-parsed [`url::Url`] as an [`UpstreamCallbackUrl`].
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

impl AsRef<str> for UpstreamCallbackUrl {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for UpstreamCallbackUrl {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for UpstreamCallbackUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for UpstreamCallbackUrl {
    type Err = RefinedError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for UpstreamCallbackUrl {
    type Error = RefinedError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for UpstreamCallbackUrl {
    type Error = RefinedError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

/// Serializes identically to `Url::Display` (`serialize_str`) to preserve byte-identical
/// `OBV1` `binding_hash` digests.
impl Serialize for UpstreamCallbackUrl {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self.as_url())
    }
}

impl<'de> Deserialize<'de> for UpstreamCallbackUrl {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Computes the default upstream OAuth callback URI (`{base}/auth/callback/{id}`),
/// matching `oauth-broker` `OBV1` `binding_hash` byte-for-byte.
#[must_use]
pub fn callback_url(base: &PublicBaseUrl, id: &CredentialId) -> UpstreamCallbackUrl {
    let raw = format!(
        "{}{}/auth/callback/{id}",
        base.origin(),
        base.base_path_prefix()
    );
    UpstreamCallbackUrl::parse(&raw)
        .expect("PublicBaseUrl + CredentialId always forms a valid UpstreamCallbackUrl")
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
    fn outbound_and_callback_urls_enforce_unified_http_url_policy() {
        let https = OutboundUrl::parse("https://api.example.com/v1").unwrap();
        assert!(https.is_https() && !https.is_loopback_http());
        assert_eq!(https.authority(), "api.example.com");
        assert_eq!(https.origin(), "https://api.example.com");
        assert_eq!(
            OutboundUrl::new(Url::parse("https://api.example.com/v1").unwrap()).unwrap(),
            https
        );

        let v4 = OutboundUrl::parse("http://127.0.0.1:8080/mcp").unwrap();
        assert!(v4.is_loopback_http() && v4.authority() == "127.0.0.1:8080");
        let v6 = OutboundUrl::parse("http://[::1]:8080/mcp").unwrap();
        assert!(v6.is_loopback_http() && v6.authority() == "[::1]:8080");
        // Non-shortened IPv6 loopback canonicalizes identically to `[::1]`.
        let v6_long = OutboundUrl::parse("http://[0:0:0:0:0:0:0:1]:8080/mcp").unwrap();
        assert_eq!(v6_long, v6);
        assert_eq!(v6_long.as_str(), "http://[::1]:8080/mcp");
        // HTTPS localhost remains permitted for OutboundUrl (only cleartext http://localhost is blocked).
        assert!(OutboundUrl::parse("https://localhost:8443/mcp").is_ok());

        for bad in [
            "",
            "http://localhost:8080/mcp",
            "http://localhost.:8080/mcp",
            "https://localhost.:8443/mcp",
            "http://127.1:8080/mcp",
            "http://0177.0.0.1:8080/mcp",
            "http://2130706433:8080/mcp",
            "http://127.0.0.1.:8080/mcp",
            "http://127.0.0.2:8080",
            "http://example.com",
            "https://user:pass@example.com",
            "https://example.com/#frag",
            "https://example.com/api?tenant=1",
            "https://example.com:0/mcp",
            "https://example.com/a/../b",
            "https://example.com/a/%2e%2e/b",
            "https://example.com/a/%%32e%%32e/b",
            "https://example.com/a/..;/b",
            "https://example.com/a//b",
            "https://example.com/a\\b",
            "https://example.com/a%5Cb",
            "https://example.com/a%5cb",
            "https:example.com/a://b",
            "javascript://https://example.com",
            "ftp://example.com",
        ] {
            assert!(OutboundUrl::parse(bad).is_err(), "should reject {bad}");
        }

        assert!(UpstreamCallbackUrl::parse("http://localhost:3118/oauth/callback").is_ok());
        assert!(UpstreamCallbackUrl::parse("http://127.0.0.1:3118/cb").is_ok());
        let cb_v6 = UpstreamCallbackUrl::parse("http://[::1]:3118/cb").unwrap();
        assert_eq!(
            UpstreamCallbackUrl::parse("http://[0::1]:3118/cb").unwrap(),
            cb_v6
        );
        assert_eq!(
            UpstreamCallbackUrl::new(Url::parse("http://localhost:3118/cb").unwrap())
                .unwrap()
                .as_str(),
            "http://localhost:3118/cb"
        );
        for bad in [
            "http://evil.example.com/cb",
            "http://localhost.:3118/cb",
            "https://localhost.:3118/cb",
            "http://127.1:3118/cb",
            "http://0177.0.0.1:3118/cb",
            "http://127.0.0.2:3118/cb",
            "https://user@example.com/cb",
            "https://example.com/cb#f",
            "https://example.com/cb?q=1",
            "https://example.com/cb%5Cx",
            "https://example.com:0/cb",
            "https://example.com/a/../cb",
            "https:example.com/a://b",
        ] {
            assert!(
                UpstreamCallbackUrl::parse(bad).is_err(),
                "UpstreamCallbackUrl should reject {bad}"
            );
        }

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
