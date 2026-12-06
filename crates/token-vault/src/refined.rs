use std::borrow::Borrow;
use std::convert::Infallible;
use std::fmt;
use std::marker::PhantomData;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::time::{Duration, Instant};

use serde::ser::{
    self, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple,
    SerializeTupleStruct, SerializeTupleVariant,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use url::{Host, Url};

pub const MAX_EXPIRY_SECS: u64 = 10 * 365 * 86_400;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathError {
    #[error("path must start with '/'")]
    MissingLeadingSlash,
    #[error("path contains forbidden character")]
    InvalidSyntax,
    #[error("path segment is not valid UTF-8 after percent-decoding")]
    InvalidUtf8,
    #[error("path contains forbidden traversal or separator segment")]
    TraversalOrSeparator,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RefinedError {
    #[error("invalid identifier (expected 1..=64 ASCII [a-zA-Z0-9_-])")]
    InvalidIdent,
    #[error("invalid URL: {0}")]
    InvalidUrl(&'static str),
    #[error("invalid URL syntax: {0}")]
    UrlParse(#[from] url::ParseError),
    #[error("invalid path: {0}")]
    Path(#[from] PathError),
    #[error("invalid route prefix: {0}")]
    InvalidRoutePrefix(&'static str),
}

impl From<Infallible> for RefinedError {
    fn from(never: Infallible) -> Self {
        match never {}
    }
}

pub trait Predicate<T>: Sized {
    fn validate(value: T) -> Result<T, RefinedError>;
    fn parse_raw(raw: &str) -> Result<T, RefinedError>
    where
        T: FromStr,
        T::Err: Into<RefinedError>,
    {
        Self::validate(raw.parse::<T>().map_err(Into::into)?)
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Refined<T, P: Predicate<T>>(T, PhantomData<fn() -> P>);

impl<T, P: Predicate<T>> Refined<T, P> {
    pub fn new(value: T) -> Result<Self, RefinedError> {
        P::validate(value).map(|v| Self(v, PhantomData))
    }
    pub fn inner(&self) -> &T {
        &self.0
    }
    pub fn into_inner(self) -> T {
        self.0
    }
}
impl<T: fmt::Debug, P: Predicate<T>> fmt::Debug for Refined<T, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl<T: fmt::Display, P: Predicate<T>> fmt::Display for Refined<T, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl<T, P: Predicate<T>> AsRef<T> for Refined<T, P> {
    fn as_ref(&self) -> &T {
        &self.0
    }
}
impl<P: Predicate<String>> Borrow<str> for Refined<String, P> {
    fn borrow(&self) -> &str {
        &self.0
    }
}
impl<P: Predicate<String>> Refined<String, P> {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl<T: FromStr, P: Predicate<T>> FromStr for Refined<T, P>
where
    T::Err: Into<RefinedError>,
{
    type Err = RefinedError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        P::parse_raw(s).map(|v| Self(v, PhantomData))
    }
}
impl<T: fmt::Display, P: Predicate<T>> Serialize for Refined<T, P> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}
impl<'de, T: FromStr, P: Predicate<T>> Deserialize<'de> for Refined<T, P>
where
    T::Err: Into<RefinedError>,
{
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::from_str(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

macro_rules! pred {
    ($($n:ident),*) => {
        $(#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct $n;)*
    };
}
pred!(
    IdentPred,
    OutboundUrlPred,
    RedirectUrlPred,
    PublicBaseUrlPred,
    RoutePrefixPred
);

pub type CredentialId = Refined<String, IdentPred>;
pub type OutboundUrl = Refined<Url, OutboundUrlPred>;
pub type RedirectUrl = Refined<Url, RedirectUrlPred>;
pub type PublicBaseUrl = Refined<Url, PublicBaseUrlPred>;
pub type RoutePrefix = Refined<CleanPath, RoutePrefixPred>;

impl Predicate<String> for IdentPred {
    fn validate(v: String) -> Result<String, RefinedError> {
        let ok = (1..=64).contains(&v.len())
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
        ok.then_some(v).ok_or(RefinedError::InvalidIdent)
    }
}

fn check_url(u: &Url, allow_localhost: bool) -> Result<(), RefinedError> {
    if !u.username().is_empty() || u.password().is_some() {
        return Err(RefinedError::InvalidUrl("userinfo forbidden"));
    }
    if u.fragment().is_some() {
        return Err(RefinedError::InvalidUrl("fragment forbidden"));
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

impl Predicate<Url> for OutboundUrlPred {
    fn validate(v: Url) -> Result<Url, RefinedError> {
        check_url(&v, false).map(|()| v)
    }
}
impl Predicate<Url> for RedirectUrlPred {
    fn validate(v: Url) -> Result<Url, RefinedError> {
        check_url(&v, true).map(|()| v)
    }
}
/// Validates raw URL syntax BEFORE `url::Url::parse` runs WHATWG normalization,
/// catching `..`, `%2e`, `..;`, `\\`, `//`, `#`, `@`, control chars, and whitespace
/// that `Url::parse` would otherwise silently collapse.
fn precheck_raw_url_path(raw: &str, allow_query: bool) -> Result<CleanPath, RefinedError> {
    if raw
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\\' || b == b'#' || b.is_ascii_whitespace())
    {
        return Err(RefinedError::InvalidUrl("forbidden character in URL"));
    }
    let Some(scheme_end) = raw.find("://") else {
        return Err(RefinedError::InvalidUrl("missing '://'"));
    };
    let rest = &raw[scheme_end + 3..];
    let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(RefinedError::InvalidUrl("empty host or userinfo forbidden"));
    }
    let after_auth = &rest[auth_end..];
    let (raw_path, has_query) = match after_auth.find('?') {
        Some(q) => (&after_auth[..q], true),
        None => (after_auth, false),
    };
    if has_query && !allow_query {
        return Err(RefinedError::InvalidUrl("query forbidden"));
    }
    if raw_path.is_empty() {
        Ok(CleanPath::root())
    } else {
        Ok(CleanPath::parse(raw_path)?)
    }
}

impl Predicate<Url> for PublicBaseUrlPred {
    fn validate(mut v: Url) -> Result<Url, RefinedError> {
        check_url(&v, false)?;
        if v.query().is_some() {
            return Err(RefinedError::InvalidUrl("query forbidden"));
        }
        CleanPath::parse(v.path())?;
        let trimmed = v.path().trim_end_matches('/').to_owned();
        v.set_path(if trimmed.is_empty() { "/" } else { &trimmed });
        Ok(v)
    }

    fn parse_raw(raw: &str) -> Result<Url, RefinedError> {
        let clean = precheck_raw_url_path(raw, false)?;
        let mut u = Url::parse(raw)?;
        check_url(&u, false)?;
        if u.query().is_some() {
            return Err(RefinedError::InvalidUrl("query forbidden"));
        }
        let canon_path = if clean.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", clean.segments().join("/"))
        };
        u.set_path(&canon_path);
        Ok(u)
    }
}

impl<P: Predicate<Url>> Refined<Url, P> {
    pub fn is_https(&self) -> bool {
        self.0.scheme() == "https"
    }
    pub fn is_loopback_http(&self) -> bool {
        self.0.scheme() == "http"
    }
    pub fn authority(&self) -> String {
        let host = self.0.host_str().unwrap_or_default();
        self.0
            .port()
            .map_or_else(|| host.to_owned(), |p| format!("{host}:{p}"))
    }
    pub fn origin(&self) -> String {
        self.0.origin().ascii_serialization()
    }
    pub fn as_url(&self) -> &Url {
        &self.0
    }
}
impl OutboundUrl {
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}
impl RedirectUrl {
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}
impl PublicBaseUrl {
    pub fn base_path(&self) -> &str {
        self.0.path().trim_end_matches('/')
    }
    pub fn as_str(&self) -> &str {
        self.0.as_str().trim_end_matches('/')
    }
    pub fn callback_url(&self, id: &CredentialId) -> RedirectUrl {
        let raw = format!("{}{}/auth/callback/{id}", self.origin(), self.base_path());
        RedirectUrl::from_str(&raw).expect("valid callback RedirectUrl")
    }
}

fn is_rfc3986_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Canonicalizes percent-encoded RFC 3986 unreserved characters (`A-Za-z0-9-._~`) to
/// literals while preserving reserved/non-ASCII percent-escapes verbatim.
fn normalize_unreserved_pct(seg: &str) -> String {
    let bytes = seg.as_bytes();
    let mut out = String::with_capacity(seg.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            let decoded = (hi << 4) | lo;
            if is_rfc3986_unreserved(decoded) {
                out.push(decoded as char);
                i += 3;
                continue;
            }
        }
        let ch = seg[i..].chars().next().expect("valid utf-8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Validated URL path preserving trailing slashes while rejecting traversal, `//`, and `..;`.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CleanPath {
    segs: Vec<String>,
    trailing_slash: bool,
}

impl CleanPath {
    pub fn root() -> Self {
        Self {
            segs: Vec::new(),
            trailing_slash: false,
        }
    }
    pub fn parse(raw: &str) -> Result<Self, PathError> {
        if !raw.starts_with('/') {
            return Err(PathError::MissingLeadingSlash);
        }
        if raw
            .bytes()
            .any(|b| matches!(b, b'\\' | 0 | b'?' | b'#' | 0x7f) || b < 0x20)
        {
            return Err(PathError::InvalidSyntax);
        }
        if raw == "/" {
            return Ok(Self::root());
        }
        let trailing_slash = raw.ends_with('/');
        let body = if trailing_slash {
            &raw[1..raw.len() - 1]
        } else {
            &raw[1..]
        };
        if body.is_empty() {
            return Err(PathError::TraversalOrSeparator);
        }
        let mut segs = Vec::new();
        for seg in body.split('/') {
            if seg.is_empty() {
                return Err(PathError::TraversalOrSeparator);
            }
            let dec = percent_encoding::percent_decode_str(seg)
                .decode_utf8()
                .map_err(|_| PathError::InvalidUtf8)?;
            let base = dec.split(';').next().unwrap_or(&dec);
            if matches!(&*dec, "." | "..")
                || matches!(base, "." | "..")
                || dec.bytes().any(|b| matches!(b, b'/' | b'\\' | 0))
            {
                return Err(PathError::TraversalOrSeparator);
            }
            segs.push(normalize_unreserved_pct(seg));
        }
        Ok(Self {
            segs,
            trailing_slash,
        })
    }
    pub fn strip_prefix(&self, prefix: &CleanPath) -> Option<CleanPath> {
        let rem = self.segs.strip_prefix(prefix.segs.as_slice())?;
        if prefix.trailing_slash && rem.is_empty() && !self.trailing_slash {
            return None;
        }
        Some(Self {
            segs: rem.to_vec(),
            trailing_slash: self.trailing_slash,
        })
    }
    pub fn join(&self, rem: &CleanPath) -> CleanPath {
        let trailing_slash = if !rem.segs.is_empty() || rem.trailing_slash {
            rem.trailing_slash
        } else {
            self.trailing_slash
        };
        Self {
            segs: [self.segs.as_slice(), rem.segs.as_slice()].concat(),
            trailing_slash,
        }
    }
    pub fn to_url_path(&self) -> String {
        if self.segs.is_empty() {
            "/".to_owned()
        } else if self.trailing_slash {
            format!("/{}/", self.segs.join("/"))
        } else {
            format!("/{}", self.segs.join("/"))
        }
    }
    pub fn has_trailing_slash(&self) -> bool {
        self.trailing_slash
    }
    pub fn segments(&self) -> &[String] {
        &self.segs
    }
    pub fn len(&self) -> usize {
        self.segs.len()
    }
    pub fn is_empty(&self) -> bool {
        self.segs.is_empty()
    }
}
impl FromStr for CleanPath {
    type Err = PathError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}
impl fmt::Display for CleanPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_url_path())
    }
}

impl Predicate<CleanPath> for RoutePrefixPred {
    fn validate(v: CleanPath) -> Result<CleanPath, RefinedError> {
        if v.has_trailing_slash() {
            return Err(RefinedError::InvalidRoutePrefix("trailing slash forbidden"));
        }
        if v.segments().first().is_some_and(|s| s == "healthz") {
            return Err(RefinedError::InvalidRoutePrefix("/healthz is reserved"));
        }
        if v.segments()
            .iter()
            .any(|s| s.chars().any(|c| c.is_whitespace() || c.is_control()))
        {
            return Err(RefinedError::InvalidRoutePrefix(
                "whitespace or control chars forbidden",
            ));
        }
        Ok(v)
    }
    fn parse_raw(raw: &str) -> Result<CleanPath, RefinedError> {
        if !raw.starts_with('/') {
            return Err(PathError::MissingLeadingSlash.into());
        }
        if (raw.len() > 1 && raw.ends_with('/'))
            || raw.contains("//")
            || raw.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(RefinedError::InvalidRoutePrefix("invalid syntax"));
        }
        Self::validate(CleanPath::parse(raw)?)
    }
}
impl RoutePrefix {
    pub fn as_clean_path(&self) -> &CleanPath {
        &self.0
    }
    pub fn to_url_path(&self) -> String {
        self.0.to_url_path()
    }
}

pub(crate) fn clamp_expiry_secs(raw: u64) -> u64 {
    raw.min(MAX_EXPIRY_SECS)
}
pub(crate) fn clamp_token_lifetime_secs(raw: u64) -> u64 {
    raw.clamp(1, MAX_EXPIRY_SECS)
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

    use super::*;

    #[test]
    fn ident_pred_accepts_and_rejects() {
        assert!(CredentialId::from_str("google-work_1").is_ok());
        assert!(CredentialId::from_str(&"a".repeat(64)).is_ok());
        for bad in ["", &"a".repeat(65), "bad/id", "bad id", "bad.id"] {
            assert!(CredentialId::from_str(bad).is_err());
        }
    }

    #[test]
    fn urls_enforce_scheme_loopback_and_no_userinfo_or_fragment() {
        let https = OutboundUrl::from_str("https://api.example.com/v1").unwrap();
        assert!(https.is_https() && !https.is_loopback_http());
        assert_eq!(https.authority(), "api.example.com");
        assert_eq!(https.origin(), "https://api.example.com");

        let v4 = OutboundUrl::from_str("http://127.0.0.1:8080/mcp").unwrap();
        assert!(v4.is_loopback_http() && v4.authority() == "127.0.0.1:8080");
        let v6 = OutboundUrl::from_str("http://[::1]:8080/mcp").unwrap();
        assert!(v6.is_loopback_http() && v6.authority() == "[::1]:8080");

        for bad in [
            "http://localhost:8080/mcp",
            "http://127.0.0.2:8080",
            "http://example.com",
            "https://user:pass@example.com",
            "https://example.com/#frag",
            "ftp://example.com",
        ] {
            assert!(OutboundUrl::from_str(bad).is_err(), "should reject {bad}");
        }

        assert!(RedirectUrl::from_str("http://localhost:3118/oauth/callback").is_ok());
        assert!(RedirectUrl::from_str("http://127.0.0.1:3118/cb").is_ok());
        assert!(RedirectUrl::from_str("http://[::1]:3118/cb").is_ok());
        assert!(RedirectUrl::from_str("http://evil.example.com/cb").is_err());
        assert!(RedirectUrl::from_str("https://user@example.com/cb").is_err());
        assert!(RedirectUrl::from_str("https://example.com/cb#f").is_err());

        let id = CredentialId::from_str("google").unwrap();
        let root = PublicBaseUrl::from_str("https://auth.example.com/").unwrap();
        assert_eq!(root.base_path(), "");
        assert_eq!(root.as_str(), "https://auth.example.com");
        assert_eq!(
            root.callback_url(&id).as_str(),
            "https://auth.example.com/auth/callback/google"
        );

        let sub = PublicBaseUrl::from_str("https://auth.example.com/broker/").unwrap();
        assert_eq!(sub.base_path(), "/broker");
        assert_eq!(
            sub.callback_url(&id).as_str(),
            "https://auth.example.com/broker/auth/callback/google"
        );
        assert!(PublicBaseUrl::from_str("https://auth.example.com/?q=1").is_err());
        assert!(PublicBaseUrl::from_str("http://localhost:8092").is_err());
        assert!(PublicBaseUrl::from_str("http://127.0.0.1:8092/admin").is_ok());
        assert!(PublicBaseUrl::from_str("http://[::1]:8092/admin/").is_ok());
        for bad in [
            "https://auth.example.com/a/../b",
            "https://auth.example.com/a/%2e%2e/b",
            "https://auth.example.com/a/..;/b",
            "https://auth.example.com/a//b",
            "https://auth.example.com/a\\b",
            "https://auth.example.com/a#frag",
            "https://user@auth.example.com/a",
            "https://auth.example.com/a b",
        ] {
            assert!(
                PublicBaseUrl::from_str(bad).is_err(),
                "PublicBaseUrl should reject raw {bad}"
            );
        }
    }

    #[test]
    fn clean_path_rejects_traversal_encodings_and_separators() {
        for bad in [
            "",
            "relative/path",
            "/a/..",
            "/a/.",
            "/%2e%2e",
            "/%2E%2E/secret",
            "/.%2E/secret",
            "/%2e./secret",
            "/%2e/secret",
            "/a%2fb",
            "/a%2Fb",
            "/a%5cb",
            "/a%5Cb",
            "/a\\b",
            "/..\\secret",
            "/a\0b",
            "/a%00b",
            "/%ff/bad-utf8",
            "/%c0%af/overlong",
            "/a?query=1",
            "/a#frag",
            "//",
            "///",
            "/svc//foo",
            "/a//",
            "//a",
            "/svc/..;/secret",
            "/svc/.;/secret",
            "/svc/%2e%2e%3b/secret",
            "/svc/%2e%2e;x=1/secret",
        ] {
            assert!(CleanPath::parse(bad).is_err(), "should reject {bad:?}");
        }
        assert_eq!(
            CleanPath::parse("/files/my%20doc%2B1")
                .unwrap()
                .to_url_path(),
            "/files/my%20doc%2B1"
        );
        assert_eq!(
            CleanPath::parse("/api/%61dmin/x").unwrap().to_url_path(),
            "/api/admin/x"
        );
        assert_eq!(
            CleanPath::parse("/%41%30%2d%2E%5f%7E/%E6%97%A5/%2561")
                .unwrap()
                .to_url_path(),
            "/A0-._~/%E6%97%A5/%2561"
        );
        assert_eq!(
            CleanPath::parse("/svc/items;v=1/").unwrap().to_url_path(),
            "/svc/items;v=1/"
        );
    }

    #[test]
    fn clean_path_satisfies_monoid_laws_and_preserves_trailing_slashes() {
        let root = CleanPath::root();
        let a = CleanPath::parse("/api/v1").unwrap();
        let b = CleanPath::parse("/items/42").unwrap();
        let c = CleanPath::parse("/meta/").unwrap();
        assert_eq!(root.join(&a), a);
        assert_eq!(a.join(&root), a);
        assert_eq!(root.join(&c), c);
        assert_eq!(c.join(&root), c);
        assert_eq!(root.to_url_path(), "/");
        assert_eq!(a.join(&b).join(&c), a.join(&b.join(&c)));

        let joined = a.join(&b);
        assert_eq!(joined.to_url_path(), "/api/v1/items/42");
        assert_eq!(joined.strip_prefix(&a), Some(b));
        assert_eq!(joined.strip_prefix(&root), Some(joined.clone()));
        assert_eq!(a.strip_prefix(&joined), None);
        assert_eq!(
            CleanPath::parse("/api2")
                .unwrap()
                .strip_prefix(&CleanPath::parse("/api").unwrap()),
            None
        );

        let svc = CleanPath::parse("/svc").unwrap();
        let base = CleanPath::parse("/base").unwrap();
        let rem_users = CleanPath::parse("/svc/users/")
            .unwrap()
            .strip_prefix(&svc)
            .unwrap();
        assert_eq!(base.join(&rem_users).to_url_path(), "/base/users/");

        let rem_root_slash = CleanPath::parse("/svc/")
            .unwrap()
            .strip_prefix(&svc)
            .unwrap();
        assert_eq!(base.join(&rem_root_slash).to_url_path(), "/base/");
        assert_eq!(root.join(&rem_root_slash).to_url_path(), "/");

        let base_slash = CleanPath::parse("/base/").unwrap();
        let rem_exact = CleanPath::parse("/svc")
            .unwrap()
            .strip_prefix(&svc)
            .unwrap();
        assert_eq!(base_slash.join(&rem_exact).to_url_path(), "/base/");
        let rem_no_slash = CleanPath::parse("/svc/users")
            .unwrap()
            .strip_prefix(&svc)
            .unwrap();
        assert_eq!(base_slash.join(&rem_no_slash).to_url_path(), "/base/users");
    }

    #[test]
    fn route_prefix_validation() {
        assert!(RoutePrefix::from_str("/").is_ok());
        assert!(RoutePrefix::from_str("/google/drive").is_ok());
        for bad in [
            "/google/",
            "/a//b",
            "/healthz",
            "/healthz/live",
            "/a b",
            "/a?x=1",
            "/a#x",
        ] {
            assert!(RoutePrefix::from_str(bad).is_err(), "should reject {bad}");
        }
    }

    #[test]
    fn expiry_clamping_never_panics_and_floors_token_lifetime() {
        let now = Instant::now();
        assert_eq!(clamp_expiry_secs(0), 0);
        assert_eq!(clamp_expiry_secs(u64::MAX), MAX_EXPIRY_SECS);
        assert_eq!(clamp_expiry_secs(3600), 3600);
        assert_eq!(clamp_token_lifetime_secs(0), 1);
        assert_eq!(clamp_token_lifetime_secs(u64::MAX), MAX_EXPIRY_SECS);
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
