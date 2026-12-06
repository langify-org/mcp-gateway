use std::borrow::Borrow;
use std::convert::Infallible;
use std::fmt;
use std::marker::PhantomData;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use url::{Host, Url};

pub const MAX_EXPIRY_SECS: u64 = 10 * 365 * 86_400;

const RESERVED_ENDPOINT_SEGMENTS: &[&str] = &["authorize", "token", ".well-known", "healthz"];
const RESERVED_REDIRECT_QUERY_KEYS: &[&str] = &[
    "code",
    "state",
    "iss",
    "error",
    "error_description",
    "error_uri",
];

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
    #[error("invalid client_id (expected 1..=128 printable ASCII without whitespace)")]
    InvalidClientId,
    #[error("invalid URL: {0}")]
    InvalidUrl(&'static str),
    #[error("invalid URL syntax: {0}")]
    UrlParse(#[from] url::ParseError),
    #[error("invalid path: {0}")]
    Path(#[from] PathError),
    #[error("invalid route prefix: {0}")]
    InvalidRoutePrefix(&'static str),
    #[error("invalid endpoint path: {0}")]
    InvalidEndpointPath(&'static str),
    #[error("redirect_uri does not match any allowed prefix")]
    RedirectUriMismatch,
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
    ClientNamePred,
    EndpointNamePred,
    ClientIdPred,
    PublicBaseUrlPred,
    RoutePrefixPred,
    EndpointPathPred
);

pub type ClientName = Refined<String, ClientNamePred>;
pub type EndpointName = Refined<String, EndpointNamePred>;
pub type ClientId = Refined<String, ClientIdPred>;
pub type PublicBaseUrl = Refined<Url, PublicBaseUrlPred>;
pub type RoutePrefix = Refined<CleanPath, RoutePrefixPred>;
pub type EndpointPath = Refined<CleanPath, EndpointPathPred>;

fn validate_ident(v: String) -> Result<String, RefinedError> {
    let ok = (1..=64).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    ok.then_some(v).ok_or(RefinedError::InvalidIdent)
}

impl Predicate<String> for ClientNamePred {
    fn validate(v: String) -> Result<String, RefinedError> {
        validate_ident(v)
    }
}

impl Predicate<String> for EndpointNamePred {
    fn validate(v: String) -> Result<String, RefinedError> {
        validate_ident(v)
    }
}

impl Predicate<String> for ClientIdPred {
    fn validate(v: String) -> Result<String, RefinedError> {
        let ok = (1..=128).contains(&v.len()) && v.bytes().all(|b| (0x21..=0x7E).contains(&b));
        ok.then_some(v).ok_or(RefinedError::InvalidClientId)
    }
}

fn check_url_origin(u: &Url, allow_localhost: bool) -> Result<(), RefinedError> {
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
        check_url_origin(&v, false)?;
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
        check_url_origin(&u, false)?;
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

impl PublicBaseUrl {
    pub fn is_https(&self) -> bool {
        self.0.scheme() == "https"
    }
    pub fn is_loopback_http(&self) -> bool {
        self.0.scheme() == "http"
    }
    pub fn host_str(&self) -> Option<&str> {
        self.0.host_str()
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
    pub fn base_path(&self) -> &str {
        self.0.path().trim_end_matches('/')
    }
    /// Exact issuer string with no trailing slash (RFC 8414 / RFC 9207).
    pub fn as_str(&self) -> &str {
        self.0.as_str().trim_end_matches('/')
    }
    /// Computes the full endpoint path under this public base URL (no trailing slash unless root).
    pub fn full_endpoint_path(&self, endpoint_path: &EndpointPath) -> String {
        let base = self.base_path();
        if endpoint_path.as_clean_path().is_empty() {
            if base.is_empty() {
                "/".to_owned()
            } else {
                base.to_owned()
            }
        } else {
            format!("{base}{}", endpoint_path.to_url_path())
        }
    }
    /// Computes the canonical RFC 8707 resource URI for an endpoint mounted at `endpoint_path`.
    pub fn endpoint_resource(&self, endpoint_path: &EndpointPath) -> CanonicalResource {
        let base = self.base_path();
        let raw = if endpoint_path.as_clean_path().is_empty() {
            format!("{}{}", self.origin(), base)
        } else {
            format!("{}{base}{}", self.origin(), endpoint_path.to_url_path())
        };
        CanonicalResource::parse(&raw).expect("PublicBaseUrl + EndpointPath is a canonical URI")
    }
    /// Path-inserted RFC 9728 well-known path for `endpoint_path`:
    /// `/.well-known/oauth-protected-resource<full_path>` (or root when `full_path == "/"`).
    pub fn well_known_protected_resource_path(&self, endpoint_path: &EndpointPath) -> String {
        let full = self.full_endpoint_path(endpoint_path);
        if full == "/" {
            "/.well-known/oauth-protected-resource".to_owned()
        } else {
            format!("/.well-known/oauth-protected-resource{full}")
        }
    }
    /// Full RFC 9728 `resource_metadata` URL for `endpoint_path`.
    pub fn well_known_protected_resource_url(&self, endpoint_path: &EndpointPath) -> String {
        format!(
            "{}{}",
            self.origin(),
            self.well_known_protected_resource_path(endpoint_path)
        )
    }
    /// Path-inserted RFC 8414 well-known path:
    /// `/.well-known/oauth-authorization-server<base_path>`.
    pub fn well_known_authorization_server_path(&self) -> String {
        format!(
            "/.well-known/oauth-authorization-server{}",
            self.base_path()
        )
    }
}

/// RFC 8707 canonical resource URI (Theorem O5):
/// lowercase scheme + lowercase host, default port stripped, no userinfo, no fragment,
/// no query, clean path without traversal/`\\`/`//`, no trailing slash.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalResource(String);

impl CanonicalResource {
    pub fn parse(raw: &str) -> Result<Self, RefinedError> {
        let clean = precheck_raw_url_path(raw, false)?;
        let u = Url::parse(raw)?;
        check_url_origin(&u, false)?;
        if u.query().is_some() {
            return Err(RefinedError::InvalidUrl("query forbidden"));
        }
        let origin = u.origin().ascii_serialization();
        let canonical = if clean.is_empty() {
            origin
        } else {
            format!("{origin}/{}", clean.segments().join("/"))
        };
        Ok(Self(canonical))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for CanonicalResource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Display for CanonicalResource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for CanonicalResource {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for CanonicalResource {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl FromStr for CanonicalResource {
    type Err = RefinedError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for CanonicalResource {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for CanonicalResource {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::parse(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// Configured client `redirect_uri_prefixes` entry (Theorem O8).
#[derive(Clone, PartialEq, Eq)]
pub struct RedirectUriPrefix {
    url: Url,
    clean_path: CleanPath,
    canonical: String,
}

impl RedirectUriPrefix {
    pub fn parse(raw: &str) -> Result<Self, RefinedError> {
        let clean_path = precheck_raw_url_path(raw, false)?;
        let mut url = Url::parse(raw)?;
        check_url_origin(&url, true)?;
        if url.query().is_some() {
            return Err(RefinedError::InvalidUrl(
                "query forbidden in redirect_uri_prefix",
            ));
        }
        let path_str = clean_path.to_url_path();
        url.set_path(&path_str);
        let canonical = format!("{}{path_str}", url.origin().ascii_serialization());
        Ok(Self {
            url,
            clean_path,
            canonical,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// Strictly matches a candidate `redirect_uri` against this prefix (Theorem O8):
    /// 1. Raw pre-check rejects traversal (`..`, `.`, `%2e`, `..;`), `%2f`, `%5c`, `\\`, `//`,
    ///    `#`, `@`, control chars, and whitespace BEFORE `Url::parse`.
    /// 2. Scheme, host, and effective port MUST match identically.
    /// 3. Path MUST match segment-wise via `CleanPath::strip_prefix` (preventing
    ///    `/oauth/callback-evil` from matching `/oauth/callback`).
    /// 4. Query parameters (if any) MUST NOT collide with reserved OAuth callback params.
    pub fn matches(&self, candidate_raw: &str) -> Result<ValidatedRedirectUri, RefinedError> {
        let cand_path = precheck_raw_url_path(candidate_raw, true)?;
        let cand_url = Url::parse(candidate_raw)?;
        check_url_origin(&cand_url, true)?;

        if cand_url.scheme() != self.url.scheme()
            || cand_url.host() != self.url.host()
            || cand_url.port_or_known_default() != self.url.port_or_known_default()
        {
            return Err(RefinedError::RedirectUriMismatch);
        }

        if cand_path.strip_prefix(&self.clean_path).is_none() {
            return Err(RefinedError::RedirectUriMismatch);
        }

        if cand_url.query().is_some() {
            for (k, _) in cand_url.query_pairs() {
                if RESERVED_REDIRECT_QUERY_KEYS
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(&k))
                {
                    return Err(RefinedError::InvalidUrl(
                        "redirect_uri query collides with reserved OAuth parameter",
                    ));
                }
            }
        }

        Ok(ValidatedRedirectUri {
            raw: candidate_raw.to_owned(),
            url: cand_url,
        })
    }
}

impl fmt::Debug for RedirectUriPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.canonical.fmt(f)
    }
}

impl fmt::Display for RedirectUriPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}

impl FromStr for RedirectUriPrefix {
    type Err = RefinedError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for RedirectUriPrefix {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.canonical)
    }
}

impl<'de> Deserialize<'de> for RedirectUriPrefix {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::parse(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// A `redirect_uri` proven to match one of a client's configured [`RedirectUriPrefix`] entries
/// (private constructor; mintable only via [`RedirectUriPrefix::matches`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedRedirectUri {
    raw: String,
    url: Url,
}

impl ValidatedRedirectUri {
    /// Exact original `redirect_uri` string submitted by the client (for RFC 6749 §4.1.3 exact
    /// equality check on `/token`).
    pub fn raw(&self) -> &str {
        &self.raw
    }

    pub fn origin(&self) -> String {
        self.url.origin().ascii_serialization()
    }

    pub(crate) fn as_url(&self) -> &Url {
        &self.url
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

/// Canonicalizes percent-encoded RFC 3986 unreserved characters (`A-Za-z0-9-._~`) to literals
/// while preserving reserved and non-ASCII percent-escapes verbatim.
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

impl Serialize for CleanPath {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_url_path())
    }
}

impl<'de> Deserialize<'de> for CleanPath {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::parse(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

fn parse_no_trailing_slash_clean_path(
    raw: &str,
    err: impl FnOnce(&'static str) -> RefinedError,
) -> Result<CleanPath, RefinedError> {
    if !raw.starts_with('/') {
        return Err(PathError::MissingLeadingSlash.into());
    }
    if (raw.len() > 1 && raw.ends_with('/'))
        || raw.contains("//")
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(err("invalid syntax"));
    }
    Ok(CleanPath::parse(raw)?)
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
        Self::validate(parse_no_trailing_slash_clean_path(
            raw,
            RefinedError::InvalidRoutePrefix,
        )?)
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

impl Predicate<CleanPath> for EndpointPathPred {
    fn validate(v: CleanPath) -> Result<CleanPath, RefinedError> {
        if v.has_trailing_slash() {
            return Err(RefinedError::InvalidEndpointPath(
                "trailing slash forbidden",
            ));
        }
        if let Some(first) = v.segments().first()
            && RESERVED_ENDPOINT_SEGMENTS
                .iter()
                .any(|r| r.eq_ignore_ascii_case(first))
        {
            return Err(RefinedError::InvalidEndpointPath(
                "reserved OAuth/health endpoint prefix",
            ));
        }
        if v.segments()
            .iter()
            .any(|s| s.chars().any(|c| c.is_whitespace() || c.is_control()))
        {
            return Err(RefinedError::InvalidEndpointPath(
                "whitespace or control chars forbidden",
            ));
        }
        Ok(v)
    }

    fn parse_raw(raw: &str) -> Result<CleanPath, RefinedError> {
        Self::validate(parse_no_trailing_slash_clean_path(
            raw,
            RefinedError::InvalidEndpointPath,
        )?)
    }
}

impl EndpointPath {
    pub fn as_clean_path(&self) -> &CleanPath {
        &self.0
    }
    pub fn to_url_path(&self) -> String {
        self.0.to_url_path()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_resource_normalizes_and_is_idempotent() {
        let cases = [
            ("https://mcp.example.com/mcp", "https://mcp.example.com/mcp"),
            ("HTTPS://MCP.EXAMPLE.COM/mcp", "https://mcp.example.com/mcp"),
            (
                "HTTPS://MCP.EXAMPLE.COM:443/mcp/",
                "https://mcp.example.com/mcp",
            ),
            ("https://mcp.example.com/", "https://mcp.example.com"),
            ("https://mcp.example.com", "https://mcp.example.com"),
            (
                "HTTPS://MCP.EXAMPLE.COM:8443/Team/MCP/",
                "https://mcp.example.com:8443/Team/MCP",
            ),
            ("HTTP://127.0.0.1:8080/mcp/", "http://127.0.0.1:8080/mcp"),
            ("http://[::1]:8080/mcp", "http://[::1]:8080/mcp"),
        ];
        for (input, expected) in cases {
            let r = CanonicalResource::parse(input).unwrap();
            assert_eq!(r.as_str(), expected, "input={input}");
            // Idempotency law: parse(r.as_str()) == Ok(r)
            assert_eq!(CanonicalResource::parse(r.as_str()).unwrap(), r);
        }

        for bad in [
            "https://mcp.example.com/mcp#frag",
            "https://mcp.example.com/mcp?a=1",
            "https://mcp.example.com/mcp/../other",
            "https://mcp.example.com/mcp/%2e%2e/other",
            "https://mcp.example.com/mcp/..;/other",
            "https://mcp.example.com/mcp\\other",
            "https://mcp.example.com/mcp//other",
            "https://user:pass@mcp.example.com/mcp",
            "http://mcp.example.com/mcp",
            "http://localhost:8080/mcp",
            "ftp://mcp.example.com/mcp",
            "mcp.example.com/mcp",
        ] {
            assert!(
                CanonicalResource::parse(bad).is_err(),
                "should reject canonical resource: {bad}"
            );
        }
    }

    #[test]
    fn redirect_uri_prefix_blocks_open_redirects_and_traversal() {
        let prefix = RedirectUriPrefix::parse("https://client.example.com/oauth/callback").unwrap();

        for good in [
            "https://client.example.com/oauth/callback",
            "HTTPS://CLIENT.EXAMPLE.COM/oauth/callback",
            "https://client.example.com:443/oauth/callback",
            "https://client.example.com/oauth/callback/",
            "https://client.example.com/oauth/callback/sub",
            "https://client.example.com/oauth/callback?app=desktop",
        ] {
            assert!(prefix.matches(good).is_ok(), "should accept {good}");
        }

        for bad in [
            "http://client.example.com/oauth/callback",
            "https://client.example.com:8443/oauth/callback",
            "https://client.example.com.evil.com/oauth/callback",
            "https://evil.com/oauth/callback",
            "https://client.example.com@evil.com/oauth/callback",
            "https://client.example.com/oauth/callback-evil",
            "https://client.example.com/oauth/callback.evil",
            "https://client.example.com/oauth",
            "https://client.example.com/oauth/callback/../evil",
            "https://client.example.com/oauth/callback/%2e%2e/evil",
            "https://client.example.com/oauth/callback/%2E%2E/evil",
            "https://client.example.com/oauth/callback/.%2e/evil",
            "https://client.example.com/oauth/callback/..;/evil",
            "https://client.example.com/oauth/callback\\evil",
            "https://client.example.com/oauth/callback//evil",
            "https://client.example.com/oauth/callback%2f..%2fevil",
            "https://client.example.com/oauth/callback%5cevil",
            "https://client.example.com/oauth/callback%00",
            "https://client.example.com/oauth/callback#frag",
            "https://client.example.com/oauth/callback?iss=https://evil.com",
            "https://client.example.com/oauth/callback?CODE=123",
            "https://client.example.com/oauth/callback?state=evil",
            "https://client.example.com/oauth/callback?error=x",
            "javascript:alert(1)",
            "//client.example.com/oauth/callback",
        ] {
            assert!(prefix.matches(bad).is_err(), "should reject {bad}");
        }

        // Loopback localhost & exact port matching
        let lb = RedirectUriPrefix::parse("http://localhost:3118/cb").unwrap();
        assert!(lb.matches("http://localhost:3118/cb").is_ok());
        assert!(lb.matches("http://localhost:3119/cb").is_err());
        assert!(lb.matches("http://127.0.0.1:3118/cb").is_err());

        // Trailing-slash prefix enforcement
        let dir = RedirectUriPrefix::parse("https://client.example.com/cb/").unwrap();
        assert!(dir.matches("https://client.example.com/cb/").is_ok());
        assert!(dir.matches("https://client.example.com/cb/done").is_ok());
        assert!(dir.matches("https://client.example.com/cb").is_err());
    }

    #[test]
    fn public_base_url_and_endpoint_paths_compute_well_known_urls() {
        let base = PublicBaseUrl::from_str("HTTPS://MCP.EXAMPLE.COM:443/").unwrap();
        assert_eq!(base.as_str(), "https://mcp.example.com");
        assert_eq!(base.base_path(), "");
        assert_eq!(
            base.well_known_authorization_server_path(),
            "/.well-known/oauth-authorization-server"
        );

        let ep = EndpointPath::from_str("/mcp").unwrap();
        assert_eq!(
            base.endpoint_resource(&ep).as_str(),
            "https://mcp.example.com/mcp"
        );
        assert_eq!(
            base.well_known_protected_resource_path(&ep),
            "/.well-known/oauth-protected-resource/mcp"
        );
        assert_eq!(
            base.well_known_protected_resource_url(&ep),
            "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
        );

        let root_ep = EndpointPath::from_str("/").unwrap();
        assert_eq!(
            base.endpoint_resource(&root_ep).as_str(),
            "https://mcp.example.com"
        );
        assert_eq!(
            base.well_known_protected_resource_path(&root_ep),
            "/.well-known/oauth-protected-resource"
        );

        for reserved in [
            "/authorize",
            "/token",
            "/.well-known/foo",
            "/healthz",
            "/mcp/",
        ] {
            assert!(
                EndpointPath::from_str(reserved).is_err(),
                "should reject reserved/bad endpoint path {reserved}"
            );
        }
    }

    #[test]
    fn client_name_and_endpoint_name_are_distinct_nominal_types() {
        assert_ne!(
            std::any::TypeId::of::<ClientName>(),
            std::any::TypeId::of::<EndpointName>()
        );
        assert_eq!(
            ClientName::from_str("alpha_1-a").unwrap().as_str(),
            "alpha_1-a"
        );
        assert_eq!(
            EndpointName::from_str("work_1-b").unwrap().as_str(),
            "work_1-b"
        );
        for bad in ["", "bad/name", "has space", &"a".repeat(65)] {
            assert_eq!(ClientName::from_str(bad), Err(RefinedError::InvalidIdent));
            assert_eq!(EndpointName::from_str(bad), Err(RefinedError::InvalidIdent));
        }
    }
}
