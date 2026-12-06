//! Unified HTTP(S) URL parser/normalizer ([`parse_http_url`]) and validated public base URL
//! ([`PublicBaseUrl`]) shared by `gateway-auth`, `token-vault`, and `mcp-gateway`.

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use url::{Host, Url};

use crate::path::{CleanPath, PathError};

/// Error returned when parsing an HTTP(S) URL or [`PublicBaseUrl`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UrlError {
    #[error("invalid URL: {0}")]
    Invalid(&'static str),
    #[error("invalid URL syntax: {0}")]
    Parse(#[from] url::ParseError),
    #[error("invalid URL path: {0}")]
    Path(#[from] PathError),
}

/// Classification of a validated HTTP(S) URL host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HttpHostKind {
    /// Exact canonical dotted-quad IPv4 loopback (`127.0.0.1`).
    LoopbackV4,
    /// IPv6 loopback (`[::1]`, canonicalized from equivalent forms such as `[0:0:0:0:0:0:0:1]`).
    LoopbackV6,
    /// Exact ASCII-case-insensitive `localhost` hostname (trailing-dot `localhost.` is rejected).
    Localhost,
    /// Any other valid domain or non-loopback IP address.
    Other,
}

impl HttpHostKind {
    /// Returns `true` for exact loopback IP literals (`127.0.0.1` or `[::1]`).
    #[must_use]
    pub const fn is_loopback_ip(self) -> bool {
        matches!(self, Self::LoopbackV4 | Self::LoopbackV6)
    }

    /// Returns `true` for any loopback host (`127.0.0.1`, `[::1]`, or `localhost`).
    #[must_use]
    pub const fn is_loopback(self) -> bool {
        matches!(self, Self::LoopbackV4 | Self::LoopbackV6 | Self::Localhost)
    }
}

/// Policy controlling which HTTP(S) URL forms [`parse_http_url`] accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HttpUrlPolicy {
    /// Allows cleartext `http://127.0.0.1` and `http://[::1]` (exact loopback IPs).
    pub allow_http_loopback_ip: bool,
    /// Allows cleartext `http://localhost` (e.g. RFC 8252 loopback redirect URIs).
    /// Overridden (rejected) when `forbid_localhost` is `true`.
    pub allow_http_localhost: bool,
    /// Allows an optional `?query` component.
    pub allow_query: bool,
    /// Allows a trailing `'/'` on non-root paths (e.g. `"/prefix/"`).
    /// When `false`, non-root paths ending in `'/'` are rejected; the canonical root
    /// path `"/"` (e.g. `"https://example.com/"`) is always accepted.
    pub allow_trailing_slash: bool,
    /// Forbids the `localhost` hostname on ALL schemes (`http://` and `https://`).
    pub forbid_localhost: bool,
}

impl HttpUrlPolicy {
    /// Policy used by [`PublicBaseUrl::parse`]: `https://` or exact loopback IP `http://`,
    /// no `localhost`, no query; trailing slash in raw input is accepted here and stripped by
    /// [`PublicBaseUrl::parse`] during base-path canonicalization.
    pub const PUBLIC_BASE_URL: Self = Self {
        allow_http_loopback_ip: true,
        allow_http_localhost: false,
        allow_query: false,
        allow_trailing_slash: true,
        forbid_localhost: true,
    };
}

/// Strictly validated and normalized HTTP(S) URL returned by [`parse_http_url`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    url: Url,
    clean_path: CleanPath,
    host_kind: HttpHostKind,
    explicit_port: Option<u16>,
    is_https: bool,
    query: Option<String>,
    raw_canonical: String,
}

impl ParsedHttpUrl {
    /// Borrows the validated, path-canonicalized [`url::Url`].
    #[must_use]
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Consumes `self` and returns the validated, path-canonicalized [`url::Url`].
    #[must_use]
    pub fn into_url(self) -> Url {
        self.url
    }

    /// Borrows the validated [`CleanPath`].
    #[must_use]
    pub fn clean_path(&self) -> &CleanPath {
        &self.clean_path
    }

    /// Returns the classified [`HttpHostKind`].
    #[must_use]
    pub const fn host_kind(&self) -> HttpHostKind {
        self.host_kind
    }

    /// Returns the explicit port present in the raw authority (including `:80`/`:443`), if any.
    #[must_use]
    pub const fn explicit_port(&self) -> Option<u16> {
        self.explicit_port
    }

    /// Returns the effective TCP port (`443` for default `https`, `80` for default `http`).
    #[must_use]
    pub const fn effective_port(&self) -> u16 {
        match self.explicit_port {
            Some(port) => port,
            None if self.is_https => 443,
            None => 80,
        }
    }

    /// Returns `true` when the scheme is `https`.
    #[must_use]
    pub const fn is_https(&self) -> bool {
        self.is_https
    }

    /// Returns `true` when the scheme is `http` (always loopback under [`parse_http_url`]).
    #[must_use]
    pub const fn is_loopback_http(&self) -> bool {
        !self.is_https
    }

    /// Returns the normalized query string (without leading `'?'`), if present.
    #[must_use]
    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    /// Returns the canonical URL string (`scheme://host[:port]/path[?query]`).
    #[must_use]
    pub fn raw_canonical(&self) -> &str {
        &self.raw_canonical
    }

    /// Returns the ASCII serialization of the URL's origin (`scheme://host[:port]`).
    #[must_use]
    pub fn origin(&self) -> String {
        self.url.origin().ascii_serialization()
    }

    /// Returns the canonical parsed host string (bracketed for IPv6, e.g. `"[::1]"`).
    #[must_use]
    pub fn host_str(&self) -> &str {
        self.url.host_str().unwrap_or_default()
    }
}

/// Anchored scheme check strictly at byte 0 of `raw`, eliminating `find("://")`
/// parser differentials (e.g. `https:example.com/a://b`, `foo:https://...`).
fn strip_anchored_http_scheme(raw: &str) -> Result<(&'static str, &str), UrlError> {
    if let Some(prefix) = raw.get(..8)
        && prefix.eq_ignore_ascii_case("https://")
    {
        return Ok(("https", &raw[8..]));
    }
    if let Some(prefix) = raw.get(..7)
        && prefix.eq_ignore_ascii_case("http://")
    {
        return Ok(("http", &raw[7..]));
    }
    Err(UrlError::Invalid("URL must begin with https:// or http://"))
}

fn contains_encoded_backslash(raw: &str) -> bool {
    raw.as_bytes()
        .windows(3)
        .any(|w| w[0] == b'%' && w[1] == b'5' && matches!(w[2], b'c' | b'C'))
}

fn precheck_forbidden_raw_bytes(raw: &str) -> Result<(), UrlError> {
    if raw.is_empty() {
        return Err(UrlError::Invalid("empty URL"));
    }
    if raw
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\\' || b == b'#' || b.is_ascii_whitespace())
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(UrlError::Invalid("forbidden character in URL"));
    }
    if contains_encoded_backslash(raw) {
        return Err(UrlError::Invalid("encoded backslash (%5C) forbidden"));
    }
    Ok(())
}

fn parse_nonzero_port(port_str: &str) -> Result<u16, UrlError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UrlError::Invalid("invalid port"));
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| UrlError::Invalid("port out of range"))?;
    if port == 0 {
        return Err(UrlError::Invalid("port 0 forbidden"));
    }
    if port_str.starts_with('0') {
        return Err(UrlError::Invalid("non-canonical port with leading zero"));
    }
    Ok(port)
}

/// Splits raw `host[:port]` authority BEFORE `Url::parse` so explicit default ports
/// (`:80`, `:443`) are preserved, port `0` is rejected early, and userinfo or `%`-encoded
/// host smuggling cannot slip past WHATWG normalization.
fn parse_raw_authority(authority: &str) -> Result<(&str, Option<u16>), UrlError> {
    if authority.is_empty() {
        return Err(UrlError::Invalid("host required"));
    }
    if authority.contains('@') {
        return Err(UrlError::Invalid("userinfo forbidden"));
    }
    if authority.contains('%') {
        return Err(UrlError::Invalid("percent-encoding in authority forbidden"));
    }

    if authority.starts_with('[') {
        let Some(close_idx) = authority.find(']') else {
            return Err(UrlError::Invalid("unterminated IPv6 host"));
        };
        let raw_host = &authority[..=close_idx];
        let tail = &authority[close_idx + 1..];
        if tail.is_empty() {
            return Ok((raw_host, None));
        }
        let Some(port_str) = tail.strip_prefix(':') else {
            return Err(UrlError::Invalid("invalid characters after IPv6 host"));
        };
        let port = parse_nonzero_port(port_str)?;
        Ok((raw_host, Some(port)))
    } else if let Some((raw_host, port_str)) = authority.split_once(':') {
        if raw_host.is_empty() || port_str.contains(':') {
            return Err(UrlError::Invalid("invalid host or port syntax"));
        }
        let port = parse_nonzero_port(port_str)?;
        Ok((raw_host, Some(port)))
    } else {
        Ok((authority, None))
    }
}

fn classify_and_validate_host(url: &Url, raw_host: &str) -> Result<HttpHostKind, UrlError> {
    let host = url.host().ok_or(UrlError::Invalid("host required"))?;
    match host {
        Host::Ipv4(ip) => {
            // Require exact canonical dotted-quad IPv4 literal: rejects shorthand (`127.1`),
            // octal (`0177.0.0.1`), hex (`0x7f000001`), decimal integer (`2130706433`),
            // trailing dot (`127.0.0.1.`), and fullwidth IDNA-mapped digits.
            if raw_host != ip.to_string() {
                return Err(UrlError::Invalid("non-canonical IPv4 literal forbidden"));
            }
            if ip == Ipv4Addr::LOCALHOST {
                Ok(HttpHostKind::LoopbackV4)
            } else {
                Ok(HttpHostKind::Other)
            }
        }
        Host::Ipv6(ip) => {
            if ip == Ipv6Addr::LOCALHOST {
                Ok(HttpHostKind::LoopbackV6)
            } else {
                Ok(HttpHostKind::Other)
            }
        }
        Host::Domain(d) => {
            // Reject trailing-dot `localhost.` (including IDNA-mapped full stops like U+3002).
            if (d.ends_with('.') && d.trim_end_matches('.').eq_ignore_ascii_case("localhost"))
                || (raw_host.ends_with('.')
                    && raw_host
                        .trim_end_matches('.')
                        .eq_ignore_ascii_case("localhost"))
            {
                return Err(UrlError::Invalid("trailing-dot localhost forbidden"));
            }
            if d.eq_ignore_ascii_case("localhost") {
                if !raw_host.eq_ignore_ascii_case("localhost") {
                    return Err(UrlError::Invalid(
                        "non-canonical localhost literal forbidden",
                    ));
                }
                Ok(HttpHostKind::Localhost)
            } else {
                Ok(HttpHostKind::Other)
            }
        }
    }
}

fn enforce_scheme_and_host_policy(
    is_https: bool,
    host_kind: HttpHostKind,
    policy: HttpUrlPolicy,
) -> Result<(), UrlError> {
    if policy.forbid_localhost && host_kind == HttpHostKind::Localhost {
        return Err(UrlError::Invalid("localhost host forbidden"));
    }
    if !is_https {
        match host_kind {
            HttpHostKind::LoopbackV4 | HttpHostKind::LoopbackV6 => {
                if !policy.allow_http_loopback_ip {
                    return Err(UrlError::Invalid("http loopback IP forbidden"));
                }
            }
            HttpHostKind::Localhost => {
                if !policy.allow_http_localhost {
                    return Err(UrlError::Invalid(
                        "http requires exact loopback IP (127.0.0.1 or [::1])",
                    ));
                }
            }
            HttpHostKind::Other => {
                return Err(UrlError::Invalid(if policy.allow_http_localhost {
                    "http requires loopback host (127.0.0.1, [::1], or localhost)"
                } else if policy.allow_http_loopback_ip {
                    "http requires exact loopback IP (127.0.0.1 or [::1])"
                } else {
                    "https scheme required"
                }));
            }
        }
    }
    Ok(())
}

/// Parses, strictly validates, and normalizes an HTTP(S) URL according to `policy`.
///
/// Pre-parse checks (before WHATWG [`url::Url::parse`] can normalize anything):
/// - Rejects empty strings, ASCII/Unicode control characters, whitespace, `#`, `\`, and `%5C`/`%5c`.
/// - Requires an anchored case-insensitive `https://` or `http://` scheme at byte 0.
/// - Rejects empty host, `@` userinfo, `%`-encoding in authority, empty port, port `0`,
///   and ports with leading zeros.
/// - Validates raw path segments strictly through [`CleanPath::parse`] and enforces
///   `policy.allow_query` and `policy.allow_trailing_slash`.
///
/// Post-parse checks:
/// - Rejects scheme or port differentials, userinfo, fragment, port `0`, non-canonical IPv4
///   literals (`127.1`, `0177.0.0.1`, integer/hex IPs, `127.0.0.1.`), and trailing-dot `localhost.`.
/// - Canonicalizes IPv6 loopback representations (e.g. `[0:0:0:0:0:0:0:1]` -> `[::1]`) via
///   [`url::Host::Ipv6`].
/// - Re-applies [`CleanPath`] via [`url::Url::set_path`] and verifies verbatim round-trip equality.
pub fn parse_http_url(raw: &str, policy: HttpUrlPolicy) -> Result<ParsedHttpUrl, UrlError> {
    precheck_forbidden_raw_bytes(raw)?;
    let (expected_scheme, rest) = strip_anchored_http_scheme(raw)?;
    let is_https = expected_scheme == "https";

    let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (raw_host, explicit_port) = parse_raw_authority(&rest[..auth_end])?;
    let after_auth = &rest[auth_end..];

    let (raw_path, raw_query) = match after_auth.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (after_auth, None),
    };
    if raw_query.is_some() && !policy.allow_query {
        return Err(UrlError::Invalid("query forbidden"));
    }

    let clean_path = if raw_path.is_empty() {
        CleanPath::root()
    } else {
        CleanPath::parse(raw_path)?
    };
    if !policy.allow_trailing_slash && clean_path.has_trailing_slash() {
        return Err(UrlError::Invalid("trailing slash forbidden"));
    }

    let mut url = Url::parse(raw)?;
    if url.scheme() != expected_scheme {
        return Err(UrlError::Invalid("scheme differential rejected"));
    }
    if url.cannot_be_a_base() {
        return Err(UrlError::Invalid("URL cannot be a base"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UrlError::Invalid("userinfo forbidden"));
    }
    if url.fragment().is_some() {
        return Err(UrlError::Invalid("fragment forbidden"));
    }
    if url.port() == Some(0) {
        return Err(UrlError::Invalid("port 0 forbidden"));
    }
    let expected_effective_port = explicit_port.unwrap_or(if is_https { 443 } else { 80 });
    if url.port_or_known_default() != Some(expected_effective_port) {
        return Err(UrlError::Invalid("port differential rejected"));
    }
    if !policy.allow_query && url.query().is_some() {
        return Err(UrlError::Invalid("query forbidden"));
    }

    let host_kind = classify_and_validate_host(&url, raw_host)?;
    enforce_scheme_and_host_policy(is_https, host_kind, policy)?;

    url.set_path(clean_path.as_str());
    if url.path() != clean_path.as_str() {
        return Err(UrlError::Invalid("path failed canonical round-trip"));
    }

    let query = url.query().map(str::to_owned);
    let raw_canonical = url.as_str().to_owned();

    Ok(ParsedHttpUrl {
        url,
        clean_path,
        host_kind,
        explicit_port,
        is_https,
        query,
        raw_canonical,
    })
}

/// Strictly validated public base URL without trailing slash, userinfo, query, or fragment.
///
/// Allowed schemes and hosts:
/// - `https://` with any valid non-`localhost` host.
/// - `http://127.0.0.1` or `http://[::1]` (exact loopback IPs only; `localhost` is rejected
///   to avoid DNS/loopback ambiguity and cookie-scope surprises).
///
/// Any non-empty path is validated through [`CleanPath`] prior to `url::Url::parse` via
/// [`parse_http_url`] so WHATWG normalization cannot silently collapse traversal segments or
/// invalid escapes; trailing slashes are stripped during canonicalization.
#[derive(Clone, Debug)]
pub struct PublicBaseUrl {
    url: Url,
    base_path: CleanPath,
    canonical: String,
}

impl PublicBaseUrl {
    /// Parses, validates, and canonicalizes a `PublicBaseUrl`.
    pub fn parse(raw: &str) -> Result<Self, UrlError> {
        let parsed = parse_http_url(raw, HttpUrlPolicy::PUBLIC_BASE_URL)?;
        let base_path = parsed.clean_path.without_trailing_slash();

        let mut url = parsed.url;
        url.set_path(base_path.as_str());
        if url.path() != base_path.as_str() {
            return Err(UrlError::Invalid("path failed canonical round-trip"));
        }

        let origin = url.origin().ascii_serialization();
        let canonical = if base_path.is_root() {
            origin
        } else {
            format!("{origin}{}", base_path.as_str())
        };

        Ok(Self {
            url,
            base_path,
            canonical,
        })
    }

    /// Returns the exact canonical URL string with no trailing slash
    /// (e.g. `"https://mcp.example.com"` or `"https://mcp.example.com/gw"`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// Borrows the underlying canonical [`url::Url`].
    #[must_use]
    pub fn as_url(&self) -> &Url {
        &self.url
    }

    /// Returns the ASCII serialization of the URL's origin (`scheme://host[:port]`).
    #[must_use]
    pub fn origin(&self) -> String {
        self.url.origin().ascii_serialization()
    }

    /// Returns `host` or `host:port` (non-default port only), matching HTTP `Host` headers.
    #[must_use]
    pub fn authority(&self) -> String {
        let host = self.host_str();
        self.url
            .port()
            .map_or_else(|| host.to_owned(), |port| format!("{host}:{port}"))
    }

    /// Returns the parsed host string (bracketed for IPv6, e.g. `"[::1]"`).
    #[must_use]
    pub fn host_str(&self) -> &str {
        self.url.host_str().unwrap_or_default()
    }

    /// Returns the normalized host for RFC 6265 cookie-isolation comparison:
    /// ASCII-lowercased with trailing DNS root dots stripped (IPv6 remains bracketed).
    #[must_use]
    pub fn host_normalized(&self) -> String {
        self.host_str().trim_end_matches('.').to_ascii_lowercase()
    }

    /// Returns the explicit non-default port, if any.
    #[must_use]
    pub fn port(&self) -> Option<u16> {
        self.url.port()
    }

    /// Returns the effective TCP port (`443` for default `https`, `80` for default `http`).
    #[must_use]
    pub fn effective_port(&self) -> u16 {
        self.url
            .port_or_known_default()
            .unwrap_or(if self.is_https() { 443 } else { 80 })
    }

    /// Returns `true` when the scheme is `https`.
    #[must_use]
    pub fn is_https(&self) -> bool {
        self.url.scheme() == "https"
    }

    /// Returns `true` when the scheme is loopback `http` (`127.0.0.1` or `[::1]`).
    #[must_use]
    pub fn is_loopback_http(&self) -> bool {
        self.url.scheme() == "http"
    }

    /// Returns the validated base path (`"/"` for root, or `"/prefix"` without trailing slash).
    #[must_use]
    pub fn base_path(&self) -> &CleanPath {
        &self.base_path
    }

    /// Returns `""` when mounted at root `"/"`, or `"/prefix"` otherwise.
    #[must_use]
    pub fn base_path_prefix(&self) -> &str {
        if self.base_path.is_root() {
            ""
        } else {
            self.base_path.as_str()
        }
    }

    /// Joins `path` onto this base URL's path and returns the canonical URL string.
    ///
    /// When both `self.base_path()` and `path` are `"/"`, returns `self.origin()`
    /// (matching `self.as_str()` with no trailing slash).
    #[must_use]
    pub fn join_path(&self, path: &CleanPath) -> String {
        let combined = self.base_path.join(path);
        if combined.is_root() {
            self.origin()
        } else {
            format!("{}{}", self.origin(), combined.as_str())
        }
    }
}

impl PartialEq for PublicBaseUrl {
    fn eq(&self, other: &Self) -> bool {
        self.canonical == other.canonical
    }
}

impl Eq for PublicBaseUrl {}

impl PartialOrd for PublicBaseUrl {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PublicBaseUrl {
    fn cmp(&self, other: &Self) -> Ordering {
        self.canonical.cmp(&other.canonical)
    }
}

impl Hash for PublicBaseUrl {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.canonical.hash(state);
    }
}

impl AsRef<str> for PublicBaseUrl {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for PublicBaseUrl {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for PublicBaseUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}

impl FromStr for PublicBaseUrl {
    type Err = UrlError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for PublicBaseUrl {
    type Error = UrlError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for PublicBaseUrl {
    type Error = UrlError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl Serialize for PublicBaseUrl {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.canonical)
    }
}

impl<'de> Deserialize<'de> for PublicBaseUrl {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PERMISSIVE_LOOPBACK_POLICY: HttpUrlPolicy = HttpUrlPolicy {
        allow_http_loopback_ip: true,
        allow_http_localhost: true,
        allow_query: true,
        allow_trailing_slash: true,
        forbid_localhost: false,
    };

    const STRICT_HTTPS_ONLY_POLICY: HttpUrlPolicy = HttpUrlPolicy {
        allow_http_loopback_ip: false,
        allow_http_localhost: false,
        allow_query: false,
        allow_trailing_slash: false,
        forbid_localhost: true,
    };

    #[test]
    fn parse_http_url_classifies_hosts_canonicalizes_ipv6_and_preserves_explicit_port() {
        let v4 =
            parse_http_url("HTTP://127.0.0.1:80/cb?app=mcp", PERMISSIVE_LOOPBACK_POLICY).unwrap();
        assert!(!v4.is_https());
        assert!(v4.is_loopback_http());
        assert_eq!(v4.host_kind(), HttpHostKind::LoopbackV4);
        assert!(v4.host_kind().is_loopback_ip());
        assert!(v4.host_kind().is_loopback());
        assert_eq!(v4.explicit_port(), Some(80));
        assert_eq!(v4.effective_port(), 80);
        assert_eq!(v4.clean_path().as_str(), "/cb");
        assert_eq!(v4.query(), Some("app=mcp"));
        assert_eq!(v4.host_str(), "127.0.0.1");
        assert_eq!(v4.origin(), "http://127.0.0.1");
        assert_eq!(v4.raw_canonical(), "http://127.0.0.1/cb?app=mcp");

        // IPv6 loopback canonicalization: `[0:0:0:0:0:0:0:1]`, `[0::1]`, `[::0001]` all match `[::1]`
        let v6_short = parse_http_url("http://[::1]:8080/mcp", PERMISSIVE_LOOPBACK_POLICY).unwrap();
        let v6_full = parse_http_url(
            "http://[0:0:0:0:0:0:0:1]:8080/mcp",
            PERMISSIVE_LOOPBACK_POLICY,
        )
        .unwrap();
        let v6_zero = parse_http_url("http://[0::1]:8080/mcp", PERMISSIVE_LOOPBACK_POLICY).unwrap();
        let v6_padded =
            parse_http_url("http://[::0001]:8080/mcp", PERMISSIVE_LOOPBACK_POLICY).unwrap();
        for parsed in [&v6_short, &v6_full, &v6_zero, &v6_padded] {
            assert_eq!(parsed.host_kind(), HttpHostKind::LoopbackV6);
            assert!(parsed.host_kind().is_loopback_ip());
            assert!(parsed.host_kind().is_loopback());
            assert_eq!(parsed.host_str(), "[::1]");
            assert_eq!(parsed.raw_canonical(), "http://[::1]:8080/mcp");
            assert_eq!(parsed.url(), v6_short.url());
            assert_eq!(parsed.explicit_port(), Some(8080));
        }

        // Localhost host kind (case-insensitive ASCII)
        let lh = parse_http_url("HTTP://LOCALHOST/cb", PERMISSIVE_LOOPBACK_POLICY).unwrap();
        assert_eq!(lh.host_kind(), HttpHostKind::Localhost);
        assert!(!lh.host_kind().is_loopback_ip());
        assert!(lh.host_kind().is_loopback());
        assert_eq!(lh.explicit_port(), None);
        assert_eq!(lh.effective_port(), 80);
        assert_eq!(lh.raw_canonical(), "http://localhost/cb");

        // Regular HTTPS domain + explicit default port + canonical path normalization
        let https = parse_http_url(
            "HTTPS://API.EXAMPLE.COM:443/v1/%61dmin/%e6%97%a5?k=1&u=a@b",
            PERMISSIVE_LOOPBACK_POLICY,
        )
        .unwrap();
        assert!(https.is_https());
        assert!(!https.is_loopback_http());
        assert_eq!(https.host_kind(), HttpHostKind::Other);
        assert!(!https.host_kind().is_loopback());
        assert_eq!(https.explicit_port(), Some(443));
        assert_eq!(https.effective_port(), 443);
        assert_eq!(https.clean_path().as_str(), "/v1/admin/%E6%97%A5");
        assert_eq!(https.query(), Some("k=1&u=a@b"));
        assert_eq!(
            https.raw_canonical(),
            "https://api.example.com/v1/admin/%E6%97%A5?k=1&u=a@b"
        );
        // Canonical string round-trips idempotently
        let reparsed = parse_http_url(https.raw_canonical(), PERMISSIVE_LOOPBACK_POLICY).unwrap();
        assert_eq!(reparsed.raw_canonical(), https.raw_canonical());
        assert_eq!(reparsed.clean_path(), https.clean_path());
        assert_eq!(reparsed.query(), https.query());

        // Canonical dotted-quad non-loopback IPv4 is accepted over HTTPS as HttpHostKind::Other
        let pub_v4 =
            parse_http_url("https://192.0.2.10:8443/api", STRICT_HTTPS_ONLY_POLICY).unwrap();
        assert_eq!(pub_v4.host_kind(), HttpHostKind::Other);
        assert_eq!(pub_v4.raw_canonical(), "https://192.0.2.10:8443/api");
    }

    #[test]
    fn parse_http_url_enforces_every_policy_flag() {
        // 1. allow_http_loopback_ip
        assert!(parse_http_url("http://127.0.0.1:8080/cb", STRICT_HTTPS_ONLY_POLICY).is_err());
        assert!(parse_http_url("http://[::1]:8080/cb", STRICT_HTTPS_ONLY_POLICY).is_err());
        assert!(parse_http_url("http://127.0.0.1:8080/cb", HttpUrlPolicy::PUBLIC_BASE_URL).is_ok());
        assert!(parse_http_url("http://[::1]:8080/cb", HttpUrlPolicy::PUBLIC_BASE_URL).is_ok());

        // 2. allow_http_localhost vs forbid_localhost
        let allow_https_lh_only = HttpUrlPolicy {
            allow_http_loopback_ip: true,
            allow_http_localhost: false,
            allow_query: false,
            allow_trailing_slash: true,
            forbid_localhost: false,
        };
        assert!(parse_http_url("http://localhost:8080/cb", allow_https_lh_only).is_err());
        assert!(parse_http_url("https://localhost:8443/cb", allow_https_lh_only).is_ok());

        // forbid_localhost overrides even allow_http_localhost and blocks https://localhost
        let forbid_lh_even_if_flag = HttpUrlPolicy {
            allow_http_loopback_ip: true,
            allow_http_localhost: true,
            allow_query: false,
            allow_trailing_slash: true,
            forbid_localhost: true,
        };
        assert!(parse_http_url("http://localhost:8080/cb", forbid_lh_even_if_flag).is_err());
        assert!(parse_http_url("https://localhost:8443/cb", forbid_lh_even_if_flag).is_err());
        assert!(
            parse_http_url("https://localhost:8443/cb", HttpUrlPolicy::PUBLIC_BASE_URL).is_err()
        );

        // 3. allow_query
        assert!(parse_http_url("https://example.com/cb?a=1", STRICT_HTTPS_ONLY_POLICY).is_err());
        assert!(parse_http_url("https://example.com/cb?", STRICT_HTTPS_ONLY_POLICY).is_err());
        assert!(parse_http_url("https://example.com?a=1", STRICT_HTTPS_ONLY_POLICY).is_err());
        let with_q = parse_http_url("https://example.com?a=1", PERMISSIVE_LOOPBACK_POLICY).unwrap();
        assert_eq!(with_q.clean_path(), &CleanPath::root());
        assert_eq!(with_q.query(), Some("a=1"));
        assert_eq!(with_q.raw_canonical(), "https://example.com/?a=1");

        // 4. allow_trailing_slash
        assert!(parse_http_url("https://example.com/gw/", STRICT_HTTPS_ONLY_POLICY).is_err());
        // Root "/" is the canonical root path (not a trailing slash after a segment)
        let root_ok = parse_http_url("https://example.com/", STRICT_HTTPS_ONLY_POLICY).unwrap();
        assert_eq!(root_ok.clean_path(), &CleanPath::root());
        assert_eq!(root_ok.raw_canonical(), "https://example.com/");
        let keep_slash =
            parse_http_url("https://example.com/gw/", PERMISSIVE_LOOPBACK_POLICY).unwrap();
        assert_eq!(keep_slash.clean_path().as_str(), "/gw/");
        assert_eq!(keep_slash.raw_canonical(), "https://example.com/gw/");
    }

    #[test]
    fn parse_http_url_rejects_anchored_scheme_bypasses_non_canonical_ips_and_smuggling() {
        for bad in [
            // Empty / control / whitespace
            "",
            " https://example.com",
            "https://example.com ",
            "https://example.com/a\tb",
            "https://example.com/a\nb",
            "https://example.com/a\r\nb",
            "https://example.com/a\x00b",
            "https://example.com/a\x7fb",
            "https://example.com/a\u{00a0}b",
            // Anchored scheme bypasses (no find("://"))
            "https:example.com/a://b",
            "http:127.0.0.1/a://b",
            "foo:https://example.com",
            "javascript://https://example.com/%0aalert(1)",
            "ftp://example.com",
            "https:/example.com",
            "example.com/https://evil.com",
            // Non-canonical IPv4 literals (shorthand, octal, hex, integer, trailing dot, fullwidth)
            "http://127.1/cb",
            "http://127.1:8080/cb",
            "http://127.0.1/cb",
            "http://0177.0.0.1/cb",
            "http://0177.0000.0000.0001/cb",
            "http://127.00.0.1/cb",
            "http://0x7f.0.0.1/cb",
            "http://0x7f000001/cb",
            "http://0X7F000001/cb",
            "http://2130706433/cb",
            "http://127.0.0.1./cb",
            "https://127.1/cb",
            "https://0177.0.0.1/cb",
            "https://2130706433/cb",
            "https://3232235777/cb",
            "https://192.168.1/cb",
            "https://010.0.0.1/cb",
            "https://\u{ff11}\u{ff12}\u{ff17}.\u{ff10}.\u{ff10}.\u{ff11}/cb",
            // Non-loopback HTTP hosts (including IPv4-mapped IPv6 loopback)
            "http://example.com/cb",
            "http://127.0.0.2/cb",
            "http://0.0.0.0/cb",
            "http://[::]/cb",
            "http://[::ffff:127.0.0.1]/cb",
            "http://[::ffff:7f00:1]/cb",
            "http://sub.localhost/cb",
            // Trailing-dot localhost and non-ASCII IDNA localhost
            "http://localhost./cb",
            "http://LOCALHOST./cb",
            "https://localhost./cb",
            "https://LOCALHOST../cb",
            "http://localhost\u{3002}/cb",
            "https://localhost\u{3002}/cb",
            "http://\u{ff4c}ocalhost/cb",
            "https://\u{ff4c}ocalhost/cb",
            // Userinfo & percent-encoded authority smuggling
            "https://user:pass@example.com/cb",
            "https://user@example.com/cb",
            "https://@example.com/cb",
            "http://127.0.0.1@evil.com/cb",
            "http://%6cocalhost/cb",
            "http://127%2e0%2e0%2e1/cb",
            "https://example.com%5C@evil.com/cb",
            // Backslashes and %5C
            "https://example.com\\@evil.com/cb",
            "https://example.com/a\\b",
            "https://example.com/a%5cb",
            "https://example.com/a%5Cb",
            "https://example.com/cb?p=a%5Cb",
            // Empty host / invalid port / port 0 / leading-zero port
            "https://",
            "https:///path",
            "https://?q=1",
            "https://:443/path",
            "https://example.com:/cb",
            "https://example.com:0/cb",
            "http://127.0.0.1:0/cb",
            "http://[::1]:0/cb",
            "https://example.com:0443/cb",
            "http://127.0.0.1:080/cb",
            "https://example.com:65536/cb",
            "https://[::1/cb",
            "https://[::1]extra/cb",
            // Fragments
            "https://example.com#frag",
            "https://example.com/cb#frag",
            "https://example.com/cb?a=1#frag",
            // CleanPath traversal & malformed percent-encoding
            "https://example.com/a/../b",
            "https://example.com/a/%2e%2e/b",
            "https://example.com/a/%%32e%%32e/b",
            "https://example.com/a/..;/b",
            "https://example.com/a//b",
            "https://example.com//",
            "https://example.com/a%2fb",
            "https://example.com/a%00b",
        ] {
            assert!(
                parse_http_url(bad, PERMISSIVE_LOOPBACK_POLICY).is_err(),
                "parse_http_url must reject {bad:?}"
            );
        }
    }

    #[test]
    fn accepts_https_and_exact_loopback_http_and_canonicalizes() {
        let root = PublicBaseUrl::parse("HTTPS://MCP.EXAMPLE.COM:443/").unwrap();
        assert_eq!(root.as_str(), "https://mcp.example.com");
        assert_eq!(root.to_string(), "https://mcp.example.com");
        assert_eq!(root.origin(), "https://mcp.example.com");
        assert_eq!(root.authority(), "mcp.example.com");
        assert_eq!(root.host_str(), "mcp.example.com");
        assert_eq!(root.host_normalized(), "mcp.example.com");
        assert_eq!(root.port(), None);
        assert_eq!(root.effective_port(), 443);
        assert!(root.is_https());
        assert!(!root.is_loopback_http());
        assert_eq!(root.base_path(), &CleanPath::root());
        assert_eq!(root.base_path_prefix(), "");
        assert_eq!(PublicBaseUrl::parse(root.as_str()), Ok(root.clone()));

        let sub = PublicBaseUrl::parse("https://auth.example.com:8443/gw/").unwrap();
        assert_eq!(sub.as_str(), "https://auth.example.com:8443/gw");
        assert_eq!(sub.origin(), "https://auth.example.com:8443");
        assert_eq!(sub.authority(), "auth.example.com:8443");
        assert_eq!(sub.port(), Some(8443));
        assert_eq!(sub.effective_port(), 8443);
        assert_eq!(sub.base_path().as_str(), "/gw");
        assert_eq!(sub.base_path_prefix(), "/gw");
        assert_eq!(PublicBaseUrl::parse(sub.as_str()), Ok(sub.clone()));

        let v4 = PublicBaseUrl::parse("http://127.0.0.1:8092").unwrap();
        assert!(v4.is_loopback_http());
        assert!(!v4.is_https());
        assert_eq!(v4.host_normalized(), "127.0.0.1");
        assert_eq!(v4.authority(), "127.0.0.1:8092");

        let v6 = PublicBaseUrl::parse("http://[::1]:8080/mcp/").unwrap();
        assert!(v6.is_loopback_http());
        assert_eq!(v6.host_normalized(), "[::1]");
        assert_eq!(v6.authority(), "[::1]:8080");
        assert_eq!(v6.as_str(), "http://[::1]:8080/mcp");
        assert_ne!(v4.host_normalized(), v6.host_normalized());

        // Expanded IPv6 loopback normalizes identically to `[::1]`
        let v6_expanded = PublicBaseUrl::parse("http://[0:0:0:0:0:0:0:1]:8080/mcp/").unwrap();
        assert_eq!(v6_expanded, v6);

        // Trailing dot host normalization for cookie isolation (non-localhost domains)
        let fqdn = PublicBaseUrl::parse("https://MCP.EXAMPLE.COM./").unwrap();
        assert_eq!(fqdn.host_normalized(), "mcp.example.com");
    }

    #[test]
    fn join_path_preserves_canonical_urls() {
        let root = PublicBaseUrl::parse("https://mcp.example.com").unwrap();
        let sub = PublicBaseUrl::parse("https://mcp.example.com/gw/").unwrap();
        let p_root = CleanPath::root();
        let p_mcp = CleanPath::parse("/mcp").unwrap();
        let p_cb = CleanPath::parse("/auth/callback/google").unwrap();

        assert_eq!(root.join_path(&p_root), "https://mcp.example.com");
        assert_eq!(root.join_path(&p_mcp), "https://mcp.example.com/mcp");
        assert_eq!(
            root.join_path(&p_cb),
            "https://mcp.example.com/auth/callback/google"
        );
        assert_eq!(sub.join_path(&p_root), "https://mcp.example.com/gw");
        assert_eq!(sub.join_path(&p_mcp), "https://mcp.example.com/gw/mcp");
        assert_eq!(
            sub.join_path(&p_cb),
            "https://mcp.example.com/gw/auth/callback/google"
        );
    }

    #[test]
    fn rejects_invalid_schemes_hosts_userinfo_query_fragment_and_paths() {
        for bad in [
            "",
            "mcp.example.com",
            "https:example.com/a://b",
            "ftp://mcp.example.com",
            "http://example.com",
            "http://localhost:8080",
            "http://LOCALHOST:8080/mcp",
            "https://localhost:8443",
            "https://localhost./mcp",
            "http://127.1:8080",
            "http://0177.0.0.1:8080",
            "http://2130706433:8080",
            "http://127.0.0.2:8080",
            "http://0.0.0.0:8080",
            "https://user:pass@mcp.example.com",
            "https://user@mcp.example.com",
            "https://@mcp.example.com",
            "https://mcp.example.com?q=1",
            "https://mcp.example.com/gw?q=1",
            "https://mcp.example.com#frag",
            "https://mcp.example.com/gw#frag",
            "https://mcp.example.com:0",
            "https://mcp.example.com/a/../b",
            "https://mcp.example.com/a/%2e%2e/b",
            "https://mcp.example.com/a/%%32e%%32e/b",
            "https://mcp.example.com/a/..;/b",
            "https://mcp.example.com/a//b",
            "https://mcp.example.com//",
            "https://mcp.example.com/a\\b",
            "https://mcp.example.com/a%5Cb",
            "https://mcp.example.com/a b",
            "https://mcp.example.com/a^b",
            " https://mcp.example.com",
            "https://mcp.example.com\n",
            "https://",
        ] {
            assert!(
                PublicBaseUrl::parse(bad).is_err(),
                "PublicBaseUrl must reject {bad:?}"
            );
        }
    }

    #[test]
    fn serde_round_trips_canonically_and_rejects_invalid() {
        let u = PublicBaseUrl::parse("HTTPS://MCP.EXAMPLE.COM:443/gw/").unwrap();
        let json = serde_json::to_string(&u).unwrap();
        assert_eq!(json, "\"https://mcp.example.com/gw\"");
        let de: PublicBaseUrl = serde_json::from_str(&json).unwrap();
        assert_eq!(de, u);

        assert!(serde_json::from_str::<PublicBaseUrl>("\"http://localhost:8080\"").is_err());
        assert!(serde_json::from_str::<PublicBaseUrl>("\"https://localhost:8443\"").is_err());
        assert!(serde_json::from_str::<PublicBaseUrl>("\"https://example.com/a/../b\"").is_err());
    }
}
