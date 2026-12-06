//! Pillar-specific OAuth 2.1 URI and path value types:
//! - [`EndpointPath`]: validated MCP endpoint path without trailing slash or reserved prefixes.
//! - [`CanonicalResource`]: RFC 8707 canonical resource URI.
//! - [`RedirectUrl`] and [`ValidatedRedirectUri`]: strict OAuth 2.1 exact-match redirect URI
//!   with RFC 8252 §7.3 loopback dynamic-port matching (no prefix matching).

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use gateway_core::{CleanPath, PathError, Predicate, PublicBaseUrl, Refined};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use url::{Host, Url};

const RESERVED_ENDPOINT_SEGMENTS: &[&str] = &["authorize", "token", ".well-known", "healthz"];
const RESERVED_REDIRECT_QUERY_KEYS: &[&str] = &[
    "code",
    "state",
    "iss",
    "error",
    "error_description",
    "error_uri",
];

/// Validation error for `gateway-auth` URI and endpoint path types.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthUriError {
    #[error("invalid URL: {0}")]
    InvalidUrl(&'static str),
    #[error("invalid URL syntax: {0}")]
    UrlParse(#[from] url::ParseError),
    #[error("invalid URL path: {0}")]
    Path(#[from] PathError),
    #[error("invalid endpoint path: {0}")]
    InvalidEndpointPath(&'static str),
    #[error("redirect_uri does not match registered redirect URI")]
    RedirectUriMismatch,
}

/// Predicate for [`EndpointPath`]: canonical [`CleanPath`] without trailing slash and
/// not colliding with reserved OAuth/health segments (`authorize`, `token`, `.well-known`, `healthz`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EndpointPathPred;

/// Validated MCP endpoint mount path (e.g. `"/mcp"` or `"/mcp/work"`).
pub type EndpointPath = Refined<CleanPath, EndpointPathPred>;

impl Predicate<CleanPath> for EndpointPathPred {
    type Error = AuthUriError;

    fn validate(value: CleanPath) -> Result<CleanPath, Self::Error> {
        if value.has_trailing_slash() {
            return Err(AuthUriError::InvalidEndpointPath(
                "trailing slash forbidden",
            ));
        }
        if let Some(first) = value.segments().first()
            && RESERVED_ENDPOINT_SEGMENTS
                .iter()
                .any(|reserved| reserved.eq_ignore_ascii_case(first))
        {
            return Err(AuthUriError::InvalidEndpointPath(
                "reserved OAuth/health endpoint prefix",
            ));
        }
        Ok(value)
    }

    fn parse_raw(raw: &str) -> Result<CleanPath, Self::Error> {
        if raw.len() > 1 && raw.ends_with('/') {
            return Err(AuthUriError::InvalidEndpointPath(
                "trailing slash forbidden",
            ));
        }
        Self::validate(CleanPath::parse(raw)?)
    }
}

/// Computes the combined canonical path of an endpoint mounted under `base`.
#[must_use]
pub fn full_endpoint_path(base: &PublicBaseUrl, endpoint_path: &EndpointPath) -> CleanPath {
    base.base_path().join(endpoint_path.inner())
}

/// Computes the RFC 9728 path-inserted protected resource metadata path for `endpoint_path`.
#[must_use]
pub fn well_known_protected_resource_path(
    base: &PublicBaseUrl,
    endpoint_path: &EndpointPath,
) -> String {
    let full = full_endpoint_path(base, endpoint_path);
    if full.is_root() {
        "/.well-known/oauth-protected-resource".to_owned()
    } else {
        format!("/.well-known/oauth-protected-resource{}", full.as_str())
    }
}

/// Computes the full RFC 9728 `resource_metadata` URL for `endpoint_path`.
#[must_use]
pub fn well_known_protected_resource_url(
    base: &PublicBaseUrl,
    endpoint_path: &EndpointPath,
) -> String {
    format!(
        "{}{}",
        base.origin(),
        well_known_protected_resource_path(base, endpoint_path)
    )
}

/// Computes the RFC 8414 path-inserted authorization server metadata path.
#[must_use]
pub fn well_known_authorization_server_path(base: &PublicBaseUrl) -> String {
    format!(
        "/.well-known/oauth-authorization-server{}",
        base.base_path_prefix()
    )
}

/// Anchored raw scheme prefix check executed strictly BEFORE `Url::parse`, eliminating
/// `find("://")` parser differentials (e.g. `foo:https://...`).
fn strip_anchored_http_scheme(raw: &str) -> Result<(&'static str, &str), AuthUriError> {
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
    Err(AuthUriError::InvalidUrl(
        "URL must begin with https:// or http://",
    ))
}

fn contains_encoded_backslash(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes
        .windows(3)
        .any(|w| w[0] == b'%' && w[1] == b'5' && matches!(w[2], b'c' | b'C'))
}

fn precheck_forbidden_raw_bytes(raw: &str) -> Result<(), AuthUriError> {
    if raw.is_empty() {
        return Err(AuthUriError::InvalidUrl("empty URL"));
    }
    if raw
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\\' || b == b'#' || b.is_ascii_whitespace())
    {
        return Err(AuthUriError::InvalidUrl("forbidden character in URL"));
    }
    if contains_encoded_backslash(raw) {
        return Err(AuthUriError::InvalidUrl(
            "encoded backslash (%5C) forbidden",
        ));
    }
    Ok(())
}

/// Splits raw `host[:port]` authority BEFORE `Url::parse` so explicit default ports
/// (e.g. `:80` on `http://127.0.0.1:80/cb`) are distinguished from omitted ports for
/// RFC 8252 §7.3 dynamic loopback port matching, and port `0` is rejected early.
fn parse_raw_authority(authority: &str) -> Result<(&str, Option<u16>), AuthUriError> {
    if authority.is_empty() {
        return Err(AuthUriError::InvalidUrl("host required"));
    }
    if authority.contains('@') {
        return Err(AuthUriError::InvalidUrl("userinfo forbidden"));
    }

    if authority.starts_with('[') {
        let Some(close_idx) = authority.find(']') else {
            return Err(AuthUriError::InvalidUrl("unterminated IPv6 host"));
        };
        let raw_host = &authority[..=close_idx];
        let tail = &authority[close_idx + 1..];
        if tail.is_empty() {
            return Ok((raw_host, None));
        }
        let Some(port_str) = tail.strip_prefix(':') else {
            return Err(AuthUriError::InvalidUrl(
                "invalid characters after IPv6 host",
            ));
        };
        let port = parse_nonzero_port(port_str)?;
        Ok((raw_host, Some(port)))
    } else if let Some((raw_host, port_str)) = authority.split_once(':') {
        if raw_host.is_empty() || port_str.contains(':') {
            return Err(AuthUriError::InvalidUrl("invalid host or port syntax"));
        }
        let port = parse_nonzero_port(port_str)?;
        Ok((raw_host, Some(port)))
    } else {
        Ok((authority, None))
    }
}

fn parse_nonzero_port(port_str: &str) -> Result<u16, AuthUriError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AuthUriError::InvalidUrl("invalid port"));
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| AuthUriError::InvalidUrl("port out of range"))?;
    if port == 0 {
        return Err(AuthUriError::InvalidUrl("port 0 forbidden"));
    }
    Ok(port)
}

fn check_http_loopback_host(
    url: &Url,
    raw_host: &str,
    allow_localhost: bool,
) -> Result<(), AuthUriError> {
    let host = url
        .host()
        .ok_or(AuthUriError::InvalidUrl("host required"))?;
    match url.scheme() {
        "https" => Ok(()),
        "http" => match host {
            Host::Ipv4(ip) if ip == Ipv4Addr::LOCALHOST => {
                // Reject non-canonical IPv4 spellings like 127.1 or 0x7f000001
                if raw_host != "127.0.0.1" {
                    return Err(AuthUriError::InvalidUrl(
                        "non-canonical IPv4 loopback literal forbidden",
                    ));
                }
                Ok(())
            }
            Host::Ipv6(ip) if ip == Ipv6Addr::LOCALHOST => Ok(()),
            Host::Domain(d)
                if allow_localhost
                    && d.eq_ignore_ascii_case("localhost")
                    && raw_host.eq_ignore_ascii_case("localhost") =>
            {
                Ok(())
            }
            _ => Err(AuthUriError::InvalidUrl(if allow_localhost {
                "http requires loopback host (127.0.0.1, [::1], or localhost)"
            } else {
                "http requires exact loopback IP (127.0.0.1 or [::1])"
            })),
        },
        _ => Err(AuthUriError::InvalidUrl(
            "URL must begin with https:// or http://",
        )),
    }
}

/// RFC 8707 canonical resource URI.
///
/// Guarantees:
/// - Lowercase scheme (`https` or exact loopback IP `http`) and host, default port stripped.
/// - No userinfo, no query, no fragment, no port 0.
/// - Clean canonical path via [`CleanPath`] with no trailing slash.
/// - Idempotent: `CanonicalResource::parse(r.as_str()) == Ok(r)`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalResource(String);

impl CanonicalResource {
    /// Parses, validates, and canonicalizes an RFC 8707 resource URI.
    pub fn parse(raw: &str) -> Result<Self, AuthUriError> {
        precheck_forbidden_raw_bytes(raw)?;
        let (expected_scheme, rest) = strip_anchored_http_scheme(raw)?;

        let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (raw_host, _explicit_port) = parse_raw_authority(&rest[..auth_end])?;
        let after_auth = &rest[auth_end..];
        if after_auth.contains('?') {
            return Err(AuthUriError::InvalidUrl("query forbidden in resource URI"));
        }

        let clean_path = if after_auth.is_empty() {
            CleanPath::root()
        } else {
            CleanPath::parse(after_auth)?.without_trailing_slash()
        };

        let mut url = Url::parse(raw)?;
        if url.scheme() != expected_scheme {
            return Err(AuthUriError::InvalidUrl("scheme differential rejected"));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(AuthUriError::InvalidUrl("userinfo forbidden"));
        }
        if url.query().is_some() {
            return Err(AuthUriError::InvalidUrl("query forbidden in resource URI"));
        }
        if url.fragment().is_some() {
            return Err(AuthUriError::InvalidUrl("fragment forbidden"));
        }
        if url.port() == Some(0) {
            return Err(AuthUriError::InvalidUrl("port 0 forbidden"));
        }
        check_http_loopback_host(&url, raw_host, false)?;

        url.set_path(clean_path.as_str());
        if url.path() != clean_path.as_str() {
            return Err(AuthUriError::InvalidUrl("path failed canonical round-trip"));
        }

        let origin = url.origin().ascii_serialization();
        let canonical = if clean_path.is_root() {
            origin
        } else {
            format!("{origin}{}", clean_path.as_str())
        };
        Ok(Self(canonical))
    }

    /// Computes the canonical RFC 8707 resource URI for `endpoint_path` under `base`.
    #[must_use]
    pub fn from_base_and_endpoint(base: &PublicBaseUrl, endpoint_path: &EndpointPath) -> Self {
        let joined = base.join_path(endpoint_path.inner());
        Self::parse(&joined)
            .expect("PublicBaseUrl + EndpointPath is always a valid CanonicalResource")
    }

    /// Returns the canonical resource URI string.
    #[must_use]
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
    type Err = AuthUriError;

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

/// Strictly validated OAuth 2.1 registered redirect URI (M-9, §5.2).
///
/// Enforces:
/// - Anchored case-insensitive `https://` or `http://` prefix BEFORE `Url::parse`.
/// - Rejects control chars, whitespace, `#`, `@` userinfo, `\`, `%5C`, port `0`,
///   non-loopback `http://`, traversal/malformed paths (via [`CleanPath`]), and
///   OAuth callback query key collisions (`code`, `state`, `error`, `error_description`,
///   `error_uri`, `iss`).
/// - Exact matching by default, with RFC 8252 §7.3 dynamic port matching ONLY for
///   loopback `http://` (`127.0.0.1`, `[::1]`, `localhost`) registered without an
///   explicit port. Never performs prefix matching.
#[derive(Clone)]
pub struct RedirectUrl {
    url: Url,
    clean_path: CleanPath,
    explicit_port: Option<u16>,
    canonical: String,
}

impl RedirectUrl {
    /// Parses and validates a redirect URI.
    pub fn parse(raw: &str) -> Result<Self, AuthUriError> {
        precheck_forbidden_raw_bytes(raw)?;
        let (expected_scheme, rest) = strip_anchored_http_scheme(raw)?;

        let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (raw_host, explicit_port) = parse_raw_authority(&rest[..auth_end])?;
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

        let mut url = Url::parse(raw)?;
        if url.scheme() != expected_scheme {
            return Err(AuthUriError::InvalidUrl("scheme differential rejected"));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(AuthUriError::InvalidUrl("userinfo forbidden"));
        }
        if url.fragment().is_some() {
            return Err(AuthUriError::InvalidUrl("fragment forbidden"));
        }
        if url.port() == Some(0) {
            return Err(AuthUriError::InvalidUrl("port 0 forbidden"));
        }
        check_http_loopback_host(&url, raw_host, true)?;

        url.set_path(clean_path.as_str());
        if url.path() != clean_path.as_str() {
            return Err(AuthUriError::InvalidUrl("path failed canonical round-trip"));
        }

        if url.query().is_some() {
            for (k, _) in url.query_pairs() {
                if RESERVED_REDIRECT_QUERY_KEYS
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(&k))
                {
                    return Err(AuthUriError::InvalidUrl(
                        "redirect_uri query collides with reserved OAuth parameter",
                    ));
                }
            }
        }

        // Preserve explicit `:80` on loopback `http://` in canonical form so round-tripping
        // never silently turns a fixed-port registration into an RFC 8252 dynamic-port one.
        let host_str = url.host_str().unwrap_or_default();
        let origin_str = if url.scheme() == "http" && explicit_port == Some(80) {
            format!("http://{host_str}:80")
        } else {
            url.origin().ascii_serialization()
        };
        let canonical = match url.query() {
            Some(q) => format!("{origin_str}{}?{q}", clean_path.as_str()),
            None => format!("{origin_str}{}", clean_path.as_str()),
        };

        Ok(Self {
            url,
            clean_path,
            explicit_port,
            canonical,
        })
    }

    /// Returns the canonical redirect URI string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// Returns `true` when this redirect URI uses `https://`.
    #[must_use]
    pub fn is_https(&self) -> bool {
        self.url.scheme() == "https"
    }

    /// Returns `true` when this redirect URI uses loopback `http://`.
    #[must_use]
    pub fn is_loopback_http(&self) -> bool {
        self.url.scheme() == "http"
    }

    /// Returns the explicit port present in the raw URI authority, if any (including `:80`/`:443`).
    #[must_use]
    pub fn explicit_port(&self) -> Option<u16> {
        self.explicit_port
    }

    /// Returns the effective TCP port (`443` for default `https`, `80` for default `http`).
    #[must_use]
    pub fn effective_port(&self) -> u16 {
        self.explicit_port
            .unwrap_or(if self.is_https() { 443 } else { 80 })
    }

    /// Returns `true` if RFC 8252 §7.3 dynamic loopback port matching applies
    /// (`http://127.0.0.1`, `http://[::1]`, or `http://localhost` registered with NO explicit port).
    #[must_use]
    pub fn allows_dynamic_loopback_port(&self) -> bool {
        self.is_loopback_http() && self.explicit_port.is_none()
    }

    /// Matches a candidate `redirect_uri` against this registered [`RedirectUrl`].
    ///
    /// - Exact match on scheme, normalized host, [`CleanPath`], and query (NO prefix matching).
    /// - Exact match on effective port EXCEPT when `self.allows_dynamic_loopback_port()` is `true`
    ///   (RFC 8252 §7.3), in which case any valid non-zero port (`1..=65535`) is accepted.
    pub fn matches(&self, candidate_raw: &str) -> Result<ValidatedRedirectUri, AuthUriError> {
        let cand = Self::parse(candidate_raw)?;

        if cand.url.scheme() != self.url.scheme()
            || cand.url.host() != self.url.host()
            || cand.clean_path != self.clean_path
            || cand.url.query() != self.url.query()
        {
            return Err(AuthUriError::RedirectUriMismatch);
        }

        if !self.allows_dynamic_loopback_port() && cand.effective_port() != self.effective_port() {
            return Err(AuthUriError::RedirectUriMismatch);
        }

        Ok(ValidatedRedirectUri {
            raw: candidate_raw.to_owned(),
            url: cand.url,
        })
    }
}

impl PartialEq for RedirectUrl {
    fn eq(&self, other: &Self) -> bool {
        self.canonical == other.canonical
    }
}

impl Eq for RedirectUrl {}

impl PartialOrd for RedirectUrl {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for RedirectUrl {
    fn cmp(&self, other: &Self) -> Ordering {
        self.canonical.cmp(&other.canonical)
    }
}

impl Hash for RedirectUrl {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.canonical.hash(state);
    }
}

impl fmt::Debug for RedirectUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.canonical.fmt(f)
    }
}

impl fmt::Display for RedirectUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}

impl AsRef<str> for RedirectUrl {
    fn as_ref(&self) -> &str {
        &self.canonical
    }
}

impl FromStr for RedirectUrl {
    type Err = AuthUriError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for RedirectUrl {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.canonical)
    }
}

impl<'de> Deserialize<'de> for RedirectUrl {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::parse(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// A candidate `redirect_uri` proven to match one of a client's registered [`RedirectUrl`]
/// entries (private constructor; mintable only via [`RedirectUrl::matches`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedRedirectUri {
    raw: String,
    url: Url,
}

impl ValidatedRedirectUri {
    /// Exact original `redirect_uri` string presented in `/authorize` (for exact equality
    /// verification on `/token`).
    #[must_use]
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// ASCII serialization of the redirect origin (`scheme://host[:port]`).
    #[must_use]
    pub fn origin(&self) -> String {
        self.url.origin().ascii_serialization()
    }

    pub(crate) fn as_url(&self) -> &Url {
        &self.url
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_path_rejects_reserved_prefixes_and_trailing_slashes() {
        for good in ["/", "/mcp", "/mcp/work", "/v1/team_1"] {
            let ep = EndpointPath::parse(good).unwrap();
            assert_eq!(ep.as_str(), good);
        }
        for bad in [
            "",
            "mcp",
            "/mcp/",
            "/authorize",
            "/AUTHORIZE/poll",
            "/token",
            "/Token",
            "/.well-known/oauth-authorization-server",
            "/healthz",
            "/mcp/../other",
            "/mcp//work",
        ] {
            assert!(
                EndpointPath::parse(bad).is_err(),
                "EndpointPath should reject {bad:?}"
            );
        }
    }

    #[test]
    fn canonical_resource_canonicalizes_idempotently_and_rejects_differentials() {
        let r1 = CanonicalResource::parse("HTTPS://MCP.EXAMPLE.COM:443/mcp/work/").unwrap();
        assert_eq!(r1.as_str(), "https://mcp.example.com/mcp/work");
        assert_eq!(CanonicalResource::parse(r1.as_str()), Ok(r1));

        let r2 = CanonicalResource::parse("http://127.0.0.1:8080/mcp/").unwrap();
        assert_eq!(r2.as_str(), "http://127.0.0.1:8080/mcp");

        let r3 = CanonicalResource::parse("http://[::1]:8080/").unwrap();
        assert_eq!(r3.as_str(), "http://[::1]:8080");

        for bad in [
            "",
            "foo:https://mcp.example.com/mcp", // LOW-01 anchored prefix differential
            "javascript://mcp.example.com/%0aalert(1)",
            "http://example.com/mcp",
            "http://localhost:8080/mcp",
            "http://127.1:8080/mcp",
            "https://user@mcp.example.com/mcp",
            "https://mcp.example.com:0/mcp",
            "https://mcp.example.com/mcp?a=1",
            "https://mcp.example.com/mcp#frag",
            "https://mcp.example.com/a/../mcp",
            "https://mcp.example.com/a%5cb",
            "https://mcp.example.com/a\\b",
        ] {
            assert!(
                CanonicalResource::parse(bad).is_err(),
                "CanonicalResource must reject {bad:?}"
            );
        }
    }

    #[test]
    fn redirect_url_enforces_exact_match_and_rfc8252_loopback_dynamic_ports() {
        // 1. HTTPS exact match (NO prefix matching, NO dynamic port)
        let https_reg = RedirectUrl::parse("https://client.example.com/oauth/callback").unwrap();
        assert!(!https_reg.allows_dynamic_loopback_port());
        assert_eq!(
            RedirectUrl::parse(https_reg.as_str()),
            Ok(https_reg.clone())
        );

        assert!(
            https_reg
                .matches("https://client.example.com/oauth/callback")
                .is_ok()
        );
        assert!(
            https_reg
                .matches("HTTPS://CLIENT.EXAMPLE.COM:443/oauth/callback")
                .is_ok()
        );
        // NO prefix matching!
        assert!(
            https_reg
                .matches("https://client.example.com/oauth/callback/extra")
                .is_err()
        );
        assert!(
            https_reg
                .matches("https://client.example.com/oauth/callback/")
                .is_err()
        );
        assert!(
            https_reg
                .matches("https://client.example.com/oauth/callback-evil")
                .is_err()
        );
        // Different port rejected on HTTPS
        assert!(
            https_reg
                .matches("https://client.example.com:8443/oauth/callback")
                .is_err()
        );
        // Unexpected query rejected
        assert!(
            https_reg
                .matches("https://client.example.com/oauth/callback?foo=bar")
                .is_err()
        );

        // 2. HTTPS with non-reserved query requires exact query match
        let https_q = RedirectUrl::parse("https://client.example.com/cb?app=mcp").unwrap();
        assert!(
            https_q
                .matches("https://client.example.com/cb?app=mcp")
                .is_ok()
        );
        assert!(https_q.matches("https://client.example.com/cb").is_err());
        assert!(
            https_q
                .matches("https://client.example.com/cb?app=other")
                .is_err()
        );

        // 3. RFC 8252 §7.3 loopback dynamic ports for 127.0.0.1, [::1], and localhost
        for (reg_str, ok_cands, bad_cands) in [
            (
                "http://127.0.0.1/cb",
                vec![
                    "http://127.0.0.1/cb",
                    "http://127.0.0.1:80/cb",
                    "http://127.0.0.1:54321/cb",
                    "http://127.0.0.1:65535/cb",
                ],
                vec![
                    "http://127.0.0.1:0/cb",
                    "http://127.0.0.1:54321/cb/sub",
                    "http://127.0.0.1:54321/cb/",
                    "http://[::1]:54321/cb",
                    "http://localhost:54321/cb",
                    "https://127.0.0.1:54321/cb",
                ],
            ),
            (
                "http://[::1]/cb",
                vec![
                    "http://[::1]/cb",
                    "http://[::1]:49152/cb",
                    "http://[::1]:8080/cb",
                ],
                vec![
                    "http://[::1]:0/cb",
                    "http://[::1]:8080/cb/extra",
                    "http://127.0.0.1:8080/cb",
                ],
            ),
            (
                "http://localhost/cb",
                vec![
                    "http://localhost/cb",
                    "http://LOCALHOST:3000/cb",
                    "http://localhost:61234/cb",
                ],
                vec![
                    "http://localhost:0/cb",
                    "http://localhost:3000/cb/extra",
                    "http://127.0.0.1:3000/cb",
                    "http://localhost./cb",
                ],
            ),
        ] {
            let reg = RedirectUrl::parse(reg_str).unwrap();
            assert!(
                reg.allows_dynamic_loopback_port(),
                "expected dynamic loopback port for {reg_str}"
            );
            assert_eq!(RedirectUrl::parse(reg.as_str()), Ok(reg.clone()));
            for ok in ok_cands {
                let matched = reg
                    .matches(ok)
                    .unwrap_or_else(|e| panic!("expected {ok:?} to match {reg_str:?}: {e}"));
                assert_eq!(matched.raw(), ok);
            }
            for bad in bad_cands {
                assert!(
                    reg.matches(bad).is_err(),
                    "expected {bad:?} NOT to match {reg_str:?}"
                );
            }
        }

        // 4. Explicit port on loopback (including `:80`!) disables dynamic port matching
        let fixed_80 = RedirectUrl::parse("http://127.0.0.1:80/cb").unwrap();
        assert!(!fixed_80.allows_dynamic_loopback_port());
        assert_eq!(fixed_80.explicit_port(), Some(80));
        assert_eq!(fixed_80.as_str(), "http://127.0.0.1:80/cb");
        assert_eq!(RedirectUrl::parse(fixed_80.as_str()), Ok(fixed_80.clone()));
        assert!(fixed_80.matches("http://127.0.0.1:80/cb").is_ok());
        assert!(fixed_80.matches("http://127.0.0.1/cb").is_ok());
        assert!(fixed_80.matches("http://127.0.0.1:9000/cb").is_err());

        let fixed_8080 = RedirectUrl::parse("http://localhost:8080/cb").unwrap();
        assert!(!fixed_8080.allows_dynamic_loopback_port());
        assert!(fixed_8080.matches("http://localhost:8080/cb").is_ok());
        assert!(fixed_8080.matches("http://localhost:8081/cb").is_err());

        // 5. HTTPS loopback does NOT enable dynamic port matching
        let https_loopback = RedirectUrl::parse("https://127.0.0.1/cb").unwrap();
        assert!(!https_loopback.allows_dynamic_loopback_port());
        assert!(https_loopback.matches("https://127.0.0.1:8443/cb").is_err());
    }

    #[test]
    fn redirect_url_rejects_low01_differentials_userinfo_fragments_traversal_and_reserved_query() {
        for bad in [
            "",
            "foo:https://client.example.com/cb",
            "javascript://client.example.com/cb",
            "myapp://callback",
            "http://client.example.com/cb",
            "http://127.0.0.2/cb",
            "http://127.1/cb",
            "http://0x7f000001/cb",
            "http://localhost./cb",
            "https://user:pass@client.example.com/cb",
            "https://evil.com@client.example.com/cb",
            "https://client.example.com/cb#frag",
            "https://client.example.com:0/cb",
            "http://127.0.0.1:0/cb",
            "http://[::1]:0/cb",
            "https://client.example.com:/cb",
            "https://client.example.com/a/../cb",
            "https://client.example.com/a/%2e%2e/cb",
            "https://client.example.com/a/..;/cb",
            "https://client.example.com/a//cb",
            "https://client.example.com/a%2fcb",
            "https://client.example.com/a%5ccb",
            "https://client.example.com/a%5Ccb",
            "https://client.example.com/a\\cb",
            "https://client.example.com/cb?code=1",
            "https://client.example.com/cb?STATE=1",
            "https://client.example.com/cb?iss=https://evil.example",
            "https://client.example.com/cb?error=x",
            "https://client.example.com/cb?error_description=x",
            "https://client.example.com/cb?error_uri=x",
            " https://client.example.com/cb",
            "https://client.example.com/cb\n",
        ] {
            assert!(
                RedirectUrl::parse(bad).is_err(),
                "RedirectUrl must reject {bad:?}"
            );
        }
    }
}
