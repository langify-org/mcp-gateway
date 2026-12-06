//! Validated public base URL ([`PublicBaseUrl`]) shared by `gateway-auth`,
//! `token-vault`, and `mcp-gateway`.

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use url::{Host, Url};

use crate::path::{CleanPath, PathError};

/// Error returned when parsing a [`PublicBaseUrl`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UrlError {
    #[error("invalid public base URL: {0}")]
    Invalid(&'static str),
    #[error("invalid URL syntax: {0}")]
    Parse(#[from] url::ParseError),
    #[error("invalid URL path: {0}")]
    Path(#[from] PathError),
}

/// Strictly validated public base URL without trailing slash, userinfo, query, or fragment.
///
/// Allowed schemes and hosts:
/// - `https://` with any valid host.
/// - `http://127.0.0.1` or `http://[::1]` (exact loopback IPs only; `http://localhost` is
///   rejected to avoid DNS/loopback ambiguity and cookie-scope surprises).
///
/// Any non-empty path is validated through [`CleanPath`] prior to `url::Url::parse` so
/// WHATWG normalization cannot silently collapse traversal segments or invalid escapes.
#[derive(Clone, Debug)]
pub struct PublicBaseUrl {
    url: Url,
    base_path: CleanPath,
    canonical: String,
}

impl PublicBaseUrl {
    /// Parses, validates, and canonicalizes a `PublicBaseUrl`.
    pub fn parse(raw: &str) -> Result<Self, UrlError> {
        // Pre-check raw syntax BEFORE WHATWG `Url::parse` normalizes anything.
        if raw.is_empty() {
            return Err(UrlError::Invalid("empty URL"));
        }
        if raw
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b == b'\\' || b == b'#' || b.is_ascii_whitespace())
        {
            return Err(UrlError::Invalid("forbidden character in URL"));
        }

        let Some(scheme_end) = raw.find("://") else {
            return Err(UrlError::Invalid("missing '://'"));
        };
        let raw_scheme = &raw[..scheme_end];
        if !raw_scheme.eq_ignore_ascii_case("https") && !raw_scheme.eq_ignore_ascii_case("http") {
            return Err(UrlError::Invalid("scheme must be https or http"));
        }

        let rest = &raw[scheme_end + 3..];
        let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        if authority.is_empty() {
            return Err(UrlError::Invalid("host required"));
        }
        if authority.contains('@') {
            return Err(UrlError::Invalid("userinfo forbidden"));
        }

        let after_auth = &rest[auth_end..];
        if after_auth.contains('?') {
            return Err(UrlError::Invalid("query forbidden"));
        }

        let clean_raw_path = if after_auth.is_empty() {
            CleanPath::root()
        } else {
            CleanPath::parse(after_auth)?
        };
        let base_path = clean_raw_path.without_trailing_slash();

        let mut url = Url::parse(raw)?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(UrlError::Invalid("userinfo forbidden"));
        }
        if url.query().is_some() {
            return Err(UrlError::Invalid("query forbidden"));
        }
        if url.fragment().is_some() {
            return Err(UrlError::Invalid("fragment forbidden"));
        }
        if url.port() == Some(0) {
            return Err(UrlError::Invalid("port 0 forbidden"));
        }

        let host = url.host().ok_or(UrlError::Invalid("host required"))?;
        match url.scheme() {
            "https" => {}
            "http" => match host {
                Host::Ipv4(ip) if ip == Ipv4Addr::LOCALHOST => {}
                Host::Ipv6(ip) if ip == Ipv6Addr::LOCALHOST => {}
                _ => {
                    return Err(UrlError::Invalid(
                        "http requires exact loopback IP (127.0.0.1 or [::1])",
                    ));
                }
            },
            _ => return Err(UrlError::Invalid("scheme must be https or http")),
        }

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

        // Trailing dot host normalization for cookie isolation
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
            "ftp://mcp.example.com",
            "http://example.com",
            "http://localhost:8080",
            "http://LOCALHOST:8080/mcp",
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
        assert!(serde_json::from_str::<PublicBaseUrl>("\"https://example.com/a/../b\"").is_err());
    }
}
