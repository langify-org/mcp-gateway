//! Pillar-specific OAuth 2.1 URI and path value types:
//! - [`EndpointPath`]: validated MCP endpoint path without trailing slash or reserved prefixes.
//! - [`CanonicalResource`]: RFC 8707 canonical resource URI.
//! - [`InboundRedirectUri`] and [`ValidatedRedirectUri`]: strict OAuth 2.1 exact-match redirect
//!   URI with RFC 8252 §7.3 loopback dynamic-port matching (no prefix matching).

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use gateway_core::{
    CleanPath, HttpUrlPolicy, ParsedHttpUrl, PathError, Predicate, PublicBaseUrl, Refined,
    UrlError, parse_http_url,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use url::Url;

const RESERVED_ENDPOINT_SEGMENTS: &[&str] = &["authorize", "token", ".well-known", "healthz"];
const RESERVED_REDIRECT_QUERY_KEYS: &[&str] = &[
    "code",
    "state",
    "iss",
    "error",
    "error_description",
    "error_uri",
];

const CANONICAL_RESOURCE_POLICY: HttpUrlPolicy = HttpUrlPolicy {
    allow_http_loopback_ip: true,
    allow_http_localhost: false,
    allow_query: false,
    allow_trailing_slash: true,
    forbid_localhost: false,
};

const INBOUND_REDIRECT_URI_POLICY: HttpUrlPolicy = HttpUrlPolicy {
    allow_http_loopback_ip: true,
    allow_http_localhost: true,
    allow_query: true,
    allow_trailing_slash: true,
    forbid_localhost: false,
};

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

impl From<UrlError> for AuthUriError {
    fn from(err: UrlError) -> Self {
        match err {
            UrlError::Invalid(msg) => Self::InvalidUrl(msg),
            UrlError::Parse(err) => Self::UrlParse(err),
            UrlError::Path(err) => Self::Path(err),
        }
    }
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
    /// Parses, validates, and canonicalizes an RFC 8707 resource URI via
    /// [`gateway_core::parse_http_url`].
    pub fn parse(raw: &str) -> Result<Self, AuthUriError> {
        let parsed = parse_http_url(raw, CANONICAL_RESOURCE_POLICY)?;
        let clean_path = parsed.clean_path().without_trailing_slash();

        let mut url = parsed.into_url();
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

/// Strictly validated OAuth 2.1 registered inbound redirect URI (M-9, §5.2).
///
/// Delegates HTTP(S) parsing and normalization to [`gateway_core::parse_http_url`] and enforces:
/// - Anchored case-insensitive `https://` or `http://` prefix BEFORE `Url::parse`.
/// - Rejects control chars, whitespace, `#`, `@` userinfo, `\`, `%5C`, port `0`, non-canonical
///   IPv4 literals, trailing-dot `localhost.`, non-loopback `http://`, traversal/malformed paths
///   (via [`CleanPath`]), and OAuth callback query key collisions (`code`, `state`, `error`,
///   `error_description`, `error_uri`, `iss`).
/// - Canonicalizes IPv6 loopback representations (`[0::1]`, `[0:0:0:0:0:0:0:1]`, `[::0001]` ->
///   `[::1]`) consistently.
/// - Exact matching by default, with RFC 8252 §7.3 dynamic port matching ONLY for
///   loopback `http://` (`127.0.0.1`, `[::1]`, `localhost`) registered without an
///   explicit port. Never performs prefix matching.
#[derive(Clone)]
pub struct InboundRedirectUri {
    parsed: ParsedHttpUrl,
    canonical: String,
}

impl InboundRedirectUri {
    /// Parses and validates an inbound OAuth 2.1 redirect URI.
    pub fn parse(raw: &str) -> Result<Self, AuthUriError> {
        let parsed = parse_http_url(raw, INBOUND_REDIRECT_URI_POLICY)?;

        if parsed.query().is_some() {
            for (k, _) in parsed.url().query_pairs() {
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
        let origin_str = if parsed.is_loopback_http() && parsed.explicit_port() == Some(80) {
            format!("http://{}:80", parsed.host_str())
        } else {
            parsed.origin()
        };
        let canonical = match parsed.query() {
            Some(q) => format!("{origin_str}{}?{q}", parsed.clean_path().as_str()),
            None => format!("{origin_str}{}", parsed.clean_path().as_str()),
        };

        Ok(Self { parsed, canonical })
    }

    /// Returns the canonical redirect URI string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// Returns `true` when this redirect URI uses `https://`.
    #[must_use]
    pub fn is_https(&self) -> bool {
        self.parsed.is_https()
    }

    /// Returns `true` when this redirect URI uses loopback `http://`.
    #[must_use]
    pub fn is_loopback_http(&self) -> bool {
        self.parsed.is_loopback_http()
    }

    /// Returns the explicit port present in the raw URI authority, if any (including `:80`/`:443`).
    #[must_use]
    pub fn explicit_port(&self) -> Option<u16> {
        self.parsed.explicit_port()
    }

    /// Returns the effective TCP port (`443` for default `https`, `80` for default `http`).
    #[must_use]
    pub fn effective_port(&self) -> u16 {
        self.parsed.effective_port()
    }

    /// Returns `true` if RFC 8252 §7.3 dynamic loopback port matching applies
    /// (`http://127.0.0.1`, `http://[::1]`, or `http://localhost` registered with NO explicit port).
    #[must_use]
    pub fn allows_dynamic_loopback_port(&self) -> bool {
        self.parsed.is_loopback_http()
            && self.parsed.host_kind().is_loopback()
            && self.parsed.explicit_port().is_none()
    }

    /// Matches a candidate `redirect_uri` against this registered [`InboundRedirectUri`].
    ///
    /// - Exact match on scheme, normalized host, [`CleanPath`], and query (NO prefix matching).
    /// - Exact match on effective port EXCEPT when `self.allows_dynamic_loopback_port()` is `true`
    ///   (RFC 8252 §7.3), in which case any valid non-zero port (`1..=65535`) is accepted.
    pub fn matches(&self, candidate_raw: &str) -> Result<ValidatedRedirectUri, AuthUriError> {
        let cand = Self::parse(candidate_raw)?;

        if cand.parsed.is_https() != self.parsed.is_https()
            || cand.parsed.url().host() != self.parsed.url().host()
            || cand.parsed.clean_path() != self.parsed.clean_path()
            || cand.parsed.query() != self.parsed.query()
        {
            return Err(AuthUriError::RedirectUriMismatch);
        }

        if !self.allows_dynamic_loopback_port() && cand.effective_port() != self.effective_port() {
            return Err(AuthUriError::RedirectUriMismatch);
        }

        Ok(ValidatedRedirectUri {
            raw: candidate_raw.to_owned(),
            url: cand.parsed.into_url(),
        })
    }
}

impl PartialEq for InboundRedirectUri {
    fn eq(&self, other: &Self) -> bool {
        self.canonical == other.canonical
    }
}

impl Eq for InboundRedirectUri {}

impl PartialOrd for InboundRedirectUri {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for InboundRedirectUri {
    fn cmp(&self, other: &Self) -> Ordering {
        self.canonical.cmp(&other.canonical)
    }
}

impl Hash for InboundRedirectUri {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.canonical.hash(state);
    }
}

impl fmt::Debug for InboundRedirectUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.canonical.fmt(f)
    }
}

impl fmt::Display for InboundRedirectUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}

impl AsRef<str> for InboundRedirectUri {
    fn as_ref(&self) -> &str {
        &self.canonical
    }
}

impl FromStr for InboundRedirectUri {
    type Err = AuthUriError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for InboundRedirectUri {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.canonical)
    }
}

impl<'de> Deserialize<'de> for InboundRedirectUri {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::parse(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// A candidate `redirect_uri` proven to match one of a client's registered [`InboundRedirectUri`]
/// entries (private constructor; mintable only via [`InboundRedirectUri::matches`]).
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

        let r4 = CanonicalResource::parse("http://[0:0:0:0:0:0:0:1]:8080/mcp/").unwrap();
        let r5 = CanonicalResource::parse("http://[0::1]:8080/mcp").unwrap();
        assert_eq!(r4.as_str(), "http://[::1]:8080/mcp");
        assert_eq!(r4, r5);

        for bad in [
            "",
            "foo:https://mcp.example.com/mcp", // LOW-01 anchored prefix differential
            "https:mcp.example.com/a://b",
            "javascript://mcp.example.com/%0aalert(1)",
            "http://example.com/mcp",
            "http://localhost:8080/mcp",
            "http://localhost.:8080/mcp",
            "https://localhost./mcp",
            "http://127.1:8080/mcp",
            "http://0177.0.0.1:8080/mcp",
            "http://2130706433:8080/mcp",
            "https://user@mcp.example.com/mcp",
            "https://mcp.example.com:0/mcp",
            "https://mcp.example.com:0443/mcp",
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
    fn inbound_redirect_uri_enforces_exact_match_and_rfc8252_loopback_dynamic_ports() {
        // 1. HTTPS exact match (NO prefix matching, NO dynamic port)
        let https_reg =
            InboundRedirectUri::parse("https://client.example.com/oauth/callback").unwrap();
        assert!(!https_reg.allows_dynamic_loopback_port());
        assert_eq!(
            InboundRedirectUri::parse(https_reg.as_str()),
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
        let https_q = InboundRedirectUri::parse("https://client.example.com/cb?app=mcp").unwrap();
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
                    "http://[0::1]/cb",
                    "http://[0:0:0:0:0:0:0:1]:49152/cb",
                    "http://[::0001]:49152/cb",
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
            let reg = InboundRedirectUri::parse(reg_str).unwrap();
            assert!(
                reg.allows_dynamic_loopback_port(),
                "expected dynamic loopback port for {reg_str}"
            );
            assert_eq!(InboundRedirectUri::parse(reg.as_str()), Ok(reg.clone()));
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

        // 3b. IPv6 loopback canonicalization: [0::1] and [0:0:0:0:0:0:0:1] equal [::1]
        let v6_canon = InboundRedirectUri::parse("http://[::1]/cb").unwrap();
        let v6_zero = InboundRedirectUri::parse("http://[0::1]/cb").unwrap();
        let v6_full = InboundRedirectUri::parse("http://[0:0:0:0:0:0:0:1]/cb").unwrap();
        assert_eq!(v6_zero.as_str(), "http://[::1]/cb");
        assert_eq!(v6_full.as_str(), "http://[::1]/cb");
        assert_eq!(v6_zero, v6_canon);
        assert_eq!(v6_full, v6_canon);
        assert!(v6_zero.allows_dynamic_loopback_port());
        assert!(v6_zero.matches("http://[::1]:55555/cb").is_ok());

        // IPv6 explicit :80 canonicalizes host AND preserves :80 so fixed-port mode stays sticky
        let v6_fixed_80 = InboundRedirectUri::parse("http://[0::1]:80/cb").unwrap();
        assert_eq!(v6_fixed_80.as_str(), "http://[::1]:80/cb");
        assert!(!v6_fixed_80.allows_dynamic_loopback_port());
        assert_eq!(
            InboundRedirectUri::parse(v6_fixed_80.as_str()),
            Ok(v6_fixed_80.clone())
        );
        assert!(v6_fixed_80.matches("http://[::1]:80/cb").is_ok());
        assert!(v6_fixed_80.matches("http://[::1]/cb").is_ok());
        assert!(v6_fixed_80.matches("http://[::1]:9000/cb").is_err());

        // 4. Explicit port on loopback (including `:80`!) disables dynamic port matching
        let fixed_80 = InboundRedirectUri::parse("http://127.0.0.1:80/cb").unwrap();
        assert!(!fixed_80.allows_dynamic_loopback_port());
        assert_eq!(fixed_80.explicit_port(), Some(80));
        assert_eq!(fixed_80.as_str(), "http://127.0.0.1:80/cb");
        assert_eq!(
            InboundRedirectUri::parse(fixed_80.as_str()),
            Ok(fixed_80.clone())
        );
        assert!(fixed_80.matches("http://127.0.0.1:80/cb").is_ok());
        assert!(fixed_80.matches("http://127.0.0.1/cb").is_ok());
        assert!(fixed_80.matches("http://127.0.0.1:9000/cb").is_err());

        let fixed_8080 = InboundRedirectUri::parse("http://localhost:8080/cb").unwrap();
        assert!(!fixed_8080.allows_dynamic_loopback_port());
        assert!(fixed_8080.matches("http://localhost:8080/cb").is_ok());
        assert!(fixed_8080.matches("http://localhost:8081/cb").is_err());

        // 5. HTTPS loopback does NOT enable dynamic port matching
        let https_loopback = InboundRedirectUri::parse("https://127.0.0.1/cb").unwrap();
        assert!(!https_loopback.allows_dynamic_loopback_port());
        assert!(https_loopback.matches("https://127.0.0.1:8443/cb").is_err());
    }

    #[test]
    fn inbound_redirect_uri_rejects_differentials_userinfo_fragments_traversal_and_reserved_query()
    {
        for bad in [
            "",
            "foo:https://client.example.com/cb",
            "https:client.example.com/a://b",
            "javascript://client.example.com/cb",
            "myapp://callback",
            "http://client.example.com/cb",
            "http://127.0.0.2/cb",
            "http://127.1/cb",
            "http://0177.0.0.1/cb",
            "http://0x7f000001/cb",
            "http://2130706433/cb",
            "http://127.0.0.1./cb",
            "http://localhost./cb",
            "https://localhost./cb",
            "https://user:pass@client.example.com/cb",
            "https://evil.com@client.example.com/cb",
            "https://client%2eexample.com/cb",
            "https://client.example.com/cb#frag",
            "https://client.example.com:0/cb",
            "https://client.example.com:0443/cb",
            "http://127.0.0.1:0/cb",
            "http://127.0.0.1:080/cb",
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
                InboundRedirectUri::parse(bad).is_err(),
                "InboundRedirectUri must reject {bad:?}"
            );
        }
    }
}
