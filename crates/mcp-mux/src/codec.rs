//! Namespace codecs and refined `UpstreamId` (`M2`, `M3`, `M4`).
//!
//! Two escape-free bijections separate upstream namespaces without ambiguity:
//! - [`encode_name`] / [`decode_name`]: `(u, id) <-> "{u}__{id}"`
//! - [`encode_uri`] / [`decode_uri`]: `(u, uri) <-> "mcp://{u}/{uri}"`

use std::borrow::Borrow;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Maximum length of an [`UpstreamId`] in bytes/characters.
pub const MAX_UPSTREAM_ID_LEN: usize = 32;

/// Delimiter separating `UpstreamId` from the inner identifier in [`encode_name`].
pub const NAME_DELIMITER: &str = "__";

/// Scheme prefix used by [`encode_uri`].
pub const URI_SCHEME_PREFIX: &str = "mcp://";

/// Error returned when parsing an [`UpstreamId`] or decoding a qualified identifier.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    #[error("upstream id must be non-empty")]
    Empty,
    #[error("upstream id exceeds {MAX_UPSTREAM_ID_LEN} characters")]
    TooLong,
    #[error("upstream id must start and end with ASCII lowercase letter or digit")]
    InvalidBoundary,
    #[error("upstream id contains invalid character (allowed: [a-z0-9-])")]
    InvalidCharacter,
}

/// Refined upstream identifier (`M2`).
///
/// Invariants (enforced at construction; inner field is private):
/// - Length is in `1..=32`
/// - Every byte is in `[a-z0-9-]`
/// - First and last bytes are in `[a-z0-9]`
///
/// Corollaries:
/// - Contains no `_`, `/`, or `.`, so it is simultaneously a valid RFC 3986
///   host label and disjoint from the `__` delimiter used by [`encode_name`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpstreamId(String);

impl UpstreamId {
    /// Parses and validates an `UpstreamId`.
    pub fn parse(raw: &str) -> Result<Self, CodecError> {
        let bytes = raw.as_bytes();
        if bytes.is_empty() {
            return Err(CodecError::Empty);
        }
        if bytes.len() > MAX_UPSTREAM_ID_LEN {
            return Err(CodecError::TooLong);
        }
        let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if !is_alnum(bytes[0]) || !is_alnum(bytes[bytes.len() - 1]) {
            return Err(CodecError::InvalidBoundary);
        }
        for &b in bytes {
            if !(is_alnum(b) || b == b'-') {
                return Err(CodecError::InvalidCharacter);
            }
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated identifier string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for UpstreamId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for UpstreamId {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for UpstreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for UpstreamId {
    type Err = CodecError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for UpstreamId {
    type Error = CodecError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for UpstreamId {
    type Error = CodecError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl Serialize for UpstreamId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for UpstreamId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Qualified identifier pair `(u, id)` encoded as `"{u}__{id}"` (`M3`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QualifiedName {
    upstream: UpstreamId,
    inner: String,
}

impl QualifiedName {
    /// Creates a new `QualifiedName` if `inner` is non-empty.
    pub fn new(upstream: UpstreamId, inner: impl Into<String>) -> Option<Self> {
        let inner = inner.into();
        if inner.is_empty() {
            return None;
        }
        Some(Self { upstream, inner })
    }

    /// Parses a qualified string `"{u}__{id}"`.
    pub fn decode(qualified: &str) -> Option<Self> {
        let (u, id) = decode_name(qualified)?;
        Some(Self {
            upstream: u,
            inner: id.to_owned(),
        })
    }

    /// Encodes into `"{u}__{id}"`.
    #[must_use]
    pub fn encode(&self) -> String {
        encode_name(&self.upstream, &self.inner)
    }

    /// Returns the owning upstream ID.
    #[must_use]
    pub fn upstream(&self) -> &UpstreamId {
        &self.upstream
    }

    /// Returns the upstream-local identifier.
    #[must_use]
    pub fn inner(&self) -> &str {
        &self.inner
    }
}

/// Qualified URI pair `(u, uri)` encoded as `"mcp://{u}/{uri}"` (`M4`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QualifiedUri {
    upstream: UpstreamId,
    inner: String,
}

impl QualifiedUri {
    /// Creates a new `QualifiedUri` if `inner` is non-empty.
    pub fn new(upstream: UpstreamId, inner: impl Into<String>) -> Option<Self> {
        let inner = inner.into();
        if inner.is_empty() {
            return None;
        }
        Some(Self { upstream, inner })
    }

    /// Parses a qualified URI `"mcp://{u}/{uri}"`.
    pub fn decode(qualified: &str) -> Option<Self> {
        let (u, uri) = decode_uri(qualified)?;
        Some(Self {
            upstream: u,
            inner: uri.to_owned(),
        })
    }

    /// Encodes into `"mcp://{u}/{uri}"`.
    #[must_use]
    pub fn encode(&self) -> String {
        encode_uri(&self.upstream, &self.inner)
    }

    /// Returns the owning upstream ID.
    #[must_use]
    pub fn upstream(&self) -> &UpstreamId {
        &self.upstream
    }

    /// Returns the upstream-local URI or URI template.
    #[must_use]
    pub fn inner(&self) -> &str {
        &self.inner
    }
}

/// Encodes `(upstream, id)` as `"{upstream}__{id}"` (`M3`).
///
/// Used for `tools/*`, `prompts/*`, `tasks/*` (`taskId`), `completion(ref/prompt)`,
/// and `Mcp-Name` on `tools/call` & `prompts/get`.
#[must_use]
pub fn encode_name(upstream: &UpstreamId, id: &str) -> String {
    let mut out = String::with_capacity(upstream.as_str().len() + NAME_DELIMITER.len() + id.len());
    out.push_str(upstream.as_str());
    out.push_str(NAME_DELIMITER);
    out.push_str(id);
    out
}

/// Decodes `"{upstream}__{id}"` back into `(UpstreamId, &str)` (`M3`).
///
/// Because `UpstreamId` forbids `_`, splitting on the first `"__"` always recovers
/// the exact upstream boundary even when `id` starts with `_` or contains `"__"`.
/// Returns `None` if the delimiter is missing, the prefix is not a valid
/// [`UpstreamId`], or `id` is empty.
#[must_use]
pub fn decode_name(qualified: &str) -> Option<(UpstreamId, &str)> {
    let (prefix, rest) = qualified.split_once(NAME_DELIMITER)?;
    if rest.is_empty() {
        return None;
    }
    let upstream = UpstreamId::parse(prefix).ok()?;
    Some((upstream, rest))
}

/// Encodes `(upstream, uri)` as `"mcp://{upstream}/{uri}"` (`M4`).
///
/// Used for `resources/*`, `resources/templates/list`, `subscriptions/listen`,
/// `completion(ref/resource)`, embedded resource URIs, and `Mcp-Name` on
/// `resources/read`.
#[must_use]
pub fn encode_uri(upstream: &UpstreamId, uri: &str) -> String {
    let mut out =
        String::with_capacity(URI_SCHEME_PREFIX.len() + upstream.as_str().len() + 1 + uri.len());
    out.push_str(URI_SCHEME_PREFIX);
    out.push_str(upstream.as_str());
    out.push('/');
    out.push_str(uri);
    out
}

/// Decodes `"mcp://{upstream}/{uri}"` back into `(UpstreamId, &str)` (`M4`).
///
/// Because `UpstreamId` forbids `/`, splitting on the first `'/'` after `"mcp://"`
/// always recovers the exact upstream boundary even when `uri` starts with `'/'`
/// or is itself an `mcp://...` URI. Returns `None` if the prefix is missing,
/// the host label is not a valid [`UpstreamId`], or `uri` is empty.
#[must_use]
pub fn decode_uri(qualified: &str) -> Option<(UpstreamId, &str)> {
    let rest = qualified.strip_prefix(URI_SCHEME_PREFIX)?;
    let (host, inner) = rest.split_once('/')?;
    if inner.is_empty() {
        return None;
    }
    let upstream = UpstreamId::parse(host).ok()?;
    Some((upstream, inner))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn m2_upstream_id_exhaustive_boundaries() {
        // Valid: 1 char, 32 chars, digits, internal hyphens
        assert!(UpstreamId::parse("a").is_ok());
        assert!(UpstreamId::parse("0").is_ok());
        assert!(UpstreamId::parse("z9").is_ok());
        assert!(UpstreamId::parse("google-calendar-1").is_ok());
        assert!(UpstreamId::parse("a--b").is_ok());
        let max_len = "a".repeat(32);
        assert!(UpstreamId::parse(&max_len).is_ok());

        // Invalid: empty, >32, boundary hyphens, forbidden characters
        assert_eq!(UpstreamId::parse(""), Err(CodecError::Empty));
        assert_eq!(UpstreamId::parse(&"a".repeat(33)), Err(CodecError::TooLong));
        assert_eq!(UpstreamId::parse("-"), Err(CodecError::InvalidBoundary));
        assert_eq!(UpstreamId::parse("-a"), Err(CodecError::InvalidBoundary));
        assert_eq!(UpstreamId::parse("a-"), Err(CodecError::InvalidBoundary));
        assert_eq!(UpstreamId::parse("A"), Err(CodecError::InvalidBoundary));
        assert_eq!(UpstreamId::parse("aB"), Err(CodecError::InvalidBoundary));
        assert_eq!(UpstreamId::parse("aBc"), Err(CodecError::InvalidCharacter));
        assert_eq!(UpstreamId::parse("a_b"), Err(CodecError::InvalidCharacter));
        assert_eq!(UpstreamId::parse("a__b"), Err(CodecError::InvalidCharacter));
        assert_eq!(UpstreamId::parse("a/b"), Err(CodecError::InvalidCharacter));
        assert_eq!(UpstreamId::parse("a.b"), Err(CodecError::InvalidCharacter));
        assert_eq!(UpstreamId::parse("a:b"), Err(CodecError::InvalidCharacter));
        assert_eq!(UpstreamId::parse("a b"), Err(CodecError::InvalidCharacter));
        assert_eq!(
            UpstreamId::parse("a%20b"),
            Err(CodecError::InvalidCharacter)
        );

        // Exhaustive single ASCII byte check
        for b in 0u8..=127 {
            let s = String::from(b as char);
            let ok = b.is_ascii_lowercase() || b.is_ascii_digit();
            assert_eq!(UpstreamId::parse(&s).is_ok(), ok, "byte {b:#x}");
        }

        // Serde deserialization enforces refinement
        let ok: Result<UpstreamId, _> = serde_json::from_str("\"cal-1\"");
        assert!(ok.is_ok());
        let bad: Result<UpstreamId, _> = serde_json::from_str("\"bad_id\"");
        assert!(bad.is_err());
    }

    #[test]
    fn m3_qualified_name_bijection_and_rejections() {
        let upstreams = ["a", "0", "cal-1", "my-very-long-upstream-id-1234567"];
        let ids = [
            "list_events",
            "_leading_underscore",
            "__double_leading",
            "___triple",
            "has__delimiter__inside",
            "a/b/c",
            "日本語ツール",
            "spaces and symbols!@#$%^&*()",
            "x",
        ];

        for u_str in upstreams {
            let u = UpstreamId::parse(u_str).unwrap();
            for id in ids {
                let encoded = encode_name(&u, id);
                let (du, did) = decode_name(&encoded).expect("round-trip decode");
                assert_eq!(du, u);
                assert_eq!(did, id);
                assert_eq!(encode_name(&du, did), encoded);

                let q = QualifiedName::decode(&encoded).unwrap();
                assert_eq!(q.upstream(), &u);
                assert_eq!(q.inner(), id);
                assert_eq!(q.encode(), encoded);
            }
        }

        // Rejections
        assert_eq!(decode_name(""), None);
        assert_eq!(decode_name("no_delimiter"), None);
        assert_eq!(decode_name("single_delim"), None);
        assert_eq!(decode_name("__empty_upstream"), None);
        assert_eq!(decode_name("cal__"), None);
        assert_eq!(decode_name("BadUpper__tool"), None);
        assert_eq!(decode_name("-bad__tool"), None);
        assert_eq!(decode_name("bad-__tool"), None);
        assert_eq!(decode_name("has_one___tool"), None);
        assert_eq!(decode_name("has.dot__tool"), None);
        assert_eq!(decode_name(&format!("{}__tool", "a".repeat(33))), None);
    }

    /// Minimal RFC 6570 Level 1-3 template expander for mechanically witnessing `M4`.
    fn expand_rfc6570(template: &str, vars: &BTreeMap<&str, &str>) -> String {
        let mut out = String::new();
        let mut chars = template.chars().peekable();
        while let Some(c) = chars.next() {
            if c != '{' {
                out.push(c);
                continue;
            }
            let mut expr = String::new();
            for ec in chars.by_ref() {
                if ec == '}' {
                    break;
                }
                expr.push(ec);
            }
            let (op, list) = match expr.as_bytes().first().copied() {
                Some(b'+') => ('+', &expr[1..]),
                Some(b'#') => ('#', &expr[1..]),
                Some(b'?') => ('?', &expr[1..]),
                Some(b'/') => ('/', &expr[1..]),
                _ => ('\0', expr.as_str()),
            };
            let mut first = true;
            for name in list.split(',') {
                if let Some(&val) = vars.get(name) {
                    match op {
                        '\0' => {
                            if !first {
                                out.push(',');
                            }
                            out.push_str(val);
                        }
                        '+' => {
                            if !first {
                                out.push(',');
                            }
                            out.push_str(val);
                        }
                        '#' => {
                            out.push(if first { '#' } else { ',' });
                            out.push_str(val);
                        }
                        '/' => {
                            out.push('/');
                            out.push_str(val);
                        }
                        '?' => {
                            out.push(if first { '?' } else { '&' });
                            out.push_str(name);
                            out.push('=');
                            out.push_str(val);
                        }
                        _ => {}
                    }
                    first = false;
                }
            }
        }
        out
    }

    #[test]
    fn m4_qualified_uri_bijection_rfc3986_and_rfc6570_commutativity() {
        let upstreams = ["a", "github-1", "s3-prod-us-east-1"];
        let uris = [
            "file:///etc/hosts",
            "https://api.example.com/v1/items/42?expand=true#section",
            "db://prod/users/alice",
            "/leading/slash",
            "mcp://nested/uri/value",
            "urn:isbn:0451450523",
            "custom://host:8080/p/@me?a=1&b=2",
        ];

        for u_str in upstreams {
            let u = UpstreamId::parse(u_str).unwrap();
            for uri in uris {
                let encoded = encode_uri(&u, uri);
                assert!(encoded.starts_with("mcp://"));
                // Verify RFC 3986 structure: scheme "mcp", authority == u, path starts with '/'
                let after_scheme = encoded.strip_prefix("mcp://").unwrap();
                let (authority, rest) = after_scheme.split_once('/').unwrap();
                assert_eq!(authority, u.as_str());
                assert_eq!(rest, uri);

                let (du, duri) = decode_uri(&encoded).expect("round-trip decode");
                assert_eq!(du, u);
                assert_eq!(duri, uri);
                assert_eq!(encode_uri(&du, duri), encoded);

                let q = QualifiedUri::decode(&encoded).unwrap();
                assert_eq!(q.upstream(), &u);
                assert_eq!(q.inner(), uri);
                assert_eq!(q.encode(), encoded);
            }
        }

        // RFC 6570 template expansion commutativity:
        // expand(encode_uri(u, tmpl), vars) == encode_uri(u, expand(tmpl, vars))
        let mut vars = BTreeMap::new();
        vars.insert("owner", "langify-org");
        vars.insert("repo", "mcp-gateway");
        vars.insert("num", "42");
        vars.insert("path", "docs/design.ja.md");
        vars.insert("filter", "open");
        vars.insert("limit", "10");

        let templates = [
            "github://repos/{owner}/{repo}/issues/{num}",
            "https://api.example.com/issues{?filter,limit}",
            "file:///{+path}{#num}",
            "notes://{owner}{/repo}",
        ];
        for u_str in upstreams {
            let u = UpstreamId::parse(u_str).unwrap();
            for tmpl in templates {
                let lhs = expand_rfc6570(&encode_uri(&u, tmpl), &vars);
                let rhs = encode_uri(&u, &expand_rfc6570(tmpl, &vars));
                assert_eq!(lhs, rhs, "commutativity failed for u={u} tmpl={tmpl}");
                assert_eq!(
                    decode_uri(&lhs),
                    Some((u.clone(), expand_rfc6570(tmpl, &vars).as_str()))
                );
            }
        }

        // Rejections
        assert_eq!(decode_uri(""), None);
        assert_eq!(decode_uri("http://u/foo"), None);
        assert_eq!(decode_uri("mcp://"), None);
        assert_eq!(decode_uri("mcp://u"), None);
        assert_eq!(decode_uri("mcp://u/"), None);
        assert_eq!(decode_uri("mcp:///foo"), None);
        assert_eq!(decode_uri("mcp://BadUpper/foo"), None);
        assert_eq!(decode_uri("mcp://has_under/foo"), None);
        assert_eq!(decode_uri("mcp://has.dot/foo"), None);
        assert_eq!(decode_uri("mcp://-bad/foo"), None);
    }
}
