//! Strict RFC 3986 URL path value type ([`CleanPath`]).
//!
//! Guarantees:
//! - Always starts with `'/'`.
//! - Accepts only raw ASCII RFC 3986 `pchar` bytes and `'/'`, rejecting all WHATWG
//!   path-percent-encode-set characters (`" < > \` { } ^`, spaces, C0 controls, DEL,
//!   `\`, `#`, `?`, `[`, `]`, `|`, and raw non-ASCII bytes `>= 0x80`).
//! - Single unambiguous `%XX` canonicalization rule: every `'%'` MUST be followed by
//!   exactly two ASCII hex digits (`[0-9A-Fa-f]{2}`); RFC 3986 unreserved escapes
//!   (`A-Za-z0-9-._~`) are decoded to raw ASCII, and every remaining percent-escape
//!   is normalized to **uppercase `%XX`**.
//! - Every segment is validated as UTF-8 after percent-decoding and rejects NUL (`%00`),
//!   encoded slashes (`%2F`), encoded backslashes (`%5C`), empty segments (`//`), `.`,
//!   `..`, `.;`, and `..;` (and their percent-encoded forms).
//! - Unique canonical root `"/"` (`trailing_slash` is never `true` for empty segments).
//! - Idempotent (`CleanPath::parse(p.as_str()) == Ok(p)` for all values), associative
//!   monoid under [`CleanPath::join`], and verbatim-equivalent under `http`/`https`
//!   [`url::Url::set_path`].

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

const UPPER_HEX: &[u8; 16] = b"0123456789ABCDEF";

/// Error returned when parsing a [`CleanPath`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathError {
    #[error("path must start with '/'")]
    MissingLeadingSlash,
    #[error("path contains forbidden character")]
    InvalidSyntax,
    #[error("path contains invalid percent-encoding (expected %XX with two ASCII hex digits)")]
    InvalidPercentEncoding,
    #[error("path segment is not valid UTF-8 after percent-decoding")]
    InvalidUtf8,
    #[error("path contains forbidden traversal or separator segment")]
    TraversalOrSeparator,
}

#[inline]
fn is_rfc3986_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// RFC 3986 `pchar` minus `pct-encoded` (`%` is handled separately).
///
/// `pchar = unreserved / pct-encoded / sub-delims / ":" / "@"`
/// `sub-delims = "!" / "$" / "&" / "'" / "(" / ")" / "*" / "+" / "," / ";" / "="`
#[inline]
fn is_raw_pchar_non_pct(b: u8) -> bool {
    is_rfc3986_unreserved(b)
        || matches!(
            b,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
        )
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn format_canonical(segs: &[String], trailing_slash: bool) -> String {
    if segs.is_empty() {
        debug_assert!(!trailing_slash, "root CleanPath never has trailing_slash");
        "/".to_owned()
    } else if trailing_slash {
        format!("/{}/", segs.join("/"))
    } else {
        format!("/{}", segs.join("/"))
    }
}

/// Strictly validated and canonicalized RFC 3986 URL path.
#[derive(Clone, Debug)]
pub struct CleanPath {
    canonical: String,
    segs: Vec<String>,
    trailing_slash: bool,
}

impl CleanPath {
    /// Returns the unique canonical root path `"/"`.
    #[must_use]
    pub fn root() -> Self {
        Self {
            canonical: "/".to_owned(),
            segs: Vec::new(),
            trailing_slash: false,
        }
    }

    /// Parses, validates, and canonicalizes a raw URL path string.
    pub fn parse(raw: &str) -> Result<Self, PathError> {
        if !raw.starts_with('/') {
            return Err(PathError::MissingLeadingSlash);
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

            let bytes = seg.as_bytes();
            let mut decoded = Vec::with_capacity(bytes.len());
            let mut canon_seg = String::with_capacity(bytes.len());
            let mut i = 0;

            while i < bytes.len() {
                let b = bytes[i];
                if b == b'%' {
                    if i + 2 >= bytes.len() {
                        return Err(PathError::InvalidPercentEncoding);
                    }
                    let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
                    else {
                        return Err(PathError::InvalidPercentEncoding);
                    };
                    let val = (hi << 4) | lo;
                    decoded.push(val);
                    if is_rfc3986_unreserved(val) {
                        canon_seg.push(val as char);
                    } else {
                        canon_seg.push('%');
                        canon_seg.push(UPPER_HEX[usize::from(val >> 4)] as char);
                        canon_seg.push(UPPER_HEX[usize::from(val & 0x0f)] as char);
                    }
                    i += 3;
                } else if is_raw_pchar_non_pct(b) {
                    decoded.push(b);
                    canon_seg.push(b as char);
                    i += 1;
                } else {
                    return Err(PathError::InvalidSyntax);
                }
            }

            let dec_str = std::str::from_utf8(&decoded).map_err(|_| PathError::InvalidUtf8)?;
            let base = dec_str.split(';').next().unwrap_or(dec_str);
            if matches!(dec_str, "." | "..")
                || matches!(base, "." | "..")
                || decoded.iter().any(|&b| matches!(b, 0 | b'/' | b'\\'))
            {
                return Err(PathError::TraversalOrSeparator);
            }

            segs.push(canon_seg);
        }

        let canonical = format_canonical(&segs, trailing_slash);
        Ok(Self {
            canonical,
            segs,
            trailing_slash,
        })
    }

    /// Concatenates two clean paths without introducing double slashes.
    ///
    /// Forms a monoid with [`CleanPath::root`] as the two-sided identity:
    /// - `root.join(&p) == p`
    /// - `p.join(&root) == p`
    /// - `a.join(&b).join(&c) == a.join(&b.join(&c))`
    /// - `CleanPath::parse(a.join(&b).as_str()) == Ok(a.join(&b))`
    #[must_use]
    pub fn join(&self, other: &Self) -> Self {
        if self.segs.is_empty() {
            return other.clone();
        }
        if other.segs.is_empty() {
            return self.clone();
        }
        let mut segs = Vec::with_capacity(self.segs.len() + other.segs.len());
        segs.extend_from_slice(&self.segs);
        segs.extend_from_slice(&other.segs);
        let trailing_slash = other.trailing_slash;
        let canonical = format_canonical(&segs, trailing_slash);
        Self {
            canonical,
            segs,
            trailing_slash,
        }
    }

    /// Returns a copy of this path without a trailing slash (root `"/"` is returned unchanged).
    #[must_use]
    pub fn without_trailing_slash(&self) -> Self {
        if !self.trailing_slash {
            return self.clone();
        }
        let segs = self.segs.clone();
        let canonical = format_canonical(&segs, false);
        Self {
            canonical,
            segs,
            trailing_slash: false,
        }
    }

    /// Returns the canonical path string (always starts with `'/'`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// Returns `true` if this path is the canonical root `"/"`.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.segs.is_empty()
    }

    /// Returns `true` if this non-root path ends with `'/'`.
    #[must_use]
    pub fn has_trailing_slash(&self) -> bool {
        self.trailing_slash
    }

    /// Returns the validated, canonicalized path segments.
    #[must_use]
    pub fn segments(&self) -> &[String] {
        &self.segs
    }

    /// Returns the number of path segments (`0` for root `"/"`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.segs.len()
    }

    /// Returns `true` if there are no path segments (equivalent to [`Self::is_root`]).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.segs.is_empty()
    }
}

impl Default for CleanPath {
    fn default() -> Self {
        Self::root()
    }
}

impl PartialEq for CleanPath {
    fn eq(&self, other: &Self) -> bool {
        self.canonical == other.canonical
    }
}

impl Eq for CleanPath {}

impl PartialOrd for CleanPath {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for CleanPath {
    fn cmp(&self, other: &Self) -> Ordering {
        self.canonical.cmp(&other.canonical)
    }
}

impl Hash for CleanPath {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.canonical.hash(state);
    }
}

impl AsRef<str> for CleanPath {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for CleanPath {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for CleanPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}

impl FromStr for CleanPath {
    type Err = PathError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for CleanPath {
    type Error = PathError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for CleanPath {
    type Error = PathError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl Serialize for CleanPath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.canonical)
    }
}

impl<'de> Deserialize<'de> for CleanPath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use url::Url;

    use super::*;

    #[test]
    fn high_01_and_traversal_regressions_are_rejected() {
        // Malformed percent-encoding (HIGH-01 class)
        for bad_pct in [
            "/%%32e%%32e",
            "/%%32e%%32e/secret",
            "/a/%%32e%%32e/b",
            "/%",
            "/%2",
            "/%ZZ",
            "/%2g",
            "/%g2",
            "/a%",
            "/a%2",
            "/%2e%",
            "/%%25",
        ] {
            assert_eq!(
                CleanPath::parse(bad_pct),
                Err(PathError::InvalidPercentEncoding),
                "expected InvalidPercentEncoding for {bad_pct:?}"
            );
        }

        // Dot segments, encoded separators, NUL, empty segments
        for bad_trav in [
            "/.",
            "/..",
            "/./",
            "/../",
            "/a/.",
            "/a/..",
            "/a/./b",
            "/a/../b",
            "/%2e",
            "/%2E",
            "/%2e%2e",
            "/%2E%2E/secret",
            "/.%2e/secret",
            "/.%2E/secret",
            "/%2e./secret",
            "/a/%2e%2e/b",
            "/a%2fb",
            "/a%2Fb",
            "/a%5cb",
            "/a%5Cb",
            "/a%00b",
            "//",
            "///",
            "//a",
            "/a//b",
            "/a//",
            "/svc/..;/secret",
            "/svc/.;/secret",
            "/svc/%2e%2e%3b/secret",
            "/svc/%2e%2e;x=1/secret",
            "/svc/%2e;x=1/secret",
        ] {
            assert_eq!(
                CleanPath::parse(bad_trav),
                Err(PathError::TraversalOrSeparator),
                "expected TraversalOrSeparator for {bad_trav:?}"
            );
        }

        // Invalid UTF-8 after percent-decoding
        for bad_utf8 in ["/%ff", "/%c0%af", "/%e0%80%af", "/%ed%a0%80", "/a/%fe/b"] {
            assert_eq!(
                CleanPath::parse(bad_utf8),
                Err(PathError::InvalidUtf8),
                "expected InvalidUtf8 for {bad_utf8:?}"
            );
        }

        // Missing leading slash
        assert_eq!(CleanPath::parse(""), Err(PathError::MissingLeadingSlash));
        assert_eq!(
            CleanPath::parse("relative/path"),
            Err(PathError::MissingLeadingSlash)
        );

        // Raw non-ASCII bytes must be percent-encoded
        assert_eq!(CleanPath::parse("/café"), Err(PathError::InvalidSyntax));
        assert_eq!(CleanPath::parse("/日本語"), Err(PathError::InvalidSyntax));
    }

    #[test]
    fn canonicalizes_unreserved_and_uppercases_remaining_percent_escapes() {
        assert_eq!(
            CleanPath::parse("/%61%42%30%2d%2e%5f%7e").unwrap().as_str(),
            "/aB0-._~"
        );
        assert_eq!(
            CleanPath::parse("/api/%61dmin/x").unwrap().as_str(),
            "/api/admin/x"
        );
        assert_eq!(
            CleanPath::parse("/%e6%97%a5/%20/%2b/%3a/%2561")
                .unwrap()
                .as_str(),
            "/%E6%97%A5/%20/%2B/%3A/%2561"
        );
        assert_eq!(
            CleanPath::parse("/files/my%20doc%2b1").unwrap().as_str(),
            "/files/my%20doc%2B1"
        );
        assert_eq!(
            CleanPath::parse("/svc/items;v=1/").unwrap().as_str(),
            "/svc/items;v=1/"
        );
        assert_eq!(CleanPath::parse("/c:").unwrap().as_str(), "/c:");
        assert_eq!(
            CleanPath::parse("/%252e%252e").unwrap().as_str(),
            "/%252e%252e"
        );
    }

    #[test]
    fn exhaustive_all_128_ascii_bytes_match_whatwg_set_path() {
        let bases = ["https://example.com", "http://127.0.0.1:8080"];

        // Explicitly check every forbidden raw ASCII byte is rejected inside a segment.
        let explicitly_forbidden = [
            b' ', b'"', b'#', b'<', b'>', b'?', b'[', b'\\', b']', b'^', b'`', b'{', b'|', b'}',
            0x7f,
        ];
        for b in (0x00u8..=0x1f).chain(explicitly_forbidden) {
            let probe = format!("/a{}b", b as char);
            assert_eq!(
                CleanPath::parse(&probe),
                Err(PathError::InvalidSyntax),
                "byte 0x{b:02x} must be rejected in {probe:?}"
            );
        }

        // Exhaustively check EVERY ASCII byte 0x00..=0x7F in all 4 segment positions.
        for b in 0x00u8..=0x7fu8 {
            let c = b as char;
            let probes = [
                format!("/{c}"),
                format!("/a{c}b"),
                format!("/{c}a"),
                format!("/a{c}"),
            ];
            for probe in &probes {
                if let Ok(parsed) = CleanPath::parse(probe) {
                    // Idempotency
                    assert_eq!(
                        CleanPath::parse(parsed.as_str()),
                        Ok(parsed.clone()),
                        "idempotency failed for byte 0x{b:02x} probe {probe:?}"
                    );
                    // Verbatim WHATWG Url::set_path equivalence on both http and https bases
                    for base in bases {
                        let mut u = Url::parse(base).unwrap();
                        u.set_path(parsed.as_str());
                        assert_eq!(
                            u.path(),
                            parsed.as_str(),
                            "Url::set_path mutated CleanPath for byte 0x{b:02x} probe {probe:?} base {base}"
                        );
                    }
                }
            }

            // Exhaustively test percent-encoded forms (both lowercase and uppercase hex)
            for pct_probe in [
                format!("/%{b:02x}"),
                format!("/%{b:02X}"),
                format!("/a%{b:02x}b"),
                format!("/a%{b:02X}b"),
            ] {
                match b {
                    0x00 | b'/' | b'\\' => {
                        assert_eq!(
                            CleanPath::parse(&pct_probe),
                            Err(PathError::TraversalOrSeparator),
                            "encoded forbidden byte 0x{b:02x} must be rejected in {pct_probe:?}"
                        );
                    }
                    b'.' if pct_probe.len() == 4 => {
                        assert_eq!(
                            CleanPath::parse(&pct_probe),
                            Err(PathError::TraversalOrSeparator),
                            "encoded dot segment must be rejected in {pct_probe:?}"
                        );
                    }
                    _ => {
                        let parsed = CleanPath::parse(&pct_probe)
                            .unwrap_or_else(|e| panic!("unexpected error for {pct_probe:?}: {e}"));
                        // Unreserved must decode to literal; reserved/control must uppercase %XX
                        if is_rfc3986_unreserved(b) {
                            assert!(
                                !parsed.as_str().contains('%'),
                                "unreserved byte 0x{b:02x} must decode in {parsed}"
                            );
                        } else {
                            let expected_escape = format!("%{b:02X}");
                            assert!(
                                parsed.as_str().contains(&expected_escape),
                                "non-unreserved byte 0x{b:02x} must normalize to {expected_escape} in {parsed}"
                            );
                        }
                        assert_eq!(CleanPath::parse(parsed.as_str()), Ok(parsed.clone()));
                        for base in bases {
                            let mut u = Url::parse(base).unwrap();
                            u.set_path(parsed.as_str());
                            assert_eq!(u.path(), parsed.as_str());
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn idempotency_monoid_laws_and_http_https_set_path_equivalence() {
        let root = CleanPath::root();
        let samples = [
            CleanPath::root(),
            CleanPath::parse("/api").unwrap(),
            CleanPath::parse("/api/v1").unwrap(),
            CleanPath::parse("/api/v1/").unwrap(),
            CleanPath::parse("/%e6%97%a5/my%20doc%2b1").unwrap(),
            CleanPath::parse("/a:b;v=1/").unwrap(),
            CleanPath::parse("/%252e%252e").unwrap(),
        ];

        for p in &samples {
            // Idempotency: parse(p.as_str()) == Ok(p)
            assert_eq!(CleanPath::parse(p.as_str()), Ok(p.clone()));
            // Identity laws: root.join(p) == p and p.join(root) == p
            assert_eq!(root.join(p), *p);
            assert_eq!(p.join(&root), *p);

            // http & https Url::set_path verbatim equivalence
            for base in [
                "https://mcp.example.com",
                "http://127.0.0.1:8080",
                "http://[::1]:8092",
            ] {
                let mut u = Url::parse(base).unwrap();
                u.set_path(p.as_str());
                assert_eq!(u.path(), p.as_str(), "base={base} path={p}");
            }

            // Serde round-trip
            let json = serde_json::to_string(p).unwrap();
            let de: CleanPath = serde_json::from_str(&json).unwrap();
            assert_eq!(de, *p);
        }

        // Associativity and idempotency of join over all triples
        for a in &samples {
            for b in &samples {
                let ab = a.join(b);
                assert_eq!(CleanPath::parse(ab.as_str()), Ok(ab.clone()));
                for c in &samples {
                    assert_eq!(a.join(b).join(c), a.join(&b.join(c)));
                }
            }
        }

        // Specific join examples
        let base = CleanPath::parse("/gw").unwrap();
        let ep = CleanPath::parse("/mcp").unwrap();
        assert_eq!(base.join(&ep).as_str(), "/gw/mcp");
        assert_eq!(
            CleanPath::parse("/gw/").unwrap().join(&ep).as_str(),
            "/gw/mcp"
        );
        assert_eq!(
            CleanPath::parse("/gw/")
                .unwrap()
                .without_trailing_slash()
                .as_str(),
            "/gw"
        );
        assert_eq!(root.without_trailing_slash(), root);

        // Serde rejects invalid paths
        assert!(serde_json::from_str::<CleanPath>("\"/a/../b\"").is_err());
        assert!(serde_json::from_str::<CleanPath>("\"/%%32e%%32e\"").is_err());
    }
}
