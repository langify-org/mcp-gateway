//! Escape-free bijective namespace codecs built over [`gateway_core::UpstreamId`] (§4.1).
//!
//! Two escape-free bijections separate upstream namespaces without ambiguity:
//! - [`encode_name`] / [`decode_name`]: `(u, id) <-> "{u}__{id}"`
//! - [`encode_uri`] / [`decode_uri`]: `(u, uri) <-> "x-mcpgw:{u}/{uri}"`
//!
//! Because [`UpstreamId`] forbids `_`, `/`, `:`, and `.`, splitting on the first `"__"`
//! or on the first `'/'` after `"x-mcpgw:"` is an exact bijection that prevents
//! cross-upstream namespace spoofing and avoids WHATWG URL host normalization or
//! dot-segment (`..`) collapsing.

pub use gateway_core::{IdentError, MAX_UPSTREAM_ID_LEN, UpstreamId};

/// Delimiter separating `UpstreamId` from the inner identifier in [`encode_name`].
pub const NAME_DELIMITER: &str = "__";

/// Private RFC 3986 opaque-path scheme prefix used by [`encode_uri`] (§4.1).
pub const URI_SCHEME_PREFIX: &str = "x-mcpgw:";

/// Qualified tool name length threshold above which `mcp-mux` emits a structured `WARN` log (§4.1).
pub const TOOL_NAME_WARN_LEN: usize = 64;

/// Qualified identifier pair `(u, id)` encoded as `"{u}__{id}"`.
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
    #[must_use]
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

/// Qualified URI pair `(u, uri)` encoded as `"x-mcpgw:{u}/{uri}"`.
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

    /// Parses a qualified URI `"x-mcpgw:{u}/{uri}"`.
    #[must_use]
    pub fn decode(qualified: &str) -> Option<Self> {
        let (u, uri) = decode_uri(qualified)?;
        Some(Self {
            upstream: u,
            inner: uri.to_owned(),
        })
    }

    /// Encodes into `"x-mcpgw:{u}/{uri}"`.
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

/// Encodes `(upstream, id)` as `"{upstream}__{id}"`.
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

/// Decodes `"{upstream}__{id}"` back into `(UpstreamId, &str)`.
///
/// Because [`UpstreamId`] forbids `_`, splitting on the first `"__"` always recovers
/// the exact upstream boundary even when `id` starts with `_` or contains `"__"`
/// (e.g., upstream `a` returning `b__x` encodes to `a__b__x` and decodes back to `(a, "b__x")`).
/// Returns `None` if the delimiter is missing, the prefix is not a valid [`UpstreamId`],
/// or `id` is empty.
#[must_use]
pub fn decode_name(qualified: &str) -> Option<(UpstreamId, &str)> {
    let (prefix, rest) = qualified.split_once(NAME_DELIMITER)?;
    if rest.is_empty() {
        return None;
    }
    let upstream = UpstreamId::parse(prefix).ok()?;
    Some((upstream, rest))
}

/// Encodes `(upstream, uri)` as `"x-mcpgw:{upstream}/{uri}"`.
///
/// Uses a private RFC 3986 non-special opaque-path scheme (`x-mcpgw:`) so WHATWG URL
/// parsers do not normalize authority labels or collapse inner `..` dot segments.
///
/// Used for `resources/*`, `resources/templates/list`, `subscriptions/listen`,
/// `completion(ref/resource)`, embedded resource URIs, `resource_link.uri`, and
/// `Mcp-Name` on `resources/read`.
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

/// Decodes `"x-mcpgw:{upstream}/{uri}"` back into `(UpstreamId, &str)`.
///
/// Because [`UpstreamId`] forbids `/`, splitting on the first `'/'` after `"x-mcpgw:"`
/// always recovers the exact upstream boundary, including for nested multi-hop
/// `"x-mcpgw:a/x-mcpgw:b/..."` URIs and URIs starting with `'/'`. Returns `None` if
/// the prefix is missing, the upstream segment is not a valid [`UpstreamId`], or
/// `uri` is empty.
#[must_use]
pub fn decode_uri(qualified: &str) -> Option<(UpstreamId, &str)> {
    let rest = qualified.strip_prefix(URI_SCHEME_PREFIX)?;
    let (upstream_seg, inner) = rest.split_once('/')?;
    if inner.is_empty() {
        return None;
    }
    let upstream = UpstreamId::parse(upstream_seg).ok()?;
    Some((upstream, inner))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn qualified_name_bijection_non_spoofability_and_rejections() {
        let upstreams = ["a", "0", "cal-1", "my-very-long-upstream-id-1234567"];
        let ids = [
            "list_events",
            "_leading_underscore",
            "__double_leading",
            "___triple",
            "has__delimiter__inside",
            "b__x",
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

        // Explicit namespace non-spoofability witness:
        // upstream `a` returning `b__x` encodes to `a__b__x` and MUST decode back to `(a, "b__x")`.
        let a = UpstreamId::parse("a").unwrap();
        let spoof_encoded = encode_name(&a, "b__x");
        assert_eq!(spoof_encoded, "a__b__x");
        assert_eq!(decode_name(&spoof_encoded), Some((a, "b__x")));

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

    /// Minimal RFC 6570 Level 1-3 template expander for mechanically witnessing commutativity.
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
                        '\0' | '+' => {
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
    fn qualified_uri_bijection_multihop_dot_preservation_and_rfc6570_commutativity() {
        let upstreams = ["a", "github-1", "s3-prod-us-east-1"];
        let uris = [
            "file:///etc/hosts",
            "https://api.example.com/v1/items/42?expand=true#section",
            "https://example.com/a/../b/./c?x=1#frag",
            "db://prod/users/alice",
            "/leading/slash",
            "x-mcpgw:nested/file:///inner/path",
            "urn:isbn:0451450523",
            "custom://host:8080/p/@me?a=1&b=2",
            "file:///日本語/ドキュメント.md",
            "http://[::1]:8080/x",
        ];

        for u_str in upstreams {
            let u = UpstreamId::parse(u_str).unwrap();
            for uri in uris {
                let encoded = encode_uri(&u, uri);
                assert!(encoded.starts_with("x-mcpgw:"));
                let after_scheme = encoded.strip_prefix("x-mcpgw:").unwrap();
                let (seg, rest) = after_scheme.split_once('/').unwrap();
                assert_eq!(seg, u.as_str());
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

        // Multi-hop nesting bijection: x-mcpgw:a/x-mcpgw:b/https://example.com/a/../b
        let a = UpstreamId::parse("a").unwrap();
        let b = UpstreamId::parse("b").unwrap();
        let hop1 = encode_uri(&b, "https://example.com/a/../b");
        let hop2 = encode_uri(&a, &hop1);
        assert_eq!(hop2, "x-mcpgw:a/x-mcpgw:b/https://example.com/a/../b");
        let (u1, inner1) = decode_uri(&hop2).unwrap();
        assert_eq!(u1, a);
        assert_eq!(inner1, hop1);
        let (u2, inner2) = decode_uri(inner1).unwrap();
        assert_eq!(u2, b);
        assert_eq!(inner2, "https://example.com/a/../b");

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

        // Rejections (including old mcp:// scheme!)
        assert_eq!(decode_uri(""), None);
        assert_eq!(decode_uri("http://u/foo"), None);
        assert_eq!(decode_uri("mcp://u/foo"), None);
        assert_eq!(decode_uri("x-mcpgw:"), None);
        assert_eq!(decode_uri("x-mcpgw:u"), None);
        assert_eq!(decode_uri("x-mcpgw:u/"), None);
        assert_eq!(decode_uri("x-mcpgw:/foo"), None);
        assert_eq!(decode_uri("x-mcpgw://u/foo"), None);
        assert_eq!(decode_uri("x-mcpgw:BadUpper/foo"), None);
        assert_eq!(decode_uri("x-mcpgw:has_under/foo"), None);
        assert_eq!(decode_uri("x-mcpgw:has.dot/foo"), None);
        assert_eq!(decode_uri("x-mcpgw:-bad/foo"), None);
    }
}
