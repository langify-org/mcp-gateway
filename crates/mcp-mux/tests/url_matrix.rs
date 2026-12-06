//! URL-library round-trip compatibility matrix for `QualifiedUri` (`x-mcpgw:{u}/{uri}`) (§4.1, §7(C)).
//!
//! Verifies the exact parsing semantics of the private RFC 3986 opaque-path scheme `x-mcpgw:`
//! across:
//! 1. [`QualifiedUri`] / [`encode_uri`] / [`decode_uri`] exact bijection (including multi-hop
//!    `x-mcpgw:a/x-mcpgw:b/...`, inner `..`, `?query`, `#fragment`, non-ASCII, and IPv6 literals)
//! 2. WHATWG `url::Url::parse` (non-special opaque-path URL: zero host normalization, zero `..`
//!    collapsing, exact round-trip for ASCII and IPv6, UTF-8 percent-encoding for non-ASCII)
//! 3. `http::Uri` (RFC 9110 HTTP request-target parser: rejects ALL opaque-path schemes lacking
//!    `://` — including standard `urn:...`, `mailto:...`, and `x-mcpgw:...` — confirming why
//!    MCP resource URIs travel in JSON-RPC strings and `Mcp-Name` headers, never as HTTP
//!    request-target `http::Uri`s)

use std::str::FromStr;

use mcp_mux::{QualifiedUri, UpstreamId, decode_uri, encode_uri};
use url::Url;

#[test]
fn whatwg_url_parse_roundtrip_preserves_dot_segments_query_fragment_and_multihop() {
    let upstreams = ["a", "cal-1", "s3-prod-us-east-1"];
    let ascii_cases = [
        "file:///etc/hosts",
        "https://api.example.com/v1/items/42?expand=true&sort=asc#section-2",
        // CRITICAL: Inner `..` and `.` MUST NOT be collapsed by WHATWG `Url::parse`!
        "https://example.com/a/../b/./c?k=v#frag",
        "file:///var/data/../secret/./file.txt",
        "db://prod/users/alice",
        "/leading/slash/../keep",
        "urn:isbn:0451450523",
        "custom://host:8080/p/@me?a=1&b=2#end",
        // Multi-hop nested x-mcpgw: URIs
        "x-mcpgw:b/https://example.com/a/../b?q=1#h",
        "x-mcpgw:b/x-mcpgw:c/file:///deep/path",
    ];

    for u_str in upstreams {
        let u = UpstreamId::parse(u_str).unwrap();
        for inner in ascii_cases {
            let qualified = encode_uri(&u, inner);

            // WHATWG url::Url::parse treats `x-mcpgw:` as a non-special opaque-path URL!
            let parsed = Url::parse(&qualified)
                .unwrap_or_else(|e| panic!("WHATWG Url::parse failed for {qualified:?}: {e}"));
            assert_eq!(parsed.scheme(), "x-mcpgw");
            assert!(
                parsed.cannot_be_a_base(),
                "x-mcpgw: must parse as opaque-path (cannot-be-a-base) URL"
            );
            assert!(
                parsed.host_str().is_none(),
                "x-mcpgw: has no authority host"
            );
            // Exact byte-for-byte round-trip — NO host normalization and NO `..` collapsing!
            assert_eq!(
                parsed.as_str(),
                qualified,
                "WHATWG Url::parse mutated {qualified:?} -> {:?}",
                parsed.as_str()
            );

            let decoded = QualifiedUri::decode(parsed.as_str()).unwrap();
            assert_eq!(decoded.upstream(), &u);
            assert_eq!(decoded.inner(), inner);
        }
    }
}

#[test]
fn whatwg_url_parse_handles_non_ascii_and_ipv6_brackets() {
    let u = UpstreamId::parse("docs").unwrap();

    // Non-ASCII UTF-8 URI:
    // - QualifiedUri itself is an exact UTF-8 bijection without mutation.
    // - WHATWG `url::Url::parse` parses it cleanly, keeping the opaque-path scheme and
    //   `{upstream}/` prefix intact.
    let jp_inner = "file:///日本語/ガイド.md?題=テスト#節";
    let jp_q = encode_uri(&u, jp_inner);
    assert_eq!(decode_uri(&jp_q), Some((u.clone(), jp_inner)));

    let parsed_jp = Url::parse(&jp_q).expect("WHATWG parses non-ASCII x-mcpgw URI");
    assert_eq!(parsed_jp.scheme(), "x-mcpgw");
    assert!(parsed_jp.cannot_be_a_base());
    assert!(parsed_jp.as_str().starts_with("x-mcpgw:docs/file:///"));
    let (dec_u, dec_inner) = decode_uri(parsed_jp.as_str()).expect("still decodes upstream id");
    assert_eq!(dec_u, u);
    assert!(dec_inner.starts_with("file:///"));

    // IPv6 literal bracket note (§4.1, §7(C)):
    // WHATWG `url::Url::parse` accepts `x-mcpgw:docs/http://[::1]:8080/x` verbatim because
    // `[` and `]` are outside the C0 control percent-encode set for opaque paths, so WHATWG
    // round-trips it byte-for-byte (whereas strict RFC 3986 `format: "uri"` rejects raw `[` `]`
    // in `path-rootless` — see `schema_conformance::official_schema_uri_format_ipv6_bracket_boundary`).
    let ipv6_inner = "http://[::1]:8080/api/v1?x=1#top";
    let ipv6_q = encode_uri(&u, ipv6_inner);
    let parsed_v6 = Url::parse(&ipv6_q).expect("WHATWG parses IPv6 inside opaque path");
    assert_eq!(parsed_v6.as_str(), ipv6_q);
    assert_eq!(decode_uri(parsed_v6.as_str()), Some((u, ipv6_inner)));
}

#[test]
fn http_uri_parsing_matrix_and_documented_boundaries() {
    let u = UpstreamId::parse("svc-1").unwrap();

    // `http::Uri` implements RFC 9110 HTTP request-targets (`origin-form`, `absolute-form`
    // requiring `scheme://authority/path`, `authority-form`, or `asterisk-form`).
    // It does NOT support RFC 3986 opaque-path URIs (`scheme:path-rootless` without `://`):
    // - `x-mcpgw:svc-1/file:///etc/hosts` and `urn:isbn:0451450523` are rejected because `:`
    //   without `://` is not valid HTTP `absolute-form` (and not a numeric `host:port`
    //   `authority-form`).
    // - `mailto:user@example.com` only parses as `authority-form` (with `scheme == None`),
    //   NOT as a `mailto:` scheme URI!
    let mailto = http::Uri::from_str("mailto:user@example.com").unwrap();
    assert_eq!(mailto.scheme_str(), None);

    assert!(http::Uri::from_str("urn:isbn:0451450523").is_err());

    for inner in [
        "file:///etc/hosts",
        "https://api.example.com/v1/items/42?expand=true",
        "https://example.com/a/../b/./c?k=v",
        "x-mcpgw:inner/https://example.com/a/../b",
        "https://example.com/doc#frag",
        "http://[::1]:8080/x",
        "file:///日本語.md",
        "/leading/slash",
    ] {
        let qualified = encode_uri(&u, inner);
        assert!(
            http::Uri::from_str(&qualified).is_err(),
            "http::Uri rejects RFC 3986 opaque-path URI {qualified:?}"
        );
        // Meanwhile QualifiedUri round-trips every single case bijectively!
        assert_eq!(decode_uri(&qualified), Some((u.clone(), inner)));
    }

    // `mcp-mux` always sends upstream HTTP requests to `req.uri() == "/"` (`origin-form`)
    // and passes MCP resource URIs inside JSON-RPC strings and `Mcp-Name` headers.
    assert_eq!(http::Uri::from_str("/").unwrap().path(), "/");
}
