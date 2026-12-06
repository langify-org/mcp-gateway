//! MCP `2026-07-28` Streamable HTTP header codec & strict validation (§4.2).
//!
//! Implements:
//! - Canonical Base64 sentinel codec (`=?base64?{std_b64_utf8}?=`) for `Mcp-Name` and `Mcp-Param-*`
//!   with decode -> re-encode canonical equality verification
//! - Duplicate rejection for `Mcp-Method`, `Mcp-Name`, and `MCP-Protocol-Version`
//! - Extraction of unrecognized `Mcp-Param-*` headers for single-upstream dispatch ONLY

use std::collections::HashSet;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::header::{HeaderMap, HeaderName, HeaderValue};

/// MCP `2026-07-28` header: negotiated / declared protocol version.
pub const MCP_PROTOCOL_VERSION: &str = "mcp-protocol-version";
/// MCP `2026-07-28` header: JSON-RPC method name.
pub const MCP_METHOD: &str = "mcp-method";
/// MCP `2026-07-28` header: target name (`tools/call`, `prompts/get`) or URI (`resources/read`).
pub const MCP_NAME: &str = "mcp-name";
/// MCP `2026-07-28` header prefix for parameter routing hints forwarded ONLY on `dispatch_one`.
pub const MCP_PARAM_PREFIX: &str = "mcp-param-";
/// MCP `2025-xx` session header (used strictly on `2025-xx` upstreams, never issued downstream).
pub const MCP_SESSION_ID: &str = "mcp-session-id";
/// Reverse-proxy buffering disable header for SSE responses.
pub const X_ACCEL_BUFFERING: &str = "x-accel-buffering";

/// Maximum number of `Mcp-Param-*` headers permitted on a single request (`SEC-L04`).
pub const MAX_MCP_PARAM_HEADERS: usize = 16;
/// Maximum byte length permitted for each `Mcp-Param-*` header value (`SEC-L04`).
pub const MAX_MCP_PARAM_VALUE_BYTES: usize = 4096;

const SENTINEL_PREFIX: &str = "=?base64?";
const SENTINEL_SUFFIX: &str = "?=";
const SENTINEL_MIN_LEN: usize = SENTINEL_PREFIX.len() + SENTINEL_SUFFIX.len();

/// Error decoding or validating an MCP HTTP header.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HeaderCodecError {
    #[error("header value is not valid ASCII/UTF-8")]
    InvalidHeaderStr,
    #[error("malformed base64 payload inside =?base64?...?= sentinel")]
    InvalidBase64,
    #[error("non-canonical base64 payload inside =?base64?...?= sentinel")]
    NonCanonicalBase64,
    #[error("decoded base64 sentinel payload is not valid UTF-8")]
    InvalidUtf8,
    #[error("duplicate {0} header is forbidden")]
    DuplicateHeader(&'static str),
    #[error("duplicate {0} header is forbidden")]
    DuplicateParamHeader(String),
    #[error("too many Mcp-Param-* headers (maximum {0})")]
    TooManyParamHeaders(usize),
    #[error("header {name} exceeds maximum length of {max_bytes} bytes")]
    ParamValueTooLarge { name: String, max_bytes: usize },
}

/// Returns `true` if `s` has the exact lowercase case-sensitive `=?base64?...?=` envelope.
fn has_base64_sentinel(s: &str) -> bool {
    s.len() >= SENTINEL_MIN_LEN && s.starts_with(SENTINEL_PREFIX) && s.ends_with(SENTINEL_SUFFIX)
}

/// Returns `true` if `s` can be sent verbatim as plain ASCII in `Mcp-Name` / `Mcp-Param-*`
/// without base64 sentinel encoding per MCP `2026-07-28` Streamable HTTP spec.
fn is_plain_ascii_header_value(s: &str) -> bool {
    if has_base64_sentinel(s) {
        return false;
    }
    let bytes = s.as_bytes();
    if let (Some(&first), Some(&last)) = (bytes.first(), bytes.last())
        && (matches!(first, b' ' | b'\t') || matches!(last, b' ' | b'\t'))
    {
        return false;
    }
    bytes
        .iter()
        .all(|&b| (0x21..=0x7E).contains(&b) || b == 0x20 || b == 0x09)
}

/// Encodes a UTF-8 string for `Mcp-Name` / `Mcp-Param-*` using the MCP `2026-07-28`
/// base64 sentinel codec.
#[must_use]
pub fn encode_header_value(value: &str) -> String {
    if is_plain_ascii_header_value(value) {
        value.to_owned()
    } else {
        let encoded = STANDARD.encode(value.as_bytes());
        let mut out = String::with_capacity(SENTINEL_MIN_LEN + encoded.len());
        out.push_str(SENTINEL_PREFIX);
        out.push_str(&encoded);
        out.push_str(SENTINEL_SUFFIX);
        out
    }
}

/// Decodes an `Mcp-Name` / `Mcp-Param-*` header string with strict canonical Base64 validation (§4.2).
///
/// If the value matches the lowercase, case-sensitive `=?base64?<payload>?=` sentinel:
/// 1. Decodes `<payload>` as standard padded Base64.
/// 2. Validates the decoded bytes as UTF-8.
/// 3. Re-encodes the UTF-8 bytes with standard Base64 and verifies verbatim equality with `raw`,
///    rejecting any non-canonical Base64 representation with [`HeaderCodecError::NonCanonicalBase64`].
pub fn decode_header_value(raw: &str) -> Result<String, HeaderCodecError> {
    if has_base64_sentinel(raw) {
        let b64 = &raw[SENTINEL_PREFIX.len()..raw.len() - SENTINEL_SUFFIX.len()];
        let bytes = STANDARD
            .decode(b64)
            .map_err(|_| HeaderCodecError::InvalidBase64)?;
        let decoded = String::from_utf8(bytes).map_err(|_| HeaderCodecError::InvalidUtf8)?;
        let canonical = STANDARD.encode(decoded.as_bytes());
        if b64 != canonical {
            return Err(HeaderCodecError::NonCanonicalBase64);
        }
        Ok(decoded)
    } else {
        Ok(raw.to_owned())
    }
}

/// Decodes an `http::HeaderValue` using [`decode_header_value`].
pub fn decode_http_header_value(raw: &HeaderValue) -> Result<String, HeaderCodecError> {
    let s = raw
        .to_str()
        .map_err(|_| HeaderCodecError::InvalidHeaderStr)?;
    decode_header_value(s)
}

/// Encodes a string into an `http::HeaderValue` via [`encode_header_value`].
#[must_use]
pub fn encode_http_header_value(value: &str) -> HeaderValue {
    let encoded = encode_header_value(value);
    HeaderValue::from_str(&encoded)
        .expect("encode_header_value always emits valid ASCII HTTP header bytes")
}

/// Extracts at most one header value for `name`, returning [`HeaderCodecError::DuplicateHeader`]
/// if two or more headers with `name` are present (§4.2).
pub fn get_single_header<'a>(
    headers: &'a HeaderMap,
    name: &'static str,
) -> Result<Option<&'a HeaderValue>, HeaderCodecError> {
    let mut iter = headers.get_all(name).iter();
    let Some(first) = iter.next() else {
        return Ok(None);
    };
    if iter.next().is_some() {
        return Err(HeaderCodecError::DuplicateHeader(name));
    }
    Ok(Some(first))
}

/// Validates and extracts all `Mcp-Param-*` headers verbatim (`SEC-L04`).
///
/// Enforces:
/// - No duplicate `Mcp-Param-*` header names
/// - At most [`MAX_MCP_PARAM_HEADERS`] (16) `Mcp-Param-*` headers
/// - Each header value at most [`MAX_MCP_PARAM_VALUE_BYTES`] (4096) bytes
/// - Valid ASCII / canonical Base64 sentinel encoding when `=?base64?...?=` is used
///
/// Per §4.2, these MUST be forwarded ONLY on single-upstream dispatch (`dispatch_one`)
/// and NEVER broadcast on `fan_out`, `server/discover`, or `subscriptions/listen`.
pub fn validate_and_extract_mcp_param_headers(
    headers: &HeaderMap,
) -> Result<Vec<(HeaderName, HeaderValue)>, HeaderCodecError> {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut out = Vec::new();
    for (name, val) in headers {
        let name_str = name.as_str();
        if !name_str.starts_with(MCP_PARAM_PREFIX) {
            continue;
        }
        if !seen.insert(name_str) {
            return Err(HeaderCodecError::DuplicateParamHeader(name_str.to_owned()));
        }
        if out.len() >= MAX_MCP_PARAM_HEADERS {
            return Err(HeaderCodecError::TooManyParamHeaders(MAX_MCP_PARAM_HEADERS));
        }
        if val.as_bytes().len() > MAX_MCP_PARAM_VALUE_BYTES {
            return Err(HeaderCodecError::ParamValueTooLarge {
                name: name_str.to_owned(),
                max_bytes: MAX_MCP_PARAM_VALUE_BYTES,
            });
        }
        let _ = decode_http_header_value(val)?;
        out.push((name.clone(), val.clone()));
    }
    Ok(out)
}

/// Extracts all `Mcp-Param-*` headers verbatim.
///
/// Per §4.2, these MUST be forwarded ONLY on single-upstream dispatch (`dispatch_one`)
/// and NEVER broadcast on `fan_out`, `server/discover`, or `subscriptions/listen`.
#[must_use]
pub fn extract_mcp_param_headers(headers: &HeaderMap) -> Vec<(HeaderName, HeaderValue)> {
    headers
        .iter()
        .filter(|(name, _)| name.as_str().starts_with(MCP_PARAM_PREFIX))
        .map(|(name, val)| (name.clone(), val.clone()))
        .collect()
}

fn has_media_type(headers: &HeaderMap, expected: &str) -> bool {
    let Some(val) = headers.get(http::header::CONTENT_TYPE) else {
        return false;
    };
    let Ok(s) = val.to_str() else {
        return false;
    };
    let media_type = s.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case(expected)
}

/// Returns `true` if `Content-Type` header is `application/json` (allowing `; charset=...`).
#[must_use]
pub fn is_json_content_type(headers: &HeaderMap) -> bool {
    has_media_type(headers, "application/json")
}

/// Returns `true` if `Content-Type` header is `text/event-stream`.
#[must_use]
pub fn is_sse_content_type(headers: &HeaderMap) -> bool {
    has_media_type(headers, "text/event-stream")
}

/// Returns `true` if `method` requires the `Mcp-Name` header in MCP `2026-07-28`.
#[must_use]
pub fn method_uses_mcp_name(method: &str) -> bool {
    matches!(method, "tools/call" | "prompts/get" | "resources/read")
}

/// Extracts the expected decoded `Mcp-Name` body target for `method`:
/// - `tools/call` -> `params.name`
/// - `prompts/get` -> `params.name`
/// - `resources/read` -> `params.uri`
#[must_use]
pub fn expected_mcp_name_from_params<'a>(
    method: &str,
    params: Option<&'a serde_json::Value>,
) -> Option<&'a str> {
    let obj = params?.as_object()?;
    match method {
        "tools/call" | "prompts/get" => obj.get("name")?.as_str(),
        "resources/read" => obj.get("uri")?.as_str(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_sentinel_bijection_canonical_check_and_edge_cases() {
        let plain_cases = [
            "",
            "cal__list_events",
            "x-mcpgw:cal/file:///a/b.txt",
            "tool with internal space",
            "tool\twith\tinternal\ttab",
            "=?BASE64?uppercase_is_not_sentinel?=",
            "=?base64?missing_suffix",
            "missing_prefix?=",
            "!#$%&'*+-.^_`|~0123456789AZaz",
        ];
        for s in plain_cases {
            let enc = encode_header_value(s);
            assert_eq!(enc, s, "expected plain ASCII for {s:?}");
            assert_eq!(decode_header_value(&enc).unwrap(), s);
        }

        let sentinel_cases = [
            " leading_space",
            "trailing_space ",
            "\tleading_tab",
            "trailing_tab\t",
            " ",
            "cal__日本語ツール",
            "x-mcpgw:docs/file:///日本語/ドキュメント.md",
            "line1\nline2",
            "has\x00nul",
            "has\x7fdel",
            "=?base64?dGVzdA==?=",
            "=?base64??=",
        ];
        for s in sentinel_cases {
            let enc = encode_header_value(s);
            assert!(
                enc.starts_with("=?base64?") && enc.ends_with("?="),
                "expected sentinel for {s:?}, got {enc:?}"
            );
            let hv = encode_http_header_value(s);
            assert_eq!(decode_http_header_value(&hv).unwrap(), s);
            assert_eq!(decode_header_value(&enc).unwrap(), s);
        }

        // Canonical standard Base64 of ASCII is accepted (e.g. client chose sentinel encoding).
        assert_eq!(decode_header_value("=?base64?dGVzdA==?=").unwrap(), "test");

        // Case-sensitivity of sentinel markers
        assert_eq!(
            decode_header_value("=?BASE64?dGVzdA==?=").unwrap(),
            "=?BASE64?dGVzdA==?="
        );

        // Non-canonical and malformed sentinel payloads MUST be rejected:
        for bad in [
            "=?base64?!!!not_b64!!!?=",
            "=?base64?dGVzdA?=",     // missing == padding
            "=?base64?dGVzdB==?=",   // non-zero trailing padding bits
            "=?base64? dGVzdA== ?=", // surrounding whitespace
            "=?base64?dGVzdA===?=",  // excess padding
            "=?base64?YWJj\n?=",     // embedded newline
        ] {
            assert!(
                decode_header_value(bad).is_err(),
                "expected error for non-canonical/malformed {bad:?}"
            );
        }

        // Valid base64 of invalid UTF-8 bytes (0xFF, 0xFE)
        let bad_utf8 = format!("=?base64?{}?=", STANDARD.encode([0xFFu8, 0xFE]));
        assert_eq!(
            decode_header_value(&bad_utf8),
            Err(HeaderCodecError::InvalidUtf8)
        );
    }

    #[test]
    fn get_single_header_rejects_duplicates() {
        let mut map = HeaderMap::new();
        assert_eq!(get_single_header(&map, MCP_METHOD).unwrap(), None);

        map.append(MCP_METHOD, HeaderValue::from_static("tools/list"));
        assert_eq!(
            get_single_header(&map, MCP_METHOD).unwrap().unwrap(),
            "tools/list"
        );

        map.append(MCP_METHOD, HeaderValue::from_static("tools/call"));
        assert_eq!(
            get_single_header(&map, MCP_METHOD),
            Err(HeaderCodecError::DuplicateHeader(MCP_METHOD))
        );
    }

    #[test]
    fn extract_mcp_param_headers_preserves_unrecognized() {
        let mut map = HeaderMap::new();
        map.insert("mcp-param-tenant", HeaderValue::from_static("acme"));
        map.insert(
            "mcp-param-locale",
            HeaderValue::from_static("=?base64?amEtSlA=?="),
        );
        map.insert("mcp-method", HeaderValue::from_static("tools/call"));
        map.insert("content-type", HeaderValue::from_static("application/json"));

        let extracted = extract_mcp_param_headers(&map);
        assert_eq!(extracted.len(), 2);
        assert!(
            extracted
                .iter()
                .any(|(k, v)| k == "mcp-param-tenant" && v == "acme")
        );
        assert!(
            extracted
                .iter()
                .any(|(k, v)| k == "mcp-param-locale" && v == "=?base64?amEtSlA=?=")
        );
    }

    #[test]
    fn validate_mcp_param_headers_enforces_duplicates_count_length_and_canonical_base64() {
        // Duplicate header name rejected
        let mut dup = HeaderMap::new();
        dup.append("mcp-param-tenant", HeaderValue::from_static("a"));
        dup.append("mcp-param-tenant", HeaderValue::from_static("b"));
        assert_eq!(
            validate_and_extract_mcp_param_headers(&dup),
            Err(HeaderCodecError::DuplicateParamHeader(
                "mcp-param-tenant".to_owned()
            ))
        );

        // Count limit: 16 allowed, 17th rejected
        let mut exact_max = HeaderMap::new();
        for i in 0..MAX_MCP_PARAM_HEADERS {
            let name = HeaderName::from_bytes(format!("mcp-param-k{i}").as_bytes()).unwrap();
            exact_max.insert(name, HeaderValue::from_static("v"));
        }
        assert_eq!(
            validate_and_extract_mcp_param_headers(&exact_max)
                .unwrap()
                .len(),
            MAX_MCP_PARAM_HEADERS
        );

        let mut too_many = exact_max.clone();
        too_many.insert("mcp-param-overflow", HeaderValue::from_static("v"));
        assert_eq!(
            validate_and_extract_mcp_param_headers(&too_many),
            Err(HeaderCodecError::TooManyParamHeaders(MAX_MCP_PARAM_HEADERS))
        );

        // Value byte length limit: 4096 allowed, 4097 rejected
        let mut exact_len = HeaderMap::new();
        exact_len.insert(
            "mcp-param-big",
            HeaderValue::from_str(&"a".repeat(MAX_MCP_PARAM_VALUE_BYTES)).unwrap(),
        );
        assert_eq!(
            validate_and_extract_mcp_param_headers(&exact_len)
                .unwrap()
                .len(),
            1
        );

        let mut too_long = HeaderMap::new();
        too_long.insert(
            "mcp-param-big",
            HeaderValue::from_str(&"a".repeat(MAX_MCP_PARAM_VALUE_BYTES + 1)).unwrap(),
        );
        assert_eq!(
            validate_and_extract_mcp_param_headers(&too_long),
            Err(HeaderCodecError::ParamValueTooLarge {
                name: "mcp-param-big".to_owned(),
                max_bytes: MAX_MCP_PARAM_VALUE_BYTES,
            })
        );

        // Non-canonical base64 inside Mcp-Param-* rejected
        let mut bad_b64 = HeaderMap::new();
        bad_b64.insert(
            "mcp-param-bad",
            HeaderValue::from_static("=?base64?dGVzdA?="),
        );
        assert!(validate_and_extract_mcp_param_headers(&bad_b64).is_err());
    }
}
