//! MCP `2026-07-28` Streamable HTTP header codec & validation (`M6`, `M12`).
//!
//! Implements:
//! - Exact base64 sentinel codec (`=?base64?{std_b64_utf8}?=`) for `Mcp-Name` and `Mcp-Param-*`
//! - `Mcp-Method` / `Mcp-Name` / `MCP-Protocol-Version` validation against JSON-RPC body
//! - Extraction of unrecognized `Mcp-Param-*` headers for verbatim pass-through

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::header::{HeaderMap, HeaderName, HeaderValue};

/// MCP `2026-07-28` header: negotiated / declared protocol version.
pub const MCP_PROTOCOL_VERSION: &str = "mcp-protocol-version";
/// MCP `2026-07-28` header: JSON-RPC method name.
pub const MCP_METHOD: &str = "mcp-method";
/// MCP `2026-07-28` header: target name (`tools/call`, `prompts/get`) or URI (`resources/read`).
pub const MCP_NAME: &str = "mcp-name";
/// MCP `2026-07-28` header prefix for parameter routing hints forwarded unchanged.
pub const MCP_PARAM_PREFIX: &str = "mcp-param-";
/// MCP `2025-xx` session header (used strictly on `2025-xx` upstreams, never issued downstream).
pub const MCP_SESSION_ID: &str = "mcp-session-id";
/// Reverse-proxy buffering disable header for SSE responses.
pub const X_ACCEL_BUFFERING: &str = "x-accel-buffering";

const SENTINEL_PREFIX: &str = "=?base64?";
const SENTINEL_SUFFIX: &str = "?=";
const SENTINEL_MIN_LEN: usize = SENTINEL_PREFIX.len() + SENTINEL_SUFFIX.len();

/// Error decoding a base64-sentinel encoded MCP header value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HeaderCodecError {
    #[error("header value is not valid UTF-8")]
    InvalidHeaderStr,
    #[error("malformed base64 payload inside =?base64?...?= sentinel")]
    InvalidBase64,
    #[error("decoded base64 sentinel payload is not valid UTF-8")]
    InvalidUtf8,
}

/// Returns `true` if `s` has the exact lowercase case-sensitive `=?base64?...?=` envelope.
fn has_base64_sentinel(s: &str) -> bool {
    s.len() >= SENTINEL_MIN_LEN && s.starts_with(SENTINEL_PREFIX) && s.ends_with(SENTINEL_SUFFIX)
}

/// Returns `true` if `s` can be sent verbatim as plain ASCII in `Mcp-Name` / `Mcp-Param-*`
/// without base64 sentinel encoding per MCP `2026-07-28` Streamable HTTP spec.
///
/// Rules:
/// - Every byte is visible ASCII (`0x21..=0x7E`), space (`0x20`), or HTAB (`0x09`)
/// - No leading or trailing whitespace (`0x20` or `0x09`)
/// - Does NOT match `=?base64?...?=` (otherwise literal sentinel values would collide)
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
/// base64 sentinel codec (`M6`).
///
/// Plain ASCII strings meeting all wire constraints are returned verbatim; any
/// other string (non-ASCII UTF-8, control chars, leading/trailing whitespace, or
/// a literal `=?base64?...?=` string) is encoded as `=?base64?{std_b64_utf8}?=`.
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

/// Decodes an `Mcp-Name` / `Mcp-Param-*` header string (`M6`).
///
/// If the value matches the lowercase, case-sensitive `=?base64?...?=` sentinel,
/// decodes the standard Base64 UTF-8 payload; otherwise returns the string as-is.
pub fn decode_header_value(raw: &str) -> Result<String, HeaderCodecError> {
    if has_base64_sentinel(raw) {
        let b64 = &raw[SENTINEL_PREFIX.len()..raw.len() - SENTINEL_SUFFIX.len()];
        let bytes = STANDARD
            .decode(b64)
            .map_err(|_| HeaderCodecError::InvalidBase64)?;
        String::from_utf8(bytes).map_err(|_| HeaderCodecError::InvalidUtf8)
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
///
/// Because [`encode_header_value`] guarantees valid HTTP field-value ASCII bytes,
/// conversion always succeeds.
#[must_use]
pub fn encode_http_header_value(value: &str) -> HeaderValue {
    let encoded = encode_header_value(value);
    HeaderValue::from_str(&encoded)
        .expect("encode_header_value always emits valid ASCII HTTP header bytes")
}

/// Extracts all `Mcp-Param-*` headers verbatim so intermediaries forward them
/// untouched (`M6`).
#[must_use]
pub fn extract_mcp_param_headers(headers: &HeaderMap) -> Vec<(HeaderName, HeaderValue)> {
    headers
        .iter()
        .filter(|(name, _)| name.as_str().starts_with(MCP_PARAM_PREFIX))
        .map(|(name, val)| (name.clone(), val.clone()))
        .collect()
}

/// Returns `true` if `Content-Type` header is `application/json` (allowing `; charset=...`).
#[must_use]
pub fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(val) = headers.get(http::header::CONTENT_TYPE) else {
        return false;
    };
    let Ok(s) = val.to_str() else {
        return false;
    };
    let media_type = s.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
}

/// Returns `true` if `Content-Type` header is `text/event-stream`.
#[must_use]
pub fn is_sse_content_type(headers: &HeaderMap) -> bool {
    let Some(val) = headers.get(http::header::CONTENT_TYPE) else {
        return false;
    };
    let Ok(s) = val.to_str() else {
        return false;
    };
    let media_type = s.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("text/event-stream")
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
    fn m6_base64_sentinel_bijection_and_edge_cases() {
        let plain_cases = [
            "",
            "cal__list_events",
            "mcp://cal/file:///a/b.txt",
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
            "mcp://docs/file:///日本語/ドキュメント.md",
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
            // Must always produce valid HTTP HeaderValue
            let hv = encode_http_header_value(s);
            assert_eq!(decode_http_header_value(&hv).unwrap(), s);
            assert_eq!(decode_header_value(&enc).unwrap(), s);
        }

        // Case-sensitivity of sentinel markers
        assert_eq!(
            decode_header_value("=?BASE64?dGVzdA==?=").unwrap(),
            "=?BASE64?dGVzdA==?="
        );

        // Malformed sentinel payloads rejected
        assert_eq!(
            decode_header_value("=?base64?!!!not_b64!!!?="),
            Err(HeaderCodecError::InvalidBase64)
        );
        // Valid base64 of invalid UTF-8 bytes (0xFF, 0xFE)
        let bad_utf8 = format!("=?base64?{}?=", STANDARD.encode([0xFFu8, 0xFE]));
        assert_eq!(
            decode_header_value(&bad_utf8),
            Err(HeaderCodecError::InvalidUtf8)
        );
    }

    #[test]
    fn m6_extract_mcp_param_headers_preserves_unrecognized() {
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
}
