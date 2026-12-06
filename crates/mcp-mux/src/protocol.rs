//! MCP `2026-07-28` and `2025-xx` protocol constants, JSON-RPC envelopes, and exact error codes.

use bytes::Bytes;
use http::{Response, StatusCode, header};
use http_body_util::{BodyExt, Empty, Full};
use serde_json::{Map, Value, json};

/// Boxed streaming HTTP body compatible with `http`, `axum`, and `token_vault::VaultBody`.
pub type MuxBody = http_body_util::combinators::UnsyncBoxBody<Bytes, std::io::Error>;

/// Constructs an empty [`MuxBody`].
#[must_use]
pub fn empty_body() -> MuxBody {
    Empty::<Bytes>::new().map_err(|n| match n {}).boxed_unsync()
}

/// Constructs a complete buffered [`MuxBody`].
#[must_use]
pub fn full_body(bytes: impl Into<Bytes>) -> MuxBody {
    Full::new(bytes.into())
        .map_err(|n| match n {})
        .boxed_unsync()
}

/// Primary stateless MCP protocol version.
pub const PROTOCOL_2026_07_28: &str = "2026-07-28";
/// Latest `2025-xx` compatibility protocol version.
pub const PROTOCOL_2025_11_25: &str = "2025-11-25";
/// Mid `2025-xx` compatibility protocol version.
pub const PROTOCOL_2025_06_18: &str = "2025-06-18";
/// Earliest Streamable HTTP `2025-xx` compatibility protocol version.
pub const PROTOCOL_2025_03_26: &str = "2025-03-26";

/// All protocol versions supported when `allow_legacy_2025 = true`, newest first.
pub const SUPPORTED_VERSIONS: &[&str] = &[
    PROTOCOL_2026_07_28,
    PROTOCOL_2025_11_25,
    PROTOCOL_2025_06_18,
    PROTOCOL_2025_03_26,
];

/// Protocol versions supported when `allow_legacy_2025 = false`.
pub const SUPPORTED_VERSIONS_2026_ONLY: &[&str] = &[PROTOCOL_2026_07_28];

/// `_meta` keys specified by MCP `2026-07-28`.
pub const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
pub const META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
pub const META_CLIENT_INFO: &str = "io.modelcontextprotocol/clientInfo";
pub const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";
pub const META_LOG_LEVEL: &str = "io.modelcontextprotocol/logLevel";
pub const META_SUBSCRIPTION_ID: &str = "io.modelcontextprotocol/subscriptionId";

/// Gateway `_meta` key listing failed or pagination-truncated upstreams during fan-out (§4.3).
pub const META_FAILED_UPSTREAMS: &str = "x-mcpgw/failedUpstreams";

/// Extension key for `ext-tasks` v2 (`2026-07-28`).
pub const EXT_TASKS_KEY: &str = "io.modelcontextprotocol/tasks";

/// Exact JSON-RPC 2.0 and MCP `2026-07-28` error codes (§4.3, §4.5).
pub const ERR_PARSE_ERROR: i64 = -32700;
pub const ERR_INVALID_REQUEST: i64 = -32600;
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
pub const ERR_INVALID_PARAMS: i64 = -32602;
pub const ERR_INTERNAL_ERROR: i64 = -32603;

/// Gateway-mapped `TransportError` JSON-RPC server error codes (§4.5).
pub const ERR_UPSTREAM_AUTH_REQUIRED: i64 = -32001;
pub const ERR_UPSTREAM_RETRYABLE: i64 = -32002;
pub const ERR_UPSTREAM_OVERLOADED: i64 = -32003;
pub const ERR_UPSTREAM_TIMEOUT: i64 = -32004;
/// Tool invocation denied by [`crate::policy::ToolPolicy`].
pub const ERR_POLICY_DENIED: i64 = -32005;

/// MCP `2026-07-28` protocol error codes.
pub const ERR_HEADER_MISMATCH: i64 = -32020;
pub const ERR_MISSING_REQUIRED_CLIENT_CAPABILITY: i64 = -32021;
pub const ERR_UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;
pub const ERR_REQUEST_CANCELLED: i64 = -32800;

/// Negotiated downstream client protocol generation for a single request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientProtocol {
    /// MCP `2026-07-28` stateless primary protocol.
    V2026_07_28,
    /// MCP `2025-xx` stateless compatibility mode.
    V2025(&'static str),
}

impl ClientProtocol {
    /// Parses a version string into a supported [`ClientProtocol`].
    #[must_use]
    pub fn parse(version: &str) -> Option<Self> {
        match version {
            PROTOCOL_2026_07_28 => Some(Self::V2026_07_28),
            PROTOCOL_2025_11_25 => Some(Self::V2025(PROTOCOL_2025_11_25)),
            PROTOCOL_2025_06_18 => Some(Self::V2025(PROTOCOL_2025_06_18)),
            PROTOCOL_2025_03_26 => Some(Self::V2025(PROTOCOL_2025_03_26)),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V2026_07_28 => PROTOCOL_2026_07_28,
            Self::V2025(v) => v,
        }
    }

    #[must_use]
    pub const fn is_2026(self) -> bool {
        matches!(self, Self::V2026_07_28)
    }
}

/// Returns the advertised `supportedVersions` slice for the configured `allow_legacy_2025` mode.
#[must_use]
pub const fn supported_versions(allow_legacy_2025: bool) -> &'static [&'static str] {
    if allow_legacy_2025 {
        SUPPORTED_VERSIONS
    } else {
        SUPPORTED_VERSIONS_2026_ONLY
    }
}

/// Builds a JSON-RPC 2.0 `error` object Value (used for HTTP and SSE terminal error frames).
#[must_use]
pub fn jsonrpc_error_value(
    id: Value,
    code: i64,
    message: impl Into<String>,
    data: Option<Value>,
) -> Value {
    let mut err = Map::new();
    err.insert("code".to_owned(), Value::from(code));
    err.insert("message".to_owned(), Value::from(message.into()));
    if let Some(d) = data {
        err.insert("data".to_owned(), d);
    }
    let mut envelope = Map::new();
    envelope.insert("jsonrpc".to_owned(), Value::String("2.0".to_owned()));
    if !id.is_null() {
        envelope.insert("id".to_owned(), id);
    }
    envelope.insert("error".to_owned(), Value::Object(err));
    Value::Object(envelope)
}

/// Builds an HTTP JSON response carrying a JSON-RPC 2.0 `result`.
#[must_use]
pub fn jsonrpc_result_response(
    status: StatusCode,
    id: &Value,
    result: Value,
    no_store: bool,
) -> Response<MuxBody> {
    let body_val = json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    });
    let bytes = serde_json::to_vec(&body_val).unwrap_or_else(|_| b"{}".to_vec());
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json");
    if no_store {
        builder = builder.header(header::CACHE_CONTROL, "no-store");
    }
    builder
        .body(full_body(bytes))
        .expect("static response headers are valid")
}

/// Builds an HTTP JSON response carrying a JSON-RPC 2.0 `error` and optional `Retry-After`.
///
/// Guarantees HTTP `401 Unauthorized` is never emitted (mapped to `502 Bad Gateway`).
#[must_use]
pub fn jsonrpc_error_response_with_headers(
    status: StatusCode,
    id: Value,
    code: i64,
    message: impl Into<String>,
    data: Option<Value>,
    retry_after_secs: Option<u64>,
) -> Response<MuxBody> {
    let safe_status = if status == StatusCode::UNAUTHORIZED {
        StatusCode::BAD_GATEWAY
    } else {
        status
    };
    let body_val = jsonrpc_error_value(id, code, message, data);
    let bytes = serde_json::to_vec(&body_val).unwrap_or_else(|_| b"{}".to_vec());
    let mut builder = Response::builder()
        .status(safe_status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store");
    if let Some(secs) = retry_after_secs {
        builder = builder.header(header::RETRY_AFTER, secs.to_string());
    }
    builder
        .body(full_body(bytes))
        .expect("static response headers are valid")
}

/// Builds an HTTP JSON response carrying a JSON-RPC 2.0 `error`.
#[must_use]
pub fn jsonrpc_error_response(
    status: StatusCode,
    id: Value,
    code: i64,
    message: impl Into<String>,
    data: Option<Value>,
) -> Response<MuxBody> {
    jsonrpc_error_response_with_headers(status, id, code, message, data, None)
}

/// `-32020 HeaderMismatch` (HTTP `400`).
#[must_use]
pub fn err_header_mismatch(id: Value, detail: impl Into<String>) -> Response<MuxBody> {
    jsonrpc_error_response(
        StatusCode::BAD_REQUEST,
        id,
        ERR_HEADER_MISMATCH,
        detail,
        None,
    )
}

/// `-32021 MissingRequiredClientCapability` (HTTP `400`, `data: { requiredCapabilities }`).
#[must_use]
pub fn err_missing_required_client_capability(
    id: Value,
    required_capabilities: Value,
) -> Response<MuxBody> {
    jsonrpc_error_response(
        StatusCode::BAD_REQUEST,
        id,
        ERR_MISSING_REQUIRED_CLIENT_CAPABILITY,
        "missing required client capability",
        Some(json!({ "requiredCapabilities": required_capabilities })),
    )
}

/// `-32022 UnsupportedProtocolVersion` (HTTP `400`, `data: { supported, requested }`).
#[must_use]
pub fn err_unsupported_protocol_version(
    id: Value,
    requested: &str,
    allow_legacy_2025: bool,
) -> Response<MuxBody> {
    jsonrpc_error_response(
        StatusCode::BAD_REQUEST,
        id,
        ERR_UNSUPPORTED_PROTOCOL_VERSION,
        format!("unsupported protocol version: {requested}"),
        Some(json!({
            "supported": supported_versions(allow_legacy_2025),
            "requested": requested,
        })),
    )
}

/// `-32601 Method not found` (HTTP `404`).
#[must_use]
pub fn err_method_not_found(id: Value, method: &str) -> Response<MuxBody> {
    jsonrpc_error_response(
        StatusCode::NOT_FOUND,
        id,
        ERR_METHOD_NOT_FOUND,
        format!("method not found: {method}"),
        None,
    )
}

/// `-32602 Invalid params` (HTTP `400`).
#[must_use]
pub fn err_invalid_params(id: Value, detail: impl Into<String>) -> Response<MuxBody> {
    jsonrpc_error_response(
        StatusCode::BAD_REQUEST,
        id,
        ERR_INVALID_PARAMS,
        detail,
        None,
    )
}

/// `405 Method Not Allowed` with `Allow: POST`.
#[must_use]
pub fn err_method_not_allowed() -> Response<MuxBody> {
    Response::builder()
        .status(StatusCode::METHOD_NOT_ALLOWED)
        .header(header::ALLOW, "POST")
        .body(empty_body())
        .expect("static 405 response is valid")
}

/// `202 Accepted` empty response (for JSON-RPC notifications).
#[must_use]
pub fn accepted_response() -> Response<MuxBody> {
    Response::builder()
        .status(StatusCode::ACCEPTED)
        .body(empty_body())
        .expect("static 202 response is valid")
}

/// Computes the deep logical-OR union of two `ServerCapabilities` JSON objects.
///
/// - Booleans merge with `||`
/// - Objects merge recursively by key union
/// - Other non-null values prefer existing left value if both present (deterministic)
#[must_use]
pub fn merge_capabilities(a: &Value, b: &Value) -> Value {
    match (a, b) {
        (Value::Object(ma), Value::Object(mb)) => {
            let mut out = ma.clone();
            for (k, vb) in mb {
                match out.get(k) {
                    Some(va) => {
                        let merged = merge_capabilities(va, vb);
                        out.insert(k.clone(), merged);
                    }
                    None => {
                        out.insert(k.clone(), vb.clone());
                    }
                }
            }
            Value::Object(out)
        }
        (Value::Bool(ba), Value::Bool(bb)) => Value::Bool(*ba || *bb),
        (Value::Null, other) | (other, Value::Null) => other.clone(),
        (left, _) => left.clone(),
    }
}

/// Checks whether `client_caps` recursively contains all keys/truthy flags demanded
/// by `required`.
#[must_use]
pub fn client_capabilities_satisfy(
    client_caps: &Map<String, Value>,
    required: &Map<String, Value>,
) -> bool {
    for (k, req_val) in required {
        let Some(got_val) = client_caps.get(k) else {
            return false;
        };
        match (req_val, got_val) {
            (Value::Object(req_sub), Value::Object(got_sub)) => {
                if !client_capabilities_satisfy(got_sub, req_sub) {
                    return false;
                }
            }
            (Value::Bool(true), Value::Bool(false)) => return false,
            (Value::Object(_), _) => return false,
            _ => {}
        }
    }
    true
}

/// Maps a JSON-RPC error code to its appropriate MCP `2026-07-28` HTTP status code.
///
/// Never returns HTTP `401 Unauthorized` (maps upstream `401` to `502 Bad Gateway`).
#[must_use]
pub fn status_for_jsonrpc_error_code(code: i64, upstream_status: StatusCode) -> StatusCode {
    match code {
        ERR_HEADER_MISMATCH
        | ERR_MISSING_REQUIRED_CLIENT_CAPABILITY
        | ERR_UNSUPPORTED_PROTOCOL_VERSION
        | ERR_INVALID_PARAMS
        | ERR_INVALID_REQUEST
        | ERR_PARSE_ERROR => StatusCode::BAD_REQUEST,
        ERR_METHOD_NOT_FOUND => StatusCode::NOT_FOUND,
        _ if upstream_status == StatusCode::UNAUTHORIZED => StatusCode::BAD_GATEWAY,
        _ if upstream_status.is_client_error() || upstream_status.is_server_error() => {
            upstream_status
        }
        _ => StatusCode::OK,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_capabilities_is_commutative_associative_idempotent_monoid() {
        let empty = json!({});
        let a = json!({
            "tools": { "listChanged": false },
            "resources": { "subscribe": true, "listChanged": false },
            "extensions": { "io.modelcontextprotocol/tasks": {} }
        });
        let b = json!({
            "tools": { "listChanged": true },
            "prompts": { "listChanged": false },
            "resources": { "subscribe": false, "listChanged": true }
        });
        let c = json!({
            "completions": {},
            "resources": { "subscribe": false, "listChanged": false }
        });

        assert_eq!(merge_capabilities(&a, &empty), a);
        assert_eq!(merge_capabilities(&empty, &a), a);
        assert_eq!(merge_capabilities(&a, &b), merge_capabilities(&b, &a));
        assert_eq!(
            merge_capabilities(&merge_capabilities(&a, &b), &c),
            merge_capabilities(&a, &merge_capabilities(&b, &c))
        );
        assert_eq!(merge_capabilities(&a, &a), a);

        let all = merge_capabilities(&merge_capabilities(&a, &b), &c);
        assert_eq!(all["tools"]["listChanged"], json!(true));
        assert_eq!(all["resources"]["subscribe"], json!(true));
        assert_eq!(all["resources"]["listChanged"], json!(true));
        assert_eq!(all["prompts"]["listChanged"], json!(false));
        assert!(all["completions"].is_object());
        assert!(all["extensions"]["io.modelcontextprotocol/tasks"].is_object());
    }

    #[test]
    fn client_capabilities_check() {
        let mut req = Map::new();
        req.insert("elicitation".to_owned(), json!({}));
        let empty = Map::new();
        assert!(!client_capabilities_satisfy(&empty, &req));

        let mut got = Map::new();
        got.insert("elicitation".to_owned(), json!({"form": {}}));
        assert!(client_capabilities_satisfy(&got, &req));
    }

    #[test]
    fn error_responses_never_emit_401() {
        assert_eq!(
            status_for_jsonrpc_error_code(ERR_INTERNAL_ERROR, StatusCode::UNAUTHORIZED),
            StatusCode::BAD_GATEWAY
        );
        let resp = jsonrpc_error_response(
            StatusCode::UNAUTHORIZED,
            json!(1),
            ERR_INTERNAL_ERROR,
            "never 401",
            None,
        );
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }
}
