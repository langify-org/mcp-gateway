//! Stateless downstream `2025-xx` compatibility adapter (§4.4).
//!
//! When `allow_legacy_2025 = true`:
//! - `initialize` never issues `Mcp-Session-Id` and strictly filters advertised capabilities
//!   to methods the stateless 2025 adapter actually serves (`logging`, `experimental`,
//!   `extensions` dropped; `subscribe: false`, `listChanged: false` enforced).
//! - `notifications/initialized` returns `202 Accepted`.
//! - `ping` returns `{}`.
//! - Core methods (`tools/*`, `prompts/*`, `resources/*`, `completion/complete`, `tasks/*`)
//!   delegate to the stateless `2026-07-28` core.

use http::{Response, StatusCode};
use serde_json::{Map, Value, json};

use crate::mux::ServerInfo;
use crate::protocol::{ClientProtocol, MuxBody, PROTOCOL_2025_11_25, jsonrpc_result_response};

/// Filters aggregated `ServerCapabilities` strictly to capabilities that the stateless
/// downstream `2025-xx` adapter actually serves (§4.4).
///
/// Specifically:
/// - Drops `logging` (stateless 2025 adapter does not serve `logging/setLevel`),
///   `experimental`, and `2026-07-28`-only `extensions`.
/// - Forces `tools.listChanged = false`, `prompts.listChanged = false`,
///   and `resources = { subscribe: false, listChanged: false }`.
/// - Preserves `completions: {}` when any upstream advertises completions.
#[must_use]
pub fn filter_2025_capabilities(merged: &Value) -> Value {
    let mut out = Map::new();
    let Some(src) = merged.as_object() else {
        out.insert(
            "resources".to_owned(),
            json!({ "subscribe": false, "listChanged": false }),
        );
        return Value::Object(out);
    };

    if src.contains_key("tools") {
        out.insert("tools".to_owned(), json!({ "listChanged": false }));
    }
    if src.contains_key("prompts") {
        out.insert("prompts".to_owned(), json!({ "listChanged": false }));
    }
    // Always advertise resources with subscribe: false and listChanged: false so legacy
    // clients know subscription/change-list streaming is disabled in stateless compat mode.
    out.insert(
        "resources".to_owned(),
        json!({ "subscribe": false, "listChanged": false }),
    );
    if src.contains_key("completions") {
        out.insert("completions".to_owned(), json!({}));
    }

    Value::Object(out)
}

/// Builds a stateless `2025-xx` `initialize` JSON-RPC response (never sets `Mcp-Session-Id`).
#[must_use]
pub(crate) fn build_initialize_2025_response(
    req_id: &Value,
    params: Option<&Value>,
    merged_capabilities: &Value,
    instructions: Option<String>,
    server_info: &ServerInfo,
) -> Response<MuxBody> {
    let requested_version = params
        .and_then(Value::as_object)
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str);

    let negotiated_version = match requested_version {
        Some(v) if matches!(ClientProtocol::parse(v), Some(ClientProtocol::V2025(_))) => v,
        _ => PROTOCOL_2025_11_25,
    };

    let capabilities = filter_2025_capabilities(merged_capabilities);

    let mut result = Map::new();
    result.insert(
        "protocolVersion".to_owned(),
        Value::String(negotiated_version.to_owned()),
    );
    result.insert("capabilities".to_owned(), capabilities);
    result.insert(
        "serverInfo".to_owned(),
        json!({
            "name": server_info.name,
            "version": server_info.version,
        }),
    );
    if let Some(instr) = instructions {
        result.insert("instructions".to_owned(), Value::String(instr));
    }

    // Explicitly NO Mcp-Session-Id header (stateless 2025-xx adapter).
    jsonrpc_result_response(StatusCode::OK, req_id, Value::Object(result), false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_2025_capabilities_drops_unserved_and_forces_false_streaming_flags() {
        let merged = json!({
            "tools": { "listChanged": true },
            "prompts": { "listChanged": true },
            "resources": { "subscribe": true, "listChanged": true },
            "completions": {},
            "logging": {},
            "experimental": { "foo": {} },
            "extensions": { "io.modelcontextprotocol/tasks": {} }
        });
        let filtered = filter_2025_capabilities(&merged);
        assert_eq!(filtered["tools"], json!({ "listChanged": false }));
        assert_eq!(filtered["prompts"], json!({ "listChanged": false }));
        assert_eq!(
            filtered["resources"],
            json!({ "subscribe": false, "listChanged": false })
        );
        assert_eq!(filtered["completions"], json!({}));
        assert!(filtered.get("logging").is_none(), "logging must be dropped");
        assert!(
            filtered.get("experimental").is_none(),
            "experimental must be dropped"
        );
        assert!(
            filtered.get("extensions").is_none(),
            "2026 extensions must be dropped"
        );
    }
}
