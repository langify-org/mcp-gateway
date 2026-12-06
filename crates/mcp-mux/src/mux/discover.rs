//! Parallel `server/discover` synthesis and stateless `2025-xx` `initialize` adapter (`M7`, `M8`, `M11`).

use std::sync::Arc;

use http::{Response, StatusCode};
use serde_json::{Map, Value, json};
use tokio::task::JoinSet;
use tracing::warn;

use crate::cache::CacheHint;
use crate::protocol::{
    ClientProtocol, META_CLIENT_CAPABILITIES, META_SERVER_INFO, MuxBody, PROTOCOL_2025_11_25,
    SUPPORTED_VERSIONS, jsonrpc_result_response, merge_capabilities,
};
use crate::transport::UpstreamTransport;
use crate::upstream::DiscoverOutcome;

use super::McpMux;

impl<T: UpstreamTransport + 'static> McpMux<T> {
    /// Aggregates `server/discover` across all configured upstreams in parallel (`M7`, `M8`, `M11`).
    pub(super) async fn handle_discover(
        &self,
        req_id: Value,
        params: Option<&Value>,
    ) -> Response<MuxBody> {
        let client_meta = params
            .and_then(Value::as_object)
            .and_then(|p| p.get("_meta"))
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();

        let (capabilities, instructions, hint) = self.aggregate_discover(&client_meta).await;

        let mut result = Map::new();
        result.insert(
            "resultType".to_owned(),
            Value::String("complete".to_owned()),
        );
        result.insert(
            "supportedVersions".to_owned(),
            Value::Array(
                SUPPORTED_VERSIONS
                    .iter()
                    .map(|v| Value::String((*v).to_owned()))
                    .collect(),
            ),
        );
        result.insert("capabilities".to_owned(), capabilities);
        if let Some(instr) = instructions {
            result.insert("instructions".to_owned(), Value::String(instr));
        }
        hint.apply_to_result(&mut result);
        result.insert(
            "_meta".to_owned(),
            json!({
                META_SERVER_INFO: {
                    "name": self.inner.config.server_info.name,
                    "version": self.inner.config.server_info.version,
                }
            }),
        );

        jsonrpc_result_response(StatusCode::OK, &req_id, Value::Object(result), false)
    }

    /// Downstream `2025-xx` stateless `initialize` adapter (`M11`).
    ///
    /// Never issues `Mcp-Session-Id`; forces `subscribe: false` and `listChanged: false`.
    pub(super) async fn handle_initialize_2025(
        &self,
        req_id: Value,
        params: Option<&Value>,
    ) -> Response<MuxBody> {
        let requested_version = params
            .and_then(Value::as_object)
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str);

        let negotiated_version = match requested_version {
            Some(v) if matches!(ClientProtocol::parse(v), Some(ClientProtocol::V2025(_))) => v,
            _ => PROTOCOL_2025_11_25,
        };

        let mut client_meta = Map::new();
        if let Some(caps) = params
            .and_then(Value::as_object)
            .and_then(|p| p.get("capabilities"))
        {
            client_meta.insert(META_CLIENT_CAPABILITIES.to_owned(), caps.clone());
        }

        let (mut capabilities, instructions, _hint) = self.aggregate_discover(&client_meta).await;

        // Enforce stateless 2025-xx capability invariants: subscribe: false, listChanged: false (M11).
        if let Some(caps_obj) = capabilities.as_object_mut() {
            if let Some(tools) = caps_obj.get_mut("tools").and_then(Value::as_object_mut) {
                tools.insert("listChanged".to_owned(), Value::Bool(false));
            }
            if let Some(prompts) = caps_obj.get_mut("prompts").and_then(Value::as_object_mut) {
                prompts.insert("listChanged".to_owned(), Value::Bool(false));
            }
            let res_entry = caps_obj
                .entry("resources".to_owned())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(resources) = res_entry.as_object_mut() {
                resources.insert("subscribe".to_owned(), Value::Bool(false));
                resources.insert("listChanged".to_owned(), Value::Bool(false));
            }
        }

        let mut result = Map::new();
        result.insert(
            "protocolVersion".to_owned(),
            Value::String(negotiated_version.to_owned()),
        );
        result.insert("capabilities".to_owned(), capabilities);
        result.insert(
            "serverInfo".to_owned(),
            json!({
                "name": self.inner.config.server_info.name,
                "version": self.inner.config.server_info.version,
            }),
        );
        if let Some(instr) = instructions {
            result.insert("instructions".to_owned(), Value::String(instr));
        }

        // Explicitly NO Mcp-Session-Id header (stateless 2025-xx adapter).
        jsonrpc_result_response(StatusCode::OK, &req_id, Value::Object(result), false)
    }

    async fn aggregate_discover(
        &self,
        client_meta: &Map<String, Value>,
    ) -> (Value, Option<String>, CacheHint) {
        // JoinSet aborts all remaining upstream probes immediately if this request is dropped (M10).
        let mut tasks = JoinSet::new();
        for u in &self.inner.upstreams {
            let mgr = Arc::clone(&self.inner.manager);
            let upstream = u.clone();
            let meta = client_meta.clone();
            tasks.spawn(async move {
                let res = mgr.discover(&upstream, &meta).await;
                (upstream, res)
            });
        }

        let mut results = Vec::with_capacity(self.inner.upstreams.len());
        let mut had_failure = false;
        while let Some(res) = tasks.join_next().await {
            match res {
                Ok(item) => results.push(item),
                Err(_) => had_failure = true,
            }
        }
        // Sort by UpstreamId so merged capabilities and instructions are deterministic.
        results.sort_by(|(a, _), (b, _)| a.cmp(b));

        let mut merged_caps = Value::Object(Map::new());
        let mut instr_parts: Vec<String> = Vec::new();
        let mut hints: Vec<CacheHint> = Vec::new();

        for (upstream, outcome) in results {
            match outcome {
                Ok(DiscoverOutcome::V2026(res)) => {
                    if let Some(caps) = res.get("capabilities") {
                        merged_caps = merge_capabilities(&merged_caps, caps);
                    }
                    if let Some(text) = res.get("instructions").and_then(Value::as_str)
                        && !text.is_empty()
                    {
                        instr_parts.push(format!("[{upstream}]\n{text}"));
                    }
                    hints.push(CacheHint::from_result_value(&res));
                }
                Ok(DiscoverOutcome::V2025(sess)) => {
                    merged_caps = merge_capabilities(&merged_caps, &sess.capabilities);
                    if let Some(ref text) = sess.instructions
                        && !text.is_empty()
                    {
                        instr_parts.push(format!("[{upstream}]\n{text}"));
                    }
                    hints.push(CacheHint::CONSERVATIVE);
                }
                Err(e) => {
                    had_failure = true;
                    warn!(upstream = %upstream, error = %e, "upstream failed during server/discover");
                }
            }
        }

        let mut merged_hint = CacheHint::merge_all(hints);
        if had_failure {
            // Partial failure -> ttlMs = 0 so clients do not cache incomplete discovery.
            merged_hint.ttl_ms = 0;
        }
        let instructions = if instr_parts.is_empty() {
            None
        } else {
            Some(instr_parts.join("\n\n"))
        };

        (merged_caps, instructions, merged_hint)
    }
}
