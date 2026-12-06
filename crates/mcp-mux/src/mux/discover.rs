//! Parallel `server/discover` synthesis and delegation to `compat2025` `initialize` adapter (§4.3, §4.4).

use std::collections::BTreeSet;

use gateway_core::UpstreamId;
use http::{Response, StatusCode};
use serde_json::{Map, Value, json};
use tokio::task::JoinSet;
use tracing::warn;

use crate::cache::CacheHint;
use crate::compat2025::build_initialize_2025_response;
use crate::in_flight::InFlightLimitError;
use crate::protocol::{
    ERR_UPSTREAM_OVERLOADED, META_FAILED_UPSTREAMS, META_SERVER_INFO, MuxBody,
    jsonrpc_error_response_with_headers, jsonrpc_result_response, merge_capabilities,
    supported_versions,
};
use crate::transport::{CallContext, UpstreamTransport};
use crate::upstream::DiscoverOutcome;

use super::McpMux;

struct DiscoverAggregate {
    capabilities: Value,
    instructions: Option<String>,
    hint: CacheHint,
    failed_upstreams: BTreeSet<UpstreamId>,
}

impl<T: UpstreamTransport + 'static> McpMux<T> {
    /// Aggregates `server/discover` across all configured upstreams in parallel (§4.3).
    pub(super) async fn handle_discover(
        &self,
        ctx: &CallContext,
        req_id: Value,
        params: Option<&Value>,
    ) -> Response<MuxBody> {
        let client_meta = params
            .and_then(Value::as_object)
            .and_then(|p| p.get("_meta"))
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();

        let agg = match self.aggregate_discover(ctx, &client_meta).await {
            Ok(a) => a,
            Err(e) => {
                return jsonrpc_error_response_with_headers(
                    StatusCode::SERVICE_UNAVAILABLE,
                    req_id,
                    ERR_UPSTREAM_OVERLOADED,
                    e.to_string(),
                    None,
                    Some(1),
                );
            }
        };
        let cfg = &self.inner.snapshot.config;

        let mut result = Map::new();
        result.insert(
            "resultType".to_owned(),
            Value::String("complete".to_owned()),
        );
        result.insert(
            "supportedVersions".to_owned(),
            Value::Array(
                supported_versions(cfg.allow_legacy_2025)
                    .iter()
                    .map(|v| Value::String((*v).to_owned()))
                    .collect(),
            ),
        );
        result.insert("capabilities".to_owned(), agg.capabilities);
        if let Some(instr) = agg.instructions {
            result.insert("instructions".to_owned(), Value::String(instr));
        }
        agg.hint.apply_to_result(&mut result);

        let mut meta = Map::new();
        meta.insert(
            META_SERVER_INFO.to_owned(),
            json!({
                "name": cfg.server_info.name,
                "version": cfg.server_info.version,
            }),
        );
        if !agg.failed_upstreams.is_empty() {
            meta.insert(
                META_FAILED_UPSTREAMS.to_owned(),
                Value::Array(
                    agg.failed_upstreams
                        .into_iter()
                        .map(|u| Value::String(u.as_str().to_owned()))
                        .collect(),
                ),
            );
        }
        result.insert("_meta".to_owned(), Value::Object(meta));

        jsonrpc_result_response(StatusCode::OK, &req_id, Value::Object(result), false)
    }

    /// Delegates downstream `2025-xx` stateless `initialize` to `compat2025::downstream` (§4.4).
    pub(super) async fn handle_initialize_2025(
        &self,
        ctx: &CallContext,
        req_id: Value,
        params: Option<&Value>,
    ) -> Response<MuxBody> {
        // Discover upstreams with fixed empty meta (caller-independent; Compat2025 sessions
        // always initialize with `{}` capabilities regardless of downstream caller).
        let agg = match self.aggregate_discover(ctx, &Map::new()).await {
            Ok(a) => a,
            Err(e) => {
                return jsonrpc_error_response_with_headers(
                    StatusCode::SERVICE_UNAVAILABLE,
                    req_id,
                    ERR_UPSTREAM_OVERLOADED,
                    e.to_string(),
                    None,
                    Some(1),
                );
            }
        };
        build_initialize_2025_response(
            &req_id,
            params,
            &agg.capabilities,
            agg.instructions,
            &self.inner.snapshot.config.server_info,
        )
    }

    async fn aggregate_discover(
        &self,
        ctx: &CallContext,
        client_meta: &Map<String, Value>,
    ) -> Result<DiscoverAggregate, InFlightLimitError> {
        let upstreams = self.inner.snapshot.upstreams();

        // SEC-M01: Enforce per-grant & global concurrency quotas on server/discover too.
        let mut slots_guard = self
            .inner
            .runtime
            .in_flight()
            .acquire_slots(&ctx.grant_id, upstreams.len())?;

        // JoinSet aborts all remaining upstream probes immediately if this request is dropped.
        let mut tasks = JoinSet::new();
        for u in upstreams {
            let cli = self.inner.client.clone();
            let upstream = u.clone();
            let meta = client_meta.clone();
            tasks.spawn(async move {
                let res = cli.discover(&upstream, &meta).await;
                (upstream, res)
            });
        }

        let mut results = Vec::with_capacity(upstreams.len());
        let mut failed_upstreams: BTreeSet<UpstreamId> = BTreeSet::new();
        let mut had_task_failure = false;

        while let Some(res) = tasks.join_next().await {
            slots_guard.release_one();
            match res {
                Ok(item) => results.push(item),
                Err(_) => had_task_failure = true,
            }
        }
        drop(slots_guard);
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
                    warn!(upstream = %upstream, error = %e, "upstream failed during server/discover");
                    failed_upstreams.insert(upstream);
                }
            }
        }

        let mut merged_hint = CacheHint::merge_all(hints);
        if had_task_failure || !failed_upstreams.is_empty() {
            merged_hint = CacheHint::CONSERVATIVE;
        }
        let instructions = if instr_parts.is_empty() {
            None
        } else {
            Some(instr_parts.join("\n\n"))
        };

        Ok(DiscoverAggregate {
            capabilities: merged_caps,
            instructions,
            hint: merged_hint,
            failed_upstreams,
        })
    }
}
