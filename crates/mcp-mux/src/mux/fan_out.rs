//! Parallel list aggregation (`fan_out`) with bounded pagination, cursor-cycle detection,
//! fail-closed aggregate item/byte budgets, [`crate::ToolPolicy`] filtering, partial-failure
//! observability (`_meta["x-mcpgw/failedUpstreams"]`), and deterministic sorting (§4.3).

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use gateway_core::UpstreamId;
use http::{Response, StatusCode};
use serde_json::{Map, Value, json};
use tokio::task::JoinSet;
use tracing::warn;

use crate::cache::CacheHint;
use crate::codec::{TOOL_NAME_WARN_LEN, encode_name, encode_uri};
use crate::policy::{PolicyContext, ToolPolicy};
use crate::protocol::{
    ClientProtocol, ERR_INTERNAL_ERROR, META_FAILED_UPSTREAMS, META_SERVER_INFO, MuxBody,
    jsonrpc_error_response, jsonrpc_result_response,
};
use crate::transport::{CallContext, UpstreamTransport};
use crate::upstream::{UpstreamCallError, UpstreamClient, UpstreamRpcSpec};

use super::McpMux;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FanOutKind {
    Tools,
    Prompts,
    Resources,
    ResourceTemplates,
    Tasks,
}

impl FanOutKind {
    const fn method(self) -> &'static str {
        match self {
            Self::Tools => "tools/list",
            Self::Prompts => "prompts/list",
            Self::Resources => "resources/list",
            Self::ResourceTemplates => "resources/templates/list",
            Self::Tasks => "tasks/list",
        }
    }

    const fn array_key(self) -> &'static str {
        match self {
            Self::Tools => "tools",
            Self::Prompts => "prompts",
            Self::Resources => "resources",
            Self::ResourceTemplates => "resourceTemplates",
            Self::Tasks => "tasks",
        }
    }

    fn rewrite_item(self, upstream: &UpstreamId, item: &mut Value) -> Option<String> {
        let obj = item.as_object_mut()?;
        match self {
            Self::Tools => {
                let name = obj.get("name")?.as_str()?;
                let encoded = encode_name(upstream, name);
                let char_len = encoded.chars().count();
                if char_len > TOOL_NAME_WARN_LEN {
                    warn!(
                        upstream = %upstream,
                        qualified_name = %encoded,
                        len = char_len,
                        threshold = TOOL_NAME_WARN_LEN,
                        "qualified tool name exceeds 64 characters"
                    );
                }
                obj.insert("name".to_owned(), Value::String(encoded.clone()));
                Some(encoded)
            }
            Self::Prompts => {
                let name = obj.get("name")?.as_str()?;
                let encoded = encode_name(upstream, name);
                obj.insert("name".to_owned(), Value::String(encoded.clone()));
                Some(encoded)
            }
            Self::Resources => {
                let uri = obj.get("uri")?.as_str()?;
                let encoded = encode_uri(upstream, uri);
                obj.insert("uri".to_owned(), Value::String(encoded.clone()));
                Some(encoded)
            }
            Self::ResourceTemplates => {
                let tmpl = obj.get("uriTemplate")?.as_str()?;
                let encoded = encode_uri(upstream, tmpl);
                obj.insert("uriTemplate".to_owned(), Value::String(encoded.clone()));
                Some(encoded)
            }
            Self::Tasks => {
                let tid = obj.get("taskId")?.as_str()?;
                let encoded = encode_name(upstream, tid);
                obj.insert("taskId".to_owned(), Value::String(encoded.clone()));
                Some(encoded)
            }
        }
    }
}

struct UpstreamPagesOutcome {
    items: Vec<(String, Value, usize)>,
    hint: CacheHint,
    incomplete: bool,
}

impl<T: UpstreamTransport + 'static> McpMux<T> {
    /// Parallel list aggregation across all configured upstreams (§4.3).
    ///
    /// - Never broadcasts `Mcp-Param-*` headers (§4.2).
    /// - Applies [`ToolPolicy::filter_tools`] on `tools/list` prior to name qualification.
    /// - Enforces bounded pagination (`max_pagination_pages`, default 16) + cursor cycle detection.
    /// - Fail-closes with `-32603` / HTTP `502` if aggregate item count exceeds `max_fan_out_items`
    ///   (4096) or aggregate serialized bytes exceed `max_fan_out_bytes` (8 MiB).
    /// - Sets `ttlMs = 0`, `cacheScope = "private"`, and `_meta["x-mcpgw/failedUpstreams"]` on
    ///   partial failure or 16-page/cycle truncation; returns an error response when ALL upstreams fail.
    pub(super) async fn handle_fan_out(
        &self,
        ctx: &CallContext,
        kind: FanOutKind,
        req_id: Value,
        params: Option<&Value>,
        client_proto: ClientProtocol,
    ) -> Response<MuxBody> {
        let base_meta = params
            .and_then(Value::as_object)
            .and_then(|p| p.get("_meta"))
            .cloned();
        let cfg = &self.inner.snapshot.config;
        let max_pages = cfg.max_pagination_pages;
        let max_items = cfg.max_fan_out_items;
        let max_bytes = cfg.max_fan_out_bytes;
        let policy_ctx = PolicyContext::from(ctx);

        // JoinSet aborts all remaining upstream page fetches immediately if this request is dropped
        // or if the aggregate budget cap is exceeded.
        let mut tasks = JoinSet::new();
        for u in self.inner.snapshot.upstreams() {
            let cli = self.inner.client.clone();
            let upstream = u.clone();
            let meta = base_meta.clone();
            let policy = Arc::clone(&cfg.tool_policy);
            let pctx = policy_ctx.clone();

            tasks.spawn(async move {
                fetch_upstream_pages(cli, upstream, kind, meta, max_pages, policy, pctx).await
            });
        }

        let mut all_items: Vec<(String, Value)> = Vec::new();
        let mut total_bytes: usize = 0;
        let mut hints: Vec<CacheHint> = Vec::new();
        let mut failed_upstreams: BTreeSet<UpstreamId> = BTreeSet::new();
        let mut hard_errors: Vec<(UpstreamId, UpstreamCallError)> = Vec::new();
        let mut succeeded_upstreams: usize = 0;
        let mut had_task_panic = false;

        while let Some(res) = tasks.join_next().await {
            let Ok((upstream, outcome)) = res else {
                had_task_panic = true;
                continue;
            };
            match outcome {
                Ok(pages) => {
                    succeeded_upstreams += 1;
                    if pages.incomplete {
                        failed_upstreams.insert(upstream);
                    }
                    for (key, item, byte_len) in pages.items {
                        if all_items.len() >= max_items {
                            return jsonrpc_error_response(
                                StatusCode::BAD_GATEWAY,
                                req_id,
                                ERR_INTERNAL_ERROR,
                                format!(
                                    "fan-out item count exceeded aggregate cap of {max_items} items"
                                ),
                                None,
                            );
                        }
                        let Some(next_bytes) = total_bytes.checked_add(byte_len) else {
                            return jsonrpc_error_response(
                                StatusCode::BAD_GATEWAY,
                                req_id,
                                ERR_INTERNAL_ERROR,
                                format!(
                                    "fan-out payload size exceeded aggregate cap of {max_bytes} bytes"
                                ),
                                None,
                            );
                        };
                        if next_bytes > max_bytes {
                            return jsonrpc_error_response(
                                StatusCode::BAD_GATEWAY,
                                req_id,
                                ERR_INTERNAL_ERROR,
                                format!(
                                    "fan-out payload size exceeded aggregate cap of {max_bytes} bytes"
                                ),
                                None,
                            );
                        }
                        total_bytes = next_bytes;
                        all_items.push((key, item));
                    }
                    hints.push(pages.hint);
                }
                Err(e) => {
                    warn!(
                        upstream = %upstream,
                        method = kind.method(),
                        error = %e,
                        "upstream failed during fan_out"
                    );
                    failed_upstreams.insert(upstream.clone());
                    hard_errors.push((upstream, e));
                }
            }
        }

        // If configured upstreams are non-empty and ALL upstreams failed hard -> return error (§4.3).
        if !self.inner.snapshot.upstreams().is_empty()
            && succeeded_upstreams == 0
            && !hard_errors.is_empty()
        {
            hard_errors.sort_by(|(a, _), (b, _)| a.cmp(b));
            let (_, first_err) = hard_errors
                .into_iter()
                .next()
                .expect("non-empty hard_errors");
            return first_err.into_response(req_id);
        }

        // Deterministic sort by qualified primary key, breaking ties by canonical JSON string.
        all_items.sort_by(|(ka, va), (kb, vb)| {
            ka.cmp(kb).then_with(|| {
                let sa = serde_json::to_string(va).unwrap_or_default();
                let sb = serde_json::to_string(vb).unwrap_or_default();
                sa.cmp(&sb)
            })
        });

        let items_json: Vec<Value> = all_items.into_iter().map(|(_, v)| v).collect();
        let mut merged_hint = CacheHint::merge_all(hints);
        let degraded = had_task_panic || !failed_upstreams.is_empty();
        if degraded {
            // §4.3: partial failure or 16-page cap reached -> ttlMs = 0 AND cacheScope = "private"!
            merged_hint = CacheHint::CONSERVATIVE;
        }

        let mut result = Map::new();
        result.insert(kind.array_key().to_owned(), Value::Array(items_json));
        if client_proto.is_2026() {
            result.insert(
                "resultType".to_owned(),
                Value::String("complete".to_owned()),
            );
            merged_hint.apply_to_result(&mut result);

            let mut meta = Map::new();
            meta.insert(
                META_SERVER_INFO.to_owned(),
                json!({
                    "name": cfg.server_info.name,
                    "version": cfg.server_info.version,
                }),
            );
            if !failed_upstreams.is_empty() {
                meta.insert(
                    META_FAILED_UPSTREAMS.to_owned(),
                    Value::Array(
                        failed_upstreams
                            .into_iter()
                            .map(|u| Value::String(u.as_str().to_owned()))
                            .collect(),
                    ),
                );
            }
            result.insert("_meta".to_owned(), Value::Object(meta));
        } else if !failed_upstreams.is_empty() {
            let mut meta = Map::new();
            meta.insert(
                META_FAILED_UPSTREAMS.to_owned(),
                Value::Array(
                    failed_upstreams
                        .into_iter()
                        .map(|u| Value::String(u.as_str().to_owned()))
                        .collect(),
                ),
            );
            result.insert("_meta".to_owned(), Value::Object(meta));
        }

        jsonrpc_result_response(StatusCode::OK, &req_id, Value::Object(result), false)
    }
}

async fn fetch_upstream_pages<T: UpstreamTransport>(
    client: UpstreamClient<T>,
    upstream: UpstreamId,
    kind: FanOutKind,
    base_meta: Option<Value>,
    max_pages: usize,
    policy: Arc<dyn ToolPolicy>,
    policy_ctx: PolicyContext,
) -> (UpstreamId, Result<UpstreamPagesOutcome, UpstreamCallError>) {
    let mut items: Vec<(String, Value, usize)> = Vec::new();
    let mut hint_acc: Option<CacheHint> = None;
    let mut cursor: Option<String> = None;
    let mut seen_cursors: HashSet<String> = HashSet::new();
    let mut incomplete = false;

    for page in 0..max_pages {
        let mut params = Map::new();
        if let Some(ref c) = cursor {
            params.insert("cursor".to_owned(), Value::String(c.clone()));
        }
        if let Some(ref meta) = base_meta {
            params.insert("_meta".to_owned(), meta.clone());
        }

        let spec = UpstreamRpcSpec {
            method: kind.method().to_owned(),
            params,
            mcp_name: None,
            // §4.2: NEVER broadcast Mcp-Param-* headers on fan_out!
            extra_headers: Vec::new(),
        };

        let mut result = match client.call_jsonrpc(&upstream, &spec).await {
            Ok(r) => r,
            Err(e) => return (upstream, Err(e)),
        };

        let page_hint = CacheHint::from_result_value(&result);
        hint_acc = Some(match hint_acc {
            Some(prev) => prev.merge(page_hint),
            None => page_hint,
        });

        if let Some(arr) = result
            .get_mut(kind.array_key())
            .and_then(Value::as_array_mut)
        {
            let raw_items: Vec<Value> = std::mem::take(arr);
            let filtered_items = if kind == FanOutKind::Tools {
                policy.filter_tools(&policy_ctx, &upstream, raw_items)
            } else {
                raw_items
            };
            for mut item in filtered_items {
                if let Some(key) = kind.rewrite_item(&upstream, &mut item) {
                    let byte_len = serde_json::to_vec(&item).map_or(0, |v| v.len());
                    items.push((key, item, byte_len));
                }
            }
        }

        let next_cursor = result
            .get("nextCursor")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        match next_cursor {
            Some(nc) => {
                if page + 1 >= max_pages {
                    warn!(
                        upstream = %upstream,
                        method = kind.method(),
                        max_pages,
                        "bounded pagination limit reached; marking upstream incomplete"
                    );
                    incomplete = true;
                    break;
                }
                if !seen_cursors.insert(nc.clone()) {
                    warn!(
                        upstream = %upstream,
                        method = kind.method(),
                        "duplicate nextCursor cycle detected; marking upstream incomplete"
                    );
                    incomplete = true;
                    break;
                }
                cursor = Some(nc);
            }
            None => break,
        }
    }

    let final_hint = if incomplete {
        CacheHint::CONSERVATIVE
    } else {
        hint_acc.unwrap_or(CacheHint::CONSERVATIVE)
    };
    (
        upstream,
        Ok(UpstreamPagesOutcome {
            items,
            hint: final_hint,
            incomplete,
        }),
    )
}
