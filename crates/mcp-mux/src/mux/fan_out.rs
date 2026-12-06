//! Parallel list aggregation (`fan_out`) with bounded pagination, cursor-cycle detection,
//! real-time shared item/byte budgets (`SEC-L07`), per-grant concurrency quotas (`SEC-M01`),
//! per-grant task filtering (`SEC-M02`), [`crate::ToolPolicy`] filtering, partial-failure
//! observability (`_meta["x-mcpgw/failedUpstreams"]`), and deterministic sorting (§4.3).

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use gateway_core::UpstreamId;
use http::{Response, StatusCode};
use serde_json::{Map, Value, json};
use tokio::task::JoinSet;
use tracing::warn;

use crate::cache::{CacheHint, CacheScope};
use crate::codec::{TOOL_NAME_WARN_LEN, encode_name, encode_uri};
use crate::policy::{PolicyContext, ToolPolicy};
use crate::protocol::{
    ClientProtocol, ERR_INTERNAL_ERROR, ERR_UPSTREAM_OVERLOADED, META_FAILED_UPSTREAMS,
    META_SERVER_INFO, MuxBody, jsonrpc_error_response, jsonrpc_error_response_with_headers,
    jsonrpc_result_response,
};
use crate::runtime::MuxRuntimeState;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BudgetExceeded {
    Items(usize),
    Bytes(usize),
}

/// Real-time shared remaining-item and remaining-byte budget counters across all
/// per-upstream page-fetching tasks in a single `fan_out` request (`SEC-L07`).
struct SharedFanOutBudget {
    remaining_items: Arc<AtomicUsize>,
    remaining_bytes: Arc<AtomicUsize>,
    max_items: usize,
    max_bytes: usize,
}

fn try_sub_atomic(counter: &AtomicUsize, amount: usize) -> bool {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        let Some(next) = cur.checked_sub(amount) else {
            return false;
        };
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
}

impl SharedFanOutBudget {
    fn new(max_items: usize, max_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            remaining_items: Arc::new(AtomicUsize::new(max_items)),
            remaining_bytes: Arc::new(AtomicUsize::new(max_bytes)),
            max_items,
            max_bytes,
        })
    }

    fn consume_item(&self, byte_len: usize) -> Result<(), BudgetExceeded> {
        if !try_sub_atomic(&self.remaining_items, 1) {
            return Err(BudgetExceeded::Items(self.max_items));
        }
        if byte_len > 0 && !try_sub_atomic(&self.remaining_bytes, byte_len) {
            // Refund the item slot we just decremented before failing on bytes.
            self.remaining_items.fetch_add(1, Ordering::Release);
            return Err(BudgetExceeded::Bytes(self.max_bytes));
        }
        Ok(())
    }

    fn refund(&self, items: usize, bytes: usize) {
        if items > 0 {
            self.remaining_items.fetch_add(items, Ordering::Release);
        }
        if bytes > 0 {
            self.remaining_bytes.fetch_add(bytes, Ordering::Release);
        }
    }
}

enum FanOutTaskError {
    Budget(BudgetExceeded),
    Upstream(UpstreamCallError),
}

struct UpstreamPagesOutcome {
    items: Vec<(String, Value)>,
    hint: CacheHint,
    incomplete: bool,
}

fn budget_exceeded_response(req_id: Value, exceeded: BudgetExceeded) -> Response<MuxBody> {
    let msg = match exceeded {
        BudgetExceeded::Items(max_items) => {
            format!("fan-out item count exceeded aggregate cap of {max_items} items")
        }
        BudgetExceeded::Bytes(max_bytes) => {
            format!("fan-out payload size exceeded aggregate cap of {max_bytes} bytes")
        }
    };
    jsonrpc_error_response(
        StatusCode::BAD_GATEWAY,
        req_id,
        ERR_INTERNAL_ERROR,
        msg,
        None,
    )
}

impl<T: UpstreamTransport + 'static> McpMux<T> {
    /// Parallel list aggregation across all configured upstreams (§4.3).
    ///
    /// - Enforces per-grant & global concurrency quotas via [`MuxRuntimeState`] (`SEC-M01`),
    ///   rejecting overflow with `-32003` / HTTP `503`.
    /// - Never broadcasts `Mcp-Param-*` headers (§4.2).
    /// - Applies [`ToolPolicy::filter_tools`] on `tools/list` prior to name qualification.
    /// - Filters `tasks/list` entries strictly to tasks owned by `ctx.grant_id` (`SEC-M02`).
    /// - Enforces bounded pagination (`max_pagination_pages`, default 16) + cursor cycle detection.
    /// - Shares real-time item/byte budgets across all upstream page fetchers and aborts
    ///   sibling tasks immediately on overflow (`SEC-L07`, `-32603` / HTTP `502`).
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
        let upstreams = self.inner.snapshot.upstreams();

        // SEC-M01: Reserve per-grant/global concurrency slots for the upstreams dispatched.
        let mut slots_guard = match self
            .inner
            .runtime
            .in_flight()
            .acquire_slots(&ctx.grant_id, upstreams.len())
        {
            Ok(g) => g,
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

        let base_meta = params
            .and_then(Value::as_object)
            .and_then(|p| p.get("_meta"))
            .cloned();
        let cfg = &self.inner.snapshot.config;
        let max_pages = cfg.max_pagination_pages;
        let budget = SharedFanOutBudget::new(cfg.max_fan_out_items, cfg.max_fan_out_bytes);
        let policy_ctx = PolicyContext::from(ctx);

        // JoinSet aborts all remaining upstream page fetches immediately if this request is dropped
        // or if the shared aggregate budget cap is exceeded.
        let mut tasks = JoinSet::new();
        for u in upstreams {
            let cli = self.inner.client.clone();
            let runtime = Arc::clone(&self.inner.runtime);
            let upstream = u.clone();
            let meta = base_meta.clone();
            let policy = Arc::clone(&cfg.tool_policy);
            let pctx = policy_ctx.clone();
            let shared_budget = Arc::clone(&budget);

            tasks.spawn(async move {
                fetch_upstream_pages(
                    cli,
                    runtime,
                    upstream,
                    kind,
                    meta,
                    max_pages,
                    policy,
                    pctx,
                    shared_budget,
                )
                .await
            });
        }

        let mut all_items: Vec<(String, Value)> = Vec::new();
        let mut hints: Vec<CacheHint> = Vec::new();
        let mut failed_upstreams: BTreeSet<UpstreamId> = BTreeSet::new();
        let mut hard_errors: Vec<(UpstreamId, UpstreamCallError)> = Vec::new();
        let mut succeeded_upstreams: usize = 0;
        let mut had_task_panic = false;

        while let Some(res) = tasks.join_next().await {
            slots_guard.release_one();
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
                    all_items.extend(pages.items);
                    hints.push(pages.hint);
                }
                Err(FanOutTaskError::Budget(exceeded)) => {
                    // SEC-L07: Immediately abort all sibling page-fetching tasks!
                    tasks.abort_all();
                    drop(slots_guard);
                    return budget_exceeded_response(req_id, exceeded);
                }
                Err(FanOutTaskError::Upstream(e)) => {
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
        drop(slots_guard);

        // If configured upstreams are non-empty and ALL upstreams failed hard -> return error (§4.3).
        if !upstreams.is_empty() && succeeded_upstreams == 0 && !hard_errors.is_empty() {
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
        if kind == FanOutKind::Tasks {
            // SEC-M02: Per-grant filtered task lists must never be publicly cached.
            merged_hint.cache_scope = CacheScope::Private;
        }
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

#[allow(clippy::too_many_arguments)]
async fn fetch_upstream_pages<T: UpstreamTransport>(
    client: UpstreamClient<T>,
    runtime: Arc<MuxRuntimeState>,
    upstream: UpstreamId,
    kind: FanOutKind,
    base_meta: Option<Value>,
    max_pages: usize,
    policy: Arc<dyn ToolPolicy>,
    policy_ctx: PolicyContext,
    budget: Arc<SharedFanOutBudget>,
) -> (UpstreamId, Result<UpstreamPagesOutcome, FanOutTaskError>) {
    let mut items: Vec<(String, Value)> = Vec::new();
    let mut consumed_items: usize = 0;
    let mut consumed_bytes: usize = 0;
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
            Err(e) => {
                budget.refund(consumed_items, consumed_bytes);
                return (upstream, Err(FanOutTaskError::Upstream(e)));
            }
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
            let filtered_items = match kind {
                FanOutKind::Tools => policy.filter_tools(&policy_ctx, &upstream, raw_items),
                // SEC-M02: Filter tasks/list strictly to tasks owned by this grant!
                FanOutKind::Tasks => raw_items
                    .into_iter()
                    .filter(|item| {
                        item.get("taskId")
                            .and_then(Value::as_str)
                            .is_some_and(|tid| {
                                runtime.is_task_owner(&upstream, tid, &policy_ctx.grant_id)
                            })
                    })
                    .collect(),
                FanOutKind::Prompts | FanOutKind::Resources | FanOutKind::ResourceTemplates => {
                    raw_items
                }
            };
            for mut item in filtered_items {
                if let Some(key) = kind.rewrite_item(&upstream, &mut item) {
                    let byte_len = serde_json::to_vec(&item).map_or(0, |v| v.len());
                    if let Err(exceeded) = budget.consume_item(byte_len) {
                        return (upstream, Err(FanOutTaskError::Budget(exceeded)));
                    }
                    consumed_items = consumed_items.saturating_add(1);
                    consumed_bytes = consumed_bytes.saturating_add(byte_len);
                    items.push((key, item));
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
