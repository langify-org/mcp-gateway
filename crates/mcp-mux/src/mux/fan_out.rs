//! Parallel list aggregation with bounded pagination, deterministic sorting,
//! partial-failure isolation, and cache-hint semilattice merge (`M7`, `M8`).

use std::collections::HashSet;
use std::sync::Arc;

use http::header::{HeaderName, HeaderValue};
use http::{Response, StatusCode};
use serde_json::{Map, Value, json};
use tokio::task::JoinSet;
use tracing::warn;

use crate::cache::CacheHint;
use crate::codec::{UpstreamId, encode_name, encode_uri};
use crate::protocol::{ClientProtocol, META_SERVER_INFO, MuxBody, jsonrpc_result_response};
use crate::transport::UpstreamTransport;
use crate::upstream::{UpstreamCallError, UpstreamManager, UpstreamRpcSpec};

use super::McpMux;

#[derive(Debug, Clone, Copy)]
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
            Self::Tools | Self::Prompts => {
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

impl<T: UpstreamTransport + 'static> McpMux<T> {
    /// Parallel list aggregation with bounded pagination (`MAX_PAGINATION_PAGES = 16`),
    /// deterministic sorting, partial-failure isolation, and cache-hint semilattice merge (`M7`, `M8`).
    pub(super) async fn handle_fan_out(
        &self,
        kind: FanOutKind,
        req_id: Value,
        params: Option<&Value>,
        extra_headers: Vec<(HeaderName, HeaderValue)>,
        client_proto: ClientProtocol,
    ) -> Response<MuxBody> {
        let base_meta = params
            .and_then(Value::as_object)
            .and_then(|p| p.get("_meta"))
            .cloned();
        let max_pages = self.inner.config.max_pagination_pages;

        // JoinSet aborts all remaining upstream page fetches immediately if this request is dropped (M10).
        let mut tasks = JoinSet::new();
        for u in &self.inner.upstreams {
            let mgr = Arc::clone(&self.inner.manager);
            let upstream = u.clone();
            let meta = base_meta.clone();
            let extra = extra_headers.clone();
            let id_clone = req_id.clone();

            tasks.spawn(async move {
                fetch_upstream_pages(mgr, upstream, kind, id_clone, meta, extra, max_pages).await
            });
        }

        let mut all_items: Vec<(String, Value)> = Vec::new();
        let mut hints: Vec<CacheHint> = Vec::new();
        let mut had_failure = false;

        while let Some(res) = tasks.join_next().await {
            let Ok((upstream, outcome)) = res else {
                had_failure = true;
                continue;
            };
            match outcome {
                Ok((items, hint)) => {
                    all_items.extend(items);
                    hints.push(hint);
                }
                Err(e) => {
                    had_failure = true;
                    warn!(upstream = %upstream, method = kind.method(), error = %e, "upstream failed during fan_out");
                }
            }
        }

        // Deterministic sort by qualified primary key, breaking ties by canonical JSON string (M8).
        all_items.sort_by(|(ka, va), (kb, vb)| {
            ka.cmp(kb).then_with(|| {
                let sa = serde_json::to_string(va).unwrap_or_default();
                let sb = serde_json::to_string(vb).unwrap_or_default();
                sa.cmp(&sb)
            })
        });

        let items_json: Vec<Value> = all_items.into_iter().map(|(_, v)| v).collect();
        let mut merged_hint = CacheHint::merge_all(hints);
        if had_failure {
            merged_hint.ttl_ms = 0;
        }

        let mut result = Map::new();
        result.insert(kind.array_key().to_owned(), Value::Array(items_json));
        if client_proto.is_2026() {
            result.insert(
                "resultType".to_owned(),
                Value::String("complete".to_owned()),
            );
            merged_hint.apply_to_result(&mut result);
            result.insert(
                "_meta".to_owned(),
                json!({
                    META_SERVER_INFO: {
                        "name": self.inner.config.server_info.name,
                        "version": self.inner.config.server_info.version,
                    }
                }),
            );
        }

        jsonrpc_result_response(StatusCode::OK, &req_id, Value::Object(result), false)
    }
}

async fn fetch_upstream_pages<T: UpstreamTransport>(
    manager: Arc<UpstreamManager<T>>,
    upstream: UpstreamId,
    kind: FanOutKind,
    req_id: Value,
    base_meta: Option<Value>,
    extra_headers: Vec<(HeaderName, HeaderValue)>,
    max_pages: usize,
) -> (
    UpstreamId,
    Result<(Vec<(String, Value)>, CacheHint), UpstreamCallError>,
) {
    let mut items: Vec<(String, Value)> = Vec::new();
    let mut hint_acc: Option<CacheHint> = None;
    let mut cursor: Option<String> = None;
    let mut seen_cursors: HashSet<String> = HashSet::new();

    for page in 0..max_pages {
        let mut params = Map::new();
        if let Some(ref c) = cursor {
            params.insert("cursor".to_owned(), Value::String(c.clone()));
        }
        if let Some(ref meta) = base_meta {
            params.insert("_meta".to_owned(), meta.clone());
        }

        let spec = UpstreamRpcSpec {
            id: req_id.clone(),
            method: kind.method().to_owned(),
            params,
            mcp_name: None,
            extra_headers: extra_headers.clone(),
        };

        let mut result = match manager.call_jsonrpc(&upstream, &spec).await {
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
            for mut item in arr.drain(..) {
                if let Some(key) = kind.rewrite_item(&upstream, &mut item) {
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
                        "bounded pagination limit reached; truncating further pages"
                    );
                    break;
                }
                if !seen_cursors.insert(nc.clone()) {
                    warn!(
                        upstream = %upstream,
                        method = kind.method(),
                        "duplicate nextCursor cycle detected; stopping pagination"
                    );
                    break;
                }
                cursor = Some(nc);
            }
            None => break,
        }
    }

    let final_hint = hint_acc.unwrap_or(CacheHint::CONSERVATIVE);
    (upstream, Ok((items, final_hint)))
}
