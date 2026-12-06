//! Recursive response and notification rewriter (§4.1).
//!
//! Uniformly rewrites EVERY returned embedded resource URI, `resource_link.uri`
//! (including `https://`), `contents[].uri`, `GetTaskResult.result` URI, and task ID
//! (both `ext-tasks` v2 flat `result.taskId` and v1 nested `result.task.taskId`) so
//! every returned URI or `taskId` commutes directly into follow-up `resources/read`
//! and `tasks/get|update|cancel|result` calls.

use gateway_core::UpstreamId;
use serde_json::{Map, Value};

use crate::cache::{CacheHint, is_mrtr_input_required_result, strip_cache_hints};
use crate::codec::{encode_name, encode_uri};
use crate::protocol::{ClientProtocol, META_SUBSCRIPTION_ID};

/// Rewrites a single MCP content item (`resource` or `resource_link`) in place.
///
/// Per official MCP `2026-07-28` schema (`ResourceLink extends Resource`), ALL
/// `resource_link.uri` values — including `https://` — are uniformly qualified via
/// [`encode_uri`].
fn rewrite_content_item(upstream: &UpstreamId, item: &mut Value) {
    let Some(obj) = item.as_object_mut() else {
        return;
    };
    let item_type = obj.get("type").and_then(Value::as_str).map(str::to_owned);

    // Embedded resource: { "type": "resource", "resource": { "uri": "..." } }
    if let Some(res_obj) = obj.get_mut("resource").and_then(Value::as_object_mut)
        && let Some(uri_val) = res_obj.get_mut("uri")
        && let Some(uri) = uri_val.as_str()
    {
        *uri_val = Value::String(encode_uri(upstream, uri));
    }

    // Resource link: { "type": "resource_link", "uri": "..." }
    if item_type.as_deref() == Some("resource_link")
        && let Some(uri_val) = obj.get_mut("uri")
        && let Some(uri) = uri_val.as_str()
    {
        *uri_val = Value::String(encode_uri(upstream, uri));
    }
}

/// Extracts newly created upstream-local `taskId` values from a raw (pre-rewrite)
/// JSON-RPC `result` object (`SEC-M02`).
///
/// Recognizes both:
/// - `ext-tasks` v2 (`resultType == "task"` with flat `result.taskId`)
/// - `ext-tasks` v1 (`result.task.taskId`)
#[must_use]
pub fn extract_created_task_ids(result: &Value) -> Vec<String> {
    let Some(obj) = result.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if obj.get("resultType").and_then(Value::as_str) == Some("task")
        && let Some(tid) = obj.get("taskId").and_then(Value::as_str)
        && !tid.is_empty()
    {
        out.push(tid.to_owned());
    }
    if let Some(tid) = obj
        .get("task")
        .and_then(Value::as_object)
        .and_then(|t| t.get("taskId"))
        .and_then(Value::as_str)
        && !tid.is_empty()
        && !out.iter().any(|existing| existing == tid)
    {
        out.push(tid.to_owned());
    }
    out
}

/// Recursively rewrites embedded URIs (`contents[]`, `content[]`, `messages[]`)
/// and task IDs (`taskId`, `task.taskId`, `tasks[].taskId`, `result`) on a
/// JSON-RPC `result` payload.
pub fn rewrite_embedded_payload(upstream: &UpstreamId, value: &mut Value) {
    let Some(obj) = value.as_object_mut() else {
        return;
    };

    // 1. Flat v2 taskId (CreateTaskResult with resultType=="task", tasks/get|update|cancel)
    if let Some(tid_val) = obj.get_mut("taskId")
        && let Some(tid) = tid_val.as_str()
    {
        *tid_val = Value::String(encode_name(upstream, tid));
    }

    // 2. Nested v1 task.taskId (2025-11-25 CreateTaskResult)
    if let Some(task_obj) = obj.get_mut("task").and_then(Value::as_object_mut)
        && let Some(tid_val) = task_obj.get_mut("taskId")
        && let Some(tid) = tid_val.as_str()
    {
        *tid_val = Value::String(encode_name(upstream, tid));
    }

    // 3. v1 tasks/list: tasks[].taskId
    if let Some(tasks) = obj.get_mut("tasks").and_then(Value::as_array_mut) {
        for task in tasks {
            if let Some(t_obj) = task.as_object_mut()
                && let Some(tid_val) = t_obj.get_mut("taskId")
                && let Some(tid) = tid_val.as_str()
            {
                *tid_val = Value::String(encode_name(upstream, tid));
            }
        }
    }

    // 4. resources/read: contents[].uri
    if let Some(contents) = obj.get_mut("contents").and_then(Value::as_array_mut) {
        for item in contents {
            if let Some(c_obj) = item.as_object_mut()
                && let Some(uri_val) = c_obj.get_mut("uri")
                && let Some(uri) = uri_val.as_str()
            {
                *uri_val = Value::String(encode_uri(upstream, uri));
            }
        }
    }

    // 5. tools/call: content[] (embedded resource & resource_link)
    if let Some(content) = obj.get_mut("content").and_then(Value::as_array_mut) {
        for item in content {
            rewrite_content_item(upstream, item);
        }
    }

    // 6. prompts/get: messages[].content (single ContentBlock object OR array)
    if let Some(messages) = obj.get_mut("messages").and_then(Value::as_array_mut) {
        for msg in messages {
            if let Some(content) = msg.as_object_mut().and_then(|m| m.get_mut("content")) {
                match content {
                    Value::Object(_) => rewrite_content_item(upstream, content),
                    Value::Array(items) => {
                        for item in items {
                            rewrite_content_item(upstream, item);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    // 7. ext-tasks v2 GetTaskResult.result (completed task's embedded result payload)
    if let Some(inner_result) = obj.get_mut("result")
        && inner_result.is_object()
    {
        rewrite_embedded_payload(upstream, inner_result);
    }
}

/// Rewrites a single-upstream RPC `result` for downstream delivery.
///
/// Returns `true` if the HTTP response MUST carry `Cache-Control: no-store`
/// (i.e. MRTR `input_required`, retried MRTR request carrying `inputResponses`,
/// or `tasks/update`).
pub fn rewrite_single_response_result(
    upstream: &UpstreamId,
    method: &str,
    is_mrtr_retry: bool,
    client_proto: ClientProtocol,
    result: &mut Value,
) -> bool {
    rewrite_embedded_payload(upstream, result);

    let is_input_required = is_mrtr_input_required_result(result);
    let non_cacheable = is_input_required || is_mrtr_retry || method == "tasks/update";

    if non_cacheable {
        strip_cache_hints(result);
    }

    if client_proto.is_2026()
        && let Some(obj) = result.as_object_mut()
    {
        // Inject "resultType": "complete" when bridging 2025-xx upstream -> 2026-07-28 client.
        if !obj.contains_key("resultType") {
            obj.insert(
                "resultType".to_owned(),
                Value::String("complete".to_owned()),
            );
        }

        // For non-MRTR cacheable resources/read returning "complete", ensure cache hints exist.
        if method == "resources/read"
            && !non_cacheable
            && obj.get("resultType").and_then(Value::as_str) == Some("complete")
            && (!obj.contains_key("ttlMs") || !obj.contains_key("cacheScope"))
        {
            let hint = CacheHint::from_result_map(obj);
            hint.apply_to_result(obj);
        }
    }

    non_cacheable
}

/// Rewrites an upstream JSON-RPC notification in place.
///
/// - `notifications/resources/updated`: rewrites `params.uri` with [`encode_uri`]
/// - `notifications/tasks` / `notifications/tasks/status`: rewrites `params.taskId`
///   (and `params.task.taskId`) with [`encode_name`]
/// - If `subscription_id` is provided, sets `params._meta["io.modelcontextprotocol/subscriptionId"]`
pub fn rewrite_notification(
    upstream: &UpstreamId,
    msg: &mut Value,
    subscription_id: Option<&Value>,
) {
    let method = msg.get("method").and_then(Value::as_str).map(str::to_owned);

    if let Some(params) = msg.get_mut("params").and_then(Value::as_object_mut) {
        match method.as_deref() {
            Some("notifications/resources/updated") => {
                if let Some(uri_val) = params.get_mut("uri")
                    && let Some(uri) = uri_val.as_str()
                {
                    *uri_val = Value::String(encode_uri(upstream, uri));
                }
            }
            Some("notifications/tasks" | "notifications/tasks/status") => {
                if let Some(tid_val) = params.get_mut("taskId")
                    && let Some(tid) = tid_val.as_str()
                {
                    *tid_val = Value::String(encode_name(upstream, tid));
                }
                if let Some(task_obj) = params.get_mut("task").and_then(Value::as_object_mut)
                    && let Some(tid_val) = task_obj.get_mut("taskId")
                    && let Some(tid) = tid_val.as_str()
                {
                    *tid_val = Value::String(encode_name(upstream, tid));
                }
            }
            _ => {}
        }
    }

    if let Some(sub_id) = subscription_id
        && let Some(msg_obj) = msg.as_object_mut()
    {
        let params_val = msg_obj
            .entry("params")
            .or_insert_with(|| Value::Object(Map::new()));
        if !params_val.is_object() {
            *params_val = Value::Object(Map::new());
        }
        if let Some(params_obj) = params_val.as_object_mut() {
            let meta_val = params_obj
                .entry("_meta")
                .or_insert_with(|| Value::Object(Map::new()));
            if !meta_val.is_object() {
                *meta_val = Value::Object(Map::new());
            }
            if let Some(meta_obj) = meta_val.as_object_mut() {
                meta_obj.insert(META_SUBSCRIPTION_ID.to_owned(), sub_id.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::codec::{decode_name, decode_uri};

    #[test]
    fn rewrite_embedded_uris_resource_link_and_task_ids_commute() {
        let u = UpstreamId::parse("docs-1").unwrap();

        // tools/call with text, embedded resource, and https:// resource_link
        let mut tool_res = json!({
            "content": [
                { "type": "text", "text": "see https://example.com/untouched" },
                { "type": "resource", "resource": { "uri": "file:///a/b.md", "text": "body" } },
                { "type": "resource_link", "uri": "https://example.com/spec", "name": "spec" }
            ]
        });
        let no_store = rewrite_single_response_result(
            &u,
            "tools/call",
            false,
            ClientProtocol::V2026_07_28,
            &mut tool_res,
        );
        assert!(!no_store);
        assert_eq!(tool_res["resultType"], "complete");
        // Plain text is untouched
        assert_eq!(
            tool_res["content"][0]["text"],
            "see https://example.com/untouched"
        );
        assert_eq!(
            tool_res["content"][1]["resource"]["uri"],
            "x-mcpgw:docs-1/file:///a/b.md"
        );
        assert_eq!(
            decode_uri(tool_res["content"][1]["resource"]["uri"].as_str().unwrap()),
            Some((u.clone(), "file:///a/b.md"))
        );
        // Uniform resource_link rewriting includes https://
        assert_eq!(
            tool_res["content"][2]["uri"],
            "x-mcpgw:docs-1/https://example.com/spec"
        );
        assert_eq!(
            decode_uri(tool_res["content"][2]["uri"].as_str().unwrap()),
            Some((u.clone(), "https://example.com/spec"))
        );

        // prompts/get with both single-object content and array content
        let mut prompt_res = json!({
            "messages": [
                {
                    "role": "user",
                    "content": { "type": "resource", "resource": { "uri": "db://p/1", "text": "x" } }
                },
                {
                    "role": "assistant",
                    "content": [
                        { "type": "resource_link", "uri": "https://db.example/p/2", "name": "two" }
                    ]
                }
            ]
        });
        rewrite_single_response_result(
            &u,
            "prompts/get",
            false,
            ClientProtocol::V2026_07_28,
            &mut prompt_res,
        );
        assert_eq!(
            decode_uri(
                prompt_res["messages"][0]["content"]["resource"]["uri"]
                    .as_str()
                    .unwrap()
            ),
            Some((u.clone(), "db://p/1"))
        );
        assert_eq!(
            decode_uri(
                prompt_res["messages"][1]["content"][0]["uri"]
                    .as_str()
                    .unwrap()
            ),
            Some((u.clone(), "https://db.example/p/2"))
        );

        // v2 flat CreateTaskResult
        let mut task_v2 = json!({
            "resultType": "task",
            "taskId": "job-42",
            "status": "working"
        });
        rewrite_single_response_result(
            &u,
            "tools/call",
            false,
            ClientProtocol::V2026_07_28,
            &mut task_v2,
        );
        assert_eq!(
            decode_name(task_v2["taskId"].as_str().unwrap()),
            Some((u.clone(), "job-42"))
        );

        // v1 nested CreateTaskResult
        let mut task_v1 = json!({
            "task": { "taskId": "legacy-99", "status": "working" }
        });
        rewrite_single_response_result(
            &u,
            "tools/call",
            false,
            ClientProtocol::V2026_07_28,
            &mut task_v1,
        );
        assert_eq!(
            decode_name(task_v1["task"]["taskId"].as_str().unwrap()),
            Some((u.clone(), "legacy-99"))
        );

        // v2 GetTaskResult (status == completed) with nested result containing embedded URIs
        let mut get_task = json!({
            "resultType": "complete",
            "taskId": "job-42",
            "status": "completed",
            "result": {
                "content": [
                    { "type": "resource", "resource": { "uri": "s3://bucket/out.json", "text": "{}" } },
                    { "type": "resource_link", "uri": "https://cdn.example/log.txt", "name": "log" }
                ]
            }
        });
        rewrite_single_response_result(
            &u,
            "tasks/get",
            false,
            ClientProtocol::V2026_07_28,
            &mut get_task,
        );
        assert_eq!(
            decode_name(get_task["taskId"].as_str().unwrap()),
            Some((u.clone(), "job-42"))
        );
        assert_eq!(
            decode_uri(
                get_task["result"]["content"][0]["resource"]["uri"]
                    .as_str()
                    .unwrap()
            ),
            Some((u.clone(), "s3://bucket/out.json"))
        );
        assert_eq!(
            decode_uri(get_task["result"]["content"][1]["uri"].as_str().unwrap()),
            Some((u.clone(), "https://cdn.example/log.txt"))
        );
    }

    #[test]
    fn rewrite_notifications_uses_x_mcpgw_scheme_and_subscription_id() {
        let u = UpstreamId::parse("cal").unwrap();
        let sub_id = json!("sub-7");

        let mut res_notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/resources/updated",
            "params": { "uri": "cal://events/1" }
        });
        rewrite_notification(&u, &mut res_notif, Some(&sub_id));
        assert_eq!(res_notif["params"]["uri"], "x-mcpgw:cal/cal://events/1");
        assert_eq!(res_notif["params"]["_meta"][META_SUBSCRIPTION_ID], "sub-7");

        let mut task_notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/tasks",
            "params": { "taskId": "t-1", "status": "completed" }
        });
        rewrite_notification(&u, &mut task_notif, Some(&sub_id));
        assert_eq!(task_notif["params"]["taskId"], "cal__t-1");
        assert_eq!(task_notif["params"]["_meta"][META_SUBSCRIPTION_ID], "sub-7");
    }

    #[test]
    fn extract_created_task_ids_handles_v2_v1_and_ignores_non_creation_results() {
        let v2 = json!({ "resultType": "task", "taskId": "job-2", "status": "working" });
        assert_eq!(extract_created_task_ids(&v2), vec!["job-2"]);

        let v1 = json!({ "task": { "taskId": "job-1", "status": "working" } });
        assert_eq!(extract_created_task_ids(&v1), vec!["job-1"]);

        // tasks/get completion result has resultType == "complete", not "task".
        let get_res = json!({ "resultType": "complete", "taskId": "job-2", "status": "completed" });
        assert!(extract_created_task_ids(&get_res).is_empty());
    }
}
