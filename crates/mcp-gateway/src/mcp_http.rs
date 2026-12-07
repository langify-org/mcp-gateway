//! `mcp_listen` HTTP router combining OAuth 2.1 AS + TV-Login (`auth_http`) and
//! capability-gated Streamable HTTP MCP endpoints (`gateway_auth::EndpointTable` -> `mcp_mux::McpMux`).
//!
//! Enforces Invariant `C1` (`EndToEndMcpAuthorization`):
//! - No `Arc<McpMux<VaultTransport>>` is ever held outside `EndpointTable`.
//! - Every `/mcp` request validates `Origin`, verifies its Bearer Access Token v2 via
//!   `AuthServer::verify_authorization_header` into an unforgeable `EndpointGrant`, and enters
//!   `EndpointTable::enter(&grant)` to obtain `(&Arc<McpMux>, &GrantId)`.

use std::borrow::Cow;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{self, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use gateway_auth::{AuthServer, EndpointTable};
use gateway_core::EndpointName;
use mcp_mux::{CallContext, McpMux};
use serde::Deserialize;
use serde_json::json;

use crate::auth_http;
use crate::http_guards::{at_most_one, read_bounded_body, valid_mcp_origin};
use crate::state::{GatewayConfigSnapshot, GatewayRuntimeState, auth_server, unix_now};
use crate::transport::VaultTransport;

#[derive(Clone)]
struct McpEndpointState {
    auth: AuthServer,
    endpoint: EndpointName,
    endpoint_table: Arc<EndpointTable<Arc<McpMux<VaultTransport>>>>,
    expected_origin: String,
    allowed_origins: Arc<Vec<String>>,
    max_request_body_bytes: usize,
}

/// Builds the complete `mcp_listen` router: OAuth 2.1 AS + TV-Login routes + all configured
/// capability-gated MCP endpoints.
pub fn router(snapshot: Arc<GatewayConfigSnapshot>, runtime: Arc<GatewayRuntimeState>) -> Router {
    let auth = auth_server(&snapshot, &runtime);
    let max_body = snapshot.server.max_request_body_bytes;
    let mut app = auth_http::router(auth.clone(), snapshot.mcp_http.title.clone(), max_body);
    let expected_origin = auth.public_base_url().origin();
    let allowed_origins = Arc::new(snapshot.mcp_http.allowed_origins.clone());

    let endpoints: Vec<EndpointName> = snapshot.endpoint_table.endpoint_names().cloned().collect();
    for endpoint in endpoints {
        let full_path = auth
            .endpoint_full_path(&endpoint)
            .expect("validated endpoint exists in AuthServer")
            .as_str()
            .to_owned();

        let state = McpEndpointState {
            auth: auth.clone(),
            endpoint,
            endpoint_table: Arc::clone(&snapshot.endpoint_table),
            expected_origin: expected_origin.clone(),
            allowed_origins: Arc::clone(&allowed_origins),
            max_request_body_bytes: max_body,
        };
        let ep_router = Router::new()
            .route(&full_path, any(handle_mcp))
            .with_state(state);
        app = app.merge(ep_router);
    }

    app
}

async fn handle_mcp(State(state): State<McpEndpointState>, req: Request) -> Response {
    // Browser DNS-rebinding defense on MCP Streamable HTTP endpoints.
    if !valid_mcp_origin(
        req.headers(),
        &state.expected_origin,
        &state.allowed_origins,
    ) {
        tracing::warn!(
            endpoint = %state.endpoint,
            method = %req.method(),
            origin = ?req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()),
            "mcp request rejected: forbidden Origin (403)"
        );
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "forbidden_origin",
                "error_description": "Origin header is not permitted for this MCP endpoint"
            })),
        )
            .into_response();
    }

    // Fail closed on duplicate Authorization headers -> 401 with RFC 9728 WWW-Authenticate.
    let auth_header = match at_most_one(req.headers(), &header::AUTHORIZATION) {
        Ok(val) => val,
        Err(_) => Some(""),
    };

    let now = unix_now();
    let grant = match state
        .auth
        .verify_authorization_header(&state.endpoint, auth_header, now)
    {
        Ok(grant) => grant,
        Err(err) => {
            tracing::info!(
                endpoint = %state.endpoint,
                method = %req.method(),
                error = %err,
                "mcp request unauthorized (401)"
            );
            let mut resp = (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "unauthorized",
                    "error_description": err.to_string()
                })),
            )
                .into_response();
            if let Some(www) = state.auth.www_authenticate_for_error(&state.endpoint, &err)
                && let Ok(val) = HeaderValue::from_str(&www)
            {
                resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
            }
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            return resp;
        }
    };

    // Invariant C1: enter the capability-gated EndpointTable with the verified EndpointGrant.
    let Some((mux, grant_id)) = state.endpoint_table.enter(&grant) else {
        tracing::warn!(
            endpoint = %state.endpoint,
            "mcp request rejected: unknown endpoint (404)"
        );
        return (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "unknown_endpoint",
                "error_description": "target endpoint is not mounted"
            })),
        )
            .into_response();
    };

    // Bound incoming request body before mux dispatch while preserving zero-copy SSE responses.
    let (parts, body) = req.into_parts();
    let http_method = parts.method.clone();
    let bytes = match read_bounded_body(body, state.max_request_body_bytes).await {
        Ok(b) => b,
        Err(resp) => {
            tracing::warn!(
                endpoint = %state.endpoint,
                http_method = %http_method,
                status = resp.status().as_u16(),
                "mcp request body read failed"
            );
            return resp;
        }
    };

    let rpc_method = if http_method == Method::POST {
        extract_jsonrpc_method(&bytes)
    } else {
        None
    };

    let ctx = CallContext::new(grant_id.clone(), grant.expires_at(), now);
    let mux_req = http::Request::from_parts(parts, mcp_mux::full_body(bytes));
    let mux_resp = mux.handle(&ctx, mux_req).await;
    let status = mux_resp.status();
    if status.is_client_error() || status.is_server_error() {
        tracing::warn!(
            endpoint = %state.endpoint,
            http_method = %http_method,
            rpc_method = rpc_method.as_deref().unwrap_or("-"),
            status = status.as_u16(),
            "mcp request returned error"
        );
    } else {
        tracing::info!(
            endpoint = %state.endpoint,
            http_method = %http_method,
            rpc_method = rpc_method.as_deref().unwrap_or("-"),
            status = status.as_u16(),
            "mcp request handled"
        );
    }
    let (resp_parts, resp_body) = mux_resp.into_parts();
    Response::from_parts(resp_parts, Body::new(resp_body))
}

#[derive(Deserialize)]
struct RpcMethodPeek<'a> {
    #[serde(borrow)]
    method: Option<Cow<'a, str>>,
}

/// Extracts only the JSON-RPC `method` name (capped at 64 ASCII-safe characters) for secret-free
/// access logging; never inspects `params` or arguments.
fn extract_jsonrpc_method(body: &[u8]) -> Option<String> {
    let peek: RpcMethodPeek<'_> = serde_json::from_slice(body).ok()?;
    let method = peek.method?;
    let sanitized: String = method
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    (!sanitized.is_empty()).then_some(sanitized)
}
