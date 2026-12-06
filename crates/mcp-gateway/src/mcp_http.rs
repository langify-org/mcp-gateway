//! `mcp_listen` HTTP router combining OAuth 2.1 AS endpoints (`auth_http`) and
//! Bearer-authenticated Streamable HTTP MCP endpoints (`mcp_mux::McpMux`).
//!
//! Enforces:
//! - Theorem `G4 (NoUnauthedMcpAccess)`: Bearer token verified via `oauth_server::AuthServer`
//!   against the target endpoint's canonical resource URI **before** entering `mcp_mux::McpMux`.
//! - Theorem `G5 (OriginAndCsrfGuards)`: untrusted browser `Origin` headers receive `403`.
//! - Theorem `G6 (SlowlorisAndBodyLimits)`: incoming MCP request bodies capped at `1 MiB`.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use mcp_mux::{CallerId, McpMux, McpMuxConfig, ServerInfo, UpstreamId};
use oauth_server::{AuthServer, EndpointName};
use serde_json::json;
use token_vault::{RoutePrefix, VaultClient};

use crate::auth_http;
use crate::config::McpHttpSettings;
use crate::http_guards::{at_most_one, read_bounded_body, valid_mcp_origin};
use crate::serve::MAX_BODY_BYTES;
use crate::transport::VaultTransport;

#[derive(Clone)]
struct McpEndpointState {
    auth: Arc<AuthServer>,
    endpoint: EndpointName,
    mux: McpMux<VaultTransport>,
    expected_origin: String,
    allowed_origins: Arc<Vec<String>>,
}

/// Builds the complete `mcp_listen` router: OAuth 2.1 AS routes + all configured MCP endpoints.
pub fn router(
    auth: Arc<AuthServer>,
    vault: VaultClient,
    endpoint_upstreams: BTreeMap<EndpointName, BTreeMap<UpstreamId, RoutePrefix>>,
    settings: McpHttpSettings,
) -> Router {
    let mut app = auth_http::router(Arc::clone(&auth), settings.title);
    let expected_origin = auth.public_base_url().origin();
    let allowed_origins = Arc::new(settings.allowed_origins);

    let mux_cfg = McpMuxConfig {
        server_info: ServerInfo {
            name: "mcp-gateway".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        },
        max_request_body_bytes: MAX_BODY_BYTES,
        ..McpMuxConfig::default()
    };

    for (endpoint, upstreams) in endpoint_upstreams {
        let ep_path = auth
            .endpoint_path(&endpoint)
            .expect("validated endpoint exists in AuthServer");
        let full_path = auth.public_base_url().full_endpoint_path(ep_path);
        let upstream_ids: Vec<UpstreamId> = upstreams.keys().cloned().collect();
        let transport = VaultTransport::new(vault.clone(), upstreams);
        let mux = McpMux::with_config(upstream_ids, transport, mux_cfg.clone());

        let state = McpEndpointState {
            auth: Arc::clone(&auth),
            endpoint,
            mux,
            expected_origin: expected_origin.clone(),
            allowed_origins: Arc::clone(&allowed_origins),
        };
        let ep_router = Router::new()
            .route(&full_path, any(handle_mcp))
            .with_state(state);
        app = app.merge(ep_router);
    }

    app
}

async fn handle_mcp(State(state): State<McpEndpointState>, req: Request) -> Response {
    // Theorem G5: browser DNS-rebinding defense on MCP Streamable HTTP endpoints.
    if !valid_mcp_origin(
        req.headers(),
        &state.expected_origin,
        &state.allowed_origins,
    ) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "forbidden_origin",
                "error_description": "Origin header is not permitted for this MCP endpoint"
            })),
        )
            .into_response();
    }

    // Theorem G4: authenticate Bearer token against this endpoint's canonical resource URI
    // strictly BEFORE entering McpMux.
    let auth_header = match at_most_one(req.headers(), &header::AUTHORIZATION) {
        Ok(val) => val,
        Err(_) => Some(""),
    };
    let authorized = match state
        .auth
        .verify_authorization_header(&state.endpoint, auth_header)
    {
        Ok(client) => client,
        Err(err) => {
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

    // Theorem G6: bound incoming JSON-RPC request body to <= 1 MiB before mux dispatch,
    // while keeping the response streaming zero-copy for SSE progress & subscriptions.
    let (parts, body) = req.into_parts();
    let bytes = match read_bounded_body(body, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };

    let caller = CallerId::new(authorized.client_id().as_str());
    let mux_req = http::Request::from_parts(parts, mcp_mux::full_body(bytes));
    let mux_resp = state.mux.handle(&caller, mux_req).await;
    let (resp_parts, resp_body) = mux_resp.into_parts();
    Response::from_parts(resp_parts, Body::new(resp_body))
}
