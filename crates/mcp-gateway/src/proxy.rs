//! Optional raw HTTP streaming passthrough router bound to `server.proxy_listen`.
//!
//! Authenticates inbound requests with `oauth_server::StaticBearerGate` (preventing
//! unauthenticated route-prefix enumeration) and forwards authorized requests zero-copy
//! through `token_vault::VaultClient::send_path`.

use std::str::FromStr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use http_body_util::BodyExt;
use oauth_server::{RoutePrefix as OAuthRoutePrefix, StaticAuthError, StaticBearerGate};
use serde_json::json;
use token_vault::{CleanPath, VaultBody, VaultClient};

use crate::http_guards::at_most_one;

#[derive(Clone)]
struct ProxyState {
    vault: VaultClient,
    gate: Arc<StaticBearerGate>,
    unmatched_probe: OAuthRoutePrefix,
}

/// Builds the optional raw HTTP proxy router bound to `server.proxy_listen`.
pub fn router(vault: VaultClient, gate: Arc<StaticBearerGate>) -> Router {
    let state = ProxyState {
        vault,
        gate,
        unmatched_probe: OAuthRoutePrefix::from_str("/__unmatched")
            .expect("valid unmatched sentinel prefix"),
    };
    let proxy_service = Router::new()
        .fallback(handle_proxy)
        .with_state(state)
        .layer(DefaultBodyLimit::disable());

    Router::new()
        .route("/healthz", get(healthz))
        .fallback_service(proxy_service)
}

async fn healthz() -> impl IntoResponse {
    Json(json!({ "status": "ok" }))
}

fn unauthorized_resp() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"))],
        Json(json!({ "error": "unauthorized" })),
    )
        .into_response()
}

fn json_err(status: StatusCode, code: &'static str) -> Response {
    (status, Json(json!({ "error": code }))).into_response()
}

async fn handle_proxy(State(state): State<ProxyState>, req: Request) -> Response {
    let auth_header = match at_most_one(req.headers(), &header::AUTHORIZATION) {
        Ok(val) => val,
        Err(_) => return unauthorized_resp(),
    };

    // Parse path and look up route, but ALWAYS authenticate via StaticBearerGate BEFORE
    // returning 400/404 so unauthenticated callers cannot probe configured route prefixes.
    let parsed_match = CleanPath::parse(req.uri().path()).map(|clean| {
        state
            .vault
            .match_route(&clean)
            .map(|(prefix, sub)| (prefix.clone(), sub))
    });

    let (vault_prefix, sub_path) = match parsed_match {
        Ok(Some((vp, sub))) => {
            let vp_str = vp.to_string();
            let oauth_prefix = OAuthRoutePrefix::from_str(&vp_str)
                .expect("token_vault::RoutePrefix is also a valid oauth_server::RoutePrefix");
            match state
                .gate
                .verify_authorization_header(auth_header, &oauth_prefix)
            {
                Ok(_client) => (vp, sub),
                Err(StaticAuthError::Unauthorized) => return unauthorized_resp(),
                Err(StaticAuthError::Forbidden { .. }) => {
                    return json_err(StatusCode::FORBIDDEN, "forbidden");
                }
            }
        }
        Ok(None) => {
            return match state
                .gate
                .verify_authorization_header(auth_header, &state.unmatched_probe)
            {
                Err(StaticAuthError::Unauthorized) => unauthorized_resp(),
                Ok(_) | Err(StaticAuthError::Forbidden { .. }) => {
                    json_err(StatusCode::NOT_FOUND, "unknown_route")
                }
            };
        }
        Err(_) => {
            return match state
                .gate
                .verify_authorization_header(auth_header, &state.unmatched_probe)
            {
                Err(StaticAuthError::Unauthorized) => unauthorized_resp(),
                Ok(_) | Err(StaticAuthError::Forbidden { .. }) => {
                    json_err(StatusCode::BAD_REQUEST, "invalid_path")
                }
            };
        }
    };

    let (parts, body) = req.into_parts();
    let vault_body: VaultBody = body.map_err(std::io::Error::other).boxed_unsync();
    let resp = state
        .vault
        .send_path(
            &vault_prefix,
            sub_path,
            http::Request::from_parts(parts, vault_body),
        )
        .await;
    let (resp_parts, resp_body) = resp.into_parts();
    Response::from_parts(resp_parts, Body::new(resp_body))
}
