//! RFC 8414 Authorization Server Metadata, RFC 9728 Protected Resource Metadata,
//! and RFC 6750 / RFC 9728 `WWW-Authenticate` Bearer challenge formatting.

use gateway_core::PublicBaseUrl;
use serde::{Deserialize, Serialize};

use crate::uri::{CanonicalResource, EndpointPath};

pub(crate) const RESPONSE_TYPES_SUPPORTED: &[&str] = &["code"];
pub(crate) const GRANT_TYPES_SUPPORTED: &[&str] = &["authorization_code", "refresh_token"];
pub(crate) const TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED: &[&str] =
    &["client_secret_basic", "client_secret_post"];
pub(crate) const CODE_CHALLENGE_METHODS_SUPPORTED: &[&str] = &["S256"];
pub(crate) const BEARER_METHODS_SUPPORTED: &[&str] = &["header"];

/// RFC 8414 OAuth 2.1 Authorization Server Metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationServerMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub response_types_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub code_challenge_methods_supported: Vec<String>,
    pub authorization_response_iss_parameter_supported: bool,
}

impl AuthorizationServerMetadata {
    /// Builds RFC 8414 metadata for `base`.
    #[must_use]
    pub fn for_base_url(base: &PublicBaseUrl) -> Self {
        let issuer = base.as_str().to_owned();
        Self {
            authorization_endpoint: format!("{issuer}/authorize"),
            token_endpoint: format!("{issuer}/token"),
            issuer,
            response_types_supported: RESPONSE_TYPES_SUPPORTED
                .iter()
                .map(|&s| s.to_owned())
                .collect(),
            grant_types_supported: GRANT_TYPES_SUPPORTED
                .iter()
                .map(|&s| s.to_owned())
                .collect(),
            token_endpoint_auth_methods_supported: TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED
                .iter()
                .map(|&s| s.to_owned())
                .collect(),
            code_challenge_methods_supported: CODE_CHALLENGE_METHODS_SUPPORTED
                .iter()
                .map(|&s| s.to_owned())
                .collect(),
            authorization_response_iss_parameter_supported: true,
        }
    }
}

/// RFC 9728 OAuth 2.0 Protected Resource Metadata (never emits `offline_access`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedResourceMetadata {
    pub resource: String,
    pub authorization_servers: Vec<String>,
    pub bearer_methods_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes_supported: Vec<String>,
}

impl ProtectedResourceMetadata {
    /// Builds RFC 9728 metadata for an MCP endpoint mounted at `endpoint_path` under `base`.
    #[must_use]
    pub fn for_endpoint(base: &PublicBaseUrl, endpoint_path: &EndpointPath) -> Self {
        let resource = CanonicalResource::from_base_and_endpoint(base, endpoint_path);
        Self {
            resource: resource.as_str().to_owned(),
            authorization_servers: vec![base.as_str().to_owned()],
            bearer_methods_supported: BEARER_METHODS_SUPPORTED
                .iter()
                .map(|&s| s.to_owned())
                .collect(),
            scopes_supported: Vec::new(),
        }
    }
}

fn sanitize_quoted_param(raw: &str) -> String {
    raw.bytes()
        .filter(|&b| (0x20..=0x7E).contains(&b) && b != b'"' && b != b'\\')
        .map(|b| b as char)
        .collect()
}

fn is_valid_scope_token(s: &str) -> bool {
    !s.is_empty()
        && !s.eq_ignore_ascii_case("offline_access")
        && s.bytes()
            .all(|b| (0x21..=0x7E).contains(&b) && b != b'"' && b != b'\\')
}

/// Formats an RFC 9728 / RFC 6750 `WWW-Authenticate` Bearer challenge header.
///
/// Guarantees:
/// - `offline_access` (any ASCII case) is never emitted.
/// - Quotes, backslashes, control characters, and non-ASCII bytes are stripped so
///   HTTP header injection is impossible.
#[must_use]
pub fn format_www_authenticate(
    resource_metadata_url: &str,
    error: Option<&str>,
    scopes: &[&str],
) -> String {
    let safe_url = sanitize_quoted_param(resource_metadata_url);
    let filtered_scopes: Vec<&str> = scopes
        .iter()
        .copied()
        .filter(|s| is_valid_scope_token(s))
        .collect();

    let mut params = Vec::new();
    if let Some(err) = error {
        let safe_err = sanitize_quoted_param(err);
        if !safe_err.is_empty() {
            params.push(format!("error=\"{safe_err}\""));
        }
    }
    if !filtered_scopes.is_empty() {
        params.push(format!("scope=\"{}\"", filtered_scopes.join(" ")));
    }
    params.push(format!("resource_metadata=\"{safe_url}\""));

    format!("Bearer {}", params.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8414_and_rfc9728_metadata_conform_to_mcp_oauth21_spec() {
        let base = PublicBaseUrl::parse("https://mcp.example.com").unwrap();
        let ep = EndpointPath::parse("/mcp").unwrap();

        let as_meta = AuthorizationServerMetadata::for_base_url(&base);
        assert_eq!(as_meta.issuer, "https://mcp.example.com");
        assert_eq!(
            as_meta.authorization_endpoint,
            "https://mcp.example.com/authorize"
        );
        assert_eq!(as_meta.token_endpoint, "https://mcp.example.com/token");
        assert_eq!(as_meta.response_types_supported, vec!["code"]);
        assert_eq!(
            as_meta.grant_types_supported,
            vec!["authorization_code", "refresh_token"]
        );
        assert_eq!(
            as_meta.token_endpoint_auth_methods_supported,
            vec!["client_secret_basic", "client_secret_post"]
        );
        assert_eq!(as_meta.code_challenge_methods_supported, vec!["S256"]);
        assert!(
            !as_meta
                .code_challenge_methods_supported
                .contains(&"plain".to_owned())
        );
        assert!(as_meta.authorization_response_iss_parameter_supported);

        let pr_meta = ProtectedResourceMetadata::for_endpoint(&base, &ep);
        assert_eq!(pr_meta.resource, "https://mcp.example.com/mcp");
        assert_eq!(
            pr_meta.authorization_servers,
            vec!["https://mcp.example.com"]
        );
        assert_eq!(pr_meta.bearer_methods_supported, vec!["header"]);
        assert!(pr_meta.scopes_supported.is_empty());
        let pr_json = serde_json::to_string(&pr_meta).unwrap();
        assert!(!pr_json.contains("offline_access"));
        assert!(!pr_json.contains("scopes_supported"));
    }

    #[test]
    fn www_authenticate_sanitizes_headers_and_strips_offline_access() {
        let meta_url = "https://mcp.example.com/.well-known/oauth-protected-resource/mcp";
        assert_eq!(
            format_www_authenticate(meta_url, None, &[]),
            format!("Bearer resource_metadata=\"{meta_url}\"")
        );
        assert_eq!(
            format_www_authenticate(meta_url, Some("invalid_token"), &[]),
            format!("Bearer error=\"invalid_token\", resource_metadata=\"{meta_url}\"")
        );
        assert_eq!(
            format_www_authenticate(
                meta_url,
                Some("insufficient_scope"),
                &["mcp:read", "offline_access", "OFFLINE_ACCESS", "mcp:write"],
            ),
            format!(
                "Bearer error=\"insufficient_scope\", scope=\"mcp:read mcp:write\", resource_metadata=\"{meta_url}\""
            )
        );
        let h = format_www_authenticate(
            "https://mcp.example.com/a\r\nX-Injected: \"1\"\\2",
            Some("bad\"err\n"),
            &["offline_access", "bad\"scope"],
        );
        assert!(!h.contains('\r'));
        assert!(!h.contains('\n'));
        assert!(!h.contains("offline_access"));
        assert!(!h.contains('\\'));
    }
}
