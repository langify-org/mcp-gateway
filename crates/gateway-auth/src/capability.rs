//! Unforgeable capability types and capability-gated endpoint dispatch table (C1, C2, M-8).

use std::collections::BTreeMap;
use std::fmt;

use gateway_core::{ClientId, EndpointName, GrantId, UnixSecs};
use zeroize::Zeroizing;

use crate::uri::CanonicalResource;

/// Unforgeable, `!Clone`, `!Copy` capability proving verified operator authority (Invariant C2).
///
/// Minted exclusively inside `gateway-auth` by:
/// - `AuthServer::verify_operator_token`
/// - `AuthServer::verify_operator_session`
/// - `AuthServer::issue_unauthenticated_operator_proof` (only when `allow_unauthenticated == true`)
///
/// Passed by reference `&OperatorProof` to `AuthServer::approve_code`,
/// `AuthServer::clear_pending_approvals`, and `gateway_core::Guarded<VaultAdmin, OperatorProof>`.
pub struct OperatorProof {
    _private: (),
}

impl OperatorProof {
    pub(crate) fn new() -> Self {
        Self { _private: () }
    }
}

impl fmt::Debug for OperatorProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OperatorProof([verified])")
    }
}

/// Unforgeable, `!Clone`, `!Copy` capability proving a valid Bearer Access Token v2 for a
/// specific MCP endpoint and OAuth grant (Invariant C1, M-4, M-8).
///
/// Minted exclusively by `AuthServer::verify_bearer` /
/// `AuthServer::verify_authorization_header`. Required to enter [`EndpointTable::enter`].
pub struct EndpointGrant {
    endpoint: EndpointName,
    client_id: ClientId,
    grant_id: GrantId,
    resource: CanonicalResource,
    expires_at: UnixSecs,
}

impl EndpointGrant {
    pub(crate) fn new(
        endpoint: EndpointName,
        client_id: ClientId,
        grant_id: GrantId,
        resource: CanonicalResource,
        expires_at: UnixSecs,
    ) -> Self {
        Self {
            endpoint,
            client_id,
            grant_id,
            resource,
            expires_at,
        }
    }

    /// Returns the verified target endpoint name.
    #[must_use]
    pub fn endpoint(&self) -> &EndpointName {
        &self.endpoint
    }

    /// Returns the verified OAuth `client_id`.
    #[must_use]
    pub fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    /// Returns the verified grant identifier bound to this token.
    #[must_use]
    pub fn grant_id(&self) -> &GrantId {
        &self.grant_id
    }

    /// Returns the verified canonical RFC 8707 resource URI.
    #[must_use]
    pub fn resource(&self) -> &CanonicalResource {
        &self.resource
    }

    /// Returns the access token expiry timestamp (used by `mcp-mux` to bound long-lived streams).
    #[must_use]
    pub fn expires_at(&self) -> UnixSecs {
        self.expires_at
    }
}

impl fmt::Debug for EndpointGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointGrant")
            .field("endpoint", &self.endpoint)
            .field("client_id", &self.client_id)
            .field("grant_id", &self.grant_id)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Capability-gated endpoint dispatch table (Invariant C1, M-8).
///
/// The internal map is strictly private with no unguarded lookup, iteration of values,
/// `Deref`, or `into_inner`. Callers MUST present a verified [`EndpointGrant`] to
/// [`EndpointTable::enter`], which atomically resolves the endpoint handler AND returns the
/// [`GrantId`] bound to the exact same grant.
pub struct EndpointTable<T> {
    entries: BTreeMap<EndpointName, T>,
}

impl<T> EndpointTable<T> {
    /// Creates a new capability-gated table owning the per-endpoint entries.
    #[must_use]
    pub fn new(entries: BTreeMap<EndpointName, T>) -> Self {
        Self { entries }
    }

    /// Atomically looks up the target endpoint entry and [`GrantId`] proven by `grant`.
    #[must_use]
    pub fn enter<'a>(&'a self, grant: &'a EndpointGrant) -> Option<(&'a T, &'a GrantId)> {
        self.entries
            .get(grant.endpoint())
            .map(|entry| (entry, grant.grant_id()))
    }

    /// Returns the number of registered endpoints.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no endpoints are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterates over registered endpoint names without exposing inner values.
    pub fn endpoint_names(&self) -> impl Iterator<Item = &EndpointName> {
        self.entries.keys()
    }
}

impl<T> fmt::Debug for EndpointTable<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointTable")
            .field("len", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// Validated OAuth 2.1 authorization redirect URL.
///
/// Private constructor guarantees every [`RedirectLocation`] is produced by the single
/// internal redirect builder and ALWAYS carries exact RFC 9207 `iss`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectLocation(String);

impl RedirectLocation {
    pub(crate) fn new(url: String) -> Self {
        Self(url)
    }

    /// Borrows the redirect URL string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the wrapper and returns the redirect URL string.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl AsRef<str> for RedirectLocation {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RedirectLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Signed operator UI session cookie value (`v2.<admin_epoch>.<exp>.<sig>`).
///
/// `!Clone`, zeroize-on-drop, and `Debug`-redacted so session cookies never leak into logs.
pub struct SessionCookieValue {
    value: Zeroizing<String>,
    expires_at: UnixSecs,
    max_age_secs: u64,
}

impl SessionCookieValue {
    pub(crate) fn new(value: Zeroizing<String>, expires_at: UnixSecs, max_age_secs: u64) -> Self {
        Self {
            value,
            expires_at,
            max_age_secs,
        }
    }

    /// Returns the raw cookie value suitable for a `Set-Cookie` header.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.value.as_str()
    }

    /// Returns the session expiration timestamp.
    #[must_use]
    pub fn expires_at(&self) -> UnixSecs {
        self.expires_at
    }

    /// Returns the `Max-Age` attribute in seconds.
    #[must_use]
    pub fn max_age_secs(&self) -> u64 {
        self.max_age_secs
    }
}

impl fmt::Debug for SessionCookieValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionCookieValue")
            .field("value", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .field("max_age_secs", &self.max_age_secs)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_table_routes_strictly_by_endpoint_grant() {
        let ep_a = EndpointName::parse("work").unwrap();
        let ep_b = EndpointName::parse("personal").unwrap();
        let table = EndpointTable::new(BTreeMap::from([
            (ep_a.clone(), "mux-work"),
            (ep_b.clone(), "mux-personal"),
        ]));

        assert_eq!(table.len(), 2);
        assert!(!table.is_empty());
        assert!(!format!("{table:?}").contains("mux-work"));

        let grant_id = GrantId::from_bytes([0x11; 16]);
        let grant = EndpointGrant::new(
            ep_a.clone(),
            ClientId::parse("assistant").unwrap(),
            grant_id.clone(),
            CanonicalResource::parse("https://mcp.example.com/work").unwrap(),
            UnixSecs::new(2_000_000_000),
        );

        let (entry, returned_gid) = table.enter(&grant).unwrap();
        assert_eq!(*entry, "mux-work");
        assert_eq!(returned_gid, &grant_id);
        assert_eq!(grant.endpoint(), &ep_a);
        assert_eq!(grant.expires_at(), UnixSecs::new(2_000_000_000));

        // Grant for an endpoint not in the table returns None
        let missing = EndpointGrant::new(
            EndpointName::parse("ghost").unwrap(),
            ClientId::parse("assistant").unwrap(),
            grant_id,
            CanonicalResource::parse("https://mcp.example.com/ghost").unwrap(),
            UnixSecs::new(2_000_000_000),
        );
        assert!(table.enter(&missing).is_none());
    }

    #[test]
    fn session_cookie_and_operator_proof_redact_debug() {
        let proof = OperatorProof::new();
        assert_eq!(format!("{proof:?}"), "OperatorProof([verified])");

        let cookie = SessionCookieValue::new(
            Zeroizing::new("v2.0.1750043200.supersecretsig".to_owned()),
            UnixSecs::new(1_750_043_200),
            43_200,
        );
        let dbg = format!("{cookie:?}");
        assert!(!dbg.contains("supersecretsig"));
        assert!(dbg.contains("[redacted]"));
        assert_eq!(cookie.max_age_secs(), 43_200);
    }
}
