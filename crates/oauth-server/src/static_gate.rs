use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Deserializer};
use url::Url;

use crate::refined::{CleanPath, ClientName, RefinedError, RoutePrefix};
use crate::secret::{ExposeWitness, KeyedVerifier, Secret, read_secret_text_min};
use crate::spec::{ConfigError, Loaded, OpenError, Parsed, Phase, ensure, non_empty_path, sec_err};

/// Per-client route allow-list for [`StaticBearerGate`] (Theorem O12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientRoutes {
    All,
    Only(BTreeSet<RoutePrefix>),
}

impl ClientRoutes {
    pub fn allows(&self, prefix: &RoutePrefix) -> bool {
        matches!(self, Self::All) || matches!(self, Self::Only(set) if set.contains(prefix))
    }
}

impl<'de> Deserialize<'de> for ClientRoutes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let items = Vec::<String>::deserialize(d)?;
        if items.is_empty() {
            return Err(serde::de::Error::custom("client routes must not be empty"));
        }
        if items.iter().any(|s| s == "*") {
            return (items.len() == 1).then_some(Self::All).ok_or_else(|| {
                serde::de::Error::custom("wildcard '*' cannot combine with prefixes")
            });
        }
        items
            .into_iter()
            .map(|raw| RoutePrefix::from_str(&raw).map_err(serde::de::Error::custom))
            .collect::<Result<BTreeSet<_>, _>>()
            .map(Self::Only)
    }
}

/// Static bearer client specification for optional `proxy_listen`.
#[derive(Debug, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "P::StaticToken: Deserialize<'de>")
)]
pub struct StaticClientSpec<P: Phase> {
    pub token_file: P::StaticToken,
    pub routes: ClientRoutes,
}

/// Authority metadata of a proxy route used to prove carve-out soundness (Theorem O12)
/// without depending horizontally on `token-vault`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteAuthority {
    pub credential: String,
    pub upstream_origin: String,
    pub upstream_path: CleanPath,
    pub extra_headers: BTreeMap<String, String>,
}

impl RouteAuthority {
    pub fn from_upstream_url(
        credential: impl Into<String>,
        upstream_url: &str,
        extra_headers: BTreeMap<String, String>,
    ) -> Result<Self, RefinedError> {
        let url = Url::parse(upstream_url)?;
        let upstream_path = CleanPath::parse(url.path())?;
        Ok(Self {
            credential: credential.into(),
            upstream_origin: url.origin().ascii_serialization(),
            upstream_path,
            extra_headers,
        })
    }
}

/// Configuration for [`StaticBearerGate`] (`proxy_listen`).
#[derive(Debug, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "P::StaticToken: Deserialize<'de>")
)]
pub struct StaticGateSpec<P: Phase> {
    pub clients: BTreeMap<ClientName, StaticClientSpec<P>>,
}

/// Rejects route allow-lists that declare an unenforceable carve-out (Theorem O12,
/// ported cleanly from `oauth-broker`).
///
/// A route allow-list is an access boundary only between *authorities* (a credential or an
/// upstream origin). Inside one authority, if a client may use route `P` but not route `Q`,
/// and everything `Q` forwards is also forwardable through `P` (same credential, same origin,
/// `Q`'s upstream path under `P`'s, and every header pinned by `P` is also pinned with the
/// same value by `Q`), then withholding `Q` protects nothing and is rejected at startup.
pub fn reject_unenforceable_carve_outs<P: Phase>(
    clients: &BTreeMap<ClientName, StaticClientSpec<P>>,
    routes: &BTreeMap<RoutePrefix, RouteAuthority>,
) -> Result<(), ConfigError> {
    let subsumes = |p: &RouteAuthority, q: &RouteAuthority| {
        let pinned_by_q = |k: &str, v: &str| {
            q.extra_headers
                .iter()
                .any(|(qk, qv)| qk.eq_ignore_ascii_case(k) && qv == v)
        };
        p.credential == q.credential
            && p.upstream_origin.eq_ignore_ascii_case(&q.upstream_origin)
            && q.upstream_path
                .segments()
                .starts_with(p.upstream_path.segments())
            && p.extra_headers.iter().all(|(k, v)| pinned_by_q(k, v))
    };

    for (name, client) in clients {
        let ClientRoutes::Only(allowed) = &client.routes else {
            continue;
        };
        let granted = || allowed.iter().filter_map(|p| Some((p, routes.get(p)?)));
        for (q_prefix, q) in routes.iter().filter(|(q, _)| !allowed.contains(q)) {
            if let Some((p_prefix, _)) = granted().find(|(_, p)| subsumes(p, q)) {
                return Err(ConfigError::Invalid(format!(
                    "clients.{name}: route '{q_prefix}' is withheld, but route '{p_prefix}' \
                     already reaches the same upstream paths with the same credential; a path \
                     prefix is not an access boundary within one upstream. Grant \
                     '{q_prefix}' as well, or give it a separate credential"
                )));
            }
        }
    }
    Ok(())
}

impl StaticGateSpec<Parsed> {
    /// Offline validation: checks non-empty clients/routes, non-empty secret paths, known route
    /// references, and carve-out soundness (`reject_unenforceable_carve_outs`).
    pub fn validate(
        &self,
        routes: &BTreeMap<RoutePrefix, RouteAuthority>,
    ) -> Result<(), ConfigError> {
        ensure(!self.clients.is_empty(), "clients must not be empty")?;
        ensure(!routes.is_empty(), "routes must not be empty")?;
        for (name, c) in &self.clients {
            non_empty_path(
                c.token_file.as_path(),
                &format!("clients.{name}.token_file"),
            )?;
            if let ClientRoutes::Only(ps) = &c.routes {
                for p in ps {
                    ensure(
                        routes.contains_key(p),
                        format!("clients.{name}: unknown route '{p}'"),
                    )?;
                }
            }
        }
        reject_unenforceable_carve_outs(&self.clients, routes)
    }

    /// Full check: runs `validate(routes)`, loads every client token (`>= 32` bytes), and
    /// verifies no two static clients share the same token.
    pub fn check_secret_files(
        &self,
        routes: &BTreeMap<RoutePrefix, RouteAuthority>,
        creds_dir: Option<&Path>,
    ) -> Result<(), ConfigError> {
        self.validate(routes)?;
        let loaded = load_static_secrets(self, creds_dir)?;
        let _ = build_verifier(&loaded)?;
        Ok(())
    }

    pub(crate) fn load(
        self,
        routes: &BTreeMap<RoutePrefix, RouteAuthority>,
        creds_dir: Option<&Path>,
    ) -> Result<StaticGateSpec<Loaded>, ConfigError> {
        self.validate(routes)?;
        load_static_secrets(&self, creds_dir)
    }
}

fn load_static_secrets(
    parsed: &StaticGateSpec<Parsed>,
    creds_dir: Option<&Path>,
) -> Result<StaticGateSpec<Loaded>, ConfigError> {
    let mut clients = BTreeMap::new();
    for (name, c) in &parsed.clients {
        let tok = read_secret_text_min(&c.token_file, creds_dir)
            .map_err(sec_err(format!("clients.{name}.token_file")))?;
        clients.insert(
            name.clone(),
            StaticClientSpec {
                token_file: Secret::new(tok),
                routes: c.routes.clone(),
            },
        );
    }
    Ok(StaticGateSpec { clients })
}

fn build_verifier(loaded: &StaticGateSpec<Loaded>) -> Result<KeyedVerifier, ConfigError> {
    let pairs: Vec<_> = loaded
        .clients
        .iter()
        .map(|(n, c)| {
            (
                n.as_str().to_owned(),
                c.token_file
                    .expose(ExposeWitness::for_verifier())
                    .as_bytes(),
            )
        })
        .collect();
    KeyedVerifier::new(pairs).map_err(sec_err("clients"))
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StaticAuthError {
    #[error("missing or invalid bearer token")]
    Unauthorized,
    #[error("client '{client}' is not permitted to access this route")]
    Forbidden { client: ClientName },
}

/// Boot-salted constant-time static Bearer token and route-ACL gate for optional `proxy_listen`
/// (Theorem O12). Holds zero plaintext tokens in RAM.
pub struct StaticBearerGate {
    verifier: KeyedVerifier,
    acls: BTreeMap<ClientName, ClientRoutes>,
}

impl StaticBearerGate {
    pub fn open(
        spec: StaticGateSpec<Parsed>,
        routes: &BTreeMap<RoutePrefix, RouteAuthority>,
        creds_dir: Option<&Path>,
    ) -> Result<Self, OpenError> {
        let loaded = spec.load(routes, creds_dir)?;
        let verifier = build_verifier(&loaded)?;
        let acls = loaded
            .clients
            .into_iter()
            .map(|(name, c)| (name, c.routes))
            .collect();
        Ok(Self { verifier, acls })
    }

    fn lookup_client(
        &self,
        bearer_token: &str,
    ) -> Result<(&ClientName, &ClientRoutes), StaticAuthError> {
        if bearer_token.is_empty() {
            return Err(StaticAuthError::Unauthorized);
        }
        let matched = self
            .verifier
            .verify(bearer_token.as_bytes())
            .ok_or(StaticAuthError::Unauthorized)?;
        self.acls
            .get_key_value(matched)
            .ok_or(StaticAuthError::Unauthorized)
    }

    /// Authenticates a raw bearer token (without the `"Bearer "` prefix) without checking a
    /// route ACL. Useful for rejecting unauthenticated callers before route lookup without
    /// fabricating a sentinel route prefix.
    pub fn authenticate(&self, bearer: &str) -> Result<ClientName, StaticAuthError> {
        let (client_name, _) = self.lookup_client(bearer)?;
        Ok(client_name.clone())
    }

    /// Parses an HTTP `Authorization: Bearer <token>` header and authenticates the caller
    /// without checking a route ACL.
    pub fn authenticate_authorization_header(
        &self,
        auth_header: Option<&str>,
    ) -> Result<ClientName, StaticAuthError> {
        let raw = auth_header.ok_or(StaticAuthError::Unauthorized)?;
        let token = parse_bearer_header(raw).ok_or(StaticAuthError::Unauthorized)?;
        self.authenticate(token)
    }

    /// Verifies a raw bearer token (without the `"Bearer "` prefix) against the target route.
    pub fn verify(
        &self,
        bearer_token: &str,
        route: &RoutePrefix,
    ) -> Result<ClientName, StaticAuthError> {
        let (client_name, allowed) = self.lookup_client(bearer_token)?;
        if allowed.allows(route) {
            Ok(client_name.clone())
        } else {
            Err(StaticAuthError::Forbidden {
                client: client_name.clone(),
            })
        }
    }

    /// Parses an HTTP `Authorization: Bearer <token>` header and verifies token + route ACL.
    pub fn verify_authorization_header(
        &self,
        auth_header: Option<&str>,
        route: &RoutePrefix,
    ) -> Result<ClientName, StaticAuthError> {
        let raw = auth_header.ok_or(StaticAuthError::Unauthorized)?;
        let token = parse_bearer_header(raw).ok_or(StaticAuthError::Unauthorized)?;
        self.verify(token, route)
    }
}

impl fmt::Debug for StaticBearerGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticBearerGate")
            .field("client_count", &self.acls.len())
            .finish()
    }
}

pub(crate) fn parse_bearer_header(header: &str) -> Option<&str> {
    let (scheme, rest) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim_start_matches(' ');
    if token.is_empty()
        || token
            .bytes()
            .any(|b| b < 0x21 || b == 0x7f || b.is_ascii_whitespace())
    {
        return None;
    }
    Some(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rp(s: &str) -> RoutePrefix {
        RoutePrefix::from_str(s).unwrap()
    }

    #[test]
    fn static_bearer_gate_verifies_tokens_acls_and_rejects_duplicates() {
        let tmp = tempfile::tempdir().unwrap();
        let tok_a = "alpha-static-bearer-token-0123456789";
        let tok_b = "beta-static-bearer-token-01234567890";
        std::fs::write(tmp.path().join("a.tok"), tok_a).unwrap();
        std::fs::write(tmp.path().join("b.tok"), tok_b).unwrap();

        let routes = BTreeMap::from([
            (
                rp("/svc-a"),
                RouteAuthority::from_upstream_url(
                    "cred-a",
                    "https://a.example.com/v1",
                    BTreeMap::new(),
                )
                .unwrap(),
            ),
            (
                rp("/svc-b"),
                RouteAuthority::from_upstream_url(
                    "cred-b",
                    "https://b.example.com/v1",
                    BTreeMap::new(),
                )
                .unwrap(),
            ),
        ]);

        let spec: StaticGateSpec<Parsed> = toml::from_str(
            r#"
[clients.alpha]
token_file = "a.tok"
routes = ["/svc-a"]

[clients.beta]
token_file = "b.tok"
routes = ["*"]
"#,
        )
        .unwrap();

        spec.validate(&routes).unwrap();
        spec.check_secret_files(&routes, Some(tmp.path())).unwrap();
        let gate = StaticBearerGate::open(spec, &routes, Some(tmp.path())).unwrap();

        assert_eq!(gate.verify(tok_a, &rp("/svc-a")).unwrap().as_str(), "alpha");
        assert_eq!(
            gate.verify(tok_a, &rp("/svc-b")),
            Err(StaticAuthError::Forbidden {
                client: ClientName::from_str("alpha").unwrap()
            })
        );
        assert_eq!(gate.verify(tok_b, &rp("/svc-b")).unwrap().as_str(), "beta");
        assert_eq!(
            gate.verify_authorization_header(Some(&format!("Bearer {tok_b}")), &rp("/svc-a"))
                .unwrap()
                .as_str(),
            "beta"
        );
        assert_eq!(
            gate.verify_authorization_header(Some("Basic Zm9vOmJhcg=="), &rp("/svc-a")),
            Err(StaticAuthError::Unauthorized)
        );
        assert_eq!(
            gate.verify("wrong-token", &rp("/svc-a")),
            Err(StaticAuthError::Unauthorized)
        );

        // Pre-routing authentication without route ACL check (authenticate / authenticate_authorization_header)
        assert_eq!(gate.authenticate(tok_a).unwrap().as_str(), "alpha");
        assert_eq!(gate.authenticate(tok_b).unwrap().as_str(), "beta");
        assert_eq!(gate.authenticate(""), Err(StaticAuthError::Unauthorized));
        assert_eq!(
            gate.authenticate("wrong-token"),
            Err(StaticAuthError::Unauthorized)
        );
        assert_eq!(
            gate.authenticate_authorization_header(Some(&format!("Bearer {tok_a}")))
                .unwrap()
                .as_str(),
            "alpha"
        );
        assert_eq!(
            gate.authenticate_authorization_header(Some(&format!("bearer   {tok_b}")))
                .unwrap()
                .as_str(),
            "beta"
        );
        assert_eq!(
            gate.authenticate_authorization_header(None),
            Err(StaticAuthError::Unauthorized)
        );
        assert_eq!(
            gate.authenticate_authorization_header(Some("Basic Zm9vOmJhcg==")),
            Err(StaticAuthError::Unauthorized)
        );
        assert_eq!(
            gate.authenticate_authorization_header(Some("Bearer bad token")),
            Err(StaticAuthError::Unauthorized)
        );

        // Duplicate tokens MUST be rejected at open/check time
        std::fs::write(tmp.path().join("b.tok"), tok_a).unwrap();
        let dup_spec: StaticGateSpec<Parsed> = toml::from_str(
            r#"
[clients.alpha]
token_file = "a.tok"
routes = ["/svc-a"]

[clients.beta]
token_file = "b.tok"
routes = ["*"]
"#,
        )
        .unwrap();
        assert!(
            dup_spec
                .check_secret_files(&routes, Some(tmp.path()))
                .is_err()
        );
    }

    #[test]
    fn reject_unenforceable_carve_outs_catches_subsumed_routes_and_allows_real_boundaries() {
        // Case 1: /api (allowed) subsumes /api/admin (withheld) -> same cred + same origin + ancestor path -> REJECT!
        let routes_subsumed = BTreeMap::from([
            (
                rp("/api"),
                RouteAuthority::from_upstream_url(
                    "google",
                    "https://api.example.com/v1",
                    BTreeMap::new(),
                )
                .unwrap(),
            ),
            (
                rp("/admin"),
                RouteAuthority::from_upstream_url(
                    "google",
                    "https://api.example.com/v1/admin",
                    BTreeMap::new(),
                )
                .unwrap(),
            ),
        ]);
        let spec: StaticGateSpec<Parsed> = toml::from_str(
            r#"
[clients.readonly]
token_file = "tok"
routes = ["/api"]
"#,
        )
        .unwrap();
        assert!(spec.validate(&routes_subsumed).is_err());

        // Case 2: Different credentials -> enforceable boundary -> ALLOW!
        let routes_diff_cred = BTreeMap::from([
            (
                rp("/api"),
                RouteAuthority::from_upstream_url(
                    "google-ro",
                    "https://api.example.com/v1",
                    BTreeMap::new(),
                )
                .unwrap(),
            ),
            (
                rp("/admin"),
                RouteAuthority::from_upstream_url(
                    "google-rw",
                    "https://api.example.com/v1/admin",
                    BTreeMap::new(),
                )
                .unwrap(),
            ),
        ]);
        assert!(spec.validate(&routes_diff_cred).is_ok());

        // Case 3: Allowed route pins a distinguishing extra_header ("X-Mode": "readonly") that
        // withheld route does NOT pin -> enforceable boundary -> ALLOW!
        let routes_pinned_header = BTreeMap::from([
            (
                rp("/api"),
                RouteAuthority::from_upstream_url(
                    "google",
                    "https://api.example.com/v1",
                    BTreeMap::from([("X-Mode".to_owned(), "readonly".to_owned())]),
                )
                .unwrap(),
            ),
            (
                rp("/admin"),
                RouteAuthority::from_upstream_url(
                    "google",
                    "https://api.example.com/v1/admin",
                    BTreeMap::new(),
                )
                .unwrap(),
            ),
        ]);
        assert!(spec.validate(&routes_pinned_header).is_ok());

        // Case 4: Both pin the SAME header (case-insensitively) -> still subsumed -> REJECT!
        let routes_same_header = BTreeMap::from([
            (
                rp("/api"),
                RouteAuthority::from_upstream_url(
                    "google",
                    "https://api.example.com/v1",
                    BTreeMap::from([("X-Tenant".to_owned(), "acme".to_owned())]),
                )
                .unwrap(),
            ),
            (
                rp("/admin"),
                RouteAuthority::from_upstream_url(
                    "google",
                    "https://api.example.com/v1/admin",
                    BTreeMap::from([
                        ("x-tenant".to_owned(), "acme".to_owned()),
                        ("X-Extra".to_owned(), "1".to_owned()),
                    ]),
                )
                .unwrap(),
            ),
        ]);
        assert!(spec.validate(&routes_same_header).is_err());

        // Case 5: Disjoint upstream paths (/v1/read vs /v1/write) -> ALLOW!
        let routes_disjoint = BTreeMap::from([
            (
                rp("/api"),
                RouteAuthority::from_upstream_url(
                    "google",
                    "https://api.example.com/v1/read",
                    BTreeMap::new(),
                )
                .unwrap(),
            ),
            (
                rp("/admin"),
                RouteAuthority::from_upstream_url(
                    "google",
                    "https://api.example.com/v1/write",
                    BTreeMap::new(),
                )
                .unwrap(),
            ),
        ]);
        assert!(spec.validate(&routes_disjoint).is_ok());
    }
}
