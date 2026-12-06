use std::collections::BTreeMap;
use std::str::FromStr;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use gateway_core::clamp_token_lifetime_secs;
use http::StatusCode;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

use crate::chain::{Displaced, PinnedEndpoints, RegisteredClient};
use crate::lifecycle::{OAuthTokens, RefreshHttpOutcome};
use crate::outbound::{OutboundClient, OutboundError, RevokeAttempt};
use crate::refined::OutboundUrl;
use crate::secret::{
    Access, ExposeWitness, OAuthClient, Pkce, Refresh, Secret, SecretError, random_urlsafe,
};
use crate::spec::{EndpointMode, OAuthCommon, RESERVED_AUTH_PARAMS};

const MAX_ERR_LEN: usize = 160;

#[derive(Debug, thiserror::Error)]
pub(crate) enum OAuthError {
    #[error("{0}")]
    Protocol(String),
    #[error(transparent)]
    Outbound(#[from] OutboundError),
    #[error(transparent)]
    Secret(#[from] SecretError),
}
fn proto(msg: impl Into<String>) -> OAuthError {
    OAuthError::Protocol(msg.into())
}

#[derive(Deserialize)]
struct AsMeta {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    revocation_endpoint: Option<String>,
    #[serde(default)]
    registration_endpoint: Option<String>,
    #[serde(default)]
    code_challenge_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    authorization_response_iss_parameter_supported: Option<bool>,
}
#[derive(Deserialize)]
struct PrMeta {
    resource: String,
    #[serde(default)]
    authorization_servers: Vec<String>,
}
#[derive(Deserialize)]
struct DcrResp {
    client_id: String,
}
#[derive(Deserialize)]
struct RawToken {
    access_token: String,
    #[serde(default)]
    token_type: String,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    refresh_token: Option<String>,
}
#[derive(Deserialize)]
struct RawErr {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

/// Sanitizes untrusted AS strings to printable ASCII, collapsing whitespace, capped at 160 chars.
pub(crate) fn sanitize_as_error(raw: &str) -> String {
    let (mut out, mut sp) = (String::new(), true);
    for b in raw.bytes() {
        if out.len() >= MAX_ERR_LEN {
            break;
        }
        if (0x21..=0x7E).contains(&b) {
            out.push(b as char);
            sp = false;
        } else if matches!(b, b' ' | b'\t' | b'\n' | b'\r') && !sp {
            out.push(' ');
            sp = true;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Strict RFC 8414 §3.3 / RFC 9728 §3.3 equality (never trims trailing slashes on non-root paths).
fn anchor_matches(a: &OutboundUrl, got: &str) -> bool {
    got == a.as_str()
        || (a.as_url().path() == "/" && a.as_url().query().is_none() && got == a.origin())
}
fn canon_res(u: &OutboundUrl) -> String {
    if u.as_url().path() == "/" && u.as_url().query().is_none() {
        u.origin()
    } else {
        u.as_str().into()
    }
}
fn wk_url(a: &OutboundUrl, suffix: &str) -> Result<OutboundUrl, OAuthError> {
    let p = a.as_url().path().trim_end_matches('/');
    OutboundUrl::from_str(&format!("{}/.well-known/{suffix}{p}", a.origin()))
        .map_err(|e| proto(format!("invalid well-known URL: {e}")))
}
fn check_url(field: &str, raw: &str, lb: bool) -> Result<OutboundUrl, OAuthError> {
    let u = OutboundUrl::from_str(raw).map_err(|e| proto(format!("invalid {field}: {e}")))?;
    if !lb && !u.is_https() {
        return Err(proto(format!("{field} must use https://")));
    }
    Ok(u)
}

/// Interactive discovery (ONLY invoked by `VaultAdmin::begin_connect`, NEVER by routine refresh).
pub(crate) async fn discover(
    out: &OutboundClient,
    common: &OAuthCommon,
) -> Result<PinnedEndpoints, OAuthError> {
    if let Some(exp) = PinnedEndpoints::from_explicit(common) {
        return Ok(exp);
    }
    match common.endpoint_mode() {
        Some(EndpointMode::AuthServer(a)) => discover_as(out, a).await,
        Some(EndpointMode::Resource(res)) => {
            let m: PrMeta = out
                .get_json(&wk_url(res, "oauth-protected-resource")?)
                .await
                .map_err(|e| {
                    proto(format!(
                        "discovery failed: {}",
                        sanitize_as_error(&e.to_string())
                    ))
                })?;
            if !anchor_matches(res, &m.resource) {
                return Err(proto(format!(
                    "resource `{}` != `{}`",
                    sanitize_as_error(&m.resource),
                    canon_res(res)
                )));
            }
            let first = m
                .authorization_servers
                .first()
                .ok_or_else(|| proto("no authorization_servers"))?;
            discover_as(
                out,
                &check_url("authorization_servers[0]", first, res.is_loopback_http())?,
            )
            .await
        }
        _ => Err(proto("invalid endpoint configuration")),
    }
}

async fn discover_as(out: &OutboundClient, a: &OutboundUrl) -> Result<PinnedEndpoints, OAuthError> {
    let mut urls = vec![
        wk_url(a, "oauth-authorization-server")?,
        wk_url(a, "openid-configuration")?,
    ];
    let p = a.as_url().path().trim_end_matches('/');
    if !p.is_empty()
        && let Ok(u) = OutboundUrl::from_str(&format!(
            "{}{p}/.well-known/openid-configuration",
            a.origin()
        ))
    {
        urls.push(u);
    }
    let (mut last, mut meta) = (String::new(), None);
    for u in urls {
        match out.get_json::<AsMeta>(&u).await {
            Ok(m) => {
                meta = Some(m);
                break;
            }
            Err(e) => last = sanitize_as_error(&e.to_string()),
        }
    }
    let m = meta.ok_or_else(|| proto(format!("discovery failed: {last}")))?;
    if !anchor_matches(a, &m.issuer) {
        return Err(proto(format!(
            "issuer `{}` != `{}`",
            sanitize_as_error(&m.issuer),
            canon_res(a)
        )));
    }
    if m.code_challenge_methods_supported
        .as_ref()
        .is_some_and(|v| !v.iter().any(|s| s == "S256"))
    {
        return Err(proto("authorization server excludes mandatory PKCE S256"));
    }
    let lb = a.is_loopback_http();
    Ok(PinnedEndpoints {
        issuer: Some(m.issuer),
        authorization_endpoint: check_url("authorization_endpoint", &m.authorization_endpoint, lb)?,
        token_endpoint: check_url("token_endpoint", &m.token_endpoint, lb)?,
        revocation_endpoint: m
            .revocation_endpoint
            .as_deref()
            .map(|s| check_url("revocation_endpoint", s, lb))
            .transpose()?,
        registration_endpoint: m
            .registration_endpoint
            .as_deref()
            .map(|s| check_url("registration_endpoint", s, lb))
            .transpose()?,
        iss_param_supported: m
            .authorization_response_iss_parameter_supported
            .unwrap_or(false),
    })
}

pub(crate) async fn register_client(
    out: &OutboundClient,
    reg_url: &OutboundUrl,
    name: &str,
    redir: &str,
    scopes: &[String],
) -> Result<RegisteredClient, OAuthError> {
    let mut body = serde_json::json!({
        "client_name": name, "redirect_uris": [redir], "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"], "token_endpoint_auth_method": "none",
    });
    if !scopes.is_empty() {
        body["scope"] = serde_json::Value::String(scopes.join(" "));
    }
    let (st, bytes) = out.post_json(reg_url, &body).await?;
    if !st.is_success() {
        return Err(proto(format!(
            "DCR failed ({st}): {}",
            parse_err(&bytes, st).1
        )));
    }
    let p: DcrResp = serde_json::from_slice(&bytes).map_err(OutboundError::Json)?;
    if p.client_id.trim().is_empty() {
        return Err(proto("DCR returned empty client_id"));
    }
    Ok(RegisteredClient {
        client_id: p.client_id,
        redirect_uri: redir.into(),
    })
}

pub(crate) fn generate_pkce() -> Result<(Secret<Pkce>, String), OAuthError> {
    let v = Secret::<Pkce>::new(Zeroizing::new(random_urlsafe(32)?));
    let ch = URL_SAFE_NO_PAD.encode(Sha256::digest(
        v.expose(ExposeWitness::for_pkce()).as_bytes(),
    ));
    Ok((v, ch))
}

pub(crate) struct AuthorizeUrlParams<'a> {
    pub(crate) endpoints: &'a PinnedEndpoints,
    pub(crate) client_id: &'a str,
    pub(crate) redirect_uri: &'a str,
    pub(crate) state: &'a str,
    pub(crate) code_challenge: &'a str,
    pub(crate) scopes: &'a [String],
    pub(crate) resource: Option<&'a OutboundUrl>,
    pub(crate) extra_params: &'a BTreeMap<String, String>,
}

pub(crate) fn build_authorize_url(params: &AuthorizeUrlParams<'_>) -> String {
    let mut url = params.endpoints.authorization_endpoint.as_url().clone();
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("response_type", "code")
            .append_pair("client_id", params.client_id)
            .append_pair("redirect_uri", params.redirect_uri)
            .append_pair("state", params.state)
            .append_pair("code_challenge", params.code_challenge)
            .append_pair("code_challenge_method", "S256");
        if !params.scopes.is_empty() {
            qp.append_pair("scope", &params.scopes.join(" "));
        }
        if let Some(r) = params.resource {
            qp.append_pair("resource", &canon_res(r));
        }
        for (k, v) in params.extra_params {
            if !RESERVED_AUTH_PARAMS
                .iter()
                .any(|r| r.eq_ignore_ascii_case(k))
            {
                qp.append_pair(k, v);
            }
        }
    }
    url.to_string()
}

/// Strict RFC 9207 §2.4 `iss` exact string equality.
pub(crate) fn verify_callback_iss(
    ep: &PinnedEndpoints,
    iss: Option<&str>,
) -> Result<(), OAuthError> {
    let Some(exp) = ep.issuer.as_deref() else {
        return Ok(());
    };
    if !ep.iss_param_supported && iss.is_none() {
        return Ok(());
    }
    let got = iss.ok_or_else(|| proto("callback omitted required RFC 9207 `iss`"))?;
    if got != exp {
        return Err(proto(format!(
            "callback `iss` `{}` != `{exp}`",
            sanitize_as_error(got)
        )));
    }
    Ok(())
}

pub(crate) struct ExchangeCodeParams<'a> {
    pub(crate) endpoints: &'a PinnedEndpoints,
    pub(crate) client_id: &'a str,
    pub(crate) client_secret: Option<&'a Secret<OAuthClient>>,
    pub(crate) code: &'a str,
    pub(crate) redirect_uri: &'a str,
    pub(crate) pkce: Secret<Pkce>,
    pub(crate) resource: Option<&'a OutboundUrl>,
}

pub(crate) async fn exchange_code(
    out: &OutboundClient,
    params: ExchangeCodeParams<'_>,
) -> Result<OAuthTokens, OAuthError> {
    let r = params.resource.map(canon_res);
    let mut f = vec![
        ("grant_type", "authorization_code"),
        ("code", params.code),
        ("redirect_uri", params.redirect_uri),
        (
            "code_verifier",
            params.pkce.expose(ExposeWitness::for_pkce()),
        ),
    ];
    let target = TokenTarget {
        endpoints: params.endpoints,
        client_id: params.client_id,
        client_secret: params.client_secret,
        resource: r.as_deref(),
    };
    let (st, bytes) = post_token(out, target, &mut f, None).await?;
    parse_token(st, &bytes)
}

pub(crate) struct RefreshTokenParams<'a> {
    pub(crate) endpoints: &'a PinnedEndpoints,
    pub(crate) client_id: &'a str,
    pub(crate) client_secret: Option<&'a Secret<OAuthClient>>,
    pub(crate) refresh: Secret<Refresh>,
    pub(crate) resource: Option<&'a OutboundUrl>,
    pub(crate) timeout: Duration,
}

/// Consumes `Secret<Refresh>` by value (zero cloning). Only `invalid_grant` clears a grant;
/// `invalid_client` and all other errors return `Transient` with the refresh token intact.
pub(crate) async fn refresh_token(
    out: &OutboundClient,
    params: RefreshTokenParams<'_>,
) -> RefreshHttpOutcome {
    let r = params.resource.map(canon_res);
    let http = {
        let mut f = vec![
            ("grant_type", "refresh_token"),
            (
                "refresh_token",
                params.refresh.expose(ExposeWitness::for_wire()),
            ),
        ];
        let target = TokenTarget {
            endpoints: params.endpoints,
            client_id: params.client_id,
            client_secret: params.client_secret,
            resource: r.as_deref(),
        };
        post_token(out, target, &mut f, Some(params.timeout)).await
    };
    let (st, bytes) = match http {
        Ok(p) => p,
        Err(e) => {
            return RefreshHttpOutcome::Transient(
                sanitize_as_error(&e.to_string()),
                params.refresh,
            );
        }
    };
    if !st.is_success() {
        let (err, msg) = parse_err(&bytes, st);
        return if err == "invalid_grant" {
            RefreshHttpOutcome::InvalidGrant(msg, params.refresh)
        } else {
            RefreshHttpOutcome::Transient(format!("HTTP {}: {msg}", st.as_u16()), params.refresh)
        };
    }
    match parse_token(st, &bytes) {
        Ok(mut tok) => {
            if tok.refresh.is_none() {
                tok.refresh = Some(params.refresh);
            }
            RefreshHttpOutcome::Ok(tok)
        }
        Err(e) => RefreshHttpOutcome::Transient(sanitize_as_error(&e.to_string()), params.refresh),
    }
}

struct TokenTarget<'a> {
    endpoints: &'a PinnedEndpoints,
    client_id: &'a str,
    client_secret: Option<&'a Secret<OAuthClient>>,
    resource: Option<&'a str>,
}

async fn post_token<'a>(
    out: &OutboundClient,
    target: TokenTarget<'a>,
    f: &mut Vec<(&'static str, &'a str)>,
    t: Option<Duration>,
) -> Result<(StatusCode, Bytes), OutboundError> {
    if target.client_secret.is_none() {
        f.push(("client_id", target.client_id));
    }
    if let Some(r) = target.resource {
        f.push(("resource", r));
    }
    out.post_form_json(
        &target.endpoints.token_endpoint,
        f,
        target.client_secret.map(|s| (target.client_id, s)),
        t,
    )
    .await
}

/// What the vault actually KNOWS about the provider-side state of displaced tokens.
///
/// Forgetting a token locally and the provider invalidating it are two different facts;
/// only the second deserves the word "revoked". Variants are ordered from most to least
/// reassuring so several attempts fold with `max` and the weakest observation wins.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RemoteRevocation {
    /// No token was displaced, so there was nothing to revoke.
    NothingToRevoke,
    /// The provider acknowledged every displaced token (RFC 7009 2xx).
    Confirmed,
    /// The issuer publishes no revocation endpoint: the tokens are forgotten locally but
    /// remain valid at the provider until they expire or are revoked in its own console.
    NoEndpoint,
    /// At least one revocation could not be confirmed (request failed, was rejected, or
    /// covers a token still in flight). Treat the tokens as live at the provider.
    Unconfirmed,
}

impl From<RevokeAttempt> for RemoteRevocation {
    fn from(a: RevokeAttempt) -> Self {
        match a {
            RevokeAttempt::Acknowledged => Self::Confirmed,
            RevokeAttempt::NoEndpoint => Self::NoEndpoint,
            RevokeAttempt::Failed => Self::Unconfirmed,
        }
    }
}

pub(crate) async fn revoke_displaced(
    out: &OutboundClient,
    d: Displaced,
    static_cid: Option<&str>,
    sec: Option<&Secret<OAuthClient>>,
) -> RemoteRevocation {
    let mut outcome = RemoteRevocation::NothingToRevoke;
    for item in d.0 {
        let cid = item
            .issuer
            .registration
            .as_ref()
            .map(|r| r.client_id.as_str())
            .or(static_cid);
        let attempt = match cid {
            Some(cid) => out.post_revoke(&item, cid, sec).await.into(),
            None => RemoteRevocation::Unconfirmed,
        };
        outcome = outcome.max(attempt);
    }
    outcome
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CallbackParseError {
    Invalid(String),
    Denied(String),
}

pub(crate) struct PastedCallback {
    pub(crate) code: String,
    pub(crate) state: String,
    pub(crate) iss: Option<String>,
}

pub(crate) fn parse_pasted_callback(input: &str) -> Result<PastedCallback, CallbackParseError> {
    let s = input.trim();
    let pairs: Vec<(String, String)> = if s.starts_with("http://") || s.starts_with("https://") {
        Url::parse(s)
            .map_err(|_| CallbackParseError::Invalid("invalid pasted callback URL".into()))?
            .query_pairs()
            .map(|(k, v)| (k.into(), v.into()))
            .collect()
    } else if s.contains("code=") || s.contains("error=") {
        url::form_urlencoded::parse(s.trim_start_matches('?').as_bytes())
            .map(|(k, v)| (k.into(), v.into()))
            .collect()
    } else {
        return Err(CallbackParseError::Invalid(
            "invalid pasted callback URL or query".into(),
        ));
    };
    let (mut code, mut state, mut iss, mut err, mut desc) = (None, None, None, None, None);
    for (k, v) in pairs.into_iter().filter(|(_, v)| !v.is_empty()) {
        match k.as_str() {
            "code" => code = Some(v),
            "state" => state = Some(v),
            "iss" => iss = Some(v),
            "error" => err = Some(v),
            "error_description" => desc = Some(v),
            _ => {}
        }
    }
    if let Some(e) = err {
        let e = sanitize_as_error(&e);
        return Err(CallbackParseError::Denied(
            match desc
                .map(|d| sanitize_as_error(&d))
                .filter(|d| !d.is_empty())
            {
                Some(d) => format!("{e} ({d})"),
                None => e,
            },
        ));
    }
    match (code, state) {
        (Some(code), Some(state)) => Ok(PastedCallback { code, state, iss }),
        _ => Err(CallbackParseError::Invalid(
            "callback missing required code or state".into(),
        )),
    }
}

fn parse_token(st: StatusCode, bytes: &Bytes) -> Result<OAuthTokens, OAuthError> {
    if !st.is_success() {
        return Err(proto(format!(
            "token endpoint ({st}): {}",
            parse_err(bytes, st).1
        )));
    }
    let p: RawToken = serde_json::from_slice(bytes).map_err(OutboundError::Json)?;
    if !p.token_type.eq_ignore_ascii_case("bearer") {
        return Err(proto(format!(
            "unsupported token_type `{}`",
            sanitize_as_error(&p.token_type)
        )));
    }
    if p.access_token.is_empty() {
        return Err(proto("empty access_token"));
    }
    Ok(OAuthTokens {
        access: Secret::<Access>::new(Zeroizing::new(p.access_token)),
        refresh: p
            .refresh_token
            .filter(|s| !s.is_empty())
            .map(|s| Secret::<Refresh>::new(Zeroizing::new(s))),
        expires_in: p.expires_in.map(clamp_token_lifetime_secs),
    })
}

fn parse_err(bytes: &Bytes, st: StatusCode) -> (String, String) {
    if let Ok(p) = serde_json::from_slice::<RawErr>(bytes) {
        let e = p
            .error
            .map(|s| sanitize_as_error(&s))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("http_{}", st.as_u16()));
        let m = match p
            .error_description
            .map(|s| sanitize_as_error(&s))
            .filter(|s| !s.is_empty())
        {
            Some(d) => format!("{e} ({d})"),
            None => e.clone(),
        };
        return (e, m);
    }
    let c = format!("http_{}", st.as_u16());
    (c.clone(), c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use gateway_core::MAX_EXPIRY_SECS;

    #[test]
    fn sanitize_pkce_strict_iss_and_clamped_expiry() {
        assert_eq!(
            sanitize_as_error("  bad\r\n<script>\x00\x1b[31merr\t\tmsg  "),
            "bad <script>[31merr msg"
        );
        assert_eq!(sanitize_as_error(&"a".repeat(300)).len(), MAX_ERR_LEN);
        let (v, ch) = generate_pkce().unwrap();
        assert_eq!(v.len(), 43);
        assert_eq!(
            ch,
            URL_SAFE_NO_PAD.encode(Sha256::digest(
                v.expose(ExposeWitness::for_pkce()).as_bytes()
            ))
        );
        let ep = PinnedEndpoints {
            issuer: Some("https://idp.example.com".into()),
            authorization_endpoint: OutboundUrl::from_str("https://idp.example.com/auth").unwrap(),
            token_endpoint: OutboundUrl::from_str("https://idp.example.com/token").unwrap(),
            revocation_endpoint: None,
            registration_endpoint: None,
            iss_param_supported: true,
        };
        assert!(verify_callback_iss(&ep, Some("https://idp.example.com")).is_ok());
        assert!(verify_callback_iss(&ep, Some("https://idp.example.com/")).is_err());
        assert!(verify_callback_iss(&ep, None).is_err());
        let body = Bytes::from(format!(
            r#"{{"access_token":"tok","token_type":"Bearer","expires_in":{}}}"#,
            u64::MAX
        ));
        assert_eq!(
            parse_token(StatusCode::OK, &body).unwrap().expires_in,
            Some(MAX_EXPIRY_SECS)
        );
        let body_zero =
            Bytes::from_static(br#"{"access_token":"tok","token_type":"Bearer","expires_in":0}"#);
        assert_eq!(
            parse_token(StatusCode::OK, &body_zero).unwrap().expires_in,
            Some(1)
        );
        use RemoteRevocation as R;
        assert_eq!(R::NothingToRevoke.max(R::Confirmed), R::Confirmed);
        assert_eq!(R::Confirmed.max(R::NoEndpoint), R::NoEndpoint);
        assert_eq!(R::NoEndpoint.max(R::Unconfirmed), R::Unconfirmed);
        assert_eq!(
            R::from(RevokeAttempt::Failed).max(R::Confirmed),
            R::Unconfirmed
        );
        let sub = OutboundUrl::from_str("https://idp.example.com/tenant").unwrap();
        assert!(
            anchor_matches(&sub, "https://idp.example.com/tenant")
                && !anchor_matches(&sub, "https://idp.example.com/tenant/")
        );
    }

    #[test]
    fn parse_pasted_callback_distinguishes_invalid_denied_and_ok() {
        assert!(matches!(
            parse_pasted_callback("not-a-callback"),
            Err(CallbackParseError::Invalid(_))
        ));
        assert!(matches!(
            parse_pasted_callback("http://[::1"),
            Err(CallbackParseError::Invalid(_))
        ));
        assert!(matches!(
            parse_pasted_callback("http://localhost:3118/cb?code=only-code"),
            Err(CallbackParseError::Invalid(_))
        ));
        assert_eq!(
            parse_pasted_callback(
                "http://localhost:3118/cb?error=access_denied&error_description=nope"
            )
            .err(),
            Some(CallbackParseError::Denied("access_denied (nope)".into()))
        );
        let ok =
            parse_pasted_callback("?code=abc&state=xyz&iss=https%3A%2F%2Fidp.example.com").unwrap();
        assert_eq!(ok.code, "abc");
        assert_eq!(ok.state, "xyz");
        assert_eq!(ok.iss.as_deref(), Some("https://idp.example.com"));
    }
}
