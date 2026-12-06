use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::{Bytes, BytesMut};
use http::StatusCode;
use http::header::{self, HeaderName, HeaderValue};
use serde::de::DeserializeOwned;
use url::form_urlencoded;
use zeroize::Zeroizing;

use crate::chain::{RevokeItem, RevokeSecret};
use crate::pipeline::Armed;
use crate::refined::OutboundUrl;
use crate::secret::{Access, ExposeWitness, OAuthClient, Secret, Static};
use crate::spec::InjectAs;

pub(crate) const MAX_OAUTH_BODY_BYTES: usize = 256 * 1024;
const OAUTH_TIMEOUT: Duration = Duration::from_secs(30);
const PROXY_HEADER_TIMEOUT: Duration = Duration::from_secs(60);
const REVOKE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub(crate) enum OutboundError {
    #[error("HTTP client build failed: {0}")]
    Build(reqwest::Error),
    #[error("HTTP request failed: {0}")]
    Request(reqwest::Error),
    #[error("HTTP request timed out")]
    Timeout,
    #[error("response body exceeded {0} bytes")]
    ResponseTooLarge(usize),
    #[error("endpoint returned HTTP {0}")]
    HttpStatus(StatusCode),
    #[error("invalid JSON response: {0}")]
    Json(serde_json::Error),
    #[error("credential secret invalid as HTTP header")]
    InvalidAuthHeader,
}

/// Outcome of ONE RFC 7009 request, as observed on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RevokeAttempt {
    /// The revocation endpoint answered 2xx.
    Acknowledged,
    /// The issuer publishes no revocation endpoint; nothing was sent.
    NoEndpoint,
    /// The request could not be built, failed in transit, or was answered non-2xx.
    Failed,
}

pub(crate) enum UpstreamAuthRef<'a> {
    Bearer(&'a Secret<Access>),
    Static {
        secret: &'a Secret<Static>,
        inject: &'a InjectAs,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct OutboundClient(reqwest::Client);

impl OutboundClient {
    pub(crate) fn new(connect_timeout: Duration) -> Result<Self, OutboundError> {
        let b = reqwest::Client::builder()
            .tls_backend_rustls()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect_timeout);
        b.build().map(Self).map_err(OutboundError::Build)
    }
    pub(crate) async fn get_json<T: DeserializeOwned>(
        &self,
        u: &OutboundUrl,
    ) -> Result<T, OutboundError> {
        let req = self
            .0
            .get(u.as_url().clone())
            .header(header::ACCEPT, "application/json");
        let resp = req
            .timeout(OAUTH_TIMEOUT)
            .send()
            .await
            .map_err(OutboundError::Request)?;
        let st = resp.status();
        let body = read_bounded(resp, MAX_OAUTH_BODY_BYTES).await?;
        if !st.is_success() {
            return Err(OutboundError::HttpStatus(st));
        }
        serde_json::from_slice(&body).map_err(OutboundError::Json)
    }
    fn build_form_post(
        &self,
        u: &OutboundUrl,
        form: &[(&str, &str)],
        basic: Option<(&str, &Secret<OAuthClient>)>,
        t: Duration,
    ) -> Result<reqwest::RequestBuilder, OutboundError> {
        let mut req = self
            .0
            .post(u.as_url().clone())
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .timeout(t)
            .body(Bytes::from_owner(encode_form(form)));
        if let Some((cid, sec)) = basic {
            req = req.header(header::AUTHORIZATION, basic_auth_header(cid, sec)?);
        }
        Ok(req)
    }
    pub(crate) async fn post_form_json(
        &self,
        u: &OutboundUrl,
        form: &[(&str, &str)],
        basic: Option<(&str, &Secret<OAuthClient>)>,
        timeout: Option<Duration>,
    ) -> Result<(StatusCode, Bytes), OutboundError> {
        let t = timeout.unwrap_or(OAUTH_TIMEOUT);
        let req = self
            .build_form_post(u, form, basic, t)?
            .header(header::ACCEPT, "application/json");
        let resp = tokio::time::timeout(t, req.send())
            .await
            .map_err(|_| OutboundError::Timeout)?
            .map_err(OutboundError::Request)?;
        let st = resp.status();
        let body = tokio::time::timeout(t, read_bounded(resp, MAX_OAUTH_BODY_BYTES))
            .await
            .map_err(|_| OutboundError::Timeout)??;
        Ok((st, body))
    }
    pub(crate) async fn post_json(
        &self,
        u: &OutboundUrl,
        v: &serde_json::Value,
    ) -> Result<(StatusCode, Bytes), OutboundError> {
        let payload = serde_json::to_vec(v).map_err(OutboundError::Json)?;
        let req = self
            .0
            .post(u.as_url().clone())
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/json")
            .timeout(OAUTH_TIMEOUT)
            .body(payload);
        let resp = req.send().await.map_err(OutboundError::Request)?;
        let st = resp.status();
        Ok((st, read_bounded(resp, MAX_OAUTH_BODY_BYTES).await?))
    }
    /// Single-shot RFC 7009 revocation taking `&RevokeItem` directly (never raw `&str`).
    ///
    /// Never retried, but never silent either: the caller learns whether the provider
    /// acknowledged the request, so nothing downstream can claim more than was observed.
    pub(crate) async fn post_revoke(
        &self,
        item: &RevokeItem,
        cid: &str,
        sec: Option<&Secret<OAuthClient>>,
    ) -> RevokeAttempt {
        let Some(url) = item.issuer.endpoints.revocation_endpoint.as_ref() else {
            return RevokeAttempt::NoEndpoint;
        };
        let w = ExposeWitness::for_wire();
        let (tok, hint) = match &item.token {
            RevokeSecret::Refresh(r) => (r.expose(w), "refresh_token"),
            RevokeSecret::Access(a) => (a.expose(w), "access_token"),
        };
        let mut fields = vec![("token", tok), ("token_type_hint", hint)];
        if sec.is_none() {
            fields.push(("client_id", cid));
        }
        let Ok(req) = self.build_form_post(url, &fields, sec.map(|s| (cid, s)), REVOKE_TIMEOUT)
        else {
            tracing::warn!("skipping RFC 7009 revoke: invalid client_secret");
            return RevokeAttempt::Failed;
        };
        match req.send().await {
            Ok(r) if r.status().is_success() => RevokeAttempt::Acknowledged,
            Ok(r) => {
                tracing::warn!(status = %r.status(), hint, "RFC 7009 revoke non-success");
                RevokeAttempt::Failed
            }
            Err(e) => {
                tracing::warn!(error = %e, hint, "RFC 7009 revoke failed");
                RevokeAttempt::Failed
            }
        }
    }
    /// Sends outbound request with bounded response-header timeout; body stream stays unbounded (SSE).
    pub(crate) async fn send_upstream_request(
        &self,
        armed: Armed<'_, reqwest::Body>,
        auth: UpstreamAuthRef<'_>,
    ) -> Result<reqwest::Response, OutboundError> {
        let (name, val) = upstream_auth_header(auth)?;
        let req = self
            .0
            .request(armed.method, armed.target.as_url().clone())
            .headers(armed.headers)
            .header(name, val)
            .body(armed.body);
        tokio::time::timeout(PROXY_HEADER_TIMEOUT, req.send())
            .await
            .map_err(|_| OutboundError::Timeout)?
            .map_err(OutboundError::Request)
    }
}

fn sensitive_header(raw: &str) -> Result<HeaderValue, OutboundError> {
    let mut val = HeaderValue::from_str(raw).map_err(|_| OutboundError::InvalidAuthHeader)?;
    val.set_sensitive(true);
    Ok(val)
}
fn upstream_auth_header(
    auth: UpstreamAuthRef<'_>,
) -> Result<(HeaderName, HeaderValue), OutboundError> {
    let w = ExposeWitness::for_wire();
    let (name, fmt) = match auth {
        UpstreamAuthRef::Bearer(s) => (
            header::AUTHORIZATION,
            Zeroizing::new(format!("Bearer {}", s.expose(w))),
        ),
        UpstreamAuthRef::Static { secret, inject } => (
            inject.header.clone(),
            Zeroizing::new(format!("{}{}", inject.prefix, secret.expose(w))),
        ),
    };
    Ok((name, sensitive_header(&fmt)?))
}
fn basic_auth_header(
    cid: &str,
    secret: &Secret<OAuthClient>,
) -> Result<HeaderValue, OutboundError> {
    let id: String = form_urlencoded::byte_serialize(cid.as_bytes()).collect();
    let sec = Zeroizing::new(
        form_urlencoded::byte_serialize(secret.expose(ExposeWitness::for_wire()).as_bytes())
            .collect::<String>(),
    );
    let b64 = Zeroizing::new(
        STANDARD.encode(Zeroizing::new(format!("{id}:{}", sec.as_str())).as_bytes()),
    );
    sensitive_header(&Zeroizing::new(format!("Basic {}", b64.as_str())))
}
fn encode_form(fields: &[(&str, &str)]) -> Zeroizing<Vec<u8>> {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    for (k, v) in fields {
        ser.append_pair(k, v);
    }
    Zeroizing::new(ser.finish().into_bytes())
}
async fn read_bounded(mut resp: reqwest::Response, max: usize) -> Result<Bytes, OutboundError> {
    if resp.content_length().is_some_and(|n| n > max as u64) {
        return Err(OutboundError::ResponseTooLarge(max));
    }
    let mut buf = BytesMut::new();
    while let Some(c) = resp.chunk().await.map_err(OutboundError::Request)? {
        if buf.len().saturating_add(c.len()) > max {
            return Err(OutboundError::ResponseTooLarge(max));
        }
        buf.extend_from_slice(&c);
    }
    Ok(buf.freeze())
}
