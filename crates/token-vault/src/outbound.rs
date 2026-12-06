use std::error::Error as StdError;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::{Bytes, BytesMut};
use http::header::{self, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body::Body;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use rustls::{ClientConfig, RootCertStore};
use serde::de::DeserializeOwned;
use tower_service::Service;
use url::form_urlencoded;
use zeroize::Zeroizing;

use crate::chain::{RevokeItem, RevokeSecret};
use crate::pipeline::{Armed, VaultBody, empty_body, full_body};
use crate::refined::OutboundUrl;
use crate::secret::{Access, ExposeWitness, OAuthClient, Secret, Static};
use crate::spec::InjectAs;

pub(crate) const MAX_OAUTH_BODY_BYTES: usize = 256 * 1024;
const OAUTH_TIMEOUT: Duration = Duration::from_secs(30);
const REVOKE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub(crate) enum OutboundError {
    #[error("HTTP client build failed: {0}")]
    Build(String),
    #[error("HTTP request failed: {0}")]
    Request(#[from] hyper_util::client::legacy::Error),
    #[error("HTTP response body failed: {0}")]
    Body(#[from] hyper::Error),
    #[error("HTTP connect timed out")]
    ConnectTimeout,
    #[error("HTTP response header timed out")]
    HeaderTimeout,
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

/// Connector wrapper enforcing a single strict connect timeout across DNS + TCP + TLS.
#[derive(Clone, Debug)]
struct ConnectTimeoutConnector<C> {
    inner: C,
    timeout: Duration,
}

#[derive(Debug, thiserror::Error)]
enum ConnectTimeoutError {
    #[error("connect timed out")]
    Timeout,
    #[error(transparent)]
    Inner(Box<dyn std::error::Error + Send + Sync>),
}

impl<C> Service<Uri> for ConnectTimeoutConnector<C>
where
    C: Service<Uri>,
    C::Future: Send + 'static,
    C::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Response = C::Response;
    type Error = ConnectTimeoutError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner
            .poll_ready(cx)
            .map_err(|e| ConnectTimeoutError::Inner(e.into()))
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        let timeout = self.timeout;
        let fut = self.inner.call(dst);
        Box::pin(async move {
            match tokio::time::timeout(timeout, fut).await {
                Ok(Ok(conn)) => Ok(conn),
                Ok(Err(e)) => Err(ConnectTimeoutError::Inner(e.into())),
                Err(_) => Err(ConnectTimeoutError::Timeout),
            }
        })
    }
}

fn is_connect_timeout(err: &hyper_util::client::legacy::Error) -> bool {
    if !err.is_connect() {
        return false;
    }
    let mut cur: Option<&(dyn StdError + 'static)> = err.source();
    while let Some(src) = cur {
        if let Some(ConnectTimeoutError::Timeout) = src.downcast_ref::<ConnectTimeoutError>() {
            return true;
        }
        if let Some(io_err) = src.downcast_ref::<std::io::Error>()
            && io_err.kind() == std::io::ErrorKind::TimedOut
        {
            return true;
        }
        cur = src.source();
    }
    false
}

type HyperConnector = ConnectTimeoutConnector<HttpsConnector<HttpConnector>>;

/// Pooled HTTP/1.1 + HTTP/2 client with no redirects, no proxy, explicit `ring` rustls
/// provider + compiled-in `webpki-roots`, and strict DNS+TCP+TLS connect timeout.
#[derive(Debug, Clone)]
pub(crate) struct OutboundClient(Client<HyperConnector, VaultBody>);

impl OutboundClient {
    pub(crate) fn new(connect_timeout: Duration) -> Result<Self, OutboundError> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        // Deliberately use `ring` over `aws-lc-rs` to avoid `cmake`/`pkg-config`/`aws-lc`
        // native build dependencies while staying portable across generic x86_64/aarch64 CPUs.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| OutboundError::Build(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();

        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_nodelay(true);
        http.set_connect_timeout(Some(connect_timeout));

        let https = HttpsConnectorBuilder::new()
            .with_tls_config(tls_config)
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(http);

        let connector = ConnectTimeoutConnector {
            inner: https,
            timeout: connect_timeout,
        };

        let client = Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .build(connector);
        Ok(Self(client))
    }

    async fn send_bounded(
        &self,
        req: Request<VaultBody>,
        timeout: Duration,
    ) -> Result<(StatusCode, Bytes), OutboundError> {
        tokio::time::timeout(timeout, async {
            let resp = self.0.request(req).await.map_err(OutboundError::Request)?;
            let st = resp.status();
            let body = read_bounded(resp, MAX_OAUTH_BODY_BYTES).await?;
            Ok((st, body))
        })
        .await
        .map_err(|_| OutboundError::Timeout)?
    }

    pub(crate) async fn get_json<T: DeserializeOwned>(
        &self,
        u: &OutboundUrl,
    ) -> Result<T, OutboundError> {
        let req = Request::builder()
            .method(Method::GET)
            .uri(to_uri(u)?)
            .header(header::ACCEPT, "application/json")
            .body(empty_body())
            .map_err(|e| OutboundError::Build(e.to_string()))?;
        let (st, body) = self.send_bounded(req, OAUTH_TIMEOUT).await?;
        if !st.is_success() {
            return Err(OutboundError::HttpStatus(st));
        }
        serde_json::from_slice(&body).map_err(OutboundError::Json)
    }

    fn build_form_post(
        u: &OutboundUrl,
        form: &[(&str, &str)],
        basic: Option<(&str, &Secret<OAuthClient>)>,
        accept_json: bool,
    ) -> Result<Request<VaultBody>, OutboundError> {
        let mut b = Request::builder()
            .method(Method::POST)
            .uri(to_uri(u)?)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if accept_json {
            b = b.header(header::ACCEPT, "application/json");
        }
        if let Some((cid, sec)) = basic {
            b = b.header(header::AUTHORIZATION, basic_auth_header(cid, sec)?);
        }
        b.body(full_body(Bytes::from_owner(encode_form(form))))
            .map_err(|e| OutboundError::Build(e.to_string()))
    }

    pub(crate) async fn post_form_json(
        &self,
        u: &OutboundUrl,
        form: &[(&str, &str)],
        basic: Option<(&str, &Secret<OAuthClient>)>,
        timeout: Option<Duration>,
    ) -> Result<(StatusCode, Bytes), OutboundError> {
        let t = timeout.unwrap_or(OAUTH_TIMEOUT);
        let req = Self::build_form_post(u, form, basic, true)?;
        self.send_bounded(req, t).await
    }

    pub(crate) async fn post_json(
        &self,
        u: &OutboundUrl,
        v: &serde_json::Value,
    ) -> Result<(StatusCode, Bytes), OutboundError> {
        let payload = serde_json::to_vec(v).map_err(OutboundError::Json)?;
        let req = Request::builder()
            .method(Method::POST)
            .uri(to_uri(u)?)
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/json")
            .body(full_body(payload))
            .map_err(|e| OutboundError::Build(e.to_string()))?;
        self.send_bounded(req, OAUTH_TIMEOUT).await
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
        let Ok(req) = Self::build_form_post(url, &fields, sec.map(|s| (cid, s)), false) else {
            tracing::warn!("skipping RFC 7009 revoke: invalid client_secret");
            return RevokeAttempt::Failed;
        };
        match tokio::time::timeout(REVOKE_TIMEOUT, self.0.request(req)).await {
            Ok(Ok(r)) if r.status().is_success() => RevokeAttempt::Acknowledged,
            Ok(Ok(r)) => {
                tracing::warn!(status = %r.status(), hint, "RFC 7009 revoke non-success");
                RevokeAttempt::Failed
            }
            Ok(Err(e)) => {
                tracing::warn!(error = %e, hint, "RFC 7009 revoke failed");
                RevokeAttempt::Failed
            }
            Err(_) => {
                tracing::warn!(hint, "RFC 7009 revoke timed out");
                RevokeAttempt::Failed
            }
        }
    }

    /// Sends an armed outbound request with bounded response-header timeout, injecting
    /// per-upstream secret headers and optional credential auth with `set_sensitive(true)`.
    pub(crate) async fn send_upstream_request(
        &self,
        armed: Armed<'_, VaultBody>,
        auth: Option<UpstreamAuthRef<'_>>,
        header_timeout: Duration,
    ) -> Result<Response<Incoming>, OutboundError> {
        let mut req = Request::builder()
            .method(armed.method)
            .uri(armed.uri)
            .body(armed.body)
            .map_err(|e| OutboundError::Build(e.to_string()))?;
        *req.headers_mut() = armed.headers;
        for (name, secret) in &armed.upstream.extra_header_secrets {
            let val = sensitive_header(secret.expose(ExposeWitness::for_wire()))?;
            req.headers_mut().insert(name.clone(), val);
        }
        if let Some(auth) = auth {
            let (name, val) = upstream_auth_header(auth)?;
            req.headers_mut().insert(name, val);
        }
        match tokio::time::timeout(header_timeout, self.0.request(req)).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(err)) if is_connect_timeout(&err) => Err(OutboundError::ConnectTimeout),
            Ok(Err(err)) => Err(OutboundError::Request(err)),
            Err(_) => Err(OutboundError::HeaderTimeout),
        }
    }
}

fn to_uri(u: &OutboundUrl) -> Result<Uri, OutboundError> {
    u.as_str()
        .parse::<Uri>()
        .map_err(|e| OutboundError::Build(format!("invalid URI: {e}")))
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

async fn read_bounded(resp: Response<Incoming>, max: usize) -> Result<Bytes, OutboundError> {
    if resp.body().size_hint().lower() > max as u64 {
        return Err(OutboundError::ResponseTooLarge(max));
    }
    let mut body = resp.into_body();
    let mut buf = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(OutboundError::Body)?;
        if let Some(data) = frame.data_ref() {
            if buf.len().saturating_add(data.len()) > max {
                return Err(OutboundError::ResponseTooLarge(max));
            }
            buf.extend_from_slice(data);
        }
    }
    Ok(buf.freeze())
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    #[test]
    fn tls_client_initializes_without_ssl_cert_file() {
        const SUBTEST_ENV: &str = "TOKEN_VAULT_TLS_NO_SSL_CERT_FILE_SUBTEST";

        assert!(!webpki_roots::TLS_SERVER_ROOTS.is_empty());

        if std::env::var_os(SUBTEST_ENV).is_some() {
            assert!(std::env::var_os("SSL_CERT_FILE").is_none());
            assert!(std::env::var_os("SSL_CERT_DIR").is_none());
            OutboundClient::new(Duration::from_secs(5))
                .expect("TLS client must initialize with zero SSL_CERT_FILE / SSL_CERT_DIR");
            return;
        }

        OutboundClient::new(Duration::from_secs(5))
            .expect("TLS client must initialize with compiled-in webpki-roots");

        let exe = std::env::current_exe().expect("current test binary path");
        let output = Command::new(exe)
            .env_remove("SSL_CERT_FILE")
            .env_remove("SSL_CERT_DIR")
            .env(SUBTEST_ENV, "1")
            .args([
                "--exact",
                "outbound::tests::tls_client_initializes_without_ssl_cert_file",
                "--nocapture",
            ])
            .output()
            .expect("spawn child test process");
        assert!(
            output.status.success(),
            "child process without SSL_CERT_FILE failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[derive(Clone)]
    struct StallingConnector;

    impl Service<Uri> for StallingConnector {
        type Response = ();
        type Error = std::io::Error;
        type Future = Pin<Box<dyn Future<Output = Result<(), Self::Error>> + Send>>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _: Uri) -> Self::Future {
            Box::pin(std::future::pending())
        }
    }

    #[tokio::test]
    async fn connect_timeout_connector_bounds_slow_connect() {
        let mut conn = ConnectTimeoutConnector {
            inner: StallingConnector,
            timeout: Duration::from_millis(25),
        };
        let uri: Uri = "https://example.com".parse().unwrap();
        let err = conn.call(uri).await.unwrap_err();
        assert!(matches!(err, ConnectTimeoutError::Timeout));
    }

    #[test]
    fn auth_headers_are_marked_sensitive() {
        let acc = Secret::<Access>::new("access-tok".to_owned());
        let (name, val) = upstream_auth_header(UpstreamAuthRef::Bearer(&acc)).unwrap();
        assert_eq!(name, header::AUTHORIZATION);
        assert!(val.is_sensitive());

        let stat = Secret::<Static>::new("static-key".to_owned());
        let inject = InjectAs {
            header: HeaderName::from_static("x-api-key"),
            prefix: String::new(),
        };
        let (name, val) = upstream_auth_header(UpstreamAuthRef::Static {
            secret: &stat,
            inject: &inject,
        })
        .unwrap();
        assert_eq!(name, HeaderName::from_static("x-api-key"));
        assert!(val.is_sensitive());

        let oauth_sec = Secret::<OAuthClient>::new("client-secret".to_owned());
        let basic = basic_auth_header("cid", &oauth_sec).unwrap();
        assert!(basic.is_sensitive());
    }
}
