//! Optional hyper-based `AsyncHttpClient` implementation.
//!
//! Gated behind the `hyper` feature. Unlike the rest of the crate this
//! module depends on a tokio runtime: `hyper-util`'s connection pool
//! and TCP/TLS connector are built on tokio.

use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::header::{HeaderName, HeaderValue};
use hyper::http::uri::Scheme;
use hyper::{Method, Request, Uri};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client as LegacyClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioTimer};

use crate::error::OidcError;
use crate::transport::http::{AsyncHttpClient, BoxFuture, HttpMethod, HttpRequest, HttpResponse};

type Connector = hyper_rustls::HttpsConnector<HttpConnector>;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// `AsyncHttpClient` backed by hyper, hyper-util's legacy client, and
/// hyper-rustls for TLS. Requires the caller to run a tokio runtime.
///
/// Does not follow HTTP redirects: hyper-util's legacy client sends
/// exactly one request per call and returns the response verbatim, so
/// a `3xx` from an OP is surfaced to the caller as `HttpResponse`
/// rather than silently re-requested against the `Location` target.
/// This is intentional -- discovery, token, and userinfo requests
/// must not be redirected to an origin the caller did not ask for.
///
/// Idle connections are pooled and kept alive for 90 seconds (the
/// `hyper-util` default) and proactively reaped by a `TokioTimer`
/// background task; a `HyperHttpClient` that only ever talks to one
/// host does not leak that connection past the idle timeout.
#[derive(Debug)]
pub struct HyperHttpClient {
    inner: LegacyClient<Connector, Full<Bytes>>,
}

impl HyperHttpClient {
    /// Builds an HTTPS-only HTTP/1.1 client using native root certificates.
    /// Requests, including reading the body, have a 30-second deadline and
    /// a 2 MiB response body limit. The Tokio runtime must enable time.
    ///
    /// # Errors
    /// Returns [`OidcError::Http`] if the native root certificates cannot be loaded.
    pub fn new() -> Result<Self, OidcError> {
        let https = HttpsConnectorBuilder::new()
            .with_provider_and_native_roots(rustls::crypto::aws_lc_rs::default_provider())
            .map_err(|err| OidcError::Http(format!("failed to load native roots: {err}")))?
            .https_only()
            .enable_http1()
            .build();

        let inner = LegacyClient::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .build(https);

        Ok(Self { inner })
    }
}

impl AsyncHttpClient for HyperHttpClient {
    fn execute(&self, req: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, OidcError>> {
        Box::pin(async move {
            let request = build_request(req)?;
            tokio::time::timeout(REQUEST_TIMEOUT, self.execute_request(request))
                .await
                .map_err(|_| OidcError::Http("HTTP request timed out".into()))?
        })
    }
}

impl HyperHttpClient {
    async fn execute_request(
        &self,
        request: Request<Full<Bytes>>,
    ) -> Result<HttpResponse, OidcError> {
        let response = self
            .inner
            .request(request)
            .await
            .map_err(|err| OidcError::Http(err.to_string()))?;

        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    value.to_str().unwrap_or_default().to_owned(),
                )
            })
            .collect();
        let body = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|err| OidcError::Http(err.to_string()))?
            .to_bytes()
            .to_vec();

        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

/// Converts the runtime-agnostic `HttpRequest` into a hyper `Request`.
/// Header names/values are validated here since `HttpRequest` stores
/// them as plain strings.
fn build_request(req: HttpRequest) -> Result<Request<Full<Bytes>>, OidcError> {
    let method = match req.method {
        HttpMethod::Get => Method::GET,
        HttpMethod::Post => Method::POST,
    };
    let uri: Uri = req
        .url
        .parse()
        .map_err(|err| OidcError::Http(format!("invalid request URL: {err}")))?;
    if uri.scheme() != Some(&Scheme::HTTPS) {
        return Err(OidcError::Http("HTTPS is required".into()));
    }

    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in &req.headers {
        let header_name = HeaderName::try_from(name.as_str())
            .map_err(|err| OidcError::Http(format!("invalid header name {name:?}: {err}")))?;
        let header_value = HeaderValue::try_from(value.as_str())
            .map_err(|err| OidcError::Http(format!("invalid header value for {name:?}: {err}")))?;
        builder = builder.header(header_name, header_value);
    }

    let body = Full::new(Bytes::from(req.body.unwrap_or_default()));
    builder
        .body(body)
        .map_err(|err| OidcError::Http(format!("failed to build request: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_accepts_mixed_case_https_scheme() {
        let request = build_request(HttpRequest {
            method: HttpMethod::Get,
            url: "HtTpS://example.com/path".into(),
            headers: Vec::new(),
            body: None,
        })
        .unwrap();
        assert_eq!(request.uri().scheme(), Some(&Scheme::HTTPS));
    }

    #[tokio::test]
    async fn default_client_rejects_plaintext_http() {
        let client = HyperHttpClient::new().unwrap();
        let request = HttpRequest {
            method: HttpMethod::Get,
            url: "http://127.0.0.1:1".to_owned(),
            headers: Vec::new(),
            body: None,
        };
        let error = client.execute(request).await.unwrap_err();
        assert!(matches!(error, OidcError::Http(message) if message == "HTTPS is required"));
    }
}
