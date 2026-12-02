//! Test-only relying party for the browser interop harness.

use std::convert::Infallible;
use std::env;
use std::error::Error;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, header};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use oidc4rs::client::Client;
use oidc4rs::flow::authorize::{PendingAuthRequest, SessionBinding};
use oidc4rs::transport::hyper_client::HyperHttpClient;
use oidc4rs::transport::kv::{AsyncKvStore as _, InMemoryKvStore};
use oidc4rs::types::{ClientId, ClientSecret, RedirectUrl, Scope, State};

type Body = Full<Bytes>;
type HarnessError = Box<dyn Error + Send + Sync>;

struct RelyingParty {
    client: Arc<Client<HyperHttpClient>>,
    redirect_uri: RedirectUrl,
    pending: InMemoryKvStore,
}

fn browser_session(request: &Request<Incoming>) -> Option<&str> {
    request
        .headers()
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .filter_map(|cookie| cookie.trim().split_once('='))
        .find_map(|(name, value)| (name == "oidc_session" && !value.is_empty()).then_some(value))
}

impl RelyingParty {
    async fn route(&self, request: Request<Incoming>) -> Result<Response<Body>, HarnessError> {
        match (request.method(), request.uri().path()) {
            (&Method::GET, "/health") => Ok(Response::new(Full::from("ready"))),
            (&Method::GET, "/login") => {
                let session_id = browser_session(&request)
                    .map_or_else(|| State::new_random().as_str().to_owned(), str::to_owned);
                let session = SessionBinding::new(&session_id)?;
                let authorization = self
                    .client
                    .authorize(
                        self.redirect_uri.clone(),
                        Scope::new("openid profile email"),
                    )?
                    .pkce_s256()
                    .build();
                let pending = authorization.to_pending(&session);
                if !self
                    .pending
                    .put_if_absent(
                        &pending.storage_key(),
                        serde_json::to_vec(&pending)?,
                        PendingAuthRequest::DEFAULT_TTL,
                    )
                    .await?
                {
                    return Err("state collision".into());
                }
                Ok(Response::builder()
                    .status(StatusCode::FOUND)
                    .header(
                        header::SET_COOKIE,
                        format!("oidc_session={session_id}; Path=/; HttpOnly; SameSite=Lax"),
                    )
                    .header(header::LOCATION, authorization.authorization_url.as_str())
                    .body(Full::default())?)
            }
            (&Method::GET, "/callback") => {
                let session = SessionBinding::new(
                    browser_session(&request).ok_or("missing browser session")?,
                )?;
                let completed = self
                    .client
                    .complete_authorization(
                        request.uri().query().ok_or("missing callback query")?,
                        &session,
                        &self.redirect_uri,
                        &self.pending,
                    )
                    .await?;
                let claims = completed.verify_id_token(&self.client).await?;
                let subject = claims.subject().ok_or("missing verified subject")?;
                let userinfo = self
                    .client
                    .fetch_userinfo(&completed.token_response.access_token, subject)
                    .await?;
                let body = serde_json::json!({
                    "subject": subject,
                    "userinfo_subject": userinfo.sub,
                    "name": userinfo.name,
                    "email": userinfo.email,
                    "email_verified": userinfo.email_verified,
                    "middle_name": userinfo.middle_name,
                });
                Ok(Response::builder()
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::from(serde_json::to_vec(&body)?))?)
            }
            _ => {
                let mut response = Response::new(Full::default());
                *response.status_mut() = StatusCode::NOT_FOUND;
                Ok(response)
            }
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), HarnessError> {
    let client = Client::discover(
        env::var("OIDC_ISSUER")?.parse()?,
        ClientId::new(env::var("OIDC_CLIENT_ID")?)?,
        Some(ClientSecret::new(env::var("OIDC_CLIENT_SECRET")?)?),
        Arc::new(HyperHttpClient::new()?),
    )
    .await?;
    let relying_party = Arc::new(RelyingParty {
        client: Arc::new(client),
        redirect_uri: env::var("OIDC_REDIRECT_URI")?.parse()?,
        pending: InMemoryKvStore::new(),
    });
    let listener = TcpListener::bind("0.0.0.0:8080").await?;
    loop {
        let (stream, _) = listener.accept().await?;
        let relying_party = Arc::clone(&relying_party);
        tokio::spawn(async move {
            let service = service_fn(|request| async {
                let response = relying_party.route(request).await.unwrap_or_else(|error| {
                    eprintln!("Interop RP failed: {error}");
                    let mut response = Response::new(Full::from("Interop RP failed"));
                    *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                    response
                });
                Ok::<_, Infallible>(response)
            });
            if let Err(error) = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
            {
                eprintln!("Interop HTTP connection failed: {error}");
            }
        });
    }
}
