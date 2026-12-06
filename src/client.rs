//! `Client` -- the high-level entry point for an OIDC relying party.

use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime};

use futures_util::lock::Mutex as AsyncMutex;
use jose4rs::jwk::{AsyncHttpsJwks, AsyncJwksFetcher, FetchResponse};

use crate::error::OidcError;
use crate::flow::authorize::PendingAuthRequest;
use crate::flow::authorize::SessionBinding;
use crate::flow::callback::{
    AuthorizationResponse, CallbackError, parse_authorization_response, parse_form_post_response,
};
use crate::flow::token::{
    BuiltTokenRequest, CodeTokenRequest, PrivateKeyJwt, RefreshTokenRequest, TokenAuthMethod,
    revocation_request,
};
use crate::metadata::{CachePolicy, ProviderMetadata};
use crate::token::logout::{LogoutToken, LogoutTokenVerifier, parse_backchannel_logout_request};
use crate::token::response::{IdToken, TokenResponse};
use crate::token::userinfo::{UserInfo, UserInfoVerifier};
use crate::token::verify::{DEFAULT_ALLOWED_ALGS, IdTokenVerifier};
use crate::transport::http::{AsyncHttpClient, BoxFuture, HttpMethod, HttpRequest};
use crate::transport::kv::AsyncKvStore;
use crate::types::{
    AccessToken, ClientId, ClientSecret, IssuerUrl, RedirectUrl, RefreshToken, Scope,
};

/// Default metadata freshness when discovery supplies no cache lifetime.
pub const DEFAULT_METADATA_REFRESH_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Default minimum time a successful discovery response is reused.
pub const DEFAULT_METADATA_MINIMUM_CACHE_DURATION: Duration = Duration::from_secs(60);

/// Default time stale metadata remains usable after an automatic refresh failure.
pub const DEFAULT_METADATA_RETAIN_ON_ERROR: Duration = Duration::from_secs(24 * 60 * 60);

/// Suppresses repeated automatic refresh attempts during a provider outage.
const METADATA_REFRESH_RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// Supplies an opaque secret for one client registration's token requests.
/// Implementations may return a cached secret or obtain a fresh one on demand.
pub trait ClientSecretProvider: Send + Sync {
    /// Returns a secret to use for the next token request.
    ///
    /// # Errors
    /// Returns an error such as [`OidcError::ClientSecretUnavailable`] if the
    /// secret cannot be obtained. Do not include credentials in the error;
    /// the client propagates it to the caller.
    fn client_secret(&self) -> BoxFuture<'_, Result<ClientSecret, OidcError>>;
}

/// Supplies the same secret for every request.
#[derive(Debug, Clone)]
pub struct StaticClientSecretProvider(ClientSecret);

impl StaticClientSecretProvider {
    /// Creates a provider for the supplied secret.
    #[must_use]
    pub const fn new(secret: ClientSecret) -> Self {
        Self(secret)
    }
}

impl ClientSecretProvider for StaticClientSecretProvider {
    fn client_secret(&self) -> BoxFuture<'_, Result<ClientSecret, OidcError>> {
        Box::pin(std::future::ready(Ok(self.0.clone())))
    }
}

/// OIDC relying-party client.
#[allow(clippy::struct_field_names)] // `Client.client_id` is the standard name.
pub struct Client<H: AsyncHttpClient + ?Sized> {
    provider: RwLock<ProviderState>,
    metadata_refresh_lock: AsyncMutex<()>,
    /// Issuer that locates discovery; the metadata issuer may be a tenant template.
    authority: IssuerUrl,
    multi_tenant: bool,
    pub(crate) client_id: ClientId,
    client_secret_provider: Option<Arc<dyn ClientSecretProvider>>,
    private_key_jwt: Option<PrivateKeyJwt>,
    token_auth_method: Option<TokenAuthMethod>,
    id_token_signing_alg: &'static str,
    userinfo_signing_alg: Option<&'static str>,
    clock_skew: Duration,
    distinct_redirect_uri: Option<RedirectUrl>,
    pub(crate) http: Arc<H>,
}

impl<H: AsyncHttpClient + ?Sized + 'static> std::fmt::Debug for Client<H> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Client")
            .field("client_id", &self.client_id)
            .field("token_auth_method", &self.token_auth_method())
            .field("id_token_signing_alg", &self.id_token_signing_alg)
            .field("userinfo_signing_alg", &self.userinfo_signing_alg)
            .finish_non_exhaustive()
    }
}

/// Metadata and keys must change as one snapshot when `jwks_uri` changes.
#[derive(Clone)]
struct ProviderState {
    metadata: Arc<ProviderMetadata>,
    jwks: AsyncHttpsJwks,
    refresh_after: Option<Instant>,
    stale_until: Option<Instant>,
    retry_after: Option<Instant>,
    /// Whether the response policy permits use after freshness expires.
    stale_on_error: bool,
    metadata_refresh_interval: Option<Duration>,
    metadata_minimum_cache_duration: Duration,
    metadata_retain_on_error: Duration,
}

impl ProviderState {
    fn metadata_needs_refresh(&self) -> bool {
        let now = Instant::now();
        self.refresh_after.is_some_and(|deadline| now >= deadline)
            && self.retry_after.is_none_or(|deadline| now >= deadline)
    }
}

/// An unrepresentable deadline is treated as immediately stale.
fn metadata_refresh_deadline(interval: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(interval).unwrap_or(now)
}

fn metadata_stale_deadline(
    refresh_after: Instant,
    stale_on_error: bool,
    retain_on_error: Duration,
) -> Option<Instant> {
    if !stale_on_error || retain_on_error.is_zero() {
        return None;
    }
    refresh_after.checked_add(retain_on_error)
}

/// Converts response freshness policy into monotonic cache deadlines.
fn metadata_cache_deadlines(
    policy: CachePolicy,
    retain_on_error: Duration,
) -> (Option<Instant>, Option<Instant>, bool) {
    match policy {
        CachePolicy::CacheFor {
            lifetime,
            must_revalidate,
        } => {
            let refresh_after = metadata_refresh_deadline(lifetime);
            let stale_until =
                metadata_stale_deadline(refresh_after, !must_revalidate, retain_on_error);
            (Some(refresh_after), stale_until, !must_revalidate)
        }
        CachePolicy::Revalidate | CachePolicy::DoNotStore => (Some(Instant::now()), None, false),
    }
}

impl<H: AsyncHttpClient + ?Sized + 'static> Client<H> {
    /// Performs discovery from `issuer` and returns a fully wired
    /// `Client`. Fetches the initial JWKS through the same cache used
    /// for future refreshes. Provider metadata freshness follows its HTTP
    /// response, with [`DEFAULT_METADATA_REFRESH_INTERVAL`] as the fallback.
    /// Successful responses are reused for at least
    /// [`DEFAULT_METADATA_MINIMUM_CACHE_DURATION`] because OIDC implementations
    /// commonly treat discovery as long-lived configuration. Stale metadata is
    /// refreshed by async client operations or an explicit stale check.
    /// The client retains the transport type `H`. Pass `Arc<H>` to share the
    /// same transport instance across clients.
    ///
    /// # Errors
    /// Propagates discovery errors from [`crate::metadata::discover`] and
    /// returns [`OidcError::Jose`] if the initial JWKS cannot be loaded.
    pub async fn discover(
        issuer: IssuerUrl,
        client_id: ClientId,
        client_secret: Option<ClientSecret>,
        http: Arc<H>,
    ) -> Result<Self, OidcError> {
        Self::discover_with(issuer, false, client_id, client_secret, http).await
    }

    /// Like [`Self::discover`], for a Microsoft Entra ID multi-tenant authority
    /// such as `https://login.microsoftonline.com/common/v2.0` or
    /// `.../organizations/v2.0`.
    ///
    /// These authorities publish the issuer template
    /// `https://login.microsoftonline.com/{tenantid}/v2.0`, and ID tokens are
    /// accepted from any tenant whose issuer matches it with the token's `tid`.
    /// To restrict tenants, verify with a [`Self::verifier`] configured by
    /// [`IdTokenVerifier::with_allowed_tenants`]. For personal Microsoft
    /// accounts only, use [`Self::discover`] with the consumer tenant issuer
    /// `https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0`.
    ///
    /// # Errors
    /// Same as [`Self::discover`].
    pub async fn discover_multi_tenant(
        authority: IssuerUrl,
        client_id: ClientId,
        client_secret: Option<ClientSecret>,
        http: Arc<H>,
    ) -> Result<Self, OidcError> {
        Self::discover_with(authority, true, client_id, client_secret, http).await
    }

    async fn discover_with(
        authority: IssuerUrl,
        multi_tenant: bool,
        client_id: ClientId,
        client_secret: Option<ClientSecret>,
        http: Arc<H>,
    ) -> Result<Self, OidcError> {
        let discovered =
            crate::metadata::discover_with_cache(authority.clone(), http.as_ref(), multi_tenant)
                .await?;
        let (refresh_after, stale_until, stale_on_error) = metadata_cache_deadlines(
            discovered.cache_policy(
                DEFAULT_METADATA_REFRESH_INTERVAL,
                DEFAULT_METADATA_MINIMUM_CACHE_DURATION,
            ),
            DEFAULT_METADATA_RETAIN_ON_ERROR,
        );
        let metadata = discovered.metadata;
        let fetcher: Arc<dyn AsyncJwksFetcher> = Arc::new(HttpJwksFetcher { http: http.clone() });
        let jwks = AsyncHttpsJwks::new(metadata.jwks_uri.as_url().as_str(), fetcher);
        jwks.keys().await?;

        Ok(Self {
            provider: RwLock::new(ProviderState {
                metadata: Arc::new(metadata),
                jwks,
                refresh_after,
                stale_until,
                retry_after: None,
                stale_on_error,
                metadata_refresh_interval: Some(DEFAULT_METADATA_REFRESH_INTERVAL),
                metadata_minimum_cache_duration: DEFAULT_METADATA_MINIMUM_CACHE_DURATION,
                metadata_retain_on_error: DEFAULT_METADATA_RETAIN_ON_ERROR,
            }),
            metadata_refresh_lock: AsyncMutex::new(()),
            authority,
            multi_tenant,
            client_id,
            client_secret_provider: client_secret.map(static_secret_provider),
            private_key_jwt: None,
            token_auth_method: None,
            id_token_signing_alg: "RS256",
            userinfo_signing_alg: None,
            clock_skew: Duration::ZERO,
            distinct_redirect_uri: None,
            http,
        })
    }

    /// Manual construction for tests or for callers that load metadata
    /// via a non-HTTP path. Automatic metadata refresh starts disabled;
    /// callers can enable it with
    /// [`set_metadata_refresh_interval`](Self::set_metadata_refresh_interval).
    /// The caller is responsible for ensuring the JWKS endpoint is reachable;
    /// the key cache will populate on first use.
    ///
    /// # Errors
    /// Propagates metadata validation errors from [`ProviderMetadata::validate`].
    pub fn from_parts(
        metadata: ProviderMetadata,
        client_id: ClientId,
        client_secret: Option<ClientSecret>,
        http: Arc<H>,
    ) -> Result<Self, OidcError> {
        metadata.validate()?;
        let fetcher: Arc<dyn AsyncJwksFetcher> = Arc::new(HttpJwksFetcher { http: http.clone() });
        let jwks = AsyncHttpsJwks::new(metadata.jwks_uri.as_url().as_str(), fetcher);
        let authority = metadata.issuer.clone();

        Ok(Self {
            provider: RwLock::new(ProviderState {
                metadata: Arc::new(metadata),
                jwks,
                refresh_after: None,
                stale_until: None,
                retry_after: None,
                stale_on_error: true,
                metadata_refresh_interval: None,
                metadata_minimum_cache_duration: DEFAULT_METADATA_MINIMUM_CACHE_DURATION,
                metadata_retain_on_error: DEFAULT_METADATA_RETAIN_ON_ERROR,
            }),
            metadata_refresh_lock: AsyncMutex::new(()),
            authority,
            multi_tenant: false,
            client_id,
            client_secret_provider: client_secret.map(static_secret_provider),
            private_key_jwt: None,
            token_auth_method: None,
            id_token_signing_alg: "RS256",
            userinfo_signing_alg: None,
            clock_skew: Duration::ZERO,
            distinct_redirect_uri: None,
            http,
        })
    }

    fn provider(&self) -> ProviderState {
        self.provider
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Returns the latest successfully fetched provider metadata snapshot.
    ///
    /// This accessor performs no I/O. Call
    /// [`refresh_metadata_if_stale`](Self::refresh_metadata_if_stale) before
    /// synchronous operations when they must use a current snapshot.
    pub fn metadata(&self) -> Arc<ProviderMetadata> {
        self.provider
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .metadata
            .clone()
    }

    /// Returns the registered client identifier.
    pub fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    /// Sets the token endpoint authentication method registered for this client.
    /// Code exchange and refresh use this setting, not the provider-wide
    /// discovery list. By default, clients with a secret use
    /// `client_secret_basic` and public clients use `none`.
    ///
    /// Secret-based methods require a client secret, `private_key_jwt` requires
    /// [`with_private_key_jwt`](Self::with_private_key_jwt), and `none` requires
    /// a client configured without credentials.
    ///
    /// # Errors
    /// Returns [`OidcError::InvalidAuthorizationRequest`] if the method does not
    /// match the client's credential configuration.
    pub fn with_token_auth_method(mut self, method: TokenAuthMethod) -> Result<Self, OidcError> {
        let has_secret = self.client_secret_provider.is_some();
        let has_key = self.private_key_jwt.is_some();
        let compatible = match method {
            TokenAuthMethod::ClientSecretBasic | TokenAuthMethod::ClientSecretPost => has_secret,
            TokenAuthMethod::PrivateKeyJwt => has_key,
            TokenAuthMethod::None => !has_secret && !has_key,
        };
        if !compatible {
            return Err(OidcError::InvalidAuthorizationRequest(format!(
                "{} does not match the client's credential configuration",
                method.as_str()
            )));
        }
        self.token_auth_method = Some(method);
        Ok(self)
    }

    /// Configures a secret provider and the token endpoint authentication method
    /// registered for this client. Replaces any previously configured secret or
    /// private key.
    ///
    /// # Errors
    /// Returns [`OidcError::InvalidAuthorizationRequest`] if `method` is not
    /// `client_secret_basic` or `client_secret_post`.
    pub fn with_client_secret_provider(
        mut self,
        method: TokenAuthMethod,
        provider: Arc<dyn ClientSecretProvider>,
    ) -> Result<Self, OidcError> {
        self.client_secret_provider = Some(provider);
        self.private_key_jwt = None;
        self.with_token_auth_method(method)
    }

    /// Authenticates code exchange and refresh with `private_key_jwt`, signing a
    /// fresh client assertion for each request. Replaces any configured secret.
    #[must_use]
    pub fn with_private_key_jwt(mut self, key: PrivateKeyJwt) -> Self {
        self.client_secret_provider = None;
        self.private_key_jwt = Some(key);
        self.token_auth_method = Some(TokenAuthMethod::PrivateKeyJwt);
        self
    }

    fn token_auth_method(&self) -> TokenAuthMethod {
        self.token_auth_method
            .unwrap_or(if self.client_secret_provider.is_some() {
                TokenAuthMethod::ClientSecretBasic
            } else {
                TokenAuthMethod::None
            })
    }

    async fn resolve_client_secret(&self) -> Result<Option<ClientSecret>, OidcError> {
        match &self.client_secret_provider {
            Some(provider) => provider.client_secret().await.map(Some),
            None => Ok(None),
        }
    }

    fn client_assertion(&self, metadata: &ProviderMetadata) -> Result<Option<String>, OidcError> {
        self.private_key_jwt
            .as_ref()
            .map(|key| key.assertion(&self.client_id, metadata))
            .transpose()
    }

    /// Allows clock skew when verifying tokens and accepting future-dated
    /// pending authorization requests. The default is zero; expiration of
    /// pending requests still uses their original TTL.
    #[must_use]
    pub fn with_clock_skew(mut self, clock_skew: Duration) -> Self {
        self.clock_skew = clock_skew;
        self
    }

    /// Allows callbacks without RFC 9207 `iss` on this registered redirect URI.
    /// Configure this only if the URI is exclusive to this issuer across the
    /// application. The callback handler must identify it from trusted routing,
    /// not from the pending request or untrusted request headers. Providers that
    /// advertise RFC 9207 must still send `iss`.
    #[must_use]
    pub fn with_distinct_redirect_uri(mut self, redirect_uri: RedirectUrl) -> Self {
        self.distinct_redirect_uri = Some(redirect_uri);
        self
    }

    /// Returns the JWKS cache used to verify this OP's ID tokens.
    ///
    /// The cache is shared across all ID-token / userinfo / token
    /// verifications performed by this `Client`; callers performing
    /// bearer-access-token verification (or any other JWS check)
    /// against the same OP should pass this same cache to
    /// `jose4rs::jwk::AsyncHttpsJwks::select_unique_verification_key` so
    /// key fetches, `kid` lookups, and `Cache-Control` honoring are
    /// amortized across the process.
    ///
    /// `AsyncHttpsJwks` is cheap to clone and shares its cache internally.
    /// Reacquire this handle after refreshing metadata so a changed
    /// `jwks_uri` is reflected.
    pub fn jwks(&self) -> AsyncHttpsJwks {
        self.provider
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .jwks
            .clone()
    }

    /// Sets fallback freshness for discovery responses without a cache lifetime.
    ///
    /// The current snapshot is rescheduled relative to this call. Subsequent
    /// responses with `Cache-Control: max-age` or `Expires` override this
    /// fallback. The effective interval is also bounded by the configured
    /// metadata minimum cache duration.
    pub fn set_metadata_refresh_interval(&self, interval: Duration) {
        let mut provider = self
            .provider
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        provider.metadata_refresh_interval = Some(interval);
        let refresh_after =
            metadata_refresh_deadline(interval.max(provider.metadata_minimum_cache_duration));
        provider.refresh_after = Some(refresh_after);
        provider.stale_until = metadata_stale_deadline(
            refresh_after,
            provider.stale_on_error,
            provider.metadata_retain_on_error,
        );
        provider.retry_after = None;
    }

    /// Sets the minimum time a successful discovery response is reused.
    ///
    /// This OIDC-specific local policy prevents providers with missing,
    /// ineffective, or strict HTTP freshness directives from causing discovery
    /// on every client operation. A strict directive still disables stale use
    /// after the minimum expires. Forced refreshes bypass the minimum. Set it
    /// to zero so subsequent responses follow HTTP freshness strictly.
    /// Increasing the minimum extends the current snapshot; reducing it applies
    /// after the next successful metadata fetch.
    pub fn set_metadata_minimum_cache_duration(&self, duration: Duration) {
        let mut provider = self
            .provider
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        provider.metadata_minimum_cache_duration = duration;
        provider.retry_after = None;
        if provider.metadata_refresh_interval.is_none() {
            return;
        }

        let minimum_refresh_after = metadata_refresh_deadline(duration);
        if provider
            .refresh_after
            .is_none_or(|refresh_after| refresh_after < minimum_refresh_after)
        {
            provider.refresh_after = Some(minimum_refresh_after);
            provider.stale_until = metadata_stale_deadline(
                minimum_refresh_after,
                provider.stale_on_error,
                provider.metadata_retain_on_error,
            );
        }
    }

    /// Sets how long eligible stale metadata remains usable after an automatic
    /// refresh failure.
    ///
    /// Zero disables stale fallback. Responses requiring revalidation remain
    /// ineligible, and forced refreshes always report failures. The current
    /// snapshot is rescheduled relative to its existing freshness deadline.
    pub fn set_metadata_retain_on_error(&self, duration: Duration) {
        let mut provider = self
            .provider
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        provider.metadata_retain_on_error = duration;
        provider.stale_until = provider.refresh_after.and_then(|refresh_after| {
            metadata_stale_deadline(refresh_after, provider.stale_on_error, duration)
        });
        provider.retry_after = None;
    }

    /// Disables automatic stale checks while retaining explicit refreshes.
    pub fn disable_metadata_refresh(&self) {
        let mut provider = self
            .provider
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        provider.metadata_refresh_interval = None;
        provider.refresh_after = None;
        provider.stale_until = None;
        provider.retry_after = None;
    }

    /// Refreshes provider metadata when its configured interval has elapsed.
    ///
    /// Concurrent stale checks share one refresh. On failure, the last
    /// successful snapshot remains usable for a bounded period unless the
    /// response required revalidation. If the `jwks_uri` changes, the
    /// replacement JWKS cache is populated before the new provider snapshot
    /// becomes visible. The runtime-independent client does not create a
    /// background task; call this before synchronous builders when freshness
    /// is required. Async authorization completion and `UserInfo` operations
    /// call it automatically.
    ///
    /// # Errors
    /// Propagates errors from [`Self::refresh_metadata`] when the cached
    /// snapshot cannot be reused after a failed refresh.
    pub async fn refresh_metadata_if_stale(&self) -> Result<Arc<ProviderMetadata>, OidcError> {
        let provider = self.provider();
        if !provider.metadata_needs_refresh() {
            return Ok(provider.metadata);
        }

        let _guard = self.metadata_refresh_lock.lock().await;
        let provider = self.provider();
        if !provider.metadata_needs_refresh() {
            return Ok(provider.metadata);
        }
        match self.refresh_metadata_from(provider).await {
            Ok(metadata) => Ok(metadata),
            Err(error) => self.metadata_after_refresh_error(error),
        }
    }

    /// Forces an immediate provider metadata refresh and reports any failure.
    ///
    /// # Errors
    /// Propagates discovery errors from [`crate::metadata::discover`] and
    /// returns [`OidcError::Jose`] if a replacement JWKS cannot be loaded.
    pub async fn refresh_metadata(&self) -> Result<Arc<ProviderMetadata>, OidcError> {
        let _guard = self.metadata_refresh_lock.lock().await;
        self.refresh_metadata_from(self.provider()).await
    }

    /// Retains an eligible stale snapshot and defers the next automatic retry.
    fn metadata_after_refresh_error(
        &self,
        error: OidcError,
    ) -> Result<Arc<ProviderMetadata>, OidcError> {
        let now = Instant::now();
        let mut provider = self
            .provider
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(stale_until) = provider.stale_until.filter(|deadline| now < *deadline) else {
            return Err(error);
        };
        let retry_after = now
            .checked_add(METADATA_REFRESH_RETRY_INTERVAL)
            .map_or(stale_until, |deadline| deadline.min(stale_until));
        provider.retry_after = Some(retry_after);
        Ok(provider.metadata.clone())
    }

    /// Fetches a complete replacement before publishing any of it.
    async fn refresh_metadata_from(
        &self,
        current: ProviderState,
    ) -> Result<Arc<ProviderMetadata>, OidcError> {
        let discovered = crate::metadata::discover_with_cache(
            self.authority.clone(),
            self.http.as_ref(),
            self.multi_tenant,
        )
        .await?;
        let jwks = if discovered.metadata.jwks_uri == current.metadata.jwks_uri {
            current.jwks
        } else {
            let fetcher: Arc<dyn AsyncJwksFetcher> = Arc::new(HttpJwksFetcher {
                http: self.http.clone(),
            });
            let jwks = AsyncHttpsJwks::new(discovered.metadata.jwks_uri.as_url().as_str(), fetcher);
            jwks.keys().await?;
            jwks
        };
        let mut provider = self
            .provider
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let metadata_refresh_interval = provider.metadata_refresh_interval;
        let metadata_minimum_cache_duration = provider.metadata_minimum_cache_duration;
        let metadata_retain_on_error = provider.metadata_retain_on_error;
        let cache_policy = discovered.cache_policy(
            metadata_refresh_interval.unwrap_or(DEFAULT_METADATA_REFRESH_INTERVAL),
            metadata_minimum_cache_duration,
        );
        let (policy_refresh_after, policy_stale_until, stale_on_error) =
            metadata_cache_deadlines(cache_policy, metadata_retain_on_error);
        let (refresh_after, stale_until) = if metadata_refresh_interval.is_some() {
            (policy_refresh_after, policy_stale_until)
        } else {
            (None, None)
        };
        let metadata = Arc::new(discovered.metadata);
        *provider = ProviderState {
            metadata: metadata.clone(),
            jwks,
            refresh_after,
            stale_until,
            retry_after: None,
            stale_on_error,
            metadata_refresh_interval,
            metadata_minimum_cache_duration,
            metadata_retain_on_error,
        };
        Ok(metadata)
    }

    /// Completes the OIDC authorization-code flow.
    ///
    /// Inputs:
    /// - `callback_query`: the query (or fragment) string from the
    ///   OP redirect, e.g. `"code=...&state=..."`. Leading `?` / `#`
    ///   are not stripped automatically; pass the part after.
    /// - `session`: the binding derived from the current browser session.
    /// - `callback_uri`: the registered URI of the route that received the
    ///   callback, including any registered query parameters but excluding
    ///   response parameters. Use trusted configuration, not pending state
    ///   or untrusted request headers.
    /// - `kv`: the store where the session-bound pending request was saved.
    ///
    /// For web applications, use an HTTPS callback and bind the pending
    /// request to the browser session that started login (RFC 9700 section
    /// 2.1). For example, use a server-issued session ID carried in a
    /// `Secure`, `HttpOnly`, `SameSite=Lax` cookie for a top-level GET
    /// callback. At login, save the request under [`PendingAuthRequest::storage_key`].
    /// At callback, obtain the session ID independently from the cookie and reject
    /// a missing session. This lookup supports a shared store with atomic `take`.
    ///
    /// Behavior:
    /// 1. Parses the callback.
    /// 2. Atomically consumes the pending request by session and `state`.
    /// 3. Validates the transaction and response issuer through
    ///    [`Self::complete_authorization_from_pending`].
    /// 4. Returns a provider error or exchanges the code and returns the
    ///    [`TokenResponse`] with the consumed transaction.
    ///
    /// RFC 9207 `iss` is required unless [`Self::with_distinct_redirect_uri`]
    /// applies to the callback route.
    ///
    /// The ID-token verification step is *not* performed here. Callers
    /// must call [`CompleteAuthorization::verify_id_token`] (or perform
    /// equivalent verification) before using any returned token or
    /// establishing a logged-in session.
    ///
    /// # Errors
    /// Returns an error if the callback is malformed or its pending request
    /// cannot be found, consumed, or decoded. Propagates errors from
    /// [`Self::complete_authorization_from_pending`].
    pub async fn complete_authorization(
        &self,
        callback_query: &str,
        session: &SessionBinding,
        callback_uri: &RedirectUrl,
        kv: &dyn AsyncKvStore,
    ) -> Result<CompleteAuthorization, OidcError> {
        let response = parse_authorization_response(callback_query)?;
        self.complete_authorization_response(response, session, callback_uri, kv)
            .await
    }

    /// Completes the OIDC authorization-code flow for a `form_post` callback.
    ///
    /// Pass only the raw body of a POST with content type
    /// `application/x-www-form-urlencoded`, after applying a body size limit.
    /// The application must derive `session` independently of the callback
    /// body, using a browser binding that survives the cross-site POST.
    /// A `SameSite=Lax` cookie is not suitable for this callback.
    ///
    /// Uses the same pending-request, callback URI, and issuer checks as
    /// [`Self::complete_authorization`]. Verify the returned ID token with
    /// [`CompleteAuthorization::verify_id_token`] before establishing a session.
    ///
    /// # Errors
    /// Returns errors from [`parse_form_post_response`] or from consuming,
    /// validating, or completing the pending request.
    pub async fn complete_authorization_form_post(
        &self,
        body: &[u8],
        session: &SessionBinding,
        callback_uri: &RedirectUrl,
        kv: &dyn AsyncKvStore,
    ) -> Result<CompleteAuthorization, OidcError> {
        let response = parse_form_post_response(body)?;
        self.complete_authorization_response(response, session, callback_uri, kv)
            .await
    }

    async fn complete_authorization_response(
        &self,
        response: AuthorizationResponse,
        session: &SessionBinding,
        callback_uri: &RedirectUrl,
        kv: &dyn AsyncKvStore,
    ) -> Result<CompleteAuthorization, OidcError> {
        let pending = take_pending_request(kv, session, response.state()).await?;
        self.complete_authorization_from_pending(response, pending, session, callback_uri)
            .await
    }

    /// Completes an authorization-code flow from state the caller has already
    /// consumed atomically.
    ///
    /// Use this entry point when the stored transaction contains application
    /// context needed to select the client, such as a tenant or provider ID.
    /// The caller consumes and decodes its transaction, resolves this client,
    /// then passes the embedded [`PendingAuthRequest`] here. This method still
    /// validates the issuer, client, session, redirect URI, state, and age
    /// before sending the token request. Use the same trusted inputs as
    /// [`Self::complete_authorization`]. RFC 9207 `iss` is required unless
    /// [`Self::with_distinct_redirect_uri`] applies. Selecting the client from
    /// pending transaction state alone does not establish the response issuer.
    ///
    /// # Errors
    /// Returns an error if metadata refresh fails, the callback issuer or state
    /// is invalid, the pending request is expired or dated in the future, or
    /// the provider returned an authorization error. Also returns errors from
    /// resolving the secret, building or sending the token request, or parsing
    /// the token response.
    pub async fn complete_authorization_from_pending(
        &self,
        response: AuthorizationResponse,
        pending: PendingAuthRequest,
        session: &SessionBinding,
        callback_uri: &RedirectUrl,
    ) -> Result<CompleteAuthorization, OidcError> {
        PendingAuthRequest::validate_state(response.state())?;
        let metadata = self.metadata();
        if pending.client_id != self.client_id.as_str()
            || pending.issuer != metadata.issuer.as_str()
        {
            return Err(CallbackError::ClientMismatch.into());
        }
        if !pending.session.matches(session) {
            return Err(CallbackError::SessionMismatch.into());
        }
        if pending.redirect_uri.as_deref() != Some(callback_uri.as_str()) {
            return Err(CallbackError::RedirectUriMismatch.into());
        }
        let callback_state = response.state().to_owned();
        validate_pending_request(&pending, &callback_state, self.clock_skew)?;
        let expected_issuer = metadata.issuer.as_str();
        let response_issuer_missing = response.issuer().is_none();
        match response.issuer() {
            Some(actual) if actual != expected_issuer => {
                return Err(crate::flow::callback::CallbackError::IssuerMismatch {
                    expected: expected_issuer.to_owned(),
                    actual: actual.to_owned(),
                }
                .into());
            }
            None if pending.requires_issuer
                || metadata.authorization_response_iss_parameter_supported
                || self.distinct_redirect_uri.as_ref() != Some(callback_uri) =>
            {
                return Err(crate::flow::callback::CallbackError::Missing("iss").into());
            }
            Some(_) | None => {}
        }

        let code = match response {
            AuthorizationResponse::Success { code, .. } => code,
            AuthorizationResponse::Error {
                error,
                description,
                error_uri,
                iss,
                ..
            } => {
                return Err(CallbackError::ProviderError {
                    error,
                    description,
                    error_uri,
                    state: callback_state,
                    iss,
                }
                .into());
            }
        };

        let metadata = self.refresh_metadata_if_stale().await?;
        if response_issuer_missing && metadata.authorization_response_iss_parameter_supported {
            return Err(CallbackError::Missing("iss").into());
        }
        let mut builder = self.exchange_code_with_metadata(code, &metadata).await?;
        if let Some(uri) = pending.redirect_uri.as_deref() {
            builder = builder.redirect_uri(uri);
        }
        if let Some(verifier) = pending.pkce_verifier.as_deref() {
            builder = builder.pkce_verifier(verifier);
        }
        let built = builder.build()?;
        let token_response = post_token_request(&*self.http, &built).await?;

        Ok(CompleteAuthorization {
            token_response,
            pending,
            callback_state,
        })
    }

    /// Begins an authorization-code token exchange. `code` is the
    /// short-lived authorization code from the OP callback. Resolves the
    /// configured secret or signs a client assertion, without sending a token
    /// request.
    ///
    /// # Errors
    /// Propagates errors from the secret provider or assertion signing. Request
    /// validation occurs in [`CodeTokenRequest::build`].
    pub async fn exchange_code(&self, code: String) -> Result<CodeTokenRequest, OidcError> {
        let metadata = self.metadata();
        self.exchange_code_with_metadata(code, &metadata).await
    }

    async fn exchange_code_with_metadata(
        &self,
        code: String,
        metadata: &ProviderMetadata,
    ) -> Result<CodeTokenRequest, OidcError> {
        let request = CodeTokenRequest::new(
            metadata.token_endpoint.clone(),
            self.client_id().clone(),
            self.resolve_client_secret().await?,
            code,
            Some(self.token_auth_method()),
        );
        Ok(match self.client_assertion(metadata)? {
            Some(assertion) => request.client_assertion(assertion),
            None => request,
        })
    }

    /// Requires signed `UserInfo` using the `userinfo_signed_response_alg`
    /// registered for this client. Only supported asymmetric signing
    /// algorithms can be configured.
    ///
    /// # Errors
    /// Returns [`OidcError::UnsupportedAlgorithm`] if `alg` is not supported.
    pub fn with_userinfo_signing_alg(mut self, alg: &str) -> Result<Self, OidcError> {
        self.userinfo_signing_alg = Some(registered_signing_alg(alg)?);
        Ok(self)
    }

    /// Fetches the OIDC `UserInfo` claims for `access_token` and requires the
    /// returned subject to match the verified ID token's subject.
    ///
    /// By default, accepts JSON or a JWT signed with a supported algorithm
    /// from discovery. If [`with_userinfo_signing_alg`](Self::with_userinfo_signing_alg)
    /// was used, requests and requires a JWT signed with the registered
    /// algorithm. JWT responses are checked for signature, issuer, and audience.
    ///
    /// OIDC Core 1.0 section 5.3. The endpoint URL comes from
    /// `metadata.userinfo_endpoint`.
    ///
    /// # Errors
    /// Returns an error if metadata refresh fails, the endpoint is missing,
    /// the request fails, or the response cannot be parsed or verified according
    /// to the configured response policy. Returns
    /// [`OidcError::UserInfoSubjectMismatch`] if the returned subject differs
    /// from `expected_subject`.
    pub async fn fetch_userinfo(
        &self,
        access_token: &AccessToken,
        expected_subject: &str,
    ) -> Result<UserInfo, OidcError> {
        self.refresh_metadata_if_stale().await?;
        let provider = self.provider();
        let endpoint = provider
            .metadata
            .userinfo_endpoint
            .as_ref()
            .ok_or_else(|| {
                OidcError::InvalidMetadata("provider metadata missing userinfo_endpoint".into())
            })?;
        let accept = if self.userinfo_signing_alg.is_some() {
            "application/jwt"
        } else {
            "application/json, application/jwt;q=0.9"
        };
        let req = HttpRequest {
            method: HttpMethod::Get,
            url: endpoint.as_url().to_string(),
            headers: vec![
                ("Accept".into(), accept.into()),
                (
                    "Authorization".into(),
                    format!("Bearer {}", access_token.as_str()),
                ),
            ],
            body: None,
        };
        let resp = self.http.execute(req).await?;
        if resp.status != 200 {
            return Err(parse_userinfo_error(&resp));
        }
        let content_type = resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map_or("application/json", |(_, v)| v.as_str());
        let is_jwt = content_type_essence_is(content_type, "application/jwt");
        if self.userinfo_signing_alg.is_some() && !is_jwt {
            return Err(OidcError::UnexpectedUserInfoContentType);
        }
        let userinfo = if is_jwt {
            let compact = std::str::from_utf8(&resp.body).map_err(|_| {
                OidcError::InvalidUserInfoJwt(jose4rs::jwt::InvalidJwtError::new(
                    "UserInfo JWT body is not valid UTF-8",
                ))
            })?;
            let verifier = match self.userinfo_signing_alg {
                Some(alg) => UserInfoVerifier::new(
                    provider.metadata.issuer.as_str(),
                    self.client_id.as_str(),
                )
                .with_allowed_algs([alg.to_owned()]),
                None => {
                    UserInfoVerifier::from_metadata(&provider.metadata, self.client_id.as_str())
                }
            }
            .with_clock_skew(self.clock_skew);
            UserInfo::from_signed_jwt(compact, &verifier, &provider.jwks).await?
        } else if content_type_essence_is(content_type, "application/json") {
            UserInfo::from_json(&resp.body)?
        } else {
            return Err(OidcError::UnexpectedUserInfoContentType);
        };
        userinfo.verify_subject(expected_subject)?;
        Ok(userinfo)
    }

    /// Executes a refresh-token grant using the registered client authentication.
    /// The optional scope must be nonempty and a subset of the originally
    /// granted scope. Pass `None` to omit the scope parameter.
    /// Verify any returned ID token with [`IdTokenVerifier::verify_refresh_response`]
    /// before using its claims.
    ///
    /// # Errors
    /// Returns errors from metadata refresh, secret resolution, request building,
    /// the token endpoint, or parsing the token response.
    pub async fn refresh_tokens(
        &self,
        refresh_token: RefreshToken,
        scope: Option<&Scope>,
    ) -> Result<TokenResponse, OidcError> {
        self.refresh_metadata_if_stale().await?;
        let mut request = self.exchange_refresh_token(refresh_token).await?;
        if let Some(scope) = scope {
            request = request.scope(scope.as_str());
        }
        post_token_request(self.http.as_ref(), &request.build()?).await
    }

    /// Revokes a refresh token at the provider's `revocation_endpoint`
    /// (RFC 7009) using the registered client authentication. Providers
    /// typically also revoke access tokens issued from it.
    ///
    /// # Errors
    /// Returns [`OidcError::InvalidMetadata`] if the provider does not advertise
    /// a revocation endpoint, [`OidcError::TokenRevocation`] if it rejects the
    /// request, or errors from metadata refresh, client authentication, or the
    /// transport.
    pub async fn revoke_refresh_token(&self, token: &RefreshToken) -> Result<(), OidcError> {
        self.revoke_token(token.as_str(), "refresh_token").await
    }

    /// Revokes an access token at the provider's `revocation_endpoint`
    /// (RFC 7009). Not every provider supports revoking access tokens.
    ///
    /// # Errors
    /// Same as [`Self::revoke_refresh_token`].
    pub async fn revoke_access_token(&self, token: &AccessToken) -> Result<(), OidcError> {
        self.revoke_token(token.as_str(), "access_token").await
    }

    async fn revoke_token(&self, token: &str, token_type_hint: &str) -> Result<(), OidcError> {
        let metadata = self.refresh_metadata_if_stale().await?;
        let endpoint = metadata.revocation_endpoint.as_ref().ok_or_else(|| {
            OidcError::InvalidMetadata("provider metadata missing revocation_endpoint".into())
        })?;
        let client_secret = self.resolve_client_secret().await?;
        let request = revocation_request(
            endpoint,
            token,
            token_type_hint,
            self.token_auth_method(),
            &self.client_id,
            client_secret.as_ref(),
            self.client_assertion(&metadata)?.as_deref(),
        )?;
        let response = self.http.execute(request).await?;
        if response.status != 200 {
            let (error, error_description) = parse_oauth_error(&response);
            return Err(OidcError::TokenRevocation {
                status: response.status,
                error,
                error_description,
            });
        }
        Ok(())
    }

    /// Begins a refresh-token grant. Resolves the configured secret or signs a
    /// client assertion, without sending a token request. See
    /// [`RefreshTokenRequest`] for customization (scope, auth method).
    /// After sending the request, use
    /// [`IdTokenVerifier::verify_refresh_response`] to verify any returned
    /// ID token against the original authentication before using its claims.
    ///
    /// # Errors
    /// Propagates errors from the secret provider or assertion signing. Request
    /// validation occurs in [`RefreshTokenRequest::build`].
    pub async fn exchange_refresh_token(
        &self,
        refresh_token: RefreshToken,
    ) -> Result<RefreshTokenRequest, OidcError> {
        let metadata = self.metadata();
        let request = RefreshTokenRequest::new(
            metadata.token_endpoint.clone(),
            self.client_id().clone(),
            self.resolve_client_secret().await?,
            refresh_token,
            Some(self.token_auth_method()),
        );
        Ok(match self.client_assertion(&metadata)? {
            Some(assertion) => request.client_assertion(assertion),
            None => request,
        })
    }

    /// Sets the `id_token_signed_response_alg` registered for this client.
    /// The default is `RS256`. Only supported asymmetric signing algorithms
    /// can be configured.
    ///
    /// # Errors
    /// Returns [`OidcError::UnsupportedAlgorithm`] if `alg` is not supported.
    pub fn with_id_token_signing_alg(mut self, alg: &str) -> Result<Self, OidcError> {
        self.id_token_signing_alg = registered_signing_alg(alg)?;
        Ok(self)
    }

    /// Builds a verifier for this client's issuer, audience, and registered
    /// ID-token signing algorithm (or the OIDC default of `RS256`). The
    /// provider-wide discovery list does not broaden this algorithm policy.
    ///
    /// Callers can further narrow or widen the list with
    /// `IdTokenVerifier::allow_alg` /
    /// `IdTokenVerifier::with_allowed_algs` before passing the
    /// verifier to `IdTokenVerifier::verify`.
    pub fn verifier(&self) -> IdTokenVerifier {
        let metadata = self.metadata();
        IdTokenVerifier::new(metadata.issuer.as_str(), self.client_id().as_str())
            .with_allowed_algs([self.id_token_signing_alg.to_owned()])
            .with_clock_skew(self.clock_skew)
    }

    /// Builds a back-channel logout token verifier for this client's issuer,
    /// audience, and registered ID-token signing algorithm.
    pub fn logout_token_verifier(&self) -> LogoutTokenVerifier {
        let metadata = self.metadata();
        LogoutTokenVerifier::new(metadata.issuer.as_str(), self.client_id().as_str())
            .with_allowed_algs([self.id_token_signing_alg.to_owned()])
            .with_clock_skew(self.clock_skew)
    }

    /// Verifies an `OpenID` Connect Back-Channel Logout 1.0 request.
    ///
    /// Pass the raw body of the provider's POST with content type
    /// `application/x-www-form-urlencoded`, after applying a body size limit.
    /// The logout token is checked with [`Self::logout_token_verifier`], and its
    /// issuer and `jti` are recorded in `kv` until it expires so that a replay
    /// is rejected. On success, end the RP sessions that match the token's `sid`
    /// or `sub`, then respond with HTTP 200 and `Cache-Control: no-store`.
    /// Respond with HTTP 400 if the request or token is invalid.
    ///
    /// # Errors
    /// Returns errors from [`parse_backchannel_logout_request`], metadata
    /// refresh, and [`LogoutTokenVerifier::verify`]. Returns
    /// [`OidcError::LogoutTokenReplayed`] for a token that was already accepted,
    /// or [`OidcError::Kv`] if the store fails.
    pub async fn verify_backchannel_logout(
        &self,
        body: &[u8],
        kv: &dyn AsyncKvStore,
    ) -> Result<LogoutToken, OidcError> {
        let raw = parse_backchannel_logout_request(body)?;
        self.refresh_metadata_if_stale().await?;
        let token = self
            .logout_token_verifier()
            .verify(&raw, &self.jwks())
            .await?;
        // Remember the jti for as long as the token could still be accepted.
        let ttl = token
            .expires_at()
            .checked_add(self.clock_skew)
            .and_then(|deadline| deadline.duration_since(SystemTime::now()).ok())
            .unwrap_or_default()
            .max(Duration::from_secs(1));
        if !kv
            .put_if_absent(&token.replay_key(), b"1".to_vec(), ttl)
            .await?
        {
            return Err(OidcError::LogoutTokenReplayed);
        }
        Ok(token)
    }

    /// Begins building an RP-initiated logout URL (OIDC RP-Initiated
    /// Logout 1.0). The returned
    /// [`EndSessionUrlBuilder`](crate::flow::logout::EndSessionUrlBuilder)
    /// accepts the standard parameters (`id_token_hint`,
    /// `post_logout_redirect_uri`, `state`, `client_id`,
    /// `logout_hint`, `ui_locales`).
    ///
    /// `build()` returns the URL plus the `state` value the OP will
    /// echo back (or `None` if neither `state` nor
    /// `post_logout_redirect_uri` were set). Errors if the OP did not
    /// advertise an `end_session_endpoint` in its discovery
    /// document.
    pub fn build_end_session_url(&self) -> crate::flow::logout::EndSessionUrlBuilder<'_, H> {
        crate::flow::logout::EndSessionUrlBuilder::new(self)
    }
}

fn static_secret_provider(secret: ClientSecret) -> Arc<dyn ClientSecretProvider> {
    Arc::new(StaticClientSecretProvider::new(secret))
}

fn registered_signing_alg(alg: &str) -> Result<&'static str, OidcError> {
    DEFAULT_ALLOWED_ALGS
        .iter()
        .copied()
        .find(|supported| *supported == alg)
        .ok_or_else(|| OidcError::UnsupportedAlgorithm(alg.to_owned()))
}

async fn take_pending_request(
    kv: &dyn AsyncKvStore,
    session: &SessionBinding,
    state: &str,
) -> Result<PendingAuthRequest, OidcError> {
    let key = PendingAuthRequest::key_for(session, state)?;
    let raw = kv
        .take(&key)
        .await?
        .ok_or(OidcError::AuthorizationResponse(CallbackError::Missing(
            "state",
        )))?;
    serde_json::from_slice(&raw).map_err(Into::into)
}

fn validate_pending_request(
    pending: &PendingAuthRequest,
    callback_state: &str,
    clock_skew: Duration,
) -> Result<(), OidcError> {
    if !crate::crypto::ct_equals(pending.state.as_bytes(), callback_state.as_bytes()) {
        return Err(CallbackError::StateMismatch.into());
    }
    pending.validate_created_at(std::time::SystemTime::now(), clock_skew)
}

/// Result of [`Client::complete_authorization`].
#[derive(Clone)]
pub struct CompleteAuthorization {
    /// Token endpoint response. The ID token has not been verified yet.
    pub token_response: TokenResponse,
    /// Consumed authorization state used for this exchange.
    pub pending: PendingAuthRequest,
    /// State value received in the callback.
    pub callback_state: String,
}

impl std::fmt::Debug for CompleteAuthorization {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CompleteAuthorization")
            .field("token_response", &self.token_response)
            .field("pending", &self.pending)
            .finish_non_exhaustive()
    }
}

impl CompleteAuthorization {
    /// Parses the `id_token` field of `token_response` into a typed
    /// [`IdToken`] with header + claims. Does not verify the
    /// signature; callers must run an [`IdTokenVerifier`] before trusting claims.
    ///
    /// # Errors
    /// Returns [`OidcError::Jose`] if [`IdToken::parse`] fails.
    pub fn parse_id_token(&self) -> Result<Option<IdToken>, OidcError> {
        let Some(raw) = self.token_response.id_token.as_deref() else {
            return Ok(None);
        };
        let id_token = IdToken::parse(raw)?;
        Ok(Some(id_token))
    }

    /// Verifies the returned ID token using the initiating client's issuer,
    /// registered algorithm, and JWKS. Uses the nonce and `max_age` from the
    /// pending request and the access token from the response.
    ///
    /// # Errors
    /// See [`Self::verify_id_token_with`] for verification errors.
    ///
    /// # Panics
    /// See [`IdTokenVerifier::verify_compact`] for the cryptographic backend
    /// failure case.
    pub async fn verify_id_token<H: AsyncHttpClient + ?Sized + 'static>(
        &self,
        client: &Client<H>,
    ) -> Result<jose4rs::jwt::JwtClaims, OidcError> {
        self.verify_id_token_with(client, &client.verifier()).await
    }

    /// Verifies with a customized [`IdTokenVerifier`] and the initiating
    /// client's JWKS. Start with [`Client::verifier`] to customize policies
    /// such as trusted additional audiences or the allowed `iat` window.
    /// Nonce, `max_age`, and access-token hash checks retain their original inputs.
    ///
    /// # Errors
    /// Returns [`OidcError::IncompatibleIdTokenVerifier`] if the client or
    /// verifier does not match the saved issuer and client ID, or if the
    /// verifier does not pin the client's registered signing algorithm.
    /// Returns [`OidcError::MissingIdToken`] if no ID token was returned.
    /// Propagates verification errors from [`IdTokenVerifier::verify_compact`].
    ///
    /// # Panics
    /// See [`IdTokenVerifier::verify_compact`] for the cryptographic backend
    /// failure case.
    pub async fn verify_id_token_with<H: AsyncHttpClient + ?Sized + 'static>(
        &self,
        client: &Client<H>,
        verifier: &IdTokenVerifier,
    ) -> Result<jose4rs::jwt::JwtClaims, OidcError> {
        if self.pending.issuer != client.metadata().issuer.as_str()
            || self.pending.client_id != client.client_id().as_str()
            || self.pending.issuer != verifier.issuer()
            || self.pending.client_id != verifier.audience()
            || verifier.allowed_algs() != [client.id_token_signing_alg]
        {
            return Err(OidcError::IncompatibleIdTokenVerifier);
        }
        let raw = self
            .token_response
            .id_token()
            .ok_or(OidcError::MissingIdToken)?;
        let ctx = crate::token::verify::VerifyContext {
            access_token: Some(self.token_response.access_token.as_str().to_owned()),
            expected_max_age: self.pending.max_age,
            authorization_started_at: Some(self.pending.created_at),
            ..crate::token::verify::VerifyContext::new(self.pending.nonce.clone())
        };
        verifier.verify_compact(raw, &client.jwks(), &ctx).await
    }
}

/// POSTs a built token request and parses the JSON response.
pub(crate) async fn post_token_request<H: AsyncHttpClient + ?Sized>(
    http: &H,
    built: &BuiltTokenRequest,
) -> Result<TokenResponse, OidcError> {
    let req = HttpRequest {
        method: HttpMethod::Post,
        url: built.http.url.clone(),
        headers: built.http.headers.clone(),
        body: built.http.body.clone(),
    };
    let resp = http.execute(req).await?;
    if resp.status != 200 {
        return Err(parse_token_error(&resp));
    }
    let response: TokenResponse = serde_json::from_slice(&resp.body)?;
    if !response.token_type.eq_ignore_ascii_case("Bearer") {
        return Err(OidcError::UnsupportedTokenType);
    }
    Ok(response)
}

fn parse_token_error(resp: &crate::transport::http::HttpResponse) -> OidcError {
    let (error, error_description) = parse_oauth_error(resp);
    OidcError::TokenEndpoint {
        status: resp.status,
        error,
        error_description,
    }
}

/// Reads an RFC 6749 section 5.2 error body, or `invalid_response`.
fn parse_oauth_error(resp: &crate::transport::http::HttpResponse) -> (String, Option<String>) {
    #[derive(serde::Deserialize)]
    struct ErrBody {
        error: String,
        #[serde(default)]
        error_description: Option<String>,
    }
    match serde_json::from_slice::<ErrBody>(&resp.body) {
        Ok(body) if valid_provider_error_code(&body.error) => (body.error, body.error_description),
        _ => ("invalid_response".into(), None),
    }
}

fn parse_userinfo_error(resp: &crate::transport::http::HttpResponse) -> OidcError {
    #[derive(serde::Deserialize)]
    struct ErrBody {
        error: Option<String>,
        #[serde(default)]
        error_description: Option<String>,
    }

    for (name, value) in &resp.headers {
        if !name.eq_ignore_ascii_case("www-authenticate") {
            continue;
        }
        for challenge in http_auth::ChallengeParser::new(value).map_while(Result::ok) {
            if !challenge.scheme.eq_ignore_ascii_case("bearer") {
                continue;
            }
            let param = |name: &str| {
                challenge.params.iter().find_map(|(key, value)| {
                    key.eq_ignore_ascii_case(name).then(|| value.to_unescaped())
                })
            };
            if let Some(error) = param("error").filter(|error| valid_provider_error_code(error)) {
                return OidcError::UserInfo {
                    status: resp.status,
                    error,
                    error_description: param("error_description"),
                };
            }
        }
    }
    match serde_json::from_slice::<ErrBody>(&resp.body) {
        Ok(body) => OidcError::UserInfo {
            status: resp.status,
            error: body
                .error
                .filter(|error| valid_provider_error_code(error))
                .unwrap_or_else(|| "userinfo_error".into()),
            error_description: body.error_description,
        },
        Err(_) => OidcError::UserInfo {
            status: resp.status,
            error: "invalid_response".into(),
            error_description: None,
        },
    }
}

fn valid_provider_error_code(error: &str) -> bool {
    !error.trim().is_empty() && crate::flow::callback::validate_nqschar("error", error).is_ok()
}

/// Returns true when the MIME essence (the type/subtype, ignoring
/// parameters) of `content_type` matches `essence`. Case-insensitive
/// on the type and subtype; whitespace around `;` is tolerated.
fn content_type_essence_is(content_type: &str, essence: &str) -> bool {
    let (head, _params) = match content_type.split_once(';') {
        Some((h, p)) => (h, p),
        None => (content_type, ""),
    };
    head.trim().eq_ignore_ascii_case(essence)
}

struct HttpJwksFetcher<H: AsyncHttpClient + ?Sized> {
    http: Arc<H>,
}

impl<H: AsyncHttpClient + ?Sized> AsyncJwksFetcher for HttpJwksFetcher<H> {
    fn fetch<'a>(&'a self, url: &'a str) -> jose4rs::jwk::FetchFuture<'a> {
        Box::pin(async move {
            let req = HttpRequest {
                method: HttpMethod::Get,
                url: url.to_owned(),
                headers: vec![("Accept".into(), "application/json".into())],
                body: None,
            };
            let resp = self.http.execute(req).await.map_err(|e| {
                jose4rs::error::JoseError::JwksFetch(format!("jwks fetch failed: {e}"))
            })?;
            if resp.status != 200 {
                return Err(jose4rs::error::JoseError::JwksFetch(format!(
                    "jwks fetch status {}",
                    resp.status
                )));
            }
            let cache_control = crate::metadata::jwks_cache_control(&resp.headers);
            let expires = resp
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("expires"))
                .map(|(_, v)| v.clone());
            let age = resp
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("age"))
                .and_then(|(_, v)| v.trim_ascii().parse().ok())
                .map(std::time::Duration::from_secs);
            let mut response = FetchResponse::new(resp.body);
            response.cache_control = cache_control;
            response.expires = expires;
            response.age = age;
            Ok(response)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::authorize::PendingAuthRequest;
    use crate::metadata::ProviderMetadata;
    use crate::transport::http::{BoxFuture as HttpBoxFuture, HttpMethod, HttpResponse};
    use crate::transport::kv::{AsyncKvStore, BoxFuture as KvBoxFuture, KvError};
    use std::collections::{HashMap, VecDeque};
    use std::sync::Mutex;

    struct MockSecretProvider(Mutex<VecDeque<Result<&'static str, OidcError>>>);

    impl ClientSecretProvider for MockSecretProvider {
        fn client_secret(&self) -> BoxFuture<'_, Result<ClientSecret, OidcError>> {
            Box::pin(async {
                let secret = self
                    .0
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("secret requested")?;
                ClientSecret::new(secret)
            })
        }
    }

    struct MockHttp {
        responses: Mutex<Vec<HttpResponse>>,
        last_request: Mutex<Option<HttpRequest>>,
    }

    impl MockHttp {
        fn new(responses: Vec<HttpResponse>) -> Self {
            Self {
                responses: Mutex::new(responses),
                last_request: Mutex::new(None),
            }
        }
    }

    impl AsyncHttpClient for MockHttp {
        fn execute(&self, req: HttpRequest) -> HttpBoxFuture<'_, Result<HttpResponse, OidcError>> {
            let mut responses = self.responses.lock().unwrap();
            let resp = responses.remove(0);
            *self.last_request.lock().unwrap() = Some(req);
            Box::pin(async move {
                let mut yielded = false;
                std::future::poll_fn(|context| {
                    if yielded {
                        std::task::Poll::Ready(())
                    } else {
                        yielded = true;
                        context.waker().wake_by_ref();
                        std::task::Poll::Pending
                    }
                })
                .await;
                Ok(resp)
            })
        }
    }

    struct MockKv {
        data: Mutex<HashMap<String, Vec<u8>>>,
    }

    impl MockKv {
        fn new() -> Self {
            Self {
                data: Mutex::new(HashMap::new()),
            }
        }

        fn contains(&self, key: &str) -> bool {
            self.data.lock().unwrap().contains_key(key)
        }
    }

    impl AsyncKvStore for MockKv {
        fn put_if_absent(
            &self,
            key: &str,
            value: Vec<u8>,
            _ttl: std::time::Duration,
        ) -> KvBoxFuture<'_, Result<bool, KvError>> {
            let inserted = match self.data.lock().unwrap().entry(key.to_owned()) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(value);
                    true
                }
                std::collections::hash_map::Entry::Occupied(_) => false,
            };
            Box::pin(async move { Ok(inserted) })
        }

        fn take(&self, key: &str) -> KvBoxFuture<'_, Result<Option<Vec<u8>>, KvError>> {
            let value = self.data.lock().unwrap().remove(key);
            Box::pin(async move { Ok(value) })
        }
    }

    fn test_session() -> SessionBinding {
        SessionBinding::new("test-browser").unwrap()
    }

    fn test_redirect() -> RedirectUrl {
        "https://app.example.com/cb".parse().unwrap()
    }

    const TEST_STATE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn provider_metadata() -> ProviderMetadata {
        let json = serde_json::json!({
            "issuer": "https://idp.example.com",
            "authorization_endpoint": "https://idp.example.com/auth",
            "token_endpoint": "https://idp.example.com/token",
            "jwks_uri": "https://idp.example.com/jwks",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        });
        serde_json::from_value(json).unwrap()
    }

    fn provider_metadata_with_userinfo() -> ProviderMetadata {
        let json = serde_json::json!({
            "issuer": "https://idp.example.com",
            "authorization_endpoint": "https://idp.example.com/auth",
            "token_endpoint": "https://idp.example.com/token",
            "userinfo_endpoint": "https://idp.example.com/userinfo",
            "jwks_uri": "https://idp.example.com/jwks",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "userinfo_signing_alg_values_supported": ["RS256"],
        });
        serde_json::from_value(json).unwrap()
    }

    fn discovery_metadata(token_endpoint: &str, jwks_uri: &str) -> serde_json::Value {
        serde_json::json!({
            "issuer": "https://idp.example.com",
            "authorization_endpoint": "https://idp.example.com/auth",
            "token_endpoint": token_endpoint,
            "jwks_uri": jwks_uri,
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        })
    }

    fn json_response(value: &serde_json::Value) -> HttpResponse {
        HttpResponse {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: value.to_string().into_bytes(),
        }
    }

    fn json_response_with_headers(
        value: &serde_json::Value,
        headers: Vec<(String, String)>,
    ) -> HttpResponse {
        let mut response = json_response(value);
        response.headers.extend(headers);
        response
    }

    fn empty_jwks_response() -> HttpResponse {
        HttpResponse {
            status: 200,
            headers: vec![("cache-control".into(), "max-age=3600".into())],
            body: br#"{"keys":[]}"#.to_vec(),
        }
    }

    fn expire_metadata<H: AsyncHttpClient + ?Sized + 'static>(client: &Client<H>) {
        client.set_metadata_minimum_cache_duration(Duration::ZERO);
        client.set_metadata_refresh_interval(Duration::ZERO);
    }

    #[tokio::test]
    async fn discovery_with_shared_transport_populates_jwks_cache() {
        let metadata = discovery_metadata(
            "https://idp.example.com/token",
            "https://idp.example.com/jwks",
        );
        let http = Arc::new(MockHttp::new(vec![
            json_response(&metadata),
            empty_jwks_response(),
        ]));
        let transport: Arc<dyn AsyncHttpClient> = http.clone();

        let client = Client::discover(
            "https://idp.example.com".parse().unwrap(),
            ClientId::new("c").unwrap(),
            None,
            transport,
        )
        .await
        .unwrap();

        assert!(client.jwks().keys().await.unwrap().is_empty());
        assert!(http.responses.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn default_metadata_minimum_cache_duration_throttles_strict_directives() {
        let initial = discovery_metadata(
            "https://idp.example.com/token-v1",
            "https://idp.example.com/jwks",
        );
        let http = Arc::new(MockHttp::new(vec![
            json_response_with_headers(
                &initial,
                vec![("cache-control".into(), "no-cache, no-store".into())],
            ),
            empty_jwks_response(),
        ]));
        let client = Client::discover(
            "https://idp.example.com".parse().unwrap(),
            ClientId::new("c").unwrap(),
            None,
            http.clone(),
        )
        .await
        .unwrap();
        client.set_metadata_refresh_interval(Duration::ZERO);

        let metadata = client.refresh_metadata_if_stale().await.unwrap();

        assert_eq!(
            metadata.token_endpoint.as_url().as_str(),
            "https://idp.example.com/token-v1"
        );
        assert!(http.responses.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn zero_metadata_minimum_cache_duration_honors_no_cache() {
        let initial = discovery_metadata(
            "https://idp.example.com/token-v1",
            "https://idp.example.com/jwks",
        );
        let refreshed = discovery_metadata(
            "https://idp.example.com/token-v2",
            "https://idp.example.com/jwks",
        );
        let http = Arc::new(MockHttp::new(vec![
            json_response(&initial),
            empty_jwks_response(),
            json_response_with_headers(
                &refreshed,
                vec![("cache-control".into(), "no-cache".into())],
            ),
            HttpResponse {
                status: 503,
                headers: vec![],
                body: vec![],
            },
        ]));
        let client = Client::discover(
            "https://idp.example.com".parse().unwrap(),
            ClientId::new("c").unwrap(),
            None,
            http,
        )
        .await
        .unwrap();
        client.set_metadata_minimum_cache_duration(Duration::ZERO);

        client.refresh_metadata().await.unwrap();

        assert!(client.refresh_metadata_if_stale().await.is_err());
        assert_eq!(
            client.metadata().token_endpoint.as_url().as_str(),
            "https://idp.example.com/token-v2"
        );
    }

    #[tokio::test]
    async fn stale_metadata_refresh_reuses_unchanged_jwks_cache() {
        let initial = discovery_metadata(
            "https://idp.example.com/token-v1",
            "https://idp.example.com/jwks",
        );
        let refreshed = discovery_metadata(
            "https://idp.example.com/token-v2",
            "https://idp.example.com/jwks",
        );
        let http = Arc::new(MockHttp::new(vec![
            json_response(&initial),
            empty_jwks_response(),
        ]));
        let client = Client::discover(
            "https://idp.example.com".parse().unwrap(),
            ClientId::new("c").unwrap(),
            None,
            http.clone(),
        )
        .await
        .unwrap();
        let original_jwks = client.jwks();
        expire_metadata(&client);
        http.responses
            .lock()
            .unwrap()
            .push(json_response(&refreshed));

        let metadata = client.refresh_metadata_if_stale().await.unwrap();

        assert_eq!(
            metadata.token_endpoint.as_url().as_str(),
            "https://idp.example.com/token-v2"
        );
        assert!(original_jwks.keys().await.unwrap().is_empty());
        assert!(client.jwks().keys().await.unwrap().is_empty());
        assert!(http.responses.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn concurrent_stale_checks_share_one_metadata_refresh() {
        let initial = discovery_metadata(
            "https://idp.example.com/token-v1",
            "https://idp.example.com/jwks",
        );
        let refreshed = discovery_metadata(
            "https://idp.example.com/token-v2",
            "https://idp.example.com/jwks",
        );
        let http = Arc::new(MockHttp::new(vec![
            json_response(&initial),
            empty_jwks_response(),
            json_response(&refreshed),
        ]));
        let client = Client::discover(
            "https://idp.example.com".parse().unwrap(),
            ClientId::new("c").unwrap(),
            None,
            http.clone(),
        )
        .await
        .unwrap();
        client.set_metadata_refresh_interval(DEFAULT_METADATA_REFRESH_INTERVAL);
        client.provider.write().unwrap().refresh_after = Some(Instant::now());

        let (first, second) = tokio::join!(
            client.refresh_metadata_if_stale(),
            client.refresh_metadata_if_stale(),
        );

        assert_eq!(
            first.unwrap().token_endpoint.as_url().as_str(),
            "https://idp.example.com/token-v2"
        );
        assert_eq!(
            second.unwrap().token_endpoint.as_url().as_str(),
            "https://idp.example.com/token-v2"
        );
        assert!(http.responses.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn metadata_refresh_replaces_changed_jwks_cache() {
        let initial = discovery_metadata(
            "https://idp.example.com/token",
            "https://idp.example.com/jwks-v1",
        );
        let refreshed = discovery_metadata(
            "https://idp.example.com/token",
            "https://idp.example.com/jwks-v2",
        );
        let http = Arc::new(MockHttp::new(vec![
            json_response(&initial),
            empty_jwks_response(),
            json_response(&refreshed),
            empty_jwks_response(),
        ]));
        let client = Client::discover(
            "https://idp.example.com".parse().unwrap(),
            ClientId::new("c").unwrap(),
            None,
            http.clone(),
        )
        .await
        .unwrap();
        expire_metadata(&client);

        client.refresh_metadata_if_stale().await.unwrap();

        assert_eq!(
            client.metadata().jwks_uri.as_url().as_str(),
            "https://idp.example.com/jwks-v2"
        );
        assert_eq!(
            http.last_request.lock().unwrap().as_ref().unwrap().url,
            "https://idp.example.com/jwks-v2"
        );
        assert!(client.jwks().keys().await.unwrap().is_empty());
        assert!(http.responses.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn failed_automatic_metadata_refresh_retains_previous_snapshot() {
        let initial = discovery_metadata(
            "https://idp.example.com/token-v1",
            "https://idp.example.com/jwks",
        );
        let http = Arc::new(MockHttp::new(vec![
            json_response(&initial),
            empty_jwks_response(),
            HttpResponse {
                status: 503,
                headers: vec![],
                body: vec![],
            },
        ]));
        let client = Client::discover(
            "https://idp.example.com".parse().unwrap(),
            ClientId::new("c").unwrap(),
            None,
            http,
        )
        .await
        .unwrap();
        expire_metadata(&client);

        let metadata = client.refresh_metadata_if_stale().await.unwrap();
        assert_eq!(
            metadata.token_endpoint.as_url().as_str(),
            "https://idp.example.com/token-v1"
        );
        assert_eq!(
            client.metadata().token_endpoint.as_url().as_str(),
            "https://idp.example.com/token-v1"
        );
        assert!(client.jwks().keys().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn zero_metadata_retain_on_error_disables_stale_fallback() {
        let initial = discovery_metadata(
            "https://idp.example.com/token-v1",
            "https://idp.example.com/jwks",
        );
        let http = Arc::new(MockHttp::new(vec![
            json_response(&initial),
            empty_jwks_response(),
            HttpResponse {
                status: 503,
                headers: vec![],
                body: vec![],
            },
        ]));
        let client = Client::discover(
            "https://idp.example.com".parse().unwrap(),
            ClientId::new("c").unwrap(),
            None,
            http,
        )
        .await
        .unwrap();
        expire_metadata(&client);
        client.set_metadata_retain_on_error(Duration::ZERO);

        assert!(client.refresh_metadata_if_stale().await.is_err());
        let provider = client.provider.read().unwrap();
        assert_eq!(provider.metadata_retain_on_error, Duration::ZERO);
        assert!(provider.stale_until.is_none());
    }

    #[tokio::test]
    async fn metadata_retain_on_error_survives_successful_refresh() {
        let initial = discovery_metadata(
            "https://idp.example.com/token-v1",
            "https://idp.example.com/jwks",
        );
        let refreshed = discovery_metadata(
            "https://idp.example.com/token-v2",
            "https://idp.example.com/jwks",
        );
        let http = Arc::new(MockHttp::new(vec![
            json_response(&initial),
            empty_jwks_response(),
            json_response(&refreshed),
        ]));
        let client = Client::discover(
            "https://idp.example.com".parse().unwrap(),
            ClientId::new("c").unwrap(),
            None,
            http,
        )
        .await
        .unwrap();
        let retain_on_error = Duration::from_secs(17 * 60);
        client.set_metadata_retain_on_error(retain_on_error);

        client.refresh_metadata().await.unwrap();

        let provider = client.provider.read().unwrap();
        assert_eq!(provider.metadata_retain_on_error, retain_on_error);
        assert_eq!(
            provider
                .stale_until
                .unwrap()
                .duration_since(provider.refresh_after.unwrap()),
            retain_on_error
        );
    }

    #[tokio::test]
    async fn must_revalidate_disables_stale_metadata_fallback() {
        let initial = discovery_metadata(
            "https://idp.example.com/token-v1",
            "https://idp.example.com/jwks",
        );
        let http = Arc::new(MockHttp::new(vec![
            json_response_with_headers(
                &initial,
                vec![("cache-control".into(), "max-age=0, must-revalidate".into())],
            ),
            empty_jwks_response(),
            HttpResponse {
                status: 503,
                headers: vec![],
                body: vec![],
            },
        ]));
        let client = Client::discover(
            "https://idp.example.com".parse().unwrap(),
            ClientId::new("c").unwrap(),
            None,
            http,
        )
        .await
        .unwrap();
        expire_metadata(&client);

        assert!(client.refresh_metadata_if_stale().await.is_err());
        assert_eq!(
            client.metadata().token_endpoint.as_url().as_str(),
            "https://idp.example.com/token-v1"
        );
    }

    #[tokio::test]
    async fn stale_metadata_retry_is_deferred_and_bounded() {
        let initial = discovery_metadata(
            "https://idp.example.com/token-v1",
            "https://idp.example.com/jwks",
        );
        let unavailable = || HttpResponse {
            status: 503,
            headers: vec![],
            body: vec![],
        };
        let http = Arc::new(MockHttp::new(vec![
            json_response(&initial),
            empty_jwks_response(),
            unavailable(),
            unavailable(),
        ]));
        let client = Client::discover(
            "https://idp.example.com".parse().unwrap(),
            ClientId::new("c").unwrap(),
            None,
            http.clone(),
        )
        .await
        .unwrap();
        expire_metadata(&client);
        let original_stale_until = client.provider.read().unwrap().stale_until;

        client.refresh_metadata_if_stale().await.unwrap();
        client.refresh_metadata_if_stale().await.unwrap();

        assert_eq!(
            client.provider.read().unwrap().stale_until,
            original_stale_until
        );
        assert_eq!(http.responses.lock().unwrap().len(), 1);

        {
            let mut provider = client.provider.write().unwrap();
            provider.stale_until = Some(Instant::now());
            provider.retry_after = None;
        }
        assert!(client.refresh_metadata_if_stale().await.is_err());
        assert!(http.responses.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn forced_metadata_refresh_reports_failure() {
        let initial = discovery_metadata(
            "https://idp.example.com/token-v1",
            "https://idp.example.com/jwks",
        );
        let http = Arc::new(MockHttp::new(vec![
            json_response(&initial),
            empty_jwks_response(),
            HttpResponse {
                status: 503,
                headers: vec![],
                body: vec![],
            },
        ]));
        let client = Client::discover(
            "https://idp.example.com".parse().unwrap(),
            ClientId::new("c").unwrap(),
            None,
            http,
        )
        .await
        .unwrap();

        assert!(client.refresh_metadata().await.is_err());
        assert_eq!(
            client.metadata().token_endpoint.as_url().as_str(),
            "https://idp.example.com/token-v1"
        );
    }

    #[tokio::test]
    async fn disabling_metadata_refresh_wins_during_in_flight_refresh() {
        let initial = discovery_metadata(
            "https://idp.example.com/token-v1",
            "https://idp.example.com/jwks",
        );
        let refreshed = discovery_metadata(
            "https://idp.example.com/token-v2",
            "https://idp.example.com/jwks",
        );
        let http = Arc::new(MockHttp::new(vec![
            json_response(&initial),
            empty_jwks_response(),
            json_response_with_headers(
                &refreshed,
                vec![("cache-control".into(), "max-age=0".into())],
            ),
        ]));
        let client = Client::discover(
            "https://idp.example.com".parse().unwrap(),
            ClientId::new("c").unwrap(),
            None,
            http,
        )
        .await
        .unwrap();

        let (refresh, ()) = tokio::join!(
            biased;
            client.refresh_metadata(),
            async { client.disable_metadata_refresh() },
        );

        assert_eq!(
            refresh.unwrap().token_endpoint.as_url().as_str(),
            "https://idp.example.com/token-v2"
        );
        let provider = client.provider.read().unwrap();
        assert!(provider.metadata_refresh_interval.is_none());
        assert!(provider.refresh_after.is_none());
        assert!(!provider.metadata_needs_refresh());
    }

    #[tokio::test]
    async fn setting_metadata_refresh_interval_wins_during_in_flight_refresh() {
        let initial = discovery_metadata(
            "https://idp.example.com/token-v1",
            "https://idp.example.com/jwks",
        );
        let refreshed = discovery_metadata(
            "https://idp.example.com/token-v2",
            "https://idp.example.com/jwks",
        );
        let http = Arc::new(MockHttp::new(vec![
            json_response(&initial),
            empty_jwks_response(),
            json_response(&refreshed),
        ]));
        let client = Client::discover(
            "https://idp.example.com".parse().unwrap(),
            ClientId::new("c").unwrap(),
            None,
            http,
        )
        .await
        .unwrap();
        client.disable_metadata_refresh();
        client.set_metadata_minimum_cache_duration(Duration::ZERO);

        let (refresh, ()) = tokio::join!(
            biased;
            client.refresh_metadata(),
            async { client.set_metadata_refresh_interval(Duration::ZERO) },
        );

        assert_eq!(
            refresh.unwrap().token_endpoint.as_url().as_str(),
            "https://idp.example.com/token-v2"
        );
        let provider = client.provider.read().unwrap();
        assert_eq!(provider.metadata_refresh_interval, Some(Duration::ZERO));
        assert!(provider.metadata_needs_refresh());
    }

    #[tokio::test]
    async fn setting_metadata_minimum_cache_duration_wins_during_in_flight_refresh() {
        let initial = discovery_metadata(
            "https://idp.example.com/token-v1",
            "https://idp.example.com/jwks",
        );
        let refreshed = discovery_metadata(
            "https://idp.example.com/token-v2",
            "https://idp.example.com/jwks",
        );
        let http = Arc::new(MockHttp::new(vec![
            json_response(&initial),
            empty_jwks_response(),
            json_response_with_headers(
                &refreshed,
                vec![("cache-control".into(), "max-age=0".into())],
            ),
        ]));
        let client = Client::discover(
            "https://idp.example.com".parse().unwrap(),
            ClientId::new("c").unwrap(),
            None,
            http,
        )
        .await
        .unwrap();
        let minimum = Duration::from_secs(3600);

        let (refresh, ()) = tokio::join!(
            biased;
            client.refresh_metadata(),
            async { client.set_metadata_minimum_cache_duration(minimum) },
        );

        assert_eq!(
            refresh.unwrap().token_endpoint.as_url().as_str(),
            "https://idp.example.com/token-v2"
        );
        let provider = client.provider.read().unwrap();
        assert_eq!(provider.metadata_minimum_cache_duration, minimum);
        assert!(!provider.metadata_needs_refresh());
    }

    #[tokio::test]
    async fn jwks_fetcher_preserves_repeated_cache_directives_and_age() {
        let http = Arc::new(MockHttp::new(vec![HttpResponse {
            status: 200,
            headers: vec![
                (
                    "Cache-Control".into(),
                    r#"max-age=3600, ext="a, no-store, b""#.into(),
                ),
                ("CACHE-CONTROL".into(), "must-revalidate".into()),
                ("AGE".into(), "\t120 ".into()),
            ],
            body: br#"{"keys":[]}"#.to_vec(),
        }]));
        let fetcher = HttpJwksFetcher { http };

        let response = fetcher.fetch("https://idp.example.com/jwks").await.unwrap();

        assert_eq!(response.age, Some(std::time::Duration::from_secs(120)));
        assert_eq!(
            response.cache_control.as_deref(),
            Some("max-age=3600, must-revalidate")
        );
    }

    #[tokio::test]
    async fn complete_authorization_exchanges_code_and_consumes_pending() {
        let token_resp = serde_json::json!({
            "access_token": "AT-1",
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": "RT-1",
            "id_token": "header.payload.signature",
        })
        .to_string()
        .into_bytes();
        let http = Arc::new(MockHttp::new(vec![HttpResponse {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: token_resp,
        }]));
        let client = Client::from_parts(
            provider_metadata(),
            ClientId::new("my-client").unwrap(),
            Some(ClientSecret::new("secret").unwrap()),
            http.clone(),
        )
        .unwrap();

        let kv = MockKv::new();
        let state = TEST_STATE;
        let pending = PendingAuthRequest {
            issuer: "https://idp.example.com".into(),
            client_id: "my-client".into(),
            session: test_session(),
            requires_issuer: false,
            state: state.to_string(),
            nonce: "nonce-abc".to_string(),
            pkce_verifier: Some("verifier-1234567890".to_string()),
            max_age: None,
            redirect_uri: Some("https://app.example.com/cb".to_string()),
            scopes: vec!["openid".into()],
            created_at: std::time::SystemTime::now(),
        };
        assert!(
            kv.put_if_absent(
                &PendingAuthRequest::key_for(&test_session(), state).unwrap(),
                serde_json::to_vec(&pending).unwrap(),
                PendingAuthRequest::DEFAULT_TTL,
            )
            .await
            .unwrap()
        );

        let query = format!("code=AUTH-CODE&state={state}&iss=https%3A%2F%2Fidp.example.com");
        let result = client
            .complete_authorization(&query, &test_session(), &test_redirect(), &kv)
            .await
            .unwrap();

        // Response parsed.
        assert_eq!(result.token_response.access_token.as_str(), "AT-1");
        assert_eq!(
            result
                .token_response
                .refresh_token
                .as_ref()
                .map(AsRef::as_ref),
            Some("RT-1")
        );
        assert_eq!(result.callback_state, state);
        assert_eq!(result.pending.nonce, "nonce-abc");
        let verifier = client.verifier().allow_alg("RS384");
        assert!(matches!(
            result.verify_id_token_with(&client, &verifier).await,
            Err(OidcError::IncompatibleIdTokenVerifier)
        ));
        let mut without_id_token = result.clone();
        without_id_token.token_response.id_token = None;
        assert!(matches!(
            without_id_token.verify_id_token(&client).await,
            Err(OidcError::MissingIdToken)
        ));

        // Pending entry consumed.
        assert!(!kv.contains(&PendingAuthRequest::key_for(&test_session(), state).unwrap()));

        // Last request was a POST with form body containing grant_type=authorization_code.
        let last = http.last_request.lock().unwrap().clone().unwrap();
        assert_eq!(last.method, HttpMethod::Post);
        let body = String::from_utf8(last.body.unwrap()).unwrap();
        assert!(body.contains("grant_type=authorization_code"));
        assert!(body.contains("code=AUTH-CODE"));
        assert!(body.contains("code_verifier=verifier-1234567890"));
        assert!(body.contains("redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb"));
        // client_secret_basic puts creds in header, not body.
        assert!(last.headers.iter().any(|(k, _)| k == "Authorization"));
    }

    #[tokio::test]
    async fn form_post_completes_only_after_parsing_and_consumes_pending() {
        let http = Arc::new(MockHttp::new(vec![json_response(&serde_json::json!({
            "access_token": "access-token",
            "token_type": "Bearer",
        }))]));
        let redirect = test_redirect();
        let session = test_session();
        let client = Client::from_parts(
            provider_metadata(),
            ClientId::new("my-client").unwrap(),
            Some(ClientSecret::new("secret").unwrap()),
            http.clone(),
        )
        .unwrap();
        let (_, pending) = test_code_callback();
        let key = pending.storage_key();
        let kv = MockKv::new();
        assert!(
            kv.put_if_absent(
                &key,
                serde_json::to_vec(&pending).unwrap(),
                PendingAuthRequest::DEFAULT_TTL,
            )
            .await
            .unwrap()
        );

        let duplicate = format!("code=one&code=two&state={TEST_STATE}");
        assert!(matches!(
            client
                .complete_authorization_form_post(duplicate.as_bytes(), &session, &redirect, &kv)
                .await,
            Err(OidcError::AuthorizationResponse(CallbackError::DuplicateParameter(name))) if name == "code"
        ));
        assert!(kv.contains(&key));
        assert!(http.last_request.lock().unwrap().is_none());

        let body = format!("code=one%2Btwo&state={TEST_STATE}&iss=https%3A%2F%2Fidp.example.com");
        let completed = client
            .complete_authorization_form_post(body.as_bytes(), &session, &redirect, &kv)
            .await
            .unwrap();
        assert_eq!(
            completed.token_response.access_token.as_str(),
            "access-token"
        );
        assert!(!kv.contains(&key));
        let request = http.last_request.lock().unwrap().take().unwrap();
        let form: HashMap<_, _> =
            url::form_urlencoded::parse(request.body.as_deref().unwrap()).collect();
        assert_eq!(form.get("code").map(AsRef::as_ref), Some("one+two"));
    }

    fn test_code_callback() -> (AuthorizationResponse, PendingAuthRequest) {
        let response = AuthorizationResponse::Success {
            code: "AUTH-CODE".into(),
            state: TEST_STATE.into(),
            iss: Some("https://idp.example.com".into()),
        };
        let pending = PendingAuthRequest {
            issuer: "https://idp.example.com".into(),
            client_id: "my-client".into(),
            session: test_session(),
            requires_issuer: false,
            state: TEST_STATE.into(),
            nonce: "nonce".into(),
            pkce_verifier: None,
            max_age: None,
            redirect_uri: Some("https://app.example.com/cb".into()),
            scopes: vec!["openid".into()],
            created_at: std::time::SystemTime::now(),
        };
        (response, pending)
    }

    #[tokio::test]
    async fn registered_post_auth_resolves_a_secret_for_each_grant() {
        let token_resp = serde_json::json!({
            "access_token": "AT-1",
            "token_type": "bEaReR",
            "id_token": "header.payload.signature",
        });
        let http = Arc::new(MockHttp::new(vec![
            json_response(&token_resp),
            json_response(&token_resp),
            json_response(&serde_json::json!({"access_token": "AT-2", "token_type": "DPoP"})),
        ]));
        let mut metadata = provider_metadata();
        metadata.token_endpoint_auth_methods_supported = Some(vec![
            "client_secret_basic".into(),
            "client_secret_post".into(),
        ]);
        let secrets = Arc::new(MockSecretProvider(Mutex::new(
            [Ok("code-secret"), Ok("refresh-secret"), Ok("third-secret")].into(),
        )));
        let client = Client::from_parts(
            metadata,
            ClientId::new("my-client").unwrap(),
            Some(ClientSecret::new("old-secret").unwrap()),
            http.clone(),
        )
        .unwrap()
        .with_client_secret_provider(TokenAuthMethod::ClientSecretPost, secrets.clone())
        .unwrap();
        let (response, pending) = test_code_callback();

        let result = client
            .complete_authorization_from_pending(
                response,
                pending,
                &test_session(),
                &test_redirect(),
            )
            .await
            .unwrap();

        assert_eq!(result.callback_state, TEST_STATE);
        assert_eq!(result.token_response.access_token.as_str(), "AT-1");

        let callback_request = http.last_request.lock().unwrap().take().unwrap();
        let refresh_token = RefreshToken::new("refresh-token").unwrap();
        let refreshed = client
            .refresh_tokens(refresh_token.clone(), Some(&Scope::openid()))
            .await
            .unwrap();
        assert_eq!(refreshed.access_token.as_str(), "AT-1");
        let refresh_request = http.last_request.lock().unwrap().take().unwrap();
        let form: std::collections::HashMap<_, _> =
            url::form_urlencoded::parse(refresh_request.body.as_deref().unwrap()).collect();
        assert_eq!(
            form.get("grant_type").map(AsRef::as_ref),
            Some("refresh_token")
        );
        assert_eq!(
            form.get("refresh_token").map(AsRef::as_ref),
            Some("refresh-token")
        );
        assert_eq!(form.get("scope").map(AsRef::as_ref), Some("openid"));
        assert!(matches!(
            client.refresh_tokens(refresh_token, None).await,
            Err(OidcError::UnsupportedTokenType)
        ));
        assert!(secrets.0.lock().unwrap().is_empty());
        for (request, expected_secret) in [
            (callback_request, "code-secret"),
            (refresh_request, "refresh-secret"),
        ] {
            assert!(
                request
                    .headers
                    .iter()
                    .all(|(name, _)| name != "Authorization")
            );
            let body = request.body.unwrap();
            let form: std::collections::HashMap<_, _> =
                url::form_urlencoded::parse(&body).collect();
            assert_eq!(form.get("client_id").map(AsRef::as_ref), Some("my-client"));
            assert_eq!(
                form.get("client_secret").map(AsRef::as_ref),
                Some(expected_secret)
            );
        }
    }

    #[tokio::test]
    async fn secret_provider_failure_stops_both_grants_before_http() {
        let http = Arc::new(MockHttp::new(vec![]));
        let secrets = Arc::new(MockSecretProvider(Mutex::new(
            [
                Err(OidcError::ClientSecretUnavailable),
                Err(OidcError::ClientSecretUnavailable),
            ]
            .into(),
        )));
        let client = Client::from_parts(
            provider_metadata(),
            ClientId::new("my-client").unwrap(),
            None,
            http.clone(),
        )
        .unwrap()
        .with_client_secret_provider(TokenAuthMethod::ClientSecretPost, secrets.clone())
        .unwrap();

        let (response, pending) = test_code_callback();
        let other_session = SessionBinding::new("other-browser").unwrap();
        let error = client
            .complete_authorization_from_pending(
                response,
                pending,
                &other_session,
                &test_redirect(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            OidcError::AuthorizationResponse(CallbackError::SessionMismatch)
        ));
        assert_eq!(secrets.0.lock().unwrap().len(), 2);

        let (response, pending) = test_code_callback();
        let error = client
            .complete_authorization_from_pending(
                response,
                pending,
                &test_session(),
                &test_redirect(),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, OidcError::ClientSecretUnavailable));

        let error = client
            .refresh_tokens(RefreshToken::new("refresh-token").unwrap(), None)
            .await
            .unwrap_err();
        assert!(matches!(error, OidcError::ClientSecretUnavailable));
        assert!(http.last_request.lock().unwrap().is_none());
        assert!(secrets.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn provider_error_consumes_pending_state() {
        let http = Arc::new(MockHttp::new(vec![]));
        let client = Client::from_parts(
            provider_metadata(),
            ClientId::new("my-client").unwrap(),
            Some(ClientSecret::new("secret").unwrap()),
            http,
        )
        .unwrap();
        let kv = MockKv::new();
        let state = TEST_STATE;
        let key = PendingAuthRequest::key_for(&test_session(), state).unwrap();
        let pending = PendingAuthRequest {
            issuer: "https://idp.example.com".into(),
            client_id: "my-client".into(),
            session: test_session(),
            requires_issuer: false,
            state: state.into(),
            nonce: "nonce".into(),
            pkce_verifier: None,
            max_age: None,
            redirect_uri: Some("https://app.example.com/cb".into()),
            scopes: vec!["openid".into()],
            created_at: std::time::SystemTime::now(),
        };
        assert!(
            kv.put_if_absent(
                &key,
                serde_json::to_vec(&pending).unwrap(),
                PendingAuthRequest::DEFAULT_TTL,
            )
            .await
            .unwrap()
        );

        let error = client
            .complete_authorization(
                "error=access_denied&error_uri=https%3A%2F%2Fop.example.com%2Fdenied&state=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&iss=https%3A%2F%2Fidp.example.com",
                &test_session(),
                &test_redirect(),
                &kv,
            )
            .await
            .unwrap_err();

        assert!(matches!(
            error,
            OidcError::AuthorizationResponse(CallbackError::ProviderError {
                error,
                error_uri: Some(error_uri),
                state,
                iss: Some(iss),
                ..
            }) if error == "access_denied"
                && error_uri == "https://op.example.com/denied"
                && state == TEST_STATE
                && iss == "https://idp.example.com"
        ));
        assert!(!kv.contains(&key));
    }

    #[tokio::test]
    async fn provider_error_rejects_wrong_callback_issuer_after_consuming_state() {
        let http = Arc::new(MockHttp::new(vec![]));
        let mut metadata = provider_metadata();
        metadata.authorization_response_iss_parameter_supported = true;
        let client =
            Client::from_parts(metadata, ClientId::new("my-client").unwrap(), None, http).unwrap();
        let kv = MockKv::new();
        let state = TEST_STATE;
        let key = PendingAuthRequest::key_for(&test_session(), state).unwrap();
        let pending = PendingAuthRequest {
            issuer: "https://idp.example.com".into(),
            client_id: "my-client".into(),
            session: test_session(),
            requires_issuer: false,
            state: state.into(),
            nonce: "nonce".into(),
            pkce_verifier: None,
            max_age: None,
            redirect_uri: Some("https://app.example.com/cb".into()),
            scopes: vec!["openid".into()],
            created_at: std::time::SystemTime::now(),
        };
        assert!(
            kv.put_if_absent(
                &key,
                serde_json::to_vec(&pending).unwrap(),
                PendingAuthRequest::DEFAULT_TTL,
            )
            .await
            .unwrap()
        );

        let error = client
            .complete_authorization(
                "error=access_denied&state=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&iss=https%3A%2F%2Fattacker.example.com",
                &test_session(),
                &test_redirect(),
                &kv,
            )
            .await
            .unwrap_err();

        assert!(matches!(
            error,
            OidcError::AuthorizationResponse(CallbackError::IssuerMismatch { .. })
        ));
        assert!(!kv.contains(&key));
    }

    #[tokio::test]
    async fn provider_error_requires_advertised_callback_issuer_after_consuming_state() {
        let http = Arc::new(MockHttp::new(vec![]));
        let mut metadata = provider_metadata();
        metadata.authorization_response_iss_parameter_supported = true;
        let client =
            Client::from_parts(metadata, ClientId::new("my-client").unwrap(), None, http).unwrap();
        let kv = MockKv::new();
        let state = TEST_STATE;
        let key = PendingAuthRequest::key_for(&test_session(), state).unwrap();
        let pending = PendingAuthRequest {
            issuer: "https://idp.example.com".into(),
            client_id: "my-client".into(),
            session: test_session(),
            requires_issuer: false,
            state: state.into(),
            nonce: "nonce".into(),
            pkce_verifier: None,
            max_age: None,
            redirect_uri: Some("https://app.example.com/cb".into()),
            scopes: vec!["openid".into()],
            created_at: std::time::SystemTime::now(),
        };
        assert!(
            kv.put_if_absent(
                &key,
                serde_json::to_vec(&pending).unwrap(),
                PendingAuthRequest::DEFAULT_TTL,
            )
            .await
            .unwrap()
        );

        let error = client
            .complete_authorization(
                "error=access_denied&state=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                &test_session(),
                &test_redirect(),
                &kv,
            )
            .await
            .unwrap_err();

        assert!(matches!(
            error,
            OidcError::AuthorizationResponse(CallbackError::Missing("iss"))
        ));
        assert!(!kv.contains(&key));
    }

    #[tokio::test]
    async fn concurrent_completion_consumes_pending_once() {
        let token_resp = serde_json::json!({
            "access_token": "AT-1",
            "token_type": "Bearer",
            "id_token": "header.payload.signature",
        })
        .to_string()
        .into_bytes();
        let http = Arc::new(MockHttp::new(vec![HttpResponse {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: token_resp,
        }]));
        let client = Client::from_parts(
            provider_metadata(),
            ClientId::new("my-client").unwrap(),
            Some(ClientSecret::new("secret").unwrap()),
            http,
        )
        .unwrap();
        let kv = MockKv::new();
        let state = TEST_STATE;
        let pending = PendingAuthRequest {
            issuer: "https://idp.example.com".into(),
            client_id: "my-client".into(),
            session: test_session(),
            requires_issuer: false,
            state: state.into(),
            nonce: "nonce".into(),
            pkce_verifier: None,
            max_age: None,
            redirect_uri: Some("https://app.example.com/cb".into()),
            scopes: vec!["openid".into()],
            created_at: std::time::SystemTime::now(),
        };
        assert!(
            kv.put_if_absent(
                &PendingAuthRequest::key_for(&test_session(), state).unwrap(),
                serde_json::to_vec(&pending).unwrap(),
                PendingAuthRequest::DEFAULT_TTL,
            )
            .await
            .unwrap()
        );
        let query = format!("code=AUTH-CODE&state={state}&iss=https%3A%2F%2Fidp.example.com");

        let session = test_session();
        let redirect = test_redirect();
        let (first, second) = futures::join!(
            client.complete_authorization(&query, &session, &redirect, &kv),
            client.complete_authorization(&query, &session, &redirect, &kv),
        );

        assert_eq!(usize::from(first.is_ok()) + usize::from(second.is_ok()), 1);
        assert!(!kv.contains(&PendingAuthRequest::key_for(&test_session(), state).unwrap()));
    }

    fn pending_callback_fixture() -> (Arc<Client<MockHttp>>, PendingAuthRequest) {
        let client = Client::from_parts(
            provider_metadata(),
            ClientId::new("my-client").unwrap(),
            None,
            Arc::new(MockHttp::new(vec![])),
        )
        .unwrap();
        let client = Arc::new(client);
        let pending = client
            .authorize(test_redirect(), crate::types::Scope::openid())
            .unwrap()
            .build()
            .to_pending(&test_session());
        (client, pending)
    }

    #[tokio::test]
    async fn complete_authorization_checks_pending_bindings() {
        let (client, pending) = pending_callback_fixture();
        let session = test_session();
        let other_session = SessionBinding::new("other-browser").unwrap();
        let redirect = test_redirect();
        let other_redirect = "https://app.example.com/other".parse().unwrap();
        let query = format!("code=AUTH-CODE&state={}", pending.state);
        let response = || parse_authorization_response(&query).unwrap();
        let cases = [
            (
                pending.clone(),
                &other_session,
                &redirect,
                CallbackError::SessionMismatch,
            ),
            (
                pending.clone(),
                &session,
                &other_redirect,
                CallbackError::RedirectUriMismatch,
            ),
            (
                PendingAuthRequest {
                    state: TEST_STATE.into(),
                    ..pending.clone()
                },
                &session,
                &redirect,
                CallbackError::StateMismatch,
            ),
            (
                PendingAuthRequest {
                    client_id: "other-client".into(),
                    ..pending.clone()
                },
                &session,
                &redirect,
                CallbackError::ClientMismatch,
            ),
            (
                PendingAuthRequest {
                    issuer: "https://other.example.com".into(),
                    ..pending.clone()
                },
                &session,
                &redirect,
                CallbackError::ClientMismatch,
            ),
            (
                pending.clone(),
                &session,
                &redirect,
                CallbackError::Missing("iss"),
            ),
        ];
        for (request, browser, route, expected) in cases {
            let error = client
                .complete_authorization_from_pending(response(), request, browser, route)
                .await
                .unwrap_err();
            assert_eq!(error.to_string(), OidcError::from(expected).to_string());
        }
    }

    #[tokio::test]
    async fn complete_authorization_scopes_pending_lookup_to_the_browser_session() {
        let (client, pending) = pending_callback_fixture();
        let session = test_session();
        let other_session = SessionBinding::new("other-browser").unwrap();
        let redirect = test_redirect();
        let client = Arc::try_unwrap(client)
            .unwrap()
            .with_distinct_redirect_uri(redirect.clone());
        let kv = MockKv::new();
        let key = pending.storage_key();
        let query = format!("error=access_denied&state={}", pending.state);
        assert!(
            kv.put_if_absent(
                &key,
                serde_json::to_vec(&pending).unwrap(),
                PendingAuthRequest::DEFAULT_TTL,
            )
            .await
            .unwrap()
        );
        assert!(
            client
                .complete_authorization(&query, &other_session, &redirect, &kv)
                .await
                .is_err()
        );
        assert!(kv.contains(&key));
        assert!(matches!(
            client
                .complete_authorization(&query, &session, &redirect, &kv)
                .await,
            Err(OidcError::AuthorizationResponse(
                CallbackError::ProviderError { .. }
            ))
        ));
        assert!(!kv.contains(&key));
    }

    #[tokio::test]
    async fn complete_authorization_rejects_invalid_pending_age() {
        let http = Arc::new(MockHttp::new(vec![]));
        let client = Client::from_parts(
            provider_metadata(),
            ClientId::new("my-client").unwrap(),
            Some(ClientSecret::new("secret").unwrap()),
            http,
        )
        .unwrap();
        let kv = MockKv::new();
        let now = std::time::SystemTime::now();
        let cases = [
            (
                TEST_STATE,
                now - PendingAuthRequest::DEFAULT_TTL - std::time::Duration::from_secs(1),
                OidcError::PendingAuthorizationExpired,
            ),
            (
                TEST_STATE,
                now + std::time::Duration::from_secs(60),
                OidcError::PendingAuthorizationFromFuture,
            ),
        ];

        for (state, created_at, expected) in cases {
            let pending = PendingAuthRequest {
                issuer: "https://idp.example.com".into(),
                client_id: "my-client".into(),
                session: test_session(),
                requires_issuer: false,
                state: state.into(),
                nonce: "nonce".into(),
                pkce_verifier: None,
                max_age: None,
                redirect_uri: Some("https://app.example.com/cb".into()),
                scopes: vec!["openid".into()],
                created_at,
            };
            let key = PendingAuthRequest::key_for(&test_session(), state).unwrap();
            assert!(
                kv.put_if_absent(
                    &key,
                    serde_json::to_vec(&pending).unwrap(),
                    PendingAuthRequest::DEFAULT_TTL,
                )
                .await
                .unwrap()
            );

            let query = format!("code=AUTH-CODE&state={state}&iss=https%3A%2F%2Fidp.example.com");
            let error = client
                .complete_authorization(&query, &test_session(), &test_redirect(), &kv)
                .await
                .unwrap_err();
            assert_eq!(
                std::mem::discriminant(&error),
                std::mem::discriminant(&expected)
            );
            assert!(!kv.contains(&key));
        }
    }

    #[tokio::test]
    async fn complete_authorization_rejects_wrong_callback_issuer() {
        let http = Arc::new(MockHttp::new(vec![]));
        let mut metadata = provider_metadata();
        metadata.authorization_response_iss_parameter_supported = true;
        let client =
            Client::from_parts(metadata, ClientId::new("my-client").unwrap(), None, http).unwrap();
        let kv = MockKv::new();
        let key = PendingAuthRequest::key_for(&test_session(), TEST_STATE).unwrap();
        let pending = PendingAuthRequest {
            issuer: "https://idp.example.com".into(),
            client_id: "my-client".into(),
            session: test_session(),
            requires_issuer: false,
            state: TEST_STATE.into(),
            nonce: "nonce".into(),
            pkce_verifier: None,
            max_age: None,
            redirect_uri: Some("https://app.example.com/cb".into()),
            scopes: vec!["openid".into()],
            created_at: std::time::SystemTime::now(),
        };
        assert!(
            kv.put_if_absent(
                &key,
                serde_json::to_vec(&pending).unwrap(),
                PendingAuthRequest::DEFAULT_TTL,
            )
            .await
            .unwrap()
        );

        let err = client
            .complete_authorization(
                "code=AUTH-CODE&state=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&iss=https%3A%2F%2Fattacker.example.com",
                &test_session(),
                &test_redirect(),
                &kv,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            OidcError::AuthorizationResponse(
                crate::flow::callback::CallbackError::IssuerMismatch { .. }
            )
        ));
        assert!(!kv.contains(&key));
    }

    #[tokio::test]
    async fn complete_authorization_requires_advertised_callback_issuer() {
        let http = Arc::new(MockHttp::new(vec![]));
        let mut metadata = provider_metadata();
        metadata.authorization_response_iss_parameter_supported = true;
        let client =
            Client::from_parts(metadata, ClientId::new("my-client").unwrap(), None, http).unwrap();
        let kv = MockKv::new();
        let key = PendingAuthRequest::key_for(&test_session(), TEST_STATE).unwrap();
        let pending = PendingAuthRequest {
            issuer: "https://idp.example.com".into(),
            client_id: "my-client".into(),
            session: test_session(),
            requires_issuer: false,
            state: TEST_STATE.into(),
            nonce: "nonce".into(),
            pkce_verifier: None,
            max_age: None,
            redirect_uri: Some("https://app.example.com/cb".into()),
            scopes: vec!["openid".into()],
            created_at: std::time::SystemTime::now(),
        };
        assert!(
            kv.put_if_absent(
                &key,
                serde_json::to_vec(&pending).unwrap(),
                PendingAuthRequest::DEFAULT_TTL,
            )
            .await
            .unwrap()
        );

        let err = client
            .complete_authorization(
                "code=AUTH-CODE&state=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                &test_session(),
                &test_redirect(),
                &kv,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            OidcError::AuthorizationResponse(crate::flow::callback::CallbackError::Missing("iss"))
        ));
        assert!(!kv.contains(&key));
    }

    #[tokio::test]
    async fn complete_authorization_errors_on_token_endpoint_failure() {
        let err_body = serde_json::json!({
            "error": "invalid_grant",
            "error_description": "authorization code expired",
        })
        .to_string()
        .into_bytes();
        let http = Arc::new(MockHttp::new(vec![HttpResponse {
            status: 400,
            headers: vec![],
            body: err_body,
        }]));
        let client = Client::from_parts(
            provider_metadata(),
            ClientId::new("my-client").unwrap(),
            Some(ClientSecret::new("secret").unwrap()),
            http,
        )
        .unwrap();
        let kv = MockKv::new();
        let state = TEST_STATE;
        let pending = PendingAuthRequest {
            issuer: "https://idp.example.com".into(),
            client_id: "my-client".into(),
            session: test_session(),
            requires_issuer: false,
            state: state.into(),
            nonce: "n".into(),
            pkce_verifier: None,
            max_age: None,
            redirect_uri: Some("https://app.example.com/cb".into()),
            scopes: vec!["openid".into()],
            created_at: std::time::SystemTime::now(),
        };
        assert!(
            kv.put_if_absent(
                &PendingAuthRequest::key_for(&test_session(), state).unwrap(),
                serde_json::to_vec(&pending).unwrap(),
                PendingAuthRequest::DEFAULT_TTL,
            )
            .await
            .unwrap()
        );

        let query = format!("code=CODE&state={state}&iss=https%3A%2F%2Fidp.example.com");
        let err = client
            .complete_authorization(&query, &test_session(), &test_redirect(), &kv)
            .await
            .unwrap_err();
        match err {
            OidcError::TokenEndpoint {
                status,
                error,
                error_description,
            } => {
                assert_eq!(status, 400);
                assert_eq!(error, "invalid_grant");
                assert_eq!(
                    error_description.as_deref(),
                    Some("authorization code expired")
                );
            }
            other => panic!("expected TokenEndpoint, got {other:?}"),
        }
    }

    #[test]
    fn token_endpoint_error_codes_reject_control_characters() {
        let response = HttpResponse {
            status: 400,
            headers: Vec::new(),
            body: br#"{"error":"invalid_grant\r\nforged log entry"}"#.to_vec(),
        };
        let error = parse_token_error(&response);
        assert_eq!(
            error.to_string(),
            "token endpoint error (status 400): invalid_response"
        );
    }

    #[test]
    fn client_verifier_uses_only_the_registered_id_token_algorithm() {
        let mut metadata = provider_metadata();
        metadata.id_token_signing_alg_values_supported = vec!["RS256".into(), "ES256".into()];
        let client = Client::from_parts(
            metadata,
            ClientId::new("client").unwrap(),
            None,
            Arc::new(MockHttp::new(vec![])),
        )
        .unwrap();

        assert_eq!(client.verifier().allowed_algs(), ["RS256"]);
        let client = client.with_id_token_signing_alg("ES256").unwrap();
        assert_eq!(client.verifier().allowed_algs(), ["ES256"]);
        assert!(matches!(
            client.with_id_token_signing_alg("none"),
            Err(OidcError::UnsupportedAlgorithm(_))
        ));
    }

    #[tokio::test]
    async fn exchange_code_picks_basic_when_secret_present() {
        let http = Arc::new(MockHttp::new(vec![]));
        let client = Client::from_parts(
            provider_metadata(),
            ClientId::new("c").unwrap(),
            Some(ClientSecret::new("s").unwrap()),
            http,
        )
        .unwrap();
        let req = client
            .exchange_code("code".into())
            .await
            .unwrap()
            .redirect_uri("https://app.example.com/cb")
            .pkce_verifier("verifier-1234567890");
        let built = req.build().unwrap();
        assert!(built.http.headers.iter().any(|(k, _)| k == "Authorization"));
    }

    #[tokio::test]
    async fn exchange_code_picks_none_when_discovery_omits_none() {
        let http = Arc::new(MockHttp::new(vec![]));
        let mut metadata = provider_metadata();
        metadata.token_endpoint_auth_methods_supported = Some(vec!["client_secret_basic".into()]);
        let client = Client::from_parts(metadata, ClientId::new("c").unwrap(), None, http).unwrap();
        let req = client
            .exchange_code("code".into())
            .await
            .unwrap()
            .redirect_uri("https://app.example.com/cb")
            .pkce_verifier("verifier-1234567890");
        let built = req.build().unwrap();
        assert!(built.http.headers.iter().all(|(k, _)| k != "Authorization"));
        let body = String::from_utf8(built.http.body.unwrap()).unwrap();
        assert!(body.contains("client_id=c"));
        assert!(body.contains("code_verifier=verifier-1234567890"));
    }

    #[tokio::test]
    async fn fetch_userinfo_parses_unsigned_json() {
        let body = serde_json::json!({
            "sub": "user-1",
            "email": "user@example.com",
            "email_verified": true,
        })
        .to_string()
        .into_bytes();
        let resp = HttpResponse {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: body.clone(),
        };
        let http = Arc::new(MockHttp::new(vec![resp]));
        let client = Client::from_parts(
            provider_metadata_with_userinfo(),
            ClientId::new("c").unwrap(),
            None,
            http,
        )
        .unwrap();
        let access_token = crate::types::AccessToken::new("AT-1").unwrap();
        let info = client
            .fetch_userinfo(&access_token, "user-1")
            .await
            .unwrap();
        assert_eq!(info.sub, "user-1");
        assert_eq!(info.email.as_deref(), Some("user@example.com"));
        assert_eq!(info.email_verified, Some(true));
    }

    #[tokio::test]
    async fn fetch_userinfo_requires_jwt_when_registered_for_signed_responses() {
        let http = Arc::new(MockHttp::new(vec![HttpResponse {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: br#"{"sub":"user-1"}"#.to_vec(),
        }]));
        let client = Client::from_parts(
            provider_metadata_with_userinfo(),
            ClientId::new("client").unwrap(),
            None,
            http.clone(),
        )
        .unwrap()
        .with_userinfo_signing_alg("RS256")
        .unwrap();

        let error = client
            .fetch_userinfo(&AccessToken::new("token").unwrap(), "user-1")
            .await
            .unwrap_err();
        assert!(matches!(error, OidcError::UnexpectedUserInfoContentType));
        let request = http.last_request.lock().unwrap().take().unwrap();
        assert!(request.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("accept") && value == "application/jwt"
        }));
    }

    #[tokio::test]
    async fn fetch_userinfo_sends_bearer_and_accept_header() {
        // Empty response body with status 200 so we can inspect the
        // outgoing request without parsing.
        let resp = HttpResponse {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: b"{\"sub\":\"x\"}".to_vec(),
        };
        let http = Arc::new(MockHttp::new(vec![resp]));
        let client = Client::from_parts(
            provider_metadata_with_userinfo(),
            ClientId::new("c").unwrap(),
            None,
            http.clone(),
        )
        .unwrap();
        let access_token = crate::types::AccessToken::new("AT-7").unwrap();
        client.fetch_userinfo(&access_token, "x").await.unwrap();

        let last = http.last_request.lock().unwrap().clone().unwrap();
        assert_eq!(last.method, HttpMethod::Get);
        assert_eq!(last.url, "https://idp.example.com/userinfo");
        let auth = last
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_str());
        assert_eq!(auth, Some("Bearer AT-7"));
        let accept = last
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("accept"))
            .map(|(_, v)| v.as_str());
        assert_eq!(accept, Some("application/json, application/jwt;q=0.9"));
    }

    #[tokio::test]
    async fn fetch_userinfo_returns_error_when_endpoint_missing() {
        let http = Arc::new(MockHttp::new(vec![]));
        let client =
            Client::from_parts(provider_metadata(), ClientId::new("c").unwrap(), None, http)
                .unwrap();
        let access_token = crate::types::AccessToken::new("AT-1").unwrap();
        let err = client
            .fetch_userinfo(&access_token, "user-1")
            .await
            .unwrap_err();
        assert!(matches!(err, OidcError::InvalidMetadata(_)));
    }

    #[tokio::test]
    async fn fetch_userinfo_maps_non_200_to_userinfo_error() {
        let resp = HttpResponse {
            status: 401,
            headers: vec![("content-type".into(), "application/json".into())],
            body: serde_json::json!({
                "error": "invalid_token",
                "error_description": "access token expired",
            })
            .to_string()
            .into_bytes(),
        };
        let http = Arc::new(MockHttp::new(vec![resp]));
        let client = Client::from_parts(
            provider_metadata_with_userinfo(),
            ClientId::new("c").unwrap(),
            None,
            http,
        )
        .unwrap();
        let access_token = crate::types::AccessToken::new("AT-1").unwrap();
        let err = client
            .fetch_userinfo(&access_token, "user-1")
            .await
            .unwrap_err();
        match err {
            OidcError::UserInfo {
                status,
                error,
                error_description,
            } => {
                assert_eq!(status, 401);
                assert_eq!(error, "invalid_token");
                assert_eq!(error_description.as_deref(), Some("access token expired"));
            }
            other => panic!("expected UserInfo variant, got {other:?}"),
        }
    }

    #[test]
    fn userinfo_bearer_challenge_takes_precedence_over_the_body() {
        let response = HttpResponse {
            status: 403,
            headers: vec![
                ("WWW-Authenticate".into(), r#"Basic realm="example""#.into()),
                ("WWW-Authenticate".into(), r#"Bearer error="""#.into()),
                ("www-authenticate".into(), r#"Negotiate, bEaReR ERROR="insufficient_scope", error_description="scope missing, retry""#.into()),
            ],
            body: br#"{"error":"other_error"}"#.to_vec(),
        };
        assert!(
            matches!(parse_userinfo_error(&response), OidcError::UserInfo {
            status: 403, error, error_description: Some(description),
        } if error == "insufficient_scope" && description == "scope missing, retry")
        );
    }

    #[test]
    fn userinfo_empty_error_codes_fall_back() {
        let mut response = HttpResponse {
            status: 401,
            headers: vec![(
                "WWW-Authenticate".into(),
                r#"Bearer error="", error_description="ignore""#.into(),
            )],
            body: br#"{"error":"invalid_token"}"#.to_vec(),
        };
        assert!(
            matches!(parse_userinfo_error(&response), OidcError::UserInfo {
            error, error_description: None, ..
        } if error == "invalid_token")
        );
        response.body = br#"{"error":"","error_description":"diagnostic"}"#.to_vec();
        assert!(
            matches!(parse_userinfo_error(&response), OidcError::UserInfo {
            error, error_description: Some(description), ..
        } if error == "userinfo_error" && description == "diagnostic")
        );
    }

    #[tokio::test]
    async fn fetch_userinfo_rejects_unexpected_content_type() {
        let resp = HttpResponse {
            status: 200,
            headers: vec![("content-type".into(), "text/html".into())],
            body: b"<html>oops</html>".to_vec(),
        };
        let http = Arc::new(MockHttp::new(vec![resp]));
        let client = Client::from_parts(
            provider_metadata_with_userinfo(),
            ClientId::new("c").unwrap(),
            None,
            http,
        )
        .unwrap();
        let access_token = crate::types::AccessToken::new("AT-1").unwrap();
        let err = client
            .fetch_userinfo(&access_token, "user-1")
            .await
            .unwrap_err();
        assert!(matches!(err, OidcError::UnexpectedUserInfoContentType));
    }

    #[tokio::test]
    async fn fetch_userinfo_rejects_subject_mismatch() {
        let resp = HttpResponse {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: br#"{"sub":"other-user","name":"Mallory"}"#.to_vec(),
        };
        let http = Arc::new(MockHttp::new(vec![resp]));
        let client = Client::from_parts(
            provider_metadata_with_userinfo(),
            ClientId::new("c").unwrap(),
            None,
            http,
        )
        .unwrap();
        let access_token = crate::types::AccessToken::new("AT-1").unwrap();

        let err = client
            .fetch_userinfo(&access_token, "verified-user")
            .await
            .unwrap_err();
        assert!(matches!(err, OidcError::UserInfoSubjectMismatch));
    }

    #[tokio::test]
    async fn jwks_accessor_returns_shared_cache() {
        let http = Arc::new(MockHttp::new(vec![empty_jwks_response()]));
        let client = Client::from_parts(
            provider_metadata(),
            ClientId::new("c").unwrap(),
            None,
            http.clone(),
        )
        .unwrap();
        let first = client.jwks();
        let second = client.jwks();

        assert!(first.keys().await.unwrap().is_empty());
        assert!(second.keys().await.unwrap().is_empty());
        assert!(http.responses.lock().unwrap().is_empty());
        assert_eq!(
            client.metadata().jwks_uri.as_url().as_str(),
            "https://idp.example.com/jwks"
        );
    }

    fn es256_key(kid: &str) -> jose4rs::jwk::JsonWebKey {
        let mut key = jose4rs::jwk::JsonWebKeyGenerator::for_signature(
            jose4rs::jws::AlgorithmIdentifier::EcdsaUsingP256CurveAndSha256,
        )
        .generate()
        .unwrap();
        key.set_key_id(kid);
        key
    }

    #[tokio::test]
    async fn private_key_jwt_signs_each_token_request() {
        let client = Client::from_parts(
            provider_metadata(),
            ClientId::new("my-client").unwrap(),
            Some(ClientSecret::new("secret").unwrap()),
            Arc::new(MockHttp::new(vec![])),
        )
        .unwrap()
        .with_private_key_jwt(PrivateKeyJwt::new(es256_key("client-key"), "ES256").unwrap());

        let code = client
            .exchange_code("code".into())
            .await
            .unwrap()
            .redirect_uri("https://app.example.com/cb")
            .build()
            .unwrap();
        let refresh = client
            .exchange_refresh_token(RefreshToken::new("refresh-token").unwrap())
            .await
            .unwrap()
            .build()
            .unwrap();
        let assertions: Vec<String> = [code, refresh]
            .iter()
            .map(|request| {
                assert!(
                    request
                        .http
                        .headers
                        .iter()
                        .all(|(name, _)| name != "Authorization")
                );
                let form: HashMap<String, String> =
                    url::form_urlencoded::parse(request.http.body.as_deref().unwrap())
                        .into_owned()
                        .collect();
                assert!(!form.contains_key("client_secret"));
                form["client_assertion"].clone()
            })
            .collect();
        assert_ne!(assertions[0], assertions[1]);
    }

    #[test]
    fn token_auth_method_must_match_configured_credentials() {
        let client = |secret: Option<&str>| {
            Client::from_parts(
                provider_metadata(),
                ClientId::new("c").unwrap(),
                secret.map(|secret| ClientSecret::new(secret).unwrap()),
                Arc::new(MockHttp::new(vec![])),
            )
            .unwrap()
        };
        let with_key = || {
            client(None)
                .with_private_key_jwt(PrivateKeyJwt::new(es256_key("key"), "ES256").unwrap())
        };
        assert!(
            client(None)
                .with_token_auth_method(TokenAuthMethod::PrivateKeyJwt)
                .is_err()
        );
        assert!(
            client(Some("secret"))
                .with_token_auth_method(TokenAuthMethod::PrivateKeyJwt)
                .is_err()
        );
        for method in [
            TokenAuthMethod::ClientSecretBasic,
            TokenAuthMethod::ClientSecretPost,
            TokenAuthMethod::None,
        ] {
            assert!(with_key().with_token_auth_method(method).is_err());
        }
        assert!(
            with_key()
                .with_token_auth_method(TokenAuthMethod::PrivateKeyJwt)
                .is_ok()
        );

        let secret = Arc::new(StaticClientSecretProvider::new(
            ClientSecret::new("secret").unwrap(),
        ));
        let client = with_key()
            .with_client_secret_provider(TokenAuthMethod::ClientSecretPost, secret)
            .unwrap();
        assert!(client.private_key_jwt.is_none());
        assert_eq!(
            client.token_auth_method(),
            TokenAuthMethod::ClientSecretPost
        );
    }

    #[tokio::test]
    async fn backchannel_logout_rejects_a_replayed_token() {
        use jose4rs::jwx::{HeaderParameter, JsonWebStructure as _};

        let key = es256_key("logout-key");
        let jwks = jose4rs::jwk::JsonWebKeySet::from_keys(vec![key.clone()])
            .to_json(jose4rs::jwk::OutputControlLevel::PublicOnly);
        let http = Arc::new(MockHttp::new(vec![HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: jwks.into_bytes(),
        }]));
        let client = Client::from_parts(
            provider_metadata(),
            ClientId::new("my-client").unwrap(),
            None,
            http,
        )
        .unwrap()
        .with_id_token_signing_alg("ES256")
        .unwrap();
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut jws = jose4rs::jws::JsonWebSignature::new();
        jws.set_algorithm(jose4rs::jws::AlgorithmIdentifier::EcdsaUsingP256CurveAndSha256);
        jws.set_header(HeaderParameter::KeyId, "logout-key");
        jws.set_header(HeaderParameter::Type, "logout+jwt");
        jws.set_payload(
            serde_json::json!({
                "iss": "https://idp.example.com",
                "aud": "my-client",
                "iat": now,
                "exp": now + 120,
                "jti": "logout-1",
                "sid": "session-1",
                "events": { "http://schemas.openid.net/event/backchannel-logout": {} },
            })
            .to_string(),
        );
        let body = format!("logout_token={}", jws.compact_serialization(&key).unwrap());
        let kv = crate::transport::kv::InMemoryKvStore::new();

        let token = client
            .verify_backchannel_logout(body.as_bytes(), &kv)
            .await
            .unwrap();
        assert_eq!(token.session_id(), Some("session-1"));
        assert!(matches!(
            client.verify_backchannel_logout(body.as_bytes(), &kv).await,
            Err(OidcError::LogoutTokenReplayed)
        ));
        assert!(matches!(
            client
                .verify_backchannel_logout(b"logout_token=", &kv)
                .await,
            Err(OidcError::InvalidLogoutRequest(_))
        ));
    }

    #[tokio::test]
    async fn multi_tenant_discovery_accepts_the_template_and_refreshes_the_authority() {
        let mut metadata = discovery_metadata(
            "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            "https://login.microsoftonline.com/common/discovery/v2.0/keys",
        );
        metadata["issuer"] = serde_json::json!("https://login.microsoftonline.com/{tenantid}/v2.0");
        let authority: IssuerUrl = "https://login.microsoftonline.com/common/v2.0"
            .parse()
            .unwrap();

        let strict = Client::discover(
            authority.clone(),
            ClientId::new("c").unwrap(),
            None,
            Arc::new(MockHttp::new(vec![json_response(&metadata)])),
        )
        .await;
        assert!(matches!(strict, Err(OidcError::InvalidMetadata(_))));

        let http = Arc::new(MockHttp::new(vec![
            json_response(&metadata),
            empty_jwks_response(),
            json_response(&metadata),
        ]));
        let client = Client::discover_multi_tenant(
            authority,
            ClientId::new("c").unwrap(),
            None,
            http.clone(),
        )
        .await
        .unwrap();
        assert_eq!(
            client.verifier().issuer(),
            "https://login.microsoftonline.com/{tenantid}/v2.0"
        );
        client.refresh_metadata().await.unwrap();
        assert_eq!(
            http.last_request.lock().unwrap().as_ref().unwrap().url,
            "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration"
        );
    }

    #[tokio::test]
    async fn revocation_uses_client_authentication_and_reports_errors() {
        let mut metadata = provider_metadata();
        metadata.revocation_endpoint = Some("https://idp.example.com/revoke".parse().unwrap());
        let http = Arc::new(MockHttp::new(vec![
            HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: Vec::new(),
            },
            HttpResponse {
                status: 400,
                headers: Vec::new(),
                body: br#"{"error":"unsupported_token_type"}"#.to_vec(),
            },
        ]));
        let client = Client::from_parts(
            metadata,
            ClientId::new("my-client").unwrap(),
            Some(ClientSecret::new("secret").unwrap()),
            http.clone(),
        )
        .unwrap();

        client
            .revoke_refresh_token(&RefreshToken::new("refresh-token").unwrap())
            .await
            .unwrap();
        let request = http.last_request.lock().unwrap().take().unwrap();
        assert_eq!(request.url, "https://idp.example.com/revoke");
        assert!(
            request
                .headers
                .iter()
                .any(|(name, value)| name == "Authorization" && value.starts_with("Basic "))
        );
        let form: HashMap<String, String> =
            url::form_urlencoded::parse(request.body.as_deref().unwrap())
                .into_owned()
                .collect();
        assert_eq!(form["token"], "refresh-token");
        assert_eq!(form["token_type_hint"], "refresh_token");

        let result = client
            .revoke_access_token(&crate::types::AccessToken::new("access-token").unwrap())
            .await;
        assert!(matches!(
            result,
            Err(OidcError::TokenRevocation { status: 400, ref error, .. })
                if error == "unsupported_token_type"
        ));

        let client = Client::from_parts(
            provider_metadata(),
            ClientId::new("c").unwrap(),
            None,
            Arc::new(MockHttp::new(vec![])),
        )
        .unwrap();
        assert!(matches!(
            client
                .revoke_refresh_token(&RefreshToken::new("refresh-token").unwrap())
                .await,
            Err(OidcError::InvalidMetadata(_))
        ));
    }
}
