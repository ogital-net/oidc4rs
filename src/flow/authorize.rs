//! Authorization-code flow: URL construction and state generation.
//!
//! Constructs an OIDC authorization request URL per OIDC Core 1.0
//! section 3.1.2 and RFC 6749 section 4.1.1. The builder pattern lets
//! callers add optional parameters (PKCE, prompt, `max_age`, `acr_values`,
//! `login_hint`, `ui_locales`, `id_token_hint`, `response_mode`, custom
//! params) without combinatorial method signatures.
//!
//! The companion [`AuthRequestState`] carries the URL plus the
//! `state`, `nonce`, and (optional) PKCE verifier that the relying
//! party must persist across the authorization redirect. See
//! [`AuthRequestState::to_pending`] for the serializable form stored
//! in the second-leg KV.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use url::Url;

use crate::client::Client;
use crate::error::OidcError;
use crate::transport::http::AsyncHttpClient;
use crate::types::{
    AuthPrompt, Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, ResponseMode, Scope, State,
};

/// A binding to an application-managed, unguessable browser session ID.
/// Derive it from the initiating session at login and from the current
/// session at callback. Never derive it from a callback parameter.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct SessionBinding([u8; 32]);

impl fmt::Debug for SessionBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SessionBinding")
            .finish_non_exhaustive()
    }
}

impl SessionBinding {
    /// Hashes a session ID without retaining the original value.
    ///
    /// # Errors
    /// Returns [`OidcError::InvalidAuthorizationRequest`] for an empty ID.
    ///
    /// # Panics
    /// Panics if the cryptographic backend cannot compute SHA-256.
    pub fn new(session_id: &str) -> Result<Self, OidcError> {
        if session_id.is_empty() {
            return Err(OidcError::InvalidAuthorizationRequest(
                "missing browser session ID".into(),
            ));
        }
        Ok(Self(crate::crypto::sha256(session_id.as_bytes())))
    }

    pub(crate) fn matches(&self, other: &Self) -> bool {
        crate::crypto::ct_equals(&self.0, &other.0)
    }

    fn storage_key(&self, state: &str) -> String {
        let digest = base64_simd::URL_SAFE_NO_PAD.encode_to_string(self.0);
        format!("oidc4rs:pending:{digest}:{state}")
    }
}

/// Snapshot of the values a relying party must persist across the
/// authorization redirect.
///
/// `state`, `nonce`, and any PKCE verifier are cryptographically random.
/// Bind this request to a browser session with [`Self::to_pending`] before storing it.
#[derive(Clone)]
pub struct AuthRequestState {
    issuer: String,
    client_id: String,
    requires_issuer: bool,
    /// Correlation value the provider must echo in the callback.
    pub state: State,
    /// Value the provider must bind to the ID token.
    pub nonce: Nonce,
    /// Secret presented at the token endpoint when PKCE is enabled.
    pub pkce_verifier: Option<PkceCodeVerifier>,
    /// Requested maximum authentication age, if set.
    pub max_age: Option<Duration>,
    /// Callback URI supplied in the authorization request.
    pub redirect_uri: RedirectUrl,
    /// Scopes requested from the provider.
    pub scopes: Scope,
    /// Browser destination for the authorization request. Do not log this URL.
    pub authorization_url: Url,
}

impl fmt::Debug for AuthRequestState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthRequestState")
            .field("has_pkce", &self.pkce_verifier.is_some())
            .field("max_age", &self.max_age)
            .finish_non_exhaustive()
    }
}

impl AuthRequestState {
    /// Binds the request to the initiating browser session for storage under
    /// [`PendingAuthRequest::storage_key`] before redirecting the user.
    #[must_use]
    pub fn to_pending(&self, session: &SessionBinding) -> PendingAuthRequest {
        PendingAuthRequest {
            issuer: self.issuer.clone(),
            client_id: self.client_id.clone(),
            session: session.clone(),
            requires_issuer: self.requires_issuer,
            state: self.state.as_str().to_owned(),
            nonce: self.nonce.as_str().to_owned(),
            pkce_verifier: self.pkce_verifier.as_ref().map(|v| v.as_str().to_owned()),
            max_age: self.max_age,
            redirect_uri: Some(self.redirect_uri.as_str().to_owned()),
            scopes: self.scopes.iter().map(str::to_owned).collect(),
            created_at: std::time::SystemTime::now(),
        }
    }
}

/// Serializable form of [`AuthRequestState`] for the second-leg KV.
///
/// The storage key binds the OP's echoed `state` to the browser session.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct PendingAuthRequest {
    pub(crate) issuer: String,
    pub(crate) client_id: String,
    pub(crate) session: SessionBinding,
    pub(crate) requires_issuer: bool,
    /// State value to match against the callback.
    pub state: String,
    /// Expected nonce in the ID token.
    pub nonce: String,
    /// PKCE verifier to send to the token endpoint, if PKCE was used.
    pub pkce_verifier: Option<String>,
    /// Maximum authentication age requested, if any.
    #[serde(default)]
    pub max_age: Option<Duration>,
    /// Exact redirect URI to send again during code exchange.
    pub redirect_uri: Option<String>,
    /// Individual scopes sent in the authorization request.
    pub scopes: Vec<String>,
    /// Time the pending request was prepared for storage.
    pub created_at: std::time::SystemTime,
}

impl fmt::Debug for PendingAuthRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingAuthRequest")
            .field("has_pkce", &self.pkce_verifier.is_some())
            .field("max_age", &self.max_age)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

impl PendingAuthRequest {
    /// Maximum age accepted when completing an authorization request.
    pub const DEFAULT_TTL: Duration = Duration::from_secs(10 * 60);

    /// Returns the storage key for this session-bound transaction.
    #[must_use]
    pub fn storage_key(&self) -> String {
        self.session.storage_key(&self.state)
    }

    /// Returns the lookup key from the current browser session and callback state.
    ///
    /// # Errors
    /// Returns an error if `state` is not a canonical 32-byte base64url value.
    pub fn key_for(session: &SessionBinding, state: &str) -> Result<String, OidcError> {
        Self::validate_state(state)?;
        Ok(session.storage_key(state))
    }

    pub(crate) fn validate_state(state: &str) -> Result<(), OidcError> {
        if state.len() != 43 || base64_simd::URL_SAFE_NO_PAD.decode_to_vec(state).is_err() {
            return Err(super::callback::CallbackError::InvalidParameter("state").into());
        }
        Ok(())
    }

    pub(crate) fn validate_created_at(
        &self,
        now: SystemTime,
        clock_skew: Duration,
    ) -> Result<(), OidcError> {
        match now.duration_since(self.created_at) {
            Ok(age) if age > Self::DEFAULT_TTL => Err(OidcError::PendingAuthorizationExpired),
            Err(error) if error.duration() > clock_skew => {
                Err(OidcError::PendingAuthorizationFromFuture)
            }
            _ => Ok(()),
        }
    }
}

/// Builder for an OIDC authorization request URL.
///
/// Constructed via [`Client::authorize`]. Every standard OIDC
/// authorization request parameter is reachable through a typed
/// method; non-standard parameters use [`extra_param`](Self::extra_param).
pub struct AuthorizeUrlBuilder<H: AsyncHttpClient + ?Sized> {
    client: Arc<Client<H>>,
    issuer: String,
    requires_issuer: bool,
    url: Url,
    state: State,
    nonce: Nonce,
    pkce_verifier: Option<PkceCodeVerifier>,
    pkce_challenge: Option<PkceCodeChallenge>,
    response_mode: Option<ResponseMode>,
    prompts: Vec<AuthPrompt>,
    max_age: Option<Duration>,
    id_token_hint: Option<String>,
    extra: Vec<(String, String)>,
    redirect_uri: RedirectUrl,
    scopes: Scope,
}

impl<H: AsyncHttpClient + ?Sized> fmt::Debug for AuthorizeUrlBuilder<H> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorizeUrlBuilder")
            .field("response_mode", &self.response_mode)
            .field("prompts", &self.prompts)
            .field("max_age", &self.max_age)
            .finish_non_exhaustive()
    }
}

impl<H: AsyncHttpClient + ?Sized + 'static> AuthorizeUrlBuilder<H> {
    /// Constructs a builder pre-populated with the required parameters
    /// (`response_type`, `client_id`, `redirect_uri`, `scope`).
    /// `state` and `nonce` are randomized and applied in [`build`].
    ///
    /// `scope` must include `openid` per OIDC Core 1.0 section 3.1.2.
    pub(crate) fn new(
        client: Arc<Client<H>>,
        redirect_uri: RedirectUrl,
        scope: Scope,
    ) -> Result<Self, OidcError> {
        if !scope.iter().any(|s| s == "openid") {
            return Err(OidcError::InvalidAuthorizationRequest(
                "scope must include `openid` per OIDC Core 1.0 section 3.1.2".into(),
            ));
        }

        let metadata = client.metadata();
        let mut url = metadata.authorization_endpoint.as_url().clone();
        if super::has_invalid_endpoint_query(&url, is_managed_parameter) {
            return Err(OidcError::InvalidAuthorizationRequest(
                "authorization endpoint query contains empty, reserved, or repeated keys".into(),
            ));
        }
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("response_type", "code");
            q.append_pair("client_id", client.client_id().as_str());
            q.append_pair("redirect_uri", redirect_uri.as_str());
            q.append_pair("scope", scope.as_str());
        }

        let verifier = PkceCodeVerifier::new_random();
        let challenge = PkceCodeChallenge::s256_from_verifier(&verifier);

        Ok(Self {
            client,
            issuer: metadata.issuer.as_str().to_owned(),
            requires_issuer: metadata.authorization_response_iss_parameter_supported,
            url,
            state: State::new_random(),
            nonce: Nonce::new_random(),
            pkce_verifier: Some(verifier),
            pkce_challenge: Some(challenge),
            response_mode: None,
            prompts: Vec::new(),
            max_age: None,
            id_token_hint: None,
            extra: Vec::new(),
            redirect_uri,
            scopes: scope,
        })
    }

    /// Sets `state` to a caller-supplied value instead of a fresh
    /// random one. Test-only escape hatch; production code should
    /// rely on the default random generation.
    #[cfg(test)]
    #[must_use]
    pub fn state_for_testing(mut self, state: State) -> Self {
        self.state = state;
        self
    }

    /// Regenerates the PKCE verifier and its S256 challenge. The builder
    /// already uses S256 by default for all clients.
    ///
    /// # Panics
    /// Panics if the cryptographic backend cannot generate a verifier or
    /// compute its challenge.
    #[must_use]
    pub fn pkce_s256(mut self) -> Self {
        let verifier = PkceCodeVerifier::new_random();
        let challenge = PkceCodeChallenge::s256_from_verifier(&verifier);
        self.pkce_verifier = Some(verifier);
        self.pkce_challenge = Some(challenge);
        self
    }

    /// Sets a single value for the `prompt` parameter.
    #[must_use]
    pub fn prompt(mut self, prompt: AuthPrompt) -> Self {
        self.prompts = vec![prompt];
        self
    }

    /// Replaces the prompt values. An empty list omits the parameter.
    ///
    /// # Errors
    /// Returns [`OidcError::InvalidAuthorizationRequest`] if `none` is combined
    /// with another prompt value.
    pub fn prompts(
        mut self,
        prompts: impl IntoIterator<Item = AuthPrompt>,
    ) -> Result<Self, OidcError> {
        self.prompts.clear();
        for prompt in prompts {
            if !self.prompts.contains(&prompt) {
                self.prompts.push(prompt);
            }
        }
        if self.prompts.len() > 1 && self.prompts.contains(&AuthPrompt::None) {
            return Err(OidcError::InvalidAuthorizationRequest(
                "prompt none cannot be combined with any other prompt".into(),
            ));
        }
        Ok(self)
    }

    /// Sets the `max_age` parameter (seconds since the user's last
    /// authentication). Sub-second precision is discarded. A resulting
    /// value of zero means "force re-authentication".
    #[must_use]
    pub fn max_age(mut self, max_age: Duration) -> Self {
        self.max_age = Some(Duration::from_secs(max_age.as_secs()));
        self
    }

    /// Requests space-separated Authentication Context Class References in
    /// preference order. This does not require the provider to honor them.
    /// For step-up authentication, use a verifier configured with
    /// [`IdTokenVerifier::with_required_acr_values`](crate::token::verify::IdTokenVerifier::with_required_acr_values).
    #[must_use]
    pub fn acr_values(mut self, acr_values: impl Into<String>) -> Self {
        self.set_parameter("acr_values".into(), acr_values.into());
        self
    }

    /// Sets the `login_hint` parameter.
    #[must_use]
    pub fn login_hint(mut self, login_hint: impl Into<String>) -> Self {
        self.set_parameter("login_hint".into(), login_hint.into());
        self
    }

    /// Sets the `ui_locales` parameter (space-separated BCP47 tags).
    #[must_use]
    pub fn ui_locales(mut self, ui_locales: impl Into<String>) -> Self {
        self.set_parameter("ui_locales".into(), ui_locales.into());
        self
    }

    /// Sets the `id_token_hint` parameter (a previously-issued ID
    /// token, used for re-authentication).
    #[must_use]
    pub fn id_token_hint(mut self, id_token_hint: impl Into<String>) -> Self {
        self.id_token_hint = Some(id_token_hint.into());
        self
    }

    /// Sets the `response_mode` parameter. OIDC auto-detects `query`
    /// for `response_type=code`; explicit override is needed only for
    /// `form_post` or to force `fragment`.
    #[must_use]
    pub fn response_mode(mut self, response_mode: ResponseMode) -> Self {
        self.response_mode = Some(response_mode);
        self
    }

    /// Sets an OP-specific parameter, replacing an earlier value for the same key.
    ///
    /// # Errors
    /// Returns [`OidcError::InvalidAuthorizationRequest`] for an empty key,
    /// a reserved key, or a key already in the provider endpoint query.
    pub fn extra_param(
        mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<Self, OidcError> {
        let key = key.into();
        if key.is_empty()
            || is_managed_parameter(&key)
            || self.url.query_pairs().any(|(name, _)| name == key)
        {
            return Err(OidcError::InvalidAuthorizationRequest(
                "custom parameter is empty, reserved, or already present in the endpoint".into(),
            ));
        }
        self.set_parameter(key, value.into());
        Ok(self)
    }

    fn set_parameter(&mut self, key: String, value: String) {
        if let Some((_, current)) = self.extra.iter_mut().find(|(name, _)| name == &key) {
            *current = value;
        } else {
            self.extra.push((key, value));
        }
    }

    /// Returns the relying party's [`Client`] handle so callers can
    /// chain follow-up operations after the callback.
    #[allow(dead_code)]
    pub(crate) fn client(&self) -> &Client<H> {
        &self.client
    }

    /// Finishes building and returns the persisted state plus the
    /// authorization URL to redirect the user to.
    #[must_use]
    pub fn build(self) -> AuthRequestState {
        let mut url = self.url;

        {
            let mut q = url.query_pairs_mut();
            q.append_pair("state", self.state.as_str());
            q.append_pair("nonce", self.nonce.as_str());

            if let Some(challenge) = &self.pkce_challenge {
                q.append_pair("code_challenge", challenge.as_str());
                q.append_pair("code_challenge_method", "S256");
            }
            if let Some(mode) = self.response_mode {
                q.append_pair("response_mode", mode.as_str());
            }
            if !self.prompts.is_empty() {
                let prompt = self
                    .prompts
                    .iter()
                    .map(AuthPrompt::as_str)
                    .collect::<Vec<_>>()
                    .join(" ");
                q.append_pair("prompt", &prompt);
            }
            if let Some(max_age) = self.max_age {
                // `as_secs` returns u64; OIDC's `max_age` is an
                // unconstrained JSON Number per RFC 8259. Callers
                // that need to bound it must clamp upstream.
                q.append_pair("max_age", &max_age.as_secs().to_string());
            }
            if let Some(hint) = &self.id_token_hint {
                q.append_pair("id_token_hint", hint);
            }
            for (k, v) in &self.extra {
                q.append_pair(k, v);
            }
        }

        AuthRequestState {
            issuer: self.issuer,
            client_id: self.client.client_id().as_str().to_owned(),
            requires_issuer: self.requires_issuer,
            state: self.state,
            nonce: self.nonce,
            pkce_verifier: self.pkce_verifier,
            max_age: self.max_age,
            redirect_uri: self.redirect_uri,
            scopes: self.scopes,
            authorization_url: url,
        }
    }
}

fn is_managed_parameter(key: &str) -> bool {
    matches!(
        key,
        "response_type"
            | "client_id"
            | "redirect_uri"
            | "scope"
            | "state"
            | "nonce"
            | "code_challenge"
            | "code_challenge_method"
            | "max_age"
            | "prompt"
            | "response_mode"
            | "id_token_hint"
            | "acr_values"
            | "login_hint"
            | "ui_locales"
            | "request"
            | "request_uri"
    )
}

impl<H: AsyncHttpClient + ?Sized + 'static> Client<H> {
    /// Begins an authorization-code flow and returns a builder for the
    /// request URL. `redirect_uri` and `scope` are required; `scope`
    /// must contain `openid`.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use oidc4rs::OidcError;
    /// # use oidc4rs::client::Client;
    /// # use oidc4rs::flow::authorize::{AuthRequestState, PendingAuthRequest, SessionBinding};
    /// # use oidc4rs::transport::http::AsyncHttpClient;
    /// # use oidc4rs::transport::kv::AsyncKvStore;
    /// # use oidc4rs::types::{AuthPrompt, RedirectUrl, Scope};
    /// # async fn begin_login<H: AsyncHttpClient + ?Sized + 'static>(
    /// #     client: &Arc<Client<H>>, redirect_uri: RedirectUrl, scope: Scope, kv: &dyn AsyncKvStore,
    /// #     session: &SessionBinding,
    /// # ) -> Result<Option<AuthRequestState>, OidcError> {
    /// let state = client
    ///     .authorize(redirect_uri, scope)?
    ///     .pkce_s256()
    ///     .prompt(AuthPrompt::Login)
    ///     .build();
    /// let pending = state.to_pending(session);
    /// let stored = kv.put_if_absent(
    ///     &pending.storage_key(),
    ///     serde_json::to_vec(&pending)?,
    ///     PendingAuthRequest::DEFAULT_TTL,
    /// ).await?;
    /// // Only use the authorization URL when the pending request was stored.
    /// Ok(stored.then_some(state))
    /// # }
    /// ```
    ///
    /// # Errors
    /// Returns [`OidcError::InvalidAuthorizationRequest`] if the scope does not
    /// include `openid` or the endpoint query contains empty, reserved, or repeated keys.
    ///
    /// # Panics
    /// Panics if the cryptographic backend cannot generate request values or
    /// compute the default PKCE challenge.
    pub fn authorize(
        self: &Arc<Self>,
        redirect_uri: RedirectUrl,
        scope: Scope,
    ) -> Result<AuthorizeUrlBuilder<H>, OidcError> {
        AuthorizeUrlBuilder::new(Arc::clone(self), redirect_uri, scope)
    }

    /// Computes a PKCE S256 challenge from a verifier. Convenience
    /// wrapper around [`PkceCodeChallenge::s256_from_verifier`] for
    /// callers that already generated the verifier externally.
    ///
    /// # Panics
    /// Panics if the cryptographic backend cannot compute SHA-256.
    #[allow(dead_code)]
    pub fn pkce_s256(&self, verifier: &PkceCodeVerifier) -> PkceCodeChallenge {
        PkceCodeChallenge::s256_from_verifier(verifier)
    }
}

#[cfg(test)]
mod tests {
    //! Tests construct a `Client` via `from_parts` with a hand-built
    //! `ProviderMetadata` and a no-op HTTP client. They exercise the
    //! builder's required and optional authorization parameters.
    //!
    //! Verification of the wire format (OIDC compliance) is done at
    //! the URL level via `Url::query_pairs`, which is the same
    //! representation the OP receives.

    use std::str::FromStr;
    use std::sync::Arc;

    use super::*;
    use crate::metadata::ProviderMetadata;
    use crate::transport::http::{AsyncHttpClient, HttpRequest, HttpResponse};
    use crate::types::{
        AuthUrl, ClientId, ClientSecret, EndSessionUrl, IssuerUrl, JwksUrl, TokenUrl, UserInfoUrl,
    };

    /// No-op HTTP client. Never executed in these tests because
    /// `Client::authorize` is purely synchronous.
    struct NoopHttp;

    impl AsyncHttpClient for NoopHttp {
        fn execute(
            &self,
            _req: HttpRequest,
        ) -> crate::transport::http::BoxFuture<'_, Result<HttpResponse, OidcError>> {
            Box::pin(async {
                Ok(HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: vec![],
                })
            })
        }
    }

    fn test_metadata() -> ProviderMetadata {
        ProviderMetadata {
            issuer: IssuerUrl::from_str("https://op.example.com").unwrap(),
            authorization_endpoint: AuthUrl::from_str("https://op.example.com/authorize").unwrap(),
            token_endpoint: TokenUrl::from_str("https://op.example.com/token").unwrap(),
            userinfo_endpoint: Some(
                UserInfoUrl::from_str("https://op.example.com/userinfo").unwrap(),
            ),
            jwks_uri: JwksUrl::from_str("https://op.example.com/jwks").unwrap(),
            end_session_endpoint: Some(
                EndSessionUrl::from_str("https://op.example.com/logout").unwrap(),
            ),
            revocation_endpoint: None,
            registration_endpoint: None,
            scopes_supported: None,
            response_types_supported: vec!["code".into()],
            subject_types_supported: vec!["public".into()],
            id_token_signing_alg_values_supported: vec!["RS256".into()],
            grant_types_supported: None,
            token_endpoint_auth_methods_supported: None,
            authorization_response_iss_parameter_supported: false,
            userinfo_signing_alg_values_supported: None,
            extra: serde_json::Map::new(),
        }
    }

    fn test_client() -> Arc<Client<NoopHttp>> {
        test_client_with_metadata(test_metadata())
    }

    fn test_client_with_metadata(metadata: ProviderMetadata) -> Arc<Client<NoopHttp>> {
        let http = Arc::new(NoopHttp);
        let secret: Option<ClientSecret> = None;
        // from_parts returns Self, not Arc<Self>; wrap it.
        Arc::new(
            Client::from_parts(
                metadata,
                ClientId::new("test-client").unwrap(),
                secret,
                http,
            )
            .unwrap(),
        )
    }

    fn test_redirect_uri() -> RedirectUrl {
        // RedirectUrl allows custom schemes (native apps), so an http
        // loopback is the test-friendly choice.
        RedirectUrl::from_str("http://localhost:8080/callback").unwrap()
    }

    fn test_scope() -> Scope {
        Scope::new("openid email profile")
    }

    #[test]
    fn builder_injects_required_params() {
        let client = test_client();
        let state = client
            .authorize(test_redirect_uri(), test_scope())
            .unwrap()
            .build();

        let pairs: std::collections::HashMap<_, _> =
            state.authorization_url.query_pairs().into_owned().collect();

        assert_eq!(pairs.get("response_type"), Some(&"code".to_owned()));
        assert_eq!(pairs.get("client_id"), Some(&"test-client".to_owned()));
        assert_eq!(
            pairs.get("redirect_uri"),
            Some(&"http://localhost:8080/callback".to_owned())
        );
        assert_eq!(pairs.get("scope"), Some(&"openid email profile".to_owned()));
        assert!(pairs.contains_key("state"));
        assert!(pairs.contains_key("nonce"));
        for debug in [
            format!("{state:?}"),
            format!(
                "{:?}",
                state.to_pending(&SessionBinding::new("test-browser").unwrap())
            ),
        ] {
            assert!(!debug.contains(state.state.as_str()));
            assert!(!debug.contains(state.nonce.as_str()));
        }
        assert_eq!(
            state.nonce.as_str().len(),
            43,
            "nonce should be ~256 bits b64url"
        );
        assert_eq!(
            state.state.as_str().len(),
            43,
            "state should be ~256 bits b64url"
        );
    }

    #[test]
    fn endpoint_query_accepts_bare_question_mark_but_rejects_empty_keys() {
        let client_for = |endpoint: &str| {
            let mut metadata = test_metadata();
            metadata.authorization_endpoint = endpoint.parse().unwrap();
            test_client_with_metadata(metadata)
        };
        let state = client_for("https://op.example.com/authorize?")
            .authorize(test_redirect_uri(), test_scope())
            .unwrap()
            .build();
        assert!(
            state
                .authorization_url
                .query()
                .unwrap()
                .starts_with("response_type=code&")
        );

        let error = client_for("https://op.example.com/authorize?=value")
            .authorize(test_redirect_uri(), test_scope())
            .unwrap_err();
        assert!(matches!(error, OidcError::InvalidAuthorizationRequest(_)));
    }

    #[test]
    fn builder_rejects_scope_without_openid() {
        let client = test_client();
        let scope = Scope::new("email profile");
        let err = client
            .authorize(test_redirect_uri(), scope)
            .expect_err("must reject scope without openid");
        assert!(matches!(err, OidcError::InvalidAuthorizationRequest(_)));
    }

    #[test]
    fn pkce_s256_adds_challenge_pair() {
        let client = test_client();
        let state = client
            .authorize(test_redirect_uri(), test_scope())
            .unwrap()
            .pkce_s256()
            .build();

        let pairs: std::collections::HashMap<_, _> =
            state.authorization_url.query_pairs().into_owned().collect();

        assert_eq!(pairs.get("code_challenge_method"), Some(&"S256".to_owned()));
        assert!(pairs.contains_key("code_challenge"));
        let verifier = state.pkce_verifier.as_ref().expect("verifier stored");
        // RFC 7636: 43..128 chars url-safe base64.
        let len = verifier.as_str().len();
        assert!(
            (43..=128).contains(&len),
            "verifier length {len} out of RFC 7636 range"
        );
    }

    #[test]
    fn confidential_client_uses_pkce_by_default() {
        let client = Arc::new(
            Client::from_parts(
                test_metadata(),
                ClientId::new("test-client").unwrap(),
                Some(ClientSecret::new("secret").unwrap()),
                Arc::new(NoopHttp),
            )
            .unwrap(),
        );
        let state = client
            .authorize(test_redirect_uri(), test_scope())
            .unwrap()
            .build();
        let pairs: std::collections::HashMap<_, _> =
            state.authorization_url.query_pairs().into_owned().collect();

        assert_eq!(pairs.get("code_challenge_method"), Some(&"S256".to_owned()));
        assert!(pairs.contains_key("code_challenge"));
        assert!(state.pkce_verifier.is_some());
    }

    #[test]
    fn pending_clock_skew_does_not_extend_the_ttl() {
        let mut pending = test_client()
            .authorize(test_redirect_uri(), test_scope())
            .unwrap()
            .build()
            .to_pending(&SessionBinding::new("test-browser").unwrap());
        let now = SystemTime::now();
        let skew = Duration::from_secs(2);
        pending.created_at = now + skew;
        assert!(pending.validate_created_at(now, skew).is_ok());
        assert!(matches!(
            pending.validate_created_at(now, Duration::ZERO),
            Err(OidcError::PendingAuthorizationFromFuture)
        ));
        pending.created_at = now - PendingAuthRequest::DEFAULT_TTL - Duration::from_secs(1);
        assert!(matches!(
            pending.validate_created_at(now, skew),
            Err(OidcError::PendingAuthorizationExpired)
        ));
    }

    #[test]
    fn pkce_challenge_matches_verifier() {
        let client = test_client();
        let state = client
            .authorize(test_redirect_uri(), test_scope())
            .unwrap()
            .pkce_s256()
            .build();

        let verifier = state.pkce_verifier.as_ref().unwrap();
        let derived = PkceCodeChallenge::s256_from_verifier(verifier);
        let pairs: std::collections::HashMap<_, _> =
            state.authorization_url.query_pairs().into_owned().collect();
        let url_challenge = pairs.get("code_challenge").unwrap();
        assert_eq!(url_challenge, &derived.as_str());
    }

    #[test]
    fn prompt_and_max_age_added() {
        let client = test_client();
        let state = client
            .authorize(test_redirect_uri(), test_scope())
            .unwrap()
            .prompt(AuthPrompt::Login)
            .max_age(Duration::from_secs(300))
            .build();

        let pairs: std::collections::HashMap<_, _> =
            state.authorization_url.query_pairs().into_owned().collect();
        assert_eq!(pairs.get("prompt"), Some(&"login".to_owned()));
        assert_eq!(pairs.get("max_age"), Some(&"300".to_owned()));
        assert_eq!(state.max_age, Some(Duration::from_secs(300)));
        assert_eq!(
            state
                .to_pending(&SessionBinding::new("test-browser").unwrap())
                .max_age,
            state.max_age
        );
    }

    #[test]
    fn max_age_zero_is_valid() {
        let client = test_client();
        let state = client
            .authorize(test_redirect_uri(), test_scope())
            .unwrap()
            .max_age(Duration::from_millis(500))
            .build();
        let pairs: std::collections::HashMap<_, _> =
            state.authorization_url.query_pairs().into_owned().collect();
        assert_eq!(pairs.get("max_age"), Some(&"0".to_owned()));
        assert_eq!(state.max_age, Some(Duration::ZERO));
        assert_eq!(
            state
                .to_pending(&SessionBinding::new("test-browser").unwrap())
                .max_age,
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn optional_typed_params_added() {
        let client = test_client();
        let state = client
            .authorize(test_redirect_uri(), test_scope())
            .unwrap()
            .acr_values("old")
            .acr_values("urn:mace:incommon:iap:silver")
            .login_hint("old")
            .login_hint("alice@example.com")
            .ui_locales("old")
            .ui_locales("fr-CA fr-FR")
            .id_token_hint("eyJhbGciOiJIUzI1NiJ9.payload.sig")
            .response_mode(ResponseMode::FormPost)
            .build();

        let pairs: std::collections::HashMap<_, _> =
            state.authorization_url.query_pairs().into_owned().collect();
        assert_eq!(
            pairs.get("acr_values"),
            Some(&"urn:mace:incommon:iap:silver".to_owned())
        );
        assert_eq!(
            pairs.get("login_hint"),
            Some(&"alice@example.com".to_owned())
        );
        assert_eq!(pairs.get("ui_locales"), Some(&"fr-CA fr-FR".to_owned()));
        assert_eq!(
            pairs.get("id_token_hint"),
            Some(&"eyJhbGciOiJIUzI1NiJ9.payload.sig".to_owned())
        );
        assert_eq!(pairs.get("response_mode"), Some(&"form_post".to_owned()));
        assert_eq!(pairs.len(), state.authorization_url.query_pairs().count());
    }

    #[test]
    fn prompt_list_encodes_once_and_disallows_combining_none() {
        let client = test_client();
        let request = || client.authorize(test_redirect_uri(), test_scope()).unwrap();
        assert!(
            request()
                .prompts([AuthPrompt::None, AuthPrompt::Login])
                .is_err()
        );

        let state = request()
            .prompts([AuthPrompt::Login, AuthPrompt::Consent])
            .unwrap()
            .build();
        let prompts: Vec<_> = state
            .authorization_url
            .query_pairs()
            .filter_map(|(name, value)| (name == "prompt").then_some(value))
            .collect();
        assert_eq!(prompts, ["login consent"]);
    }

    #[test]
    fn extra_param_passes_through() {
        let client = test_client();
        assert!(
            client
                .authorize(test_redirect_uri(), test_scope())
                .unwrap()
                .extra_param("prompt", "none")
                .is_err()
        );
        let state = client
            .authorize(test_redirect_uri(), test_scope())
            .unwrap()
            .prompt(AuthPrompt::Consent)
            .extra_param("custom", "old")
            .unwrap()
            .extra_param("custom", "value")
            .unwrap()
            .build();

        let pairs: std::collections::HashMap<_, _> =
            state.authorization_url.query_pairs().into_owned().collect();
        assert_eq!(pairs.get("prompt"), Some(&"consent".to_owned()));
        assert_eq!(pairs.get("custom"), Some(&"value".to_owned()));
        assert_eq!(pairs.len(), state.authorization_url.query_pairs().count());
    }

    #[test]
    fn to_pending_round_trips_via_json() {
        let client = test_client();
        let state = client
            .authorize(test_redirect_uri(), test_scope())
            .unwrap()
            .pkce_s256()
            .build();

        let pending = state.to_pending(&SessionBinding::new("test-browser").unwrap());
        assert_eq!(pending.state, state.state.as_str());
        assert_eq!(pending.nonce, state.nonce.as_str());
        assert_eq!(
            pending.pkce_verifier.as_deref(),
            Some(state.pkce_verifier.as_ref().unwrap().as_str())
        );
        assert_eq!(
            pending.redirect_uri.as_deref(),
            Some("http://localhost:8080/callback")
        );
        assert_eq!(pending.scopes, vec!["openid", "email", "profile"]);

        // JSON round-trip (this is what gets persisted in the KV).
        let json = serde_json::to_string(&pending).unwrap();
        let restored: PendingAuthRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.state, pending.state);
        assert_eq!(restored.nonce, pending.nonce);
        assert_eq!(restored.pkce_verifier, pending.pkce_verifier);
        assert_eq!(restored.redirect_uri, pending.redirect_uri);
        assert_eq!(restored.scopes, pending.scopes);

        // The storage key format must be stable.
        assert_eq!(
            PendingAuthRequest::key_for(&pending.session, &pending.state).unwrap(),
            pending.storage_key()
        );
    }

    #[test]
    fn pending_lookup_rejects_noncanonical_state() {
        let session = SessionBinding::new("browser").unwrap();
        let canonical = "A".repeat(43);
        assert!(PendingAuthRequest::key_for(&session, &canonical).is_ok());
        for invalid in [
            "A".repeat(42),
            format!("{canonical}="),
            format!("{}+", "A".repeat(42)),
            format!("{}B", "A".repeat(42)),
        ] {
            assert!(matches!(
                PendingAuthRequest::key_for(&session, &invalid),
                Err(OidcError::AuthorizationResponse(
                    super::super::callback::CallbackError::InvalidParameter("state")
                ))
            ));
        }
    }

    #[test]
    fn pending_default_ttl_is_ten_minutes() {
        assert_eq!(PendingAuthRequest::DEFAULT_TTL, Duration::from_secs(600));
    }

    #[test]
    fn state_for_testing_overrides_random() {
        let client = test_client();
        let fixed = State::new_random();
        let state = client
            .authorize(test_redirect_uri(), test_scope())
            .unwrap()
            .state_for_testing(fixed.clone())
            .build();
        assert_eq!(state.state.as_str(), fixed.as_str());

        let pairs: std::collections::HashMap<_, _> =
            state.authorization_url.query_pairs().into_owned().collect();
        assert_eq!(pairs.get("state"), Some(&fixed.as_str().to_owned()));
    }

    #[test]
    fn nonce_is_distinct_per_call() {
        let client = test_client();
        let s1 = client
            .authorize(test_redirect_uri(), test_scope())
            .unwrap()
            .build();
        let s2 = client
            .authorize(test_redirect_uri(), test_scope())
            .unwrap()
            .build();
        assert_ne!(s1.state.as_str(), s2.state.as_str());
        assert_ne!(s1.nonce.as_str(), s2.nonce.as_str());
    }
}
