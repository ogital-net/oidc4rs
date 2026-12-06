//! RP-initiated logout URL construction.
//!
//! Implements the OIDC RP-Initiated Logout 1.0 spec
//! (<https://openid.net/specs/openid-connect-rpinitiated-1_0.html>).
//! The relying party redirects the end-user's browser to the OP's
//! `end_session_endpoint` with one or more of the standard parameters:
//!
//! - `id_token_hint` (REQUIRED for most OPs to identify the session
//!   to be logged out; RECOMMENDED in the spec)
//! - `post_logout_redirect_uri` (where to send the user after
//!   logout; must be pre-registered with the OP)
//! - `state` (opaque value echoed back to the RP; recommended when
//!   `post_logout_redirect_uri` is used)
//! - `client_id` (the OP's cross-check on the hint; some providers
//!   require it explicitly)
//! - `logout_hint` (OP-specific identity hint, often a username or
//!   email; not standardized)
//! - `ui_locales` (preferred languages for the OP's confirmation
//!   UI; BCP 47 tags, space-separated per OIDC Core 1.0)
//!
//! Reached via [`Client::build_end_session_url`](crate::client::Client::build_end_session_url).

use crate::client::Client;
use crate::error::OidcError;
use crate::transport::http::AsyncHttpClient;
use crate::types::{EndSessionUrl, LogoutHint, PostLogoutRedirectUrl, State};

/// Builder for the OIDC RP-initiated logout request URL.
///
/// Constructed via
/// [`Client::build_end_session_url`](crate::client::Client::build_end_session_url).
/// Every field is optional; the only one callers will typically set
/// in practice is `id_token_hint`.
pub struct EndSessionUrlBuilder<'c, H: AsyncHttpClient + ?Sized> {
    client: &'c Client<H>,
    id_token_hint: Option<String>,
    post_logout_redirect_uri: Option<PostLogoutRedirectUrl>,
    state: Option<State>,
    include_client_id: bool,
    logout_hint: Option<LogoutHint>,
    ui_locales: Vec<String>,
}

impl<H: AsyncHttpClient + ?Sized> std::fmt::Debug for EndSessionUrlBuilder<'_, H> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EndSessionUrlBuilder")
            .field("include_client_id", &self.include_client_id)
            .field(
                "has_post_logout_redirect",
                &self.post_logout_redirect_uri.is_some(),
            )
            .finish_non_exhaustive()
    }
}

impl<'c, H: AsyncHttpClient + ?Sized + 'static> EndSessionUrlBuilder<'c, H> {
    /// Starts a logout request for the given client's provider.
    pub fn new(client: &'c Client<H>) -> Self {
        Self {
            client,
            id_token_hint: None,
            post_logout_redirect_uri: None,
            state: None,
            include_client_id: false,
            logout_hint: None,
            ui_locales: Vec::new(),
        }
    }

    /// Sets the `id_token_hint` parameter. The OP uses this to identify
    /// the session to log out; almost every OP requires it.
    #[must_use]
    pub fn id_token_hint(mut self, hint: impl Into<String>) -> Self {
        self.id_token_hint = Some(hint.into());
        self
    }

    /// Sets the `post_logout_redirect_uri` parameter. Must be a URI
    /// pre-registered with the OP.
    #[must_use]
    pub fn post_logout_redirect_uri(mut self, uri: PostLogoutRedirectUrl) -> Self {
        self.post_logout_redirect_uri = Some(uri);
        self
    }

    /// Sets the `state` parameter. An opaque value the OP echoes back
    /// to the RP; lets the RP correlate the post-logout redirect with
    /// the originating user session.
    ///
    /// When the caller does not supply a value, the builder
    /// auto-generates a fresh random one whenever
    /// `post_logout_redirect_uri` is set -- the two together are
    /// what makes the post-logout redirect safe to consume.
    #[must_use]
    pub fn state(mut self, s: State) -> Self {
        self.state = Some(s);
        self
    }

    /// Includes the registered `client_id`. The OP may verify it matches
    /// the `aud` of the hinted ID token. It is included automatically if
    /// a post-logout redirect URI is set without an ID-token hint.
    #[must_use]
    pub fn include_client_id(mut self) -> Self {
        self.include_client_id = true;
        self
    }

    /// Sets the `logout_hint` parameter. OP-specific; not required by
    /// the spec.
    #[must_use]
    pub fn logout_hint(mut self, hint: LogoutHint) -> Self {
        self.logout_hint = Some(hint);
        self
    }

    /// Adds a `ui_locales` entry. May be called multiple times; the
    /// values are joined with a single space per OIDC Core 1.0.
    /// Order matters -- OPs honor the left-most tag they support.
    /// Surrounding whitespace is trimmed and blank entries are ignored.
    #[must_use]
    pub fn add_ui_locale(mut self, locale: impl Into<String>) -> Self {
        let locale = locale.into();
        let trimmed = locale.trim();
        if !trimmed.is_empty() {
            self.ui_locales.push(trimmed.to_owned());
        }
        self
    }

    /// Finishes building and returns the end-session URL plus the
    /// `state` value the OP will echo back.
    ///
    /// If the caller set `post_logout_redirect_uri` but not `state`,
    /// a random `state` is generated so the post-logout redirect is
    /// CSRF-defended by default.
    ///
    /// # Errors
    /// Returns [`OidcError::InvalidMetadata`] if the provider does not advertise
    /// an end-session endpoint, its query contains empty, reserved, or repeated
    /// keys, or the resulting URL is invalid.
    ///
    /// # Panics
    /// Panics if random state is needed and the cryptographic backend cannot
    /// generate it.
    pub fn build(self) -> Result<(EndSessionUrl, Option<State>), OidcError> {
        let endpoint = self
            .client
            .metadata()
            .end_session_endpoint
            .clone()
            .ok_or_else(|| {
                OidcError::InvalidMetadata("end_session_endpoint not advertised".into())
            })?;
        let mut url = endpoint.into_inner();
        if super::has_invalid_endpoint_query(&url, |key| {
            matches!(
                key,
                "id_token_hint"
                    | "post_logout_redirect_uri"
                    | "state"
                    | "client_id"
                    | "logout_hint"
                    | "ui_locales"
            )
        }) {
            return Err(OidcError::InvalidMetadata(
                "end-session endpoint query contains empty, reserved, or repeated keys".into(),
            ));
        }

        // Auto-generate `state` when post_logout_redirect_uri is set
        // and the caller did not supply one. See the doc comment on
        // `state` for why the two are coupled.
        let state = match (self.state, self.post_logout_redirect_uri.as_ref()) {
            (Some(s), _) => Some(s),
            (None, Some(_)) => Some(State::new_random()),
            (None, None) => None,
        };

        // `url::form_urlencoded` always emits a trailing `?` even
        // when no pairs are appended. We strip it so the empty
        // builder case produces a clean URL with no query string.
        {
            let mut q = url.query_pairs_mut();
            if let Some(hint) = &self.id_token_hint {
                q.append_pair("id_token_hint", hint);
            }
            if let Some(redirect) = &self.post_logout_redirect_uri {
                q.append_pair("post_logout_redirect_uri", redirect.as_str());
            }
            if let Some(s) = &state {
                q.append_pair("state", s.as_str());
            }
            if self.include_client_id
                || (self.post_logout_redirect_uri.is_some() && self.id_token_hint.is_none())
            {
                q.append_pair("client_id", self.client.client_id().as_str());
            }
            if let Some(hint) = &self.logout_hint {
                q.append_pair("logout_hint", hint.as_str());
            }
            if !self.ui_locales.is_empty() {
                q.append_pair("ui_locales", &self.ui_locales.join(" "));
            }
        }
        if url.query() == Some("") {
            url.set_query(None);
        }

        let parsed: EndSessionUrl = url
            .as_str()
            .parse()
            .map_err(|e: OidcError| OidcError::InvalidMetadata(format!("end_session URL: {e}")))?;
        Ok((parsed, state))
    }
}

#[cfg(test)]
mod tests {
    //! Verifies the parameter wiring of [`EndSessionUrlBuilder`] by
    //! parsing the produced URL back into its components. The builder
    //! itself does not hit the network.

    use std::collections::HashMap;
    use std::str::FromStr;
    use std::sync::Arc;

    use super::*;
    use crate::metadata::ProviderMetadata;
    use crate::transport::http::{AsyncHttpClient, HttpRequest, HttpResponse};
    use crate::types::{AuthUrl, ClientId, IssuerUrl, JwksUrl, TokenUrl, UserInfoUrl};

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
        Arc::new(
            Client::from_parts(metadata, ClientId::new("test-client").unwrap(), None, http)
                .unwrap(),
        )
    }

    /// Parses the query string out of a URL for easier assertions.
    fn query_pairs(url: &url::Url) -> HashMap<String, String> {
        url.query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect()
    }

    #[test]
    fn empty_builder_produces_endpoint_with_no_query() {
        let client = test_client();
        let (url, state) = EndSessionUrlBuilder::new(&client).build().unwrap();
        assert_eq!(url.as_str(), "https://op.example.com/logout");
        assert!(state.is_none());
    }

    #[test]
    fn id_token_hint_only() {
        let client = test_client();
        let (url, state) = EndSessionUrlBuilder::new(&client)
            .id_token_hint("eyJhbGciOiJSUzI1NiJ9.payload.sig")
            .build()
            .unwrap();
        let q = query_pairs(url.as_url());
        assert_eq!(
            q.get("id_token_hint").map(String::as_str),
            Some("eyJhbGciOiJSUzI1NiJ9.payload.sig")
        );
        assert!(!q.contains_key("post_logout_redirect_uri"));
        assert!(!q.contains_key("state"));
        assert!(!q.contains_key("client_id"));
        assert!(!q.contains_key("logout_hint"));
        assert!(!q.contains_key("ui_locales"));
        assert!(state.is_none());
    }

    #[test]
    fn post_logout_redirect_uri_auto_generates_state() {
        let client = test_client();
        let redirect = PostLogoutRedirectUrl::from_str("https://rp.example.com/goodbye").unwrap();
        let (url, state) = EndSessionUrlBuilder::new(&client)
            .post_logout_redirect_uri(redirect.clone())
            .build()
            .unwrap();
        let q = query_pairs(url.as_url());
        assert_eq!(
            q.get("post_logout_redirect_uri").map(String::as_str),
            Some(redirect.as_str())
        );
        let s = q.get("state").expect("state must be auto-generated");
        assert_eq!(q.get("client_id").map(String::as_str), Some("test-client"));
        // Random 32 bytes -> 43 url-safe base64 chars (no padding).
        assert_eq!(s.len(), 43);
        assert!(state.is_some(), "state must round-trip back to the caller");
    }

    #[test]
    fn explicit_state_overrides_auto_generation() {
        let client = test_client();
        let redirect = PostLogoutRedirectUrl::from_str("https://rp.example.com/goodbye").unwrap();
        let explicit = State::new_random();
        let expected = explicit.as_str().to_owned();
        let (_url, state) = EndSessionUrlBuilder::new(&client)
            .post_logout_redirect_uri(redirect)
            .state(explicit)
            .build()
            .unwrap();
        assert_eq!(state.as_ref().map(State::as_str), Some(expected.as_str()));
    }

    #[test]
    fn client_id_logout_hint_and_ui_locales() {
        let client = test_client();
        let (url, _) = EndSessionUrlBuilder::new(&client)
            .include_client_id()
            .logout_hint(LogoutHint::new("alice@example.com").unwrap())
            .add_ui_locale("")
            .add_ui_locale("en-US")
            .add_ui_locale(" \t")
            .add_ui_locale(" fr-FR ")
            .build()
            .unwrap();
        let q = query_pairs(url.as_url());
        assert_eq!(q.get("client_id").map(String::as_str), Some("test-client"));
        assert_eq!(
            q.get("logout_hint").map(String::as_str),
            Some("alice@example.com")
        );
        // OIDC Core 1.0 specifies space separation for ui_locales;
        // url::form_urlencoded encodes a literal space as + on the
        // wire, and `query_pairs` decodes it back to a space.
        assert_eq!(q.get("ui_locales").map(String::as_str), Some("en-US fr-FR"));
    }

    #[test]
    fn endpoint_query_rejects_reserved_duplicate_and_empty_keys() {
        let client_for = |query: &str| {
            let mut metadata = test_metadata();
            metadata.end_session_endpoint = Some(
                format!("https://op.example.com/logout?{query}")
                    .parse()
                    .unwrap(),
            );
            test_client_with_metadata(metadata)
        };
        for query in ["st%61te=provider", "tenant=a&tenant=b", "=value"] {
            let error = client_for(query)
                .build_end_session_url()
                .build()
                .unwrap_err();
            assert!(matches!(error, OidcError::InvalidMetadata(_)));
        }
        let (url, state) = client_for("tenant=a")
            .build_end_session_url()
            .add_ui_locale(" ")
            .build()
            .unwrap();
        assert_eq!(url.as_str(), "https://op.example.com/logout?tenant=a");
        assert!(state.is_none());
    }

    #[test]
    fn missing_endpoint_is_an_error() {
        let mut metadata = test_metadata();
        metadata.end_session_endpoint = None;
        let http = Arc::new(NoopHttp);
        let client = Arc::new(
            Client::from_parts(metadata, ClientId::new("test-client").unwrap(), None, http)
                .unwrap(),
        );
        let err = EndSessionUrlBuilder::new(&client).build().unwrap_err();
        assert!(matches!(err, OidcError::InvalidMetadata(_)));
    }

    #[test]
    fn all_parameters_together() {
        let client = test_client();
        let redirect = PostLogoutRedirectUrl::from_str("https://rp.example.com/goodbye").unwrap();
        let (url, state) = EndSessionUrlBuilder::new(&client)
            .id_token_hint("id-token")
            .post_logout_redirect_uri(redirect.clone())
            .include_client_id()
            .logout_hint(LogoutHint::new("alice").unwrap())
            .add_ui_locale("en")
            .build()
            .unwrap();
        let q = query_pairs(url.as_url());
        assert_eq!(q.get("id_token_hint").map(String::as_str), Some("id-token"));
        assert_eq!(
            q.get("post_logout_redirect_uri").map(String::as_str),
            Some(redirect.as_str())
        );
        assert_eq!(q.get("client_id").map(String::as_str), Some("test-client"));
        assert_eq!(q.get("logout_hint").map(String::as_str), Some("alice"));
        assert_eq!(q.get("ui_locales").map(String::as_str), Some("en"));
        assert!(q.contains_key("state"));
        assert!(state.is_some());
    }

    #[test]
    fn client_method_returns_same_builder() {
        let client = test_client();
        let (url, _state) = client
            .build_end_session_url()
            .id_token_hint("id-token")
            .build()
            .unwrap();
        assert_eq!(
            query_pairs(url.as_url())
                .get("id_token_hint")
                .map(String::as_str),
            Some("id-token")
        );
    }
}
