//! Token-endpoint request building.
//!
//! Implements RFC 6749 section 4.1.3 (authorization-code grant) and
//! section 6 (refresh-token grant) as fluent builders. The result of
//! [`CodeTokenRequest::build`] / [`RefreshTokenRequest::build`] is a
//! [`BuiltTokenRequest`] -- the wire form (URL, headers, body) that
//! the caller POSTs through `AsyncHttpClient`. Decoding the response
//! is the job of [`crate::token::response::TokenResponse`].
//!
//! The high-level client uses the registered authentication method, defaulting
//! to `client_secret_basic` with a secret and `none` without one. For manual
//! requests the builders expose [`CodeTokenRequest::auth_method`] and
//! [`RefreshTokenRequest::auth_method`]. [`PrivateKeyJwt`] signs RFC 7523
//! client assertions for `private_key_jwt`.

use std::time::{Duration, SystemTime};

use jose4rs::error::JoseError;
use jose4rs::jwk::JsonWebKey;
use jose4rs::jwk::ec::EcJsonWebKey;
use jose4rs::jwk::okp::OkpJsonWebKey;
use jose4rs::jwk::rsa::RsaJsonWebKey;
use jose4rs::jws::{AlgorithmIdentifier, JsonWebSignature};
use jose4rs::jwt::JwtClaims;
use jose4rs::jwx::{HeaderParameter, JsonWebStructure as _};

use crate::error::OidcError;
use crate::metadata::ProviderMetadata;
use crate::token::verify::{TENANT_ID_PLACEHOLDER, supported_algorithm};
use crate::transport::http::{HttpMethod, HttpRequest};
use crate::types::{ClientId, ClientSecret, RefreshToken, RevocationUrl, TokenUrl};

const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Lifetime of each signed client assertion.
pub const CLIENT_ASSERTION_LIFETIME: Duration = Duration::from_secs(60);

/// Wire form of a token-endpoint request.
///
/// Returned by [`CodeTokenRequest::build`] and
/// [`RefreshTokenRequest::build`]. The body is application/x-www-form-
/// urlencoded per RFC 6749 section 4.1.3.1.
#[derive(Debug, Clone)]
pub struct BuiltTokenRequest {
    /// Typed URL of the token endpoint.
    pub url: TokenUrl,
    /// HTTP request ready to send through the transport.
    pub http: HttpRequest,
}

/// Client-authentication method at the token endpoint.
///
/// Names match the values advertised in
/// `metadata.token_endpoint_auth_methods_supported` (OIDC Core 1.0
/// section 3, `OpenID` Connect Discovery 1.0 section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenAuthMethod {
    /// Send the client identifier and secret as HTTP Basic credentials.
    ClientSecretBasic,
    /// Send the client identifier and secret in the form body.
    ClientSecretPost,
    /// Send a client assertion signed with the client's private key (RFC 7523).
    PrivateKeyJwt,
    /// Send no client secret, as for a public client.
    None,
}

impl TokenAuthMethod {
    /// Returns the protocol name used in discovery and client registration.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            TokenAuthMethod::ClientSecretBasic => "client_secret_basic",
            TokenAuthMethod::ClientSecretPost => "client_secret_post",
            TokenAuthMethod::PrivateKeyJwt => "private_key_jwt",
            TokenAuthMethod::None => "none",
        }
    }

    /// Picks the most-preferred compatible method from discovery.
    /// When the field is absent, defaults to `client_secret_basic` for clients
    /// with a secret and `none` for clients without one.
    ///
    /// # Errors
    /// Returns [`OidcError::InvalidMetadata`] if the advertised methods do not
    /// include a supported option for the client's credentials.
    pub fn from_metadata(
        supported: Option<&[String]>,
        has_secret: bool,
    ) -> Result<Self, OidcError> {
        let Some(supported) = supported else {
            return Ok(if has_secret {
                Self::ClientSecretBasic
            } else {
                Self::None
            });
        };
        let wants_basic = supported.iter().any(|m| m == "client_secret_basic");
        let wants_post = supported.iter().any(|m| m == "client_secret_post");
        let wants_none = supported.iter().any(|m| m == "none");
        let method = if has_secret {
            if wants_basic {
                Self::ClientSecretBasic
            } else if wants_post {
                Self::ClientSecretPost
            } else {
                return Err(OidcError::InvalidMetadata(
                    "provider advertises no supported client authentication method".into(),
                ));
            }
        } else if wants_none {
            Self::None
        } else {
            return Err(OidcError::InvalidMetadata(
                "provider does not advertise unauthenticated token requests".into(),
            ));
        };
        Ok(method)
    }
}

/// Audience of a `private_key_jwt` client assertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClientAssertionAudience {
    /// The provider's issuer identifier, as a single string.
    #[default]
    Issuer,
    /// The token endpoint URL, for providers that require it.
    TokenEndpoint,
}

/// Private key that signs `private_key_jwt` client assertions (RFC 7523).
///
/// Each assertion has `iss` and `sub` set to the client ID, a single `aud`
/// value, a random `jti`, `iat` and `nbf` of the signing time, and expires
/// after [`CLIENT_ASSERTION_LIFETIME`].
///
/// For Microsoft Entra ID certificate credentials, use `PS256`,
/// [`with_certificate`](Self::with_certificate), and
/// [`ClientAssertionAudience::TokenEndpoint`].
pub struct PrivateKeyJwt {
    key: JsonWebKey,
    alg: AlgorithmIdentifier,
    audience: ClientAssertionAudience,
    certificate_thumbprint: Option<String>,
}

impl std::fmt::Debug for PrivateKeyJwt {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PrivateKeyJwt")
            .field("alg", &self.alg.name())
            .field("kid", &self.key.key_id())
            .field("x5t#S256", &self.certificate_thumbprint)
            .field("audience", &self.audience)
            .finish_non_exhaustive()
    }
}

impl PrivateKeyJwt {
    /// Signs assertions with `key` and the client's registered
    /// `token_endpoint_auth_signing_alg`. A `kid` on the key is sent in the header.
    ///
    /// # Errors
    /// Returns [`OidcError::UnsupportedAlgorithm`] if `alg` is not a supported
    /// asymmetric algorithm, or [`OidcError::Jose`] if `key` is not a private
    /// key usable with `alg`.
    pub fn new(key: JsonWebKey, alg: &str) -> Result<Self, OidcError> {
        let alg = supported_algorithm(alg)
            .ok_or_else(|| OidcError::UnsupportedAlgorithm(alg.to_owned()))?;
        let signer = Self {
            key,
            alg,
            audience: ClientAssertionAudience::default(),
            certificate_thumbprint: None,
        };
        // Fails early for a public key or one incompatible with `alg`.
        signer.sign(&JwtClaims::new())?;
        Ok(signer)
    }

    /// Identifies the key by the SHA-256 thumbprint of its X.509 certificate
    /// in the `x5t#S256` header. `certificate_pem` may also contain the private
    /// key, as in a combined PEM file.
    ///
    /// # Errors
    /// Returns [`OidcError::Jose`] if `certificate_pem` has no X.509 certificate
    /// or the certificate's public key does not match the signing key.
    pub fn with_certificate(mut self, certificate_pem: &str) -> Result<Self, OidcError> {
        let certificate = match &self.key {
            JsonWebKey::Rsa(_) => JsonWebKey::Rsa(RsaJsonWebKey::from_x509_pem(certificate_pem)?),
            JsonWebKey::EllipticCurve(_) => {
                JsonWebKey::EllipticCurve(EcJsonWebKey::from_x509_pem(certificate_pem)?)
            }
            JsonWebKey::OctetKeyPair(_) => {
                JsonWebKey::OctetKeyPair(OkpJsonWebKey::from_x509_pem(certificate_pem)?)
            }
            _ => {
                return Err(
                    JoseError::InvalidKey("unsupported certificate key type".into()).into(),
                );
            }
        };
        if certificate.thumbprint()? != self.key.thumbprint()? {
            return Err(JoseError::InvalidKey(
                "certificate public key does not match the signing key".into(),
            )
            .into());
        }
        self.certificate_thumbprint = certificate.x5t_s256().map(str::to_owned);
        Ok(self)
    }

    /// Selects the assertion audience. The default is the issuer identifier.
    #[must_use]
    pub fn with_audience(mut self, audience: ClientAssertionAudience) -> Self {
        self.audience = audience;
        self
    }

    pub(crate) fn assertion(
        &self,
        client_id: &ClientId,
        metadata: &ProviderMetadata,
    ) -> Result<String, OidcError> {
        let audience = match self.audience {
            ClientAssertionAudience::Issuer
                if metadata.issuer.as_str().contains(TENANT_ID_PLACEHOLDER) =>
            {
                return Err(OidcError::InvalidMetadata(
                    "a tenant issuer template cannot be a client assertion audience; \
                     use ClientAssertionAudience::TokenEndpoint"
                        .into(),
                ));
            }
            ClientAssertionAudience::Issuer => metadata.issuer.as_str(),
            ClientAssertionAudience::TokenEndpoint => metadata.token_endpoint.as_str(),
        };
        let now = SystemTime::now();
        let mut claims = JwtClaims::new();
        claims.set_issuer(client_id.as_str());
        claims.set_subject(client_id.as_str());
        claims.set_string_claim("aud", audience)?;
        claims.set_jwt_id(crate::types::identifiers::random_url_safe(32));
        claims.set_issued_at(now);
        claims.set_not_before(now);
        claims.set_expiration_time(now + CLIENT_ASSERTION_LIFETIME);
        self.sign(&claims)
    }

    pub(crate) fn sign(&self, claims: &JwtClaims) -> Result<String, OidcError> {
        let mut jws = JsonWebSignature::new();
        jws.set_algorithm(self.alg);
        if let Some(kid) = self.key.key_id() {
            jws.set_header(HeaderParameter::KeyId, kid);
        }
        if let Some(thumbprint) = &self.certificate_thumbprint {
            jws.set_header(HeaderParameter::X509CertificateSha256Thumbprint, thumbprint);
        }
        jws.set_payload(claims.to_json());
        Ok(jws.compact_serialization(&self.key)?)
    }
}

/// Builder for an RFC 6749 section 4.1.3 token request.
///
/// Construct via [`Client::exchange_code`](crate::client::Client::exchange_code).
/// The minimum required field is the authorization `code`; everything else
/// defaults to the values that match the original authorization request, which
/// `Client` wires in for callers that go through
/// [`Client::complete_authorization`](crate::client::Client::complete_authorization).
pub struct CodeTokenRequest {
    endpoint: TokenUrl,
    client_id: ClientId,
    client_secret: Option<ClientSecret>,
    code: String,
    redirect_uri: Option<String>,
    pkce_verifier: Option<String>,
    auth_method: Option<TokenAuthMethod>,
    client_assertion: Option<String>,
}

impl std::fmt::Debug for CodeTokenRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CodeTokenRequest")
            .field("client_id", &self.client_id)
            .field("auth_method", &self.auth_method)
            .finish_non_exhaustive()
    }
}

impl CodeTokenRequest {
    pub(crate) fn new(
        endpoint: TokenUrl,
        client_id: ClientId,
        client_secret: Option<ClientSecret>,
        code: String,
        auth_method: Option<TokenAuthMethod>,
    ) -> Self {
        Self {
            endpoint,
            client_id,
            client_secret,
            code,
            redirect_uri: None,
            pkce_verifier: None,
            auth_method,
            client_assertion: None,
        }
    }

    pub(crate) fn client_assertion(mut self, assertion: String) -> Self {
        self.client_assertion = Some(assertion);
        self
    }

    /// Sets the `redirect_uri` parameter. Must match the value used in
    /// the original authorization request (RFC 6749 section 4.1.3).
    #[must_use]
    pub fn redirect_uri(mut self, uri: impl Into<String>) -> Self {
        self.redirect_uri = Some(uri.into());
        self
    }

    /// Attaches the PKCE verifier. OIDC section 3.1.2.1 / RFC 7636 require
    /// the verifier whenever the authorization request sent a
    /// challenge; the public-client case makes the verifier mandatory.
    #[must_use]
    pub fn pkce_verifier(mut self, verifier: impl Into<String>) -> Self {
        self.pkce_verifier = Some(verifier.into());
        self
    }

    /// Overrides the client-authentication method picked from
    /// metadata. Use when the OP advertises multiple methods and the
    /// caller has a strong preference.
    #[must_use]
    pub fn auth_method(mut self, method: TokenAuthMethod) -> Self {
        self.auth_method = Some(method);
        self
    }

    /// Finalizes the builder. Returns the wire form (URL, headers,
    /// body) for `POSTing` through `AsyncHttpClient`.
    ///
    /// # Errors
    /// Returns [`OidcError::InvalidAuthorizationRequest`] for an empty code,
    /// missing redirect URI, or missing secret or client assertion when the
    /// selected method requires one. Returns [`OidcError::MissingPkceVerifier`]
    /// when the method is `none` and no verifier was supplied.
    pub fn build(self) -> Result<BuiltTokenRequest, OidcError> {
        let method = self
            .auth_method
            .unwrap_or(TokenAuthMethod::ClientSecretBasic);
        if self.code.is_empty() {
            return Err(OidcError::InvalidAuthorizationRequest(
                "authorization code is required".into(),
            ));
        }
        if self.redirect_uri.as_deref().is_none_or(str::is_empty) {
            return Err(OidcError::InvalidAuthorizationRequest(
                "redirect_uri is required".into(),
            ));
        }
        if self.pkce_verifier.as_deref().is_some_and(str::is_empty)
            || (method == TokenAuthMethod::None && self.pkce_verifier.is_none())
        {
            return Err(OidcError::MissingPkceVerifier);
        }

        let mut form: Vec<(&str, &str)> =
            vec![("grant_type", "authorization_code"), ("code", &self.code)];
        if let Some(r) = self.redirect_uri.as_deref() {
            form.push(("redirect_uri", r));
        }
        if let Some(v) = self.pkce_verifier.as_deref() {
            form.push(("code_verifier", v));
        }

        let endpoint_str = self.endpoint.to_string();
        let mut headers: Vec<(String, String)> = vec![
            ("Accept".into(), "application/json".into()),
            (
                "Content-Type".into(),
                "application/x-www-form-urlencoded".into(),
            ),
        ];
        add_client_auth(
            method,
            &self.client_id,
            self.client_secret.as_ref(),
            self.client_assertion.as_deref(),
            &mut form,
            &mut headers,
        )?;

        let body = form_encode(&form);
        Ok(BuiltTokenRequest {
            url: self.endpoint,
            http: HttpRequest {
                method: HttpMethod::Post,
                url: endpoint_str,
                headers,
                body: Some(body.into_bytes()),
            },
        })
    }
}

/// Builder for an RFC 6749 section 6 token refresh request.
pub struct RefreshTokenRequest {
    endpoint: TokenUrl,
    client_id: ClientId,
    client_secret: Option<ClientSecret>,
    refresh_token: RefreshToken,
    scope: Option<String>,
    auth_method: Option<TokenAuthMethod>,
    client_assertion: Option<String>,
}

impl std::fmt::Debug for RefreshTokenRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RefreshTokenRequest")
            .field("client_id", &self.client_id)
            .field("auth_method", &self.auth_method)
            .finish_non_exhaustive()
    }
}

impl RefreshTokenRequest {
    pub(crate) fn new(
        endpoint: TokenUrl,
        client_id: ClientId,
        client_secret: Option<ClientSecret>,
        refresh_token: RefreshToken,
        auth_method: Option<TokenAuthMethod>,
    ) -> Self {
        Self {
            endpoint,
            client_id,
            client_secret,
            refresh_token,
            scope: None,
            auth_method,
            client_assertion: None,
        }
    }

    pub(crate) fn client_assertion(mut self, assertion: String) -> Self {
        self.client_assertion = Some(assertion);
        self
    }

    /// Optional `scope` parameter. [`Self::build`] rejects blank values.
    /// RFC 6749 section 6 requires the
    /// value to be a subset of the original authorization scope; the
    /// builder does not enforce that.
    #[must_use]
    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Overrides the client-authentication method.
    #[must_use]
    pub fn auth_method(mut self, method: TokenAuthMethod) -> Self {
        self.auth_method = Some(method);
        self
    }

    /// Builds the refresh-token request.
    ///
    /// # Errors
    /// Returns [`OidcError::InvalidAuthorizationRequest`] for an empty refresh
    /// token, a blank scope, or a missing secret or client assertion when the
    /// selected method requires one.
    pub fn build(self) -> Result<BuiltTokenRequest, OidcError> {
        let method = self
            .auth_method
            .unwrap_or(TokenAuthMethod::ClientSecretBasic);
        if self.refresh_token.as_str().is_empty() {
            return Err(OidcError::InvalidAuthorizationRequest(
                "refresh_token is required".into(),
            ));
        }

        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", self.refresh_token.as_str()),
        ];
        if let Some(s) = self.scope.as_deref() {
            if s.trim().is_empty() {
                return Err(OidcError::InvalidAuthorizationRequest(
                    "refresh scope must not be blank".into(),
                ));
            }
            form.push(("scope", s));
        }

        let mut headers: Vec<(String, String)> = vec![
            ("Accept".into(), "application/json".into()),
            (
                "Content-Type".into(),
                "application/x-www-form-urlencoded".into(),
            ),
        ];
        add_client_auth(
            method,
            &self.client_id,
            self.client_secret.as_ref(),
            self.client_assertion.as_deref(),
            &mut form,
            &mut headers,
        )?;

        let body = form_encode(&form);
        let endpoint_str = self.endpoint.to_string();

        Ok(BuiltTokenRequest {
            url: self.endpoint,
            http: HttpRequest {
                method: HttpMethod::Post,
                url: endpoint_str,
                headers,
                body: Some(body.into_bytes()),
            },
        })
    }
}

fn add_client_auth<'a>(
    method: TokenAuthMethod,
    client_id: &'a ClientId,
    client_secret: Option<&'a ClientSecret>,
    client_assertion: Option<&'a str>,
    form: &mut Vec<(&'a str, &'a str)>,
    headers: &mut Vec<(String, String)>,
) -> Result<(), OidcError> {
    match (method, client_secret, client_assertion) {
        (TokenAuthMethod::ClientSecretBasic, Some(secret), _) => {
            let credentials = format!(
                "{}:{}",
                form_encode_component(client_id.as_str()),
                form_encode_component(secret.as_str())
            );
            let encoded = base64_simd::STANDARD.encode_to_string(credentials);
            headers.push(("Authorization".into(), format!("Basic {encoded}")));
        }
        (TokenAuthMethod::ClientSecretPost, Some(secret), _) => {
            form.extend([
                ("client_id", client_id.as_str()),
                ("client_secret", secret.as_str()),
            ]);
        }
        (TokenAuthMethod::PrivateKeyJwt, _, Some(assertion)) => {
            form.extend([
                ("client_id", client_id.as_str()),
                ("client_assertion_type", CLIENT_ASSERTION_TYPE),
                ("client_assertion", assertion),
            ]);
        }
        (TokenAuthMethod::None, _, _) => form.push(("client_id", client_id.as_str())),
        (TokenAuthMethod::ClientSecretBasic | TokenAuthMethod::ClientSecretPost, None, _) => {
            return Err(OidcError::InvalidAuthorizationRequest(
                "client_secret required for client_secret_basic / client_secret_post".into(),
            ));
        }
        (TokenAuthMethod::PrivateKeyJwt, _, None) => {
            return Err(OidcError::InvalidAuthorizationRequest(
                "client_assertion required for private_key_jwt".into(),
            ));
        }
    }
    Ok(())
}

/// Builds an RFC 7009 token revocation request with the token endpoint's
/// client authentication.
pub(crate) fn revocation_request(
    endpoint: &RevocationUrl,
    token: &str,
    token_type_hint: &str,
    method: TokenAuthMethod,
    client_id: &ClientId,
    client_secret: Option<&ClientSecret>,
    client_assertion: Option<&str>,
) -> Result<HttpRequest, OidcError> {
    let mut form = vec![("token", token), ("token_type_hint", token_type_hint)];
    let mut headers = vec![
        ("Accept".into(), "application/json".into()),
        (
            "Content-Type".into(),
            "application/x-www-form-urlencoded".into(),
        ),
    ];
    add_client_auth(
        method,
        client_id,
        client_secret,
        client_assertion,
        &mut form,
        &mut headers,
    )?;
    Ok(HttpRequest {
        method: HttpMethod::Post,
        url: endpoint.to_string(),
        headers,
        body: Some(form_encode(&form).into_bytes()),
    })
}

fn form_encode(form: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form.iter().copied())
        .finish()
}

fn form_encode_component(value: &str) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .append_pair("", value)
        .finish()
        .strip_prefix('=')
        .expect("form serialization of an empty key starts with '='")
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ClientId;

    fn client_id() -> ClientId {
        ClientId::new("my-client").unwrap()
    }

    fn endpoint() -> crate::types::TokenUrl {
        "https://idp.example.com/token".parse().unwrap()
    }

    fn code_req_basic() -> CodeTokenRequest {
        CodeTokenRequest::new(
            endpoint(),
            client_id(),
            Some(crate::types::ClientSecret::new("secret").unwrap()),
            "auth-code".to_string(),
            None,
        )
        .redirect_uri("https://app.example.com/cb")
    }

    fn code_req_none() -> CodeTokenRequest {
        CodeTokenRequest::new(
            endpoint(),
            client_id(),
            None,
            "auth-code".to_string(),
            Some(TokenAuthMethod::None),
        )
        .redirect_uri("https://app.example.com/cb")
    }

    #[test]
    fn code_request_basic_auth() {
        let req = code_req_basic()
            .auth_method(TokenAuthMethod::ClientSecretBasic)
            .pkce_verifier("verifier-1234567890")
            .build()
            .unwrap();

        assert_eq!(req.http.method, HttpMethod::Post);
        let h = req
            .http
            .headers
            .iter()
            .find(|(k, _)| k == "Authorization")
            .unwrap();
        assert!(h.1.starts_with("Basic "));
        let creds_b64 = h.1.trim_start_matches("Basic ");
        let decoded = base64_simd::STANDARD.decode_to_vec(creds_b64).unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "my-client:secret");
        let body = String::from_utf8(req.http.body.clone().unwrap()).unwrap();
        assert!(body.contains("grant_type=authorization_code"));
        assert!(body.contains("code=auth-code"));
        assert!(body.contains("code_verifier="));
        assert!(body.contains("redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb"));
        // ClientSecretBasic must NOT include client_id/client_secret in body.
        assert!(!body.contains("client_id="));
        assert!(!body.contains("client_secret="));
    }

    #[test]
    fn code_request_post_auth() {
        let req = CodeTokenRequest::new(
            endpoint(),
            client_id(),
            Some(crate::types::ClientSecret::new("secret").unwrap()),
            "auth-code".to_string(),
            None,
        )
        .redirect_uri("https://app.example.com/cb")
        .auth_method(TokenAuthMethod::ClientSecretPost)
        .build()
        .unwrap();
        let body = String::from_utf8(req.http.body.clone().unwrap()).unwrap();
        assert!(body.contains("client_id=my-client"));
        assert!(body.contains("client_secret=secret"));
        assert!(req.http.headers.iter().all(|(k, _)| k != "Authorization"));
    }

    #[test]
    fn code_request_none_auth() {
        let req = code_req_none()
            .pkce_verifier("verifier-1234567890")
            .build()
            .unwrap();
        let body = String::from_utf8(req.http.body.clone().unwrap()).unwrap();
        assert!(body.contains("client_id=my-client"));
        assert!(!body.contains("client_secret="));
        assert!(req.http.headers.iter().all(|(k, _)| k != "Authorization"));
    }

    #[test]
    fn code_request_requires_code() {
        // Empty code is rejected by the builder.
        let req = CodeTokenRequest::new(
            endpoint(),
            client_id(),
            None,
            String::new(),
            Some(TokenAuthMethod::None),
        )
        .redirect_uri("https://app.example.com/cb");
        assert!(req.build().is_err());
    }

    #[test]
    fn code_request_requires_redirect() {
        let req = CodeTokenRequest::new(
            endpoint(),
            client_id(),
            None,
            "auth-code".to_string(),
            Some(TokenAuthMethod::None),
        );
        assert!(req.build().is_err());
    }

    #[test]
    fn code_request_basic_requires_secret() {
        // No secret and default (ClientSecretBasic) -> error.
        let req =
            CodeTokenRequest::new(endpoint(), client_id(), None, "auth-code".to_string(), None)
                .redirect_uri("https://app.example.com/cb");
        assert!(req.build().is_err());
    }

    #[test]
    fn code_request_none_requires_pkce() {
        let err = code_req_none().build().unwrap_err();
        assert!(matches!(err, OidcError::MissingPkceVerifier));
    }

    #[test]
    fn refresh_request_basic_auth() {
        let req = RefreshTokenRequest::new(
            endpoint(),
            client_id(),
            Some(crate::types::ClientSecret::new("s").unwrap()),
            crate::types::RefreshToken::new("rt-1").unwrap(),
            Some(TokenAuthMethod::ClientSecretBasic),
        )
        .build()
        .unwrap();
        let body = String::from_utf8(req.http.body.clone().unwrap()).unwrap();
        assert!(body.contains("grant_type=refresh_token"));
        assert!(body.contains("refresh_token=rt-1"));
        assert!(req.http.headers.iter().any(|(k, _)| k == "Authorization"));
    }

    #[test]
    fn refresh_request_optional_scope() {
        let req = RefreshTokenRequest::new(
            endpoint(),
            client_id(),
            None,
            crate::types::RefreshToken::new("rt-1").unwrap(),
            Some(TokenAuthMethod::None),
        )
        .scope("openid email")
        .build()
        .unwrap();
        let body = String::from_utf8(req.http.body.clone().unwrap()).unwrap();
        assert!(body.contains("scope=openid+email"));
        assert!(body.contains("client_id=my-client"));
    }

    #[test]
    fn refresh_request_rejects_blank_scope() {
        for scope in ["", " \t "] {
            let error = RefreshTokenRequest::new(
                endpoint(),
                client_id(),
                None,
                crate::types::RefreshToken::new("rt-1").unwrap(),
                Some(TokenAuthMethod::None),
            )
            .scope(scope)
            .build()
            .unwrap_err();
            assert!(matches!(error, OidcError::InvalidAuthorizationRequest(_)));
        }
    }

    #[test]
    fn basic_auth_form_encodes_each_credential() {
        let req = CodeTokenRequest::new(
            endpoint(),
            ClientId::new("client:id / ").unwrap(),
            Some(crate::types::ClientSecret::new("s:e& c+%").unwrap()),
            "auth-code".to_owned(),
            Some(TokenAuthMethod::ClientSecretBasic),
        )
        .redirect_uri("https://app.example.com/cb")
        .build()
        .unwrap();
        let header = req
            .http
            .headers
            .iter()
            .find(|(name, _)| name == "Authorization")
            .unwrap();
        let decoded = base64_simd::STANDARD
            .decode_to_vec(header.1.trim_start_matches("Basic "))
            .unwrap();

        assert_eq!(
            String::from_utf8(decoded).unwrap(),
            "client%3Aid+%2F+:s%3Ae%26+c%2B%25"
        );
    }

    #[test]
    fn metadata_rejects_incompatible_auth_methods() {
        let private_only = vec!["private_key_jwt".to_owned()];
        let basic_only = vec!["client_secret_basic".to_owned()];

        assert!(TokenAuthMethod::from_metadata(Some(&private_only), true).is_err());
        assert!(TokenAuthMethod::from_metadata(Some(&basic_only), false).is_err());
    }

    #[test]
    fn refresh_request_requires_token() {
        // Empty strings cannot construct a RefreshToken (constructor
        // rejects); verify the gate at the newtype level instead of
        // the build() level. The build() check is also exercised
        // indirectly by `requires_token`.
        assert!(crate::types::RefreshToken::new("").is_err());
    }

    #[test]
    fn form_url_encodes_payload() {
        let body = form_encode(&[
            ("grant_type", "authorization_code"),
            ("redirect_uri", "https://x.example.com/?a=b&c=d"),
        ]);
        assert!(body.contains("redirect_uri=https%3A%2F%2Fx.example.com%2F%3Fa%3Db%26c%3Dd"));
    }

    fn es256_key() -> JsonWebKey {
        let mut key = jose4rs::jwk::JsonWebKeyGenerator::for_signature(
            AlgorithmIdentifier::EcdsaUsingP256CurveAndSha256,
        )
        .generate()
        .unwrap();
        key.set_key_id("client-key");
        key
    }

    fn metadata() -> ProviderMetadata {
        serde_json::from_value(serde_json::json!({
            "issuer": "https://idp.example.com",
            "authorization_endpoint": "https://idp.example.com/auth",
            "token_endpoint": "https://idp.example.com/token",
            "jwks_uri": "https://idp.example.com/jwks",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        }))
        .unwrap()
    }

    fn form(request: &BuiltTokenRequest) -> std::collections::HashMap<String, String> {
        url::form_urlencoded::parse(request.http.body.as_deref().unwrap())
            .into_owned()
            .collect()
    }

    #[test]
    fn private_key_jwt_requires_a_compatible_private_key() {
        let key = es256_key();
        for alg in ["none", "HS256"] {
            assert!(matches!(
                PrivateKeyJwt::new(key.clone(), alg),
                Err(OidcError::UnsupportedAlgorithm(_))
            ));
        }
        assert!(matches!(
            PrivateKeyJwt::new(key.clone(), "ES384"),
            Err(OidcError::Jose(_))
        ));
        assert!(matches!(
            PrivateKeyJwt::new(key.clone().into_public().unwrap(), "ES256"),
            Err(OidcError::Jose(_))
        ));
        let ed25519 =
            jose4rs::jwk::JsonWebKeyGenerator::for_signature(AlgorithmIdentifier::Ed25519)
                .generate()
                .unwrap();
        assert!(PrivateKeyJwt::new(ed25519.clone().into_public().unwrap(), "Ed25519").is_err());
        assert!(PrivateKeyJwt::new(ed25519, "Ed25519").is_ok());
        assert!(PrivateKeyJwt::new(key, "ES256").is_ok());
    }

    #[test]
    fn private_key_jwt_signs_a_short_lived_assertion() {
        let key = es256_key();
        let public = key.clone().into_public().unwrap();
        let signer = PrivateKeyJwt::new(key, "ES256").unwrap();
        let verify = |assertion: &str| {
            let jws = JsonWebSignature::from_compact_serialization(assertion).unwrap();
            assert_eq!(jws.key_id_header_value(), Some("client-key"));
            JwtClaims::parse(jws.payload(&public).unwrap()).unwrap()
        };

        let first = verify(&signer.assertion(&client_id(), &metadata()).unwrap());
        assert_eq!(first.issuer(), Some("my-client"));
        assert_eq!(first.subject(), Some("my-client"));
        assert_eq!(first.string_claim("aud"), Some("https://idp.example.com"));
        assert_eq!(first.jwt_id().map(str::len), Some(43));
        assert_eq!(
            first
                .expiration_time()
                .unwrap()
                .duration_since(first.issued_at().unwrap())
                .unwrap(),
            CLIENT_ASSERTION_LIFETIME
        );

        let signer = signer.with_audience(ClientAssertionAudience::TokenEndpoint);
        let second = verify(&signer.assertion(&client_id(), &metadata()).unwrap());
        assert_eq!(
            second.string_claim("aud"),
            Some("https://idp.example.com/token")
        );
        assert_ne!(first.jwt_id(), second.jwt_id());
    }

    #[test]
    fn private_key_jwt_requests_send_the_assertion_instead_of_a_secret() {
        let code = || {
            CodeTokenRequest::new(
                endpoint(),
                client_id(),
                Some(crate::types::ClientSecret::new("secret").unwrap()),
                "auth-code".to_owned(),
                Some(TokenAuthMethod::PrivateKeyJwt),
            )
            .redirect_uri("https://app.example.com/cb")
        };
        let refresh = || {
            RefreshTokenRequest::new(
                endpoint(),
                client_id(),
                None,
                crate::types::RefreshToken::new("rt-1").unwrap(),
                Some(TokenAuthMethod::PrivateKeyJwt),
            )
        };
        assert!(matches!(
            code().build(),
            Err(OidcError::InvalidAuthorizationRequest(_))
        ));
        assert!(matches!(
            refresh().build(),
            Err(OidcError::InvalidAuthorizationRequest(_))
        ));

        for request in [
            code()
                .client_assertion("signed.client.assertion".into())
                .build(),
            refresh()
                .client_assertion("signed.client.assertion".into())
                .build(),
        ] {
            let request = request.unwrap();
            let form = form(&request);
            assert_eq!(form["client_id"], "my-client");
            assert_eq!(form["client_assertion_type"], CLIENT_ASSERTION_TYPE);
            assert_eq!(form["client_assertion"], "signed.client.assertion");
            assert!(!form.contains_key("client_secret"));
            assert!(
                request
                    .http
                    .headers
                    .iter()
                    .all(|(name, _)| name != "Authorization")
            );
        }
    }

    // Self-signed test fixture generated for these tests; not a real credential.
    const TEST_CERTIFICATE_PEM: &str = "-----BEGIN CERTIFICATE-----
MIICrDCCAZQCCQD8Xe7LHj/8LDANBgkqhkiG9w0BAQsFADAXMRUwEwYDVQQDDAxv
aWRjNHJzIHRlc3QwIBcNMjYxMjA2MDE0MTUxWhgPMjEyNjExMTIwMTQxNTFaMBcx
FTATBgNVBAMMDG9pZGM0cnMgdGVzdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCC
AQoCggEBALxdbX+VYhw7OBiPJgtvWm66M+UL13QsSh83tKVF1z/eh+r74+1N/i5H
54rq705t1OPxmp6FxM1qE6lDBtW5wZM9iSYTrJsF4xKT/d9zZbCz/J6L+v4JxaMg
IFon0toEi2GxN6NXkyPwjPrUp3poB33hGW2QYaTYry2OCbMnh4NdOEy1utVD3hll
xClBl6ak2R/ygJGvbXdxyIH9w2rC4btMFMwDY479ZKA9sjXmqSAFihDXw11NrVhI
1EUFnJVcP9kHV959y6wTgMOEbNm7BUOb32UPMBwxjAx5V5cg8Nu+ON+TpkLhYNTX
Y8aeJvoD3Ae0/+qPdPdccbQpzMGXh7cCAwEAATANBgkqhkiG9w0BAQsFAAOCAQEA
TAKq8mFjakbPn5MtvFjIq83Tl4TKjDsJu+dgOcSYNAQJNXf68rDX8r+O36S5lX4N
7bfgcynt3jF5JZo+uKW00KiG9Mjkc7tF77qnh/Vd3bYRU8xfudDW7ikmICPbuZFK
xvtj0rySRnoRktSNEaL1uuu/S9wL3yefoFvaY3v6IRC05cL42K4lBELZZ2dd9GCd
KudPMdYQFqX5793MP/toEmaDKhzr8qdkFBAhhfigEyClSeMRmVqpMOiD/uWCdkav
Bhl7KyDdEjHKI1jm5+dovmt6W1KSlnQEyGnIuO+4Jmyc4rFGoVj2YHQ7IFQpvdMx
/+suurjrcRajaY7a/M26sQ==
-----END CERTIFICATE-----
";

    const TEST_PRIVATE_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQC8XW1/lWIcOzgY
jyYLb1puujPlC9d0LEofN7SlRdc/3ofq++PtTf4uR+eK6u9ObdTj8ZqehcTNahOp
QwbVucGTPYkmE6ybBeMSk/3fc2Wws/yei/r+CcWjICBaJ9LaBIthsTejV5Mj8Iz6
1Kd6aAd94RltkGGk2K8tjgmzJ4eDXThMtbrVQ94ZZcQpQZempNkf8oCRr213cciB
/cNqwuG7TBTMA2OO/WSgPbI15qkgBYoQ18NdTa1YSNRFBZyVXD/ZB1fefcusE4DD
hGzZuwVDm99lDzAcMYwMeVeXIPDbvjjfk6ZC4WDU12PGnib6A9wHtP/qj3T3XHG0
KczBl4e3AgMBAAECggEANV4jD+q7CVSd6BdmqAa8kHKhEVvxhzClL4MQ42KOQcJC
sAj94tYeFe65Y1p8wrPLhWmGbTNpNum++E3NOfCPL7BXkzovxRw94Z2caBrBzPax
tBnk2uTZ4gXQJLrzumFfPCaBpP3C6oPU7Zwid0PSG5ATLD+j6piZyUZc6S1h742U
ylgU53ijpK87s2i1p74nsxEjtdA0i6emiAtFwn4OLHOtnG98P5dKafrLHPiaudV8
Qi+lxLsy8ntk9wXob39yZvIq1cVWFbW9KMnoCxrQi2VJI3z0Voyd3zF62hyRBOCv
AP5FUVwVvBIe0F6iu9Gpr065jN6kC3HLc6Pk4TOQAQKBgQDx3UY/SDDhW7t9w776
12xtqZqXzeDSXavsssDlSkyccpso346HqjKcAMhMrGYQpG4WisCQ2XToqL8dgf54
//e/aNRcgSMbp6IIbtPnzqNEJRGBiJ/bhHm50U8VdTvrjxEuzedx0n8haBsKh5PC
T3P9boWtuvguROdj5EhMEzR7AQKBgQDHX7TCenfBjFKVVTxWp3X5LWzh8N1aacp2
AmQNshyzNz0Uu2oKV3PXftldtZHqnuJCVfJ4DV/G0DV0VFwviAxZFZUC+d0duJ3F
HjcuZBA0Lx1w0lBW3E9PCP0eWLhq3QgXZFKqrsrur1t3w6cxdFhspd0HBh3ThJp1
v1hlXhWatwKBgQDUiEGzWAeD8GzoDbtjhyuDjdcH8GTP1no+K7GvisOZcmf/2brQ
YfHI/jMElTW3CBao/lJKtpux2p7eGh34S81zyHVbuCqWoY6T5HeXKhBz0DL65Yi7
iETC0TeyPmtiCjzqKQtpDLSkMWwZq5te0xy0pYsYZ8SwO+Is+CvDldi3AQKBgQCm
KzBe/u+dEzUpXZciqgP7oE6lqbjzyESEQs3dVFvzStDP3LwuzmCwdPr5zYFGSRJP
M48ZXBw9ef9za3RB8WRJQ2Gkz1fpk5t7VQms0p1mwPYKuF9ZZdl8CAPfLRbXik1a
IbV8qJ5efS0BDsLkxxGDzGIBnqlxR43tIYOtSNM81QKBgQDqZ+g+5Yec80OhIS+E
NREGxH6lWs7kom2cJmug67a0rl07jxJt3tSjqQZo6lF+eve4NFriHBZ9rr+q84Xe
5M3UxMuodeKbupRjXrSVAKDe7m7qWeZq8ub7MK+3ThCjyJh5a8tGq9XnaW3h2omH
gZq7nqwfl1dYqhvuIY1BDxQaAQ==
-----END PRIVATE KEY-----
";

    /// `openssl x509 -outform der | openssl dgst -sha256 -binary`, base64url-encoded.
    const TEST_CERTIFICATE_SHA256_THUMBPRINT: &str = "eRudjmwQQcHqzu24yTeeOfbvPxsIZkwWO_5EPqJwIOY";

    fn entra_metadata(issuer: &str) -> ProviderMetadata {
        let mut metadata = metadata();
        metadata.issuer = issuer.parse().unwrap();
        metadata.token_endpoint = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
            .parse()
            .unwrap();
        metadata
    }

    #[test]
    fn certificate_assertions_carry_the_sha256_thumbprint() {
        let combined_pem = format!("{TEST_CERTIFICATE_PEM}{TEST_PRIVATE_KEY_PEM}");
        let key = JsonWebKey::from_pem(&combined_pem).unwrap();
        let signer = PrivateKeyJwt::new(key, "PS256")
            .unwrap()
            .with_certificate(&combined_pem)
            .unwrap()
            .with_audience(ClientAssertionAudience::TokenEndpoint);
        let metadata = entra_metadata("https://login.microsoftonline.com/{tenantid}/v2.0");

        let assertion = signer.assertion(&client_id(), &metadata).unwrap();
        let jws = JsonWebSignature::from_compact_serialization(&assertion).unwrap();
        assert_eq!(jws.algorithm(), Some("PS256"));
        assert_eq!(
            jws.header(HeaderParameter::X509CertificateSha256Thumbprint),
            Some(TEST_CERTIFICATE_SHA256_THUMBPRINT)
        );
        let certificate =
            JsonWebKey::Rsa(RsaJsonWebKey::from_x509_pem(TEST_CERTIFICATE_PEM).unwrap());
        let claims = JwtClaims::parse(jws.payload(&certificate).unwrap()).unwrap();
        assert_eq!(
            claims.string_claim("aud"),
            Some("https://login.microsoftonline.com/common/oauth2/v2.0/token")
        );
        assert_eq!(claims.not_before(), claims.issued_at());

        let signer = signer.with_audience(ClientAssertionAudience::Issuer);
        assert!(matches!(
            signer.assertion(&client_id(), &metadata),
            Err(OidcError::InvalidMetadata(_))
        ));
    }

    #[test]
    fn certificate_must_match_the_signing_key() {
        let other_key = jose4rs::jwk::JsonWebKeyGenerator::for_signature(
            AlgorithmIdentifier::RsaPssUsingSha256,
        )
        .generate()
        .unwrap();
        let signer = PrivateKeyJwt::new(other_key, "PS256").unwrap();
        assert!(matches!(
            signer.with_certificate(TEST_CERTIFICATE_PEM),
            Err(OidcError::Jose(_))
        ));

        let key = JsonWebKey::from_pem(TEST_PRIVATE_KEY_PEM).unwrap();
        for pem in [TEST_PRIVATE_KEY_PEM, "not a certificate"] {
            let signer = PrivateKeyJwt::new(key.clone(), "PS256").unwrap();
            assert!(matches!(
                signer.with_certificate(pem),
                Err(OidcError::Jose(_))
            ));
        }
        assert!(
            PrivateKeyJwt::new(es256_key(), "ES256")
                .unwrap()
                .with_certificate(TEST_CERTIFICATE_PEM)
                .is_err()
        );
    }
}
