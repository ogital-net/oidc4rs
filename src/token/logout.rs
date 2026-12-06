//! Logout token verification for `OpenID` Connect Back-Channel Logout 1.0.
//!
//! Applies section 2.6 of the specification: the signature, `alg`, `iss`,
//! `aud`, `iat`, and `exp` are checked as for ID tokens, and the token must
//! carry `jti`, the back-channel logout event, and `sub` or `sid`, but not
//! `nonce`. [`Client::verify_backchannel_logout`](crate::client::Client::verify_backchannel_logout)
//! also rejects a replayed `jti`.

use std::time::{Duration, SystemTime};

use jose4rs::error::JoseError;
use jose4rs::jwa::AlgorithmConstraints;
use jose4rs::jwk::{AsyncHttpsJwks, AsyncJwksFetcher};
use jose4rs::jws::AlgorithmIdentifier;
use jose4rs::jwt::{InvalidJwtError, JwtClaims, JwtConsumerBuilder};
use jose4rs::jwx::JsonWebStructure as _;

use crate::error::OidcError;
use crate::token::response::parse_jwt_jws;
use crate::token::verify::{
    DEFAULT_ALLOWED_ALGS, check_alg, check_jwt_type, permit_algorithms, resolve_key,
    supported_algorithm,
};

/// `events` member that identifies a back-channel logout token.
pub const BACKCHANNEL_LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// Extracts the `logout_token` parameter from a back-channel logout request.
///
/// Pass the raw body of a POST with content type
/// `application/x-www-form-urlencoded`, after applying a body size limit.
/// Other parameters are ignored.
///
/// # Errors
/// Returns [`OidcError::InvalidLogoutRequest`] if `logout_token` is missing,
/// empty, or repeated.
pub fn parse_backchannel_logout_request(body: &[u8]) -> Result<String, OidcError> {
    let mut logout_token = None;
    for (name, value) in url::form_urlencoded::parse(body) {
        if name == "logout_token" && logout_token.replace(value.into_owned()).is_some() {
            return Err(OidcError::InvalidLogoutRequest(
                "logout_token appears more than once".into(),
            ));
        }
    }
    logout_token
        .filter(|token| !token.is_empty())
        .ok_or_else(|| OidcError::InvalidLogoutRequest("missing logout_token".into()))
}

/// A verified logout token. End the RP sessions that match its `sid` or `sub`.
#[derive(Clone)]
pub struct LogoutToken {
    issuer: String,
    subject: Option<String>,
    session_id: Option<String>,
    jwt_id: String,
    expires_at: SystemTime,
    claims: JwtClaims,
}

impl std::fmt::Debug for LogoutToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LogoutToken")
            .field("issuer", &self.issuer)
            .field("has_subject", &self.subject.is_some())
            .field("has_session_id", &self.session_id.is_some())
            .finish_non_exhaustive()
    }
}

impl LogoutToken {
    /// Returns the issuer that sent the token.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Returns the subject whose sessions should end, if present.
    #[must_use]
    pub fn subject(&self) -> Option<&str> {
        self.subject.as_deref()
    }

    /// Returns the provider session ID (`sid`), if present. Compare it with the
    /// `sid` claim of the ID token that established each RP session.
    #[must_use]
    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    /// Returns the unique token identifier (`jti`).
    #[must_use]
    pub fn jwt_id(&self) -> &str {
        &self.jwt_id
    }

    /// Returns the token expiration time (`exp`).
    #[must_use]
    pub fn expires_at(&self) -> SystemTime {
        self.expires_at
    }

    /// Returns all verified claims.
    #[must_use]
    pub fn claims(&self) -> &JwtClaims {
        &self.claims
    }

    pub(crate) fn replay_key(&self) -> String {
        // The issuer is a URL, so it cannot contain the NUL separator.
        let digest = crate::crypto::sha256(format!("{}\0{}", self.issuer, self.jwt_id).as_bytes());
        format!(
            "oidc4rs:logout-jti:{}",
            base64_simd::URL_SAFE_NO_PAD.encode_to_string(digest)
        )
    }
}

/// Validation policy for back-channel logout tokens.
#[derive(Debug)]
pub struct LogoutTokenVerifier {
    expected_issuer: String,
    expected_audience: String,
    allowed_algs: Vec<String>,
    algorithm_constraints: AlgorithmConstraints<AlgorithmIdentifier>,
    clock_skew: Duration,
}

impl LogoutTokenVerifier {
    /// Builds a verifier with the supported asymmetric algorithm allow-list. Use
    /// [`Client::logout_token_verifier`](crate::client::Client::logout_token_verifier)
    /// for the client's registered ID-token signing algorithm.
    pub fn new(expected_issuer: impl Into<String>, expected_audience: impl Into<String>) -> Self {
        Self {
            expected_issuer: expected_issuer.into(),
            expected_audience: expected_audience.into(),
            allowed_algs: Vec::new(),
            algorithm_constraints: permit_algorithms(&[]),
            clock_skew: Duration::ZERO,
        }
        .with_allowed_algs(DEFAULT_ALLOWED_ALGS.iter().map(|alg| (*alg).to_owned()))
    }

    /// Replaces the signing algorithm list. Only supported asymmetric
    /// algorithms can be used to verify a token.
    #[must_use]
    pub fn with_allowed_algs(mut self, algs: impl IntoIterator<Item = String>) -> Self {
        self.allowed_algs = algs
            .into_iter()
            .filter(|alg| supported_algorithm(alg).is_some())
            .collect();
        self.algorithm_constraints = permit_algorithms(&self.allowed_algs);
        self
    }

    /// Allows clock skew when validating time claims. The default is zero.
    #[must_use]
    pub fn with_clock_skew(mut self, clock_skew: Duration) -> Self {
        self.clock_skew = clock_skew;
        self
    }

    /// Returns the configured signing algorithm names.
    #[must_use]
    pub fn allowed_algs(&self) -> &[String] {
        &self.allowed_algs
    }

    /// Verifies a compact logout token. Does not detect replays.
    ///
    /// `jwks` must come from the trusted configuration for this verifier's
    /// issuer. Matching the `iss` claim does not establish that trust.
    ///
    /// # Errors
    /// Returns [`OidcError::InvalidLogoutToken`] if the type, signature, or
    /// claims are invalid. Also returns errors for a malformed token, a
    /// disallowed algorithm, or a verification key that cannot be resolved.
    pub async fn verify<F: AsyncJwksFetcher + Clone>(
        &self,
        raw: &str,
        jwks: &AsyncHttpsJwks<F>,
    ) -> Result<LogoutToken, OidcError> {
        let mut jws = parse_jwt_jws(raw)?;
        check_jwt_type(raw, Some("logout+jwt")).map_err(OidcError::InvalidLogoutToken)?;
        let alg = check_alg(&jws, &self.algorithm_constraints)?;
        jws.set_algorithm_constraints(&self.algorithm_constraints);
        let key = resolve_key(jwks, jws.key_id_header_value(), alg).await?;
        let payload = jws.payload(&key).map_err(|error| match error {
            JoseError::IntegrityError(message) => invalid(message),
            error => OidcError::Jose(error),
        })?;
        let claims = JwtConsumerBuilder::new()
            .set_expected_issuer(&self.expected_issuer)
            .set_expected_audience(true, false, &[self.expected_audience.as_str()])
            .set_require_issued_at()
            .set_require_expiration_time()
            .set_require_jwt_id()
            .set_prohibited_claims(&["nonce"])
            .set_allowed_clock_skew(self.clock_skew)
            .build()
            .process_to_claims(payload)
            .map_err(OidcError::InvalidLogoutToken)?;
        self.logout_token(claims)
    }

    fn logout_token(&self, claims: JwtClaims) -> Result<LogoutToken, OidcError> {
        if claims
            .audience()
            .unwrap_or_default()
            .iter()
            .any(|audience| *audience != self.expected_audience)
        {
            return Err(invalid("aud contains an untrusted additional audience"));
        }
        let subject = nonempty_string_claim(&claims, "sub")?;
        let session_id = nonempty_string_claim(&claims, "sid")?;
        if subject.is_none() && session_id.is_none() {
            return Err(invalid("logout token requires sub or sid"));
        }
        let has_logout_event = claims
            .json_claim("events")
            .and_then(|events| serde_json::from_str::<serde_json::Value>(&events).ok())
            .is_some_and(|events| {
                events
                    .get(BACKCHANNEL_LOGOUT_EVENT)
                    .is_some_and(serde_json::Value::is_object)
            });
        if !has_logout_event {
            return Err(invalid("events must contain the back-channel logout event"));
        }
        let jwt_id = claims
            .jwt_id()
            .filter(|jti| !jti.is_empty())
            .ok_or_else(|| invalid("jti must be a nonempty string"))?
            .to_owned();
        let expires_at = claims
            .expiration_time()
            .ok_or_else(|| invalid("exp is out of range"))?;
        Ok(LogoutToken {
            issuer: self.expected_issuer.clone(),
            subject,
            session_id,
            jwt_id,
            expires_at,
            claims,
        })
    }
}

fn nonempty_string_claim(claims: &JwtClaims, name: &str) -> Result<Option<String>, OidcError> {
    match claims.string_claim(name) {
        Some(value) if !value.is_empty() => Ok(Some(value.to_owned())),
        None if !claims.has_claim(name) => Ok(None),
        _ => Err(invalid(format!("{name} must be a nonempty string"))),
    }
}

fn invalid(message: impl Into<String>) -> OidcError {
    OidcError::InvalidLogoutToken(InvalidJwtError::new(message.into()))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use jose4rs::jwk::{
        FetchFuture, FetchResponse, JsonWebKey, JsonWebKeyGenerator, JsonWebKeySet,
        OutputControlLevel,
    };
    use jose4rs::jws::JsonWebSignature;
    use jose4rs::jwx::HeaderParameter;
    use serde_json::json;

    use super::*;

    const ISS: &str = "https://idp.example.com";
    const AUD: &str = "my-client";
    const KID: &str = "logout-key";

    struct StaticJwks(Vec<u8>);

    impl AsyncJwksFetcher for StaticJwks {
        fn fetch<'a>(&'a self, _url: &'a str) -> FetchFuture<'a> {
            let body = self.0.clone();
            Box::pin(async move { Ok(FetchResponse::new(body)) })
        }
    }

    fn signing_key() -> JsonWebKey {
        let mut key =
            JsonWebKeyGenerator::for_signature(AlgorithmIdentifier::EcdsaUsingP256CurveAndSha256)
                .generate()
                .unwrap();
        key.set_key_id(KID);
        key
    }

    fn jwks(key: &JsonWebKey) -> AsyncHttpsJwks<Arc<StaticJwks>> {
        let body =
            JsonWebKeySet::from_keys(vec![key.clone()]).to_json(OutputControlLevel::PublicOnly);
        AsyncHttpsJwks::new(
            "https://idp.example.com/jwks",
            Arc::new(StaticJwks(body.into_bytes())),
        )
    }

    fn sign(key: &JsonWebKey, typ: Option<&str>, claims: &serde_json::Value) -> String {
        let mut jws = JsonWebSignature::new();
        jws.set_algorithm(AlgorithmIdentifier::EcdsaUsingP256CurveAndSha256);
        jws.set_header(HeaderParameter::KeyId, KID);
        if let Some(typ) = typ {
            jws.set_header(HeaderParameter::Type, typ);
        }
        jws.set_payload(claims.to_string());
        jws.compact_serialization(key).unwrap()
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn logout_claims() -> serde_json::Value {
        let now = now();
        json!({
            "iss": ISS,
            "aud": AUD,
            "iat": now,
            "exp": now + 120,
            "jti": "logout-1",
            "sid": "session-1",
            "events": { "http://schemas.openid.net/event/backchannel-logout": {} },
        })
    }

    fn verifier() -> LogoutTokenVerifier {
        LogoutTokenVerifier::new(ISS, AUD).with_allowed_algs(["ES256".to_owned()])
    }

    #[tokio::test]
    async fn accepts_logout_tokens_with_sid_or_sub() {
        let key = signing_key();
        let jwks = jwks(&key);
        for typ in [
            None,
            Some("logout+jwt"),
            Some("application/logout+jwt"),
            Some("JWT"),
        ] {
            let token = verifier()
                .verify(&sign(&key, typ, &logout_claims()), &jwks)
                .await
                .unwrap();
            assert_eq!(token.issuer(), ISS);
            assert_eq!(token.session_id(), Some("session-1"));
            assert_eq!(token.subject(), None);
            assert_eq!(token.jwt_id(), "logout-1");
        }

        let mut claims = logout_claims();
        claims.as_object_mut().unwrap().remove("sid");
        claims["sub"] = json!("user-1");
        let token = verifier()
            .verify(&sign(&key, Some("logout+jwt"), &claims), &jwks)
            .await
            .unwrap();
        assert_eq!(token.subject(), Some("user-1"));
        assert_eq!(token.session_id(), None);
    }

    #[tokio::test]
    async fn rejects_invalid_logout_tokens() {
        let key = signing_key();
        let jwks = jwks(&key);
        let past = now() - 60;
        for (claim, value) in [
            ("sid", None),
            ("sid", Some(json!(""))),
            ("sid", Some(json!(7))),
            ("events", None),
            ("events", Some(json!({}))),
            (
                "events",
                Some(json!({ "http://schemas.openid.net/event/backchannel-logout": "x" })),
            ),
            (
                "events",
                Some(json!({ "http://schemas.openid.net/event/other": {} })),
            ),
            ("nonce", Some(json!("nonce"))),
            ("jti", None),
            ("exp", None),
            ("exp", Some(json!(past))),
            ("aud", Some(json!([AUD, "other-client"]))),
            ("iss", Some(json!("https://attacker.example.com"))),
        ] {
            let mut claims = logout_claims();
            match value {
                Some(value) => claims[claim] = value,
                None => {
                    claims.as_object_mut().unwrap().remove(claim);
                }
            }
            let result = verifier()
                .verify(&sign(&key, Some("logout+jwt"), &claims), &jwks)
                .await;
            assert!(
                matches!(result, Err(OidcError::InvalidLogoutToken(_))),
                "{claim}: {result:?}"
            );
        }

        let result = verifier()
            .verify(&sign(&key, Some("at+jwt"), &logout_claims()), &jwks)
            .await;
        assert!(matches!(result, Err(OidcError::InvalidLogoutToken(_))));

        let result = LogoutTokenVerifier::new(ISS, AUD)
            .with_allowed_algs(["RS256".to_owned()])
            .verify(&sign(&key, None, &logout_claims()), &jwks)
            .await;
        assert!(matches!(result, Err(OidcError::UnsupportedAlgorithm(_))));
    }

    #[test]
    fn parses_a_single_logout_token_parameter() {
        assert_eq!(
            parse_backchannel_logout_request(b"logout_token=a.b.c&extra=1").unwrap(),
            "a.b.c"
        );
        for body in [
            b"".as_slice(),
            b"logout_token=",
            b"other=a.b.c",
            b"logout_token=a.b.c&logout_token=d.e.f",
        ] {
            assert!(matches!(
                parse_backchannel_logout_request(body),
                Err(OidcError::InvalidLogoutRequest(_))
            ));
        }
    }
}
