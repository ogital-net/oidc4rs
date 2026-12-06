//! Sign in with Apple helpers.

use std::time::{Duration, SystemTime};

use jose4rs::jwk::JsonWebKey;
use jose4rs::jwt::JwtClaims;

use crate::client::ClientSecretProvider;
use crate::error::OidcError;
use crate::flow::token::PrivateKeyJwt;
use crate::transport::http::BoxFuture;
use crate::types::{ClientId, ClientSecret};

/// Sign in with Apple issuer identifier and client secret audience.
pub const APPLE_ISSUER: &str = "https://appleid.apple.com";

/// Lifetime of each generated client secret. Apple accepts up to six months.
pub const APPLE_CLIENT_SECRET_LIFETIME: Duration = Duration::from_secs(5 * 60);

/// Signs the ES256 JWT that Sign in with Apple requires as a client secret.
///
/// Install it with [`Client::with_client_secret_provider`](crate::client::Client::with_client_secret_provider)
/// and [`TokenAuthMethod::ClientSecretPost`](crate::flow::token::TokenAuthMethod::ClientSecretPost).
/// A new secret is signed for each token or revocation request.
#[derive(Debug)]
pub struct AppleClientSecret {
    team_id: String,
    client_id: ClientId,
    signer: PrivateKeyJwt,
}

impl AppleClientSecret {
    /// Uses the developer `team_id`, the `key_id` and PKCS#8 PEM contents of a
    /// Sign in with Apple `.p8` key, and the Services ID or bundle ID that the
    /// client uses as its `client_id`.
    ///
    /// # Errors
    /// Returns [`OidcError::InvalidMetadata`] for an empty team or key ID, or
    /// [`OidcError::Jose`] if the PEM is not a P-256 private key.
    pub fn new(
        team_id: impl Into<String>,
        key_id: impl Into<String>,
        private_key_pem: &str,
        client_id: ClientId,
    ) -> Result<Self, OidcError> {
        let team_id = team_id.into();
        let key_id = key_id.into();
        if team_id.is_empty() || key_id.is_empty() {
            return Err(OidcError::InvalidMetadata(
                "Apple team ID and key ID must not be empty".into(),
            ));
        }
        let mut key = JsonWebKey::from_pem(private_key_pem)?;
        key.set_key_id(key_id);
        Ok(Self {
            team_id,
            client_id,
            signer: PrivateKeyJwt::new(key, "ES256")?,
        })
    }

    fn sign(&self) -> Result<ClientSecret, OidcError> {
        let now = SystemTime::now();
        let mut claims = JwtClaims::new();
        claims.set_issuer(&self.team_id);
        claims.set_subject(self.client_id.as_str());
        claims.set_string_claim("aud", APPLE_ISSUER)?;
        claims.set_issued_at(now);
        claims.set_expiration_time(now + APPLE_CLIENT_SECRET_LIFETIME);
        ClientSecret::new(self.signer.sign(&claims)?)
    }
}

impl ClientSecretProvider for AppleClientSecret {
    fn client_secret(&self) -> BoxFuture<'_, Result<ClientSecret, OidcError>> {
        Box::pin(std::future::ready(self.sign()))
    }
}

#[cfg(test)]
mod tests {
    use jose4rs::jwk::{JsonWebKeyGenerator, OutputControlLevel};
    use jose4rs::jws::{AlgorithmIdentifier, JsonWebSignature};
    use jose4rs::jwx::JsonWebStructure as _;

    use super::*;

    fn private_key(alg: AlgorithmIdentifier) -> JsonWebKey {
        JsonWebKeyGenerator::for_signature(alg).generate().unwrap()
    }

    fn client_id() -> ClientId {
        ClientId::new("com.example.web").unwrap()
    }

    #[tokio::test]
    async fn signs_an_es256_client_secret_for_apple() {
        let key = private_key(AlgorithmIdentifier::EcdsaUsingP256CurveAndSha256);
        let pem = key.to_pem(OutputControlLevel::IncludePrivate).unwrap();
        let provider =
            AppleClientSecret::new("TEAM123456", "KEY1234567", &pem, client_id()).unwrap();

        let secret = provider.client_secret().await.unwrap();
        let jws = JsonWebSignature::from_compact_serialization(secret.as_str()).unwrap();
        assert_eq!(jws.algorithm(), Some("ES256"));
        assert_eq!(jws.key_id_header_value(), Some("KEY1234567"));
        let public = key.into_public().unwrap();
        let claims = JwtClaims::parse(jws.payload(&public).unwrap()).unwrap();
        assert_eq!(claims.issuer(), Some("TEAM123456"));
        assert_eq!(claims.subject(), Some("com.example.web"));
        assert_eq!(claims.string_claim("aud"), Some(APPLE_ISSUER));
        assert_eq!(
            claims
                .expiration_time()
                .unwrap()
                .duration_since(claims.issued_at().unwrap())
                .unwrap(),
            APPLE_CLIENT_SECRET_LIFETIME
        );
    }

    #[test]
    fn rejects_unusable_keys_and_identifiers() {
        let key = private_key(AlgorithmIdentifier::EcdsaUsingP256CurveAndSha256);
        let pem = key.to_pem(OutputControlLevel::IncludePrivate).unwrap();
        let public_pem = key.to_pem(OutputControlLevel::PublicOnly).unwrap();
        let ed25519_pem = private_key(AlgorithmIdentifier::Ed25519)
            .to_pem(OutputControlLevel::IncludePrivate)
            .unwrap();

        for (team_id, key_id) in [("", "KEY"), ("TEAM", "")] {
            assert!(matches!(
                AppleClientSecret::new(team_id, key_id, &pem, client_id()),
                Err(OidcError::InvalidMetadata(_))
            ));
        }
        for pem in [public_pem.as_str(), ed25519_pem.as_str(), "not a key"] {
            assert!(matches!(
                AppleClientSecret::new("TEAM", "KEY", pem, client_id()),
                Err(OidcError::Jose(_))
            ));
        }
    }
}
