//! Crate-wide error type.

use thiserror::Error;

/// All errors surfaced by `oidc4rs`.
///
/// `From` impls for foreign error types live alongside this enum so the
/// `?` operator works uniformly across modules.
#[derive(Debug, Error)]
pub enum OidcError {
    /// Fetching the provider's discovery document failed.
    #[error("discovery failed: {0}")]
    Discovery(String),

    /// The HTTP transport could not complete a request.
    #[error("HTTP transport error: {0}")]
    Http(String),

    /// The provider metadata or another required configuration value is invalid.
    #[error("invalid provider metadata: {0}")]
    InvalidMetadata(String),

    /// A URL could not be parsed or violates the requirements of its URL type.
    #[error("invalid URL: {0}")]
    InvalidUrl(String),

    /// The ID token failed signature or claim validation.
    #[error("ID-token validation failed: {0}")]
    InvalidIdToken(#[from] jose4rs::jwt::InvalidJwtError),

    /// The authorization token response did not contain an ID token.
    #[error("missing ID token in the authorization token response")]
    MissingIdToken,

    /// The client or verifier does not match the authorization transaction.
    #[error("ID-token verifier does not match the initiating client and signing algorithm")]
    IncompatibleIdTokenVerifier,

    /// The client secret provider could not supply a secret for the request.
    #[error("client secret unavailable")]
    ClientSecretUnavailable,

    /// The token endpoint did not return HTTP 200.
    #[error("token endpoint error (status {status}): {error}")]
    TokenEndpoint {
        /// HTTP response status.
        status: u16,
        /// Provider error code, or `invalid_response` for an unrecognized body.
        error: String,
        /// Optional provider-supplied diagnostic text.
        error_description: Option<String>,
    },

    /// The `UserInfo` endpoint did not return HTTP 200.
    #[error("userinfo error (status {status}): {error}")]
    UserInfo {
        /// HTTP response status.
        status: u16,
        /// Provider error code, or `invalid_response` for an unrecognized body.
        error: String,
        /// Optional provider-supplied diagnostic text.
        error_description: Option<String>,
    },

    /// The revocation endpoint did not return HTTP 200.
    #[error("token revocation error (status {status}): {error}")]
    TokenRevocation {
        /// HTTP response status.
        status: u16,
        /// Provider error code, or `invalid_response` for an unrecognized body.
        error: String,
        /// Optional provider-supplied diagnostic text.
        error_description: Option<String>,
    },

    /// The signed `UserInfo` response failed signature or claim validation.
    #[error("signed UserInfo validation failed: {0}")]
    InvalidUserInfoJwt(#[source] jose4rs::jwt::InvalidJwtError),

    /// The `UserInfo` media type did not match the client's response policy.
    #[error("unexpected UserInfo Content-Type")]
    UnexpectedUserInfoContentType,

    /// The response subject differs from the verified ID-token subject.
    #[error("UserInfo subject does not match the ID-token subject")]
    UserInfoSubjectMismatch,

    /// An underlying JOSE operation failed.
    #[error("JOSE error: {0}")]
    Jose(#[from] jose4rs::error::JoseError),

    /// No verification key matched the token header.
    #[error("no matching JWK for kid={kid:?}, alg={alg}")]
    NoMatchingJwk {
        /// Key identifier from the token header, if present.
        kid: Option<String>,
        /// Signing algorithm from the token header.
        alg: String,
    },

    /// The `at_hash` claim does not match the access token.
    #[error("at_hash mismatch")]
    AtHashMismatch,

    /// An access token is required to validate the ID token's `at_hash` claim.
    #[error("missing access token for at_hash validation")]
    MissingAccessTokenForAtHash,

    /// The signing algorithm is unsupported or disallowed by policy.
    #[error("unsupported signing algorithm: {0}")]
    UnsupportedAlgorithm(String),

    /// Reading or writing pending authorization state failed.
    #[error("key-value store error: {0}")]
    Kv(#[source] crate::transport::kv::KvError),

    /// A JSON value could not be parsed or serialized.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// A claim could not be decoded as base64url.
    #[error("base64 decode error: {0}")]
    Base64(#[from] base64_simd::Error),

    /// An authorization callback was invalid or reported a provider error.
    #[error("authorization response error: {0}")]
    AuthorizationResponse(#[from] crate::flow::callback::CallbackError),

    /// Required authorization inputs are missing or inconsistent.
    #[error("invalid authorization request: {0}")]
    InvalidAuthorizationRequest(String),

    /// A token exchange required a PKCE verifier but none was supplied.
    #[error("missing PKCE verifier in pending request")]
    MissingPkceVerifier,

    /// The token endpoint returned an access-token type other than Bearer.
    #[error("unsupported access-token type; expected Bearer")]
    UnsupportedTokenType,

    /// The pending authorization request is too old to complete.
    #[error("pending authorization request has expired")]
    PendingAuthorizationExpired,

    /// The pending authorization request is dated in the future.
    #[error("pending authorization request timestamp is in the future")]
    PendingAuthorizationFromFuture,

    /// The back-channel logout request is malformed.
    #[error("invalid back-channel logout request: {0}")]
    InvalidLogoutRequest(String),

    /// The logout token failed signature or claim validation.
    #[error("logout token validation failed: {0}")]
    InvalidLogoutToken(#[source] jose4rs::jwt::InvalidJwtError),

    /// A logout token with the same issuer and `jti` was already accepted.
    #[error("logout token was already processed")]
    LogoutTokenReplayed,
}

impl From<crate::transport::kv::KvError> for OidcError {
    fn from(err: crate::transport::kv::KvError) -> Self {
        OidcError::Kv(err)
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;
    use crate::transport::kv::KvError;
    use jose4rs::jwt::InvalidJwtError;

    #[test]
    fn wrapped_errors_expose_their_sources() {
        let error = OidcError::from(KvError::InvalidTtl);
        assert!(error.source().expect("KV error source").is::<KvError>());

        let error = OidcError::InvalidUserInfoJwt(InvalidJwtError::new("invalid claims"));
        assert!(
            error
                .source()
                .expect("JWT error source")
                .is::<InvalidJwtError>()
        );
    }
}
