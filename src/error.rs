//! Crate-wide error type.

use std::error::Error;
use std::fmt;

/// All errors surfaced by `oidc4rs`.
///
/// `From` impls for foreign error types live alongside this enum so the
/// `?` operator works uniformly across modules.
#[derive(Debug)]
pub enum OidcError {
    /// Fetching the provider's discovery document failed.
    Discovery(String),

    /// The HTTP transport could not complete a request.
    Http(String),

    /// The provider metadata or another required configuration value is invalid.
    InvalidMetadata(String),

    /// A URL could not be parsed or violates the requirements of its URL type.
    InvalidUrl(String),

    /// The ID token failed signature or claim validation.
    InvalidIdToken(jose4rs::jwt::InvalidJwtError),

    /// The authorization token response did not contain an ID token.
    MissingIdToken,

    /// The client or verifier does not match the authorization transaction.
    IncompatibleIdTokenVerifier,

    /// The client secret provider could not supply a secret for the request.
    ClientSecretUnavailable,

    /// The token endpoint did not return HTTP 200.
    TokenEndpoint {
        /// HTTP response status.
        status: u16,
        /// Provider error code, or `invalid_response` for an unrecognized body.
        error: String,
        /// Optional provider-supplied diagnostic text.
        error_description: Option<String>,
    },

    /// The `UserInfo` endpoint did not return HTTP 200.
    UserInfo {
        /// HTTP response status.
        status: u16,
        /// Provider error code, or `invalid_response` for an unrecognized body.
        error: String,
        /// Optional provider-supplied diagnostic text.
        error_description: Option<String>,
    },

    /// The revocation endpoint did not return HTTP 200.
    TokenRevocation {
        /// HTTP response status.
        status: u16,
        /// Provider error code, or `invalid_response` for an unrecognized body.
        error: String,
        /// Optional provider-supplied diagnostic text.
        error_description: Option<String>,
    },

    /// The signed `UserInfo` response failed signature or claim validation.
    InvalidUserInfoJwt(jose4rs::jwt::InvalidJwtError),

    /// The `UserInfo` media type did not match the client's response policy.
    UnexpectedUserInfoContentType,

    /// The response subject differs from the verified ID-token subject.
    UserInfoSubjectMismatch,

    /// An underlying JOSE operation failed.
    Jose(jose4rs::error::JoseError),

    /// No verification key matched the token header.
    NoMatchingJwk {
        /// Key identifier from the token header, if present.
        kid: Option<String>,
        /// Signing algorithm from the token header.
        alg: String,
    },

    /// The `at_hash` claim does not match the access token.
    AtHashMismatch,

    /// An access token is required to validate the ID token's `at_hash` claim.
    MissingAccessTokenForAtHash,

    /// The signing algorithm is unsupported or disallowed by policy.
    UnsupportedAlgorithm(String),

    /// Reading or writing pending authorization state failed.
    Kv(crate::transport::kv::KvError),

    /// A JSON value could not be parsed or serialized.
    Json(serde_json::Error),

    /// A claim could not be decoded as base64url.
    Base64(base64_simd::Error),

    /// An authorization callback was invalid or reported a provider error.
    AuthorizationResponse(crate::flow::callback::CallbackError),

    /// Required authorization inputs are missing or inconsistent.
    InvalidAuthorizationRequest(String),

    /// A token exchange required a PKCE verifier but none was supplied.
    MissingPkceVerifier,

    /// The token endpoint returned an access-token type other than Bearer.
    UnsupportedTokenType,

    /// The pending authorization request is too old to complete.
    PendingAuthorizationExpired,

    /// The pending authorization request is dated in the future.
    PendingAuthorizationFromFuture,

    /// The back-channel logout request is malformed.
    InvalidLogoutRequest(String),

    /// The logout token failed signature or claim validation.
    InvalidLogoutToken(jose4rs::jwt::InvalidJwtError),

    /// A logout token with the same issuer and `jti` was already accepted.
    LogoutTokenReplayed,
}

impl fmt::Display for OidcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Discovery(msg) => write!(f, "discovery failed: {msg}"),
            Self::Http(msg) => write!(f, "HTTP transport error: {msg}"),
            Self::InvalidMetadata(msg) => write!(f, "invalid provider metadata: {msg}"),
            Self::InvalidUrl(msg) => write!(f, "invalid URL: {msg}"),
            Self::InvalidIdToken(err) => write!(f, "ID-token validation failed: {err}"),
            Self::MissingIdToken => {
                f.write_str("missing ID token in the authorization token response")
            }
            Self::IncompatibleIdTokenVerifier => f.write_str(
                "ID-token verifier does not match the initiating client and signing algorithm",
            ),
            Self::ClientSecretUnavailable => f.write_str("client secret unavailable"),
            Self::TokenEndpoint { status, error, .. } => {
                write!(f, "token endpoint error (status {status}): {error}")
            }
            Self::UserInfo { status, error, .. } => {
                write!(f, "userinfo error (status {status}): {error}")
            }
            Self::TokenRevocation { status, error, .. } => {
                write!(f, "token revocation error (status {status}): {error}")
            }
            Self::InvalidUserInfoJwt(err) => {
                write!(f, "signed UserInfo validation failed: {err}")
            }
            Self::UnexpectedUserInfoContentType => {
                f.write_str("unexpected UserInfo Content-Type")
            }
            Self::UserInfoSubjectMismatch => {
                f.write_str("UserInfo subject does not match the ID-token subject")
            }
            Self::Jose(err) => write!(f, "JOSE error: {err}"),
            Self::NoMatchingJwk { kid, alg } => {
                write!(f, "no matching JWK for kid={kid:?}, alg={alg}")
            }
            Self::AtHashMismatch => f.write_str("at_hash mismatch"),
            Self::MissingAccessTokenForAtHash => {
                f.write_str("missing access token for at_hash validation")
            }
            Self::UnsupportedAlgorithm(alg) => {
                write!(f, "unsupported signing algorithm: {alg}")
            }
            Self::Kv(err) => write!(f, "key-value store error: {err}"),
            Self::Json(err) => write!(f, "JSON error: {err}"),
            Self::Base64(err) => write!(f, "base64 decode error: {err}"),
            Self::AuthorizationResponse(err) => {
                write!(f, "authorization response error: {err}")
            }
            Self::InvalidAuthorizationRequest(msg) => {
                write!(f, "invalid authorization request: {msg}")
            }
            Self::MissingPkceVerifier => f.write_str("missing PKCE verifier in pending request"),
            Self::UnsupportedTokenType => {
                f.write_str("unsupported access-token type; expected Bearer")
            }
            Self::PendingAuthorizationExpired => {
                f.write_str("pending authorization request has expired")
            }
            Self::PendingAuthorizationFromFuture => {
                f.write_str("pending authorization request timestamp is in the future")
            }
            Self::InvalidLogoutRequest(msg) => {
                write!(f, "invalid back-channel logout request: {msg}")
            }
            Self::InvalidLogoutToken(err) => {
                write!(f, "logout token validation failed: {err}")
            }
            Self::LogoutTokenReplayed => f.write_str("logout token was already processed"),
        }
    }
}

impl Error for OidcError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidIdToken(err)
            | Self::InvalidUserInfoJwt(err)
            | Self::InvalidLogoutToken(err) => Some(err),
            Self::Jose(err) => Some(err),
            Self::Kv(err) => Some(err),
            Self::Json(err) => Some(err),
            Self::Base64(err) => Some(err),
            Self::AuthorizationResponse(err) => Some(err),
            _ => None,
        }
    }
}

impl From<jose4rs::jwt::InvalidJwtError> for OidcError {
    fn from(err: jose4rs::jwt::InvalidJwtError) -> Self {
        Self::InvalidIdToken(err)
    }
}

impl From<jose4rs::error::JoseError> for OidcError {
    fn from(err: jose4rs::error::JoseError) -> Self {
        Self::Jose(err)
    }
}

impl From<crate::transport::kv::KvError> for OidcError {
    fn from(err: crate::transport::kv::KvError) -> Self {
        Self::Kv(err)
    }
}

impl From<serde_json::Error> for OidcError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

impl From<base64_simd::Error> for OidcError {
    fn from(err: base64_simd::Error) -> Self {
        Self::Base64(err)
    }
}

impl From<crate::flow::callback::CallbackError> for OidcError {
    fn from(err: crate::flow::callback::CallbackError) -> Self {
        Self::AuthorizationResponse(err)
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
