//! OIDC-specific typed accessors on `jose4rs::jwt::JwtClaims`.
//!
//! Implemented as an extension trait so callers can write
//! `claims.auth_time()?` against the `JwtClaims` they already hold
//! after signature verification.

use std::time::{SystemTime, UNIX_EPOCH};

use jose4rs::jwt::{InvalidJwtError, JwtClaims};

use crate::error::OidcError;

/// OIDC-specific typed accessors layered on top of `jose4rs::jwt::JwtClaims`.
pub trait OidcClaims {
    /// Returns the decoded `at_hash` claim, if present as a string.
    ///
    /// # Errors
    /// Returns [`OidcError::Base64`] if the string is not valid unpadded
    /// base64url.
    fn at_hash(&self) -> Result<Option<Vec<u8>>, OidcError>;

    /// Returns the decoded `c_hash` claim, if present as a string.
    ///
    /// # Errors
    /// Returns [`OidcError::Base64`] if the string is not valid unpadded
    /// base64url.
    fn c_hash(&self) -> Result<Option<Vec<u8>>, OidcError>;

    /// Returns the `auth_time` claim as a timestamp, preserving fractional
    /// seconds, or `Ok(None)` if it is absent.
    ///
    /// # Errors
    /// Returns [`OidcError::InvalidIdToken`] for malformed, out-of-range, or
    /// pre-epoch values.
    fn auth_time(&self) -> Result<Option<SystemTime>, OidcError>;

    /// Returns the `acr` claim, if present as a string.
    ///
    /// # Errors
    /// The `JwtClaims` implementation does not return an error.
    fn acr(&self) -> Result<Option<String>, OidcError>;

    /// Returns the `amr` string-array claim, when available.
    ///
    /// # Errors
    /// The `JwtClaims` implementation does not return an error.
    fn amr(&self) -> Result<Option<Vec<String>>, OidcError>;

    /// Returns the `azp` claim, if present as a string.
    ///
    /// # Errors
    /// The `JwtClaims` implementation does not return an error.
    fn azp(&self) -> Result<Option<String>, OidcError>;

    /// Returns the `nonce` claim, if present as a string.
    ///
    /// # Errors
    /// The `JwtClaims` implementation does not return an error.
    fn nonce(&self) -> Result<Option<String>, OidcError>;
}

impl OidcClaims for JwtClaims {
    fn at_hash(&self) -> Result<Option<Vec<u8>>, OidcError> {
        decode_hash_claim(self, "at_hash")
    }

    fn c_hash(&self) -> Result<Option<Vec<u8>>, OidcError> {
        decode_hash_claim(self, "c_hash")
    }

    fn auth_time(&self) -> Result<Option<SystemTime>, OidcError> {
        let auth_time = self.time_claim("auth_time")?;
        if auth_time.is_some_and(|time| time < UNIX_EPOCH) {
            return Err(InvalidJwtError::new("auth_time claim must be non-negative").into());
        }
        Ok(auth_time)
    }

    fn acr(&self) -> Result<Option<String>, OidcError> {
        Ok(self.string_claim("acr").map(str::to_owned))
    }

    fn amr(&self) -> Result<Option<Vec<String>>, OidcError> {
        Ok(self.string_array_claim("amr"))
    }

    fn azp(&self) -> Result<Option<String>, OidcError> {
        Ok(self.string_claim("azp").map(str::to_owned))
    }

    fn nonce(&self) -> Result<Option<String>, OidcError> {
        Ok(self.string_claim("nonce").map(str::to_owned))
    }
}

fn decode_hash_claim(claims: &JwtClaims, name: &str) -> Result<Option<Vec<u8>>, OidcError> {
    let Some(s) = claims.string_claim(name) else {
        return Ok(None);
    };
    let bytes = base64_simd::URL_SAFE_NO_PAD.decode_to_vec(s)?;
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_time_preserves_fractional_seconds_and_distinguishes_absence() {
        use std::time::Duration;

        for (json, expected) in [
            (
                r#"{"auth_time":42}"#,
                Some(UNIX_EPOCH + Duration::from_secs(42)),
            ),
            (
                r#"{"auth_time":42.25}"#,
                Some(UNIX_EPOCH + Duration::from_millis(42_250)),
            ),
            ("{}", None),
        ] {
            let claims = JwtClaims::parse(json.as_bytes()).expect("parse JWT claims");
            assert_eq!(
                claims.auth_time().expect("read auth_time"),
                expected,
                "{json}"
            );
        }
    }

    #[test]
    fn auth_time_rejects_invalid_claims() {
        for json in [
            r#"{"auth_time":"42"}"#,
            r#"{"auth_time":null}"#,
            r#"{"auth_time":-0.25}"#,
            r#"{"auth_time":9223372036854775808}"#,
        ] {
            let claims = JwtClaims::parse(json).expect("parse JWT claims");
            assert!(
                matches!(claims.auth_time(), Err(OidcError::InvalidIdToken(_))),
                "{json}"
            );
        }
    }
}
