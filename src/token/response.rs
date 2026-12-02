//! Token response shape and `id_token` parsing.

use std::fmt;

use serde::{Deserialize, Deserializer};

use jose4rs::error::JoseError;
use jose4rs::jws::JsonWebSignature;
use jose4rs::jwt::JwtClaims;
use jose4rs::jwx::{HeaderParameter, JsonWebStructure as _};

use crate::types::{AccessToken, RefreshToken};

/// Parsed RFC 6749 section 5.1 token response.
///
/// `access_token` and `refresh_token` are deserialized into newtype
/// wrappers via the `RefreshToken` and `AccessToken` newtypes -- the
/// wire format stays a plain string, but downstream APIs see typed
/// values that cannot accidentally be passed where a `ClientId` or
/// `Scope` is expected.
#[derive(Clone, Deserialize)]
pub struct TokenResponse {
    /// Token to present when accessing protected resources.
    #[serde(deserialize_with = "deserialize_access_token")]
    pub access_token: AccessToken,
    /// Token type reported by the provider, for example `Bearer`.
    #[serde(deserialize_with = "deserialize_nonempty_string")]
    pub token_type: String,
    /// Lifetime of the access token in seconds, if reported.
    #[serde(default)]
    pub expires_in: Option<u64>,
    /// Token to use for a later refresh-token grant, if issued.
    #[serde(default, deserialize_with = "deserialize_refresh_token")]
    pub refresh_token: Option<RefreshToken>,
    /// Compact ID token, not yet verified by the relying party.
    #[serde(default)]
    pub id_token: Option<String>,
    /// Granted scope string, when returned by the provider.
    #[serde(default)]
    pub scope: Option<String>,
}

impl fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenResponse")
            .field("access_token", &self.access_token)
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("refresh_token", &self.refresh_token)
            .field("id_token", &self.id_token.as_ref().map(|_| "***"))
            .field("scope", &self.scope)
            .finish()
    }
}

pub(crate) fn deserialize_nonempty_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if value.is_empty() {
        return Err(serde::de::Error::custom("expected a nonempty string"));
    }
    Ok(value)
}

fn deserialize_access_token<'de, D>(d: D) -> Result<AccessToken, D::Error>
where
    D: Deserializer<'de>,
{
    let s = String::deserialize(d)?;
    AccessToken::new(s).map_err(serde::de::Error::custom)
}

fn deserialize_refresh_token<'de, D>(d: D) -> Result<Option<RefreshToken>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(d)?;
    match opt {
        None => Ok(None),
        Some(s) if s.is_empty() => Ok(None),
        Some(s) => RefreshToken::new(s)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

/// Parsed ID-token structure.
///
/// `raw` is the original compact serialization for downstream
/// re-verification by [`crate::token::verify::IdTokenVerifier`]. The
/// `claims` are parsed but **not yet cryptographically verified**.
#[derive(Clone)]
pub struct IdToken {
    /// Original compact token serialization used for verification.
    pub raw: String,
    /// Unverified JWT claims. Do not rely on them until verification succeeds.
    pub claims: JwtClaims,
    /// Unverified signing algorithm reported in the header.
    pub header_alg: String,
    /// Unverified key identifier reported in the header, if present.
    pub header_kid: Option<String>,
}

impl fmt::Debug for IdToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdToken")
            .field("raw", &"***")
            .field("header_alg", &self.header_alg)
            .field("header_kid", &self.header_kid)
            .finish_non_exhaustive()
    }
}

impl IdToken {
    /// Parses a compact-serialized ID token into header + claims.
    ///
    /// Does not verify the signature; callers must run an
    /// [`IdTokenVerifier`](crate::token::verify::IdTokenVerifier) before
    /// trusting any claim.
    ///
    /// # Errors
    /// Returns [`JoseError`] if the compact JWS or its JWT claims cannot be
    /// parsed.
    pub fn parse(raw: impl Into<String>) -> Result<Self, JoseError> {
        let raw = raw.into();
        let jws = parse_jwt_jws(&raw)?;
        let alg = jws.algorithm().unwrap_or("").to_owned();
        let kid = jws.header(HeaderParameter::KeyId).map(str::to_owned);
        let claims = JwtClaims::parse(jws.unverified_payload()?)?;
        Ok(Self {
            raw,
            claims,
            header_alg: alg,
            header_kid: kid,
        })
    }
}

/// Parses the compact JWS and enforces the JWT encoding rule from RFC 7797.
pub(crate) fn parse_jwt_jws<'constraints>(
    raw: &str,
) -> Result<JsonWebSignature<'constraints>, JoseError> {
    let jws = JsonWebSignature::from_compact_serialization(raw)?;
    if !jws.is_payload_base64url_encoded() {
        return Err(JoseError::InvalidHeader("JWTs cannot use b64=false".into()));
    }
    Ok(jws)
}

impl TokenResponse {
    /// Borrows the compact ID token, if issued, without verifying it.
    #[must_use]
    pub fn id_token(&self) -> Option<&str> {
        self.id_token.as_deref()
    }
}
