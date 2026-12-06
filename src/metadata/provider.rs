//! `ProviderMetadata` -- the deserialized OIDC discovery document.

use serde::{Deserialize, Serialize};

use crate::types::{
    AuthUrl, EndSessionUrl, IssuerUrl, JwksUrl, RevocationUrl, Scope, TokenUrl, UserInfoUrl,
};

/// Discovery document describing the provider's endpoints and capabilities.
/// Call [`Self::validate`] before using manually loaded metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderMetadata {
    /// Issuer identifier that must match the requested issuer exactly.
    pub issuer: IssuerUrl,

    /// Endpoint to which the relying party redirects the browser.
    pub authorization_endpoint: AuthUrl,

    /// Endpoint for authorization-code exchanges and refresh-token requests.
    pub token_endpoint: TokenUrl,

    /// Endpoint for fetching claims about the authenticated user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo_endpoint: Option<UserInfoUrl>,

    /// Endpoint publishing the provider's public verification keys.
    pub jwks_uri: JwksUrl,

    /// Endpoint for relying-party-initiated logout, if advertised.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_session_endpoint: Option<EndSessionUrl>,

    /// Token revocation endpoint (RFC 7009), if advertised.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_endpoint: Option<RevocationUrl>,

    /// Dynamic client registration endpoint, if advertised.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<String>,

    /// Advertised scope values; the absence of this list does not imply none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes_supported: Option<Vec<Scope>>,

    /// Supported authorization response types, in protocol form.
    pub response_types_supported: Vec<String>,

    /// Supported subject identifier types, such as `public` or `pairwise`.
    pub subject_types_supported: Vec<String>,

    /// Supported ID-token signing algorithms. This is not a client allow-list.
    pub id_token_signing_alg_values_supported: Vec<String>,

    /// Advertised OAuth grant types, if the provider supplies a list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_types_supported: Option<Vec<String>>,

    /// Advertised token endpoint client authentication methods.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,

    /// Whether authorization responses must include the RFC 9207 `iss` value.
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: bool,

    /// JWS `alg` values the OP supports for signing `UserInfo` responses
    /// (OIDC Core 1.0 section 5.3.2). When the OP advertises this list
    /// callers MAY opt into signed userinfo by sending
    /// `Accept: application/jwt`; the response `Content-Type` is the
    /// operational signal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo_signing_alg_values_supported: Option<Vec<String>>,

    /// Captures any unknown fields so callers can extend without losing
    /// information on a round-trip.
    #[serde(default, flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

impl ProviderMetadata {
    /// Validates required discovery capability lists.
    ///
    /// # Errors
    /// Returns [`crate::error::OidcError::InvalidMetadata`] if the supported
    /// response or subject types are empty, or the ID-token signing algorithms
    /// do not include `RS256`.
    pub fn validate(&self) -> Result<(), crate::error::OidcError> {
        if self.response_types_supported.is_empty() {
            return Err(crate::error::OidcError::InvalidMetadata(
                "response_types_supported must not be empty".into(),
            ));
        }
        if self.subject_types_supported.is_empty() {
            return Err(crate::error::OidcError::InvalidMetadata(
                "subject_types_supported must not be empty".into(),
            ));
        }
        if !self
            .id_token_signing_alg_values_supported
            .iter()
            .any(|algorithm| algorithm == "RS256")
        {
            return Err(crate::error::OidcError::InvalidMetadata(
                "id_token_signing_alg_values_supported must include RS256".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn valid_metadata() -> serde_json::Value {
        json!({
            "issuer": "https://idp.example.com",
            "authorization_endpoint": "https://idp.example.com/authorize",
            "token_endpoint": "https://idp.example.com/token",
            "jwks_uri": "https://idp.example.com/jwks",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"]
        })
    }

    #[test]
    fn required_capability_fields_must_be_present() {
        for field in [
            "response_types_supported",
            "subject_types_supported",
            "id_token_signing_alg_values_supported",
        ] {
            let mut value = valid_metadata();
            value.as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<ProviderMetadata>(value).is_err());
        }
    }

    #[test]
    fn validation_rejects_empty_or_nonconforming_capabilities() {
        let mut empty_response_types: ProviderMetadata =
            serde_json::from_value(valid_metadata()).unwrap();
        empty_response_types.response_types_supported.clear();
        assert!(empty_response_types.validate().is_err());

        let mut empty_subject_types: ProviderMetadata =
            serde_json::from_value(valid_metadata()).unwrap();
        empty_subject_types.subject_types_supported.clear();
        assert!(empty_subject_types.validate().is_err());

        let mut missing_rs256: ProviderMetadata = serde_json::from_value(valid_metadata()).unwrap();
        missing_rs256.id_token_signing_alg_values_supported = vec!["ES256".into()];
        assert!(missing_rs256.validate().is_err());
    }
}
