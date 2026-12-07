//! Parsing of OIDC authorization responses from a redirect-URI query,
//! fragment, or `form_post` body.
//!
//! The parser enforces RFC 6749 sections 3.1 and 4.1.2 and OIDC Core
//! sections 3.1.2.5 through 3.1.2.7. It rejects duplicate parameters and
//! mixed success/error responses, treats empty values as omitted, validates
//! the OAuth parameter character sets, and ignores unknown parameters.
//! RFC 9207 issuer and pending-request validation require provider context
//! and are performed by the `Client` completion methods.

use std::collections::HashSet;
use std::error::Error;
use std::fmt;

/// A malformed, unbound, or rejected authorization response.
pub enum CallbackError {
    /// A parameter required for this authorization transaction is absent.
    Missing(&'static str),

    /// A validated error response returned by the authorization server.
    ProviderError {
        /// Provider error code.
        error: String,
        /// Optional diagnostic text from the provider.
        description: Option<String>,
        /// Optional URI with more information about the error.
        error_uri: Option<String>,
        /// State echoed by the provider.
        state: String,
        /// Issuer supplied in the response, if present.
        iss: Option<String>,
    },

    /// A response parameter name occurs more than once.
    DuplicateParameter(String),

    /// Success and error response parameters occur in the same response.
    AmbiguousResponse,

    /// A parameter value violates its OAuth ABNF character set.
    InvalidParameter(&'static str),

    /// The RFC 9207 issuer does not exactly match the expected issuer.
    IssuerMismatch {
        /// Issuer expected from configuration.
        expected: String,
        /// Issuer received in the callback.
        actual: String,
    },

    /// The echoed state does not match the saved transaction.
    StateMismatch,

    /// The current browser session did not start the pending request.
    SessionMismatch,

    /// The selected client or issuer did not initiate the pending request.
    ClientMismatch,

    /// The callback route does not match the registered URI used at login.
    RedirectUriMismatch,

    /// The form-encoded response is malformed.
    Parse(String),
}

impl fmt::Display for CallbackError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(name) => write!(formatter, "missing required parameter: {name}"),
            Self::ProviderError {
                error, description, ..
            } => write!(
                formatter,
                "provider returned an error: {error} - {description:?}"
            ),
            Self::DuplicateParameter(name) => write!(
                formatter,
                "authorization response parameter appears more than once: {name}"
            ),
            Self::AmbiguousResponse => formatter
                .write_str("authorization response contains both success and error parameters"),
            Self::InvalidParameter(name) => write!(
                formatter,
                "authorization response parameter has an invalid value: {name}"
            ),
            Self::IssuerMismatch { expected, actual } => write!(
                formatter,
                "authorization response issuer mismatch: expected {expected}, got {actual}"
            ),
            Self::StateMismatch => formatter
                .write_str("authorization response state does not match the pending request"),
            Self::SessionMismatch => {
                formatter.write_str("authorization response belongs to a different browser session")
            }
            Self::ClientMismatch => {
                formatter.write_str("pending request belongs to a different issuer or client")
            }
            Self::RedirectUriMismatch => {
                formatter.write_str("authorization response arrived at a different redirect URI")
            }
            Self::Parse(message) => write!(formatter, "failed to parse redirect: {message}"),
        }
    }
}

impl Error for CallbackError {}

impl fmt::Debug for CallbackError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(name) => formatter.debug_tuple("Missing").field(name).finish(),
            Self::ProviderError { error, .. } => formatter
                .debug_struct("ProviderError")
                .field("error", error)
                .finish_non_exhaustive(),
            Self::DuplicateParameter(name) => formatter
                .debug_tuple("DuplicateParameter")
                .field(name)
                .finish(),
            Self::AmbiguousResponse => formatter.write_str("AmbiguousResponse"),
            Self::InvalidParameter(name) => formatter
                .debug_tuple("InvalidParameter")
                .field(name)
                .finish(),
            Self::IssuerMismatch { expected, actual } => formatter
                .debug_struct("IssuerMismatch")
                .field("expected", expected)
                .field("actual", actual)
                .finish(),
            Self::StateMismatch => formatter.write_str("StateMismatch"),
            Self::SessionMismatch => formatter.write_str("SessionMismatch"),
            Self::ClientMismatch => formatter.write_str("ClientMismatch"),
            Self::RedirectUriMismatch => formatter.write_str("RedirectUriMismatch"),
            Self::Parse(message) => formatter.debug_tuple("Parse").field(message).finish(),
        }
    }
}

/// A syntactically valid authorization-code response.
///
/// This value is not trusted until it is bound to the pending request and its
/// optional RFC 9207 issuer is validated by one of the `Client` completion
/// methods.
#[derive(Clone, PartialEq, Eq)]
pub enum AuthorizationResponse {
    /// Successful authorization-code response.
    Success {
        /// Short-lived authorization code to exchange for tokens.
        code: String,
        /// State echoed by the provider.
        state: String,
        /// Issuer supplied in the response, if present.
        iss: Option<String>,
    },
    /// Error response returned by the authorization server.
    Error {
        /// Provider error code.
        error: String,
        /// Optional diagnostic text from the provider.
        description: Option<String>,
        /// Optional URI with more information about the error.
        error_uri: Option<String>,
        /// State echoed by the provider.
        state: String,
        /// Issuer supplied in the response, if present.
        iss: Option<String>,
    },
}

impl fmt::Debug for AuthorizationResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Success { .. } => formatter.debug_struct("Success").finish_non_exhaustive(),
            Self::Error { error, .. } => formatter
                .debug_struct("Error")
                .field("error", error)
                .finish_non_exhaustive(),
        }
    }
}

impl AuthorizationResponse {
    /// Returns the state that binds the response to its authorization request.
    #[must_use]
    pub fn state(&self) -> &str {
        match self {
            Self::Success { state, .. } | Self::Error { state, .. } => state,
        }
    }

    /// Returns the authorization server issuer included in the response.
    #[must_use]
    pub fn issuer(&self) -> Option<&str> {
        match self {
            Self::Success { iss, .. } | Self::Error { iss, .. } => iss.as_deref(),
        }
    }
}

/// Parses an authorization response from a query string of the form
/// `?code=...&state=...&iss=...` (or an error variant).
///
/// `raw` should be the part after `?` in the redirect URL -- not the
/// fragment, not the full URL. For `response_mode=fragment`, the caller
/// is responsible for stripping the leading `#` first.
///
/// This crate always sends `state`, so both successful and error responses
/// require a non-empty `state` value. Unknown parameters are ignored, but all
/// parameter names must be unique as required by RFC 6749 section 3.1.
///
/// # Errors
/// Returns [`CallbackError`] for malformed form encoding, duplicate parameters,
/// missing or invalid required values, or a response that mixes success and
/// error parameters.
pub fn parse_authorization_response(raw: &str) -> Result<AuthorizationResponse, CallbackError> {
    validate_form_encoding(raw)?;
    let params: Vec<(String, String)> = url::form_urlencoded::parse(raw.as_bytes())
        .into_owned()
        .collect();

    let mut names = HashSet::with_capacity(params.len());
    for (name, _) in &params {
        if !names.insert(name.as_str()) {
            return Err(CallbackError::DuplicateParameter(name.clone()));
        }
    }

    let code = parameter(&params, "code");
    let error = parameter(&params, "error");
    let description = parameter(&params, "error_description");
    let error_uri = parameter(&params, "error_uri");
    let state = parameter(&params, "state");
    let iss = parameter(&params, "iss");

    if code.is_some() && (error.is_some() || description.is_some() || error_uri.is_some()) {
        return Err(CallbackError::AmbiguousResponse);
    }

    if let Some(error) = error {
        validate_nqschar("error", &error)?;
        if let Some(value) = description.as_deref() {
            validate_nqschar("error_description", value)?;
        }
        if let Some(value) = error_uri.as_deref() {
            validate_uri_reference_chars("error_uri", value)?;
        }
        let state = state.ok_or(CallbackError::Missing("state"))?;
        validate_vschar("state", &state)?;
        return Ok(AuthorizationResponse::Error {
            error,
            description,
            state,
            error_uri,
            iss,
        });
    }

    if description.is_some() || error_uri.is_some() {
        return Err(CallbackError::Missing("error"));
    }

    let code = code.ok_or(CallbackError::Missing("code"))?;
    let state = state.ok_or(CallbackError::Missing("state"))?;
    validate_vschar("code", &code)?;
    validate_vschar("state", &state)?;

    Ok(AuthorizationResponse::Success { code, state, iss })
}

/// Parses the raw body of a `response_mode=form_post` callback.
///
/// The application must accept only a POST with content type
/// `application/x-www-form-urlencoded` and enforce a body size limit before
/// passing the bytes here. Do not merge URL query parameters into the body or
/// decode it first. Unknown fields are ignored, just as in
/// [`parse_authorization_response`].
///
/// # Errors
/// Returns [`CallbackError`] for invalid UTF-8 or for any error reported by
/// [`parse_authorization_response`].
pub fn parse_form_post_response(body: &[u8]) -> Result<AuthorizationResponse, CallbackError> {
    let raw = std::str::from_utf8(body).map_err(|_| invalid_form_encoding())?;
    parse_authorization_response(raw)
}

fn parameter(params: &[(String, String)], name: &str) -> Option<String> {
    params
        .iter()
        .find(|(key, _)| key == name)
        .and_then(|(_, value)| (!value.is_empty()).then(|| value.clone()))
}

fn validate_form_encoding(raw: &str) -> Result<(), CallbackError> {
    for field in raw.split('&') {
        let (name, value) = field.split_once('=').unwrap_or((field, ""));
        validate_encoded_component(name)?;
        validate_encoded_component(value)?;
    }
    Ok(())
}

fn validate_encoded_component(component: &str) -> Result<(), CallbackError> {
    let encoded = component.as_bytes();
    let mut decoded = Vec::with_capacity(encoded.len());
    let mut index = 0;
    while index < encoded.len() {
        match encoded[index] {
            b'%' => {
                let Some(hex) = encoded.get(index + 1..index + 3) else {
                    return Err(invalid_form_encoding());
                };
                let Some(high) = hex_value(hex[0]) else {
                    return Err(invalid_form_encoding());
                };
                let Some(low) = hex_value(hex[1]) else {
                    return Err(invalid_form_encoding());
                };
                decoded.push((high << 4) | low);
                index += 3;
            }
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }

    std::str::from_utf8(&decoded)
        .map(|_| ())
        .map_err(|_| invalid_form_encoding())
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn invalid_form_encoding() -> CallbackError {
    CallbackError::Parse("authorization response is not valid form encoding".into())
}

fn validate_vschar(name: &'static str, value: &str) -> Result<(), CallbackError> {
    validate_chars(name, value, |byte| (0x20..=0x7e).contains(&byte))
}

pub(crate) fn validate_nqschar(name: &'static str, value: &str) -> Result<(), CallbackError> {
    validate_chars(
        name,
        value,
        |byte| matches!(byte, 0x20..=0x21 | 0x23..=0x5b | 0x5d..=0x7e),
    )
}

fn validate_uri_reference_chars(name: &'static str, value: &str) -> Result<(), CallbackError> {
    validate_chars(
        name,
        value,
        |byte| matches!(byte, 0x21 | 0x23..=0x5b | 0x5d..=0x7e),
    )
}

fn validate_chars(
    name: &'static str,
    value: &str,
    allowed: impl Fn(u8) -> bool,
) -> Result<(), CallbackError> {
    if value.bytes().all(allowed) {
        Ok(())
    } else {
        Err(CallbackError::InvalidParameter(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_post_rejects_invalid_utf8() {
        for body in [
            b"code=code&state=state&extra=\xff".as_slice(),
            b"code=code&state=state&extra=%FF",
        ] {
            assert!(matches!(
                parse_form_post_response(body),
                Err(CallbackError::Parse(_))
            ));
        }
    }

    #[test]
    fn debug_omits_callback_credentials() {
        let response = parse_authorization_response("code=private-code&state=private-state")
            .expect("parse callback");
        assert_eq!(response.state(), "private-state");
        let debug = format!("{response:?}");
        assert!(debug.contains("Success"));
        assert!(!debug.contains("private-"));

        let error = CallbackError::ProviderError {
            error: "access_denied".into(),
            description: Some("private-description".into()),
            error_uri: None,
            state: "private-state".into(),
            iss: None,
        };
        let debug = format!("{error:?}");
        assert!(debug.contains("access_denied"));
        assert!(!debug.contains("private-"));
    }

    #[test]
    fn provider_error_retains_standard_parameters() {
        let response = parse_authorization_response(
            "error=access_denied&error_description=cancelled&error_uri=https%3A%2F%2Fop.example.com%2Ferrors%2Fdenied&state=pending-state&iss=https%3A%2F%2Fop.example.com",
        )
        .unwrap();

        match response {
            AuthorizationResponse::Error {
                error,
                description,
                error_uri,
                state,
                iss,
            } => {
                assert_eq!(error, "access_denied");
                assert_eq!(description.as_deref(), Some("cancelled"));
                assert_eq!(
                    error_uri.as_deref(),
                    Some("https://op.example.com/errors/denied")
                );
                assert_eq!(state, "pending-state");
                assert_eq!(iss.as_deref(), Some("https://op.example.com"));
            }
            other @ AuthorizationResponse::Success { .. } => {
                panic!("expected provider error response, got {other:?}");
            }
        }
    }

    #[test]
    fn rejects_duplicate_parameters() {
        let error = parse_authorization_response("code=first&code=second&state=state").unwrap_err();

        assert!(matches!(
            error,
            CallbackError::DuplicateParameter(name) if name == "code"
        ));
    }

    #[test]
    fn rejects_duplicate_unknown_parameters() {
        let error = parse_authorization_response("code=code&state=state&extension=1&extension=2")
            .unwrap_err();

        assert!(matches!(
            error,
            CallbackError::DuplicateParameter(name) if name == "extension"
        ));
    }

    #[test]
    fn rejects_duplicates_after_parameter_name_decoding() {
        let error =
            parse_authorization_response("code=code&state=first&%73tate=second").unwrap_err();

        assert!(matches!(
            error,
            CallbackError::DuplicateParameter(name) if name == "state"
        ));
    }

    #[test]
    fn rejects_mixed_success_and_error_parameters() {
        let error =
            parse_authorization_response("code=code&error=access_denied&state=state").unwrap_err();

        assert!(matches!(error, CallbackError::AmbiguousResponse));
    }

    #[test]
    fn treats_empty_values_as_omitted() {
        let response = parse_authorization_response(
            "code=code&error=&error_description=&error_uri=&state=state&iss=",
        )
        .unwrap();

        assert_eq!(
            response,
            AuthorizationResponse::Success {
                code: "code".into(),
                state: "state".into(),
                iss: None,
            }
        );
    }

    #[test]
    fn rejects_error_details_without_error() {
        let error =
            parse_authorization_response("error_description=authorization+failed&state=state")
                .unwrap_err();

        assert!(matches!(error, CallbackError::Missing("error")));
    }

    #[test]
    fn provider_error_requires_state() {
        let error = parse_authorization_response("error=access_denied").unwrap_err();

        assert!(matches!(error, CallbackError::Missing("state")));
    }

    #[test]
    fn ignores_unknown_parameters() {
        let response =
            parse_authorization_response("code=code&state=state&extension=value").unwrap();

        assert!(matches!(response, AuthorizationResponse::Success { .. }));
    }

    #[test]
    fn rejects_invalid_form_encoding() {
        for raw in [
            "code=%GG&state=state",
            "code=%A&state=state",
            "code=%FF&state=state",
        ] {
            assert!(matches!(
                parse_authorization_response(raw),
                Err(CallbackError::Parse(_))
            ));
        }
    }

    #[test]
    fn rejects_values_outside_oauth_syntax() {
        let error = parse_authorization_response("code=code%0Avalue&state=state").unwrap_err();
        assert!(matches!(error, CallbackError::InvalidParameter("code")));

        let error =
            parse_authorization_response("error=invalid%22request&state=state").unwrap_err();
        assert!(matches!(error, CallbackError::InvalidParameter("error")));

        let error = parse_authorization_response(
            "error=access_denied&error_description=bad%5Cvalue&state=state",
        )
        .unwrap_err();
        assert!(matches!(
            error,
            CallbackError::InvalidParameter("error_description")
        ));

        let error = parse_authorization_response(
            "error=access_denied&error_uri=https%3A%2F%2Fop.example.com%2Fbad+path&state=state",
        )
        .unwrap_err();
        assert!(matches!(
            error,
            CallbackError::InvalidParameter("error_uri")
        ));
    }
}
