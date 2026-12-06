//! Strongly-typed identifiers, scopes, and request knobs.

use std::fmt;

use crate::crypto::fill_bytes;
use crate::error::OidcError;

/// Implements a `Debug` that hides the wrapped value. Applied to every
/// credential- or token-grade newtype so `{:?}` in a log or error path
/// cannot leak the secret.
macro_rules! redacted_debug {
    ($name:ident) => {
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($name)).field(&"***").finish()
            }
        }
    };
}

macro_rules! nonempty_string_newtype {
    // Secret-bearing newtype: identical API but a redacting `Debug`.
    (secret $(#[$meta:meta])* $name:ident) => {
        nonempty_string_newtype!(@build $(#[$meta])* $name);
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($name)).field(&"***").finish()
            }
        }
    };
    // Non-secret newtype: `Debug` shows the wrapped value.
    ($(#[$meta:meta])* $name:ident) => {
        nonempty_string_newtype!(@build $(#[$meta])* $name);
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($name)).field(&self.0).finish()
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }
    };
    (@build $(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, Hash)]
        pub struct $name(String);

        impl $name {
            /// Wraps a nonempty string.
            ///
            /// # Errors
            /// Returns [`OidcError::InvalidMetadata`] if the string is empty.
            pub fn new(s: impl Into<String>) -> Result<Self, OidcError> {
                let s = s.into();
                if s.is_empty() {
                    return Err(OidcError::InvalidMetadata(format!(
                        "{} must not be empty",
                        stringify!($name)
                    )));
                }
                Ok(Self(s))
            }

            /// Borrows the exact value, without redaction.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }
    };
}

nonempty_string_newtype!(
    /// OIDC client identifier issued by the OP.
    ClientId
);

nonempty_string_newtype!(secret
    /// OIDC client secret. Optional for public clients.
    ClientSecret
);

/// Space-separated scope list per RFC 6749 section 3.3.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Scope(String);

impl Scope {
    /// Returns a scope list containing only `openid`.
    #[must_use]
    pub fn openid() -> Self {
        Self("openid".into())
    }

    /// Stores the supplied space-separated scope list without normalizing it.
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    /// Borrows the exact scope string to send to the provider.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Iterates over individual scopes in order, skipping empty entries.
    ///
    /// ```
    /// use oidc4rs::types::Scope;
    ///
    /// let scope = Scope::new("openid  profile");
    /// assert!(scope.iter().eq(["openid", "profile"]));
    /// ```
    pub fn iter(&self) -> impl Iterator<Item = &str> + '_ {
        // Filter empty splits so trailing spaces do not produce a blank entry.
        self.0.split(' ').filter(|s| !s.is_empty())
    }
}

impl AsRef<str> for Scope {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl serde::Serialize for Scope {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> serde::Deserialize<'de> for Scope {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Ok(Self(s))
    }
}

/// Cryptographically random nonce for replay defense on the ID token.
#[derive(Clone, PartialEq, Eq)]
pub struct Nonce(String);

redacted_debug!(Nonce);

impl Nonce {
    /// Generates a fresh nonce for one authorization request.
    ///
    /// # Panics
    /// Panics if the cryptographic backend cannot generate random bytes.
    #[must_use]
    pub fn new_random() -> Self {
        Self(random_url_safe(32))
    }

    /// Borrows the nonce value to send to the provider.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Cryptographically random state value for CSRF defense on the
/// authorization callback.
#[derive(Clone, PartialEq, Eq)]
pub struct State(String);

redacted_debug!(State);

impl State {
    /// Generates a fresh state value for one redirect transaction.
    ///
    /// # Panics
    /// Panics if the cryptographic backend cannot generate random bytes.
    #[must_use]
    pub fn new_random() -> Self {
        Self(random_url_safe(32))
    }

    /// Borrows the state value used to correlate the callback.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// PKCE code verifier per RFC 7636 section 4.1.
#[derive(Clone, PartialEq, Eq)]
pub struct PkceCodeVerifier(String);

redacted_debug!(PkceCodeVerifier);

impl PkceCodeVerifier {
    /// Generates a fresh verifier for one authorization-code exchange.
    ///
    /// # Panics
    /// Panics if the cryptographic backend cannot generate random bytes.
    #[must_use]
    pub fn new_random() -> Self {
        // 64 random bytes -> 86 url-safe base64 chars (no padding), within the
        // RFC 7636 43..128 character range.
        Self(random_url_safe(64))
    }

    /// Borrows the secret verifier value to send to the token endpoint.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Transformation used to derive a PKCE challenge from its verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkceCodeChallengeMethod {
    /// Hash the verifier with SHA-256 and encode it as unpadded base64url.
    S256,
}

/// PKCE code challenge sent on the authorization request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkceCodeChallenge {
    method: PkceCodeChallengeMethod,
    value: String,
}

impl PkceCodeChallenge {
    /// Derives the `S256` challenge for the authorization request.
    ///
    /// # Panics
    /// Panics if the cryptographic backend cannot compute SHA-256.
    #[must_use]
    pub fn s256_from_verifier(v: &PkceCodeVerifier) -> Self {
        // RFC 7636 section 4.2: challenge = BASE64URL-ENCODE(SHA256(verifier))
        // with no padding.
        let digest = crate::crypto::sha256(v.as_str().as_bytes());
        let value = base64_simd::URL_SAFE_NO_PAD.encode_to_string(digest);
        Self {
            method: PkceCodeChallengeMethod::S256,
            value,
        }
    }

    /// Returns the transformation used to compute this challenge.
    #[must_use]
    pub fn method(&self) -> PkceCodeChallengeMethod {
        self.method
    }

    /// Borrows the encoded challenge to send to the provider.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.value
    }
}

/// Interaction requested from the provider during authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthPrompt {
    /// Do not display authentication or consent UI.
    None,
    /// Prompt the user to authenticate again.
    #[allow(dead_code)]
    Login,
    /// Prompt the user for consent.
    #[allow(dead_code)]
    Consent,
    /// Prompt the user to select an account.
    #[allow(dead_code)]
    SelectAccount,
}

impl AuthPrompt {
    /// Returns the protocol value for the `prompt` parameter.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthPrompt::None => "none",
            AuthPrompt::Login => "login",
            AuthPrompt::Consent => "consent",
            AuthPrompt::SelectAccount => "select_account",
        }
    }
}

/// How the provider returns authorization response parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseMode {
    /// Return parameters in the callback URL's query.
    #[allow(dead_code)]
    Query,
    /// Return parameters in the callback URL's fragment.
    Fragment,
    /// Return parameters in a form-encoded POST body.
    #[allow(dead_code)]
    FormPost,
}

impl ResponseMode {
    /// Returns the protocol value for the `response_mode` parameter.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            ResponseMode::Query => "query",
            ResponseMode::Fragment => "fragment",
            ResponseMode::FormPost => "form_post",
        }
    }
}

/// OAuth 2.0 / OIDC access token. Opaque bearer string issued by the OP.
///
/// This is a thin newtype around `String`; the OIDC Core 1.0
/// specification (section 5.3) does not require the RP to parse the
/// access-token value, and RFC 6750 forbids using it as a URL
/// parameter or as a form-encoded body field unless the access-token
/// type permits it. Callers should treat the inner value as opaque.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AccessToken(String);

redacted_debug!(AccessToken);

impl AccessToken {
    /// Wraps a raw access-token string. Empty strings are rejected:
    /// RFC 6749 section 5.1 requires a successful token response to
    /// include the token, and an empty value would silently break
    /// userinfo and resource-server calls.
    ///
    /// # Errors
    /// Returns [`OidcError::InvalidMetadata`] if the string is empty.
    pub fn new(s: impl Into<String>) -> Result<Self, OidcError> {
        let s = s.into();
        if s.is_empty() {
            return Err(OidcError::InvalidMetadata(
                "AccessToken must not be empty".into(),
            ));
        }
        Ok(Self(s))
    }

    /// Borrows the inner string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for AccessToken {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// OAuth 2.0 refresh token (RFC 6749 section 6).
///
/// Opaque bearer string issued by the OP. Empty strings are rejected
/// for the same reason as [`AccessToken`].
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RefreshToken(String);

redacted_debug!(RefreshToken);

impl RefreshToken {
    /// Wraps a raw refresh-token string.
    ///
    /// # Errors
    /// Returns [`OidcError::InvalidMetadata`] if the string is empty.
    pub fn new(s: impl Into<String>) -> Result<Self, OidcError> {
        let s = s.into();
        if s.is_empty() {
            return Err(OidcError::InvalidMetadata(
                "RefreshToken must not be empty".into(),
            ));
        }
        Ok(Self(s))
    }

    /// Borrows the opaque token value, without redaction.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for RefreshToken {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

nonempty_string_newtype!(
    /// Hint to the OP about which end-user is logging out
    /// (OIDC RP-Initiated Logout 1.0 section 2.1).
    ///
    /// The OP is free to interpret the value; the spec does not
    /// require any particular encoding. Callers that want to send a
    /// known-stable user identifier (e.g. login name, email) wrap
    /// it here so the wire parameter is type-safe at the Rust
    /// boundary.
    LogoutHint
);

/// Generates a url-safe base64 (no padding) string from `n` random bytes.
pub(crate) fn random_url_safe(n: usize) -> String {
    let mut bytes = vec![0u8; n];
    fill_bytes(&mut bytes);
    base64_simd::URL_SAFE_NO_PAD.encode_to_string(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_newtypes_redact_debug_output() {
        let secret = ClientSecret::new("super-secret-value").unwrap();
        let access = AccessToken::new("access-token-value").unwrap();
        let refresh = RefreshToken::new("refresh-token-value").unwrap();
        let verifier = PkceCodeVerifier::new_random();
        let nonce = Nonce::new_random();
        let state = State::new_random();

        for rendered in [
            format!("{secret:?}"),
            format!("{access:?}"),
            format!("{refresh:?}"),
            format!("{verifier:?}"),
            format!("{nonce:?}"),
            format!("{state:?}"),
        ] {
            assert!(
                rendered.contains("***"),
                "expected redaction, got {rendered}"
            );
        }

        // The wrapped value must not leak.
        assert!(!format!("{secret:?}").contains("super-secret-value"));
        assert!(!format!("{access:?}").contains("access-token-value"));
        assert!(!format!("{refresh:?}").contains("refresh-token-value"));
        assert!(!format!("{verifier:?}").contains(verifier.as_str()));
    }

    #[test]
    fn non_secret_newtype_debug_shows_value() {
        let id = ClientId::new("public-client-id").unwrap();
        assert!(format!("{id:?}").contains("public-client-id"));
    }
}
