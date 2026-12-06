//! Newtype URLs with `FromStr` validation.
//!
//! Each newtype enforces that the input parses as a URL. By default the
//! scheme must be `https`. `RedirectUrl` is the one exception -- native
//! apps may use custom-scheme redirects (e.g. `com.example.app:/oauth`).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::OidcError;

macro_rules! https_url_newtype {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, Hash)]
        pub struct $name(Url);

        impl $name {
            /// Borrows the parsed endpoint URL.
            pub fn as_url(&self) -> &Url {
                &self.0
            }

            /// Borrows the normalized endpoint URL as a string.
            pub fn as_str(&self) -> &str {
                self.0.as_str()
            }

            /// Consumes the endpoint wrapper and returns its parsed URL.
            pub fn into_inner(self) -> Url {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }

        impl FromStr for $name {
            type Err = OidcError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                let url = Url::parse(s)
                    .map_err(|e| OidcError::InvalidUrl(e.to_string()))?;
                if url.scheme() != "https" {
                    return Err(OidcError::InvalidUrl(format!(
                        "{} requires https, got {}",
                        stringify!($name),
                        url.scheme()
                    )));
                }
                if url.fragment().is_some() {
                    return Err(OidcError::InvalidUrl(concat!(
                        stringify!($name), " must not contain a fragment"
                    ).into()));
                }
                Ok(Self(url))
            }
        }

        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.0.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = String::deserialize(d)?;
                s.parse().map_err(serde::de::Error::custom)
            }
        }

        impl AsRef<Url> for $name {
            fn as_ref(&self) -> &Url {
                &self.0
            }
        }
    };
}

/// Issuer identifier used for discovery and exact claim comparison.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IssuerUrl {
    url: Url,
    serialized: String,
}

impl IssuerUrl {
    /// Borrows the parsed URL used to construct the discovery request.
    #[must_use]
    pub fn as_url(&self) -> &Url {
        &self.url
    }

    /// Borrows the issuer identifier exactly as supplied for claim comparison.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.serialized
    }

    /// Returns the parsed URL, discarding the original spelling.
    #[must_use]
    pub fn into_inner(self) -> Url {
        self.url
    }
}

impl fmt::Display for IssuerUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.serialized)
    }
}

fn parse_preserved_url(value: &str) -> Result<Url, OidcError> {
    if value.trim() != value || value.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(OidcError::InvalidUrl(
            "URL must not contain control characters or surrounding whitespace".into(),
        ));
    }
    Url::parse(value).map_err(|error| OidcError::InvalidUrl(error.to_string()))
}

impl FromStr for IssuerUrl {
    type Err = OidcError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let url = parse_preserved_url(s)?;
        if url.scheme() != "https" {
            return Err(OidcError::InvalidUrl(format!(
                "IssuerUrl requires https, got {}",
                url.scheme()
            )));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(OidcError::InvalidUrl(
                "IssuerUrl must not contain a query or fragment".into(),
            ));
        }
        Ok(Self {
            url,
            serialized: s.to_owned(),
        })
    }
}

impl Serialize for IssuerUrl {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.serialized)
    }
}

impl<'de> Deserialize<'de> for IssuerUrl {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let serialized = String::deserialize(deserializer)?;
        serialized.parse().map_err(serde::de::Error::custom)
    }
}

impl AsRef<Url> for IssuerUrl {
    fn as_ref(&self) -> &Url {
        &self.url
    }
}

https_url_newtype!(
    /// Authorization endpoint URL.
    #[derive(Debug)]
    AuthUrl
);
https_url_newtype!(
    /// Token endpoint URL.
    #[derive(Debug)]
    TokenUrl
);
https_url_newtype!(
    /// `UserInfo` endpoint URL.
    #[derive(Debug)]
    UserInfoUrl
);
https_url_newtype!(
    /// RP-initiated logout endpoint URL.
    ///
    /// `Debug` omits the URL because it can contain a token hint or state.
    EndSessionUrl
);
https_url_newtype!(
    /// JWKS endpoint URL.
    #[derive(Debug)]
    JwksUrl
);
https_url_newtype!(
    /// Token revocation endpoint URL (RFC 7009).
    #[derive(Debug)]
    RevocationUrl
);

impl fmt::Debug for EndSessionUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EndSessionUrl")
            .finish_non_exhaustive()
    }
}

/// Redirect URI registered with the OP. Use HTTPS for web apps. HTTP is
/// permitted only on loopback. Native apps may use a reverse-domain scheme,
/// such as `com.example.app:/oauth` (RFC 8252).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RedirectUrl {
    url: Url,
    serialized: String,
}

impl RedirectUrl {
    /// Returns the parsed URL, which may have been normalized.
    #[must_use]
    pub fn as_url(&self) -> &Url {
        &self.url
    }

    /// Returns the exact URI string to send to the provider.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.serialized
    }

    /// Returns the parsed URL, discarding the original spelling.
    #[must_use]
    pub fn into_inner(self) -> Url {
        self.url
    }
}

impl fmt::Display for RedirectUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RedirectUrl {
    type Err = OidcError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let url = parse_preserved_url(s)?;
        if url.fragment().is_some() {
            return Err(OidcError::InvalidUrl(
                "RedirectUrl must not contain a fragment".into(),
            ));
        }
        let allowed = match url.scheme() {
            "https" => true,
            "http" => match url.host() {
                Some(url::Host::Ipv4(host)) => host.is_loopback(),
                Some(url::Host::Ipv6(host)) => host.is_loopback(),
                Some(url::Host::Domain(host)) => host == "localhost",
                None => false,
            },
            scheme => scheme.contains('.') && !url.has_authority() && url.path().starts_with('/'),
        };
        if !allowed || !url.username().is_empty() || url.password().is_some() {
            return Err(OidcError::InvalidUrl(
                "RedirectUrl requires HTTPS, loopback HTTP, or a native-app scheme, without credentials".into(),
            ));
        }
        Ok(Self {
            url,
            serialized: s.to_owned(),
        })
    }
}

impl Serialize for RedirectUrl {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for RedirectUrl {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

impl AsRef<Url> for RedirectUrl {
    fn as_ref(&self) -> &Url {
        self.as_url()
    }
}

/// Redirect URI used after RP-initiated logout (OIDC RP-Initiated
/// Logout 1.0 section 2.1). The `post_logout_redirect_uri` parameter
/// on the end-session request must be one of the URIs the RP
/// pre-registered with the OP.
///
/// Custom schemes are permitted for native apps, so we do not
/// enforce `https` here.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PostLogoutRedirectUrl {
    url: Url,
    serialized: String,
}

impl PostLogoutRedirectUrl {
    /// Returns the parsed URL, which may have been normalized.
    #[must_use]
    pub fn as_url(&self) -> &Url {
        &self.url
    }

    /// Returns the exact URI string to send to the provider.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.serialized
    }
}

impl fmt::Display for PostLogoutRedirectUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PostLogoutRedirectUrl {
    type Err = OidcError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let url = parse_preserved_url(s)?;
        Ok(Self {
            url,
            serialized: s.to_owned(),
        })
    }
}

impl Serialize for PostLogoutRedirectUrl {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for PostLogoutRedirectUrl {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

impl AsRef<Url> for PostLogoutRedirectUrl {
    fn as_ref(&self) -> &Url {
        self.as_url()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_urls_reject_fragments() {
        let url = "https://idp.example.com/path#";
        assert!(url.parse::<AuthUrl>().is_err());
        assert!(url.parse::<TokenUrl>().is_err());
        assert!(url.parse::<JwksUrl>().is_err());
        assert!(url.parse::<UserInfoUrl>().is_err());
        assert!(url.parse::<EndSessionUrl>().is_err());
        assert!(url.parse::<RevocationUrl>().is_err());
    }

    #[test]
    fn byte_preserving_urls_reject_input_the_parser_would_silently_strip() {
        for value in [
            " https://app.example.com/cb",
            "https://app.example.com/cb\r\n",
            "https://app.example.com/c\tb",
        ] {
            assert!(value.parse::<IssuerUrl>().is_err());
            assert!(value.parse::<RedirectUrl>().is_err());
            assert!(value.parse::<PostLogoutRedirectUrl>().is_err());
        }
    }

    #[test]
    fn redirect_types_preserve_exact_serialized_value() {
        let registered = "https://App.example.com:443/callback?tenant=example";
        let encoded = serde_json::to_string(registered).unwrap();
        let redirect: RedirectUrl = serde_json::from_str(&encoded).unwrap();
        let logout_redirect: PostLogoutRedirectUrl = serde_json::from_str(&encoded).unwrap();

        assert_ne!(redirect.as_str(), redirect.as_url().as_str());
        assert_eq!(redirect.to_string(), registered);
        assert_eq!(serde_json::to_string(&redirect).unwrap(), encoded);
        assert_ne!(logout_redirect.as_str(), logout_redirect.as_url().as_str());
        assert_eq!(logout_redirect.to_string(), registered);
        assert_eq!(serde_json::to_string(&logout_redirect).unwrap(), encoded);
    }

    #[test]
    fn authorization_redirect_rejects_fragments() {
        assert!(
            "https://app.example.com/callback#"
                .parse::<RedirectUrl>()
                .is_err()
        );
        assert!("myapp:/callback#fragment".parse::<RedirectUrl>().is_err());
    }

    #[test]
    fn authorization_redirect_accepts_only_web_and_native_callback_schemes() {
        for uri in [
            "https://rp.example.com/callback",
            "http://localhost:8080/callback",
            "http://127.0.0.1:8080/callback",
            "http://[::1]:8080/callback",
            "com.example.app:/callback",
        ] {
            assert_eq!(uri.parse::<RedirectUrl>().unwrap().as_str(), uri);
        }
        for uri in [
            "http://rp.example.com/callback",
            "http://localhost.example.com/callback",
            "https://user@rp.example.com/callback",
            "com.example.app://rp.example.com/callback",
            "javascript:alert(1)",
            "file:///tmp/callback",
        ] {
            assert!(uri.parse::<RedirectUrl>().is_err(), "{uri}");
        }
    }

    #[test]
    fn issuer_preserves_exact_serialized_value() {
        let without_slash = IssuerUrl::from_str("https://idp.example.com").unwrap();
        let with_slash = IssuerUrl::from_str("https://idp.example.com/").unwrap();

        assert_eq!(without_slash.as_url(), with_slash.as_url());
        assert_ne!(without_slash, with_slash);
        assert_eq!(without_slash.as_str(), "https://idp.example.com");
        assert_eq!(with_slash.as_str(), "https://idp.example.com/");
        assert_eq!(
            serde_json::to_string(&without_slash).unwrap(),
            r#""https://idp.example.com""#
        );
    }

    #[test]
    fn issuer_rejects_query_and_fragment() {
        assert!(IssuerUrl::from_str("https://idp.example.com?tenant=a").is_err());
        assert!(IssuerUrl::from_str("https://idp.example.com#issuer").is_err());
    }
}
