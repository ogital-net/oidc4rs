//! An `OpenID` Connect relying-party library built on [`jose4rs`].
//!
//! [`client::Client`] discovers provider metadata, builds authorization and
//! logout requests, exchanges authorization codes, and verifies ID tokens.
//! Supply an implementation of [`transport::http::AsyncHttpClient`], or enable
//! the `hyper` feature for the included Tokio-based adapter.
//! The transport type is inferred from the `Arc<H>` passed to the constructor,
//! giving you a `Client<H>` such as `Client<HyperHttpClient>`. Clone the `Arc`
//! to share one transport instance across clients. For a common client type
//! across different transports, pass an `Arc<dyn AsyncHttpClient>` to get
//! a `Client<dyn AsyncHttpClient>`.
//!
//! # Example
//!
//! Discover a provider and prepare a login request for a public client:
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! use oidc4rs::OidcError;
//! use oidc4rs::client::Client;
//! use oidc4rs::flow::authorize::AuthRequestState;
//! use oidc4rs::transport::http::AsyncHttpClient;
//! use oidc4rs::types::{ClientId, Scope};
//!
//! async fn begin_login(http: Arc<impl AsyncHttpClient + 'static>)
//!     -> Result<AuthRequestState, OidcError>
//! {
//!     let issuer = "https://idp.example.com".parse()?;
//!     let client_id = ClientId::new("example-client")?;
//!     let client = Arc::new(Client::discover(issuer, client_id, None, http).await?);
//!     let redirect = "https://app.example.com/callback".parse()?;
//!     Ok(client.authorize(redirect, Scope::openid())?.build())
//! }
//! ```
//!
//! Before redirecting to the authorization URL, store the pending request
//! with a [`flow::authorize::SessionBinding`] derived from the initiating
//! browser session. On return, use the binding from the current session and
//! the independently configured callback URI with
//! [`client::Client::complete_authorization`]. Then call
//! [`client::CompleteAuthorization::verify_id_token`] before establishing an
//! authenticated session.
//!
//! # Protocol scope
//!
//! Supports authorization-code and refresh-token grants, token revocation,
//! asymmetric signed ID tokens, plain JSON or asymmetric signed `UserInfo`,
//! back-channel logout tokens, and `client_secret_basic`, `client_secret_post`,
//! or `private_key_jwt` client authentication. [`apple`] generates Sign in with
//! Apple client secrets, and [`client::Client::discover_multi_tenant`] supports
//! Microsoft Entra ID multi-tenant authorities. Encrypted JWTs, symmetric `HS*`
//! JWT signatures, and `client_secret_jwt` client authentication are not supported.
//!
//! # Cargo features
//!
//! Exactly one cryptographic backend must be enabled: `aws-lc` (default) or
//! `boring`. To use `boring`, disable the default features first. The optional
//! `hyper` feature is compatible with either backend, but its rustls transport
//! uses AWS-LC for TLS and still brings in `aws-lc-sys` with `boring` enabled.

#![warn(clippy::pedantic)]
#![warn(missing_docs, missing_debug_implementations)]
#![allow(clippy::similar_names)]

// Exactly one cryptography backend must be enabled. The two backends
// provide identical FFI surfaces so enabling both would be ambiguous at
// link time.
#[cfg(all(feature = "aws-lc", feature = "boring"))]
compile_error!("features `aws-lc` and `boring` are mutually exclusive; enable exactly one");

#[cfg(not(any(feature = "aws-lc", feature = "boring")))]
compile_error!(
    "no cryptography backend selected; enable exactly one of `aws-lc` (default) or `boring`"
);

pub mod apple;
pub mod claims;
pub mod client;
pub mod error;
pub mod flow;
pub mod metadata;
pub mod token;
pub mod transport;
pub mod types;

pub use error::OidcError;

mod crypto;

// Re-exported jose4rs surface commonly needed by callers.
pub use jose4rs;

// JWKS primitives needed by resource-server code that verifies bearer
// access tokens with jose4rs directly. Re-exported here so the caller
// does not need to depend on `jose4rs` separately just to thread the
// same cache through their own verifier.
pub use jose4rs::jwk::{AsyncHttpsJwks, AsyncJwksFetcher, FetchFuture, FetchResponse};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_api_types_are_send_and_sync() {
        fn assert_send_and_sync<T: Send + Sync + ?Sized>() {}

        assert_send_and_sync::<client::Client<dyn transport::http::AsyncHttpClient>>();
        assert_send_and_sync::<OidcError>();
        assert_send_and_sync::<token::IdTokenVerifier>();
        assert_send_and_sync::<token::LogoutTokenVerifier>();
        assert_send_and_sync::<token::UserInfoVerifier>();
        assert_send_and_sync::<flow::token::PrivateKeyJwt>();
        assert_send_and_sync::<dyn transport::http::AsyncHttpClient>();
        assert_send_and_sync::<dyn transport::kv::AsyncKvStore>();
        assert_send_and_sync::<transport::kv::InMemoryKvStore>();
        #[cfg(feature = "hyper")]
        assert_send_and_sync::<transport::hyper_client::HyperHttpClient>();
    }
}
