# oidc4rs

`oidc4rs` is an OpenID Connect relying-party library for Rust. It supports
provider discovery, authorization-code flows with PKCE, ID-token verification,
UserInfo, token refresh and revocation, `private_key_jwt` client
authentication, and RP-initiated and back-channel logout. It includes helpers
for Sign in with Apple and Microsoft Entra ID multi-tenant sign-in.

See the [API documentation](https://docs.rs/oidc4rs) for a quickstart.

## Cargo Features

- `aws-lc` (default): Use the AWS-LC cryptographic backend.
- `boring`: Use BoringSSL instead. Disable default features before enabling it.
- `hyper`: Use the included Tokio-based HTTP adapter. Its rustls transport
    uses AWS-LC for TLS and still pulls in `aws-lc-sys` with `boring` enabled.
    Without `hyper`, supply an `AsyncHttpClient` implementation for your runtime.

## Integrating Login

1. At login, derive a `SessionBinding` from an unguessable, server-issued
    browser session ID. Store `request.to_pending(&session)` under
    `pending.storage_key()` with `PendingAuthRequest::DEFAULT_TTL`, then redirect.
2. At callback, derive the binding again from the current browser session.
    Reject a missing session. With a top-level GET callback, a web app can use
    a `Secure`, `HttpOnly`, `SameSite=Lax` session cookie over HTTPS.
3. Call `client.complete_authorization(query, &session, &callback_uri, &store)`.
    Supply the registered callback URI from trusted route configuration, not
    from the pending request or request headers. The store must support atomic
    consumption. RFC 9207 `iss` is required by default; configure
    `with_distinct_redirect_uri` only for an issuer-exclusive route when the
    provider does not advertise RFC 9207 support.
4. Call `completed.verify_id_token(&client)` before establishing an authenticated
    session. Use `verify_id_token_with` for a customized verifier, for example to
    require an `acr` value for step-up authentication.

Clock skew is zero by default. Configure `Client::with_clock_skew` when the
deployment needs tolerance for differences between the RP and provider clocks.

### Form POST Callbacks

Set `ResponseMode::FormPost` on the authorization builder. In your HTTP handler,
accept a POST with `application/x-www-form-urlencoded` content, enforce a body
size limit, and pass the raw body bytes to
`client.complete_authorization_form_post(body, &session, &callback_uri, &store)`.
Do not merge query parameters into the body. For app-managed pending state,
use `flow::callback::parse_form_post_response` and
`Client::complete_authorization_from_pending`.

Derive the browser binding independently of the form body. A cross-site POST
cannot rely on a `SameSite=Lax` session cookie. For example, use a short-lived
`Secure`, `HttpOnly`, `SameSite=None` correlation cookie for the callback route
and reject the callback if the binding is missing. Verify the ID token before
establishing a session, just as with a query callback.

Provider-specific form fields, such as Apple's first-sign-in `user` field, are
ignored by the library. An app that needs them can read them separately from
the same body and treat them as unverified profile data.

## Client Authentication

Pass a fixed `ClientSecret` to `Client::discover` or `Client::from_parts`, or
pass `None` for a public client. For rotating secrets, implement
`ClientSecretProvider` and install it with `Client::with_client_secret_provider`
and the client's registered token authentication method. The provider is
called at code exchange, refresh, and revocation, not when creating the
authorization URL.

For Sign in with Apple, install `apple::AppleClientSecret` with
`TokenAuthMethod::ClientSecretPost`. It signs the required ES256 client secret
from your Team ID, Key ID, and `.p8` key for each request; the Services ID stays
the `ClientId`.

For `private_key_jwt`, create a `PrivateKeyJwt` from the client's private
`JsonWebKey` and its registered signing algorithm, then install it with
`Client::with_private_key_jwt`. A fresh client assertion is signed for each
code exchange and refresh. Its audience is the issuer identifier by default;
use `ClientAssertionAudience::TokenEndpoint` for providers that require the
token endpoint URL.

For Microsoft Entra ID certificate credentials, upload the certificate to the
app registration and identify it with `PrivateKeyJwt::with_certificate`, which
sends its SHA-256 thumbprint as `x5t#S256`. The PEM may contain both the
certificate and the private key:

```rust,ignore
let pem = std::fs::read_to_string("entra-client.pem")?;
let signer = PrivateKeyJwt::new(JsonWebKey::from_pem(&pem)?, "PS256")?
    .with_certificate(&pem)?
    .with_audience(ClientAssertionAudience::TokenEndpoint);
let client = Client::discover(issuer, client_id, None, http)
    .await?
    .with_private_key_jwt(signer);
```

## Token Revocation

`Client::revoke_refresh_token` and `Client::revoke_access_token` call the
provider's RFC 7009 `revocation_endpoint` with the registered client
authentication. Revoke the refresh token when a user disconnects the provider
or deletes their account.

## Provider Notes

- Google advertises RFC 9207, so the default callback `iss` check applies. For
    a refresh token, add `extra_param("access_type", "offline")` to the
    authorization request.
- Microsoft Entra ID and Apple do not send `iss` in callbacks. Give each its own
    callback route and configure it with `Client::with_distinct_redirect_uri`.
- For Microsoft `common` or `organizations`, use `Client::discover_multi_tenant`.
    ID tokens from any tenant are accepted unless the verifier is restricted
    with `IdTokenVerifier::with_allowed_tenants`; identify users by `tid` and
    `sub`, not by email. For personal accounts only, discover the consumer tenant
    issuer `https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0`.
    Request `offline_access` for a refresh token. For certificate credentials,
    see Client Authentication.
- Apple requires `ResponseMode::FormPost` when requesting `name` or `email`.
    It has no UserInfo endpoint, so read claims from the verified ID token.

## Back-Channel Logout

When a session is established, record the `sid` claim from the verified ID
token with the RP session. In the back-channel logout route, accept a POST with
`application/x-www-form-urlencoded` content, enforce a body size limit, and pass
the raw body to `client.verify_backchannel_logout(body, &store)`. The store
records each token's `jti` to reject replays. On success, end the sessions that
match the returned `sid` or `sub` and respond with HTTP 200 and
`Cache-Control: no-store`. Respond with HTTP 400 if the request or token is
invalid.

License: BSD-2-Clause.