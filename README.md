# oidc4rs

`oidc4rs` is an OpenID Connect relying-party library for Rust. It supports
provider discovery, authorization-code flows with PKCE, ID-token verification,
UserInfo, token refresh, and RP-initiated logout.

See the [API documentation](https://docs.rs/oidc4rs) for a quickstart and the
[changelog](CHANGELOG.md) for user-facing changes.

This checkout uses a pinned `jose4rs` Git revision via `[patch.crates-io]`.
When using this checkout as a dependency, add the same patch at your workspace
root until the required `jose4rs` API is available on crates.io.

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

## Client Secrets

Pass a fixed `ClientSecret` to `Client::discover` or `Client::from_parts`, or
pass `None` for a public client. For rotating secrets, implement
`ClientSecretProvider` and install it with `Client::with_client_secret_provider`
and the client's registered token authentication method. The provider is
called at code exchange and refresh, not when creating the authorization URL.

For Sign in with Apple, select `TokenAuthMethod::ClientSecretPost`. The provider
can sign or return a cached JWT as the `ClientSecret`; the Services ID stays
the `ClientId`. Keep the signing key and JWT expiry policy in your application.

License: BSD-2-Clause.