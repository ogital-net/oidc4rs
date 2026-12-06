//! ID-token verification.
//!
//! Applies OIDC Core 1.0 section 3.1.3.7 and the verifier's configured policy:
//! - signature via `JsonWebSignature::payload(&key)`
//! - `alg` against the verifier's allow-list
//! - `iss`, `aud`, `exp`, `iat`, `nbf` via `JwtConsumer`
//! - `iss` against a Microsoft Entra ID tenant template using `tid`
//! - additional `aud` values must be explicitly trusted
//! - `azp` rule: when `aud` has multiple values, `azp` must equal the
//!   configured client id
//! - `nonce` matches the second-leg state (caller supplies it)
//! - `at_hash` over the access token when the claim is present
//! - `auth_time` freshness when the request used `max_age`
//! - unique JWKS verification key, with refresh on a `kid` miss

use std::borrow::Cow;
use std::time::Duration;

use jose4rs::error::JoseError;
use jose4rs::jwa::{AlgorithmConstraints, ConstraintType};
use jose4rs::jwk::{AsyncHttpsJwks, AsyncJwksFetcher, JsonWebKey};
use jose4rs::jws::{AlgorithmIdentifier, JsonWebSignature};
use jose4rs::jwt::{InvalidJwtError, JwtClaims, JwtConsumerBuilder};
use jose4rs::jwx::{HeaderParameter, JsonWebStructure as _};

use crate::claims::OidcClaims as _;
use crate::error::OidcError;
use crate::metadata::ProviderMetadata;
use crate::token::response::{IdToken, TokenResponse, parse_jwt_jws};

/// Context the caller supplies per verification.
#[derive(Clone)]
pub struct VerifyContext {
    /// Expected `nonce` claim. Set from the second-leg pending entry.
    pub expected_nonce: Option<String>,
    /// Access token to validate `at_hash` against when the claim is present.
    pub access_token: Option<String>,
    /// Clock skew to apply to `exp`, `nbf`, and `auth_time` checks.
    /// Overrides the verifier's configured default when set.
    pub clock_skew: Option<Duration>,
    /// Requested `max_age`. When set, the ID token must contain a
    /// valid `auth_time`. A zero value requires fresh authentication
    /// for the current request rather than a zero-second callback delay.
    pub expected_max_age: Option<Duration>,
    /// Time the authorization request was created. Freshness is measured
    /// at this time when supplied, or at verification otherwise. Required
    /// when `expected_max_age` is zero.
    pub authorization_started_at: Option<std::time::SystemTime>,
}

impl VerifyContext {
    /// Requires the nonce sent in the authorization request.
    pub fn new(expected_nonce: impl Into<String>) -> Self {
        Self {
            expected_nonce: Some(expected_nonce.into()),
            ..Self::without_nonce()
        }
    }

    /// Skips nonce validation. Use only when the flow did not send a nonce
    /// or validates nonce continuity separately, as in refresh verification.
    #[must_use]
    pub const fn without_nonce() -> Self {
        Self {
            expected_nonce: None,
            access_token: None,
            clock_skew: None,
            expected_max_age: None,
            authorization_started_at: None,
        }
    }
}

impl std::fmt::Debug for VerifyContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VerifyContext")
            .finish_non_exhaustive()
    }
}

/// The default algorithm allow-list used by [`IdTokenVerifier::new`].
/// Mirrors the supported asymmetric JWS families.
/// HS* are deliberately excluded because symmetric algorithms
/// require a shared secret distribution the RP cannot assume.
pub const DEFAULT_ALLOWED_ALGS: &[&str] = &[
    "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA",
    "Ed25519",
];

/// Placeholder in a Microsoft Entra ID multi-tenant issuer, such as
/// `https://login.microsoftonline.com/{tenantid}/v2.0`. An ID token matches
/// when the placeholder is replaced by its `tid` claim.
pub const TENANT_ID_PLACEHOLDER: &str = "{tenantid}";

/// Splits an issuer template around a single tenant placeholder.
fn tenant_template(issuer: &str) -> Option<(&str, &str)> {
    let (prefix, suffix) = issuer.split_once(TENANT_ID_PLACEHOLDER)?;
    (!suffix.contains(TENANT_ID_PLACEHOLDER)).then_some((prefix, suffix))
}

/// Returns whether `issuer` is `template` with one path segment in place of
/// the tenant placeholder.
pub(crate) fn matches_tenant_template(template: &str, issuer: &str) -> bool {
    tenant_template(template).is_some_and(|(prefix, suffix)| {
        issuer
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(suffix))
            .is_some_and(|tenant| !tenant.is_empty() && !tenant.contains('/'))
    })
}

/// Microsoft tenant IDs are GUIDs.
fn is_tenant_id(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

/// Algorithms this RP does not accept for ID tokens or signed `UserInfo`:
/// `none` (unsecured JWS) and the HS* family (symmetric; this RP has no
/// path to supply the shared secret as a verification key).
pub(crate) fn is_forbidden_alg(alg: &str) -> bool {
    alg.eq_ignore_ascii_case("none") || matches!(alg, "HS256" | "HS384" | "HS512")
}

/// Configured verifier. Constructed once per relying-party, then
/// reused for every callback.
#[derive(Debug)]
pub struct IdTokenVerifier {
    expected_issuer: String,
    expected_audience: String,
    trusted_additional_audiences: Vec<String>,
    allowed_algs: Vec<String>,
    algorithm_constraints: AlgorithmConstraints<AlgorithmIdentifier>,
    issued_at_window: Option<(Duration, Duration)>,
    required_acr_values: Option<Vec<String>>,
    allowed_tenants: Option<Vec<String>>,
    clock_skew: Duration,
}

impl IdTokenVerifier {
    /// Builds a standalone verifier with the supported asymmetric algorithm
    /// allow-list. Use [`Client::verifier`](crate::client::Client::verifier) for
    /// the registered algorithm or configure it with [`Self::with_allowed_algs`].
    /// An issuer containing [`TENANT_ID_PLACEHOLDER`] accepts any tenant unless
    /// restricted with [`Self::with_allowed_tenants`].
    pub fn new(expected_issuer: impl Into<String>, expected_audience: impl Into<String>) -> Self {
        Self::with_policy(
            expected_issuer.into(),
            expected_audience.into(),
            DEFAULT_ALLOWED_ALGS
                .iter()
                .map(|alg| (*alg).to_owned())
                .collect(),
        )
    }

    /// Opts in to the asymmetric algorithms advertised by the provider.
    /// Discovery describes provider capabilities, not the algorithm negotiated
    /// for a particular client. Use [`Client::verifier`](crate::client::Client::verifier)
    /// to enforce a registered algorithm (or the OIDC default of `RS256`).
    ///
    /// `audience` is the relying party's client id (the `aud` value
    /// the OP is expected to put in the ID token).
    ///
    /// The expected issuer preserves the exact `metadata.issuer`
    /// serialization because OIDC requires a byte-for-byte match.
    pub fn from_metadata(metadata: &ProviderMetadata, audience: impl Into<String>) -> Self {
        Self::with_policy(
            metadata.issuer.as_str().to_owned(),
            audience.into(),
            metadata.id_token_signing_alg_values_supported.clone(),
        )
    }

    fn with_policy(
        expected_issuer: String,
        expected_audience: String,
        mut allowed_algs: Vec<String>,
    ) -> Self {
        allowed_algs.retain(|alg| supported_algorithm(alg).is_some());
        let algorithm_constraints = permit_algorithms(&allowed_algs);
        Self {
            expected_issuer,
            expected_audience,
            trusted_additional_audiences: Vec::new(),
            allowed_algs,
            algorithm_constraints,
            issued_at_window: None,
            required_acr_values: None,
            allowed_tenants: None,
            clock_skew: Duration::ZERO,
        }
    }

    /// Adds an algorithm to the configured allow-list. Only supported
    /// asymmetric algorithms can be used to verify a token.
    #[must_use]
    pub fn allow_alg(mut self, alg: impl Into<String>) -> Self {
        let alg = alg.into();
        if supported_algorithm(&alg).is_some() && !self.allowed_algs.contains(&alg) {
            self.allowed_algs.push(alg);
            self.algorithm_constraints = permit_algorithms(&self.allowed_algs);
        }
        self
    }

    /// Replaces the configured allow-list. Only supported asymmetric algorithms
    /// can be used to verify a token.
    #[must_use]
    pub fn with_allowed_algs(mut self, algs: impl IntoIterator<Item = String>) -> Self {
        self.allowed_algs = algs
            .into_iter()
            .filter(|alg| supported_algorithm(alg).is_some())
            .collect();
        self.algorithm_constraints = permit_algorithms(&self.allowed_algs);
        self
    }

    /// Sets the default leeway for `exp`, `nbf`, and `auth_time` checks.
    /// Defaults to zero. A per-call [`VerifyContext::clock_skew`] overrides it.
    #[must_use]
    pub fn with_clock_skew(mut self, clock_skew: Duration) -> Self {
        self.clock_skew = clock_skew;
        self
    }

    /// Bounds `iat` relative to the current time.
    /// By default there is no age limit. `VerifyContext::clock_skew` is not
    /// added to these bounds; include any desired leeway here.
    #[must_use]
    pub fn with_issued_at_window(
        mut self,
        allowed_future: Duration,
        allowed_past: Duration,
    ) -> Self {
        self.issued_at_window = Some((allowed_future, allowed_past));
        self
    }

    /// Returns the issuer identifier expected in `iss`, which may be a tenant
    /// template containing [`TENANT_ID_PLACEHOLDER`].
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.expected_issuer
    }

    /// Returns the client identifier required in `aud`.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.expected_audience
    }

    /// Replaces the trusted list of additional ID-token audiences.
    /// By default, only the configured client ID is trusted. It must
    /// still appear in `aud` even when additional audiences are trusted.
    #[must_use]
    pub fn with_trusted_additional_audiences(
        mut self,
        audiences: impl IntoIterator<Item = String>,
    ) -> Self {
        self.trusted_additional_audiences = audiences.into_iter().collect();
        self
    }

    /// Requires a nonempty `acr` claim exactly matching one of the values.
    /// An empty list rejects every token. Use this on an authorization
    /// verifier when the application requires step-up authentication;
    /// requesting `acr_values` alone only expresses provider preferences.
    #[must_use]
    pub fn with_required_acr_values(mut self, values: impl IntoIterator<Item = String>) -> Self {
        self.required_acr_values = Some(values.into_iter().collect());
        self
    }

    /// Requires the Microsoft Entra ID `tid` claim to match one of `tenants`,
    /// compared case-insensitively. An empty list rejects every token.
    #[must_use]
    pub fn with_allowed_tenants(mut self, tenants: impl IntoIterator<Item = String>) -> Self {
        self.allowed_tenants = Some(tenants.into_iter().collect());
        self
    }

    /// Resolves the exact issuer for `claims`, applying the tenant policy.
    fn expected_issuer_for(&self, claims: &JwtClaims) -> Result<Cow<'_, str>, InvalidJwtError> {
        let tenant = claims.string_claim("tid");
        if let Some(allowed) = &self.allowed_tenants
            && !tenant.is_some_and(|tenant| {
                allowed
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(tenant))
            })
        {
            return Err(InvalidJwtError::new("ID token tenant is not allowed"));
        }
        let Some((prefix, suffix)) = tenant_template(&self.expected_issuer) else {
            return Ok(Cow::Borrowed(&self.expected_issuer));
        };
        let tenant = tenant
            .filter(|tenant| is_tenant_id(tenant))
            .ok_or_else(|| InvalidJwtError::new("tid must be a tenant ID"))?;
        Ok(Cow::Owned(format!("{prefix}{tenant}{suffix}")))
    }

    /// Returns the configured allow-list as a borrowed slice of
    /// `String`. Intended for inspection and tests; the verifier
    /// itself owns the canonical list.
    #[must_use]
    pub fn allowed_algs(&self) -> &[String] {
        &self.allowed_algs
    }

    /// Verifies the raw serialization of `token`, ignoring its cached claims
    /// and headers. See [`Self::verify_compact`] for the JWKS trust requirement.
    ///
    /// # Errors
    /// Propagates parsing and validation errors from [`Self::verify_compact`].
    ///
    /// # Panics
    /// See [`Self::verify_compact`] for the cryptographic backend failure case.
    pub async fn verify<F: AsyncJwksFetcher + Clone>(
        &self,
        token: &IdToken,
        jwks: &AsyncHttpsJwks<F>,
        ctx: &VerifyContext,
    ) -> Result<JwtClaims, OidcError> {
        self.verify_compact(&token.raw, jwks, ctx).await
    }

    /// Verifies a compact ID token end-to-end, refreshing the JWKS on an unknown
    /// `kid`. Claims are parsed only after signature verification succeeds.
    ///
    /// `jwks` must come from the trusted configuration for this verifier's
    /// issuer. Matching the `iss` claim does not establish that trust.
    ///
    /// # Errors
    /// Returns an error if the token cannot be parsed, its algorithm is not
    /// allowed, its verification key cannot be resolved, or its signature or
    /// claims fail validation. Returns [`OidcError::AtHashMismatch`] for an
    /// access-token hash mismatch, [`OidcError::MissingAccessTokenForAtHash`]
    /// if the context lacks the access token, and
    /// [`OidcError::InvalidAuthorizationRequest`] if the authorization start
    /// time needed to check `max_age=0` is absent.
    ///
    /// # Panics
    /// Panics if the cryptographic backend cannot compute the access-token hash.
    pub async fn verify_compact<F: AsyncJwksFetcher + Clone>(
        &self,
        raw: &str,
        jwks: &AsyncHttpsJwks<F>,
        ctx: &VerifyContext,
    ) -> Result<JwtClaims, OidcError> {
        let mut jws = parse_jwt_jws(raw)?;
        check_jwt_type(raw, None)?;
        let alg = check_alg(&jws, &self.algorithm_constraints)?;
        jws.set_algorithm_constraints(&self.algorithm_constraints);

        // 2. JWKS lookup with refresh on unknown kid.
        let key = resolve_key(jwks, jws.header(HeaderParameter::KeyId), alg).await?;

        // 3+4. Signature + claim-level validation.
        let claims = verify_signature_and_claims(self, &jws, &key, ctx)?;
        if claims.subject().is_none_or(str::is_empty) {
            return Err(InvalidJwtError::new("ID token requires a nonempty sub").into());
        }
        if claims.has_claim("events") {
            return Err(InvalidJwtError::new("ID token must not contain events").into());
        }
        if self.required_acr_values.as_ref().is_some_and(|values| {
            claims
                .string_claim("acr")
                .is_none_or(|acr| acr.is_empty() || !values.iter().any(|expected| expected == acr))
        }) {
            return Err(
                InvalidJwtError::new("ID token does not meet the required acr policy").into(),
            );
        }

        // 5. Additional audiences and azp.
        check_azp(
            &claims,
            &self.expected_audience,
            &self.trusted_additional_audiences,
        )?;

        // 6. nonce.
        check_nonce(&claims, ctx)?;

        // 7. at_hash.
        check_at_hash(&claims, ctx, alg, &key)?;

        // 8. auth_time when max_age was requested.
        check_auth_time(&claims, ctx, ctx.clock_skew.unwrap_or(self.clock_skew))?;

        Ok(claims)
    }

    /// Validates any ID token in a refresh response against the verified ID
    /// token claims from the original authentication (OIDC Core section 12.2).
    /// Pass the original claims, not those from a previous refresh.
    /// A response without an ID token returns `Ok(None)` and does not change
    /// the authenticated identity. If the refreshed token includes `auth_time`,
    /// the original token must also have recorded it to establish continuity.
    ///
    /// # Errors
    /// Propagates errors from [`Self::verify_compact`] and returns
    /// [`OidcError::InvalidIdToken`] if the refreshed claims do not satisfy the
    /// continuity checks against the original claims.
    ///
    /// # Panics
    /// See [`Self::verify_compact`] for the cryptographic backend failure case.
    pub async fn verify_refresh_response<F: AsyncJwksFetcher + Clone>(
        &self,
        response: &TokenResponse,
        original: &JwtClaims,
        jwks: &AsyncHttpsJwks<F>,
    ) -> Result<Option<JwtClaims>, OidcError> {
        let Some(raw) = response.id_token() else {
            return Ok(None);
        };
        let context = VerifyContext {
            access_token: Some(response.access_token.as_str().to_owned()),
            ..VerifyContext::without_nonce()
        };
        let refreshed = self.verify_compact(raw, jwks, &context).await?;
        check_refresh_continuity(original, &refreshed)?;
        Ok(Some(refreshed))
    }
}

pub(crate) fn check_alg(
    jws: &JsonWebSignature,
    policy: &AlgorithmConstraints<AlgorithmIdentifier>,
) -> Result<AlgorithmIdentifier, OidcError> {
    let alg = jws.algorithm_identifier().map_err(|_| {
        OidcError::UnsupportedAlgorithm(jws.algorithm().unwrap_or_default().to_owned())
    })?;
    if !policy.permits(alg) {
        return Err(OidcError::UnsupportedAlgorithm(alg.name().to_owned()));
    }
    Ok(alg)
}

pub(crate) fn supported_algorithm(alg: &str) -> Option<AlgorithmIdentifier> {
    if is_forbidden_alg(alg) {
        return None;
    }
    AlgorithmIdentifier::try_from(alg).ok()
}

pub(crate) fn permit_algorithms(
    allowed_algs: &[String],
) -> AlgorithmConstraints<AlgorithmIdentifier> {
    let supported: Vec<_> = allowed_algs
        .iter()
        .map(String::as_str)
        .filter_map(supported_algorithm)
        .collect();
    AlgorithmConstraints::new(ConstraintType::Permit, supported)
}

/// Accepts an absent `typ`, `JWT`, or `explicit_type`, each with an optional
/// `application/` prefix.
pub(crate) fn check_jwt_type(
    raw: &str,
    explicit_type: Option<&str>,
) -> Result<(), InvalidJwtError> {
    const MEDIA_TYPE_PREFIX: &str = "application/";
    let (protected, _) = raw
        .split_once('.')
        .ok_or_else(|| InvalidJwtError::new("missing JWT header"))?;
    let decoded = base64_simd::URL_SAFE_NO_PAD
        .decode_to_vec(protected.as_bytes())
        .map_err(|_| InvalidJwtError::new("invalid JWT header encoding"))?;
    let header: serde_json::Value =
        serde_json::from_slice(&decoded).map_err(|_| InvalidJwtError::new("invalid JWT header"))?;
    if let Some(typ) = header.get("typ")
        && !typ.as_str().is_some_and(|typ| {
            let typ = typ
                .get(..MEDIA_TYPE_PREFIX.len())
                .filter(|prefix| prefix.eq_ignore_ascii_case(MEDIA_TYPE_PREFIX))
                .map_or(typ, |_| &typ[MEDIA_TYPE_PREFIX.len()..]);
            typ.eq_ignore_ascii_case("JWT")
                || explicit_type.is_some_and(|expected| typ.eq_ignore_ascii_case(expected))
        })
    {
        return Err(InvalidJwtError::new("unexpected JWT type"));
    }
    Ok(())
}

fn refresh_claim_mismatch(claim: &str) -> OidcError {
    OidcError::InvalidIdToken(jose4rs::jwt::InvalidJwtError::new(format!(
        "refreshed ID token has inconsistent {claim}"
    )))
}

fn check_refresh_continuity(original: &JwtClaims, refreshed: &JwtClaims) -> Result<(), OidcError> {
    if refreshed.issuer() != original.issuer() {
        return Err(refresh_claim_mismatch("iss"));
    }
    if refreshed.subject() != original.subject() {
        return Err(refresh_claim_mismatch("sub"));
    }
    let audience_set = |claims: &JwtClaims| {
        let mut audiences = claims.audience().unwrap_or_default();
        audiences.sort_unstable();
        audiences.dedup();
        audiences
    };
    if audience_set(refreshed) != audience_set(original) {
        return Err(refresh_claim_mismatch("aud"));
    }
    let original_azp = original.string_claim("azp");
    let refreshed_azp = refreshed.string_claim("azp");
    if original_azp != refreshed_azp
        || (original_azp.is_none() && original.has_claim("azp"))
        || (refreshed_azp.is_none() && refreshed.has_claim("azp"))
    {
        return Err(refresh_claim_mismatch("azp"));
    }
    if refreshed
        .issued_at()
        .zip(original.issued_at())
        .is_none_or(|(refreshed_at, original_at)| refreshed_at < original_at)
    {
        return Err(refresh_claim_mismatch("iat"));
    }
    if refreshed.has_claim("nonce") {
        let matches = refreshed
            .string_claim("nonce")
            .zip(original.string_claim("nonce"))
            .is_some_and(|(actual, expected)| {
                crate::crypto::ct_equals(actual.as_bytes(), expected.as_bytes())
            });
        if !matches {
            return Err(refresh_claim_mismatch("nonce"));
        }
    }
    let refreshed_auth_time = refreshed
        .auth_time()
        .map_err(|_| refresh_claim_mismatch("auth_time"))?;
    if let Some(refreshed_auth_time) = refreshed_auth_time
        && original
            .auth_time()
            .map_err(|_| refresh_claim_mismatch("auth_time"))?
            != Some(refreshed_auth_time)
    {
        return Err(refresh_claim_mismatch("auth_time"));
    }
    Ok(())
}

/// Requires exactly one compatible key, refreshing the JWKS on a `kid` miss.
pub(crate) async fn resolve_key<F: AsyncJwksFetcher + Clone>(
    jwks: &AsyncHttpsJwks<F>,
    kid: Option<&str>,
    alg: AlgorithmIdentifier,
) -> Result<JsonWebKey, OidcError> {
    jwks.select_unique_verification_key(kid, alg)
        .await?
        .ok_or_else(|| OidcError::NoMatchingJwk {
            kid: kid.map(str::to_owned),
            alg: alg.name().to_owned(),
        })
}

/// Verifies the JWS signature and runs the `JwtConsumer` over the
/// payload to enforce iss/aud/exp/iat/nbf.
fn verify_signature_and_claims(
    verifier: &IdTokenVerifier,
    jws: &JsonWebSignature,
    key: &JsonWebKey,
    ctx: &VerifyContext,
) -> Result<JwtClaims, OidcError> {
    let payload_bytes = jws.payload(key).map_err(|error| match error {
        JoseError::IntegrityError(message) => {
            OidcError::InvalidIdToken(jose4rs::jwt::InvalidJwtError::new(message))
        }
        error => OidcError::Jose(error),
    })?;
    let claims = JwtClaims::parse(payload_bytes).map_err(InvalidJwtError::from)?;
    let expected_issuer = verifier.expected_issuer_for(&claims)?;
    let mut builder = JwtConsumerBuilder::new()
        .set_expected_issuer(&expected_issuer)
        .set_expected_audience(true, false, &[verifier.expected_audience.as_str()])
        .set_require_subject()
        .set_require_issued_at()
        .set_require_expiration_time()
        .set_allowed_clock_skew(ctx.clock_skew.unwrap_or(verifier.clock_skew));
    if let Some((allowed_future, allowed_past)) = verifier.issued_at_window {
        builder = builder.set_issued_at_restrictions(allowed_future, allowed_past);
    }
    builder.build().validate(&claims)?;
    Ok(claims)
}

/// Enforces OIDC audience trust and this verifier's strict `azp` policy.
fn check_azp(
    claims: &JwtClaims,
    expected_audience: &str,
    trusted_additional_audiences: &[String],
) -> Result<(), OidcError> {
    let audiences = claims.audience().unwrap_or_default();
    if audiences.iter().any(|audience| {
        *audience != expected_audience
            && !trusted_additional_audiences
                .iter()
                .any(|trusted| trusted == audience)
    }) {
        return Err(OidcError::InvalidIdToken(
            jose4rs::jwt::InvalidJwtError::new("aud contains an untrusted additional audience"),
        ));
    }
    let Some(azp) = claims.string_claim("azp") else {
        if claims.has_claim("azp") {
            return Err(jose4rs::jwt::InvalidJwtError::new("azp must be a string").into());
        }
        if audiences.len() > 1 {
            return Err(jose4rs::jwt::InvalidJwtError::new(
                "azp claim required when aud has multiple values",
            )
            .into());
        }
        return Ok(());
    };
    if azp != expected_audience {
        return Err(OidcError::InvalidIdToken(
            jose4rs::jwt::InvalidJwtError::new("azp does not match client_id"),
        ));
    }
    Ok(())
}

/// Enforces that the JWT `nonce` claim matches the second-leg value.
///
/// Comparison uses `crypto::ct::ct_equals` (constant-time byte
/// equality via `CRYPTO_memcmp`) so the comparison does not leak the
/// nonce byte-by-byte through a timing oracle.
fn check_nonce(claims: &JwtClaims, ctx: &VerifyContext) -> Result<(), OidcError> {
    if let Some(expected) = ctx.expected_nonce.as_deref() {
        let got = claims.string_claim("nonce").ok_or_else(|| {
            OidcError::InvalidIdToken(jose4rs::jwt::InvalidJwtError::new("nonce claim required"))
        })?;
        if !crate::crypto::ct_equals(got.as_bytes(), expected.as_bytes()) {
            return Err(OidcError::InvalidIdToken(
                jose4rs::jwt::InvalidJwtError::new("nonce does not match expected"),
            ));
        }
    }
    Ok(())
}

/// Enforces the `auth_time` requirement implied by an authorization
/// request's `max_age` parameter.
fn check_auth_time(
    claims: &JwtClaims,
    ctx: &VerifyContext,
    skew: Duration,
) -> Result<(), OidcError> {
    let Some(max_age) = ctx.expected_max_age else {
        return Ok(());
    };
    let auth_time = claims.auth_time()?.ok_or_else(|| {
        InvalidJwtError::new("auth_time claim required when max_age was requested")
    })?;
    let now = std::time::SystemTime::now();

    if now
        .checked_add(skew)
        .is_some_and(|latest| auth_time > latest)
    {
        return Err(OidcError::InvalidIdToken(
            jose4rs::jwt::InvalidJwtError::new("auth_time claim is in the future"),
        ));
    }
    let too_old = if max_age.is_zero() {
        let started_at = ctx.authorization_started_at.ok_or_else(|| {
            OidcError::InvalidAuthorizationRequest(
                "authorization start time is required for max_age=0".into(),
            )
        })?;
        let earliest = started_at
            .checked_sub(skew)
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .unwrap_or_default();
        auth_time < std::time::UNIX_EPOCH + Duration::from_secs(earliest.as_secs())
    } else {
        let reference_time = ctx.authorization_started_at.unwrap_or(now);
        auth_time
            .checked_add(max_age)
            .and_then(|deadline| deadline.checked_add(skew))
            .is_some_and(|deadline| reference_time > deadline)
    };
    if too_old {
        return Err(OidcError::InvalidIdToken(
            jose4rs::jwt::InvalidJwtError::new("authentication exceeds requested max_age"),
        ));
    }
    Ok(())
}

/// Checks `at_hash` when present, as described in OIDC Core 1.0 section 3.1.3.8.
fn check_at_hash(
    claims: &JwtClaims,
    ctx: &VerifyContext,
    alg_id: AlgorithmIdentifier,
    key: &JsonWebKey,
) -> Result<(), OidcError> {
    let Some(at_hash_b64) = claims.string_claim("at_hash") else {
        if claims.has_claim("at_hash") {
            return Err(jose4rs::jwt::InvalidJwtError::new("at_hash must be a string").into());
        }
        return Ok(());
    };
    let access_token = ctx
        .access_token
        .as_deref()
        .ok_or(OidcError::MissingAccessTokenForAtHash)?;
    let expected_b64 = calculate_at_hash(access_token, alg_id, key.curve_name())?;
    if !crate::crypto::ct_equals(at_hash_b64.as_bytes(), expected_b64.as_bytes()) {
        return Err(OidcError::AtHashMismatch);
    }
    Ok(())
}

fn calculate_at_hash(
    access_token: &str,
    alg_id: AlgorithmIdentifier,
    key_curve: Option<&str>,
) -> Result<String, OidcError> {
    let token = access_token.as_bytes();
    let encoded = match alg_id {
        AlgorithmIdentifier::HmacSha256
        | AlgorithmIdentifier::RsaUsingSha256
        | AlgorithmIdentifier::EcdsaUsingP256CurveAndSha256
        | AlgorithmIdentifier::RsaPssUsingSha256 => {
            let digest = crate::crypto::sha256(token);
            base64_simd::URL_SAFE_NO_PAD.encode_to_string(&digest[..digest.len() / 2])
        }
        #[cfg(not(feature = "boring"))]
        AlgorithmIdentifier::EcdsaUsingSecp256k1CurveAndSha256 => {
            let digest = crate::crypto::sha256(token);
            base64_simd::URL_SAFE_NO_PAD.encode_to_string(&digest[..digest.len() / 2])
        }
        AlgorithmIdentifier::HmacSha384
        | AlgorithmIdentifier::RsaUsingSha384
        | AlgorithmIdentifier::EcdsaUsingP384CurveAndSha384
        | AlgorithmIdentifier::RsaPssUsingSha384 => {
            let digest = crate::crypto::sha384(token);
            base64_simd::URL_SAFE_NO_PAD.encode_to_string(&digest[..digest.len() / 2])
        }
        AlgorithmIdentifier::HmacSha512
        | AlgorithmIdentifier::RsaUsingSha512
        | AlgorithmIdentifier::EcdsaUsingP521CurveAndSha512
        | AlgorithmIdentifier::RsaPssUsingSha512
        | AlgorithmIdentifier::Ed25519 => {
            let digest = crate::crypto::sha512(token);
            base64_simd::URL_SAFE_NO_PAD.encode_to_string(&digest[..digest.len() / 2])
        }
        AlgorithmIdentifier::EdDsa if key_curve == Some("Ed25519") => {
            let digest = crate::crypto::sha512(token);
            base64_simd::URL_SAFE_NO_PAD.encode_to_string(&digest[..digest.len() / 2])
        }
        _ => {
            return Err(OidcError::UnsupportedAlgorithm(format!(
                "{} does not identify an at_hash digest",
                alg_id.name()
            )));
        }
    };
    Ok(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::ProviderMetadata;
    use crate::types::{AuthUrl, IssuerUrl, JwksUrl, TokenUrl};
    use jose4rs::jwk::{
        AsyncJwksFetcher, FetchResponse, JsonWebKey, JsonWebKeyGenerator, JsonWebKeySet,
    };
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use rsa::RsaPrivateKey;
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
    use serde_json::json;
    use sha2::Digest as _;
    use std::str::FromStr;
    use std::sync::Arc;

    const KID: &str = "test-key-1";

    /// Generates a small RSA keypair for tests.
    fn make_keypair() -> (RsaPrivateKey, JsonWebKey) {
        let mut rng = rand::thread_rng();
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("rsa keygen");
        let pub_pem = priv_key
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .expect("pub pem");
        let mut jwk = JsonWebKey::from_pem(&pub_pem).expect("jwk from pem");
        jwk.set_key_id(KID);
        (priv_key, jwk)
    }

    /// Builds a JWKS body with explicit signing metadata for the mock fetcher.
    fn jwks_body(keys: &[JsonWebKey]) -> Vec<u8> {
        let set = JsonWebKeySet::from_keys(keys.to_vec());
        let mut json: serde_json::Value =
            serde_json::from_str(&set.to_json(jose4rs::jwk::OutputControlLevel::PublicOnly))
                .unwrap();
        if let Some(keys) = json.get_mut("keys").and_then(|k| k.as_array_mut()) {
            for k in keys.iter_mut() {
                if let Some(obj) = k.as_object_mut() {
                    obj.entry("alg").or_insert_with(|| json!("RS256"));
                    obj.insert("use".into(), json!("sig"));
                    // Ensure kty is set; jose4rs usually does this.
                    if !obj.contains_key("kty") {
                        obj.insert("kty".into(), json!("RSA"));
                    }
                }
            }
        }
        serde_json::to_vec(&json).unwrap()
    }

    struct StaticJwks {
        body: Vec<u8>,
    }

    impl AsyncJwksFetcher for StaticJwks {
        fn fetch<'a>(&'a self, _url: &'a str) -> jose4rs::jwk::FetchFuture<'a> {
            let body = self.body.clone();
            Box::pin(async move { Ok(FetchResponse::new(body)) })
        }
    }

    fn build_jwks(jwk: &JsonWebKey) -> AsyncHttpsJwks<Arc<StaticJwks>> {
        build_jwks_from_keys(std::slice::from_ref(jwk))
    }

    // Uses a concrete fetcher type to cover non-erased `AsyncHttpsJwks<F>`.
    fn build_jwks_from_keys(keys: &[JsonWebKey]) -> AsyncHttpsJwks<Arc<StaticJwks>> {
        AsyncHttpsJwks::new(
            "https://idp.example.com/jwks",
            Arc::new(StaticJwks {
                body: jwks_body(keys),
            }),
        )
    }

    fn sign_id_token(priv_key: &RsaPrivateKey, claims: &serde_json::Value) -> String {
        sign_id_token_with_kid(priv_key, claims, Some(KID))
    }

    fn sign_id_token_with_kid(
        priv_key: &RsaPrivateKey,
        claims: &serde_json::Value,
        kid: Option<&str>,
    ) -> String {
        let pem = priv_key.to_pkcs8_pem(LineEnding::LF).expect("priv pem");
        let key = EncodingKey::from_rsa_pem(pem.as_bytes()).expect("enc key");
        let mut header = Header::new(Algorithm::RS256);
        header.kid = kid.map(str::to_owned);
        encode(&header, claims, &key).expect("encode")
    }

    fn verifier() -> IdTokenVerifier {
        IdTokenVerifier::new("https://idp.example.com", "my-client")
    }

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .cast_signed()
    }

    #[tokio::test]
    async fn rejects_unencoded_jwt_payloads() {
        let protected = base64_simd::URL_SAFE_NO_PAD
            .encode_to_string(br#"{"alg":"RS256","b64":false,"crit":["b64"]}"#);
        let token = format!("{protected}.{{}}.");
        assert!(JsonWebSignature::from_compact_serialization(&token).is_ok());
        assert!(matches!(
            IdToken::parse(&token),
            Err(JoseError::InvalidHeader(_))
        ));

        let result = verifier()
            .verify_compact(
                &token,
                &build_jwks_from_keys(&[]),
                &VerifyContext::without_nonce(),
            )
            .await;
        assert!(matches!(
            result,
            Err(OidcError::Jose(JoseError::InvalidHeader(_)))
        ));
    }

    #[tokio::test]
    async fn verifies_well_formed_token() {
        let (priv_key, jwk) = make_keypair();
        let iat = now();
        let claims = json!({
            "iss": "https://idp.example.com",
            "aud": "my-client",
            "sub": "user-42",
            "exp": iat + 3600,
            "iat": iat,
        });
        let jwt = sign_id_token(&priv_key, &claims);
        let token = IdToken::parse(&jwt).unwrap();
        let jwks = build_jwks(&jwk);
        let ctx = VerifyContext::without_nonce();
        let parsed = verifier().verify(&token, &jwks, &ctx).await.unwrap();
        assert_eq!(parsed.subject().unwrap(), "user-42");
    }

    #[tokio::test]
    async fn applies_the_issued_at_window_only_when_configured() {
        let (priv_key, jwk) = make_keypair();
        let jwks = build_jwks(&jwk);
        let ctx = VerifyContext::without_nonce();
        let unrestricted = verifier();
        let restricted =
            verifier().with_issued_at_window(Duration::from_secs(60), Duration::from_secs(60));
        let current_time = now();
        for offset in [-3600, 0, 3600] {
            let claims = json!({
                "iss": "https://idp.example.com",
                "aud": "my-client",
                "sub": "user-42",
                "exp": current_time + 7200,
                "iat": current_time + offset,
            });
            let token = sign_id_token(&priv_key, &claims);
            unrestricted
                .verify_compact(&token, &jwks, &ctx)
                .await
                .unwrap();
            let result = restricted.verify_compact(&token, &jwks, &ctx).await;
            if offset == 0 {
                assert!(result.is_ok());
            } else {
                assert!(matches!(result, Err(OidcError::InvalidIdToken(_))));
            }
        }
    }

    #[tokio::test]
    async fn verifies_ed25519_with_at_hash_under_the_exact_algorithm_policy() {
        let alg = AlgorithmIdentifier::Ed25519;
        let mut key = JsonWebKeyGenerator::for_signature(alg).generate().unwrap();
        key.set_key_id(KID);
        let access_token = "AT-ED25519";
        let digest = sha2::Sha512::digest(access_token.as_bytes());
        let at_hash = base64_simd::URL_SAFE_NO_PAD.encode_to_string(&digest[..digest.len() / 2]);
        let iat = now();
        let mut jws = JsonWebSignature::new();
        jws.set_algorithm(alg);
        jws.set_header(HeaderParameter::KeyId, KID);
        jws.set_payload(
            json!({
                "iss": "https://idp.example.com",
                "aud": "my-client",
                "sub": "user-42",
                "exp": iat + 3600,
                "iat": iat,
                "at_hash": at_hash,
            })
            .to_string(),
        );
        let token = jws.compact_serialization(&key).unwrap();
        let jwks = build_jwks(&key);
        let ctx = VerifyContext {
            access_token: Some(access_token.to_owned()),
            ..VerifyContext::without_nonce()
        };
        let verified = verifier()
            .with_allowed_algs(["Ed25519".to_owned()])
            .verify_compact(&token, &jwks, &ctx)
            .await
            .unwrap();
        assert_eq!(verified.subject(), Some("user-42"));
        let result = verifier()
            .with_allowed_algs(["EdDSA".to_owned()])
            .verify_compact(&token, &jwks, &ctx)
            .await;
        assert!(matches!(result, Err(OidcError::UnsupportedAlgorithm(_))));
    }

    #[test]
    fn tenant_template_matches_one_path_segment() {
        let template = "https://login.microsoftonline.com/{tenantid}/v2.0";
        for issuer in [
            "https://login.microsoftonline.com/common/v2.0",
            "https://login.microsoftonline.com/organizations/v2.0",
        ] {
            assert!(matches_tenant_template(template, issuer), "{issuer}");
        }
        for issuer in [
            "https://login.microsoftonline.com//v2.0",
            "https://login.microsoftonline.com/a/b/v2.0",
            "https://login.microsoftonline.com/common/v1.0",
            "https://evil.example.com/common/v2.0",
        ] {
            assert!(!matches_tenant_template(template, issuer), "{issuer}");
        }
        assert!(!matches_tenant_template(
            "https://idp.example.com",
            "https://idp.example.com"
        ));
    }

    #[tokio::test]
    async fn tenant_template_issuer_requires_the_token_tenant() {
        const TENANT: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
        const OTHER: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";
        let alg = AlgorithmIdentifier::EcdsaUsingP256CurveAndSha256;
        let mut key = JsonWebKeyGenerator::for_signature(alg).generate().unwrap();
        key.set_key_id(KID);
        let jwks = build_jwks(&key);
        let iat = now();
        let sign = |iss: &str, tid: Option<&str>| {
            let mut claims = json!({
                "iss": iss,
                "aud": "my-client",
                "sub": "user-1",
                "exp": iat + 3600,
                "iat": iat,
            });
            if let Some(tid) = tid {
                claims["tid"] = json!(tid);
            }
            let mut jws = JsonWebSignature::new();
            jws.set_algorithm(alg);
            jws.set_header(HeaderParameter::KeyId, KID);
            jws.set_payload(claims.to_string());
            jws.compact_serialization(&key).unwrap()
        };
        let issuer = |tenant: &str| format!("https://login.microsoftonline.com/{tenant}/v2.0");
        let verifier = IdTokenVerifier::new(issuer(TENANT_ID_PLACEHOLDER), "my-client")
            .with_allowed_algs(["ES256".to_owned()]);
        let ctx = VerifyContext::without_nonce();

        let claims = verifier
            .verify_compact(&sign(&issuer(TENANT), Some(TENANT)), &jwks, &ctx)
            .await
            .unwrap();
        assert_eq!(claims.string_claim("tid"), Some(TENANT));
        for (iss, tid) in [
            (issuer(OTHER), Some(TENANT)),
            (issuer(TENANT), None),
            (issuer("common"), Some("common")),
            (issuer(TENANT_ID_PLACEHOLDER), Some(TENANT)),
        ] {
            let result = verifier.verify_compact(&sign(&iss, tid), &jwks, &ctx).await;
            assert!(
                matches!(result, Err(OidcError::InvalidIdToken(_))),
                "{iss} {tid:?}"
            );
        }

        let restricted = verifier.with_allowed_tenants([OTHER.to_owned()]);
        let result = restricted
            .verify_compact(&sign(&issuer(TENANT), Some(TENANT)), &jwks, &ctx)
            .await;
        assert!(matches!(result, Err(OidcError::InvalidIdToken(_))));
        restricted
            .verify_compact(&sign(&issuer(OTHER), Some(OTHER)), &jwks, &ctx)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn token_requires_one_eligible_key_with_or_without_kid() -> Result<(), OidcError> {
        let (signing_key, signing_jwk) = make_keypair();
        let (_, other_jwk) = make_keypair();
        let issued_at = now();
        let claims = json!({
            "iss": "https://idp.example.com",
            "aud": "my-client",
            "sub": "user-42",
            "exp": issued_at + 3600,
            "iat": issued_at,
        });
        let verifier = verifier();
        let context = VerifyContext::without_nonce();
        for kid in [None, Some(KID)] {
            let token = sign_id_token_with_kid(&signing_key, &claims, kid);
            let verified = verifier
                .verify_compact(&token, &build_jwks(&signing_jwk), &context)
                .await?;
            assert_eq!(verified.subject(), Some("user-42"));

            for keys in [
                [signing_jwk.clone(), other_jwk.clone()],
                [other_jwk.clone(), signing_jwk.clone()],
            ] {
                let result = verifier
                    .verify_compact(&token, &build_jwks_from_keys(&keys), &context)
                    .await;
                assert!(matches!(
                    result,
                    Err(OidcError::Jose(JoseError::InvalidKey(_)))
                ));
            }
        }
        let token = sign_id_token_with_kid(&signing_key, &claims, Some("unknown"));
        let result = verifier
            .verify_compact(&token, &build_jwks(&signing_jwk), &context)
            .await;
        assert!(matches!(result, Err(OidcError::NoMatchingJwk { .. })));
        Ok(())
    }

    #[tokio::test]
    async fn refresh_response_preserves_the_original_authentication() {
        let (priv_key, jwk) = make_keypair();
        let issued_at = now();
        let original_claims = json!({
            "iss": "https://idp.example.com",
            "aud": ["my-client", "trusted-client"],
            "azp": "my-client",
            "sub": "user-1",
            "exp": issued_at + 3600,
            "iat": issued_at - 60,
            "auth_time": issued_at - 120,
            "nonce": "original-nonce",
        });
        let jwks = build_jwks(&jwk);
        let verifier = verifier().with_trusted_additional_audiences(["trusted-client".into()]);
        let token = IdToken::parse(sign_id_token(&priv_key, &original_claims)).unwrap();
        let original = verifier
            .verify(&token, &jwks, &VerifyContext::without_nonce())
            .await
            .unwrap();
        let mut response: TokenResponse = serde_json::from_value(json!({
            "access_token": "refreshed-access-token",
            "token_type": "Bearer",
        }))
        .unwrap();
        assert!(
            verifier
                .verify_refresh_response(&response, &original, &jwks)
                .await
                .unwrap()
                .is_none()
        );

        let mut claims = original_claims;
        claims["iat"] = json!(issued_at);
        claims["aud"] = json!(["trusted-client", "my-client"]);
        response.id_token = Some(sign_id_token(&priv_key, &claims));
        assert!(
            verifier
                .verify_refresh_response(&response, &original, &jwks)
                .await
                .unwrap()
                .is_some()
        );

        claims.as_object_mut().unwrap().remove("nonce");
        response.id_token = Some(sign_id_token(&priv_key, &claims));
        assert!(
            verifier
                .verify_refresh_response(&response, &original, &jwks)
                .await
                .unwrap()
                .is_some()
        );

        for (claim, value) in [
            ("sub", json!("another-user")),
            ("aud", json!("my-client")),
            ("auth_time", json!(issued_at)),
            ("auth_time", json!(null)),
            ("nonce", json!("different-nonce")),
            ("iat", json!(issued_at - 61)),
        ] {
            let mut inconsistent = claims.clone();
            inconsistent[claim] = value;
            response.id_token = Some(sign_id_token(&priv_key, &inconsistent));
            let error = verifier
                .verify_refresh_response(&response, &original, &jwks)
                .await
                .unwrap_err();
            assert!(error.to_string().contains(&format!("inconsistent {claim}")));
        }
    }

    #[test]
    fn refresh_requires_identical_well_typed_azp() {
        let absent = JwtClaims::parse(br#"{"iat":10}"#).unwrap();
        let present = JwtClaims::parse(br#"{"iat":10,"azp":"client"}"#).unwrap();
        let different = JwtClaims::parse(br#"{"iat":10,"azp":"other"}"#).unwrap();
        let malformed = JwtClaims::parse(br#"{"iat":10,"azp":null}"#).unwrap();
        assert!(check_refresh_continuity(&absent, &absent).is_ok());
        assert!(check_refresh_continuity(&present, &present).is_ok());
        for (original, refreshed) in [
            (&absent, &present),
            (&present, &absent),
            (&present, &different),
            (&malformed, &malformed),
            (&malformed, &absent),
        ] {
            let error = check_refresh_continuity(original, refreshed).unwrap_err();
            assert!(error.to_string().contains("inconsistent azp"));
        }
    }

    #[test]
    fn refresh_preserves_fractional_auth_time() {
        let original = JwtClaims::parse(br#"{"iat":10,"auth_time":5.25}"#).unwrap();
        let matching = JwtClaims::parse(br#"{"iat":10.5,"auth_time":5.250}"#).unwrap();
        assert!(check_refresh_continuity(&original, &matching).is_ok());
        for invalid in [
            br#"{"iat":10,"auth_time":5.5}"#.as_slice(),
            br#"{"iat":10,"auth_time":"5.25"}"#,
            br#"{"iat":10,"auth_time":-0.25}"#,
            br#"{"iat":10,"auth_time":null}"#,
        ] {
            let claims = JwtClaims::parse(invalid).unwrap();
            let error = check_refresh_continuity(&original, &claims).unwrap_err();
            assert!(error.to_string().contains("inconsistent auth_time"));
        }
    }

    #[tokio::test]
    async fn signed_id_tokens_enforce_artifact_type_subject_and_verifier_clock_skew() {
        let (private_key, jwk) = make_keypair();
        let pem = private_key.to_pkcs8_pem(LineEnding::LF).unwrap();
        let key = EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
        let jwks = build_jwks(&jwk);
        let issued_at = now();
        let mut claims = json!({
            "iss": "https://idp.example.com", "aud": "my-client", "sub": "subject",
            "iat": issued_at, "exp": issued_at + 3600,
        });
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(KID.to_owned());
        let context = VerifyContext::without_nonce();
        let verifier = verifier().with_clock_skew(Duration::from_secs(180));
        for typ in [Some("at+jwt"), Some("logout+jwt")] {
            header.typ = typ.map(str::to_owned);
            let token = encode(&header, &claims, &key).unwrap();
            assert!(matches!(
                verifier.verify_compact(&token, &jwks, &context).await,
                Err(OidcError::InvalidIdToken(_))
            ));
        }

        header.typ = None;
        claims["events"] = json!({});
        let token = encode(&header, &claims, &key).unwrap();
        assert!(
            verifier
                .verify_compact(&token, &jwks, &context)
                .await
                .unwrap_err()
                .to_string()
                .contains("events")
        );

        claims.as_object_mut().unwrap().remove("events");
        claims["sub"] = json!("");
        let token = encode(&header, &claims, &key).unwrap();
        assert!(matches!(
            verifier.verify_compact(&token, &jwks, &context).await,
            Err(OidcError::InvalidIdToken(_))
        ));

        claims["sub"] = json!("subject");
        claims["nbf"] = json!(issued_at + 120);
        header.typ = Some("Application/JWT".to_owned());
        let token = encode(&header, &claims, &key).unwrap();
        assert!(
            verifier
                .verify_compact(&token, &jwks, &context)
                .await
                .is_ok()
        );
        let strict = VerifyContext {
            clock_skew: Some(Duration::ZERO),
            ..context
        };
        assert!(
            verifier
                .verify_compact(&token, &jwks, &strict)
                .await
                .is_err()
        );
    }

    #[test]
    fn explicitly_non_string_jwt_type_is_invalid() {
        let header =
            base64_simd::URL_SAFE_NO_PAD.encode_to_string(br#"{"alg":"RS256","typ":null}"#);
        assert!(check_jwt_type(&format!("{header}.payload.signature"), None).is_err());
    }

    #[tokio::test]
    async fn required_acr_rejects_missing_or_unexpected_claims() {
        let (priv_key, jwk) = make_keypair();
        let iat = now();
        let jwks = build_jwks(&jwk);
        let context = VerifyContext::without_nonce();
        let required = verifier().with_required_acr_values(["urn:example:mfa".to_owned()]);
        let mut claims = json!({
            "iss": "https://idp.example.com",
            "aud": "my-client",
            "sub": "user-1",
            "exp": iat + 3600,
            "iat": iat,
        });
        let token = IdToken::parse(sign_id_token(&priv_key, &claims)).unwrap();
        verifier().verify(&token, &jwks, &context).await.unwrap();
        assert!(required.verify(&token, &jwks, &context).await.is_err());
        for acr in [
            json!(null),
            json!("urn:example:password"),
            json!(["urn:example:mfa"]),
        ] {
            claims["acr"] = acr;
            let token = IdToken::parse(sign_id_token(&priv_key, &claims)).unwrap();
            assert!(required.verify(&token, &jwks, &context).await.is_err());
        }
        claims["acr"] = json!("urn:example:mfa");
        let token = IdToken::parse(sign_id_token(&priv_key, &claims)).unwrap();
        required.verify(&token, &jwks, &context).await.unwrap();
    }

    #[tokio::test]
    async fn rejects_missing_subject() {
        let (priv_key, jwk) = make_keypair();
        let iat = now();
        let claims = json!({
            "iss": "https://idp.example.com",
            "aud": "my-client",
            "exp": iat + 3600,
            "iat": iat,
        });
        let jwt = sign_id_token(&priv_key, &claims);
        let token = IdToken::parse(&jwt).unwrap();
        let jwks = build_jwks(&jwk);
        let err = verifier()
            .verify(&token, &jwks, &VerifyContext::without_nonce())
            .await
            .unwrap_err();
        assert!(matches!(err, OidcError::InvalidIdToken(_)));
    }

    #[tokio::test]
    async fn rejects_missing_issued_at() {
        let (priv_key, jwk) = make_keypair();
        let iat = now();
        let claims = json!({
            "iss": "https://idp.example.com",
            "aud": "my-client",
            "sub": "user-42",
            "exp": iat + 3600,
        });
        let jwt = sign_id_token(&priv_key, &claims);
        let token = IdToken::parse(&jwt).unwrap();
        let jwks = build_jwks(&jwk);
        let err = verifier()
            .verify(&token, &jwks, &VerifyContext::without_nonce())
            .await
            .unwrap_err();
        assert!(matches!(err, OidcError::InvalidIdToken(_)));
    }

    #[tokio::test]
    async fn rejects_bad_issuer() {
        let (priv_key, jwk) = make_keypair();
        let iat = now();
        let claims = json!({
            "iss": "https://attacker.example.com",
            "aud": "my-client",
            "sub": "user-1",
            "exp": iat + 3600,
            "iat": iat,
        });
        let jwt = sign_id_token(&priv_key, &claims);
        let token = IdToken::parse(&jwt).unwrap();
        let jwks = build_jwks(&jwk);
        let err = verifier()
            .verify(&token, &jwks, &VerifyContext::without_nonce())
            .await
            .unwrap_err();
        assert!(matches!(err, OidcError::InvalidIdToken(_)));
    }

    #[tokio::test]
    async fn rejects_bad_audience() {
        let (priv_key, jwk) = make_keypair();
        let iat = now();
        let claims = json!({
            "iss": "https://idp.example.com",
            "aud": "other-client",
            "sub": "user-1",
            "exp": iat + 3600,
            "iat": iat,
        });
        let jwt = sign_id_token(&priv_key, &claims);
        let token = IdToken::parse(&jwt).unwrap();
        let jwks = build_jwks(&jwk);
        let err = verifier()
            .verify(&token, &jwks, &VerifyContext::without_nonce())
            .await
            .unwrap_err();
        assert!(matches!(err, OidcError::InvalidIdToken(_)));
    }

    #[tokio::test]
    async fn rejects_expired() {
        let (priv_key, jwk) = make_keypair();
        let iat = now();
        let claims = json!({
            "iss": "https://idp.example.com",
            "aud": "my-client",
            "sub": "user-1",
            "exp": iat - 3600,
            "iat": iat,
        });
        let jwt = sign_id_token(&priv_key, &claims);
        let token = IdToken::parse(&jwt).unwrap();
        let jwks = build_jwks(&jwk);
        let err = verifier()
            .verify(&token, &jwks, &VerifyContext::without_nonce())
            .await
            .unwrap_err();
        assert!(matches!(err, OidcError::InvalidIdToken(_)));
    }

    #[tokio::test]
    async fn rejects_alg_not_in_allow_list() {
        let (priv_key, jwk) = make_keypair();
        let iat = now();
        let pem = priv_key.to_pkcs8_pem(LineEnding::LF).unwrap();
        let key = EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
        let mut header = Header::new(Algorithm::RS384);
        header.kid = Some(KID.to_owned());
        let jwt = encode(
            &header,
            &json!({
                "iss": "https://idp.example.com",
                "aud": "my-client",
                "sub": "user-1",
                "exp": iat + 3600,
                "iat": iat,
            }),
            &key,
        )
        .unwrap();
        let mut token = IdToken::parse(&jwt).unwrap();
        token.header_alg = "unrelated-cache-value".to_owned();
        let jwks = build_jwks(&jwk);
        let err = verifier()
            .with_allowed_algs(["RS256".to_owned()])
            .verify(&token, &jwks, &VerifyContext::without_nonce())
            .await
            .unwrap_err();
        assert!(matches!(err, OidcError::UnsupportedAlgorithm(ref a) if a == "RS384"));
    }

    #[tokio::test]
    async fn rejects_bad_signature() {
        let (_priv_key, jwk) = make_keypair();
        let (other_priv, _other_jwk) = make_keypair();
        let iat = now();
        let claims = json!({
            "iss": "https://idp.example.com",
            "aud": "my-client",
            "sub": "user-1",
            "exp": iat + 3600,
            "iat": iat,
        });
        // Sign with one key, present another key in JWKS.
        let jwt = sign_id_token(&other_priv, &claims);
        let token = IdToken::parse(&jwt).unwrap();
        let jwks = build_jwks(&jwk);
        let err = verifier()
            .verify(&token, &jwks, &VerifyContext::without_nonce())
            .await
            .unwrap_err();
        assert!(matches!(err, OidcError::InvalidIdToken(_)));
    }

    #[tokio::test]
    async fn enforces_nonce_match() {
        let (priv_key, jwk) = make_keypair();
        let iat = now();
        let claims = json!({
            "iss": "https://idp.example.com",
            "aud": "my-client",
            "sub": "user-1",
            "exp": iat + 3600,
            "iat": iat,
            "nonce": "server-nonce",
        });
        let jwt = sign_id_token(&priv_key, &claims);
        let token = IdToken::parse(&jwt).unwrap();
        let jwks = build_jwks(&jwk);
        let ctx = VerifyContext::new("client-expected");
        let err = verifier().verify(&token, &jwks, &ctx).await.unwrap_err();
        assert!(matches!(err, OidcError::InvalidIdToken(_)));
    }

    #[tokio::test]
    async fn enforces_auth_time_when_max_age_requested() {
        let (priv_key, jwk) = make_keypair();
        let iat = now();
        let jwks = build_jwks(&jwk);
        let ctx = VerifyContext {
            expected_max_age: Some(Duration::from_secs(300)),
            clock_skew: Some(Duration::from_secs(30)),
            ..VerifyContext::without_nonce()
        };
        let base = json!({
            "iss": "https://idp.example.com",
            "aud": "my-client",
            "sub": "user-1",
            "exp": iat + 3600,
            "iat": iat,
        });

        for auth_time in [
            None,
            Some(json!("invalid")),
            Some(json!(-1)),
            Some(json!(iat - 3600)),
            Some(json!(iat + 3600)),
        ] {
            let mut claims = base.clone();
            if let Some(auth_time) = auth_time {
                claims["auth_time"] = auth_time;
            }
            let token = IdToken::parse(sign_id_token(&priv_key, &claims)).unwrap();
            let err = verifier().verify(&token, &jwks, &ctx).await.unwrap_err();
            assert!(matches!(err, OidcError::InvalidIdToken(_)));
        }

        let mut claims = base;
        claims["auth_time"] = json!(iat - 120);
        let token = IdToken::parse(sign_id_token(&priv_key, &claims)).unwrap();
        verifier().verify(&token, &jwks, &ctx).await.unwrap();

        claims["auth_time"] = json!(iat - 360);
        let token = IdToken::parse(sign_id_token(&priv_key, &claims)).unwrap();
        assert!(verifier().verify(&token, &jwks, &ctx).await.is_err());
        let request_context = VerifyContext {
            authorization_started_at: Some(
                std::time::UNIX_EPOCH + Duration::from_secs(u64::try_from(iat - 60).unwrap()),
            ),
            ..ctx
        };
        verifier()
            .verify(&token, &jwks, &request_context)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn fractional_auth_time_respects_max_age_boundary() {
        let (private_key, jwk) = make_keypair();
        let issued_at = now();
        let ctx = VerifyContext {
            expected_max_age: Some(Duration::from_secs(60)),
            authorization_started_at: Some(
                std::time::UNIX_EPOCH
                    + Duration::from_secs(u64::try_from(issued_at - 60).unwrap())
                    + Duration::from_millis(500),
            ),
            ..VerifyContext::without_nonce()
        };
        let jwks = build_jwks(&jwk);
        let verifier = verifier();
        let mut claims = json!({
            "iss": "https://idp.example.com",
            "aud": "my-client",
            "sub": "user-1",
            "exp": format!("{}.5", issued_at + 3600).parse::<serde_json::Number>().unwrap(),
            "iat": format!("{issued_at}.25").parse::<serde_json::Number>().unwrap(),
            "nbf": format!("{}.5", issued_at - 1).parse::<serde_json::Number>().unwrap(),
        });
        for (fraction, accepted) in [("25", false), ("50", true), ("75", true)] {
            claims["auth_time"] = json!(
                format!("{}.{fraction}", issued_at - 120)
                    .parse::<serde_json::Number>()
                    .unwrap()
            );
            let raw = sign_id_token(&private_key, &claims);
            assert_eq!(
                verifier.verify_compact(&raw, &jwks, &ctx).await.is_ok(),
                accepted
            );
        }
    }

    #[tokio::test]
    async fn max_age_zero_requires_authentication_during_the_request() {
        let (priv_key, jwk) = make_keypair();
        let issued_at = now();
        let started_at = issued_at - 60;
        let ctx = VerifyContext {
            expected_max_age: Some(Duration::ZERO),
            authorization_started_at: Some(
                std::time::UNIX_EPOCH
                    + Duration::from_secs(u64::try_from(started_at).unwrap())
                    + Duration::from_millis(500),
            ),
            ..VerifyContext::without_nonce()
        };
        let jwks = build_jwks(&jwk);
        let mut claims = json!({
            "iss": "https://idp.example.com",
            "aud": "my-client",
            "sub": "user-1",
            "exp": issued_at + 3600,
            "iat": issued_at,
        });
        let token = IdToken::parse(sign_id_token(&priv_key, &claims)).unwrap();
        assert!(verifier().verify(&token, &jwks, &ctx).await.is_err());

        claims["auth_time"] = json!(started_at - 1);
        let token = IdToken::parse(sign_id_token(&priv_key, &claims)).unwrap();
        assert!(verifier().verify(&token, &jwks, &ctx).await.is_err());

        claims["auth_time"] = json!(started_at);
        let token = IdToken::parse(sign_id_token(&priv_key, &claims)).unwrap();
        verifier().verify(&token, &jwks, &ctx).await.unwrap();
    }

    #[tokio::test]
    async fn validates_at_hash_when_present() {
        let (priv_key, jwk) = make_keypair();
        let iat = now();
        let access_token = "AT-VALUE-123";
        let digest = sha2::Sha256::digest(access_token.as_bytes());
        let at_hash = base64_simd::URL_SAFE_NO_PAD.encode_to_string(&digest[..digest.len() / 2]);
        let claims = json!({
            "iss": "https://idp.example.com",
            "aud": "my-client",
            "sub": "user-1",
            "exp": iat + 3600,
            "iat": iat,
            "at_hash": at_hash,
        });
        let jwt = sign_id_token(&priv_key, &claims);
        let token = IdToken::parse(&jwt).unwrap();
        let jwks = build_jwks(&jwk);
        let ctx = VerifyContext {
            access_token: Some(access_token.to_owned()),
            ..VerifyContext::without_nonce()
        };
        let parsed = verifier().verify(&token, &jwks, &ctx).await.unwrap();
        assert_eq!(parsed.subject().unwrap(), "user-1");
    }

    #[test]
    fn at_hash_uses_jws_hash_family_and_left_half() {
        let access_token = "AT-VALUE-123";
        let sha256 = sha2::Sha256::digest(access_token.as_bytes());
        let sha384 = sha2::Sha384::digest(access_token.as_bytes());
        let sha512 = sha2::Sha512::digest(access_token.as_bytes());
        let encode_left = |digest: &[u8]| {
            base64_simd::URL_SAFE_NO_PAD.encode_to_string(&digest[..digest.len() / 2])
        };

        assert_eq!(
            calculate_at_hash(access_token, AlgorithmIdentifier::RsaUsingSha256, None).unwrap(),
            encode_left(&sha256)
        );
        assert_eq!(
            calculate_at_hash(access_token, AlgorithmIdentifier::RsaUsingSha384, None).unwrap(),
            encode_left(&sha384)
        );
        assert_eq!(
            calculate_at_hash(access_token, AlgorithmIdentifier::RsaUsingSha512, None).unwrap(),
            encode_left(&sha512)
        );
        assert_eq!(
            calculate_at_hash(access_token, AlgorithmIdentifier::Ed25519, None).unwrap(),
            encode_left(&sha512)
        );
        assert_eq!(
            calculate_at_hash(access_token, AlgorithmIdentifier::EdDsa, Some("Ed25519")).unwrap(),
            encode_left(&sha512)
        );
        assert!(
            calculate_at_hash(access_token, AlgorithmIdentifier::EdDsa, Some("Ed448")).is_err()
        );
    }

    #[tokio::test]
    async fn rejects_at_hash_mismatch() {
        let (priv_key, jwk) = make_keypair();
        let iat = now();
        let claims = json!({
            "iss": "https://idp.example.com",
            "aud": "my-client",
            "sub": "user-1",
            "exp": iat + 3600,
            "iat": iat,
            "at_hash": "AAAA",
        });
        let jwt = sign_id_token(&priv_key, &claims);
        let token = IdToken::parse(&jwt).unwrap();
        let jwks = build_jwks(&jwk);
        let ctx = VerifyContext {
            access_token: Some("anything".into()),
            ..VerifyContext::without_nonce()
        };
        let err = verifier().verify(&token, &jwks, &ctx).await.unwrap_err();
        assert!(matches!(err, OidcError::AtHashMismatch));
    }

    fn metadata_with_algs(algs: Vec<String>) -> ProviderMetadata {
        ProviderMetadata {
            issuer: IssuerUrl::from_str("https://idp.example.com").unwrap(),
            authorization_endpoint: AuthUrl::from_str("https://idp.example.com/authorize").unwrap(),
            token_endpoint: TokenUrl::from_str("https://idp.example.com/token").unwrap(),
            userinfo_endpoint: None,
            jwks_uri: JwksUrl::from_str("https://idp.example.com/jwks").unwrap(),
            end_session_endpoint: None,
            revocation_endpoint: None,
            registration_endpoint: None,
            scopes_supported: None,
            response_types_supported: vec!["code".into()],
            subject_types_supported: vec!["public".into()],
            id_token_signing_alg_values_supported: algs,
            grant_types_supported: None,
            token_endpoint_auth_methods_supported: None,
            authorization_response_iss_parameter_supported: false,
            userinfo_signing_alg_values_supported: None,
            extra: serde_json::Map::new(),
        }
    }

    #[test]
    fn from_metadata_narrows_to_advertised_subset() {
        let meta = metadata_with_algs(vec!["RS256".into(), "ES256".into()]);
        let v = IdTokenVerifier::from_metadata(&meta, "my-client");
        assert_eq!(v.allowed_algs(), &["RS256".to_owned(), "ES256".to_owned()]);
        assert_eq!(v.issuer(), "https://idp.example.com");
        assert_eq!(v.audience(), "my-client");
    }

    #[test]
    fn from_metadata_preserves_issuer_with_path() {
        let meta = metadata_with_algs(vec!["RS256".into()]);
        // Issuer with a non-trivial path -- no slash stripping needed.
        let meta = ProviderMetadata {
            issuer: IssuerUrl::from_str("https://idp.example.com/op").unwrap(),
            ..meta
        };
        let v = IdTokenVerifier::from_metadata(&meta, "my-client");
        assert_eq!(v.issuer(), "https://idp.example.com/op");
    }

    #[test]
    fn from_metadata_preserves_trailing_slash() {
        let meta = metadata_with_algs(vec!["RS256".into()]);
        let meta = ProviderMetadata {
            issuer: IssuerUrl::from_str("https://idp.example.com/").unwrap(),
            ..meta
        };
        let v = IdTokenVerifier::from_metadata(&meta, "my-client");
        assert_eq!(v.issuer(), "https://idp.example.com/");
    }

    #[test]
    fn from_metadata_preserves_op_advertised_empty_list() {
        // An empty list means the OP explicitly advertised nothing;
        // honor that as "reject every alg" so a misconfigured OP
        // surfaces as a hard verification failure rather than
        // silently passing.
        let meta = metadata_with_algs(vec![]);
        let v = IdTokenVerifier::from_metadata(&meta, "my-client");
        assert_eq!(v.allowed_algs(), &[] as &[String]);
    }

    #[test]
    fn from_metadata_omits_unknown_algorithms_from_effective_policy() {
        let meta = metadata_with_algs(vec!["RS256".into(), "ZZ999".into()]);
        let v = IdTokenVerifier::from_metadata(&meta, "my-client");
        assert_eq!(v.allowed_algs(), &["RS256".to_owned()]);
    }

    #[test]
    fn from_metadata_filters_none_and_symmetric_algs() {
        let meta = metadata_with_algs(vec![
            "none".into(),
            "RS256".into(),
            "HS256".into(),
            "ES256".into(),
            "HS512".into(),
        ]);
        let v = IdTokenVerifier::from_metadata(&meta, "my-client");
        assert_eq!(v.allowed_algs(), &["RS256".to_owned(), "ES256".to_owned()]);
    }

    #[test]
    fn check_alg_rejects_unsecured_and_symmetric_algs_even_when_allowlisted() {
        let verifier = verifier()
            .with_allowed_algs(["none".to_owned(), "HS256".to_owned()])
            .allow_alg("HS384")
            .allow_alg("HS512");
        assert_eq!(verifier.allowed_algs(), &[] as &[String]);
        let mut jws = JsonWebSignature::new();
        for alg in ["none", "HS256", "HS384", "HS512"] {
            jws.set_algorithm_header_value(alg);
            assert!(matches!(
                check_alg(&jws, &verifier.algorithm_constraints),
                Err(OidcError::UnsupportedAlgorithm(_))
            ));
        }
    }

    #[tokio::test]
    async fn rejects_multi_aud_without_azp() {
        let (priv_key, jwk) = make_keypair();
        let iat = now();
        let claims = json!({
            "iss": "https://idp.example.com",
            "aud": ["my-client", "other-client"],
            "sub": "user-1",
            "exp": iat + 3600,
            "iat": iat,
        });
        let token = IdToken::parse(sign_id_token(&priv_key, &claims)).unwrap();
        let jwks = build_jwks(&jwk);
        let err = verifier()
            .with_trusted_additional_audiences(["other-client".to_owned()])
            .verify(&token, &jwks, &VerifyContext::without_nonce())
            .await
            .unwrap_err();
        assert!(matches!(err, OidcError::InvalidIdToken(_)));
    }

    #[tokio::test]
    async fn requires_trusted_additional_audience_even_with_matching_azp() {
        let (priv_key, jwk) = make_keypair();
        let iat = now();
        let claims = json!({
            "iss": "https://idp.example.com",
            "aud": ["my-client", "other-client"],
            "azp": "my-client",
            "sub": "user-1",
            "exp": iat + 3600,
            "iat": iat,
        });
        let token = IdToken::parse(sign_id_token(&priv_key, &claims)).unwrap();
        let jwks = build_jwks(&jwk);
        let err = verifier()
            .verify(&token, &jwks, &VerifyContext::without_nonce())
            .await
            .unwrap_err();
        assert!(matches!(err, OidcError::InvalidIdToken(_)));
        let parsed = verifier()
            .with_trusted_additional_audiences(["other-client".to_owned()])
            .verify(&token, &jwks, &VerifyContext::without_nonce())
            .await
            .unwrap();
        assert_eq!(parsed.subject().unwrap(), "user-1");
    }

    #[tokio::test]
    async fn rejects_multi_aud_with_mismatched_azp() {
        let (priv_key, jwk) = make_keypair();
        let iat = now();
        let claims = json!({
            "iss": "https://idp.example.com",
            "aud": ["my-client", "other-client"],
            "azp": "other-client",
            "sub": "user-1",
            "exp": iat + 3600,
            "iat": iat,
        });
        let token = IdToken::parse(sign_id_token(&priv_key, &claims)).unwrap();
        let jwks = build_jwks(&jwk);
        let err = verifier()
            .with_trusted_additional_audiences(["other-client".to_owned()])
            .verify(&token, &jwks, &VerifyContext::without_nonce())
            .await
            .unwrap_err();
        assert!(matches!(err, OidcError::InvalidIdToken(_)));
    }

    #[tokio::test]
    async fn rejects_present_non_string_azp_and_at_hash() {
        let (priv_key, jwk) = make_keypair();
        let jwks = build_jwks(&jwk);
        let iat = now();
        let claims = json!({
            "iss": "https://idp.example.com",
            "aud": "my-client",
            "sub": "user-1",
            "exp": iat + 3600,
            "iat": iat,
        });
        for (claim, value) in [("azp", json!(null)), ("at_hash", json!(123))] {
            let mut malformed = claims.clone();
            malformed[claim] = value;
            let token = IdToken::parse(sign_id_token(&priv_key, &malformed)).unwrap();
            let err = verifier()
                .verify(&token, &jwks, &VerifyContext::without_nonce())
                .await
                .unwrap_err();
            assert!(
                matches!(err, OidcError::InvalidIdToken(_)),
                "{claim}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_single_aud_with_mismatched_azp() {
        let (priv_key, jwk) = make_keypair();
        let iat = now();
        let claims = json!({
            "iss": "https://idp.example.com",
            "aud": "my-client",
            "azp": "attacker",
            "sub": "user-1",
            "exp": iat + 3600,
            "iat": iat,
        });
        let token = IdToken::parse(sign_id_token(&priv_key, &claims)).unwrap();
        let jwks = build_jwks(&jwk);
        let err = verifier()
            .verify(&token, &jwks, &VerifyContext::without_nonce())
            .await
            .unwrap_err();
        assert!(matches!(err, OidcError::InvalidIdToken(_)));
    }
}
