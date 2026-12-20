//! JWKS (JSON Web Key Set) fetching and JWT validation operations.

use std::sync::Arc;

use jsonwebtoken::{
    Algorithm, DecodingKey, Validation,
    jwk::{AlgorithmParameters, Jwk, JwkSet, KeyAlgorithm, PublicKeyUse},
};
use serde::de::DeserializeOwned;

use crate::{
    cache::{JwkCacheKey, JwksCache},
    config::AuthenticationConfigProvider,
    error::OidcError,
};

/// Signature algorithms the layer accepts.
///
/// The algorithm in the token header is chosen by whoever sends the token, so it is only
/// accepted if it is on this list. Symmetric (HMAC) algorithms are not on it: a verifier
/// that holds only public keys has no use for them, and accepting them is how algorithm
/// confusion attacks work.
pub const ALLOWED_ALGORITHMS: [Algorithm; 9] = [
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

/// Checks that `jwk` may verify a token signed with `alg`.
///
/// - `alg` must be on [`ALLOWED_ALGORITHMS`].
/// - The key must not be a symmetric key.
/// - A key that declares `use` must declare it for signatures.
/// - A key that declares `alg` must declare the algorithm of the token.
fn check_key_is_suitable(jwk: &Jwk, alg: Algorithm) -> Result<(), String> {
    if !ALLOWED_ALGORITHMS.contains(&alg) {
        return Err(format!("algorithm {alg:?} is not allowed"));
    }
    if matches!(jwk.algorithm, AlgorithmParameters::OctetKey(_)) {
        return Err("symmetric keys are not accepted".to_string());
    }
    if let Some(key_use) = &jwk.common.public_key_use
        && !matches!(key_use, PublicKeyUse::Signature)
    {
        return Err("key is not meant for signature verification".to_string());
    }
    if let Some(key_alg) = &jwk.common.key_algorithm
        && *key_alg != KeyAlgorithm::from(alg)
    {
        return Err(format!("key is restricted to algorithm {key_alg:?}"));
    }
    Ok(())
}

/// Validates a JWT token using a specific JWK key.
///
/// This function performs the actual cryptographic validation of the JWT
/// using the provided JWK and algorithm. It returns the decoded claims
/// if validation succeeds.
///
/// The algorithm and the key are checked first, see [`ALLOWED_ALGORITHMS`]. The issuer and
/// audience are validated when provided. The `exp` and `nbf` claims are enforced.
pub fn validate_token_with_jwk<T: DeserializeOwned>(
    token: &str,
    jwk: &Jwk,
    alg: Algorithm,
    expected_issuer: Option<&str>,
    expected_audience: Option<&[String]>,
) -> Result<T, String> {
    check_key_is_suitable(jwk, alg)?;
    decode_token(token, jwk, alg, expected_issuer, expected_audience)
}

/// Verifies the signature and the claims of `token`. Does not judge the algorithm or the key.
fn decode_token<T: DeserializeOwned>(
    token: &str,
    jwk: &Jwk,
    alg: Algorithm,
    expected_issuer: Option<&str>,
    expected_audience: Option<&[String]>,
) -> Result<T, String> {
    let mut validation = Validation::new(alg);
    // A token that is not valid yet must be rejected. jsonwebtoken does not check `nbf` by default.
    validation.validate_nbf = true;
    validation.validate_aud = expected_audience.is_some();
    if let Some(audience) = expected_audience {
        validation.set_audience(audience);
    }
    if let Some(issuer) = expected_issuer {
        validation.set_issuer(&[issuer]);
    }

    let mut required_claims = vec!["exp"];
    if expected_issuer.is_some() {
        required_claims.push("iss");
    }
    if expected_audience.is_some() {
        required_claims.push("aud");
    }
    validation.set_required_spec_claims(&required_claims);

    let decoding_key = DecodingKey::from_jwk(jwk)
        .map_err(|e| format!("Failed to create DecodingKey from JWK: {e}"))?;

    let token_data = jsonwebtoken::decode::<T>(token, &decoding_key, &validation)
        .map_err(|e| format!("JWT validation failed: {e}"))?;

    Ok(token_data.claims)
}

/// Fetches `JWKS` from the URI and caches individual JWK keys.
///
/// This function retrieves the complete JWKS from the provider, caches each
/// individual key separately for efficient future lookups, and returns the
/// specific JWK needed for the current token validation.
///
/// # Arguments
/// * `cache` - The cache implementation to store JWK keys
/// * `jwks_uri` - The URI to fetch the JWKS from
/// * `config` - Configuration provider for cache TTL settings
/// * `requested_kid` - The specific key ID needed for validation
///
/// # Returns
/// The JWK corresponding to the requested key ID, or an error if not found
pub async fn fetch_and_cache_jwks(
    cache: &Arc<dyn JwksCache>,
    jwks_uri: &str,
    config: &(impl AuthenticationConfigProvider + Send + Sync),
    requested_kid: &str,
) -> Result<jsonwebtoken::jwk::Jwk, OidcError> {
    // Fetch the complete JWKS from the provider
    let response = reqwest::get(jwks_uri)
        .await
        .map_err(|e| OidcError::JwksError(format!("Failed to fetch JWKS: {e}")))?;

    let jwks: JwkSet = response
        .json()
        .await
        .map_err(|e| OidcError::JwksError(format!("Failed to parse JWKS: {e}")))?;

    // Cache each individual JWK key for future use
    let jwks_cache_ttl = config.get_jwks_cache_ttl();
    for jwk in &jwks.keys {
        if let Some(kid) = &jwk.common.key_id {
            let jwk_cache_key = JwkCacheKey::from_jwks_uri_and_kid(jwks_uri, kid);
            if let Ok(serialized) = serde_json::to_string(jwk) {
                cache.set(jwk_cache_key.as_str(), serialized, jwks_cache_ttl);
            }
        }
    }

    // Return the specific JWK requested
    jwks.find(requested_kid)
        .cloned()
        .ok_or_else(|| OidcError::JwksError(format!("No JWK found for kid: {requested_kid}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::Algorithm;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
    struct TestClaims {
        sub: String,
        exp: usize,
    }

    /// Smoke test for the crypto provider: jsonwebtoken 12 panics on the first signature
    /// check unless exactly one provider feature is enabled. The secret is a fixed test value.
    #[test]
    fn test_signature_check_uses_a_crypto_provider() {
        use jsonwebtoken::{EncodingKey, Header};

        let jwk: jsonwebtoken::jwk::Jwk = serde_json::from_str(
            r#"{"kty":"oct","k":"dGVzdC1zZWNyZXQtdGVzdC1zZWNyZXQtMDEyMzQ1Njc"}"#,
        )
        .expect("valid JWK JSON");
        let claims = TestClaims {
            sub: "user".to_string(),
            exp: 4_102_444_800, // 2100-01-01
        };
        let key =
            EncodingKey::from_secret(b"test-secret-test-secret-01234567").expect("valid secret");
        let token = jsonwebtoken::encode(&Header::new(Algorithm::HS256), &claims, &key)
            .expect("token signs");

        let valid = decode_token::<TestClaims>(&token, &jwk, Algorithm::HS256, None, None);
        assert_eq!(valid.expect("signature verifies"), claims);

        let tampered = format!("{token}x");
        assert!(decode_token::<TestClaims>(&tampered, &jwk, Algorithm::HS256, None, None).is_err());
    }

    #[test]
    fn test_validate_token_with_invalid_jwk() {
        // Create a simple test case that should fail with invalid JWK
        let token = "invalid.token.here";
        let jwk: jsonwebtoken::jwk::Jwk =
            serde_json::from_str(r#"{"kty":"oct","k":"AAECAwQFBgcICQoLDA0ODw"}"#)
                .expect("valid JWK JSON");

        let result = decode_token::<TestClaims>(token, &jwk, Algorithm::HS256, None, None);
        assert!(result.is_err());
    }
    const OCT_JWK: &str = r#"{"kty":"oct","k":"dGVzdC1zZWNyZXQtdGVzdC1zZWNyZXQtMDEyMzQ1Njc"}"#;
    // Only the metadata of RSA keys is checked here, so the key material is a placeholder.
    const RSA_N_E: &str = r#""kty":"RSA","n":"AQAB","e":"AQAB""#;

    fn jwk(json: &str) -> Jwk {
        serde_json::from_str(json).expect("valid JWK JSON")
    }

    fn rsa_jwk(extra: &str) -> Jwk {
        jwk(&format!("{{{RSA_N_E}{extra}}}"))
    }

    fn signed_hs256(claims: &serde_json::Value) -> String {
        use jsonwebtoken::{EncodingKey, Header};
        let key =
            EncodingKey::from_secret(b"test-secret-test-secret-01234567").expect("valid secret");
        jsonwebtoken::encode(&Header::new(Algorithm::HS256), claims, &key).expect("token signs")
    }

    #[test]
    fn symmetric_algorithms_are_rejected() {
        let token = signed_hs256(&serde_json::json!({"sub": "u", "exp": 4_102_444_800_u64}));
        let result = validate_token_with_jwk::<serde_json::Value>(
            &token,
            &jwk(OCT_JWK),
            Algorithm::HS256,
            None,
            None,
        );
        assert!(
            result
                .expect_err("HS256 is refused")
                .contains("not allowed")
        );
    }

    #[test]
    fn symmetric_keys_are_rejected_for_asymmetric_algorithms() {
        let err = check_key_is_suitable(&jwk(OCT_JWK), Algorithm::RS256).expect_err("oct key");
        assert!(err.contains("symmetric"));
    }

    #[test]
    fn plain_rsa_key_is_suitable_for_every_allowed_rsa_algorithm() {
        for alg in [Algorithm::RS256, Algorithm::RS384, Algorithm::PS256] {
            assert!(check_key_is_suitable(&rsa_jwk(""), alg).is_ok());
        }
    }

    #[test]
    fn key_declared_for_encryption_is_rejected() {
        let err = check_key_is_suitable(&rsa_jwk(r#","use":"enc""#), Algorithm::RS256)
            .expect_err("enc key");
        assert!(err.contains("signature verification"));
        assert!(check_key_is_suitable(&rsa_jwk(r#","use":"sig""#), Algorithm::RS256).is_ok());
    }

    #[test]
    fn key_restricted_to_another_algorithm_is_rejected() {
        let key = rsa_jwk(r#","alg":"RS256""#);
        assert!(check_key_is_suitable(&key, Algorithm::RS256).is_ok());
        let err = check_key_is_suitable(&key, Algorithm::RS384).expect_err("alg mismatch");
        assert!(err.contains("restricted"));
    }

    #[test]
    fn token_that_is_not_valid_yet_is_rejected() {
        let jwk = jwk(OCT_JWK);
        let future = signed_hs256(
            &serde_json::json!({"sub": "u", "exp": 4_102_444_800_u64, "nbf": 4_102_444_700_u64}),
        );
        let err = decode_token::<serde_json::Value>(&future, &jwk, Algorithm::HS256, None, None)
            .expect_err("nbf in the future");
        assert!(err.contains("ImmatureSignature"));

        let past = signed_hs256(
            &serde_json::json!({"sub": "u", "exp": 4_102_444_800_u64, "nbf": 1_000_000_000_u64}),
        );
        assert!(
            decode_token::<serde_json::Value>(&past, &jwk, Algorithm::HS256, None, None).is_ok()
        );
    }
}
