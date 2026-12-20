//! High-level token validation and OIDC configuration management.

use std::{sync::Arc, sync::Mutex, time::Duration};

use jsonwebtoken::decode_header;
use serde::de::DeserializeOwned;

use crate::{
    cache::{ConfigCacheKey, JwkCacheKey, JwksCache, TokenCacheKey},
    config::{AuthenticationConfigProvider, OidcConfiguration},
    error::OidcError,
    fetch::{MAX_DOCUMENT_BYTES, get_json_limited},
    jwks::{fetch_and_cache_jwks, validate_token_with_jwk},
    token::extract_token_ttl,
};

/// Returns whether the issuer in a discovery document is the provider URL it was found under.
///
/// OIDC Discovery 1.0, section 4.3, requires the two to be identical. A trailing slash is
/// ignored, since providers differ in whether they publish one.
fn issuer_matches_provider(issuer: &str, provider_url: &str) -> bool {
    issuer.trim_end_matches('/') == provider_url.trim_end_matches('/')
}

/// Determines the issuer that tokens must carry.
///
/// An issuer set with [`AuthenticationConfigProvider::get_expected_issuer`] is used as is.
/// Otherwise the issuer of the discovery document is used, but only if it matches the
/// provider URL. Without that check, whoever controls the discovery document, for example
/// by a wrong or hijacked configuration URL, decides which issuer is trusted.
///
/// # Errors
/// Returns [`OidcError::ConfigurationError`] if the discovery document names another issuer
/// than the provider URL and no expected issuer is configured.
pub fn resolve_expected_issuer(
    config: &impl AuthenticationConfigProvider,
    config_doc: &OidcConfiguration,
) -> Result<String, OidcError> {
    if let Some(issuer) = config.get_expected_issuer() {
        return Ok(issuer);
    }
    if issuer_matches_provider(&config_doc.issuer, &config.get_provider_url()) {
        Ok(config_doc.issuer.clone())
    } else {
        Err(OidcError::ConfigurationError(
            "issuer in the discovery document does not match the provider URL".to_string(),
        ))
    }
}

/// Serializes the check-and-set in [`try_claim_jwks_refresh`]. It is never held across an await.
static JWKS_REFRESH_LOCK: Mutex<()> = Mutex::new(());

/// Claims the right to download the JWKS from `jwks_uri`.
///
/// Returns `true` for the first caller in each `cooldown` window and `false` for everyone
/// else. The claim is recorded before the download starts, so a slow or failing provider
/// is not hit again until the cooldown has passed.
fn try_claim_jwks_refresh(
    cache: &Arc<dyn JwksCache>,
    jwks_uri: &str,
    cooldown: Duration,
) -> bool {
    let _guard = JWKS_REFRESH_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let key = format!("jwks-refresh:{jwks_uri}");
    if cache.get(&key).is_some() {
        return false;
    }
    cache.set(&key, "1".to_string(), cooldown);
    true
}

/// Fetches or retrieves OIDC configuration from cache.
///
/// This function first checks the cache for existing OIDC configuration.
/// If not found or expired, it fetches the configuration from the provider's
/// well-known endpoint and caches it for future use.
///
/// # Arguments
/// * `cache` - The cache implementation to use
/// * `config_url` - The URL to fetch the OIDC configuration from
/// * `config` - Configuration provider for cache TTL settings
///
/// # Returns
/// The OIDC configuration containing the JWKS URI and other provider information
pub async fn get_oidc_config(
    cache: &Arc<dyn JwksCache>,
    config_url: &str,
    config: &(impl AuthenticationConfigProvider + Send + Sync),
) -> Result<OidcConfiguration, OidcError> {
    let config_cache_key = ConfigCacheKey::from_url(config_url);
    
    // Try cache first
    if let Some(cached_config) = cache.get(config_cache_key.as_str()) {
        return serde_json::from_str(&cached_config)
            .map_err(|e| OidcError::CacheError(format!("Failed to deserialize cached config: {e}")));
    }

    // Cache miss - fetch from remote
    let config_doc: OidcConfiguration = get_json_limited(config_url, MAX_DOCUMENT_BYTES)
        .await
        .map_err(|e| OidcError::ConfigurationError(format!("Failed to fetch OIDC config: {e}")))?;

    // Cache the result
    if let Ok(serialized) = serde_json::to_string(&config_doc) {
        cache.set(config_cache_key.as_str(), serialized, config.get_config_cache_ttl());
    }

    Ok(config_doc)
}

/// Validates a JWT token and caches the validation result.
///
/// This is the main validation orchestration function that:
/// 1. Checks if the token's claims are already cached
/// 2. If not cached, extracts the key ID from the token header
/// 3. Retrieves the appropriate JWK (from cache or by fetching JWKS)
/// 4. Validates the token and caches the result
///
/// # Arguments
/// * `cache` - The cache implementation to use
/// * `token` - The JWT token to validate
/// * `jwks_uri` - The URI where JWKs can be fetched
/// * `expected_issuer` - The expected issuer for the token
/// * `expected_audience` - The expected audience values for the token
/// * `config` - Configuration provider for cache TTL settings
///
/// # Returns
/// The validated and deserialized token claims
pub async fn validate_and_cache_token<T>(
    cache: &Arc<dyn JwksCache>,
    token: &str,
    jwks_uri: &str,
    expected_issuer: Option<&str>,
    expected_audience: Option<&[String]>,
    config: &(impl AuthenticationConfigProvider + Send + Sync),
) -> Result<T, OidcError>
where
    T: DeserializeOwned + serde::Serialize + Clone + Send + Sync + 'static,
{
    let token_cache_key = TokenCacheKey::from_token_with_context(
        token,
        expected_issuer,
        expected_audience,
    );
    
    // Check token cache first
    if let Some(cached_claims) = cache.get(token_cache_key.as_str()) {
        return serde_json::from_str(&cached_claims)
            .map_err(|e| OidcError::CacheError(format!("Failed to deserialize cached token: {e}")));
    }

    // Extract kid from token header
    let header = decode_header(token)
        .map_err(|e| OidcError::InvalidToken(format!("Failed to decode JWT header: {e}")))?;

    let kid = header.kid.ok_or(OidcError::MissingKid)?;

    // Check if we have this specific JWK key cached
    let jwk_cache_key = JwkCacheKey::from_jwks_uri_and_kid(jwks_uri, &kid);
    let jwk = match cache.get(jwk_cache_key.as_str()) {
        Some(cached_jwk) => serde_json::from_str(&cached_jwk)
            .map_err(|e| OidcError::CacheError(format!("Failed to deserialize cached JWK: {e}")))?,
        None => {
            // Cache miss. The kid comes from an unverified token, so anyone can force this
            // path. Download the JWKS at most once per cooldown and reject the token
            // otherwise.
            if !try_claim_jwks_refresh(cache, jwks_uri, config.get_jwks_refresh_cooldown()) {
                return Err(OidcError::InvalidToken("unknown signing key".to_string()));
            }
            fetch_and_cache_jwks(cache, jwks_uri, config, &kid).await?
        }
    };

    // Validate token with JWK
    let validated_claims = validate_token_with_jwk::<T>(
        token,
        &jwk,
        header.alg,
        expected_issuer,
        expected_audience,
    )
        .map_err(OidcError::ValidationError)?;

    // Cache the validated token
    if let Ok(serialized) = serde_json::to_string(&validated_claims) {
        let token_ttl = extract_token_ttl(token);
        cache.set(token_cache_key.as_str(), serialized, token_ttl);
    }

    Ok(validated_claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AuthenticationConfigProvider, DEFAULT_CONFIG_TTL, DEFAULT_JWKS_TTL};
    use std::time::Duration;

    struct TestConfig;
    
    impl AuthenticationConfigProvider for TestConfig {
        fn get_provider_url(&self) -> String {
            "https://example.com".to_string()
        }
        
        fn get_openid_configuration_url(&self) -> Option<String> {
            None
        }
        
        fn get_jwks_cache_ttl(&self) -> Duration {
            DEFAULT_JWKS_TTL
        }
        
        fn get_config_cache_ttl(&self) -> Duration {
            DEFAULT_CONFIG_TTL
        }
    }

    #[test]
    fn test_token_cache_key_consistency() {
        let token = "test.token.here";
        let key1 = TokenCacheKey::from_token(token);
        let key2 = TokenCacheKey::from_token(token);
        assert_eq!(key1, key2);
    }

    /// Like `TestConfig`, but with an issuer that is set explicitly.
    struct PinnedIssuerConfig;

    impl AuthenticationConfigProvider for PinnedIssuerConfig {
        fn get_provider_url(&self) -> String {
            "https://example.com".to_string()
        }

        fn get_openid_configuration_url(&self) -> Option<String> {
            None
        }

        fn get_expected_issuer(&self) -> Option<String> {
            Some("https://login.example.org/tenant".to_string())
        }
    }

    fn doc_with_issuer(issuer: &str) -> OidcConfiguration {
        OidcConfiguration {
            jwks_uri: "https://example.com/jwks".to_string(),
            issuer: issuer.to_string(),
        }
    }

    #[test]
    fn issuer_of_the_discovery_document_must_match_the_provider_url() {
        let ok = |issuer: &str| resolve_expected_issuer(&TestConfig, &doc_with_issuer(issuer));
        assert_eq!(ok("https://example.com").unwrap(), "https://example.com");
        assert_eq!(ok("https://example.com/").unwrap(), "https://example.com/");

        for issuer in [
            "https://evil.example",
            "https://example.com.evil.example",
            "http://example.com",
            "https://example.com/other",
            "",
        ] {
            assert!(
                matches!(ok(issuer), Err(OidcError::ConfigurationError(_))),
                "{issuer}"
            );
        }
    }

    #[test]
    fn trailing_slash_of_the_provider_url_is_ignored() {
        assert!(issuer_matches_provider(
            "https://example.com",
            "https://example.com/"
        ));
        assert!(issuer_matches_provider(
            "https://example.com/",
            "https://example.com"
        ));
    }

    #[test]
    fn explicit_expected_issuer_is_used_as_is() {
        let doc = doc_with_issuer("https://some-other-issuer.example");
        assert_eq!(
            resolve_expected_issuer(&PinnedIssuerConfig, &doc).unwrap(),
            "https://login.example.org/tenant"
        );
    }

    fn memory_cache() -> Arc<dyn JwksCache> {
        Arc::new(crate::cache::InMemoryCache::new())
    }

    /// A syntactically valid JWT whose header names `kid`. The signature is never checked.
    fn token_with_kid(kid: &str) -> String {
        use base64::Engine;
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = engine.encode(format!(r#"{{"alg":"RS256","typ":"JWT","kid":"{kid}"}}"#));
        format!("{header}.e30.AAAA")
    }

    #[test]
    fn refresh_claim_is_granted_once_per_cooldown() {
        let cache = memory_cache();
        let cooldown = Duration::from_secs(60);
        assert!(try_claim_jwks_refresh(&cache, "https://a.example/jwks", cooldown));
        assert!(!try_claim_jwks_refresh(&cache, "https://a.example/jwks", cooldown));
        assert!(try_claim_jwks_refresh(&cache, "https://b.example/jwks", cooldown));
    }

    #[test]
    fn refresh_claim_is_granted_again_without_a_cooldown() {
        let cache = memory_cache();
        assert!(try_claim_jwks_refresh(&cache, "https://a.example/jwks", Duration::ZERO));
        assert!(try_claim_jwks_refresh(&cache, "https://a.example/jwks", Duration::ZERO));
    }

    #[tokio::test]
    async fn unknown_kid_within_the_cooldown_is_rejected_without_a_download() {
        use axum_core::response::IntoResponse;

        let cache = memory_cache();
        // jwks_uri is unreachable: a download attempt would fail with a JwksError (500).
        let jwks_uri = "https://unreachable.invalid/jwks";
        assert!(try_claim_jwks_refresh(&cache, jwks_uri, Duration::from_secs(60)));

        let token = token_with_kid("never-published");
        let result = validate_and_cache_token::<serde_json::Value>(
            &cache,
            &token,
            jwks_uri,
            Some("https://issuer.example"),
            Some(&["api".to_string()]),
            &TestConfig,
        )
        .await;

        let err = result.expect_err("unknown kid is rejected");
        assert!(matches!(err, OidcError::InvalidToken(_)));
        assert_eq!(err.into_response().status().as_u16(), 401);
    }

    #[tokio::test]
    async fn token_without_kid_is_rejected() {
        use base64::Engine;
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let token = format!("{}.e30.AAAA", engine.encode(r#"{"alg":"RS256","typ":"JWT"}"#));

        let result = validate_and_cache_token::<serde_json::Value>(
            &memory_cache(),
            &token,
            "https://unreachable.invalid/jwks",
            None,
            None,
            &TestConfig,
        )
        .await;
        assert!(matches!(result, Err(OidcError::MissingKid)));
    }
}
