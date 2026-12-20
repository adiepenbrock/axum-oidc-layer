//! Caching functionality for OIDC authentication.
//!
//! This module provides caching traits and type-safe cache key wrappers
//! to efficiently store OIDC configuration, JWKS keys, and token validation results.

use std::{fmt::Write as _, time::Duration};

use sha2::{Digest, Sha256};

pub mod memory;

pub use memory::InMemoryCache;

/// Trait for caching `JWKS` keys and `OIDC` configuration.
///
/// This trait allows users to implement custom caching strategies,
/// such as Redis, database, or custom in-memory implementations.
pub trait JwksCache: Send + Sync {
    /// Retrieves a cached value by key.
    /// Returns `None` if the key doesn't exist or has expired.
    fn get(&self, key: &str) -> Option<String>;

    /// Stores a value in the cache with the specified TTL.
    fn set(&self, key: &str, value: String, ttl: Duration);
}

/// Feeds one field into the hasher with a length prefix.
///
/// The prefix keeps field boundaries unambiguous, so `["ab", "c"]` and `["a", "bc"]` hash
/// differently.
fn hash_field(hasher: &mut Sha256, field: &str) {
    hasher.update((field.len() as u64).to_be_bytes());
    hasher.update(field.as_bytes());
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Type-safe cache key for JWT tokens.
///
/// Prevents accidentally mixing token cache keys with other cache key types.
///
/// A cache hit skips signature verification, so the key must be collision resistant:
/// it is the SHA-256 digest of the token and its validation context.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TokenCacheKey(String);

impl TokenCacheKey {
    /// Creates a cache key from a JWT token by hashing it with SHA-256.
    #[must_use]
    pub fn from_token(token: &str) -> Self {
        let mut hasher = Sha256::new();
        hash_field(&mut hasher, token);
        Self(format!("token:{}", to_hex(&hasher.finalize())))
    }

    /// Creates a cache key from a token and validation context.
    ///
    /// The issuer and the audience list are part of the key, so a token validated for one
    /// context is never served for another.
    #[must_use]
    pub fn from_token_with_context(
        token: &str,
        issuer: Option<&str>,
        audience: Option<&[String]>,
    ) -> Self {
        let mut hasher = Sha256::new();
        hash_field(&mut hasher, token);
        match issuer {
            Some(issuer) => {
                hasher.update([1_u8]);
                hash_field(&mut hasher, issuer);
            }
            None => hasher.update([0_u8]),
        }
        match audience {
            Some(audience) => {
                hasher.update([1_u8]);
                hasher.update((audience.len() as u64).to_be_bytes());
                for value in audience {
                    hash_field(&mut hasher, value);
                }
            }
            None => hasher.update([0_u8]),
        }
        Self(format!("token:{}", to_hex(&hasher.finalize())))
    }

    /// Returns the cache key as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Type-safe cache key for OIDC configuration.
///
/// Prevents accidentally mixing config cache keys with other cache key types.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConfigCacheKey(String);

impl ConfigCacheKey {
    /// Creates a cache key for OIDC configuration.
    #[must_use]
    pub fn from_url(url: &str) -> Self {
        Self(format!("config:{url}"))
    }

    /// Returns the cache key as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Type-safe cache key for individual JWK keys.
///
/// Prevents accidentally mixing JWK cache keys with other cache key types.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct JwkCacheKey(String);

impl JwkCacheKey {
    /// Creates a cache key for a specific JWK.
    #[must_use]
    pub fn from_jwks_uri_and_kid(jwks_uri: &str, kid: &str) -> Self {
        Self(format!("jwk:{jwks_uri}:{kid}"))
    }

    /// Returns the cache key as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn audience(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn token_key_is_a_sha256_digest() {
        let key = TokenCacheKey::from_token("a.b.c");
        let digest = key.as_str().strip_prefix("token:").expect("prefix");
        assert_eq!(digest.len(), 64);
        assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn token_key_is_deterministic_and_token_specific() {
        assert_eq!(TokenCacheKey::from_token("a.b.c"), TokenCacheKey::from_token("a.b.c"));
        assert_ne!(TokenCacheKey::from_token("a.b.c"), TokenCacheKey::from_token("a.b.d"));
    }

    #[test]
    fn context_key_separates_issuers() {
        let a = TokenCacheKey::from_token_with_context("t", Some("https://a"), None);
        let b = TokenCacheKey::from_token_with_context("t", Some("https://b"), None);
        let none = TokenCacheKey::from_token_with_context("t", None, None);
        let empty = TokenCacheKey::from_token_with_context("t", Some(""), None);
        assert_ne!(a, b);
        assert_ne!(none, empty);
    }

    #[test]
    fn context_key_has_unambiguous_audience_boundaries() {
        let ab_c = audience(&["ab", "c"]);
        let a_bc = audience(&["a", "bc"]);
        let a = TokenCacheKey::from_token_with_context("t", None, Some(&ab_c));
        let b = TokenCacheKey::from_token_with_context("t", None, Some(&a_bc));
        assert_ne!(a, b);
    }

    #[test]
    fn context_key_separates_absent_and_empty_audience() {
        let none = TokenCacheKey::from_token_with_context("t", None, None);
        let empty = TokenCacheKey::from_token_with_context("t", None, Some(&[]));
        assert_ne!(none, empty);
    }

    #[test]
    fn context_key_separates_token_from_issuer() {
        let a = TokenCacheKey::from_token_with_context("ab", Some("c"), None);
        let b = TokenCacheKey::from_token_with_context("a", Some("bc"), None);
        assert_ne!(a, b);
    }
}
