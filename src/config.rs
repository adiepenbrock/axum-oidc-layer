//! Configuration types and traits for OIDC authentication.

use std::time::Duration;

use crate::error::OidcError;

/// Default TTL for token validation results (5 minutes)
pub const DEFAULT_TOKEN_TTL: Duration = Duration::from_secs(300);
/// Default TTL for JWKS keys (1 hour)
pub const DEFAULT_JWKS_TTL: Duration = Duration::from_secs(3600);
/// Default TTL for OIDC configuration (24 hours)
pub const DEFAULT_CONFIG_TTL: Duration = Duration::from_secs(86400);

/// Trait for providing `OIDC` authentication configuration.
pub trait AuthenticationConfigProvider {
    /// Returns the URL of the `OIDC` provider.
    ///
    /// This URL should be the base URL of the `OIDC` provider, such as `https://example.com`.
    fn get_provider_url(&self) -> String;

    /// Returns the URL for the `OpenID` Connect configuration.
    /// If `None`, the default URL will be constructed as `<provider_url>/.well-known/openid-configuration`.
    fn get_openid_configuration_url(&self) -> Option<String>;

    /// Returns the TTL (time-to-live) for `JWKS` keys in the cache.
    /// Defaults to 1 hour if not implemented.
    fn get_jwks_cache_ttl(&self) -> Duration {
        DEFAULT_JWKS_TTL
    }

    /// Returns the TTL (time-to-live) for `OIDC` configuration in the cache.
    /// Defaults to 24 hours if not implemented.
    fn get_config_cache_ttl(&self) -> Duration {
        DEFAULT_CONFIG_TTL
    }

    /// Returns the expected issuer for tokens.
    ///
    /// If `None`, the issuer from the OIDC configuration document is used.
    fn get_expected_issuer(&self) -> Option<String> {
        None
    }

    /// Returns the expected audience values for tokens.
    ///
    /// A token is accepted only if its `aud` claim names one of these values. This is what
    /// keeps a token that the issuer minted for another client or API, or an ID token, from
    /// being accepted here. The audience is required: if this returns `None` or an empty
    /// list, the layer rejects every request with a configuration error, unless
    /// [`allow_any_audience`](Self::allow_any_audience) opts out.
    fn get_expected_audience(&self) -> Option<Vec<String>> {
        None
    }

    /// Opts out of audience validation when no audience is configured.
    ///
    /// Defaults to `false`. Returning `true` while
    /// [`get_expected_audience`](Self::get_expected_audience) returns nothing accepts
    /// tokens that the issuer minted for any client or API, ID tokens included. Only do this
    /// when the issuer is dedicated to this service.
    fn allow_any_audience(&self) -> bool {
        false
    }
}

/// Returns the audiences to enforce, or an error if none are configured and the
/// configuration does not opt out.
///
/// `Ok(None)` means the configuration explicitly allows any audience.
///
/// # Errors
/// Returns [`OidcError::ConfigurationError`] if no audience is configured and
/// [`AuthenticationConfigProvider::allow_any_audience`] is `false`.
pub fn resolve_expected_audience(
    config: &impl AuthenticationConfigProvider,
) -> Result<Option<Vec<String>>, OidcError> {
    match config.get_expected_audience().filter(|a| !a.is_empty()) {
        Some(audience) => Ok(Some(audience)),
        None if config.allow_any_audience() => Ok(None),
        None => Err(OidcError::ConfigurationError(
            "no expected audience configured".to_string(),
        )),
    }
}

/// OIDC provider configuration document.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct OidcConfiguration {
    /// URI where the JWKS can be retrieved.
    pub jwks_uri: String,
    /// Issuer identifier for the provider.
    pub issuer: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Config {
        audience: Option<Vec<String>>,
        allow_any: bool,
    }

    impl AuthenticationConfigProvider for Config {
        fn get_provider_url(&self) -> String {
            "https://issuer.example".to_string()
        }

        fn get_openid_configuration_url(&self) -> Option<String> {
            None
        }

        fn get_expected_audience(&self) -> Option<Vec<String>> {
            self.audience.clone()
        }

        fn allow_any_audience(&self) -> bool {
            self.allow_any
        }
    }

    fn audience(values: &[&str]) -> Option<Vec<String>> {
        Some(values.iter().map(|v| (*v).to_string()).collect())
    }

    #[test]
    fn configured_audience_is_enforced() {
        let config = Config { audience: audience(&["api"]), allow_any: false };
        assert_eq!(resolve_expected_audience(&config).unwrap(), audience(&["api"]));
    }

    #[test]
    fn configured_audience_wins_over_the_opt_out() {
        let config = Config { audience: audience(&["api"]), allow_any: true };
        assert_eq!(resolve_expected_audience(&config).unwrap(), audience(&["api"]));
    }

    #[test]
    fn missing_audience_is_a_configuration_error() {
        let config = Config { audience: None, allow_any: false };
        assert!(matches!(
            resolve_expected_audience(&config),
            Err(OidcError::ConfigurationError(_))
        ));
    }

    #[test]
    fn empty_audience_is_a_configuration_error() {
        let config = Config { audience: audience(&[]), allow_any: false };
        assert!(matches!(
            resolve_expected_audience(&config),
            Err(OidcError::ConfigurationError(_))
        ));
    }

    #[test]
    fn opt_out_allows_any_audience() {
        for audience in [None, self::audience(&[])] {
            let config = Config { audience, allow_any: true };
            assert_eq!(resolve_expected_audience(&config).unwrap(), None);
        }
    }
}
