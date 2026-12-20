//! JWT token handling and parsing utilities.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum_core::extract::Request;
use base64::Engine;

use crate::{config::DEFAULT_TOKEN_TTL, error::OidcError};

/// Extracts Bearer token from the Authorization header.
///
/// The header must be `Bearer <token>` (RFC 6750, section 2.1): the scheme name is matched
/// case-insensitively, followed by spaces and a token without whitespace. Anything else,
/// including a repeated scheme such as `Bearer Bearer <token>`, is treated as a missing token.
pub fn extract_bearer_token(req: &Request) -> Result<String, OidcError> {
    let value = req
        .headers()
        .get("authorization")
        .and_then(|val| val.to_str().ok())
        .ok_or(OidcError::MissingToken)?;

    let (scheme, rest) = value.split_once(' ').ok_or(OidcError::MissingToken)?;
    let token = rest.trim_start_matches(' ');
    if scheme.eq_ignore_ascii_case("Bearer")
        && !token.is_empty()
        && !token.contains(char::is_whitespace)
    {
        Ok(token.to_string())
    } else {
        Err(OidcError::MissingToken)
    }
}

/// Extracts the expiration time from a JWT token's claims.
///
/// This function decodes the JWT payload (without signature verification)
/// to extract the `exp` claim and calculate the remaining time until expiration.
/// Returns a default duration if extraction fails or the token is already expired.
pub fn extract_token_ttl(token: &str) -> Duration {
    // Decode without verification to extract the exp claim
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return DEFAULT_TOKEN_TTL;
    }

    // Decode the payload (second part)
    let Ok(payload) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(parts[1]) else {
        return DEFAULT_TOKEN_TTL;
    };

    let Ok(claims) = serde_json::from_slice::<serde_json::Value>(&payload) else {
        return DEFAULT_TOKEN_TTL;
    };

    // Extract exp claim (expiration timestamp)
    claims.get("exp").and_then(serde_json::Value::as_u64).map_or_else(
        || DEFAULT_TOKEN_TTL,
        |exp| {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            if exp > now {
                Duration::from_secs(exp - now)
            } else {
                Duration::from_secs(0) // Token already expired
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum_core::body::Body;
    use http::{HeaderMap, HeaderValue};

    #[test]
    fn test_extract_bearer_token_success() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("Bearer test-token"));
        
        let req = Request::builder()
            .body(Body::empty())
            .unwrap()
            .into_parts().0;
        
        let mut req = Request::from_parts(req, Body::empty());
        *req.headers_mut() = headers;
        
        let result = extract_bearer_token(&req);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "test-token");
    }

    #[test]
    fn test_extract_bearer_token_missing() {
        let req = Request::builder()
            .body(Body::empty())
            .unwrap();
        
        let result = extract_bearer_token(&req);
        assert!(matches!(result, Err(OidcError::MissingToken)));
    }

    #[test]
    fn test_extract_token_ttl_invalid_format() {
        let result = extract_token_ttl("invalid-token");
        assert_eq!(result, DEFAULT_TOKEN_TTL);
    }
    fn request_with_authorization(value: &str) -> Request {
        let mut req = Request::builder().body(Body::empty()).unwrap();
        req.headers_mut()
            .insert("authorization", HeaderValue::from_str(value).unwrap());
        req
    }

    #[test]
    fn bearer_scheme_is_case_insensitive() {
        for value in ["Bearer abc", "bearer abc", "BEARER abc", "Bearer   abc"] {
            let req = request_with_authorization(value);
            assert_eq!(extract_bearer_token(&req).unwrap(), "abc", "{value}");
        }
    }

    #[test]
    fn malformed_authorization_headers_are_rejected() {
        for value in [
            "Bearer",
            "Bearer ",
            "Bearer  ",
            "Bearer Bearer abc",
            "Bearer abc def",
            "Basic abc",
            "Bearerabc",
            "abc",
            "",
        ] {
            let req = request_with_authorization(value);
            assert!(
                matches!(extract_bearer_token(&req), Err(OidcError::MissingToken)),
                "{value:?}"
            );
        }
    }
}
