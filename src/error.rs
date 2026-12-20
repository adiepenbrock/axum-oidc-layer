//! Error types for OIDC authentication.

use axum_core::{body::Body, response::{IntoResponse, Response}};
use reqwest::StatusCode;

/// Errors that can occur during OIDC authentication
#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("Invalid JWT token: {0}")]
    InvalidToken(String),
    #[error("Missing authorization header")]
    MissingToken,
    #[error("JWT header missing 'kid' field")]
    MissingKid,
    #[error("OIDC configuration error: {0}")]
    ConfigurationError(String),
    #[error("JWKS fetch error: {0}")]
    JwksError(String),
    #[error("Token validation error: {0}")]
    ValidationError(String),
    #[error("Cache error: {0}")]
    CacheError(String),
}

impl OidcError {
    /// The `WWW-Authenticate` challenge for this error, if it is a 401 (RFC 6750, section 3).
    ///
    /// A request without credentials gets a plain challenge. A request with credentials that
    /// were refused names the `invalid_token` error.
    fn challenge(&self) -> Option<&'static str> {
        match self {
            Self::MissingToken => Some("Bearer"),
            Self::InvalidToken(_) | Self::ValidationError(_) | Self::MissingKid => {
                Some(r#"Bearer error="invalid_token""#)
            }
            Self::ConfigurationError(_) | Self::JwksError(_) | Self::CacheError(_) => None,
        }
    }
}

impl IntoResponse for OidcError {
    fn into_response(self) -> Response {
        let (status, message) = match &self {
            Self::InvalidToken(_) | Self::ValidationError(_) => {
                (StatusCode::UNAUTHORIZED, "Invalid authorization token")
            }
            Self::MissingToken | Self::MissingKid => {
                (StatusCode::UNAUTHORIZED, "Missing or invalid authorization token")
            }
            Self::ConfigurationError(_) | Self::JwksError(_) | Self::CacheError(_) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "Authentication service error")
            }
        };

        let mut builder = Response::builder().status(status);
        if let Some(challenge) = self.challenge() {
            builder = builder.header(http::header::WWW_AUTHENTICATE, challenge);
        }
        builder.body(Body::from(message)).unwrap_or_else(|_| {
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Body::empty())
                .unwrap()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn challenge_of(err: OidcError) -> (u16, Option<String>) {
        let response = err.into_response();
        let challenge = response
            .headers()
            .get(http::header::WWW_AUTHENTICATE)
            .map(|v| v.to_str().expect("ascii").to_string());
        (response.status().as_u16(), challenge)
    }

    #[test]
    fn missing_token_gets_a_plain_bearer_challenge() {
        assert_eq!(
            challenge_of(OidcError::MissingToken),
            (401, Some("Bearer".to_string()))
        );
    }

    #[test]
    fn refused_tokens_get_the_invalid_token_challenge() {
        let expected = Some(r#"Bearer error="invalid_token""#.to_string());
        for err in [
            OidcError::InvalidToken("x".into()),
            OidcError::ValidationError("x".into()),
            OidcError::MissingKid,
        ] {
            assert_eq!(challenge_of(err), (401, expected.clone()));
        }
    }

    #[test]
    fn server_side_errors_get_no_challenge() {
        for err in [
            OidcError::ConfigurationError("x".into()),
            OidcError::JwksError("x".into()),
            OidcError::CacheError("x".into()),
        ] {
            assert_eq!(challenge_of(err), (500, None));
        }
    }
}