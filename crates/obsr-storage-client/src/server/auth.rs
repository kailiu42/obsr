//! Distinct authentication boundaries for internal components and workers.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{FromRef, FromRequestParts};
use axum::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use obsr_proto::capability::{CapabilityKeyring, VerifiedCapability};
use obsr_proto::dataplane::INVALID_TOKEN_CHALLENGE;

use super::response::ApiError;

/// An asynchronous service identity validation result.
pub type Verification<'a> = Pin<Box<dyn Future<Output = Result<(), AuthError>> + Send + 'a>>;

/// Validates service credentials independently of worker capabilities.
pub trait ServiceTokenVerifier: Send + Sync {
    /// Verifies that the bearer token represents an authorized component.
    fn verify<'a>(&'a self, bearer: &'a str) -> Verification<'a>;
}

/// Validates callers without forwarding worker credentials to the identity provider.
#[derive(Clone)]
pub struct CallerAuthenticator {
    inner: Arc<Inner>,
}

struct Inner {
    keyring: CapabilityKeyring,
    service: Box<dyn ServiceTokenVerifier>,
}

impl fmt::Debug for CallerAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerAuthenticator")
            .finish_non_exhaustive()
    }
}

impl CallerAuthenticator {
    /// Binds the local worker keyring and the independent service verifier.
    pub fn new(keyring: CapabilityKeyring, service: impl ServiceTokenVerifier + 'static) -> Self {
        Self {
            inner: Arc::new(Inner {
                keyring,
                service: Box::new(service),
            }),
        }
    }

    fn verify_capability(&self, bearer: &str) -> Result<VerifiedCapability, AuthError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuthError::Unavailable)?
            .as_secs();
        self.inner
            .keyring
            .verify(bearer, now)
            .map_err(|_| AuthError::InvalidToken)
    }
}

/// Authentication failures safe to return to an HTTP caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AuthError {
    /// A credential is missing or cannot be authenticated.
    #[error("invalid or missing bearer token")]
    InvalidToken,
    /// The credential is not permitted on the requested route.
    #[error("caller is not authorized for this operation")]
    Forbidden,
    /// The service cannot validate a credential right now.
    #[error("credential verification is unavailable")]
    Unavailable,
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let (status, code) = match self {
            Self::InvalidToken => (StatusCode::UNAUTHORIZED, "invalid_token"),
            Self::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "auth_unavailable"),
        };
        let mut response = ApiError::new(status, code, self.to_string()).into_response();
        if self == Self::InvalidToken {
            response.headers_mut().insert(
                WWW_AUTHENTICATE,
                HeaderValue::from_static(INVALID_TOKEN_CHALLENGE),
            );
        }
        response
    }
}

fn bearer(headers: &HeaderMap) -> Result<&str, AuthError> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let (scheme, token) = values
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .ok_or(AuthError::InvalidToken)?;
    let token = token.trim_start_matches(' ');
    if values.next().is_some()
        || !scheme.eq_ignore_ascii_case("Bearer")
        || token.is_empty()
        || !token.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/' | b'=')
        })
    {
        return Err(AuthError::InvalidToken);
    }
    Ok(token)
}

/// Extractor requiring authorization as an internal service.
#[derive(Debug)]
pub struct ServiceCaller;

impl<S: Send + Sync> FromRequestParts<S> for ServiceCaller
where
    CallerAuthenticator: FromRef<S>,
{
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let bearer = bearer(&parts.headers)?;
        let auth = CallerAuthenticator::from_ref(state);
        if bearer.starts_with("obsrcap.") {
            auth.verify_capability(bearer)?;
            return Err(AuthError::Forbidden);
        }
        auth.inner.service.verify(bearer).await?;
        Ok(Self)
    }
}

/// Extractor requiring a worker capability; the route still checks its exact grant.
#[derive(Debug)]
pub struct WorkerCaller(pub VerifiedCapability);

impl<S: Send + Sync> FromRequestParts<S> for WorkerCaller
where
    CallerAuthenticator: FromRef<S>,
{
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let bearer = bearer(&parts.headers)?;
        if !bearer.starts_with("obsrcap.") {
            return Err(AuthError::Forbidden);
        }
        CallerAuthenticator::from_ref(state)
            .verify_capability(bearer)
            .map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;

    struct NeverReview;

    impl ServiceTokenVerifier for NeverReview {
        fn verify<'a>(&'a self, _: &'a str) -> Verification<'a> {
            panic!("worker credentials must never reach the service verifier")
        }
    }

    #[tokio::test]
    async fn capability_namespace_never_reaches_token_review() {
        let keys = CapabilityKeyring::from_pem_entries([] as [(&str, &str); 0]).expect("keyring");
        let auth = CallerAuthenticator::new(keys, NeverReview);
        for token in ["obsrcap.v1.invalid", "obsrcap.v2.invalid"] {
            let (mut parts, ()) = Request::builder()
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .body(())
                .expect("request")
                .into_parts();
            let rejection = ServiceCaller::from_request_parts(&mut parts, &auth)
                .await
                .expect_err("invalid capability");
            let response = rejection.into_response();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                response.headers()[WWW_AUTHENTICATE],
                INVALID_TOKEN_CHALLENGE
            );
        }
    }
}
