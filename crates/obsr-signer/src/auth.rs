use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;
use std::task::{Context, Poll};

use obsr_config::components::SignerSettings;
use obsr_storage_client::ServiceToken;
use obsr_storage_client::server::{
    auth::{AuthError, ServiceTokenVerifier},
    token_review::{TokenReviewOptions, TokenReviewVerifier},
};
use tonic::codegen::http::{HeaderMap, Request, Response, header::AUTHORIZATION};
use tonic::{Status, body::Body, codegen::BoxFuture};
use tower::{Layer, Service};

use crate::SignerSetupError;

/// Authorizes each signing or key management RPC through Kubernetes TokenReview.
#[derive(Debug, Clone)]
pub struct SignerAuthLayer {
    policies: Arc<Policies>,
}

struct Policies {
    signing: Box<dyn ServiceTokenVerifier>,
    administration: Option<Box<dyn ServiceTokenVerifier>>,
}

impl fmt::Debug for Policies {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Policies").finish_non_exhaustive()
    }
}

impl SignerAuthLayer {
    /// Loads Kubernetes trust roots and checks that the reviewer credential is readable.
    ///
    /// # Errors
    ///
    /// Returns an error if the configured reviewer or trust roots cannot be loaded.
    pub async fn from_settings(settings: &SignerSettings) -> Result<Self, SignerSetupError> {
        let auth = &settings.service_auth;
        let review = &auth.token_review;
        ServiceToken::new(&review.token_file)
            .authorization()
            .await?;
        let options = |accounts: &[String]| {
            TokenReviewOptions::new(
                review.api_server.clone(),
                review.ca_file.clone(),
                review.token_file.clone(),
                auth.audience.clone(),
                accounts.iter().cloned().collect::<HashSet<_>>(),
                auth.cache_ttl.as_std(),
            )
        };
        let signing = TokenReviewVerifier::new(options(&auth.allowed_service_accounts)).await?;
        let administration = if settings.key_admin_service_accounts.is_empty() {
            None
        } else {
            let verifier =
                TokenReviewVerifier::new(options(&settings.key_admin_service_accounts)).await?;
            Some(Box::new(verifier) as Box<dyn ServiceTokenVerifier>)
        };
        Ok(Self {
            policies: Arc::new(Policies {
                signing: Box::new(signing),
                administration,
            }),
        })
    }
}

impl Policies {
    async fn authorize(&self, path: &str, headers: &HeaderMap) -> Result<(), Status> {
        let token = bearer(headers)?;
        let verifier = match path {
            "/obsr.sign.v1.SignService/PrepareSignature"
            | "/obsr.sign.v1.SignService/SignDigest" => self.signing.as_ref(),
            "/obsr.sign.v1.SignService/CreateKey" | "/obsr.sign.v1.SignService/ExtendKey" => self
                .administration
                .as_deref()
                .ok_or_else(|| Status::permission_denied("key administration is not allowed"))?,
            _ => return Err(Status::unimplemented("unknown signer method")),
        };
        verifier.verify(token).await.map_err(|error| match error {
            AuthError::InvalidToken => Status::unauthenticated("invalid bearer token"),
            AuthError::Forbidden => Status::permission_denied("caller is not allowed"),
            _ => Status::unavailable("credential verification is unavailable"),
        })
    }
}

fn bearer(headers: &HeaderMap) -> Result<&str, Status> {
    let invalid = || Status::unauthenticated("invalid or missing bearer token");
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let (scheme, token) = values
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .ok_or_else(invalid)?;
    let token = token.trim_start_matches(' ');
    let unpadded = token.trim_end_matches('=');
    if values.next().is_some()
        || !scheme.eq_ignore_ascii_case("Bearer")
        || unpadded.is_empty()
        || token.starts_with("obsrcap.")
        || !unpadded.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
    {
        return Err(invalid());
    }
    Ok(token)
}

impl<S> Layer<S> for SignerAuthLayer {
    type Service = SignerAuth<S>;

    fn layer(&self, inner: S) -> Self::Service {
        SignerAuth {
            inner,
            policies: self.policies.clone(),
        }
    }
}

/// Tower service enforcing the signer RPC authorization layer.
#[derive(Debug, Clone)]
pub struct SignerAuth<S> {
    inner: S,
    policies: Arc<Policies>,
}

impl<S> Service<Request<Body>> for SignerAuth<S>
where
    S: Service<Request<Body>, Response = Response<Body>> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<Body>) -> Self::Future {
        // The call must consume the service whose readiness was polled, not its clone.
        let replacement = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, replacement);
        let policies = self.policies.clone();
        Box::pin(async move {
            if let Err(status) = policies
                .authorize(request.uri().path(), request.headers())
                .await
            {
                return Ok(status.into_http());
            }
            inner.call(request).await
        })
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use obsr_storage_client::server::auth::Verification;
    use tonic::Code;
    use tonic::codegen::http::HeaderValue;
    use tower::{ServiceExt as _, service_fn};

    use super::*;

    struct Allow(&'static str);

    impl ServiceTokenVerifier for Allow {
        fn verify<'a>(&'a self, token: &'a str) -> Verification<'a> {
            Box::pin(async move {
                match token {
                    "review-down" => Err(AuthError::Unavailable),
                    "invalid" => Err(AuthError::InvalidToken),
                    token if token == self.0 => Ok(()),
                    _ => Err(AuthError::Forbidden),
                }
            })
        }
    }

    async fn rpc(policy: &SignerAuthLayer, method: &str, auth: &[&'static str]) -> Code {
        let mut request = Request::builder()
            .uri(format!("/obsr.sign.v1.SignService/{method}"))
            .body(Body::empty())
            .expect("test URI");
        for value in auth {
            request
                .headers_mut()
                .append(AUTHORIZATION, HeaderValue::from_static(value));
        }
        let service = service_fn(|_| async { Ok::<_, Infallible>(Response::new(Body::empty())) });
        let result = policy
            .layer(service)
            .oneshot(request)
            .await
            .expect("middleware response");
        result
            .headers()
            .get("grpc-status")
            .map_or(Code::Ok, |header| Code::from_bytes(header.as_bytes()))
    }

    #[tokio::test]
    async fn signing_and_administration_do_not_grant_each_other() {
        let policy = SignerAuthLayer {
            policies: Arc::new(Policies {
                signing: Box::new(Allow("signer")),
                administration: Some(Box::new(Allow("admin"))),
            }),
        };
        for method in ["PrepareSignature", "SignDigest"] {
            assert_eq!(rpc(&policy, method, &["Bearer signer"]).await, Code::Ok);
            assert_eq!(
                rpc(&policy, method, &["Bearer admin"]).await,
                Code::PermissionDenied
            );
        }
        for method in ["CreateKey", "ExtendKey"] {
            assert_eq!(rpc(&policy, method, &["Bearer admin"]).await, Code::Ok);
            assert_eq!(
                rpc(&policy, method, &["Bearer signer"]).await,
                Code::PermissionDenied
            );
        }
    }

    #[tokio::test]
    async fn missing_invalid_or_ambiguous_tokens_and_unavailable_reviews_fail_closed() {
        let policy = SignerAuthLayer {
            policies: Arc::new(Policies {
                signing: Box::new(Allow("signer")),
                administration: None,
            }),
        };
        for headers in [
            &[][..],
            &["Basic signer"],
            &["Bearer invalid"],
            &["Bearer obsrcap.worker"],
            &["Bearer signer", "Bearer signer"],
        ] {
            assert_eq!(
                rpc(&policy, "SignDigest", headers).await,
                Code::Unauthenticated
            );
        }
        assert_eq!(
            rpc(&policy, "SignDigest", &["Bearer review-down"]).await,
            Code::Unavailable
        );
        assert_eq!(
            rpc(&policy, "CreateKey", &["Bearer signer"]).await,
            Code::PermissionDenied
        );
        assert_eq!(
            rpc(&policy, "FutureMethod", &["Bearer signer"]).await,
            Code::Unimplemented
        );
    }
}
