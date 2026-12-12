//! Kubernetes service identity authorization for internal gRPC methods.

use std::sync::Arc;
use std::task::{Context, Poll};

use tonic::codegen::http::{HeaderMap, Request, Response, header::AUTHORIZATION};
use tonic::{Status, body::Body, codegen::BoxFuture};
use tower::{Layer, Service};

use super::auth::{AuthError, ServiceTokenVerifier};

/// Selects the identity verifier for a supported RPC's full gRPC method path.
pub trait AuthPolicy: Send + Sync + 'static {
    /// Returns the verifier, or a status denying access to the method.
    ///
    /// # Errors
    ///
    /// Returns an error for any method not explicitly authorized by this policy.
    fn verifier(&self, path: &str) -> Result<&dyn ServiceTokenVerifier, Status>;
}

/// Requires a service bearer token and verifies the caller before dispatching the RPC.
#[derive(Debug)]
pub struct ServiceAuthLayer<P> {
    policy: Arc<P>,
}

impl<P: AuthPolicy> ServiceAuthLayer<P> {
    /// Uses the same policy for every request served by this layer.
    #[must_use]
    pub fn new(policy: P) -> Self {
        Self {
            policy: Arc::new(policy),
        }
    }
}

impl<P> Clone for ServiceAuthLayer<P> {
    fn clone(&self) -> Self {
        Self {
            policy: Arc::clone(&self.policy),
        }
    }
}

impl<S, P> Layer<S> for ServiceAuthLayer<P> {
    type Service = ServiceAuth<S, P>;

    fn layer(&self, inner: S) -> Self::Service {
        ServiceAuth {
            inner,
            policy: Arc::clone(&self.policy),
        }
    }
}

/// Tower service enforcing [`ServiceAuthLayer`] on incoming requests.
#[derive(Debug)]
pub struct ServiceAuth<S, P> {
    inner: S,
    policy: Arc<P>,
}

impl<S: Clone, P> Clone for ServiceAuth<S, P> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            policy: Arc::clone(&self.policy),
        }
    }
}

impl<S, P> Service<Request<Body>> for ServiceAuth<S, P>
where
    P: AuthPolicy,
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
        let policy = Arc::clone(&self.policy);
        Box::pin(async move {
            if let Err(status) =
                authorize(policy.as_ref(), request.uri().path(), request.headers()).await
            {
                return Ok(status.into_http());
            }
            inner.call(request).await
        })
    }
}

async fn authorize(
    policy: &impl AuthPolicy,
    path: &str,
    headers: &HeaderMap,
) -> Result<(), Status> {
    let token = bearer(headers)?;
    let verifier = policy.verifier(path)?;
    verifier.verify(token).await.map_err(|error| match error {
        AuthError::InvalidToken => Status::unauthenticated("invalid bearer token"),
        AuthError::Forbidden => Status::permission_denied("caller is not allowed"),
        _ => Status::unavailable("credential verification is unavailable"),
    })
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

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use tonic::Code;
    use tonic::codegen::http::HeaderValue;
    use tower::{ServiceExt as _, service_fn};

    use super::*;

    #[test]
    fn bearer_accepts_scheme_case_spaces_and_padding() {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("bEaReR  ab-._~+/=="),
        );
        assert_eq!(bearer(&headers).expect("valid bearer"), "ab-._~+/==");
    }

    #[test]
    fn malformed_ambiguous_or_worker_credentials_are_rejected() {
        for values in [
            &[][..],
            &["Basic token"],
            &["Bearer"],
            &["Bearer =="],
            &["Bearer abc=def"],
            &["Bearer abc "],
            &["Bearer abc,def"],
            &["Bearer obsrcap.worker"],
            &["Bearer abc", "Bearer abc"],
        ] {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(AUTHORIZATION, HeaderValue::from_static(value));
            }
            let status = bearer(&headers).expect_err("must reject malformed credentials");
            assert_eq!(status.code(), Code::Unauthenticated, "{values:?}");
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_bytes(b"Bearer \xff").expect("valid opaque HTTP header value"),
        );
        let status = bearer(&headers).expect_err("non-ASCII bearer must be rejected");
        assert_eq!(status.code(), Code::Unauthenticated);
    }

    struct NoMethods;

    impl AuthPolicy for NoMethods {
        fn verifier(&self, _: &str) -> Result<&dyn ServiceTokenVerifier, Status> {
            Err(Status::unimplemented("unknown method"))
        }
    }

    #[tokio::test]
    async fn unknown_methods_do_not_reach_the_rpc_service() {
        let request = Request::builder()
            .uri("/obsr.test.v1.TestService/Unknown")
            .header(AUTHORIZATION, "Bearer service")
            .body(Body::empty())
            .expect("valid request");
        let service = service_fn(|_| async { Ok::<_, Infallible>(Response::new(Body::empty())) });
        let result = ServiceAuthLayer::new(NoMethods)
            .layer(service)
            .oneshot(request)
            .await
            .expect("middleware response");
        let status = result.headers().get("grpc-status").expect("gRPC status");
        assert_eq!(Code::from_bytes(status.as_bytes()), Code::Unimplemented);
    }
}
