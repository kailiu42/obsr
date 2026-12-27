//! Distinct authentication boundaries for internal components, runners and workers.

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

/// An asynchronous validation result carrying the authenticated runner's lease owner.
pub type RunnerVerification<'a> =
    Pin<Box<dyn Future<Output = Result<Arc<str>, AuthError>> + Send + 'a>>;

/// Validates credentials against a policy reserved for source service runners.
pub trait RunnerTokenVerifier: Send + Sync {
    /// Returns the verified subject, not an identity provided in the request.
    fn verify_runner<'a>(&'a self, bearer: &'a str) -> RunnerVerification<'a>;
}

/// Validates callers without forwarding worker credentials to the identity provider.
#[derive(Clone)]
pub struct CallerAuthenticator {
    inner: Arc<Inner>,
    runner: Option<Arc<dyn RunnerTokenVerifier>>,
    fetch: Option<Arc<dyn ServiceTokenVerifier>>,
    planner: Option<Arc<dyn ServiceTokenVerifier>>,
    artifact_reader: Option<Arc<dyn ServiceTokenVerifier>>,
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
            runner: None,
            fetch: None,
            planner: None,
            artifact_reader: None,
        }
    }

    /// Enables the separately authorized source service runner routes.
    ///
    /// Use a runner-only audience and allowlist, distinct from the ordinary service verifier.
    #[must_use]
    pub fn with_runner(mut self, runner: impl RunnerTokenVerifier + 'static) -> Self {
        self.runner = Some(Arc::new(runner));
        self
    }

    /// Enables download ingestion by the trusted fetch supervisor.
    ///
    /// Configure an audience and principal allowlist dedicated to this supervisor,
    /// distinct from the normal storage service and sandbox/runner credentials.
    #[must_use]
    pub fn with_fetch_service(mut self, verifier: impl ServiceTokenVerifier + 'static) -> Self {
        self.fetch = Some(Arc::new(verifier));
        self
    }

    /// Enables plan-cache operations or layer reads for a dedicated planner identity.
    #[must_use]
    pub fn with_planner_service(mut self, verifier: impl ServiceTokenVerifier + 'static) -> Self {
        self.planner = Some(Arc::new(verifier));
        self
    }

    /// Enables plan and attribution reads for a dedicated artifact reader identity.
    #[must_use]
    pub fn with_artifact_reader(mut self, verifier: impl ServiceTokenVerifier + 'static) -> Self {
        self.artifact_reader = Some(Arc::new(verifier));
        self
    }

    fn service_bearer<'a>(&self, headers: &'a HeaderMap) -> Result<&'a str, AuthError> {
        let bearer = bearer(headers)?;
        if bearer.starts_with("obsrcap.") {
            self.verify_capability(bearer)?;
            return Err(AuthError::Forbidden);
        }
        Ok(bearer)
    }

    async fn deny_planner(&self, bearer: &str, error: AuthError) -> AuthError {
        if matches!(error, AuthError::InvalidToken | AuthError::Unavailable)
            && let Some(planner) = &self.planner
            && planner.verify(bearer).await.is_ok()
        {
            return AuthError::Forbidden;
        }
        error
    }

    async fn deny_artifact_reader(&self, bearer: &str, error: AuthError) -> AuthError {
        if matches!(error, AuthError::InvalidToken | AuthError::Unavailable)
            && let Some(reader) = &self.artifact_reader
            && reader.verify(bearer).await.is_ok()
        {
            return AuthError::Forbidden;
        }
        error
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
        let auth = CallerAuthenticator::from_ref(state);
        let bearer = auth.service_bearer(&parts.headers)?;
        if let Err(error) = auth.inner.service.verify(bearer).await {
            let error = auth.deny_planner(bearer, error).await;
            return Err(auth.deny_artifact_reader(bearer, error).await);
        }
        Ok(Self)
    }
}

/// Extractor for internal cache reads. Routes must restrict artifact readers to
/// plan and attribution objects.
#[derive(Debug, PartialEq, Eq)]
pub enum ArtifactReadCaller {
    /// An authorized internal service.
    Service,
    /// An authorized reader using its dedicated artifact credential.
    ArtifactReader,
}

impl<S: Send + Sync> FromRequestParts<S> for ArtifactReadCaller
where
    CallerAuthenticator: FromRef<S>,
{
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth = CallerAuthenticator::from_ref(state);
        let bearer = auth.service_bearer(&parts.headers)?;
        let error = match auth.inner.service.verify(bearer).await {
            Ok(()) => return Ok(Self::Service),
            Err(error) => error,
        };
        // The audiences can match, so TokenReview can authenticate the reader
        // but the shared verifier still rejects its service account.
        if let Some(reader) = &auth.artifact_reader
            && reader.verify(bearer).await.is_ok()
        {
            return Ok(Self::ArtifactReader);
        }
        Err(auth.deny_planner(bearer, error).await)
    }
}

/// Extractor for internal layer reads by services, planners and workers.
/// The route must still check the worker's grant.
#[derive(Debug)]
pub enum LayerReadCaller {
    /// An authorized internal service.
    Service,
    /// An authorized planner using its dedicated service credential.
    Planner,
    /// A verified worker capability that still needs route-specific authorization.
    Worker(VerifiedCapability),
}

impl<S: Send + Sync> FromRequestParts<S> for LayerReadCaller
where
    CallerAuthenticator: FromRef<S>,
{
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let bearer = bearer(&parts.headers)?;
        let auth = CallerAuthenticator::from_ref(state);
        if bearer.starts_with("obsrcap.") {
            return auth.verify_capability(bearer).map(Self::Worker);
        }
        match auth.inner.service.verify(bearer).await {
            Ok(()) => Ok(Self::Service),
            // Kubernetes can report a mismatched audience in status.error,
            // which the primary TokenReview verifier maps to Unavailable.
            Err(primary @ (AuthError::InvalidToken | AuthError::Unavailable)) => {
                let planner = auth.planner.as_ref().ok_or(primary)?;
                match planner.verify(bearer).await {
                    Ok(()) => Ok(Self::Planner),
                    Err(AuthError::Forbidden) if primary == AuthError::InvalidToken => {
                        Err(AuthError::Forbidden)
                    }
                    Err(_) => Err(primary),
                }
            }
            Err(error) => Err(error),
        }
    }
}

/// Extractor restricted to the trusted fetch supervisor's service identity.
#[derive(Debug)]
pub struct FetchServiceCaller(());

impl<S: Send + Sync> FromRequestParts<S> for FetchServiceCaller
where
    CallerAuthenticator: FromRef<S>,
{
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth = CallerAuthenticator::from_ref(state);
        let bearer = auth.service_bearer(&parts.headers)?;
        let fetch = auth.fetch.as_ref().ok_or(AuthError::Forbidden)?;
        if let Err(error) = fetch.verify(bearer).await {
            let error = auth.deny_planner(bearer, error).await;
            return Err(auth.deny_artifact_reader(bearer, error).await);
        }
        Ok(Self(()))
    }
}

/// Extractor restricted to the planner's scoped service credential.
#[derive(Debug)]
pub struct PlannerServiceCaller(());

impl<S: Send + Sync> FromRequestParts<S> for PlannerServiceCaller
where
    CallerAuthenticator: FromRef<S>,
{
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth = CallerAuthenticator::from_ref(state);
        let bearer = auth.service_bearer(&parts.headers)?;
        let planner = auth.planner.as_ref().ok_or(AuthError::Forbidden)?;
        match planner.verify(bearer).await {
            Ok(()) => Ok(Self(())),
            Err(AuthError::InvalidToken | AuthError::Unavailable)
                if auth.inner.service.verify(bearer).await.is_ok() =>
            {
                Err(AuthError::Forbidden)
            }
            Err(error) => Err(auth.deny_artifact_reader(bearer, error).await),
        }
    }
}

/// Extractor requiring an authenticated source service runner.
#[derive(Debug)]
pub struct RunnerCaller(Arc<str>);

impl RunnerCaller {
    /// Returns the authenticated subject to match against the source service task lease.
    #[must_use]
    pub fn owner(&self) -> &str {
        &self.0
    }
}

impl<S: Send + Sync> FromRequestParts<S> for RunnerCaller
where
    CallerAuthenticator: FromRef<S>,
{
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth = CallerAuthenticator::from_ref(state);
        let bearer = auth.service_bearer(&parts.headers)?;
        let runner = auth.runner.as_ref().ok_or(AuthError::Forbidden)?;
        match runner.verify_runner(bearer).await {
            Ok(owner) => Ok(Self(owner)),
            Err(error) => Err(auth.deny_planner(bearer, error).await),
        }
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
    use obsr_proto::capability::CapabilitySigner;
    use obsr_proto::worker::v1::CapabilityClaims;

    struct NeverReview;

    impl ServiceTokenVerifier for NeverReview {
        fn verify<'a>(&'a self, _: &'a str) -> Verification<'a> {
            panic!("worker credentials must never reach the service verifier")
        }
    }

    impl RunnerTokenVerifier for NeverReview {
        fn verify_runner<'a>(&'a self, _: &'a str) -> RunnerVerification<'a> {
            panic!("worker credentials must never reach the runner verifier")
        }
    }

    #[tokio::test]
    async fn capability_namespace_never_reaches_token_review() {
        let keys = CapabilityKeyring::from_pem_entries([] as [(&str, &str); 0]).expect("keyring");
        let auth = CallerAuthenticator::new(keys, NeverReview)
            .with_runner(NeverReview)
            .with_artifact_reader(NeverReview);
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
            assert_eq!(
                RunnerCaller::from_request_parts(&mut parts, &auth)
                    .await
                    .expect_err("invalid capability"),
                AuthError::InvalidToken
            );
            assert_eq!(
                ArtifactReadCaller::from_request_parts(&mut parts, &auth).await,
                Err(AuthError::InvalidToken)
            );
        }
    }

    const RUNNER: &str = "system:serviceaccount:obsr:obsr-service-runner";

    struct DistinctCredentials;

    impl ServiceTokenVerifier for DistinctCredentials {
        fn verify<'a>(&'a self, bearer: &'a str) -> Verification<'a> {
            Box::pin(async move {
                if bearer == "ordinary-service" {
                    Ok(())
                } else {
                    Err(AuthError::Forbidden)
                }
            })
        }
    }

    impl RunnerTokenVerifier for DistinctCredentials {
        fn verify_runner<'a>(&'a self, bearer: &'a str) -> RunnerVerification<'a> {
            Box::pin(async move {
                if bearer == "runner-credential" {
                    Ok(Arc::from(RUNNER))
                } else {
                    Err(AuthError::Forbidden)
                }
            })
        }
    }

    #[tokio::test]
    async fn layer_read_accepts_service_and_rejects_missing_credential() {
        let keys = CapabilityKeyring::from_pem_entries([] as [(&str, &str); 0]).expect("keyring");
        let auth = CallerAuthenticator::new(keys, DistinctCredentials);
        let (mut parts, ()) = Request::new(()).into_parts();
        assert_eq!(
            LayerReadCaller::from_request_parts(&mut parts, &auth)
                .await
                .expect_err("missing credential"),
            AuthError::InvalidToken
        );

        parts.headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer ordinary-service"),
        );
        assert!(matches!(
            LayerReadCaller::from_request_parts(&mut parts, &auth).await,
            Ok(LayerReadCaller::Service)
        ));
    }

    #[tokio::test]
    async fn layer_read_verifies_capabilities_without_token_review() {
        const KID: &str = "fixture";
        let signer = CapabilitySigner::from_pkcs8_pem(
            KID,
            concat!(
                "-----BEGIN PRIVATE KEY-----\n",
                "MC4CAQAwBQYDK2VwBCIEIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f\n",
                "-----END PRIVATE KEY-----\n",
            ),
        )
        .expect("signing key");
        let keys = CapabilityKeyring::from_pem_entries([(
            KID,
            concat!(
                "-----BEGIN PUBLIC KEY-----\n",
                "MCowBQYDK2VwAyEAA6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=\n",
                "-----END PUBLIC KEY-----\n",
            ),
        )])
        .expect("keyring");
        let auth = CallerAuthenticator::new(keys, NeverReview).with_planner_service(NeverReview);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time since epoch")
            .as_secs();
        let mut claims = CapabilityClaims {
            job_id: 1,
            attempt: 1,
            lease_id: 1,
            worker_id: "worker-test".into(),
            issued_at: now,
            not_after: now + 120,
            ..CapabilityClaims::default()
        };
        let valid = signer.issue(&claims).expect("valid fixture capability");
        claims.issued_at -= 240;
        claims.not_after -= 240;
        let expired = signer.issue(&claims).expect("expired fixture capability");
        let (mut parts, ()) = Request::builder()
            .header(AUTHORIZATION, format!("Bearer {}", valid.as_str()))
            .body(())
            .expect("worker request")
            .into_parts();
        let caller = LayerReadCaller::from_request_parts(&mut parts, &auth)
            .await
            .expect("valid worker capability");
        let LayerReadCaller::Worker(capability) = caller else {
            panic!("capability was not authenticated as a worker");
        };
        assert_eq!(capability.worker_id(), "worker-test");

        parts.headers.insert(
            AUTHORIZATION,
            HeaderValue::try_from(format!("Bearer {}", expired.as_str())).expect("bearer header"),
        );
        assert_eq!(
            LayerReadCaller::from_request_parts(&mut parts, &auth)
                .await
                .expect_err("expired worker capability"),
            AuthError::InvalidToken
        );
    }

    struct Reject(AuthError);

    impl ServiceTokenVerifier for Reject {
        fn verify<'a>(&'a self, _: &'a str) -> Verification<'a> {
            Box::pin(async { Err(self.0) })
        }
    }

    impl RunnerTokenVerifier for Reject {
        fn verify_runner<'a>(&'a self, _: &'a str) -> RunnerVerification<'a> {
            Box::pin(async { Err(self.0) })
        }
    }

    struct ArtifactCredential;

    impl ServiceTokenVerifier for ArtifactCredential {
        fn verify<'a>(&'a self, bearer: &'a str) -> Verification<'a> {
            Box::pin(async move {
                match bearer {
                    "artifact-credential" => Ok(()),
                    "unknown" => Err(AuthError::InvalidToken),
                    _ => panic!("the artifact verifier must not review shared service credentials"),
                }
            })
        }
    }

    #[tokio::test]
    async fn artifact_read_distinguishes_service_and_artifact_reader() {
        let keys = CapabilityKeyring::from_pem_entries([] as [(&str, &str); 0]).expect("keyring");
        let auth = CallerAuthenticator::new(keys, DistinctCredentials);
        let (mut parts, ()) = Request::builder()
            .header(AUTHORIZATION, "Bearer artifact-credential")
            .body(())
            .expect("artifact request")
            .into_parts();
        assert_eq!(
            ArtifactReadCaller::from_request_parts(&mut parts, &auth).await,
            Err(AuthError::Forbidden)
        );

        let auth = auth.with_artifact_reader(ArtifactCredential);
        assert_eq!(
            ArtifactReadCaller::from_request_parts(&mut parts, &auth).await,
            Ok(ArtifactReadCaller::ArtifactReader)
        );
        assert_eq!(
            ServiceCaller::from_request_parts(&mut parts, &auth)
                .await
                .expect_err("not a shared service"),
            AuthError::Forbidden
        );
        parts.headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer ordinary-service"),
        );
        assert_eq!(
            ArtifactReadCaller::from_request_parts(&mut parts, &auth).await,
            Ok(ArtifactReadCaller::Service)
        );
    }

    #[tokio::test]
    async fn only_positive_artifact_review_overrides_an_unavailable_shared_review() {
        let keys = CapabilityKeyring::from_pem_entries([] as [(&str, &str); 0]).expect("keyring");
        let auth = CallerAuthenticator::new(keys, Reject(AuthError::Unavailable))
            .with_artifact_reader(ArtifactCredential);
        let (mut parts, ()) = Request::new(()).into_parts();
        for (header, read, service) in [
            (
                "Bearer artifact-credential",
                Ok(ArtifactReadCaller::ArtifactReader),
                AuthError::Forbidden,
            ),
            (
                "Bearer unknown",
                Err(AuthError::Unavailable),
                AuthError::Unavailable,
            ),
        ] {
            parts
                .headers
                .insert(AUTHORIZATION, HeaderValue::from_static(header));
            assert_eq!(
                ArtifactReadCaller::from_request_parts(&mut parts, &auth).await,
                read
            );
            assert_eq!(
                ServiceCaller::from_request_parts(&mut parts, &auth)
                    .await
                    .expect_err("not a shared service"),
                service
            );
        }
    }

    struct PlannerCredential;

    impl ServiceTokenVerifier for PlannerCredential {
        fn verify<'a>(&'a self, bearer: &'a str) -> Verification<'a> {
            Box::pin(async move {
                match bearer {
                    "planner-credential" => Ok(()),
                    "wrong-planner-account" => Err(AuthError::Forbidden),
                    _ => Err(AuthError::InvalidToken),
                }
            })
        }
    }

    #[tokio::test]
    async fn planner_credential_is_opt_in_and_rejected_by_other_extractors() {
        let keys = CapabilityKeyring::from_pem_entries([] as [(&str, &str); 0]).expect("keyring");
        let invalid = AuthError::InvalidToken;
        let auth = CallerAuthenticator::new(keys, Reject(invalid))
            .with_runner(Reject(invalid))
            .with_fetch_service(Reject(invalid));
        let (mut parts, ()) = Request::builder()
            .header(AUTHORIZATION, "Bearer planner-credential")
            .body(())
            .expect("planner request")
            .into_parts();
        assert_eq!(
            LayerReadCaller::from_request_parts(&mut parts, &auth)
                .await
                .expect_err("planner authorization not configured"),
            invalid
        );

        let auth = auth.with_planner_service(PlannerCredential);
        assert!(matches!(
            LayerReadCaller::from_request_parts(&mut parts, &auth).await,
            Ok(LayerReadCaller::Planner)
        ));
        for (header, expected) in [
            ("Bearer planner-credential", AuthError::Forbidden),
            ("Bearer unknown", invalid),
        ] {
            parts
                .headers
                .insert(AUTHORIZATION, HeaderValue::from_static(header));
            assert_eq!(
                ServiceCaller::from_request_parts(&mut parts, &auth)
                    .await
                    .expect_err("not a service"),
                expected
            );
            assert_eq!(
                RunnerCaller::from_request_parts(&mut parts, &auth)
                    .await
                    .expect_err("not a runner"),
                expected
            );
            assert_eq!(
                FetchServiceCaller::from_request_parts(&mut parts, &auth)
                    .await
                    .expect_err("not a fetch supervisor"),
                expected
            );
        }
        assert_eq!(
            LayerReadCaller::from_request_parts(&mut parts, &auth)
                .await
                .expect_err("unknown token"),
            invalid
        );
        parts.headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static(concat!("Bearer ", "wrong-planner-account")),
        );
        assert_eq!(
            LayerReadCaller::from_request_parts(&mut parts, &auth)
                .await
                .expect_err("planner account not allowed"),
            AuthError::Forbidden
        );
    }

    #[tokio::test]
    async fn only_positive_planner_verification_overrides_primary_unavailability() {
        let keys = CapabilityKeyring::from_pem_entries([] as [(&str, &str); 0]).expect("keyring");
        let unavailable = AuthError::Unavailable;
        let auth = CallerAuthenticator::new(keys, Reject(unavailable))
            .with_runner(Reject(unavailable))
            .with_planner_service(PlannerCredential);
        let (mut parts, ()) = Request::builder()
            .header(AUTHORIZATION, concat!("Bearer ", "planner-credential"))
            .body(())
            .expect("planner request")
            .into_parts();
        assert!(matches!(
            LayerReadCaller::from_request_parts(&mut parts, &auth).await,
            Ok(LayerReadCaller::Planner)
        ));
        assert_eq!(
            ServiceCaller::from_request_parts(&mut parts, &auth)
                .await
                .expect_err("planner is not an ordinary service"),
            AuthError::Forbidden
        );
        assert_eq!(
            RunnerCaller::from_request_parts(&mut parts, &auth)
                .await
                .expect_err("planner is not a runner"),
            AuthError::Forbidden
        );
        parts
            .headers
            .insert(AUTHORIZATION, HeaderValue::from_static("Bearer unknown"));
        assert_eq!(
            LayerReadCaller::from_request_parts(&mut parts, &auth)
                .await
                .expect_err("no verifier accepted the credential"),
            unavailable
        );
        assert_eq!(
            ServiceCaller::from_request_parts(&mut parts, &auth)
                .await
                .expect_err("no verifier accepted the credential"),
            unavailable
        );
    }

    #[tokio::test]
    async fn planner_does_not_override_definitive_service_denial() {
        let keys = CapabilityKeyring::from_pem_entries([] as [(&str, &str); 0]).expect("keyring");
        let error = AuthError::Forbidden;
        let auth = CallerAuthenticator::new(keys, Reject(error)).with_planner_service(NeverReview);
        let (mut parts, ()) = Request::builder()
            .header(AUTHORIZATION, concat!("Bearer ", "planner-credential"))
            .body(())
            .expect("planner request")
            .into_parts();
        assert_eq!(
            LayerReadCaller::from_request_parts(&mut parts, &auth)
                .await
                .expect_err("service credential forbidden"),
            error
        );
        assert_eq!(
            ServiceCaller::from_request_parts(&mut parts, &auth)
                .await
                .expect_err("service credential forbidden"),
            error
        );
    }

    #[tokio::test]
    async fn runner_authorization_is_opt_in_and_never_trusts_a_claimed_owner() {
        let keys = CapabilityKeyring::from_pem_entries([] as [(&str, &str); 0]).expect("keyring");
        let auth = CallerAuthenticator::new(keys, DistinctCredentials);
        let (mut runner, ()) = Request::builder()
            .header(AUTHORIZATION, "Bearer runner-credential")
            .header("x-obsr-lease-owner", "some-other-owner")
            .body(())
            .expect("runner request")
            .into_parts();
        assert_eq!(
            RunnerCaller::from_request_parts(&mut runner, &auth)
                .await
                .expect_err("runner auth is absent"),
            AuthError::Forbidden
        );

        let auth = auth.with_runner(DistinctCredentials);
        let caller = RunnerCaller::from_request_parts(&mut runner, &auth)
            .await
            .expect("runner credential");
        assert_eq!(caller.owner(), RUNNER);
        assert_eq!(
            ServiceCaller::from_request_parts(&mut runner, &auth)
                .await
                .expect_err("runner is not an ordinary service"),
            AuthError::Forbidden
        );
        assert_eq!(
            WorkerCaller::from_request_parts(&mut runner, &auth)
                .await
                .expect_err("runner is not a worker"),
            AuthError::Forbidden
        );

        let (mut service, ()) = Request::builder()
            .header(AUTHORIZATION, "Bearer ordinary-service")
            .body(())
            .expect("service request")
            .into_parts();
        ServiceCaller::from_request_parts(&mut service, &auth)
            .await
            .expect("ordinary service credential");
        assert_eq!(
            RunnerCaller::from_request_parts(&mut service, &auth)
                .await
                .expect_err("ordinary service is not a runner"),
            AuthError::Forbidden
        );
    }
}
