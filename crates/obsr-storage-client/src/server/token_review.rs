//! Kubernetes TokenReview validation for short-lived service credentials.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use reqwest::{Certificate, Client};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{OnceCell, Semaphore};
use tokio::time::timeout;
use url::Url;

use crate::credentials::ServiceToken;

use super::auth::{
    AuthError, RunnerTokenVerifier, RunnerVerification, ServiceTokenVerifier, Verification,
};

const MAX_CACHE_ENTRIES: usize = 4096;
const MAX_REVIEW_BYTES: usize = 64 * 1024;
const MAX_CACHE_TTL: Duration = Duration::from_secs(300);
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(10);

/// Connection and policy settings for the Kubernetes identity verifier.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TokenReviewOptions {
    /// Kubernetes API HTTPS origin.
    pub api_server: Url,
    /// PEM bundle used to authenticate the API server.
    pub ca_file: PathBuf,
    /// Mounted service account credential for the TokenReview call itself.
    pub token_file: PathBuf,
    /// Audience required in both the review request and successful response.
    pub audience: String,
    /// Exact Kubernetes usernames permitted as storage callers.
    pub allowed_service_accounts: HashSet<String>,
    /// Upper bound on successful reviews, additionally capped at five minutes.
    pub cache_ttl: Duration,
}

impl TokenReviewOptions {
    /// Configures the verifier with explicit trust roots and identities.
    pub fn new(
        api_server: Url,
        ca_file: PathBuf,
        token_file: PathBuf,
        audience: String,
        allowed_service_accounts: HashSet<String>,
        cache_ttl: Duration,
    ) -> Self {
        Self {
            api_server,
            ca_file,
            token_file,
            audience,
            allowed_service_accounts,
            cache_ttl,
        }
    }
}

/// Errors loading a Kubernetes verifier at service startup.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TokenReviewSetupError {
    /// TokenReview requires a bare HTTPS origin and a nonempty allowlist and audience.
    #[error("invalid TokenReview endpoint or identity policy")]
    InvalidOptions,
    /// The configured CA bundle could not be read.
    #[error("cannot read the Kubernetes CA bundle")]
    ReadCa(#[source] std::io::Error),
    /// The Kubernetes trust roots or HTTP client could not be initialized.
    #[error("cannot configure the Kubernetes HTTP client")]
    HttpClient(#[source] reqwest::Error),
    /// The configured CA bundle does not contain a certificate.
    #[error("the Kubernetes CA bundle is empty")]
    EmptyCa,
}

/// Reviews credentials against Kubernetes and caches bounded authorization decisions.
#[derive(Clone)]
pub struct TokenReviewVerifier {
    inner: Arc<Inner>,
}

struct Inner {
    client: Client,
    endpoint: Url,
    reviewer: ServiceToken,
    audience: String,
    allowed_service_accounts: HashSet<String>,
    cache_ttl: Duration,
    state: Mutex<ReviewState>,
    permits: Semaphore,
    limits: Limits,
}

type TokenKey = [u8; 32];
type ReviewResult = Result<Arc<str>, AuthError>;
type Flight = OnceCell<ReviewResult>;

struct ReviewState {
    cache: HashMap<TokenKey, Cached>,
    flights: HashMap<TokenKey, Weak<Flight>>,
    next_prune: Instant,
}

struct Limits {
    max_in_flight: usize,
    permit_wait: Duration,
    deadline: Duration,
}

impl Limits {
    const DEFAULT: Self = Self {
        max_in_flight: 32,
        permit_wait: Duration::from_secs(2),
        // Leave room for the permit wait and the HTTP client's five-second timeout.
        deadline: Duration::from_secs(8),
    };
}

struct Cached {
    result: ReviewResult,
    expires: Instant,
}

impl fmt::Debug for TokenReviewVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenReviewVerifier")
            .finish_non_exhaustive()
    }
}

impl TokenReviewVerifier {
    /// Loads the CA bundle and prepares a direct, HTTPS-only TokenReview connection.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid settings, unreadable roots, or client setup failure.
    pub async fn new(options: TokenReviewOptions) -> Result<Self, TokenReviewSetupError> {
        let origin = &options.api_server;
        if origin.scheme() != "https"
            || origin.host().is_none()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
            || options.audience.is_empty()
            || options.allowed_service_accounts.is_empty()
        {
            return Err(TokenReviewSetupError::InvalidOptions);
        }
        let roots = tokio::fs::read(&options.ca_file)
            .await
            .map_err(TokenReviewSetupError::ReadCa)?;
        let roots =
            Certificate::from_pem_bundle(&roots).map_err(TokenReviewSetupError::HttpClient)?;
        if roots.is_empty() {
            return Err(TokenReviewSetupError::EmptyCa);
        }
        let client = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(5))
            .tls_certs_only(roots)
            .build()
            .map_err(TokenReviewSetupError::HttpClient)?;
        Ok(Self::with_client(client, options, Limits::DEFAULT))
    }

    fn with_client(client: Client, options: TokenReviewOptions, limits: Limits) -> Self {
        let mut endpoint = options.api_server.clone();
        endpoint.set_path("/apis/authentication.k8s.io/v1/tokenreviews");
        Self {
            inner: Arc::new(Inner {
                client,
                endpoint,
                reviewer: ServiceToken::new(options.token_file),
                audience: options.audience,
                allowed_service_accounts: options.allowed_service_accounts,
                cache_ttl: options.cache_ttl.min(MAX_CACHE_TTL),
                state: Mutex::new(ReviewState {
                    cache: HashMap::new(),
                    flights: HashMap::new(),
                    next_prune: Instant::now(),
                }),
                permits: Semaphore::new(limits.max_in_flight),
                limits,
            }),
        }
    }

    async fn review(&self, bearer: &str) -> ReviewResult {
        let inner = &self.inner;
        let key: TokenKey = Sha256::digest(bearer.as_bytes()).into();
        let flight = {
            let mut state = inner.state.lock().expect("TokenReview state poisoned");
            let now = Instant::now();
            if let Some(cached) = state.cache.get(&key)
                && cached.expires > now
            {
                return cached.result.clone();
            }
            if state.next_prune <= now {
                state.cache.retain(|_, entry| entry.expires > now);
                state.flights.retain(|_, flight| flight.strong_count() != 0);
                state.next_prune = now + NEGATIVE_CACHE_TTL;
            }

            let entry = state.flights.entry(key).or_default();
            if let Some(flight) = entry.upgrade() {
                flight
            } else {
                let flight = Arc::new(Flight::new());
                *entry = Arc::downgrade(&flight);
                flight
            }
        };

        // If the initializer is cancelled, another waiter can initialize the cell
        // with its own bearer. The map itself never owns an in-progress review.
        timeout(
            inner.limits.deadline,
            flight.get_or_init(|| self.review_once(key, &flight, bearer)),
        )
        .await
        .cloned()
        .unwrap_or(Err(AuthError::Unavailable))
    }

    async fn review_once(&self, key: TokenKey, flight: &Arc<Flight>, bearer: &str) -> ReviewResult {
        let inner = &self.inner;
        let result = match timeout(inner.limits.permit_wait, inner.permits.acquire()).await {
            Ok(Ok(_permit)) => self.request_review(bearer).await,
            Ok(Err(_)) | Err(_) => Err(AuthError::Unavailable),
        };
        let ttl = match result {
            Ok(_) => inner.cache_ttl,
            Err(AuthError::InvalidToken | AuthError::Forbidden) => NEGATIVE_CACHE_TTL,
            Err(AuthError::Unavailable) => Duration::ZERO,
        };

        // Publish the cache entry and retire the flight together, so a new
        // caller sees either this flight or its authoritative cached result.
        let mut state = inner.state.lock().expect("TokenReview state poisoned");
        if !ttl.is_zero()
            && (state.cache.len() < MAX_CACHE_ENTRIES || state.cache.contains_key(&key))
        {
            state.cache.insert(
                key,
                Cached {
                    result: result.clone(),
                    expires: Instant::now() + ttl,
                },
            );
        }
        if state
            .flights
            .get(&key)
            .is_some_and(|entry| std::ptr::eq(entry.as_ptr(), Arc::as_ptr(flight)))
        {
            state.flights.remove(&key);
        }
        result
    }

    async fn request_review(&self, bearer: &str) -> ReviewResult {
        let inner = &self.inner;
        let authorization = inner
            .reviewer
            .authorization()
            .await
            .map_err(|_| AuthError::Unavailable)?;
        let audience = inner.audience.as_str();
        let body = ReviewRequest {
            api_version: "authentication.k8s.io/v1",
            kind: "TokenReview",
            spec: ReviewSpec {
                token: bearer,
                audiences: [audience],
            },
        };
        let mut response = inner
            .client
            .post(inner.endpoint.clone())
            .header(reqwest::header::AUTHORIZATION, authorization)
            .json(&body)
            .send()
            .await
            .map_err(|_| AuthError::Unavailable)?;
        if !response.status().is_success() {
            return Err(AuthError::Unavailable);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| AuthError::Unavailable)? {
            if chunk.len() > MAX_REVIEW_BYTES - bytes.len() {
                return Err(AuthError::Unavailable);
            }
            bytes.extend_from_slice(&chunk);
        }
        let ReviewResponse { status } =
            serde_json::from_slice(&bytes).map_err(|_| AuthError::Unavailable)?;
        if !status.error.is_empty() {
            return Err(AuthError::Unavailable);
        }
        if !status.authenticated || !status.audiences.iter().any(|accepted| accepted == audience) {
            return Err(AuthError::InvalidToken);
        }
        let user = status.user.ok_or(AuthError::Unavailable)?;
        if !inner.allowed_service_accounts.contains(&user.username) {
            return Err(AuthError::Forbidden);
        }
        Ok(Arc::from(user.username))
    }
}

impl ServiceTokenVerifier for TokenReviewVerifier {
    fn verify<'a>(&'a self, bearer: &'a str) -> Verification<'a> {
        Box::pin(async move { self.review(bearer).await.map(drop) })
    }
}

impl RunnerTokenVerifier for TokenReviewVerifier {
    fn verify_runner<'a>(&'a self, bearer: &'a str) -> RunnerVerification<'a> {
        Box::pin(self.review(bearer))
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewRequest<'a> {
    api_version: &'static str,
    kind: &'static str,
    spec: ReviewSpec<'a>,
}

#[derive(Serialize)]
struct ReviewSpec<'a> {
    token: &'a str,
    audiences: [&'a str; 1],
}

#[derive(Deserialize)]
struct ReviewResponse {
    status: ReviewStatus,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ReviewStatus {
    authenticated: bool,
    audiences: Vec<String>,
    user: Option<ReviewUser>,
    error: String,
}

#[derive(Deserialize)]
struct ReviewUser {
    username: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{future::join_all, poll};
    use serde_json::json;
    use tokio::sync::Notify;
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers};

    const ALLOWED: &str = "system:serviceaccount:obsr:api";

    async fn verifier(
        server: &MockServer,
        dir: &tempfile::TempDir,
        limits: Limits,
    ) -> TokenReviewVerifier {
        let token_file = dir.path().join("token");
        tokio::fs::write(&token_file, "reviewer\n")
            .await
            .expect("credential");
        TokenReviewVerifier::with_client(
            Client::new(),
            TokenReviewOptions::new(
                server.uri().parse().expect("test origin"),
                dir.path().join("ca"),
                token_file,
                "obsr-storage".into(),
                HashSet::from([ALLOWED.into()]),
                Duration::from_secs(20),
            ),
            limits,
        )
    }

    fn reviewed(audience: &str, user: &str) -> ResponseTemplate {
        ResponseTemplate::new(201).set_body_json(json!({
            "status": {"authenticated": true, "audiences": [audience], "user": {"username": user}},
        }))
    }

    #[tokio::test]
    async fn checks_audience_and_allowlist_and_caches_only_authoritative_results() {
        let server = MockServer::start().await;
        let dir = tempfile::tempdir().expect("credential directory");
        let verifier = verifier(&server, &dir, Limits::DEFAULT).await;
        for (token, audience, user, outcome) in [
            ("valid", "obsr-storage", ALLOWED, Ok(())),
            (
                "wrong-audience",
                "other",
                ALLOWED,
                Err(AuthError::InvalidToken),
            ),
            (
                "wrong-user",
                "obsr-storage",
                "other",
                Err(AuthError::Forbidden),
            ),
        ] {
            Mock::given(matchers::method("POST"))
                .and(matchers::path(
                    "/apis/authentication.k8s.io/v1/tokenreviews",
                ))
                .and(matchers::header("authorization", "Bearer reviewer"))
                .and(matchers::body_json(json!({
                    "apiVersion": "authentication.k8s.io/v1",
                    "kind": "TokenReview",
                    "spec": {"token": token, "audiences": ["obsr-storage"]},
                })))
                .respond_with(reviewed(audience, user))
                .expect(1)
                .mount(&server)
                .await;
            assert_eq!(verifier.verify(token).await, outcome);
            assert_eq!(
                verifier.verify_runner(token).await,
                outcome.map(|()| Arc::from(user))
            );
        }
        let next_token = dir.path().join("next-token");
        tokio::fs::write(&next_token, "rotated")
            .await
            .expect("new credential");
        tokio::fs::rename(next_token, dir.path().join("token"))
            .await
            .expect("rotate credential");
        Mock::given(matchers::body_json(json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": {"token": "unavailable", "audiences": ["obsr-storage"]},
        })))
        .and(matchers::header("authorization", "Bearer rotated"))
        .respond_with(ResponseTemplate::new(503))
        .expect(2)
        .mount(&server)
        .await;
        for _ in 0..2 {
            assert_eq!(
                verifier.verify("unavailable").await,
                Err(AuthError::Unavailable)
            );
        }
    }

    async fn assert_shared_result(
        response: ResponseTemplate,
        outcome: Result<(), AuthError>,
        retry: bool,
    ) {
        let server = MockServer::start().await;
        let dir = tempfile::tempdir().expect("credential directory");
        let verifier = verifier(
            &server,
            &dir,
            Limits {
                max_in_flight: 1,
                ..Limits::DEFAULT
            },
        )
        .await;
        Mock::given(matchers::method("POST"))
            .respond_with(response)
            .expect(if retry { 2 } else { 1 })
            .mount(&server)
            .await;

        let flight_count = || {
            verifier
                .inner
                .state
                .lock()
                .expect("review state")
                .flights
                .len()
        };
        // Hold the only permit until every caller has joined the same flight.
        let permit = verifier.inner.permits.try_acquire().expect("review permit");
        let mut burst: [_; 64] = std::array::from_fn(|_| verifier.verify("same-token"));
        for future in &mut burst {
            assert!(poll!(future.as_mut()).is_pending());
        }
        assert_eq!(flight_count(), 1);
        drop(permit);

        for result in join_all(burst).await {
            assert_eq!(result, outcome);
        }
        assert_eq!(flight_count(), 0);
        assert_eq!(
            server
                .received_requests()
                .await
                .expect("request recording enabled")
                .len(),
            1
        );
        if retry {
            assert_eq!(verifier.verify("same-token").await, outcome);
            assert_eq!(flight_count(), 0);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_first_use_reviews_a_token_once() {
        assert_shared_result(reviewed("obsr-storage", ALLOWED), Ok(()), false).await;
    }

    #[tokio::test]
    async fn concurrent_rejections_share_one_review() {
        assert_shared_result(
            reviewed("other", ALLOWED),
            Err(AuthError::InvalidToken),
            false,
        )
        .await;
        assert_shared_result(
            reviewed("obsr-storage", "other"),
            Err(AuthError::Forbidden),
            false,
        )
        .await;
        assert_shared_result(
            ResponseTemplate::new(503),
            Err(AuthError::Unavailable),
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn distinct_tokens_queue_for_permits() {
        let server = MockServer::start().await;
        let dir = tempfile::tempdir().expect("credential directory");
        let verifier = verifier(
            &server,
            &dir,
            Limits {
                max_in_flight: 2,
                permit_wait: Duration::from_secs(1),
                ..Limits::DEFAULT
            },
        )
        .await;
        Mock::given(matchers::method("POST"))
            .respond_with(reviewed("obsr-storage", ALLOWED))
            .expect(6)
            .mount(&server)
            .await;
        for result in
            join_all(["a", "b", "c", "d", "e", "f"].map(|token| verifier.verify(token))).await
        {
            assert_eq!(result, Ok(()));
        }
    }

    #[tokio::test]
    async fn permit_wait_timeout_is_unavailable_and_uncached() {
        let server = MockServer::start().await;
        let dir = tempfile::tempdir().expect("credential directory");
        let verifier = verifier(
            &server,
            &dir,
            Limits {
                max_in_flight: 1,
                permit_wait: Duration::from_millis(50),
                ..Limits::DEFAULT
            },
        )
        .await;
        Mock::given(matchers::method("POST"))
            .respond_with(reviewed("obsr-storage", ALLOWED))
            .expect(2)
            .mount(&server)
            .await;

        let mut first = verifier.verify("a");
        assert!(poll!(&mut first).is_pending());
        // The first review holds the only permit but won't advance while unpolled.
        assert_eq!(verifier.verify("b").await, Err(AuthError::Unavailable));
        assert_eq!(first.await, Ok(()));
        assert_eq!(verifier.verify("b").await, Ok(()));
    }

    #[tokio::test]
    async fn cancelled_initializer_hands_off_to_a_waiter() {
        for already_waiting in [false, true] {
            let server = MockServer::start().await;
            let dir = tempfile::tempdir().expect("credential directory");
            let verifier = verifier(&server, &dir, Limits::DEFAULT).await;
            let received = Arc::new(Notify::new());
            let mock_received = Arc::clone(&received);
            Mock::given(matchers::method("POST"))
                .respond_with(move |_: &wiremock::Request| {
                    mock_received.notify_one();
                    reviewed("obsr-storage", ALLOWED).set_delay(Duration::from_millis(200))
                })
                .expect(2)
                .mount(&server)
                .await;

            let mut first = verifier.verify("same-token");
            tokio::select! {
                biased;
                () = received.notified() => {}
                result = &mut first => panic!("first review completed before cancellation: {result:?}"),
            }
            let mut second = verifier.verify("same-token");
            if already_waiting {
                assert!(poll!(&mut second).is_pending());
            }
            drop(first);
            assert_eq!(second.await, Ok(()));
            assert!(
                verifier
                    .inner
                    .state
                    .lock()
                    .expect("review state")
                    .flights
                    .is_empty()
            );
        }
    }

    #[tokio::test]
    async fn deadline_bounds_waiting() {
        let server = MockServer::start().await;
        let dir = tempfile::tempdir().expect("credential directory");
        let verifier = verifier(
            &server,
            &dir,
            Limits {
                deadline: Duration::from_millis(100),
                ..Limits::DEFAULT
            },
        )
        .await;
        Mock::given(matchers::method("POST"))
            .respond_with(reviewed("obsr-storage", ALLOWED).set_delay(Duration::from_secs(1)))
            .mount(&server)
            .await;
        assert_eq!(verifier.verify("slow").await, Err(AuthError::Unavailable));
    }
}
