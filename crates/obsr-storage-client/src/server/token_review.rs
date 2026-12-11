//! Kubernetes TokenReview validation for short-lived service credentials.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::{Certificate, Client};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use url::Url;

use crate::credentials::ServiceToken;

use super::auth::{AuthError, ServiceTokenVerifier, Verification};

const MAX_CACHE_ENTRIES: usize = 4096;
const MAX_IN_FLIGHT: usize = 32;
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
    cache: Mutex<ReviewCache>,
    in_flight: Semaphore,
}

struct ReviewCache {
    entries: HashMap<[u8; 32], Cached>,
    next_prune: Instant,
}

#[derive(Clone, Copy)]
struct Cached {
    result: Result<(), AuthError>,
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
        Ok(Self::with_client(client, options))
    }

    fn with_client(client: Client, options: TokenReviewOptions) -> Self {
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
                cache: Mutex::new(ReviewCache {
                    entries: HashMap::new(),
                    next_prune: Instant::now(),
                }),
                in_flight: Semaphore::new(MAX_IN_FLIGHT),
            }),
        }
    }

    async fn review(&self, bearer: &str) -> Result<(), AuthError> {
        let inner = &self.inner;
        let key = Sha256::digest(bearer.as_bytes()).into();
        if let Some(cached) = inner
            .cache
            .lock()
            .expect("TokenReview cache poisoned")
            .entries
            .get(&key)
            && cached.expires > Instant::now()
        {
            return cached.result;
        }

        let _permit = inner
            .in_flight
            .try_acquire()
            .map_err(|_| AuthError::Unavailable)?;
        let result = self.request_review(bearer).await;
        let ttl = match result {
            Ok(()) => inner.cache_ttl,
            Err(AuthError::InvalidToken | AuthError::Forbidden) => NEGATIVE_CACHE_TTL,
            Err(AuthError::Unavailable) => return result,
        };
        if !ttl.is_zero() {
            let now = Instant::now();
            let mut cache = inner.cache.lock().expect("TokenReview cache poisoned");
            if cache.next_prune <= now {
                cache.entries.retain(|_, entry| entry.expires > now);
                cache.next_prune = now + NEGATIVE_CACHE_TTL;
            }
            if cache.entries.len() < MAX_CACHE_ENTRIES || cache.entries.contains_key(&key) {
                cache.entries.insert(
                    key,
                    Cached {
                        result,
                        expires: now + ttl,
                    },
                );
            }
        }
        result
    }

    async fn request_review(&self, bearer: &str) -> Result<(), AuthError> {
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
        Ok(())
    }
}

impl ServiceTokenVerifier for TokenReviewVerifier {
    fn verify<'a>(&'a self, bearer: &'a str) -> Verification<'a> {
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
    use serde_json::json;
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers};

    #[tokio::test]
    async fn checks_audience_and_allowlist_and_caches_only_authoritative_results() {
        let server = MockServer::start().await;
        let dir = tempfile::tempdir().expect("credential directory");
        let token_file = dir.path().join("token");
        tokio::fs::write(&token_file, "reviewer\n")
            .await
            .expect("credential");
        let allowed = "system:serviceaccount:obsr:api";
        let verifier = TokenReviewVerifier::with_client(
            Client::new(),
            TokenReviewOptions::new(
                server.uri().parse().expect("test origin"),
                dir.path().join("ca"),
                token_file.clone(),
                "obsr-storage".into(),
                HashSet::from([allowed.into()]),
                Duration::from_secs(20),
            ),
        );
        for (token, audience, user, outcome) in [
            ("valid", "obsr-storage", allowed, Ok(())),
            (
                "wrong-audience",
                "other",
                allowed,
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
                .and(matchers::path("/apis/authentication.k8s.io/v1/tokenreviews"))
                .and(matchers::header("authorization", "Bearer reviewer"))
                .and(matchers::body_json(json!({
                    "apiVersion": "authentication.k8s.io/v1",
                    "kind": "TokenReview",
                    "spec": {"token": token, "audiences": ["obsr-storage"]},
                })))
                .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                    "status": {"authenticated": true, "audiences": [audience], "user": {"username": user}},
                })))
                .expect(1)
                .mount(&server)
                .await;
            assert_eq!(verifier.verify(token).await, outcome);
            assert_eq!(verifier.verify(token).await, outcome);
        }
        let next_token = dir.path().join("next-token");
        tokio::fs::write(&next_token, "rotated")
            .await
            .expect("new credential");
        tokio::fs::rename(next_token, &token_file)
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
}
