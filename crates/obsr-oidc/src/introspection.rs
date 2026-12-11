use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use base64::prelude::{BASE64_STANDARD, Engine as _};
use moka::{Expiry, future::Cache};
use reqwest::header::{AUTHORIZATION, HeaderValue};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use url::form_urlencoded;

use crate::{
    ConfigError, IntrospectionConfig, TokenSource, VerifiedToken, Verifier, VerifyError, http,
    token,
};

const NEGATIVE_TTL: Duration = Duration::from_secs(10);
const MAX_CACHE_ENTRIES: u64 = 4096;
const MAX_IN_FLIGHT: usize = 32;

type Fingerprint = [u8; 32];
type Cached = Result<Arc<VerifiedToken>, VerifyError>;

pub(crate) struct Introspection {
    auth: HeaderValue,
    cache: Cache<Fingerprint, Cached>,
    permits: Semaphore,
}

struct EntryExpiry {
    positive_ttl: Duration,
}

impl Expiry<Fingerprint, Cached> for EntryExpiry {
    fn expire_after_create(
        &self,
        _fingerprint: &Fingerprint,
        value: &Cached,
        _created_at: Instant,
    ) -> Option<Duration> {
        Some(match value {
            Ok(token) => token.expires_at.map_or(self.positive_ttl, |exp| {
                self.positive_ttl
                    .min(exp.duration_since(SystemTime::now()).unwrap_or_default())
            }),
            Err(_) => NEGATIVE_TTL,
        })
    }
}

impl Introspection {
    pub(crate) fn new(config: IntrospectionConfig) -> Result<Self, ConfigError> {
        // RFC 6749 requires form-encoding each credential before applying Basic encoding.
        let mut credentials: String =
            form_urlencoded::byte_serialize(config.client_id.as_bytes()).collect();
        credentials.push(':');
        credentials.extend(form_urlencoded::byte_serialize(
            config.client_secret.as_bytes(),
        ));
        let mut encoded = String::from("Basic ");
        BASE64_STANDARD.encode_string(credentials, &mut encoded);
        let mut auth =
            HeaderValue::from_str(&encoded).map_err(|_| ConfigError::IntrospectionCredentials)?;
        auth.set_sensitive(true);
        Ok(Self {
            auth,
            cache: Cache::builder()
                .max_capacity(MAX_CACHE_ENTRIES)
                .expire_after(EntryExpiry {
                    positive_ttl: config.cache_ttl,
                })
                .build(),
            permits: Semaphore::new(MAX_IN_FLIGHT),
        })
    }

    pub(crate) async fn verify(
        &self,
        verifier: &Verifier,
        raw: &str,
    ) -> Result<VerifiedToken, VerifyError> {
        let fingerprint = Sha256::digest(raw.as_bytes()).into();
        let cached = self
            .cache
            .try_get_with(fingerprint, async {
                let result = self.request(verifier, raw).await;
                let label = match result {
                    Ok(_) => "active",
                    Err(VerifyError::Inactive) => "inactive",
                    Err(error) if error.is_unavailable() => "unavailable",
                    Err(_) => "rejected",
                };
                metrics::counter!("obsr_oidc_introspection_total", "result" => label).increment(1);
                match result {
                    Ok(token) => Ok(Ok(Arc::new(token))),
                    Err(error) if error.is_unavailable() => Err(error),
                    Err(error) => Ok(Err(error)),
                }
            })
            .await
            .map_err(|error| *error)??;
        token::validate_expiration(cached.expires_at, SystemTime::now(), verifier.clock_skew)?;
        Ok(Arc::unwrap_or_clone(cached))
    }

    async fn request(&self, verifier: &Verifier, raw: &str) -> Result<VerifiedToken, VerifyError> {
        // Authentication runs ahead of the caller's IP rate limit. Do not let
        // distinct opaque tokens build an unbounded queue behind the IdP.
        let _permit = self
            .permits
            .try_acquire()
            .map_err(|_| VerifyError::IdpUnavailable)?;
        let metadata = verifier.metadata().await?;
        let uri = metadata
            .introspection_endpoint
            .as_ref()
            .ok_or(VerifyError::InvalidMetadata)?;
        let result = async {
            let response = verifier
                .client
                .post(uri.clone())
                .header(AUTHORIZATION, self.auth.clone())
                .form(&[("token", raw)])
                .send()
                .await
                .map_err(|_| VerifyError::IdpUnavailable)?;
            let claims: Value = http::json(response).await?;
            match claims.get("active").and_then(Value::as_bool) {
                Some(true) => VerifiedToken::from_claims(
                    claims,
                    &metadata.issuer,
                    &verifier.audiences,
                    verifier.clock_skew,
                    TokenSource::Introspection,
                ),
                Some(false) => Err(VerifyError::Inactive),
                None => Err(VerifyError::IdpUnavailable),
            }
        }
        .await;
        if matches!(result, Err(VerifyError::IdpUnavailable)) {
            verifier.discovery.invalidate(&metadata);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VerifierConfig;

    #[tokio::test(start_paused = true)]
    async fn saturated_introspection_rejects_without_queueing() {
        let verifier = Verifier::new(VerifierConfig {
            issuer: "https://idp.example.invalid".parse().expect("valid URL"),
            audiences: vec!["service".into()],
            clock_skew: Duration::ZERO,
            jwks_cache_ttl: Duration::from_secs(60),
            insecure_allow_http_issuer: false,
            ca_file: None,
            introspection: Some(IntrospectionConfig {
                client_id: "client".into(),
                client_secret: "local-test-secret".into(),
                cache_ttl: Duration::from_secs(60),
            }),
        })
        .expect("valid configuration");
        let _held = verifier
            .introspection
            .as_ref()
            .expect("introspection enabled")
            .permits
            .try_acquire_many(32)
            .expect("introspection has 32 free slots");
        let result = tokio::time::timeout(Duration::from_secs(1), verifier.verify("opaque"))
            .await
            .expect("saturated introspection should not queue");
        assert_eq!(
            result.expect_err("no request can start while all slots are in use"),
            VerifyError::IdpUnavailable
        );
    }
}
