use std::{collections::HashMap, sync::Arc, time::Duration};

use jsonwebtoken::{
    Algorithm, DecodingKey,
    jwk::{AlgorithmParameters, EllipticCurve, Jwk, JwkSet, KeyOperations, PublicKeyUse},
};
use reqwest::Client;
use tokio::{
    sync::{Mutex, RwLock},
    time::Instant,
};
use url::Url;

use crate::{VerifyError, http};

const REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const MAX_STALE_AGE: Duration = Duration::from_secs(24 * 60 * 60);

pub(crate) struct Keys {
    ttl: Duration,
    keys: RwLock<Option<KeySet>>,
    refresh: Mutex<Refresh>,
}

#[derive(Default)]
struct Refresh {
    attempted_at: Option<Instant>,
    failed: bool,
}

pub(crate) struct KeySet {
    keys: HashMap<String, Vec<SigningKey>>,
    fetched_at: Instant,
}

struct SigningKey {
    key: Arc<DecodingKey>,
    algorithms: &'static [Algorithm],
    pinned_algorithm: Option<Algorithm>,
}

impl Keys {
    pub(crate) fn new(ttl: Duration) -> Self {
        Self {
            ttl: ttl.min(MAX_STALE_AGE),
            keys: RwLock::new(None),
            refresh: Mutex::default(),
        }
    }

    pub(crate) async fn key(
        &self,
        kid: &str,
        algorithm: Algorithm,
        fetch: impl AsyncFnOnce() -> Result<KeySet, VerifyError>,
    ) -> Result<Arc<DecodingKey>, VerifyError> {
        if let Some(key) = self.fresh_key(kid, algorithm).await {
            return key;
        }
        // Serialize refreshes without blocking requests for known fresh keys.
        let mut refresh = self.refresh.lock().await;
        if let Some(key) = self.fresh_key(kid, algorithm).await {
            return key;
        }
        if refresh
            .attempted_at
            .is_none_or(|at| at.elapsed() >= REFRESH_INTERVAL)
        {
            refresh.attempted_at = Some(Instant::now());
            // A cancelled request must not remove the refresh rate limit.
            refresh.failed = true;
            match fetch().await {
                Ok(keys) => {
                    *self.keys.write().await = Some(keys);
                    refresh.failed = false;
                    metrics::counter!("obsr_oidc_jwks_refresh_total", "result" => "success")
                        .increment(1);
                }
                Err(error) => {
                    metrics::counter!("obsr_oidc_jwks_refresh_total", "result" => "failure")
                        .increment(1);
                    tracing::warn!(%error, "OIDC signing key refresh failed");
                }
            }
        }
        let keys = self.keys.read().await;
        let keys = keys
            .as_ref()
            .filter(|keys| keys.fetched_at.elapsed() < MAX_STALE_AGE)
            .ok_or(VerifyError::IdpUnavailable)?;
        match keys.find(kid, algorithm) {
            Err(VerifyError::UnknownKey) if refresh.failed => Err(VerifyError::IdpUnavailable),
            result => result,
        }
    }

    async fn fresh_key(
        &self,
        kid: &str,
        algorithm: Algorithm,
    ) -> Option<Result<Arc<DecodingKey>, VerifyError>> {
        let keys = self.keys.read().await;
        let keys = keys
            .as_ref()
            .filter(|keys| keys.fetched_at.elapsed() < self.ttl)?;
        match keys.find(kid, algorithm) {
            Err(VerifyError::UnknownKey) => None,
            result => Some(result),
        }
    }
}

impl KeySet {
    fn from_jwks(jwks: JwkSet) -> Self {
        let mut keys: HashMap<_, Vec<_>> = HashMap::new();
        for mut jwk in jwks.keys {
            if let Some(kid) = jwk.common.key_id.take().filter(|kid| !kid.is_empty()) {
                let candidates = keys.entry(kid).or_default();
                candidates.extend(SigningKey::from_jwk(&jwk));
            }
        }
        Self {
            keys,
            fetched_at: Instant::now(),
        }
    }

    fn find(&self, kid: &str, algorithm: Algorithm) -> Result<Arc<DecodingKey>, VerifyError> {
        let keys = self.keys.get(kid).ok_or(VerifyError::UnknownKey)?;
        let mut matching = keys.iter().filter(|key| {
            key.algorithms.contains(&algorithm)
                && key
                    .pinned_algorithm
                    .is_none_or(|pinned| pinned == algorithm)
        });
        match (matching.next(), matching.next()) {
            (Some(key), None) => Ok(Arc::clone(&key.key)),
            _ => Err(VerifyError::IncompatibleKey),
        }
    }
}

impl SigningKey {
    fn from_jwk(jwk: &Jwk) -> Option<Self> {
        if jwk
            .common
            .public_key_use
            .as_ref()
            .is_some_and(|use_| *use_ != PublicKeyUse::Signature)
            || jwk
                .common
                .key_operations
                .as_ref()
                .is_some_and(|ops| !ops.contains(&KeyOperations::Verify))
        {
            return None;
        }
        let algorithms: &'static [_] = match &jwk.algorithm {
            AlgorithmParameters::RSA(_) => &[
                Algorithm::RS256,
                Algorithm::RS384,
                Algorithm::RS512,
                Algorithm::PS256,
                Algorithm::PS384,
                Algorithm::PS512,
            ],
            AlgorithmParameters::EllipticCurve(key) if key.curve == EllipticCurve::P256 => {
                &[Algorithm::ES256]
            }
            AlgorithmParameters::EllipticCurve(key) if key.curve == EllipticCurve::P384 => {
                &[Algorithm::ES384]
            }
            AlgorithmParameters::OctetKeyPair(key) if key.curve == EllipticCurve::Ed25519 => {
                &[Algorithm::EdDSA]
            }
            _ => return None,
        };
        let pinned_algorithm = jwk
            .common
            .key_algorithm
            .map(Algorithm::try_from)
            .transpose()
            .ok()?;
        let key = Arc::new(DecodingKey::from_jwk(jwk).ok()?);
        Some(Self {
            key,
            algorithms,
            pinned_algorithm,
        })
    }
}

pub(crate) async fn fetch(client: &Client, uri: &Url) -> Result<KeySet, VerifyError> {
    let response = client
        .get(uri.clone())
        .send()
        .await
        .map_err(|_| VerifyError::IdpUnavailable)?;
    Ok(KeySet::from_jwks(http::json(response).await?))
}
