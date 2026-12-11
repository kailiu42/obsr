use std::{
    sync::{Arc, RwLock},
    time::Duration,
};

use reqwest::{Client, StatusCode};
use serde::Deserialize;
use tokio::{sync::Mutex, time::Instant};
use url::Url;

use crate::{VerifyError, http};

const OPENID_CONFIGURATION: &str = "/.well-known/openid-configuration";
const AUTHORIZATION_SERVER: &str = "/.well-known/oauth-authorization-server";
const REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const MAX_TTL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Deserialize)]
pub(crate) struct Metadata {
    pub(crate) issuer: String,
    pub(crate) jwks_uri: Option<Url>,
    pub(crate) introspection_endpoint: Option<Url>,
    pub(crate) authorization_endpoint: Option<Url>,
    pub(crate) token_endpoint: Option<Url>,
    pub(crate) end_session_endpoint: Option<Url>,
    pub(crate) code_challenge_methods_supported: Option<Vec<String>>,
}

pub(crate) struct Discovery {
    ttl: Duration,
    current: RwLock<Option<Entry>>,
    refresh: Mutex<Option<Instant>>,
}

#[derive(Clone)]
struct Entry {
    metadata: Arc<Metadata>,
    expires_at: Instant,
}

impl Discovery {
    pub(crate) fn new(ttl: Duration) -> Self {
        Self {
            ttl: ttl.clamp(REFRESH_INTERVAL, MAX_TTL),
            current: RwLock::new(None),
            refresh: Mutex::new(None),
        }
    }

    pub(crate) async fn get(
        &self,
        client: &Client,
        issuer: &Url,
        introspection: bool,
    ) -> Result<Arc<Metadata>, VerifyError> {
        let mut attempt = if let Some(entry) = self.entry() {
            if Instant::now() < entry.expires_at {
                return Ok(entry.metadata);
            }
            // Only the request that refreshes needs to wait for the IdP.
            let Ok(attempt) = self.refresh.try_lock() else {
                return Ok(entry.metadata);
            };
            attempt
        } else {
            // Before the first successful discovery there is no stale value to serve.
            self.refresh.lock().await
        };
        let previous = self.entry();
        if let Some(entry) = &previous
            && (Instant::now() < entry.expires_at
                || attempt.is_some_and(|at| at.elapsed() < REFRESH_INTERVAL))
        {
            return Ok(Arc::clone(&entry.metadata));
        }

        // Even a cancelled refresh with a cached value counts toward the cooldown.
        *attempt = Some(Instant::now());
        let result = fetch(client, issuer, introspection).await;
        if let Some(entry) = previous {
            match &result {
                Ok(next) => {
                    metrics::counter!("obsr_oidc_discovery_refresh_total", "result" => "success")
                        .increment(1);
                    let old = entry.metadata;
                    if old.issuer != next.issuer
                        || old.jwks_uri != next.jwks_uri
                        || old.introspection_endpoint != next.introspection_endpoint
                        || old.authorization_endpoint != next.authorization_endpoint
                        || old.token_endpoint != next.token_endpoint
                        || old.end_session_endpoint != next.end_session_endpoint
                    {
                        tracing::info!("OIDC discovery issuer or endpoints changed");
                    }
                }
                Err(error) => {
                    metrics::counter!("obsr_oidc_discovery_refresh_total", "result" => "failure")
                        .increment(1);
                    tracing::warn!(%error, "OIDC discovery refresh failed");
                    return Ok(entry.metadata);
                }
            }
        }
        let metadata = Arc::new(result?);
        self.store(Arc::clone(&metadata));
        Ok(metadata)
    }

    pub(crate) fn invalidate(&self, seen: &Arc<Metadata>) {
        let mut current = self.current.write().expect("OIDC discovery lock poisoned");
        // A request sent to an old endpoint cannot expire a newer discovery result.
        if let Some(entry) = current.as_mut()
            && Arc::ptr_eq(&entry.metadata, seen)
        {
            entry.expires_at = Instant::now();
        }
    }

    pub(crate) fn cached(&self) -> Option<Arc<Metadata>> {
        self.entry().map(|entry| entry.metadata)
    }

    fn entry(&self) -> Option<Entry> {
        self.current
            .read()
            .expect("OIDC discovery lock poisoned")
            .clone()
    }

    fn store(&self, metadata: Arc<Metadata>) {
        *self.current.write().expect("OIDC discovery lock poisoned") = Some(Entry {
            metadata,
            expires_at: Instant::now() + self.ttl,
        });
    }
}

async fn fetch(
    client: &Client,
    issuer: &Url,
    introspection: bool,
) -> Result<Metadata, VerifyError> {
    let path = issuer.path().strip_suffix('/').unwrap_or(issuer.path());
    let mut url = issuer.clone();
    url.set_path(&format!("{path}{OPENID_CONFIGURATION}"));
    let mut response = client
        .get(url.clone())
        .send()
        .await
        .map_err(|_| VerifyError::IdpUnavailable)?;
    if matches!(response.status(), StatusCode::NOT_FOUND | StatusCode::GONE) {
        url.set_path(&format!("{AUTHORIZATION_SERVER}{path}"));
        response = client
            .get(url)
            .send()
            .await
            .map_err(|_| VerifyError::IdpUnavailable)?;
    }
    let metadata: Metadata = http::json(response).await?;
    let configured = issuer.as_str();
    let discovered = metadata.issuer.as_str();
    if configured != discovered
        && configured.strip_suffix('/') != Some(discovered)
        && discovered.strip_suffix('/') != Some(configured)
    {
        return Err(VerifyError::DiscoveryIssuerMismatch);
    }
    if (introspection && metadata.introspection_endpoint.is_none())
        || (!introspection && metadata.jwks_uri.is_none())
        || [
            &metadata.jwks_uri,
            &metadata.introspection_endpoint,
            &metadata.authorization_endpoint,
            &metadata.token_endpoint,
            &metadata.end_session_endpoint,
        ]
        .into_iter()
        .flatten()
        .any(|url| !http::valid_url(url, issuer.scheme() == "http"))
    {
        return Err(VerifyError::InvalidMetadata);
    }
    Ok(metadata)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn late_failure_does_not_invalidate_newer_metadata() {
        let discovery = Discovery::new(REFRESH_INTERVAL);
        let metadata = || {
            Arc::new(Metadata {
                issuer: "https://idp.example".into(),
                jwks_uri: None,
                introspection_endpoint: None,
                authorization_endpoint: None,
                token_endpoint: None,
                end_session_endpoint: None,
                code_challenge_methods_supported: None,
            })
        };
        let old = metadata();
        discovery.store(Arc::clone(&old));
        let current = metadata();
        discovery.store(Arc::clone(&current));

        discovery.invalidate(&old);
        let entry = discovery.entry().expect("new discovery result");
        assert!(Instant::now() < entry.expires_at);

        discovery.invalidate(&current);
        let entry = discovery.entry().expect("invalidated result stays cached");
        assert!(Instant::now() >= entry.expires_at);
    }
}
