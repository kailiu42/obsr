//! OpenID Connect login and OAuth bearer token verification for a single trusted issuer.

mod config;
mod discovery;
mod error;
mod http;
mod introspection;
mod jwks;
mod jwt;
mod rp;
mod token;

use std::{fmt, sync::Arc};

use jsonwebtoken::crypto::CryptoProvider;
use reqwest::Client;
use url::Url;

use discovery::{Discovery, Metadata};
use introspection::Introspection;
use jwks::Keys;
use jwt::Jws;

pub use config::{IntrospectionConfig, VerifierConfig};
pub use error::{ConfigError, VerifyError};
pub use rp::{
    AuthorizationRequest, IdToken, RefreshResponse, RelyingParty, RelyingPartyConfig, RpError,
    TokenSet,
};
pub use token::{TokenSource, VerifiedToken};

/// Verifies JWTs and, if configured, opaque bearer tokens from one issuer.
pub struct Verifier {
    client: Client,
    issuer: Url,
    discovery: Discovery,
    keys: Keys,
    audiences: Vec<String>,
    clock_skew: std::time::Duration,
    introspection: Option<Introspection>,
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier").finish_non_exhaustive()
    }
}

impl Verifier {
    /// Creates a verifier without making any network requests.
    ///
    /// # Errors
    ///
    /// Returns an error if the configuration, TLS roots or JWT crypto provider is invalid.
    pub fn new(config: VerifierConfig) -> Result<Self, ConfigError> {
        let crypto = CryptoProvider::try_get_default();
        config.validate(crypto.is_some())?;
        let client = http::client(&config)?;
        Ok(Self {
            client,
            issuer: config.issuer,
            discovery: Discovery::new(config.jwks_cache_ttl),
            keys: Keys::new(config.jwks_cache_ttl),
            audiences: config.audiences,
            clock_skew: config.clock_skew,
            introspection: config.introspection.map(Introspection::new),
        })
    }

    /// Returns the issuer identifier exactly as published by successful discovery.
    ///
    /// # Errors
    ///
    /// Returns an error if the provider is unreachable or supplies invalid metadata.
    pub async fn discovered_issuer(&self) -> Result<String, VerifyError> {
        Ok(self.metadata().await?.issuer.clone())
    }

    /// Returns the last discovered issuer identifier without triggering a refresh.
    pub fn cached_issuer(&self) -> Option<String> {
        self.discovery
            .cached()
            .map(|metadata| metadata.issuer.clone())
    }

    /// Authenticates a bearer token and returns the verified identity and claims.
    ///
    /// # Errors
    ///
    /// Returns an error if the token is invalid or the required issuer service is unavailable.
    pub async fn verify(&self, token: &str) -> Result<VerifiedToken, VerifyError> {
        let (source, result) = match Jws::parse(token) {
            Ok(None) => ("introspection", self.verify_opaque(token).await),
            Ok(Some(jws)) => ("jwt", self.verify_jws(jws).await),
            Err(error) => ("jwt", Err(error)),
        };
        let label = match &result {
            Ok(_) => "success",
            Err(error) if error.is_unavailable() => "unavailable",
            Err(_) => "rejected",
        };
        metrics::counter!("obsr_oidc_verify_total", "source" => source, "result" => label)
            .increment(1);
        result
    }

    async fn metadata(&self) -> Result<Arc<Metadata>, VerifyError> {
        self.discovery
            .get(&self.client, &self.issuer, self.introspection.is_some())
            .await
    }

    async fn verify_jws(&self, jws: Jws<'_>) -> Result<VerifiedToken, VerifyError> {
        let metadata = self.metadata().await?;
        let claims = self.verify_jws_claims(jws, &metadata).await?;
        VerifiedToken::from_claims(
            claims,
            &metadata.issuer,
            &self.audiences,
            self.clock_skew,
            TokenSource::Jwt,
        )
    }

    async fn verify_jws_claims(
        &self,
        jws: Jws<'_>,
        metadata: &Arc<Metadata>,
    ) -> Result<serde_json::Value, VerifyError> {
        let key = self
            .keys
            .key(&jws.kid, jws.algorithm, || async {
                let uri = metadata
                    .jwks_uri
                    .as_ref()
                    .ok_or(VerifyError::InvalidMetadata)?;
                let result = jwks::fetch(&self.client, uri).await;
                if result.is_err() {
                    self.discovery.invalidate(metadata);
                }
                result
            })
            .await?;
        jws.verify(&key)
    }

    async fn verify_opaque(&self, token: &str) -> Result<VerifiedToken, VerifyError> {
        let introspection = self
            .introspection
            .as_ref()
            .ok_or(VerifyError::IntrospectionDisabled)?;
        introspection.verify(self, token).await
    }
}
