use std::{fmt, path::PathBuf, time::Duration};

use url::Url;

use crate::{ConfigError, http};

/// Caller-owned configuration for a single trusted OAuth issuer.
#[derive(Clone, Debug)]
pub struct VerifierConfig {
    /// Issuer whose authorization server metadata will be discovered.
    pub issuer: Url,
    /// At least one of these audiences must match any supplied audience claim.
    pub audiences: Vec<String>,
    /// Time tolerance for expiration, not-before and issued-at claims.
    pub clock_skew: Duration,
    /// Time for which downloaded signing keys are fresh.
    ///
    /// Also used for discovery metadata, with a minimum of 30 seconds and a maximum of 24 hours.
    pub jwks_cache_ttl: Duration,
    /// Opts in to a plaintext HTTP issuer and its plaintext endpoints.
    pub insecure_allow_http_issuer: bool,
    /// Optional PEM CA bundle to add to the system roots.
    pub ca_file: Option<PathBuf>,
    /// Enables RFC 7662 introspection of opaque tokens.
    pub introspection: Option<IntrospectionConfig>,
}

/// Credentials and positive cache lifetime for RFC 7662 token introspection.
#[derive(Clone)]
pub struct IntrospectionConfig {
    /// OAuth client identifier used with `client_secret_basic`.
    pub client_id: String,
    /// OAuth credential used with `client_secret_basic`.
    pub client_secret: String,
    /// Maximum cache lifetime for an active token; never extends its expiration.
    pub cache_ttl: Duration,
}

impl fmt::Debug for IntrospectionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntrospectionConfig")
            .field("client_id", &self.client_id)
            .field("cache_ttl", &self.cache_ttl)
            .finish_non_exhaustive()
    }
}

impl VerifierConfig {
    pub(crate) fn validate(&self, has_crypto_provider: bool) -> Result<(), ConfigError> {
        if !has_crypto_provider {
            return Err(ConfigError::CryptoProvider);
        }
        if !http::valid_url(&self.issuer, self.insecure_allow_http_issuer)
            || self.issuer.query().is_some()
        {
            return Err(ConfigError::Issuer);
        }
        if self.audiences.is_empty() || self.audiences.iter().any(String::is_empty) {
            return Err(ConfigError::Audiences);
        }
        if let Some(cfg) = &self.introspection
            && (cfg.client_id.is_empty() || cfg.client_secret.is_empty())
        {
            return Err(ConfigError::IntrospectionCredentials);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_initialization_without_a_crypto_provider() {
        let config = VerifierConfig {
            issuer: "https://idp.example.invalid".parse().expect("valid URL"),
            audiences: vec!["service".into()],
            clock_skew: Duration::ZERO,
            jwks_cache_ttl: Duration::from_secs(60),
            insecure_allow_http_issuer: false,
            ca_file: None,
            introspection: None,
        };
        assert!(matches!(
            config.validate(false),
            Err(ConfigError::CryptoProvider)
        ));
    }
}
