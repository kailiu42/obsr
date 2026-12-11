use std::net::SocketAddr;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer};

use crate::{
    Component, ComponentConfig, Secret, Validate, ValidationIssues,
    sections::{DatabaseConfig, Duration, LogConfig, ProbesConfig},
};

/// Configuration for a signer service.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SignerConfig {
    /// Process-wide logging settings.
    #[serde(default)]
    pub log: LogConfig,
    /// Health and metrics listener.
    #[serde(default)]
    pub probes: ProbesConfig,
    /// PostgreSQL settings.
    pub database: DatabaseConfig,
    /// RPC and key handling settings.
    pub signer: SignerSettings,
}

impl ComponentConfig for SignerConfig {
    const COMPONENT: Component = Component::Signer;
}

impl Validate for SignerConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        self.database.validate(issues);
    }
}

/// RPC and key handling settings for a signer.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SignerSettings {
    /// Address for signing requests.
    pub listen: SocketAddr,
    /// Backend for accessing project signing keys.
    pub key_backend: KeyBackend,
    /// Maximum number of concurrent signing operations.
    pub max_concurrency: u32,
    /// Lifetime of cached project signing keys.
    pub key_cache_ttl: Duration,
}

/// Backend for unwrapping or using project signing keys.
#[derive(Debug, JsonSchema)]
#[schemars(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[non_exhaustive]
pub enum KeyBackend {
    /// Decrypt project signing keys with a local key encryption key.
    Envelope {
        /// Key encryption key, encoded as text by the operator.
        #[schemars(rename = "kek_file")]
        kek: Secret,
    },
}

impl<'de> Deserialize<'de> for KeyBackend {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum BackendType {
            Envelope,
        }

        // Deserializing a struct avoids Serde's internally tagged enum buffering,
        // which would discard the origin needed to resolve the Secret.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Backend {
            #[serde(rename = "type")]
            kind: BackendType,
            #[serde(rename = "kek_file", alias = "kek")]
            kek: Secret,
        }

        let backend = Backend::deserialize(deserializer)?;
        match backend.kind {
            BackendType::Envelope => Ok(Self::Envelope { kek: backend.kek }),
        }
    }
}
