use std::{net::SocketAddr, path::PathBuf};

use schemars::JsonSchema;
use serde::Deserialize;
use url::Url;

use crate::{
    Component, ComponentConfig, Validate, ValidationIssues,
    sections::{DatabaseConfig, Duration, LogConfig, ProbesConfig, validate_http_endpoint},
};

/// Configuration for a source storage shard.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SrcstoreConfig {
    /// Process-wide logging settings.
    #[serde(default)]
    pub log: LogConfig,
    /// Health and metrics listener.
    #[serde(default)]
    pub probes: ProbesConfig,
    /// PostgreSQL settings.
    pub database: DatabaseConfig,
    /// Source shard settings.
    pub storage: StorageConfig,
}

impl ComponentConfig for SrcstoreConfig {
    const COMPONENT: Component = Component::Srcstore;
}

impl Validate for SrcstoreConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        self.database.validate(issues);
        self.storage.validate(issues);
    }
}

/// Configuration for a repository storage shard.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct RepostoreConfig {
    /// Process-wide logging settings.
    #[serde(default)]
    pub log: LogConfig,
    /// Health and metrics listener.
    #[serde(default)]
    pub probes: ProbesConfig,
    /// PostgreSQL settings.
    pub database: DatabaseConfig,
    /// Repository shard settings.
    pub storage: StorageConfig,
    /// Signer service address for artifact signing.
    pub signer_endpoint: Url,
}

impl ComponentConfig for RepostoreConfig {
    const COMPONENT: Component = Component::Repostore;
}

impl Validate for RepostoreConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        self.database.validate(issues);
        self.storage.validate(issues);
        validate_http_endpoint(&self.signer_endpoint, "signer_endpoint", issues);
    }
}

/// Bind address and local filesystem settings for a storage shard.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct StorageConfig {
    /// Address for storage requests.
    pub listen: SocketAddr,
    /// Shard identifier used by storage routing.
    pub shard: u32,
    /// Directory on the shard's persistent volume.
    pub data_dir: PathBuf,
    /// Time that unreferenced objects remain eligible for recovery before GC.
    #[serde(default = "min_gc_grace")]
    pub gc_grace: Duration,
}

impl Validate for StorageConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        if self.gc_grace < min_gc_grace() {
            issues.add("storage.gc_grace", "must be at least 24h");
        }
    }
}

fn min_gc_grace() -> Duration {
    Duration::from_secs(24 * 60 * 60)
}
