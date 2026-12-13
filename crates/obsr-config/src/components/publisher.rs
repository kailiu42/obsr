use std::{num::NonZeroU32, path::PathBuf};

use schemars::JsonSchema;
use serde::Deserialize;
use url::Url;

use crate::{
    Component, ComponentConfig, Validate, ValidationIssues,
    sections::{DatabaseConfig, LogConfig, ProbesConfig, RedisConfig, validate_http_endpoint},
};

/// Configuration for a publisher service.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct PublisherConfig {
    /// Process-wide logging settings.
    #[serde(default)]
    pub log: LogConfig,
    /// Health and metrics listener.
    #[serde(default)]
    pub probes: ProbesConfig,
    /// PostgreSQL settings.
    pub database: DatabaseConfig,
    /// Redis settings for daemon status reporting only. If omitted, this role
    /// does not appear in workerstatus's `<partition>` output.
    pub redis: Option<RedisConfig>,
    /// Repository publication settings.
    pub publisher: PublisherSettings,
}

impl ComponentConfig for PublisherConfig {
    const COMPONENT: Component = Component::Publisher;
}

impl Validate for PublisherConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        self.database.validate(issues);
        if let Some(redis) = &self.redis {
            redis.validate(issues);
        }
        validate_http_endpoint(
            &self.publisher.signer_endpoint,
            "publisher.signer_endpoint",
            issues,
        );
    }
}

/// Filesystem, repository tooling, and RPC settings for publication.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct PublisherSettings {
    /// Directory on the shared repostore volume.
    pub data_dir: PathBuf,
    /// Path to the `createrepo_c` executable.
    pub createrepo_c: PathBuf,
    /// Path to the `modifyrepo_c` executable.
    pub modifyrepo_c: PathBuf,
    /// Maximum number of concurrent repository publication operations.
    pub max_concurrency: NonZeroU32,
    /// Signer service address for repository metadata signing.
    pub signer_endpoint: Url,
}
