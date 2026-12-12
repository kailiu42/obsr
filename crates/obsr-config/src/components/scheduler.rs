use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::path::PathBuf;

use schemars::JsonSchema;
use serde::Deserialize;

use crate::{
    Component, ComponentConfig, Validate, ValidationIssues,
    sections::{
        BUILDINFO_AUDIENCE, DatabaseConfig, Duration, LogConfig, ProbesConfig, RedisConfig,
        SIGNER_AUDIENCE, STORAGE_AUDIENCE, TokenReviewConfig, default_cache_ttl,
        validate_service_auth,
    },
};

/// Configuration for an architecture's scheduler service.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SchedulerConfig {
    /// Process-wide logging settings.
    #[serde(default)]
    pub log: LogConfig,
    /// Health and metrics listener.
    #[serde(default)]
    pub probes: ProbesConfig,
    /// PostgreSQL settings.
    pub database: DatabaseConfig,
    /// Redis-compatible service settings.
    pub redis: RedisConfig,
    /// Scheduler identity and cache settings.
    pub scheduler: SchedulerSettings,
}

impl ComponentConfig for SchedulerConfig {
    const COMPONENT: Component = Component::Scheduler;
}

impl Validate for SchedulerConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        self.database.validate(issues);
        self.redis.validate(issues);
        self.scheduler.validate(issues);
    }
}

/// Architecture and solver cache settings for a scheduler.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SchedulerSettings {
    /// Architecture this scheduler leads or stands by for.
    pub arch: String,
    /// Local directory for cached solver metadata.
    pub solv_cache_dir: PathBuf,
    /// On-demand `_buildinfo` RPC. Omit to disable the listener on this replica.
    pub buildinfo: Option<BuildInfoServerConfig>,
}

impl Validate for SchedulerSettings {
    fn validate(&self, issues: &mut ValidationIssues) {
        let Some(server) = &self.buildinfo else {
            return;
        };
        let auth = &server.service_auth;
        validate_service_auth(
            "scheduler.buildinfo.service_auth",
            &auth.audience,
            &auth.allowed_service_accounts,
            &auth.token_review,
            auth.cache_ttl,
            issues,
        );
        if matches!(auth.audience.as_str(), STORAGE_AUDIENCE | SIGNER_AUDIENCE) {
            issues.add(
                "scheduler.buildinfo.service_auth.audience",
                "must differ from the storage and signer audiences",
            );
        }
    }
}

/// Scheduler RPC for on-demand build information.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct BuildInfoServerConfig {
    /// Address for build information requests.
    pub listen: SocketAddr,
    /// Maximum simultaneous computations per replica (default 2).
    #[serde(default = "default_max_concurrency")]
    pub max_concurrency: NonZeroU32,
    /// Authentication for RPC callers.
    pub service_auth: BuildInfoAuthConfig,
}

const fn default_max_concurrency() -> NonZeroU32 {
    NonZeroU32::new(2).expect("two is nonzero")
}

/// Kubernetes identities allowed to request build information.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct BuildInfoAuthConfig {
    /// Caller token audience, distinct from the storage and signer audiences.
    #[serde(default = "default_audience")]
    #[schemars(length(min = 1), extend("not" = {"enum": [STORAGE_AUDIENCE, SIGNER_AUDIENCE]}))]
    pub audience: String,
    /// Allowed identities in `system:serviceaccount:<namespace>:<name>` form.
    #[schemars(length(min = 1))]
    pub allowed_service_accounts: Vec<String>,
    /// Kubernetes TokenReview endpoint and credentials.
    #[serde(default)]
    pub token_review: TokenReviewConfig,
    /// How long to cache a token review, up to 10m; 0s disables caching.
    #[serde(default = "default_cache_ttl")]
    pub cache_ttl: Duration,
}

fn default_audience() -> String {
    BUILDINFO_AUDIENCE.to_owned()
}
