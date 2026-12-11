use std::path::PathBuf;

use schemars::JsonSchema;
use serde::Deserialize;

use crate::{
    Component, ComponentConfig, Validate, ValidationIssues,
    sections::{DatabaseConfig, LogConfig, ProbesConfig, RedisConfig},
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
}
