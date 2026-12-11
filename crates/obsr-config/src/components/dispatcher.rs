use std::net::SocketAddr;

use schemars::JsonSchema;
use serde::Deserialize;

use crate::{
    Component, ComponentConfig, Validate, ValidationIssues,
    sections::{
        DatabaseConfig, DispatcherOidcConfig, Duration, LogConfig, ProbesConfig, RedisConfig,
    },
};

/// Configuration for a dispatcher service.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct DispatcherConfig {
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
    /// Worker authentication settings.
    pub oidc: DispatcherOidcConfig,
    /// Worker connection settings.
    pub dispatcher: DispatcherSettings,
}

impl ComponentConfig for DispatcherConfig {
    const COMPONENT: Component = Component::Dispatcher;
}

impl Validate for DispatcherConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        self.database.validate(issues);
        self.redis.validate(issues);
        self.oidc.validate(issues);
    }
}

/// Connection settings for dispatcher clients.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct DispatcherSettings {
    /// Address for worker connections.
    pub listen: SocketAddr,
    /// Interval between transport keepalives.
    #[serde(default = "keepalive_interval")]
    pub keepalive_interval: Duration,
    /// Maximum age of a worker connection.
    #[serde(default = "max_connection_age")]
    pub max_connection_age: Duration,
    /// Lifetime of a worker heartbeat.
    #[serde(default = "heartbeat_ttl")]
    pub heartbeat_ttl: Duration,
}

fn keepalive_interval() -> Duration {
    Duration::from_secs(30)
}

fn max_connection_age() -> Duration {
    Duration::from_secs(45 * 60)
}

fn heartbeat_ttl() -> Duration {
    Duration::from_secs(45)
}
