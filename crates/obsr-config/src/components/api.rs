use std::net::{Ipv4Addr, SocketAddr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    Component, ComponentConfig, Validate, ValidationIssues,
    sections::{ApiOidcConfig, DatabaseConfig, LogConfig, ProbesConfig, PublicConfig, RedisConfig},
};

/// Configuration for the API server and its background tasks.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ApiConfig {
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
    /// Public API and Web UI addresses.
    pub public: PublicConfig,
    /// API listener settings.
    #[serde(default)]
    pub api: ApiSettings,
    /// Authentication and identity settings.
    pub oidc: ApiOidcConfig,
}

impl ComponentConfig for ApiConfig {
    const COMPONENT: Component = Component::Api;
}

impl Validate for ApiConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        self.database.validate(issues);
        self.redis.validate(issues);
        self.public.validate(issues);
        self.oidc.validate(issues);
    }
}

/// API server listener settings.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ApiSettings {
    /// Address for the API listener.
    #[serde(default = "listen")]
    pub listen: SocketAddr,
}

impl Default for ApiSettings {
    fn default() -> Self {
        Self { listen: listen() }
    }
}

fn listen() -> SocketAddr {
    (Ipv4Addr::UNSPECIFIED, 8080).into()
}
