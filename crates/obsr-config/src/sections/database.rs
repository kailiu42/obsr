use schemars::JsonSchema;
use serde::Deserialize;
use url::Url;

use super::{Duration, has_password_parameter};
use crate::{Secret, Validate, ValidationIssues};

/// PostgreSQL connection and pool settings.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct DatabaseConfig {
    /// PostgreSQL URL without a password.
    pub url: Url,
    /// Password supplied separately from the PostgreSQL URL.
    #[serde(rename = "password_file", alias = "password")]
    pub password: Option<Secret>,
    /// Maximum number of pool connections.
    pub max_connections: u32,
    /// Minimum number of pool connections.
    pub min_connections: u32,
    /// Maximum time to acquire a connection from the pool.
    pub acquire_timeout: Duration,
}

impl Validate for DatabaseConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        if self.url.password().is_some() || has_password_parameter(&self.url) {
            issues.add(
                "database.url",
                "must not contain a password; use password_file",
            );
        }
        if self.min_connections > self.max_connections {
            issues.add(
                "database.min_connections",
                "must not exceed max_connections",
            );
        }
    }
}
