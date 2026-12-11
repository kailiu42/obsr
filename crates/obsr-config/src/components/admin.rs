use schemars::JsonSchema;
use serde::Deserialize;

use crate::{
    Component, ComponentConfig, Validate, ValidationIssues,
    sections::{DatabaseConfig, LogConfig},
};

/// Configuration for `obsr-admin migrate` and `obsr-admin fsck`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct AdminConfig {
    /// Process-wide logging settings.
    #[serde(default)]
    pub log: LogConfig,
    /// PostgreSQL settings.
    pub database: DatabaseConfig,
}

impl ComponentConfig for AdminConfig {
    const COMPONENT: Component = Component::Admin;
}

impl Validate for AdminConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        self.database.validate(issues);
    }
}
