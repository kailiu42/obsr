use schemars::JsonSchema;
use serde::Deserialize;
use url::Url;

use super::{has_password_parameter, public::has_userinfo};
use crate::{Secret, Validate, ValidationIssues};

/// Settings for the Redis-compatible service.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct RedisConfig {
    /// Redis URL without embedded credentials.
    pub url: Url,
    /// Optional Redis ACL username.
    pub username: Option<String>,
    /// Optional Redis password supplied separately from the URL.
    #[serde(rename = "password_file", alias = "password")]
    pub password: Option<Secret>,
}

impl Validate for RedisConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        if has_userinfo(&self.url) || has_password_parameter(&self.url) {
            issues.add(
                "redis.url",
                "must not contain credentials; use username and password_file",
            );
        }
    }
}
