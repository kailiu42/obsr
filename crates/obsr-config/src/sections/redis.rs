use std::{fmt, path::PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, de};
use url::Url;

use super::public::has_userinfo;
use crate::{Secret, Validate, ValidationIssues};

/// Settings for the Redis-compatible service.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct RedisConfig {
    /// Redis or Valkey URL with a host and optional database index, without credentials or options.
    #[serde(deserialize_with = "deserialize_url")]
    pub url: Url,
    /// Optional Redis ACL username; requires a password when set.
    pub username: Option<String>,
    /// Optional Redis password supplied separately from the URL.
    #[serde(rename = "password_file", alias = "password")]
    pub password: Option<Secret>,
    /// PEM CA bundle for a `rediss` or `valkeys` connection.
    pub tls_ca_cert_file: Option<PathBuf>,
}

impl Validate for RedisConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        let tls = matches!(self.url.scheme(), "rediss" | "valkeys");
        if !(tls || matches!(self.url.scheme(), "redis" | "valkey")) || !self.url.has_host() {
            issues.add(
                "redis.url",
                "must use redis, rediss, valkey, or valkeys with a host",
            );
        }
        if has_userinfo(&self.url) {
            issues.add(
                "redis.url",
                "must not contain credentials; use username and password_file",
            );
        }
        if self.url.query().is_some() || self.url.fragment().is_some() {
            issues.add("redis.url", "must not contain a query or fragment");
        }
        if !has_valid_database_path(self.url.path()) {
            issues.add(
                "redis.url",
                "path must be empty or contain one nonnegative database index",
            );
        }
        if let Some(username) = &self.username {
            if username.is_empty() {
                issues.add("redis.username", "must not be empty");
            } else if self.password.is_none() {
                issues.add("redis.username", "requires a password; use password_file");
            }
        }
        if let Some(path) = &self.tls_ca_cert_file {
            if path.as_os_str().is_empty() {
                issues.add("redis.tls_ca_cert_file", "must not be empty");
            } else if !tls {
                issues.add("redis.tls_ca_cert_file", "requires a rediss or valkeys URL");
            }
        }
    }
}

fn has_valid_database_path(path: &str) -> bool {
    // redis-rs parses the database index as i64.
    matches!(path, "" | "/")
        || path.strip_prefix('/').is_some_and(|index| {
            index.as_bytes().first().is_some_and(u8::is_ascii_digit) && index.parse::<i64>().is_ok()
        })
}

fn deserialize_url<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Url, D::Error> {
    struct RedisUrlVisitor;

    impl de::Visitor<'_> for RedisUrlVisitor {
        type Value = Url;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a Redis or Valkey URL")
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<Url, E> {
            let (scheme, rest) = value
                .split_once("://")
                .ok_or_else(|| E::custom("expected a URL with a scheme and authority"))?;
            let url = Url::parse(value).map_err(|_| E::custom("invalid URL"))?;
            let (authority, suffix) =
                rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
            let path = suffix.split(['?', '#']).next().unwrap_or_default();
            // Enforce the input contract before URL normalization can hide invalid syntax.
            if scheme != url.scheme()
                || (authority.contains('@') && !has_userinfo(&url))
                || path != url.path()
            {
                return Err(E::custom("invalid Redis URL syntax"));
            }
            Ok(url)
        }
    }

    deserializer.deserialize_str(RedisUrlVisitor)
}
