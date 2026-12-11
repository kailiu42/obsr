use std::{num::NonZeroU32, path::PathBuf};

use schemars::JsonSchema;
use serde::Deserialize;
use url::Url;

use super::{Duration, has_password_parameter};
use crate::{Secret, Validate, ValidationIssues};

/// PostgreSQL TLS policy for connections configured by OBSR.
#[derive(Clone, Copy, Debug, Default, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DatabaseSslMode {
    /// Do not use TLS.
    Disable,
    /// Require encryption without verifying the server certificate.
    Require,
    /// Require TLS and validate the server certificate chain.
    VerifyCa,
    /// Require TLS and validate both the certificate chain and hostname.
    #[default]
    VerifyFull,
}

/// PostgreSQL connection and pool settings.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct DatabaseConfig {
    /// PostgreSQL URL without a password or TLS query parameters.
    pub url: Url,
    /// Password supplied separately from the PostgreSQL URL.
    #[serde(rename = "password_file", alias = "password")]
    pub password: Option<Secret>,
    /// TLS policy for the PostgreSQL connection.
    #[serde(default)]
    pub ssl_mode: DatabaseSslMode,
    /// PEM trust bundle for `verify-ca` or `verify-full`.
    pub ssl_root_cert_file: Option<PathBuf>,
    /// Maximum number of pool connections.
    #[serde(default = "default_max_connections")]
    pub max_connections: NonZeroU32,
    /// Minimum number of pool connections.
    #[serde(default)]
    pub min_connections: u32,
    /// Maximum time to acquire a connection from the pool.
    #[serde(default = "default_acquire_timeout")]
    pub acquire_timeout: Duration,
}

const fn default_max_connections() -> NonZeroU32 {
    NonZeroU32::new(10).expect("pool default is nonzero")
}

const fn default_acquire_timeout() -> Duration {
    Duration::from_secs(5)
}

impl Validate for DatabaseConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        if !matches!(self.url.scheme(), "postgres" | "postgresql") {
            issues.add("database.url", "must use the postgres or postgresql scheme");
        }
        if self.url.password().is_some() || has_password_parameter(&self.url) {
            issues.add(
                "database.url",
                "must not contain a password; use password_file",
            );
        }
        let tls_params = [
            "sslmode",
            "ssl-mode",
            "sslrootcert",
            "ssl-root-cert",
            "ssl-ca",
            "sslcert",
            "ssl-cert",
            "sslkey",
            "ssl-key",
            "sslnegotiation",
            "ssl-negotiation",
        ];
        if self
            .url
            .query_pairs()
            .any(|(key, _)| tls_params.iter().any(|name| key.eq_ignore_ascii_case(name)))
        {
            issues.add(
                "database.url",
                "must not contain TLS parameters; use ssl_mode and ssl_root_cert_file",
            );
        }
        if let Some(path) = &self.ssl_root_cert_file {
            if path.as_os_str().is_empty() {
                issues.add("database.ssl_root_cert_file", "must not be empty");
            } else if !matches!(
                self.ssl_mode,
                DatabaseSslMode::VerifyCa | DatabaseSslMode::VerifyFull
            ) {
                issues.add(
                    "database.ssl_root_cert_file",
                    "requires ssl_mode verify-ca or verify-full",
                );
            }
        }
        if self.min_connections > self.max_connections.get() {
            issues.add(
                "database.min_connections",
                "must not exceed max_connections",
            );
        }
    }
}
