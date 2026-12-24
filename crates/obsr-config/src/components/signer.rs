use std::net::SocketAddr;
use std::num::NonZeroU32;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer};

use super::PesignPolicy;
use crate::{
    Component, ComponentConfig, PrivateFileSecret, Validate, ValidationIssues,
    sections::{
        DatabaseConfig, Duration, LogConfig, ProbesConfig, RedisConfig, SIGNER_AUDIENCE,
        STORAGE_AUDIENCE, TokenReviewConfig, default_cache_ttl, is_service_account,
        validate_service_accounts, validate_service_auth,
    },
};

/// Configuration for a signer service.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SignerConfig {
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
    /// RPC and key handling settings.
    pub signer: SignerSettings,
}

impl ComponentConfig for SignerConfig {
    const COMPONENT: Component = Component::Signer;
}

impl Validate for SignerConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        self.database.validate(issues);
        if let Some(redis) = &self.redis {
            redis.validate(issues);
        }
        self.signer.validate(issues);
    }
}

/// RPC and key handling settings for a signer.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SignerSettings {
    /// Address for signing requests.
    pub listen: SocketAddr,
    /// Backend for accessing project signing keys.
    pub key_backend: KeyBackend,
    /// Maximum number of concurrent signing operations.
    pub max_concurrency: NonZeroU32,
    /// Lifetime of cached project signing keys, from 1s through 1h.
    pub key_cache_ttl: Duration,
    /// Caller authentication and signing permissions.
    pub service_auth: SignerAuthConfig,
    /// Allowlist for authorizing pesign signing requests.
    #[serde(default)]
    pub pesign: PesignPolicy,
    /// Accounts allowed to call `CreateKey`, `ExtendKey`, and `DeleteKey`, separate from signing callers.
    /// An empty list denies all three RPCs. Both lists share the audience and TokenReview settings.
    #[serde(default)]
    pub key_admin_service_accounts: Vec<String>,
}

impl Validate for SignerSettings {
    fn validate(&self, issues: &mut ValidationIssues) {
        let auth = &self.service_auth;
        validate_service_auth(
            "signer.service_auth",
            &auth.audience,
            &auth.allowed_service_accounts,
            &auth.token_review,
            auth.cache_ttl,
            issues,
        );
        if auth.audience == STORAGE_AUDIENCE {
            issues.add(
                "signer.service_auth.audience",
                "must differ from the storage audience",
            );
        }
        let admins = &self.key_admin_service_accounts;
        validate_service_accounts("signer.key_admin_service_accounts", admins, issues);
        let pesign_account_path = "signer.service_auth.pesign_service_account";
        if let Some(account) = &auth.pesign_service_account {
            if !is_service_account(account) {
                issues.add(
                    pesign_account_path,
                    "must be system:serviceaccount:<namespace>:<name> with a DNS label namespace and DNS subdomain name",
                );
            } else if admins.contains(account) {
                issues.add(
                    pesign_account_path,
                    "must not also appear in signer.key_admin_service_accounts",
                );
            }
        } else if self.pesign.is_enabled() {
            issues.add(
                pesign_account_path,
                "is required when pesign packages are allowed",
            );
        }
        for (index, account) in admins.iter().enumerate() {
            if auth.allowed_service_accounts.contains(account) {
                issues.add(
                    format!("signer.key_admin_service_accounts[{index}]"),
                    "must not also appear in signer.service_auth.allowed_service_accounts",
                );
            }
        }
        if !(Duration::from_secs(1)..=Duration::from_secs(3600)).contains(&self.key_cache_ttl) {
            issues.add("signer.key_cache_ttl", "must be between 1s and 1h");
        }
    }
}

/// Authenticate caller identities, then authorize each RPC separately.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SignerAuthConfig {
    /// Audience expected in caller tokens, distinct from the storage audience.
    #[serde(default = "default_audience")]
    #[schemars(length(min = 1), extend("not" = {"const": STORAGE_AUDIENCE}))]
    pub audience: String,
    /// Accounts allowed to call `PrepareSignature` and `SignDigest`, in
    /// `system:serviceaccount:<namespace>:<name>` form.
    #[schemars(length(min = 1))]
    pub allowed_service_accounts: Vec<String>,
    /// Exact repostore ServiceAccount subject allowed to call pesign RPCs.
    pub pesign_service_account: Option<String>,
    /// Kubernetes TokenReview endpoint and credentials.
    #[serde(default)]
    pub token_review: TokenReviewConfig,
    /// How long to cache a token review, up to 10m; 0s disables caching.
    #[serde(default = "default_cache_ttl")]
    pub cache_ttl: Duration,
}

fn default_audience() -> String {
    SIGNER_AUDIENCE.to_owned()
}

/// Backend for unwrapping or using project signing keys.
/// Only `envelope` is supported; plaintext private key files are not accepted.
#[derive(Debug, JsonSchema)]
#[schemars(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[non_exhaustive]
pub enum KeyBackend {
    /// Decrypt project signing keys with a local key encryption key.
    Envelope {
        /// Path to the text-encoded key encryption key. The file must grant no
        /// permissions to other users.
        #[schemars(rename = "kek_file")]
        kek: PrivateFileSecret,
    },
}

impl<'de> Deserialize<'de> for KeyBackend {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum BackendType {
            Envelope,
        }

        // Deserializing a struct avoids Serde's internally tagged enum buffering,
        // which would discard the origin needed to resolve the Secret.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Backend {
            #[serde(rename = "type")]
            kind: BackendType,
            #[serde(rename = "kek_file", alias = "kek")]
            kek: PrivateFileSecret,
        }

        let backend = Backend::deserialize(deserializer)?;
        match backend.kind {
            BackendType::Envelope => Ok(Self::Envelope { kek: backend.kek }),
        }
    }
}
