use std::{
    net::SocketAddr,
    num::{NonZeroU32, NonZeroU64},
    path::PathBuf,
};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::storage::{default_max_object_bytes, default_reserve_free_bytes};
use crate::{
    Component, ComponentConfig, Validate, ValidationIssues,
    sections::{
        CapabilityPublicKeyConfig, DatabaseConfig, Duration, LogConfig, ProbesConfig,
        STORAGE_AUDIENCE, ServiceAuthConfig, names, validate_base_url, validate_capability_keys,
    },
};

/// Configuration for a Yocto cache storage shard.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct CachestoreConfig {
    /// Process-wide logging settings.
    #[serde(default)]
    pub log: LogConfig,
    /// Health and metrics listener.
    #[serde(default)]
    pub probes: ProbesConfig,
    /// PostgreSQL settings.
    pub database: DatabaseConfig,
    /// Cache shard settings.
    pub storage: CacheStorageConfig,
    /// Garbage collection schedule and retention.
    #[serde(default)]
    pub gc: CacheGcConfig,
}

impl ComponentConfig for CachestoreConfig {
    const COMPONENT: Component = Component::Cachestore;
}

impl Validate for CachestoreConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        self.database.validate(issues);
        self.storage.validate(issues);
        if self.gc.interval.as_std().is_zero() {
            issues.add("gc.interval", "must be greater than zero");
        }
    }
}

/// Routing, local filesystem, and authentication settings for a cache shard.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct CacheStorageConfig {
    /// Address for cache and BitBake service requests.
    pub listen: SocketAddr,
    /// Stable shard name used by storage routing and registration.
    #[schemars(pattern(names::DNS_LABEL_PATTERN))]
    pub shard: String,
    /// Root URL advertised to in-cluster callers.
    pub internal_url: Url,
    /// HTTPS base URL advertised to workers.
    pub external_url: Url,
    /// Whether this is the default cache shard.
    #[serde(default)]
    pub default_shard: bool,
    /// Directory on the shard's persistent volume.
    pub data_dir: PathBuf,
    /// Maximum size of a single object's body in bytes.
    #[serde(default = "default_max_object_bytes")]
    pub max_object_bytes: NonZeroU64,
    /// Number of bytes to keep free on the shard's volume.
    #[serde(default = "default_reserve_free_bytes")]
    pub reserve_free_bytes: u64,
    /// Worker capability verification keys; an empty list authorizes no workers.
    #[serde(default)]
    pub capability_keys: Vec<CapabilityPublicKeyConfig>,
    /// Identity verification settings for shared in-cluster readers.
    pub service_auth: ServiceAuthConfig,
    /// Read-only identities for plan and attribution artifacts; absent disables this access.
    pub artifact_read_auth: Option<ServiceAuthConfig>,
    /// Identity verification settings for download ingestion by fetch supervisors.
    pub fetch_auth: ServiceAuthConfig,
    /// Identity verification settings for planner routes; absent disables planner access.
    pub planner_auth: Option<ServiceAuthConfig>,
    /// Maximum planner hash-equivalence session lifetime; defaults to one hour.
    pub planner_bbserv_max_session: Option<Duration>,
    /// TLS settings when the cache listener terminates HTTPS directly.
    pub tls: Option<CachestoreTlsConfig>,
}

impl Validate for CacheStorageConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        if !names::is_dns_label(&self.shard) {
            issues.add("storage.shard", "must be a lowercase DNS label");
        }
        validate_base_url(
            &self.internal_url,
            "storage.internal_url",
            self.tls.is_some(),
            issues,
        );
        if self.internal_url.path() != "/" {
            issues.add("storage.internal_url", "must use the root path");
        }
        validate_base_url(&self.external_url, "storage.external_url", true, issues);
        validate_capability_keys(&self.capability_keys, "storage.capability_keys", issues);
        self.service_auth.validate("storage.service_auth", issues);
        self.fetch_auth.validate("storage.fetch_auth", issues);
        if let Some(reader) = &self.artifact_read_auth {
            reader.validate("storage.artifact_read_auth", issues);
            if reader.audience == self.fetch_auth.audience
                || self
                    .planner_auth
                    .as_ref()
                    .is_some_and(|planner| reader.audience == planner.audience)
            {
                issues.add(
                    "storage.artifact_read_auth.audience",
                    "must not match the fetch or planner audience",
                );
            }
            if [
                Some(&self.service_auth),
                Some(&self.fetch_auth),
                self.planner_auth.as_ref(),
            ]
            .into_iter()
            .flatten()
            .any(|auth| {
                reader
                    .allowed_service_accounts
                    .iter()
                    .any(|account| auth.allowed_service_accounts.contains(account))
            }) {
                issues.add(
                    "storage.artifact_read_auth.allowed_service_accounts",
                    "must not share identities with storage.service_auth, storage.fetch_auth, or storage.planner_auth",
                );
            }
        }
        if self.fetch_auth.audience == self.service_auth.audience
            || self.fetch_auth.audience == STORAGE_AUDIENCE
        {
            issues.add("storage.fetch_auth.audience", "must be dedicated to fetch");
        }
        if self
            .fetch_auth
            .allowed_service_accounts
            .iter()
            .any(|account| self.service_auth.allowed_service_accounts.contains(account))
        {
            issues.add(
                "storage.fetch_auth.allowed_service_accounts",
                "must not share identities with storage.service_auth",
            );
        }
        if let Some(planner) = &self.planner_auth {
            planner.validate("storage.planner_auth", issues);
            if planner.audience == STORAGE_AUDIENCE
                || planner.audience == self.service_auth.audience
                || planner.audience == self.fetch_auth.audience
            {
                issues.add(
                    "storage.planner_auth.audience",
                    "must be dedicated to planner",
                );
            }
            if planner
                .allowed_service_accounts
                .iter()
                .any(|account| self.fetch_auth.allowed_service_accounts.contains(account))
            {
                issues.add(
                    "storage.planner_auth.allowed_service_accounts",
                    "must not share identities with storage.fetch_auth",
                );
            }
        }
        if self
            .planner_bbserv_max_session
            .is_some_and(|duration| duration.as_std().is_zero())
        {
            issues.add(
                "storage.planner_bbserv_max_session",
                "must be greater than zero",
            );
        }
        if let Some(tls) = &self.tls {
            for (field, path) in [
                ("storage.tls.cert_file", &tls.cert_file),
                ("storage.tls.key_file", &tls.key_file),
            ] {
                if path.as_os_str().is_empty() {
                    issues.add(field, "must not be empty");
                }
            }
        }
    }
}

/// PEM identity used for HTTPS on the cache listener.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct CachestoreTlsConfig {
    /// Server certificate chain in PEM format.
    pub cert_file: PathBuf,
    /// Private key for the server certificate.
    pub key_file: PathBuf,
}

/// Schedule and retention for cache garbage collection.
#[derive(Clone, Copy, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct CacheGcConfig {
    /// Time between garbage collection passes.
    pub interval: Duration,
    /// Minimum idle time before an sstate object can be reclaimed.
    pub min_idle: Duration,
    /// Minimum idle time before unreferenced downloads can be deleted; unset disables deletion.
    pub download_retention: Option<Duration>,
    /// Grace period before unreferenced plans and attribution can be deleted.
    pub plan_grace: Duration,
    /// Minimum idle time before hash equivalence records can be deleted.
    ///
    /// Writable lookups refresh the local binding at most once per hour.
    /// Set this retention period well above one hour.
    pub hashequiv_retention: Duration,
    /// Maximum candidates per LRU batch, retained plans per page, or bindings per domain.
    pub batch: NonZeroU32,
}

impl Default for CacheGcConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(5 * 60),
            min_idle: Duration::from_secs(60 * 60),
            download_retention: None,
            plan_grace: Duration::from_secs(24 * 60 * 60),
            hashequiv_retention: Duration::from_secs(30 * 24 * 60 * 60),
            batch: NonZeroU32::new(1000).expect("GC batch size is nonzero"),
        }
    }
}
