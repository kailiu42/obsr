use std::{
    net::SocketAddr,
    num::{NonZeroU32, NonZeroU64},
    path::{self, Path, PathBuf},
};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::PesignPolicy;
use crate::{
    Component, ComponentConfig, Validate, ValidationIssues,
    sections::{
        CapabilityPublicKeyConfig, DatabaseConfig, Duration, LogConfig, ProbesConfig, RedisConfig,
        SOURCE_RUNNER_AUDIENCE, STORAGE_AUDIENCE, ServiceAuthConfig, SourceServicePolicy, names,
        validate_base_url, validate_capability_keys, validate_http_endpoint,
    },
};

/// Configuration for a source storage shard.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SrcstoreConfig {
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
    /// Source shard settings.
    pub storage: StorageConfig,
    /// Limits for materializing source layers.
    #[serde(default)]
    pub layers: LayerLimitsConfig,
    /// Source service policy. Download egress is denied unless explicitly configured.
    #[serde(default)]
    pub source_service: SourceServicePolicy,
    /// Limits for synchronizing sources from SCM.
    #[serde(default)]
    pub scmsync: ScmsyncConfig,
}

impl ComponentConfig for SrcstoreConfig {
    const COMPONENT: Component = Component::Srcstore;
}

impl Validate for SrcstoreConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        self.database.validate(issues);
        if let Some(redis) = &self.redis {
            redis.validate(issues);
        }
        self.storage.validate(issues);
        self.source_service.validate(issues);
    }
}

/// Limits for materializing a source layer.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct LayerLimitsConfig {
    /// Maximum number of files in a layer.
    pub max_files: NonZeroU64,
    /// Maximum combined size of a layer's files in bytes.
    pub max_total_bytes: NonZeroU64,
    /// Maximum size of a single layer file in bytes.
    pub max_file_bytes: NonZeroU64,
}

impl Default for LayerLimitsConfig {
    fn default() -> Self {
        Self {
            max_files: NonZeroU64::new(100_000).expect("layer file count limit is nonzero"),
            max_total_bytes: NonZeroU64::new(2 * 1024 * 1024 * 1024).expect("2 GiB is nonzero"),
            max_file_bytes: NonZeroU64::new(128 * 1024 * 1024).expect("128 MiB is nonzero"),
        }
    }
}

/// Limits for synchronizing sources from SCM.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct ScmsyncConfig {
    /// Maximum number of packages in a project SCM sync.
    pub max_packages: NonZeroU32,
}

impl Default for ScmsyncConfig {
    fn default() -> Self {
        Self {
            max_packages: NonZeroU32::new(20_000).expect("package limit is nonzero"),
        }
    }
}

/// Configuration for a repository storage shard.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct RepostoreConfig {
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
    /// Repository shard settings.
    pub storage: StorageConfig,
    /// Signer service address for artifact signing.
    pub signer_endpoint: Url,
    /// Cachestore connection for importing Yocto results.
    pub plan_cache: Option<RepostorePlanCacheConfig>,
    /// Allowlist for processing pesign signing inputs.
    #[serde(default)]
    pub pesign: PesignPolicy,
    /// Local evidence archive for isolated test builds. Omitted by default.
    pub evidence: Option<RepostoreEvidenceConfig>,
}

impl ComponentConfig for RepostoreConfig {
    const COMPONENT: Component = Component::Repostore;
}

impl Validate for RepostoreConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        self.database.validate(issues);
        if let Some(redis) = &self.redis {
            redis.validate(issues);
        }
        if self.storage.planner_auth.is_some() {
            issues.add("storage.planner_auth", "is only supported by srcstore");
        }
        self.storage.validate(issues);
        validate_http_endpoint(&self.signer_endpoint, "signer_endpoint", issues);
        if let Some(cache) = &self.plan_cache {
            cache.validate_connection("plan_cache.endpoint", "plan_cache.ca_file", issues);
        }
        if let Some(evidence) = &self.evidence {
            evidence.validate_root(&self.storage.data_dir, issues);
        }
    }
}

/// Trusted endpoint and TLS roots for repository reads of installed plans.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct RepostorePlanCacheConfig {
    /// Dedicated cachestore HTTPS origin.
    pub endpoint: Url,
    /// Cache CA bundle in PEM format; defaults to the platform trust roots.
    pub ca_file: Option<PathBuf>,
}

impl RepostorePlanCacheConfig {
    pub(super) fn validate_connection(
        &self,
        endpoint_field: &str,
        ca_field: &str,
        issues: &mut ValidationIssues,
    ) {
        validate_base_url(&self.endpoint, endpoint_field, true, issues);
        if self.endpoint.path() != "/" {
            issues.add(endpoint_field, "must use the root path");
        }
        if self
            .ca_file
            .as_ref()
            .is_some_and(|path| !path.is_absolute())
        {
            issues.add(ca_field, "must be an absolute path");
        }
    }
}

/// Settings for retaining evidence from accepted repository uploads in test deployments.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct RepostoreEvidenceConfig {
    /// Exclusive absolute directory outside the shard volume, with an existing parent.
    pub root: PathBuf,
    /// Maximum logical archive size in bytes, including manifests and pending captures.
    pub max_bytes: NonZeroU64,
}

impl RepostoreEvidenceConfig {
    fn validate_root(&self, data_dir: &Path, issues: &mut ValidationIssues) {
        let root = &self.root;
        // Path::components normalizes away interior `.` segments.
        if !root.is_absolute()
            || root.parent().is_none()
            || root
                .as_os_str()
                .as_encoded_bytes()
                .split(|&byte| byte.is_ascii() && path::is_separator(char::from(byte)))
                .any(|segment| matches!(segment, b"." | b".."))
        {
            issues.add(
                "evidence.root",
                "must be an absolute directory other than the filesystem root, without '.' or '..' components",
            );
        } else if data_dir.is_absolute()
            && !data_dir
                .components()
                .any(|part| part == path::Component::ParentDir)
            && (root.starts_with(data_dir) || data_dir.starts_with(root))
        {
            issues.add("evidence.root", "must not overlap storage.data_dir");
        }
    }
}

/// Routing, local filesystem, and authentication settings for a storage shard.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct StorageConfig {
    /// Address for storage requests.
    pub listen: SocketAddr,
    /// Stable shard name used by storage routing and registration.
    #[schemars(pattern(names::DNS_LABEL_PATTERN))]
    pub shard: String,
    /// Base URL advertised to in-cluster callers.
    pub internal_url: Url,
    /// Gateway base URL advertised to workers.
    pub external_url: Url,
    /// Whether this is the default shard for its storage kind.
    #[serde(default)]
    pub default_shard: bool,
    /// Directory on the shard's persistent volume.
    pub data_dir: PathBuf,
    /// Time that unreferenced objects remain eligible for recovery before GC.
    #[serde(default = "min_gc_grace")]
    pub gc_grace: Duration,
    /// Maximum size of a single object in bytes.
    #[serde(default = "default_max_object_bytes")]
    pub max_object_bytes: NonZeroU64,
    /// Number of bytes to keep free on the shard's volume.
    #[serde(default = "default_reserve_free_bytes")]
    pub reserve_free_bytes: u64,
    /// Worker capability verification keys; an empty list authorizes no workers.
    #[serde(default)]
    pub capability_keys: Vec<CapabilityPublicKeyConfig>,
    /// Identity verification settings for in-cluster callers.
    pub service_auth: ServiceAuthConfig,
    /// Identity verification settings for planner layer reads, supported only by srcstore.
    pub planner_auth: Option<ServiceAuthConfig>,
}

impl Validate for StorageConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        if !names::is_dns_label(&self.shard) {
            issues.add("storage.shard", "must be a lowercase DNS label");
        }
        validate_base_url(&self.internal_url, "storage.internal_url", false, issues);
        validate_base_url(&self.external_url, "storage.external_url", false, issues);
        if self.gc_grace < min_gc_grace() {
            issues.add("storage.gc_grace", "must be at least 24h");
        }
        validate_capability_keys(&self.capability_keys, "storage.capability_keys", issues);
        self.service_auth.validate("storage.service_auth", issues);
        if let Some(planner) = &self.planner_auth {
            planner.validate("storage.planner_auth", issues);
            if planner.audience == STORAGE_AUDIENCE
                || planner.audience == self.service_auth.audience
                || planner.audience == SOURCE_RUNNER_AUDIENCE
            {
                issues.add(
                    "storage.planner_auth.audience",
                    "must be dedicated to planner",
                );
            }
            if planner
                .allowed_service_accounts
                .iter()
                .any(|account| self.service_auth.allowed_service_accounts.contains(account))
            {
                issues.add(
                    "storage.planner_auth.allowed_service_accounts",
                    "must not share identities with storage.service_auth",
                );
            }
        }
    }
}

fn min_gc_grace() -> Duration {
    Duration::from_secs(24 * 60 * 60)
}

pub(super) const fn default_max_object_bytes() -> NonZeroU64 {
    NonZeroU64::new(64 * 1024 * 1024 * 1024).expect("64 GiB is nonzero")
}

pub(super) const fn default_reserve_free_bytes() -> u64 {
    1024 * 1024 * 1024
}
