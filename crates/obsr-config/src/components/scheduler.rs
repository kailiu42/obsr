use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::path::PathBuf;

use obsr_model::scm::CommitSha;
use obsr_model::types::{ProjectName, Prp, Sha256};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, de::Error as _};
use url::Url;

use crate::{
    Component, ComponentConfig, Validate, ValidationIssues,
    sections::{
        BUILDINFO_AUDIENCE, DatabaseConfig, Duration, LogConfig, ProbesConfig, RedisConfig,
        SIGNER_AUDIENCE, STORAGE_AUDIENCE, TokenReviewConfig, default_cache_ttl, validate_base_url,
        validate_service_auth,
    },
};

/// Configuration for an architecture's scheduler service.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SchedulerConfig {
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
    /// Scheduler identity and cache settings.
    pub scheduler: SchedulerSettings,
}

impl ComponentConfig for SchedulerConfig {
    const COMPONENT: Component = Component::Scheduler;
}

impl Validate for SchedulerConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        self.database.validate(issues);
        self.redis.validate(issues);
        self.scheduler.validate(issues);
    }
}

/// Architecture and solver cache settings for a scheduler.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SchedulerSettings {
    /// Architecture this scheduler leads or stands by for.
    pub arch: String,
    /// Local directory for cached solver metadata.
    pub solv_cache_dir: PathBuf,
    /// On-demand `_buildinfo` RPC. Omit to disable the listener on this replica.
    pub buildinfo: Option<BuildInfoServerConfig>,
    /// Yocto scheduling and plan retrieval. Omit to disable.
    pub yocto: Option<SchedulerYoctoConfig>,
}

impl Validate for SchedulerSettings {
    fn validate(&self, issues: &mut ValidationIssues) {
        if let Some(yocto) = &self.yocto {
            yocto.validate(issues);
        }
        let Some(server) = &self.buildinfo else {
            return;
        };
        let auth = &server.service_auth;
        validate_service_auth(
            "scheduler.buildinfo.service_auth",
            &auth.audience,
            &auth.allowed_service_accounts,
            &auth.token_review,
            auth.cache_ttl,
            issues,
        );
        if matches!(auth.audience.as_str(), STORAGE_AUDIENCE | SIGNER_AUDIENCE) {
            issues.add(
                "scheduler.buildinfo.service_auth.audience",
                "must differ from the storage and signer audiences",
            );
        }
    }
}

/// Cachestore and executor settings for Yocto scheduling.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SchedulerYoctoConfig {
    /// Dedicated cachestore HTTPS origin.
    pub endpoint: Url,
    /// Cache CA bundle in PEM format; defaults to the platform trust roots.
    pub ca_file: Option<PathBuf>,
    /// Projected service token file; defaults to the scheduler's storage credential.
    pub token_file: Option<PathBuf>,
    /// Trusted Kirkstone executor and OE-Core source snapshot.
    pub kirkstone: YoctoExecutorConfig,
    /// Trusted Scarthgap executor and OE-Core source snapshot.
    pub scarthgap: YoctoExecutorConfig,
    /// Default AUTOREV polling interval in seconds; 0 disables polling.
    #[serde(default = "default_autorev_interval_secs")]
    pub autorev_interval_secs: u64,
    /// Per-repository interval in seconds, keyed by project/repository; 0 disables polling.
    #[serde(default)]
    #[schemars(with = "BTreeMap<String, u64>")]
    pub autorev_overrides: BTreeMap<Prp, u64>,
    /// Precise scheduling limits for opted-in project/repository pairs.
    #[serde(default)]
    #[schemars(with = "BTreeMap<String, PreciseOverrideConfig>")]
    pub precise_overrides: BTreeMap<Prp, PreciseOverrideConfig>,
    /// Maximum number of batch waves before a context is considered nonconvergent.
    #[serde(default = "default_batch_rounds")]
    #[schemars(range(min = 1))]
    pub max_batch_rounds: u32,
    /// Maximum number of independent download lookups in flight per check.
    #[serde(default = "default_download_probe_concurrency")]
    #[schemars(range(min = 1))]
    pub download_probe_concurrency: usize,
    /// Maximum lease attempts of the single Fetch task for a plan.
    #[serde(default = "default_fetch_attempts")]
    #[schemars(range(min = 1, max = 65535))]
    pub fetch_attempts: u32,
}

/// Limits for precise scheduling of one repository.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct PreciseOverrideConfig {
    /// Maximum number of roots eligible for precise scheduling.
    #[serde(default = "default_precise_roots")]
    pub max_roots: usize,
    /// Maximum remaining units; defaults to max_roots when omitted.
    pub max_remaining: Option<usize>,
    /// Maximum precise waves per cycle; 0 disables precise scheduling.
    #[serde(default = "default_batch_rounds")]
    pub max_waves: u32,
}

const fn default_precise_roots() -> usize {
    8
}

const fn default_batch_rounds() -> u32 {
    3
}

const fn default_download_probe_concurrency() -> usize {
    16
}

const fn default_fetch_attempts() -> u32 {
    3
}

impl Validate for SchedulerYoctoConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        const ENDPOINT: &str = "scheduler.yocto.endpoint";
        validate_base_url(&self.endpoint, ENDPOINT, true, issues);
        if self.endpoint.path() != "/" {
            issues.add(ENDPOINT, "must use the root path");
        }
        if self.max_batch_rounds == 0 {
            issues.add("scheduler.yocto.max_batch_rounds", "must be positive");
        }
        if self.download_probe_concurrency == 0 {
            issues.add(
                "scheduler.yocto.download_probe_concurrency",
                "must be positive",
            );
        }
        if !(1..=u32::from(u16::MAX)).contains(&self.fetch_attempts) {
            issues.add("scheduler.yocto.fetch_attempts", "must be in 1..=65535");
        }
        for (path, file) in [
            ("scheduler.yocto.ca_file", &self.ca_file),
            ("scheduler.yocto.token_file", &self.token_file),
        ] {
            if file.as_ref().is_some_and(|file| !file.is_absolute()) {
                issues.add(path, "must be an absolute path");
            }
        }
        for (path, executor) in [
            (
                "scheduler.yocto.kirkstone.core_snapshot_id",
                &self.kirkstone,
            ),
            (
                "scheduler.yocto.scarthgap.core_snapshot_id",
                &self.scarthgap,
            ),
        ] {
            if executor.core_snapshot_id < 1 {
                issues.add(path, "must be positive");
            }
        }
    }
}

/// Pinned executor image and the matching OE-Core tree shipped inside it.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct YoctoExecutorConfig {
    /// OCI image digest in sha256:hex form.
    #[serde(deserialize_with = "deserialize_image_digest")]
    #[schemars(with = "String", regex(pattern = r"^sha256:[0-9a-f]{64}$"))]
    pub digest: Sha256,
    /// Source project owning the OE-Core snapshot.
    #[schemars(with = "String")]
    pub core_project: ProjectName,
    /// Database ID of the OE-Core source snapshot.
    #[schemars(extend("minimum" = 1))]
    pub core_snapshot_id: i64,
    /// Git commit of the OE-Core source tree bundled in the executor image.
    #[schemars(with = "String", regex(pattern = r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$"))]
    pub core_commit: CommitSha,
}

const fn default_autorev_interval_secs() -> u64 {
    900
}

fn deserialize_image_digest<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Sha256, D::Error> {
    let digest = String::deserialize(deserializer)?;
    digest
        .strip_prefix("sha256:")
        .and_then(|hex| hex.parse().ok())
        .ok_or_else(|| D::Error::custom("expected sha256: followed by 64 lowercase hex digits"))
}

/// Scheduler RPC for on-demand build information.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct BuildInfoServerConfig {
    /// Address for build information requests.
    pub listen: SocketAddr,
    /// Maximum simultaneous computations per replica (default 2).
    #[serde(default = "default_max_concurrency")]
    pub max_concurrency: NonZeroU32,
    /// Authentication for RPC callers.
    pub service_auth: BuildInfoAuthConfig,
}

const fn default_max_concurrency() -> NonZeroU32 {
    NonZeroU32::new(2).expect("two is nonzero")
}

/// Kubernetes identities allowed to request build information.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct BuildInfoAuthConfig {
    /// Caller token audience, distinct from the storage and signer audiences.
    #[serde(default = "default_audience")]
    #[schemars(length(min = 1), extend("not" = {"enum": [STORAGE_AUDIENCE, SIGNER_AUDIENCE]}))]
    pub audience: String,
    /// Allowed identities in `system:serviceaccount:<namespace>:<name>` form.
    #[schemars(length(min = 1))]
    pub allowed_service_accounts: Vec<String>,
    /// Kubernetes TokenReview endpoint and credentials.
    #[serde(default)]
    pub token_review: TokenReviewConfig,
    /// How long to cache a token review, up to 10m; 0s disables caching.
    #[serde(default = "default_cache_ttl")]
    pub cache_ttl: Duration,
}

fn default_audience() -> String {
    BUILDINFO_AUDIENCE.to_owned()
}
