//! Worker YAML and startup validation.

use std::{
    borrow::Cow,
    env,
    fs::{self, File, Metadata},
    io::{self, Read},
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use obsr_proto::recipe_check::RecipeCheckFormat;
use obsr_storage_client::worker::{RetryPolicy, TrustedOrigins, WorkerDataPlane};
use rustix::fs::{Mode, OFlags};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serializer, de};
use url::Url;

use crate::{
    executor::{VmType, native, pesign},
    hostinfo,
};

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkerConfig {
    pub(crate) worker: Worker,
    pub(crate) gateway: Gateway,
    pub(crate) oidc: Oidc,
    storage: Storage,
    pub(crate) build: Build,
    pub(crate) cache: Cache,
    pub(crate) capacity: Option<Capacity>,
    pub(crate) kubernetes: Option<crate::kube::Kubernetes>,
    pub(crate) rollout: Option<crate::rollout::Config>,
    /// Protected JSON record of real failed/enabled, skipped, and passed/enabled
    /// worker acceptance runs for one immutable native profile (§8, RFC-0009).
    pub(crate) recipe_check_acceptance: Option<PathBuf>,
    pub(crate) yocto: Option<crate::yocto::Settings>,
    #[serde(default)]
    pub(crate) telemetry: Telemetry,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Capacity {
    /// CPU capacity in millicores; omitted dimensions are inferred at startup.
    #[schemars(range(min = 1))]
    pub(crate) cpu_millis: Option<u64>,
    /// Build memory capacity in MiB, including executor overhead.
    #[schemars(range(min = 1))]
    pub(crate) memory: Option<u64>,
    /// Build disk capacity in MiB, including executor overhead.
    #[schemars(range(min = 1))]
    pub(crate) disk: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Worker {
    /// Stable worker ID. OBSR_WORKER_ID overrides this; otherwise defaults to the hostname.
    #[serde(default)]
    pub(crate) id: String,
    pub(crate) pool: String,
    /// Defaults to the architecture reported by the Linux kernel.
    #[serde(default)]
    pub(crate) hostarch: String,
    #[serde(default)]
    pub(crate) hostlabels: Vec<String>,
    /// Administrator-assigned resource policy labels; verified execution capabilities are reserved.
    #[serde(default)]
    pub(crate) capabilities: Vec<String>,
    #[serde(default = "one")]
    #[schemars(range(min = 1))]
    pub(crate) slots: u32,
    #[serde(default = "one")]
    #[schemars(range(min = 1))]
    pub(crate) jobs: u32,
    #[serde(default = "one")]
    #[schemars(range(min = 1))]
    pub(crate) threads: u32,
    /// How long to let builds finish after receiving a shutdown signal.
    #[serde(default = "seconds::<300>", with = "duration_text")]
    #[schemars(with = "String")]
    pub(crate) shutdown_grace: Duration,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Gateway {
    /// HTTPS origin of the gRPC worker gateway.
    pub(crate) url: String,
    pub(crate) ca_file: Option<PathBuf>,
    pub(crate) cert_file: Option<PathBuf>,
    /// mTLS private key; must have mode 0600.
    pub(crate) key_file: Option<PathBuf>,
    #[serde(default = "seconds::<30>", with = "duration_text")]
    #[schemars(with = "String")]
    pub(crate) keepalive: Duration,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Oidc {
    /// HTTPS issuer URL, including the realm path if applicable.
    pub(crate) issuer: String,
    pub(crate) client_id: String,
    #[serde(default = "openid")]
    pub(crate) scope: String,
    /// Client credentials secret; must have mode 0600.
    pub(crate) client_secret_file: PathBuf,
    pub(crate) ca_file: Option<PathBuf>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Storage {
    /// Allowed HTTPS storage origins, without paths, queries, or credentials.
    #[schemars(length(min = 1))]
    trusted_origins: Vec<String>,
    ca_file: Option<PathBuf>,
    /// Combined mTLS certificate and private key PEM; must have mode 0600.
    client_identity_file: Option<PathBuf>,
    #[serde(default)]
    retry: Retry,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Retry {
    max_stalled_attempts: u32,
    #[serde(with = "duration_text")]
    #[schemars(with = "String")]
    initial_backoff: Duration,
    #[serde(with = "duration_text")]
    #[schemars(with = "String")]
    max_backoff: Duration,
    #[serde(with = "duration_text")]
    #[schemars(with = "String")]
    max_retry_after: Duration,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Build {
    /// Absolute path to the obs-build executable.
    pub(crate) obs_build: PathBuf,
    /// Absolute path for disposable build roots, without whitespace or shell globs.
    pub(crate) root_dir: PathBuf,
    pub(crate) vm_type: VmType,
    /// Maximum logfile size, in bytes.
    #[serde(default = "default_log_size")]
    #[schemars(range(min = 1))]
    pub(crate) logsizelimit: u64,
    #[serde(default = "seconds::<28800>", with = "duration_text")]
    #[schemars(with = "String")]
    pub(crate) logidlelimit: Duration,
    #[serde(default = "seconds::<86400>", with = "duration_text")]
    #[schemars(with = "String")]
    pub(crate) timeout: Duration,
    #[serde(default = "seconds::<30>", with = "duration_text")]
    #[schemars(with = "String")]
    pub(crate) kill_grace: Duration,
    #[serde(default)]
    pub(crate) vm: Vm,
    /// Opt in to native RPM builds with a verified runner and fixed kernel pair.
    pub(crate) native_kvm: Option<NativeKvm>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeKvm {
    /// Exact worker.pool whose full guest boot chain the administrator trusts.
    trusted_pool: Option<String>,
    /// Boot routing; defaults to project-first only when trusted_pool is set.
    policy: Option<NativeBootPolicy>,
    /// Absolute path to the host-managed uncompressed newc runner archive.
    #[serde(default = "default_native_runner")]
    pub(crate) runner: PathBuf,
    /// Optional explicit host-managed kernel path (must be paired with `fallback_initrd`).
    pub(crate) fallback_kernel: Option<PathBuf>,
    /// Optional explicit host-managed initrd path (must be paired with `fallback_kernel`).
    pub(crate) fallback_initrd: Option<PathBuf>,
    /// Aggregate physical allowance for source staging and the immutable object disk (MiB).
    #[serde(default = "default_native_input_mib")]
    #[schemars(range(min = 1))]
    pub(crate) input_mib: u32,
    /// Host staging limit for all returned package files (MiB).
    #[serde(default = "default_native_output_mib")]
    #[schemars(range(min = 1))]
    pub(crate) output_mib: u32,
    /// Filesystem and metadata reservation for the native path (MiB).
    #[serde(default = "default_native_filesystem_mib")]
    #[schemars(range(min = 2))]
    pub(crate) filesystem_mib: u32,
    /// Guest system memory reserved in addition to `build.vm.overhead` (MiB).
    #[serde(default = "default_native_guest_reserved_mib")]
    #[schemars(range(min = 1))]
    pub(crate) guest_reserved_mib: u32,
    /// Maximum number of returned files for one build.
    #[serde(default = "default_native_max_output_files")]
    #[schemars(range(min = 1))]
    pub(crate) max_output_files: u32,
    /// Divisor for the native root disk's host admission charge; does not change guest disk size.
    #[serde(default = "default_native_root_overcommit_ratio")]
    #[schemars(range(min = 1, max = 4))]
    pub(crate) root_overcommit_ratio: u8,
    /// Pause new builds at or above this percentage of host filesystem usage.
    #[serde(default = "default_native_disk_high_percent")]
    #[schemars(range(min = 2, max = 99))]
    pub(crate) disk_high_percent: u8,
    /// Resume new builds at or below this percentage; must be below `disk_high_percent`.
    #[serde(default = "default_native_disk_low_percent")]
    #[schemars(range(min = 1, max = 98))]
    pub(crate) disk_low_percent: u8,
}

/// Native KVM boot routing for a validated worker configuration.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum NativeBootPolicy {
    /// Use only the host-managed fixed kernel and initrd.
    PinnedOnly,
    /// Prefer the project boot chain when the host-managed runner profile can route it.
    ProjectFirst,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Vm {
    /// VM memory in MiB.
    pub(crate) memory: u32,
    /// VM disk size in MiB.
    pub(crate) disk: u32,
    /// VM swap in MiB; the swap image also carries KVM build results.
    pub(crate) swap: u32,
    /// Reserved host memory per KVM build in MiB.
    pub(crate) overhead: u32,
    pub(crate) filesystem: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Cache {
    /// Absolute path to the shared cache, outside the build root directory.
    pub(crate) dir: PathBuf,
    /// Maximum cache size, in bytes.
    #[serde(default = "default_cache_size")]
    #[schemars(range(min = 1))]
    pub(crate) size: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Telemetry {
    /// Metrics and probes bind to loopback unless explicitly configured otherwise.
    pub(crate) listen: SocketAddr,
}

const fn one() -> u32 {
    1
}

const fn seconds<const N: u64>() -> Duration {
    Duration::from_secs(N)
}

fn openid() -> String {
    "openid".to_owned()
}

const fn default_log_size() -> u64 {
    500_000_000
}

const fn default_cache_size() -> u64 {
    20 * 1024 * 1024 * 1024
}

fn default_native_runner() -> PathBuf {
    PathBuf::from(obsr_builder::kvm::DEFAULT_RUNNER_PATH)
}

const fn default_native_input_mib() -> u32 {
    4096
}

const fn default_native_output_mib() -> u32 {
    2048
}

const fn default_native_filesystem_mib() -> u32 {
    1024
}

const fn default_native_guest_reserved_mib() -> u32 {
    512
}

const fn default_native_max_output_files() -> u32 {
    4096
}

const fn default_native_root_overcommit_ratio() -> u8 {
    1
}

const fn default_native_disk_high_percent() -> u8 {
    85
}

const fn default_native_disk_low_percent() -> u8 {
    75
}

impl Default for Retry {
    fn default() -> Self {
        let policy = RetryPolicy::default();
        Self {
            max_stalled_attempts: policy.max_stalled_attempts,
            initial_backoff: policy.initial_backoff,
            max_backoff: policy.max_backoff,
            max_retry_after: policy.max_retry_after,
        }
    }
}

impl Default for Vm {
    fn default() -> Self {
        Self {
            memory: 2048,
            disk: 16 * 1024,
            swap: 1024,
            overhead: 512,
            filesystem: "ext4".to_owned(),
        }
    }
}

impl Default for Telemetry {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 9090)),
        }
    }
}

impl WorkerConfig {
    /// Load a YAML file, resolve host defaults, and validate local settings before startup.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("reading worker configuration {}", path.display()))?;
        let mut config = Self::parse(&text)?;
        config.worker.resolve()?;
        config.validate()?;
        Ok(config)
    }

    fn parse(text: &str) -> Result<Self> {
        let options = serde_saphyr::options! {
            strict_booleans: true,
            reject_unsupported_tags: true,
        };
        serde_saphyr::from_str_with_options(text, options).map_err(|error| {
            // The parser's message and source snippet may contain inline credentials.
            let mut cause = error.without_snippet();
            while let serde_saphyr::Error::AliasError { error, .. } = cause {
                cause = error.without_snippet();
            }
            let hint = match cause {
                serde_saphyr::Error::DuplicateMappingKey { .. } => {
                    Cow::Borrowed("duplicate mapping key")
                }
                serde_saphyr::Error::MultipleDocuments { .. } => {
                    Cow::Borrowed("expected one document")
                }
                serde_saphyr::Error::UnsupportedTag { .. } => Cow::Borrowed("unsupported YAML tag"),
                serde_saphyr::Error::SerdeUnknownVariant { expected, .. } => {
                    Cow::Owned(format!("expected one of: {}", expected.join(", ")))
                }
                serde_saphyr::Error::SerdeUnknownField {
                    field, expected, ..
                } if expected.contains(&"fallback_kernel")
                    && matches!(
                        field.as_str(),
                        "bundle"
                            | "public_key"
                            | "verified_manifest_sha256"
                            | "fallback"
                            | "public_key_file"
                    ) =>
                {
                    Cow::Borrowed(
                        "legacy build.native_kvm configuration; Ed25519 boot signing and signed directories were removed — use host-managed runner (default /usr/lib/obsr/native-runner.cpio) and optional fallback_kernel/fallback_initrd",
                    )
                }
                _ => Cow::Borrowed("check field names, value types, and required settings"),
            };
            match error.location() {
                Some(pos) => anyhow!(
                    "invalid worker YAML at line {}, column {}: {hint}",
                    pos.line(),
                    pos.column()
                ),
                None => anyhow!("invalid worker YAML: {hint}"),
            }
        })
    }

    fn validate(&self) -> Result<()> {
        if let Some(path) = &self.recipe_check_acceptance {
            absolute_path("recipe_check_acceptance", path)?;
        }
        // obs-build expands derived paths such as the build root and logfile unquoted.
        ensure!(
            !self
                .build
                .root_dir
                .as_os_str()
                .as_encoded_bytes()
                .iter()
                .any(|byte| byte.is_ascii_whitespace() || matches!(*byte, b'[' | b'?' | b'*')),
            "build.root_dir must not contain ASCII whitespace or shell glob characters"
        );

        for (field, value) in [
            ("worker.id", self.worker.id.as_str()),
            ("worker.pool", &self.worker.pool),
            ("oidc.client_id", &self.oidc.client_id),
        ] {
            ensure!(
                !value.is_empty()
                    && !value
                        .chars()
                        .any(|ch| ch.is_whitespace() || ch.is_control()),
                "{field} must be nonempty and contain no whitespace or control characters"
            );
        }
        ensure!(
            self.worker
                .hostlabels
                .iter()
                .all(|label| !label.trim().is_empty() && !label.chars().any(char::is_control)),
            "worker.hostlabels must not contain empty labels or control characters"
        );
        ensure!(
            self.worker
                .capabilities
                .iter()
                .all(|label| !label.is_empty()
                    && !label
                        .chars()
                        .any(|ch| ch.is_whitespace() || ch.is_control())),
            "worker.capabilities must not contain empty labels, whitespace or control characters"
        );
        ensure!(
            !self
                .worker
                .capabilities
                .iter()
                .any(|label| label == native::CAPABILITY || label == crate::kube::NATIVE_CAPABILITY),
            "worker.capabilities must not override verified native execution capabilities"
        );
        ensure!(
            !self
                .worker
                .capabilities
                .iter()
                .any(|label| label == pesign::CAPABILITY),
            "worker.capabilities must not override the probed pesign followup capability"
        );
        ensure!(
            !self
                .worker
                .capabilities
                .iter()
                .any(|label| label == obsr_proto::YOCTO_CAPABILITY),
            "worker.capabilities must not override the probed yocto capability"
        );
        ensure!(
            !self
                .worker
                .capabilities
                .iter()
                .any(|label| RecipeCheckFormat::from_capability(label).is_some()),
            "worker.capabilities must not override verified recipe check capabilities"
        );
        if let Some(yocto) = &self.yocto {
            ensure!(
                matches!(self.build.vm_type, VmType::Podman | VmType::Kvm)
                    && self.kubernetes.is_none()
                    && self.build.native_kvm.is_none()
                    && self.rollout.is_none(),
                "yocto requires a dedicated KVM or rootless Podman worker"
            );
            yocto.validate(self.build.vm_type)?;
        }
        if let Some(capacity) = &self.capacity {
            ensure!(
                capacity.cpu_millis != Some(0),
                "capacity.cpu_millis must be positive"
            );
            for (field, value) in [("memory", capacity.memory), ("disk", capacity.disk)] {
                ensure!(
                    value.is_none_or(|mib| (1..=u64::MAX / crate::resources::MIB).contains(&mib)),
                    "capacity.{field} must be positive and representable in bytes"
                );
            }
        }
        ensure!(
            !self.oidc.scope.trim().is_empty() && !self.oidc.scope.chars().any(char::is_control),
            "oidc.scope must be nonempty and contain no control characters"
        );
        hostinfo::validate_hostarch(&self.worker.hostarch)?;

        for (field, count) in [
            ("worker.slots", self.worker.slots),
            ("worker.jobs", self.worker.jobs),
            ("worker.threads", self.worker.threads),
        ] {
            ensure!(count > 0, "{field} must be positive");
        }
        let now = Instant::now();
        for (field, duration) in [
            ("worker.shutdown_grace", self.worker.shutdown_grace),
            ("gateway.keepalive", self.gateway.keepalive),
            ("build.logidlelimit", self.build.logidlelimit),
            ("build.timeout", self.build.timeout),
            ("build.kill_grace", self.build.kill_grace),
            (
                "storage.retry.initial_backoff",
                self.storage.retry.initial_backoff,
            ),
            ("storage.retry.max_backoff", self.storage.retry.max_backoff),
            (
                "storage.retry.max_retry_after",
                self.storage.retry.max_retry_after,
            ),
        ] {
            ensure!(
                !duration.is_zero() && now.checked_add(duration).is_some(),
                "{field} must be a positive duration representable as a deadline"
            );
        }
        ensure!(
            self.storage.retry.initial_backoff <= self.storage.retry.max_backoff,
            "storage.retry.initial_backoff must not exceed max_backoff"
        );
        ensure!(self.cache.size > 0, "cache.size must be positive");
        ensure!(
            self.build.logsizelimit > 0,
            "build.logsizelimit must be positive"
        );
        if self.build.vm_type == VmType::Kvm && self.yocto.is_none() {
            let vm = &self.build.vm;
            ensure!(
                vm.memory > 0 && vm.disk > 0 && vm.swap > 0,
                "build.vm memory, disk, and swap must be positive for KVM"
            );
            ensure!(
                vm.filesystem
                    .starts_with(|ch: char| ch.is_ascii_alphanumeric())
                    && vm
                        .filesystem
                        .bytes()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == b'_' || ch == b'-'),
                "build.vm.filesystem must be a filesystem name"
            );
        }
        if let Some(native) = &self.build.native_kvm {
            native.boot_policy(&self.worker.pool)?;
            ensure!(
                self.build.vm_type == VmType::Kvm,
                "build.native_kvm requires build.vm_type: kvm"
            );
            ensure!(
                native.runner.is_absolute(),
                "build.native_kvm.runner must be an absolute path"
            );
            ensure!(
                native.fallback_kernel.is_some() == native.fallback_initrd.is_some(),
                "build.native_kvm.fallback_kernel and fallback_initrd must be configured together or both omitted"
            );
            if let Some((kernel, initrd)) = native.fallback_pair() {
                ensure!(
                    kernel.is_absolute() && initrd.is_absolute(),
                    "build.native_kvm.fallback_kernel and fallback_initrd must be absolute paths"
                );
            }
            ensure!(
                native.input_mib > 0
                    && native.output_mib > 0
                    && native.filesystem_mib > 1
                    && native.guest_reserved_mib > 0
                    && self.build.vm.overhead > 0
                    && native.max_output_files > 0,
                "invalid build.native_kvm storage, memory or file budget"
            );
            ensure!(
                native::fs_allowance(native, self.build.logsizelimit).is_some(),
                "native KVM filesystem allowance does not cover log and staging metadata"
            );
            ensure!(
                (1..=4).contains(&native.root_overcommit_ratio),
                "build.native_kvm.root_overcommit_ratio must be between 1 and 4"
            );
            ensure!(
                native.disk_low_percent > 0
                    && native.disk_low_percent < native.disk_high_percent
                    && native.disk_high_percent < 100,
                "build.native_kvm requires 0 < disk_low_percent < disk_high_percent < 100"
            );
        }
        if let Some(rollout) = &self.rollout {
            rollout.validate(self)?;
        }

        let gateway_path = validate_https("gateway.url", &self.gateway.url)?;
        ensure!(
            gateway_path.is_empty() || gateway_path == "/",
            "gateway.url must be an HTTPS origin without a path"
        );
        validate_https("oidc.issuer", &self.oidc.issuer)?;
        self.storage.trusted()?;
        match (&self.kubernetes, self.build.vm_type) {
            (Some(kube), VmType::Kube) => {
                ensure!(
                    self.storage.client_identity_file.is_none(),
                    "Kubernetes workers cannot use storage.client_identity_file"
                );
                ensure!(
                    self.capacity
                        .as_ref()
                        .is_some_and(|capacity| capacity.cpu_millis.is_some()
                            && capacity.memory.is_some()
                            && capacity.disk.is_some()),
                    "Kubernetes requires explicit CPU, memory and disk capacity"
                );
                kube.validate(&self.storage.trusted_origins)?;
                ensure!(
                    kube.native.is_none(),
                    "native Kubernetes production execution is closed pending independent Pod rollout evidence"
                );
            }
            (None, VmType::Kube) => bail!("Kubernetes workers require a kubernetes section"),
            (Some(_), _) => bail!("the kubernetes section requires build.vm_type: kube"),
            (None, _) => {}
        }
        ensure!(
            self.gateway.cert_file.is_some() == self.gateway.key_file.is_some(),
            "gateway.cert_file and gateway.key_file must be configured together"
        );

        for (field, path) in [
            ("gateway.ca_file", self.gateway.ca_file.as_deref()),
            ("gateway.cert_file", self.gateway.cert_file.as_deref()),
            ("oidc.ca_file", self.oidc.ca_file.as_deref()),
            ("storage.ca_file", self.storage.ca_file.as_deref()),
        ] {
            if let Some(path) = path {
                regular_file(field, path)?;
            }
        }
        for (field, path) in [
            (
                "oidc.client_secret_file",
                Some(self.oidc.client_secret_file.as_path()),
            ),
            ("gateway.key_file", self.gateway.key_file.as_deref()),
            (
                "storage.client_identity_file",
                self.storage.client_identity_file.as_deref(),
            ),
        ] {
            if let Some(path) = path {
                check_private_file(&regular_file(field, path)?)
                    .with_context(|| format!("invalid {field}"))?;
            }
        }
        if self.kubernetes.is_none() && self.yocto.is_none() {
            let executable = regular_file("build.obs_build", &self.build.obs_build)?;
            ensure!(
                executable.permissions().mode() & 0o111 != 0,
                "build.obs_build must be executable"
            );
        }
        let root = prospective_directory("build.root_dir", &self.build.root_dir)?;
        let cache = prospective_directory("cache.dir", &self.cache.dir)?;
        ensure!(
            !root.starts_with(&cache) && !cache.starts_with(&root),
            "build.root_dir and cache.dir must be separate, non-overlapping directories"
        );
        Ok(())
    }

    /// Returns the effective boot policy for a validated native worker.
    pub(crate) fn native_boot_policy(&self) -> Option<NativeBootPolicy> {
        self.build
            .native_kvm
            .as_ref()
            .and_then(|native| native.boot_policy(&self.worker.pool).ok())
    }

    /// Returns storage trust settings that can be passed to a build Pod.
    pub(crate) fn pod_storage(&self) -> Result<(Vec<String>, Option<String>)> {
        let ca = self
            .storage
            .ca_file
            .as_deref()
            .map(fs::read_to_string)
            .transpose()
            .context("reading storage.ca_file")?;
        Ok((self.storage.trusted_origins.clone(), ca))
    }

    /// Build the job transfer client with its own HTTPS trust and optional client identity.
    pub(crate) fn plane(&self) -> Result<WorkerDataPlane> {
        self.plane_with_origins(self.storage.trusted()?)
    }

    pub(crate) fn plane_with_origins(&self, trusted: TrustedOrigins) -> Result<WorkerDataPlane> {
        let mut builder = WorkerDataPlane::builder(trusted).retry(self.storage.retry.policy());
        let ca = self
            .storage
            .ca_file
            .as_deref()
            .map(fs::read)
            .transpose()
            .context("reading storage.ca_file")?;
        if let Some(pem) = &ca {
            builder = builder.ca_pem(pem);
        }
        let identity = self
            .storage
            .client_identity_file
            .as_deref()
            .map(read_private_file)
            .transpose()
            .context("reading storage.client_identity_file")?;
        if let Some(pem) = &identity {
            builder = builder.client_identity_pem(pem);
        }
        builder.build().context("configuring storage TLS")
    }
}

impl NativeKvm {
    fn boot_policy(&self, pool: &str) -> Result<NativeBootPolicy> {
        match (self.trusted_pool.as_deref(), self.policy) {
            (Some(trusted), _) if trusted != pool => {
                bail!("build.native_kvm.trusted_pool must exactly match worker.pool")
            }
            (Some(_), policy) => Ok(policy.unwrap_or(NativeBootPolicy::ProjectFirst)),
            (None, Some(NativeBootPolicy::PinnedOnly)) => Ok(NativeBootPolicy::PinnedOnly),
            (None, _) => {
                bail!("build.native_kvm without trusted_pool requires explicit policy: pinned-only")
            }
        }
    }

    pub(crate) fn fallback_pair(&self) -> Option<(&Path, &Path)> {
        self.fallback_kernel
            .as_deref()
            .zip(self.fallback_initrd.as_deref())
    }
}

impl Worker {
    fn resolve(&mut self) -> Result<()> {
        let host = rustix::system::uname();
        match env::var("OBSR_WORKER_ID") {
            Ok(id) => self.id = id,
            Err(env::VarError::NotPresent) if self.id.is_empty() => {
                self.id = host
                    .nodename()
                    .to_str()
                    .context("hostname is not UTF-8")?
                    .to_owned();
            }
            Err(env::VarError::NotPresent) => {}
            Err(env::VarError::NotUnicode(_)) => bail!("OBSR_WORKER_ID must be valid UTF-8"),
        }
        if self.hostarch.is_empty() {
            self.hostarch = host
                .machine()
                .to_str()
                .context("host architecture is not UTF-8")?
                .to_owned();
        }
        Ok(())
    }
}

impl Storage {
    fn trusted(&self) -> Result<TrustedOrigins> {
        TrustedOrigins::new(&self.trusted_origins)
            .context("storage.trusted_origins must contain one or more HTTPS origins")
    }
}

impl Retry {
    fn policy(&self) -> RetryPolicy {
        RetryPolicy {
            max_stalled_attempts: self.max_stalled_attempts,
            initial_backoff: self.initial_backoff,
            max_backoff: self.max_backoff,
            max_retry_after: self.max_retry_after,
        }
    }
}

fn validate_https<'a>(field: &str, raw: &'a str) -> Result<&'a str> {
    let invalid =
        || anyhow!("{field} must be an HTTPS URL without credentials, query, or fragment");
    let rest = raw.strip_prefix("https://").ok_or_else(invalid)?;
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let url = Url::parse(raw).map_err(|_| invalid())?;
    ensure!(
        !authority.is_empty()
            && !authority.contains('@')
            && !raw.contains(['\\', '?', '#'])
            && !raw.chars().any(|ch| ch.is_whitespace() || ch.is_control())
            && url.has_host(),
        invalid()
    );
    Ok(path)
}

fn absolute_path(field: &str, path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute() && !path.components().any(|part| part == Component::ParentDir),
        "{field} must be an absolute path without parent traversal"
    );
    Ok(())
}

fn regular_file(field: &str, path: &Path) -> Result<Metadata> {
    absolute_path(field, path)?;
    let metadata = fs::metadata(path).with_context(|| format!("reading metadata for {field}"))?;
    ensure!(metadata.is_file(), "{field} must be a regular file");
    Ok(metadata)
}

/// Check permissions on the same file descriptor from which credentials will be read.
pub(crate) fn check_private_file(metadata: &Metadata) -> Result<()> {
    ensure!(metadata.is_file(), "credential file must be a regular file");
    ensure!(
        metadata.permissions().mode() & 0o7777 == 0o600,
        "credential file must have mode 0600"
    );
    Ok(())
}

fn read_private_file(path: &Path) -> Result<Vec<u8>> {
    // A rotated file could have changed type after startup validation. A nonblocking open
    // allows us to validate the opened descriptor without hanging on a replacement FIFO.
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut file = File::from(fd);
    check_private_file(&file.metadata()?)?;
    let mut contents = Vec::new();
    file.read_to_end(&mut contents)?;
    Ok(contents)
}

fn prospective_directory(field: &str, path: &Path) -> Result<PathBuf> {
    absolute_path(field, path)?;
    for ancestor in path.ancestors() {
        match fs::metadata(ancestor) {
            Ok(metadata) => {
                ensure!(metadata.is_dir(), "{field} must be a directory");
                let parent = ancestor.canonicalize()?;
                let remainder = path.strip_prefix(ancestor)?;
                return Ok(parent.join(remainder));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).with_context(|| format!("validating {field}")),
        }
    }
    bail!("{field} has no existing parent directory")
}

mod duration_text {
    use super::*;

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Duration, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = Duration;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a duration with units, such as 250ms or 5m")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Duration, E> {
                parse(value).ok_or_else(|| E::custom("invalid duration; use a value such as 30s"))
            }
        }

        de.deserialize_str(Visitor)
    }

    // Schemars uses the same wire representation when emitting default values.
    pub(super) fn serialize<S: Serializer>(duration: &Duration, s: S) -> Result<S::Ok, S::Error> {
        if duration.subsec_nanos() == 0 {
            s.collect_str(&format_args!("{}s", duration.as_secs()))
        } else if duration.subsec_nanos().is_multiple_of(1_000_000) {
            s.collect_str(&format_args!("{}ms", duration.as_millis()))
        } else {
            s.collect_str(&format_args!("{}ns", duration.as_nanos()))
        }
    }

    fn parse(mut input: &str) -> Option<Duration> {
        const SECOND: u128 = 1_000_000_000;
        const MINUTE: u128 = 60 * SECOND;
        const HOUR: u128 = 60 * MINUTE;
        const DAY: u128 = 24 * HOUR;

        input = input.trim();
        if input.is_empty() {
            return None;
        }
        let mut total = 0_u128;
        while !input.is_empty() {
            let (whole, rest) = split_prefix(input, |ch| ch.is_ascii_digit());
            let whole = whole.parse::<u64>().ok()?;
            let (fraction, rest) = if let Some(rest) = rest.strip_prefix('.') {
                let (digits, rest) = split_prefix(rest, |ch| ch.is_ascii_digit());
                if digits.is_empty() {
                    return None;
                }
                (digits, rest)
            } else {
                ("", rest)
            };
            let (unit, rest) = split_prefix(rest.trim_start(), |ch| {
                ch.is_ascii_alphabetic() || ch == 'µ'
            });
            let nanos = match unit {
                "nanos" | "nsec" | "ns" => 1,
                "usec" | "us" | "µs" => 1_000,
                "millis" | "msec" | "ms" => 1_000_000,
                "seconds" | "second" | "secs" | "sec" | "s" => SECOND,
                "minutes" | "minute" | "min" | "mins" | "m" => MINUTE,
                "hours" | "hour" | "hr" | "hrs" | "h" => HOUR,
                "days" | "day" | "d" => DAY,
                "weeks" | "week" | "wk" | "wks" | "w" => 7 * DAY,
                _ => return None,
            };
            let fractional = fraction.bytes().rev().try_fold(0, |acc, digit| {
                let scaled = acc + u128::from(digit - b'0') * nanos;
                scaled.is_multiple_of(10).then_some(scaled / 10)
            })?;
            total = total.checked_add(u128::from(whole) * nanos + fractional)?;
            input = rest.trim_start();
        }
        Some(Duration::new(
            u64::try_from(total / SECOND).ok()?,
            u32::try_from(total % SECOND).ok()?,
        ))
    }

    fn split_prefix(text: &str, mut allowed: impl FnMut(char) -> bool) -> (&str, &str) {
        text.split_at(text.find(|ch| !allowed(ch)).unwrap_or(text.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const YAML: &str = r#"
worker: {id: worker-1, pool: default, hostarch: x86_64, shutdown_grace: '1m 250ms'}
gateway: {url: 'https://gateway.example'}
oidc: {issuer: 'https://idp.example/realms/obsr', client_id: worker, client_secret_file: /secret}
storage: {trusted_origins: ['https://storage.example']}
build: {obs_build: /usr/bin/build, root_dir: /var/lib/obsr-worker/roots, vm_type: podman}
cache: {dir: /var/cache/obsr-worker}
"#;

    #[test]
    fn duration_units_and_schema_agree() -> Result<()> {
        let config = WorkerConfig::parse(YAML)?;
        assert_eq!(config.worker.shutdown_grace, Duration::from_millis(60_250));
        for invalid in ["250", "'250'", "'1.5ns'", "'18446744073709551616s'"] {
            assert!(
                WorkerConfig::parse(&YAML.replace("'1m 250ms'", invalid)).is_err(),
                "accepted {invalid}"
            );
        }
        let schema = serde_json::to_value(schemars::schema_for!(WorkerConfig))?;
        let worker = &schema["$defs"]["Worker"];
        assert_eq!(worker["additionalProperties"], false);
        assert_eq!(worker["properties"]["shutdown_grace"]["type"], "string");
        assert_eq!(worker["properties"]["shutdown_grace"]["default"], "300s");
        assert_eq!(
            schema["$defs"]["Storage"]["properties"]["trusted_origins"]["minItems"],
            1
        );
        Ok(())
    }

    #[test]
    fn unknown_fields_and_duplicate_keys_are_rejected_without_echoing_input() {
        let duplicate = YAML.replace("id: worker-1", "id: worker-1, id: second");
        let error = WorkerConfig::parse(&duplicate).unwrap_err();
        assert!(
            error.to_string().contains("duplicate mapping key"),
            "{error}"
        );

        let unknown = YAML.replace(
            "id: worker-1",
            "id: worker-1, client_secret: RECOGNIZABLE_SECRET",
        );
        let error = WorkerConfig::parse(&unknown).unwrap_err();
        assert!(!format!("{error:#}").contains("RECOGNIZABLE_SECRET"));
    }

    #[test]
    fn startup_rejects_unsupported_backends_without_echoing_the_value() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("worker.yaml");
        for unsupported in ["chroot", "lxc", "qemu", "RECOGNIZABLE_SECRET"] {
            fs::write(
                &path,
                YAML.replace("vm_type: podman", &format!("vm_type: {unsupported}")),
            )?;
            let error = format!("{:#}", WorkerConfig::load(&path).unwrap_err());
            assert!(error.contains("at line 6, column "), "{error}");
            assert!(
                error.contains("expected one of: kvm, podman, kube"),
                "{error}"
            );
            assert!(!error.contains(unsupported), "{error}");
        }

        let aliased = YAML
            .replace("pool: default", "pool: &backend chroot")
            .replace("vm_type: podman", "vm_type: *backend");
        fs::write(&path, aliased)?;
        let error = format!("{:#}", WorkerConfig::load(&path).unwrap_err());
        assert!(
            error.contains("expected one of: kvm, podman, kube"),
            "{error}"
        );
        assert!(!error.contains("chroot"), "{error}");
        Ok(())
    }

    #[test]
    fn supported_backends_parse() -> Result<()> {
        assert_eq!(WorkerConfig::parse(YAML)?.build.vm_type, VmType::Podman);
        let kvm = YAML.replace("vm_type: podman", "vm_type: kvm");
        assert_eq!(WorkerConfig::parse(&kvm)?.build.vm_type, VmType::Kvm);
        Ok(())
    }

    #[test]
    fn native_boot_policy_requires_an_exact_trusted_pool_or_explicit_pinning() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let secret = dir.path().join("secret");
        fs::write(&secret, b"test-secret")?;
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600))?;
        let executable = dir.path().join("build");
        fs::write(&executable, b"#!/bin/sh\n")?;
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))?;

        assert_eq!(WorkerConfig::parse(YAML)?.native_boot_policy(), None);
        for (settings, expected) in [
            ("", Err("requires explicit policy: pinned-only")),
            (
                "policy: project-first",
                Err("requires explicit policy: pinned-only"),
            ),
            (
                "trusted_pool: null",
                Err("requires explicit policy: pinned-only"),
            ),
            ("trusted_pool: ''", Err("must exactly match worker.pool")),
            ("trusted_pool: '*'", Err("must exactly match worker.pool")),
            (
                "trusted_pool: 'default '",
                Err("must exactly match worker.pool"),
            ),
            (
                "trusted_pool: Default",
                Err("must exactly match worker.pool"),
            ),
            (
                "trusted_pool: other, policy: pinned-only",
                Err("must exactly match worker.pool"),
            ),
            ("policy: pinned-only", Ok(NativeBootPolicy::PinnedOnly)),
            ("trusted_pool: default", Ok(NativeBootPolicy::ProjectFirst)),
            (
                "trusted_pool: default, policy: project-first",
                Ok(NativeBootPolicy::ProjectFirst),
            ),
            (
                "trusted_pool: default, policy: pinned-only",
                Ok(NativeBootPolicy::PinnedOnly),
            ),
        ] {
            let yaml = YAML.replace(
                "vm_type: podman}",
                &format!("vm_type: kvm, native_kvm: {{{settings}}}}}"),
            );
            let mut config = WorkerConfig::parse(&yaml)?;
            config.oidc.client_secret_file = secret.clone();
            config.build.obs_build = executable.clone();
            config.build.root_dir = dir.path().join("roots");
            config.cache.dir = dir.path().join("cache");
            match expected {
                Ok(policy) => {
                    config.validate()?;
                    assert_eq!(config.native_boot_policy(), Some(policy), "{settings}");
                    let native = config.build.native_kvm.as_ref().expect("native_kvm");
                    assert_eq!(
                        native.runner,
                        Path::new(obsr_builder::kvm::DEFAULT_RUNNER_PATH)
                    );
                    assert_eq!(native.fallback_pair(), None);
                    assert_eq!(native.input_mib, 4096);
                    assert_eq!(native.output_mib, 2048);
                    assert_eq!(native.filesystem_mib, 1024);
                    assert_eq!(native.guest_reserved_mib, 512);
                    assert_eq!(native.max_output_files, 4096);
                    assert_eq!(native.root_overcommit_ratio, 1);
                    assert_eq!(native.disk_high_percent, 85);
                    assert_eq!(native.disk_low_percent, 75);
                }
                Err(message) => {
                    let error = config.validate().unwrap_err().to_string();
                    assert!(error.contains(message), "{settings}: {error}");
                    assert_eq!(config.native_boot_policy(), None, "{settings}");
                }
            }
        }
        Ok(())
    }

    #[test]
    fn native_kvm_validates_fallback_pairs_non_kvm_and_budget_boundaries() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let secret = dir.path().join("secret");
        fs::write(&secret, b"test-secret")?;
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600))?;
        let executable = dir.path().join("build");
        fs::write(&executable, b"#!/bin/sh\n")?;
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))?;

        let prepare = |yaml: &str| -> Result<WorkerConfig> {
            let mut config = WorkerConfig::parse(yaml)?;
            config.oidc.client_secret_file = secret.clone();
            config.build.obs_build = executable.clone();
            config.build.root_dir = dir.path().join("roots");
            config.cache.dir = dir.path().join("cache");
            Ok(config)
        };

        // Non-KVM with native_kvm is rejected.
        let non_kvm = YAML.replace(
            "vm_type: podman}",
            "vm_type: podman, native_kvm: {policy: pinned-only}}",
        );
        assert!(
            prepare(&non_kvm)?
                .validate()
                .unwrap_err()
                .to_string()
                .contains("build.vm_type: kvm")
        );

        // Invalid boot paths, budgets, and disk pressure settings are rejected.
        for bad in [
            "policy: pinned-only, fallback_kernel: /boot/vmlinuz",
            "policy: pinned-only, fallback_initrd: /boot/initrd",
            "policy: pinned-only, fallback_kernel: boot/vmlinuz, fallback_initrd: /boot/initrd",
            "policy: pinned-only, runner: relative/runner.cpio",
            "policy: pinned-only, input_mib: 0",
            "policy: pinned-only, output_mib: 0",
            "policy: pinned-only, filesystem_mib: 1",
            "policy: pinned-only, guest_reserved_mib: 0",
            "policy: pinned-only, max_output_files: 0",
            "policy: pinned-only, max_output_files: 4294967295",
            "policy: pinned-only, root_overcommit_ratio: 0",
            "policy: pinned-only, root_overcommit_ratio: 5",
            "policy: pinned-only, disk_low_percent: 0",
            "policy: pinned-only, disk_high_percent: 0, disk_low_percent: 1",
            "policy: pinned-only, disk_high_percent: 100",
            "policy: pinned-only, disk_high_percent: 75",
            "policy: pinned-only, disk_high_percent: 74",
        ] {
            let yaml = YAML.replace(
                "vm_type: podman}",
                &format!("vm_type: kvm, native_kvm: {{{bad}}}}}"),
            );
            assert!(prepare(&yaml)?.validate().is_err(), "accepted {bad}");
        }

        // Exact fs_allowance boundary: reservation - logsizelimit - (max_output_files * 4096 + 2 MiB) == 1 MiB.
        let mib = crate::resources::MIB;
        let max_files = 16u32;
        let fs_mib = 10u32;
        let exact_log = u64::from(fs_mib) * mib - (u64::from(max_files) * 4096 + 2 * mib) - mib;
        let base_yaml = YAML.replace(
            "vm_type: podman}",
            &format!(
                "vm_type: kvm, logsizelimit: {exact_log}, native_kvm: {{policy: pinned-only, \
                 fallback_kernel: /boot/vmlinuz, fallback_initrd: /boot/initrd, \
                 root_overcommit_ratio: 4, disk_low_percent: 98, disk_high_percent: 99, \
                 filesystem_mib: {fs_mib}, max_output_files: {max_files}}}}}"
            ),
        );
        prepare(&base_yaml)?.validate()?;

        // One byte more log leaves 1 MiB - 1 B, which must fail.
        let over_yaml = base_yaml.replace(
            &format!("logsizelimit: {exact_log}"),
            &format!("logsizelimit: {}", exact_log + 1),
        );
        assert!(
            prepare(&over_yaml)?
                .validate()
                .unwrap_err()
                .to_string()
                .contains("filesystem allowance")
        );
        Ok(())
    }

    #[test]
    fn legacy_kvm_keys_report_migration_error_without_echoing_input() {
        for field in [
            "bundle",
            "public_key",
            "verified_manifest_sha256",
            "fallback",
            "public_key_file",
        ] {
            let yaml = YAML.replace(
                "vm_type: podman}",
                &format!("vm_type: kvm, native_kvm: {{{field}: RECOGNIZABLE_VALUE}}}}"),
            );
            let error = WorkerConfig::parse(&yaml).unwrap_err().to_string();
            assert!(
                error.contains("Ed25519 boot signing and signed directories were removed"),
                "{field}: {error}"
            );
            assert!(!error.contains("RECOGNIZABLE_VALUE"));
        }
    }

    #[test]
    fn startup_rejects_manual_pesign_capability() -> Result<()> {
        let config = WorkerConfig::parse(&YAML.replace(
            "pool: default",
            "pool: default, capabilities: [pesign-followup-v1]",
        ))?;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("probed pesign followup capability")
        );
        Ok(())
    }

    #[test]
    fn startup_rejects_manual_recipe_check_capabilities() -> Result<()> {
        for label in [
            "recipe-check-v1:rpm",
            "recipe-check-v1:debian",
            "recipe-check-v1:arch",
            "recipe-check-v1:alpine",
            "recipe-check-v1:yocto",
        ] {
            let config = WorkerConfig::parse(&YAML.replace(
                "pool: default",
                &format!("pool: default, capabilities: [{label}]"),
            ))?;
            let error = config.validate().unwrap_err().to_string();
            assert!(
                error.contains("verified recipe check capabilities"),
                "{label}: {error}"
            );
        }
        Ok(())
    }

    #[test]
    fn startup_rejects_root_paths_that_obs_build_would_split_or_expand() -> Result<()> {
        let mut config = WorkerConfig::parse(YAML)?;
        for path in [
            "/build roots",
            "/build\troots",
            "/build/*",
            "/build/r?",
            "/build/[ab]",
        ] {
            config.build.root_dir = path.into();
            let error = config.validate().unwrap_err().to_string();
            assert!(error.contains("shell glob characters"), "{path:?}: {error}");
        }
        Ok(())
    }

    #[test]
    fn startup_rejects_bad_tls_origins_and_incomplete_mtls() -> Result<()> {
        let mut config = WorkerConfig::parse(YAML)?;
        config.storage.trusted_origins[0] = "https://storage.example/path".to_owned();
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("storage.trusted_origins")
        );
        config.storage.trusted_origins[0] = "https://storage.example".to_owned();
        config.gateway.cert_file = Some("/configured.crt".into());
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("configured together")
        );
        config.gateway.url = "https://secret@gateway.example".to_owned();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("gateway.url"));
        assert!(!error.contains("secret@"));
        Ok(())
    }

    #[test]
    fn startup_enforces_private_secret_and_disjoint_directories() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut config = WorkerConfig::parse(YAML)?;
        let secret = dir.path().join("secret");
        let executable = dir.path().join("build");
        fs::write(&secret, b"test-secret")?;
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o640))?;
        fs::write(&executable, b"#!/bin/sh\n")?;
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))?;
        config.oidc.client_secret_file = secret.clone();
        config.build.obs_build = executable;
        config.build.root_dir = dir.path().join("roots");
        config.cache.dir = dir.path().join("cache");
        assert!(format!("{:#}", config.validate().unwrap_err()).contains("mode 0600"));

        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600))?;
        config.validate()?;
        config.plane()?;

        fs::create_dir(&config.build.root_dir)?;
        std::os::unix::fs::symlink(&config.build.root_dir, dir.path().join("alias"))?;
        config.cache.dir = dir.path().join("alias/cache");
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("non-overlapping")
        );
        Ok(())
    }
}
