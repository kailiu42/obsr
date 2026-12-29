//! Yocto job preparation and publication inputs, independent of obs-build.

mod cache;
mod kvm;
mod podman;
#[cfg(test)]
mod real_tests;
mod results;
mod workspace;

use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File},
    future::Future,
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, ensure};
use obsr_model::types::{MultibuildName, ProjectName};
use obsr_proto::{
    YOCTO_CAPABILITY,
    recipe_check::RecipeCheckFormat,
    worker::v1::{
        AssignJob, CancelMode, JobOutcome, RejectReason, ResourceGrant, ResourceTelemetry,
        YoctoBuildOutput, YoctoExecution, YoctoRelease, YoctoTask,
    },
    yocto::{YoctoTaskError, validate_task_for_session},
};
use obsr_storage_client::{
    layer_tree::{LayerCache, LayerCacheError, LayerTree},
    worker::{
        CacheClient, CacheError, CapabilitySource, DataPlaneError, TrustedOrigins, WorkerDataPlane,
        WorkerLayerSource,
    },
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, BufReader},
    net::UnixListener,
    time::{self, Instant, MissedTickBehavior},
};
use url::{Origin, Url};

use crate::{
    cgroup::JobCgroup,
    config::WorkerConfig,
    executor::{self, VmType},
    slot::{DrainCause, Job, Progress, SstateCounts},
};
pub(crate) use kvm::MEMORY_OVERHEAD as KVM_MEMORY_OVERHEAD;
use kvm::{Channels, Kvm};
use podman::Podman;
#[cfg(test)]
pub(crate) use tests::task as test_task;

const CACHE_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const GC_PERIOD: Duration = Duration::from_secs(600);
const PROGRESS_LINE_BYTES: usize = 4096;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(50);
const ACCEPTANCE_LIMIT: u64 = 64 * 1024;
pub(crate) const CHECK_CAPABILITY: &str = RecipeCheckFormat::Yocto.capability();

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    /// Dedicated local ext4/xfs directory on NVMe for disposable workspaces.
    pub(crate) workspace_dir: PathBuf,
    /// Trusted daemon-only cache directory, on the workspace filesystem.
    cache_dir: PathBuf,
    /// KVM only: path to the host's rootless virtiofs daemon.
    #[serde(default = "virtiofsd")]
    virtiofsd: PathBuf,
    /// Soft size limit for the shared trees and download blobs.
    #[serde(default = "cache_max")]
    cache_max_bytes: u64,
    /// Allowed source shard HTTPS origins.
    trusted_origins: Vec<String>,
    cachestore_url: String,
    cachestore_ca_file: Option<PathBuf>,
    executors: BTreeMap<Release, Image>,
    /// Absolute path to protected JSON acceptance records for the exact v2 executor tuples.
    recipe_check_acceptance: Option<PathBuf>,
    #[serde(default = "disk_reserve")]
    pub(crate) disk_reserve_bytes: u64,
    #[serde(default = "free_inodes")]
    min_free_inodes: u64,
    #[serde(default = "cache_age")]
    cache_retention_seconds: u64,
    #[serde(default = "writeback_interval")]
    writeback_seconds: u64,
    #[serde(default = "unit_log_limit")]
    unit_log_bytes: u64,
    #[serde(default = "cache_object_limit")]
    cache_object_bytes: u64,
}

fn disk_reserve() -> u64 {
    8 * 1024 * 1024 * 1024
}

fn virtiofsd() -> PathBuf {
    "/usr/libexec/virtiofsd".into()
}
fn free_inodes() -> u64 {
    100_000
}
fn cache_age() -> u64 {
    7 * 86_400
}
fn cache_max() -> u64 {
    32 * 1024 * 1024 * 1024
}
fn writeback_interval() -> u64 {
    30
}
fn unit_log_limit() -> u64 {
    1024 * 1024
}
fn cache_object_limit() -> u64 {
    2 * 1024 * 1024 * 1024
}

#[derive(Clone, Copy, Debug, Deserialize, JsonSchema, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "lowercase")]
enum Release {
    Kirkstone,
    Scarthgap,
}

impl Release {
    fn from_wire(value: i32) -> Option<Self> {
        match YoctoRelease::try_from(value).ok()? {
            YoctoRelease::Kirkstone => Some(Self::Kirkstone),
            YoctoRelease::Scarthgap => Some(Self::Scarthgap),
            YoctoRelease::Unspecified => None,
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Image {
    image: Option<String>,
    manifest: Option<PathBuf>,
    digest: String,
    /// Exact BitBake snapshot commits routed to this release for schema 2 only.
    #[serde(default)]
    check_bitbake_commits: HashSet<String>,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum CheckBackend {
    Kvm,
    Podman,
}

impl CheckBackend {
    fn from_vm(vm: VmType) -> Option<Self> {
        match vm {
            VmType::Kvm => Some(Self::Kvm),
            VmType::Podman => Some(Self::Podman),
            VmType::Kube => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckAcceptance {
    release: Release,
    executor_image: String,
    bitbake_commit: String,
    backend: CheckBackend,
    enabled_failure_run: String,
    disabled_success_run: String,
    enabled_success_run: String,
}

impl CheckAcceptance {
    fn matches(&self, release: Release, image: &str, commit: &str, backend: CheckBackend) -> bool {
        let failed = self.enabled_failure_run.trim();
        let skipped = self.disabled_success_run.trim();
        let passed = self.enabled_success_run.trim();
        self.release == release
            && self.executor_image == image
            && self.bitbake_commit == commit
            && self.backend == backend
            && [failed, skipped, passed]
                .into_iter()
                .all(|id| !id.is_empty())
            && failed != skipped
            && failed != passed
            && skipped != passed
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Session {
    pub(crate) revision: u32,
    pub(crate) yocto: bool,
    pub(crate) checks: bool,
}

impl Session {
    pub(crate) fn validate(self, task: &YoctoTask) -> Result<(), YoctoTaskError> {
        validate_task_for_session(task, self.revision, |label| match label {
            YOCTO_CAPABILITY => self.yocto,
            CHECK_CAPABILITY => self.checks,
            _ => false,
        })
    }
}

pub(crate) fn same_check_policy(old: &YoctoTask, new: &YoctoTask) -> bool {
    if old.check_disabled_units != new.check_disabled_units {
        return false;
    }
    if old.check_disabled_units.is_empty() {
        return true;
    }
    matches!((&old.execution, &new.execution), (Some(old), Some(new))
        if old.release == new.release
            && old.executor_image == new.executor_image
            && matches!((&old.bitbake, &new.bitbake), (Some(old), Some(new))
                if old.commit == new.commit))
}

impl Settings {
    pub(crate) fn validate(&self, vm: VmType) -> Result<()> {
        for path in [&self.workspace_dir, &self.cache_dir] {
            ensure!(
                path.is_absolute()
                    && path.file_name().is_some()
                    && !path
                        .components()
                        .any(|component| component == Component::ParentDir)
                    && path.to_str().is_some_and(|path| {
                        !path
                            .chars()
                            .any(|ch| ch.is_control() || matches!(ch, ',' | ':'))
                    }),
                "yocto directories must be absolute and safe as mount arguments"
            );
        }
        ensure!(
            !self.workspace_dir.starts_with(&self.cache_dir)
                && !self.cache_dir.starts_with(&self.workspace_dir),
            "yocto workspace and cache must be disjoint"
        );
        ensure!(
            !self.trusted_origins.is_empty(),
            "yocto.trusted_origins is empty"
        );
        TrustedOrigins::new(self.trusted_origins.iter().map(String::as_str))?;
        let _ = CacheClient::builder(&self.cachestore_url)?;
        ensure!(
            !self.executors.is_empty()
                && self
                    .executors
                    .values()
                    .all(|image| valid_digest(&image.digest)),
            "yocto.executors requires sha256 OCI manifest digests"
        );
        ensure!(
            self.recipe_check_acceptance
                .as_ref()
                .is_none_or(|path| path.is_absolute() && path.file_name().is_some()),
            "yocto.recipe_check_acceptance must be an absolute file path"
        );
        ensure!(
            self.executors.values().all(|image| image
                .check_bitbake_commits
                .iter()
                .all(|commit| valid_hex(commit, 40))),
            "yocto.executors.check_bitbake_commits requires 40 lowercase hex digits"
        );
        match vm {
            VmType::Podman => ensure!(
                self.executors.values().all(|image| image.manifest.is_none()
                    && image.image.as_ref().is_some_and(|reference| {
                        !reference.is_empty()
                            && !reference.starts_with('-')
                            && !reference.contains('@')
                            && !reference
                                .chars()
                                .any(|c| c.is_control() || c.is_whitespace())
                    })),
                "Podman Yocto executors require local image references"
            ),
            VmType::Kvm => ensure!(
                self.virtiofsd.is_absolute()
                    && self.executors.values().all(|image| {
                        image.image.is_none()
                            && image.manifest.as_ref().is_some_and(|path| {
                                path.is_absolute() && path.file_name().is_some()
                            })
                    }),
                "KVM Yocto executors require absolute release manifest and virtiofsd paths"
            ),
            VmType::Kube => anyhow::bail!("Kubernetes is not a Yocto executor backend"),
        }
        ensure!(
            self.min_free_inodes > 0
                && self.cache_retention_seconds > 0
                && self.cache_max_bytes > 0
                && (1..=86_400).contains(&self.writeback_seconds)
                && self.unit_log_bytes > 0
                && self.cache_object_bytes > 0,
            "invalid Yocto workspace or cache limits"
        );
        Ok(())
    }

    pub(crate) fn checks_qualified(&self, vm: VmType) -> bool {
        let (Some(path), Some(backend)) =
            (&self.recipe_check_acceptance, CheckBackend::from_vm(vm))
        else {
            return false;
        };
        let records: Vec<CheckAcceptance> =
            match crate::recipe_checks::load_protected(path, ACCEPTANCE_LIMIT) {
                Ok(records) => records,
                Err(error) => {
                    tracing::warn!(%error, "Yocto recipe check qualification unavailable");
                    return false;
                }
            };
        !self.executors.is_empty()
            && self.executors.iter().all(|(&release, image)| {
                !image.check_bitbake_commits.is_empty()
                    && image.check_bitbake_commits.iter().all(|commit| {
                        records
                            .iter()
                            .any(|record| record.matches(release, &image.digest, commit, backend))
                    })
            })
    }

    fn allows_checks(&self, context: &YoctoExecution) -> bool {
        Release::from_wire(context.release)
            .and_then(|release| self.executors.get(&release))
            .is_some_and(|image| {
                image.digest == context.executor_image
                    && context.bitbake.as_ref().is_some_and(|bitbake| {
                        image.check_bitbake_commits.contains(&bitbake.commit)
                    })
            })
    }

    fn task_checks_qualified(&self, context: &YoctoExecution, vm: VmType) -> bool {
        self.allows_checks(context) && self.checks_qualified(vm)
    }

    pub(crate) fn clients(
        &self,
        config: &WorkerConfig,
    ) -> Result<(
        HashSet<Origin>,
        WorkerDataPlane,
        CacheClient,
        reqwest::Client,
    )> {
        let trust = TrustedOrigins::new(self.trusted_origins.iter().map(String::as_str))?;
        let plane = config.plane_with_origins(trust)?;
        let origins = self
            .trusted_origins
            .iter()
            .map(|origin| Url::parse(origin).map(|url| url.origin()))
            .collect::<Result<_, _>>()?;
        let mut cache = CacheClient::builder(&self.cachestore_url)?;
        let mut probe = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(CACHE_PROBE_TIMEOUT);
        let pem = self
            .cachestore_ca_file
            .as_ref()
            .map(fs::read)
            .transpose()
            .context("reading yocto.cachestore_ca_file")?;
        if let Some(pem) = &pem {
            cache = cache.ca_pem(pem);
            probe = probe.tls_certs_only(reqwest::Certificate::from_pem_bundle(pem)?);
        }
        Ok((origins, plane, cache.build()?, probe.build()?))
    }
}

struct Executor {
    digest: String,
    backend: Backend,
}

pub(crate) struct Mount {
    pub source: PathBuf,
    pub destination: PathBuf,
    pub readonly: bool,
}

pub(crate) struct Run<'a> {
    pub worker: &'a str,
    pub slot: u32,
    pub root: &'a Path,
    pub workspace: &'a Path,
    pub mounts: &'a [Mount],
    pub request: &'a [u8],
    pub grant: &'a ResourceGrant,
    pub group: &'a JobCgroup,
    pub build_timeout: Duration,
    pub kill_grace: Duration,
    pub reserve_bytes: u64,
    pub reserve_inodes: u64,
    pub log_limit: u64,
}

pub(crate) struct RunResult {
    pub stdout: Vec<u8>,
    pub outcome: JobOutcome,
    pub telemetry: ResourceTelemetry,
    pub cancelled: bool,
    drain: Option<DrainCause>,
}

enum Backend {
    Podman(Podman),
    Kvm(Kvm),
}

impl Backend {
    fn channels(&self) -> Result<Option<Channels>> {
        match self {
            Self::Podman(_) => Ok(None),
            Self::Kvm(_) => Channels::bind().map(Some),
        }
    }

    async fn run(
        &self,
        spec: Run<'_>,
        channels: Option<&Channels>,
        stop: tokio::sync::watch::Receiver<CancelMode>,
    ) -> Result<RunResult> {
        match self {
            Self::Podman(backend) => backend.run(spec, stop).await,
            Self::Kvm(backend) => {
                backend
                    .run(spec, channels.context("missing KVM channels")?, stop)
                    .await
            }
        }
    }
}

fn valid_digest(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(|digest| valid_hex(digest, 64))
}

fn valid_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) struct Host {
    trust: HashSet<Origin>,
    plane: WorkerDataPlane,
    cache: CacheClient,
    layers: LayerCache,
    executors: BTreeMap<Release, Executor>,
    workspaces: PathBuf,
    cache_dir: PathBuf,
    disk_reserve_bytes: u64,
    min_free_inodes: u64,
    _workspace_lock: File,
    _cache_lock: File,
    _hooks: Option<tempfile::TempDir>,
    _gc: tokio_util::task::AbortOnDropHandle<()>,
}

impl Host {
    pub(crate) async fn open(settings: &Settings, config: &WorkerConfig) -> Result<Self> {
        let (trust, plane, cache, probe) = settings.clients(config)?;
        let workspace_lock = private_dir(&settings.workspace_dir)?;
        let cache_lock = private_dir(&settings.cache_dir)?;
        ensure!(
            workspace_lock.metadata()?.dev() == cache_lock.metadata()?.dev(),
            "yocto cache and workspace must share a filesystem for download hard links"
        );
        ensure!(
            !settings.workspace_dir.starts_with(&config.build.root_dir)
                && !config.build.root_dir.starts_with(&settings.workspace_dir)
                && !settings.cache_dir.starts_with(&config.build.root_dir)
                && !config.build.root_dir.starts_with(&settings.cache_dir),
            "yocto directories must not overlap build.root_dir"
        );
        let hooks = if config.build.vm_type == VmType::Podman {
            Podman::cleanup_worker(&config.worker.id, config.build.kill_grace).await?;
            Some(tempfile::tempdir_in(&settings.cache_dir)?)
        } else {
            Kvm::probe(&settings.virtiofsd).await?;
            None
        };
        let mut executors = BTreeMap::new();
        for (&release, image) in &settings.executors {
            let backend = if let Some(hooks) = &hooks {
                Backend::Podman(
                    Podman::preflight(
                        image.image.as_deref().context("missing Yocto OCI image")?,
                        &image.digest,
                        hooks.path(),
                    )
                    .await?,
                )
            } else {
                let manifest = image
                    .manifest
                    .clone()
                    .context("missing KVM release manifest")?;
                let digest = image.digest.clone();
                let virtiofsd = settings.virtiofsd.clone();
                Backend::Kvm(
                    tokio::task::spawn_blocking(move || {
                        Kvm::load(&manifest, &digest, release, virtiofsd)
                    })
                    .await??,
                )
            };
            executors.insert(
                release,
                Executor {
                    digest: image.digest.clone(),
                    backend,
                },
            );
        }
        let response = probe
            .get(&settings.cachestore_url)
            .send()
            .await
            .map_err(|error| error.without_url())
            .context("connecting to the configured Yocto cachestore")?;
        ensure!(
            !response.status().is_server_error(),
            "Yocto cachestore is unavailable"
        );
        let layers = LayerCache::open(settings.cache_dir.join("layers")).await?;
        let collector = layers.clone();
        let age = Duration::from_secs(settings.cache_retention_seconds);
        let limit = settings.cache_max_bytes;
        let gc_dir = settings.cache_dir.clone();
        let gc = tokio::spawn(async move {
            let mut ticks = time::interval(GC_PERIOD);
            ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
            loop {
                ticks.tick().await;
                if collect_cache(&collector, &gc_dir, age, limit)
                    .await
                    .is_err()
                {
                    tracing::warn!("Yocto layer cache garbage collection failed");
                }
            }
        });
        Ok(Self {
            trust,
            plane,
            cache,
            layers,
            executors,
            workspaces: settings.workspace_dir.clone(),
            cache_dir: settings.cache_dir.clone(),
            disk_reserve_bytes: settings.disk_reserve_bytes,
            min_free_inodes: settings.min_free_inodes,
            _workspace_lock: workspace_lock,
            _cache_lock: cache_lock,
            _hooks: hooks,
            _gc: tokio_util::task::AbortOnDropHandle::new(gc),
        })
    }

    pub(crate) fn cleanup_workspaces(&self) -> Result<()> {
        for entry in fs::read_dir(&self.workspaces)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(slot) = name.to_str().and_then(|s| s.parse::<u32>().ok())
                && name == slot.to_string().as_str()
            {
                workspace::cleanup(&entry.path())?;
            }
        }
        ensure!(
            workspace::check(
                &self.workspaces,
                0,
                self.disk_reserve_bytes,
                self.min_free_inodes
            )?,
            "yocto workspace has insufficient disk space or inodes"
        );
        Ok(())
    }

    pub(crate) fn admit(
        &self,
        assignment: &AssignJob,
        charged_disk: u64,
    ) -> Result<(), RejectReason> {
        let invalid = RejectReason::InvalidGrant;
        let task = assignment.yocto_task.as_ref().ok_or(invalid)?;
        if !assignment.buildinfo.is_empty() {
            return Err(invalid);
        }
        let execution = task.execution.as_ref().ok_or(invalid)?;
        let backend = self.executor(execution).ok_or(invalid)?;
        if matches!(backend, Backend::Kvm(_)) {
            kvm::Budget::from_grant(assignment.grant.as_ref().ok_or(invalid)?)
                .map_err(|_| invalid)?;
        }
        match workspace::check(
            &self.workspaces,
            charged_disk,
            self.disk_reserve_bytes,
            self.min_free_inodes,
        ) {
            Ok(true) => Ok(()),
            Ok(false) | Err(_) => Err(RejectReason::InsufficientResources),
        }
    }

    pub(crate) fn validate(
        &self,
        task: &YoctoTask,
        config: &WorkerConfig,
        session: Session,
    ) -> Result<()> {
        let context = validate_context(task, &self.trust, session)?;
        ensure!(self.executor(context).is_some(), "missing Yocto executor");
        if !task.check_disabled_units.is_empty() {
            ensure!(
                config.yocto.as_ref().is_some_and(|settings| {
                    settings.task_checks_qualified(context, config.build.vm_type)
                }),
                "Yocto executor is not qualified to disable recipe checks"
            );
        }
        Ok(())
    }

    fn executor(&self, context: &YoctoExecution) -> Option<&Backend> {
        let executor = self.executors.get(&Release::from_wire(context.release)?)?;
        (executor.digest == context.executor_image).then_some(&executor.backend)
    }

    async fn tree(
        &self,
        url: &str,
        project: &str,
        snapshot: i64,
        cap: &impl CapabilitySource,
    ) -> Result<LayerTree, PreparationFailure> {
        let url = trusted_url(url, &self.trust).map_err(|_| PreparationFailure::Input)?;
        let project = ProjectName::try_from(project).map_err(|_| PreparationFailure::Input)?;
        let manifest = self
            .plane
            .layer_manifest(&url, &project, snapshot, cap)
            .await
            .map_err(|_| PreparationFailure::Input)?;
        let source = WorkerLayerSource::new(&self.plane, &url, &project, snapshot, cap, &manifest);
        self.layers
            .assemble(manifest, &source)
            .await
            .map_err(|error| match error {
                LayerCacheError::Io(_)
                | LayerCacheError::CrossDevice
                | LayerCacheError::LinkLimit => PreparationFailure::Host(error.into()),
                _ => PreparationFailure::Input,
            })
    }
}

async fn collect_cache(cache: &LayerCache, root: &Path, age: Duration, limit: u64) -> Result<()> {
    let root = root.to_owned();
    let cutoff = tokio::task::spawn_blocking(move || -> Result<_> {
        let overflow = workspace::usage(&root)? > limit;
        let now = SystemTime::now();
        let cutoff = if overflow {
            now
        } else {
            now.checked_sub(age).unwrap_or(SystemTime::UNIX_EPOCH)
        };
        let blobs = root.join("download-blobs");
        if blobs.try_exists()? {
            for entry in fs::read_dir(blobs)? {
                let entry = entry?;
                let metadata = entry.path().symlink_metadata()?;
                if metadata.is_file()
                    && metadata.nlink() == 1
                    && metadata.modified()? < cutoff
                    && entry.file_name().as_encoded_bytes().len() == 64
                {
                    fs::remove_file(entry.path())?;
                }
            }
        }
        Ok(cutoff)
    })
    .await??;
    cache.gc(cutoff).await?;
    Ok(())
}

fn private_dir(path: &Path) -> Result<File> {
    if !path.try_exists()? {
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(path)?;
    }
    let metadata = path.symlink_metadata()?;
    ensure!(
        metadata.is_dir()
            && metadata.permissions().mode() & 0o077 == 0
            && metadata.uid() == rustix::process::geteuid().as_raw(),
        "Yocto storage requires a worker-owned private directory"
    );
    let file = File::open(path)?;
    file.try_lock()?;
    Ok(file)
}

fn trusted_url(raw: &str, trust: &HashSet<Origin>) -> Result<Url> {
    // validate_task checks the base URL's lexical constraints; the same
    // allowlist also gates the Client immediately before sending credentials.
    let url = Url::parse(raw).map_err(|_| anyhow::anyhow!("invalid Yocto storage origin"))?;
    ensure!(
        trust.contains(&url.origin()),
        "untrusted Yocto storage origin"
    );
    Ok(url)
}

fn validate_context<'a>(
    task: &'a YoctoTask,
    trust: &HashSet<Origin>,
    session: Session,
) -> Result<&'a YoctoExecution> {
    session.validate(task)?;
    for unit in &task.units {
        MultibuildName::try_from(unit.as_str())?;
    }
    let execution = task.execution.as_ref().context("missing Yocto execution")?;
    let bitbake = execution
        .bitbake
        .as_ref()
        .context("missing BitBake snapshot")?;
    trusted_url(&bitbake.storage_url, trust)?;
    for layer in &task.layers {
        trusted_url(&layer.storage_url, trust)?;
    }
    Ok(execution)
}

#[derive(Serialize)]
struct Request<'a> {
    schema_version: u32,
    bitbake_commit: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    core_project: Option<&'a str>,
    machine: &'a str,
    distro: &'a str,
    targets: &'a [String],
    local_conf: &'a str,
    revisions: &'a BTreeMap<String, String>,
    layers: Vec<Layer<'a>>,
    units: &'a [String],
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    check_disabled_units: &'a [String],
    jobs: u32,
    cache: RelayConfig,
}

#[derive(Serialize)]
struct Layer<'a> {
    project: &'a str,
    mount: &'a str,
    subdir: &'a str,
    commit: &'a str,
}

#[derive(Serialize)]
struct RelayConfig {
    sstate: Endpoint,
    hashserv: Endpoint,
    prserv: Endpoint,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum Endpoint {
    Unix(&'static str),
    Vsock(u32),
}

fn request(
    task: &YoctoTask,
    context: &YoctoExecution,
    jobs: u32,
    ports: Option<[u32; 3]>,
) -> Result<Vec<u8>> {
    let bitbake = context
        .bitbake
        .as_ref()
        .context("missing BitBake snapshot")?;
    Ok(serde_json::to_vec(&Request {
        schema_version: task.schema_version,
        bitbake_commit: &bitbake.commit,
        core_project: context.core_project.as_deref(),
        machine: &context.machine,
        distro: &context.distro,
        targets: &context.targets,
        local_conf: &context.local_conf,
        revisions: &context.revisions,
        layers: task
            .layers
            .iter()
            .map(|layer| Layer {
                project: &layer.project,
                mount: &layer.mount,
                subdir: if layer.subdir.is_empty() {
                    "."
                } else {
                    &layer.subdir
                },
                commit: &layer.commit,
            })
            .collect(),
        units: &task.units,
        check_disabled_units: &task.check_disabled_units,
        jobs,
        cache: match ports {
            Some([sstate, hashserv, prserv]) => RelayConfig {
                sstate: Endpoint::Vsock(sstate),
                hashserv: Endpoint::Vsock(hashserv),
                prserv: Endpoint::Vsock(prserv),
            },
            None => RelayConfig {
                sstate: Endpoint::Unix("sstate.sock"),
                hashserv: Endpoint::Unix("hashserv.sock"),
                prserv: Endpoint::Unix("prserv.sock"),
            },
        },
    })?)
}

pub(crate) struct Completion {
    pub(crate) outcome: JobOutcome,
    pub(crate) output: Option<YoctoBuildOutput>,
    pub(crate) files: BTreeMap<String, PathBuf>,
    pub(crate) telemetry: Option<ResourceTelemetry>,
    pub(crate) drain: Option<DrainCause>,
    pub(crate) qualification_lost: bool,
}

impl Completion {
    fn failure(outcome: JobOutcome) -> Self {
        Self {
            outcome,
            output: None,
            files: BTreeMap::new(),
            telemetry: None,
            drain: None,
            qualification_lost: false,
        }
    }
}

fn backend_completion(finish: &mut RunResult, cleanup: Result<()>) -> Completion {
    let mut completion = Completion {
        telemetry: Some(std::mem::take(&mut finish.telemetry)),
        drain: finish.drain.take(),
        ..Completion::failure(finish.outcome)
    };
    if let Err(error) = cleanup {
        completion.outcome = JobOutcome::Badhost;
        completion.drain = Some(DrainCause::with_error("cgroup_cleanup", error));
    }
    completion
}

pub(crate) async fn execute(job: &Job, task: &YoctoTask, progress: Option<Progress>) -> Completion {
    match execute_job(job, task, progress).await {
        Ok(result) => result,
        Err(failure) => {
            let _ = executor::note(&job.root, failure.message).await;
            Completion {
                drain: Some(failure.cause),
                ..Completion::failure(JobOutcome::Badhost)
            }
        }
    }
}

struct ExecuteFailure {
    message: &'static str,
    cause: DrainCause,
}

#[derive(Debug, thiserror::Error)]
#[error("reaping Yocto VM processes")]
struct UnreapedProcess;

#[derive(Debug, thiserror::Error)]
#[error("removing the Yocto container")]
struct BackendCleanup;

impl ExecuteFailure {
    fn with_error(
        reason: &'static str,
        message: &'static str,
        error: impl Into<anyhow::Error>,
    ) -> Self {
        Self {
            message,
            cause: DrainCause::with_error(reason, error),
        }
    }
}

impl From<&'static str> for ExecuteFailure {
    fn from(message: &'static str) -> Self {
        Self {
            message,
            cause: DrainCause::with_error("yocto_setup", anyhow::anyhow!(message)),
        }
    }
}

async fn execute_job(
    job: &Job,
    task: &YoctoTask,
    progress: Option<Progress>,
) -> Result<Completion, ExecuteFailure> {
    let runtime = &job.runtime;
    let host = runtime
        .yocto
        .as_ref()
        .ok_or("missing Yocto host configuration")?;
    let config = &runtime.config;
    let settings = config.yocto.as_ref().ok_or("missing Yocto settings")?;
    let context = task.execution.as_ref().ok_or("missing Yocto execution")?;
    let backend = host.executor(context).ok_or("missing Yocto executor")?;
    let groups = runtime.cgroups.as_ref().ok_or(ExecuteFailure {
        message: "missing Yocto cgroup delegation",
        cause: DrainCause::new("cgroup_setup"),
    })?;
    let fallback;
    let grant = match &job.grant {
        Some(grant) => grant,
        None => {
            fallback = runtime.resources.yocto_grant(config);
            &fallback
        }
    };
    let charged = grant
        .charged
        .as_ref()
        .ok_or("missing Yocto resource limits")?;
    let directory = host.workspaces.join(job.slot.to_string());
    workspace::create(&directory).map_err(|error| {
        ExecuteFailure::with_error("yocto_workspace", "could not create Yocto workspace", error)
    })?;
    let work = directory.join("work");
    let result = async {
        let mut stop = job.cancel.clone();
        let prepared = tokio::select! {
            biased;
            _ = stop.wait_for(|mode| *mode != CancelMode::Unspecified) => {
                return Ok(Completion::failure(JobOutcome::Failed));
            }
            result = Prepared::new(host, job, task, context, &directory, &work, charged.disk_bytes) => result,
        };
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(failure) => {
                let (completion, reason) = failure.settlement();
                let _ = executor::note(&job.root, reason).await;
                return Ok(completion);
            }
        };
        // Input preparation can take time. Do not enter the backend if the
        // check evidence was withdrawn since the slot reported its start.
        if !task.check_disabled_units.is_empty()
            && !settings.task_checks_qualified(context, config.build.vm_type)
        {
            return Ok(Completion {
                qualification_lost: true,
                ..Completion::failure(JobOutcome::Failed)
            });
        }
        let sockets = directory.join("sockets");
        let spool = directory.join("spool");
        let relays = cache::relays(
            host.cache.clone(),
            job.cap.clone(),
            task,
            &sockets,
            &spool,
            settings.cache_object_bytes.min(charged.disk_bytes),
        )
        .map_err(|error| {
            ExecuteFailure::with_error("yocto_setup", "could not open Yocto cache relays", error)
        })?;
        let progress = progress.and_then(|progress| match cache::bind(&sockets, "progress") {
            Ok(listener) => Some((listener, progress)),
            Err(error) => {
                tracing::debug!(%error, "could not open Yocto progress relay");
                None
            }
        });
        let progress = async {
            if let Some((listener, progress)) = progress {
                report_progress(listener, &task.units, progress).await;
            }
            std::future::pending::<()>().await;
        };
        let channels = backend.channels().map_err(|error| {
            ExecuteFailure::with_error("yocto_setup", "could not open Yocto guest channels", error)
        })?;
        let request = request(task, context, grant.jobs, channels.as_ref().map(Channels::cache_ports))
            .map_err(|error| {
                ExecuteFailure::with_error("yocto_setup", "could not encode Yocto request", error)
            })?;
        let memory_limit = charged.memory_bytes.checked_add(
            if matches!(backend, Backend::Kvm(_)) { kvm::MEMORY_OVERHEAD } else { 0 }
        ).ok_or("Yocto memory grant exceeds accounting")?;
        let group = groups.create_yocto(job.slot, grant.cpu_limit_millis, memory_limit)
            .map_err(|error| {
                ExecuteFailure::with_error("cgroup_setup", "could not set up Yocto job cgroup", error)
            })?;
        let run = backend.run(Run {
            worker: &config.worker.id,
            slot: job.slot,
            root: &job.root,
            workspace: &directory,
            mounts: &prepared.mounts,
            request: &request,
            grant,
            group: &group,
            build_timeout: config.build.timeout,
            kill_grace: config.build.kill_grace,
            reserve_bytes: settings.disk_reserve_bytes,
            reserve_inodes: settings.min_free_inodes,
            log_limit: config.build.logsizelimit,
        }, channels.as_ref(), job.cancel.clone());
        tokio::pin!(run);
        let mut sent = HashSet::new();
        let interval = Duration::from_secs(settings.writeback_seconds);
        let writes = async {
            let mut ticks = time::interval_at(Instant::now() + interval, interval);
            ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
            loop {
                ticks.tick().await;
                writeback(host, job, task, &work, &spool, &mut sent, settings.cache_object_bytes).await;
            }
        };
        let finished = tokio::select! {
            biased;
            result = &mut run => result,
            () = progress => unreachable!("progress relay stays idle when unavailable"),
            () = writes => unreachable!("writeback loop does not terminate"),
        };
        let cleanup = group.cleanup(config.build.kill_grace).await;
        drop(relays);
        if cleanup.is_err() {
            let _ = executor::note(&job.root, "Yocto cgroup cleanup failed; draining").await;
        }
        let mut finish = match finished {
            Ok(finish) => finish,
            Err(error) => {
                let cause = if let Err(cleanup) = cleanup {
                    DrainCause::with_error("cgroup_cleanup", cleanup.context(error))
                } else if error.is::<UnreapedProcess>() {
                    DrainCause::with_error("unreaped_process", error)
                } else if error.is::<BackendCleanup>() {
                    DrainCause::with_error("yocto_backend_cleanup", error)
                } else {
                    DrainCause::with_error("yocto_execution", error)
                };
                return Err(ExecuteFailure {
                    message: "Yocto execution or teardown failed",
                    cause,
                });
            }
        };
        let mut completion = backend_completion(&mut finish, cleanup);
        if completion.drain.is_some() || finish.cancelled {
            return Ok(completion);
        }
        let mut cancelled = job.cancel.clone();
        tokio::select! {
            biased;
            _ = cancelled.wait_for(|mode| *mode != CancelMode::Unspecified) => {}
            _ = time::timeout(interval, writeback(host, job, task, &work, &spool, &mut sent, settings.cache_object_bytes)) => {}
        }
        if !finish.stdout.is_empty() {
            match results::collect(task, &work, &job.root, &finish.stdout, settings.unit_log_bytes,
                config.build.logsizelimit, charged.disk_bytes).await
            {
                Ok(report) => {
                    completion.outcome = report.outcome;
                    completion.files = report.files;
                    completion.output = Some(report.output);
                    return Ok(completion);
                }
                Err(_) => {
                    completion.outcome = JobOutcome::Failed;
                    let _ = executor::note(&job.root, "invalid Yocto result report").await;
                }
            }
        } else {
            completion.outcome = JobOutcome::Failed;
        }
        let _ = results::logs(task, &work, &job.root, settings.unit_log_bytes, config.build.logsizelimit).await;
        Ok(completion)
    }.await;
    if let Err(error) = workspace::cleanup(&directory) {
        let _ = executor::note(&job.root, "Yocto workspace cleanup failed; draining").await;
        let cause = DrainCause::with_error("yocto_workspace_cleanup", error);
        return result.map(|mut completion| {
            completion.drain.get_or_insert(cause);
            completion
        });
    }
    result
}

struct Prepared {
    mounts: Vec<Mount>,
    _trees: Vec<LayerTree>,
}

#[derive(Debug)]
enum PreparationFailure {
    Host(anyhow::Error),
    Input,
}

impl PreparationFailure {
    fn settlement(self) -> (Completion, &'static str) {
        match self {
            Self::Host(error) => (
                Completion {
                    drain: Some(DrainCause::with_error("yocto_input_storage", error)),
                    ..Completion::failure(JobOutcome::Badhost)
                },
                "Yocto worker could not prepare local storage",
            ),
            Self::Input => (
                Completion::failure(JobOutcome::Failed),
                "Yocto input preparation failed",
            ),
        }
    }

    fn download(error: anyhow::Error) -> Self {
        if let Some(CacheError::Transfer(DataPlaneError::Io(io_error))) =
            error.downcast_ref::<CacheError>()
        {
            // Crossing the grant is an input failure, not a worker fault.
            return if io_error
                .get_ref()
                .is_some_and(|source| source.is::<cache::TransferLimit>())
            {
                Self::Input
            } else {
                Self::Host(error)
            };
        }
        if error.is::<io::Error>()
            || error.is::<rustix::io::Errno>()
            || error.is::<tempfile::PersistError>()
        {
            Self::Host(error)
        } else {
            Self::Input
        }
    }
}

async fn prepare_workspace(
    directory: &Path,
    work: &Path,
    commit: &str,
) -> Result<(), PreparationFailure> {
    let bitbake = directory.join("bitbake");
    for path in [
        work,
        &directory.join("downloads"),
        &bitbake,
        &directory.join("sockets"),
        &directory.join("spool"),
        &bitbake.join("source"),
    ] {
        tokio::fs::create_dir(path)
            .await
            .map_err(|error| PreparationFailure::Host(error.into()))?;
    }
    tokio::fs::write(bitbake.join("commit"), commit)
        .await
        .map_err(|error| PreparationFailure::Host(error.into()))
}

impl Prepared {
    async fn new(
        host: &Host,
        job: &Job,
        task: &YoctoTask,
        context: &YoctoExecution,
        directory: &Path,
        work: &Path,
        disk_limit: u64,
    ) -> Result<Self, PreparationFailure> {
        let mirror = directory.join("downloads");
        let bitbake = directory.join("bitbake");
        let sockets = directory.join("sockets");
        let bb = context.bitbake.as_ref().ok_or(PreparationFailure::Input)?;
        prepare_workspace(directory, work, &bb.commit).await?;
        let bb_tree = host
            .tree(&bb.storage_url, &bb.project, bb.snapshot_id, &job.cap)
            .await?;
        let mut mounts = vec![
            Mount {
                source: work.to_owned(),
                destination: "/obsr/work".into(),
                readonly: false,
            },
            Mount {
                source: mirror.clone(),
                destination: "/obsr/downloads".into(),
                readonly: true,
            },
            Mount {
                source: sockets,
                destination: "/obsr/sockets".into(),
                readonly: true,
            },
            Mount {
                source: bitbake,
                destination: "/obsr/bitbake".into(),
                readonly: true,
            },
            Mount {
                source: bb_tree.path().to_owned(),
                destination: "/obsr/bitbake/source".into(),
                readonly: true,
            },
        ];
        let mut trees = Vec::with_capacity(task.layers.len() + 1);
        trees.push(bb_tree);
        for layer in &task.layers {
            let tree = host
                .tree(
                    &layer.storage_url,
                    &layer.project,
                    layer.snapshot_id,
                    &job.cap,
                )
                .await?;
            mounts.push(Mount {
                source: tree.path().to_owned(),
                destination: Path::new("/obsr/layers").join(&layer.mount),
                readonly: true,
            });
            trees.push(tree);
        }
        cache::downloads(
            &host.cache,
            &job.cap,
            task,
            &host.cache_dir,
            &mirror,
            disk_limit,
        )
        .await
        .map_err(PreparationFailure::download)?;
        Ok(Self {
            mounts,
            _trees: trees,
        })
    }
}

async fn writeback(
    host: &Host,
    job: &Job,
    task: &YoctoTask,
    work: &Path,
    spool: &Path,
    sent: &mut HashSet<String>,
    max_bytes: u64,
) {
    if cache::writeback(&host.cache, &job.cap, task, work, spool, sent, max_bytes)
        .await
        .is_err()
    {
        metrics::counter!("obsr_worker_yocto_sstate_writeback_errors_total").increment(1);
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProgressLine {
    unit: String,
    completed: u64,
    total: u64,
    // Malformed optional telemetry must not invalidate otherwise valid progress.
    #[serde(default, deserialize_with = "progress_counter")]
    sstate_hits: Option<u64>,
    #[serde(default, deserialize_with = "progress_counter")]
    sstate_queries: Option<u64>,
}

fn progress_counter<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<u64>, D::Error> {
    Ok(serde_json::Value::deserialize(deserializer)?.as_u64())
}

struct ProgressRelay {
    progress: Progress,
    next: Instant,
    sstate: Option<SstateCounts>,
    pending: Option<ProgressLine>,
}

impl ProgressRelay {
    fn record(&mut self, line: ProgressLine) {
        let previous = self.sstate;
        if let (Some(hits), Some(queries)) = (line.sstate_hits, line.sstate_queries)
            && hits <= queries
            // Both matches and misses can only accumulate across batches.
            && previous.is_none_or(|counts| {
                hits >= counts.hits && queries - hits >= counts.queries - counts.hits
            })
        {
            self.sstate = Some(SstateCounts { hits, queries });
        }
        if Instant::now() >= self.next {
            self.pending = None;
            self.send(line);
        } else if previous != self.sstate || self.pending.is_some() {
            self.pending = Some(line);
        }
    }

    fn send(&mut self, line: ProgressLine) {
        self.next = Instant::now() + PROGRESS_INTERVAL;
        self.progress
            .report(&line.unit, line.completed, line.total, self.sstate);
    }

    async fn while_waiting<T>(&mut self, io: impl Future<Output = T>) -> T {
        if self.pending.is_some() {
            tokio::pin!(io);
            tokio::select! {
                biased;
                () = time::sleep_until(self.next) => {
                    if let Some(line) = self.pending.take() {
                        self.send(line);
                    }
                }
                result = &mut io => return result,
            }
            // Keep the same read and timeout after flushing a pending sample.
            io.await
        } else {
            io.await
        }
    }
}

async fn report_progress(listener: UnixListener, units: &[String], progress: Progress) {
    let mut relay = ProgressRelay {
        progress,
        next: Instant::now(),
        sstate: None,
        pending: None,
    };
    let mut bytes = Vec::new();
    while let Ok((stream, _)) = relay.while_waiting(listener.accept()).await {
        let mut reader = BufReader::new(stream);
        loop {
            bytes.clear();
            let mut line = (&mut reader).take(PROGRESS_LINE_BYTES as u64 + 1);
            let Ok(Ok(size)) = relay
                .while_waiting(time::timeout(
                    Duration::from_secs(120),
                    line.read_until(b'\n', &mut bytes),
                ))
                .await
            else {
                break;
            };
            if size == 0 || size > PROGRESS_LINE_BYTES || !bytes.ends_with(b"\n") {
                break;
            }
            if let Ok(record) = serde_json::from_slice::<ProgressLine>(&bytes)
                && record.total > 0
                && record.completed <= record.total
                && units.contains(&record.unit)
            {
                relay.record(record);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use obsr_proto::worker::v1::{YoctoBitbakeSnapshot, YoctoLayerSnapshot, YoctoMode};
    use tokio::{io::AsyncWriteExt as _, net::UnixStream};

    #[tokio::test]
    async fn yocto_progress_flushes_last_snapshot_without_another_task_or_connection() -> Result<()>
    {
        let units = ["app".to_owned(), "image".to_owned()];
        let (progress, _lease, _cancel, mut updates) = crate::slot::test_progress(&units);
        let dir = tempfile::tempdir()?;
        let listener = cache::bind(dir.path(), "progress")?;
        let exchange = async {
            let mut client = UnixStream::connect(dir.path().join("progress")).await?;
            client
                .write_all(
                    br#"{"unit":"app","completed":0,"total":2}
{"unit":"image","completed":0,"total":1,"sstate_hits":0,"sstate_queries":0}
{"unit":"unknown","completed":0,"total":1,"sstate_hits":10,"sstate_queries":10}
{"unit":"image","completed":2,"total":1,"sstate_hits":10,"sstate_queries":10}
{"unit":"image","completed":0,"total":1,"sstate_hits":2,"sstate_queries":3}
"#,
                )
                .await?;
            drop(client);
            let first = updates
                .recv()
                .await
                .context("missing legacy progress")?
                .body;
            assert_eq!(
                (first.unit.as_str(), first.sstate_hits, first.sstate_queries),
                ("app", None, None)
            );
            let next = updates
                .recv()
                .await
                .context("missing pending snapshot")?
                .body;
            assert_eq!(
                (
                    next.unit.as_str(),
                    next.completed,
                    next.sstate_hits,
                    next.sstate_queries
                ),
                ("image", 0, Some(2), Some(3))
            );
            Ok::<(), anyhow::Error>(())
        };
        tokio::select! {
            result = time::timeout(Duration::from_secs(2), exchange) => result?,
            () = report_progress(listener, &units, progress) => anyhow::bail!("progress relay exited"),
        }
    }

    #[tokio::test]
    async fn yocto_progress_preserves_last_valid_counts_and_fences_old_leases() -> Result<()> {
        let (progress, lease, cancel, mut updates) =
            crate::slot::test_progress(&["app".to_owned()]);
        let mut relay = ProgressRelay {
            progress,
            next: Instant::now(),
            sstate: None,
            pending: None,
        };
        let record = |relay: &mut ProgressRelay, optional: &str| -> Result<()> {
            relay.next = Instant::now();
            relay.record(serde_json::from_str(&format!(
                r#"{{"unit":"app","completed":1,"total":2{optional}}}"#
            ))?);
            Ok(())
        };

        record(&mut relay, r#","sstate_hits":0,"sstate_queries":0"#)?;
        let body = updates.try_recv()?.body;
        assert_eq!((body.sstate_hits, body.sstate_queries), (Some(0), Some(0)));
        record(&mut relay, r#","sstate_hits":0,"sstate_queries":6"#)?;
        let body = updates.try_recv()?.body;
        assert_eq!((body.sstate_hits, body.sstate_queries), (Some(0), Some(6)));
        record(&mut relay, r#","sstate_hits":3,"sstate_queries":9"#)?;
        let mut renewed = lease.send_replace(None).context("missing test lease")?;
        record(&mut relay, r#","sstate_hits":4,"sstate_queries":10"#)?;
        let body = updates.try_recv()?.body;
        assert_eq!(
            (body.lease_id, body.sstate_hits, body.sstate_queries),
            (1, Some(3), Some(9))
        );
        assert!(updates.try_recv().is_err());
        renewed.id += 1;
        lease.send_replace(Some(renewed));

        for optional in [
            "",
            r#","sstate_hits":4,"sstate_queries":10"#, // duplicate
            r#","sstate_hits":3,"sstate_queries":10"#, // regressed hit count
            r#","sstate_hits":4,"sstate_queries":9"#,  // regressed query count
            r#","sstate_hits":6,"sstate_queries":11"#, // regressed miss count
            r#","sstate_hits":11,"sstate_queries":10"#,
            r#","sstate_hits":4"#,
            r#","sstate_hits":"5","sstate_queries":11"#,
            r#","sstate_hits":-1,"sstate_queries":11"#,
            r#","sstate_hits":4,"sstate_queries":18446744073709551616"#,
        ] {
            record(&mut relay, optional)?;
            let body = updates.try_recv()?.body;
            assert_eq!(
                (
                    body.lease_id,
                    body.completed,
                    body.sstate_hits,
                    body.sstate_queries
                ),
                (2, 1, Some(4), Some(10)),
                "{optional}"
            );
        }
        cancel.send_replace(CancelMode::Kill);
        record(&mut relay, "")?;
        assert!(updates.try_recv().is_err());
        cancel.send_replace(CancelMode::Unspecified);
        renewed.deadline = Instant::now();
        lease.send_replace(Some(renewed));
        record(&mut relay, "")?;
        assert!(updates.try_recv().is_err());
        renewed.deadline = Instant::now() + Duration::from_secs(60);
        renewed.revision = obsr_proto::YOCTO_PROTOCOL_REVISION - 1;
        lease.send_replace(Some(renewed));
        record(&mut relay, "")?;
        assert!(updates.try_recv().is_err());
        Ok(())
    }

    #[test]
    fn successful_backend_with_failed_cgroup_cleanup_is_log_only_badhost() {
        let mut finish = RunResult {
            stdout: b"valid result would not be published".to_vec(),
            outcome: JobOutcome::Succeeded,
            telemetry: ResourceTelemetry {
                main_wall_ms: Some(15),
                ..Default::default()
            },
            cancelled: false,
            drain: None,
        };
        let result = backend_completion(
            &mut finish,
            Err(io::Error::from(io::ErrorKind::PermissionDenied).into()),
        );
        assert_eq!(result.outcome, JobOutcome::Badhost);
        assert_eq!(
            result.drain.as_ref().map(|cause| cause.reason),
            Some("cgroup_cleanup")
        );
        assert!(result.output.is_none() && result.files.is_empty());
        assert_eq!(
            result.telemetry.and_then(|sample| sample.main_wall_ms),
            Some(15)
        );
    }

    #[tokio::test]
    async fn workspace_creation_failure_drains_but_invalid_download_does_not() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let work = directory.path().join("work");
        fs::write(&work, b"already occupied")?;
        let failure = prepare_workspace(directory.path(), &work, "commit")
            .await
            .expect_err("directory creation must fail");
        let (host_failure, _) = failure.settlement();
        assert_eq!(host_failure.outcome, JobOutcome::Badhost);
        assert_eq!(
            host_failure.drain.as_ref().map(|cause| cause.reason),
            Some("yocto_input_storage")
        );

        let mut task = task();
        for path in ["source", "source/object.tar"] {
            task.inputs.push(obsr_proto::worker::v1::YoctoInputRef {
                kind: obsr_proto::worker::v1::YoctoInputKind::Download.into(),
                domain: 2,
                path: path.into(),
                sha256: "a".repeat(64),
            });
        }
        let client = CacheClient::builder("https://cache.example")?.build()?;
        let cap =
            obsr_proto::capability::CapabilityToken::try_from("obsrcap.test.fake".to_owned())?;
        let (_, cap) = tokio::sync::watch::channel(cap);
        let error = cache::downloads(&client, &cap, &task, directory.path(), &work, 1024)
            .await
            .expect_err("invalid cache input must be rejected before I/O");
        let (input_failure, _) = PreparationFailure::download(error).settlement();
        assert_eq!(input_failure.outcome, JobOutcome::Failed);
        assert!(input_failure.drain.is_none());
        Ok(())
    }

    pub(crate) fn task() -> YoctoTask {
        YoctoTask {
            schema_version: 1,
            plan_id: 7,
            mode: YoctoMode::Batch.into(),
            units: vec!["hello".into()],
            layers: vec![YoctoLayerSnapshot {
                project: "Test:Layer".into(),
                commit: "1".repeat(40),
                snapshot_id: 2,
                mount: "test".into(),
                storage_url: "https://layers.example/shard-1".into(),
                subdir: String::new(),
            }],
            execution: Some(YoctoExecution {
                release: YoctoRelease::Scarthgap.into(),
                executor_image: format!("sha256:{}", "a".repeat(64)),
                context_digest: "b".repeat(64),
                bitbake: Some(YoctoBitbakeSnapshot {
                    project: "Tools:BitBake".into(),
                    commit: "2".repeat(40),
                    snapshot_id: 3,
                    storage_url: "https://tools.example/shard-2".into(),
                }),
                machine: "qemux86-64".into(),
                distro: "nodistro".into(),
                targets: vec!["hello:compile".into()],
                local_conf: "IMAGE_FSTYPES = \"wic.zst\"\n".into(),
                domain_chain: vec![2, 1],
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    const V1_SESSION: Session = Session {
        revision: obsr_proto::YOCTO_PROTOCOL_REVISION,
        yocto: true,
        checks: false,
    };

    #[test]
    fn each_source_shard_must_be_authorized_before_mapping_request() -> Result<()> {
        let mut task = task();
        let mut origins = HashSet::from([Url::parse("https://tools.example")?.origin()]);
        assert!(validate_context(&task, &origins, V1_SESSION).is_err());
        origins.insert(Url::parse("https://layers.example")?.origin());
        let execution = validate_context(&task, &origins, V1_SESSION)?;
        let json: serde_json::Value = serde_json::from_slice(&request(&task, execution, 5, None)?)?;
        assert_eq!(
            json,
            serde_json::json!({
                "schema_version": 1,
                "bitbake_commit": "2".repeat(40),
                "machine": "qemux86-64",
                "distro": "nodistro",
                "targets": ["hello:compile"],
                "local_conf": "IMAGE_FSTYPES = \"wic.zst\"\n",
                "revisions": {},
                "layers": [{"project":"Test:Layer", "commit":"1".repeat(40), "mount":"test", "subdir":"."}],
                "units": ["hello"],
                "jobs": 5,
                "cache": {
                    "sstate": {"unix":"sstate.sock"}, "hashserv": {"unix":"hashserv.sock"},
                    "prserv": {"unix":"prserv.sock"}
                }
            })
        );
        task.layers[0].storage_url = "https://layers.example:444/shard-1".into();
        assert!(validate_context(&task, &origins, V1_SESSION).is_err());
        task.execution = None;
        assert!(validate_context(&task, &origins, V1_SESSION).is_err());
        Ok(())
    }

    #[test]
    fn schema_v2_serializes_only_the_exact_check_policy_addition() -> Result<()> {
        let mut task = task();
        let origins = HashSet::from([
            Url::parse("https://tools.example")?.origin(),
            Url::parse("https://layers.example")?.origin(),
        ]);
        let v1 = validate_context(&task, &origins, V1_SESSION)?;
        let mut expected: serde_json::Value =
            serde_json::from_slice(&request(&task, v1, 3, Some([4321, 4322, 4323]))?)?;

        task.schema_version = 2;
        task.check_disabled_units = vec!["hello".into(), "lib:native".into()];
        assert_eq!(
            V1_SESSION.validate(&task),
            Err(YoctoTaskError::UnsupportedSession)
        );
        let session = Session {
            checks: true,
            ..V1_SESSION
        };
        let v2 = validate_context(&task, &origins, session)?;
        let actual: serde_json::Value =
            serde_json::from_slice(&request(&task, v2, 3, Some([4321, 4322, 4323]))?)?;
        expected["schema_version"] = 2.into();
        expected["check_disabled_units"] = serde_json::json!(["hello", "lib:native"]);
        assert_eq!(actual, expected);

        task.check_disabled_units.swap(0, 1);
        assert_eq!(
            session.validate(&task),
            Err(YoctoTaskError::CheckDisabledUnitOrder)
        );
        Ok(())
    }

    #[test]
    fn worker_check_qualification_requires_all_configured_exact_tuples() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("acceptance.json");
        let image = format!("sha256:{}", "a".repeat(64));
        let other_image = format!("sha256:{}", "b".repeat(64));
        let commit = "2".repeat(40);
        let other_commit = "3".repeat(40);
        let settings: Settings = serde_json::from_value(serde_json::json!({
            "workspace_dir": root.path().join("work"),
            "cache_dir": root.path().join("cache"),
            "trusted_origins": ["https://layers.example"],
            "cachestore_url": "https://cache.example",
            "recipe_check_acceptance": path,
            "executors": {
                "scarthgap": {"digest": image, "check_bitbake_commits": [commit, other_commit]},
                "kirkstone": {"digest": other_image, "check_bitbake_commits": [commit]},
            }
        }))?;
        let entry = |release: &str, image: &str, commit: &str| {
            serde_json::json!({
                "release": release,
                "executor_image": image,
                "bitbake_commit": commit,
                "backend": "kvm",
                "enabled_failure_run": "fail",
                "disabled_success_run": "skip",
                "enabled_success_run": "pass"
            })
        };
        let mut records = vec![
            entry("scarthgap", &image, &commit),
            entry("scarthgap", &image, &other_commit),
            entry("kirkstone", &other_image, &commit),
        ];
        fs::write(&path, serde_json::to_vec(&records[..2])?)?;
        assert!(!settings.checks_qualified(VmType::Kvm));
        records[1]["bitbake_commit"] = serde_json::json!(commit);
        fs::write(&path, serde_json::to_vec(&records)?)?;
        assert!(!settings.checks_qualified(VmType::Kvm));
        records[1]["bitbake_commit"] = serde_json::json!(other_commit);
        records[2]["executor_image"] = serde_json::json!(image);
        fs::write(&path, serde_json::to_vec(&records)?)?;
        assert!(!settings.checks_qualified(VmType::Kvm));
        records[2]["executor_image"] = serde_json::json!(other_image);
        records[2]["enabled_success_run"] = serde_json::json!("skip");
        fs::write(&path, serde_json::to_vec(&records)?)?;
        assert!(!settings.checks_qualified(VmType::Kvm));
        records[2]["enabled_success_run"] = serde_json::json!("pass");
        fs::write(&path, serde_json::to_vec(&records)?)?;

        let mut execution = task().execution.context("missing test execution")?;
        assert!(settings.task_checks_qualified(&execution, VmType::Kvm));
        assert!(!settings.task_checks_qualified(&execution, VmType::Podman));
        let bitbake = execution.bitbake.as_mut().context("missing test BitBake")?;
        bitbake.commit = "4".repeat(40);
        assert!(!settings.task_checks_qualified(&execution, VmType::Kvm));

        fs::remove_file(&path)?;
        assert!(!settings.checks_qualified(VmType::Kvm));
        Ok(())
    }

    #[test]
    fn kvm_request_exposes_only_attempt_ports_for_cache_services() -> Result<()> {
        let task = task();
        let execution = task.execution.as_ref().context("missing test execution")?;
        let request: serde_json::Value =
            serde_json::from_slice(&request(&task, execution, 3, Some([4321, 4322, 4323]))?)?;
        assert_eq!(
            request["cache"],
            serde_json::json!({
                "sstate": {"vsock": 4321}, "hashserv": {"vsock": 4322}, "prserv": {"vsock": 4323}
            })
        );
        Ok(())
    }
}
