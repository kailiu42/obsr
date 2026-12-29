//! Admission policy for RFC-0006 executor rollout. This policy does not change sizing.

mod gate;
pub(crate) mod shadow;
mod store;

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read as _},
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, ensure};
use obsr_model::{xml, xml::BuildInfo};
use obsr_proto::worker::v1::{AssignJob, ResourceGrant, ResourceVector};
use prost::Message as _;
use rustix::fs::{Mode as Permissions, OFlags, open};
use schemars::JsonSchema;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::config::WorkerConfig;
use gate::GroupKey;
use store::Mode;

const ATTESTATION_LIMIT: u64 = 4 * 1024;
const REPORT_LIMIT: u64 = 32 * 1024 * 1024;

/// Protected rollout and evidence locations for one worker pool.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    state_dir: PathBuf,
    evidence_dir: PathBuf,
    capture_dir: PathBuf,
    evidence_ttl_secs: u64,
    kvm_manifest_sha256: String,
    #[schemars(length(min = 1))]
    groups: Vec<GroupKey>,
    shadow: ShadowBudget,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ShadowBudget {
    cpu_millis: u64,
    memory_bytes: u64,
    disk_bytes: u64,
}

impl Config {
    pub(crate) fn comparison_composition(&self) -> &str {
        &self.kvm_manifest_sha256
    }

    pub(crate) fn validate(&self, worker: &WorkerConfig) -> Result<()> {
        ensure!(
            worker.build.native_kvm.is_some(),
            "KVM rollout requires build.native_kvm for native comparison"
        );
        let directories = [&self.state_dir, &self.evidence_dir, &self.capture_dir];
        ensure!(
            directories.iter().all(|dir| dir.is_absolute()),
            "rollout directories must be absolute"
        );
        check_disjoint(
            directories.map(PathBuf::as_path),
            [&worker.build.root_dir, &worker.cache.dir],
        )?;
        ensure!(
            self.evidence_ttl_secs > 0
                && is_digest(&self.kvm_manifest_sha256)
                && self.shadow.cpu_millis > 0
                && self.shadow.memory_bytes > 0
                && self.shadow.disk_bytes > 0
                && worker.worker.slots.checked_mul(2).is_some(),
            "invalid rollout evidence or shadow budget"
        );
        let manifest = format!("kvm:{}", self.kvm_manifest_sha256);
        ensure!(!self.groups.is_empty(), "rollout requires explicit groups");
        for group in &self.groups {
            ensure!(
                group.pool == worker.worker.pool
                    && group.format == "rpm"
                    && group.arch == worker.worker.hostarch
                    && group.profile == manifest
                    && group.candidate_engine == "native"
                    && is_digest(&group.baseline)
                    && is_digest(&group.configuration)
                    && group.quota.as_deref().is_some_and(is_digest)
                    && group
                        .legacy_worker_image
                        .as_deref()
                        .is_some_and(image_digest)
                    && group
                        .candidate_worker_image
                        .as_deref()
                        .is_some_and(image_digest),
                "rollout group does not match the configured KVM pool or has missing pins"
            );
        }
        Ok(())
    }

    fn pool_dir(&self, pool: &str) -> PathBuf {
        self.state_dir.join(hash(pool.as_bytes()))
    }
}

fn is_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn image_digest(image: &str) -> bool {
    image.strip_prefix("sha256:").is_some_and(is_digest)
}

fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn check_disjoint(directories: [&Path; 3], build: [&Path; 2]) -> Result<()> {
    for (index, directory) in directories.iter().enumerate() {
        for other in directories[..index].iter().chain(&build) {
            ensure!(
                !directory.starts_with(other) && !other.starts_with(directory),
                "rollout, build and cache directories must be disjoint"
            );
        }
    }
    Ok(())
}

#[derive(Debug)]
struct Group {
    id: String,
    key: GroupKey,
}

/// The daemon holds no cached authorization: each admission reads the shared authority.
pub(crate) struct Rollout {
    state_dir: PathBuf,
    evidence_dir: PathBuf,
    capture_dir: PathBuf,
    _capture_lock: File,
    evidence_ttl_secs: u64,
    architecture: String,
    composition_sha256: [u8; 32],
    groups: BTreeMap<(String, String), Group>,
    pub(crate) shadow_budget: ResourceVector,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Route {
    Legacy,
    Compare(Comparison),
    Native,
    Stopped,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Comparison {
    group: String,
    generation: String,
}

impl Config {
    pub(crate) fn capture_reserve(&self, config: &WorkerConfig) -> u64 {
        let native = config
            .build
            .native_kvm
            .as_ref()
            .expect("validated rollout has native KVM");
        (u64::from(native.output_mib) + 3) * crate::resources::MIB
    }
}

type AssignmentKey = (String, String);

pub(crate) struct CheckRoute {
    key: AssignmentKey,
    jobs: u32,
}

impl Rollout {
    pub(crate) fn load(config: &WorkerConfig) -> Result<Option<Self>> {
        let Some(settings) = &config.rollout else {
            return Ok(None);
        };
        let mut composition_sha256 = [0; 32];
        hex::decode_to_slice(&settings.kvm_manifest_sha256, &mut composition_sha256)?;
        let mut groups = BTreeMap::new();
        for key in &settings.groups {
            let quota = key.quota.as_ref().context("missing rollout quota")?;
            let id = hash(&serde_json::to_vec(key)?);
            ensure!(
                groups
                    .insert(
                        (key.configuration.clone(), quota.clone()),
                        Group {
                            id,
                            key: key.clone()
                        },
                    )
                    .is_none(),
                "ambiguous rollout group configuration and quota"
            );
        }
        let state_dir = settings.pool_dir(&config.worker.pool);
        store::transact(&state_dir, |_| Ok(()))?;
        let evidence_dir = settings.evidence_dir.canonicalize()?;
        let permitted = |path: &Path| -> Result<bool> {
            let meta = path.metadata()?;
            Ok(meta.is_dir() && meta.mode() & 0o022 == 0)
        };
        ensure!(
            permitted(&evidence_dir)?,
            "rollout evidence directory is not protected"
        );
        let state_dir = state_dir.canonicalize()?;
        let capture_dir = settings.capture_dir.canonicalize()?;
        let build_root = config
            .build
            .root_dir
            .canonicalize()
            .unwrap_or_else(|_| config.build.root_dir.clone());
        let cache = config
            .cache
            .dir
            .canonicalize()
            .unwrap_or_else(|_| config.cache.dir.clone());
        check_disjoint(
            [
                state_dir.as_path(),
                evidence_dir.as_path(),
                capture_dir.as_path(),
            ],
            [&build_root, &cache],
        )?;
        let capture_lock = File::open(&capture_dir)?;
        let metadata = capture_lock.metadata()?;
        ensure!(
            metadata.is_dir()
                && metadata.mode() & 0o077 == 0
                && metadata.uid() == rustix::process::geteuid().as_raw()
                && build_root
                    .metadata()
                    .is_ok_and(|root| root.dev() == metadata.dev()),
            "capture directory must be private, worker-owned, and on the build root filesystem"
        );
        capture_lock
            .try_lock()
            .context("another worker owns this capture directory")?;
        // This name is created exclusively by the daemon while holding the lock.
        match std::fs::remove_dir_all(capture_dir.join(".writing")) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(Some(Self {
            state_dir,
            evidence_dir,
            capture_dir,
            _capture_lock: capture_lock,
            evidence_ttl_secs: settings.evidence_ttl_secs,
            architecture: config.worker.hostarch.clone(),
            composition_sha256,
            groups,
            shadow_budget: ResourceVector {
                cpu_millis: settings.shadow.cpu_millis,
                memory_bytes: settings.shadow.memory_bytes,
                disk_bytes: settings.shadow.disk_bytes,
            },
        }))
    }

    pub(crate) fn stopped(&self) -> Result<bool> {
        store::transact(&self.state_dir, |state| Ok(state.stopped()))
    }

    pub(crate) fn with_pool_fence<T>(
        &self,
        act: impl FnOnce(bool, usize) -> Result<T>,
    ) -> Result<T> {
        store::transact(&self.state_dir, |state| {
            act(state.stopped(), state.stop_epoch())
        })
    }

    pub(crate) fn native_active(&self) -> Result<bool> {
        let time = now()?;
        store::transact(&self.state_dir, |state| {
            Ok(!state.stopped()
                && self.groups.values().any(|group| {
                    state
                        .read(&group.id)
                        .evidence
                        .is_some_and(|e| time < e.valid_until)
                }))
        })
    }

    pub(crate) fn check_route(&self, assign: &AssignJob) -> Option<CheckRoute> {
        Some(CheckRoute {
            key: assignment_key(assign, &self.architecture)?,
            jobs: assign.grant.as_ref()?.jobs,
        })
    }

    pub(crate) fn check_route_available(&self, route: &CheckRoute) -> Result<bool> {
        store::transact(&self.state_dir, |state| {
            Ok(select(state, self.groups.get(&route.key), route.jobs)? == Route::Native)
        })
    }

    pub(crate) fn check_launch(
        &self,
        info: &BuildInfo,
        grant: Option<&ResourceGrant>,
    ) -> Result<bool> {
        let Some(grant) = grant else { return Ok(false) };
        let Some(key) = group_key(info, grant) else {
            return Ok(false);
        };
        self.check_route_available(&CheckRoute {
            key,
            jobs: grant.jobs,
        })
    }

    pub(crate) fn stop(&self) -> Result<()> {
        store::transact(&self.state_dir, |state| {
            state.stop();
            Ok(())
        })
    }

    #[cfg(test)]
    pub(crate) fn resume(&self) -> Result<()> {
        store::transact(&self.state_dir, |state| {
            state.resume();
            Ok(())
        })
    }

    pub(crate) fn admit<T>(
        &self,
        assign: AssignJob,
        decide: impl FnOnce(AssignJob, Route, usize, &mut dyn FnMut() -> Result<()>) -> Result<T>,
    ) -> Result<T> {
        let selected = assignment_key(&assign, &self.architecture)
            .as_ref()
            .and_then(|key| self.groups.get(key));
        let jobs = assign.grant.as_ref().map_or(0, |grant| grant.jobs);
        let qualified = if let Some(group) = selected {
            let generation = store::transact(&self.state_dir, |state| {
                let current = state.read(&group.id);
                Ok((!state.stopped() && current.mode == Mode::Compare)
                    .then(|| current.generation.to_owned()))
            })?;
            if let Some(generation) = generation {
                match self.evidence(group, &generation, now()?, jobs) {
                    Ok(evidence) => evidence.map(|evidence| (group, generation, evidence)),
                    Err(error) => {
                        tracing::warn!(group = %group.id, %error, "rollout evidence did not qualify");
                        None
                    }
                }
            } else {
                None
            }
        } else {
            None
        };
        // Evidence parsing is outside the lock. Resolve the route again and
        // keep the final decision and local admission serialized with controls.
        store::transact(&self.state_dir, |state| {
            let route = select(state, selected, jobs)?;
            let promotion = if let (Route::Compare(current), Some((group, generation, evidence))) =
                (&route, qualified)
            {
                if current.generation == generation && now()? < evidence.valid_until {
                    if state.report_used(&evidence.report_sha256) {
                        tracing::warn!(group = %group.id, "rollout attestation reused a prior report");
                        None
                    } else {
                        Some((group, generation, evidence))
                    }
                } else {
                    None
                }
            } else {
                None
            };
            let native_valid_until = if let Some((_, _, evidence)) = &promotion {
                Some(evidence.valid_until)
            } else if route == Route::Native {
                selected.and_then(|group| {
                    state
                        .read(&group.id)
                        .evidence
                        .map(|evidence| evidence.valid_until)
                })
            } else {
                None
            };
            let route = if promotion.is_some() {
                Route::Native
            } else {
                route
            };
            let stopped = route == Route::Stopped;
            let epoch = state.stop_epoch();
            let mut promotion = promotion;
            decide(assign, route, epoch, &mut || {
                ensure!(!stopped, "cannot admit a job into a stopped pool");
                if let Some(valid_until) = native_valid_until {
                    ensure!(
                        now()? < valid_until,
                        "rollout evidence expired during admission"
                    );
                }
                if let Some((group, generation, evidence)) = promotion.take() {
                    state.promote(&group.id, &generation, evidence)?;
                }
                state.flush()
            })
        })
    }

    #[cfg(test)]
    pub(crate) fn fixture(state_dir: &Path) -> Result<Self> {
        store::initialize(state_dir)?;
        Ok(Self {
            state_dir: state_dir.to_owned(),
            capture_dir: state_dir.to_owned(),
            evidence_dir: state_dir.to_owned(),
            _capture_lock: File::open(state_dir)?,
            evidence_ttl_secs: 600,
            architecture: "x86_64".into(),
            composition_sha256: [0; 32],
            groups: BTreeMap::new(),
            shadow_budget: ResourceVector::default(),
        })
    }

    pub(crate) fn capture(
        &self,
        comparison: &Comparison,
        id: (u64, u32),
        evidence: &shadow::Evidence,
    ) -> Result<()> {
        ensure!(
            evidence.boot.composition_sha256 == self.composition_sha256,
            "shadow selected a project boot composition outside the comparison group pin"
        );
        let destination = self.capture_dir.join("sample");
        ensure!(
            !destination.try_exists()?,
            "capture already holds an unread sample"
        );
        let output = self.capture_dir.join(".writing");
        std::fs::create_dir(&output)?;
        let result = (|| {
            let observation = serde_json::json!({
                "schema_version": 1,
                "group": comparison.group,
                "generation": comparison.generation,
                "job_id": id.0,
                "attempt": id.1,
                "completed_at": now()?,
                "outcome": evidence.outcome.as_str_name(),
                "log_truncated": evidence.log_truncated,
                "spec_sha256": hex::encode(evidence.spec_sha256),
                "composition_sha256": hex::encode(evidence.boot.composition_sha256),
                "guest_memory_bytes": evidence.vm_budget.memory_bytes,
                "root_bytes": evidence.vm_budget.root_bytes,
                "jobs": evidence.vm_budget.jobs,
                "cpu_limit_millis": evidence.cpu_limit_millis,
                "run": evidence.provenance,
                "tool_status_protobuf": evidence.tool_status.as_ref().map(|s| hex::encode(s.encode_to_vec())),
                "failure_stage": evidence.failure_stage,
                "unmet_dynamic_requirements": evidence.unmet_dynamic_requirements,
                "observations_protobuf": evidence.observations.iter().map(|sample| hex::encode(sample.encode_to_vec())).collect::<Vec<_>>(),
                "manifest_protobuf": evidence.manifest.as_ref().map(|m| hex::encode(m.encode_to_vec())),
            });
            let observation = serde_json::to_vec_pretty(&observation)?;
            ensure!(
                observation.len() <= 1024 * 1024,
                "shadow observations exceed capture budget"
            );
            std::fs::write(output.join("observation.json"), observation)?;
            std::fs::write(output.join("logfile"), &evidence.log)?;
            if let Some(metadata) = &evidence.metadata {
                std::fs::write(output.join("_buildenv"), &metadata.buildenv)?;
                std::fs::write(output.join("_statistics"), &metadata.statistics)?;
            }
            if let Some(artifacts) = &evidence.artifacts {
                std::fs::rename(artifacts.path(), output.join("artifacts"))?;
            }
            rustix::fs::renameat_with(
                rustix::fs::CWD,
                &output,
                rustix::fs::CWD,
                &destination,
                rustix::fs::RenameFlags::NOREPLACE,
            )?;
            Ok(())
        })();
        if result.is_err() {
            std::fs::remove_dir_all(&output)?;
        }
        result
    }

    pub(crate) fn capture_available(&self) -> bool {
        self.capture_dir
            .join("sample")
            .try_exists()
            .is_ok_and(|exists| !exists)
    }

    fn evidence(
        &self,
        group: &Group,
        generation: &str,
        time: u64,
        jobs: u32,
    ) -> Result<Option<gate::Evidence>> {
        let Some(attestation) = read_bounded(
            &self
                .evidence_dir
                .join(format!("{}.attestation.json", group.id)),
            ATTESTATION_LIMIT,
        )?
        else {
            return Ok(None);
        };
        let Some(report) = read_bounded(
            &self
                .evidence_dir
                .join(format!("{}.builder-report.json", group.id)),
            REPORT_LIMIT,
        )?
        else {
            return Ok(None);
        };
        gate::qualify(
            &report,
            &attestation,
            &group.key,
            generation,
            time,
            self.evidence_ttl_secs,
            jobs,
            &group.key.baseline,
        )
        .map(Some)
    }
}

fn select(state: &mut store::State, group: Option<&Group>, jobs: u32) -> Result<Route> {
    if state.stopped() {
        return Ok(Route::Stopped);
    }
    let Some(group) = group else {
        return Ok(Route::Legacy);
    };
    let decision = state.read(&group.id);
    Ok(match decision.mode {
        Mode::Legacy => Route::Legacy,
        Mode::Compare => Route::Compare(Comparison {
            group: group.id.clone(),
            generation: decision.generation.to_owned(),
        }),
        Mode::Native => {
            let evidence = decision.evidence.context("missing promotion evidence")?;
            if now()? < evidence.valid_until
                && evidence.jobs == jobs
                && evidence.baseline_source == group.key.baseline
            {
                Route::Native
            } else {
                state.rollback(&group.id)?;
                Route::Legacy
            }
        }
    })
}

fn assignment_key(assign: &AssignJob, architecture: &str) -> Option<AssignmentKey> {
    if !crate::executor::native::supports(&assign.buildinfo, architecture, false) {
        return None;
    }
    let info: BuildInfo = xml::from_str(std::str::from_utf8(&assign.buildinfo).ok()?).ok()?;
    // Static sizing has no equivalent dispatcher grant to attest against.
    group_key(&info, assign.grant.as_ref()?)
}

fn group_key(info: &BuildInfo, grant: &ResourceGrant) -> Option<AssignmentKey> {
    let configuration = hash(info.config.as_deref()?.as_bytes());
    let quota = hash(&grant.encode_to_vec());
    Some((configuration, quota))
}

fn read_bounded(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    let file = match open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Permissions::empty(),
    ) {
        Ok(file) => File::from(file),
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => return Err(io::Error::from(error).into()),
    };
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.mode() & 0o022 == 0 && meta.len() <= limit,
        "unsafe rollout evidence file or size"
    );
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "rollout evidence file exceeds size limit"
    );
    Ok(Some(bytes))
}

/// Operator commands for one rollout pool.
#[derive(clap::Subcommand)]
pub enum Command {
    /// Initialize a new pool in legacy mode.
    Init,
    /// Print pool state, generations and the audit history.
    Status,
    /// Begin legacy-primary comparison for a configured group.
    Compare { group: String },
    /// Roll back one group and invalidate its evidence generation.
    Rollback { group: String },
    /// Refuse all new jobs in the pool.
    Stop,
    /// Resume admission after the operator has confirmed safe teardown.
    Resume,
}

/// Execute a local control operation using the pool's protected shared state.
pub fn control(config: &Path, command: Command) -> Result<()> {
    let config = WorkerConfig::load(config)?;
    let settings = config.rollout.as_ref().context("no rollout configured")?;
    let dir = settings.pool_dir(&config.worker.pool);
    if matches!(command, Command::Init) {
        return store::initialize(&dir);
    }
    let groups = settings
        .groups
        .iter()
        .map(|group| -> Result<_> { Ok((hash(&serde_json::to_vec(group)?), group)) })
        .collect::<Result<BTreeMap<_, _>>>()?;
    store::transact(&dir, |state| match command {
        Command::Init => unreachable!("initialization is separate from transactions"),
        Command::Status => {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "groups": groups,
                    "state": state
                }))?
            );
            Ok(())
        }
        Command::Compare { group } => {
            ensure!(
                groups.contains_key(group.as_str()),
                "unknown configured group"
            );
            state.compare(&group)
        }
        Command::Rollback { group } => {
            ensure!(
                groups.contains_key(group.as_str()),
                "unknown configured group"
            );
            state.rollback(&group)
        }
        Command::Stop => {
            state.stop();
            Ok(())
        }
        Command::Resume => {
            state.resume();
            Ok(())
        }
    })
}
