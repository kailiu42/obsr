//! Replay prepared inputs in a separate, offline native KVM boundary.
//!
//! The trusted collector may inspect bounded logs and verified outputs before
//! releasing the run's reservation. Nothing here resolves inputs, publishes
//! results, or emits production logs or telemetry.

use std::{
    fs::{self, File, Permissions},
    os::unix::fs::{MetadataExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, ensure};
use obsr_builder::{
    core::TrustedProfile,
    driver::{Cancellation, RunRequest},
    kvm::{self, BootIdentity, VmBudget},
};
use obsr_model::xml::BuildInfo;
use obsr_proto::{
    builder::v1::{
        self as wire, BuildLane, Manifest, Outcome, Phase, RecipeFormat, Sample, ServerIdentity,
        StopReason, ToolStatus, envelope::Body,
    },
    worker::v1::{CancelMode, ResourceGrant},
};
use rustix::fs::{CWD, RenameFlags, renameat_with};
use serde::Serialize;
use tempfile::TempDir;
use tokio::{
    sync::{oneshot, watch},
    task::JoinHandle,
};

use crate::{
    cgroup::Cgroups,
    config::WorkerConfig,
    executor::{BuildClock, BuildPlan, native, native_inputs},
    inputs::PreparedInputs,
    slot::{DrainCause, OWNER},
};

const LOG_PREFIX_BYTES: usize = 64 * 1024;
const METADATA_BYTES: usize = 1024 * 1024;
const OBJECTS: &str = ".objects";

/// Pinned primary inputs and the already reserved identity for a separate replay.
pub(crate) struct Request {
    pub(crate) slot: u32,
    pub(crate) root: PathBuf,
    pub(crate) inputs: Arc<(BuildInfo, PreparedInputs)>,
    pub(crate) identity: ServerIdentity,
    pub(crate) grant: Option<ResourceGrant>,
}

/// Private, run-local observations, not publication data or promotion evidence.
#[must_use = "close evidence after collection, before releasing its reservation"]
pub(crate) struct Evidence {
    pub(crate) outcome: Outcome,
    pub(crate) manifest: Option<Manifest>,
    /// Bounded, verified RPM staging, present only on successful builds.
    pub(crate) artifacts: Option<TempDir>,
    pub(crate) metadata: Option<MetadataEvidence>,
    pub(crate) log: Vec<u8>,
    pub(crate) log_truncated: bool,
    pub(crate) boot: BootIdentity,
    /// Digest of the canonical Start specification, binding its individual input hashes.
    pub(crate) spec_sha256: [u8; 32],
    pub(crate) vm_budget: VmBudget,
    pub(crate) cpu_limit_millis: u64,
    /// Guest-reported observations, not independent host measurements.
    pub(crate) observations: Vec<Sample>,
    pub(crate) failure_stage: Option<i32>,
    pub(crate) tool_status: Option<ToolStatus>,
    pub(crate) unmet_dynamic_requirements: Vec<String>,
    pub(crate) provenance: RunProvenance,
    retained_root: Option<PathBuf>,
}

/// The same worker-formatted XML as a native primary, never a submission.
pub(crate) struct MetadataEvidence {
    pub(crate) buildenv: String,
    pub(crate) statistics: String,
}

/// Measurements from this run only. Missing observations are not zero or limits.
#[derive(Serialize)]
pub(crate) struct RunProvenance {
    run_id: String,
    root_device: u64,
    root_inode: u64,
    /// Host monotonic offsets from the beginning of this replay.
    snapshot_ms: u64,
    phases: Vec<PhaseMark>,
    reaped_ms: u64,
    collected_ms: u64,
    object_bytes: u64,
    /// Apparent length of verified output files in staging, before removal.
    staged_artifact_bytes: Option<u64>,
    /// Apparent size of live slot files at the first authenticated build event.
    first_event_host_apparent_bytes: Option<u64>,
    /// Largest observed allocation during VM execution, including the scratch disk.
    /// Missing if the live slot could not be sampled.
    running_host_disk_bytes: Option<u64>,
    /// Allocated bytes after QEMU reaped, before the object disk was removed.
    collected_host_disk_bytes: Option<u64>,
    host_memory_peak_bytes: Option<u64>,
    host_oom_kills: Option<u32>,
    guest_memory_peak_bytes: Option<u64>,
    guest_root_peak_bytes: Option<u64>,
}

#[derive(Serialize)]
struct PhaseMark {
    phase: &'static str,
    started: bool,
    elapsed_ms: u64,
}

impl Evidence {
    /// Remove retained output files before the caller releases the disk charge.
    ///
    /// A cleanup error must drain the worker and retain the charge for recovery.
    pub(crate) async fn close(mut self) -> Result<()> {
        if let Some(root) = self.take_root() {
            tokio::fs::remove_dir_all(root)
                .await
                .context("removing collected shadow evidence")?;
        }
        Ok(())
    }

    fn take_root(&mut self) -> Option<PathBuf> {
        let root = self.retained_root.take()?;
        if let Some(artifacts) = self.artifacts.take() {
            // The whole managed root is removed as one cleanup operation.
            let _ = artifacts.keep();
        }
        Some(root)
    }
}

impl Drop for Evidence {
    fn drop(&mut self) {
        if let Some(root) = self.take_root() {
            // A dropped supervisor has no caller to close its evidence. A
            // leftover managed root is still discoverable at startup.
            let _ = std::fs::remove_dir_all(root);
        }
    }
}

type Completion = Result<Evidence, ReplayFailure>;

/// Whether a failed replay was safely settled or requires host recovery.
pub(crate) enum ReplayFailure {
    Settled(anyhow::Error),
    RetainRoot(DrainCause),
}

/// A replay supervised independently of the primary's result publication.
pub(crate) struct Shadow {
    ready: oneshot::Receiver<bool>,
    task: JoinHandle<Completion>,
    cancellation: Arc<Cancellation>,
}

impl Shadow {
    /// Wait once for the snapshot attempt before using the same primary input paths.
    ///
    /// Whether packing succeeds or fails, it no longer borrows the prepared
    /// inputs when this resolves.
    pub(crate) async fn snapshot_ready(&mut self) -> bool {
        (&mut self.ready).await.unwrap_or(false)
    }

    /// Join and reap the replay without canceling it; close its evidence to release the charge.
    pub(crate) async fn finish(mut self) -> Completion {
        match (&mut self.task).await {
            Ok(completion) => completion,
            Err(error) => Err(ReplayFailure::RetainRoot(DrainCause::with_error(
                "worker_task",
                error,
            ))),
        }
    }
}

impl Drop for Shadow {
    fn drop(&mut self) {
        // The detached supervisor still joins the blocking task and cleans up.
        self.cancellation.stop(StopReason::Canceled);
    }
}

/// Start an admitted replay with a charge held through teardown and evidence deletion.
///
/// The caller must reserve `request.slot` exclusively outside the primary slot range.
pub(crate) fn start(
    config: &WorkerConfig,
    profile: Arc<TrustedProfile>,
    cgroups: Arc<Cgroups>,
    request: Request,
    mut stop: watch::Receiver<CancelMode>,
) -> Result<Shadow> {
    let native = config
        .build
        .native_kvm
        .as_ref()
        .context("missing native KVM configuration for shadow")?;
    let (limits, vm, cpu) =
        native::limits(config, native, &request.inputs.0, request.grant.as_ref())?;
    let host_memory = vm
        .memory_bytes
        .checked_add(native::host_memory_overhead(config, native))
        .context("shadow cgroup limit exceeds admitted memory")?;
    let settings = Settings {
        workerid: config.worker.id.clone(),
        limits,
        vm,
        cpu,
        host_memory,
        input_bytes: native::input_stage_cap(native),
    };
    let root = create_root(&config.build.root_dir, request.slot)?;
    let grace = config.build.kill_grace;
    let cancellation = Arc::new(Cancellation::default());
    if let Some(reason) = native::stop_reason(*stop.borrow_and_update()) {
        cancellation.stop(reason);
    } else if stop.has_changed().is_err() {
        cancellation.stop(StopReason::LeaseExpired);
    }
    let (ready, snapshot) = oneshot::channel();
    let signal = Arc::clone(&cancellation);
    let task = tokio::spawn(async move {
        let slot = request.slot;
        let worker_root = root.clone();
        let groups = Arc::clone(&cgroups);
        let worker_signal = Arc::clone(&signal);
        let mut worker = tokio::task::spawn_blocking(move || {
            replay(
                request,
                &worker_root,
                &profile,
                &groups,
                settings,
                &worker_signal,
                ready,
            )
        });
        let joined = loop {
            tokio::select! {
                biased;
                changed = stop.changed() => {
                    if let Some(reason) = native::stop_reason(*stop.borrow_and_update()) {
                        signal.stop(reason);
                    } else if changed.is_err() {
                        signal.stop(StopReason::LeaseExpired);
                    } else {
                        continue;
                    }
                    break worker.await;
                }
                joined = &mut worker => break joined,
            }
        };
        cleanup(joined, &cgroups, slot, grace, root).await
    });
    Ok(Shadow {
        ready: snapshot,
        task,
        cancellation,
    })
}

struct Settings {
    workerid: String,
    limits: wire::BuildLimits,
    vm: VmBudget,
    cpu: u64,
    host_memory: u64,
    input_bytes: u64,
}

fn create_root(parent: &Path, slot: u32) -> Result<PathBuf> {
    let root = parent.join(slot.to_string());
    let staged = tempfile::Builder::new()
        .prefix(".shadow-root-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(parent)
        .context("creating private shadow root")?;
    File::create(staged.path().join(OWNER))?;
    // Publish the ownership marker and directory together so startup can
    // recognize every numeric root, even after a slot-count change.
    renameat_with(CWD, staged.path(), CWD, &root, RenameFlags::NOREPLACE)
        .context("claiming exclusive managed shadow root")?;
    Ok(root)
}

fn replay(
    request: Request,
    root: &Path,
    profile: &TrustedProfile,
    cgroups: &Cgroups,
    settings: Settings,
    cancellation: &Cancellation,
    snapshot: oneshot::Sender<bool>,
) -> Result<Evidence> {
    let started = Instant::now();
    let clock = BuildClock::start();
    // Drop input ownership before signaling, including if packing unwinds.
    let ready = snapshot;
    let Request {
        slot,
        root: primary,
        inputs,
        mut identity,
        ..
    } = request;
    identity.lane = BuildLane::Shadow as i32;
    let run_id = format!(
        "{}.{}.{}.shadow",
        identity.job_id, identity.attempt, identity.lease_generation
    );
    let jobid = identity.job_id;
    let root_metadata = fs::metadata(root)?;
    let staged = inputs.1.native_staged_bytes;
    let packed = (|| {
        let (info, prepared) = &*inputs;
        let plan = BuildPlan::new(info)?;
        let packed = native_inputs::build(
            &primary,
            &plan,
            prepared,
            (&run_id, identity, cancellation),
            profile,
            settings.limits,
            native::boot::object_budget(settings.input_bytes, staged)?,
        )?;
        // Packing checks reserved source paths in the primary root. Move the
        // resulting read-only disk out before the primary can touch that root.
        let objects = packed
            .objects
            .persist_noclobber(root.join(OBJECTS))
            .map_err(|error| error.error)?;
        let metadata = (|| {
            let metadata = native::metadata(
                &plan,
                prepared,
                (profile.architecture.as_str(), &settings.workerid),
                jobid,
                clock,
            )?;
            ensure!(
                metadata.config.len() <= METADATA_BYTES,
                "shadow buildenv too large"
            );
            let buildenv = metadata.buildenv_xml()?;
            ensure!(
                buildenv.len() <= METADATA_BYTES,
                "shadow buildenv too large"
            );
            Ok::<_, anyhow::Error>((buildenv, metadata.statistics().into_owned()))
        })();
        // Metadata is mandatory only for success; a formatting error must
        // not replace an actual failure or interruption with a replay error.
        Ok::<_, anyhow::Error>((packed.start, objects, metadata))
    })();
    drop(inputs);
    let _ = ready.send(packed.is_ok());
    let snapshot_ms = elapsed_ms(started);
    let (start, objects, metadata) = packed?;
    let spec_sha256 = start.spec_sha256.as_slice().try_into()?;
    let object_bytes = objects.metadata()?.len();
    let remaining = native::boot::input_remaining(settings.input_bytes, staged, object_bytes)
        .context("shadow object disk exceeds the admitted input budget")?;
    let group = cgroups.create(slot, Some(settings.cpu), Some(settings.host_memory))?;
    let request = RunRequest {
        run_id: &run_id,
        start,
        objects: &objects,
        profile,
        staging: root,
        cancellation,
    };
    let mut log = Vec::new();
    let mut log_truncated = false;
    let mut observed = native::GuestObservations::default();
    let mut phases = Vec::new();
    let mut first_event_host_apparent_bytes = None;
    let mut running_host_disk_bytes = None;
    let mut first_event = true;
    let mut boot = None;
    let mut oom_before = None;
    let group_path = Some(group.path());
    let run = kvm::execute_selected_in_cgroup(
        profile,
        settings.vm,
        root,
        group_path,
        request,
        |objects, spec| {
            let selected =
                native::boot::select(spec, objects, remaining, cancellation, group_path)?;
            boot = Some(selected.identity().clone());
            native::boot::record(&run_id, &selected);
            oom_before = group.oom_kills();
            Ok(selected)
        },
        |body| {
            observed.event(body);
            if let Body::Log(entry) = body {
                let count = entry.data.len().min(LOG_PREFIX_BYTES - log.len());
                log.extend_from_slice(&entry.data[..count]);
                log_truncated |= count < entry.data.len();
            }
            let phase = phase_mark(body, started);
            let collected = phase
                .as_ref()
                .is_some_and(|mark| !mark.started && mark.phase == Phase::Collect.as_str_name());
            if first_event || collected {
                if let Ok((apparent, allocated)) = disk_usage(root) {
                    if first_event {
                        first_event_host_apparent_bytes = Some(apparent);
                    }
                    running_host_disk_bytes = running_host_disk_bytes.max(Some(allocated));
                }
                first_event = false;
            }
            phases.extend(phase);
        },
    )?;
    let reaped_ms = elapsed_ms(started);
    let host_memory_peak_bytes = native::read_counter(&group.path().join("memory.peak"));
    let host_oom_kills = oom_before
        .zip(group.oom_kills())
        .and_then(|(before, after)| after.checked_sub(before));
    let (guest_memory_peak_bytes, guest_root_peak_bytes) = observed.peaks();
    let outcome = Outcome::try_from(run.report.outcome)?;
    let (manifest, artifacts, metadata, staged_artifact_bytes) = if outcome == Outcome::Success {
        let manifest = run.report.manifest.context("missing shadow manifest")?;
        let dir = run.artifacts.context("missing shadow artifact staging")?;
        obsr_builder::runtime::verify_artifacts(
            dir.path(),
            &manifest,
            RecipeFormat::Rpm,
            profile.architecture.as_str(),
        )?;
        let staged_artifact_bytes = disk_usage(dir.path())?.0;
        let (buildenv, statistics) = metadata?;
        let statistics = statistics.xml(&mut observed.statistics())?;
        ensure!(
            statistics.len() <= METADATA_BYTES - buildenv.len(),
            "shadow result metadata exceeds its budget"
        );
        (
            Some(manifest),
            Some(dir),
            Some(MetadataEvidence {
                buildenv,
                statistics,
            }),
            Some(staged_artifact_bytes),
        )
    } else {
        (None, None, None, None)
    };
    let collected_host_disk_bytes = disk_usage(root).ok().map(|(_, allocated)| allocated);
    Ok(Evidence {
        outcome,
        manifest,
        artifacts,
        metadata,
        log,
        log_truncated,
        boot: boot.context("shadow session did not select boot inputs")?,
        spec_sha256,
        vm_budget: settings.vm,
        cpu_limit_millis: settings.cpu,
        observations: run.report.observations,
        failure_stage: run.report.failure_stage,
        tool_status: run.report.tool_status,
        unmet_dynamic_requirements: run.report.unmet_dynamic_requirements,
        provenance: RunProvenance {
            run_id,
            root_device: root_metadata.dev(),
            root_inode: root_metadata.ino(),
            snapshot_ms,
            phases,
            reaped_ms,
            collected_ms: elapsed_ms(started),
            object_bytes,
            staged_artifact_bytes,
            first_event_host_apparent_bytes,
            running_host_disk_bytes,
            collected_host_disk_bytes,
            host_memory_peak_bytes,
            host_oom_kills,
            guest_memory_peak_bytes,
            guest_root_peak_bytes,
        },
        retained_root: None,
    })
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn phase_mark(body: &Body, origin: Instant) -> Option<PhaseMark> {
    let (phase, started) = match body {
        Body::PhaseStarted(event) => (event.phase, true),
        Body::PhaseEnded(event) => (event.phase, false),
        _ => return None,
    };
    Some(PhaseMark {
        phase: Phase::try_from(phase).ok()?.as_str_name(),
        started,
        elapsed_ms: elapsed_ms(origin),
    })
}

// Apparent regular-file sizes and allocated host blocks are different
// observations. In particular, apparent size is not reliable for sparse disks.
fn disk_usage(path: &Path) -> Result<(u64, u64)> {
    let metadata = fs::symlink_metadata(path)?;
    let allocated = metadata
        .blocks()
        .checked_mul(512)
        .context("host disk size overflow")?;
    if !metadata.is_dir() {
        let apparent = if metadata.is_file() {
            metadata.len()
        } else {
            0
        };
        return Ok((apparent, allocated));
    }
    fs::read_dir(path)?.try_fold((0_u64, allocated), |(apparent, allocated), entry| {
        let (len, bytes) = disk_usage(&entry?.path())?;
        Ok((
            apparent
                .checked_add(len)
                .context("apparent size overflow")?,
            allocated
                .checked_add(bytes)
                .context("host disk size overflow")?,
        ))
    })
}

async fn cleanup(
    joined: Result<Result<Evidence>, tokio::task::JoinError>,
    cgroups: &Cgroups,
    slot: u32,
    grace: Duration,
    root: PathBuf,
) -> Completion {
    let mut evidence = match joined {
        Ok(Err(error)) if native::boot::needs_retention(&error) => {
            return Err(ReplayFailure::RetainRoot(DrainCause::with_error(
                "unreaped_process",
                error,
            )));
        }
        Ok(result) => result,
        Err(error) => {
            return Err(ReplayFailure::RetainRoot(DrainCause::with_error(
                "worker_task",
                error,
            )));
        }
    };
    if let Err(error) = cgroups.cleanup(slot, grace).await {
        return Err(ReplayFailure::RetainRoot(DrainCause::with_error(
            "cgroup_cleanup",
            error.context("cleaning up shadow cgroup"),
        )));
    }
    if let Ok(evidence) = &mut evidence
        && evidence.artifacts.is_some()
    {
        if let Err(error) = tokio::fs::remove_file(root.join(OBJECTS)).await {
            return Err(ReplayFailure::RetainRoot(DrainCause::with_error(
                "shadow_cleanup",
                anyhow::Error::new(error).context("removing shadow object disk"),
            )));
        }
        evidence.retained_root = Some(root);
    } else if let Err(error) = tokio::fs::remove_dir_all(root).await {
        return Err(ReplayFailure::RetainRoot(DrainCause::with_error(
            "shadow_cleanup",
            error,
        )));
    }
    evidence.map_err(ReplayFailure::Settled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_bytes_exclude_symlink_targets() -> Result<()> {
        let parent = tempfile::tempdir()?;
        let staging = parent.path().join("staging");
        fs::create_dir_all(staging.join("nested"))?;
        fs::write(staging.join("nested/result.rpm"), b"actual")?;
        fs::write(parent.path().join("outside"), b"excluded")?;
        std::os::unix::fs::symlink(parent.path(), staging.join("out"))?;
        let (apparent, _) = disk_usage(&staging)?;
        assert_eq!(apparent, 6);
        Ok(())
    }
}
