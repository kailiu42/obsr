//! Replay prepared inputs in a separate, offline native KVM boundary.
//!
//! The trusted collector may inspect bounded logs and verified outputs before
//! releasing the run's reservation. Nothing here resolves inputs, publishes
//! results, or emits production logs or telemetry.

use std::{
    fs::{File, Permissions},
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context as _, Result, ensure};
use obsr_builder::{
    driver::{Cancellation, ReapError, RunRequest},
    kvm::{self, BootIdentity, BootPlan, BootSource, VmBudget},
};
use obsr_model::xml::BuildInfo;
use obsr_proto::{
    builder::v1::{
        self as wire, BuildLane, Manifest, Outcome, RecipeFormat, Sample, ServerIdentity,
        StopReason, envelope::Body,
    },
    worker::v1::{CancelMode, ResourceGrant},
};
use rustix::fs::{CWD, RenameFlags, renameat_with};
use tempfile::TempDir;
use tokio::{
    sync::{oneshot, watch},
    task::JoinHandle,
};

use crate::{
    cgroup::Cgroups,
    config::WorkerConfig,
    executor::{BuildPlan, native, native_inputs},
    inputs::PreparedInputs,
    resources::MIB,
    slot::OWNER,
};

const LOG_PREFIX_BYTES: usize = 64 * 1024;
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
    pub(crate) log: Vec<u8>,
    pub(crate) log_truncated: bool,
    pub(crate) boot: BootIdentity,
    /// Digest of the canonical Start specification, binding its individual input hashes.
    pub(crate) spec_sha256: [u8; 32],
    pub(crate) vm_budget: VmBudget,
    pub(crate) cpu_limit_millis: u64,
    /// Guest-reported observations, not independent host measurements.
    pub(crate) observations: Vec<Sample>,
    retained_root: Option<PathBuf>,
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

/// Replay status and whether to retain its reservation and drain the worker.
pub(crate) struct Completion {
    pub(crate) evidence: Result<Evidence>,
    pub(crate) drain: bool,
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
            Err(error) => Completion::unreaped(error.into()),
        }
    }
}

impl Drop for Shadow {
    fn drop(&mut self) {
        // The detached supervisor still joins the blocking task and cleans up.
        self.cancellation.stop(StopReason::Canceled);
    }
}

impl Completion {
    fn unreaped(error: anyhow::Error) -> Self {
        Self {
            evidence: Err(error),
            drain: true,
        }
    }
}

/// Start an admitted replay with a charge held through teardown and evidence deletion.
///
/// The caller must reserve `request.slot` exclusively outside the primary slot range.
pub(crate) fn start(
    config: &WorkerConfig,
    boot: Arc<BootPlan>,
    cgroups: Arc<Cgroups>,
    request: Request,
    mut stop: watch::Receiver<CancelMode>,
) -> Result<Shadow> {
    ensure!(
        matches!(boot.source(), BootSource::Fixed),
        "shadow requires the pinned KVM boot pair"
    );
    let native = config
        .build
        .native_kvm
        .as_ref()
        .context("missing native KVM configuration for shadow")?;
    let (limits, vm, cpu) =
        native::limits(config, native, &request.inputs.0, request.grant.as_ref())?;
    let host_memory = vm
        .memory_bytes
        .checked_add(u64::from(config.build.vm.overhead) * MIB)
        .context("shadow cgroup limit exceeds admitted memory")?;
    let budgets = Budgets {
        limits,
        vm,
        cpu,
        host_memory,
        // The primary pays for the existing source/package staging; this
        // separate input reservation pays only for the immutable object disk.
        objects: native::input_stage_cap(native)
            .checked_sub(request.inputs.1.native_staged_bytes)
            .context("shadow input staging exceeds its budget")?,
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
                &boot,
                &groups,
                budgets,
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

struct Budgets {
    limits: wire::BuildLimits,
    vm: VmBudget,
    cpu: u64,
    host_memory: u64,
    objects: u64,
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
    boot: &BootPlan,
    cgroups: &Cgroups,
    budgets: Budgets,
    cancellation: &Cancellation,
    snapshot: oneshot::Sender<bool>,
) -> Result<Evidence> {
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
    let packed = (|| {
        let (info, prepared) = &*inputs;
        let plan = BuildPlan::new(info)?;
        let packed = native_inputs::build(
            &primary,
            &plan,
            prepared,
            (&run_id, identity, cancellation),
            boot.profile(),
            budgets.limits,
            budgets.objects,
        )?;
        // Packing checks reserved source paths in the primary root. Move the
        // resulting read-only disk out before the primary can touch that root.
        let objects = packed
            .objects
            .persist_noclobber(root.join(OBJECTS))
            .map_err(|error| error.error)?;
        Ok::<_, anyhow::Error>((packed.start, objects))
    })();
    drop(inputs);
    let _ = ready.send(packed.is_ok());
    let (start, objects) = packed?;
    let spec_sha256 = start.spec_sha256.as_slice().try_into()?;
    let group = cgroups.create(
        slot,
        Some(budgets.cpu),
        cgroups.has_memory().then_some(budgets.host_memory),
    )?;
    let request = RunRequest {
        run_id: &run_id,
        start,
        objects: &objects,
        profile: boot.profile(),
        staging: root,
        cancellation,
    };
    let mut log = Vec::new();
    let mut log_truncated = false;
    let run = kvm::execute_in_cgroup(
        boot,
        budgets.vm,
        root,
        Some(group.path()),
        request,
        |body| {
            if let Body::Log(entry) = body {
                let count = entry.data.len().min(LOG_PREFIX_BYTES - log.len());
                log.extend_from_slice(&entry.data[..count]);
                log_truncated |= count < entry.data.len();
            }
        },
    )?;
    let outcome = Outcome::try_from(run.report.outcome)?;
    let (manifest, artifacts) = if outcome == Outcome::Success {
        let manifest = run.report.manifest.context("missing shadow manifest")?;
        let dir = run.artifacts.context("missing shadow artifact staging")?;
        obsr_builder::runtime::verify_artifacts(
            dir.path(),
            &manifest,
            RecipeFormat::Rpm,
            boot.profile().architecture.as_str(),
        )?;
        (Some(manifest), Some(dir))
    } else {
        (None, None)
    };
    Ok(Evidence {
        outcome,
        manifest,
        artifacts,
        log,
        log_truncated,
        boot: boot.identity().clone(),
        spec_sha256,
        vm_budget: budgets.vm,
        cpu_limit_millis: budgets.cpu,
        observations: run.report.observations,
        retained_root: None,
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
        Ok(Err(error)) if error.is::<ReapError>() => return Completion::unreaped(error),
        Ok(result) => result,
        Err(error) => return Completion::unreaped(error.into()),
    };
    if let Err(error) = cgroups.cleanup(slot, grace).await {
        return Completion::unreaped(error.context("cleaning up shadow cgroup"));
    }
    if let Ok(evidence) = &mut evidence
        && evidence.artifacts.is_some()
    {
        if let Err(error) = tokio::fs::remove_file(root.join(OBJECTS)).await {
            return Completion::unreaped(
                anyhow::Error::new(error).context("removing shadow object disk"),
            );
        }
        evidence.retained_root = Some(root);
    } else if let Err(error) = tokio::fs::remove_dir_all(root).await {
        return Completion::unreaped(error.into());
    }
    Completion {
        evidence,
        drain: false,
    }
}
