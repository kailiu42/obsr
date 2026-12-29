//! Native KVM is chosen before admission; this executor never publishes a result.

mod boot;

use std::{
    cell::Cell,
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use md5::{Digest, Md5};
use obsr_builder::{
    driver::{Cancellation, RunRequest, RunResult},
    kvm::{self, BootPlan, VmBudget},
};
use obsr_buildrecipe::recipe::RecipeType;
use obsr_model::xml::{self, BuildInfo};
use obsr_proto::{
    builder::v1::{self as wire, Outcome, Phase, Sample, StopReason, envelope::Body},
    worker::v1::{BootFailure, CancelMode, JobOutcome, ResourceGrant, ResourceTelemetry},
};
use tokio::sync::watch;

use super::{
    BuildClock, BuildDrain, BuildPlan, BuildResult, args, native_inputs, process,
    result_metadata::{Metadata, ObsStatistics},
};
use crate::{
    Runtime,
    config::{NativeBootPolicy, NativeKvm, WorkerConfig},
    inputs::PreparedInputs,
    resources::MIB,
    slot::DrainCause,
};

pub(crate) const CAPABILITY: &str = "native-kvm-rpm-v1";
const GENERATED: &str = "_generated_buildreqs";
const GENERATED_MAX_BYTES: usize = 100_000;
const HANDSHAKE_MS: u64 = 30_000;
const HEARTBEAT_MS: u64 = 15_000;

#[derive(Debug, thiserror::Error)]
#[error("creating native KVM job cgroup")]
struct CgroupSetup;

pub(crate) fn load(config: &WorkerConfig) -> Result<Option<BootPlan>> {
    let Some(native) = &config.build.native_kvm else {
        return Ok(None);
    };
    let bundle = BootPlan::load(Some(&native.runner), native.fallback_pair())?;
    ensure!(
        bundle.profile().architecture == config.worker.hostarch,
        "native KVM profile does not match this worker architecture"
    );
    ensure!(
        fs_allowance(native, config.build.logsizelimit).is_some(),
        "native KVM filesystem allowance does not cover log and staging metadata"
    );
    bundle.probe()?;
    Ok(Some(bundle))
}

pub(crate) fn supports(buildinfo: &[u8], architecture: &str) -> bool {
    let Some(info) = std::str::from_utf8(buildinfo)
        .ok()
        .and_then(|bytes| xml::from_str::<BuildInfo>(bytes).ok())
    else {
        return false;
    };
    info.arch
        .as_ref()
        .is_some_and(|arch| arch.as_str() == architecture)
        && info
            .hostarch
            .as_ref()
            .is_none_or(|arch| arch.as_str() == architecture)
        && info.crossarch.is_none()
        && BuildPlan::new(&info).is_ok_and(|plan| {
            plan.kind == RecipeType::Spec
                && matches!(
                    args::effective_engine(plan.kind, &plan.config),
                    None | Some(b"build")
                )
        })
}

pub(crate) fn input_stage_cap(config: &NativeKvm) -> u64 {
    u64::from(config.input_mib) * MIB
}

pub(crate) fn memory_overhead(
    config: &WorkerConfig,
    native: &NativeKvm,
    fixed: &BootPlan,
) -> Result<u64> {
    let vm = (u64::from(config.build.vm.overhead) + u64::from(native.guest_reserved_mib)) * MIB;
    let project = if config.native_boot_policy() == Some(NativeBootPolicy::ProjectFirst) {
        boot::memory_reservation(input_stage_cap(native), fixed.overlay_bytes())
            .context("native boot memory reservation exceeds accounting")?
    } else {
        0
    };
    vm.checked_add(project)
        .context("native KVM memory exceeds accounting")
}

pub(crate) struct Attempt {
    pub(crate) runtime: Arc<Runtime>,
    pub(crate) root: PathBuf,
    pub(crate) info: BuildInfo,
    pub(crate) inputs: PreparedInputs,
    pub(crate) identity: wire::ServerIdentity,
    pub(crate) grant: Option<ResourceGrant>,
    pub(crate) slot: u32,
    pub(crate) clock: BuildClock,
}

pub(crate) async fn execute(
    attempt: Attempt,
    mut stop: watch::Receiver<CancelMode>,
) -> BuildResult {
    let cancellation = Arc::new(Cancellation::default());
    if let Some(reason) = stop_reason(*stop.borrow_and_update()) {
        cancellation.stop(reason);
    }
    let signal = Arc::clone(&cancellation);
    let runtime = Arc::clone(&attempt.runtime);
    let root = attempt.root.clone();
    let slot = attempt.slot;
    let mut task = tokio::task::spawn_blocking(move || {
        let mut observed = Observed::default();
        let result = build(attempt, &signal, &mut observed);
        (result, observed)
    });
    let joined = loop {
        tokio::select! {
            biased;
            changed = stop.changed() => {
                let mode = *stop.borrow_and_update();
                if let Some(reason) = stop_reason(mode) {
                    cancellation.stop(reason);
                    break task.await;
                }
                if changed.is_err() {
                    cancellation.stop(StopReason::LeaseExpired);
                    break task.await;
                }
            }
            result = &mut task => break result,
        }
    };
    let mut result = match joined {
        Ok((build, observed)) => {
            let mut result = match build {
                Ok((attempt, report)) => {
                    if let Some(settlement) = rejected_report(&report, &observed) {
                        let outcome = Outcome::try_from(report.report.outcome);
                        failure(
                            &root,
                            anyhow::anyhow!("native KVM report: {outcome:?}"),
                            settlement,
                        )
                        .await
                    } else {
                        let stats = if observed.project {
                            ObsStatistics::default()
                        } else {
                            observed.guest.statistics()
                        };
                        match collect(attempt, report, stats).await {
                            Ok(result) => result,
                            Err(error) => {
                                let settlement = boot::classify(&error, false);
                                failure(&root, error, settlement).await
                            }
                        }
                    }
                }
                Err(error) => {
                    let mut settlement = boot::classify(&error, observed.project);
                    if observed.oom_kills.is_some() {
                        settlement.outcome = JobOutcome::Failed;
                        settlement.stage = None;
                    } else if observed.log_failed {
                        settlement.outcome = JobOutcome::Badhost;
                        settlement.stage = None;
                    }
                    failure(&root, error, settlement).await
                }
            };
            if result.boot_failure.is_none() {
                result.telemetry = observed.publication_telemetry();
            }
            result
        }
        Err(error) => {
            failure(
                &root,
                error.into(),
                boot::Settlement {
                    retain_reason: Some("worker_task"),
                    ..boot::Settlement::plain(JobOutcome::Badhost)
                },
            )
            .await
        }
    };
    if !matches!(result.drain, Some(BuildDrain::RetainRoot(_)))
        && let Some(groups) = &runtime.cgroups
        && let Err(error) = groups.cleanup(slot, runtime.config.build.kill_grace).await
    {
        if result.outcome == JobOutcome::Succeeded {
            // A success cannot survive unconfirmed destruction of the VM.
            result = BuildResult::empty(JobOutcome::Badhost);
        }
        result.drain = Some(BuildDrain::RetainRoot(DrainCause::with_error(
            "cgroup_cleanup",
            error,
        )));
    }
    if *stop.borrow() != CancelMode::Unspecified || stop.has_changed().is_err() {
        return BuildResult {
            drain: result
                .drain
                .filter(|drain| matches!(drain, BuildDrain::RetainRoot(_))),
            ..BuildResult::empty(JobOutcome::Failed)
        };
    }
    result
}

pub(crate) fn stop_reason(mode: CancelMode) -> Option<StopReason> {
    match mode {
        CancelMode::Unspecified => None,
        CancelMode::Discard => Some(StopReason::LeaseExpired),
        CancelMode::Kill | CancelMode::Badhost => Some(StopReason::Canceled),
    }
}

async fn failure(root: &Path, error: anyhow::Error, settlement: boot::Settlement) -> BuildResult {
    let stage = settlement.stage;
    let diagnostic = format!("native KVM {stage:?}: {error:#}");
    let end = diagnostic.floor_char_boundary(8192);
    tracing::warn!(
        ?stage,
        outcome = ?settlement.outcome,
        drain = settlement.retain_reason.is_some(),
        "native KVM attempt failed"
    );
    if let Err(log_error) = process::note(root, &diagnostic[..end]).await {
        tracing::warn!(%log_error, "could not write native KVM diagnostic");
    }
    let drain = match settlement.retain_reason {
        Some(reason) => Some(BuildDrain::RetainRoot(DrainCause::with_error(
            reason, error,
        ))),
        None if settlement.outcome == JobOutcome::Badhost => {
            let reason = if error.is::<CgroupSetup>() {
                "cgroup_setup"
            } else {
                "native_badhost"
            };
            Some(BuildDrain::ClearRoot(DrainCause::with_error(reason, error)))
        }
        None => None,
    };
    BuildResult {
        drain,
        boot_failure: stage,
        ..BuildResult::empty(settlement.outcome)
    }
}

fn rejected_report(run: &RunResult, observed: &Observed) -> Option<boot::Settlement> {
    let outcome = Outcome::try_from(run.report.outcome).ok()?;
    if observed.oom_kills.is_some() {
        Some(boot::Settlement::plain(JobOutcome::Failed))
    } else if matches!(outcome, Outcome::InfrastructureFailure | Outcome::Capacity)
        || (observed.project && outcome == Outcome::Timeout && observed.guest.started.is_none())
    {
        // A guest report is not independent evidence of a host fault or sizing error.
        Some(if observed.project {
            boot::Settlement::project(BootFailure::Session)
        } else {
            boot::Settlement::plain(JobOutcome::Failed)
        })
    } else {
        None
    }
}

fn build(
    attempt: Attempt,
    cancellation: &Cancellation,
    observed: &mut Observed,
) -> Result<(Attempt, RunResult)> {
    let runtime = &attempt.runtime;
    let config = &runtime.config;
    let native = config
        .build
        .native_kvm
        .as_ref()
        .context("missing native KVM configuration")?;
    let fixed = runtime
        .native_kvm
        .as_ref()
        .context("missing probed native KVM bundle")?;
    let policy = config
        .native_boot_policy()
        .context("missing native KVM boot policy")?;
    let plan = BuildPlan::new(&attempt.info)?;
    let run_id = format!(
        "{}.{}.{}",
        attempt.identity.job_id, attempt.identity.attempt, attempt.identity.lease_generation
    );
    let (limits, vm, cpu_limit) = limits(config, native, &attempt.info, attempt.grant.as_ref())?;
    let input_bytes = input_stage_cap(native);
    let staged = attempt.inputs.native_staged_bytes;
    let object_budget = boot::object_budget(input_bytes, staged)?;
    let packed = native_inputs::build(
        &attempt.root,
        &plan,
        &attempt.inputs,
        (&run_id, attempt.identity, cancellation),
        fixed.profile(),
        limits,
        object_budget,
    )?;
    let remaining = boot::input_remaining(
        input_bytes,
        staged,
        packed.objects.as_file().metadata()?.len(),
    )
    .context("native object disk exceeds the admitted input budget")?;
    // vm.memory_bytes already includes the guest-side boot reservation.
    let host_memory = vm
        .memory_bytes
        .checked_add(
            memory_overhead(config, native, fixed)? - u64::from(native.guest_reserved_mib) * MIB,
        )
        .context("native cgroup limit exceeds admitted memory")?;
    let group = runtime
        .cgroups
        .as_ref()
        .map(|groups| {
            groups.create(
                attempt.slot,
                Some(cpu_limit),
                groups.has_memory().then_some(host_memory),
            )
        })
        .transpose()
        .context(CgroupSetup)?;
    let mut log = OpenOptions::new()
        .append(true)
        .open(attempt.root.join(".build.log"))?;
    let mut log_error = None;
    let request = RunRequest {
        run_id: &run_id,
        start: packed.start,
        objects: packed.objects.as_file(),
        profile: fixed.profile(),
        staging: &attempt.root,
        cancellation,
    };
    let project = Cell::new(false);
    let qemu_oom_before = Cell::new(None);
    let group_path = group.as_ref().map(crate::cgroup::JobCgroup::path);
    let result = kvm::execute_selected_in_cgroup(
        fixed,
        vm,
        &attempt.root,
        group_path,
        request,
        |objects, spec| {
            if attempt.info.check == Some(false) {
                ensure!(
                    crate::recipe_checks::accepted(runtime)
                        && runtime
                            .resources
                            .check_native_launch(&attempt.info, attempt.grant.as_ref())?,
                    crate::recipe_checks::NATIVE_REQUIRED
                );
            }
            let selected = boot::select(
                fixed,
                policy,
                spec,
                objects,
                remaining,
                cancellation,
                group_path,
            )?;
            project.set(selected.is_some());
            boot::record(&run_id, policy, selected.as_ref().unwrap_or(fixed));
            qemu_oom_before.set(group.as_ref().and_then(crate::cgroup::JobCgroup::oom_kills));
            Ok(selected)
        },
        |body| {
            if let Body::Log(entry) = body
                && log_error.is_none()
                && let Err(error) = log.write_all(&entry.data)
            {
                log_error = Some(error);
                cancellation.stop(StopReason::Canceled);
            }
            observed.guest.event(body);
        },
    );
    observed.project = project.get();
    if let Some(group) = group {
        // Host accounting is kept separate from the guest measurements.
        if let Some(peak) = read_counter(&group.path().join("memory.peak")) {
            metrics::gauge!("obsr_worker_native_qemu_memory_peak_bytes").set(peak as f64);
        }
        observed.oom_kills = qemu_oom_before
            .get()
            .zip(group.oom_kills())
            .and_then(|(before, after)| after.checked_sub(before))
            .filter(|&count| count != 0);
    }
    observed.log_failed = log_error.is_some();
    let result = result?;
    if let Some(error) = log_error {
        return Err(error).context("writing native KVM log");
    }
    Ok((attempt, result))
}

pub(crate) fn read_counter(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path)
        .ok()?
        .trim_ascii()
        .parse()
        .ok()
}

pub(crate) fn fs_allowance(native: &NativeKvm, max_log: u64) -> Option<u64> {
    let reservation = u64::from(native.filesystem_mib) * MIB;
    let metadata = u64::from(native.max_output_files) * 4096 + 2 * MIB;
    reservation
        .checked_sub(max_log)?
        .checked_sub(metadata)
        .filter(|&bytes| bytes >= MIB)
}

/// Derive the same guest and VM limits for both primary builds and replays.
pub(crate) fn limits(
    config: &WorkerConfig,
    native: &NativeKvm,
    info: &BuildInfo,
    grant: Option<&ResourceGrant>,
) -> Result<(wire::BuildLimits, VmBudget, u64)> {
    use wire::build_limits::Budget;
    let build = &config.build;
    let (memory_bytes, disk_bytes, jobs, cpu_limit, budget) = if let Some(grant) = grant {
        let charged = grant
            .charged
            .context("missing native KVM grant resources")?;
        (
            charged.memory_bytes,
            charged.disk_bytes,
            grant.jobs,
            grant.cpu_limit_millis,
            Budget::Grant(wire::ResourceGrant {
                charged: Some(wire::ResourceVector {
                    cpu_millis: charged.cpu_millis,
                    memory_bytes: charged.memory_bytes,
                    disk_bytes: charged.disk_bytes,
                }),
                jobs: grant.jobs,
                cpu_limit_millis: grant.cpu_limit_millis,
            }),
        )
    } else {
        let memory = u64::from(build.vm.memory) * MIB;
        let disk = u64::from(build.vm.disk) * MIB;
        let jobs = config.worker.jobs;
        let cpu = u64::from(jobs) * 1_000;
        (
            memory,
            disk,
            jobs,
            cpu,
            Budget::StaticBudget(wire::StaticBudget {
                memory_bytes: memory,
                disk_bytes: disk,
                jobs,
                cpu_limit_millis: cpu,
            }),
        )
    };
    let max_log_bytes = info
        .logsizelimit
        .filter(|&size| size != 0)
        .map_or(build.logsizelimit, |size| size.min(build.logsizelimit));
    let idle = info
        .logidlelimit
        .filter(|&seconds| seconds != 0)
        .map_or(build.logidlelimit, |seconds| {
            Duration::from_secs(seconds).min(build.logidlelimit)
        });
    let root_bytes = disk_bytes
        .checked_add(
            fs_allowance(native, max_log_bytes).context("missing native filesystem allowance")?,
        )
        .context("native root image exceeds disk accounting")?;
    let memory_bytes = memory_bytes
        .checked_add(u64::from(native.guest_reserved_mib) * MIB)
        .context("native guest memory exceeds accounting")?;
    let limits = wire::BuildLimits {
        budget: Some(budget),
        wall_timeout_ms: u64::try_from(build.timeout.as_millis())?.max(1),
        log_idle_timeout_ms: u64::try_from(idle.as_millis())?.max(1),
        max_log_bytes,
        max_output_bytes: u64::from(native.output_mib) * MIB,
        max_output_files: native.max_output_files,
        handshake_timeout_ms: HANDSHAKE_MS,
        heartbeat_timeout_ms: HEARTBEAT_MS,
    };
    Ok((
        limits,
        VmBudget {
            memory_bytes,
            root_bytes,
            jobs,
        },
        cpu_limit,
    ))
}

async fn collect(
    attempt: Attempt,
    run: RunResult,
    mut stats: ObsStatistics,
) -> Result<BuildResult> {
    let report = run.report;
    let outcome = match Outcome::try_from(report.outcome)? {
        Outcome::Success => JobOutcome::Succeeded,
        Outcome::RecipeFailure
        | Outcome::Canceled
        | Outcome::Timeout
        | Outcome::InfrastructureFailure
        | Outcome::Capacity => JobOutcome::Failed,
        // A guest declaration isn't an OBS same-result comparison.
        Outcome::Unchanged | Outcome::Unspecified => anyhow::bail!("unverified native outcome"),
    };
    let mut result = BuildResult::empty(outcome);
    if outcome == JobOutcome::Succeeded {
        let plan = BuildPlan::new(&attempt.info)?;
        let format = obsr_builder::core::recipe_format(plan.name)
            .context("invalid native build recipe format")?;
        let arch = attempt.runtime.config.worker.hostarch.clone();
        let manifest = report
            .manifest
            .context("missing verified result manifest")?;
        let dir = run.artifacts.context("missing verified result staging")?;
        let (dir, manifest) = tokio::task::spawn_blocking(move || {
            obsr_builder::runtime::verify_artifacts(dir.path(), &manifest, format, &arch)?;
            Ok::<_, anyhow::Error>((dir.keep(), manifest))
        })
        .await??;
        for file in manifest.files {
            result
                .files
                .insert(file.relative_name.clone(), dir.join(file.relative_name));
        }
        metadata(
            &plan,
            &attempt.inputs,
            (
                &attempt.runtime.config.worker.hostarch,
                &attempt.runtime.config.worker.id,
            ),
            attempt.identity.job_id,
            attempt.clock,
        )?
        .write(&attempt.root, &mut result, &mut stats)
        .await?;
    } else if outcome == JobOutcome::Failed && !report.unmet_dynamic_requirements.is_empty() {
        let bytes = generated(&report.unmet_dynamic_requirements)?;
        let digest: [u8; 16] = Md5::digest(&bytes).into();
        if attempt.info.genbuildreqs.as_ref().is_none_or(|pin| {
            u128::from_str_radix(pin.as_str(), 16).ok() != Some(u128::from_be_bytes(digest))
        }) {
            let path = attempt.root.join(GENERATED);
            let mut file = tokio::fs::File::create_new(&path).await?;
            tokio::io::AsyncWriteExt::write_all(&mut file, &bytes).await?;
            result.files.insert(GENERATED.to_owned(), path);
            result.outcome = JobOutcome::Genbuildreqs;
        }
    }
    Ok(result)
}

pub(crate) fn metadata<'a>(
    plan: &BuildPlan<'a>,
    inputs: &'a PreparedInputs,
    (hostarch, workerid): (&'a str, &'a str),
    jobid: u64,
    clock: BuildClock,
) -> Result<Metadata<'a>> {
    Ok(Metadata {
        info: plan.info,
        config: plan
            .info
            .config
            .as_deref()
            .context("missing build configuration")?,
        dependencies: &inputs.dependencies,
        hostarch,
        workerid,
        jobid,
        recipe: plan.name,
        clock,
    })
}

fn generated(requirements: &[String]) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    for value in requirements {
        ensure!(
            !value.trim_ascii().is_empty()
                && value.bytes().all(|byte| (b' '..=b'~').contains(&byte))
                && bytes
                    .len()
                    .checked_add(value.len())
                    .is_some_and(|size| size < GENERATED_MAX_BYTES),
            "invalid native dynamic build requirements"
        );
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(b'\n');
    }
    Ok(bytes)
}

#[derive(Default)]
struct Observed {
    project: bool,
    log_failed: bool,
    oom_kills: Option<u32>,
    guest: GuestObservations,
}

/// Read-only observations of protocol events; no runtime or publication state.
#[derive(Default)]
pub(crate) struct GuestObservations {
    last: Sample,
    pressure: [Option<u64>; 3],
    count: u32,
    started: Option<Instant>,
    main_start: Option<Instant>,
    main_end: Option<Instant>,
    finished: Option<Instant>,
    setup_cpu: Option<u64>,
    post_cpu: Option<u64>,
    final_cpu: Option<u64>,
}

impl Observed {
    fn publication_telemetry(&self) -> Option<ResourceTelemetry> {
        if let Some(oom_kills) = self.oom_kills {
            return Some(ResourceTelemetry {
                oom_kills: Some(oom_kills),
                ..Default::default()
            });
        }
        if self.project {
            return None;
        }
        self.guest.telemetry()
    }
}

impl GuestObservations {
    pub(crate) fn event(&mut self, body: &Body) {
        let now = Instant::now();
        self.finished = Some(now);
        match body {
            Body::PhaseStarted(phase) if phase.phase == Phase::Prepare as i32 => {
                self.started = Some(now);
            }
            Body::PhaseStarted(phase) if phase.phase == Phase::Build as i32 => {
                self.main_start = Some(now);
            }
            Body::PhaseEnded(phase) if phase.phase == Phase::Build as i32 => {
                self.main_end = Some(now);
            }
            _ => {}
        }
        if let Body::Sample(sample) = body {
            self.count = self.count.saturating_add(1);
            self.last.memory_peak_bytes = self.last.memory_peak_bytes.max(sample.memory_peak_bytes);
            self.last.memory_working_set_bytes = self
                .last
                .memory_working_set_bytes
                .max(sample.memory_working_set_bytes);
            self.last.root_used_peak_bytes = self
                .last
                .root_used_peak_bytes
                .max(sample.root_used_peak_bytes);
            self.last.oom_kills = self.last.oom_kills.max(sample.oom_kills);
            if let Some(psi) = sample.psi.as_ref() {
                let pressure = [psi.cpu, psi.memory, psi.io].map(|value| value?.some_usec);
                for (last, value) in self.pressure.iter_mut().zip(pressure) {
                    *last = value.or(*last);
                }
            }
            if let Some(cpu) = sample.cpu_usage_usec {
                let phase = sample.phase.and_then(|value| Phase::try_from(value).ok());
                let kind = wire::SampleKind::try_from(sample.kind).ok();
                match (kind, phase) {
                    (Some(wire::SampleKind::PhaseBoundary), Some(Phase::Build)) => {
                        self.setup_cpu = Some(cpu);
                    }
                    (Some(wire::SampleKind::PhaseBoundary), Some(Phase::Check)) => {
                        self.post_cpu = Some(cpu);
                    }
                    (Some(wire::SampleKind::Final), _) => self.final_cpu = Some(cpu),
                    _ => {}
                }
            }
        }
    }

    pub(crate) fn peaks(&self) -> (Option<u64>, Option<u64>) {
        (self.last.memory_peak_bytes, self.last.root_used_peak_bytes)
    }

    pub(crate) fn statistics(&self) -> ObsStatistics {
        let mut stats = ObsStatistics::default();
        stats.disk_size = self
            .last
            .root_used_peak_bytes
            .map(|bytes| bytes.div_ceil(MIB));
        stats.memory_size = self.last.memory_peak_bytes.map(|bytes| bytes.div_ceil(MIB));
        stats
    }

    fn telemetry(&self) -> Option<ResourceTelemetry> {
        if self.count == 0 && self.started.is_none() {
            return None;
        }
        let sample = &self.last;
        let [cpu_pressure_us, memory_pressure_us, io_pressure_us] = self.pressure;
        Some(ResourceTelemetry {
            setup_wall_ms: elapsed_ms(self.started, self.main_start),
            setup_cpu_ms: self.setup_cpu.map(|usec| usec / 1000),
            main_wall_ms: elapsed_ms(self.main_start, self.main_end),
            main_cpu_ms: cpu_ms(self.setup_cpu, self.post_cpu),
            post_wall_ms: elapsed_ms(self.main_end, self.finished),
            post_cpu_ms: cpu_ms(self.post_cpu, self.final_cpu),
            working_set_peak_bytes: sample.memory_working_set_bytes,
            memory_peak_bytes: sample.memory_peak_bytes,
            disk_peak_bytes: sample.root_used_peak_bytes,
            oom_kills: sample.oom_kills.and_then(|count| u32::try_from(count).ok()),
            cpu_pressure_us,
            memory_pressure_us,
            io_pressure_us,
            sample_count: (self.count != 0).then_some(self.count),
            ..ResourceTelemetry::default()
        })
    }
}

fn elapsed_ms(start: Option<Instant>, end: Option<Instant>) -> Option<u64> {
    u64::try_from(end?.checked_duration_since(start?)?.as_millis()).ok()
}

fn cpu_ms(start: Option<u64>, end: Option<u64>) -> Option<u64> {
    Some(end?.checked_sub(start?)? / 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_rpm_is_limited_to_the_signed_native_architecture() {
        const BUILDINFO: &str = "<buildinfo><arch>x86_64</arch><file>patch.spec</file><config>Type: spec</config></buildinfo>";
        assert!(supports(BUILDINFO.as_bytes(), "x86_64"));
        for arch in ["aarch64", "s390x", "ppc64le"] {
            assert!(!supports(BUILDINFO.as_bytes(), arch));
        }
        let non_rpm = BUILDINFO
            .replace("patch.spec", "patch.dsc")
            .replace("Type: spec", "Type: dsc");
        assert!(!supports(non_rpm.as_bytes(), "x86_64"));
    }

    #[test]
    fn native_generated_requirements_are_a_bounded_list_of_expressions() -> Result<()> {
        assert_eq!(
            generated(&["pkgconfig(foo) >= 1".into(), "bar".into()])?,
            b"pkgconfig(foo) >= 1\nbar\n"
        );
        assert!(generated(&["a\nb".into()]).is_err());
        assert!(generated(&[" ".into()]).is_err());
        assert_eq!(
            generated(&["x".repeat(GENERATED_MAX_BYTES - 1)])?.len(),
            GENERATED_MAX_BYTES
        );
        assert!(generated(&["x".repeat(GENERATED_MAX_BYTES)]).is_err());
        Ok(())
    }

    #[test]
    fn disconnect_keeps_the_last_guest_measurement_without_inventing_a_final_value() {
        let mut observed = GuestObservations::default();
        observed.event(&Body::Sample(Sample {
            memory_peak_bytes: Some(900),
            ..Sample::default()
        }));
        observed.event(&Body::Sample(Sample::default()));
        let telemetry = observed.telemetry().expect("has an observation");
        assert_eq!(telemetry.memory_peak_bytes, Some(900));
        assert_eq!(telemetry.disk_peak_bytes, None);
        assert_eq!(telemetry.oom_kills, None);
    }

    #[test]
    fn guest_oom_kill_counter_preserves_missing_zero_and_kills() {
        let mut observed = GuestObservations::default();
        observed.event(&Body::Sample(Sample {
            oom_events: Some(3),
            ..Sample::default()
        }));
        assert_eq!(observed.telemetry().and_then(|value| value.oom_kills), None);
        observed.event(&Body::Sample(Sample {
            oom_events: Some(3),
            oom_kills: Some(0),
            ..Sample::default()
        }));
        assert_eq!(
            observed.telemetry().and_then(|value| value.oom_kills),
            Some(0)
        );
        observed.event(&Body::Sample(Sample {
            oom_events: Some(4),
            oom_kills: Some(2),
            ..Sample::default()
        }));
        observed.event(&Body::Sample(Sample::default()));
        assert_eq!(
            observed.telemetry().and_then(|value| value.oom_kills),
            Some(2)
        );
    }

    #[test]
    fn project_guest_cannot_turn_infrastructure_or_oom_claims_into_host_evidence() {
        let run = RunResult {
            report: wire::BuildReport {
                outcome: Outcome::Capacity.into(),
                ..Default::default()
            },
            artifacts: None,
        };
        let mut observed = Observed {
            project: true,
            ..Default::default()
        };
        observed.guest.event(&Body::Sample(Sample {
            oom_kills: Some(5),
            ..Default::default()
        }));
        let rejected = rejected_report(&run, &observed).expect("not a host resource failure");
        assert_eq!(rejected.outcome, JobOutcome::Failed);
        assert_eq!(rejected.stage, Some(BootFailure::Session));
        assert!(observed.publication_telemetry().is_none());

        observed.oom_kills = Some(1);
        let verified = rejected_report(&run, &observed).expect("host resource failure");
        assert_eq!(verified.outcome, JobOutcome::Failed);
        assert_eq!(verified.stage, None);
        assert_eq!(
            observed
                .publication_telemetry()
                .and_then(|sample| sample.oom_kills),
            Some(1)
        );
    }

    #[test]
    fn guest_pressure_keeps_missing_totals_unknown() {
        let mut observed = GuestObservations::default();
        observed.event(&Body::Sample(Sample {
            psi: Some(wire::PressureStall {
                memory: Some(wire::Pressure {
                    some_usec: None,
                    full_usec: Some(30),
                }),
                ..wire::PressureStall::default()
            }),
            ..Sample::default()
        }));
        let telemetry = observed.telemetry().expect("has an observation");
        assert_eq!(telemetry.cpu_pressure_us, None);
        assert_eq!(telemetry.memory_pressure_us, None);
        assert_eq!(telemetry.io_pressure_us, None);
    }

    #[test]
    fn guest_pressure_keeps_last_some_total_per_resource() {
        let mut observed = GuestObservations::default();
        observed.event(&Body::Sample(Sample {
            psi: Some(wire::PressureStall {
                cpu: Some(wire::Pressure {
                    some_usec: Some(0),
                    full_usec: None,
                }),
                memory: Some(wire::Pressure {
                    some_usec: Some(220),
                    full_usec: Some(30),
                }),
                io: None,
            }),
            ..Sample::default()
        }));
        observed.event(&Body::Sample(Sample {
            psi: Some(wire::PressureStall {
                cpu: None,
                memory: Some(wire::Pressure {
                    some_usec: None,
                    full_usec: Some(40),
                }),
                io: Some(wire::Pressure {
                    some_usec: Some(420),
                    full_usec: Some(32),
                }),
            }),
            ..Sample::default()
        }));
        let telemetry = observed.telemetry().expect("has an observation");
        assert_eq!(telemetry.cpu_pressure_us, Some(0));
        assert_eq!(telemetry.memory_pressure_us, Some(220));
        assert_eq!(telemetry.io_pressure_us, Some(420));
    }
}
