//! Native KVM is chosen before admission; this executor never publishes a result.

pub(crate) mod boot;

use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use md5::{Digest, Md5};
use obsr_builder::{
    core::TrustedProfile,
    driver::{Cancellation, RunRequest, RunResult},
    kvm::{self, VmBudget},
};
use obsr_buildrecipe::recipe::RecipeType;
use obsr_model::xml::{self, BuildInfo};
use obsr_proto::{
    builder::v1::{self as wire, Outcome, Phase, StopReason, envelope::Body},
    worker::v1::{BootFailure, CancelMode, JobOutcome, ResourceGrant, ResourceTelemetry},
};
use tokio::sync::watch;

use super::{
    BuildClock, BuildDrain, BuildPlan, BuildResult, args, native_inputs,
    pesign::{Mode, RECIPE as PESIGN_SPEC, is_passthrough_rpm, repackage_filter},
    process,
    result_metadata::{Metadata, ObsStatistics},
};
use crate::{
    Runtime,
    cache::digest_eq,
    config::{NativeKvm, WorkerConfig},
    inputs::{PreparedInputs, PreparedSource},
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

#[derive(Debug, thiserror::Error)]
#[error("{}", crate::recipe_checks::NATIVE_REQUIRED)]
struct RecipeChecksUnavailable;

pub(crate) fn load(config: &WorkerConfig) -> Result<Option<TrustedProfile>> {
    if config.build.native_kvm.is_none() {
        return Ok(None);
    }
    let profile = kvm::trusted_profile();
    ensure!(
        profile.architecture == config.worker.hostarch,
        "native KVM profile does not match this worker architecture"
    );
    kvm::check_host()?;
    Ok(Some(profile))
}

pub(crate) fn supports(buildinfo: &[u8], architecture: &str, allow_pesign: bool) -> bool {
    let Some(info) = std::str::from_utf8(buildinfo)
        .ok()
        .and_then(|bytes| xml::from_str::<BuildInfo>(bytes).ok())
    else {
        return false;
    };
    let mode = match (
        info.followupfile.as_ref().map(|file| file.as_str()),
        info.followupsteps,
    ) {
        (None, None | Some(0)) => Mode::Normal,
        (Some(PESIGN_SPEC), Some(1)) if allow_pesign => Mode::Followup,
        _ => return false,
    };
    info.arch
        .as_ref()
        .is_some_and(|arch| arch.as_str() == architecture)
        && info
            .hostarch
            .as_ref()
            .is_none_or(|arch| arch.as_str() == architecture)
        && info.crossarch.is_none()
        && BuildPlan::with_mode(&info, mode).is_ok_and(|plan| {
            plan.kind == RecipeType::Spec
                && plan.dependencies == RecipeType::Spec
                && matches!(plan.config.binarytype.as_slice(), b"UNDEFINED" | b"rpm")
                && matches!(
                    args::effective_engine(plan.kind, &plan.config),
                    None | Some(b"build")
                )
        })
}

pub(crate) fn input_stage_cap(config: &NativeKvm) -> u64 {
    u64::from(config.input_mib) * MIB
}

pub(crate) fn memory_overhead(config: &WorkerConfig, native: &NativeKvm) -> u64 {
    host_memory_overhead(config, native) + u64::from(native.guest_reserved_mib) * MIB
}

pub(crate) fn host_memory_overhead(config: &WorkerConfig, native: &NativeKvm) -> u64 {
    u64::from(config.build.vm.overhead) * MIB + boot::memory_reservation(input_stage_cap(native))
}

pub(crate) struct Attempt {
    pub(crate) runtime: Arc<Runtime>,
    pub(crate) root: PathBuf,
    pub(crate) info: BuildInfo,
    pub(crate) mode: Mode,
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
                        match collect(attempt, report).await {
                            Ok(result) => result,
                            Err(error) => {
                                let settlement = boot::classify(&error);
                                failure(&root, error, settlement).await
                            }
                        }
                    }
                }
                Err(error) => {
                    let mut settlement = if error.is::<RecipeChecksUnavailable>() {
                        boot::Settlement::plain(JobOutcome::Failed)
                    } else {
                        boot::classify(&error)
                    };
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
        || (outcome == Outcome::Timeout && !observed.guest_started)
    {
        // A guest report is not independent evidence of a host fault or sizing error.
        Some(boot::Settlement::project(BootFailure::Session))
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
    let profile = runtime
        .native_kvm
        .as_deref()
        .context("missing native KVM profile")?;
    let plan = BuildPlan::with_mode(&attempt.info, attempt.mode)?;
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
        profile,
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
        .checked_add(host_memory_overhead(config, native))
        .context("native cgroup limit exceeds admitted memory")?;
    let group = runtime
        .cgroups
        .as_ref()
        .context(CgroupSetup)?
        .create(attempt.slot, Some(cpu_limit), Some(host_memory))
        .context(CgroupSetup)?;
    let mut log = OpenOptions::new()
        .append(true)
        .open(attempt.root.join(".build.log"))?;
    let mut log_error = None;
    let request = RunRequest {
        run_id: &run_id,
        start: packed.start,
        objects: packed.objects.as_file(),
        profile,
        staging: &attempt.root,
        cancellation,
    };
    let qemu_oom_before = Cell::new(None);
    let group_path = Some(group.path());
    let result = kvm::execute_selected_in_cgroup(
        profile,
        vm,
        &attempt.root,
        group_path,
        request,
        |objects, spec| {
            let selected = boot::select(spec, objects, remaining, cancellation, group_path)?;
            if attempt.info.check == Some(false)
                && !(crate::recipe_checks::accepted_native_boot(
                    runtime,
                    &selected.identity().composition_sha256,
                ) && runtime
                    .resources
                    .check_native_launch(&attempt.info, attempt.grant.as_ref())
                    .context(RecipeChecksUnavailable)?)
            {
                return Err(RecipeChecksUnavailable.into());
            }
            boot::record(&run_id, &selected);
            qemu_oom_before.set(group.oom_kills());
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
            if matches!(body, Body::PhaseStarted(event) if event.phase == Phase::Prepare as i32) {
                observed.guest_started = true;
            }
        },
    );
    // Host accounting is kept separate from the guest measurements.
    if let Some(peak) = read_counter(&group.path().join("memory.peak")) {
        metrics::gauge!("obsr_worker_native_qemu_memory_peak_bytes").set(peak as f64);
    }
    observed.oom_kills = qemu_oom_before
        .get()
        .zip(group.oom_kills())
        .and_then(|(before, after)| after.checked_sub(before))
        .filter(|&count| count != 0);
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

async fn collect(mut attempt: Attempt, run: RunResult) -> Result<BuildResult> {
    let report = run.report;
    ensure!(
        !attempt.mode.is_followup() || report.unmet_dynamic_requirements.is_empty(),
        "native pesign followup cannot retry dynamic build requirements"
    );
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
        let plan = BuildPlan::with_mode(&attempt.info, attempt.mode)?;
        let format = obsr_builder::core::recipe_format(plan.name)
            .context("invalid native build recipe format")?;
        let arch = attempt.runtime.config.worker.hostarch.clone();
        let manifest = report
            .manifest
            .context("missing verified result manifest")?;
        let dir = run.artifacts.context("missing verified result staging")?;
        let expected = attempt.inputs.pesign_rpms.take();
        let sources = expected
            .as_ref()
            .map(|_| std::mem::take(&mut attempt.inputs.sources));
        let followup = attempt.mode.is_followup();
        let handoff = attempt.inputs.recipe.needs_project_certificate;
        let (dir, manifest) = tokio::task::spawn_blocking(move || {
            if followup || handoff {
                obsr_builder::runtime::verify_pesign_artifacts(
                    dir.path(),
                    &manifest,
                    &arch,
                    followup,
                )?;
            } else {
                obsr_builder::runtime::verify_artifacts(dir.path(), &manifest, format, &arch)?;
            }
            if followup {
                verify_followup_rpms(
                    &manifest,
                    &expected.context("missing verified pesign input RPM list")?,
                    &sources.context("missing verified pesign sources")?,
                )?;
            }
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
        .write(&attempt.root, &mut result, &mut ObsStatistics::default())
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

fn verify_followup_rpms(
    manifest: &wire::Manifest,
    expected: &BTreeSet<String>,
    sources: &[PreparedSource],
) -> Result<()> {
    // The builder verifier has already rejected duplicate names and checked
    // RPM identities. The receiver validated the manifest SHA-256 over the bytes.
    ensure!(
        manifest.files.len() == expected.len()
            && manifest
                .files
                .iter()
                .all(|file| expected.contains(&file.relative_name)),
        "native pesign output RPM list differs from the verified handoff"
    );
    let recipe = sources
        .iter()
        .find(|source| source.name == PESIGN_SPEC)
        .context("missing verified PESIGN recipe")?;
    let filter = repackage_filter(recipe)?;
    let originals: BTreeMap<_, _> = sources
        .iter()
        .filter(|source| expected.contains(&source.name))
        .map(|source| (source.name.as_str(), source.sha256.as_str()))
        .collect();
    let mut rebuilt = false;
    for entry in &manifest.files {
        let name = entry.relative_name.as_str();
        let pin = originals
            .get(name)
            .context("missing verified PESIGN RPM digest")?;
        let passthrough = is_passthrough_rpm(name, filter.as_ref());
        ensure!(
            digest_eq(&entry.sha256, pin) == passthrough,
            "PESIGN passthrough changed or rebuilt RPM was not changed: {name}"
        );
        rebuilt |= !passthrough;
    }
    ensure!(rebuilt, "missing rebuilt PESIGN binary RPMs");
    Ok(())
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
    log_failed: bool,
    oom_kills: Option<u32>,
    guest_started: bool,
}

/// Untrusted guest measurements for private shadow evidence only.
#[derive(Default)]
pub(crate) struct GuestObservations {
    memory_bytes: Option<u64>,
    root_bytes: Option<u64>,
}

impl Observed {
    fn publication_telemetry(&self) -> Option<ResourceTelemetry> {
        self.oom_kills.map(|oom_kills| ResourceTelemetry {
            oom_kills: Some(oom_kills),
            ..Default::default()
        })
    }
}

impl GuestObservations {
    pub(crate) fn event(&mut self, body: &Body) {
        if let Body::Sample(sample) = body {
            self.memory_bytes = self.memory_bytes.max(sample.memory_peak_bytes);
            self.root_bytes = self.root_bytes.max(sample.root_used_peak_bytes);
        }
    }

    pub(crate) fn peaks(&self) -> (Option<u64>, Option<u64>) {
        (self.memory_bytes, self.root_bytes)
    }

    pub(crate) fn statistics(&self) -> ObsStatistics {
        ObsStatistics::from_sample(Some(&ResourceTelemetry {
            disk_peak_bytes: self.root_bytes,
            memory_peak_bytes: self.memory_bytes,
            ..Default::default()
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_rpm_is_limited_to_the_native_architecture() {
        const BUILDINFO: &str = "<buildinfo><arch>x86_64</arch><file>patch.spec</file><config>Type: spec</config></buildinfo>";
        assert!(supports(BUILDINFO.as_bytes(), "x86_64", false));
        for arch in ["aarch64", "s390x", "ppc64le"] {
            assert!(!supports(BUILDINFO.as_bytes(), arch, false));
        }
        let non_rpm = BUILDINFO
            .replace("patch.spec", "patch.dsc")
            .replace("Type: spec", "Type: dsc");
        assert!(!supports(non_rpm.as_bytes(), "x86_64", true));
        let followup = BUILDINFO.replace(
            "</buildinfo>",
            "<followupfile>pesign-repackage.spec</followupfile><followupsteps>1</followupsteps></buildinfo>",
        );
        assert!(!supports(followup.as_bytes(), "x86_64", false));
        assert!(supports(followup.as_bytes(), "x86_64", true));
        for invalid in [
            followup.replace("pesign-repackage.spec", "other.spec"),
            followup.replace(">1<", ">2<"),
            followup.replace("Type: spec", "Type: spec\nBinarytype: deb"),
        ] {
            assert!(!supports(invalid.as_bytes(), "x86_64", true));
        }
    }

    #[test]
    fn followup_rejects_wrong_inventory_or_rpm_digests() -> Result<()> {
        use sha2::Sha256;

        const MAIN: &str = "kernel-1-1.x86_64.rpm";
        const SRC: &str = "kernel-1-1.src.rpm";
        const EXEMPT: &str = "kernel-doc-1-1.noarch.rpm";
        let expected = BTreeSet::from([MAIN.into(), SRC.into(), EXEMPT.into()]);
        let root = tempfile::tempdir()?;
        let source = |name: &str, bytes: &[u8]| PreparedSource {
            name: name.into(),
            path: root.path().join(name),
            size: bytes.len() as u64,
            md5: String::new(),
            sha256: hex::encode(Sha256::digest(bytes)),
        };
        let recipe = b"rpms_filter=kernel-1-1[.]x86_64[.]rpm$\n";
        let sources = [
            source(PESIGN_SPEC, recipe),
            source(MAIN, b"original"),
            source(SRC, b"source"),
            source(EXEMPT, b"exempt"),
        ];
        std::fs::write(&sources[0].path, recipe)?;
        let manifest = |entries: &[(&str, &[u8])]| wire::Manifest {
            files: entries
                .iter()
                .map(|(name, bytes)| wire::FileEntry {
                    relative_name: (*name).to_owned(),
                    sha256: Sha256::digest(bytes).to_vec(),
                    ..Default::default()
                })
                .collect(),
        };
        let valid: [(&str, &[u8]); 3] = [(MAIN, b"signed"), (SRC, b"source"), (EXEMPT, b"exempt")];
        verify_followup_rpms(&manifest(&valid), &expected, &sources)?;
        assert!(verify_followup_rpms(&manifest(&valid[..2]), &expected, &sources).is_err());
        let mut extra = valid.to_vec();
        extra.push(("extra-1-1.noarch.rpm", b"extra"));
        assert!(verify_followup_rpms(&manifest(&extra), &expected, &sources).is_err());
        for (index, bytes) in [
            (0, b"original".as_slice()),
            (1, b"altered"),
            (2, b"altered"),
        ] {
            let mut invalid = valid;
            invalid[index].1 = bytes;
            let error = verify_followup_rpms(&manifest(&invalid), &expected, &sources)
                .expect_err("original binary or modified passthrough RPM");
            assert!(error.to_string().contains(invalid[index].0), "{error:#}");
        }
        Ok(())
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
        observed.event(&Body::Sample(wire::Sample {
            memory_peak_bytes: Some(900),
            ..Default::default()
        }));
        observed.event(&Body::Sample(wire::Sample::default()));
        assert_eq!(observed.peaks(), (Some(900), None));
    }

    #[test]
    fn project_guest_cannot_turn_infrastructure_or_oom_claims_into_host_evidence() {
        let run = RunResult {
            report: wire::BuildReport {
                outcome: Outcome::Capacity.into(),
                observations: vec![wire::Sample {
                    oom_kills: Some(5),
                    ..Default::default()
                }],
                ..Default::default()
            },
            artifacts: None,
        };
        let mut observed = Observed::default();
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
}
