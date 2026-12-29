use std::{
    cell::Cell,
    fs::{self, File},
    io::{self, Read as _, Write as _},
    os::{fd::OwnedFd, unix::fs::PermissionsExt as _},
    path::Path,
    process::{Child, Command, Stdio},
    rc::Rc,
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use obsr_builder::{
    core::{self, TrustedProfile},
    driver::{self, Cancellation, RunRequest},
    local::ContainerConnection,
    runtime::verify_artifacts,
};
use obsr_proto::{
    builder::{PROTOCOL_MAJOR, PROTOCOL_MINOR, v1 as wire},
    worker::v1::{JobOutcome, ResourceGrant, ResourceTelemetry},
};
use obsr_storage_client::v1::MAX_RESULT_FILES;
use prost::Message as _;
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl, statfs};
use sha2::{Digest as _, Sha256};

use super::{
    NATIVE_PREFLIGHT_EXIT_CODE,
    frames::{BuildLog, BuildSample, LOG_CHUNK_BYTES},
    local_arch,
    payload::{INPUT, NativeInput, OUTPUT, WORK, is_kata, require_native_engine},
    storage::{Handoff, open_phase_file},
};
use crate::{
    executor::{BuildPlan, BuildResult, native_inputs, results::STAGED_RESULTS},
    inputs::PreparedInputs,
};

const RUNNER: &str = "/usr/local/bin/obsr-builder-runner";
const START: &str = "start.pb";
const OBJECTS: &str = "objects";
const BLOCK_BYTES: u64 = 4096;
const MIB: u64 = 1024 * 1024;
const HANDSHAKE_MS: u64 = 30_000;
const HEARTBEAT_MS: u64 = 15_000;
const BOOTSTRAP: &str = "obsr-native-pod-bootstrap-v1";
pub(super) const GENERATED: &str = "_generated_buildreqs";
pub(super) const GENERATED_MAX_BYTES: usize = 100_000;

#[derive(Debug, thiserror::Error)]
#[error("{0:#}")]
pub(super) struct PreflightFailure(#[source] anyhow::Error);

fn profile() -> Result<(TrustedProfile, &'static str, &'static [u8])> {
    require_native_engine()?;
    let (id, isolation, runtime, marker) = if is_kata()? {
        (
            "obsr-scratch-kata",
            wire::IsolationClass::Kata,
            "kata",
            &b"[worker] native Pod (kata)\n"[..],
        )
    } else {
        (
            "obsr-scratch-userns",
            wire::IsolationClass::Container,
            "userns",
            &b"[worker] native Pod (userns)\n"[..],
        )
    };
    Ok((
        TrustedProfile {
            id: id.into(),
            bootstrap_id: BOOTSTRAP.into(),
            // This versioned selector identifies bootstrap semantics. Package
            // trust comes from the separately verified per-object pins.
            bootstrap_sha256: Sha256::digest(BOOTSTRAP).into(),
            isolation,
            architecture: local_arch()?,
        },
        runtime,
        marker,
    ))
}

fn no_credentials() -> Result<()> {
    for path in [
        "/ticket",
        "/job",
        "/var/run/secrets/kubernetes.io/serviceaccount",
    ] {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => anyhow::bail!("unexpected credential or controller volume at {path}"),
            Err(error) => {
                return Err(error).with_context(|| format!("checking absent volume {path}"));
            }
        }
    }
    Ok(())
}

fn sandbox_command() -> Command {
    let mut command = Command::new("/usr/bin/unshare");
    command
        .args([
            "--mount",
            "--propagation",
            "unchanged",
            "--pid",
            "--fork",
            "--kill-child=KILL",
            "--net",
            "--",
        ])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("LIBMOUNT_FORCE_MOUNT2", "always")
        .current_dir(WORK)
        .stdin(Stdio::null());
    command
}

pub(super) fn scratch(path: &Path, readonly: bool, expected: Option<u64>) -> Result<(u64, u64)> {
    let fs = statfs(path)?;
    let bytes = fs
        .f_blocks
        .checked_mul(BLOCK_BYTES)
        .context("invalid Pod scratch capacity")?;
    if fs.f_type != 0xef53
        || fs.f_frsize != 4096
        || fs.f_bsize != 4096
        || fs.f_blocks == 0
        || (fs.f_flags & 1 != 0) != readonly
        || expected.is_some_and(|expected| bytes != expected)
    {
        return Err(PreflightFailure(anyhow::anyhow!(
            "unexpected geometry or mode for Pod scratch at {}",
            path.display()
        ))
        .into());
    }
    Ok((
        bytes,
        fs.f_bavail
            .checked_mul(BLOCK_BYTES)
            .context("invalid Pod scratch free capacity")?,
    ))
}

pub(super) fn input_budget(input: &NativeInput) -> Result<u64> {
    let (_, free) = scratch(Path::new(INPUT), false, Some(input.input_bytes))?;
    // Verified downloads and the packed object table coexist until packing
    // completes. Reserve space for filesystem metadata and the bounded Start.
    let budget = free.saturating_sub(2 * MIB) / 2;
    ensure!(budget >= BLOCK_BYTES, "native input scratch is too small");
    Ok(budget)
}

pub(super) fn output_budget(bytes: u64) -> Result<(u64, u32)> {
    // Charge block tail slack once per file plus space for the handoff and
    // ext4 metadata on a dedicated output filesystem.
    let files = (bytes / 4 / BLOCK_BYTES).min((MAX_RESULT_FILES - 4) as u64);
    let content = bytes
        .checked_sub(2 * MIB + files * BLOCK_BYTES)
        .context("native output scratch is too small")?;
    ensure!(
        files >= 2 && content >= GENERATED_MAX_BYTES as u64,
        "native output scratch is too small"
    );
    Ok((content, u32::try_from(files)?))
}

pub(super) fn pack(
    staged: &Path,
    plan: &BuildPlan<'_>,
    prepared: &PreparedInputs,
    native: NativeInput,
    job_id: u64,
    jobs: u32,
    input_budget: u64,
) -> Result<()> {
    let (profile, _, marker) = profile()?;
    let grant = ResourceGrant::decode(native.grant.as_slice())?;
    let charged = grant
        .charged
        .context("missing native Pod resource charge")?;
    ensure!(
        jobs == grant.jobs,
        "native Pod jobs disagree with resource grant"
    );
    let (max_output_bytes, max_output_files) = output_budget(native.output_bytes)?;
    let max_log_bytes = plan
        .info
        .logsizelimit
        .filter(|&limit| limit != 0)
        .map_or(native.max_log_bytes, |limit| {
            limit.min(native.max_log_bytes)
        })
        .checked_sub(marker.len() as u64)
        .filter(|&bytes| bytes != 0)
        .context("native Pod log limit cannot accommodate the worker marker")?;
    let limits = wire::BuildLimits {
        budget: Some(wire::build_limits::Budget::Grant(wire::ResourceGrant {
            charged: Some(wire::ResourceVector {
                cpu_millis: charged.cpu_millis,
                memory_bytes: charged.memory_bytes,
                disk_bytes: charged.disk_bytes,
            }),
            jobs,
            cpu_limit_millis: grant.cpu_limit_millis,
        })),
        wall_timeout_ms: native.wall_timeout_ms,
        log_idle_timeout_ms: plan
            .info
            .logidlelimit
            .filter(|&seconds| seconds != 0)
            .map_or(native.wall_timeout_ms, |seconds| {
                seconds.saturating_mul(1000).min(native.wall_timeout_ms)
            }),
        max_log_bytes,
        max_output_bytes,
        max_output_files,
        handshake_timeout_ms: HANDSHAKE_MS,
        heartbeat_timeout_ms: HEARTBEAT_MS,
    };
    let identity = wire::ServerIdentity {
        job_id,
        attempt: native.attempt,
        // The wire requires a nonzero generation; this sentinel is never a
        // dispatcher generation or accepted as a fence by any Pod phase.
        lease_generation: 1,
        lane: wire::BuildLane::Primary as i32,
    };
    let run_id = format!("pod.{job_id}.{}", native.attempt);
    let packed = native_inputs::build(
        staged,
        plan,
        prepared,
        (&run_id, identity, &Cancellation::default()),
        &profile,
        limits,
        input_budget,
    )?;
    core::validate(
        &packed.start,
        &run_id,
        &profile,
        packed.objects.as_file().metadata()?.len(),
    )?;
    let root = Path::new(INPUT);
    packed.objects.persist_noclobber(root.join(OBJECTS))?;
    let start = tempfile::NamedTempFile::new_in(root)?;
    let mut file = start.as_file();
    driver::write_frame(
        &mut file,
        &mut Vec::new(),
        &wire::Envelope {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR,
            run_id,
            seq: 1,
            body: Some(wire::envelope::Body::Start(packed.start)),
        },
    )?;
    file.set_permissions(fs::Permissions::from_mode(0o400))?;
    start.persist_noclobber(root.join(START))?;
    Ok(())
}

pub(super) async fn preflight() -> Result<()> {
    no_credentials()?;
    let (_, runtime, _) = profile()?;
    let (disk, _) = scratch(Path::new(WORK), false, None)?;
    let mut command = tokio::process::Command::from(sandbox_command());
    let status = command
        .kill_on_drop(true)
        .args([RUNNER, "--pod-preflight", runtime, &disk.to_string()])
        .status()
        .await?;
    ensure!(status.success(), "native runner preflight failed: {status}");
    Ok(())
}

pub(super) async fn run() -> Result<()> {
    tokio::task::spawn_blocking(build).await?
}

fn build() -> Result<()> {
    use wire::envelope::Body;
    let (profile, runtime, marker) = profile().map_err(PreflightFailure)?;
    no_credentials().map_err(PreflightFailure)?;
    let input = Path::new(INPUT);
    let output = Path::new(OUTPUT);
    let (disk, _) = scratch(Path::new(WORK), false, None)?;
    scratch(input, true, None)?;
    let (output_bytes, _) = scratch(output, false, None)?;
    let (bytes, files) = output_budget(output_bytes)?;
    let mut start = open_phase_file(input, START)?;
    let frame = driver::read_frame(&mut start)?;
    ensure!(
        frame.minor == PROTOCOL_MINOR && frame.seq == 1 && start.read(&mut [0])? == 0,
        "invalid native Pod Start framing"
    );
    let Some(Body::Start(start)) = frame.body else {
        anyhow::bail!("expected native Pod Start");
    };
    let objects = open_phase_file(input, OBJECTS)?;
    let cancellation = Cancellation::default();
    let mut samples = Observations::default();
    let format = Cell::new(None);
    let runner_refused = Rc::new(Cell::new(false));
    BuildLog::emit(0, marker);
    let run = driver::execute(
        RunRequest {
            run_id: &frame.run_id,
            start,
            objects: &objects,
            profile: &profile,
            staging: output,
            cancellation: &cancellation,
        },
        |_, spec| {
            format.set(Some(spec.spec().format()));
            let limits = spec
                .spec()
                .limits
                .as_ref()
                .context("missing native Pod limits")?;
            if spec.budget().disk_bytes != disk {
                return Err(PreflightFailure(anyhow::anyhow!(
                    "native Pod disk budget disagrees with work scratch"
                ))
                .into());
            }
            if limits.max_output_bytes != bytes || limits.max_output_files != files {
                return Err(PreflightFailure(anyhow::anyhow!(
                    "native Pod result limits disagree with output scratch"
                ))
                .into());
            }
            launch(&profile, runtime, disk, Rc::clone(&runner_refused))
        },
        |body| match body {
            Body::Log(log) => {
                let mut offset = log.offset + marker.len() as u64;
                for chunk in log.data.chunks(LOG_CHUNK_BYTES) {
                    BuildLog::emit(offset, chunk);
                    offset += chunk.len() as u64;
                }
            }
            Body::Sample(sample) => samples.record(sample),
            _ => {}
        },
    );
    if runner_refused.get() {
        return Err(PreflightFailure(anyhow::anyhow!(
            "native runner refused isolation, scratch or file-capability checks"
        ))
        .into());
    }
    let run = run?;
    let report = run.report;
    let format = format.get().context("missing validated recipe format")?;
    let outcome = match wire::Outcome::try_from(report.outcome)? {
        wire::Outcome::Success => JobOutcome::Succeeded,
        wire::Outcome::RecipeFailure | wire::Outcome::Timeout | wire::Outcome::Canceled => {
            JobOutcome::Failed
        }
        wire::Outcome::InfrastructureFailure | wire::Outcome::Capacity => JobOutcome::Badhost,
        wire::Outcome::Unchanged | wire::Outcome::Unspecified => {
            anyhow::bail!("unverified native outcome");
        }
    };
    let mut result = BuildResult::empty(outcome);
    if samples.count != 0 {
        result.telemetry = Some(samples.telemetry);
    }
    let results = output.join(STAGED_RESULTS);
    if outcome == JobOutcome::Succeeded {
        let manifest = report.manifest.context("missing verified manifest")?;
        let artifacts = run.artifacts.context("missing verified staging")?;
        verify_artifacts(artifacts.path(), &manifest, format, &profile.architecture)?;
        fs::rename(artifacts.path(), &results)?;
        for artifact in manifest.files {
            let path = results.join(&artifact.relative_name);
            result.files.insert(artifact.relative_name, path);
        }
    } else if !report.unmet_dynamic_requirements.is_empty() {
        let bytes = generated_requirements(&report.unmet_dynamic_requirements)?;
        fs::create_dir(&results)?;
        let path = results.join(GENERATED);
        File::create_new(&path)?.write_all(&bytes)?;
        result.files.insert(GENERATED.into(), path);
        result.outcome = JobOutcome::Genbuildreqs;
    }
    Handoff::write(output, result, format)
}

fn launch(
    profile: &TrustedProfile,
    runtime: &str,
    disk: u64,
    runner_refused: Rc<Cell<bool>>,
) -> Result<ContainerConnection> {
    let (child_read, parent_write) = io::pipe()?;
    let (parent_read, child_write) = io::pipe()?;
    let (mut diagnostics, child_diagnostics) = io::pipe()?;
    let write = File::from(OwnedFd::from(parent_write));
    let read = File::from(OwnedFd::from(parent_read));
    for pipe in [&write, &read] {
        fcntl_setfl(pipe, fcntl_getfl(pipe)? | OFlags::NONBLOCK)?;
    }
    // Never forward unframed child output into Kubernetes' protocol log.
    let drain =
        thread::Builder::new().spawn(move || io::copy(&mut diagnostics, &mut io::sink()))?;
    let child = sandbox_command()
        .args([
            RUNNER,
            "--pod",
            runtime,
            &disk.to_string(),
            &profile.id,
            &profile.bootstrap_id,
            &hex::encode(profile.bootstrap_sha256),
        ])
        .stdin(Stdio::from(child_read))
        .stdout(Stdio::from(child_write))
        .stderr(Stdio::from(child_diagnostics))
        .spawn()
        .context("starting native runner in its process sandbox")?;
    Ok(ContainerConnection::new(write, read, move |success| {
        runner_refused.set(reap(child, success)?);
        drain
            .join()
            .map_err(|_| anyhow::anyhow!("native diagnostic drain panicked"))??;
        Ok(())
    }))
}

fn reap(mut child: Child, success: bool) -> Result<bool> {
    // A preflight refusal closes the runner's pipes before unshare has reaped
    // PID 1 and propagated its exit code. Give unshare a bounded chance to do
    // so rather than overwriting the evidence with SIGKILL on transport EOF.
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            ensure!(
                !success || status.success(),
                "native runner cleanup failed: {status}"
            );
            break status;
        }
        if Instant::now() >= deadline {
            // unshare --kill-child=KILL installs a parent-death signal for
            // the runner, PID 1 of the disposable recipe PID namespace.
            child.kill()?;
            let status = child.wait()?;
            ensure!(
                !success,
                "native runner did not exit after verified results"
            );
            break status;
        }
        thread::sleep(Duration::from_millis(10));
    };
    // Only the fixed runner emits this exit code, before reading Start or
    // launching anything from the recipe. Logs are not evidence.
    Ok(status.code() == Some(NATIVE_PREFLIGHT_EXIT_CODE))
}

fn generated_requirements(requirements: &[String]) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    for value in requirements {
        ensure!(
            !value.trim_ascii().is_empty()
                && value.bytes().all(|byte| (b' '..=b'~').contains(&byte))
                && value.len() < GENERATED_MAX_BYTES - bytes.len(),
            "invalid native RPM dynamic requirements"
        );
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(b'\n');
    }
    Ok(bytes)
}

#[derive(Default)]
struct Observations {
    count: u64,
    telemetry: ResourceTelemetry,
    build: Option<Measurement>,
    check: Option<Measurement>,
}

struct Measurement {
    elapsed: Option<u64>,
    cpu: Option<u64>,
}

impl Measurement {
    fn since(&self, start: &Self) -> (Option<u64>, Option<u64>) {
        let elapsed = start
            .elapsed
            .zip(self.elapsed)
            .and_then(|(start, end)| end.checked_sub(start));
        let cpu = start
            .cpu
            .zip(self.cpu)
            .and_then(|(start, end)| end.checked_sub(start))
            .map(|usec| usec / 1000);
        (elapsed, cpu)
    }
}

impl Observations {
    fn record(&mut self, sample: &wire::Sample) {
        let telemetry = &mut self.telemetry;
        telemetry.memory_peak_bytes = telemetry.memory_peak_bytes.max(sample.memory_peak_bytes);
        telemetry.working_set_peak_bytes = telemetry
            .working_set_peak_bytes
            .max(sample.memory_working_set_bytes);
        telemetry.disk_peak_bytes = telemetry.disk_peak_bytes.max(sample.root_used_peak_bytes);
        telemetry.oom_kills = telemetry
            .oom_kills
            .max(sample.oom_kills.and_then(|count| u32::try_from(count).ok()));
        if let Some(psi) = &sample.psi {
            telemetry.cpu_pressure_us = telemetry
                .cpu_pressure_us
                .max(psi.cpu.and_then(|cpu| cpu.some_usec));
            telemetry.memory_pressure_us = telemetry
                .memory_pressure_us
                .max(psi.memory.and_then(|memory| memory.some_usec));
            telemetry.io_pressure_us = telemetry
                .io_pressure_us
                .max(psi.io.and_then(|io| io.some_usec));
        }
        let point = Measurement {
            elapsed: sample.elapsed_millis,
            cpu: sample.cpu_usage_usec,
        };
        let phase = sample
            .phase
            .and_then(|phase| wire::Phase::try_from(phase).ok());
        match (sample.kind(), phase) {
            (wire::SampleKind::PhaseBoundary, Some(wire::Phase::Build)) => {
                telemetry.setup_wall_ms = point.elapsed;
                telemetry.setup_cpu_ms = point.cpu.map(|usec| usec / 1000);
                self.build = Some(point);
            }
            (wire::SampleKind::PhaseBoundary, Some(wire::Phase::Check)) => {
                if let Some(build) = &self.build {
                    (telemetry.main_wall_ms, telemetry.main_cpu_ms) = point.since(build);
                }
                self.check = Some(point);
            }
            (wire::SampleKind::Final, _) => {
                if let Some(check) = &self.check {
                    (telemetry.post_wall_ms, telemetry.post_cpu_ms) = point.since(check);
                }
            }
            _ => {}
        }
        telemetry.sample_count = Some(u32::try_from(self.count + 1).unwrap_or(u32::MAX));
        BuildSample::emit(self.count, telemetry);
        self.count += 1;
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    #[test]
    fn only_confirmed_scratch_geometry_mismatch_is_a_preflight_refusal() -> Result<()> {
        let scratch_dir = tempfile::tempdir()?;
        let error = scratch(scratch_dir.path(), false, Some(0)).unwrap_err();
        assert!(error.is::<PreflightFailure>(), "{error:#}");
        let error = scratch(&scratch_dir.path().join("missing"), false, Some(0)).unwrap_err();
        assert!(error.is::<rustix::io::Errno>(), "{error:#}");
        assert!(!error.is::<PreflightFailure>(), "{error:#}");
        Ok(())
    }

    #[test]
    fn runner_reap_preserves_only_the_reserved_preflight_exit() -> Result<()> {
        for (code, expected) in [(0, false), (1, false), (NATIVE_PREFLIGHT_EXIT_CODE, true)] {
            let child = Command::new("/bin/sh")
                .args(["-c", "exit \"$1\"", "runner", &code.to_string()])
                .spawn()?;
            assert_eq!(reap(child, false)?, expected, "runner exit {code}");
        }
        Ok(())
    }
}
