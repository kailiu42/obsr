use std::collections::VecDeque;
use std::fs as std_fs;
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::process::Stdio;
use std::time::Instant;

use anyhow::{Context, Result};
use obsr_proto::worker::v1::JobOutcome;
use tokio::{
    fs,
    io::AsyncReadExt as _,
    time::{MissedTickBehavior, interval},
};

use super::{
    frames::{BuildLog, BuildSample, LOG_CHUNK_BYTES},
    isolation::isolated_command,
    local_arch, parse_buildinfo,
    payload::{BuildInput, WORK, bounded},
    storage::Handoff,
};
use crate::{
    cgroup,
    executor::{
        BuildResult, LOG_TAIL, MAX_RECIPE_BYTES, VmType, args, note, package_fault, results,
        telemetry::{SAMPLE_INTERVAL, Samples},
        vm,
    },
    inputs::SOURCES,
};

const LOG: &str = ".build.log";
const BUILDTIME_ARCHIVE_BYTES: u64 = 8 * 1024 * 1024 * 1024;

pub(super) async fn run() -> Result<()> {
    let work = Path::new(WORK);
    let mut notes = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(work.join(LOG))
        .await?;
    let input = BuildInput::read(work)?;
    let hostarch = local_arch()?;
    let info = parse_buildinfo(&input.buildinfo)?;
    anyhow::ensure!(
        info.check != Some(false),
        crate::recipe_checks::NATIVE_REQUIRED
    );
    let plan = args::validate_for_arch(&hostarch, &info)?;
    let sources = work.join(SOURCES);
    let recipe = std_fs::File::open(sources.join(plan.name))?;
    let invocation = bounded(recipe, MAX_RECIPE_BYTES as usize).and_then(|recipe| {
        let invocation = args::pod_build(&hostarch, input.jobs, work, &plan, &recipe)?;
        if plan.dependencies == obsr_buildrecipe::recipe::RecipeType::Spec {
            obsr_builder::runtime::prepare_obs_build_services(
                &sources,
                BUILDTIME_ARCHIVE_BYTES,
                || true,
            )
            .context("RPM buildtime source preflight")?;
        }
        Ok(invocation)
    });
    let invocation = match invocation {
        Ok(invocation) => invocation,
        Err(error) => {
            let message = format!("invalid build recipe: {error:#}\n");
            for (index, chunk) in message.as_bytes().chunks(LOG_CHUNK_BYTES).enumerate() {
                BuildLog::emit((index * LOG_CHUNK_BYTES) as u64, chunk);
            }
            return Handoff::write(work, BuildResult::empty(JobOutcome::Failed));
        }
    };
    fs::write(work.join(".build.config"), invocation.config.as_ref()).await?;
    let build_root = vm::build_root(work);
    fs::create_dir(&build_root).await?;
    let scratch = tempfile::tempdir_in(work)?;
    let (pipe_read, pipe_write) = io::pipe()?;
    let stderr = pipe_write.try_clone()?;
    let mut pipe = fs::File::from_std(std_fs::File::from(OwnedFd::from(pipe_read)));
    let mut command = isolated_command();
    command
        .arg("--")
        .args(invocation.argv)
        .env("HOME", scratch.path())
        .env("TMPDIR", scratch.path())
        .stdout(Stdio::from(pipe_write))
        .stderr(Stdio::from(stderr));
    let cgroup = cgroup::current_path().ok();
    let started = Instant::now();
    let mut child = command
        .spawn()
        .context("starting obs-build in its process sandbox")?;
    // The Command also owns the pipe writers; only the sandbox may keep them open.
    drop(command);
    let mut samples = Samples::new(VmType::Kube);
    let mut sample_timer = interval(SAMPLE_INTERVAL);
    sample_timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut sequence = 0;
    let mut offset = 0;
    let mut tail = VecDeque::with_capacity(LOG_TAIL);
    let mut bytes = [0; LOG_CHUNK_BYTES];
    loop {
        tokio::select! {
            biased;
            _ = sample_timer.tick() => {
                samples.observe_path(cgroup.as_deref(), Some(&build_root), started.elapsed()).await;
                BuildSample::emit(sequence, &samples.snapshot());
                sequence += 1;
            }
            read = pipe.read(&mut bytes) => {
                let count = read.context("reading obs-build log")?;
                if count == 0 {
                    break;
                }
                let chunk = &bytes[..count];
                BuildLog::emit(offset, chunk);
                samples.log(chunk, started.elapsed());
                let overflow = (tail.len() + count).saturating_sub(LOG_TAIL);
                tail.drain(..overflow);
                tail.extend(chunk);
                offset += count as u64;
            }
        }
    }
    let code = child.wait().await?.code();
    let package_error = matches!(code, Some(3 | 4)) && package_fault(tail.make_contiguous());
    samples
        .observe_path(cgroup.as_deref(), Some(&build_root), started.elapsed())
        .await;
    let result =
        match results::collect_pod(work, invocation.layout, &info, code, package_error, samples)
            .await
        {
            Ok(result) => result,
            Err(error) => {
                note(work, &format!("could not collect build results: {error:#}")).await?;
                BuildResult::empty(JobOutcome::Badhost)
            }
        };
    if let Some(telemetry) = &result.telemetry {
        BuildSample::emit(sequence, telemetry);
    }
    // The collector may have appended a host diagnostic after obs-build exited.
    loop {
        let count = notes.read(&mut bytes).await?;
        if count == 0 {
            break;
        }
        BuildLog::emit(offset, &bytes[..count]);
        offset += count as u64;
    }
    Handoff::write(work, result)
}
