//! Kubernetes worker phases and the wire contract with their controller.

mod frames;
mod native;
mod payload;
mod storage;

use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    time::SystemTime,
};

use anyhow::{Context, Result};
use obsr_model::xml::{self, BuildInfo};
use obsr_proto::worker::v1::{JobOutcome, ResolveInputsResponse, ResourceTelemetry};

use crate::{
    executor::{
        BuildPlan, BuildResult,
        result_metadata::{BUILDENV, BuildClock, Metadata, ObsStatistics, STATISTICS},
    },
    inputs,
};

pub(crate) use crate::executor::result_metadata::STAGED_METADATA as METADATA_DIR;
pub use frames::{BuildLog, BuildSample, MAX_FRAME_BYTES, Manifest};
pub(crate) use obsr_builder::runtime::POD_PREFLIGHT_EXIT_CODE as NATIVE_PREFLIGHT_EXIT_CODE;
pub use payload::{NativeInput, Payload};

// Reserved for the credential-bearing fetch and transfer entry points.
pub(crate) const PHASE_FAILED_EXIT_CODE: i32 = 71;
pub(crate) const PHASE_BADHOST_EXIT_CODE: i32 = 72;
pub(crate) const PHASE_FENCED_EXIT_CODE: i32 = 73;

/// Container entry point for a single ordered worker phase.
#[derive(Debug, Clone, Copy, clap::Subcommand)]
pub enum Phase {
    /// Download and verify build inputs.
    Fetch,
    /// Run the native builder without network access or credentials.
    Build,
    /// Upload the staged result to storage.
    Transfer,
    /// Check the node's worker sandbox prerequisites.
    Preflight,
}

/// Runs the requested container phase.
///
/// Exits with a phase-specific status on input, infrastructure, or fencing failure.
pub async fn run(phase: Phase) -> Result<()> {
    match phase {
        Phase::Fetch => storage_result("fetch", storage::fetch().await),
        Phase::Transfer => storage_result("transfer", storage::transfer().await),
        Phase::Preflight => {
            if let Err(error) = native::preflight().await {
                eprintln!("worker sandbox could not start: {error:#}");
                std::process::exit(NATIVE_PREFLIGHT_EXIT_CODE);
            }
        }
        Phase::Build => {
            if let Err(error) = native::run().await {
                if error.is::<native::PreflightFailure>() {
                    eprintln!("worker native sandbox checks failed: {error:#}");
                    std::process::exit(NATIVE_PREFLIGHT_EXIT_CODE);
                }
                eprintln!("worker build infrastructure failed: {error:#}");
                std::process::exit(70);
            }
        }
    }
    Ok(())
}

fn storage_result(phase: &str, result: Result<(), storage::PhaseError>) {
    if let Err(error) = result {
        eprintln!("worker {phase} phase failed: {error}");
        std::process::exit(error.exit_code());
    }
}

pub(crate) fn parse_buildinfo(bytes: &[u8]) -> Result<BuildInfo> {
    xml::from_str(std::str::from_utf8(bytes)?).context("invalid buildinfo XML")
}

fn local_arch() -> Result<String> {
    Ok(rustix::system::uname().machine().to_str()?.to_owned())
}

/// Controller-known context for generated OBS result metadata.
#[derive(Debug)]
pub struct MetadataContext<'a> {
    /// Architecture of the build node.
    pub hostarch: &'a str,
    /// Worker identity associated with the attempt lease.
    pub worker_id: &'a str,
    /// Dispatcher-assigned job ID.
    pub job_id: u64,
    /// Final OBS job outcome.
    pub outcome: JobOutcome,
    /// Time at which the attempt started.
    pub started: SystemTime,
    /// Validated worker resource measurements, if available.
    pub telemetry: Option<&'a ResourceTelemetry>,
}

/// Generates reserved OBS result metadata in the controller's private directory.
///
/// # Errors
/// Returns an error for invalid input manifests, serialization or local I/O.
pub(crate) async fn render_metadata(
    root: &Path,
    plan: &BuildPlan<'_>,
    resolved: &ResolveInputsResponse,
    context: MetadataContext<'_>,
) -> Result<BTreeMap<String, PathBuf>> {
    let mut result = BuildResult::empty(context.outcome);
    if !matches!(
        context.outcome,
        JobOutcome::Succeeded | JobOutcome::Unchanged
    ) {
        return Ok(result.files);
    }
    let config = plan.effective_config();
    let dependencies = inputs::provenance(plan, resolved)?;
    let metadata = Metadata {
        info: plan.info,
        config: std::str::from_utf8(&config)?,
        dependencies: &dependencies,
        hostarch: context.hostarch,
        workerid: context.worker_id,
        jobid: context.job_id,
        recipe: plan.name,
        clock: BuildClock::from_wall_clock(context.started),
    };
    let stats = ObsStatistics::from_sample(context.telemetry);
    metadata.write(root, &mut result, &stats).await?;
    Ok(result.files)
}

pub(crate) fn metadata_paths(root: &Path) -> BTreeMap<String, PathBuf> {
    let dir = root.join(METADATA_DIR);
    if !fs::symlink_metadata(&dir).is_ok_and(|meta| meta.is_dir()) {
        return BTreeMap::new();
    }
    [BUILDENV, STATISTICS]
        .into_iter()
        .filter_map(|name| {
            let path = dir.join(name);
            fs::symlink_metadata(&path)
                .is_ok_and(|meta| meta.is_file() && meta.nlink() == 1)
                .then(|| (name.to_owned(), path))
        })
        .collect()
}
