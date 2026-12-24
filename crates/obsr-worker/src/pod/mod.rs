//! Kubernetes worker phases and the wire contract with their controller.

mod build;
mod frames;
mod isolation;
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
        BuildResult, args, meta,
        result_metadata::{BUILDENV, BuildClock, Metadata, ObsStatistics, STATISTICS},
    },
    inputs,
};

pub(crate) use crate::executor::result_metadata::STAGED_METADATA as METADATA_DIR;
pub use frames::{BuildLog, BuildSample, MAX_FRAME_BYTES, Manifest};
pub use isolation::PREFLIGHT_EXIT_CODE;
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
    /// Run the selected build engine without network access or credentials.
    Build,
    /// Upload the staged result to storage.
    Transfer,
    /// Check the node's worker sandbox prerequisites.
    Preflight,
    #[doc(hidden)]
    #[command(hide = true)]
    Isolated {
        #[arg(long)]
        net: u64,
        #[arg(long)]
        mount: u64,
        #[arg(long)]
        preflight: bool,
    },
}

/// Runs the requested container phase.
///
/// Exits with a phase-specific status on input, infrastructure, or fencing failure.
pub async fn run(phase: Phase) -> Result<()> {
    match phase {
        Phase::Fetch => storage_result("fetch", storage::fetch().await),
        Phase::Transfer => storage_result("transfer", storage::transfer().await),
        Phase::Build | Phase::Preflight => match payload::native_engine() {
            Ok(true) if matches!(phase, Phase::Build) => {
                if let Err(error) = native::run().await {
                    if error.is::<native::PreflightFailure>() {
                        eprintln!("worker native sandbox checks failed: {error:#}");
                        std::process::exit(NATIVE_PREFLIGHT_EXIT_CODE);
                    }
                    isolation::build_error(error);
                }
            }
            mode => {
                let result = match mode {
                    Ok(true) => native::preflight().await,
                    Ok(false) => isolation::enter(matches!(phase, Phase::Preflight)),
                    Err(error) => Err(error),
                };
                if let Err(error) = result {
                    eprintln!("worker sandbox could not start: {error:#}");
                    std::process::exit(PREFLIGHT_EXIT_CODE);
                }
            }
        },
        Phase::Isolated {
            net,
            mount,
            preflight,
        } => {
            let verify = async {
                anyhow::ensure!(
                    !payload::native_engine()?,
                    "native RPM cannot use obs-build"
                );
                isolation::verify(net, mount, preflight).await
            };
            if let Err(error) = verify.await {
                eprintln!("worker sandbox checks failed: {error:#}");
                std::process::exit(PREFLIGHT_EXIT_CODE);
            }
            if !preflight && let Err(error) = build::run().await {
                isolation::build_error(error);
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

fn parse_buildinfo(bytes: &[u8]) -> Result<BuildInfo> {
    xml::from_str(std::str::from_utf8(bytes)?).context("invalid buildinfo XML")
}

fn local_arch() -> Result<String> {
    Ok(rustix::system::uname().machine().to_str()?.to_owned())
}

/// Renders trusted OBS dependency metadata for controller publication.
///
/// # Errors
/// Returns an error for invalid buildinfo or dependency checksums.
pub fn render_meta(buildinfo: &[u8]) -> Result<String> {
    meta::render(&parse_buildinfo(buildinfo)?)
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
/// Returns an error for invalid build or input manifests, serialization or local I/O.
pub async fn render_metadata(
    root: &Path,
    buildinfo: &[u8],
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
    let info = parse_buildinfo(buildinfo)?;
    let plan = args::validate_for_arch(context.hostarch, &info)?;
    let config = plan.effective_config();
    let dependencies = inputs::provenance(&plan, resolved)?;
    let metadata = Metadata {
        info: &info,
        config: std::str::from_utf8(&config)?,
        dependencies: &dependencies,
        hostarch: context.hostarch,
        workerid: context.worker_id,
        jobid: context.job_id,
        recipe: plan.name,
        clock: BuildClock::from_wall_clock(context.started),
    };
    let mut stats = ObsStatistics::from_sample(context.telemetry);
    metadata.write(root, &mut result, &mut stats).await?;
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
