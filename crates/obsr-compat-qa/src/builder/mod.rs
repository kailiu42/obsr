//! Offline capture and comparison of evidence from isolated package builds.

mod attest;
mod capture;
mod compare;
mod local_qualify;
mod matrix;
mod receipt;
mod report;
mod shadow_export;
mod worker_export;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Result;
use clap::Subcommand;

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Verify a committed legacy worker attempt and prepare it for capture.
    WorkerExport {
        /// Read-only repostore evidence root.
        #[arg(long)]
        archive: PathBuf,
        /// Redacted control-plane receipt for the same attempt.
        #[arg(long)]
        confirmed: PathBuf,
        /// Prepared v1 provenance, observations, and independent measurements.
        #[arg(long)]
        run: PathBuf,
        /// New directory in which to publish the verified run.
        #[arg(long)]
        out: PathBuf,
    },
    /// Combine a completed worker shadow sample with independent QA observations.
    ShadowExport {
        #[arg(long)]
        sample: PathBuf,
        #[arg(long)]
        run: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Seal a measured run for use on either side of a differential bundle.
    SealRun {
        #[arg(long)]
        run: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Reassess a bundle and publish promotion evidence for one worker generation.
    Attest {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        group: String,
        /// JSON object containing the exact comparison key from worker status.
        #[arg(long)]
        group_key: PathBuf,
        #[arg(long)]
        generation: String,
        /// Evidence validity in seconds.
        #[arg(long)]
        ttl: u64,
        #[arg(long)]
        out: PathBuf,
    },
    /// Project independently qualified local evidence into the osc v2 contract.
    LocalQualify {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        group_key: PathBuf,
        /// JSON object containing api, project, repository and package.
        #[arg(long)]
        scope: PathBuf,
        #[arg(long)]
        ttl: u64,
        #[arg(long)]
        out: PathBuf,
    },
    /// Evaluate the evidence available for each declared rollout combination.
    Matrix {
        #[arg(long)]
        matrix: PathBuf,
        /// Zero or more sealed bundles (repeat the flag for each bundle).
        #[arg(long = "bundle")]
        bundles: Vec<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Seal observations exported by isolated legacy builds into an offline bundle.
    Capture {
        /// Directory containing completed rpm, deb, arch and apk observations.
        #[arg(long)]
        runs: PathBuf,
        /// New directory in which to publish the bundle.
        #[arg(long)]
        out: PathBuf,
    },
    /// Compare the observed legacy and candidate runs named in a bundle.
    Compare {
        /// Directory containing bundle.json and the referenced runs.
        #[arg(long)]
        bundle: PathBuf,
    },
}

pub(crate) fn execute(command: Command, report_dir: &Path) -> Result<ExitCode> {
    match command {
        Command::WorkerExport {
            archive,
            confirmed,
            run,
            out,
        } => {
            worker_export::export(&archive, &confirmed, &run, &out)?;
            println!("Exported committed worker attempt at {}", out.display());
            Ok(ExitCode::SUCCESS)
        }
        Command::ShadowExport { sample, run, out } => {
            shadow_export::export(&sample, &run, &out)?;
            println!("Exported worker shadow sample at {}", out.display());
            Ok(ExitCode::SUCCESS)
        }
        Command::SealRun { run, out } => {
            capture::publish_run(&run, &out)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Attest {
            bundle,
            group,
            group_key,
            generation,
            ttl,
            out,
        } => {
            attest::attest(&bundle, &group, &group_key, &generation, ttl, &out)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::LocalQualify {
            bundle,
            group_key,
            scope,
            ttl,
            out,
        } => {
            local_qualify::qualify(&bundle, &group_key, &scope, ttl, &out)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Matrix {
            matrix,
            bundles,
            out,
        } => {
            let success = matrix::matrix(&matrix, &bundles, &out)?;
            println!("Builder rollout matrix: {}", out.display());
            Ok(ExitCode::from(u8::from(!success)))
        }
        Command::Capture { runs, out } => {
            capture::seal(&runs, &out)?;
            println!("Captured legacy evidence at {}", out.display());
            Ok(ExitCode::SUCCESS)
        }
        Command::Compare { bundle } => {
            let success = compare::compare(&bundle, report_dir)?;
            println!(
                "Builder evidence report: {}",
                report_dir.join("builder-report.json").display()
            );
            Ok(ExitCode::from(u8::from(!success)))
        }
    }
}
