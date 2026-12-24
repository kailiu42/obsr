//! Offline capture and comparison of evidence from isolated package builds.

mod capture;
mod compare;
mod receipt;
mod report;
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
