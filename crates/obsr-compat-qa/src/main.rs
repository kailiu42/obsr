//! Command-line interface for black-box compatibility checks.

mod builder;
mod checksum;
mod compare;
mod cpio;
mod e2e;
mod http;
mod known;
mod mcp;
mod poll;
mod recording;
mod report;
mod rewrite;
mod runner;
mod scenario;
mod schema;
mod service_tree;
mod token;
mod xml;

use std::io::{self, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[arg(long, global = true, default_value = env!("CARGO_MANIFEST_DIR"))]
    root: PathBuf,
    #[arg(long, global = true, default_value = "target/compat/report")]
    report_dir: PathBuf,
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Capture and compare independent build execution evidence.
    #[command(subcommand)]
    Builder(builder::Command),
    /// Exercise package lifecycles on a disposable kind cluster.
    #[command(subcommand)]
    E2e(e2e::Command),
    /// Verify the MCP contract independently of the server implementation.
    #[command(subcommand)]
    Mcp(mcp::Command),
    /// Record the responses to a scenario suite.
    Record {
        #[arg(long)]
        target: String,
        #[arg(long, required = true)]
        suite: Vec<String>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        oracle_images: Option<PathBuf>,
    },
    /// Compare live responses against a recording.
    Replay {
        #[arg(long)]
        target: String,
        #[arg(long, required = true)]
        suite: Vec<String>,
        #[arg(long)]
        recordings: PathBuf,
    },
    /// Compare two live targets.
    Diff {
        #[arg(long)]
        left: String,
        #[arg(long)]
        right: String,
        #[arg(long, required = true)]
        suite: Vec<String>,
    },
    /// Verify saved recordings, schema validation and scenario configuration offline.
    CheckRecordings {
        #[arg(long)]
        recordings: Option<PathBuf>,
        #[arg(long)]
        suite: Vec<String>,
    },
    /// Validate XML documents using a named, vendored RNG or XSD schema.
    Validate {
        #[arg(long)]
        schema: String,
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Canonicalize an XML document.
    Normalize { file: PathBuf },
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let command = match cli.command {
        Action::Builder(command) => return builder::execute(command, &cli.report_dir),
        Action::E2e(command) => {
            return e2e::execute(command, cli.root, cli.report_dir).await;
        }
        Action::Mcp(command) => {
            mcp::execute(command, &cli.root, &cli.report_dir).await?;
            return Ok(ExitCode::SUCCESS);
        }
        Action::Normalize { file } => {
            let body = std::fs::read(&file).with_context(|| file.display().to_string())?;
            let normalized = xml::normalize(
                &body,
                &xml::Options::default(),
                &rewrite::Rewrites::default(),
            )?;
            io::stdout()
                .lock()
                .write_all(normalized.canonical.as_bytes())?;
            return Ok(ExitCode::SUCCESS);
        }
        Action::Validate { schema, files } => {
            let validator = schema::Validator::load(&cli.root)?;
            let mut invalid = false;
            for file in files {
                let body = std::fs::read(&file).with_context(|| file.display().to_string())?;
                match validator.validate_named(&schema, &body)? {
                    schema::Validation::Valid => println!("{}: valid", file.display()),
                    schema::Validation::Invalid(detail) => {
                        println!("{}: invalid: {detail}", file.display());
                        invalid = true;
                    }
                    schema::Validation::NotConfigured => bail!("schema {schema} not configured"),
                }
            }
            return Ok(ExitCode::from(u8::from(invalid)));
        }
        command => command,
    };
    let validator = schema::Validator::load(&cli.root)?;
    let mut harness = runner::Harness::new(&cli.root, validator)?;
    let report = match command {
        Action::Record {
            target,
            suite,
            out,
            oracle_images,
        } => {
            let oracle_images = oracle_images
                .or_else(|| std::env::var_os("OBSR_COMPAT_ORACLE_IMAGES").map(PathBuf::from));
            harness
                .record(&target, &suite, &out, oracle_images.as_deref())
                .await?
        }
        Action::Replay {
            target,
            suite,
            recordings,
        } => harness.replay(&target, &suite, &recordings).await?,
        Action::Diff { left, right, suite } => harness.diff(&left, &right, &suite).await?,
        Action::CheckRecordings { recordings, suite } => {
            let explicit = recordings.is_some();
            let recordings = recordings.unwrap_or_else(|| cli.root.join("recordings/upstream"));
            harness.check_recordings(&suite, &recordings, explicit)?
        }
        Action::Builder(_)
        | Action::E2e(_)
        | Action::Mcp(_)
        | Action::Validate { .. }
        | Action::Normalize { .. } => {
            unreachable!("handled above")
        }
    };
    report.write(&cli.report_dir)?;
    println!("{}", report.markdown());
    Ok(ExitCode::from(report.exit_code()))
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .without_time()
        .with_writer(io::stderr)
        .init();
    match run(Cli::parse()).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("obsr-compat-qa: {error:#}");
            ExitCode::from(2)
        }
    }
}
