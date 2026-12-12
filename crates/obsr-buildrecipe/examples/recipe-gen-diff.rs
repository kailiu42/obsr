//! Generative differential test against the `Build.pm` oracle (RFC-0002 §4.3).
//!
//! Exit status: 0 without unexplained differences, 1 with new differences,
//! 2 if the run is unreliable (oracle self-check, failures, time budget).
#[path = "../tests/common/mod.rs"]
mod common;
#[path = "../tests/gen_diff/mod.rs"]
mod gen_diff;
#[path = "../tests/oracle_diff/mod.rs"]
mod oracle_diff;
#[path = "../tests/strategies/mod.rs"]
mod strategies;

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use clap::Parser;

use gen_diff::generate::Target;
use gen_diff::inject::Injection;
use gen_diff::oracle::{InProcessOracle, Oracle, ProcessOracle};
use gen_diff::{Options, generate};
use oracle_diff::Registry;

const CRATE: &str = env!("CARGO_MANIFEST_DIR");

#[derive(Parser)]
struct Args {
    /// Run seed; random and printed if omitted.
    #[arg(long)]
    seed: Option<u64>,
    /// Inputs per target.
    #[arg(long, default_value_t = 2000)]
    cases: u64,
    #[arg(long, value_enum, value_delimiter = ',', default_values_t = generate::TARGETS)]
    kinds: Vec<Target>,
    /// Seconds for generation and comparison; shrinking comes after.
    #[arg(long, default_value_t = 900)]
    time_budget: u64,
    #[arg(long, default_value_t = 512)]
    max_shrink_iters: u32,
    /// Report directory.
    #[arg(long, default_value = "target/recipe-gen-diff")]
    out: PathBuf,
    #[arg(long)]
    known_differences: Option<PathBuf>,
    /// Oracle command, split on whitespace; default `oracle/run.sh --batch`.
    #[arg(long, conflicts_with = "in_process")]
    oracle_cmd: Option<String>,
    /// Compare Rust with itself through the batch protocol (no Perl).
    #[arg(long)]
    in_process: bool,
    /// Perturb the Rust output to check that a difference is found.
    #[arg(long, value_enum)]
    inject_difference: Option<Injection>,
    /// Regenerate and minimize one input, as TARGET:INDEX.
    #[arg(long, value_parser = parse_replay, conflicts_with = "kinds")]
    replay: Option<(Target, u64)>,
    /// Per-case oracle timeout in seconds.
    #[arg(long, default_value_t = 30)]
    oracle_timeout: u64,
}

fn parse_replay(text: &str) -> Result<(Target, u64)> {
    let (kind, index) = text
        .split_once(':')
        .ok_or_else(|| anyhow!("expected TARGET:INDEX"))?;
    let kind =
        <Target as clap::ValueEnum>::from_str(kind, false).map_err(|error| anyhow!(error))?;
    Ok((kind, index.parse()?))
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("recipe-gen-diff: {error:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<u8> {
    let args = Args::parse();
    let seed = args.seed.unwrap_or_else(rand_seed);
    eprintln!("recipe-gen-diff: seed {seed}");
    let registry = Registry::load(
        &args
            .known_differences
            .unwrap_or_else(|| Path::new(CRATE).join("known-differences.toml")),
    )?;
    for rule in &registry.generated {
        ensure!(
            generate::TARGETS
                .iter()
                .any(|target| target.name() == rule.kind),
            "{}: unknown generated target {}",
            rule.id,
            rule.kind
        );
    }
    std::fs::create_dir_all(&args.out)?;
    let log_path = args.out.join("oracle-stderr.log");
    let log = Arc::new(Mutex::new(
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&log_path)
            .with_context(|| log_path.display().to_string())?,
    ));
    let command: Vec<String> = match &args.oracle_cmd {
        Some(command) => command.split_whitespace().map(str::to_owned).collect(),
        None => vec![format!("{CRATE}/oracle/run.sh"), "--batch".to_owned()],
    };
    let timeout = Duration::from_secs(args.oracle_timeout);
    let in_process = args.in_process;
    let mut factory = || -> Result<Box<dyn Oracle>> {
        Ok(if in_process {
            Box::new(InProcessOracle)
        } else {
            Box::new(ProcessOracle::new(
                command.clone(),
                Arc::clone(&log),
                timeout,
            )?)
        })
    };
    let options = Options {
        cases: args.cases,
        kinds: args.kinds,
        time_budget: Duration::from_secs(args.time_budget),
        max_shrink_iters: args.max_shrink_iters,
        injection: args.inject_difference,
        replay: args.replay,
        golden: Some(Path::new(CRATE).join("tests/golden")),
        ..Options::new(seed)
    };
    let summary = gen_diff::run(&options, &registry, &mut factory)?;
    gen_diff::report::write(&args.out, &summary)?;
    let code = summary.exit_code();
    eprintln!(
        "recipe-gen-diff: {} new groups, {} infrastructure problems; report in {}",
        summary.groups.len(),
        summary.infrastructure.len(),
        args.out.join("report.md").display()
    );
    Ok(code)
}

/// A seed from the system clock and the process id; it is printed and
/// recorded, so it need not be unpredictable.
fn rand_seed() -> u64 {
    use std::hash::{BuildHasher, RandomState};
    RandomState::new().hash_one((std::time::SystemTime::now(), std::process::id()))
}
