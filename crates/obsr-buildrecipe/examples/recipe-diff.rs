#[path = "../tests/oracle_diff/mod.rs"]
mod oracle_diff;

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, ensure};
use clap::Parser;
use serde_json::Value;

use oracle_diff::{Registry, compare, display};

/// Compare matching KIND/CASE.json documents and report exact known differences.
///
/// Rules for generated inputs (`[[generated]]`) are validated but not used.
#[derive(Parser)]
struct Args {
    oracle: PathBuf,
    rust: PathBuf,
    #[arg(long)]
    known_differences: PathBuf,
    #[arg(long)]
    report: PathBuf,
    #[arg(long)]
    samples: Option<PathBuf>,
}

fn main() -> Result<ExitCode> {
    let args = Args::parse();
    let registry = Registry::load(&args.known_differences)?;
    let oracle = documents(&args.oracle)?;
    let rust = documents(&args.rust)?;
    ensure!(
        !oracle.is_empty(),
        "no oracle documents in {}",
        args.oracle.display()
    );
    ensure!(
        oracle == rust,
        "documents differ: oracle-only {:?}; Rust-only {:?}",
        oracle.difference(&rust),
        rust.difference(&oracle)
    );
    let mut report = File::create(args.report)?;
    writeln!(report, "# Recipe oracle differences\n")?;
    let mut seen = BTreeSet::new();
    let mut registered = 0;
    let mut unregistered = 0;
    let mut architectures = 0;
    for (kind, case) in &oracle {
        let path = PathBuf::from(kind).join(format!("{case}.json"));
        let left = read_document(&args.oracle.join(&path))?;
        let right = read_document(&args.rust.join(&path))?;
        architectures += left.as_object().map_or(0, serde_json::Map::len);
        if left != right
            && let Some(samples) = &args.samples
        {
            for (role, input) in [("perl", &args.oracle), ("rust", &args.rust)] {
                fs::create_dir_all(samples.join(role).join(kind))?;
                fs::copy(input.join(&path), samples.join(role).join(&path))?;
            }
        }
        compare(
            &mut String::new(),
            Some(&left),
            Some(&right),
            &mut |field, left, right| {
                let known = registry.difference.iter().find(|entry| {
                    entry.kind == *kind
                        && entry.selector.case == *case
                        && entry.selector.field == field
                        && entry.selector.matches(left, right)
                });
                if let Some(known) = known {
                    seen.insert(known.id.as_str());
                    registered += 1;
                    writeln!(
                        report,
                        "- Known `{}`: `{kind}/{case}{field}` — {} ({})",
                        known.id, known.reason, known.upstream,
                    )?;
                } else {
                    unregistered += 1;
                    writeln!(
                        report,
                        "- New: `{kind}/{case}{field}`\n  - Perl: `{}`\n  - Rust: `{}`",
                        display(left),
                        display(right),
                    )?;
                }
                Ok(())
            },
        )?;
    }
    let mut stale = 0;
    for known in &registry.difference {
        if !seen.contains(known.id.as_str()) {
            stale += 1;
            writeln!(report, "- Stale `{}`: no matching difference", known.id)?;
        }
    }
    writeln!(
        report,
        "\n{} documents, {architectures} architecture combinations, {registered} known, {unregistered} new, {stale} stale.",
        oracle.len(),
    )?;
    Ok(if unregistered == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn documents(root: &Path) -> Result<BTreeSet<(String, String)>> {
    let mut docs = BTreeSet::new();
    for kind in fs::read_dir(root)? {
        let kind = kind?;
        if !kind.file_type()?.is_dir() {
            continue;
        }
        let name = kind
            .file_name()
            .into_string()
            .map_err(|n| anyhow::anyhow!("non-UTF-8 kind {n:?}"))?;
        for case in fs::read_dir(kind.path())? {
            let case = case?;
            let path = case.path();
            if path.extension().and_then(|value| value.to_str()) != Some("json") {
                continue;
            }
            let stem = path
                .file_stem()
                .and_then(|value| value.to_str())
                .with_context(|| path.display().to_string())?;
            docs.insert((name.clone(), stem.to_owned()));
        }
    }
    Ok(docs)
}

fn read_document(path: &Path) -> Result<Value> {
    serde_json::from_reader(BufReader::new(File::open(path)?))
        .with_context(|| path.display().to_string())
}
