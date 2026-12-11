use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, ensure};
use clap::Parser;
use serde::Deserialize;
use serde_json::Value;

/// Compare matching KIND/CASE.json documents and report exact known differences.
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    difference: Vec<KnownDifference>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KnownDifference {
    id: String,
    kind: String,
    selector: Selector,
    reason: String,
    upstream: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selector {
    case: String,
    field: String,
    /// Only match errors with this exact Rust diagnostic.
    rust_error: String,
    perl_output: Option<String>,
    perl_packages: Option<Vec<String>>,
}

fn main() -> Result<ExitCode> {
    let args = Args::parse();
    let registry: Registry = toml::from_str(&fs::read_to_string(&args.known_differences)?)?;
    let mut ids = BTreeSet::new();
    for item in &registry.difference {
        ensure!(
            ids.insert(&item.id),
            "duplicate known difference {}",
            item.id
        );
        ensure!(
            item.selector.perl_output.is_some() != item.selector.perl_packages.is_some(),
            "known difference {} must have exactly one Perl outcome",
            item.id,
        );
    }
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

fn compare<'doc>(
    path: &mut String,
    left: Option<&'doc Value>,
    right: Option<&'doc Value>,
    emit: &mut impl FnMut(&str, Option<&'doc Value>, Option<&'doc Value>) -> Result<()>,
) -> Result<()> {
    if left == right {
        return Ok(());
    }
    match (left, right) {
        (Some(Value::Object(a)), Some(Value::Object(b))) if !outcome(a) || !outcome(b) => {
            let fields: BTreeSet<_> = a.keys().chain(b.keys()).collect();
            for field in fields {
                let start = path.len();
                path.push('/');
                for c in field.chars() {
                    match c {
                        '~' => path.push_str("~0"),
                        '/' => path.push_str("~1"),
                        _ => path.push(c),
                    }
                }
                compare(path, a.get(field), b.get(field), emit)?;
                path.truncate(start);
            }
        }
        (Some(Value::Array(a)), Some(Value::Array(b))) if !byte_string(a) || !byte_string(b) => {
            for index in 0..a.len().max(b.len()) {
                let start = path.len();
                path.push('/');
                path.push_str(&index.to_string());
                compare(path, a.get(index), b.get(index), emit)?;
                path.truncate(start);
            }
        }
        _ => emit(path, left, right)?,
    }
    Ok(())
}

fn outcome(object: &serde_json::Map<String, Value>) -> bool {
    match object.len() {
        1 => ["output", "error", "diagnostics"]
            .iter()
            .any(|&key| object.contains_key(key)),
        2 => object.contains_key("packages") && object.contains_key("native"),
        _ => false,
    }
}

fn byte_string(values: &[Value]) -> bool {
    values.iter().all(|value| {
        value
            .as_u64()
            .is_some_and(|byte| u8::try_from(byte).is_ok())
    })
}

fn display(value: Option<&Value>) -> String {
    value.map_or_else(|| "(absent)".to_owned(), Value::to_string)
}

impl Selector {
    fn matches(&self, left: Option<&Value>, right: Option<&Value>) -> bool {
        let (Some(left), Some(right)) = (left, right) else {
            return false;
        };
        let (expected, error) = if let Some(output) = &self.perl_output {
            (
                canonical_text(left.get("output"), output),
                right.get("error"),
            )
        } else if let Some(packages) = &self.perl_packages {
            let installed = left.get("packages").and_then(Value::as_array);
            (
                installed.is_some_and(|names| {
                    names.len() == packages.len()
                        && names
                            .iter()
                            .zip(packages)
                            .all(|(name, text)| canonical_text(Some(name), text))
                        && left
                            .get("native")
                            .and_then(Value::as_array)
                            .is_some_and(Vec::is_empty)
                }),
                right
                    .get("diagnostics")
                    .and_then(Value::as_array)
                    .and_then(|values| match values.as_slice() {
                        [diagnostic] => Some(diagnostic),
                        _ => None,
                    }),
            )
        } else {
            return false;
        };
        expected && canonical_text(error, &self.rust_error)
    }
}

fn canonical_text(value: Option<&Value>, text: &str) -> bool {
    value.and_then(Value::as_array).is_some_and(|bytes| {
        bytes.len() == text.len()
            && bytes
                .iter()
                .zip(text.bytes())
                .all(|(a, b)| a.as_u64() == Some(u64::from(b)))
    })
}
