#[path = "../tests/oracle_diff/mod.rs"]
mod oracle_diff;

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, ensure};
use clap::Parser;
use obsr_buildrecipe::recipe::RecipeUsage;
use obsr_buildrecipe::spec::SpecUsage;
use serde::Deserialize;
use serde_json::{Value, json};

use oracle_diff::{KnownDifference, Registry, compare, compare_spec, display};

/// Compare matching KIND/CASE.json documents and spec batches.
///
/// Known differences match exact outcomes; `[[generated]]` rules are validated but not used.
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
    /// Directory of ordered requests, perl and rust NDJSON batches.
    #[arg(long)]
    spec_batches: Option<PathBuf>,
    /// Per-recipe measurements, excluding synthetic limit cases.
    #[arg(long)]
    recipe_usage: Option<PathBuf>,
}

#[derive(Deserialize)]
struct Measurement {
    id: String,
    usage: RecipeUsage,
    resource_limits: usize,
}

fn report_usage(path: &Path, report: &mut impl Write) -> Result<usize> {
    let mut peaks = [
        ("input_bytes", 0, String::new()),
        ("expansion_bytes", 0, String::new()),
        ("max_depth", 0, String::new()),
        ("line_visits", 0, String::new()),
        ("glob_compilations", 0, String::new()),
    ];
    let mut limits = 0;
    let mut cases = 0_usize;
    for line in BufReader::new(File::open(path)?).lines() {
        let Measurement {
            id,
            usage,
            resource_limits,
        } = serde_json::from_str(&line?)?;
        limits += resource_limits;
        cases += 1;
        for ((_, max, case), value) in peaks.iter_mut().zip([
            usage.input_bytes,
            usage.expansion_bytes,
            usage.max_depth,
            usage.line_visits,
            usage.glob_compilations,
        ]) {
            if value > *max || (value == *max && id < *case) {
                *max = value;
                case.clone_from(&id);
            }
        }
    }
    writeln!(
        report,
        "\n{cases} recipe cases excluding limit fixtures, {limits} Rust resource limits.\n"
    )?;
    for (metric, value, case) in peaks {
        if value == 0 {
            writeln!(report, "- `{metric}`: 0")?;
        } else {
            writeln!(report, "- `{metric}`: {value} (`{case}`)")?;
        }
    }
    Ok(limits)
}

#[derive(Deserialize)]
struct SpecRequest {
    id: String,
    arches: Vec<String>,
    profiles: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpecResponse {
    id: String,
    result: Option<Value>,
    error: Option<String>,
    usage: Option<SpecUsage>,
}

struct Comparison<'a> {
    report: io::BufWriter<File>,
    registry: &'a [KnownDifference],
    tested: BTreeSet<&'a str>,
    seen: BTreeSet<&'a str>,
    registered: usize,
    unregistered: usize,
    documents: usize,
    architectures: usize,
    timeouts: usize,
    resource_limits: usize,
    spec_usage: SpecUsage,
}

impl<'a> Comparison<'a> {
    fn new(report: &Path, registry: &'a [KnownDifference]) -> Result<Self> {
        let mut report = io::BufWriter::new(File::create(report)?);
        writeln!(report, "# Recipe oracle differences\n")?;
        Ok(Self {
            report,
            registry,
            tested: BTreeSet::new(),
            seen: BTreeSet::new(),
            registered: 0,
            unregistered: 0,
            documents: 0,
            architectures: 0,
            timeouts: 0,
            resource_limits: 0,
            spec_usage: SpecUsage::default(),
        })
    }

    fn delta(
        &mut self,
        kind: &str,
        case: &str,
        field: &str,
        left: Option<&Value>,
        right: Option<&Value>,
    ) -> Result<()> {
        let known = self.registry.iter().find(|entry| {
            entry.kind == kind
                && entry.selector.case == case
                && entry.selector.field == field
                && entry.selector.matches(left, right)
        });
        if let Some(known) = known {
            self.seen.insert(known.id.as_str());
            self.registered += 1;
            writeln!(
                self.report,
                "- Known `{}`: `{kind}/{case}{field}` — {} ({})",
                known.id, known.reason, known.upstream,
            )?;
        } else {
            self.new_delta(kind, case, field, left, right)?;
        }
        Ok(())
    }

    fn new_delta(
        &mut self,
        kind: &str,
        case: &str,
        field: &str,
        left: Option<&Value>,
        right: Option<&Value>,
    ) -> Result<()> {
        self.unregistered += 1;
        writeln!(
            self.report,
            "- New: `{kind}/{case}{field}`\n  - Perl: `{}`\n  - Rust: `{}`",
            display(left),
            display(right),
        )?;
        Ok(())
    }

    fn compare_document(
        &mut self,
        kind: &str,
        case: &str,
        left: &Value,
        right: &Value,
    ) -> Result<bool> {
        let mut different = false;
        let mut emit = |field: &str, left, right| {
            different = true;
            self.delta(kind, case, field, left, right)
        };
        if kind == "spec" {
            compare_spec(left, right, &mut emit)?;
        } else {
            compare(&mut String::new(), Some(left), Some(right), &mut emit)?;
        }
        Ok(different)
    }

    fn record_case(&mut self, kind: &str, case: &str) {
        self.tested.extend(
            self.registry
                .iter()
                .filter(|entry| entry.kind == kind && entry.selector.case == case)
                .map(|entry| entry.id.as_str()),
        );
    }

    fn finish(mut self, has_spec_batches: bool, recipe_usage: Option<&Path>) -> Result<ExitCode> {
        ensure!(self.documents != 0, "no oracle documents");
        let mut stale = 0;
        for known in self.registry {
            if self.tested.contains(known.id.as_str()) && !self.seen.contains(known.id.as_str()) {
                stale += 1;
                writeln!(
                    self.report,
                    "- Stale `{}`: no matching difference",
                    known.id
                )?;
            }
        }
        writeln!(
            self.report,
            "\n{} documents, {} architecture combinations, {} known, {} new, {stale} stale.",
            self.documents, self.architectures, self.registered, self.unregistered,
        )?;
        if has_spec_batches {
            writeln!(
                self.report,
                "Spec outcomes: {} timeouts and {} resource limits.",
                self.timeouts, self.resource_limits,
            )?;
            let usage = self.spec_usage;
            writeln!(
                self.report,
                "Max Rust work per parse: {} input bytes, {} include bytes, {} line steps, \
                 {} expansion tokens, {} expansion bytes, {} Lua work, {} diagnostics.",
                usage.input_bytes,
                usage.include_bytes,
                usage.line_steps,
                usage.expansion_tokens,
                usage.expansion_bytes,
                usage.lua_work,
                usage.diagnostics,
            )?;
        }
        let recipe_failed = if let Some(path) = recipe_usage {
            report_usage(path, &mut self.report)? != 0 || stale != 0
        } else {
            false
        };
        let summary = json!({
            "documents": self.documents,
            "architecture_combinations": self.architectures,
            "known": self.registered,
            "new": self.unregistered,
            "stale": stale,
            "timeouts": self.timeouts,
            "resource_limits": self.resource_limits,
            "max_spec_usage": has_spec_batches.then_some(self.spec_usage),
        });
        writeln!(self.report, "\nSummary: {summary}")?;
        self.report.flush()?;
        Ok(if self.unregistered == 0 && !recipe_failed {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        })
    }
}

fn main() -> Result<ExitCode> {
    let args = Args::parse();
    let registry = Registry::load(&args.known_differences)?;
    let oracle = documents(&args.oracle)?;
    let rust = documents(&args.rust)?;
    ensure!(
        oracle == rust,
        "documents differ: oracle-only {:?}; Rust-only {:?}",
        oracle.difference(&rust),
        rust.difference(&oracle)
    );
    let mut comparison = Comparison::new(&args.report, &registry.difference)?;
    for (kind, case) in &oracle {
        comparison.record_case(kind, case);
        let path = PathBuf::from(kind).join(format!("{case}.json"));
        let left = read_document(&args.oracle.join(&path))?;
        let right = read_document(&args.rust.join(&path))?;
        comparison.documents += 1;
        comparison.architectures += left.as_object().map_or(0, |arches| {
            if kind == "spec" {
                arches
                    .values()
                    .filter_map(Value::as_object)
                    .map(serde_json::Map::len)
                    .sum()
            } else {
                arches.len()
            }
        });
        if comparison.compare_document(kind, case, &left, &right)?
            && let Some(samples) = &args.samples
        {
            for (role, input) in [("perl", &args.oracle), ("rust", &args.rust)] {
                fs::create_dir_all(samples.join(role).join(kind))?;
                fs::copy(input.join(&path), samples.join(role).join(&path))?;
            }
        }
    }
    if let Some(path) = &args.spec_batches
        && let Err(error) = compare_batches(path, args.samples.as_deref(), &mut comparison)
    {
        writeln!(comparison.report, "- Spec batch failure: {error:#}")?;
        comparison.report.flush()?;
        return Err(error);
    }
    comparison.finish(args.spec_batches.is_some(), args.recipe_usage.as_deref())
}

fn compare_batches(
    root: &Path,
    samples: Option<&Path>,
    comparison: &mut Comparison<'_>,
) -> Result<()> {
    let requests = root.join("requests");
    let names = fs::read_dir(&requests)?
        .map(|entry| Ok(entry?.file_name()))
        .collect::<io::Result<BTreeSet<_>>>()?;
    ensure!(
        !names.is_empty(),
        "no spec batches in {}",
        requests.display()
    );
    let mut seen = BTreeSet::new();
    for name in names {
        let rows = |role: &str| {
            let path = root.join(role).join(&name);
            File::open(&path)
                .with_context(|| path.display().to_string())
                .map(|file| BufReader::new(file).lines())
        };
        let mut perl = rows("perl")?;
        let mut rust = rows("rust")?;
        for request in rows("requests")? {
            let request: SpecRequest = serde_json::from_str(&request?)?;
            ensure!(
                !seen.contains(&request.id),
                "duplicate spec case {}",
                request.id
            );
            let perl_row = perl
                .next()
                .with_context(|| format!("Perl omitted {}", request.id))??;
            let rust_row = rust
                .next()
                .with_context(|| format!("Rust omitted {}", request.id))??;
            compare_spec_row(&request, &perl_row, &rust_row, samples, comparison)
                .with_context(|| format!("spec/{}", request.id))?;
            seen.insert(request.id);
        }
        ensure!(
            perl.next().transpose()?.is_none() && rust.next().transpose()?.is_none(),
            "unexpected extra response in batch {name:?}"
        );
    }
    Ok(())
}

fn compare_spec_row(
    request: &SpecRequest,
    perl_row: &str,
    rust_row: &str,
    samples: Option<&Path>,
    comparison: &mut Comparison<'_>,
) -> Result<()> {
    let profiles = request.profiles.as_deref();
    comparison.record_case("spec", &request.id);
    let profile_count = profiles.map_or(1, <[String]>::len);
    comparison.documents += 1;
    comparison.architectures += request.arches.len() * profile_count;

    let mut timed_out = false;
    let mut resource_limited = false;
    let mut decoded = |row: &str, role: &str| -> Result<Value> {
        let response: SpecResponse = serde_json::from_str(row).with_context(|| role.to_owned())?;
        ensure!(
            response.id == request.id,
            "unexpected {role} ID {:?}",
            response.id
        );
        if role == "Rust" {
            comparison
                .spec_usage
                .accumulate_max(response.usage.context("Rust response omitted spec usage")?);
        }
        match (response.result, response.error) {
            (Some(result), None) => {
                let arches = result
                    .as_object()
                    .with_context(|| format!("{role} result is not an object"))?;
                ensure!(
                    arches.len() == request.arches.len(),
                    "wrong number of architectures in {role} result"
                );
                for arch in &request.arches {
                    let values = arches
                        .get(arch)
                        .and_then(Value::as_object)
                        .with_context(|| format!("{role} result has no {arch} profiles"))?;
                    ensure!(
                        values.len() == profile_count
                            && match profiles {
                                Some(names) => names.iter().all(|name| values.contains_key(name)),
                                None => values.contains_key("default"),
                            },
                        "wrong profiles in {role} {arch} result"
                    );
                    for (name, value) in values {
                        ensure!(
                            value.get("result").is_some_and(Value::is_object)
                                && value.get("warnings").is_some_and(Value::is_array),
                            "invalid profile outcome in {role} {arch}/{name}"
                        );
                    }
                }
                Ok(result)
            }
            (None, Some(error)) => {
                match (role, error.as_str()) {
                    ("Perl", "spec case timed out") => {
                        timed_out = true;
                        comparison.timeouts += 1;
                    }
                    ("Rust", "spec parsing resource limit exceeded") => {
                        resource_limited = true;
                        comparison.resource_limits += 1;
                    }
                    _ => anyhow::bail!("{role} runner error: {error}"),
                }
                Ok(json!({ "error": error }))
            }
            _ => anyhow::bail!("{role} response must have exactly one of result and error"),
        }
    };
    let left = decoded(perl_row, "Perl")?;
    let right = decoded(rust_row, "Rust")?;
    let different = if timed_out {
        // A timeout never establishes a parser difference the registry can explain.
        comparison.new_delta("spec", &request.id, "", Some(&left), Some(&right))?;
        true
    } else if resource_limited {
        comparison.delta("spec", &request.id, "", Some(&left), Some(&right))?;
        true
    } else {
        comparison.compare_document("spec", &request.id, &left, &right)?
    };
    if different && let Some(samples) = samples {
        for (role, row) in [("perl", perl_row), ("rust", rust_row)] {
            let dir = samples.join(role).join("spec");
            fs::create_dir_all(&dir)?;
            fs::write(dir.join(format!("{}.json", comparison.documents)), row)?;
        }
    }
    Ok(())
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
