use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context as _, Result, bail, ensure};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

use super::receipt::{self, Inventory};
use super::report::{
    BucketKey, Difference, GroupKey, GroupReport, Normalization, PairReport, Performance, Report,
    Resources, RunReference, Sides,
};

const VERSION: u32 = 1;
const PROVENANCE: &str = "provenance.json";
const OBSERVATION: &str = "observation.json";
const BUILDENV: &str = "buildenv.xml";
const SCENARIOS: [&str; 6] = [
    "baseline",
    "multi_subpackage",
    "failure",
    "dynamic_dependencies",
    "resource_limit",
    "interruption",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    schema_version: u32,
    pairs: Vec<Pair>,
    #[serde(default)]
    exceptions: Vec<Exception>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    legacy: String,
    candidate: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Exception {
    path: String,
    reason: String,
    expires: String,
    legacy: Value,
    candidate: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Provenance {
    schema_version: u32,
    engine: String,
    engine_version: String,
    baseline: String,
    pool: String,
    format: String,
    arch: String,
    profile: String,
    configuration: String,
    machine: String,
    cache: String,
    input: BTreeMap<String, String>,
    run_id: String,
    root_id: String,
    scenario: String,
}

struct Run {
    id: Provenance,
    evidence: BTreeMap<String, String>,
    observation: Map<String, Value>,
    resources: Resources,
    canonical_xml: Option<String>,
    snapshot: Inventory,
    fingerprint: Vec<String>,
    vetoes: Vec<String>,
}

/// Compares an offline bundle and writes its semantic and promotion decisions.
pub(super) fn compare(bundle: &Path, report_dir: &Path) -> Result<bool> {
    let report = assess(bundle);
    report.write(report_dir)?;
    Ok(report.semantic_success)
}

/// Validates the evidence before a capture is published.
pub(super) fn verify_bundle(bundle: &Path) -> Result<()> {
    let report = assess(bundle);
    if !report.semantic_success {
        let mut errors = report.errors;
        for p in report.pairs {
            errors.extend(p.errors);
            errors.extend(p.vetoes);
            errors.extend(
                p.differences
                    .into_iter()
                    .map(|difference| format!("unexplained difference at {}", difference.path)),
            );
        }
        bail!("invalid builder bundle: {}", errors.join("; "));
    }
    Ok(())
}

pub(super) fn verify_run(root: &Path) -> Result<()> {
    let run = load_run(root, "run.json")?;
    ensure!(
        run.vetoes.is_empty(),
        "invalid builder run: {}",
        run.vetoes.join("; ")
    );
    Ok(())
}

pub(super) fn assess(root: &Path) -> Report {
    let mut report = Report {
        schema_version: VERSION,
        ..Report::default()
    };
    if let Err(error) = assess_bundle(root, &mut report) {
        report.errors.push(format!("{error:#}"));
    }
    report.semantic_success = report.errors.is_empty()
        && !report.pairs.is_empty()
        && report.pairs.iter().all(PairReport::passed);
    report.promotion_ready = report.semantic_success
        && !report.groups.is_empty()
        && report.groups.iter().all(|group| group.promotion_ready);
    report
}

fn assess_bundle(root: &Path, report: &mut Report) -> Result<()> {
    let manifest: Bundle = serde_json::from_value(read_json(&safe_file(root, "bundle.json")?)?)
        .context("invalid bundle.json")?;
    ensure!(
        manifest.schema_version == VERSION,
        "unsupported bundle schema_version {}",
        manifest.schema_version
    );
    ensure!(!manifest.pairs.is_empty(), "bundle has no pairs");
    let exceptions = Exceptions::new(&manifest.exceptions, &mut report.errors)?;
    let mut used = BTreeSet::new();
    let mut seen = Seen::default();
    for manifest_pair in manifest.pairs {
        let mut pair = PairReport::new(manifest_pair.legacy, manifest_pair.candidate);
        let legacy = load_run(root, &pair.legacy);
        let self_comparison = pair.legacy == pair.candidate;
        let candidate = (!self_comparison).then(|| load_run(root, &pair.candidate));
        let candidate_result = candidate.as_ref().unwrap_or(&legacy);
        let index = report.pairs.len();
        match &legacy {
            Ok(run) => {
                seen.register(run, index, &mut pair.errors, &mut report.pairs);
                pair.legacy_run = Some(run.reference());
            }
            Err(error) => pair
                .errors
                .push(format!("legacy {}: {error:#}", pair.legacy)),
        }
        match candidate_result {
            Ok(run) => {
                if !self_comparison {
                    seen.register(run, index, &mut pair.errors, &mut report.pairs);
                }
                pair.candidate_run = Some(run.reference());
            }
            Err(error) if !self_comparison => {
                pair.errors
                    .push(format!("candidate {}: {error:#}", pair.candidate));
            }
            Err(_) => {}
        }
        if let (Ok(legacy), Ok(candidate)) = (&legacy, candidate_result) {
            compare_pair(
                legacy,
                candidate,
                self_comparison,
                &mut pair,
                &exceptions,
                &mut used,
            );
        }
        report.pairs.push(pair);
    }
    for (index, exception) in exceptions.valid {
        if !used.contains(&index) {
            report.errors.push(format!(
                "unused normalization exception for {} (exact raw values never matched)",
                exception.path
            ));
        }
    }
    report.groups = group_reports(&report.pairs);
    Ok(())
}

#[derive(Default)]
struct Seen {
    run_ids: BTreeMap<String, usize>,
    root_ids: BTreeMap<String, usize>,
    fingerprints: BTreeMap<Vec<String>, usize>,
}

impl Seen {
    fn register(
        &mut self,
        run: &Run,
        index: usize,
        errors: &mut Vec<String>,
        prior: &mut [PairReport],
    ) {
        Self::mark(
            self.run_ids.entry(run.id.run_id.clone()).or_insert(index),
            index,
            errors,
            prior,
            || format!("duplicate run_id {:?}", run.id.run_id),
        );
        Self::mark(
            self.root_ids.entry(run.id.root_id.clone()).or_insert(index),
            index,
            errors,
            prior,
            || format!("duplicate root_id {:?}", run.id.root_id),
        );
        // Identical bytes may be a legitimate cross-engine result inside one pair.
        // Reusing those bytes in a different pair cannot establish another run.
        let fingerprint_index = *self
            .fingerprints
            .entry(run.fingerprint.clone())
            .or_insert(index);
        if fingerprint_index != index {
            Self::duplicate(
                fingerprint_index,
                index,
                errors,
                prior,
                "duplicate raw evidence fingerprint".to_owned(),
            );
        }
    }

    fn mark(
        first: &mut usize,
        current: usize,
        errors: &mut Vec<String>,
        prior: &mut [PairReport],
        message: impl FnOnce() -> String,
    ) {
        if *first != current {
            Self::duplicate(*first, current, errors, prior, message());
        }
    }

    fn duplicate(
        first: usize,
        current: usize,
        errors: &mut Vec<String>,
        prior: &mut [PairReport],
        message: String,
    ) {
        errors.push(format!("{message} (also pair {})", first + 1));
        prior[first]
            .errors
            .push(format!("{message} (also pair {})", current + 1));
    }
}

fn load_run(root: &Path, relative: &str) -> Result<Run> {
    let path = safe_file(root, relative)?;
    let directory = path.parent().context("run manifest has no parent")?;
    let Value::Object(mut manifest) = read_json(&path)? else {
        bail!("run manifest is not an object");
    };
    let evidence: BTreeMap<String, String> =
        serde_json::from_value(manifest.remove("evidence").context("missing evidence")?)
            .context("invalid evidence digest map")?;
    let observation = manifest
        .remove("observation")
        .context("missing observation")?;
    let ResourceValidation {
        resources,
        mut vetoes,
    } = resources(&observation)?;
    let evidence_paths = verify_evidence(directory, &evidence)?;
    let provenance = Value::Object(manifest);
    ensure!(
        read_json(evidence_path(&evidence_paths, PROVENANCE)?)? == provenance,
        "run provenance differs from {PROVENANCE}"
    );
    let id: Provenance = serde_json::from_value(provenance).context("invalid run provenance")?;
    id.validate()?;
    let snapshot = input_snapshot(&id, &evidence, &evidence_paths)?;
    ensure!(
        read_json(evidence_path(&evidence_paths, OBSERVATION)?)? == observation,
        "run observation differs from {OBSERVATION}"
    );
    let Value::Object(mut observation) = observation else {
        bail!("observation must be an object");
    };
    let result = object(field(&observation, "result")?, "result")?;
    let outcome = validate_result(&id, result)?;
    let mut raw_paths = BTreeSet::new();
    let canonical_xml = if outcome == "succeeded" {
        raw_paths.insert(BUILDENV);
        Some(buildenv(&observation, &evidence_paths)?)
    } else {
        ensure!(
            observation.get("buildenv").is_none_or(Value::is_null)
                && !evidence_paths.contains_key(BUILDENV),
            "buildenv is not produced for {outcome}"
        );
        None
    };
    if matches!(outcome, "succeeded" | "unchanged") {
        validate_statistics(
            object(field(&observation, "statistics")?, "statistics")?,
            &mut vetoes,
        )?;
    } else {
        ensure!(
            observation.get("statistics").is_none_or(Value::is_null),
            "statistics are not produced for {outcome}"
        );
    }
    validate_observation(
        &id,
        outcome,
        &observation,
        &evidence,
        &mut raw_paths,
        &mut vetoes,
    )?;
    let fingerprint = raw_paths
        .into_iter()
        .map(|name| evidence[name].to_ascii_lowercase())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    // The resources have their own comparison and are not part of semantic diffs.
    observation.remove("resources");
    observation.retain(|key, value| {
        !(matches!(key.as_str(), "buildenv" | "statistics") && value.is_null())
    });
    Ok(Run {
        id,
        evidence,
        observation,
        resources,
        canonical_xml,
        snapshot,
        fingerprint,
        vetoes,
    })
}

fn input_snapshot(
    id: &Provenance,
    evidence: &BTreeMap<String, String>,
    evidence_paths: &BTreeMap<String, PathBuf>,
) -> Result<Inventory> {
    let path = id.input.get("receipt").context("missing input.receipt")?;
    let digest = id
        .input
        .get("receipt_sha256")
        .context("missing input.receipt_sha256")?;
    ensure!(
        !matches!(path.as_str(), PROVENANCE | OBSERVATION | BUILDENV)
            && evidence
                .get(path)
                .is_some_and(|actual| actual.eq_ignore_ascii_case(digest)),
        "input.receipt_sha256 does not match verified receipt evidence"
    );
    receipt::read(evidence_path(evidence_paths, path)?).context("invalid input receipt")
}

fn buildenv(
    observation: &Map<String, Value>,
    evidence_paths: &BTreeMap<String, PathBuf>,
) -> Result<String> {
    let buildenv = text(field(observation, "buildenv")?, "buildenv")?;
    ensure!(
        fs::read(evidence_path(evidence_paths, BUILDENV)?)? == buildenv.as_bytes(),
        "raw buildenv differs from {BUILDENV}"
    );
    let document = roxmltree::Document::parse(buildenv).context("invalid buildenv XML")?;
    let node = document.root_element();
    ensure!(
        matches!(node.tag_name().name(), "buildinfo" | "buildenv")
            && node.children().any(|child| child.is_element()),
        "buildenv XML must contain buildinfo observations"
    );
    Ok(crate::xml::normalize(
        buildenv.as_bytes(),
        &crate::xml::Options::default(),
        &crate::rewrite::Rewrites::default(),
    )?
    .canonical)
}

impl Provenance {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == VERSION,
            "unsupported run schema_version {}",
            self.schema_version
        );
        for (name, value) in [
            ("engine_version", &self.engine_version),
            ("baseline", &self.baseline),
            ("pool", &self.pool),
            ("arch", &self.arch),
            ("profile", &self.profile),
            ("configuration", &self.configuration),
            ("machine", &self.machine),
            ("run_id", &self.run_id),
            ("root_id", &self.root_id),
        ] {
            ensure!(!value.trim().is_empty(), "missing {name} identifier");
        }
        ensure!(
            matches!(self.engine.as_str(), "legacy" | "native"),
            "invalid engine"
        );
        ensure!(
            matches!(self.format.as_str(), "rpm" | "deb" | "arch" | "apk"),
            "invalid package format"
        );
        ensure!(
            matches!(self.cache.as_str(), "cold" | "hot"),
            "invalid cache classification"
        );
        ensure!(
            SCENARIOS.contains(&self.scenario.as_str()),
            "unknown scenario {}",
            self.scenario
        );
        for key in [
            "source",
            "config",
            "dependencies",
            "macros",
            "clock",
            "grant",
            "toolchain",
        ] {
            ensure!(
                self.input.contains_key(key),
                "missing input.{key} identifier"
            );
        }
        for (key, value) in &self.input {
            ensure!(
                !key.trim().is_empty() && !value.trim().is_empty(),
                "invalid input.{key} identifier"
            );
        }
        Ok(())
    }
}

impl Run {
    fn reference(&self) -> RunReference {
        RunReference {
            engine: self.id.engine.clone(),
            engine_version: self.id.engine_version.clone(),
            run_id: self.id.run_id.clone(),
            root_id: self.id.root_id.clone(),
            machine: self.id.machine.clone(),
            cache: self.id.cache.clone(),
            input: self.id.input.clone(),
            evidence: self.evidence.clone(),
            resources: self.resources,
            statistics: self
                .observation
                .get("statistics")
                .cloned()
                .unwrap_or(Value::Null),
            result: self.observation["result"].clone(),
        }
    }
}

struct ResourceValidation {
    resources: Resources,
    vetoes: Vec<String>,
}

fn resources(observation: &Value) -> Result<ResourceValidation> {
    let values = observation
        .get("resources")
        .and_then(Value::as_object)
        .context("missing observation.resources object")?;
    for name in [
        "setup_ms",
        "main_ms",
        "post_ms",
        "total_ms",
        "peak_memory_bytes",
        "root_bytes",
        "staging_bytes",
        "host_bytes",
        "jobs",
    ] {
        ensure!(
            values.get(name).and_then(Value::as_u64).is_some(),
            "missing or invalid resources.{name} measurement"
        );
    }
    let resources: Resources = serde_json::from_value(Value::Object(values.clone()))?;
    ensure!(
        resources.total_ms > 0 && resources.jobs > 0,
        "resources.total_ms and jobs must be positive"
    );
    let mut vetoes = Vec::new();
    if u128::from(resources.setup_ms)
        + u128::from(resources.main_ms)
        + u128::from(resources.post_ms)
        > u128::from(resources.total_ms)
    {
        vetoes.push("resource phase durations exceed total_ms".to_owned());
    }
    Ok(ResourceValidation { resources, vetoes })
}

pub(super) fn validate_path(path: &str) -> Result<()> {
    ensure!(
        !path.contains('\\')
            && !path.chars().any(char::is_control)
            && path.split('/').all(|part| !matches!(part, "" | "." | "..")),
        "unsafe relative evidence path {path:?}"
    );
    Ok(())
}

pub(super) fn safe_file(root: &Path, path: &str) -> Result<PathBuf> {
    validate_path(path)?;
    let mut parts = path.split('/').peekable();
    let mut current = root.to_path_buf();
    while let Some(part) = parts.next() {
        current.push(part);
        let kind = fs::symlink_metadata(&current)
            .with_context(|| format!("missing evidence or manifest {}", current.display()))?
            .file_type();
        ensure!(
            if parts.peek().is_some() {
                kind.is_dir()
            } else {
                kind.is_file()
            },
            "unsafe non-regular file or non-directory in evidence path {}",
            current.display()
        );
    }
    Ok(current)
}

fn verify_evidence(
    directory: &Path,
    evidence: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, PathBuf>> {
    let mut paths = BTreeMap::new();
    for (name, expected) in evidence {
        ensure!(is_sha256(expected), "invalid SHA-256 for {name:?}");
        let path = safe_file(directory, name)?;
        let file = File::open(&path)?;
        ensure!(file.metadata()?.len() != 0, "empty evidence file {name:?}");
        let output = Command::new("sha256sum")
            .stdin(Stdio::from(file))
            .output()
            .context("run sha256sum for offline evidence verification")?;
        ensure!(output.status.success(), "sha256sum failed for {name:?}");
        let digest = std::str::from_utf8(&output.stdout)?
            .split_ascii_whitespace()
            .next()
            .context("sha256sum returned no digest")?;
        ensure!(
            digest.eq_ignore_ascii_case(expected),
            "SHA-256 mismatch for {name:?}"
        );
        paths.insert(name.clone(), path);
    }
    Ok(paths)
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|digit| digit.is_ascii_hexdigit())
}

fn evidence_path<'a>(paths: &'a BTreeMap<String, PathBuf>, name: &str) -> Result<&'a Path> {
    paths
        .get(name)
        .map(PathBuf::as_path)
        .with_context(|| format!("missing hashed evidence {name:?}"))
}

fn field<'a>(object: &'a Map<String, Value>, key: &str) -> Result<&'a Value> {
    object.get(key).with_context(|| format!("missing {key}"))
}

fn object<'a>(value: &'a Value, name: &str) -> Result<&'a Map<String, Value>> {
    value
        .as_object()
        .with_context(|| format!("{name} must be an object"))
}

fn text<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .with_context(|| format!("{name} must be a nonblank string"))
}

fn string_list<'a>(value: &'a Value, name: &str) -> Result<Vec<&'a str>> {
    value
        .as_array()
        .with_context(|| format!("{name} must be an array"))?
        .iter()
        .map(|entry| text(entry, name))
        .collect()
}

fn boolean(value: &Value, name: &str) -> Result<bool> {
    value
        .as_bool()
        .with_context(|| format!("{name} must be boolean"))
}

fn raw_reference<'a>(
    section: &'a Map<String, Value>,
    name: &str,
    evidence: &BTreeMap<String, String>,
    raw_paths: &mut BTreeSet<&'a str>,
) -> Result<()> {
    let path = text(field(section, "evidence")?, name)?;
    ensure!(
        !matches!(path, PROVENANCE | OBSERVATION | BUILDENV) && evidence.contains_key(path),
        "{name} must reference separate hashed raw evidence, got {path:?}"
    );
    raw_paths.insert(path);
    Ok(())
}

fn validate_observation<'a>(
    id: &Provenance,
    outcome: &str,
    observation: &'a Map<String, Value>,
    evidence: &BTreeMap<String, String>,
    raw_paths: &mut BTreeSet<&'a str>,
    vetoes: &mut Vec<String>,
) -> Result<()> {
    for key in ["install", "security", "submission", "log"] {
        raw_reference(
            object(field(observation, key)?, key)?,
            key,
            evidence,
            raw_paths,
        )?;
    }
    let packages = object(field(observation, "packages")?, "packages")?;
    let mut main = false;
    let mut subpackage = false;
    for (name, package) in packages {
        let digest = evidence
            .get(name)
            .with_context(|| format!("missing package evidence {name:?}"))?;
        ensure!(
            !matches!(name.as_str(), PROVENANCE | OBSERVATION | BUILDENV),
            "reserved evidence path used as package"
        );
        raw_paths.insert(name);
        let kind =
            validate_package(package, digest).with_context(|| format!("package {name:?}"))?;
        main |= kind == "main";
        subpackage |= kind == "subpackage";
    }
    if outcome == "succeeded" {
        ensure!(main, "successful build is missing a main package");
        if id.scenario == "baseline" {
            ensure!(
                packages.iter().any(|(path, package)| {
                    package.get("kind").and_then(Value::as_str) == Some("main")
                        && baseline_package(&id.format, path)
                }),
                "baseline is missing the required {} package",
                id.format
            );
        }
        ensure!(
            id.scenario != "multi_subpackage" || subpackage,
            "multi_subpackage is missing a subpackage"
        );
    } else {
        ensure!(
            packages.is_empty(),
            "{outcome} result unexpectedly contains packages"
        );
    }

    validate_install(
        object(field(observation, "install")?, "install")?,
        outcome,
        vetoes,
    )?;
    let security = object(field(observation, "security")?, "security")?;
    if text(field(security, "isolation")?, "security.isolation")? != id.profile {
        vetoes.push("security veto: observed isolation differs from profile".to_owned());
    }
    if !list(field(security, "violations")?, "security.violations")?.is_empty() {
        vetoes.push("security veto: isolation violations recorded".to_owned());
    }
    validate_submission(
        object(field(observation, "submission")?, "submission")?,
        outcome,
        packages,
        vetoes,
    )?;
    let log = object(field(observation, "log")?, "log")?;
    ensure!(
        !string_list(field(log, "phases")?, "log.phases")?.is_empty(),
        "log has no observed phases"
    );
    list(field(log, "diagnostics")?, "log.diagnostics")?;
    Ok(())
}

fn baseline_package(format: &str, path: &str) -> bool {
    let (prefix, suffix) = match format {
        "rpm" => ("patch-", ".rpm"),
        "deb" => ("patch_", ".deb"),
        "arch" => ("which-", ".pkg.tar.zst"),
        "apk" => ("patch-", ".apk"),
        _ => return false,
    };
    path.rsplit('/')
        .next()
        .and_then(|name| name.strip_prefix(prefix)?.strip_suffix(suffix))
        .is_some_and(|version| version.starts_with(|c: char| c.is_ascii_digit()))
}

fn list<'a>(value: &'a Value, name: &str) -> Result<&'a [Value]> {
    value
        .as_array()
        .map(Vec::as_slice)
        .with_context(|| format!("{name} must be an array"))
}

fn validate_install(
    install: &Map<String, Value>,
    outcome: &str,
    vetoes: &mut Vec<String>,
) -> Result<()> {
    let status = text(field(install, "status")?, "install.status")?;
    let exit = optional_i32(field(install, "exit")?, "install.exit")?;
    let fresh = boolean(field(install, "fresh_root")?, "install.fresh_root")?;
    let offline = boolean(field(install, "offline")?, "install.offline")?;
    let checks = list(field(install, "checks")?, "install.checks")?;
    let proven = status == "passed"
        && exit == Some(0)
        && fresh
        && offline
        && checks
            .iter()
            .all(|check| check.as_str().is_some_and(|value| !value.trim().is_empty()))
        && !checks.is_empty();
    if outcome == "succeeded" {
        if !proven {
            vetoes.push(
                "install veto: no passing clean, offline installation and runtime checks"
                    .to_owned(),
            );
        }
    } else if status != "not_applicable" || exit.is_some() || !checks.is_empty() {
        vetoes.push("install veto: unexpected installation on a non-successful build".to_owned());
    }
    Ok(())
}

fn validate_submission(
    submission: &Map<String, Value>,
    outcome: &str,
    packages: &Map<String, Value>,
    vetoes: &mut Vec<String>,
) -> Result<()> {
    let status = text(field(submission, "status")?, "submission.status")?;
    let artifacts = string_list(field(submission, "artifacts")?, "submission.artifacts")?;
    let expected: BTreeSet<_> = packages.keys().map(String::as_str).collect();
    let actual: BTreeSet<_> = artifacts.iter().copied().collect();
    if artifacts.len() != actual.len()
        || actual != expected
        || status
            != if outcome == "succeeded" {
                "ready"
            } else {
                "not_applicable"
            }
    {
        vetoes
            .push("submission veto: status or artifacts do not match the build result".to_owned());
    }
    Ok(())
}

fn optional_i32(value: &Value, name: &str) -> Result<Option<i32>> {
    if value.is_null() {
        return Ok(None);
    }
    value
        .as_i64()
        .and_then(|number| i32::try_from(number).ok())
        .map(Some)
        .with_context(|| format!("{name} must be an integer or null"))
}

fn validate_result<'a>(id: &Provenance, result: &'a Map<String, Value>) -> Result<&'a str> {
    let status = text(field(result, "status")?, "result.status")?;
    let package_error = boolean(field(result, "package_error")?, "result.package_error")?;
    let exit = optional_i32(field(result, "tool_exit")?, "result.tool_exit")?;
    let signal = optional_i32(field(result, "tool_signal")?, "result.tool_signal")?;
    ensure!(
        matches!((exit, signal), (Some(0..=255), None) | (None, Some(1..))),
        "result must record either raw tool exit or positive signal"
    );
    let legacy_code = result
        .get("legacy_code")
        .map(|value| optional_i32(value, "legacy_code"))
        .transpose()?
        .flatten();
    let marker = result.get("same_result_marker");
    // The reason is recorded in hashed provenance and compared as a paired input.
    let counter_sync = id.input.get("reason").map(String::as_str) == Some("rebuild counter sync");
    if id.engine == "legacy" {
        let marker = marker
            .map(|value| boolean(value, "same_result_marker"))
            .transpose()?
            .unwrap_or(false);
        let expected = match (legacy_code, package_error) {
            (Some(0), false) if marker && !counter_sync && id.format != "apk" => "unchanged",
            (Some(0), false) => "succeeded",
            (Some(2), false) if counter_sync => "succeeded",
            (Some(2), false) => "unchanged",
            (Some(3 | 4), true) => "failed",
            (Some(3 | 4), false) => "retry",
            (Some(1 | 5..=255), false) => "failed",
            // A stopped run can have only controller attribution and a tool signal.
            (None, false)
                if signal.is_some() && matches!(status, "failed" | "cancelled" | "retry") =>
            {
                status
            }
            _ => bail!("invalid legacy_code and package_error combination"),
        };
        ensure!(
            status == expected,
            "legacy_code {legacy_code:?} with package_error={package_error} implies {expected}, not {status}"
        );
    } else {
        ensure!(
            legacy_code.is_none() && marker.is_none(),
            "native result cannot claim an observed legacy_code or same_result_marker"
        );
    }
    match status {
        "succeeded" => ensure!(
            !package_error
                && (exit == Some(0)
                    || (counter_sync
                        && exit == Some(2)
                        && (id.engine == "native" || legacy_code == Some(2)))),
            "successful result contradicts tool exit or package error"
        ),
        "unchanged" => {
            ensure!(
                exit.is_some() && !package_error,
                "unchanged result contradicts tool outcome"
            );
            text(
                field(result, "attribution")?,
                "result.attribution for unchanged",
            )?;
        }
        "failed" | "cancelled" | "retry" => {
            ensure!(
                id.engine == "legacy" || exit != Some(0) || (status == "failed" && package_error),
                "{status} result contradicts successful tool exit without package error"
            );
            text(field(result, "attribution")?, "result.attribution")?;
        }
        _ => bail!("invalid semantic result status {status:?}"),
    }
    let follows_scenario = match id.scenario.as_str() {
        "baseline" | "multi_subpackage" => status == "succeeded",
        "dynamic_dependencies" => matches!(status, "succeeded" | "unchanged"),
        "failure" | "resource_limit" => status == "failed",
        "interruption" => matches!(status, "cancelled" | "retry"),
        _ => false,
    };
    ensure!(
        follows_scenario,
        "scenario {} has unexpected result {status}",
        id.scenario
    );
    Ok(status)
}

fn validate_package<'a>(package: &'a Value, digest: &str) -> Result<&'a str> {
    let package = object(package, "package")?;
    let kind = text(field(package, "kind")?, "package.kind")?;
    ensure!(
        matches!(kind, "main" | "subpackage" | "source"),
        "invalid package kind"
    );
    text(field(package, "version")?, "package.version")?;
    text(field(package, "arch")?, "package.arch")?;
    string_list(field(package, "dependencies")?, "package.dependencies")?;
    let scripts = object(field(package, "scripts")?, "package.scripts")?;
    ensure!(
        scripts.values().all(Value::is_string),
        "package.scripts must contain script bodies"
    );
    let files = object(field(package, "files")?, "package.files")?;
    ensure!(!files.is_empty(), "package file inventory is empty");
    for (name, entry) in files {
        validate_path(name.strip_prefix('/').unwrap_or(name))?;
        validate_package_file(entry).with_context(|| format!("package file {name:?}"))?;
    }
    let reproducible = boolean(field(package, "reproducible")?, "package.reproducible")?;
    if reproducible || package.contains_key("sha256") {
        let recorded = text(field(package, "sha256")?, "package.sha256")?;
        ensure!(
            is_sha256(recorded) && recorded.eq_ignore_ascii_case(digest),
            "package SHA-256 differs from verified artifact bytes"
        );
    }
    if let Some(metadata) = package.get("metadata") {
        object(metadata, "package.metadata")?;
    }
    Ok(kind)
}

fn validate_package_file(entry: &Value) -> Result<()> {
    let entry = object(entry, "file entry")?;
    let kind = text(field(entry, "kind")?, "file.kind")?;
    text(field(entry, "owner")?, "file.owner")?;
    text(field(entry, "group")?, "file.group")?;
    ensure!(
        field(entry, "mode")?
            .as_u64()
            .is_some_and(|mode| mode <= 0o7777),
        "file.mode must be the numeric permission bits"
    );
    match kind {
        "file" => ensure!(
            is_sha256(text(field(entry, "sha256")?, "file.sha256")?),
            "invalid file content SHA-256"
        ),
        "directory" => {}
        "symlink" | "hardlink" => {
            text(field(entry, "target")?, "file.target")?;
        }
        _ => bail!("unsupported package file kind {kind:?}"),
    }
    let xattrs = object(field(entry, "xattrs")?, "file.xattrs")?;
    ensure!(
        xattrs.values().all(Value::is_string),
        "file.xattrs must contain encoded attribute values"
    );
    string_list(field(entry, "capabilities")?, "file.capabilities")?;
    Ok(())
}

fn validate_statistics(statistics: &Map<String, Value>, vetoes: &mut Vec<String>) -> Result<()> {
    ensure!(!statistics.is_empty(), "statistics has no observations");
    for (name, value) in statistics {
        let metric = object(value, name)?;
        ensure!(
            !name.trim().is_empty() && metric.len() == 3,
            "invalid statistics metric {name:?}"
        );
        let unit = text(field(metric, "unit")?, "statistics unit")?;
        ensure!(
            matches!(
                unit,
                "ns" | "us"
                    | "ms"
                    | "s"
                    | "bytes"
                    | "B"
                    | "KiB"
                    | "MiB"
                    | "GiB"
                    | "K"
                    | "M"
                    | "G"
                    | "count"
                    | "sectors"
                    | "requests"
                    | "percent"
            ),
            "unknown statistics unit {unit:?} for {name}"
        );
        let missing = boolean(field(metric, "missing")?, "statistics.missing")?;
        let value = field(metric, "value")?;
        ensure!(
            (missing && value.is_null()) || (!missing && value.as_u64().is_some()),
            "statistics {name} missing marker and value disagree"
        );
        if missing {
            vetoes.push(format!("missing statistics {name} measurement"));
        }
    }
    Ok(())
}

fn compare_pair(
    legacy: &Run,
    candidate: &Run,
    self_comparison: bool,
    report: &mut PairReport,
    exceptions: &Exceptions<'_>,
    used: &mut BTreeSet<usize>,
) {
    let a = &legacy.id;
    let b = &candidate.id;
    report.group = Some(GroupKey {
        pool: a.pool.clone(),
        format: a.format.clone(),
        arch: a.arch.clone(),
        profile: a.profile.clone(),
        configuration: a.configuration.clone(),
        baseline: a.baseline.clone(),
        legacy_version: a.engine_version.clone(),
        legacy_worker_image: a
            .input
            .get("worker_image")
            .map(|image| image.to_ascii_lowercase()),
        candidate_engine: b.engine.clone(),
        candidate_version: b.engine_version.clone(),
        candidate_worker_image: b
            .input
            .get("worker_image")
            .map(|image| image.to_ascii_lowercase()),
        quota: a.input.get("quota").cloned(),
    });
    report.scenario = Some(a.scenario.clone());
    if a.engine != "legacy" {
        report
            .errors
            .push("reference run must use the legacy engine".to_owned());
    }
    if b.engine == "legacy" && a.engine_version != b.engine_version {
        report
            .errors
            .push("legacy self-comparison uses different engine versions".to_owned());
    }
    if !self_comparison && (a.run_id == b.run_id || a.root_id == b.root_id) {
        report
            .errors
            .push("duplicate run or root identity within pair".to_owned());
    }
    let mut diff = Differ {
        report,
        exceptions,
        used,
    };
    for (key, a_value, b_value) in [
        ("pool", &a.pool, &b.pool),
        ("format", &a.format, &b.format),
        ("arch", &a.arch, &b.arch),
        ("profile", &a.profile, &b.profile),
        ("configuration", &a.configuration, &b.configuration),
        ("baseline", &a.baseline, &b.baseline),
        ("machine", &a.machine, &b.machine),
        ("cache", &a.cache, &b.cache),
        ("scenario", &a.scenario, &b.scenario),
    ] {
        if a_value != b_value {
            diff.report
                .errors
                .push(format!("mixed pair: {key} does not match"));
            diff.report.differences.push(Difference {
                path: format!("/{key}"),
                legacy: Some(Value::String(a_value.clone())),
                candidate: Some(Value::String(b_value.clone())),
            });
        }
    }
    for key in keys(&a.input, &b.input) {
        if matches!(key.as_str(), "worker_image" | "receipt" | "receipt_sha256") {
            continue;
        }
        let legacy = a.input.get(key);
        let candidate = b.input.get(key);
        if legacy != candidate {
            diff.report.differences.push(Difference {
                path: child_path("/input", key),
                legacy: legacy.map(|value| Value::String(value.clone())),
                candidate: candidate.map(|value| Value::String(value.clone())),
            });
        }
    }
    for path in keys(&legacy.snapshot, &candidate.snapshot) {
        let a = legacy.snapshot.get(path);
        let b = candidate.snapshot.get(path);
        if a != b {
            diff.report.differences.push(Difference {
                path: child_path("/input/snapshot", path),
                legacy: a.cloned().map(Value::String),
                candidate: b.cloned().map(Value::String),
            });
        }
    }
    if legacy.resources.jobs != candidate.resources.jobs {
        diff.report
            .errors
            .push("mixed pair: resource jobs do not match".to_owned());
        diff.report.differences.push(Difference {
            path: "/observation/resources/jobs".to_owned(),
            legacy: Some(Value::from(legacy.resources.jobs)),
            candidate: Some(Value::from(candidate.resources.jobs)),
        });
    }

    let legacy_values = &legacy.observation;
    let candidate_values = &candidate.observation;
    for key in object_keys(legacy_values, candidate_values) {
        let path = child_path("/observation", key);
        let legacy_value = legacy_values.get(key);
        let candidate_value = candidate_values.get(key);
        match key.as_str() {
            "buildenv" if legacy.canonical_xml == candidate.canonical_xml => {
                if legacy_value != candidate_value {
                    diff.report.raw_buildenv = legacy_value
                        .and_then(Value::as_str)
                        .zip(candidate_value.and_then(Value::as_str))
                        .map(|(a, b)| Sides {
                            legacy: a.to_owned(),
                            candidate: b.to_owned(),
                        });
                }
            }
            "statistics" => diff.statistics(&path, legacy_value, candidate_value),
            "install" | "security" | "submission" | "log" => {
                let before = diff.report.differences.len();
                diff.fields(&path, legacy_value, candidate_value, |key| {
                    key == "evidence"
                });
                if !matches!(key.as_str(), "log") && before != diff.report.differences.len() {
                    diff.report
                        .vetoes
                        .push(format!("{key} veto: semantic evidence differs"));
                }
            }
            "result" if a.engine != b.engine => {
                // The legacy protocol code is retained as evidence, not synthesized by native.
                diff.fields(&path, legacy_value, candidate_value, |key| {
                    matches!(key, "legacy_code" | "same_result_marker")
                });
            }
            _ => diff.values(&path, legacy_value, candidate_value),
        }
    }
    for (side, run) in [("legacy", legacy), ("candidate", candidate)] {
        diff.report.vetoes.extend(
            run.vetoes
                .iter()
                .map(|message| format!("{side}: {message}")),
        );
    }
    diff.report
        .errors
        .extend(diff.report.vetoes.iter().cloned());
}

struct Differ<'a, 'b> {
    report: &'a mut PairReport,
    exceptions: &'a Exceptions<'b>,
    used: &'a mut BTreeSet<usize>,
}

impl Differ<'_, '_> {
    fn values(&mut self, path: &str, legacy: Option<&Value>, candidate: Option<&Value>) {
        if legacy == candidate {
            return;
        }
        if let (Some(Value::Object(a)), Some(Value::Object(b))) = (legacy, candidate) {
            for key in object_keys(a, b) {
                self.values(&child_path(path, key), a.get(key), b.get(key));
            }
            return;
        }
        if let Some((index, exception)) = self.exceptions.valid.iter().find(|(_, exception)| {
            exception.path == path
                && legacy == Some(&exception.legacy)
                && candidate == Some(&exception.candidate)
        }) {
            self.used.insert(*index);
            self.report.normalizations.push(Normalization {
                path: path.to_owned(),
                reason: exception.reason.clone(),
                expires: exception.expires.clone(),
                legacy: exception.legacy.clone(),
                candidate: exception.candidate.clone(),
            });
            return;
        }
        self.report.differences.push(Difference {
            path: path.to_owned(),
            legacy: legacy.cloned(),
            candidate: candidate.cloned(),
        });
    }

    fn fields(
        &mut self,
        path: &str,
        legacy: Option<&Value>,
        candidate: Option<&Value>,
        ignored: impl Fn(&str) -> bool,
    ) {
        if let (Some(Value::Object(a)), Some(Value::Object(b))) = (legacy, candidate) {
            for key in object_keys(a, b).filter(|key| !ignored(key)) {
                self.values(&child_path(path, key), a.get(key), b.get(key));
            }
        } else {
            self.values(path, legacy, candidate);
        }
    }

    fn statistics(&mut self, path: &str, legacy: Option<&Value>, candidate: Option<&Value>) {
        if let (Some(Value::Object(a)), Some(Value::Object(b))) = (legacy, candidate) {
            for metric in object_keys(a, b) {
                // Values are measurements, not semantic metadata; both are retained in the report.
                self.fields(
                    &child_path(path, metric),
                    a.get(metric),
                    b.get(metric),
                    |key| key == "value",
                );
            }
        } else {
            self.values(path, legacy, candidate);
        }
    }
}

fn child_path(parent: &str, field: &str) -> String {
    format!("{parent}/{}", field.replace('~', "~0").replace('/', "~1"))
}

fn object_keys<'a>(
    a: &'a Map<String, Value>,
    b: &'a Map<String, Value>,
) -> impl Iterator<Item = &'a String> {
    a.keys().chain(b.keys().filter(|key| !a.contains_key(*key)))
}

fn keys<'a, T>(
    a: &'a BTreeMap<String, T>,
    b: &'a BTreeMap<String, T>,
) -> impl Iterator<Item = &'a String> {
    a.keys().chain(b.keys().filter(|key| !a.contains_key(*key)))
}

struct Exceptions<'a> {
    valid: Vec<(usize, &'a Exception)>,
}

impl<'a> Exceptions<'a> {
    fn new(entries: &'a [Exception], errors: &mut Vec<String>) -> Result<Self> {
        if entries.is_empty() {
            return Ok(Self { valid: Vec::new() });
        }
        let output = Command::new("date").args(["-u", "+%Y-%m-%d"]).output()?;
        ensure!(
            output.status.success(),
            "cannot check exception expiry: UTC date failed"
        );
        let today = std::str::from_utf8(&output.stdout)?.trim();
        ensure!(
            valid_date(today),
            "cannot check exception expiry: invalid current UTC date"
        );
        let mut valid: Vec<(usize, &Exception)> = Vec::new();
        for (index, entry) in entries.iter().enumerate() {
            let field = allowlisted_field(&entry.path);
            let error = if !field.is_some_and(|name| {
                exception_value(name, &entry.legacy) && exception_value(name, &entry.candidate)
            }) {
                Some("normalization allowlist forbids this path or value")
            } else if entry.reason.trim().is_empty() || entry.legacy == entry.candidate {
                Some("normalization requires a reason and distinct exact raw values")
            } else if !valid_date(&entry.expires) || entry.expires.as_str() < today {
                Some("normalization expiration is invalid or expired")
            } else if valid.iter().any(|(_, prior)| {
                prior.path == entry.path
                    && prior.legacy == entry.legacy
                    && prior.candidate == entry.candidate
            }) {
                Some("duplicate normalization exception")
            } else {
                None
            };
            if let Some(error) = error {
                errors.push(format!("{error}: {}", entry.path));
            } else {
                valid.push((index, entry));
            }
        }
        Ok(Self { valid })
    }
}

fn allowlisted_field(path: &str) -> Option<&str> {
    let mut parts = path.strip_prefix("/observation/packages/")?.split('/');
    let file = parts.next()?;
    let decoded = file.replace("~1", "/").replace("~0", "~");
    if child_path("", &decoded).strip_prefix('/') != Some(file)
        || validate_path(&decoded).is_err()
        || parts.next()? != "metadata"
    {
        return None;
    }
    let field = parts.next()?;
    (parts.next().is_none() && matches!(field, "build_timestamp" | "signature")).then_some(field)
}

fn exception_value(field: &str, value: &Value) -> bool {
    value.as_str().is_some_and(|value| !value.trim().is_empty())
        || (field == "build_timestamp" && value.as_u64().is_some())
}

fn valid_date(date: &str) -> bool {
    let date = date.as_bytes();
    if date.len() != 10 || date[4] != b'-' || date[7] != b'-' {
        return false;
    }
    fn number(part: &[u8]) -> Option<u32> {
        part.iter().try_fold(0, |n, &digit| {
            digit
                .is_ascii_digit()
                .then(|| n * 10 + u32::from(digit - b'0'))
        })
    }
    let (Some(year), Some(month), Some(day)) =
        (number(&date[..4]), number(&date[5..7]), number(&date[8..]))
    else {
        return false;
    };
    let limit = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => return false,
    };
    year > 0 && (1..=limit).contains(&day)
}

#[derive(Default)]
struct GroupSamples<'a> {
    valid_pairs: usize,
    rejected_pairs: usize,
    fresh_baseline_installs: usize,
    scenarios: BTreeSet<&'a str>,
    unpinned: usize,
    performance: BTreeMap<BucketKey, Vec<(Resources, Resources)>>,
}

fn group_reports(pairs: &[PairReport]) -> Vec<GroupReport> {
    let mut groups: BTreeMap<_, GroupSamples<'_>> = BTreeMap::new();
    for pair in pairs {
        let Some(key) = &pair.group else { continue };
        let group = groups.entry(key.clone()).or_default();
        if !pair.passed() {
            group.rejected_pairs += 1;
            continue;
        }
        let (Some(a), Some(b), Some(scenario)) = (
            &pair.legacy_run,
            &pair.candidate_run,
            pair.scenario.as_deref(),
        ) else {
            group.rejected_pairs += 1;
            continue;
        };
        group.valid_pairs += 1;
        group.scenarios.insert(scenario);
        if !pinned_worker(a) || !pinned_worker(b) {
            group.unpinned += 1;
        }
        if scenario == "baseline" && a.cache == "cold" && a.root_id != b.root_id {
            group.fresh_baseline_installs += 1;
        }
        group
            .performance
            .entry(BucketKey {
                machine: a.machine.clone(),
                cache: a.cache.clone(),
                jobs: a.resources.jobs,
            })
            .or_default()
            .push((a.resources, b.resources));
    }
    groups
        .into_iter()
        .map(|(key, samples)| group_report(key, samples))
        .collect()
}

fn pinned_worker(run: &RunReference) -> bool {
    run.input
        .get("worker_image")
        .and_then(|image| image.strip_prefix("sha256:"))
        .is_some_and(is_sha256)
}

fn group_report(key: GroupKey, samples: GroupSamples<'_>) -> GroupReport {
    const REQUIRED_PAIRS: usize = 30;
    const REQUIRED_FRESH_INSTALLS: usize = 2;
    let missing_scenarios: Vec<_> = SCENARIOS
        .into_iter()
        .filter(|scenario| !samples.scenarios.contains(scenario))
        .collect();
    let performance: Vec<_> = samples
        .performance
        .into_iter()
        .map(|(bucket, pairs)| Performance::measure(bucket, &pairs))
        .collect();
    let mut reasons = Vec::new();
    if key.candidate_engine != "native" {
        reasons.push("legacy self-comparison cannot qualify for native promotion".to_owned());
    }
    if key.quota.is_none() {
        reasons.push("no matched input.quota identifier".to_owned());
    }
    if samples.unpinned != 0 {
        reasons.push(format!(
            "{} pairs lack pinned worker image digests",
            samples.unpinned
        ));
    }
    if samples.valid_pairs < REQUIRED_PAIRS {
        reasons.push(format!("fewer than {REQUIRED_PAIRS} valid pairs"));
    }
    if samples.rejected_pairs != 0 {
        reasons.push(format!(
            "{} pairs rejected; differences cannot be discarded",
            samples.rejected_pairs
        ));
    }
    if samples.fresh_baseline_installs < REQUIRED_FRESH_INSTALLS {
        reasons.push(format!(
            "fewer than {REQUIRED_FRESH_INSTALLS} fresh cold baseline installation pairs"
        ));
    }
    if !missing_scenarios.is_empty() {
        reasons.push(format!(
            "missing scenarios: {}",
            missing_scenarios.join(", ")
        ));
    }
    for bucket in performance.iter().filter(|bucket| !bucket.within_p95_gate) {
        reasons.push(format!(
            "p95 regression exceeds 10% on {} ({}, jobs={})",
            bucket.key.machine, bucket.key.cache, bucket.key.jobs
        ));
    }
    GroupReport {
        key,
        valid_pairs: samples.valid_pairs,
        rejected_pairs: samples.rejected_pairs,
        required_pairs: REQUIRED_PAIRS,
        fresh_baseline_installs: samples.fresh_baseline_installs,
        required_fresh_baseline_installs: REQUIRED_FRESH_INSTALLS,
        missing_scenarios,
        performance,
        promotion_ready: reasons.is_empty(),
        reasons,
    }
}

pub(super) fn read_json(path: &Path) -> Result<Value> {
    let file = File::open(path)?;
    let Unique(value) = serde_json::from_reader(std::io::BufReader::new(file))
        .with_context(|| format!("invalid JSON at {}", path.display()))?;
    Ok(value)
}

// Evidence must have one unambiguous interpretation. serde_json::Value by default
// accepts duplicate object keys and keeps the last value.
struct Unique(Value);

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        input.deserialize_any(JsonVisitor).map(Self)
    }
}

struct JsonVisitor;

impl<'de> Visitor<'de> for JsonVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value without duplicate keys")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> std::result::Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> std::result::Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> std::result::Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> std::result::Result<Value, E> {
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("invalid number"))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E: de::Error>(self, value: String) -> std::result::Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E: de::Error>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut input: A) -> std::result::Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(Unique(value)) = input.next_element()? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> std::result::Result<Value, A::Error> {
        let mut values = Map::new();
        while let Some((key, Unique(value))) = input.next_entry::<String, Unique>()? {
            if values.contains_key(&key) {
                return Err(de::Error::custom(format!("duplicate JSON key {key:?}")));
            }
            values.insert(key, value);
        }
        Ok(Value::Object(values))
    }
}
