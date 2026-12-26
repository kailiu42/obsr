//! Seal a completed worker shadow sample with independently collected QA observations.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io;
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use serde::Deserialize;
use serde_json::Value;

use super::capture::seal_staged_run;
use super::compare::{read_json, safe_file, validate_path};
use super::report::Resources;
use super::worker_export::{
    absent, checked_argument, copy_prepared, publish, validate_install_subject,
};

pub(super) const SAMPLE: &str = "worker-sample.json";
pub(super) const LEDGER: &str = "resource-ledger.json";
pub(super) const OBSERVATION: &str = "observation.json";
pub(super) const PROVENANCE: &str = "provenance.json";
const BUILDENV: &str = "buildenv.xml";
const STATISTICS: &str = "_statistics";
const OBSERVATION_LIMIT: u64 = 1024 * 1024;
const LOG_LIMIT: u64 = 64 * 1024;

#[derive(Deserialize)]
pub(super) struct Sample {
    schema_version: u32,
    pub(super) group: String,
    pub(super) generation: String,
    pub(super) job_id: u64,
    pub(super) attempt: u32,
    pub(super) completed_at: u64,
    outcome: String,
    log_truncated: bool,
    spec_sha256: String,
    composition_sha256: String,
    jobs: u64,
    run: WorkerRun,
    manifest_protobuf: Option<String>,
}

#[derive(Deserialize)]
struct WorkerRun {
    run_id: String,
    reaped_ms: u64,
    collected_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    job_id: u64,
    attempt: u32,
    group: String,
    generation: String,
    spec_sha256: String,
    composition_sha256: String,
    resources: Resources,
}

impl Sample {
    pub(super) fn validate(
        sample: &Path,
        ledger: &Path,
        provenance: &Value,
        observation: &Value,
    ) -> Result<Self> {
        ensure!(
            sample.metadata()?.len() <= OBSERVATION_LIMIT,
            "worker sample observation exceeds the capture budget"
        );
        let sample: Self = serde_json::from_value(read_json(sample)?)
            .context("invalid worker sample observation")?;
        let ledger: Ledger = serde_json::from_value(read_json(ledger)?)
            .context("invalid independent shadow resource ledger")?;
        ensure!(
            sample.schema_version == 1
                && sample.job_id > 0
                && sample.attempt > 0
                && sample.completed_at > 0
                && sample.run.collected_ms >= sample.run.reaped_ms
                && !sample.generation.trim().is_empty()
                && is_digest(&sample.group)
                && is_digest(&sample.spec_sha256)
                && is_digest(&sample.composition_sha256),
            "invalid worker sample version, completion, identity or digest"
        );
        ensure!(
            (sample.job_id, sample.attempt) == (ledger.job_id, ledger.attempt),
            "worker sample job/attempt does not match the independent ledger"
        );
        ensure!(
            sample.group == ledger.group && sample.generation == ledger.generation,
            "worker sample group/generation does not match the independent ledger"
        );
        ensure!(
            sample.spec_sha256 == ledger.spec_sha256
                && sample.composition_sha256 == ledger.composition_sha256,
            "worker sample spec/composition does not match the independent ledger"
        );
        ensure!(
            provenance["engine"].as_str() == Some("native")
                && provenance["format"].as_str() == Some("rpm")
                && provenance["profile"]
                    .as_str()
                    .and_then(|profile| profile.strip_prefix("kvm:"))
                    == Some(sample.composition_sha256.as_str())
                && provenance["run_id"].as_str() == Some(sample.run.run_id.as_str()),
            "candidate provenance does not identify the native worker sample and KVM composition"
        );
        let prefix = format!("{}.{}.", sample.job_id, sample.attempt);
        ensure!(
            sample
                .run
                .run_id
                .strip_prefix(&prefix)
                .and_then(|suffix| suffix.strip_suffix(".shadow"))
                .and_then(|lease| lease.parse::<u64>().ok())
                .is_some_and(|lease| lease > 0),
            "worker sample run identity does not bind job/attempt and shadow lane"
        );
        ensure!(
            observation.get("resources") == Some(&serde_json::to_value(ledger.resources)?)
                && ledger.resources.jobs == sample.jobs,
            "observation resources or job parallelism differ from the independent ledger and worker sample"
        );
        let status = observation["result"]["status"].as_str();
        ensure!(
            matches!(
                (sample.outcome.as_str(), status),
                ("OUTCOME_SUCCESS", Some("succeeded"))
                    | ("OUTCOME_UNCHANGED", Some("unchanged"))
                    | ("OUTCOME_RECIPE_FAILURE" | "OUTCOME_TIMEOUT", Some("failed"))
                    | ("OUTCOME_CANCELED", Some("cancelled" | "retry"))
            ),
            "candidate result does not match a qualifying worker sample outcome"
        );
        ensure!(
            if sample.succeeded() {
                sample.manifest_protobuf.as_deref().is_some_and(|manifest| {
                    !manifest.is_empty()
                        && manifest.len().is_multiple_of(2)
                        && manifest.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
            } else {
                sample.manifest_protobuf.is_none()
            },
            "worker sample has a missing or unexpected verified artifact manifest"
        );
        Ok(sample)
    }

    pub(super) fn validate_payload(
        &self,
        directory: &Path,
        observation: &Value,
        evidence: &BTreeMap<String, String>,
    ) -> Result<()> {
        let log = observation["log"]["evidence"]
            .as_str()
            .context("missing observation.log.evidence")?;
        let log_bytes = safe_file(directory, log)?.metadata()?.len();
        ensure!(
            log_bytes <= LOG_LIMIT && (!self.log_truncated || log_bytes == LOG_LIMIT),
            "shadow log size is inconsistent with the worker's bounded capture"
        );
        if !self.succeeded() {
            return Ok(());
        }
        ensure!(
            evidence.contains_key(STATISTICS),
            "missing hashed raw shadow statistics"
        );
        let statistics = fs::read_to_string(safe_file(directory, STATISTICS)?)?;
        let statistics =
            roxmltree::Document::parse(&statistics).context("invalid shadow _statistics XML")?;
        let root = statistics.root_element();
        ensure!(
            root.has_tag_name("buildstatistics")
                && root
                    .children()
                    .find(|node| node.has_tag_name("info"))
                    .and_then(|info| info.children().find(|node| node.has_tag_name("jobid")))
                    .and_then(|node| node.text())
                    .and_then(|value| value.parse::<u64>().ok())
                    == Some(self.job_id),
            "shadow _statistics does not identify the sampled job"
        );
        let packages = observation["packages"]
            .as_object()
            .context("missing observation.packages")?;
        let mut primary = Vec::new();
        let mut staged_bytes = 0_u64;
        for (path, package) in packages {
            staged_bytes = staged_bytes
                .checked_add(safe_file(directory, path)?.metadata()?.len())
                .context("shadow artifacts exceed the resource ledger range")?;
            if package["kind"].as_str() == Some("main") {
                let digest = evidence
                    .get(path)
                    .context("missing main package evidence digest")?;
                primary.push((path.as_str(), digest.as_str()));
            }
        }
        let measured = observation["resources"]["staging_bytes"]
            .as_u64()
            .context("missing independently measured staging bytes")?;
        ensure!(
            staged_bytes <= measured,
            "measured staging bytes {measured} are below {staged_bytes} captured artifact bytes"
        );
        let install = observation["install"]["evidence"]
            .as_str()
            .context("missing observation.install.evidence")?;
        validate_install_subject(File::open(safe_file(directory, install)?)?, primary)
    }

    fn succeeded(&self) -> bool {
        self.outcome == "OUTCOME_SUCCESS"
    }
}

pub(super) fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(super) fn export(sample: &Path, run: &Path, out: &Path) -> Result<()> {
    ensure!(
        !sample
            .components()
            .any(|part| part.as_os_str() == ".writing"),
        "worker sample is not complete: use a copy of the atomically published sample"
    );
    let sample = checked_argument(sample, true)?.canonicalize()?;
    let run = checked_argument(run, true)?.canonicalize()?;
    let name = out
        .file_name()
        .context("output must name a new directory")?;
    let parent = out
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .canonicalize()
        .context("output parent must be an existing directory")?;
    ensure!(
        !parent.starts_with(&sample) && !parent.starts_with(&run),
        "output cannot be inside the worker sample or prepared run"
    );
    let out = parent.join(name);
    absent(&out)?;
    let stage = tempfile::tempdir_in(parent)?;
    let sealed = stage.path().join("run");
    fs::create_dir(&sealed)?;
    copy_prepared(&run, &sealed, &[SAMPLE, BUILDENV, STATISTICS, "run.json"])?;
    let worker_observation = safe_file(&sample, OBSERVATION)?;
    ensure!(
        worker_observation.metadata()?.len() <= OBSERVATION_LIMIT,
        "worker sample observation exceeds the capture budget"
    );
    copy_file(&worker_observation, &sealed.join(SAMPLE))?;

    let observation = read_json(&safe_file(&sealed, OBSERVATION)?)?;
    let captured = Sample::validate(
        &sealed.join(SAMPLE),
        &safe_file(&sealed, LEDGER)?,
        &read_json(&safe_file(&sealed, PROVENANCE)?)?,
        &observation,
    )?;
    let log = observation["log"]["evidence"]
        .as_str()
        .context("missing observation.log.evidence")?;
    copy_payload(&sample, "logfile", &sealed, log)?;
    if captured.succeeded() {
        copy_payload(&sample, "_buildenv", &sealed, BUILDENV)?;
        copy_payload(&sample, STATISTICS, &sealed, STATISTICS)?;
        bind_packages(&sample, &sealed, &observation)?;
    }
    seal_staged_run(&sealed)?;
    let mut manifest = read_json(&sealed.join("run.json"))?;
    let evidence = serde_json::from_value(manifest["evidence"].take())?;
    captured.validate_payload(&sealed, &observation, &evidence)?;
    publish(&sealed, &out)
}

fn copy_file(source: &Path, destination: &Path) -> Result<()> {
    io::copy(
        &mut File::open(source)?,
        &mut File::create_new(destination)?,
    )
    .with_context(|| format!("copy {} to {}", source.display(), destination.display()))?;
    Ok(())
}

fn copy_payload(source: &Path, name: &str, destination: &Path, relative: &str) -> Result<()> {
    validate_path(relative)?;
    let path = destination.join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    copy_file(&safe_file(source, name)?, &path)
}

fn artifact_names(root: &Path, prefix: &Path, names: &mut BTreeSet<String>) -> Result<()> {
    for entry in fs::read_dir(root.join(prefix))? {
        let entry = entry?;
        let relative = prefix.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            artifact_names(root, &relative, names)?;
        } else {
            ensure!(
                kind.is_file(),
                "not a regular shadow artifact: {relative:?}"
            );
            let name = relative
                .to_str()
                .context("shadow artifact path is not UTF-8")?;
            validate_path(name)?;
            names.insert(name.to_owned());
        }
    }
    Ok(())
}

fn bind_packages(sample: &Path, run: &Path, observation: &Value) -> Result<()> {
    let artifacts = sample.join("artifacts");
    ensure!(
        fs::symlink_metadata(&artifacts)?.is_dir(),
        "missing regular shadow artifacts directory"
    );
    let mut names = BTreeSet::new();
    artifact_names(&artifacts, Path::new(""), &mut names)?;
    let packages = observation["packages"]
        .as_object()
        .context("missing observation.packages")?;
    for relative in packages.keys() {
        let preferred = relative.strip_prefix("artifacts/").unwrap_or(relative);
        let name = if let Some(name) = names.take(preferred) {
            name
        } else {
            let basename = Path::new(relative).file_name();
            let mut matches = names
                .iter()
                .filter(|name| Path::new(name).file_name() == basename);
            let name = matches
                .next()
                .with_context(|| format!("no shadow artifact for package {relative:?}"))?;
            ensure!(
                matches.next().is_none(),
                "ambiguous shadow artifact for package {relative:?}"
            );
            let name = name.clone();
            names.remove(&name);
            name
        };
        copy_payload(&artifacts, &name, run, relative)?;
    }
    ensure!(names.is_empty(), "unaccounted shadow artifacts: {names:?}");
    Ok(())
}
