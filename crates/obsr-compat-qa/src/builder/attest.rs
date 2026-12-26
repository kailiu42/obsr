//! Publish precisely the report and attestation consumed by the worker gate.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Seek as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, ensure};
use serde::Serialize;

use super::capture::sha256;
use super::compare::{assess, read_json, safe_file};
use super::report::{GroupKey, Report};
use super::shadow_export::{LEDGER, OBSERVATION, PROVENANCE, SAMPLE, Sample, is_digest};
use super::worker_export::checked_argument;

const ATTESTATION_LIMIT: u64 = 4 * 1024;
const REPORT_LIMIT: u64 = 32 * 1024 * 1024;

#[derive(Serialize)]
struct Attestation<'a> {
    schema_version: u32,
    generation: &'a str,
    report_sha256: String,
    collected_at: u64,
    expires_at: u64,
}

pub(super) fn attest(
    bundle: &Path,
    group: &str,
    group_key: &Path,
    generation: &str,
    ttl: u64,
    out: &Path,
) -> Result<()> {
    ensure!(is_digest(group), "invalid rollout group ID");
    ensure!(!generation.trim().is_empty(), "missing rollout generation");
    ensure!(ttl > 0, "attestation TTL must be positive");
    let key: GroupKey = serde_json::from_value(read_json(&checked_argument(group_key, false)?)?)
        .context("invalid worker rollout status group key")?;
    validate_key(&key, group)?;
    let bundle = checked_argument(bundle, true)?;
    let report = assess(&bundle);
    let target = report
        .groups
        .iter()
        .find(|target| target.key == key)
        .context("exact rollout group is missing from the recomputed report")?;
    ensure!(
        report.promotion_ready && target.promotion_ready,
        "rollout group is not promotion_ready in the recomputed report"
    );
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let collected_at = validate_samples(&bundle, &report, &key, group, generation, now)?;
    // Reattesting the same samples must not extend their evidence lifetime.
    let expires_at = collected_at
        .checked_add(ttl)
        .context("attestation expiry overflows Unix seconds")?;
    ensure!(now < expires_at, "worker sample evidence is expired");

    fs::create_dir_all(out).with_context(|| format!("create {}", out.display()))?;
    let mut staged_report = tempfile::NamedTempFile::new_in(out)?;
    serde_json::to_writer_pretty(staged_report.as_file_mut(), &report)?;
    writeln!(staged_report)?;
    ensure!(
        staged_report.as_file().metadata()?.len() <= REPORT_LIMIT,
        "report exceeds the worker's evidence size limit"
    );
    let mut staged_attestation = tempfile::NamedTempFile::new_in(out)?;
    serde_json::to_writer_pretty(
        staged_attestation.as_file_mut(),
        &Attestation {
            schema_version: 1,
            generation,
            report_sha256: sha256(staged_report.reopen()?)?,
            collected_at,
            expires_at,
        },
    )?;
    writeln!(staged_attestation)?;
    ensure!(
        staged_attestation.as_file().metadata()?.len() <= ATTESTATION_LIMIT,
        "attestation exceeds the worker's evidence size limit"
    );
    let report_path = out.join(format!("{group}.builder-report.json"));
    let attestation_path = out.join(format!("{group}.attestation.json"));
    // The worker reads the attestation first. An intervening read sees either
    // the matching pair or a digest mismatch, never a delayed report approval.
    staged_report
        .persist(&report_path)
        .with_context(|| format!("publish {}", report_path.display()))?;
    staged_attestation
        .persist(&attestation_path)
        .with_context(|| format!("publish {}", attestation_path.display()))?;
    Ok(())
}

fn validate_key(key: &GroupKey, group: &str) -> Result<()> {
    let image = |image: Option<&str>| {
        image
            .and_then(|value| value.strip_prefix("sha256:"))
            .is_some_and(is_digest)
    };
    ensure!(
        key.format == "rpm"
            && key.candidate_engine == "native"
            && key.profile.strip_prefix("kvm:").is_some_and(is_digest)
            && is_digest(&key.configuration)
            && is_digest(&key.baseline)
            && key.quota.as_deref().is_some_and(is_digest)
            && image(key.legacy_worker_image.as_deref())
            && image(key.candidate_worker_image.as_deref()),
        "rollout group key is not a pinned native RPM/KVM worker key"
    );
    // Worker computes the ID over its serde GroupKey, not arbitrary status
    // JSON bytes. The shared QA report type mirrors its field order.
    let mut file = tempfile::tempfile()?;
    serde_json::to_writer(&mut file, key)?;
    file.rewind()?;
    ensure!(
        sha256(file)? == group,
        "rollout group ID does not match the status group key"
    );
    Ok(())
}

fn validate_samples(
    bundle: &Path,
    report: &Report,
    key: &GroupKey,
    group: &str,
    generation: &str,
    now: u64,
) -> Result<u64> {
    let mut seen = BTreeSet::new();
    let mut pinned_cold_baselines = 0;
    let mut jobs = None;
    let mut latest_capture = 0;
    for pair in &report.pairs {
        ensure!(
            pair.group.as_ref() == Some(key),
            "bundle contains a candidate from a different rollout group"
        );
        let candidate = pair
            .candidate_run
            .as_ref()
            .context("missing candidate run")?;
        let manifest = safe_file(bundle, &pair.candidate)?;
        let directory = manifest
            .parent()
            .context("candidate manifest has no parent")?;
        let evidence = &candidate.evidence;
        let provenance = read_json(&verified_file(directory, evidence, PROVENANCE)?)?;
        let observation = read_json(&verified_file(directory, evidence, OBSERVATION)?)?;
        let sample = Sample::validate(
            &verified_file(directory, evidence, SAMPLE)?,
            &verified_file(directory, evidence, LEDGER)?,
            &provenance,
            &observation,
        )
        .with_context(|| format!("bind worker sample for {}", pair.candidate))?;
        ensure!(
            sample.group == group && sample.generation == generation,
            "worker sample group/generation does not match the requested attestation"
        );
        ensure!(
            sample.completed_at <= now,
            "future-dated worker sample in {}",
            pair.candidate
        );
        latest_capture = latest_capture.max(sample.completed_at);
        ensure!(
            seen.insert((sample.job_id, sample.attempt)),
            "reused worker shadow job/attempt in {}",
            pair.candidate
        );
        ensure!(
            jobs.replace(candidate.resources.jobs)
                .is_none_or(|jobs| jobs == candidate.resources.jobs),
            "workers in the same rollout quota recorded different job parallelism"
        );
        sample.validate_payload(directory, &observation, evidence)?;
        if pair.scenario.as_deref() == Some("baseline")
            && candidate.cache == "cold"
            && candidate.input.get("source") == Some(&key.baseline)
        {
            pinned_cold_baselines += 1;
        }
    }
    ensure!(
        pinned_cold_baselines >= 2,
        "rollout group has fewer than two cold installs of the pinned baseline source"
    );
    Ok(latest_capture)
}

fn verified_file(
    directory: &Path,
    evidence: &BTreeMap<String, String>,
    name: &str,
) -> Result<PathBuf> {
    let expected = evidence
        .get(name)
        .with_context(|| format!("candidate is missing hashed worker evidence {name}"))?;
    let path = safe_file(directory, name)?;
    ensure!(
        sha256(File::open(&path)?)?.eq_ignore_ascii_case(expected),
        "worker evidence SHA-256 mismatch for {name}"
    );
    Ok(path)
}
