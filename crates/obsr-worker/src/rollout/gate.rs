//! Validates promotion evidence emitted by the independently replayed builder QA.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, ensure};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize, de::IgnoredAny};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use x509_parser::time::ASN1Time;

const REQUIRED_PAIRS: usize = 30;
const REQUIRED_FRESH_INSTALLS: usize = 2;
const MAX_REGRESSION_PERCENT: u64 = 10;
const SCENARIOS: [&str; 6] = [
    "baseline",
    "multi_subpackage",
    "failure",
    "dynamic_dependencies",
    "resource_limit",
    "interruption",
];

/// Exact comparison identity as emitted by builder QA report v1.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct GroupKey {
    pub(super) pool: String,
    pub(super) format: String,
    pub(super) arch: String,
    pub(super) profile: String,
    pub(super) configuration: String,
    pub(super) baseline: String,
    pub(super) legacy_version: String,
    pub(super) legacy_worker_image: Option<String>,
    pub(super) candidate_engine: String,
    pub(super) candidate_version: String,
    pub(super) candidate_worker_image: Option<String>,
    pub(super) quota: Option<String>,
}

/// Recomputed evidence summary for a just-qualified promotion.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) struct Evidence {
    pub(super) report_sha256: String,
    pub(super) jobs: u32,
    pub(super) baseline_source: String,
    pub(super) valid_pairs: usize,
    pub(super) worst_p95: WorstP95,
    pub(super) valid_until: u64,
}

/// The bucket with the highest candidate-to-legacy p95 duration ratio.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) struct WorstP95 {
    pub(super) machine: String,
    pub(super) cache: String,
    pub(super) jobs: u64,
    pub(super) legacy_ms: u64,
    pub(super) candidate_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attestation {
    schema_version: u32,
    generation: String,
    report_sha256: String,
    collected_at: u64,
    expires_at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    schema_version: u32,
    semantic_success: bool,
    promotion_ready: bool,
    errors: Vec<IgnoredAny>,
    pairs: Vec<Pair>,
    groups: Vec<Group>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    legacy: String,
    candidate: String,
    legacy_run: Run,
    candidate_run: Run,
    group: GroupKey,
    scenario: String,
    errors: Vec<IgnoredAny>,
    differences: Vec<IgnoredAny>,
    vetoes: Vec<IgnoredAny>,
    normalizations: Vec<Normalization>,
    #[serde(rename = "raw_buildenv")]
    _raw_buildenv: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    engine: String,
    engine_version: String,
    run_id: String,
    root_id: String,
    machine: String,
    cache: String,
    input: BTreeMap<String, String>,
    evidence: BTreeMap<String, String>,
    resources: Resources,
    statistics: Statistics,
    result: BuildResult,
}

#[derive(Deserialize)]
struct BuildResult {
    status: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Statistics {
    Measured(BTreeMap<String, Statistic>),
    NotProduced(()),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Statistic {
    unit: String,
    missing: bool,
    value: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Normalization {
    path: String,
    reason: String,
    expires: String,
    legacy: Value,
    candidate: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Group {
    key: GroupKey,
    valid_pairs: usize,
    rejected_pairs: usize,
    required_pairs: usize,
    fresh_baseline_installs: usize,
    required_fresh_baseline_installs: usize,
    missing_scenarios: Vec<IgnoredAny>,
    performance: Vec<Performance>,
    promotion_ready: bool,
    reasons: Vec<IgnoredAny>,
}

#[derive(Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize)]
#[serde(deny_unknown_fields)]
struct BucketKey {
    machine: String,
    cache: String,
    jobs: u64,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct Resources {
    setup_ms: u64,
    main_ms: u64,
    post_ms: u64,
    total_ms: u64,
    peak_memory_bytes: u64,
    root_bytes: u64,
    staging_bytes: u64,
    host_bytes: u64,
    jobs: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Performance {
    key: BucketKey,
    pairs: usize,
    metrics: BTreeMap<String, Sides<Percentiles>>,
    throughput: Sides<Throughput>,
    max_p95_regression_percent: u64,
    within_p95_gate: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sides<T> {
    legacy: T,
    candidate: T,
}

#[derive(Eq, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Percentiles {
    p50: u64,
    p95: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Throughput {
    builds: usize,
    elapsed_ms: u128,
}

/// Qualifies the exact group using a freshly attested copy of QA's output.
///
/// The caller must obtain the attestation from its trusted collector. Raw
/// install, isolation, submission and evidence fingerprint checks are replayed
/// by QA; the report does not contain the underlying observations. The
/// expected jobs come from the live grant, and the expected baseline source
/// is the configured digest reported by QA as `input.source`.
#[expect(
    clippy::too_many_arguments,
    reason = "Bind the attestation to the exact group, generation, grant, and baseline"
)]
pub(super) fn qualify(
    report: &[u8],
    attestation: &[u8],
    key: &GroupKey,
    generation: &str,
    now: u64,
    ttl_secs: u64,
    expected_jobs: u32,
    expected_baseline_source: &str,
) -> Result<Evidence> {
    let attestation: Attestation =
        serde_json::from_slice(attestation).context("invalid QA attestation")?;
    ensure!(
        attestation.schema_version == 1
            && !generation.trim().is_empty()
            && attestation.generation == generation,
        "wrong QA attestation version or generation"
    );
    ensure!(
        attestation.collected_at <= now
            && now < attestation.expires_at
            && attestation.expires_at - attestation.collected_at <= ttl_secs,
        "QA attestation is expired, future-dated, or exceeds its TTL"
    );
    let report_sha256 = hex::encode(Sha256::digest(report));
    ensure!(
        report_sha256.eq_ignore_ascii_case(&attestation.report_sha256),
        "QA attestation does not match the report SHA-256"
    );

    let report: Report = serde_json::from_slice(report).context("invalid builder QA report")?;
    ensure!(
        report.schema_version == 1
            && report.semantic_success
            && report.promotion_ready
            && report.errors.is_empty(),
        "builder QA report did not pass semantic and promotion checks"
    );
    let mut groups = BTreeMap::new();
    for group in &report.groups {
        group.validate()?;
        ensure!(
            groups.insert(&group.key, group).is_none(),
            "duplicate builder QA group"
        );
    }
    let group = groups
        .get(key)
        .copied()
        .context("exact builder QA group is missing")?;

    let mut seen = Seen::default();
    let mut group_counts = BTreeMap::<&GroupKey, usize>::new();
    let mut scenarios = BTreeSet::new();
    let mut cold_baselines = 0;
    let mut pinned_cold_baselines = 0;
    let mut valid_until = attestation.expires_at;
    let mut samples = BTreeMap::<_, Vec<_>>::new();
    for (index, pair) in report.pairs.iter().enumerate() {
        ensure!(
            groups.contains_key(&pair.group),
            "QA pair has no corresponding group"
        );
        pair.validate(&mut seen)
            .with_context(|| format!("invalid builder QA pair {}", index + 1))?;
        for normalization in &pair.normalizations {
            let expiry = normalization.expiry(now).with_context(|| {
                format!("invalid normalization in builder QA pair {}", index + 1)
            })?;
            valid_until = valid_until.min(expiry);
        }
        *group_counts.entry(&pair.group).or_default() += 1;
        if &pair.group == key {
            let legacy = &pair.legacy_run;
            // Pair validation already requires the same jobs and source on both sides.
            ensure!(
                legacy.resources.jobs == u64::from(expected_jobs),
                "builder QA pair {} jobs do not match the resource grant (expected {expected_jobs}, measured {})",
                index + 1,
                legacy.resources.jobs
            );
            scenarios.insert(pair.scenario.as_str());
            if pair.scenario == "baseline" && legacy.cache == "cold" {
                cold_baselines += 1;
                pinned_cold_baselines += usize::from(
                    legacy.input.get("source").map(String::as_str)
                        == Some(expected_baseline_source),
                );
            }
            samples
                .entry((
                    legacy.machine.as_str(),
                    legacy.cache.as_str(),
                    legacy.resources.jobs,
                ))
                .or_default()
                .push((legacy.resources, pair.candidate_run.resources));
        }
    }
    for (key, group) in groups {
        ensure!(
            group_counts.get(key) == Some(&group.valid_pairs),
            "builder QA group pair count does not match its observations"
        );
    }
    ensure!(
        SCENARIOS
            .iter()
            .all(|scenario| scenarios.contains(scenario))
            && cold_baselines == group.fresh_baseline_installs,
        "builder QA group is missing required scenarios or fresh cold baseline installs"
    );
    ensure!(
        pinned_cold_baselines >= REQUIRED_FRESH_INSTALLS,
        "builder QA group has fewer than {REQUIRED_FRESH_INSTALLS} fresh cold installs of the pinned baseline source"
    );

    let mut worst = None::<(&BucketKey, u64, u64)>;
    ensure!(
        samples.len() == group.performance.len(),
        "builder QA group performance buckets do not match its observations"
    );
    for performance in &group.performance {
        let bucket = &performance.key;
        let samples = samples
            .remove(&(bucket.machine.as_str(), bucket.cache.as_str(), bucket.jobs))
            .context("unknown or duplicate builder QA performance bucket")?;
        let (legacy_ms, candidate_ms) = performance.validate(&samples)?;
        if worst.is_none_or(|(_, worst_legacy, worst_candidate)| {
            u128::from(candidate_ms) * u128::from(worst_legacy)
                > u128::from(worst_candidate) * u128::from(legacy_ms)
        }) {
            worst = Some((bucket, legacy_ms, candidate_ms));
        }
    }
    let (bucket, legacy_ms, candidate_ms) =
        worst.context("builder QA group has no performance buckets")?;
    Ok(Evidence {
        report_sha256,
        jobs: expected_jobs,
        baseline_source: expected_baseline_source.to_owned(),
        valid_pairs: group.valid_pairs,
        worst_p95: WorstP95 {
            machine: bucket.machine.clone(),
            cache: bucket.cache.clone(),
            jobs: bucket.jobs,
            legacy_ms,
            candidate_ms,
        },
        valid_until,
    })
}

impl Group {
    fn validate(&self) -> Result<()> {
        let key = &self.key;
        ensure!(
            key.candidate_engine == "native"
                && matches!(key.format.as_str(), "rpm" | "deb" | "arch" | "apk")
                && key.quota.as_deref().is_some_and(nonblank)
                && key.legacy_worker_image.as_deref().is_some_and(image_digest)
                && key
                    .candidate_worker_image
                    .as_deref()
                    .is_some_and(image_digest)
                && [
                    &key.pool,
                    &key.arch,
                    &key.profile,
                    &key.configuration,
                    &key.baseline,
                    &key.legacy_version,
                    &key.candidate_version,
                ]
                .into_iter()
                .all(|value| nonblank(value)),
            "builder QA group has an incomplete or non-native key"
        );
        ensure!(
            self.promotion_ready
                && self.reasons.is_empty()
                && self.missing_scenarios.is_empty()
                && self.rejected_pairs == 0
                && self.required_pairs == REQUIRED_PAIRS
                && self.valid_pairs >= REQUIRED_PAIRS
                && self.required_fresh_baseline_installs == REQUIRED_FRESH_INSTALLS
                && self.fresh_baseline_installs >= REQUIRED_FRESH_INSTALLS,
            "builder QA group did not pass promotion checks"
        );
        Ok(())
    }
}

#[derive(Default)]
struct Seen<'a> {
    manifests: BTreeSet<&'a str>,
    runs: BTreeSet<&'a str>,
    roots: BTreeSet<&'a str>,
}

impl Pair {
    fn validate<'a>(&'a self, seen: &mut Seen<'a>) -> Result<()> {
        ensure!(
            self.errors.is_empty() && self.differences.is_empty() && self.vetoes.is_empty(),
            "QA pair contains errors, unexplained differences, or vetoes"
        );
        let legacy = &self.legacy_run;
        let candidate = &self.candidate_run;
        for (run, path, engine, version, image) in [
            (
                legacy,
                &self.legacy,
                "legacy",
                &self.group.legacy_version,
                self.group.legacy_worker_image.as_deref(),
            ),
            (
                candidate,
                &self.candidate,
                "native",
                &self.group.candidate_version,
                self.group.candidate_worker_image.as_deref(),
            ),
        ] {
            ensure!(
                relative_path(path)
                    && seen.manifests.insert(path)
                    && nonblank(&run.run_id)
                    && seen.runs.insert(&run.run_id)
                    && nonblank(&run.root_id)
                    && seen.roots.insert(&run.root_id),
                "missing or reused QA manifest, run, or root"
            );
            ensure!(
                run.engine == engine
                    && run.engine_version == *version
                    && run
                        .input
                        .get("worker_image")
                        .zip(image)
                        .is_some_and(|(actual, expected)| actual.eq_ignore_ascii_case(expected))
                    && run.input.get("quota") == self.group.quota.as_ref(),
                "QA run engine, version, worker image, or quota does not match the group"
            );
            run.validate(&self.scenario)?;
        }
        ensure!(
            legacy.machine == candidate.machine
                && legacy.cache == candidate.cache
                && legacy.resources.jobs == candidate.resources.jobs
                && legacy.result.status == candidate.result.status
                && matched_inputs(&legacy.input).eq(matched_inputs(&candidate.input)),
            "QA pair mixes machines, caches, job limits, inputs, or outcomes"
        );
        Ok(())
    }
}

fn matched_inputs(input: &BTreeMap<String, String>) -> impl Iterator<Item = (&String, &String)> {
    input
        .iter()
        .filter(|(name, _)| !matches!(name.as_str(), "worker_image" | "receipt" | "receipt_sha256"))
}

impl Run {
    fn validate(&self, scenario: &str) -> Result<()> {
        let status = self.result.status.as_str();
        ensure!(
            match scenario {
                "baseline" | "multi_subpackage" => status == "succeeded",
                "dynamic_dependencies" => matches!(status, "succeeded" | "unchanged"),
                "failure" | "resource_limit" => status == "failed",
                "interruption" => matches!(status, "cancelled" | "retry"),
                _ => false,
            },
            "QA run has an unexpected scenario or outcome"
        );
        ensure!(
            [
                "source",
                "config",
                "dependencies",
                "macros",
                "clock",
                "grant",
                "toolchain"
            ]
            .iter()
            .all(|name| self.input.contains_key(*name))
                && self
                    .input
                    .iter()
                    .all(|(name, value)| nonblank(name) && nonblank(value)),
            "QA run is missing a pinned input"
        );
        let receipt = self
            .input
            .get("receipt")
            .context("missing QA input receipt")?;
        ensure!(
            !matches!(
                receipt.as_str(),
                "provenance.json" | "observation.json" | "buildenv.xml"
            ) && self
                .evidence
                .get(receipt)
                .zip(self.input.get("receipt_sha256"))
                .is_some_and(|(actual, claimed)| actual.eq_ignore_ascii_case(claimed))
                && self.evidence.contains_key("provenance.json")
                && self.evidence.contains_key("observation.json")
                && self.evidence.contains_key("buildenv.xml") == (status == "succeeded")
                && self
                    .evidence
                    .iter()
                    .all(|(name, digest)| relative_path(name) && is_sha256(digest)),
            "QA run is missing valid hashed evidence"
        );
        let r = self.resources;
        ensure!(
            nonblank(&self.machine)
                && matches!(self.cache.as_str(), "cold" | "hot")
                && r.jobs > 0
                && r.total_ms > 0
                && u128::from(r.setup_ms) + u128::from(r.main_ms) + u128::from(r.post_ms)
                    <= u128::from(r.total_ms),
            "QA run has invalid timings or bucket identity"
        );
        match (&self.statistics, status) {
            (Statistics::Measured(metrics), "succeeded" | "unchanged") => ensure!(
                metrics.iter().all(|(name, metric)| {
                    nonblank(name) && !metric.missing && metric.value.is_some()
                }) && metrics
                    .values()
                    .any(|metric| matches!(metric.unit.as_str(), "ns" | "us" | "ms" | "s")),
                "QA run has missing statistics or no measured duration"
            ),
            (Statistics::NotProduced(()), "failed" | "cancelled" | "retry") => {}
            _ => anyhow::bail!("QA run has missing or unexpected statistics"),
        }
        Ok(())
    }
}

impl Normalization {
    fn expiry(&self, now: u64) -> Result<u64> {
        let parts = self
            .path
            .strip_prefix("/observation/packages/")
            .context("invalid QA normalization path")?;
        let (file, field) = parts
            .split_once("/metadata/")
            .context("invalid QA normalization path")?;
        let decoded = file.replace("~1", "/").replace("~0", "~");
        let valid_value = |value: &Value| {
            value.as_str().is_some_and(nonblank)
                || (field == "build_timestamp" && value.as_u64().is_some())
        };
        ensure!(
            matches!(field, "build_timestamp" | "signature")
                && relative_path(&decoded)
                && decoded.replace('~', "~0").replace('/', "~1") == file
                && nonblank(&self.reason)
                && self.legacy != self.candidate
                && valid_value(&self.legacy)
                && valid_value(&self.candidate),
            "QA normalization is outside the allowlist"
        );
        let today = ASN1Time::from_timestamp(i64::try_from(now)?)?
            .to_datetime()
            .date();
        let (year, month, day) =
            calendar_parts(&self.expires).context("invalid QA normalization expiration")?;
        let date = today
            .replace_day(1)?
            .replace_year(year)?
            .replace_month(month.try_into()?)?
            .replace_day(day)?;
        ensure!(date >= today, "expired QA normalization");
        // QA accepts the exception through the end of its UTC expiration day.
        let next = date
            .next_day()
            .context("QA normalization expiry overflow")?;
        Ok(u64::try_from(
            next.midnight().assume_utc().unix_timestamp(),
        )?)
    }
}

fn calendar_parts(date: &str) -> Option<(i32, u8, u8)> {
    let (year, rest) = date.split_once('-')?;
    let (month, day) = rest.split_once('-')?;
    if year.len() != 4
        || month.len() != 2
        || day.len() != 2
        || ![year, month, day]
            .into_iter()
            .all(|part| part.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let (year, month, day): (i32, u8, u8) =
        (year.parse().ok()?, month.parse().ok()?, day.parse().ok()?);
    (year > 0).then_some((year, month, day))
}

type Metric = (&'static str, fn(Resources) -> u64);
const METRICS: [Metric; 8] = [
    ("setup_ms", |r| r.setup_ms),
    ("main_ms", |r| r.main_ms),
    ("post_ms", |r| r.post_ms),
    ("total_ms", |r| r.total_ms),
    ("peak_memory_bytes", |r| r.peak_memory_bytes),
    ("root_bytes", |r| r.root_bytes),
    ("staging_bytes", |r| r.staging_bytes),
    ("host_bytes", |r| r.host_bytes),
];

impl Performance {
    fn validate(&self, samples: &[(Resources, Resources)]) -> Result<(u64, u64)> {
        let count = samples.len();
        let (legacy_elapsed, candidate_elapsed) =
            samples.iter().fold((0, 0), |(legacy, candidate), (a, b)| {
                (
                    legacy + u128::from(a.total_ms),
                    candidate + u128::from(b.total_ms),
                )
            });
        ensure!(
            self.pairs == count
                && self.within_p95_gate
                && self.max_p95_regression_percent == MAX_REGRESSION_PERCENT
                && self.metrics.len() == METRICS.len()
                && self.throughput.legacy.builds == count
                && self.throughput.candidate.builds == count
                && self.throughput.legacy.elapsed_ms == legacy_elapsed
                && self.throughput.candidate.elapsed_ms == candidate_elapsed,
            "inconsistent QA performance summary for {:?}",
            self.key
        );
        let mut values = Vec::with_capacity(count);
        for (name, metric) in METRICS {
            let reported = self
                .metrics
                .get(name)
                .context("missing QA performance metric")?;
            values.clear();
            values.extend(samples.iter().map(|&(legacy, _)| metric(legacy)));
            let legacy = percentiles(&mut values);
            values.clear();
            values.extend(samples.iter().map(|&(_, candidate)| metric(candidate)));
            let candidate = percentiles(&mut values);
            ensure!(
                legacy == reported.legacy && candidate == reported.candidate,
                "QA performance metric {name} disagrees with measured samples in {:?}",
                self.key
            );
        }
        let duration = &self.metrics["total_ms"];
        let (legacy, candidate) = (duration.legacy.p95, duration.candidate.p95);
        ensure!(
            within_p95_limit(legacy, candidate),
            "QA p95 regression exceeds {MAX_REGRESSION_PERCENT}% in {:?}",
            self.key
        );
        Ok((legacy, candidate))
    }
}

const fn within_p95_limit(legacy_ms: u64, candidate_ms: u64) -> bool {
    (candidate_ms as u128) * 100 <= (legacy_ms as u128) * (100 + MAX_REGRESSION_PERCENT as u128)
}

#[cfg(kani)]
#[kani::proof]
fn p95_limit_is_exact() {
    let legacy = u64::from(kani::any::<u8>());
    let candidate = u64::from(kani::any::<u8>());
    assert_eq!(
        within_p95_limit(legacy, candidate),
        candidate.saturating_sub(legacy) <= legacy / 10
    );
}

fn percentiles(values: &mut [u64]) -> Percentiles {
    let len = values.len();
    let index95 = len - 1 - len / 20;
    let (below, p95, _) = values.select_nth_unstable(index95);
    let p95 = *p95;
    let index50 = len.div_ceil(2) - 1;
    let p50 = if index50 == index95 {
        p95
    } else {
        *below.select_nth_unstable(index50).1
    };
    Percentiles { p50, p95 }
}

fn is_sha256(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())
}

fn image_digest(image: &str) -> bool {
    image.strip_prefix("sha256:").is_some_and(is_sha256)
}

fn nonblank(value: &str) -> bool {
    !value.trim().is_empty()
}

fn relative_path(path: &str) -> bool {
    !path.contains('\\')
        && !path.chars().any(char::is_control)
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const NOW: u64 = 1_767_225_600; // 2026-01-01T00:00Z
    const GENERATION: &str = "config-42";
    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const BASELINE_SOURCE: &str =
        "1a4b78d9b9b2d33688bb0ca4610129613894718ef471ef28249fadd86ff5a6cc";
    const JOBS: u32 = 2;

    fn key() -> GroupKey {
        GroupKey {
            pool: "workers".into(),
            format: "rpm".into(),
            arch: "x86_64".into(),
            profile: "kata".into(),
            configuration: "worker-config".into(),
            baseline: BASELINE_SOURCE.into(),
            legacy_version: "obs-build-v1".into(),
            legacy_worker_image: Some(format!("sha256:{DIGEST}")),
            candidate_engine: "native".into(),
            candidate_version: "obsr-builder-v1".into(),
            candidate_worker_image: Some(format!("sha256:{DIGEST}")),
            quota: Some("quota".into()),
        }
    }

    fn report(count: usize, cold_candidate: u64, hot_candidate: Option<u64>) -> Value {
        let key = key();
        let mut pairs = Vec::new();
        let mut counts = BTreeMap::new();
        let mut fresh = 0;
        for i in 0..count {
            let scenario = SCENARIOS[i % SCENARIOS.len()];
            let status = match scenario {
                "failure" | "resource_limit" => "failed",
                "interruption" => "cancelled",
                "dynamic_dependencies" => "unchanged",
                _ => "succeeded",
            };
            let (cache, duration) = if let Some(hot) = hot_candidate.filter(|_| i % 2 != 0) {
                ("hot", hot)
            } else {
                ("cold", cold_candidate)
            };
            fresh += usize::from(cache == "cold" && scenario == "baseline");
            *counts.entry((cache, duration)).or_insert(0u64) += 1;
            let source = if scenario == "baseline" {
                BASELINE_SOURCE
            } else {
                "scenario-source"
            };
            let run = |engine: &str, version: &str, total: u64| {
                let mut evidence = json!({
                    "provenance.json": DIGEST, "observation.json": DIGEST, "receipt": DIGEST,
                    "run.log": format!("{i:064x}"),
                });
                if status == "succeeded" {
                    evidence["buildenv.xml"] = json!(DIGEST);
                }
                let statistics = if matches!(status, "succeeded" | "unchanged") {
                    json!({"build": {"unit": "ms", "missing": false, "value": total}})
                } else {
                    Value::Null
                };
                json!({
                    "engine": engine, "engine_version": version,
                    "run_id": format!("{i}-{engine}-run"), "root_id": format!("{i}-{engine}-root"),
                    "machine": "worker-machine", "cache": cache,
                    "input": {
                        "source": source, "config": "cfg", "dependencies": "deps", "macros": "macros",
                        "clock": "clock", "grant": "grant", "toolchain": "toolchain",
                        "worker_image": format!("sha256:{DIGEST}"), "quota": "quota",
                        "receipt": "receipt", "receipt_sha256": DIGEST,
                    },
                    "evidence": evidence, "statistics": statistics, "result": {"status": status},
                    "resources": {
                        "setup_ms": 10, "main_ms": 60, "post_ms": 10, "total_ms": total,
                        "peak_memory_bytes": 100, "root_bytes": 100, "staging_bytes": 100,
                        "host_bytes": 100, "jobs": JOBS,
                    },
                })
            };
            pairs.push(json!({
                "legacy": format!("{i}/legacy/run.json"), "candidate": format!("{i}/native/run.json"),
                "legacy_run": run("legacy", &key.legacy_version, 100),
                "candidate_run": run("native", &key.candidate_version, duration),
                "group": key, "scenario": scenario, "errors": [], "differences": [],
                "normalizations": [], "vetoes": [],
            }));
        }
        let performance = counts
            .into_iter()
            .map(|((cache, candidate_ms), count)| {
                let metrics: BTreeMap<_, _> = [
                    ("setup_ms", 10, 10),
                    ("main_ms", 60, 60),
                    ("post_ms", 10, 10),
                    ("total_ms", 100, candidate_ms),
                    ("peak_memory_bytes", 100, 100),
                    ("root_bytes", 100, 100),
                    ("staging_bytes", 100, 100),
                    ("host_bytes", 100, 100),
                ]
                .into_iter()
                .map(|(name, old, new)| {
                    (name, json!({
                        "legacy": {"p50": old, "p95": old}, "candidate": {"p50": new, "p95": new},
                    }))
                })
                .collect();
                json!({
                    "key": {"machine": "worker-machine", "cache": cache, "jobs": JOBS},
                    "pairs": count, "metrics": metrics, "throughput": {
                        "legacy": {"builds": count, "elapsed_ms": count * 100},
                        "candidate": {"builds": count, "elapsed_ms": count * candidate_ms},
                    },
                    "max_p95_regression_percent": 10, "within_p95_gate": true,
                })
            })
            .collect::<Vec<_>>();
        json!({
            "schema_version": 1, "promotion_ready": true, "semantic_success": true, "errors": [],
            "pairs": pairs, "groups": [{
                "key": key, "required_pairs": 30, "valid_pairs": count, "rejected_pairs": 0,
                "required_fresh_baseline_installs": 2, "fresh_baseline_installs": fresh,
                "performance": performance, "missing_scenarios": [], "promotion_ready": true, "reasons": [],
            }],
        })
    }

    fn attestation(report: &[u8], collected: u64, expiry: u64) -> Value {
        json!({
            "schema_version": 1, "generation": GENERATION, "collected_at": collected,
            "expires_at": expiry, "report_sha256": hex::encode(Sha256::digest(report)),
        })
    }

    fn check(report: &Value) -> Result<Evidence> {
        let bytes = serde_json::to_vec(report)?;
        let attestation = serde_json::to_vec(&attestation(&bytes, NOW - 1, NOW + 100))?;
        qualify(
            &bytes,
            &attestation,
            &key(),
            GENERATION,
            NOW,
            101,
            JOBS,
            BASELINE_SOURCE,
        )
    }

    fn rejected(report: &Value, message: &str) {
        let error = check(report).expect_err("bad evidence must not qualify");
        assert!(format!("{error:#}").contains(message), "{error:#}");
    }

    #[test]
    fn assignment_switches_only_with_current_evidence_and_stop_overrides_it() -> Result<()> {
        use super::super::{Group, Rollout, Route, assignment_key, now, store};
        use obsr_proto::worker::v1::{AssignJob, ResourceGrant, ResourceVector};

        let dir = tempfile::tempdir()?;
        let path = dir.path();
        let state_dir = path.join("state");
        store::initialize(&state_dir)?;
        let assign = AssignJob {
            buildinfo: b"<buildinfo><arch>x86_64</arch><file>patch.spec</file><config>Type: spec</config></buildinfo>".to_vec(),
            grant: Some(ResourceGrant {
                charged: Some(ResourceVector {
                    cpu_millis: 2_000,
                    memory_bytes: 1024,
                    disk_bytes: 1024,
                }),
                jobs: JOBS,
                cpu_limit_millis: 2_000,
            }),
            ..AssignJob::default()
        };
        let selected = assignment_key(&assign, "x86_64").context("fixture must qualify for KVM")?;
        let mut key = key();
        key.configuration = selected.0.clone();
        key.quota = Some(selected.1.clone());
        let rollout = Rollout {
            state_dir: state_dir.clone(),
            evidence_dir: path.to_owned(),
            capture_dir: path.to_owned(),
            _capture_lock: std::fs::File::open(path)?,
            evidence_ttl_secs: 600,
            architecture: "x86_64".into(),
            composition_sha256: [0; 32],
            groups: BTreeMap::from([(
                selected,
                Group {
                    id: "test".into(),
                    key: key.clone(),
                },
            )]),
            shadow_budget: ResourceVector::default(),
        };
        let admit = |assign| {
            rollout.admit(assign, |_, route, _, accept| {
                accept()?;
                Ok(route)
            })
        };
        let check_route = rollout
            .check_route(&assign)
            .context("matched check route")?;
        assert!(!rollout.check_route_available(&check_route)?);
        assert_eq!(admit(assign.clone())?, Route::Legacy);
        let generation = store::transact(&state_dir, |state| {
            state.compare("test")?;
            Ok(state.read("test").generation.to_owned())
        })?;
        assert!(matches!(admit(assign.clone())?, Route::Compare(_)));
        let mut report = report(30, 110, None);
        let encoded = serde_json::to_value(&key)?;
        report["groups"][0]["key"] = encoded.clone();
        for pair in report["pairs"]
            .as_array_mut()
            .context("test report pairs")?
        {
            pair["group"] = encoded.clone();
            for lane in ["legacy_run", "candidate_run"] {
                pair[lane]["input"]["quota"] = json!(key.quota);
            }
        }
        let write_evidence = |report: &Value| -> Result<()> {
            let bytes = serde_json::to_vec(report)?;
            let time = now()?;
            let mut attestation = attestation(&bytes, time, time + 600);
            attestation["generation"] = json!(generation);
            std::fs::write(path.join("test.builder-report.json"), &bytes)?;
            std::fs::write(
                path.join("test.attestation.json"),
                serde_json::to_vec(&attestation)?,
            )?;
            Ok(())
        };
        let mut wrong_jobs = report.clone();
        for pair in wrong_jobs["pairs"]
            .as_array_mut()
            .context("test report pairs")?
        {
            for lane in ["legacy_run", "candidate_run"] {
                pair[lane]["resources"]["jobs"] = json!(1);
            }
        }
        wrong_jobs["groups"][0]["performance"][0]["key"]["jobs"] = json!(1);
        write_evidence(&wrong_jobs)?;
        assert!(matches!(admit(assign.clone())?, Route::Compare(_)));
        write_evidence(&report)?;
        assert_eq!(
            rollout.admit(assign.clone(), |_, route, _, _| Ok(route))?,
            Route::Native
        );
        assert!(store::transact(&state_dir, |state| {
            Ok(state.read("test").evidence.is_none())
        })?);
        assert_eq!(admit(assign.clone())?, Route::Native);
        assert!(rollout.check_route_available(&check_route)?);
        let unmatched = AssignJob {
            grant: None,
            ..assign.clone()
        };
        assert_eq!(admit(unmatched.clone())?, Route::Legacy);
        rollout.stop()?;
        assert!(!rollout.check_route_available(&check_route)?);
        assert_eq!(
            rollout.admit(assign.clone(), |_, route, _, _| Ok(route))?,
            Route::Stopped
        );
        assert_eq!(
            rollout.admit(unmatched, |_, route, _, _| Ok(route))?,
            Route::Stopped
        );
        store::transact(&state_dir, |state| {
            state.rollback("test")?;
            state.resume();
            state.compare("test")
        })?;
        assert!(!rollout.check_route_available(&check_route)?);
        assert!(matches!(admit(assign)?, Route::Compare(_)));
        Ok(())
    }

    #[test]
    fn needs_thirty_distinct_pairs_and_accepts_exactly_ten_percent() {
        rejected(&report(29, 110, None), "group did not pass");
        let mut overstated = report(29, 110, None);
        overstated["groups"][0]["valid_pairs"] = json!(30);
        rejected(&overstated, "pair count does not match");
        let result = check(&report(30, 110, None)).expect("exact limits must qualify");
        assert_eq!(result.valid_pairs, 30);
        assert_eq!(result.worst_p95.legacy_ms, 100);
        assert_eq!(result.worst_p95.candidate_ms, 110);
        rejected(&report(30, 111, None), "p95 regression exceeds");
    }

    #[test]
    fn rejects_selected_samples_measured_with_wrong_jobs() -> Result<()> {
        let mut report = report(30, 100, Some(110));
        for pair in report["pairs"]
            .as_array_mut()
            .context("test report pairs")?
        {
            if pair["legacy_run"]["cache"] == "hot" {
                pair["legacy_run"]["resources"]["jobs"] = json!(JOBS + 1);
                pair["candidate_run"]["resources"]["jobs"] = json!(JOBS + 1);
            }
        }
        for bucket in report["groups"][0]["performance"]
            .as_array_mut()
            .context("test report performance buckets")?
        {
            if bucket["key"]["cache"] == "hot" {
                bucket["key"]["jobs"] = json!(JOBS + 1);
            }
        }
        rejected(&report, "jobs do not match the resource grant");
        Ok(())
    }

    #[test]
    fn only_counts_cold_baselines_with_the_pinned_source() {
        let mut report = report(30, 100, None);
        // Five cold baseline pairs, but only the first two match the pin.
        for i in [12, 18, 24] {
            report["pairs"][i]["legacy_run"]["input"]["source"] = json!(DIGEST);
            report["pairs"][i]["candidate_run"]["input"]["source"] = json!(DIGEST);
        }
        let result = check(&report).expect("two cold pairs match the pinned baseline");
        assert_eq!(result.baseline_source, BASELINE_SOURCE);

        report["pairs"][6]["legacy_run"]["input"]["source"] = json!(DIGEST);
        report["pairs"][6]["candidate_run"]["input"]["source"] = json!(DIGEST);
        rejected(&report, "fresh cold installs of the pinned baseline source");
    }

    #[test]
    fn verifies_every_observed_bucket_without_pooling_timings() {
        let result = check(&report(30, 100, Some(110))).expect("both buckets pass");
        assert_eq!(result.worst_p95.cache, "hot");
        rejected(&report(30, 100, Some(111)), "p95 regression exceeds");

        let mut missing = report(30, 100, Some(110));
        missing["groups"][0]["performance"]
            .as_array_mut()
            .expect("fixture has performance buckets")
            .pop();
        rejected(&missing, "performance buckets do not match");
    }

    #[test]
    fn uses_nearest_rank_instead_of_the_slowest_run_or_report_claim() {
        let mut report = report(30, 110, None);
        report["pairs"][0]["candidate_run"]["resources"]["total_ms"] = json!(1_000);
        report["groups"][0]["performance"][0]["throughput"]["candidate"]["elapsed_ms"] =
            json!(4_190);
        let result = check(&report).expect("the single worst run ranks above p95");
        assert_eq!(result.worst_p95.candidate_ms, 110);

        report["pairs"][1]["candidate_run"]["resources"]["total_ms"] = json!(1_000);
        report["groups"][0]["performance"][0]["throughput"]["candidate"]["elapsed_ms"] =
            json!(5_080);
        rejected(&report, "disagrees with measured samples");
    }

    #[test]
    fn rejects_missing_or_unmeasured_timings() {
        let mut missing = report(30, 100, None);
        missing["pairs"][0]["candidate_run"]["resources"]
            .as_object_mut()
            .expect("fixture supplies resource timings")
            .remove("post_ms");
        rejected(&missing, "missing field `post_ms`");

        let mut unmeasured = report(30, 100, None);
        unmeasured["pairs"][0]["candidate_run"]["statistics"]["build"]["missing"] = json!(true);
        rejected(&unmeasured, "missing statistics");
    }

    #[test]
    fn rejects_duplicate_roots_self_comparison_and_vetoes() {
        let mut duplicate = report(30, 100, None);
        duplicate["pairs"][1]["legacy_run"]["root_id"] = json!("0-native-root");
        rejected(&duplicate, "reused QA manifest, run, or root");

        let mut duplicate = report(30, 100, None);
        duplicate["pairs"][1]["legacy_run"]["run_id"] = json!("0-native-run");
        rejected(&duplicate, "reused QA manifest, run, or root");

        let mut self_compare = report(30, 100, None);
        self_compare["pairs"][0]["candidate_run"]["engine"] = json!("legacy");
        rejected(&self_compare, "run engine");

        let mut vetoed = report(30, 100, None);
        vetoed["pairs"][1]["vetoes"] = json!(["isolation violation"]);
        rejected(&vetoed, "vetoes");
    }

    #[test]
    fn requires_the_exact_attested_report_and_group() {
        let mut report = report(30, 100, None);
        let bytes = serde_json::to_vec(&report).expect("serialize QA report fixture");
        let attestation = serde_json::to_vec(&attestation(&bytes, NOW, NOW + 100))
            .expect("serialize QA attestation fixture");
        let changed = GroupKey {
            pool: "other-pool".into(),
            ..key()
        };
        let test = |key, generation, now, ttl_secs| {
            qualify(
                &bytes,
                &attestation,
                key,
                generation,
                now,
                ttl_secs,
                JOBS,
                BASELINE_SOURCE,
            )
        };
        let key = key();
        assert!(test(&changed, GENERATION, NOW, 100).is_err());
        assert!(test(&key, "old-gen", NOW, 100).is_err());
        assert!(test(&key, GENERATION, NOW - 1, 100).is_err());
        assert!(test(&key, GENERATION, NOW + 100, 100).is_err());
        assert!(test(&key, GENERATION, NOW, 99).is_err());
        report["semantic_success"] = json!(false);
        let tampered = serde_json::to_vec(&report).expect("serialize modified report");
        let error = qualify(
            &tampered,
            &attestation,
            &key,
            GENERATION,
            NOW,
            100,
            JOBS,
            BASELINE_SOURCE,
        )
        .expect_err("attestation must not accept an altered report");
        assert!(error.to_string().contains("report SHA-256"));
    }

    #[test]
    fn normalization_cannot_outlive_its_utc_expiry_day() {
        let mut report = report(30, 100, None);
        report["pairs"][0]["normalizations"] = json!([{
            "path": "/observation/packages/example.rpm/metadata/build_timestamp",
            "reason": "timestamps differ", "expires": "2026-01-01", "legacy": 100, "candidate": 101,
        }]);
        let bytes = serde_json::to_vec(&report).expect("serialize QA report fixture");
        let midnight = NOW + 86_400;
        let attestation = serde_json::to_vec(&attestation(&bytes, NOW, midnight + 100))
            .expect("serialize QA attestation fixture");
        let qualified = qualify(
            &bytes,
            &attestation,
            &key(),
            GENERATION,
            midnight - 1,
            87_000,
            JOBS,
            BASELINE_SOURCE,
        )
        .expect("exception is valid until UTC midnight");
        assert_eq!(qualified.valid_until, midnight);
        let error = qualify(
            &bytes,
            &attestation,
            &key(),
            GENERATION,
            midnight,
            87_000,
            JOBS,
            BASELINE_SOURCE,
        )
        .expect_err("exception must expire at midnight UTC");
        assert!(format!("{error:#}").contains("expired QA normalization"));
    }
}
