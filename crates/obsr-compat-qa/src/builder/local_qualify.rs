//! Project verified M0 pairs into osc's local activation contract.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufReader, Write as _};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use super::compare;
use super::report::{GroupKey, GroupReport, Report, RunReference};

const OSC_LIMIT: u64 = 4 * 1024 * 1024;

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Scope {
    api: String,
    project: String,
    repository: String,
    package: String,
}

impl Scope {
    fn validate(&self) -> Result<()> {
        let api = reqwest::Url::parse(&self.api).context("invalid scope API URL")?;
        ensure!(
            matches!(api.scheme(), "http" | "https")
                && api.host().is_some()
                && api.username().is_empty()
                && api.password().is_none()
                && api.query().is_none()
                && api.fragment().is_none()
                && (api.path() == "/" || !api.path().ends_with('/'))
                && api.as_str() == self.api,
            "scope API must be a canonical HTTP(S) URL without credentials, query, or fragment"
        );
        for (name, value) in [
            ("project", &self.project),
            ("repository", &self.repository),
            ("package", &self.package),
        ] {
            ensure!(
                !value.is_empty()
                    && value.trim() == value
                    && !value.contains(['/', '*', '?'])
                    && !value.chars().any(char::is_control),
                "scope {name} must be an exact nonempty name"
            );
        }
        Ok(())
    }

    fn from_run(run: &RunReference) -> Result<Self> {
        let scope = Self {
            api: bound_input(run, "api")?.to_owned(),
            project: bound_input(run, "project")?.to_owned(),
            repository: bound_input(run, "repository")?.to_owned(),
            package: bound_input(run, "package")?.to_owned(),
        };
        scope.validate()?;
        Ok(scope)
    }

    fn matches_run(&self, run: &RunReference) -> bool {
        [
            ("api", &self.api),
            ("project", &self.project),
            ("repository", &self.repository),
            ("package", &self.package),
        ]
        .into_iter()
        .all(|(name, value)| run.input.get(name) == Some(value))
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
enum Backend {
    Podman,
    Kvm,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Scenario {
    Sample,
    MultiSubpackage,
    Failure,
    DynamicDependencies,
    ResourceLimit,
    Interrupt,
}

impl Scenario {
    fn parse(name: &str) -> Result<Self> {
        match name {
            "baseline" => Ok(Self::Sample),
            "multi_subpackage" => Ok(Self::MultiSubpackage),
            "failure" => Ok(Self::Failure),
            "dynamic_dependencies" => Ok(Self::DynamicDependencies),
            "resource_limit" => Ok(Self::ResourceLimit),
            "interruption" => Ok(Self::Interrupt),
            _ => bail!("unknown M0 scenario {name:?}"),
        }
    }

    fn requires_install(self) -> bool {
        matches!(
            self,
            Self::Sample | Self::MultiSubpackage | Self::DynamicDependencies
        )
    }
}

#[derive(Serialize)]
struct Pair<'a> {
    replay: &'a str,
    scenario: Scenario,
    fresh_root: bool,
    outcome_matches: bool,
    baseline_ms: u64,
    candidate_ms: u64,
    matching_inputs_and_limits: bool,
    unexplained_differences: u32,
    installed: bool,
    isolation_passed: bool,
    publication_passed: bool,
}

#[derive(Serialize)]
pub(super) struct Projection<'a> {
    #[serde(flatten)]
    pub(super) scope: Scope,
    architecture: &'a str,
    format: &'a str,
    backend: Backend,
    profile: &'a str,
    pub(super) candidate: &'a str,
    baseline: &'a str,
    pairs: Vec<Pair<'a>>,
}

#[derive(Serialize)]
struct Combination<'a> {
    #[serde(flatten)]
    projection: Projection<'a>,
    expires_unix_seconds: u64,
}

#[derive(Serialize)]
struct Activation<'a> {
    version: u32,
    combinations: [Combination<'a>; 1],
}

pub(super) fn qualify(
    bundle: &Path,
    group_key: &Path,
    scope: &Path,
    ttl: u64,
    out: &Path,
) -> Result<()> {
    ensure!(ttl > 0, "local evidence TTL must be positive");
    let group: GroupKey = decode(group_key)?;
    let scope: Scope = decode(scope)?;
    scope.validate()?;
    let report = compare::assess(bundle);
    require_attributable(&report)?;
    let group = report
        .groups
        .iter()
        .find(|entry| entry.key == group)
        .context("no exact local group in M0 report")?;
    let projection = project(&report, group)?;
    ensure!(
        projection.scope == scope,
        "requested local scope differs from sealed replay scope"
    );
    let expires_unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .checked_add(ttl)
        .context("local evidence TTL overflows expiry")?;
    write_json(
        out,
        &Activation {
            version: 2,
            combinations: [Combination {
                projection,
                expires_unix_seconds,
            }],
        },
        Some(OSC_LIMIT),
    )
}

pub(super) fn project<'a>(report: &'a Report, group: &'a GroupReport) -> Result<Projection<'a>> {
    require_ready(report, group)?;
    let key = &group.key;
    let backend = if matches_profile(&key.profile, "podman:") {
        Backend::Podman
    } else if matches_profile(&key.profile, "kvm:") {
        Backend::Kvm
    } else {
        bail!("local group requires a pinned podman: or kvm: profile");
    };
    ensure!(is_digest(&key.baseline), "invalid local baseline SHA-256");
    let mut group_pairs = report
        .pairs
        .iter()
        .filter(|pair| pair.group.as_ref() == Some(key))
        .peekable();
    let first = *group_pairs.peek().context("M0 group has no pairs")?;
    let candidate = first
        .candidate_run
        .as_ref()
        .context("M0 group has no candidate runs")?;
    let scope = Scope::from_run(candidate)?;
    let osc = bound_input(candidate, "osc_sha256")?;
    ensure!(is_digest(osc), "invalid candidate osc_sha256 binding");
    let mut pairs = Vec::with_capacity(group.valid_pairs);
    let mut replays = BTreeSet::new();
    let mut timings = [(Vec::new(), Vec::new()), (Vec::new(), Vec::new())];
    for pair in group_pairs {
        let legacy = pair.legacy_run.as_ref().context("missing legacy run")?;
        let candidate = pair
            .candidate_run
            .as_ref()
            .context("missing candidate run")?;
        for run in [legacy, candidate] {
            ensure!(scope.matches_run(run), "mixed sealed local replay scopes");
            ensure!(
                bound_input(run, "osc_sha256")? == osc,
                "mixed osc_sha256 executable bindings"
            );
        }
        let name = pair.scenario.as_deref().context("missing scenario")?;
        let scenario = Scenario::parse(name)?;
        // M0 requires a passing clean offline install for each successful run.
        // An unchanged dynamic dependency replay has no install and cannot pass v2.
        let installed = [legacy, candidate]
            .iter()
            .all(|run| run.result["status"].as_str() == Some("succeeded"));
        ensure!(
            installed || !scenario.requires_install(),
            "osc requires a passing installation for {name}"
        );
        let replay = candidate
            .evidence
            .get("provenance.json")
            .context("missing verified candidate provenance digest")?;
        ensure!(
            is_digest(replay) && replays.insert(replay),
            "invalid or duplicate replay digest"
        );
        let fresh_root = legacy.cache == "cold" && legacy.root_id != candidate.root_id;
        let baseline_ms = legacy.resources.total_ms;
        let candidate_ms = candidate.resources.total_ms;
        ensure!(
            baseline_ms > 0 && candidate_ms > 0,
            "zero local replay duration"
        );
        let (baseline_times, candidate_times) = &mut timings[usize::from(fresh_root)];
        baseline_times.push(baseline_ms);
        candidate_times.push(candidate_ms);
        pairs.push(Pair {
            replay,
            scenario,
            fresh_root,
            outcome_matches: true,
            baseline_ms,
            candidate_ms,
            matching_inputs_and_limits: true,
            unexplained_differences: 0,
            installed,
            isolation_passed: true,
            publication_passed: true,
        });
    }
    for (baseline, candidate) in &mut timings {
        if !baseline.is_empty() {
            let p95 = (baseline.len() * 95).div_ceil(100) - 1;
            let (_, baseline, _) = baseline.select_nth_unstable(p95);
            let (_, candidate, _) = candidate.select_nth_unstable(p95);
            ensure!(
                u128::from(*candidate) * 100 <= u128::from(*baseline) * 110,
                "osc fresh-root timing bucket exceeds the 10% p95 gate"
            );
        }
    }
    Ok(Projection {
        scope,
        architecture: &key.arch,
        format: &key.format,
        backend,
        profile: &key.profile,
        candidate: osc,
        baseline: &key.baseline,
        pairs,
    })
}

pub(super) fn require_ready(report: &Report, group: &GroupReport) -> Result<()> {
    require_attributable(report)?;
    ensure!(
        group.promotion_ready,
        "M0 group is not promotion_ready: {}",
        group.reasons.join("; ")
    );
    Ok(())
}

fn require_attributable(report: &Report) -> Result<()> {
    if let Some(error) = unattributed_errors(report).next() {
        bail!("malformed M0 evidence: {error}");
    }
    Ok(())
}

pub(super) fn unattributed_errors(report: &Report) -> impl Iterator<Item = &str> {
    report
        .errors
        .iter()
        .chain(
            report
                .pairs
                .iter()
                .filter(|pair| pair.group.is_none())
                .flat_map(|pair| &pair.errors),
        )
        .map(String::as_str)
}

fn bound_input<'a>(run: &'a RunReference, name: &str) -> Result<&'a str> {
    run.input
        .get(name)
        .map(String::as_str)
        .with_context(|| format!("run {:?} lacks sealed input.{name}", run.run_id))
}

pub(super) fn matches_profile(profile: &str, prefix: &str) -> bool {
    profile.strip_prefix(prefix).is_some_and(is_digest)
}

fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn decode<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    serde_json::from_reader(BufReader::new(file))
        .with_context(|| format!("decode {}", path.display()))
}

pub(super) fn write_json(path: &Path, contents: &impl Serialize, limit: Option<u64>) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer(file.as_file_mut(), contents)?;
    writeln!(file)?;
    if let Some(limit) = limit {
        ensure!(
            file.as_file().metadata()?.len() <= limit,
            "local comparison records exceed osc's size limit"
        );
    }
    file.persist(path)
        .with_context(|| format!("publish {}", path.display()))?;
    Ok(())
}
