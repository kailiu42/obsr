use std::collections::HashSet;
use std::env;
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail, ensure};
use obsr_model::types::IsolationPolicy;
use obsr_osc_core::remote::build::LogTarget;
use rustix::fs::{Mode, OFlags, open};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::BackendChoice;

const LIMIT: u64 = 4 * 1024 * 1024;
const EVIDENCE: &str = "OBSR_OSC_LOCAL_NATIVE_COMPARISONS";
const OLD_EVIDENCE: &str = "OBSR_OSC_LOCAL_RPM_COMPARISONS";

#[derive(Debug)]
pub(super) struct Qualification {
    pub(super) backend: BackendChoice,
    pub(super) profile: String,
    pub(super) format: String,
    pub(super) revocation_key: String,
}

impl Qualification {
    fn revocation_path(&self, cache: &Path) -> PathBuf {
        cache.join("revocations").join(&self.revocation_key)
    }

    pub(super) fn revocation_reason(&self, cache: &Path) -> Result<Option<String>> {
        let path = self.revocation_path(cache);
        match fs::read_to_string(&path) {
            Ok(reason) => Ok(Some(reason)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).with_context(|| format!("read revocation {}", path.display())),
        }
    }

    pub(super) fn revoke(&self, cache: &Path, reason: &str) -> Result<()> {
        let path = self.revocation_path(cache);
        let parent = path.parent().context("invalid revocation path")?;
        fs::create_dir_all(parent)?;
        let mut staged = tempfile::NamedTempFile::new_in(parent)?;
        staged.write_all(reason.as_bytes())?;
        staged
            .persist(&path)
            .with_context(|| format!("save revocation {}", path.display()))?;
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    version: u32,
    combinations: Vec<Combination>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Combination {
    api: String,
    project: String,
    repository: String,
    package: Option<String>,
    architecture: String,
    format: Format,
    backend: BackendChoice,
    profile: String,
    candidate: String,
    baseline: String,
    expires_unix_seconds: u64,
    pairs: Vec<Pair>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Format {
    Rpm,
    Deb,
    Arch,
    Apk,
}

impl Format {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Rpm => "rpm",
            Self::Deb => "deb",
            Self::Arch => "arch",
            Self::Apk => "apk",
        }
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Scenario {
    Sample,
    MultiSubpackage,
    Failure,
    DynamicDependencies,
    ResourceLimit,
    Interrupt,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    replay: String,
    scenario: Scenario,
    fresh_root: bool,
    outcome_matches: bool,
    baseline_ms: u64,
    candidate_ms: u64,
    matching_inputs_and_limits: bool,
    unexplained_differences: u32,
    #[serde(default)]
    installed: bool,
    isolation_passed: bool,
    publication_passed: bool,
}

impl Combination {
    fn matches(&self, api: &str, target: LogTarget<'_>, formats: &[&str]) -> bool {
        self.api == api
            && self.project == target.project
            && self.repository == target.repository
            && self
                .package
                .as_deref()
                .is_none_or(|package| package == target.package)
            && self.architecture == target.arch
            && formats.contains(&self.format.as_str())
    }

    fn into_qualification(mut self) -> Result<Qualification> {
        // Hash the canonical record, including its scope, not the enclosing file:
        // unrelated records, JSON formatting and replay order cannot clear a revocation.
        self.pairs
            .sort_unstable_by(|left, right| left.replay.cmp(&right.replay));
        let revocation_key = hex::encode(Sha256::digest(serde_json::to_vec(&self)?));
        Ok(Qualification {
            backend: self.backend,
            profile: self.profile,
            format: self.format.as_str().into(),
            revocation_key,
        })
    }

    fn qualifies(&self, candidate: &str, now: u64) -> bool {
        if self.candidate != candidate
            || !is_digest(&self.baseline)
            || !self
                .profile
                .strip_prefix(match self.backend {
                    BackendChoice::Kvm => "kvm:",
                    BackendChoice::Podman => "podman:",
                })
                .is_some_and(is_digest)
            || self.expires_unix_seconds <= now
            || self.pairs.len() < 30
        {
            return false;
        }
        let mut ids = HashSet::with_capacity(self.pairs.len());
        let mut timings = [(Vec::new(), Vec::new()), (Vec::new(), Vec::new())];
        let mut fresh_samples = 0;
        let (mut multi, mut failure, mut dynamic, mut resource, mut interrupt) =
            (false, false, false, false, false);
        for pair in &self.pairs {
            if !is_digest(&pair.replay)
                || !ids.insert(&pair.replay)
                || pair.baseline_ms == 0
                || pair.candidate_ms == 0
                || !pair.matching_inputs_and_limits
                || pair.unexplained_differences != 0
                || !pair.outcome_matches
                || (matches!(
                    pair.scenario,
                    Scenario::Sample | Scenario::MultiSubpackage | Scenario::DynamicDependencies
                ) && !pair.installed)
                || !pair.isolation_passed
                || !pair.publication_passed
            {
                return false;
            }
            match pair.scenario {
                Scenario::Sample if pair.fresh_root => fresh_samples += 1,
                Scenario::Sample => {}
                Scenario::MultiSubpackage => multi = true,
                Scenario::Failure => failure = true,
                Scenario::DynamicDependencies => dynamic = true,
                Scenario::ResourceLimit => resource = true,
                Scenario::Interrupt => interrupt = true,
            }
            let (baseline, candidate) = &mut timings[usize::from(pair.fresh_root)];
            baseline.push(pair.baseline_ms);
            candidate.push(pair.candidate_ms);
        }
        if fresh_samples < 2 || !(multi && failure && dynamic && resource && interrupt) {
            return false;
        }
        timings.iter_mut().all(|(baseline, candidate)| {
            if baseline.is_empty() {
                return true;
            }
            let p95 = (baseline.len() * 95).div_ceil(100) - 1;
            let (_, baseline, _) = baseline.select_nth_unstable(p95);
            let (_, candidate, _) = candidate.select_nth_unstable(p95);
            u128::from(*candidate) * 100 <= u128::from(*baseline) * 110
        })
    }
}

fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

// A comparison record is a deployment input, never fetched from a package or
// interpreted as executable configuration. A missing record leaves legacy selected.
pub(super) fn candidates(
    api: &str,
    target: LogTarget<'_>,
    formats: &[&str],
) -> Result<Vec<Qualification>> {
    if env::var_os(OLD_EVIDENCE).is_some() {
        bail!(
            "{OLD_EVIDENCE} is obsolete; unset it and use {EVIDENCE} with version 2 comparison records"
        );
    }
    load(api, target, formats)
}

pub(super) fn select(
    mut candidates: Vec<Qualification>,
    policy: IsolationPolicy,
    explicit: Option<BackendChoice>,
    legacy_vm: Option<&str>,
) -> Result<Option<Qualification>> {
    let legacy_has_vm = matches!(legacy_vm, Some("kvm" | "qemu"));
    let requires_vm = policy != IsolationPolicy::Any || legacy_has_vm;
    let backend = explicit.unwrap_or(if requires_vm {
        BackendChoice::Kvm
    } else {
        BackendChoice::Podman
    });
    ensure!(
        !(requires_vm && backend == BackendChoice::Podman),
        "this target requires a VM; select --backend kvm"
    );
    let selected = candidates
        .iter()
        .position(|candidate| candidate.backend == backend)
        .map(|index| candidates.swap_remove(index));
    if selected.is_none() && policy != IsolationPolicy::Any && !legacy_has_vm {
        bail!(
            "this target requires KVM, but the KVM profile has no current qualifying replay evidence; update {EVIDENCE} for this executable and KVM profile"
        );
    }
    if selected.is_none() && explicit.is_some() {
        bail!(
            "this backend has no current qualifying replay evidence; update {EVIDENCE} for this executable and backend profile, or omit --backend to allow automatic selection"
        );
    }
    Ok(selected)
}

fn load(api: &str, target: LogTarget<'_>, formats: &[&str]) -> Result<Vec<Qualification>> {
    let Some(path) = env::var_os(EVIDENCE) else {
        return Ok(Vec::new());
    };
    let file = File::from(
        open(
            Path::new(&path),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .context("open local native comparison records")?,
    );
    let meta = file.metadata()?;
    let uid = rustix::process::geteuid().as_raw();
    ensure!(
        meta.is_file() && meta.mode() & 0o022 == 0 && (meta.uid() == 0 || meta.uid() == uid),
        "local native comparison records must be a regular file writable only by the owner"
    );
    ensure!(
        meta.len() <= LIMIT,
        "local native comparison records exceed the size limit"
    );
    let mut data = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut data)?;
    ensure!(
        data.len() as u64 <= LIMIT,
        "local native comparison records exceed the size limit"
    );
    let report: Report =
        serde_json::from_slice(&data).context("decode local native comparison records")?;
    ensure!(
        report.version == 2,
        "unsupported local native comparison record version"
    );
    let mut records = report
        .combinations
        .into_iter()
        .filter(|record| record.matches(api, target, formats))
        .peekable();
    if records.peek().is_none() {
        return Ok(Vec::new());
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut executable = File::open("/proc/self/exe")?;
    let mut hash = Sha256::new();
    let mut buffer = [0_u8; 8 * 1024];
    loop {
        let size = executable.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        hash.update(&buffer[..size]);
    }
    let candidate = hex::encode(hash.finalize());
    let mut candidates: Vec<Qualification> = Vec::new();
    for record in records.filter(|record| record.qualifies(&candidate, now)) {
        ensure!(
            !candidates.iter().any(|candidate| {
                candidate.backend == record.backend && candidate.format == record.format.as_str()
            }),
            "ambiguous native {} qualification for the target",
            record.format.as_str()
        );
        candidates.push(record.into_qualification()?);
    }
    Ok(candidates)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> Combination {
        Combination {
            api: "https://obs.example".into(),
            project: "Base:OS".into(),
            repository: "standard".into(),
            package: Some("patch".into()),
            architecture: "x86_64".into(),
            format: Format::Apk,
            backend: BackendChoice::Podman,
            profile: format!("podman:{}", "1".repeat(64)),
            candidate: "2".repeat(64),
            baseline: "3".repeat(64),
            expires_unix_seconds: 2,
            pairs: (0..30)
                .map(|replay| Pair {
                    replay: format!("{replay:064x}"),
                    scenario: match replay {
                        2 => Scenario::MultiSubpackage,
                        3 => Scenario::Failure,
                        4 => Scenario::DynamicDependencies,
                        5 => Scenario::ResourceLimit,
                        6 => Scenario::Interrupt,
                        _ => Scenario::Sample,
                    },
                    fresh_root: replay < 2,
                    outcome_matches: true,
                    baseline_ms: 100,
                    candidate_ms: 110,
                    matching_inputs_and_limits: true,
                    unexplained_differences: 0,
                    installed: !matches!(replay, 3 | 5 | 6),
                    isolation_passed: true,
                    publication_passed: true,
                })
                .collect(),
        }
    }

    #[test]
    fn enforces_parity_sample_count_and_p95_boundaries() {
        let mut record = record();
        let check = |record: &Combination| record.qualifies(&"2".repeat(64), 1);
        let last = record.pairs.pop().unwrap();
        assert!(!check(&record), "29 comparisons cannot activate a profile");
        record.pairs.push(last);
        assert!(check(&record), "exactly 10% p95 degradation is permitted");
        record.pairs[2].candidate_ms = 111;
        record.pairs[3].candidate_ms = 111;
        assert!(
            !check(&record),
            "a p95 regression over 10% vetoes activation"
        );
        record.pairs[2].candidate_ms = 110;
        record.pairs[3].candidate_ms = 110;
        assert!(!record.qualifies(&"2".repeat(64), 2), "evidence expires");
        assert!(
            !record.qualifies(&"4".repeat(64), 1),
            "different executable"
        );
        record.pairs[1].isolation_passed = false;
        assert!(!check(&record), "one isolation failure vetoes activation");
        record.pairs[1].isolation_passed = true;
        record.pairs[1].replay = record.pairs[0].replay.clone();
        assert!(!check(&record), "duplicate sample IDs cannot qualify");
    }

    #[test]
    fn warm_replays_cannot_hide_a_cold_p95_regression() {
        let mut record = record();
        // One outlier among 30 replays would be below the cutoff if pooled.
        record.pairs[0].candidate_ms = 111;
        assert!(!record.qualifies(&record.candidate, 1));

        // The same applies to a small warm group among mostly fresh roots.
        record.pairs[0].candidate_ms = 110;
        for pair in &mut record.pairs[..28] {
            pair.fresh_root = true;
        }
        record.pairs[29].candidate_ms = 111;
        assert!(!record.qualifies(&record.candidate, 1));
    }

    #[test]
    fn requires_fresh_samples_and_matching_outcomes_in_each_scenario() {
        let original = record();
        let check = |record: &Combination| record.qualifies(&original.candidate, 1);
        assert!(check(&original));
        for index in 2..=6 {
            let mut missing = record();
            missing.pairs[index].scenario = Scenario::Sample;
            missing.pairs[index].installed = true;
            assert!(!check(&missing), "scenario {index} is required");
        }
        let mut changed = record();
        changed.pairs[1].fresh_root = false;
        assert!(!check(&changed));
        changed.pairs[1].fresh_root = true;
        changed.pairs[2].installed = false;
        assert!(!check(&changed));
        changed.pairs[2].installed = true;
        changed.pairs[3].outcome_matches = false;
        assert!(!check(&changed));
        changed.pairs[3].outcome_matches = true;
        changed.profile = format!("kvm:{}", "1".repeat(64));
        assert!(!check(&changed));
    }

    #[test]
    fn repository_qualification_and_revocation_follow_the_record_scope() -> Result<()> {
        let target = LogTarget {
            project: "Base:OS",
            repository: "standard",
            arch: "x86_64",
            package: "different",
        };
        let api = "https://obs.example";
        let cache = tempfile::tempdir()?;
        let scoped = record();
        assert!(!scoped.matches(api, target, &["apk"]));
        let mut value = serde_json::to_value(&scoped)?;
        value.as_object_mut().unwrap().remove("package");
        let unscoped: Combination = serde_json::from_value(value)?;
        assert!(unscoped.matches(api, target, &["arch", "apk"]));
        assert!(!unscoped.matches(api, target, &["arch"]));

        let original = unscoped.into_qualification()?;
        assert_eq!(original.revocation_reason(cache.path())?, None);
        original.revoke(cache.path(), "isolation failed")?;
        let mut same = record();
        same.package = None;
        same.pairs.reverse();
        assert_eq!(
            same.into_qualification()?
                .revocation_reason(cache.path())?
                .as_deref(),
            Some("isolation failed")
        );
        assert_eq!(
            scoped
                .into_qualification()?
                .revocation_reason(cache.path())?,
            None
        );

        let mut updated = record();
        updated.package = None;
        updated.expires_unix_seconds += 1;
        assert_eq!(
            updated
                .into_qualification()?
                .revocation_reason(cache.path())?,
            None,
            "updated evidence does not inherit the old revocation"
        );
        Ok(())
    }

    #[test]
    fn authoritative_policy_never_selects_an_inadequate_backend() -> Result<()> {
        let podman = || Qualification {
            backend: BackendChoice::Podman,
            profile: "podman".into(),
            format: "rpm".into(),
            revocation_key: String::new(),
        };
        let kvm = || Qualification {
            backend: BackendChoice::Kvm,
            profile: "kvm".into(),
            format: "rpm".into(),
            revocation_key: String::new(),
        };
        let both = || vec![podman(), kvm()];
        assert_eq!(
            select(both(), IsolationPolicy::Any, None, None)?
                .unwrap()
                .backend,
            BackendChoice::Podman
        );
        assert_eq!(
            select(both(), IsolationPolicy::Vm, None, None)?
                .unwrap()
                .backend,
            BackendChoice::Kvm
        );
        assert_eq!(
            select(both(), IsolationPolicy::Kvm, None, None)?
                .unwrap()
                .backend,
            BackendChoice::Kvm
        );
        assert_eq!(
            select(both(), IsolationPolicy::Any, Some(BackendChoice::Kvm), None)?
                .unwrap()
                .backend,
            BackendChoice::Kvm
        );
        assert!(
            select(
                both(),
                IsolationPolicy::Vm,
                Some(BackendChoice::Podman),
                None
            )
            .is_err()
        );
        assert!(select(vec![podman()], IsolationPolicy::Vm, None, None).is_err());
        assert!(select(vec![podman()], IsolationPolicy::Vm, None, Some("kvm"))?.is_none());
        assert!(
            select(
                vec![podman()],
                IsolationPolicy::Vm,
                Some(BackendChoice::Kvm),
                None
            )
            .is_err()
        );
        Ok(())
    }
}
