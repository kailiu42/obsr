use std::collections::HashSet;
use std::env;
use std::fs::File;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail, ensure};
use obsr_model::types::IsolationPolicy;
use obsr_osc_core::remote::build::LogTarget;
use rustix::fs::{Mode, OFlags, open};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use super::BackendChoice;

const LIMIT: u64 = 4 * 1024 * 1024;
const EVIDENCE: &str = "OBSR_OSC_LOCAL_RPM_COMPARISONS";

#[derive(Debug)]
pub(super) struct Qualification {
    pub(super) backend: BackendChoice,
    pub(super) profile: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    version: u32,
    combinations: Vec<Combination>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Combination {
    api: String,
    project: String,
    repository: String,
    package: String,
    architecture: String,
    format: String,
    backend: BackendChoice,
    profile: String,
    candidate: String,
    baseline: String,
    expires_unix_seconds: u64,
    pairs: Vec<Pair>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    replay: String,
    baseline_ms: u64,
    candidate_ms: u64,
    matching_inputs_and_limits: bool,
    unexplained_differences: u32,
    installed: bool,
    isolation_passed: bool,
    publication_passed: bool,
}

impl Combination {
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
        let mut old = Vec::with_capacity(self.pairs.len());
        let mut new = Vec::with_capacity(self.pairs.len());
        for pair in &self.pairs {
            if !is_digest(&pair.replay)
                || !ids.insert(&pair.replay)
                || pair.baseline_ms == 0
                || pair.candidate_ms == 0
                || !pair.matching_inputs_and_limits
                || pair.unexplained_differences != 0
                || !pair.installed
                || !pair.isolation_passed
                || !pair.publication_passed
            {
                return false;
            }
            old.push(pair.baseline_ms);
            new.push(pair.candidate_ms);
        }
        let p95 = (old.len() * 95).div_ceil(100) - 1;
        let (_, old, _) = old.select_nth_unstable(p95);
        let (_, new, _) = new.select_nth_unstable(p95);
        u128::from(*new) * 100 <= u128::from(*old) * 110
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
    explicit: Option<BackendChoice>,
) -> Result<Vec<Qualification>> {
    let qualified = load(api, target)?;
    if explicit.is_some_and(|backend| !qualified.iter().any(|q| q.backend == backend)) {
        bail!(
            "this RPM backend has no current qualifying replay evidence; update {EVIDENCE} for this executable and backend profile, or omit --backend to allow automatic selection"
        );
    }
    Ok(qualified)
}

pub(super) fn select(
    mut candidates: Vec<Qualification>,
    policy: IsolationPolicy,
    explicit: Option<BackendChoice>,
    legacy_vm: Option<&str>,
) -> Result<Option<Qualification>> {
    let requires_vm = policy != IsolationPolicy::Any || matches!(legacy_vm, Some("kvm" | "qemu"));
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
    if selected.is_none() && requires_vm {
        bail!(
            "this target requires KVM, but the KVM profile has no current qualifying replay evidence; update {EVIDENCE} for this executable and KVM profile"
        );
    }
    Ok(selected)
}

fn load(api: &str, target: LogTarget<'_>) -> Result<Vec<Qualification>> {
    let Some(path) = env::var_os(EVIDENCE) else {
        return Ok(Vec::new());
    };
    let file = File::from(
        open(
            std::path::Path::new(&path),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .context("open local RPM comparison records")?,
    );
    let meta = file.metadata()?;
    let uid = rustix::process::geteuid().as_raw();
    ensure!(
        meta.is_file() && meta.mode() & 0o022 == 0 && (meta.uid() == 0 || meta.uid() == uid),
        "local RPM comparison records must be a regular file writable only by the owner"
    );
    ensure!(
        meta.len() <= LIMIT,
        "local RPM comparison records exceed the size limit"
    );
    let mut data = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut data)?;
    ensure!(
        data.len() as u64 <= LIMIT,
        "local RPM comparison records exceed the size limit"
    );
    let report: Report =
        serde_json::from_slice(&data).context("decode local RPM comparison records")?;
    ensure!(
        report.version == 1,
        "unsupported local RPM comparison record version"
    );
    let records = report.combinations.into_iter().filter(|record| {
        record.api == api
            && record.project == target.project
            && record.repository == target.repository
            && record.package == target.package
            && record.architecture == target.arch
            && record.format == "rpm"
    });
    let records: Vec<_> = records.collect();
    if records.is_empty() {
        return Ok(Vec::new());
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut executable = File::open("/proc/self/exe")?;
    let mut hash = Sha256::new();
    let mut buffer = [0_u8; 32 * 1024];
    loop {
        let size = executable.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        hash.update(&buffer[..size]);
    }
    let candidate = hex::encode(hash.finalize());
    let mut candidates: Vec<Qualification> = Vec::new();
    for record in records
        .into_iter()
        .filter(|record| record.qualifies(&candidate, now))
    {
        ensure!(
            !candidates
                .iter()
                .any(|candidate| candidate.backend == record.backend),
            "ambiguous native RPM qualification for the target"
        );
        candidates.push(Qualification {
            backend: record.backend,
            profile: record.profile,
        });
    }
    Ok(candidates)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_parity_sample_count_and_p95_boundaries() {
        let mut record = Combination {
            api: "https://obs.example".into(),
            project: "Base:OS".into(),
            repository: "standard".into(),
            package: "patch".into(),
            architecture: "x86_64".into(),
            format: "rpm".into(),
            backend: BackendChoice::Podman,
            profile: format!("podman:{}", "1".repeat(64)),
            candidate: "2".repeat(64),
            baseline: "3".repeat(64),
            expires_unix_seconds: 2,
            pairs: (0..30)
                .map(|replay| Pair {
                    replay: format!("{replay:064x}"),
                    baseline_ms: 100,
                    candidate_ms: 110,
                    matching_inputs_and_limits: true,
                    unexplained_differences: 0,
                    installed: true,
                    isolation_passed: true,
                    publication_passed: true,
                })
                .collect(),
        };
        let check = |record: &Combination| record.qualifies(&"2".repeat(64), 1);
        let last = record.pairs.pop().unwrap();
        assert!(!check(&record), "29 comparisons cannot activate a profile");
        record.pairs.push(last);
        assert!(check(&record), "exactly 10% p95 degradation is permitted");
        record.pairs[0].candidate_ms = 111;
        record.pairs[1].candidate_ms = 111;
        assert!(
            !check(&record),
            "a p95 regression over 10% vetoes activation"
        );
        record.pairs[0].candidate_ms = 110;
        record.pairs[1].candidate_ms = 110;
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
    fn authoritative_policy_constrains_backend_without_falling_back() -> Result<()> {
        let podman = || Qualification {
            backend: BackendChoice::Podman,
            profile: "podman".into(),
        };
        let kvm = || Qualification {
            backend: BackendChoice::Kvm,
            profile: "kvm".into(),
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
        Ok(())
    }
}
