//! Replay redacted RFC-0006 §6.1 evidence. This is not runtime attestation.

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{self, Seek},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::Value;

#[path = "native_pod/kind.rs"]
mod kind;
#[path = "native_pod/lifecycle.rs"]
mod lifecycle;
#[path = "native_pod/limits.rs"]
mod limits;
#[path = "native_pod/rpm.rs"]
mod rpm;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Runtime {
    Kind,
    Userns,
    Kata,
}

impl Runtime {
    const ALL: [Self; 3] = [Self::Kind, Self::Userns, Self::Kata];

    fn name(self) -> &'static str {
        match self {
            Self::Kind => "kind",
            Self::Userns => "userns",
            Self::Kata => "kata",
        }
    }

    fn cases(self) -> &'static [&'static str] {
        match self {
            Self::Kind => &[
                "admission",
                "start_gate",
                "cancel",
                "evict",
                "restart",
                "commit",
            ],
            Self::Userns | Self::Kata => &[
                "hard_limit",
                "unaligned",
                "roles",
                "cancel",
                "evict",
                "disconnect",
                "capability_withdrawal",
                "rpm_caps",
            ],
        }
    }

    fn components(self) -> &'static [&'static str] {
        match self {
            Self::Kind => &["api", "worker", "policy", "tools"],
            Self::Userns => &[
                "api", "worker", "kernel", "csi", "runtime", "image", "policy", "tools",
            ],
            Self::Kata => &[
                "api", "worker", "kernel", "csi", "runtime", "image", "policy", "tools", "guest",
                "qemu",
            ],
        }
    }

    fn check(self, case: &str, lock: &Lock, observation: Value) -> Result<()> {
        match (self, case) {
            (Self::Kind, _) => kind::check(case, lock, observation),
            (_, "hard_limit" | "unaligned") => limits::check(case, lock, observation),
            (_, "rpm_caps") => rpm::check(case, lock, observation),
            _ => lifecycle::check(case, lock, observation),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Lock {
    schema: u32,
    run_id: String,
    runtime: Runtime,
    profile: String,
    fixture_sha256: String,
    rpm_sha256: Option<String>,
    image: String,
    worker_profile: Option<String>,
    worker_image: Option<String>,
    rpm_inspector_profile: Option<String>,
    rpm_inspector_image: Option<String>,
    versions: BTreeMap<String, String>,
    node_uid: String,
    boot_id: String,
    geometry: BTreeMap<u64, Geometry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Geometry {
    length: u64,
    free_blocks: u64,
    inodes: u64,
    journal_blocks: u64,
}

impl Lock {
    fn validate(&self, runtime: Runtime) -> Result<()> {
        ensure!(
            self.schema == 1 && self.runtime == runtime,
            "wrong lock schema or runtime"
        );
        ensure!(leaf(&self.run_id), "invalid run ID");
        ensure!(
            uuid(&self.node_uid) && uuid(&self.boot_id),
            "lock needs the exact Node UID and boot ID"
        );
        sha256(&self.fixture_sha256).context("fixture digest")?;
        profile_digest(&self.profile)?;
        image_digest(&self.image)?;
        for component in runtime.components() {
            ensure!(
                self.versions.contains_key(*component),
                "no lock pin for {component}"
            );
        }
        for (component, digest) in &self.versions {
            ensure!(leaf(component), "invalid inventory component");
            sha256(digest).with_context(|| format!("invalid pin for {component}"))?;
        }
        if runtime == Runtime::Kind {
            ensure!(
                self.geometry.is_empty()
                    && self.rpm_sha256.is_none()
                    && self.worker_profile.is_none()
                    && self.worker_image.is_none()
                    && self.rpm_inspector_profile.is_none()
                    && self.rpm_inspector_image.is_none(),
                "Kind cannot certify real geometry or RPMs"
            );
        } else {
            sha256(
                self.rpm_sha256
                    .as_deref()
                    .context("no pre-run RPM digest")?,
            )?;
            let worker = self
                .worker_profile
                .as_deref()
                .context("no worker profile pin")?;
            let inspector = self
                .rpm_inspector_profile
                .as_deref()
                .context("no RPM inspector profile pin")?;
            profile_digest(worker)?;
            profile_digest(inspector)?;
            ensure!(
                worker != self.profile && inspector != self.profile && inspector != worker,
                "worker, pressure and install inspector profiles must be separate"
            );
            image_digest(
                self.worker_image
                    .as_deref()
                    .context("no worker image pin")?,
            )?;
            image_digest(
                self.rpm_inspector_image
                    .as_deref()
                    .context("no RPM inspector image pin")?,
            )?;
            for grant in [1 << 30, 2 << 30] {
                ensure!(
                    self.geometry.contains_key(&grant),
                    "no calibration for {grant}"
                );
            }
            for (&grant, g) in &self.geometry {
                ensure!(
                    grant > 0
                        && grant.is_multiple_of(4096)
                        && g.length > grant
                        && g.length.is_multiple_of(4096)
                        && g.free_blocks > 0
                        && g.free_blocks <= grant / 4096
                        && g.inodes > 0
                        && g.journal_blocks > 0,
                    "invalid calibrated geometry for {grant}"
                );
            }
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    lock_sha256: String,
    case: String,
    proofs: Vec<Proof>,
    observation: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    source: String,
    file: String,
    sha256: String,
}

fn proof_sources(runtime: Runtime, case: &str) -> &'static [&'static str] {
    match (runtime, case) {
        (Runtime::Kind, "admission") => &["api", "broker"],
        (Runtime::Kind, "start_gate") => &["api", "broker", "worker"],
        (Runtime::Kind, "commit") => &["api", "worker", "gateway", "storage"],
        (Runtime::Kind, _) => &["api", "worker", "gateway"],
        (_, "hard_limit") => &["api", "broker", "host", "workload"],
        (_, "unaligned") => &["broker", "host"],
        (_, "roles") => &["api", "broker", "host", "workload"],
        (_, "rpm_caps") => &["api", "host", "worker", "workload", "gateway"],
        _ => &["api", "broker", "host", "worker", "gateway"],
    }
}

fn leaf(value: &str) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                lower_hex(b)
            }
        })
}

fn lower_hex(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

fn profile_digest(pin: &str) -> Result<()> {
    sha256(pin.strip_prefix("sha256:").context("unversioned profile")?)
}

fn image_digest(pin: &str) -> Result<()> {
    let (image, digest) = pin.split_once("@sha256:").context("unpinned image")?;
    ensure!(
        !image.is_empty() && !image.contains(char::is_whitespace),
        "invalid image name"
    );
    sha256(digest).context("image digest")
}

pub(crate) fn sha256(value: &str) -> Result<()> {
    ensure!(
        value.len() == 64 && value.bytes().all(lower_hex),
        "invalid SHA-256"
    );
    Ok(())
}

fn regular(path: &Path, root: &Path) -> Result<fs::File> {
    ensure!(
        path.canonicalize()
            .with_context(|| format!("missing {}", path.display()))?
            == path
            && path.starts_with(root),
        "unexpected symlink or path outside evidence root: {}",
        path.display()
    );
    let metadata = path.symlink_metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() != 0,
        "empty or non-regular file: {}",
        path.display()
    );
    Ok(fs::File::open(path)?)
}

fn json<T: DeserializeOwned>(path: &Path, root: &Path) -> Result<T> {
    serde_json::from_reader(regular(path, root)?)
        .with_context(|| format!("invalid JSON in {}", path.display()))
}

fn hash(path: &Path, root: &Path) -> Result<String> {
    hash_file(regular(path, root)?, path)
}

fn hash_file(file: fs::File, path: &Path) -> Result<String> {
    let output = Command::new("sha256sum")
        .stdin(Stdio::from(file))
        .output()
        .context("start sha256sum")?;
    ensure!(
        output.status.success(),
        "sha256sum failed on {}",
        path.display()
    );
    let digest = std::str::from_utf8(&output.stdout)?
        .split_whitespace()
        .next()
        .context("empty sha256sum output")?;
    sha256(digest)?;
    Ok(digest.to_owned())
}

fn compare_digest(path: &Path, root: &Path, expected: &str) -> Result<()> {
    sha256(expected)?;
    ensure!(
        hash(path, root)? == expected,
        "digest differs: {}",
        path.display()
    );
    Ok(())
}

fn check_case(
    case_dir: &Path,
    root: &Path,
    case: &str,
    lock: &Lock,
    lock_digest: &str,
    seen: &mut BTreeSet<String>,
) -> Result<()> {
    let envelope: Envelope = json(&case_dir.join("sealed.json"), root)?;
    ensure!(
        envelope.case == case && envelope.lock_sha256 == lock_digest,
        "case is for a different group lock or label"
    );
    let mut paths = BTreeSet::new();
    let mut digests = BTreeSet::new();
    let mut sources = BTreeSet::new();
    for proof in &envelope.proofs {
        ensure!(
            leaf(&proof.file) && leaf(&proof.source),
            "invalid proof filename or source"
        );
        ensure!(
            paths.insert(&proof.file)
                && !seen.contains(&proof.sha256)
                && digests.insert(proof.sha256.clone()),
            "raw capture reused: {}",
            proof.file
        );
        compare_digest(&case_dir.join("raw").join(&proof.file), root, &proof.sha256)?;
        sources.insert(proof.source.as_str());
    }
    for source in proof_sources(lock.runtime, case) {
        ensure!(sources.contains(source), "missing {source} capture");
    }
    seen.extend(digests);
    if case == "rpm_caps" {
        let path = case_dir.join("artifact.rpm");
        let mut artifact = regular(&path, root)?;
        let expected = lock
            .rpm_sha256
            .as_deref()
            .context("no pre-run RPM digest")?;
        ensure!(
            hash_file(artifact.try_clone()?, &path)? == expected,
            "digest differs: {}",
            path.display()
        );
        artifact.rewind()?;
        rpm::check_artifact(artifact).with_context(|| format!("querying {}", path.display()))?;
    }
    lock.runtime.check(case, lock, envelope.observation)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Pass,
    Fail,
    NotRun,
}

impl Verdict {
    fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::NotRun => "NOT RUN",
        }
    }
}

fn present(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn check_group(
    root: &Path,
    runtime: Runtime,
    cohort: &mut Option<(String, String, String)>,
    seen: &mut BTreeSet<String>,
) -> Result<Verdict> {
    let group = root.join(runtime.name());
    if !present(&group)? {
        println!("  missing runtime bundle");
        return Ok(Verdict::NotRun);
    }
    ensure!(
        group.is_dir() && group.canonicalize()? == group,
        "invalid runtime bundle"
    );
    let expected = group.join("expected.json");
    let lock: Lock = json(&expected, root)?;
    lock.validate(runtime)?;
    let pin = io::read_to_string(regular(&group.join("expected.sha256"), root)?)?;
    let pin = pin.trim();
    compare_digest(&expected, root, pin)?;
    println!("  run={} profile={} lock={pin}", lock.run_id, lock.profile);
    if let Some(worker) = &lock.worker_profile {
        println!("  native worker profile={worker}");
    }
    if let Some(inspector) = &lock.rpm_inspector_profile {
        println!("  RPM install inspector profile={inspector}");
    }
    if runtime != Runtime::Kind {
        let rpm = lock
            .rpm_sha256
            .as_deref()
            .context("no pre-run RPM digest")?;
        if let Some((run_id, fixture, rpm_sha256)) = cohort {
            ensure!(
                *run_id == lock.run_id && *fixture == lock.fixture_sha256 && rpm_sha256 == rpm,
                "real runtime bundles must use the same run ID, fixture and expected RPM digest"
            );
        } else {
            *cohort = Some((
                lock.run_id.clone(),
                lock.fixture_sha256.clone(),
                rpm.to_owned(),
            ));
        }
    }
    let cases = group.join("cases");
    if !present(&cases)? {
        println!("  missing all case captures");
        return Ok(Verdict::NotRun);
    }
    ensure!(
        cases.is_dir() && cases.canonicalize()? == cases,
        "invalid cases directory"
    );
    let mut attempted = BTreeSet::new();
    for entry in fs::read_dir(&cases)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().context("non-UTF-8 case name")?;
        ensure!(runtime.cases().contains(&name), "unknown case: {name}");
        attempted.insert(name.to_owned());
    }
    if !attempted.is_empty() {
        for (component, digest) in &lock.versions {
            compare_digest(
                &group.join("inventory").join(format!("{component}.txt")),
                root,
                digest,
            )
            .with_context(|| format!("inventory: {component}"))?;
        }
    }
    let (mut failed, mut missing) = (false, false);
    for case in runtime.cases() {
        if !attempted.contains(*case) {
            println!("  {case}: NOT RUN (no case captures)");
            missing = true;
        } else if let Err(error) = check_case(&cases.join(case), root, case, &lock, pin, seen) {
            println!("  {case}: FAIL ({error:#})");
            failed = true;
        } else {
            println!("  {case}: PASS (projection and raw capture digests)");
        }
    }
    Ok(if failed {
        Verdict::Fail
    } else if missing {
        Verdict::NotRun
    } else {
        Verdict::Pass
    })
}

#[test]
#[ignore = "set OBSR_QA_NATIVE_POD_EVIDENCE to an authorized bundle directory"]
fn replay_native_pod() -> Result<()> {
    let root =
        PathBuf::from(env::var_os("OBSR_QA_NATIVE_POD_EVIDENCE").context("no evidence directory")?)
            .canonicalize()?;
    ensure!(root.is_dir(), "evidence root must be a directory");
    let mut failed = false;
    let mut cohort = None;
    let mut seen = BTreeSet::new();
    for runtime in Runtime::ALL {
        println!("{}:", runtime.name());
        let verdict = check_group(&root, runtime, &mut cohort, &mut seen).unwrap_or_else(|error| {
            println!("  {error:#}");
            Verdict::Fail
        });
        println!("{} = {}", runtime.name(), verdict.label());
        failed |= verdict == Verdict::Fail;
    }
    println!(
        "Kind does not establish a real volume limit. Review redacted raw evidence before qualifying a runtime."
    );
    ensure!(!failed, "one or more attempted groups failed verification");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn put(path: &Path, value: &Value) -> Result<()> {
        fs::write(path, serde_json::to_vec(value)?)?;
        Ok(())
    }

    fn group(root: &Path) -> Result<PathBuf> {
        let group = root.join("kind");
        fs::create_dir_all(group.join("inventory"))?;
        let mut versions = BTreeMap::new();
        for component in Runtime::Kind.components() {
            let version = group.join("inventory").join(format!("{component}.txt"));
            fs::write(&version, format!("{component}: test build\n"))?;
            versions.insert(*component, hash(&version, root)?);
        }
        let expected = group.join("expected.json");
        put(
            &expected,
            &json!({
                "schema": 1, "run_id": "test", "runtime": "kind",
                "profile": format!("sha256:{}", "a".repeat(64)),
                "fixture_sha256": "b".repeat(64),
                "image": format!("example.test/probe@sha256:{}", "c".repeat(64)),
                "node_uid": "12345678-1234-1234-1234-123456789abc",
                "boot_id": "12345678-1234-1234-1234-123456789abd",
                "versions": versions,
                "geometry": {}
            }),
        )?;
        fs::write(group.join("expected.sha256"), hash(&expected, root)?)?;
        Ok(group)
    }

    #[test]
    fn missing_run_is_not_a_pass_and_started_but_incomplete_is_not_missing() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let group = group(&root)?;
        let check = || check_group(&root, Runtime::Kind, &mut None, &mut BTreeSet::new());
        assert_eq!(check()?, Verdict::NotRun);
        fs::create_dir_all(group.join("cases/admission"))?;
        assert_eq!(check()?, Verdict::Fail);
        Ok(())
    }

    #[test]
    fn lock_changes_and_reused_raw_capture_are_rejected() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let group = group(&root)?;
        let expected = group.join("expected.json");
        let pin = hash(&expected, &root)?;
        let lock: Lock = json(&expected, &root)?;
        let dir = group.join("cases/admission");
        fs::create_dir_all(dir.join("raw"))?;
        let proof = dir.join("raw/original");
        fs::write(&proof, b"this capture is specific to a different case")?;
        let digest = hash(&proof, &root)?;
        put(
            &dir.join("sealed.json"),
            &json!({
                "case": "admission", "lock_sha256": pin, "observation": {},
                "proofs": [{"source":"api", "file":"original", "sha256":digest}]
            }),
        )?;
        let mut seen = BTreeSet::from([digest]);
        assert!(
            check_case(&dir, &root, "admission", &lock, &pin, &mut seen)
                .unwrap_err()
                .to_string()
                .contains("reused")
        );
        assert!(
            check_case(&dir, &root, "admission", &lock, &"0".repeat(64), &mut seen)
                .unwrap_err()
                .to_string()
                .contains("different group lock")
        );
        fs::write(proof, b"new capture swapped into old sealed case")?;
        assert!(
            check_case(&dir, &root, "admission", &lock, &pin, &mut BTreeSet::new())
                .unwrap_err()
                .to_string()
                .contains("digest differs")
        );
        Ok(())
    }
}
