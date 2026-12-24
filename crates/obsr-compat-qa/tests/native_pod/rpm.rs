//! Checks the returned RPM header and projected offline build, install, and exec captures.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    process::{Command, Stdio},
};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value;

use super::{Lock, Runtime, leaf, lower_hex, sha256, uuid};

const CAP_CHOWN: u64 = 1;
const XATTR_V2: &str = "0100000201000000000000000000000000000000";
const PACKAGE: &str = "obsr-native-pod-caps-1-1.x86_64";

/// Query the returned RPM's declarations without installing or executing it.
pub(super) fn check_artifact(artifact: File) -> Result<()> {
    let output = Command::new("rpm")
        .env("LC_ALL", "C")
        .args([
            "-qp",
            "--noplugins",
            "--nomanifest",
            "--queryformat",
            // Quoting prevents a pathname with tabs or newlines from forging rows.
            r"[%{FILENAMES:shescape}\t%{FILECAPS:shescape}\n]",
            "--",
            "-",
        ])
        .stdin(Stdio::from(artifact))
        .output()
        .context("start rpm package query")?;
    ensure!(
        output.status.success(),
        "rpm package query failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    check_filecaps(&output.stdout)
}

fn check_filecaps(stdout: &[u8]) -> Result<()> {
    let mut capped = false;
    let mut control = false;
    for row in std::str::from_utf8(stdout)
        .context("non-UTF-8 RPM file-capability output")?
        .lines()
    {
        let (path, caps) = row
            .split_once('\t')
            .context("malformed RPM file-capability row")?;
        let (seen, expected) = match path {
            "'/usr/bin/obsr-native-pod-capped'" => (&mut capped, "'cap_chown=ep'"),
            "'/usr/bin/obsr-native-pod-control'" => (&mut control, "''"),
            _ => bail!("unexpected RPM file path {path:?}"),
        };
        ensure!(!*seen, "duplicate RPM file path {path}");
        ensure!(caps == expected, "{path}: expected {expected}, got {caps}");
        *seen = true;
    }
    ensure!(
        capped && control,
        "RPM must contain both capped and control files"
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
enum Role {
    D,
    I,
    A,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Mount {
    path: String,
    fs_type: String,
    read_only: bool,
    lv_uuid: String,
    fs_uuid: String,
    mount_id: u64,
    device: [u32; 2],
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    run_id: String,
    namespace: String,
    runtime_class: String,
    node_uid: String,
    boot_id: String,
    profile: String,
    image: String,
    job_uid: String,
    pod_uid: String,
    pod_owner_job_uid: String,
    reservation_id: String,
    started_ms: u64,
    finished_ms: u64,
    mounts: BTreeMap<Role, Mount>,
}

impl Job {
    fn check(&self, lock: &Lock, phase: &str) -> Result<()> {
        let runtime_class = match lock.runtime {
            Runtime::Kata => "obsr-scratch-kata",
            Runtime::Userns => "obsr-scratch-userns",
            Runtime::Kind => bail!("RPM case requires real scratch"),
        };
        ensure!(
            self.run_id == lock.run_id
                && leaf(&self.namespace)
                && self.runtime_class == runtime_class
                && self.node_uid == lock.node_uid
                && self.boot_id == lock.boot_id
                && uuid(&self.job_uid)
                && uuid(&self.pod_uid)
                && self.job_uid != self.pod_uid
                && self.pod_owner_job_uid == self.job_uid
                && self.reservation_id.len() == 32
                && self.reservation_id.bytes().all(lower_hex)
                && self.started_ms > 0
                && self.started_ms < self.finished_ms,
            "{phase}: unexpected API workload identity, reservation, or execution window"
        );
        let mut lv_uuids = BTreeSet::new();
        let mut fs_uuids = BTreeSet::new();
        let mut mount_ids = BTreeSet::new();
        let mut devices = BTreeSet::new();
        for (role, path, read_only) in [
            (Role::D, "/work", false),
            (Role::I, "/input", true),
            (Role::A, "/output", false),
        ] {
            let mount = self
                .mounts
                .get(&role)
                .with_context(|| format!("{phase}: missing {role:?}"))?;
            ensure!(
                mount.path == path
                    && mount.fs_type == "ext4"
                    && mount.read_only == read_only
                    && leaf(&mount.lv_uuid)
                    && uuid(&mount.fs_uuid)
                    && mount.mount_id != 0
                    && mount.device != [0, 0]
                    && lv_uuids.insert(&mount.lv_uuid)
                    && fs_uuids.insert(&mount.fs_uuid)
                    && mount_ids.insert(mount.mount_id)
                    && devices.insert(mount.device),
                "{phase}: wrong {role:?} mount or reused scratch identity"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Returned {
    rpm_sha256: String,
    build_job_uid: String,
    build_pod_uid: String,
    retrieved_ms: u64,
}

fn check_jobs(
    lock: &Lock,
    build: &Job,
    install: &Job,
    returned: &Returned,
    rpm: &str,
) -> Result<()> {
    build.check(lock, "native build")?;
    install.check(lock, "trusted install")?;
    ensure!(
        Some(build.profile.as_str()) == lock.worker_profile.as_deref()
            && Some(build.image.as_str()) == lock.worker_image.as_deref(),
        "native build differs from the worker profile or image lock"
    );
    ensure!(
        Some(install.profile.as_str()) == lock.rpm_inspector_profile.as_deref()
            && Some(install.image.as_str()) == lock.rpm_inspector_image.as_deref()
            && install.profile != build.profile,
        "trusted install differs from the inspector profile or image lock"
    );
    ensure!(
        build.job_uid != install.job_uid
            && build.job_uid != install.pod_uid
            && build.pod_uid != install.job_uid
            && build.pod_uid != install.pod_uid
            && build.reservation_id != install.reservation_id
            && install.mounts.values().all(|new| build
                .mounts
                .values()
                .all(|old| { new.lv_uuid != old.lv_uuid && new.fs_uuid != old.fs_uuid })),
        "trusted install reused the build workload, reservation, or scratch volumes"
    );
    ensure!(
        returned.rpm_sha256 == rpm
            && returned.build_job_uid == build.job_uid
            && returned.build_pod_uid == build.pod_uid
            && build.finished_ms <= returned.retrieved_ms
            && returned.retrieved_ms <= install.started_ms,
        "returned RPM digest, native build identity, or retrieval order differs"
    );
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Build {
    offline: bool,
    exit_code: u8,
    spec_sha256: String,
    rpm_sha256: String,
}

impl Build {
    fn check(&self, spec: &str, rpm: &str, phase: &str) -> Result<()> {
        ensure!(
            self.offline && self.exit_code == 0,
            "{phase}: not a successful offline build"
        );
        ensure!(
            self.spec_sha256 == spec && self.rpm_sha256 == rpm,
            "{phase}: unexpected spec or output RPM digest"
        );
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Xattr {
    raw_hex: Option<String>,
    getcap: Option<String>,
}

impl Xattr {
    fn check(&self, root_id: u32) -> Result<()> {
        if root_id == 0 {
            ensure!(
                self.raw_hex.as_deref() == Some(XATTR_V2)
                    && self.getcap.as_deref() == Some("cap_chown=ep"),
                "unexpected revision-2 raw or decoded capability"
            );
        } else {
            let raw = format!(
                "0100000301000000000000000000000000000000{:08x}",
                root_id.swap_bytes()
            );
            let decoded = format!("cap_chown=ep [rootid={root_id}]");
            ensure!(
                self.raw_hex.as_deref() == Some(raw.as_str())
                    && self.getcap.as_deref() == Some(decoded.as_str()),
                "unexpected namespaced raw or decoded capability for root ID {root_id}"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstalledFile {
    sha256: String,
    mode: u16,
    uid: u32,
    gid: u32,
    xattr: Xattr,
}

impl InstalledFile {
    fn check(&self) -> Result<()> {
        sha256(&self.sha256)?;
        ensure!(
            self.mode == 0o755 && self.uid == 0 && self.gid == 0,
            "installed ELF must have mode 0755 and namespace-local root ownership"
        );
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Install {
    offline: bool,
    exit_code: u8,
    rpm_sha256: String,
    root_entries_before: u64,
    installed_nevra: String,
    observer_uid_map_root: u32,
    observer_xattr: Xattr,
    capped: InstalledFile,
    control: InstalledFile,
}

impl Install {
    fn check(&self, runtime: Runtime, rpm: &str) -> Result<()> {
        ensure!(
            self.offline
                && self.exit_code == 0
                && self.rpm_sha256 == rpm
                && self.root_entries_before == 0
                && self.installed_nevra == PACKAGE,
            "expected an offline install of the locked RPM into an empty root"
        );
        self.capped.check()?;
        self.control.check()?;
        ensure!(
            self.capped.sha256 == self.control.sha256,
            "installed ELF bytes differ"
        );
        ensure!(
            self.control.xattr.raw_hex.is_none() && self.control.xattr.getcap.is_none(),
            "uncapped control unexpectedly carries a capability"
        );
        self.capped.xattr.check(0)?;
        ensure!(
            (runtime == Runtime::Kata && self.observer_uid_map_root == 0)
                || (runtime == Runtime::Userns && self.observer_uid_map_root != 0),
            "unexpected namespace root mapping for {runtime:?}"
        );
        self.observer_xattr.check(self.observer_uid_map_root)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Status {
    uid: [u32; 4],
    gid: [u32; 4],
    groups: Vec<u32>,
    no_new_privs: u8,
    seccomp: u8,
    cap_inh: u64,
    cap_prm: u64,
    cap_eff: u64,
    cap_bnd: u64,
    cap_amb: u64,
}

impl Status {
    fn confined(&self) -> bool {
        self.uid[0] != 0
            && self.uid.iter().all(|id| *id == self.uid[0])
            && self.gid[0] != 0
            && self.gid.iter().all(|id| *id == self.gid[0])
            && self.groups.is_empty()
            && self.no_new_privs == 1
            && self.seccomp == 2
            && self.cap_inh == 0
            && self.cap_amb == 0
            && self.cap_bnd & CAP_CHOWN != 0
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Exec {
    exit_code: u8,
    elf_sha256: String,
    target_xattr: Xattr,
    before: Status,
    after: Status,
}

impl Exec {
    fn check(
        &self,
        target: &InstalledFile,
        before_prm: u64,
        after: u64,
        label: &str,
    ) -> Result<()> {
        ensure!(
            self.exit_code == 0
                && self.elf_sha256 == target.sha256
                && self.target_xattr.raw_hex == target.xattr.raw_hex
                && self.target_xattr.getcap == target.xattr.getcap,
            "{label}: could not execute the expected ELF and xattr"
        );
        ensure!(
            self.before.confined()
                && self.after.confined()
                && self.before.uid == self.after.uid
                && self.before.gid == self.after.gid
                && self.before.cap_bnd == self.after.cap_bnd,
            "{label}: identity, confinement or bounding set differs across exec"
        );
        ensure!(
            self.before.cap_prm == before_prm
                && self.before.cap_eff == 0
                && self.after.cap_prm == after
                && self.after.cap_eff == after
                && self.after.cap_prm & !self.before.cap_prm == 0,
            "{label}: unexpected permitted/effective capability transition"
        );
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    bootstrap: Build,
    build: Build,
    build_job: Job,
    install_job: Job,
    returned: Returned,
    install: Install,
    capped_existing_permitted: Exec,
    uncapped_existing_permitted: Exec,
    capped_empty_permitted: Exec,
}

/// Check that the returned RPM preserves the file capability without gaining permissions.
pub(super) fn check(case: &str, lock: &Lock, observation: Value) -> Result<()> {
    ensure!(case == "rpm_caps", "unknown RPM case {case}");
    ensure!(
        lock.runtime != Runtime::Kind,
        "RPM capabilities require a real runtime"
    );
    let rpm = lock
        .rpm_sha256
        .as_deref()
        .context("missing pre-run RPM digest")?;
    sha256(rpm)?;
    sha256(&lock.fixture_sha256)?;
    let observed: Observation = serde_json::from_value(observation)?;
    observed
        .bootstrap
        .check(&lock.fixture_sha256, rpm, "bootstrap")?;
    observed
        .build
        .check(&lock.fixture_sha256, rpm, "native build")?;
    check_jobs(
        lock,
        &observed.build_job,
        &observed.install_job,
        &observed.returned,
        rpm,
    )?;
    observed.install.check(lock.runtime, rpm)?;
    let cases = [
        (
            &observed.capped_existing_permitted,
            &observed.install.capped,
            CAP_CHOWN,
            CAP_CHOWN,
            "capped existing permitted",
        ),
        (
            &observed.uncapped_existing_permitted,
            &observed.install.control,
            CAP_CHOWN,
            0,
            "uncapped existing permitted",
        ),
        (
            &observed.capped_empty_permitted,
            &observed.install.capped,
            0,
            0,
            "capped empty permitted",
        ),
    ];
    let reference = &observed.capped_existing_permitted.before;
    for (exec, target, before, after, label) in cases {
        ensure!(
            exec.before.uid == reference.uid
                && exec.before.gid == reference.gid
                && exec.before.cap_bnd == reference.cap_bnd,
            "{label}: launcher identity or bounding set differs from the positive case"
        );
        exec.check(target, before, after, label)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{CAP_CHOWN, Exec, InstalledFile, Status, XATTR_V2, Xattr, check_filecaps};

    #[test]
    fn rpm_header_requires_exact_fixture_declarations() -> anyhow::Result<()> {
        let capped = "'/usr/bin/obsr-native-pod-capped'\t'cap_chown=ep'\n";
        let control = "'/usr/bin/obsr-native-pod-control'\t''\n";
        check_filecaps(format!("{capped}{control}").as_bytes())?;
        check_filecaps(format!("{control}{capped}").as_bytes())?;

        for (label, output) in [
            (
                "absent FILECAPS tag",
                "'/usr/bin/obsr-native-pod-capped'\t(none)\n'/usr/bin/obsr-native-pod-control'\t(none)\n"
                    .to_owned(),
            ),
            (
                "control also declared",
                format!("{capped}'/usr/bin/obsr-native-pod-control'\t'cap_chown=ep'\n"),
            ),
            (
                "wrong declaration",
                format!("'/usr/bin/obsr-native-pod-capped'\t'cap_chown=p'\n{control}"),
            ),
            ("missing control", capped.to_owned()),
            ("missing capped file", control.to_owned()),
            (
                "duplicate declaration",
                format!("{capped}{control}{capped}"),
            ),
            (
                "extra file with capability",
                format!("{capped}{control}'/usr/bin/other'\t'cap_chown=ep'\n"),
            ),
            ("malformed row", format!("{capped}broken\n")),
        ] {
            assert!(
                check_filecaps(output.as_bytes()).is_err(),
                "accepted {label}: {output:?}"
            );
        }
        assert!(
            check_filecaps(b"\xff").is_err(),
            "accepted non-UTF-8 output"
        );
        Ok(())
    }

    fn capped_xattr() -> Xattr {
        Xattr {
            raw_hex: Some(XATTR_V2.to_owned()),
            getcap: Some("cap_chown=ep".to_owned()),
        }
    }

    fn status(cap_prm: u64, cap_eff: u64) -> Status {
        Status {
            uid: [65534; 4],
            gid: [65534; 4],
            groups: Vec::new(),
            no_new_privs: 1,
            seccomp: 2,
            cap_inh: 0,
            cap_prm,
            cap_eff,
            cap_bnd: CAP_CHOWN,
            cap_amb: 0,
        }
    }

    #[test]
    fn installed_xattr_does_not_excuse_capability_growth() {
        let target = InstalledFile {
            sha256: "a".repeat(64),
            mode: 0o755,
            uid: 0,
            gid: 0,
            xattr: capped_xattr(),
        };
        let mut evidence = Exec {
            exit_code: 0,
            elf_sha256: target.sha256.clone(),
            target_xattr: capped_xattr(),
            before: status(0, 0),
            after: status(0, 0),
        };
        evidence
            .check(&target, 0, 0, "capped empty permitted")
            .expect("an installed file capability is inert with an empty permitted set and NNP");
        for (permitted, effective) in [(CAP_CHOWN, 0), (0, CAP_CHOWN), (CAP_CHOWN, CAP_CHOWN)] {
            evidence.after = status(permitted, effective);
            assert!(
                evidence
                    .check(&target, 0, 0, "capped empty permitted")
                    .is_err(),
                "accepted unexpected CapPrm={permitted:x}, CapEff={effective:x} with NNP"
            );
        }
    }
}
