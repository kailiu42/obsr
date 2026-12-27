//! RFC-0009 v2 installation, boot discovery, fixed-pair rotation, and
//! revision-3 reconnect evidence checks.

use std::path::{Path, PathBuf};

use anyhow::{Result, ensure};
use serde::Deserialize;

use super::evidence::{
    Arch, Boot, FixedLock, Policy, ProjectLock, Selection, Source, Success, Validator, selected,
    sha256,
};
use super::release::ReleaseSummary;

pub const DEFAULT_INPUT_MIB: u64 = 4096;
pub const DEFAULT_OUTPUT_MIB: u64 = 2048;
pub const DEFAULT_FILESYSTEM_MIB: u64 = 1024;
pub const DEFAULT_GUEST_RESERVED_MIB: u64 = 512;
pub const DEFAULT_MAX_OUTPUT_FILES: u64 = 4096;

const FORBIDDEN_ENV_VARS: &[&str] = &[
    "OBSR_NATIVE_KVM_BUNDLE",
    "OBSR_NATIVE_KVM_PUBLIC_KEY",
    "TOOL_ROOT",
];

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReleaseLock {
    pub version: String,
    pub tag: String,
    pub commit: String,
    pub repo: String,
    pub worker_archive_sha256: String,
    pub osc_archive_sha256: String,
    pub runner_archive_sha256: String,
    pub worker_binary_sha256: String,
    pub osc_binary_sha256: String,
    pub runner_cpio_sha256: String,
}

impl ReleaseLock {
    pub fn validate(&self, arch: Arch, release: &ReleaseSummary) -> Result<()> {
        ensure!(
            arch == Arch::X86_64,
            "pool release verification requires x86_64 evidence"
        );
        ensure!(
            !self.version.is_empty() && self.tag == format!("v{}", self.version),
            "release lock tag {:?} must equal v{}",
            self.tag,
            self.version
        );
        ensure!(
            self.commit.len() == 40
                && self
                    .commit
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "release lock commit must be a 40-char lowercase SHA, got {:?}",
            self.commit
        );
        ensure!(
            self.repo
                .split_once('/')
                .is_some_and(|(owner, name)| !owner.is_empty()
                    && !name.is_empty()
                    && !name.contains('/')),
            "release lock repo must be owner/name, got {:?}",
            self.repo
        );
        for digest in [
            &self.worker_archive_sha256,
            &self.osc_archive_sha256,
            &self.runner_archive_sha256,
            &self.worker_binary_sha256,
            &self.osc_binary_sha256,
            &self.runner_cpio_sha256,
        ] {
            sha256(digest)?;
        }
        ensure!(
            release.version == self.version
                && release.tag == self.tag
                && release.commit == self.commit
                && release.repo == self.repo,
            "release.json identity does not match expected.release"
        );
        let packages = [
            (
                "obsr-worker",
                &self.worker_archive_sha256,
                "bin/obsr-worker",
                &self.worker_binary_sha256,
            ),
            (
                "obsr-osc",
                &self.osc_archive_sha256,
                "bin/osc",
                &self.osc_binary_sha256,
            ),
            (
                "obsr-native-runner",
                &self.runner_archive_sha256,
                "native-runner.cpio",
                &self.runner_cpio_sha256,
            ),
        ];
        ensure!(
            release.packages.len() == packages.len(),
            "release.json must contain exactly {} x86_64 packages, got {}",
            packages.len(),
            release.packages.len()
        );
        let arch_str = arch.as_str();
        for (pkg, expected_archive, file_rel, expected_file) in packages {
            let archive_name = format!("{pkg}-{}-{arch_str}.tar.gz", self.version);
            let record = release
                .packages
                .get(&archive_name)
                .ok_or_else(|| anyhow::anyhow!("release.json missing package {archive_name}"))?;
            ensure!(
                record.name == pkg && record.arch == arch_str,
                "release.json {archive_name} package name or architecture mismatch"
            );
            ensure!(
                record.archive_sha256 == *expected_archive,
                "release.json archive digest for {archive_name} differs from expected.release"
            );
            let file_digest = record.files.get(file_rel).ok_or_else(|| {
                anyhow::anyhow!("release.json {archive_name} missing file {file_rel}")
            })?;
            ensure!(
                file_digest == expected_file,
                "release.json {archive_name}:{file_rel} digest differs from expected.release"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InstalledFile {
    pub path: String,
    pub sha256: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub ancestors_root_only_writable: bool,
}

impl InstalledFile {
    fn validate(
        &self,
        expected_path: &str,
        expected_sha256: &str,
        expected_mode: u32,
    ) -> Result<()> {
        ensure!(
            self.path == expected_path,
            "expected installed path {expected_path:?}, got {:?}",
            self.path
        );
        sha256(&self.sha256)?;
        ensure!(
            self.sha256 == expected_sha256,
            "installed file {expected_path} sha256 does not match locked digest"
        );
        ensure!(
            self.uid == 0 && self.gid == 0,
            "installed file {expected_path} must be owned by root:root (0:0), got {}:{}",
            self.uid,
            self.gid
        );
        ensure!(
            self.mode & 0o022 == 0 && self.mode == expected_mode,
            "installed file {expected_path} must have mode {:04o} (not group/world writable), got {:04o}",
            expected_mode,
            self.mode
        );
        ensure!(
            self.ancestors_root_only_writable,
            "installed file {expected_path} has an ancestor directory not owned by uid 0 or writable by group/others"
        );
        Ok(())
    }
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DefaultBudgets {
    pub input_mib: u64,
    pub output_mib: u64,
    pub filesystem_mib: u64,
    pub guest_reserved_mib: u64,
    pub max_output_files: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Install {
    pub worker_binary: InstalledFile,
    pub runner: InstalledFile,
    pub osc_binary: InstalledFile,
    pub boot_kernel: InstalledFile,
    pub boot_initrd: InstalledFile,
    pub worker_pool: String,
    pub native_kvm_keys: Vec<String>,
    pub policy_value: Option<String>,
    pub trusted_pool_value: Option<String>,
    pub legacy_signing_paths_present: bool,
    pub forbidden_env_vars_present: Vec<String>,
    pub advertised_default_budgets: DefaultBudgets,
    pub proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryRejection {
    pub ready: bool,
    pub exit_code: i32,
    pub fallback_attempted: bool,
    pub error_excerpt: String,
    pub proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyConfigRejection {
    pub ready: bool,
    pub exit_code: i32,
    pub migration_error: bool,
    pub echoed_secret_value: bool,
    pub error_excerpt: String,
    pub proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplicitPairCase {
    pub fallback_kernel: String,
    pub fallback_initrd: String,
    pub selection: Selection,
    pub proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Discovery {
    pub generic_only: DiscoveryRejection,
    pub half_pair: DiscoveryRejection,
    pub symlink: DiscoveryRejection,
    pub writable_ancestor: DiscoveryRejection,
    pub legacy_signing_config: LegacyConfigRejection,
    pub explicit_pair: ExplicitPairCase,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixedRotation {
    pub worker: String,
    pub previous_composition_sha256: String,
    pub drained_before_restart: bool,
    pub restarted: bool,
    pub old_composition_seen_after_restart: bool,
    pub next_job: Success,
    pub proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reconnect {
    pub worker: String,
    pub previous_lease_id: u64,
    pub reconnected_lease_id: u64,
    pub negotiated_revision: u32,
    pub previous_lease_reused: bool,
    pub project_first_restored_after_negotiation: bool,
    pub post_reconnect_job: Success,
    pub proof: PathBuf,
}

pub fn validate_install(
    verifier: &mut Validator<'_>,
    install: &Install,
    release: &ReleaseLock,
    fixed: &Boot,
) -> Result<()> {
    verifier.proof(&install.proof)?;
    install
        .worker_binary
        .validate("/usr/bin/obsr-worker", &release.worker_binary_sha256, 0o755)?;
    install.runner.validate(
        "/usr/lib/obsr/native-runner.cpio",
        &release.runner_cpio_sha256,
        0o644,
    )?;
    install
        .osc_binary
        .validate("/usr/local/bin/osc", &release.osc_binary_sha256, 0o755)?;
    install
        .boot_kernel
        .validate("/boot/kernel.obs.guest", &fixed.kernel_sha256, 0o644)?;
    install
        .boot_initrd
        .validate("/boot/initrd.obs.guest", &fixed.initrd_sha256, 0o644)?;
    ensure!(
        fixed.overlay_sha256 == install.runner.sha256,
        "fixed.boot.overlay_sha256 must match installed /usr/lib/obsr/native-runner.cpio sha256"
    );
    ensure!(
        !install.worker_pool.trim().is_empty(),
        "install.worker_pool must be nonempty"
    );
    match install.native_kvm_keys.as_slice() {
        [key] if key == "policy" => {
            ensure!(
                install.policy_value.as_deref() == Some("pinned-only")
                    && install.trusted_pool_value.is_none(),
                "minimal pinned-only YAML must set policy=pinned-only and omit trusted_pool"
            );
        }
        [key] if key == "trusted_pool" => {
            ensure!(
                install.trusted_pool_value.as_deref() == Some(install.worker_pool.as_str())
                    && install.policy_value.is_none(),
                "minimal project-first YAML must set trusted_pool matching worker.pool verbatim and omit policy"
            );
        }
        other => {
            anyhow::bail!(
                "minimal native_kvm YAML must have exactly [\"policy\"] or [\"trusted_pool\"], got {other:?}"
            );
        }
    }
    ensure!(
        !install.legacy_signing_paths_present,
        "clean install must not contain legacy public_key_file, manifest.ed25519, or private key paths"
    );
    ensure!(
        install.forbidden_env_vars_present.is_empty(),
        "clean install must not set forbidden env vars ({FORBIDDEN_ENV_VARS:?}), found {:?}",
        install.forbidden_env_vars_present
    );
    let expected_defaults = DefaultBudgets {
        input_mib: DEFAULT_INPUT_MIB,
        output_mib: DEFAULT_OUTPUT_MIB,
        filesystem_mib: DEFAULT_FILESYSTEM_MIB,
        guest_reserved_mib: DEFAULT_GUEST_RESERVED_MIB,
        max_output_files: DEFAULT_MAX_OUTPUT_FILES,
    };
    ensure!(
        install.advertised_default_budgets == expected_defaults,
        "advertised default budgets {:?} do not match RFC-0009 defaults {:?}",
        install.advertised_default_budgets,
        expected_defaults
    );
    Ok(())
}

fn validate_rejection(
    verifier: &mut Validator<'_>,
    label: &str,
    case: &DiscoveryRejection,
) -> Result<()> {
    verifier.proof(&case.proof)?;
    ensure!(
        !case.ready && case.exit_code != 0 && !case.fallback_attempted,
        "discovery.{label}: must fail closed (ready=false, exit_code!=0, fallback_attempted=false)"
    );
    ensure!(
        !case.error_excerpt.trim().is_empty(),
        "discovery.{label}: error_excerpt must be nonempty"
    );
    Ok(())
}

pub fn validate_discovery(
    verifier: &mut Validator<'_>,
    discovery: &Discovery,
    explicit_boot: &Boot,
) -> Result<()> {
    for (label, case) in [
        ("generic_only", &discovery.generic_only),
        ("half_pair", &discovery.half_pair),
        ("symlink", &discovery.symlink),
        ("writable_ancestor", &discovery.writable_ancestor),
    ] {
        validate_rejection(verifier, label, case)?;
    }

    let legacy = &discovery.legacy_signing_config;
    verifier.proof(&legacy.proof)?;
    ensure!(
        !legacy.ready
            && legacy.exit_code != 0
            && legacy.migration_error
            && !legacy.echoed_secret_value
            && !legacy.error_excerpt.trim().is_empty(),
        "discovery.legacy_signing_config: must fail closed with migration error and without echoing values"
    );

    let explicit = &discovery.explicit_pair;
    verifier.proof(&explicit.proof)?;
    ensure!(
        Path::new(&explicit.fallback_kernel).is_absolute()
            && Path::new(&explicit.fallback_initrd).is_absolute(),
        "discovery.explicit_pair: fallback_kernel and fallback_initrd must be absolute paths"
    );
    let selection = selected(
        std::slice::from_ref(&explicit.selection),
        None,
        explicit_boot,
    )?;
    verifier.selection(selection)?;
    ensure!(
        !selection.argv.is_empty() && selection.source == Source::Fixed,
        "discovery.explicit_pair: explicit fallback pair must launch native KVM as fixed source"
    );
    Ok(())
}

pub fn validate_fixed_rotation(
    verifier: &mut Validator<'_>,
    rotation: &FixedRotation,
    worker: &str,
    fixed: &Boot,
    rotated: &FixedLock,
) -> Result<()> {
    verifier.proof(&rotation.proof)?;
    sha256(&rotation.previous_composition_sha256)?;
    ensure!(
        rotation.worker == worker,
        "fixed_rotation must execute on the same worker {worker:?}, got {:?}",
        rotation.worker
    );
    ensure!(
        rotation.previous_composition_sha256 == fixed.composition_sha256,
        "fixed_rotation.previous_composition_sha256 must match initial fixed boot"
    );
    ensure!(
        rotation.drained_before_restart
            && rotation.restarted
            && !rotation.old_composition_seen_after_restart,
        "fixed_rotation must drain, restart, and never observe the old composition again"
    );
    ensure!(
        rotation.next_job.attempt.worker == worker,
        "fixed_rotation.next_job must run on the same worker {worker:?}"
    );
    ensure!(
        rotated.boot.composition_sha256 != rotation.previous_composition_sha256,
        "fixed_rotation must produce a new composition_sha256"
    );
    verifier.success(
        &rotation.next_job,
        Policy::ProjectFirst,
        None,
        None,
        &rotated.boot,
        &rotated.guest_release,
    )
}

pub fn validate_reconnect(
    verifier: &mut Validator<'_>,
    reconnect: &Reconnect,
    worker: &str,
    project_b: &ProjectLock,
) -> Result<()> {
    verifier.proof(&reconnect.proof)?;
    ensure!(
        reconnect.worker == worker,
        "reconnect must test the same project-first worker {worker:?}, got {:?}",
        reconnect.worker
    );
    ensure!(
        reconnect.previous_lease_id > 0
            && reconnect.reconnected_lease_id > 0
            && reconnect.previous_lease_id != reconnect.reconnected_lease_id,
        "reconnect requires distinct positive previous and reconnected lease IDs"
    );
    ensure!(
        reconnect.negotiated_revision == 3
            && !reconnect.previous_lease_reused
            && reconnect.project_first_restored_after_negotiation,
        "reconnect must renegotiate revision 3 before restoring project-first and never reuse the prior lease"
    );
    let next = &reconnect.post_reconnect_job;
    ensure!(
        next.attempt.worker == worker && next.attempt.id.lease_id == reconnect.reconnected_lease_id,
        "reconnect.post_reconnect_job must run on the reconnected lease on {worker:?}"
    );
    verifier.success(
        next,
        Policy::ProjectFirst,
        Some(&project_b.rpm),
        Some(&project_b.rpm),
        &project_b.boot,
        &project_b.guest_release,
    )
}
