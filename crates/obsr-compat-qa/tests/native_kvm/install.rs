//! RFC-0009 project-only installation, migration, and reconnect evidence.

use std::{collections::BTreeMap, path::PathBuf};

use anyhow::{Context as _, Result, ensure};
use serde::Deserialize;

use super::evidence::{Arch, ProjectLock, Success, Validator, sha256};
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

const REMOVED_KEYS: &[&str] = &[
    "policy",
    "trusted_pool",
    "runner",
    "fallback_kernel",
    "fallback_initrd",
    "bundle",
    "public_key",
    "verified_manifest_sha256",
    "fallback",
    "public_key_file",
];

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReleaseLock {
    pub version: String,
    pub tag: String,
    pub commit: String,
    pub repo: String,
    pub arch: Arch,
    pub worker_archive_sha256: String,
    pub osc_archive_sha256: String,
    pub worker_binary_sha256: String,
    pub osc_binary_sha256: String,
}

impl ReleaseLock {
    pub fn validate(&self, arch: Arch, release: &ReleaseSummary) -> Result<()> {
        ensure!(
            self.arch == arch,
            "expected.release.arch must match evidence architecture {}",
            arch.as_str()
        );
        release.validate(&self.version, &self.tag, &self.commit, &self.repo)?;
        for (pkg, archive_sha256, path, binary_sha256) in [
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
        ] {
            sha256(archive_sha256)?;
            sha256(binary_sha256)?;
            let archive_name = format!("{pkg}-{}-{}.tar.gz", self.version, arch.as_str());
            let record = release
                .packages
                .get(&archive_name)
                .with_context(|| format!("release.json missing package {archive_name}"))?;
            ensure!(
                record.archive_sha256 == *archive_sha256,
                "release.json archive digest for {archive_name} differs from expected.release"
            );
            ensure!(
                record.files.get(path) == Some(binary_sha256),
                "release.json {archive_name}:{path} digest differs from expected.release"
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
    fn validate(&self, expected_path: &str, expected_sha256: &str) -> Result<()> {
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
            self.mode == 0o755,
            "installed file {expected_path} must have mode 0755, got {:04o}",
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
    pub osc_binary: InstalledFile,
    pub worker_pool: String,
    pub native_kvm_keys: Vec<String>,
    pub obs_build_config_present: bool,
    pub host_obs_build_present: bool,
    pub legacy_boot_paths_present: bool,
    pub legacy_signing_paths_present: bool,
    pub forbidden_env_vars_present: Vec<String>,
    pub advertised_default_budgets: DefaultBudgets,
    pub startup_qemu_launches: u64,
    pub unsupported_host: UnsupportedHost,
    pub proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsupportedHost {
    pub ready: bool,
    pub exit_code: i32,
    pub native_kvm_advertised: bool,
    pub qemu_launches: u64,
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
pub struct Discovery {
    pub legacy_signing_config: BTreeMap<String, LegacyConfigRejection>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reconnect {
    pub worker: String,
    pub previous_lease_id: u64,
    pub reconnected_lease_id: u64,
    pub negotiated_revision: u32,
    pub previous_lease_reused: bool,
    pub stale_finish_accepted: bool,
    pub stale_publication_count: u64,
    pub stale_finish_proof: PathBuf,
    pub post_reconnect_job: Success,
    pub proof: PathBuf,
}

pub fn validate_install(
    verifier: &mut Validator<'_>,
    install: &Install,
    release: &ReleaseLock,
) -> Result<()> {
    verifier.proof(&install.proof)?;
    install
        .worker_binary
        .validate("/usr/bin/obsr-worker", &release.worker_binary_sha256)?;
    install
        .osc_binary
        .validate("/usr/local/bin/osc", &release.osc_binary_sha256)?;
    ensure!(
        !install.worker_pool.trim().is_empty(),
        "install.worker_pool must identify the test pool"
    );
    ensure!(
        install.native_kvm_keys.is_empty() && !install.obs_build_config_present,
        "clean install must use build.native_kvm: {{}} with no build.obs_build configuration"
    );
    ensure!(
        !install.host_obs_build_present,
        "clean install must not have a host obs-build executable"
    );
    ensure!(
        !install.legacy_boot_paths_present,
        "clean install must not contain native-runner.cpio, kernel.obs.guest or initrd.obs.guest"
    );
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
    ensure!(
        install.startup_qemu_launches == 0,
        "clean startup must not launch a VM before receiving a job"
    );
    let unsupported = &install.unsupported_host;
    verifier.proof(&unsupported.proof)?;
    ensure!(
        !unsupported.ready
            && unsupported.exit_code != 0
            && !unsupported.native_kvm_advertised
            && unsupported.qemu_launches == 0,
        "unsupported host must refuse startup without advertising native KVM or launching a VM"
    );
    Ok(())
}

pub fn validate_discovery(verifier: &mut Validator<'_>, discovery: &Discovery) -> Result<()> {
    let cases = &discovery.legacy_signing_config;
    ensure!(
        cases.len() == REMOVED_KEYS.len(),
        "discovery.legacy_signing_config must cover exactly {REMOVED_KEYS:?}"
    );
    for key in REMOVED_KEYS {
        let case = cases
            .get(*key)
            .with_context(|| format!("missing migration rejection for build.native_kvm.{key}"))?;
        verifier.proof(&case.proof)?;
        ensure!(
            !case.ready
                && case.exit_code != 0
                && case.migration_error
                && !case.echoed_secret_value
                && case
                    .error_excerpt
                    .contains(&format!("build.native_kvm.{key} was removed")),
            "build.native_kvm.{key} must fail closed with a migration error without echoing its value"
        );
    }
    Ok(())
}

pub fn validate_reconnect(
    verifier: &mut Validator<'_>,
    reconnect: &Reconnect,
    worker: &str,
    project: &ProjectLock,
) -> Result<()> {
    verifier.proof(&reconnect.proof)?;
    ensure!(
        reconnect.worker == worker,
        "reconnect must test the same worker {worker:?}, got {:?}",
        reconnect.worker
    );
    ensure!(
        reconnect.previous_lease_id > 0
            && reconnect.reconnected_lease_id > 0
            && reconnect.previous_lease_id != reconnect.reconnected_lease_id,
        "reconnect requires distinct positive previous and reconnected lease IDs"
    );
    ensure!(
        reconnect.negotiated_revision == 3 && !reconnect.previous_lease_reused,
        "reconnect must renegotiate revision 3 and never reuse the prior lease"
    );
    verifier.proof(&reconnect.stale_finish_proof)?;
    ensure!(
        reconnect.stale_finish_proof != reconnect.proof
            && !reconnect.stale_finish_accepted
            && reconnect.stale_publication_count == 0,
        "reconnect must separately demonstrate a stale finish is rejected and publishes nothing"
    );
    let next = &reconnect.post_reconnect_job;
    ensure!(
        next.attempt.worker == worker && next.attempt.id.lease_id == reconnect.reconnected_lease_id,
        "reconnect.post_reconnect_job must run on the reconnected lease on {worker:?}"
    );
    verifier.success(next, project)
}
