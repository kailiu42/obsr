// SPDX-License-Identifier: GPL-2.0-or-later

use std::{env::consts::ARCH, fs::File, os::unix::fs::FileExt as _, path::Path};

use anyhow::{Context as _, Result, anyhow};
use obsr_proto::builder::v1::IsolationClass;
use sha2::{Digest as _, Sha256};

use super::{
    bundle::{Machine, TRANSPORT, seal},
    extract::{self, ProjectPair, SelectionError},
};
use crate::{
    core::{TrustedProfile, ValidatedSpec},
    driver::Cancellation,
};

/// The trusted RPM bootstrap contract, independent of the project boot inputs.
#[must_use]
pub fn trusted_profile() -> TrustedProfile {
    const BOOTSTRAP: &str = "native-kvm-rpm-bootstrap-v1";
    TrustedProfile {
        id: "native-kvm-rpm-v1".into(),
        bootstrap_id: BOOTSTRAP.into(),
        bootstrap_sha256: Sha256::digest(BOOTSTRAP).into(),
        isolation: IsolationClass::Kvm,
        architecture: ARCH.into(),
    }
}

/// Provenance of the kernel and raw initrd chosen for one native VM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootSource {
    /// Pair extracted from the same pinned RPM object.
    Project {
        /// Repository recorded in the validated build spec.
        repository: String,
        /// Digest of the exact RPM object selected by the job.
        rpm_sha256: [u8; 32],
    },
}

/// Content and provenance of the actual KVM inputs, not guest attestation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootIdentity {
    /// Provenance of the project kernel pair.
    pub source: BootSource,
    /// Native architecture.
    pub architecture: &'static str,
    /// QEMU platform used for this architecture.
    pub machine: &'static str,
    /// Authenticated guest transport.
    pub transport: &'static str,
    /// SHA-256 of the exact kernel handed to QEMU.
    pub kernel_sha256: [u8; 32],
    /// SHA-256 of the raw project initrd before appending the overlay.
    pub initrd_sha256: [u8; 32],
    /// SHA-256 of the generated overlay.
    pub overlay_sha256: [u8; 32],
    /// SHA-256 of the execution and bootstrap profile.
    pub profile_sha256: [u8; 32],
    /// SHA-256 of the selected static agent.
    pub agent_sha256: [u8; 32],
    /// SHA-256 of the selected agent RPM, absent for the embedded agent.
    pub agent_rpm_sha256: Option<[u8; 32]>,
    /// SHA-256 of the selected early tool closure.
    pub tool_closure_sha256: [u8; 32],
    /// Selected guest wire protocol minor version.
    pub protocol_minor: u32,
    /// Versioned content digest used to distinguish boot generations.
    pub composition_sha256: [u8; 32],
    /// Optional digest of project cmdline metadata; never forwarded to QEMU.
    pub cmdline_sha256: Option<[u8; 32]>,
    /// Optional project console hint; never forwarded to QEMU.
    pub console_hint: Option<String>,
}

/// Verified, immutable boot inputs for exactly one project selection.
#[derive(Debug)]
pub struct BootPlan {
    machine: Machine,
    profile: TrustedProfile,
    kernel: File,
    initrd: File,
    identity: BootIdentity,
    temporary_peak_bytes: u64,
}

impl BootPlan {
    /// Select the sole eligible project kernel, inspect its initrd, and append the agent
    /// and only missing early tools using the restricted extractor.
    ///
    /// # Errors
    /// Distinguishes invalid project input, storage integrity, host errors and cancellation.
    /// `grant_bytes` covers the kernel, initrd and append-only overlay; `group` must be an
    /// existing trusted job cgroup when supplied.
    pub fn select(
        spec: &ValidatedSpec,
        objects: &File,
        grant_bytes: u64,
        cancel: &Cancellation,
        group: Option<&Path>,
        embedded_agent: &[u8],
        fresh_root: bool,
    ) -> Result<Self, SelectionError> {
        let machine = Machine::for_architecture(ARCH)
            .context("unsupported native KVM architecture")
            .map_err(SelectionError::Host)?;
        let profile = trusted_profile();
        let selection = extract::Selection::new(spec, objects, grant_bytes, cancel, group)?;
        let ProjectPair {
            kernel,
            initrd,
            rpm_sha256,
            repository,
            cmdline_sha256,
            console,
        } = selection
            .kernel()
            .map_err(|error| selection.with_target(error))?;
        let kernel_bytes = kernel.metadata().map_err(host_io)?.len();
        let initrd_bytes = initrd.metadata().map_err(host_io)?.len();
        let kernel_sha256 = hash_file(&kernel, kernel_bytes, cancel)?;
        let initrd_sha256 = hash_file(&initrd, initrd_bytes, cancel)?;
        let used = kernel_bytes + initrd_bytes;
        let remaining = grant_bytes.checked_sub(used).ok_or_else(|| {
            SelectionError::Project(anyhow!("kernel and initrd exceed the boot grant"))
        })?;
        let material = selection
            .material(&initrd, remaining, embedded_agent, fresh_root)
            .map_err(|error| selection.with_target(error))?;
        let actual = initrd.metadata().map_err(host_io)?.len();
        let appended = actual
            .checked_sub(initrd_bytes)
            .context("project initrd shrank")
            .map_err(SelectionError::Host)?;
        if appended > remaining || appended != material.overlay_bytes + (4 - initrd_bytes % 4) % 4 {
            return Err(SelectionError::Host(anyhow!(
                "inconsistent project initrd composition length"
            )));
        }
        seal(&initrd)
            .context("seal composed project initrd")
            .map_err(SelectionError::Host)?;
        let mut digest = Sha256::new();
        digest.update(b"obsr-kvm-boot-composition-v4\0");
        for field in [ARCH, machine.model, TRANSPORT, repository.as_str()] {
            digest.update((field.len() as u64).to_le_bytes());
            digest.update(field.as_bytes());
        }
        for field in [
            rpm_sha256,
            kernel_sha256,
            initrd_sha256,
            material.overlay_sha256,
            material.profile_sha256,
            material.agent_sha256,
            material.tool_closure_sha256,
        ] {
            digest.update(field);
        }
        if let Some(agent_rpm) = material.agent_rpm_sha256 {
            digest.update([1]);
            digest.update(agent_rpm);
        } else {
            digest.update([0]);
        }
        digest.update(material.protocol_minor.to_le_bytes());
        Ok(Self {
            machine,
            profile,
            kernel,
            initrd,
            temporary_peak_bytes: used + appended,
            identity: BootIdentity {
                source: BootSource::Project {
                    repository,
                    rpm_sha256,
                },
                architecture: ARCH,
                machine: machine.model,
                transport: TRANSPORT,
                kernel_sha256,
                initrd_sha256,
                overlay_sha256: material.overlay_sha256,
                profile_sha256: material.profile_sha256,
                agent_sha256: material.agent_sha256,
                agent_rpm_sha256: material.agent_rpm_sha256,
                tool_closure_sha256: material.tool_closure_sha256,
                protocol_minor: material.protocol_minor,
                composition_sha256: digest.finalize().into(),
                cmdline_sha256,
                console_hint: console,
            },
        })
    }

    /// Returns the trusted execution and bootstrap profile for this attempt.
    #[must_use]
    pub fn profile(&self) -> &TrustedProfile {
        &self.profile
    }

    /// Returns the versioned boot composition digest for root reuse and recording.
    #[must_use]
    pub fn composition_sha256(&self) -> [u8; 32] {
        self.identity.composition_sha256
    }

    /// Returns the extra per-attempt peak of the boot files, including alignment.
    #[must_use]
    pub fn temporary_peak_bytes(&self) -> u64 {
        self.temporary_peak_bytes
    }

    /// Returns the selected kernel source.
    #[must_use]
    pub fn source(&self) -> &BootSource {
        &self.identity.source
    }

    /// Returns the provenance and digests of the actual boot inputs.
    #[must_use]
    pub fn identity(&self) -> &BootIdentity {
        &self.identity
    }

    pub(super) fn kernel(&self) -> &File {
        &self.kernel
    }

    pub(super) fn initrd(&self) -> &File {
        &self.initrd
    }

    pub(super) fn machine(&self) -> &Machine {
        &self.machine
    }
}

fn host_io(error: std::io::Error) -> SelectionError {
    SelectionError::Host(error.into())
}

fn hash_file(file: &File, bytes: u64, cancel: &Cancellation) -> Result<[u8; 32], SelectionError> {
    let mut hash = Sha256::new();
    let mut offset = 0;
    let mut buffer = [0; 32 * 1024];
    while offset < bytes {
        if cancel.reason().is_some() {
            return Err(SelectionError::Canceled);
        }
        let count = (bytes - offset).min(buffer.len() as u64) as usize;
        let chunk = &mut buffer[..count];
        file.read_exact_at(chunk, offset).map_err(host_io)?;
        hash.update(chunk);
        offset += count as u64;
    }
    Ok(hash.finalize().into())
}
