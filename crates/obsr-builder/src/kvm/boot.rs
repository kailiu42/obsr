// SPDX-License-Identifier: GPL-2.0-or-later

use std::{env::consts::ARCH, fs::File, os::unix::fs::FileExt as _, path::Path, time::Instant};

use anyhow::{Context as _, Result, anyhow};
use obsr_proto::builder::{
    PROTOCOL_MAJOR,
    v1::{IsolationClass, RecipeFormat},
};
use sha2::{Digest as _, Sha256};

use super::{
    bundle::{BLOCK_DEVICE, CPU, Machine, STATIC_BOOT_ARGUMENTS, TRANSPORT, VSOCK_DEVICE, seal},
    extract::{self, FrozenObject, ProjectPair, SelectionError},
};
use crate::{
    core::{TrustedProfile, ValidatedSpec},
    driver::Cancellation,
};

/// The trusted RPM bootstrap contract, independent of the project boot inputs.
#[must_use]
pub fn trusted_profile() -> TrustedProfile {
    profile("native-kvm-rpm-v1", "native-kvm-rpm-bootstrap-v1")
}

/// Returns the native KVM profile when this host supports the recipe format.
#[must_use]
pub fn trusted_profile_for(format: RecipeFormat) -> Option<TrustedProfile> {
    Machine::for_architecture(ARCH)?;
    match format {
        RecipeFormat::Rpm => Some(trusted_profile()),
        RecipeFormat::Debian if ARCH == "x86_64" => {
            Some(profile("native-kvm-deb-v1", "native-kvm-deb-bootstrap-v1"))
        }
        RecipeFormat::Arch if ARCH == "x86_64" => Some(profile(
            "native-kvm-arch-v1",
            "native-kvm-arch-bootstrap-v1",
        )),
        RecipeFormat::Alpine if ARCH == "x86_64" => {
            Some(profile("native-kvm-apk-v1", "native-kvm-apk-bootstrap-v1"))
        }
        _ => None,
    }
}

fn profile(id: &str, bootstrap: &str) -> TrustedProfile {
    TrustedProfile {
        id: id.into(),
        bootstrap_id: bootstrap.into(),
        bootstrap_sha256: Sha256::digest(bootstrap).into(),
        isolation: IsolationClass::Kvm,
        architecture: ARCH.into(),
    }
}

/// Provenance of the kernel and raw initrd chosen for one native VM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootSource {
    /// Pair extracted from the same frozen binary package.
    Project {
        /// Repository recorded in the validated build spec.
        repository: String,
        /// Digest of the exact package object selected by the job.
        object_sha256: [u8; 32],
        /// Native binary package format.
        format: RecipeFormat,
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
    /// SHA-256 of the exact initrd handed to QEMU after appending the overlay.
    pub final_initrd_sha256: [u8; 32],
    /// SHA-256 of the generated overlay.
    pub overlay_sha256: [u8; 32],
    /// SHA-256 of the execution and bootstrap profile.
    pub profile_sha256: [u8; 32],
    /// SHA-256 of the selected static agent.
    pub agent_sha256: [u8; 32],
    /// SHA-256 of the selected agent package, absent for the embedded agent.
    pub agent_object_sha256: Option<[u8; 32]>,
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
    objects: (FrozenObject, Option<FrozenObject>),
}

impl BootPlan {
    /// Select the sole eligible project kernel and append the static agent to the
    /// matching initrd using the restricted extractor.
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
        let format = spec.spec().format();
        let profile = trusted_profile_for(format)
            .context("unsupported native KVM package format for this architecture")
            .map_err(SelectionError::Project)?;
        let selection = extract::Selection::new(spec, objects, grant_bytes, cancel, group)?;
        let ProjectPair {
            kernel,
            initrd,
            object,
            repository,
            cmdline_sha256,
            console,
        } = selection
            .kernel()
            .map_err(|error| selection.with_target(error))?;
        let kernel_bytes = kernel.metadata().map_err(host_io)?.len();
        let initrd_bytes = initrd.metadata().map_err(host_io)?.len();
        let mut kernel_hash = Sha256::new();
        hash_range(&mut kernel_hash, &kernel, 0..kernel_bytes, cancel)?;
        let mut initrd_hash = Sha256::new();
        hash_range(&mut initrd_hash, &initrd, 0..initrd_bytes, cancel)?;
        let kernel_sha256 = kernel_hash.finalize().into();
        let initrd_sha256 = initrd_hash.clone().finalize().into();
        let used = kernel_bytes + initrd_bytes;
        let remaining = grant_bytes.checked_sub(used).ok_or_else(|| {
            SelectionError::Project(anyhow!("kernel and initrd exceed the boot grant"))
        })?;
        let (material, agent_object) = selection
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
        hash_range(&mut initrd_hash, &initrd, initrd_bytes..actual, cancel)?;
        let final_initrd_sha256 = initrd_hash.finalize().into();
        let mut identity = BootIdentity {
            source: BootSource::Project {
                repository,
                object_sha256: object.digest,
                format,
            },
            architecture: ARCH,
            machine: machine.model,
            transport: TRANSPORT,
            kernel_sha256,
            initrd_sha256,
            final_initrd_sha256,
            overlay_sha256: material.overlay_sha256,
            profile_sha256: material.profile_sha256,
            agent_sha256: material.agent_sha256,
            agent_object_sha256: material.agent_object_sha256,
            protocol_minor: material.protocol_minor,
            composition_sha256: [0; 32],
            cmdline_sha256,
            console_hint: console,
        };
        identity.composition_sha256 = identity.composition(machine.console);
        Ok(Self {
            machine,
            profile,
            kernel,
            initrd,
            temporary_peak_bytes: used + appended,
            objects: (object, agent_object),
            identity,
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

    pub(super) fn matches_spec(&self, spec: &ValidatedSpec) -> Result<(), SelectionError> {
        let BootSource::Project {
            format, repository, ..
        } = self.source();
        if *format != spec.spec().format()
            || extract::boot_objects(spec, repository)? != self.objects
        {
            return Err(SelectionError::Project(anyhow!(
                "sealed boot inputs do not match the frozen VMinstall objects"
            )));
        }
        Ok(())
    }

    pub(super) fn verify_objects(
        &self,
        objects: &File,
        cancel: &Cancellation,
        deadline: Instant,
    ) -> Result<(), SelectionError> {
        // Selection seals the boot memfds against all writes and size changes
        // before hashing them; recheck the original backing objects here.
        self.objects.0.verify(objects, cancel, deadline)?;
        if let Some(agent) = self.objects.1 {
            agent.verify(objects, cancel, deadline)?;
        }
        Ok(())
    }
}

impl BootIdentity {
    fn composition(&self, console: &str) -> [u8; 32] {
        let BootSource::Project {
            repository,
            object_sha256,
            format,
        } = &self.source;
        let mut digest = Sha256::new();
        digest.update(b"obsr-kvm-boot-composition-v5\0");
        // Only effective, stable boot parameters; run IDs, ports and local
        // versus service transport details do not define the input generation.
        for field in [
            format.as_str_name(),
            self.architecture,
            self.machine,
            CPU,
            BLOCK_DEVICE,
            VSOCK_DEVICE,
            self.transport,
            console,
            STATIC_BOOT_ARGUMENTS,
            repository.as_str(),
        ] {
            digest.update((field.len() as u64).to_le_bytes());
            digest.update(field.as_bytes());
        }
        for field in [
            *object_sha256,
            self.kernel_sha256,
            self.final_initrd_sha256,
            self.profile_sha256,
            self.agent_sha256,
        ] {
            digest.update(field);
        }
        if let Some(agent_object) = self.agent_object_sha256 {
            digest.update([1]);
            digest.update(agent_object);
        } else {
            digest.update([0]);
        }
        digest.update(PROTOCOL_MAJOR.to_le_bytes());
        digest.update(self.protocol_minor.to_le_bytes());
        digest.finalize().into()
    }
}

fn host_io(error: std::io::Error) -> SelectionError {
    SelectionError::Host(error.into())
}

fn hash_range(
    hash: &mut Sha256,
    file: &File,
    range: std::ops::Range<u64>,
    cancel: &Cancellation,
) -> Result<(), SelectionError> {
    let mut offset = range.start;
    let mut buffer = [0; 32 * 1024];
    while offset < range.end {
        if cancel.reason().is_some() {
            return Err(SelectionError::Canceled);
        }
        let count = (range.end - offset).min(buffer.len() as u64) as usize;
        let chunk = &mut buffer[..count];
        file.read_exact_at(chunk, offset).map_err(host_io)?;
        hash.update(chunk);
        offset += count as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_generation_changes_with_effective_inputs_not_ignored_hints() {
        let identity = BootIdentity {
            source: BootSource::Project {
                repository: "Example/standard".into(),
                format: RecipeFormat::Rpm,
                object_sha256: [1; 32],
            },
            architecture: "x86_64",
            machine: "q35",
            transport: TRANSPORT,
            kernel_sha256: [2; 32],
            initrd_sha256: [3; 32],
            final_initrd_sha256: [4; 32],
            overlay_sha256: [5; 32],
            profile_sha256: [6; 32],
            agent_sha256: [7; 32],
            agent_object_sha256: None,
            protocol_minor: 1,
            composition_sha256: [0; 32],
            cmdline_sha256: None,
            console_hint: None,
        };
        let digest = identity.composition("ttyS0");
        assert_eq!(digest, identity.clone().composition("ttyS0"));
        assert_ne!(digest, identity.composition("ttyAMA0"));
        for change in [
            (|input: &mut BootIdentity| input.final_initrd_sha256[0] ^= 1) as fn(&mut BootIdentity),
            |input| input.profile_sha256[0] ^= 1,
            |input| input.agent_sha256[0] ^= 1,
            |input| input.agent_object_sha256 = Some([7; 32]),
            |input| input.protocol_minor += 1,
            |input| {
                let BootSource::Project { format, .. } = &mut input.source;
                *format = RecipeFormat::Debian;
            },
            |input| {
                let BootSource::Project { repository, .. } = &mut input.source;
                repository.push_str("-debug");
            },
        ] {
            let mut changed = identity.clone();
            change(&mut changed);
            assert_ne!(digest, changed.composition("ttyS0"));
        }
        let mut hints = identity;
        hints.cmdline_sha256 = Some([8; 32]);
        hints.console_hint = Some("tty0".into());
        assert_eq!(digest, hints.composition("ttyS0"));
    }
}
