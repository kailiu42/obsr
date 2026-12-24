// SPDX-License-Identifier: GPL-2.0-or-later

use std::{env::consts::ARCH, fs::File, os::unix::fs::FileExt as _, path::Path, sync::Arc};

use anyhow::{Context as _, Result};
use ed25519_dalek::VerifyingKey;
use sha2::{Digest as _, Sha256};

use super::{
    bundle::{self, Fallback, Machine, RunnerProfile, TRANSPORT},
    extract::ProjectPair,
    overlay, qemu,
};
use crate::{core::TrustedProfile, driver::Cancellation};

/// Provenance of the kernel and raw initrd chosen for one native VM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootSource {
    /// Administrator-signed fixed pair, also used by the admission probe.
    Fixed,
    /// Pair extracted from the same pinned, authorized RPM object.
    Project {
        /// Repository recorded in the validated build spec.
        repository: String,
        /// Digest of the exact RPM object selected by the job.
        rpm_sha256: [u8; 32],
    },
}

/// Content and provenance of the actual native KVM inputs, not an attestation from the guest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootIdentity {
    /// Provenance of the selected pair.
    pub source: BootSource,
    /// Native architecture selected by the administrator-signed runner.
    pub architecture: &'static str,
    /// QEMU platform used for this architecture.
    pub machine: &'static str,
    /// Authenticated guest transport.
    pub transport: &'static str,
    /// SHA-256 of the exact kernel handed to QEMU.
    pub kernel_sha256: [u8; 32],
    /// SHA-256 of the raw initrd before adding the runner overlay.
    pub initrd_sha256: [u8; 32],
    /// SHA-256 of the signed runner overlay.
    pub overlay_sha256: [u8; 32],
    /// SHA-256 of the embedded execution and bootstrap profile.
    pub profile_sha256: [u8; 32],
    /// Versioned content digest used to distinguish boot generations.
    pub composition_sha256: [u8; 32],
    /// Optional digest of project cmdline metadata; never forwarded to QEMU.
    pub cmdline_sha256: Option<[u8; 32]>,
    /// Optional project console hint; never forwarded to QEMU.
    pub console_hint: Option<String>,
}

/// Verified, immutable boot inputs for the fixed pair or one authorized project selection.
#[derive(Debug)]
pub struct BootPlan {
    machine: Machine,
    runner: Arc<RunnerProfile>,
    fixed: Arc<BootFiles>,
    project: Option<Box<BootFiles>>,
}

#[derive(Debug)]
struct BootFiles {
    kernel: File,
    initrd: File,
    identity: BootIdentity,
    temporary_peak_bytes: u64,
}

impl BootPlan {
    /// Load the two administrator-signed directories and pin a verified fixed pair.
    ///
    /// # Errors
    /// Rejects invalid signatures, paths, roles, architecture, protocol and contents.
    pub fn load(runner: &Path, fallback: &Path, key: [u8; 32]) -> Result<Self> {
        Self::from_directories(
            &bundle::directory(runner)?,
            &bundle::directory(fallback)?,
            key,
        )
    }

    /// Load a complete pinned `runner/` and `fallback/` installation under one directory.
    ///
    /// # Errors
    /// Rejects missing or invalid installation directories and boot materials.
    pub fn load_directory(path: &Path, key: [u8; 32]) -> Result<Self> {
        let root = bundle::directory(path)?;
        Self::from_directories(
            &bundle::subdirectory(&root, "runner")?,
            &bundle::subdirectory(&root, "fallback")?,
            key,
        )
    }

    fn from_directories(runner_dir: &File, fallback_dir: &File, key: [u8; 32]) -> Result<Self> {
        let key = VerifyingKey::from_bytes(&key).context("invalid Ed25519 KVM verification key")?;
        let machine =
            Machine::for_architecture(ARCH).context("unsupported native KVM architecture")?;
        let runner = RunnerProfile::load(runner_dir, &key).context("load signed runner profile")?;
        let Fallback {
            kernel,
            initrd,
            kernel_sha256,
            initrd_sha256,
            manifest_sha256,
        } = Fallback::load(fallback_dir, &key, machine).context("load signed fallback pair")?;
        overlay::combine(&initrd, &runner.overlay, runner.overlay_bytes)
            .context("compose fixed KVM initrd")?;
        let identity = identity(
            &runner,
            &machine,
            Provenance::Fixed { manifest_sha256 },
            kernel_sha256,
            initrd_sha256,
        );
        Ok(Self {
            machine,
            runner: Arc::new(runner),
            fixed: Arc::new(BootFiles {
                kernel,
                initrd,
                identity,
                temporary_peak_bytes: 0,
            }),
            project: None,
        })
    }

    /// Select an already extracted project pair, appending the verified overlay in place.
    ///
    /// # Errors
    /// Returns composition or sealing errors; never falls back or retries another kernel.
    pub fn with_project(&self, pair: ProjectPair) -> Result<Self> {
        let ProjectPair {
            kernel,
            initrd,
            rpm_sha256,
            repository,
            cmdline_sha256,
            console,
        } = pair;
        let kernel_bytes = kernel.metadata()?.len();
        let initrd_bytes = initrd.metadata()?.len();
        let kernel_sha256 = hash_file(&kernel, kernel_bytes)?;
        let initrd_sha256 = hash_file(&initrd, initrd_bytes)?;
        let combined_bytes =
            overlay::combine(&initrd, &self.runner.overlay, self.runner.overlay_bytes)
                .context("compose project KVM initrd")?;
        let identity = identity(
            &self.runner,
            &self.machine,
            Provenance::Project {
                repository,
                rpm_sha256,
                cmdline_sha256,
                console,
            },
            kernel_sha256,
            initrd_sha256,
        );
        Ok(Self {
            machine: self.machine,
            runner: Arc::clone(&self.runner),
            fixed: Arc::clone(&self.fixed),
            project: Some(Box::new(BootFiles {
                kernel,
                initrd,
                identity,
                temporary_peak_bytes: kernel_bytes + combined_bytes,
            })),
        })
    }

    /// Confirm native KVM and authenticated guest readiness using only the signed fixed pair.
    ///
    /// # Errors
    /// Reports host admission and fixed guest launch or handshake errors.
    pub fn probe(&self) -> Result<()> {
        self.probe_with_cancellation(&Cancellation::default())
    }

    /// Probe the fixed boot pair and reap the VM before returning on cancellation.
    ///
    /// # Errors
    /// Reports cancellation, host admission, fixed guest launch or handshake errors.
    pub fn probe_with_cancellation(&self, cancellation: &Cancellation) -> Result<()> {
        if self.project.is_none() {
            qemu::probe(self, cancellation)
        } else {
            qemu::probe(
                &Self {
                    machine: self.machine,
                    runner: Arc::clone(&self.runner),
                    fixed: Arc::clone(&self.fixed),
                    project: None,
                },
                cancellation,
            )
        }
    }

    /// Returns the trusted execution and bootstrap profile for this attempt.
    #[must_use]
    pub fn profile(&self) -> &TrustedProfile {
        &self.runner.profile
    }

    /// Returns the versioned boot composition digest for root reuse and recording.
    #[must_use]
    pub fn manifest_sha256(&self) -> [u8; 32] {
        self.identity().composition_sha256
    }

    /// Returns the signed overlay length; reserve another three bytes for worst-case alignment.
    #[must_use]
    pub fn overlay_bytes(&self) -> u64 {
        self.runner.overlay_bytes
    }

    /// Returns the extra per-attempt peak of the selected boot files, including alignment.
    #[must_use]
    pub fn temporary_peak_bytes(&self) -> u64 {
        self.selected().temporary_peak_bytes
    }

    /// Returns the selected source without consulting the guest or mutable paths.
    #[must_use]
    pub fn source(&self) -> &BootSource {
        &self.identity().source
    }

    /// Returns the provenance and digests of the inputs actually selected for this attempt.
    #[must_use]
    pub fn identity(&self) -> &BootIdentity {
        &self.selected().identity
    }

    pub(super) fn kernel(&self) -> &File {
        &self.selected().kernel
    }

    pub(super) fn initrd(&self) -> &File {
        &self.selected().initrd
    }

    pub(super) fn machine(&self) -> &Machine {
        &self.machine
    }

    fn selected(&self) -> &BootFiles {
        self.project.as_deref().unwrap_or(&self.fixed)
    }
}

enum Provenance {
    Fixed {
        manifest_sha256: [u8; 32],
    },
    Project {
        repository: String,
        rpm_sha256: [u8; 32],
        cmdline_sha256: Option<[u8; 32]>,
        console: Option<String>,
    },
}

fn identity(
    runner: &RunnerProfile,
    machine: &Machine,
    provenance: Provenance,
    kernel_sha256: [u8; 32],
    initrd_sha256: [u8; 32],
) -> BootIdentity {
    let mut digest = Sha256::new();
    digest.update(b"obsr-kvm-boot-composition-v2\0");
    digest.update(runner.manifest_sha256);
    let (source, cmdline_sha256, console_hint) = match provenance {
        Provenance::Fixed { manifest_sha256 } => {
            digest.update(b"fixed\0");
            digest.update(manifest_sha256);
            (BootSource::Fixed, None, None)
        }
        Provenance::Project {
            repository,
            rpm_sha256,
            cmdline_sha256,
            console,
        } => {
            digest.update(b"project\0");
            digest.update(rpm_sha256);
            (
                BootSource::Project {
                    repository,
                    rpm_sha256,
                },
                cmdline_sha256,
                console,
            )
        }
    };
    digest.update(kernel_sha256);
    digest.update(initrd_sha256);
    BootIdentity {
        source,
        architecture: ARCH,
        machine: machine.model,
        transport: TRANSPORT,
        kernel_sha256,
        initrd_sha256,
        overlay_sha256: runner.overlay_sha256,
        profile_sha256: runner.profile_sha256,
        composition_sha256: digest.finalize().into(),
        cmdline_sha256,
        console_hint,
    }
}

fn hash_file(file: &File, bytes: u64) -> Result<[u8; 32]> {
    let mut hash = Sha256::new();
    let mut offset = 0;
    let mut buffer = [0; 32 * 1024];
    while offset < bytes {
        let count = (bytes - offset).min(buffer.len() as u64) as usize;
        let chunk = &mut buffer[..count];
        file.read_exact_at(chunk, offset)
            .context("read pinned KVM boot file")?;
        hash.update(chunk);
        offset += count as u64;
    }
    Ok(hash.finalize().into())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt as _;

    use obsr_proto::builder::v1::IsolationClass;

    use super::*;

    fn image(bytes: &[u8], sealed: bool) -> Result<File> {
        let file = bundle::boot_memfd("obsr-test-boot")?;
        file.write_all_at(bytes, 0)?;
        if sealed {
            bundle::seal(&file)?;
        }
        Ok(file)
    }

    #[test]
    fn project_plan_seals_the_original_extraction_fd_and_preserves_fixed_selection() -> Result<()> {
        let Some(machine) = Machine::for_architecture(ARCH) else {
            return Ok(());
        };
        let runner = RunnerProfile {
            profile: TrustedProfile {
                id: "profile".into(),
                bootstrap_id: "bootstrap".into(),
                bootstrap_sha256: [1; 32],
                isolation: IsolationClass::Kvm,
                architecture: ARCH.into(),
            },
            overlay: image(b"runner", true)?,
            overlay_bytes: 6,
            overlay_sha256: Sha256::digest(b"runner").into(),
            manifest_sha256: [2; 32],
            profile_sha256: [3; 32],
        };
        let fixed = BootPlan {
            machine,
            fixed: Arc::new(BootFiles {
                kernel: image(b"fixed kernel", true)?,
                initrd: image(b"fixed initrd", true)?,
                identity: identity(
                    &runner,
                    &machine,
                    Provenance::Fixed {
                        manifest_sha256: [4; 32],
                    },
                    Sha256::digest(b"fixed kernel").into(),
                    Sha256::digest(b"fixed initrd").into(),
                ),
                temporary_peak_bytes: 0,
            }),
            runner: Arc::new(runner),
            project: None,
        };
        let pair = |initrd| -> Result<ProjectPair> {
            Ok(ProjectPair {
                kernel: image(b"project kernel", true)?,
                initrd,
                rpm_sha256: [5; 32],
                repository: "project/standard".into(),
                cmdline_sha256: None,
                console: Some("virtio".into()),
            })
        };
        let raw = image(b"raw", false)?;
        let original_inode = raw.metadata()?.ino();
        let plan = fixed.with_project(pair(raw)?)?;
        assert_eq!(plan.initrd().metadata()?.ino(), original_inode);
        assert!(plan.initrd().write_all_at(b"replace", 0).is_err());
        let mut combined = [0; 10];
        plan.initrd().read_exact_at(&mut combined, 0)?;
        assert_eq!(&combined, b"raw\0runner");
        assert_eq!(plan.temporary_peak_bytes(), 24);
        assert_eq!(
            plan.identity().initrd_sha256,
            <[u8; 32]>::from(Sha256::digest(b"raw"))
        );
        assert_ne!(plan.manifest_sha256(), fixed.manifest_sha256());
        assert_eq!(fixed.source(), &BootSource::Fixed);
        assert_eq!(fixed.initrd().metadata()?.len(), 12);
        assert!(fixed.with_project(pair(image(b"raw", true)?)?).is_err());
        Ok(())
    }
}
