// SPDX-License-Identifier: GPL-2.0-or-later

use std::{env::consts::ARCH, fs::File, os::unix::fs::FileExt as _, path::Path, sync::Arc};

use anyhow::{Context as _, Result};
use sha2::{Digest as _, Sha256};

use super::{
    bundle::{
        self, DEFAULT_RUNNER_PATH, Fallback, Machine, PinnedSource, RunnerProfile, TRANSPORT,
    },
    extract::ProjectPair,
    overlay, qemu,
};
use crate::{core::TrustedProfile, driver::Cancellation};

/// Provenance of the kernel and raw initrd chosen for one native VM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootSource {
    /// Host-managed fixed pair, also used by the admission probe.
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
    /// Native architecture selected by the host-managed runner.
    pub architecture: &'static str,
    /// QEMU platform used for this architecture.
    pub machine: &'static str,
    /// Authenticated guest transport.
    pub transport: &'static str,
    /// SHA-256 of the exact kernel handed to QEMU.
    pub kernel_sha256: [u8; 32],
    /// SHA-256 of the raw initrd before adding the runner overlay.
    pub initrd_sha256: [u8; 32],
    /// SHA-256 of the host-managed runner overlay.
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
    /// Load the host-managed runner archive and fixed kernel/initrd pair.
    ///
    /// When `runner` is `None`, defaults to [`DEFAULT_RUNNER_PATH`].
    /// When `fallback` is `None`, opens only the dedicated `/boot/kernel.obs.guest`
    /// and `/boot/initrd.obs.guest` pair (never scanning generic host kernels or
    /// following symlinks).
    ///
    /// # Errors
    /// Rejects untrusted mounts/owners/permissions, symlinks, legacy directories,
    /// concurrent file mutations, architecture/protocol mismatches, and invalid images.
    pub fn load(runner: Option<&Path>, fallback: Option<(&Path, &Path)>) -> Result<Self> {
        let machine =
            Machine::for_architecture(ARCH).context("unsupported native KVM architecture")?;
        let runner_path = runner.unwrap_or(Path::new(DEFAULT_RUNNER_PATH));
        // Pin all three host-managed FDs before copying any of them into sealed memfds.
        let runner_src = bundle::open_trusted_file(runner_path, "runner")?;
        let (kernel_src, initrd_src) = match fallback {
            Some((kernel, initrd)) => (
                bundle::open_trusted_file(kernel, "fallback kernel")?,
                bundle::open_trusted_file(initrd, "fallback initrd")?,
            ),
            None => bundle::open_dedicated_fallback()?,
        };
        Self::from_pinned(machine, &runner_src, &kernel_src, &initrd_src)
    }

    pub(super) fn from_pinned(
        machine: Machine,
        runner_src: &PinnedSource,
        kernel_src: &PinnedSource,
        initrd_src: &PinnedSource,
    ) -> Result<Self> {
        let runner =
            RunnerProfile::from_pinned(runner_src).context("load host-managed runner archive")?;
        let Fallback {
            kernel,
            initrd,
            kernel_sha256,
            initrd_sha256,
        } = Fallback::from_pinned(kernel_src, initrd_src)
            .context("load host-managed fallback kernel/initrd pair")?;
        overlay::combine(&initrd, &runner.overlay, runner.overlay_bytes)
            .context("compose fixed KVM initrd")?;
        let identity = identity(
            &runner,
            &machine,
            Provenance::Fixed,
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

    /// Confirm native KVM and authenticated guest readiness using only the fixed pair.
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
    pub fn composition_sha256(&self) -> [u8; 32] {
        self.identity().composition_sha256
    }

    /// Returns the runner overlay length; reserve another three bytes for worst-case alignment.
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
    Fixed,
    Project {
        repository: String,
        rpm_sha256: [u8; 32],
        cmdline_sha256: Option<[u8; 32]>,
        console: Option<String>,
    },
}

fn update_len_prefixed(digest: &mut Sha256, value: &[u8]) {
    digest.update((value.len() as u64).to_le_bytes());
    digest.update(value);
}

fn identity(
    runner: &RunnerProfile,
    machine: &Machine,
    provenance: Provenance,
    kernel_sha256: [u8; 32],
    initrd_sha256: [u8; 32],
) -> BootIdentity {
    let mut digest = Sha256::new();
    digest.update(b"obsr-kvm-boot-composition-v3\0");
    update_len_prefixed(&mut digest, ARCH.as_bytes());
    update_len_prefixed(&mut digest, machine.model.as_bytes());
    update_len_prefixed(&mut digest, TRANSPORT.as_bytes());
    digest.update(runner.overlay_sha256);
    digest.update(runner.profile_sha256);
    let (source, cmdline_sha256, console_hint) = match provenance {
        Provenance::Fixed => {
            update_len_prefixed(&mut digest, b"fixed");
            (BootSource::Fixed, None, None)
        }
        Provenance::Project {
            repository,
            rpm_sha256,
            cmdline_sha256,
            console,
        } => {
            update_len_prefixed(&mut digest, b"project");
            update_len_prefixed(&mut digest, repository.as_bytes());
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
    use std::{fs, os::unix::fs::MetadataExt as _};

    use obsr_proto::builder::v1::IsolationClass;

    use super::{bundle::test_fixtures::*, *};

    fn image(bytes: &[u8], sealed: bool) -> Result<File> {
        let file = bundle::boot_memfd("obsr-test-boot")?;
        file.write_all_at(bytes, 0)?;
        if sealed {
            bundle::seal(&file)?;
        }
        Ok(file)
    }

    fn pinned_file(dir: &Path, name: &str, bytes: &[u8]) -> Result<PinnedSource> {
        let path = dir.join(name);
        fs::write(&path, bytes)?;
        let file = File::open(&path)?;
        let metadata = file.metadata()?;
        Ok(PinnedSource { file, metadata })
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
                    Provenance::Fixed,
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
        assert_ne!(plan.composition_sha256(), fixed.composition_sha256());
        assert_eq!(fixed.source(), &BootSource::Fixed);
        assert_eq!(fixed.initrd().metadata()?.len(), 12);
        assert!(fixed.with_project(pair(image(b"raw", true)?)?).is_err());
        Ok(())
    }

    #[test]
    fn composition_v3_is_path_independent_and_changes_on_any_component_swap() -> Result<()> {
        let Some(machine) = Machine::for_architecture(ARCH) else {
            return Ok(());
        };
        let dir_a = tempfile::tempdir()?;
        let dir_b = tempfile::tempdir()?;
        let runner_a = runner_archive("native", ARCH)?;
        let runner_alt = runner_archive("native-alt", ARCH)?;
        let kernel_a = native_kernel(1);
        let kernel_b = native_kernel(2);
        let initrd_a = bare_initrd(None)?;
        let initrd_b = bare_initrd(Some("alt"))?;

        let base_a = BootPlan::from_pinned(
            machine,
            &pinned_file(dir_a.path(), "r1.cpio", &runner_a)?,
            &pinned_file(dir_a.path(), "k1", &kernel_a)?,
            &pinned_file(dir_a.path(), "i1", &initrd_a)?,
        )?;
        let base_b = BootPlan::from_pinned(
            machine,
            &pinned_file(dir_b.path(), "renamed-runner.cpio", &runner_a)?,
            &pinned_file(dir_b.path(), "renamed-kernel", &kernel_a)?,
            &pinned_file(dir_b.path(), "renamed-initrd", &initrd_a)?,
        )?;
        assert_eq!(base_a.identity(), base_b.identity());
        assert_eq!(base_a.composition_sha256(), base_b.composition_sha256());

        let swap_runner = BootPlan::from_pinned(
            machine,
            &pinned_file(dir_a.path(), "r2.cpio", &runner_alt)?,
            &pinned_file(dir_a.path(), "k1b", &kernel_a)?,
            &pinned_file(dir_a.path(), "i1b", &initrd_a)?,
        )?;
        let swap_kernel = BootPlan::from_pinned(
            machine,
            &pinned_file(dir_a.path(), "r1b.cpio", &runner_a)?,
            &pinned_file(dir_a.path(), "k2", &kernel_b)?,
            &pinned_file(dir_a.path(), "i1c", &initrd_a)?,
        )?;
        let swap_initrd = BootPlan::from_pinned(
            machine,
            &pinned_file(dir_a.path(), "r1c.cpio", &runner_a)?,
            &pinned_file(dir_a.path(), "k1c", &kernel_a)?,
            &pinned_file(dir_a.path(), "i2", &initrd_b)?,
        )?;
        assert_ne!(
            swap_runner.composition_sha256(),
            base_a.composition_sha256()
        );
        assert_ne!(
            swap_kernel.composition_sha256(),
            base_a.composition_sha256()
        );
        assert_ne!(
            swap_initrd.composition_sha256(),
            base_a.composition_sha256()
        );
        Ok(())
    }
}
