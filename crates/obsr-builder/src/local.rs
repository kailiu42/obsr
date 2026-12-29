// SPDX-License-Identifier: GPL-2.0-or-later

//! Local-only persistent build roots. The caller owns locking, snapshots and publication.

mod container;
mod inputs;
mod root;
pub(crate) mod session;
#[cfg(test)]
mod tests;

pub use crate::driver::ReapError;
pub use container::{ContainerConnection, ContainerLaunch, ContainerLauncher};
pub use inputs::{Dependency, InputObject, InstallFlags, PublicInputs, PublicOrigin, Source};
pub use root::{CleanInstall, FreshRoot, RootIdentity, WorkRoot};
pub use session::{PtyInput, PtyIo, PtySignal, ShellExit};

use std::{
    io::{Read, Write},
    path::Path,
    str::FromStr,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use obsr_proto::builder::v1::{self, Outcome, RecipeFormat, StopReason, envelope::Body};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use crate::{
    core::{Budget, TrustedProfile},
    driver::{self, Cancellation, RunPlan, RunRequest},
    kvm::{self, BootPlan, VmBudget},
};

use inputs::Inputs;
pub(crate) use root::RootStamp;
use root::Target;

/// Trusted runtime image and root mapping identity, independent of recipe input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalProfile {
    trusted: TrustedProfile,
    fingerprint: [u8; 32],
}

impl LocalProfile {
    /// Bind a local profile to the exact verified KVM boot plan.
    #[must_use]
    pub fn kvm(boot: &BootPlan) -> Self {
        Self {
            trusted: boot.profile().clone(),
            fingerprint: boot.composition_sha256(),
        }
    }

    /// Bind an OCI profile to a caller-verified immutable image and UID/GID mapping.
    ///
    /// `mapping_id` must fingerprint the image digest and effective mapping.
    #[must_use]
    pub fn container(
        id: String,
        bootstrap_id: String,
        bootstrap_sha256: [u8; 32],
        architecture: String,
        mapping_id: [u8; 32],
    ) -> Self {
        let mut digest = Sha256::new();
        digest.update(b"obsr-local-container-profile-v1\0");
        for component in [
            id.as_bytes(),
            bootstrap_id.as_bytes(),
            architecture.as_bytes(),
        ] {
            digest.update((component.len() as u64).to_le_bytes());
            digest.update(component);
        }
        digest.update(bootstrap_sha256);
        digest.update(mapping_id);
        Self {
            trusted: TrustedProfile {
                id,
                bootstrap_id,
                bootstrap_sha256,
                architecture,
                isolation: v1::IsolationClass::Container,
            },
            fingerprint: digest.finalize().into(),
        }
    }

    fn check(&self, budget: LocalBudget, backend: &Backend<'_>) -> Result<()> {
        match (self.trusted.isolation, backend) {
            (v1::IsolationClass::Container, Backend::Container(_)) => ensure!(
                budget.disk_bytes == budget.root_bytes,
                "container root must be capped at the usable root budget"
            ),
            (v1::IsolationClass::Kvm, Backend::Kvm(bundle)) => ensure!(
                &self.trusted == bundle.profile()
                    && self.fingerprint == bundle.composition_sha256(),
                "local KVM profile does not match the verified boot plan"
            ),
            _ => bail!("local root profile and backend do not match"),
        }
        Ok(())
    }
}

/// Explicit ceilings for local execution, enforced by the isolation backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalBudget {
    /// CPU ceiling in thousandths of one CPU.
    pub cpu_millis: u64,
    /// Memory limit including runtime overhead.
    pub memory_bytes: u64,
    /// Usable root filesystem bytes.
    pub disk_bytes: u64,
    /// Logical size of the raw disk; equals `disk_bytes` for containers.
    pub root_bytes: u64,
    /// Maximum concurrent build jobs.
    pub jobs: u32,
    /// Maximum duration of one operation, including isolation launch.
    pub wall_timeout: Duration,
    /// Maximum startup handshake time.
    pub handshake_timeout: Duration,
    /// Maximum interval between runner heartbeats.
    pub heartbeat_timeout: Duration,
    /// Maximum period of runner log inactivity.
    pub log_idle_timeout: Duration,
    /// Hard limit on streamed logs.
    pub max_log_bytes: u64,
    /// Hard limit on staged output bytes.
    pub max_output_bytes: u64,
    /// Hard limit on staged output count.
    pub max_output_files: u32,
}

impl LocalBudget {
    fn validate(self) -> Result<()> {
        let now = Instant::now();
        for timeout in [
            self.wall_timeout,
            self.handshake_timeout,
            self.heartbeat_timeout,
            self.log_idle_timeout,
        ] {
            ensure!(
                timeout.as_millis() != 0
                    && u64::try_from(timeout.as_millis()).is_ok()
                    && now.checked_add(timeout).is_some(),
                "invalid local build timeout"
            );
        }
        ensure!(
            self.cpu_millis != 0
                && self.memory_bytes != 0
                && self.disk_bytes != 0
                && self.root_bytes >= self.disk_bytes
                && self.jobs != 0
                && self.max_log_bytes != 0
                && self.max_output_bytes != 0
                && self.max_output_files != 0,
            "invalid local execution budget"
        );
        Ok(())
    }

    fn resources(self) -> Budget {
        Budget {
            cpu_limit_millis: self.cpu_millis,
            memory_bytes: self.memory_bytes,
            disk_bytes: self.disk_bytes,
            jobs: self.jobs,
        }
    }

    fn vm(self) -> VmBudget {
        VmBudget {
            memory_bytes: self.memory_bytes,
            root_bytes: self.root_bytes,
            jobs: self.jobs,
        }
    }
}

/// Caller-owned stop signal, used for exactly one operation.
#[derive(Debug, Default)]
pub struct LocalCancellation(Cancellation);

impl LocalCancellation {
    /// Borrow the same stop signal for a fixed-pair health probe.
    #[must_use]
    pub fn as_driver(&self) -> &Cancellation {
        &self.0
    }

    /// Latch cancellation, including while waiting for terminal activity.
    pub fn cancel(&self) {
        self.0.stop(StopReason::Canceled);
    }

    fn check(&self) -> Result<()> {
        ensure!(self.0.reason().is_none(), "local operation canceled");
        Ok(())
    }
}

/// Events observable without depending on the private runner protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalEvent<'a> {
    /// Incremental log bytes in runner order.
    Log(&'a [u8]),
    /// A named phase started.
    PhaseStarted(&'static str),
    /// A named phase completed.
    PhaseEnded(&'static str),
}

fn emit(event: &Body, callback: &mut dyn FnMut(LocalEvent<'_>)) {
    match event {
        Body::Log(log) => callback(LocalEvent::Log(&log.data)),
        Body::PhaseStarted(phase) => {
            callback(LocalEvent::PhaseStarted(phase.phase().as_str_name()))
        }
        Body::PhaseEnded(phase) => callback(LocalEvent::PhaseEnded(phase.phase().as_str_name())),
        _ => {}
    }
}

/// Trusted local launcher selected by the caller, never by the recipe.
pub enum Backend<'a> {
    /// Built-in KVM launcher with the already verified boot plan.
    Kvm(&'a BootPlan),
    /// Caller-supplied rootless OCI launcher.
    Container(&'a mut dyn ContainerLauncher),
}

impl std::fmt::Debug for Backend<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Kvm(_) => "Kvm",
            Self::Container(_) => "Container",
        })
    }
}

/// Resources borrowed while the caller holds the root's exclusive lock.
pub struct Session<'a> {
    /// Isolation boundary and lifecycle provider.
    pub backend: Backend<'a>,
    /// Stop signal dedicated to this operation.
    pub cancellation: &'a LocalCancellation,
    /// Nonblocking log and progress callback.
    pub events: &'a mut dyn FnMut(LocalEvent<'_>),
    /// Private host directory for ephemeral objects and verified output.
    pub staging: &'a Path,
}

impl std::fmt::Debug for Session<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("backend", &self.backend)
            .field("cancellation", &self.cancellation)
            .field("staging", &self.staging)
            .finish_non_exhaustive()
    }
}

/// Verified build artifacts staged privately until the caller publishes or drops them.
#[derive(Debug)]
pub struct VerifiedOutputs(TempDir);

impl VerifiedOutputs {
    /// Directory with only the verified build products.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.0.path()
    }
}

/// Validated local inputs and their recipe-independent installation key.
#[derive(Debug)]
pub struct LocalRun {
    inputs: Inputs,
    profile: LocalProfile,
    budget: LocalBudget,
    check_source: &'static str,
}

impl LocalRun {
    /// Validate the public metadata against the selected native profile with recipe checks enabled.
    ///
    /// # Errors
    /// Rejects unsupported inputs, wrong profiles or invalid resource limits.
    pub fn new(inputs: PublicInputs, profile: LocalProfile, budget: LocalBudget) -> Result<Self> {
        Self::new_with_checks(inputs, profile, budget, None, None)
    }

    /// Validate local inputs with a recipe check policy.
    ///
    /// A one-run override takes precedence over the buildinfo snapshot; if both
    /// are absent, recipe checks are enabled. This policy does not change the
    /// installation or output verification.
    ///
    /// # Errors
    /// Rejects unsupported inputs, wrong profiles or invalid resource limits.
    pub fn new_with_checks(
        inputs: PublicInputs,
        profile: LocalProfile,
        budget: LocalBudget,
        snapshot_checks: Option<bool>,
        override_checks: Option<bool>,
    ) -> Result<Self> {
        budget.validate()?;
        let recipe_checks = override_checks.or(snapshot_checks).unwrap_or(true);
        Ok(Self {
            inputs: Inputs::new(inputs, &profile, budget, recipe_checks)?,
            profile,
            budget,
            check_source: match (override_checks, snapshot_checks) {
                (Some(_), _) => "override",
                (None, Some(_)) => "buildinfo",
                (None, None) => "default",
            },
        })
    }

    /// Key for finding a matching clean installation, independent of source contents.
    #[must_use]
    pub const fn install_key(&self) -> [u8; 32] {
        self.inputs.key
    }

    /// Initialize an empty target and install dependencies without staging the recipe.
    ///
    /// The caller must discard a target that does not produce [`CleanInstall`].
    ///
    /// # Errors
    /// Never returns a clean credential on cancellation, failure or uncertain cleanup.
    pub fn install(&self, root: FreshRoot<'_>, session: Session<'_>) -> Result<CleanInstall> {
        self.profile.check(self.budget, &session.backend)?;
        session.cancellation.check()?;
        let prepared = self.inputs.prepare(LocalMode::Install, &session)?;
        let identity = root.prepare(&self.profile, self.budget, self.inputs.key)?;
        self.run(root.0, identity, LocalMode::Install, session, prepared)?;
        Ok(CleanInstall(identity))
    }

    /// Build and verify products in a matching caller-owned COW root.
    ///
    /// # Errors
    /// Rejects invalid roots, failed builds, bad artifacts, cancellation or failed cleanup.
    pub fn build(&self, root: WorkRoot<'_>, session: Session<'_>) -> Result<VerifiedOutputs> {
        self.profile.check(self.budget, &session.backend)?;
        root.check(&self.profile, self.budget)?;
        ensure!(
            root.identity.stamp.key == self.inputs.key,
            "installation key mismatch"
        );
        let prepared = self.inputs.prepare(LocalMode::Build, &session)?;
        let result = self.run(
            root.target,
            root.identity,
            LocalMode::Build,
            session,
            prepared,
        )?;
        let staging = result.artifacts.context("missing verified output")?;
        let manifest = result
            .report
            .manifest
            .context("missing verified manifest")?;
        crate::runtime::verify_artifacts(
            staging.path(),
            &manifest,
            self.inputs.format,
            &self.profile.trusted.architecture,
        )?;
        Ok(VerifiedOutputs(staging))
    }

    fn run(
        &self,
        target: Target<'_>,
        identity: RootIdentity,
        mode: LocalMode,
        session: Session<'_>,
        prepared: inputs::Prepared,
    ) -> Result<driver::RunResult> {
        let inputs::Prepared {
            run_id,
            start,
            objects,
            path,
        } = prepared;
        let run_id = &run_id;
        if mode == LocalMode::Build {
            let message = format!(
                "local_run={run_id} engine=native-{:?} recipe_check_source={}\n",
                session.backend, self.check_source,
            );
            (session.events)(LocalEvent::Log(message.as_bytes()));
        }
        let request = RunRequest {
            run_id,
            start,
            objects: &objects,
            profile: &self.profile.trusted,
            staging: session.staging,
            cancellation: &session.cancellation.0,
        };
        let header = LocalStart::new(mode, identity.stamp, self.budget);
        let plan = if mode == LocalMode::Install {
            RunPlan::Install
        } else {
            RunPlan::BuildOnRoot
        };
        let callback = |event: &Body| emit(event, session.events);
        let result = match (target, session.backend) {
            (Target::Raw(root), Backend::Kvm(bundle)) => driver::execute_plan(
                request,
                |file, _| {
                    kvm::launch_local(
                        bundle,
                        self.budget.vm(),
                        session.staging,
                        &session.cancellation.0,
                        Some(file),
                        root,
                        header,
                        run_id,
                        self.budget.wall_timeout,
                        self.budget.handshake_timeout,
                    )
                },
                callback,
                plan,
            ),
            (Target::Directory(root), Backend::Container(launcher)) => driver::execute_plan(
                request,
                |_, _| {
                    container::launch(
                        launcher,
                        &self.profile,
                        self.budget,
                        header,
                        run_id,
                        root,
                        Some(&path),
                        mode == LocalMode::Install && self.inputs.format == RecipeFormat::Arch,
                        &session.cancellation.0,
                    )
                },
                callback,
                plan,
            ),
            _ => bail!("root representation does not match its local backend"),
        }?;
        ensure!(
            result.report.outcome() == Outcome::Success,
            "local {} failed: {}",
            mode.as_str(),
            result.report.outcome().as_str_name()
        );
        Ok(result)
    }
}

/// Reenter an existing local working root without a recipe, object table or network.
///
/// # Errors
/// Rejects an invalid root, cancellation, malformed terminal traffic or failed cleanup.
/// A [`ReapError`] means the caller must quarantine the root.
pub fn enter(
    root: WorkRoot<'_>,
    profile: LocalProfile,
    budget: LocalBudget,
    io: Session<'_>,
    tty: &mut dyn PtyIo,
) -> Result<ShellExit> {
    budget.validate()?;
    profile.check(budget, &io.backend)?;
    root.check(&profile, budget)?;
    io.cancellation.check()?;
    let deadline = Instant::now() + budget.wall_timeout;
    let run_id = format!("enter-{}", hex::encode(root::nonce()?));
    let header = LocalStart::new(LocalMode::Enter, root.identity.stamp, budget);
    let cancellation = &io.cancellation.0;
    let result = match (root.target, io.backend) {
        (Target::Raw(root), Backend::Kvm(bundle)) => {
            let mut vm = kvm::launch_local(
                bundle,
                budget.vm(),
                io.staging,
                cancellation,
                None,
                root,
                header,
                &run_id,
                budget.wall_timeout,
                budget.handshake_timeout,
            )?;
            let control = vm.pty();
            let result = session::enter(control, control, tty, cancellation, deadline);
            let cleanup = vm.finish(result.is_ok());
            ReapError::after(result, cleanup)
        }
        (Target::Directory(root), Backend::Container(launcher)) => {
            let container = container::launch(
                launcher,
                &profile,
                budget,
                header,
                &run_id,
                root,
                None,
                false,
                cancellation,
            )?;
            let result = session::enter(
                &container.output,
                &container.input,
                tty,
                cancellation,
                deadline,
            );
            container.finish(result.is_ok()).map_err(ReapError::new)?;
            result
        }
        _ => bail!("root representation does not match its local backend"),
    }?;
    ensure!(
        cancellation.seal(),
        "local shell canceled before isolation exited"
    );
    Ok(result)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalMode {
    Install,
    Build,
    Enter,
}

impl LocalMode {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Build => "build",
            Self::Enter => "enter",
        }
    }
}

impl FromStr for LocalMode {
    type Err = anyhow::Error;

    fn from_str(mode: &str) -> Result<Self> {
        match mode {
            "install" => Ok(Self::Install),
            "build" => Ok(Self::Build),
            "enter" => Ok(Self::Enter),
            _ => bail!("unknown local runner operation"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LocalStart {
    pub(crate) mode: LocalMode,
    pub(crate) stamp: RootStamp,
    pub(crate) budget: Budget,
    pub(crate) wall_timeout_ms: u64,
}

impl LocalStart {
    const SIZE: usize = 97;

    fn new(mode: LocalMode, stamp: RootStamp, budget: LocalBudget) -> Self {
        Self {
            mode,
            stamp,
            budget: budget.resources(),
            wall_timeout_ms: budget.wall_timeout.as_millis() as u64,
        }
    }

    pub(crate) fn read(input: &mut dyn Read) -> Result<Self> {
        let mut bytes = [0; Self::SIZE];
        input.read_exact(&mut bytes)?;
        ensure!(&bytes[..4] == b"OLR1", "invalid local root header");
        let mode = match bytes[4] {
            1 => LocalMode::Install,
            2 => LocalMode::Build,
            3 => LocalMode::Enter,
            _ => bail!("invalid local root operation"),
        };
        let value = |offset| -> Result<u64> {
            Ok(u64::from_le_bytes(bytes[offset..offset + 8].try_into()?))
        };
        let result = Self {
            mode,
            stamp: RootStamp::decode(bytes[5..61].try_into()?),
            budget: Budget {
                cpu_limit_millis: value(61)?,
                memory_bytes: value(69)?,
                disk_bytes: value(77)?,
                jobs: u32::from_le_bytes(bytes[85..89].try_into()?),
            },
            wall_timeout_ms: value(89)?,
        };
        ensure!(
            result.budget.cpu_limit_millis > 0
                && result.budget.memory_bytes > 0
                && result.budget.disk_bytes > 0
                && result.budget.jobs > 0
                && result.wall_timeout_ms > 0
                && result.stamp.root_bytes >= result.budget.disk_bytes,
            "invalid local runner limits"
        );
        Ok(result)
    }

    pub(crate) fn write(&self, out: &mut dyn Write) -> Result<()> {
        let bytes = self.encode();
        out.write_all(&bytes)?;
        out.flush()?;
        Ok(())
    }

    fn encode(&self) -> [u8; Self::SIZE] {
        let mut bytes = [0; Self::SIZE];
        bytes[..4].copy_from_slice(b"OLR1");
        bytes[4] = match self.mode {
            LocalMode::Install => 1,
            LocalMode::Build => 2,
            LocalMode::Enter => 3,
        };
        bytes[5..61].copy_from_slice(&self.stamp.encode());
        bytes[61..69].copy_from_slice(&self.budget.cpu_limit_millis.to_le_bytes());
        bytes[69..77].copy_from_slice(&self.budget.memory_bytes.to_le_bytes());
        bytes[77..85].copy_from_slice(&self.budget.disk_bytes.to_le_bytes());
        bytes[85..89].copy_from_slice(&self.budget.jobs.to_le_bytes());
        bytes[89..97].copy_from_slice(&self.wall_timeout_ms.to_le_bytes());
        bytes
    }
}
