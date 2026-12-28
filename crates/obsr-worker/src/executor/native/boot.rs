//! Bind an attempt to the boot inputs of its validated object disk.

use std::{fs::File, path::Path};

use anyhow::{Context as _, Result, ensure};
use obsr_builder::{
    core::{ValidatedSpec, ValidationError},
    driver::{Cancellation, ReapError},
    kvm::{
        self, BootError, BootPlan, BootSource, BootStage, HostBootError,
        PROJECT_BOOT_EXTRACTOR_MEMORY_BYTES, PROJECT_BOOT_PAIR_MAX_BYTES, SelectionError,
    },
};
use obsr_proto::worker::v1::{BootFailure, JobOutcome};
use obsr_storage_client::worker::DataPlaneError;

use crate::{config::NativeBootPolicy, inputs};

/// The filesystem charge includes staging, the object disk and peak boot bytes.
const BLOCK: u64 = 4096;

pub(super) fn input_remaining(total: u64, staged: u64, objects: u64) -> Option<u64> {
    total
        .checked_sub(staged)?
        .checked_sub(objects.checked_next_multiple_of(BLOCK)?)
}

pub(super) fn extraction_headroom(remaining: u64, overlay: u64) -> u64 {
    // Zero still allows a candidate-free job to use the fixed pair; a present
    // candidate must fit, including the overlay and worst-case initrd padding.
    remaining.saturating_sub(overlay.saturating_add(3))
}

pub(super) fn memory_reservation(input: u64, overlay: u64) -> Option<u64> {
    let files = PROJECT_BOOT_PAIR_MAX_BYTES
        .checked_add(overlay)?
        .checked_add(3)?;
    input
        .min(files)
        .checked_add(PROJECT_BOOT_EXTRACTOR_MEMORY_BYTES)
}

pub(super) fn select(
    fixed: &BootPlan,
    policy: NativeBootPolicy,
    spec: &ValidatedSpec,
    objects: &File,
    remaining: u64,
    cancellation: &Cancellation,
    group: Option<&Path>,
) -> Result<Option<BootPlan>> {
    if policy == NativeBootPolicy::PinnedOnly {
        return Ok(None);
    }
    let Some(pair) = kvm::select_project_kernel_in_cgroup(
        spec,
        objects,
        extraction_headroom(remaining, fixed.overlay_bytes()),
        cancellation,
        group,
    )?
    else {
        return Ok(None);
    };
    let plan = fixed.with_project(pair).map_err(SelectionError::Host)?;
    ensure!(
        plan.temporary_peak_bytes() <= remaining,
        SelectionError::Project(anyhow::anyhow!(
            "project boot files exceed the remaining input budget"
        ))
    );
    Ok(Some(plan))
}

pub(super) fn record(run: &str, policy: NativeBootPolicy, plan: &BootPlan) {
    let boot = plan.identity();
    let (source, repository, rpm) = match &boot.source {
        BootSource::Fixed => ("fixed", None, None),
        BootSource::Project {
            repository,
            rpm_sha256,
        } => (
            "project",
            Some(repository.as_str()),
            Some(hex::encode(rpm_sha256)),
        ),
    };
    tracing::info!(
        run,
        ?policy,
        source,
        repository,
        rpm,
        isa = boot.architecture,
        machine = boot.machine,
        transport = boot.transport,
        kernel = %hex::encode(boot.kernel_sha256),
        initrd = %hex::encode(boot.initrd_sha256),
        overlay = %hex::encode(boot.overlay_sha256),
        profile = %hex::encode(boot.profile_sha256),
        composition = %hex::encode(boot.composition_sha256),
        stage = ?BootStage::Select,
        "selected native KVM boot inputs"
    );
}

pub(super) struct Settlement {
    pub(super) outcome: JobOutcome,
    pub(super) stage: Option<BootFailure>,
    pub(super) retain_reason: Option<&'static str>,
}

impl Settlement {
    pub(super) const fn project(stage: BootFailure) -> Self {
        Self {
            outcome: JobOutcome::Failed,
            stage: Some(stage),
            retain_reason: None,
        }
    }

    pub(super) const fn plain(outcome: JobOutcome) -> Self {
        Self {
            outcome,
            stage: None,
            retain_reason: None,
        }
    }
}

fn selection_failure(error: &SelectionError) -> Settlement {
    match error {
        SelectionError::Project(_) => Settlement::project(BootFailure::Input),
        SelectionError::Storage(_) => storage_failure(&DataPlaneError::DigestMismatch),
        SelectionError::Host(_) => Settlement::plain(JobOutcome::Badhost),
        SelectionError::Canceled => Settlement::plain(JobOutcome::Failed),
        SelectionError::ExitUnconfirmed { selection, .. } => {
            let mut result = selection_failure(selection);
            result.retain_reason = Some("unreaped_process");
            result
        }
    }
}

fn storage_failure(error: &DataPlaneError) -> Settlement {
    Settlement::plain(inputs::classify(error).unwrap_or(JobOutcome::Failed))
}

pub(super) fn classify(error: &anyhow::Error, project: bool) -> Settlement {
    let stage = error.downcast_ref::<BootError>().map(|error| error.stage);
    let selection = error.downcast_ref::<SelectionError>().or_else(|| {
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<SelectionError>())
    });
    let mut result = if let Some(error) = selection {
        selection_failure(error)
    } else if let Some(error) = error.downcast_ref::<DataPlaneError>() {
        storage_failure(error)
    } else if error.is::<HostBootError>() {
        Settlement::plain(JobOutcome::Badhost)
    } else if stage == Some(BootStage::Select) && error.is::<ValidationError>() {
        Settlement::plain(JobOutcome::Failed)
    } else if let Some(stage) = stage.filter(|_| project) {
        Settlement::project(match stage {
            BootStage::Select => BootFailure::Input,
            BootStage::Launch => BootFailure::Launch,
            BootStage::Authenticate | BootStage::Ready => BootFailure::Handshake,
            BootStage::Start | BootStage::Report => BootFailure::Session,
        })
    } else if stage.is_none() && error.is::<std::io::Error>() {
        Settlement::plain(JobOutcome::Badhost)
    } else {
        Settlement::plain(JobOutcome::Failed)
    };
    if error.is::<ReapError>() {
        result.retain_reason = Some("unreaped_process");
    }
    result
}

pub(super) fn object_budget(total: u64, staged: u64) -> Result<u64> {
    Ok(
        input_remaining(total, staged, 0).context("native staged inputs exceed their budget")?
            / BLOCK
            * BLOCK,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_and_overlay_leave_only_checked_aligned_headroom() -> Result<()> {
        assert_eq!(object_budget(3 * BLOCK + 1, BLOCK)?, 2 * BLOCK);
        assert_eq!(input_remaining(3 * BLOCK, BLOCK, BLOCK + 1), Some(0));
        assert_eq!(input_remaining(3 * BLOCK - 1, BLOCK, BLOCK + 1), None);
        assert_eq!(input_remaining(u64::MAX, 0, u64::MAX), None);
        assert_eq!(extraction_headroom(1025, 1000), 22);
        assert_eq!(extraction_headroom(999, 1000), 0);
        assert_eq!(memory_reservation(1, u64::MAX), None);
        Ok(())
    }

    #[test]
    fn project_boot_failures_keep_the_stage_when_cleanup_fails() {
        for (stage, expected) in [
            (BootStage::Select, BootFailure::Input),
            (BootStage::Launch, BootFailure::Launch),
            (BootStage::Authenticate, BootFailure::Handshake),
            (BootStage::Ready, BootFailure::Handshake),
            (BootStage::Start, BootFailure::Session),
            (BootStage::Report, BootFailure::Session),
        ] {
            let error = anyhow::anyhow!("unverified guest")
                .context(BootError { stage })
                .context(ReapError::new(anyhow::anyhow!("not reaped")));
            let result = classify(&error, true);
            assert_eq!(result.outcome, JobOutcome::Failed);
            assert_eq!(result.stage, Some(expected));
            assert_eq!(result.retain_reason, Some("unreaped_process"));
            assert_eq!(classify(&error, false).stage, None);
        }
        let error = SelectionError::ExitUnconfirmed {
            selection: Box::new(SelectionError::Project(anyhow::anyhow!("bad RPM"))),
            cleanup: ReapError::new(anyhow::anyhow!("extractor not reaped")),
        }
        .into();
        let result = classify(&error, false);
        assert_eq!(result.stage, Some(BootFailure::Input));
        assert_eq!(result.retain_reason, Some("unreaped_process"));
    }

    #[test]
    fn verification_timeout_is_project_input_failure_but_corruption_and_cancellation_are_not() {
        for (error, outcome, stage) in [
            (
                SelectionError::Project(anyhow::anyhow!("project RPM extraction timed out")),
                JobOutcome::Failed,
                Some(BootFailure::Input),
            ),
            (
                SelectionError::Storage(anyhow::anyhow!("corrupt object")),
                JobOutcome::Badhost,
                None,
            ),
            (SelectionError::Canceled, JobOutcome::Failed, None),
        ] {
            let error = anyhow::Error::from(error).context(BootError {
                stage: BootStage::Select,
            });
            // Selection failed before a project BootPlan could be created.
            let result = classify(&error, false);
            assert_eq!(result.outcome, outcome);
            assert_eq!(result.stage, stage);
            assert_eq!(result.retain_reason, None);
        }
    }
}
