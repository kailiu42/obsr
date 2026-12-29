//! Bind an attempt to the boot inputs of its validated object disk.

use std::{fs::File, path::Path};

use anyhow::{Context as _, Result};
use obsr_builder::{
    core::{ValidatedSpec, ValidationError},
    driver::{Cancellation, ReapError},
    kvm::{
        BootError, BootPlan, BootSource, BootStage, HostBootError,
        PROJECT_BOOT_EXTRACTOR_MEMORY_BYTES, PROJECT_BOOT_OVERLAY_MAX_BYTES,
        PROJECT_BOOT_PAIR_MAX_BYTES, SelectionError,
    },
};
use obsr_proto::worker::v1::{BootFailure, JobOutcome};
use obsr_storage_client::worker::DataPlaneError;

use crate::inputs;

/// The filesystem charge includes staging, the object disk and peak boot bytes.
const BLOCK: u64 = 4096;

pub(crate) fn input_remaining(total: u64, staged: u64, objects: u64) -> Option<u64> {
    total
        .checked_sub(staged)?
        .checked_sub(objects.checked_next_multiple_of(BLOCK)?)
}

pub(super) fn memory_reservation(input: u64) -> u64 {
    const MATERIAL: u64 = PROJECT_BOOT_PAIR_MAX_BYTES + PROJECT_BOOT_OVERLAY_MAX_BYTES + 3;
    input.min(MATERIAL) + PROJECT_BOOT_EXTRACTOR_MEMORY_BYTES
}

pub(crate) fn select(
    spec: &ValidatedSpec,
    objects: &File,
    remaining: u64,
    cancellation: &Cancellation,
    group: Option<&Path>,
) -> Result<BootPlan> {
    let plan = BootPlan::select(
        spec,
        objects,
        remaining,
        cancellation,
        group,
        include_bytes!(env!("OBSR_EMBEDDED_AGENT")),
        true,
    )?;
    Ok(plan)
}

pub(crate) fn record(run: &str, plan: &BootPlan) {
    let boot = plan.identity();
    let BootSource::Project {
        repository,
        rpm_sha256,
    } = &boot.source;
    tracing::info!(
        run,
        source = "project",
        repository = repository.as_str(),
        rpm = %hex::encode(rpm_sha256),
        isa = boot.architecture,
        machine = boot.machine,
        transport = boot.transport,
        kernel = %hex::encode(boot.kernel_sha256),
        initrd = %hex::encode(boot.initrd_sha256),
        overlay = %hex::encode(boot.overlay_sha256),
        profile = %hex::encode(boot.profile_sha256),
        agent = %hex::encode(boot.agent_sha256),
        agent_rpm = ?boot.agent_rpm_sha256.map(hex::encode),
        tool_closure = %hex::encode(boot.tool_closure_sha256),
        protocol_minor = boot.protocol_minor,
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

fn selection_error(error: &anyhow::Error) -> Option<&SelectionError> {
    error.downcast_ref::<SelectionError>().or_else(|| {
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<SelectionError>())
    })
}

pub(crate) fn needs_retention(error: &anyhow::Error) -> bool {
    error.is::<ReapError>()
        || matches!(
            selection_error(error),
            Some(SelectionError::ExitUnconfirmed { .. })
        )
}

pub(super) fn classify(error: &anyhow::Error) -> Settlement {
    let stage = error.downcast_ref::<BootError>().map(|error| error.stage);
    let mut result = if let Some(error) = selection_error(error) {
        selection_failure(error)
    } else if let Some(error) = error.downcast_ref::<DataPlaneError>() {
        storage_failure(error)
    } else if error.is::<HostBootError>() {
        Settlement::plain(JobOutcome::Badhost)
    } else if stage == Some(BootStage::Select) && error.is::<ValidationError>() {
        Settlement::plain(JobOutcome::Failed)
    } else if let Some(stage) = stage {
        Settlement::project(match stage {
            BootStage::Select => BootFailure::Input,
            BootStage::Launch => BootFailure::Launch,
            BootStage::Authenticate | BootStage::Ready => BootFailure::Handshake,
            BootStage::Start | BootStage::Report => BootFailure::Session,
        })
    } else if error.is::<std::io::Error>() {
        Settlement::plain(JobOutcome::Badhost)
    } else {
        Settlement::plain(JobOutcome::Failed)
    };
    if error.is::<ReapError>() {
        result.retain_reason = Some("unreaped_process");
    }
    result
}

pub(crate) fn object_budget(total: u64, staged: u64) -> Result<u64> {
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
    fn staging_and_objects_leave_only_checked_aligned_boot_headroom() -> Result<()> {
        assert_eq!(object_budget(3 * BLOCK + 1, BLOCK)?, 2 * BLOCK);
        assert_eq!(input_remaining(3 * BLOCK, BLOCK, BLOCK + 1), Some(0));
        assert_eq!(input_remaining(3 * BLOCK - 1, BLOCK, BLOCK + 1), None);
        assert_eq!(input_remaining(u64::MAX, 0, u64::MAX), None);
        assert_eq!(
            memory_reservation(1),
            1 + PROJECT_BOOT_EXTRACTOR_MEMORY_BYTES
        );
        assert_eq!(
            memory_reservation(u64::MAX),
            PROJECT_BOOT_PAIR_MAX_BYTES
                + PROJECT_BOOT_OVERLAY_MAX_BYTES
                + 3
                + PROJECT_BOOT_EXTRACTOR_MEMORY_BYTES
        );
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
            let result = classify(&error);
            assert_eq!(result.outcome, JobOutcome::Failed);
            assert_eq!(result.stage, Some(expected));
            assert_eq!(result.retain_reason, Some("unreaped_process"));
        }
        let error = SelectionError::ExitUnconfirmed {
            selection: Box::new(SelectionError::Project(anyhow::anyhow!("bad RPM"))),
            cleanup: ReapError::new(anyhow::anyhow!("extractor not reaped")),
        }
        .into();
        assert!(needs_retention(&error));
        let result = classify(&error);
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
            let result = classify(&error);
            assert_eq!(result.outcome, outcome);
            assert_eq!(result.stage, stage);
            assert_eq!(result.retain_reason, None);
        }
    }
}
