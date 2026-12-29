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
        crate::EMBEDDED_AGENT,
        true,
    )?;
    Ok(plan)
}

pub(super) fn record(run: &str, spec: &ValidatedSpec, plan: &BootPlan) {
    let boot = plan.identity();
    let spec = spec.spec();
    let target = spec.target.as_ref();
    let BootSource::Project {
        repository,
        object_sha256,
        format,
    } = &boot.source;
    tracing::info!(
        run,
        source = "project",
        repository = repository.as_str(),
        target_project = target.map(|target| target.project.as_str()),
        target_repository = target.map(|target| target.repository.as_str()),
        target_arch = spec.target_arch.as_str(),
        format = format.as_str_name(),
        object = %hex::encode(object_sha256),
        isa = boot.architecture,
        machine = boot.machine,
        transport = boot.transport,
        kernel = %hex::encode(boot.kernel_sha256),
        initrd = %hex::encode(boot.initrd_sha256),
        overlay = %hex::encode(boot.overlay_sha256),
        final_initrd = %hex::encode(boot.final_initrd_sha256),
        profile = %hex::encode(boot.profile_sha256),
        agent = %hex::encode(boot.agent_sha256),
        agent_object = ?boot.agent_object_sha256.map(hex::encode),
        protocol_minor = boot.protocol_minor,
        composition = %hex::encode(boot.composition_sha256),
        stage = ?BootStage::Select,
        "selected native KVM boot inputs"
    );
}

pub(super) struct Settlement {
    pub(super) outcome: JobOutcome,
    pub(super) stage: Option<BootFailure>,
    pub(super) authority: Option<&'static str>,
    pub(super) retain_reason: Option<&'static str>,
}

impl Settlement {
    pub(super) const fn project(stage: BootFailure) -> Self {
        Self {
            outcome: JobOutcome::Failed,
            stage: Some(stage),
            authority: Some("project"),
            retain_reason: None,
        }
    }

    pub(super) const fn plain(outcome: JobOutcome) -> Self {
        Self {
            outcome,
            stage: None,
            authority: None,
            retain_reason: None,
        }
    }

    pub(super) const fn attributed_to(mut self, authority: &'static str) -> Self {
        self.authority = Some(authority);
        self
    }
}

fn selection_failure(error: &SelectionError) -> Settlement {
    match error {
        SelectionError::Project(_) => Settlement::project(BootFailure::Input),
        SelectionError::Storage(_) => storage_failure(&DataPlaneError::DigestMismatch),
        SelectionError::Host(_) => Settlement::plain(JobOutcome::Badhost).attributed_to("host"),
        SelectionError::Canceled => {
            Settlement::plain(JobOutcome::Failed).attributed_to("controller")
        }
        SelectionError::ExitUnconfirmed { selection, .. } => {
            let mut result = selection_failure(selection);
            result.retain_reason = Some("unreaped_process");
            result
        }
    }
}

fn storage_failure(error: &DataPlaneError) -> Settlement {
    Settlement::plain(inputs::classify(error).unwrap_or(JobOutcome::Failed))
        .attributed_to("storage")
}

fn selection_error(error: &anyhow::Error) -> Option<&SelectionError> {
    error.downcast_ref::<SelectionError>().or_else(|| {
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<SelectionError>())
    })
}

pub(super) fn phase(error: &anyhow::Error) -> Option<BootStage> {
    error.downcast_ref::<BootError>().map(|error| error.stage)
}

pub(super) fn classify(error: &anyhow::Error) -> Settlement {
    let stage = phase(error);
    let mut result = if let Some(error) = selection_error(error) {
        selection_failure(error)
    } else if let Some(error) = error.downcast_ref::<DataPlaneError>() {
        storage_failure(error)
    } else if error.is::<HostBootError>() {
        Settlement::plain(JobOutcome::Badhost).attributed_to("host")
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
        Settlement::plain(JobOutcome::Badhost).attributed_to("host")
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
        let result = classify(&error);
        assert_eq!(result.stage, Some(BootFailure::Input));
        assert_eq!(result.retain_reason, Some("unreaped_process"));
    }

    #[test]
    fn verification_timeout_is_project_input_failure_but_corruption_and_cancellation_are_not() {
        for (error, outcome, stage, authority) in [
            (
                SelectionError::Project(anyhow::anyhow!("project RPM extraction timed out")),
                JobOutcome::Failed,
                Some(BootFailure::Input),
                "project",
            ),
            (
                SelectionError::Project(anyhow::Error::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "multiple or conflicting boot objects",
                ))),
                JobOutcome::Failed,
                Some(BootFailure::Input),
                "project",
            ),
            (
                SelectionError::Storage(anyhow::anyhow!("corrupt object")),
                JobOutcome::Badhost,
                None,
                "storage",
            ),
            (
                SelectionError::Canceled,
                JobOutcome::Failed,
                None,
                "controller",
            ),
        ] {
            let error = anyhow::Error::from(error).context(BootError {
                stage: BootStage::Select,
            });
            // Selection failed before a project BootPlan could be created.
            let result = classify(&error);
            assert_eq!(result.outcome, outcome);
            assert_eq!(result.stage, stage);
            assert_eq!(result.authority, Some(authority));
            assert_eq!(phase(&error), Some(BootStage::Select));
            assert_eq!(result.retain_reason, None);
        }
    }
}
