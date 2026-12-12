use obsr_db::build::jobs::CancelMode;
use obsr_model::types::BuildOutcome;
use obsr_proto::worker::v1::{CancelMode as WireCancel, JobOutcome};

/// Keeps the strongest cancellation request: discard, then kill, then bad host.
#[must_use]
pub const fn merge(a: CancelMode, b: CancelMode) -> CancelMode {
    a.stronger(b)
}

/// Whether a valid worker outcome can be committed under the current cancellation.
#[must_use]
pub fn outcome_allowed(cancel: Option<CancelMode>, outcome: &BuildOutcome) -> bool {
    match cancel {
        None => wire_outcome(outcome).is_some(),
        Some(CancelMode::Kill) => matches!(outcome, BuildOutcome::Failed),
        Some(CancelMode::BadHost) => matches!(outcome, BuildOutcome::BadHost),
        Some(CancelMode::Discard) => false,
    }
}

/// Encodes a durable cancellation for the worker stream.
#[must_use]
pub const fn wire_cancel(mode: CancelMode) -> WireCancel {
    match mode {
        CancelMode::Kill => WireCancel::Kill,
        CancelMode::Discard => WireCancel::Discard,
        CancelMode::BadHost => WireCancel::Badhost,
    }
}

/// Decodes a wire cancellation; the unspecified mode carries no cancellation.
#[must_use]
pub const fn model_cancel(mode: WireCancel) -> Option<CancelMode> {
    match mode {
        WireCancel::Unspecified => None,
        WireCancel::Kill => Some(CancelMode::Kill),
        WireCancel::Discard => Some(CancelMode::Discard),
        WireCancel::Badhost => Some(CancelMode::BadHost),
    }
}

/// Decodes a wire outcome; an unspecified value is not a worker result.
#[must_use]
pub const fn model_outcome(outcome: JobOutcome) -> Option<BuildOutcome> {
    match outcome {
        JobOutcome::Unspecified => None,
        JobOutcome::Succeeded => Some(BuildOutcome::Succeeded),
        JobOutcome::Failed => Some(BuildOutcome::Failed),
        JobOutcome::Unchanged => Some(BuildOutcome::Unchanged),
        JobOutcome::Badhost => Some(BuildOutcome::BadHost),
        JobOutcome::Genbuildreqs => Some(BuildOutcome::GenBuildReqs),
    }
}

/// Encodes only outcomes a worker can submit; model extensions are not wire values.
#[must_use]
pub const fn wire_outcome(outcome: &BuildOutcome) -> Option<JobOutcome> {
    match outcome {
        BuildOutcome::Succeeded => Some(JobOutcome::Succeeded),
        BuildOutcome::Failed => Some(JobOutcome::Failed),
        BuildOutcome::Unchanged => Some(JobOutcome::Unchanged),
        BuildOutcome::BadHost => Some(JobOutcome::Badhost),
        BuildOutcome::GenBuildReqs => Some(JobOutcome::Genbuildreqs),
        _ => None,
    }
}
