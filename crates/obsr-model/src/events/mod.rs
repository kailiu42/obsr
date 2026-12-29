//! Versioned JSON payloads for the OBSR outbox.
//!
//! The outbox stores the type, version, and JSON payload in separate columns:
//! `event_type`, `version`, and `payload`. Payloads identify changed objects;
//! consumers read the current documents from the database when needed.
//!
//! # Compatibility
//!
//! 1. Adding an optional field with `#[serde(default)]` does not require a new
//!    version. Consumers ignore fields they do not recognize.
//! 2. Removing or renaming a field, or changing its meaning, requires a new
//!    versioned payload struct. Deploy consumers that can decode the new version
//!    before switching producers. Keep decoding old versions for at least the
//!    outbox retention period.
//! 3. Type strings are permanent: never rename or reuse one.
//! 4. Each `(type, version)` has a frozen golden JSON fixture. Changing it is a
//!    breaking change.
//! 5. Delivery is at least once. Consumers must be idempotent; for example,
//!    deduplicate job completions by job ID and attempt, or source commits by
//!    package and revision. Do not rely on ordering across aggregates.

mod build;
mod project;
mod repo;
mod source;
mod transfer;
mod yocto;

use serde::Serialize;
use serde::de::{DeserializeOwned, Error as _};
use serde_json::Value;

pub use self::build::{
    BuildCancelledV1, BuildFinishedV1, SccRunStoppedV1, SccSlotOutcome, SccSlotSettledV1,
};
pub use self::project::{ProjectChange, ProjectChangedV1, SccPolicyChangedV1};
pub use self::repo::{
    AbortMode, RepoAbortJob, RepoAbortV1, RepoAbortV2, RepoAbortV3, RepoAbortV4, RepoFinishedV1,
    RepoFinishedV2, RepoRebuildV1, RepoScanV1, RepoWipeV1,
};
pub use self::source::{
    LayerSyncedV1, SourceChange, SourceChangedV1, SourceServiceChangedV1, YoctoConfigChangedV1,
};
pub use self::transfer::ArtifactTransferredV1;
pub use self::yocto::YoctoPlanRequestedV1;

/// A typed payload stored with its permanent event name and encoding version.
pub trait EventPayload: Serialize + DeserializeOwned {
    /// Permanent type string written to `event_type`.
    const TYPE: &'static str;
    /// Payload version written to `version`.
    const VERSION: u16;
}

/// Decoded outbox event, including envelopes this consumer does not recognize.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Event {
    /// Project change sent by the API to the scheduler.
    ProjectChangedV1(ProjectChangedV1),
    /// Effective project SCC policy change sent to the scheduler.
    SccPolicyChangedV1(SccPolicyChangedV1),
    /// A bounded SCC run exhausted its wave budget without stabilizing.
    SccRunStoppedV1(SccRunStoppedV1),
    /// Scheduler wake-up to reread a bounded SCC slot in the ledger.
    SccSlotSettledV1(SccSlotSettledV1),
    /// Source change sent by the source service to the scheduler.
    SourceChangedV1(SourceChangedV1),
    /// Source service state invalidation sent to the scheduler.
    SourceServiceChangedV1(SourceServiceChangedV1),
    /// A new Yocto layer or BitBake snapshot became current.
    LayerSyncedV1(LayerSyncedV1),
    /// A new Yocto composition configuration became current.
    YoctoConfigChangedV1(YoctoConfigChangedV1),
    /// Scheduler wake-up for a Yocto plan request registered by the API.
    YoctoPlanRequestedV1(YoctoPlanRequestedV1),
    /// Rebuild request sent by the API to the scheduler.
    RepoRebuildV1(RepoRebuildV1),
    /// Wipe request sent by the API to the scheduler and repository store.
    RepoWipeV1(RepoWipeV1),
    /// Abort request sent by the API to the scheduler.
    RepoAbortV1(RepoAbortV1),
    /// Abort or restart request with an explicit cancellation mode.
    RepoAbortV2(RepoAbortV2),
    /// Abort or restart request bound to exact jobs in one repository.
    RepoAbortV3(RepoAbortV3),
    /// Abort request bound to a single running job attempt.
    RepoAbortV4(RepoAbortV4),
    /// Rescan request sent by the repository store to the scheduler.
    RepoScanV1(RepoScanV1),
    /// Build completion sent by the repository store to the scheduler.
    BuildFinishedV1(BuildFinishedV1),
    /// Build cancellation notification sent to the scheduler.
    BuildCancelledV1(BuildCancelledV1),
    /// Repository completion sent by the scheduler to the publisher.
    RepoFinishedV1(RepoFinishedV1),
    /// Repository completion with a production-time publication fence.
    RepoFinishedV2(RepoFinishedV2),
    /// All targets of an artifact transfer were imported atomically.
    ArtifactTransferredV1(ArtifactTransferredV1),
    /// Unknown type or version. Consumers should log and skip this event.
    Unknown {
        /// Type string received from the outbox.
        event_type: String,
        /// Version received from the outbox.
        version: u16,
        /// Original JSON payload, left uninterpreted.
        payload: Value,
    },
}

impl Event {
    /// Decodes an outbox payload according to its type and version.
    ///
    /// Unknown pairs are returned as [`Self::Unknown`] without inspecting the
    /// payload.
    ///
    /// # Errors
    ///
    /// Returns an error if the JSON does not match the schema of a known pair.
    pub fn decode(event_type: &str, version: u16, payload: Value) -> serde_json::Result<Self> {
        match (event_type, version) {
            (ProjectChangedV1::TYPE, ProjectChangedV1::VERSION) => {
                decode_payload(payload).map(Self::ProjectChangedV1)
            }
            (SccPolicyChangedV1::TYPE, SccPolicyChangedV1::VERSION) => {
                decode_payload(payload).map(Self::SccPolicyChangedV1)
            }
            (SccRunStoppedV1::TYPE, SccRunStoppedV1::VERSION) => {
                decode_payload(payload).map(Self::SccRunStoppedV1)
            }
            (SccSlotSettledV1::TYPE, SccSlotSettledV1::VERSION) => {
                decode_payload(payload).map(Self::SccSlotSettledV1)
            }
            (SourceChangedV1::TYPE, SourceChangedV1::VERSION) => {
                decode_payload(payload).map(Self::SourceChangedV1)
            }
            (SourceServiceChangedV1::TYPE, SourceServiceChangedV1::VERSION) => {
                decode_payload(payload).map(Self::SourceServiceChangedV1)
            }
            (LayerSyncedV1::TYPE, LayerSyncedV1::VERSION) => {
                decode_payload(payload).map(Self::LayerSyncedV1)
            }
            (YoctoConfigChangedV1::TYPE, YoctoConfigChangedV1::VERSION) => {
                decode_payload(payload).map(Self::YoctoConfigChangedV1)
            }
            (YoctoPlanRequestedV1::TYPE, YoctoPlanRequestedV1::VERSION) => {
                decode_payload(payload).map(Self::YoctoPlanRequestedV1)
            }
            (RepoRebuildV1::TYPE, RepoRebuildV1::VERSION) => {
                decode_payload(payload).map(Self::RepoRebuildV1)
            }
            (RepoWipeV1::TYPE, RepoWipeV1::VERSION) => {
                decode_payload(payload).map(Self::RepoWipeV1)
            }
            (RepoAbortV1::TYPE, RepoAbortV1::VERSION) => {
                decode_payload(payload).map(Self::RepoAbortV1)
            }
            (RepoAbortV2::TYPE, RepoAbortV2::VERSION) => {
                decode_payload(payload).map(Self::RepoAbortV2)
            }
            (RepoAbortV3::TYPE, RepoAbortV3::VERSION) => {
                decode_payload(payload).map(Self::RepoAbortV3)
            }
            (RepoAbortV4::TYPE, RepoAbortV4::VERSION) => {
                decode_payload(payload).map(Self::RepoAbortV4)
            }
            (RepoScanV1::TYPE, RepoScanV1::VERSION) => {
                decode_payload(payload).map(Self::RepoScanV1)
            }
            (BuildFinishedV1::TYPE, BuildFinishedV1::VERSION) => {
                decode_payload(payload).map(Self::BuildFinishedV1)
            }
            (BuildCancelledV1::TYPE, BuildCancelledV1::VERSION) => {
                decode_payload(payload).map(Self::BuildCancelledV1)
            }
            (RepoFinishedV1::TYPE, RepoFinishedV1::VERSION) => {
                decode_payload(payload).map(Self::RepoFinishedV1)
            }
            (RepoFinishedV2::TYPE, RepoFinishedV2::VERSION) => {
                decode_payload(payload).map(Self::RepoFinishedV2)
            }
            (ArtifactTransferredV1::TYPE, ArtifactTransferredV1::VERSION) => {
                decode_payload(payload).map(Self::ArtifactTransferredV1)
            }
            _ => Ok(Self::Unknown {
                event_type: event_type.to_owned(),
                version,
                payload,
            }),
        }
    }
}

fn decode_payload<T: EventPayload>(payload: Value) -> serde_json::Result<T> {
    // The outbox payload has named fields, not a positional struct sequence.
    if !payload.is_object() {
        return Err(serde_json::Error::custom(
            "expected a JSON object for the event payload",
        ));
    }
    serde_json::from_value(payload)
}
