use serde::{Deserialize, Serialize};

use crate::types::TransferKind;

use super::EventPayload;

/// Reports that the complete set of transfer targets was imported atomically.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct ArtifactTransferredV1 {
    /// Durable transfer identifier; use it to deduplicate deliveries.
    pub transfer_id: i64,
    /// Whether the transfer is a release or an aggregate.
    pub kind: TransferKind,
    /// Package that initiated the transfer.
    pub source_package_id: i64,
    /// Immutable revision that initiated the transfer.
    pub source_revision_id: i64,
    /// Attempt that committed the transfer.
    pub attempt: i64,
}

impl ArtifactTransferredV1 {
    /// Creates a notification for a committed transfer attempt.
    #[must_use]
    pub fn new(
        transfer_id: i64,
        kind: TransferKind,
        source_package_id: i64,
        source_revision_id: i64,
        attempt: i64,
    ) -> Self {
        Self {
            transfer_id,
            kind,
            source_package_id,
            source_revision_id,
            attempt,
        }
    }
}

impl EventPayload for ArtifactTransferredV1 {
    const TYPE: &'static str = "artifact.transferred";
    const VERSION: u16 = 1;
}
