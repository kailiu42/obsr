//! Step boundaries for replaying the publication protocol against real storage.

use std::time::SystemTime;

use anyhow::Result;
use obsr_db::events::EventConsumer;
use obsr_filestore::SnapshotEntry;

use crate::{Publisher, gc, reconcile};

pub use crate::round::{
    Current, MetaReady, RoundInvalidated, Sealed, Signed, Snapshot, Staged, stage,
};

/// Run one consumer transaction, including the task inserts and cursor advance.
pub async fn consume(publisher: &Publisher, consumer: &EventConsumer) -> Result<usize> {
    publisher.consume(consumer).await
}

/// Check demand and start a fenced round, or return `None` if already covered.
pub async fn begin(publisher: &Publisher, id: i64, fence: Option<i64>) -> Result<Option<i64>> {
    publisher.begin(id, fence).await
}

/// Recheck the live inputs at the point of acknowledgement.
pub async fn covered(publisher: &Publisher, id: i64, fence: Option<i64>) -> Result<bool> {
    publisher.covered(id, fence).await
}

/// Repair one volume pointer without running GC or starting a new round.
pub async fn recover(publisher: &Publisher, id: i64) -> Result<()> {
    reconcile::reconcile(&publisher.area, &publisher.db, id).await
}

/// Run the normal startup/periodic reconciliation pass.
pub async fn sweep(publisher: &Publisher) -> Result<()> {
    publisher.sweep().await
}

/// Observe references under the volume lock, then advance one grace period.
pub async fn tick(publisher: &Publisher, id: i64, now: SystemTime) -> Result<SystemTime> {
    gc::observe(&publisher.area, &publisher.db, id, now).await?;
    Ok(now + gc::GRACE)
}

/// Run the normal eligibility check and retirement for one selected directory.
pub async fn collect_one(
    publisher: &Publisher,
    id: i64,
    now: SystemTime,
    entry: SnapshotEntry,
) -> Result<()> {
    gc::collect_one(&publisher.area, &publisher.db, id, now, entry).await
}
