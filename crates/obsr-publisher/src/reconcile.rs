//! Repair the serving pointer from committed publication state.

use std::time::SystemTime;

use anyhow::{Context, Result, ensure};
use obsr_db::{
    pool::Db,
    publish::{PgPublishedRepos, PublishedRepoRepository},
};
use obsr_filestore::{PrpLock, PublishArea, SnapshotName, StoreError};

use crate::gc;

pub(crate) struct Authority {
    pub(crate) generation: Option<i64>,
    pub(crate) snapshot: Option<SnapshotName>,
}

/// Repairs `current` and collects abandoned snapshots without changing PostgreSQL.
///
/// # Errors
///
/// Returns an error if PostgreSQL cannot be read or the volume cannot be reconciled or swept.
pub async fn recover(area: &PublishArea, db: &Db, id: i64) -> Result<()> {
    with_authority(area, db, id, |lock, authority| {
        lock.set_current(authority.snapshot.as_ref())?;
        gc::sweep(lock, authority, SystemTime::now(), gc::Selection::All)
    })
    .await
}

/// Repairs `current` from PostgreSQL without running garbage collection.
///
/// # Errors
///
/// Returns an error if PostgreSQL cannot be read or the serving pointer cannot be updated.
#[cfg(feature = "testing")]
pub(crate) async fn reconcile(area: &PublishArea, db: &Db, id: i64) -> Result<()> {
    with_authority(area, db, id, |lock, authority| {
        lock.set_current(authority.snapshot.as_ref())?;
        Ok(())
    })
    .await
}

pub(crate) async fn with_authority(
    area: &PublishArea,
    db: &Db,
    id: i64,
    apply: impl FnOnce(&PrpLock, &Authority) -> Result<()> + Send + 'static,
) -> Result<()> {
    let area = area.clone();
    let repository = tokio::task::spawn_blocking(move || area.existing_repository(id)).await??;
    let lock = match repository {
        Some(repository) => match repository.lock().await {
            Ok(lock) => Some(lock),
            // Another sweep can retire an empty directory before we lock it.
            Err(StoreError::NotFound) => None,
            Err(error) => return Err(error).context("locking publication directory"),
        },
        None => None,
    };

    // A round's earlier read may predate a committed Switch or Unpublish.
    // Keep the volume lock from this fresh read through the filesystem update.
    let mut tx = db.pool().begin().await?;
    let row = PgPublishedRepos.get(&mut tx, id).await?;
    tx.commit().await?;

    let authority = Authority {
        generation: row.as_ref().map(|row| row.generation),
        snapshot: row
            .and_then(|row| row.current_snapshot)
            .map(|name| name.parse())
            .transpose()
            .context("invalid committed snapshot name")?,
    };
    let Some(lock) = lock else {
        // A committed serving pointer is not covered when its volume tree
        // has disappeared. Failing here leaves the durable request retryable.
        ensure!(
            authority.snapshot.is_none(),
            "publication directory missing for committed snapshot"
        );
        return Ok(());
    };
    // Transfer the lock to the blocking operation so cancellation of the caller
    // cannot let another sweep or flip interleave with unfinished disk writes.
    tokio::task::spawn_blocking(move || apply(&lock, &authority)).await?
}
