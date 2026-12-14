//! Collect abandoned directories without trusting their modification times.

use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
#[cfg(feature = "testing")]
use obsr_db::pool::Db;
#[cfg(feature = "testing")]
use obsr_filestore::PublishArea;
use obsr_filestore::{PrpLock, SnapshotEntry, SnapshotName};

use crate::reconcile::Authority;
#[cfg(feature = "testing")]
use crate::reconcile::with_authority;

/// Time to retain a snapshot after first observing it unreferenced.
pub(crate) const GRACE: Duration = Duration::from_hours(1);

pub(crate) enum Selection {
    All,
    #[cfg(feature = "testing")]
    Observe,
    #[cfg(feature = "testing")]
    One(SnapshotEntry),
}

impl Selection {
    fn includes(&self, _entry: &SnapshotEntry) -> bool {
        match self {
            Self::All => true,
            #[cfg(feature = "testing")]
            Self::Observe => false,
            #[cfg(feature = "testing")]
            Self::One(target) => target == _entry,
        }
    }
}

struct References<'a> {
    authority: &'a Authority,
    current: Option<&'a SnapshotName>,
}

impl References<'_> {
    fn protects(&self, entry: &SnapshotEntry) -> bool {
        if self
            .authority
            .generation
            .is_some_and(|generation| entry.name.generation() >= generation)
        {
            return true;
        }
        // The staged basename is different even when its generation and nonce match.
        !entry.staged
            && (self.authority.snapshot.as_ref() == Some(&entry.name)
                || self.current == Some(&entry.name))
    }
}

fn grace_elapsed(first_seen: Option<Duration>, now: Duration) -> bool {
    first_seen
        .and_then(|first_seen| now.checked_sub(first_seen))
        .is_some_and(|age| age >= GRACE)
}

#[cfg(feature = "testing")]
pub(crate) async fn observe(area: &PublishArea, db: &Db, id: i64, now: SystemTime) -> Result<()> {
    with_authority(area, db, id, move |lock, authority| {
        sweep(lock, authority, now, Selection::Observe)
    })
    .await
}

#[cfg(feature = "testing")]
pub(crate) async fn collect_one(
    area: &PublishArea,
    db: &Db,
    id: i64,
    now: SystemTime,
    entry: SnapshotEntry,
) -> Result<()> {
    with_authority(area, db, id, move |lock, authority| {
        sweep(lock, authority, now, Selection::One(entry))
    })
    .await
}

pub(crate) fn sweep(
    lock: &PrpLock,
    authority: &Authority,
    now: SystemTime,
    selection: Selection,
) -> Result<()> {
    let now = now
        .duration_since(UNIX_EPOCH)
        .context("snapshot GC clock is before the Unix epoch")?;
    let current = lock.current()?;
    let references = References {
        authority,
        current: current.as_ref(),
    };
    let mut previous: BTreeMap<String, Duration> = match lock.read_gc()? {
        Some(bytes) => {
            serde_json::from_slice(&bytes).context("reading snapshot GC observations")?
        }
        None => BTreeMap::new(),
    };
    let mut observed = BTreeMap::new();
    let mut changed = false;
    for entry in lock.snapshots()? {
        // Do not age a round's directories until the generation fence
        // excludes a future switch to them, whether or not they are sealed.
        if references.protects(&entry) {
            continue;
        }
        let name = entry.directory_name();
        let first_seen = previous.remove(&name);
        if selection.includes(&entry) && grace_elapsed(first_seen, now) {
            lock.trash(&entry)?;
            changed = true;
        } else {
            changed |= first_seen.is_none();
            observed.insert(name, first_seen.unwrap_or(now));
        }
    }

    // Entries missing from the new view may have become referenced, been renamed
    // by Seal, or been moved to trash before a previous process died.
    if changed || !previous.is_empty() {
        lock.write_gc(&serde_json::to_vec(&observed)?)?;
    }
    #[cfg(feature = "testing")]
    if matches!(selection, Selection::Observe) {
        return Ok(());
    }
    lock.reap_trash()?;
    if authority.generation.is_none() && current.is_none() {
        // Stage and Seal also acquire this lock before adding directory entries.
        lock.remove_if_empty()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
