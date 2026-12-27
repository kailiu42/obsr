//! Materialize plan confirmations and reclaim superseded private Yocto views.

use std::collections::HashMap;

use anyhow::Result;
use obsr_db::build::Target;
use obsr_db::build::jobs::JobAttempt;
use obsr_db::yocto::results::{YoctoResultState, YoctoStoredUnit, unit_results};
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{StoreError, Volume, VolumePath};
use obsr_model::types::MultibuildName;

use crate::importer::recovery::{directories, job_attempt};
use crate::state::RepostoreState;

use super::journal::{LOG, publish_log, read_marker, record_promotion};
use super::markers::{LogSlot, record_log_marker};

const DISCARD: &str = ":discard";

/// Poll targets with known retained views without waiting for an active import.
pub(crate) async fn reconcile_pending(state: &RepostoreState) {
    for target in state.retained_targets() {
        if let Ok(_import) = state.import_lock(&target).try_lock_owned()
            && !state.is_unsettled(&target)
        {
            reconcile_logged(state, &target).await;
        }
    }
}

/// Called with the target import lock held and journal recovery complete.
pub(in crate::importer) async fn reconcile_logged(state: &RepostoreState, target: &Target) {
    if let Err(error) = reconcile(state, target, None).await {
        state.track_retained(target);
        tracing::warn!(?target, %error, "deferring retained Yocto view reconciliation");
    }
}

/// Reconcile under the import lock. An import about to replace result rows
/// supplies the snapshot it took under the DB target lock.
pub(super) async fn reconcile(
    state: &RepostoreState,
    target: &Target,
    snapshot: Option<&[YoctoStoredUnit]>,
) -> Result<()> {
    let volume = &state.volume;
    let root = RepoLayout::yocto_retained(target.repository_id, &target.arch)?;
    let attempts = match volume.list_directories(&root).await {
        Ok(attempts) => attempts,
        Err(StoreError::NotFound) => {
            state.clear_retained(target);
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    state.track_retained(target);
    // Detaching trees before recursive removal makes even a partial deletion
    // replayable, without relying on the detached tree's marker surviving.
    let discard = root.join(DISCARD)?;
    if attempts.iter().any(|entry| entry.name == DISCARD) {
        volume.remove_tree(&discard).await?;
    }

    let loaded;
    let rows: &[YoctoStoredUnit] = match snapshot {
        Some(rows) => rows,
        None if attempts.iter().all(|entry| entry.name == DISCARD) => &[],
        None => {
            let mut conn = state.db.pool().acquire().await?;
            loaded = unit_results(&mut conn, target).await?;
            &loaded
        }
    };
    let rows: HashMap<_, _> = rows
        .iter()
        .map(|row| (row.result.unit.as_str(), (row.job, row.result.state)))
        .collect();
    for attempt in attempts {
        if attempt.name == DISCARD {
            continue;
        }
        let path = root.join(&attempt.name)?;
        let Some(job) = attempt
            .name
            .split_once('.')
            .and_then(|(job, attempt)| job_attempt(job, attempt).ok())
        else {
            tracing::warn!(%path, "invalid retained Yocto attempt directory");
            continue;
        };
        for entry in directories(volume, &path).await? {
            let source = path.join(&entry.name)?;
            let Ok(unit) = MultibuildName::try_from(entry.name.as_str()) else {
                tracing::warn!(%source, "invalid retained Yocto unit directory");
                continue;
            };
            let marker = read_marker(volume, &source).await?;
            let row = rows.get(unit.as_str()).copied();
            match classify(marker, job, row) {
                Disposition::Keep => {}
                Disposition::Discard => dispose(volume, &source, &discard).await?,
                Disposition::Promote => {
                    promote(state, target, &unit, job, &source).await?;
                    if volume.tree_exists(&source).await? {
                        dispose(volume, &source, &discard).await?;
                    }
                }
                disposition @ (Disposition::Exchanged | Disposition::Unmarked) => {
                    // A successful exchange can leave a logfile-only view
                    // here. A matching destination marker proves it happened.
                    let destination =
                        RepoLayout::package(target.repository_id, &target.arch, &unit)?;
                    let exchanged = read_marker(volume, &destination).await? == Some(job);
                    if exchanged {
                        // The previous exchange may have failed after rename,
                        // but before the destination parent was synced.
                        volume.sync_tree(&destination).await?;
                    }
                    if exchanged || disposition == Disposition::Exchanged {
                        dispose(volume, &source, &discard).await?;
                    } else {
                        tracing::warn!(%source, "missing or invalid retained Yocto view marker");
                    }
                }
            }
        }
        volume.remove_empty_tree(&path).await?;
    }
    volume.remove_empty_tree(&root).await?;
    if !volume.tree_exists(&root).await? {
        state.clear_retained(target);
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum Disposition {
    Keep,
    Discard,
    Promote,
    Exchanged,
    Unmarked,
}

fn classify(
    marker: Option<JobAttempt>,
    directory: JobAttempt,
    row: Option<(JobAttempt, YoctoResultState)>,
) -> Disposition {
    let Some(marker) = marker else {
        return Disposition::Unmarked;
    };
    if marker != directory {
        return Disposition::Exchanged;
    }
    match row {
        Some((job, YoctoResultState::Finished)) if job == directory => Disposition::Keep,
        Some((job, YoctoResultState::Succeeded)) if job == directory => Disposition::Promote,
        _ => Disposition::Discard,
    }
}

async fn promote(
    state: &RepostoreState,
    target: &Target,
    unit: &MultibuildName,
    job: JobAttempt,
    source: &VolumePath,
) -> Result<()> {
    let _view = state.view_lock(target).write_owned().await;
    let volume = &state.volume;
    let id = target.repository_id;
    let arch = &target.arch;
    let log = source.join(LOG)?;
    // Both proofs must travel with the retained view. Once exchanged, the source
    // can contain the old public view (or no tree), so replay cannot derive them.
    record_log_marker(volume, source, LogSlot::Last, job, &log).await?;
    record_log_marker(volume, source, LogSlot::Succeeded, job, &log).await?;
    record_promotion(volume, source).await?;
    publish_log(volume, &log, &RepoLayout::success_log(id, arch, unit)?).await?;
    volume
        .remove_file(&RepoLayout::failure_log(id, arch, unit)?)
        .await?;
    // The exchange is the commit point. The old view, if any, is left at source.
    volume
        .replace_tree(source, &RepoLayout::package(id, arch, unit)?)
        .await?;
    Ok(())
}

async fn dispose(volume: &Volume, source: &VolumePath, discard: &VolumePath) -> Result<()> {
    volume.rename_tree(source, discard).await?;
    volume.remove_tree(discard).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use obsr_model::types::{Attempt, JobId};

    use super::{Disposition, JobAttempt, classify};
    use obsr_db::yocto::results::YoctoResultState::{Blocked, Failed, Finished, Succeeded};

    #[test]
    fn only_the_matching_confirmed_attempt_is_promoted() {
        let job = JobAttempt {
            id: JobId::new(1),
            attempt: Attempt::new(1),
        };
        let retry = JobAttempt {
            attempt: Attempt::new(2),
            ..job
        };
        for (marker, row, expected) in [
            (Some(retry), Some((job, Succeeded)), Disposition::Exchanged),
            (Some(job), None, Disposition::Discard),
            (Some(job), Some((retry, Succeeded)), Disposition::Discard),
            (Some(job), Some((job, Failed)), Disposition::Discard),
            (Some(job), Some((job, Blocked)), Disposition::Discard),
            (Some(job), Some((job, Finished)), Disposition::Keep),
            (Some(job), Some((job, Succeeded)), Disposition::Promote),
            (None, Some((job, Succeeded)), Disposition::Unmarked),
        ] {
            assert_eq!(classify(marker, job, row), expected);
        }
    }
}
