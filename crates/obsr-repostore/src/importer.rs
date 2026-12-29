//! Package result settlement: replayable ordinary publication or isolated SCC candidates.

pub(crate) mod attempt_logs;
pub(crate) mod candidate;
mod extract;
pub(crate) mod journal;
pub(crate) mod recovery;
mod signed;
pub(crate) mod yocto;

use anyhow::{Context, Result};
use obsr_db::build::jobs::{
    BuildImport, BuildJobRepository as _, ClaimedImport, FailureStage, ImportKey, ImportOwnership,
    PgBuildJobs,
};
use obsr_db::build::meta::{BuildMetaRepository as _, PgBuildMeta};
use obsr_db::build::scc::{SccError, views};
use obsr_db::build::success_meta::{PgSuccessMeta, SuccessMeta, SuccessMetaRepository as _};
use obsr_db::build::{BuildError, Target};
use obsr_db::yocto::results::YoctoImportPlan;
use obsr_model::types::Producer;
use obsr_yocto::plan::PlanGraph;
use sqlx::{Acquire as _, PgTransaction};
use tokio::sync::{OwnedMutexGuard, OwnedRwLockWriteGuard};

use crate::full;
use crate::state::RepostoreState;

use self::extract::InvalidResult;
use self::journal::{Journal, Prepared, Publish};

pub(crate) use self::recovery::replay_target;

pub(crate) const MAX_SETTLEMENT_TRIES: usize = 3;

/// Replays committed filesystem changes and removes abandoned staging at startup.
pub(crate) async fn recover(state: &RepostoreState) -> Result<()> {
    recovery::recover(state).await
}

/// Sweeps staging and retries incomplete filesystem changes during operation.
pub(crate) async fn gc(state: &RepostoreState) -> Result<()> {
    recovery::recover(state).await
}

#[derive(Clone, Copy)]
pub(crate) enum Queue {
    Package,
    Yocto,
}

impl Queue {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Package => "package",
            Self::Yocto => "yocto",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Progress {
    Imported,
    Idle,
    Unavailable,
}

pub(crate) async fn import_one(
    state: &RepostoreState,
    queue: Queue,
    load: &impl AsyncFn(&RepostoreState, &Target, &YoctoImportPlan) -> Result<PlanGraph>,
) -> Result<Progress> {
    match queue {
        Queue::Package => import_package(state).await.map(|advanced| {
            if advanced {
                Progress::Imported
            } else {
                Progress::Idle
            }
        }),
        Queue::Yocto => yocto::import_one(state, load).await,
    }
}

/// Claims and settles one finished package job.
pub(crate) async fn import_package(state: &RepostoreState) -> Result<bool> {
    let mut attempt = 1;
    loop {
        match import_inner(state).await {
            Err(error)
                if attempt < MAX_SETTLEMENT_TRIES
                    && (matches!(
                        error.downcast_ref::<BuildError>(),
                        Some(BuildError::Conflict)
                    ) || matches!(
                        error.downcast_ref::<SccError>(),
                        Some(SccError::Conflict | SccError::Build(BuildError::Conflict))
                    )) =>
            {
                tracing::debug!(attempt, error = %error, "retrying conflicting build import");
                attempt += 1;
            }
            result => return result,
        }
    }
}

struct Claim<'s> {
    key: ImportKey,
    claimed: ClaimedImport,
    tx: PgTransaction<'s>,
    _import_guard: OwnedMutexGuard<()>,
}

async fn claim(state: &RepostoreState) -> Result<Option<Claim<'_>>> {
    const PAGE_SIZE: u32 = 32;
    let mut after = None;
    let mut busy = None;
    loop {
        let keys = {
            let mut conn = state.db.pool().acquire().await?;
            PgBuildJobs
                .discover_imports(&mut conn, state.shard.id.0, after, PAGE_SIZE)
                .await?
        };
        let last_page = keys.len() < PAGE_SIZE as usize;
        for key in keys {
            after = Some(key.job.id);
            let lock = state.import_lock(&key.target);
            let Ok(guard) = lock.clone().try_lock_owned() else {
                busy.get_or_insert(lock);
                continue;
            };
            loop {
                let mut tx = state.db.pool().begin().await?;
                // The directed claim takes the DB writer before the job row lock.
                let Some(claimed) = PgBuildJobs.claim_import(&mut tx, &key).await? else {
                    tx.rollback().await?;
                    break;
                };
                if matches!(claimed.ownership, ImportOwnership::Ordinary)
                    && let Some(pending) = recovery::pending_repair(state, &key.target).await?
                {
                    // Replay uses its own writer fence and connections.
                    tx.rollback().await?;
                    recovery::repair(state, &key.target, pending).await?;
                    continue;
                }
                return Ok(Some(Claim {
                    key,
                    claimed,
                    tx,
                    _import_guard: guard,
                }));
            }
        }
        if last_page {
            let Some(lock) = busy.take() else {
                return Ok(None);
            };
            // Wait without a job lock or a pool connection, then discover again.
            drop(lock.lock().await);
            after = None;
        }
    }
}

async fn import_inner(state: &RepostoreState) -> Result<bool> {
    let Some(claim) = claim(state).await? else {
        return Ok(false);
    };
    match claim.claimed.ownership {
        ImportOwnership::Ordinary => {
            if let Some(pending) = prepare(state, claim).await? {
                pending.publish().await?;
            }
        }
        ownership => {
            let Claim {
                key,
                claimed,
                tx,
                _import_guard,
            } = claim;
            candidate::settle(state, tx, &key, claimed.import, claimed.lease, ownership).await?;
        }
    }
    Ok(true)
}

async fn prepare<'s>(
    state: &'s RepostoreState,
    claim: Claim<'s>,
) -> Result<Option<PendingImport<'s>>> {
    let Claim {
        claimed: ClaimedImport { mut import, .. },
        mut tx,
        _import_guard,
        ..
    } = claim;
    let journal = Journal::new(&import)?;
    let prepared = match journal.prepare(state, &mut tx, &mut import).await {
        Ok(prepared) => prepared,
        Err(error) if error.is::<InvalidResult>() => {
            settle_invalid(state, tx, &import, &journal, error).await?;
            return Ok(None);
        }
        Err(error) => return Err(error).context("preparing build result"),
    };
    let mut settlement = tx.begin().await?;
    let (publish, delta) =
        match write_settlement(state, &mut settlement, &import, &journal, prepared).await {
            Ok(result) => {
                settlement.commit().await?;
                result
            }
            Err(error)
                if error.is::<InvalidResult>()
                    || matches!(
                        error.downcast_ref::<BuildError>(),
                        Some(BuildError::InvalidInput)
                    ) =>
            {
                settlement.rollback().await?;
                settle_invalid(state, tx, &import, &journal, error).await?;
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
    Ok(Some(PendingImport {
        state,
        target: import.target,
        tx,
        _import_guard,
        journal,
        publish,
        delta,
    }))
}

/// A staged import with its settlement still uncommitted and its import lock held.
pub(crate) struct PendingImport<'s> {
    state: &'s RepostoreState,
    target: Target,
    tx: PgTransaction<'s>,
    _import_guard: OwnedMutexGuard<()>,
    journal: Journal,
    publish: Publish,
    delta: Option<full::Delta>,
}

impl PendingImport<'_> {
    /// Commits settlement and installs the corresponding view before unlocking readers.
    pub(crate) async fn publish(self) -> Result<()> {
        let Self {
            state,
            target,
            tx,
            _import_guard,
            journal,
            publish,
            delta,
        } = self;
        {
            let _view = commit_for_publication(state, &target, tx).await?;
            journal.apply(state, &target, &publish).await?;
            if let Some(delta) = delta {
                full::apply(state, &target, delta).await?;
            }
            journal.retire(&state.volume).await?;
            state.mark_settled(&target);
        }
        journal.cleanup(state).await
    }
}

async fn commit_for_publication(
    state: &RepostoreState,
    target: &Target,
    tx: PgTransaction<'_>,
) -> Result<OwnedRwLockWriteGuard<()>> {
    let view = state.view_lock(target).write_owned().await;
    // Keep the target marked if committing or publishing does not finish.
    state.mark_unsettled(target);
    tx.commit().await.context("committing build import")?;
    Ok(view)
}

async fn write_settlement(
    state: &RepostoreState,
    tx: &mut PgTransaction<'_>,
    import: &BuildImport,
    journal: &Journal,
    prepared: Prepared,
) -> Result<(Publish, Option<full::Delta>)> {
    let Prepared {
        publish,
        binaries,
        metadata,
    } = prepared;
    let delta = if publish.is_success() {
        full::replace_many(
            tx,
            &import.target,
            &[(
                &Producer::from(import.package_name.clone()),
                Some(&binaries),
            )],
        )
        .await?
    } else {
        None
    };
    let mut success = None;
    if let Some(meta) = metadata {
        PgBuildMeta
            .put(tx, &import.target, &import.package_name, &meta)
            .await?;
        if publish.is_success() {
            let meta = SuccessMeta {
                srcmd5: meta.srcmd5,
                meta_md5: meta.meta_md5,
                contents: meta.contents,
                job_id: meta.job_id,
                job_attempt: meta.job_attempt,
            };
            PgSuccessMeta
                .put(tx, &import.target, &import.package_name, &meta)
                .await?;
            success = Some(meta);
        }
    }
    PgBuildJobs
        .mark_imported_with_files(tx, import.job, &binaries)
        .await?;
    if let Some(meta) = success
        && let Some((previous, mut manifest)) =
            crate::scc::promotion::stable(state, tx, &import.target).await?
    {
        let pin = crate::scc::prepare(state).await?;
        let package = candidate::package_from_staging(
            &state.volume,
            &journal.path,
            &journal.staged_view()?,
            binaries,
            meta,
        )
        .await?;
        manifest.unchanged.remove(&import.package_name);
        manifest
            .packages
            .insert(import.package_name.clone(), package);
        let reference = candidate::store_view(&state.volume, &manifest).await?;
        let base = Some(previous);
        let revision = views::create_view(
            tx,
            &import.target,
            views::ViewKind::Ordinary,
            base,
            &reference,
        )
        .await?;
        views::publish_ordinary_with_writer(tx, &import.target, base, revision).await?;
        pin.release_in(tx).await?;
    }
    Ok((publish, delta))
}

async fn settle_invalid(
    state: &RepostoreState,
    mut tx: PgTransaction<'_>,
    import: &BuildImport,
    journal: &Journal,
    error: anyhow::Error,
) -> Result<()> {
    tracing::warn!(job = %import.job.id, attempt = %import.job.attempt, %error, "invalid build result");
    PgBuildJobs
        .mark_failed(
            &mut tx,
            import.job,
            FailureStage::Import,
            &error.to_string(),
        )
        .await?;
    tx.commit().await?;
    journal.retire(&state.volume).await?;
    journal.cleanup(state).await
}

#[cfg(test)]
pub(crate) async fn begin_import(state: &RepostoreState) -> Result<PendingImport<'_>> {
    let claim = claim(state).await?.context("claiming test build result")?;
    anyhow::ensure!(
        matches!(claim.claimed.ownership, ImportOwnership::Ordinary),
        "test build result is not ordinary"
    );
    prepare(state, claim)
        .await?
        .context("test build result was invalid")
}

#[cfg(test)]
pub(crate) async fn pending_import(state: &RepostoreState) -> Result<PgTransaction<'_>> {
    let pending = begin_import(state).await?;
    state.mark_unsettled(&pending.target);
    Ok(pending.tx)
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) enum CrashPoint {
    Prepared,
    PgCommitted,
    PackageExchanged,
}

#[cfg(test)]
pub(crate) async fn interrupt_import(state: &RepostoreState, point: CrashPoint) -> Result<()> {
    let PendingImport {
        target,
        tx,
        _import_guard,
        journal,
        publish,
        ..
    } = begin_import(state).await?;
    if matches!(point, CrashPoint::Prepared) {
        tx.rollback().await?;
        return Ok(());
    }
    let _view = commit_for_publication(state, &target, tx).await?;
    if matches!(point, CrashPoint::PackageExchanged) {
        journal.exchange_package(state, &target, &publish).await?;
    }
    Ok(())
}
