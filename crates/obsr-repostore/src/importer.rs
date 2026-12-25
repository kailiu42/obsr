//! Import settlement in PostgreSQL followed by replayable publication on the volume.

mod extract;
pub(crate) mod journal;
pub(crate) mod recovery;
mod signed;
pub(crate) mod yocto;

use anyhow::{Context, Result};
use obsr_db::build::jobs::{BuildImport, BuildJobRepository as _, FailureStage, PgBuildJobs};
use obsr_db::build::meta::{BuildMetaRepository as _, PgBuildMeta};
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
                    && matches!(
                        error.downcast_ref::<BuildError>(),
                        Some(BuildError::Conflict)
                    ) =>
            {
                tracing::debug!(attempt, error = %error, "retrying conflicting build import");
                attempt += 1;
            }
            result => return result,
        }
    }
}

struct Claim<'s> {
    import: BuildImport,
    tx: PgTransaction<'s>,
    _import_guard: OwnedMutexGuard<()>,
}

async fn claim(state: &RepostoreState) -> Result<Option<Claim<'_>>> {
    loop {
        let gate = state.import_claim.lock().await;
        let mut tx = state.db.pool().begin().await?;
        let mut jobs = PgBuildJobs
            .claim_imports(&mut tx, state.shard.id.0, 1)
            .await?;
        let Some(import) = jobs.pop() else {
            tx.rollback().await?;
            return Ok(None);
        };

        let lock = state.import_lock(&import.target);
        let Ok(guard) = lock.clone().try_lock_owned() else {
            // Never wait for a publisher while holding a row lock and pool
            // connection: publication may itself need a connection.
            tx.rollback().await?;
            drop(gate);
            drop(lock.lock().await);
            continue;
        };
        drop(gate);

        if let Some(pending) = recovery::pending_repair(state, &import.target).await? {
            tx.rollback().await?;
            recovery::repair(state, &import.target, pending).await?;
            continue;
        }
        return Ok(Some(Claim {
            import,
            tx,
            _import_guard: guard,
        }));
    }
}

async fn import_inner(state: &RepostoreState) -> Result<bool> {
    let Some(claim) = claim(state).await? else {
        return Ok(false);
    };
    if let Some(pending) = prepare(state, claim).await? {
        pending.publish().await?;
    }
    Ok(true)
}

async fn prepare<'s>(
    state: &'s RepostoreState,
    claim: Claim<'s>,
) -> Result<Option<PendingImport<'s>>> {
    let Claim {
        mut import,
        mut tx,
        _import_guard,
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
    let (publish, delta) = match write_settlement(&mut settlement, &import, prepared).await {
        Ok(result) => {
            settlement.commit().await?;
            result
        }
        Err(error)
            if matches!(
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
    mut tx: PgTransaction<'_>,
) -> Result<OwnedRwLockWriteGuard<()>> {
    let view = lock_for_publication(state, target, &mut tx).await?;
    tx.commit().await.context("committing build import")?;
    Ok(view)
}

async fn lock_for_publication(
    state: &RepostoreState,
    target: &Target,
    tx: &mut PgTransaction<'_>,
) -> Result<OwnedRwLockWriteGuard<()>> {
    let view = state.view_lock(target).write_owned().await;
    // Keep the target marked if committing or publishing does not finish.
    state.mark_unsettled(target);
    crate::writer::lock_writer(tx, target).await?;
    Ok(view)
}

async fn write_settlement(
    tx: &mut PgTransaction<'_>,
    import: &BuildImport,
    prepared: Prepared,
) -> Result<(Publish, Option<full::Delta>)> {
    let delta = if prepared.publish.is_success() {
        full::replace_many(
            tx,
            &import.target,
            &[(
                &Producer::from(import.package_name.clone()),
                Some(&prepared.binaries),
            )],
        )
        .await?
    } else {
        None
    };
    if let Some(meta) = prepared.metadata {
        PgBuildMeta
            .put(tx, &import.target, &import.package_name, &meta)
            .await?;
        if prepared.publish.is_success() {
            let success = SuccessMeta {
                srcmd5: meta.srcmd5,
                meta_md5: meta.meta_md5,
                contents: meta.contents,
                job_id: meta.job_id,
                job_attempt: meta.job_attempt,
            };
            PgSuccessMeta
                .put(tx, &import.target, &import.package_name, &success)
                .await?;
        }
    }
    PgBuildJobs
        .mark_imported_with_files(tx, import.job, &prepared.binaries)
        .await?;
    Ok((prepared.publish, delta))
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
    prepare(state, claim)
        .await?
        .context("test build result was invalid")
}

#[cfg(test)]
pub(crate) async fn pending_import(state: &RepostoreState) -> Result<PgTransaction<'_>> {
    let mut pending = begin_import(state).await?;
    let _view = lock_for_publication(state, &pending.target, &mut pending.tx).await?;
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
