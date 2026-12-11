//! Import settlement in PostgreSQL followed by replayable publication on the volume.

mod extract;
mod journal;
mod recovery;

use anyhow::{Context, Result};
use obsr_db::build::jobs::{BuildImport, BuildJobRepository as _, FailureStage, PgBuildJobs};
use obsr_db::build::meta::{BuildMetaRepository as _, PgBuildMeta};
use obsr_db::build::{BuildError, Target};
use sqlx::{Acquire as _, PgTransaction};
use tokio::sync::OwnedMutexGuard;

use crate::full;
use crate::state::RepostoreState;

use self::extract::InvalidResult;
use self::journal::{Journal, Prepared};

const MAX_SETTLEMENT_TRIES: usize = 3;

/// Replays committed filesystem changes and removes abandoned staging at startup.
pub(crate) async fn recover(state: &RepostoreState) -> Result<()> {
    recovery::recover(state).await
}

/// Sweeps staging and retries incomplete filesystem changes during operation.
pub(crate) async fn gc(state: &RepostoreState) -> Result<()> {
    recovery::recover(state).await
}

/// Publishes any committed changes for a target. The caller holds its target lock.
pub(crate) async fn repair_target(state: &RepostoreState, target: &Target) -> Result<()> {
    recovery::repair_target(state, target).await
}

/// Claims and settles one finished job; returns false when no work is available.
pub(crate) async fn import_one(state: &RepostoreState) -> Result<bool> {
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
    _target: OwnedMutexGuard<()>,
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

        let target = state.target_lock(&import.target);
        let Ok(guard) = target.clone().try_lock_owned() else {
            // Never wait for a publisher while holding a row lock and pool
            // connection: publication may itself need a connection.
            tx.rollback().await?;
            drop(gate);
            drop(target.lock().await);
            continue;
        };
        drop(gate);

        let pending = recovery::journals(state, &import.target).await?;
        if !pending.is_empty() {
            tx.rollback().await?;
            recovery::replay(state, &import.target, pending).await?;
            continue;
        }
        return Ok(Some(Claim {
            import,
            tx,
            _target: guard,
        }));
    }
}

async fn import_inner(state: &RepostoreState) -> Result<bool> {
    let Some(Claim {
        import,
        mut tx,
        _target,
    }) = claim(state).await?
    else {
        return Ok(false);
    };
    let journal = Journal::new(&import)?;
    let prepared = match journal.prepare(state, &mut tx, &import).await {
        Ok(prepared) => prepared,
        Err(error) if error.is::<InvalidResult>() => {
            settle_invalid(state, tx, &import, &journal, error).await?;
            return Ok(true);
        }
        Err(error) => return Err(error).context("preparing build result"),
    };
    let mut settlement = tx.begin().await?;
    let delta = match write_settlement(&mut settlement, &import, &prepared).await {
        Ok(delta) => {
            settlement.commit().await?;
            delta
        }
        Err(error)
            if matches!(
                error.downcast_ref::<BuildError>(),
                Some(BuildError::InvalidInput)
            ) =>
        {
            settlement.rollback().await?;
            settle_invalid(state, tx, &import, &journal, error).await?;
            return Ok(true);
        }
        Err(error) => return Err(error),
    };
    tx.commit().await.context("committing build import")?;

    journal
        .apply(state, &import.target, &prepared.publish)
        .await?;
    if let Some(delta) = delta {
        full::apply(state, &import.target, delta).await?;
    }
    journal.finish(state).await?;
    Ok(true)
}

async fn write_settlement(
    tx: &mut PgTransaction<'_>,
    import: &BuildImport,
    prepared: &Prepared,
) -> Result<Option<full::Delta>> {
    let delta = if prepared.publish.is_success() {
        Some(
            full::replace_results(tx, &import.target, &import.package_name, &prepared.binaries)
                .await?,
        )
    } else {
        None
    };
    if let Some(meta) = &prepared.metadata {
        PgBuildMeta
            .put(tx, &import.target, &import.package_name, meta)
            .await?;
    }
    PgBuildJobs.mark_imported(tx, import.job).await?;
    Ok(delta)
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
    journal.finish(state).await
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
    let Claim {
        import,
        mut tx,
        _target,
    } = claim(state).await?.context("claiming test build result")?;
    let journal = Journal::new(&import)?;
    let prepared = journal.prepare(state, &mut tx, &import).await?;
    if matches!(point, CrashPoint::Prepared) {
        tx.rollback().await?;
        return Ok(());
    }
    write_settlement(&mut tx, &import, &prepared).await?;
    tx.commit().await?;
    if matches!(point, CrashPoint::PackageExchanged) {
        journal
            .exchange_package(state, &import.target, &prepared.publish)
            .await?;
    }
    Ok(())
}
