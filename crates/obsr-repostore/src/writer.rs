//! Fence journal replay against a lost COMMIT response, even on first insert.

use anyhow::Result;
use obsr_db::{advisory, build::Target};
use sqlx::PgTransaction;

use crate::RepostoreState;

const NAMESPACE: &str = "repository-writer";

fn lock_name(target: &Target) -> String {
    format!("{}/{}", target.repository_id, target.arch)
}

/// Hold on the outer transaction through COMMIT or rollback.
pub(crate) async fn lock_writer(tx: &mut PgTransaction<'_>, target: &Target) -> Result<()> {
    advisory::xact_lock(tx, NAMESPACE, &lock_name(target)).await?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
#[error("repository writer transaction still in progress")]
pub(crate) struct WriterInFlight;

/// The import lock excludes new writers. Once PostgreSQL releases the previous
/// transaction's lock, fresh snapshots see its outcome; no need to hold the
/// dedicated session open during replay.
pub(crate) async fn await_writers(state: &RepostoreState, target: &Target) -> Result<()> {
    let fence = advisory::try_session_lock(&state.db, NAMESPACE, &lock_name(target)).await?;
    drop(fence.ok_or(WriterInFlight)?);
    Ok(())
}
