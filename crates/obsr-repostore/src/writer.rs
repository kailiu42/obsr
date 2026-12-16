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

/// Keep external transfer settlement out while distinguishing active and committed intents.
pub(crate) async fn fence(
    state: &RepostoreState,
    target: &Target,
) -> Result<advisory::SessionLock> {
    advisory::try_session_lock(&state.db, NAMESPACE, &lock_name(target))
        .await?
        .ok_or_else(|| WriterInFlight.into())
}
