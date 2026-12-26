//! Fence journal replay against a lost COMMIT response, even on first insert.

use anyhow::Result;
use obsr_db::advisory;
use obsr_db::build::{Target, try_fence_repository_writer};

use crate::RepostoreState;

pub(crate) use obsr_db::build::lock_repository_writer as lock_writer;

#[derive(Debug, thiserror::Error)]
#[error("repository writer transaction still in progress")]
pub(crate) struct WriterInFlight;

/// Keep external transfer settlement out while distinguishing active and committed intents.
pub(crate) async fn fence(
    state: &RepostoreState,
    target: &Target,
) -> Result<advisory::SessionLock> {
    try_fence_repository_writer(&state.db, target)
        .await?
        .ok_or_else(|| WriterInFlight.into())
}
