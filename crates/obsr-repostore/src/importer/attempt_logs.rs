//! Exact worker log bytes and their attempt identity in the published package tree.

use anyhow::Result;
use obsr_db::build::Target;
use obsr_db::build::jobs::JobAttempt;
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{ObjectReader, StoreError, Volume, VolumePath};
use obsr_model::types::MultibuildName;

use super::extract::stage_file;

// Result names cannot contain `=`, so a worker cannot supply proof as a binary.
const NAMESPACE: &str = "=attempt-logs";

#[derive(Clone, Copy)]
pub(super) enum Slot {
    Success,
    Current,
}

impl Slot {
    fn dir(self, view: &VolumePath) -> Result<VolumePath, StoreError> {
        view.join(NAMESPACE)?.join(match self {
            Self::Success => "success",
            Self::Current => "current",
        })
    }

    fn object(self, view: &VolumePath, job: JobAttempt) -> Result<VolumePath, StoreError> {
        self.dir(view)?.join(&format!("{}.{}", job.id, job.attempt))
    }
}

pub(in crate::importer) async fn clear_current(
    volume: &Volume,
    view: &VolumePath,
) -> Result<(), StoreError> {
    volume.remove_tree(&Slot::Current.dir(view)?).await
}

pub(super) async fn record(
    volume: &Volume,
    view: &VolumePath,
    slot: Slot,
    job: JobAttempt,
    sealed_log_name: &str,
) -> Result<()> {
    // The attempt-named link is both the proof and the bytes. Never use the
    // compatibility logfile, which may be synthesized or combine attempts.
    stage_file(volume, job, sealed_log_name, &slot.object(view, job)?).await
}

pub(super) async fn link_current(
    volume: &Volume,
    view: &VolumePath,
    job: JobAttempt,
    source: &VolumePath,
) -> Result<(), StoreError> {
    volume
        .link_replace(source, &Slot::Current.object(view, job)?)
        .await
}

pub(crate) async fn open(
    volume: &Volume,
    target: &Target,
    package: &MultibuildName,
    job: JobAttempt,
) -> Result<Option<ObjectReader>, StoreError> {
    let view = RepoLayout::package(target.repository_id, &target.arch, package)?;
    for slot in [Slot::Current, Slot::Success] {
        match volume.open_object(&slot.object(&view, job)?).await {
            Ok(reader) => return Ok(Some(reader)),
            Err(StoreError::NotFound) => {}
            Err(error) => return Err(error),
        }
    }
    // Older package markers and compatibility slots do not prove raw bytes.
    Ok(None)
}
