use anyhow::Result;
use obsr_db::build::Target;
use obsr_db::build::jobs::JobAttempt;
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{ObjectReader, StoreError, Volume, VolumePath};
use obsr_model::types::MultibuildName;

use super::journal::publish_log;

#[derive(Clone, Copy)]
pub(super) enum LogSlot {
    Last,
    Succeeded,
}

impl LogSlot {
    fn directory(self, view: &VolumePath) -> Result<VolumePath, StoreError> {
        // `=` is not in the worker result-name alphabet, including for older journals.
        view.join(match self {
            Self::Last => ":yocto-log=last",
            Self::Succeeded => ":yocto-log=succeeded",
        })
    }

    fn proof(directory: &VolumePath, job: JobAttempt) -> Result<VolumePath, StoreError> {
        directory.join(&format!("{}.{}", job.id, job.attempt))
    }
}

/// Stores a proof of ownership for the selected immutable logfile. Keeping it in
/// the package tree makes ordinary package removal unlink it along with the view.
pub(super) async fn record_log_marker(
    volume: &Volume,
    view: &VolumePath,
    slot: LogSlot,
    job: JobAttempt,
    log: &VolumePath,
) -> Result<()> {
    let directory = slot.directory(view)?;
    volume.remove_tree(&directory).await?;
    publish_log(volume, log, &LogSlot::proof(&directory, job)?).await
}

/// Checks the selected attempt's proof against the log opened under the target read lock.
pub(crate) async fn log_marker_matches(
    volume: &Volume,
    target: &Target,
    unit: &MultibuildName,
    succeeded: bool,
    expected: JobAttempt,
    reader: &ObjectReader,
) -> Result<bool> {
    let view = RepoLayout::package(target.repository_id, &target.arch, unit)?;
    let slot = if succeeded {
        LogSlot::Succeeded
    } else {
        LogSlot::Last
    };
    let path = LogSlot::proof(&slot.directory(&view)?, expected)?;
    match volume.open_object(&path).await {
        // The volume confines both readers to the same filesystem. The open
        // descriptor pins its inode, so even identical replacement bytes fail.
        Ok(proof) => Ok(proof.ino() == reader.ino()),
        Err(StoreError::NotFound | StoreError::UnexpectedEntry) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use obsr_filestore::{VolumeIdentity, VolumeOptions};
    use obsr_model::types::{Attempt, JobId};

    use crate::importer::journal::write;

    use super::*;

    #[tokio::test]
    async fn replacement_log_does_not_inherit_the_old_attempt() -> Result<()> {
        let root = tempfile::tempdir()?;
        let volume = Volume::open(
            root.path(),
            VolumeIdentity::new("repo", "test"),
            VolumeOptions::default(),
        )
        .await?;
        let target = Target {
            repository_id: 1,
            arch: "x86_64".parse()?,
        };
        let unit = "image".parse()?;
        let view = RepoLayout::package(target.repository_id, &target.arch, &unit)?;
        let last = RepoLayout::package_logfile(target.repository_id, &target.arch, &unit)?;
        let archive = RepoLayout::success_log(target.repository_id, &target.arch, &unit)?;
        let job = JobAttempt {
            id: JobId::new(1),
            attempt: Attempt::new(1),
        };
        write(&volume, &last, b"same log contents").await?;
        publish_log(&volume, &last, &archive).await?;
        let success = volume.open_object(&archive).await?;
        assert!(!log_marker_matches(&volume, &target, &unit, true, job, &success).await?);

        record_log_marker(&volume, &view, LogSlot::Last, job, &last).await?;
        record_log_marker(&volume, &view, LogSlot::Succeeded, job, &archive).await?;
        let current = volume.open_object(&last).await?;
        assert!(log_marker_matches(&volume, &target, &unit, false, job, &current).await?);

        write(&volume, &last, b"same log contents").await?;
        let replacement = volume.open_object(&last).await?;
        assert!(!log_marker_matches(&volume, &target, &unit, false, job, &replacement).await?);
        let retry = JobAttempt {
            attempt: Attempt::new(2),
            ..job
        };
        record_log_marker(&volume, &view, LogSlot::Last, retry, &last).await?;
        assert!(log_marker_matches(&volume, &target, &unit, false, retry, &replacement).await?);
        assert!(!log_marker_matches(&volume, &target, &unit, false, job, &current).await?);
        assert!(log_marker_matches(&volume, &target, &unit, true, job, &success).await?);

        volume.remove_tree(&view).await?;
        assert!(!log_marker_matches(&volume, &target, &unit, true, job, &success).await?);
        Ok(())
    }
}
