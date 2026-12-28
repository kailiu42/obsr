//! Durable volume intent for an entire typed import, independent of `:full`.

use anyhow::{Context, Result, ensure};
use futures_util::TryStreamExt as _;
use obsr_db::build::Target;
use obsr_db::build::jobs::JobAttempt;
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{ObjectReader, StoreError, Volume, VolumePath};
use obsr_model::types::{LeaseId, MultibuildName};
use obsr_model::yocto::LayerPath;
use serde::{Deserialize, Serialize};

use crate::importer::attempt_logs;
use crate::importer::journal::{read_prefix, read_small, write};
use crate::importer::recovery::job_attempt;
use crate::state::RepostoreState;

use super::markers::{LogSlot, record_log_marker};

pub(in crate::importer) const DIRECTORY_PREFIX: &str = "yocto-";
const PREPARED: &str = "prepared.json";
const VIEWS: &str = "views";
const LOGS: &str = "logs";
pub(super) const LOG: &str = "logfile";
const JOB: &str = ".job";
// `=` is outside the worker result-name alphabet.
const PROMOTED: &str = ":yocto=promoted";
// The intent contains only the adopted names and actions from the sealed report.
const MAX_PREPARED_BYTES: u64 = 6 * 1024 * 1024;

#[derive(Deserialize, Serialize)]
struct Prepared<P> {
    repo_shard_id: i64,
    packages: P,
}

pub(in crate::importer) struct Journal {
    path: VolumePath,
    pub(in crate::importer) job: JobAttempt,
    pub(in crate::importer) lease: LeaseId,
}

#[derive(Deserialize, Serialize)]
pub(in crate::importer) struct Package {
    pub(in crate::importer) name: MultibuildName,
    pub(in crate::importer) action: Action,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
pub(in crate::importer) enum Action {
    Success,
    Failure,
    Retain,
}

impl Journal {
    pub(in crate::importer) fn new(
        target: &Target,
        job: JobAttempt,
        lease: LeaseId,
    ) -> Result<Self> {
        let tmp = RepoLayout::tmp(target.repository_id, &target.arch)?;
        let path = tmp.join(&format!(
            "{DIRECTORY_PREFIX}{}.{}.{}",
            job.id, job.attempt, lease
        ))?;
        Ok(Self { path, job, lease })
    }

    /// Links an immutable, verified sealed input while its attempt lock is held.
    pub(in crate::importer) async fn stage_artifact(
        &self,
        volume: &Volume,
        sealed_file: &VolumePath,
        package: &MultibuildName,
        artifact: &LayerPath,
    ) -> Result<()> {
        let path = format!("{}/{artifact}", self.view(package)?).parse()?;
        volume.link_replace(sealed_file, &path).await?;
        Ok(())
    }

    pub(in crate::importer) async fn stage_log(
        &self,
        volume: &Volume,
        reader: ObjectReader,
        offset: u64,
        len: u64,
        package: &MultibuildName,
    ) -> Result<()> {
        stage_range(volume, reader, offset, len, &self.log(package)?).await
    }

    /// Writes the batch intent only after all of its bytes and views are durable.
    pub(in crate::importer) async fn record(
        &self,
        volume: &Volume,
        repo_shard_id: i64,
        packages: &[Package],
    ) -> Result<()> {
        let marker = self.marker();
        for package in packages {
            if matches!(package.action, Action::Success | Action::Retain) {
                let view = self.view(&package.name)?;
                write(volume, &view.join(JOB)?, marker.as_bytes()).await?;
                publish_log(volume, &self.log(&package.name)?, &view.join(LOG)?).await?;
            }
        }
        let bytes = serde_json::to_vec(&Prepared {
            repo_shard_id,
            packages,
        })?;
        ensure!(
            bytes.len() as u64 <= MAX_PREPARED_BYTES,
            "Yocto import journal exceeds its maximum size"
        );
        write(volume, &self.path.join(PREPARED)?, &bytes).await
    }

    pub(in crate::importer) async fn read(
        &self,
        volume: &Volume,
        repo_shard_id: i64,
    ) -> Result<Option<Vec<Package>>> {
        let reader = match volume.open_object(&self.path.join(PREPARED)?).await {
            Ok(reader) => reader,
            Err(StoreError::NotFound) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let size = reader.len();
        ensure!(
            size <= MAX_PREPARED_BYTES,
            "Yocto import journal exceeds its maximum size"
        );
        let bytes = read_prefix(reader, size).await?;
        let prepared: Prepared<Vec<Package>> =
            serde_json::from_slice(&bytes).context("decoding Yocto import journal")?;
        ensure!(
            prepared.repo_shard_id == repo_shard_id,
            "Yocto import journal belongs to a different repository shard"
        );
        Ok(Some(prepared.packages))
    }

    /// Installs a committed batch while the caller holds both target locks.
    pub(in crate::importer) async fn publish(
        &self,
        state: &RepostoreState,
        target: &Target,
        packages: &[Package],
    ) -> Result<()> {
        let volume = &state.volume;
        let id = target.repository_id;
        let arch = &target.arch;
        let marker = self.marker();
        for package in packages {
            let name = &package.name;
            let staged_log = self.log(name)?;
            let view = RepoLayout::package(id, arch, name)?;
            // Failure and retention replace the current log without exchanging
            // its package tree, which can still contain an ordinary attempt.
            if matches!(package.action, Action::Failure | Action::Retain) {
                attempt_logs::clear_current(volume, &view).await?;
            }
            match package.action {
                Action::Success => {
                    self.install_view(volume, name, &view, &marker).await?;
                    publish_log(
                        volume,
                        &staged_log,
                        &RepoLayout::success_log(id, arch, name)?,
                    )
                    .await?;
                    record_log_marker(volume, &view, LogSlot::Succeeded, self.job, &staged_log)
                        .await?;
                    volume
                        .remove_file(&RepoLayout::failure_log(id, arch, name)?)
                        .await?;
                }
                Action::Failure => {
                    publish_log(
                        volume,
                        &staged_log,
                        &RepoLayout::package_logfile(id, arch, name)?,
                    )
                    .await?;
                    publish_log(
                        volume,
                        &staged_log,
                        &RepoLayout::failure_log(id, arch, name)?,
                    )
                    .await?;
                }
                Action::Retain => {
                    state.track_retained(target);
                    let destination = RepoLayout::yocto_retained_unit(
                        id,
                        arch,
                        self.job.id,
                        self.job.attempt,
                        name,
                    )?;
                    self.install_view(volume, name, &destination, &marker)
                        .await?;
                    publish_log(
                        volume,
                        &staged_log,
                        &RepoLayout::package_logfile(id, arch, name)?,
                    )
                    .await?;
                }
            }
            record_log_marker(volume, &view, LogSlot::Last, self.job, &staged_log).await?;
        }
        Ok(())
    }

    pub(in crate::importer) async fn discard(&self, volume: &Volume) -> Result<()> {
        // Retire the intent before removing any bytes a replay could need.
        volume.remove_file(&self.path.join(PREPARED)?).await?;
        volume.remove_tree(&self.path).await?;
        Ok(())
    }

    async fn install_view(
        &self,
        volume: &Volume,
        name: &MultibuildName,
        destination: &VolumePath,
        marker: &str,
    ) -> Result<()> {
        if read_small(volume, &destination.join(JOB)?)
            .await?
            .as_deref()
            == Some(marker.as_bytes())
        {
            // The rename can succeed before the parents were synced; do not exchange back.
            volume.sync_tree(destination).await?;
            volume.sync_tree(&self.path.join(VIEWS)?).await?;
            return Ok(());
        }
        let view = self.view(name)?;
        ensure!(
            read_small(volume, &view.join(JOB)?).await?.as_deref() == Some(marker.as_bytes()),
            "committed Yocto import {} has no prepared view for {name}",
            self.job.id,
        );
        volume.replace_tree(&view, destination).await?;
        Ok(())
    }

    fn view(&self, package: &MultibuildName) -> Result<VolumePath> {
        Ok(self.path.join(VIEWS)?.join(package.as_str())?)
    }

    fn log(&self, package: &MultibuildName) -> Result<VolumePath> {
        Ok(self.path.join(LOGS)?.join(package.as_str())?)
    }

    fn marker(&self) -> String {
        format!("{}/{}/{}", self.job.id, self.job.attempt, self.lease)
    }
}

/// Reads the identity written by typed publication, ignoring missing or malformed markers.
pub(crate) async fn read_marker(volume: &Volume, view: &VolumePath) -> Result<Option<JobAttempt>> {
    read_attempt_marker(volume, &view.join(JOB)?).await
}

pub(crate) async fn read_promotion(
    volume: &Volume,
    view: &VolumePath,
) -> Result<Option<JobAttempt>> {
    read_attempt_marker(volume, &view.join(PROMOTED)?).await
}

pub(super) async fn record_promotion(volume: &Volume, view: &VolumePath) -> Result<()> {
    // The caller verified this attempt against the plan-confirmed result row.
    // Move its proof with the tree, not as a second step after the exchange.
    volume
        .link_replace(&view.join(JOB)?, &view.join(PROMOTED)?)
        .await?;
    Ok(())
}

async fn read_attempt_marker(volume: &Volume, path: &VolumePath) -> Result<Option<JobAttempt>> {
    let reader = match volume.open_object(path).await {
        Ok(reader) => reader,
        Err(StoreError::NotFound | StoreError::UnexpectedEntry) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let len = reader.len();
    // Three decimal identifiers and two separators fit in 64 bytes.
    if len > 64 {
        return Ok(None);
    }
    let bytes = read_prefix(reader, len).await?;
    let Ok(marker) = std::str::from_utf8(&bytes) else {
        return Ok(None);
    };
    let mut fields = marker.split('/');
    let (Some(job), Some(attempt), Some(lease), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Ok(None);
    };
    if !lease.parse::<i64>().is_ok_and(|id| id > 0) {
        return Ok(None);
    }
    Ok(job_attempt(job, attempt).ok())
}

pub(super) async fn publish_log(
    volume: &Volume,
    source: &VolumePath,
    destination: &VolumePath,
) -> Result<()> {
    match volume.link_replace(source, destination).await {
        Ok(()) => Ok(()),
        Err(StoreError::NotFound) => {
            // An omitted log must not expose the previous attempt's contents.
            volume.remove_file(destination).await?;
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

async fn stage_range(
    volume: &Volume,
    reader: ObjectReader,
    offset: u64,
    len: u64,
    path: &VolumePath,
) -> Result<()> {
    let mut chunks = reader.range(offset, len).await?;
    let mut writer = volume.writer().await?;
    let mut remaining = len;
    while let Some(chunk) = chunks.try_next().await? {
        writer.write_chunk(&chunk).await?;
        remaining -= chunk.len() as u64;
    }
    ensure!(
        remaining == 0,
        "short read staging Yocto import file {path}"
    );
    writer.commit_replace(path).await?;
    Ok(())
}
