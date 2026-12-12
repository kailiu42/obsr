use anyhow::{Context, Result, ensure};
use futures_util::TryStreamExt as _;
use md5::{Digest as _, Md5 as Md5Digest};
use obsr_db::build::Target;
use obsr_db::build::binaries::BinaryFile;
use obsr_db::build::jobs::{BuildImport, JobAttempt};
use obsr_db::build::meta::{
    BuildMeta, BuildMetaContents, BuildMetaRepository as _, INLINE_META_LIMIT, PgBuildMeta,
};
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{ObjectReader, StoreError, Volume, VolumePath};
use obsr_model::types::{BuildOutcome, MultibuildName, SrcMd5};
use serde::{Deserialize, Serialize};
use sqlx::PgTransaction;
use time::OffsetDateTime;

use crate::state::RepostoreState;

use super::extract::{self, GENERATED, InvalidResult, LOG, META};

const JOB_MARKER: &str = ".job";
const PREPARED: &str = "prepared.json";
const VIEW: &str = "view";
const MARKER_LIMIT: u64 = 4096;
const META_PREFIX: u64 = 42;

/// The intent is durable before DB commit. The view may contain the old
/// package after an exchange, so its `.job` is never used as the intent marker.
pub(super) struct Journal {
    pub(super) path: VolumePath,
    pub(super) job: JobAttempt,
}

pub(super) struct Prepared {
    pub(super) publish: Publish,
    pub(super) binaries: Vec<BinaryFile>,
    pub(super) metadata: Option<BuildMeta>,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Publish {
    pub(super) package: MultibuildName,
    action: Action,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
enum Action {
    Package {
        archive: Archive,
        external_meta: bool,
    },
    GeneratedReqs,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
enum Archive {
    Success,
    Failure,
    Unchanged,
}

impl Publish {
    pub(super) fn is_success(&self) -> bool {
        matches!(
            self.action,
            Action::Package {
                archive: Archive::Success,
                ..
            }
        )
    }
}

impl Journal {
    pub(super) fn new(import: &BuildImport) -> Result<Self> {
        let target = &import.target;
        let tmp = RepoLayout::tmp(target.repository_id, &target.arch)?;
        let job = import.job;
        let path = tmp.join(&format!("{}.{}", job.id, job.attempt))?;
        Ok(Self { path, job })
    }

    pub(super) async fn read(&self, volume: &Volume) -> Result<Option<Publish>> {
        let Some(bytes) = read_small(volume, &self.path.join(PREPARED)?).await? else {
            return Ok(None);
        };
        Ok(Some(
            serde_json::from_slice(&bytes).context("decoding build import journal")?,
        ))
    }

    pub(super) async fn prepare(
        &self,
        state: &RepostoreState,
        tx: &mut PgTransaction<'_>,
        import: &BuildImport,
    ) -> Result<Prepared> {
        let volume = &state.volume;
        let target = &import.target;
        let id = target.repository_id;
        let arch = &target.arch;
        let package = &import.package_name;
        let names = extract::flattened(import)?;
        let archive = match &import.outcome {
            BuildOutcome::Succeeded => Archive::Success,
            BuildOutcome::Failed => Archive::Failure,
            BuildOutcome::Unchanged => Archive::Unchanged,
            BuildOutcome::GenBuildReqs => {
                let name = names.get(GENERATED).ok_or(InvalidResult(
                    "generated build requirements outcome is missing its result file",
                ))?;
                stage_file(volume, self.job, name, &self.path.join(GENERATED)?).await?;
                let publish = Publish {
                    package: package.clone(),
                    action: Action::GeneratedReqs,
                };
                self.record(volume, &publish).await?;
                return Ok(Prepared {
                    publish,
                    binaries: Vec::new(),
                    metadata: None,
                });
            }
            _ => return Err(InvalidResult("unsupported committed build outcome").into()),
        };

        let failures = if matches!(archive, Archive::Failure) {
            PgBuildMeta
                .get(tx, target, package)
                .await?
                .map_or(1, |old| {
                    old.metadata
                        .consecutive_failures
                        .saturating_add(1)
                        .min(i32::MAX.cast_unsigned())
                })
        } else {
            0
        };
        let meta = self
            .metadata(volume, import, names.get(META).copied(), failures)
            .await?;
        let view = self.path.join(VIEW)?;
        let existing = RepoLayout::package(id, arch, package)?;
        let binaries = if matches!(archive, Archive::Success) {
            volume.ensure_tree(&view).await?;
            for (&name, result) in names.iter().filter(|(name, _)| extract::catalogued(name)) {
                stage_file(volume, self.job, result, &view.join(name)?).await?;
            }
            extract::binaries(volume, &state.root, &view, self.job, &names).await?
        } else {
            match volume.snapshot_tree(&existing, &view).await {
                Ok(()) => {}
                Err(StoreError::NotFound) => volume.ensure_tree(&view).await?,
                Err(error) => return Err(error.into()),
            }
            Vec::new()
        };
        let logfile = view.join(LOG)?;
        if matches!(archive, Archive::Unchanged) {
            retry_log(
                volume,
                &RepoLayout::success_log(id, arch, package)?,
                &existing.join(LOG)?,
                &logfile,
            )
            .await?;
        } else if let Some(name) = names.get(LOG) {
            stage_file(volume, self.job, name, &logfile).await?;
        } else {
            write(volume, &logfile, b"").await?;
        }
        write(
            volume,
            &view.join(JOB_MARKER)?,
            job_marker(self.job).as_bytes(),
        )
        .await?;

        let publish = Publish {
            package: package.clone(),
            action: Action::Package {
                archive,
                external_meta: matches!(&meta.contents, BuildMetaContents::OnVolume { .. }),
            },
        };
        self.record(volume, &publish).await?;
        Ok(Prepared {
            publish,
            binaries,
            metadata: Some(meta),
        })
    }

    async fn metadata(
        &self,
        volume: &Volume,
        import: &BuildImport,
        name: Option<&str>,
        consecutive_failures: u32,
    ) -> Result<BuildMeta> {
        let (srcmd5, meta_md5, contents, is_fake) = if let Some(name) = name {
            let path = extract::sealed_file(self.job, name)?;
            let object = volume
                .open_object(&path)
                .await
                .map_err(extract::checked_file)?;
            let size = object.len();
            if size <= INLINE_META_LIMIT as u64 {
                let bytes = read_prefix(object, size).await?;
                let text = String::from_utf8(bytes)
                    .map_err(|_| InvalidResult("build metadata is not UTF-8"))?;
                if text.contains('\0') {
                    return Err(InvalidResult("build metadata contains a NUL byte").into());
                }
                let srcmd5 = source_checksum(text.as_bytes())?;
                let md5 = extract::lower_hex(&Md5Digest::digest(text.as_bytes())).try_into()?;
                (srcmd5, md5, BuildMetaContents::Inline(text), false)
            } else {
                drop(object);
                let stage = self.path.join(META)?;
                volume
                    .link_replace(&path, &stage)
                    .await
                    .map_err(extract::checked_file)?;
                let object = volume.open_object(&stage).await?;
                let srcmd5 = source_checksum(&read_prefix(object, META_PREFIX).await?)?;
                let info = volume.digest_object(&stage).await?;
                (
                    srcmd5,
                    extract::lower_hex(&info.md5).try_into()?,
                    BuildMetaContents::OnVolume { size: info.size },
                    false,
                )
            }
        } else {
            if import.outcome == BuildOutcome::Succeeded {
                return Err(InvalidResult("successful build is missing meta").into());
            }
            let verification = import.verifymd5.as_ref().unwrap_or(&import.srcmd5);
            let text = format!(
                "{verification}  {}\nfake to detect source changes...  fake\n",
                import.package_name,
            );
            let md5 = extract::lower_hex(&Md5Digest::digest(text.as_bytes())).try_into()?;
            (
                verification.clone(),
                md5,
                BuildMetaContents::Inline(text),
                true,
            )
        };
        Ok(BuildMeta {
            srcmd5,
            meta_md5,
            is_fake,
            contents,
            job_id: self.job.id,
            job_attempt: self.job.attempt,
            consecutive_failures,
        })
    }

    async fn record(&self, volume: &Volume, publish: &Publish) -> Result<()> {
        write(
            volume,
            &self.path.join(PREPARED)?,
            &serde_json::to_vec(publish)?,
        )
        .await
    }

    pub(super) async fn apply(
        &self,
        state: &RepostoreState,
        target: &Target,
        publish: &Publish,
    ) -> Result<()> {
        let volume = &state.volume;
        let id = target.repository_id;
        let arch = &target.arch;
        let package = &publish.package;
        match publish.action {
            Action::GeneratedReqs => {
                volume
                    .link_replace(
                        &self.path.join(GENERATED)?,
                        &RepoLayout::genbuildreqs(id, arch, package)?,
                    )
                    .await?;
            }
            Action::Package {
                archive,
                external_meta,
            } => {
                self.exchange_package(state, target, publish).await?;
                let logfile = RepoLayout::package_logfile(id, arch, package)?;
                match archive {
                    Archive::Success => {
                        volume
                            .link_replace(&logfile, &RepoLayout::success_log(id, arch, package)?)
                            .await?;
                        volume
                            .remove_file(&RepoLayout::failure_log(id, arch, package)?)
                            .await?;
                    }
                    Archive::Failure => {
                        volume
                            .link_replace(&logfile, &RepoLayout::failure_log(id, arch, package)?)
                            .await?;
                    }
                    Archive::Unchanged => {
                        volume
                            .remove_file(&RepoLayout::failure_log(id, arch, package)?)
                            .await?;
                    }
                }
                let meta = RepoLayout::meta(id, arch, package)?;
                if external_meta {
                    // The referenced bytes were durable in the journal before
                    // PG commit; replace the public path only after settlement.
                    volume.link_replace(&self.path.join(META)?, &meta).await?;
                } else {
                    volume.remove_file(&meta).await?;
                }
            }
        }
        Ok(())
    }

    pub(super) async fn exchange_package(
        &self,
        state: &RepostoreState,
        target: &Target,
        publish: &Publish,
    ) -> Result<()> {
        let volume = &state.volume;
        let id = target.repository_id;
        let arch = &target.arch;
        let package = &publish.package;
        let marker = job_marker(self.job);
        let destination = RepoLayout::package(id, arch, package)?;
        let current = RepoLayout::package_job(id, arch, package)?;
        if read_small(volume, &current).await?.as_deref() == Some(marker.as_bytes()) {
            // The exchange may have succeeded before either parent was synced.
            volume.sync_tree(&destination).await?;
            volume.sync_tree(&self.path).await?;
            return Ok(());
        }
        let view = self.path.join(VIEW)?;
        ensure!(
            read_small(volume, &view.join(JOB_MARKER)?)
                .await?
                .as_deref()
                == Some(marker.as_bytes()),
            "committed package view for job {} has no matching prepared directory",
            self.job.id,
        );
        volume.replace_tree(&view, &destination).await?;
        Ok(())
    }

    /// Retires the intent once no recovery pass needs this journal's contents.
    pub(super) async fn retire(&self, volume: &Volume) -> Result<()> {
        volume.remove_file(&self.path.join(PREPARED)?).await?;
        Ok(())
    }

    /// Removes the sealed input and staging tree after the intent is retired.
    pub(super) async fn cleanup(&self, state: &RepostoreState) -> Result<()> {
        let volume = &state.volume;
        let lock = state.attempt_lock(self.job.id, self.job.attempt);
        let _guard = lock.write().await;
        volume
            .remove_tree(&RepoLayout::job_attempt(self.job.id, self.job.attempt)?)
            .await?;
        volume.remove_tree(&self.path).await?;
        Ok(())
    }
}

async fn stage_file(
    volume: &Volume,
    job: JobAttempt,
    source: &str,
    dest: &VolumePath,
) -> Result<()> {
    let source = extract::sealed_file(job, source)?;
    volume
        .link_replace(&source, dest)
        .await
        .map_err(extract::checked_file)?;
    Ok(())
}

fn job_marker(job: JobAttempt) -> String {
    format!("{}/{}", job.id, job.attempt)
}

fn source_checksum(prefix: &[u8]) -> Result<SrcMd5> {
    let end = prefix
        .iter()
        .position(u8::is_ascii_whitespace)
        .unwrap_or(prefix.len());
    std::str::from_utf8(&prefix[..end])
        .ok()
        .and_then(|hash| hash.try_into().ok())
        .ok_or_else(|| InvalidResult("build metadata has no valid source checksum").into())
}

async fn write(volume: &Volume, path: &VolumePath, data: &[u8]) -> Result<()> {
    let mut writer = volume.writer().await?;
    writer.write_chunk(data).await?;
    writer.commit_replace(path).await?;
    Ok(())
}

async fn read_small(volume: &Volume, path: &VolumePath) -> Result<Option<Vec<u8>>> {
    let reader = match volume.open_object(path).await {
        Ok(reader) => reader,
        Err(StoreError::NotFound) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let len = reader.len();
    ensure!(
        len <= MARKER_LIMIT,
        "build import marker exceeds its maximum size"
    );
    Ok(Some(read_prefix(reader, len).await?))
}

async fn read_prefix(reader: ObjectReader, len: u64) -> Result<Vec<u8>> {
    let len = len.min(reader.len());
    let mut out = Vec::with_capacity(usize::try_from(len)?);
    let mut chunks = reader.range(0, len).await?;
    while let Some(chunk) = chunks.try_next().await? {
        out.extend_from_slice(&chunk);
    }
    ensure!(
        out.len() as u64 == len,
        "short read of immutable build result"
    );
    Ok(out)
}

async fn retry_log(
    volume: &Volume,
    archived: &VolumePath,
    current: &VolumePath,
    output: &VolumePath,
) -> Result<()> {
    let log = match volume.open_object(archived).await {
        Err(StoreError::NotFound) => volume.open_object(current).await,
        log => log,
    };
    let mut writer = volume.writer().await?;
    match log {
        Ok(log) => {
            let len = log.len();
            let mut chunks = log.range(0, len).await?;
            while let Some(chunk) = chunks.try_next().await? {
                writer.write_bytes(chunk).await?;
            }
        }
        Err(StoreError::NotFound) => {}
        Err(error) => return Err(error.into()),
    }
    let now = OffsetDateTime::now_utc();
    let note = format!("\nRetried build at {now} returned same result, skipped\n");
    writer.write_chunk(note.as_bytes()).await?;
    writer.commit_replace(output).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_source_token_accepts_git_and_rejects_a_longer_token() {
        let checksum = "abcdefabcdefabcdefabcdefabcdefabcdefabcd";
        let valid = format!("{checksum}  package\n");
        assert_eq!(
            source_checksum(valid.as_bytes()).unwrap().as_str(),
            checksum
        );
        let invalid = format!("{checksum}a  package\n");
        assert!(source_checksum(invalid.as_bytes()).is_err());
    }
}
