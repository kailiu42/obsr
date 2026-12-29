use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use futures_util::TryStreamExt as _;
use md5::{Digest as _, Md5 as Md5Digest};
use obsr_db::build::Target;
use obsr_db::build::binaries::BinaryFile;
use obsr_db::build::jobs::{
    BuildImport, BuildJobRepository as _, JobAttempt, PgBuildJobs, ResultFile,
};
use obsr_db::build::meta::{
    BuildMeta, BuildMetaContents, BuildMetaRepository as _, INLINE_META_LIMIT, PgBuildMeta,
    meta_md5,
};
use obsr_db::build::success_meta::{PgSuccessMeta, SuccessMetaRepository as _};
use obsr_db::sign::{
    BuildFollowup, FollowupState, PgBuildFollowups, PgSigningKeys, SigningKeyRepository as _,
};
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{ObjectReader, StoreError, Volume, VolumePath};
use obsr_model::types::{BuildOutcome, Md5, MultibuildName, SrcMd5};
use serde::{Deserialize, Serialize};
use sqlx::PgTransaction;
use time::OffsetDateTime;

use crate::headers::lower_hex;
use crate::signing::{pesign_marker, verify_bound_key};
use crate::state::RepostoreState;

use super::attempt_logs::{self, Slot};
use super::extract::{self, GENERATED, InvalidResult, LOG, META, stage_file};

const JOB_MARKER: &str = ".job";
const SUCCESS_JOB_MARKER: &str = ".success-job";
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
        import: &mut BuildImport,
    ) -> Result<Prepared> {
        let volume = &state.volume;
        let target = &import.target;
        let id = target.repository_id;
        let arch = &target.arch;
        let package = &import.package_name;
        let job_meta = import.meta.take().zip(import.meta_md5.take());
        let names = extract::flattened(import)?;
        let followup = validate_result(state, tx, import, &names).await?;
        let archive = match &import.outcome {
            BuildOutcome::Succeeded => Archive::Success,
            BuildOutcome::Failed => Archive::Failure,
            BuildOutcome::Unchanged => Archive::Unchanged,
            BuildOutcome::GenBuildReqs => {
                let name = names.get(GENERATED).ok_or(InvalidResult(
                    "generated build requirements outcome is missing its result file",
                ))?;
                stage_file(volume, self.job, &name.name, &self.path.join(GENERATED)?).await?;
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
        let stage = ResultStage {
            path: &self.path,
            job: self.job,
        };
        let meta = stage
            .metadata(
                volume,
                import,
                job_meta,
                names.get(META).map(|file| file.name.as_str()),
                failures,
            )
            .await?;
        let view = self.staged_view()?;
        let existing = RepoLayout::package(id, arch, package)?;
        let marker = job_marker(self.job);
        let success_marker = view.join(SUCCESS_JOB_MARKER)?;
        let binaries = if matches!(archive, Archive::Success) {
            volume.ensure_tree(&view).await?;
            let files = extract::binaries(state, tx, &view, import, &names).await?;
            write(volume, &success_marker, marker.as_bytes()).await?;
            files
        } else {
            match volume.snapshot_tree(&existing, &view).await {
                Ok(()) => {
                    attempt_logs::clear_current(volume, &view).await?;
                    inherit_success_marker(volume, tx, target, package, &success_marker).await?;
                }
                Err(StoreError::NotFound) => volume.ensure_tree(&view).await?,
                Err(error) => return Err(error.into()),
            }
            Vec::new()
        };
        let logfile = view.join(LOG)?;
        if matches!(archive, Archive::Unchanged) {
            retry_log(
                volume,
                [
                    RepoLayout::success_log(id, arch, package)?,
                    existing.join(LOG)?,
                ],
                &logfile,
            )
            .await?;
        } else {
            stage
                .log(volume, names.get(LOG).copied(), followup.as_ref(), &logfile)
                .await?;
        }
        if let Some(log) = names.get(LOG) {
            let slot = match archive {
                Archive::Success => Slot::Success,
                Archive::Failure | Archive::Unchanged => Slot::Current,
            };
            attempt_logs::record(volume, &view, slot, self.job, &log.name).await?;
        }
        write(volume, &view.join(JOB_MARKER)?, marker.as_bytes()).await?;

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

    /// The staged package tree before publication exchanges it with the current one.
    pub(super) fn staged_view(&self) -> Result<VolumePath> {
        Ok(self.path.join(VIEW)?)
    }
}

/// Validates the committed result's pesign policy and any repackage binding.
pub(super) async fn validate_result(
    state: &RepostoreState,
    tx: &mut PgTransaction<'_>,
    import: &BuildImport,
    names: &BTreeMap<&str, &ResultFile>,
) -> Result<Option<BuildFollowup>> {
    let job = import.job;
    let followup = PgBuildFollowups::new(&state.db).get(job.id).await?;
    if import.outcome == BuildOutcome::Succeeded {
        let intermediates = names.keys().any(|name| pesign_marker(name));
        let policy_requires_check =
            state.pesign.is_enabled() && names.keys().any(|name| name.ends_with(".rpm"));
        if intermediates || policy_requires_check || followup.is_some() {
            let inputs = PgBuildJobs
                .dispatch_inputs(tx, job.id)
                .await?
                .ok_or(InvalidResult("imported pesign build no longer exists"))?;
            let allowed = state
                .pesign
                .allows(inputs.prpa.project().as_str(), import.package_name.as_str());
            if intermediates && (allowed || followup.is_some() || import.key_fingerprint.is_some())
            {
                return Err(InvalidResult("pesign intermediates are not importable").into());
            }
            if followup.is_some() && !allowed {
                return Err(InvalidResult("pesign policy no longer allows this result").into());
            }
            if allowed && policy_requires_check && followup.is_none() {
                return Err(InvalidResult("pesign RPMs require a signed repackage result").into());
            }
        }
    }
    if let Some(followup) = &followup {
        match import.outcome {
            BuildOutcome::Succeeded
                if followup.state == FollowupState::Active
                    && followup.source_attempt < job.attempt
                    && import.key_fingerprint.as_deref() == Some(&followup.binding.fingerprint) =>
            {
                let key = PgSigningKeys
                    .public_key(tx, followup.binding.key_id)
                    .await?;
                verify_bound_key(key, &followup.binding).map_err(|_| {
                    InvalidResult("pesign key or certificate is no longer valid for import")
                })?;
            }
            BuildOutcome::Failed => {}
            _ => {
                return Err(
                    InvalidResult("only signed final pesign results can be imported").into(),
                );
            }
        }
    }
    Ok(followup)
}

/// Scratch files shared by ordinary journal preparation and private result staging.
/// This never records an ordinary publication intent.
pub(super) struct ResultStage<'a> {
    /// Directory containing staged external metadata.
    pub(super) path: &'a VolumePath,
    /// Sealed attempt from which to stage files.
    pub(super) job: JobAttempt,
}

impl ResultStage<'_> {
    /// Stages external metadata if needed and returns the corresponding metadata record.
    pub(super) async fn metadata(
        &self,
        volume: &Volume,
        import: &BuildImport,
        job_meta: Option<(String, Md5)>,
        name: Option<&str>,
        consecutive_failures: u32,
    ) -> Result<BuildMeta> {
        if import.outcome == BuildOutcome::Succeeded && name.is_none() {
            return Err(InvalidResult("successful build is missing meta").into());
        }
        let job_meta =
            job_meta.filter(|_| name.is_some() || import.outcome != BuildOutcome::Failed);
        let (srcmd5, digest, contents, is_fake) = if let Some((text, digest)) = job_meta {
            let srcmd5 = source_checksum(text.as_bytes())
                .map_err(|_| InvalidResult("job metadata has no valid source checksum"))?;
            if let Some(name) = name {
                self.check_worker_meta(volume, name, &srcmd5).await?;
            }
            let contents = if text.len() <= INLINE_META_LIMIT {
                BuildMetaContents::Inline(text)
            } else {
                write(volume, &self.path.join(META)?, text.as_bytes()).await?;
                BuildMetaContents::OnVolume {
                    size: text.len() as u64,
                }
            };
            (srcmd5, digest, contents, false)
        } else if let Some(name) = name {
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
                (
                    srcmd5,
                    meta_md5(&text),
                    BuildMetaContents::Inline(text),
                    false,
                )
            } else {
                let srcmd5 = source_checksum(&read_prefix(object, META_PREFIX).await?)?;
                let stage = self.path.join(META)?;
                volume
                    .link_replace(&path, &stage)
                    .await
                    .map_err(extract::checked_file)?;
                let object = volume.open_object(&stage).await?;
                let size = object.len();
                (
                    srcmd5,
                    meta_md5_object(object).await?,
                    BuildMetaContents::OnVolume { size },
                    false,
                )
            }
        } else {
            let verification = import.verifymd5.as_ref().unwrap_or(&import.srcmd5);
            let text = format!(
                "{verification}  {}\nfake to detect source changes...  fake\n",
                import.package_name,
            );
            (
                verification.clone(),
                meta_md5(&text),
                BuildMetaContents::Inline(text),
                true,
            )
        };
        Ok(BuildMeta {
            srcmd5,
            meta_md5: digest,
            is_fake,
            contents,
            job_id: self.job.id,
            job_attempt: self.job.attempt,
            consecutive_failures,
        })
    }

    async fn check_worker_meta(&self, volume: &Volume, name: &str, srcmd5: &SrcMd5) -> Result<()> {
        let path = extract::sealed_file(self.job, name)?;
        let object = volume
            .open_object(&path)
            .await
            .map_err(extract::checked_file)?;
        let reason = match source_checksum(&read_prefix(object, META_PREFIX).await?) {
            Ok(worker_srcmd5) if &worker_srcmd5 == srcmd5 => return Ok(()),
            Ok(_) => "source_checksum_mismatch",
            Err(_) => "invalid_source_checksum",
        };
        tracing::warn!(
            job = %self.job.id,
            attempt = %self.job.attempt,
            reason,
            "worker metadata differs from job metadata"
        );
        metrics::counter!("obsr_repostore_worker_meta_mismatch_total", "reason" => reason)
            .increment(1);
        Ok(())
    }

    /// Stages a direct log or the combined source and final logs for a repackage.
    pub(super) async fn log(
        &self,
        volume: &Volume,
        result: Option<&ResultFile>,
        followup: Option<&BuildFollowup>,
        destination: &VolumePath,
    ) -> Result<()> {
        if let Some(followup) = followup.filter(|value| value.source_attempt < self.job.attempt) {
            let source = RepoLayout::job_file(self.job.id, followup.source_attempt, LOG)?;
            let final_log = result
                .map(|file| extract::sealed_file(self.job, &file.name))
                .transpose()?;
            repackage_log(volume, &source, final_log.as_ref(), destination).await
        } else if let Some(file) = result {
            stage_file(volume, self.job, &file.name, destination).await
        } else {
            write(volume, destination, b"").await
        }
    }
}

impl Journal {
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
                let success_meta = matches!(archive, Archive::Success)
                    .then(|| RepoLayout::success_meta(id, arch, package))
                    .transpose()?;
                let staged = external_meta.then(|| self.path.join(META)).transpose()?;
                for path in std::iter::once(meta).chain(success_meta) {
                    if let Some(staged) = &staged {
                        // The referenced bytes were durable before settlement.
                        volume.link_replace(staged, &path).await?;
                    } else {
                        volume.remove_file(&path).await?;
                    }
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
        if !PgBuildFollowups::new(&state.db)
            .source_is_referenced(self.job.id, self.job.attempt)
            .await?
        {
            volume
                .remove_tree(&RepoLayout::job_attempt(self.job.id, self.job.attempt)?)
                .await?;
        }
        volume.remove_tree(&self.path).await?;
        Ok(())
    }
}

pub(crate) async fn inherit_success_marker(
    volume: &Volume,
    conn: &mut sqlx::PgConnection,
    target: &Target,
    package: &MultibuildName,
    marker: &VolumePath,
) -> Result<()> {
    let package_path = RepoLayout::package(target.repository_id, &target.arch, package)?;
    if crate::transfer::read_marker(volume, &package_path)
        .await?
        .is_some()
    {
        // This snapshot kept transferred binaries, not the last successful build.
        return Ok(());
    }
    match volume.open_object(marker).await {
        Ok(_) => return Ok(()),
        Err(StoreError::NotFound) => {}
        Err(error) => return Err(error.into()),
    }
    // A legacy view's `.job` may already identify a failed import rather than
    // the build that produced the retained files.
    let success = PgSuccessMeta
        .get_many(conn, target, std::slice::from_ref(package))
        .await?;
    if let Some(success) = success.get(package) {
        let previous = job_marker(JobAttempt {
            id: success.metadata.job_id,
            attempt: success.metadata.job_attempt,
        });
        write(volume, marker, previous.as_bytes()).await?;
    }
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

/// Durably replaces a journal file before database settlement.
pub(crate) async fn write(volume: &Volume, path: &VolumePath, data: &[u8]) -> Result<()> {
    let mut writer = volume.writer().await?;
    writer.write_chunk(data).await?;
    writer.commit_replace(path).await?;
    Ok(())
}

pub(crate) async fn read_small(volume: &Volume, path: &VolumePath) -> Result<Option<Vec<u8>>> {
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

/// Reads at most `len` bytes from the start of an immutable object.
pub(crate) async fn read_prefix(reader: ObjectReader, len: u64) -> Result<Vec<u8>> {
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

async fn meta_md5_object(reader: ObjectReader) -> Result<Md5> {
    let mut remaining = reader.len();
    let mut chunks = reader.range(0, remaining).await?;
    let mut digest = Md5Digest::new();
    while let Some(chunk) = chunks.try_next().await? {
        remaining -= chunk.len() as u64;
        let bytes = if remaining == 0 {
            chunk.strip_suffix(b"\n").unwrap_or(&chunk)
        } else {
            &chunk
        };
        digest.update(bytes);
    }
    ensure!(remaining == 0, "short read of immutable build result");
    Ok(lower_hex(&digest.finalize()).try_into()?)
}

pub(super) async fn retry_log(
    volume: &Volume,
    sources: impl IntoIterator<Item = VolumePath>,
    output: &VolumePath,
) -> Result<()> {
    let mut writer = volume.writer().await?;
    for source in sources {
        let log = match volume.open_object(&source).await {
            Ok(log) => log,
            Err(StoreError::NotFound) => continue,
            Err(error) => return Err(error.into()),
        };
        let size = log.len();
        let mut chunks = log.range(0, size).await?;
        while let Some(chunk) = chunks.try_next().await? {
            writer.write_bytes(chunk).await?;
        }
        break;
    }
    let now = OffsetDateTime::now_utc();
    let note = format!("\nRetried build at {now} returned same result, skipped\n");
    writer.write_chunk(note.as_bytes()).await?;
    writer.commit_replace(output).await?;
    Ok(())
}

async fn repackage_log(
    volume: &Volume,
    source: &VolumePath,
    final_log: Option<&VolumePath>,
    output: &VolumePath,
) -> Result<()> {
    let mut writer = volume.writer().await?;
    for (label, path) in [
        (b"=== pesign: source build ===\n".as_slice(), Some(source)),
        (b"\n=== pesign: repackage build ===\n".as_slice(), final_log),
    ] {
        if let Some(path) = path {
            let log = volume
                .open_object(path)
                .await
                .map_err(extract::checked_file)?;
            let len = log.len();
            writer.write_chunk(label).await?;
            let mut chunks = log.range(0, len).await?;
            while let Some(chunk) = chunks.try_next().await? {
                writer.write_bytes(chunk).await?;
            }
        }
    }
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
