//! Immutable SCC view manifests and private result settlement.

use std::{collections::BTreeMap, sync::atomic::Ordering};

use anyhow::{Context, Result, ensure};
use futures_util::TryStreamExt as _;
use obsr_db::build::Target;
use obsr_db::build::binaries::{BinaryDeps, BinaryFile, BinaryKind, BinaryOrigin, BinaryPackage};
use obsr_db::build::jobs::{
    BuildImport, ImportKey, ImportOwnership, JobLease, PgBuildJobs, PrivateImport,
};
use obsr_db::build::meta::{BuildMeta, BuildMetaContents, INLINE_META_LIMIT, meta_md5};
use obsr_db::build::scc::ledger::{CompletionStatus, Guard};
use obsr_db::build::scc::views::{self, ViewKind};
use obsr_db::build::success_meta::{PgSuccessMeta, SuccessMeta, SuccessMetaRepository as _};
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{StoreError, Volume, VolumePath};
use obsr_model::scc::{ArtifactRef, ViewRevision};
use obsr_model::types::{
    Arch, Attempt, BuildOutcome, FileName, JobId, Md5, MultibuildName, Sha256, SrcMd5,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256 as Hash};
use sqlx::{Acquire as _, PgConnection, PgTransaction};
use time::OffsetDateTime;

use crate::{headers::lower_hex, state::RepostoreState};

use super::attempt_logs;
use super::extract::{self, InvalidResult, LOG, META};
use super::journal::{ResultStage, read_prefix, retry_log, validate_result};

const OBJECTS: &str = "scc/objects/";
const VIEWS: &str = "scc/views/";

/// A target's successful package results, or the overlay produced by one SCC run.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    /// Complete replacement result for each package represented in this view.
    pub(crate) packages: BTreeMap<MultibuildName, Package>,
    /// Last attempts that did not produce a replacement package.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) unchanged: BTreeMap<MultibuildName, Unchanged>,
}

/// Latest successful files and metadata for one package in a view.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Package {
    /// Indexed files, including signed sidecars and supplementary files.
    pub(crate) files: Vec<File>,
    /// Successful build metadata, absent for results with no associated build.
    pub(crate) metadata: Option<Metadata>,
    /// Successful build log, when available.
    pub(crate) log: Option<ArtifactRef>,
}

/// The latest attempt of an unchanged package, separate from its success state.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Unchanged {
    /// Last attempt metadata, including the legacy fake-meta bit.
    #[serde(with = "LastMetadataWire")]
    pub(crate) metadata: BuildMeta,
    /// Complete external metadata text for `OnVolume` contents.
    pub(crate) external: Option<ArtifactRef>,
    /// Compatibility logfile made from the retained log and a retry note.
    log: ArtifactRef,
    /// Exact uploaded worker log, independent of the compatibility logfile.
    raw_log: Option<ArtifactRef>,
}

impl Unchanged {
    /// Returns every immutable object referenced by the last attempt.
    pub(crate) fn objects(self) -> impl Iterator<Item = ArtifactRef> {
        std::iter::once(self.log)
            .chain(self.external)
            .chain(self.raw_log)
    }

    /// Materializes the latest log and exact job identity into a staged package.
    pub(crate) async fn project_attempt(&self, volume: &Volume, dir: &VolumePath) -> Result<()> {
        let job = obsr_db::build::jobs::JobAttempt {
            id: self.metadata.job_id,
            attempt: self.metadata.job_attempt,
        };
        attempt_logs::clear_current(volume, dir).await?;
        if let Some(raw_log) = &self.raw_log {
            attempt_logs::link_current(volume, dir, job, &object_path(raw_log)?).await?;
        }
        volume
            .link_replace(&object_path(&self.log)?, &dir.join(LOG)?)
            .await?;
        let marker = format!("{}/{}", job.id, job.attempt);
        super::journal::write(volume, &dir.join(".job")?, marker.as_bytes()).await
    }
}

/// Indexed file and its immutable bytes, independent of the public projection.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct File {
    #[serde(with = "BinaryWire")]
    binary: BinaryFile,
    /// Content-addressed bytes for this result file.
    pub(crate) artifact: ArtifactRef,
}

impl File {
    /// Pairs an indexed file with the corresponding immutable object.
    pub(crate) fn new(binary: BinaryFile, artifact: ArtifactRef) -> Self {
        Self { binary, artifact }
    }

    /// Returns the catalog entry, including header details and provenance.
    pub(crate) fn binary(&self) -> &BinaryFile {
        &self.binary
    }

    pub(crate) fn into_parts(self) -> (BinaryFile, ArtifactRef) {
        (self.binary, self.artifact)
    }
}

/// Successful metadata and its immutable backing object, if too large to inline.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Metadata {
    #[serde(with = "MetadataWire")]
    success: SuccessMeta,
    /// Complete external metadata text for `OnVolume` contents.
    pub(crate) external: Option<ArtifactRef>,
}

impl Metadata {
    /// Pairs successful metadata with its backing object, if external.
    pub(crate) fn new(success: SuccessMeta, external: Option<ArtifactRef>) -> Self {
        Self { success, external }
    }

    /// Returns the success metadata with the original build and attempt identity.
    pub(crate) fn success_meta(&self) -> &SuccessMeta {
        &self.success
    }

    pub(crate) fn into_parts(self) -> (SuccessMeta, Option<ArtifactRef>) {
        (self.success, self.external)
    }
}

/// Validates the exact canonical address of a reusable view object.
pub(crate) fn object_path(reference: &ArtifactRef) -> Result<VolumePath> {
    validate_address(OBJECTS, reference)?;
    Ok(reference.key.parse()?)
}

/// Streams an unindexed file (such as a log or metadata) into immutable storage.
pub(crate) async fn store_object(volume: &Volume, source: &VolumePath) -> Result<ArtifactRef> {
    let reader = volume.open_object(source).await?;
    let size = reader.len();
    let mut stream = reader.range(0, size).await?;
    let mut writer = volume.writer().await?;
    while let Some(chunk) = stream.try_next().await? {
        writer.write_bytes(chunk).await?;
    }
    let info = writer.info();
    ensure!(info.size == size, "short read of SCC view object");
    let (reference, path) = address(OBJECTS, &info.sha256, size)?;
    writer.commit_verified_sha256(&path, info.sha256).await?;
    Ok(reference)
}

/// Reads and verifies an exact immutable view before decoding its package results.
pub(crate) async fn load_view(volume: &Volume, reference: &ArtifactRef) -> Result<Manifest> {
    validate_address(VIEWS, reference)?;
    let path = reference.key.parse()?;
    let reader = volume.open_object(&path).await?;
    let size = reader.len();
    ensure!(
        size == u64::try_from(reference.size_bytes)?,
        "SCC view size mismatch"
    );
    let bytes = read_prefix(reader, size).await?;
    ensure!(
        lower_hex(&Hash::digest(&bytes)) == reference.sha256,
        "SCC view digest mismatch"
    );
    let manifest = serde_json::from_slice(&bytes).context("decoding SCC view manifest")?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}

/// Durably stores a manifest before its reference can become visible in PostgreSQL.
pub(crate) async fn store_view(volume: &Volume, manifest: &Manifest) -> Result<ArtifactRef> {
    validate_manifest(manifest)?;
    let bytes = serde_json::to_vec(manifest)?;
    let mut writer = volume.writer().await?;
    writer.write_chunk(&bytes).await?;
    let info = writer.info();
    let (reference, path) = address(VIEWS, &info.sha256, info.size)?;
    writer.commit_verified_sha256(&path, info.sha256).await?;
    Ok(reference)
}

fn validate_address(prefix: &str, reference: &ArtifactRef) -> Result<()> {
    ensure!(
        reference.is_valid()
            && reference.key.strip_prefix(prefix) == Some(reference.sha256.as_str()),
        "invalid SCC reference for {prefix}"
    );
    Ok(())
}

fn address(prefix: &str, digest: &[u8; 32], size: u64) -> Result<(ArtifactRef, VolumePath)> {
    let sha256 = lower_hex(digest);
    let key = format!("{prefix}{sha256}");
    let path = key.parse()?;
    Ok((
        ArtifactRef {
            key,
            sha256,
            size_bytes: i64::try_from(size)?,
        },
        path,
    ))
}

pub(crate) fn validate_manifest(manifest: &Manifest) -> Result<()> {
    for package in manifest.packages.values() {
        for file in &package.files {
            validate_address(OBJECTS, &file.artifact)?;
            ensure!(
                file.binary.sha256.as_str() == file.artifact.sha256.as_str()
                    && i64::try_from(file.binary.size)? == file.artifact.size_bytes,
                "SCC file reference does not match its index entry"
            );
        }
        if let Some(meta) = &package.metadata {
            validate_metadata(
                &meta.success.contents,
                &meta.success.meta_md5,
                meta.external.as_ref(),
            )?;
        }
        if let Some(log) = &package.log {
            validate_address(OBJECTS, log)?;
        }
    }
    for attempt in manifest.unchanged.values() {
        validate_metadata(
            &attempt.metadata.contents,
            &attempt.metadata.meta_md5,
            attempt.external.as_ref(),
        )?;
        validate_address(OBJECTS, &attempt.log)?;
        if let Some(log) = &attempt.raw_log {
            validate_address(OBJECTS, log)?;
        }
    }
    Ok(())
}

fn validate_metadata(
    contents: &BuildMetaContents,
    digest: &Md5,
    external: Option<&ArtifactRef>,
) -> Result<()> {
    match (contents, external) {
        (BuildMetaContents::Inline(text), None) => {
            ensure!(
                text.len() <= INLINE_META_LIMIT
                    && !text.contains('\0')
                    && meta_md5(text) == *digest,
                "invalid inline SCC metadata"
            );
        }
        (BuildMetaContents::OnVolume { size }, Some(reference)) => {
            validate_address(OBJECTS, reference)?;
            ensure!(
                i64::try_from(*size)? == reference.size_bytes,
                "SCC metadata size mismatch"
            );
        }
        _ => anyhow::bail!("SCC metadata and its backing object disagree"),
    }
    Ok(())
}

/// Finalizes a bounded result without creating or replaying an ordinary journal.
pub(super) async fn settle(
    state: &RepostoreState,
    mut tx: PgTransaction<'_>,
    key: &ImportKey,
    mut import: BuildImport,
    lease: JobLease,
    ownership: ImportOwnership,
) -> Result<()> {
    let prepare_pin = if matches!(ownership, ImportOwnership::Bounded { .. })
        && matches!(
            import.outcome,
            BuildOutcome::Succeeded | BuildOutcome::Unchanged
        ) {
        Some(crate::scc::prepare(state).await?)
    } else {
        None
    };
    let status = match ownership {
        ImportOwnership::Stale { .. } => {
            PgBuildJobs
                .settle_private_import(&mut tx, key, lease, PrivateImport::Stale)
                .await?
        }
        ImportOwnership::Ordinary => anyhow::bail!("ordinary result cannot be settled privately"),
        ImportOwnership::Bounded { guard, candidate } => {
            match prepare(state, &mut tx, &mut import, guard, candidate).await {
                Ok(Some((reference, files))) => {
                    let mut merge = tx.begin().await?;
                    let view = views::create_view(
                        &mut merge,
                        &key.target,
                        ViewKind::Candidate,
                        guard.stable,
                        &reference,
                    )
                    .await?;
                    let status = PgBuildJobs
                        .settle_private_import(
                            &mut merge,
                            key,
                            lease,
                            PrivateImport::Result {
                                expected: guard,
                                candidate: Some(view),
                                files: &files,
                            },
                        )
                        .await?;
                    if matches!(status, CompletionStatus::Accepted(_)) {
                        merge.commit().await?;
                        status
                    } else {
                        merge.rollback().await?;
                        // Preserve a late-completion audit without retaining an unattached view.
                        PgBuildJobs
                            .settle_private_import(&mut tx, key, lease, PrivateImport::Stale)
                            .await?
                    }
                }
                Ok(None) => {
                    PgBuildJobs
                        .settle_private_import(
                            &mut tx,
                            key,
                            lease,
                            PrivateImport::Result {
                                expected: guard,
                                candidate: None,
                                files: &[],
                            },
                        )
                        .await?
                }
                Err(error)
                    if error.is::<InvalidResult>()
                        || matches!(
                            error.downcast_ref::<StoreError>(),
                            Some(StoreError::InsufficientSpace)
                        ) =>
                {
                    tracing::warn!(job = %key.job.id, attempt = %key.job.attempt, %error, "invalid private build result");
                    PgBuildJobs
                        .settle_private_import(
                            &mut tx,
                            key,
                            lease,
                            PrivateImport::Invalid {
                                expected: guard,
                                reason: &error.to_string(),
                            },
                        )
                        .await?
                }
                Err(error) => return Err(error).context("preparing private build result"),
            }
        }
    };
    ensure!(
        status != CompletionStatus::Untracked,
        "private import lost its bounded slot"
    );
    if let Some(pin) = &prepare_pin {
        pin.release_in(&mut tx).await?;
    }
    tx.commit().await.context("committing private build import")
}

async fn prepare(
    state: &RepostoreState,
    tx: &mut PgTransaction<'_>,
    import: &mut BuildImport,
    guard: Guard,
    prior: Option<ViewRevision>,
) -> Result<Option<(ArtifactRef, Vec<BinaryFile>)>> {
    match import.outcome {
        BuildOutcome::Succeeded | BuildOutcome::Unchanged => {}
        BuildOutcome::Failed => {
            validate_result(state, tx, import, &extract::flattened(import)?).await?;
            return Ok(None);
        }
        _ => return Err(InvalidResult("unsupported private build outcome").into()),
    }
    let volume = &state.volume;
    let mut manifest = match prior {
        Some(revision) => revision_manifest(volume, tx, &import.target, revision).await?,
        None => Manifest::default(),
    };
    let id = state.staging_id.fetch_add(1, Ordering::Relaxed);
    let _guard = state.staging_lock(id).lock_owned().await;
    let path = RepoLayout::repository_staging()?.join(&id.to_string())?;
    let staged = async {
        let files = if import.outcome == BuildOutcome::Succeeded {
            let package = stage_success(state, tx, import, &path).await?;
            let files = package
                .files
                .iter()
                .map(|file| file.binary().clone())
                .collect();
            manifest.unchanged.remove(&import.package_name);
            manifest
                .packages
                .insert(import.package_name.clone(), package);
            files
        } else {
            let attempt = stage_unchanged(state, tx, import, &path, guard, &manifest).await?;
            manifest
                .unchanged
                .insert(import.package_name.clone(), attempt);
            Vec::new()
        };
        Ok::<_, anyhow::Error>((store_view(volume, &manifest).await?, files))
    }
    .await;
    let cleanup = volume.remove_tree(&path).await;
    let result = staged?;
    cleanup?;
    Ok(Some(result))
}

async fn revision_manifest(
    volume: &Volume,
    conn: &mut PgConnection,
    target: &Target,
    revision: ViewRevision,
) -> Result<Manifest> {
    let reference = views::read_view(conn, target, revision)
        .await?
        .context("SCC view revision is missing its manifest reference")?;
    load_view(volume, &reference).await
}

async fn stage_unchanged(
    state: &RepostoreState,
    tx: &mut PgTransaction<'_>,
    import: &mut BuildImport,
    path: &VolumePath,
    guard: Guard,
    manifest: &Manifest,
) -> Result<Unchanged> {
    let job_meta = import.meta.take().zip(import.meta_md5.take());
    let names = extract::flattened(import)?;
    validate_result(state, tx, import, &names).await?;
    let target = &import.target;
    let name = &import.package_name;
    let volume = &state.volume;
    let previous = manifest.unchanged.get(name);
    let log_sources = if let Some(package) = manifest.packages.get(name)
        && package.metadata.is_some()
    {
        [
            package.log.as_ref().map(object_path).transpose()?,
            previous
                .map(|attempt| object_path(&attempt.log))
                .transpose()?,
            None,
        ]
    } else {
        // The stable view is itself an overlay; an ordinary successful build
        // need not have an entry in it.
        let versioned_success = if let Some(revision) = guard.stable {
            revision_manifest(volume, tx, target, revision)
                .await?
                .packages
                .get(name)
                .is_some_and(|package| package.metadata.is_some())
        } else {
            false
        };
        if !versioned_success
            && !PgSuccessMeta
                .get_many(tx, target, std::slice::from_ref(name))
                .await?
                .contains_key(name)
        {
            return Err(InvalidResult(
                "unchanged private result has no previous successful package",
            )
            .into());
        }
        let id = target.repository_id;
        let arch = &target.arch;
        [
            Some(RepoLayout::success_log(id, arch, name)?),
            previous
                .map(|attempt| object_path(&attempt.log))
                .transpose()?,
            Some(RepoLayout::package_logfile(id, arch, name)?),
        ]
    };
    let stage = ResultStage {
        path,
        job: import.job,
    };
    let metadata = stage
        .metadata(
            volume,
            import,
            job_meta,
            names.get(META).map(|file| file.name.as_str()),
            0,
        )
        .await?;
    let external = metadata_object(volume, path, &metadata.contents, &metadata.meta_md5).await?;
    let log_path = path.join(LOG)?;
    retry_log(volume, log_sources.into_iter().flatten(), &log_path).await?;
    let log = store_object(volume, &log_path).await?;
    let raw_log = if let Some(worker_log) = names.get(LOG) {
        let raw = path.join("attempt-log")?;
        extract::stage_file(volume, import.job, &worker_log.name, &raw).await?;
        Some(store_object(volume, &raw).await?)
    } else {
        None
    };
    Ok(Unchanged {
        metadata,
        external,
        log,
        raw_log,
    })
}

async fn stage_success(
    state: &RepostoreState,
    tx: &mut PgTransaction<'_>,
    import: &mut BuildImport,
    path: &VolumePath,
) -> Result<Package> {
    let job_meta = import.meta.take().zip(import.meta_md5.take());
    let names = extract::flattened(import)?;
    let followup = validate_result(state, tx, import, &names).await?;
    let stage = ResultStage {
        path,
        job: import.job,
    };
    let volume = &state.volume;
    let view = path.join("view")?;
    volume.ensure_tree(&view).await?;
    let build = stage
        .metadata(
            volume,
            import,
            job_meta,
            names.get(META).map(|file| file.name.as_str()),
            0,
        )
        .await?;
    let log = view.join(LOG)?;
    stage
        .log(volume, names.get(LOG).copied(), followup.as_ref(), &log)
        .await?;
    let files = extract::binaries(state, tx, &view, import, &names).await?;
    package_from_staging(
        volume,
        path,
        &view,
        files,
        SuccessMeta {
            srcmd5: build.srcmd5,
            meta_md5: build.meta_md5,
            contents: build.contents,
            job_id: build.job_id,
            job_attempt: build.job_attempt,
        },
    )
    .await
}

/// Captures exact successful files, metadata and log from either staging path.
pub(super) async fn package_from_staging(
    volume: &Volume,
    stage: &VolumePath,
    view: &VolumePath,
    binaries: Vec<BinaryFile>,
    success: SuccessMeta,
) -> Result<Package> {
    let external = metadata_object(volume, stage, &success.contents, &success.meta_md5).await?;
    let mut files = Vec::with_capacity(binaries.len());
    for binary in binaries {
        let reader = volume
            .open_object(&view.join(binary.filename.as_str())?)
            .await?;
        let artifact =
            crate::scc::store_binary(volume, reader, &binary.sha256, binary.size).await?;
        files.push(File::new(binary, artifact));
    }
    let log = store_object(volume, &view.join(LOG)?).await?;
    Ok(Package {
        files,
        metadata: Some(Metadata::new(success, external)),
        log: Some(log),
    })
}

async fn metadata_object(
    volume: &Volume,
    stage: &VolumePath,
    contents: &BuildMetaContents,
    digest: &Md5,
) -> Result<Option<ArtifactRef>> {
    Ok(match contents {
        BuildMetaContents::Inline(text) => {
            if text.contains('\0') || meta_md5(text) != *digest {
                return Err(InvalidResult("invalid inline build metadata").into());
            }
            None
        }
        BuildMetaContents::OnVolume { size } => {
            let reference = store_object(volume, &stage.join(META)?).await?;
            ensure!(
                reference.size_bytes == i64::try_from(*size)?,
                "staged build metadata size changed"
            );
            Some(reference)
        }
    })
}

/// On-volume index entry. Database types deliberately do not define the storage protocol.
#[derive(Serialize, Deserialize)]
#[serde(remote = "BinaryFile")]
struct BinaryWire {
    filename: FileName,
    #[serde(with = "KindWire")]
    kind: BinaryKind,
    sha256: Sha256,
    size: u64,
    #[serde(with = "mtime")]
    mtime: OffsetDateTime,
    #[serde(with = "OriginWire")]
    origin: BinaryOrigin,
}

/// Storage encoding for an installable or supplementary file.
#[derive(Serialize, Deserialize)]
#[serde(remote = "BinaryKind")]
enum KindWire {
    Package(#[serde(with = "boxed_header")] Box<BinaryPackage>),
    Other,
}

/// Storage encoding for original build provenance or a direct upload.
#[derive(Serialize, Deserialize)]
#[serde(remote = "BinaryOrigin")]
enum OriginWire {
    Job { id: JobId, attempt: Attempt },
    Upload,
}

/// On-volume dependency and identity details from a binary package header.
#[derive(Serialize, Deserialize)]
#[serde(remote = "BinaryPackage")]
struct HeaderWire {
    name: String,
    epoch: u32,
    version: String,
    release: String,
    arch: Arch,
    hdrmd5: Md5,
    deps: BinaryDeps,
}

mod boxed_header {
    use super::{BinaryPackage, HeaderWire};
    use serde::{Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        value: &BinaryPackage,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        HeaderWire::serialize(value, serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Box<BinaryPackage>, D::Error> {
        HeaderWire::deserialize(deserializer).map(Box::new)
    }
}

mod mtime {
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};
    use time::OffsetDateTime;

    pub(super) fn serialize<S: Serializer>(
        value: &OffsetDateTime,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_i128(value.unix_timestamp_nanos())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<OffsetDateTime, D::Error> {
        OffsetDateTime::from_unix_timestamp_nanos(i128::deserialize(deserializer)?)
            .map_err(D::Error::custom)
    }
}

/// On-volume identity and location of last successful build metadata.
#[derive(Serialize, Deserialize)]
#[serde(remote = "SuccessMeta")]
struct MetadataWire {
    srcmd5: SrcMd5,
    meta_md5: Md5,
    #[serde(with = "ContentsWire")]
    contents: BuildMetaContents,
    job_id: JobId,
    job_attempt: Attempt,
}

/// On-volume identity and location of the latest unchanged build metadata.
#[derive(Serialize, Deserialize)]
#[serde(remote = "BuildMeta")]
struct LastMetadataWire {
    srcmd5: SrcMd5,
    meta_md5: Md5,
    is_fake: bool,
    #[serde(with = "ContentsWire")]
    contents: BuildMetaContents,
    job_id: JobId,
    job_attempt: Attempt,
    consecutive_failures: u32,
}

/// Storage encoding for inline text or external metadata length.
#[derive(Serialize, Deserialize)]
#[serde(remote = "BuildMetaContents")]
enum ContentsWire {
    Inline(String),
    OnVolume { size: u64 },
}
