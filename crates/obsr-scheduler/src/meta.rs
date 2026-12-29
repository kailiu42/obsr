//! Loads and compares the metadata that determines whether a package needs rebuilding.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::str::Utf8Error;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use md5::{Digest as _, Md5 as Md5Hasher};
use moka::future::Cache;
use obsr_buildrecipe::{prjconf::RepositoryFormat, recipe::RecipeType};
use obsr_db::build::jobs::{BuildJobRepository, JobAttempt, PgBuildJobs};
use obsr_db::build::meta::{
    BuildMetaContents, BuildMetaRepository, BuildMetaSummary, PgBuildMeta, meta_md5,
};
use obsr_db::build::scheduling::SchedulingTarget;
use obsr_db::build::success_meta::{PgSuccessMeta, SuccessMetaRepository};
use obsr_model::types::{Attempt, JobId, Md5, MultibuildName, Prpa, RebuildMode, SrcMd5};
use obsr_model::xml::{self, buildinfo::BuildDependency};
use obsr_solv::meta::{GenMetaAlgo, MetaInput, add_meta, diffdepth_meta, gen_meta};
use obsr_storage_client::{
    StorageClient,
    scc::{Snapshot, SnapshotMeta, SnapshotSuccess},
    v1::{BuildMetaKind, ShardId},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use crate::conflict::{CheckConflict, ConflictCause};
use crate::core::rebuild::{ChangeKind, MetaComparison, PackageChange, retry_due};
use crate::expand::is_boot_package;
use crate::sources::recipe_format;

// Large, immutable metadata objects may be shared across all packages of an architecture.
const EXTERNAL_CACHE_BYTES: u64 = 64 * 1024 * 1024;
// Remember only the recipe format, not the complete buildinfo of an in-flight job.
const JOB_FORMAT_CACHE_ENTRIES: u64 = 4096;

// Limit how many fetched last-metadata objects are retained before comparing them.
const DIFF_BATCH_SIZE: usize = 32;
const MD5_LEN: usize = 32;
const META_PATH_OFFSET: usize = MD5_LEN + 2;
pub(super) const REBUILD_OBJECT_PREFIX: &str = "obsr-rebuild-sha256:";

/// Dependency fingerprints from the previous check, keyed by source package.
pub type QuickChecks = BTreeMap<MultibuildName, Md5>;

#[derive(Debug)]
pub(super) struct MetaSnapshot {
    pub(super) summaries: BTreeMap<MultibuildName, BuildMetaSummary>,
    pub(super) formats: ImportFormats,
}

pub(super) type ImportFormats = BTreeMap<MultibuildName, ImportedFormat>;

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct ImportedFormat {
    at: (i64, u32),
    meta_md5: Md5,
    binary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    job: Option<(JobId, Attempt)>,
}

impl MetaSnapshot {
    pub(super) fn imported_job(
        &self,
        name: &MultibuildName,
        format: RepositoryFormat,
        source: &SrcMd5,
    ) -> Option<JobAttempt> {
        let imported = self.formats.get(name)?;
        if imported.binary.as_deref() != Some(format.binary())
            || self.summaries.get(name)?.srcmd5 != *source
        {
            return None;
        }
        imported.job.map(|(id, attempt)| JobAttempt { id, attempt })
    }
}

fn import_time(at: OffsetDateTime) -> (i64, u32) {
    (at.unix_timestamp(), at.nanosecond())
}

/// Inputs for the packages that have reached the metadata decision.
#[derive(Debug)]
pub struct MetaBatch<'a> {
    /// Effective binary format of the solver that resolved this batch.
    pub format: RepositoryFormat,
    /// Build inputs for the packages to compare.
    pub requests: &'a BTreeMap<MultibuildName, MetaRequest<'a>>,
    /// Dependency fingerprints known to match previously imported metadata.
    pub previous: &'a QuickChecks,
    /// Current summaries as read from Postgres, without metadata text.
    pub summaries: &'a BTreeMap<MultibuildName, BuildMetaSummary>,
    pub(super) formats: &'a ImportFormats,
    /// Database time at the check, used to skip work for a recent fake failure.
    pub now: OffsetDateTime,
}

/// Metadata inputs from one package's source and dependency resolution.
#[derive(Debug)]
pub struct MetaRequest<'a> {
    /// Verification checksum, or source checksum when no verification checksum exists.
    pub source: &'a SrcMd5,
    /// Resolved build inputs, including entries marked `notmeta`.
    pub dependencies: &'a [BuildDependency],
    /// Binary names this source produces, used to prune self-dependencies.
    pub subpackages: &'a [String],
    /// Generate job metadata even if the ordinary metadata decision would not schedule.
    pub force_generate: bool,
    /// Treat previous package metadata as missing, without discarding dependency metadata.
    pub ignore_previous: bool,
}

/// Owned metadata comparison evidence for the scheduling kernel.
#[derive(Debug, PartialEq, Eq)]
pub enum Comparison {
    /// No previous build metadata exists.
    Missing,
    /// The source checksum changed.
    SourceChanged,
    /// The last attempt produced fake metadata after a setup failure.
    Fake { updated_at: i64 },
    /// The metadata matched under the target's rebuild mode.
    Unchanged,
    /// The inputs changed at the given upstream cycle depth.
    Changed {
        depth: usize,
        packagechange: Vec<PackageChange>,
    },
}

impl Comparison {
    /// Borrows the package changes for the pure scheduling decision.
    #[must_use]
    pub fn as_core(&self) -> MetaComparison<'_> {
        match self {
            Self::Missing => MetaComparison::Missing,
            Self::SourceChanged => MetaComparison::SourceChanged,
            Self::Fake { updated_at } => MetaComparison::Fake {
                updated_at: *updated_at,
            },
            Self::Unchanged => MetaComparison::Unchanged,
            Self::Changed {
                depth,
                packagechange,
            } => MetaComparison::Changed {
                depth: *depth,
                packagechange,
            },
        }
    }
}

/// One package's comparison and artifacts for the next check or job.
#[derive(Debug)]
pub struct Compared {
    /// The evidence used by the scheduling kernel.
    pub comparison: Comparison,
    /// Newly generated metadata when a job may be created.
    pub job_meta: Option<JobMeta>,
    /// Fingerprint to persist only when this check found no metadata change.
    pub quick: Option<Md5>,
}

/// A package could not be compared because a dependency's successful metadata is malformed.
#[derive(Debug, thiserror::Error)]
#[error("invalid successful metadata for dependency package {package}: {reason}")]
pub struct InvalidSuccessMeta {
    package: MultibuildName,
    #[source]
    reason: InvalidSuccessText,
}

#[derive(Debug, Clone, Copy, thiserror::Error)]
enum InvalidSuccessText {
    #[error("metadata is not UTF-8: {0}")]
    Encoding(#[from] Utf8Error),
    #[error("metadata has no source line")]
    Empty,
    #[error("invalid metadata line {0}")]
    Line(usize),
}

type Comparisons = BTreeMap<MultibuildName, Result<Compared, InvalidSuccessMeta>>;

/// Metadata persisted with the job and reused by the result importer.
#[derive(Debug)]
pub struct JobMeta {
    /// Canonical OBS metadata text, ending with LF.
    pub text: String,
    /// OBS checksum of the metadata, excluding its final LF.
    pub md5: Md5,
}

/// Reads build metadata from Postgres or the owning repository storage shard.
#[derive(Debug)]
pub struct Metadata {
    storage: StorageClient,
    external: Cache<Md5, Arc<Vec<u8>>>,
    job_formats: Cache<JobId, RepositoryFormat>,
}

impl Metadata {
    /// Creates a bounded content-addressed cache for volume-backed metadata.
    #[must_use]
    pub fn new(storage: StorageClient) -> Self {
        let external = Cache::builder()
            .max_capacity(EXTERNAL_CACHE_BYTES)
            .weigher(|_, text: &Arc<Vec<u8>>| u32::try_from(text.len()).unwrap_or(u32::MAX))
            .build();
        Self {
            storage,
            external,
            job_formats: Cache::builder()
                .max_capacity(JOB_FORMAT_CACHE_ENTRIES)
                .build(),
        }
    }

    pub(super) async fn job_format(
        &self,
        conn: &mut PgConnection,
        id: JobId,
    ) -> Result<Option<RepositoryFormat>> {
        if let Some(format) = self.job_formats.get(&id).await {
            return Ok(Some(format));
        }
        let format = read_job_format(conn, id).await?;
        if let Some(format) = format {
            self.job_formats.insert(id, format).await;
        }
        Ok(format)
    }

    /// Track the format of each specific import, independently of publication policy.
    /// The checkpoint survives job retention and avoids re-reading buildinfo on sweeps.
    pub(super) async fn snapshot(
        &self,
        conn: &mut PgConnection,
        target: &SchedulingTarget,
        previous: &Value,
    ) -> Result<MetaSnapshot> {
        let summaries: BTreeMap<_, _> = PgBuildMeta
            .list(conn, &target.target)
            .await?
            .into_iter()
            .map(|summary| (summary.package_name.clone(), summary))
            .collect();
        let mut formats: ImportFormats = previous
            .get("import_formats")
            .map(Deserialize::deserialize)
            .transpose()?
            .unwrap_or_default();
        formats.retain(|name, imported| {
            summaries.get(name).is_some_and(|summary| {
                imported.at == import_time(summary.updated_at)
                    && imported.meta_md5 == summary.meta_md5
                    && imported.job.is_some()
            })
        });
        let missing: Vec<_> = summaries
            .keys()
            .filter(|name| !formats.contains_key(*name))
            .cloned()
            .collect();
        for packages in missing.chunks(DIFF_BATCH_SIZE) {
            let mut rows = PgBuildMeta.get_many(conn, &target.target, packages).await?;
            for name in packages {
                let summary = &summaries[name];
                let row = rows
                    .remove(name)
                    .filter(|row| {
                        row.updated_at == summary.updated_at
                            && row.metadata.meta_md5 == summary.meta_md5
                    })
                    .ok_or_else(|| CheckConflict::new(ConflictCause::Meta))?;
                let binary = self
                    .job_format(conn, row.metadata.job_id)
                    .await?
                    .map(|format| format.binary().to_owned());
                formats.insert(
                    name.clone(),
                    ImportedFormat {
                        at: import_time(row.updated_at),
                        meta_md5: row.metadata.meta_md5,
                        binary,
                        job: Some((row.metadata.job_id, row.metadata.job_attempt)),
                    },
                );
            }
        }
        Ok(MetaSnapshot { summaries, formats })
    }

    /// Checks a batch, fetching dependency metadata only for packages that need a deep check.
    ///
    /// Results for packages that use malformed successful metadata contain a package-level error.
    ///
    /// # Errors
    ///
    /// The batch fails if metadata cannot be read or changed during the check, or if other
    /// inputs cannot be used to generate or compare job metadata.
    pub async fn compare(
        &self,
        pool: &PgPool,
        target: &SchedulingTarget,
        batch: MetaBatch<'_>,
    ) -> Result<Comparisons> {
        self.compare_with(pool, target, batch, None).await
    }

    /// Compare against a private SCC view without publishing metadata or quick checks.
    pub(crate) async fn compare_candidate(
        &self,
        pool: &PgPool,
        target: &SchedulingTarget,
        batch: MetaBatch<'_>,
        candidate: &Snapshot,
    ) -> Result<Comparisons> {
        self.compare_with(pool, target, batch, Some(candidate))
            .await
    }

    async fn compare_with(
        &self,
        pool: &PgPool,
        target: &SchedulingTarget,
        batch: MetaBatch<'_>,
        candidate: Option<&Snapshot>,
    ) -> Result<Comparisons> {
        let mode = target.rebuild.unwrap_or(RebuildMode::Transitive);
        let native_boot_arch = target.target.arch.as_str() == "x86_64";
        let mut output = BTreeMap::new();
        let mut work = Vec::new();
        let mut local = BTreeSet::new();
        for (package, request) in batch.requests {
            let (previous, comparison) = if request.ignore_previous {
                (None, Comparison::Missing)
            } else if let Some(last) = candidate.and_then(|view| candidate_last(view, package)) {
                let comparison = if &last.srcmd5 != request.source {
                    Comparison::SourceChanged
                } else if last.is_fake {
                    // A private attempt without real metadata cannot certify convergence.
                    Comparison::Missing
                } else {
                    let mut conn = pool.acquire().await?;
                    if self.job_format(&mut conn, last.job_id).await? == Some(batch.format) {
                        Comparison::Unchanged
                    } else {
                        Comparison::Missing
                    }
                };
                (Some(&last.meta_md5), comparison)
            } else {
                let summary = batch.summaries.get(package);
                let binary = batch
                    .formats
                    .get(package)
                    .and_then(|imported| imported.binary.as_deref());
                (
                    summary.map(|summary| &summary.meta_md5),
                    classify(request.source, summary, binary, batch.format),
                )
            };
            let check_dependencies =
                comparison == Comparison::Unchanged && mode != RebuildMode::Local;
            let generate = request.force_generate
                || match comparison {
                    Comparison::Missing | Comparison::SourceChanged => true,
                    Comparison::Fake { updated_at } => {
                        retry_due(batch.now.unix_timestamp(), updated_at)
                    }
                    _ => check_dependencies,
                };
            let mut result = Compared {
                comparison,
                job_meta: None,
                quick: None,
            };
            if generate {
                let dependencies = dependencies(
                    target,
                    request.dependencies,
                    batch.summaries,
                    native_boot_arch && is_boot_package(package),
                )
                .with_context(|| format!("resolve metadata inputs for {package}"))?;
                let mut key = previous
                    .filter(|_| check_dependencies && candidate.is_none())
                    .map(|digest| {
                        fingerprint(
                            batch.format,
                            digest,
                            mode,
                            request.subpackages,
                            &dependencies,
                        )
                    });
                // `repo.rebuild` can delete the last metadata without deleting success
                // metadata. Without a latest import, a success update may be invisible here.
                if key
                    .as_ref()
                    .is_some_and(|key| batch.previous.get(package) == Some(key))
                    && dependencies
                        .iter()
                        .all(|dep| dep.local.is_none_or(|local| local.last_import.is_some()))
                {
                    result.quick = key.take();
                }
                if result.quick.is_none() || request.force_generate {
                    local.extend(
                        dependencies
                            .iter()
                            .filter_map(|dep| dep.local.map(|local| local.package)),
                    );
                    work.push(Generation {
                        package: package.clone(),
                        source: request.source.clone(),
                        subpackages: request.subpackages.to_vec(),
                        dependencies: dependencies
                            .into_iter()
                            .map(|dep| BuildInput {
                                name: dep.name.to_owned(),
                                header: dep.header.clone(),
                                object_checksum: dep.object.map(meta_md5),
                                local: dep.local.map(|local| local.package.clone()),
                            })
                            .collect(),
                        check: previous
                            .filter(|_| check_dependencies && result.quick.is_none())
                            .map(|digest| PendingCheck {
                                key,
                                previous: digest.clone(),
                                force_generate: request.force_generate,
                            }),
                    });
                }
            }
            output.insert(package.clone(), Ok(result));
        }
        if work.is_empty() {
            return Ok(output);
        }

        let prpa = Prpa::new(
            target.project.clone(),
            target.repository.clone(),
            target.target.arch.clone(),
        );
        let local = self
            .read_success(pool, target, &prpa, local, candidate)
            .await?;
        let (mut output, changed) = tokio::task::spawn_blocking(move || {
            let changed = generate_batch(&mut output, work, local)?;
            Ok::<_, anyhow::Error>((output, changed))
        })
        .await??;
        if changed.is_empty() {
            return Ok(output);
        }

        let packages: Vec<_> = changed
            .iter()
            .filter(|(package, _)| {
                candidate
                    .and_then(|view| candidate_last(view, package))
                    .is_none()
            })
            .map(|(package, _)| package.clone())
            .collect();
        let mut latest = if packages.is_empty() {
            BTreeMap::new()
        } else {
            let mut conn = pool.acquire().await?;
            PgBuildMeta
                .get_many(&mut conn, &target.target, &packages)
                .await?
        };
        let mut changed = changed.into_iter();
        while !changed.as_slice().is_empty() {
            let mut diffs = Vec::with_capacity(changed.len().min(DIFF_BATCH_SIZE));
            for (package, check) in changed.by_ref().take(DIFF_BATCH_SIZE) {
                let previous = if let Some((view, last)) =
                    candidate.and_then(|view| Some((view, candidate_last(view, &package)?)))
                {
                    self.read_candidate_text(view.shard, &package, last).await?
                } else {
                    let summary = &batch.summaries[&package];
                    let previous = latest
                        .remove(&package)
                        .filter(|row| {
                            row.updated_at == summary.updated_at
                                && row.metadata.meta_md5 == summary.meta_md5
                        })
                        .ok_or_else(|| CheckConflict::new(ConflictCause::Meta))?;
                    self.read_text(
                        &prpa,
                        &package,
                        BuildMetaKind::Last,
                        previous.metadata.contents,
                        &summary.meta_md5,
                    )
                    .await?
                };
                diffs.push((package, check, previous));
            }
            output = tokio::task::spawn_blocking(move || {
                compare_batch(&mut output, diffs, mode)?;
                Ok::<_, anyhow::Error>(output)
            })
            .await??;
        }
        Ok(output)
    }

    async fn read_success(
        &self,
        pool: &PgPool,
        target: &SchedulingTarget,
        prpa: &Prpa,
        packages: BTreeSet<&MultibuildName>,
        candidate: Option<&Snapshot>,
    ) -> Result<BTreeMap<MultibuildName, Text>> {
        let mut result = BTreeMap::new();
        let mut ordinary = Vec::new();
        for package in packages {
            if let Some(view) = candidate.filter(|view| view.changed.contains(package)) {
                if let Some(success) = candidate_success(view, package) {
                    let text = self
                        .read_candidate_text(view.shard, package, success)
                        .await?;
                    result.insert(package.clone(), text);
                }
            } else {
                ordinary.push(package.clone());
            }
        }
        if ordinary.is_empty() {
            return Ok(result);
        }
        let records = {
            let mut conn = pool.acquire().await?;
            PgSuccessMeta
                .get_many(&mut conn, &target.target, &ordinary)
                .await?
        };
        for (package, record) in records {
            let meta = record.metadata;
            let text = self
                .read_text(
                    prpa,
                    &package,
                    BuildMetaKind::Success,
                    meta.contents,
                    &meta.meta_md5,
                )
                .await?;
            result.insert(package, text);
        }
        Ok(result)
    }

    async fn read_candidate_text(
        &self,
        shard: ShardId,
        package: &MultibuildName,
        meta: &SnapshotSuccess,
    ) -> Result<Text> {
        let result = async {
            match &meta.contents {
                SnapshotMeta::Inline(text) => {
                    verify_external(text.as_bytes(), &meta.meta_md5)?;
                    Ok::<_, anyhow::Error>(Text::Inline(text.clone()))
                }
                SnapshotMeta::Object(artifact) => {
                    let size = usize::try_from(artifact.size_bytes)
                        .context("metadata size does not fit in memory")?;
                    let mut response = self.storage.scc_object(shard, artifact).await?;
                    let mut bytes = Vec::new();
                    let mut sha256 = Sha256::new();
                    while let Some(chunk) = response.chunk().await? {
                        ensure!(
                            chunk.len() <= size - bytes.len(),
                            "metadata exceeded its size"
                        );
                        sha256.update(&chunk);
                        bytes.extend_from_slice(&chunk);
                    }
                    ensure!(bytes.len() == size, "incorrect metadata size");
                    ensure!(
                        crate::sha256_hex(sha256.finalize().into()) == artifact.sha256.as_bytes(),
                        "metadata object checksum mismatch"
                    );
                    verify_external(&bytes, &meta.meta_md5)?;
                    Ok(Text::External(Arc::new(bytes)))
                }
            }
        }
        .await;
        result.with_context(|| format!("read private SCC metadata for {package}"))
    }

    async fn read_text(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
        kind: BuildMetaKind,
        contents: BuildMetaContents,
        digest: &Md5,
    ) -> Result<Text> {
        let size = match contents {
            BuildMetaContents::Inline(text) => return Ok(Text::Inline(text)),
            BuildMetaContents::OnVolume { size } => size,
        };
        if let Some(text) = self.external.get(digest).await {
            return Ok(Text::External(text));
        }

        // The target's mutable _meta path can advance between the PG and HTTP reads.
        // Verify the content before using it or caching it under the snapshot digest.
        let mut response = self
            .storage
            .get_build_meta(prpa, package, kind, None)
            .await?;
        let size = usize::try_from(size).context("metadata size does not fit in memory")?;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                chunk.len() <= size - bytes.len(),
                "metadata for {prpa}/{package} exceeded its recorded size"
            );
            bytes.extend_from_slice(&chunk);
        }
        ensure!(
            bytes.len() == size,
            "metadata for {prpa}/{package} had a different size"
        );
        verify_external(&bytes, digest)
            .with_context(|| format!("metadata for {prpa}/{package} changed during read"))?;
        let text = Arc::new(bytes);
        self.external
            .insert(digest.clone(), Arc::clone(&text))
            .await;
        Ok(Text::External(text))
    }
}

pub(super) async fn read_job_format(
    conn: &mut PgConnection,
    id: JobId,
) -> Result<Option<RepositoryFormat>> {
    #[derive(Deserialize)]
    struct Recipe {
        file: Option<String>,
    }

    let Some(inputs) = PgBuildJobs.dispatch_inputs(conn, id).await? else {
        return Ok(None);
    };
    let recipe: Recipe = xml::from_str(&inputs.buildinfo)
        .with_context(|| format!("read recipe from build job {id}"))?;
    Ok(recipe
        .file
        .as_deref()
        .and_then(|file| RecipeType::from_recipe_name(file.as_bytes()))
        .and_then(recipe_format))
}

fn verify_external(bytes: &[u8], expected: &Md5) -> Result<()> {
    // Match meta_md5's single trailing LF removal before checking UTF-8 or line format.
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let digest = u128::from_be_bytes(Md5Hasher::digest(bytes).into());
    ensure!(
        format!("{digest:032x}") == expected.as_str(),
        "metadata checksum mismatch"
    );
    Ok(())
}

enum Text {
    Inline(String),
    External(Arc<Vec<u8>>),
}

impl Text {
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Inline(text) => text.as_bytes(),
            Self::External(text) => text,
        }
    }
}

struct Generation {
    package: MultibuildName,
    source: SrcMd5,
    subpackages: Vec<String>,
    dependencies: Vec<BuildInput>,
    check: Option<PendingCheck>,
}

struct BuildInput {
    name: String,
    header: Md5,
    object_checksum: Option<Md5>,
    local: Option<MultibuildName>,
}

struct PendingCheck {
    key: Option<Md5>,
    previous: Md5,
    force_generate: bool,
}

struct Dependency<'a> {
    name: &'a str,
    header: &'a Md5,
    object: Option<&'a str>,
    local: Option<LocalDependency<'a>>,
}

#[derive(Clone, Copy)]
struct LocalDependency<'a> {
    package: &'a MultibuildName,
    last_import: Option<(&'a Md5, OffsetDateTime)>,
}

fn classify(
    source: &SrcMd5,
    previous: Option<&BuildMetaSummary>,
    imported_binary: Option<&str>,
    format: RepositoryFormat,
) -> Comparison {
    match previous {
        None => Comparison::Missing,
        Some(previous) if &previous.srcmd5 != source => Comparison::SourceChanged,
        // OBS meta only describes source/dependency checksums. Identical text does
        // not prove a result exists for the current format, even in local mode.
        Some(_) if imported_binary != Some(format.binary()) => Comparison::Missing,
        Some(previous) if previous.is_fake => Comparison::Fake {
            updated_at: previous.updated_at.unix_timestamp(),
        },
        Some(_) => Comparison::Unchanged,
    }
}

fn candidate_last<'a>(view: &'a Snapshot, package: &MultibuildName) -> Option<&'a SnapshotSuccess> {
    view.last
        .get(package)
        .or_else(|| candidate_success(view, package))
}

fn candidate_success<'a>(
    view: &'a Snapshot,
    package: &MultibuildName,
) -> Option<&'a SnapshotSuccess> {
    view.changed
        .contains(package)
        .then(|| view.packages.get(package)?.success.as_ref())
        .flatten()
}

fn dependencies<'a>(
    target: &SchedulingTarget,
    inputs: &'a [BuildDependency],
    summaries: &'a BTreeMap<MultibuildName, BuildMetaSummary>,
    track_objects: bool,
) -> Result<Vec<Dependency<'a>>> {
    let mut dependencies = Vec::new();
    for input in inputs.iter().filter(|input| input.notmeta != Some(true)) {
        let name = input
            .name
            .as_deref()
            .context("resolved dependency has no binary name")?;
        let header = input
            .hdrmd5
            .as_ref()
            .with_context(|| format!("{name} has no header checksum"))?;
        let object = if track_objects {
            input.annotation.as_deref().and_then(|annotation| {
                annotation
                    .strip_prefix(REBUILD_OBJECT_PREFIX)
                    .or_else(|| annotation.strip_prefix("obsr-bootstrap-sha256:"))
                    .or_else(|| annotation.strip_prefix("obsr-buildtime-rpm-sha256:"))
            })
        } else {
            None
        };
        let local = input.project.as_ref() == Some(&target.project)
            && input.repository.as_ref() == Some(&target.repository)
            && input
                .repoarch
                .as_ref()
                .is_none_or(|arch| arch == &target.target.arch);
        let local = input
            .package
            .as_ref()
            .filter(|_| local)
            .map(|package| LocalDependency {
                package,
                last_import: summaries
                    .get(package)
                    .map(|meta| (&meta.meta_md5, meta.updated_at)),
            });
        dependencies.push(Dependency {
            name,
            header,
            object,
            local,
        });
    }
    dependencies.sort_unstable_by_key(|dep| {
        (
            dep.name,
            dep.header,
            dep.local.map(|local| local.package),
            dep.object,
        )
    });
    Ok(dependencies)
}

fn fingerprint(
    format: RepositoryFormat,
    previous: &Md5,
    mode: RebuildMode,
    subpackages: &[String],
    dependencies: &[Dependency<'_>],
) -> Md5 {
    let mut hash = Md5Hasher::new();
    hash.update(format.binary());
    hash.update(b"-meta-v1\0");
    hash.update(previous.as_str());
    hash.update(mode.as_str());
    hash.update([0]);
    for name in subpackages {
        hash.update(name);
        hash.update([0]);
    }
    hash.update([0]);
    for dep in dependencies {
        hash.update(dep.name);
        hash.update([0]);
        hash.update(dep.header.as_str());
        if let Some(local) = dep.local {
            hash.update(local.package.as_str());
            hash.update([0]);
            // A successful import updates both metadata records. Use the already-read latest
            // import to detect replacement of success metadata even for an unchanged RPM header.
            if let Some((digest, at)) = local.last_import {
                hash.update(digest.as_str());
                hash.update(at.unix_timestamp_nanos().to_be_bytes());
            }
        }
        hash.update([0]);
        if let Some(object) = dep.object {
            hash.update(REBUILD_OBJECT_PREFIX);
            hash.update(object);
            hash.update([0]);
        }
    }
    let digest = u128::from_be_bytes(hash.finalize().into());
    format!("{digest:032x}")
        .try_into()
        .expect("hex-encoded MD5 is a valid checksum")
}

fn generate_batch(
    output: &mut Comparisons,
    work: Vec<Generation>,
    local: BTreeMap<MultibuildName, Text>,
) -> Result<Vec<(MultibuildName, PendingCheck)>> {
    let local = local
        .into_iter()
        .map(|(name, text)| (name, validate_success(text.as_bytes()).map(|()| text)))
        .collect();
    let mut changed = Vec::new();
    for work in work {
        let generated = generate_meta(&work, &local)
            .with_context(|| format!("generate build metadata for {}", work.package))?;
        let result = output
            .get_mut(&work.package)
            .expect("work items have a comparison");
        let job_meta = match generated {
            Ok(job_meta) => job_meta,
            Err(error) => {
                *result = Err(error);
                continue;
            }
        };
        let result = result
            .as_mut()
            .expect("work items have not been compared yet");
        if let Some(check) = work.check {
            if job_meta.md5 == check.previous {
                result.quick = check.key;
                if !check.force_generate {
                    continue;
                }
            } else {
                changed.push((work.package, check));
            }
        }
        result.job_meta = Some(job_meta);
    }
    Ok(changed)
}

fn validate_success(bytes: &[u8]) -> Result<(), InvalidSuccessText> {
    let text = std::str::from_utf8(bytes)?;
    if text.is_empty() {
        return Err(InvalidSuccessText::Empty);
    }
    for (index, row) in text.split_terminator('\n').enumerate() {
        let row = row.as_bytes();
        if row.len() <= META_PATH_OFFSET
            || !row[..MD5_LEN].iter().all(u8::is_ascii_hexdigit)
            || row[MD5_LEN..META_PATH_OFFSET] != *b"  "
            || row[META_PATH_OFFSET..].contains(&0)
        {
            return Err(InvalidSuccessText::Line(index + 1));
        }
    }
    Ok(())
}

fn generate_meta(
    work: &Generation,
    local: &BTreeMap<MultibuildName, Result<Text, InvalidSuccessText>>,
) -> Result<Result<JobMeta, InvalidSuccessMeta>> {
    let package = &work.package;
    let mut lines = Vec::new();
    for dependency in &work.dependencies {
        if let Some((provider, text)) = dependency
            .local
            .as_ref()
            .and_then(|source| local.get_key_value(source))
        {
            let text = match text {
                Ok(text) => text,
                Err(reason) => {
                    return Ok(Err(InvalidSuccessMeta {
                        package: provider.clone(),
                        reason: *reason,
                    }));
                }
            };
            add_meta(
                &mut lines,
                MetaInput::Text(text.as_bytes()),
                dependency.name.as_bytes(),
                Some(package.as_str().as_bytes()),
            );
        } else {
            // A local binary whose successful metadata is absent uses the header too.
            let mut line = Vec::with_capacity(META_PATH_OFFSET + dependency.name.len());
            line.extend_from_slice(dependency.header.as_str().as_bytes());
            line.extend_from_slice(b"  ");
            line.extend_from_slice(dependency.name.as_bytes());
            lines.push(line);
        }
        if let Some(checksum) = &dependency.object_checksum {
            // Keep the header or rebased local metadata, and record the object
            // separately at direct depth using the legacy 32-hex row format.
            // Older metadata lacks this row and will rebuild once on rollout.
            let mut line = Vec::with_capacity(
                META_PATH_OFFSET + REBUILD_OBJECT_PREFIX.len() + dependency.name.len(),
            );
            line.extend_from_slice(checksum.as_str().as_bytes());
            line.extend_from_slice(b"  ");
            line.extend_from_slice(REBUILD_OBJECT_PREFIX.as_bytes());
            line.extend_from_slice(dependency.name.as_bytes());
            lines.push(line);
        }
    }
    let lines: Vec<_> = lines.iter().map(Vec::as_slice).collect();
    let subpackages: Vec<_> = work
        .subpackages
        .iter()
        .map(|name| name.as_bytes())
        .collect();
    let lines = gen_meta(&subpackages, &lines, GenMetaAlgo::Legacy)?;
    let mut bytes = Vec::with_capacity(
        work.source.as_str().len()
            + package.as_str().len()
            + 3
            + lines.iter().map(|line| line.len() + 1).sum::<usize>(),
    );
    bytes.extend_from_slice(work.source.as_str().as_bytes());
    bytes.extend_from_slice(b"  ");
    bytes.extend_from_slice(package.as_str().as_bytes());
    bytes.push(b'\n');
    for line in lines {
        bytes.extend_from_slice(line);
        bytes.push(b'\n');
    }
    let text = String::from_utf8(bytes).context("generated build metadata is not UTF-8")?;
    Ok(Ok(JobMeta {
        md5: meta_md5(&text),
        text,
    }))
}

fn compare_batch(
    output: &mut Comparisons,
    diffs: Vec<(MultibuildName, PendingCheck, Text)>,
    mode: RebuildMode,
) -> Result<()> {
    for (package, check, previous) in diffs {
        let result = output
            .get_mut(&package)
            .and_then(|result| result.as_mut().ok())
            .expect("changed packages have a comparison");
        let next = result
            .job_meta
            .as_ref()
            .expect("changed packages have generated metadata");
        let old = std::str::from_utf8(previous.as_bytes())
            .with_context(|| format!("build metadata for {package} is not UTF-8"))?;
        ensure!(
            !old.contains('\0'),
            "build metadata for {package} contains a NUL byte"
        );
        result.comparison = compare_text(old, &next.text, mode)?;
        if result.comparison == Comparison::Unchanged {
            result.quick = check.key;
            if !check.force_generate {
                result.job_meta = None;
            }
        }
    }
    Ok(())
}

fn compare_text(old: &str, new: &str, mode: RebuildMode) -> Result<Comparison> {
    let rows = |line: &&str| mode != RebuildMode::Direct || !line.contains('/');
    let old_rows = old.split_terminator('\n').filter(rows);
    let new_rows = new.split_terminator('\n').filter(rows);
    if old_rows.clone().eq(new_rows.clone()) {
        return Ok(Comparison::Unchanged);
    }
    let new_full: Vec<_> = new.split_terminator('\n').map(str::as_bytes).collect();
    let depth = diffdepth_meta(&new_full, MetaInput::Text(old.as_bytes()))?;
    Ok(Comparison::Changed {
        depth,
        packagechange: packagechange(old_rows, new_rows),
    })
}

fn packagechange<'a>(
    old: impl Iterator<Item = &'a str>,
    new: impl Iterator<Item = &'a str>,
) -> Vec<PackageChange> {
    fn sorted<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<(&'a str, &'a str)> {
        let mut keyed: Vec<_> = lines
            .map(|line| (line.split_once("  ").map_or("", |(_, path)| path), line))
            .collect();
        keyed.sort_unstable();
        keyed
    }
    let old = sorted(old);
    let new = sorted(new);
    let mut old = old.into_iter().peekable();
    let mut new = new.into_iter().peekable();
    let mut changes = Vec::new();
    loop {
        let (change, key) = match (old.peek(), new.peek()) {
            (Some(&(left, old_row)), Some(&(right, new_row))) => match left.cmp(right) {
                Ordering::Less => {
                    old.next();
                    (ChangeKind::Removed, left)
                }
                Ordering::Greater => {
                    new.next();
                    (ChangeKind::Added, right)
                }
                Ordering::Equal => {
                    old.next();
                    new.next();
                    if old_row == new_row {
                        continue;
                    }
                    (ChangeKind::Md5sum, left)
                }
            },
            (Some(&(left, _)), None) => {
                old.next();
                (ChangeKind::Removed, left)
            }
            (None, Some(&(right, _))) => {
                new.next();
                (ChangeKind::Added, right)
            }
            (None, None) => break,
        };
        changes.push(PackageChange {
            change,
            key: key.to_owned(),
        });
    }
    changes
}

#[cfg(test)]
mod tests {
    use obsr_storage_client::scc::SnapshotPackage;

    use super::*;

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const C: &str = "cccccccccccccccccccccccccccccccc";
    const D: &str = "dddddddddddddddddddddddddddddddd";

    #[test]
    fn unchanged_candidate_attempt_supplies_last_but_not_dependency_success() -> Result<()> {
        let changed: MultibuildName = "changed".parse()?;
        let ordinary: MultibuildName = "ordinary".parse()?;
        let meta = |job, text: String| -> Result<SnapshotSuccess> {
            Ok(SnapshotSuccess {
                srcmd5: A.parse()?,
                meta_md5: meta_md5(&text),
                job_id: JobId::new(job),
                job_attempt: Attempt::new(1),
                is_fake: false,
                contents: SnapshotMeta::Inline(text),
            })
        };
        let package = |job, name| -> Result<SnapshotPackage> {
            Ok(SnapshotPackage {
                files: Vec::new(),
                success: Some(meta(job, format!("{A}  {name}\n{B}  lib\n"))?),
            })
        };
        let snapshot = Snapshot {
            shard: ShardId(1),
            stable: None,
            candidate: None,
            changed: BTreeSet::from([changed.clone()]),
            packages: BTreeMap::from([
                (changed.clone(), package(1, &changed)?),
                (ordinary.clone(), package(2, &ordinary)?),
            ]),
            last: BTreeMap::from([
                (
                    changed.clone(),
                    meta(3, format!("{A}  {changed}\n{C}  lib\n"))?,
                ),
                (
                    ordinary.clone(),
                    meta(4, format!("{A}  {ordinary}\n{D}  lib\n"))?,
                ),
            ]),
        };
        assert_eq!(
            candidate_last(&snapshot, &changed).map(|meta| meta.job_id),
            Some(JobId::new(3))
        );
        assert_eq!(
            candidate_success(&snapshot, &changed).map(|meta| meta.job_id),
            Some(JobId::new(1))
        );
        assert_eq!(
            candidate_last(&snapshot, &ordinary).map(|meta| meta.job_id),
            Some(JobId::new(4))
        );
        assert!(candidate_success(&snapshot, &ordinary).is_none());
        Ok(())
    }

    #[test]
    fn job_meta_rebases_successful_source_and_prunes_duplicate_paths() -> Result<()> {
        let source = A.parse()?;
        let rpm_header = D.parse()?;
        let provider: MultibuildName = "provider".parse()?;
        let no_success_record: MultibuildName = "no-success-record".parse()?;
        let consumer: MultibuildName = "consumer".parse()?;
        let local = BTreeMap::from([(
            provider.clone(),
            Ok(Text::Inline(format!(
                "{B}  provider\n{C}  foo\n{C}  foo/foo\n"
            ))),
        )]);
        let mut work = Generation {
            package: consumer,
            source,
            subpackages: Vec::new(),
            dependencies: vec![
                BuildInput {
                    name: "zlib".into(),
                    header: rpm_header,
                    object_checksum: None,
                    local: Some(no_success_record),
                },
                BuildInput {
                    name: "lib".into(),
                    header: D.parse()?,
                    object_checksum: None,
                    local: Some(provider.clone()),
                },
            ],
            check: None,
        };

        let generated = generate_meta(&work, &local)??;
        assert_eq!(
            generated.text,
            format!("{A}  consumer\n{B}  lib\n{D}  zlib\n{C}  lib/foo\n")
        );
        let imported_without_final_lf = generated.text.trim_end_matches('\n');
        assert_eq!(generated.md5, meta_md5(imported_without_final_lf));
        assert_eq!(
            compare_text(
                imported_without_final_lf,
                &generated.text,
                RebuildMode::Transitive
            )?,
            Comparison::Unchanged
        );

        work.package = provider;
        let own_build_meta = generate_meta(&work, &local)??;
        assert_eq!(own_build_meta.text, format!("{A}  provider\n{D}  zlib\n"));
        Ok(())
    }

    #[test]
    fn malformed_success_metadata_only_fails_consumers_of_that_record() -> Result<()> {
        let broken: MultibuildName = "broken-consumer".parse()?;
        let healthy: MultibuildName = "healthy-consumer".parse()?;
        let bad_provider: MultibuildName = "bad-provider".parse()?;
        let good_provider: MultibuildName = "good-provider".parse()?;
        let mut output = BTreeMap::new();
        let mut work = Vec::new();
        for (package, provider) in [(&broken, &bad_provider), (&healthy, &good_provider)] {
            output.insert(
                package.clone(),
                Ok(Compared {
                    comparison: Comparison::Missing,
                    job_meta: None,
                    quick: None,
                }),
            );
            work.push(Generation {
                package: package.clone(),
                source: A.parse()?,
                subpackages: Vec::new(),
                dependencies: vec![BuildInput {
                    name: "lib".into(),
                    header: D.parse()?,
                    object_checksum: None,
                    local: Some(provider.clone()),
                }],
                check: None,
            });
        }
        let local = BTreeMap::from([
            (
                bad_provider.clone(),
                Text::Inline(format!("{B}  bad-provider\ntruncated\n")),
            ),
            (
                good_provider,
                Text::Inline(format!("{B}  good-provider\n{C}  zlib")),
            ),
        ]);
        generate_batch(&mut output, work, local)?;

        let error = output.remove(&broken).unwrap().unwrap_err();
        assert_eq!(error.package, bad_provider);
        assert!(matches!(error.reason, InvalidSuccessText::Line(2)));
        let healthy = output.remove(&healthy).unwrap()?;
        assert_eq!(healthy.comparison, Comparison::Missing);
        assert_eq!(
            healthy.job_meta.unwrap().text,
            format!("{A}  healthy-consumer\n{B}  lib\n{C}  lib/zlib\n")
        );
        Ok(())
    }

    #[test]
    fn external_metadata_checks_snapshot_identity_before_format() -> Result<()> {
        let valid = format!("{A}  provider\n");
        let invalid = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  \xffrovider\n";
        let invalid_digest = "5482b94ff00e84f3497e8ef772804d66".parse()?;

        verify_external(valid.as_bytes(), &meta_md5(&valid))?;
        verify_external(invalid, &invalid_digest)?;
        assert!(matches!(
            validate_success(invalid),
            Err(InvalidSuccessText::Encoding(_))
        ));
        assert!(verify_external(invalid, &meta_md5(&valid)).is_err());
        Ok(())
    }

    #[test]
    fn direct_rebuild_ignores_transitive_changes_but_full_rebuild_reports_depth() -> Result<()> {
        let old = format!("{A}  package\n{B}  local\n{C}  local/indirect\n");
        let new = format!("{A}  package\n{B}  local\n{D}  local/indirect\n");
        assert_eq!(
            compare_text(&old, &new, RebuildMode::Direct)?,
            Comparison::Unchanged
        );
        assert_eq!(
            compare_text(&old, &new, RebuildMode::Transitive)?,
            Comparison::Changed {
                depth: 3,
                packagechange: vec![PackageChange {
                    change: ChangeKind::Md5sum,
                    key: "local/indirect".into(),
                }],
            }
        );
        Ok(())
    }

    #[test]
    fn change_reasons_are_sorted_and_direct_omits_indirect_reasons() -> Result<()> {
        let old = format!("{A}  package\n{B}  gone\n{C}  local\n{A}  local/transitive\n");
        let new = format!("{A}  package\n{D}  added\n{D}  local\n{C}  local/transitive\n");
        assert_eq!(
            compare_text(&old, &new, RebuildMode::Direct)?,
            Comparison::Changed {
                depth: 2,
                packagechange: vec![
                    PackageChange {
                        change: ChangeKind::Added,
                        key: "added".into()
                    },
                    PackageChange {
                        change: ChangeKind::Removed,
                        key: "gone".into()
                    },
                    PackageChange {
                        change: ChangeKind::Md5sum,
                        key: "local".into()
                    },
                ],
            }
        );
        Ok(())
    }

    #[test]
    fn quick_fingerprint_is_bound_to_the_import_and_rebuild_policy() -> Result<()> {
        let old = A.parse()?;
        let new_old = B.parse()?;
        let header = C.parse()?;
        let new_header = D.parse()?;
        let original = [Dependency {
            name: "helper",
            header: &header,
            object: None,
            local: None,
        }];
        let newer = [Dependency {
            name: "helper",
            header: &new_header,
            object: None,
            local: None,
        }];
        let transitive = RebuildMode::Transitive;
        let rpm = RepositoryFormat::Rpm;
        let original_check = fingerprint(rpm, &old, transitive, &[], &original);
        assert_ne!(
            original_check,
            fingerprint(rpm, &new_old, transitive, &[], &original)
        );
        assert_ne!(
            original_check,
            fingerprint(rpm, &old, transitive, &[], &newer)
        );
        assert_ne!(
            original_check,
            fingerprint(rpm, &old, RebuildMode::Direct, &[], &original)
        );
        assert_ne!(
            original_check,
            fingerprint(RepositoryFormat::Debian, &old, transitive, &[], &original)
        );
        Ok(())
    }

    #[test]
    fn bootstrap_object_changes_even_when_local_success_metadata_is_identical() -> Result<()> {
        const FIRST_OBJECT: &str =
            "1111111111111111111111111111111111111111111111111111111111111111";
        const NEXT_OBJECT: &str =
            "2222222222222222222222222222222222222222222222222222222222222222";
        let provider: MultibuildName = "provider".parse()?;
        let header: Md5 = D.parse()?;
        let local = BTreeMap::from([(
            provider.clone(),
            Ok(Text::Inline(format!("{B}  provider\n{C}  tool\n"))),
        )]);
        let render = |object: Option<&str>| {
            generate_meta(
                &Generation {
                    package: "kernel-obs-build".parse()?,
                    source: A.parse()?,
                    subpackages: Vec::new(),
                    dependencies: vec![BuildInput {
                        name: "kernel-image".into(),
                        header: header.clone(),
                        object_checksum: object.map(meta_md5),
                        local: Some(provider.clone()),
                    }],
                    check: None,
                },
                &local,
            )?
            .map_err(anyhow::Error::from)
        };
        let legacy = render(None)?;
        let initial = render(Some(FIRST_OBJECT))?;
        let updated = render(Some(NEXT_OBJECT))?;
        for (before, after) in [(&legacy, &initial), (&initial, &updated)] {
            let Comparison::Changed { packagechange, .. } =
                compare_text(&before.text, &after.text, RebuildMode::Direct)?
            else {
                anyhow::bail!("the selected object must change direct metadata");
            };
            assert_eq!(packagechange.len(), 1);
            assert_eq!(
                packagechange[0].key, "obsr-rebuild-sha256:kernel-image",
                "the local provider's regular metadata is unchanged",
            );
        }
        assert_eq!(
            compare_text(
                &updated.text,
                &render(Some(NEXT_OBJECT))?.text,
                RebuildMode::Direct,
            )?,
            Comparison::Unchanged
        );
        Ok(())
    }

    #[test]
    fn another_import_of_the_same_binary_invalidates_the_consumers_quick_check() -> Result<()> {
        let import_checksum = A.parse()?;
        let last_meta = B.parse()?;
        let header = C.parse()?;
        let package = "provider".parse()?;
        let dep = |timestamp| Dependency {
            name: "helper",
            header: &header,
            object: None,
            local: Some(LocalDependency {
                package: &package,
                last_import: Some((&import_checksum, timestamp)),
            }),
        };
        let before = [dep(OffsetDateTime::UNIX_EPOCH)];
        let after = [dep(OffsetDateTime::from_unix_timestamp_nanos(1_000)?)];
        assert_ne!(
            fingerprint(
                RepositoryFormat::Rpm,
                &last_meta,
                RebuildMode::Transitive,
                &[],
                &before,
            ),
            fingerprint(
                RepositoryFormat::Rpm,
                &last_meta,
                RebuildMode::Transitive,
                &[],
                &after,
            )
        );
        Ok(())
    }
}
