//! Loads and compares the metadata that determines whether a package needs rebuilding.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use md5::{Digest as _, Md5 as Md5Hasher};
use moka::future::Cache;
use obsr_db::build::meta::{
    BuildMetaContents, BuildMetaRepository, BuildMetaSummary, PgBuildMeta, meta_md5,
};
use obsr_db::build::scheduling::SchedulingTarget;
use obsr_db::build::success_meta::{PgSuccessMeta, SuccessMetaRepository};
use obsr_model::types::{Md5, MultibuildName, Prpa, RebuildMode, SrcMd5};
use obsr_model::xml::buildinfo::BuildDependency;
use obsr_solv::meta::{GenMetaAlgo, MetaInput, add_meta, diffdepth_meta, gen_meta};
use obsr_storage_client::{StorageClient, v1::BuildMetaKind};
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::core::rebuild::{ChangeKind, MetaComparison, PackageChange, retry_due};

// Large, immutable metadata objects may be shared across all packages of an architecture.
const EXTERNAL_CACHE_BYTES: u64 = 64 * 1024 * 1024;

/// Dependency fingerprints from the previous check, keyed by source package.
pub type QuickChecks = BTreeMap<MultibuildName, Md5>;

/// Inputs for the packages that have reached the metadata decision.
#[derive(Debug)]
pub struct MetaBatch<'a> {
    /// Build inputs for the packages to compare.
    pub requests: &'a BTreeMap<MultibuildName, MetaRequest<'a>>,
    /// Dependency fingerprints known to match previously imported metadata.
    pub previous: &'a QuickChecks,
    /// Current summaries as read from Postgres, without metadata text.
    pub summaries: &'a BTreeMap<MultibuildName, BuildMetaSummary>,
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
    external: Cache<Md5, Arc<String>>,
}

impl Metadata {
    /// Creates a bounded content-addressed cache for volume-backed metadata.
    #[must_use]
    pub fn new(storage: StorageClient) -> Self {
        let external = Cache::builder()
            .max_capacity(EXTERNAL_CACHE_BYTES)
            .weigher(|_, text: &Arc<String>| u32::try_from(text.len()).unwrap_or(u32::MAX))
            .build();
        Self { storage, external }
    }

    /// Reads the complete target's metadata summaries without reading any metadata text.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be read.
    pub async fn summaries(
        &self,
        pool: &PgPool,
        target: &SchedulingTarget,
    ) -> Result<BTreeMap<MultibuildName, BuildMetaSummary>> {
        let mut conn = pool.acquire().await?;
        let summaries = PgBuildMeta.list(&mut conn, &target.target).await?;
        Ok(summaries
            .into_iter()
            .map(|summary| (summary.package_name.clone(), summary))
            .collect())
    }

    /// Checks a batch, fetching dependency metadata only for packages that need a deep check.
    ///
    /// # Errors
    ///
    /// Returns an error if dependency metadata cannot be read, changed while being read,
    /// or is not valid OBS metadata.
    pub async fn compare(
        &self,
        pool: &PgPool,
        target: &SchedulingTarget,
        batch: MetaBatch<'_>,
    ) -> Result<BTreeMap<MultibuildName, Compared>> {
        let mode = target.rebuild.unwrap_or(RebuildMode::Transitive);
        let mut output = BTreeMap::new();
        let mut work = Vec::new();
        let mut local = BTreeSet::new();
        for (package, request) in batch.requests {
            let summary = batch.summaries.get(package);
            let comparison = classify(request.source, summary);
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
                let dependencies = dependencies(target, request.dependencies, batch.summaries)
                    .with_context(|| format!("resolve metadata inputs for {package}"))?;
                let mut check = summary.filter(|_| check_dependencies).map(|summary| {
                    fingerprint(&summary.meta_md5, mode, request.subpackages, &dependencies)
                });
                // `repo.rebuild` can delete the last metadata without deleting success
                // metadata. Without a latest import, a success update may be invisible here.
                if check
                    .as_ref()
                    .is_some_and(|key| batch.previous.get(package) == Some(key))
                    && dependencies
                        .iter()
                        .all(|dep| dep.local.is_none_or(|local| local.last_import.is_some()))
                {
                    result.quick = check.take();
                }
                if result.quick.is_none() || request.force_generate {
                    local.extend(
                        dependencies
                            .iter()
                            .filter_map(|dep| dep.local.map(|local| local.package)),
                    );
                    work.push((package, request, dependencies, check));
                }
            }
            output.insert(package.clone(), result);
        }
        if work.is_empty() {
            return Ok(output);
        }

        let prpa = Prpa::new(
            target.project.clone(),
            target.repository.clone(),
            target.target.arch.clone(),
        );
        let local = self.read_success(pool, target, &prpa, local).await?;
        let mut changed = Vec::new();
        for (package, request, dependencies, check) in work {
            let job_meta = generate_meta(package, request, &dependencies, &local)
                .with_context(|| format!("generate build metadata for {package}"))?;
            let result = output
                .get_mut(package)
                .expect("work items have a comparison");
            if let Some(check) = check {
                if job_meta.md5 == batch.summaries[package].meta_md5 {
                    result.quick = Some(check);
                    if !request.force_generate {
                        continue;
                    }
                } else {
                    changed.push((package, check, request.force_generate));
                }
            }
            result.job_meta = Some(job_meta);
        }
        if changed.is_empty() {
            return Ok(output);
        }

        let packages: Vec<_> = changed
            .iter()
            .map(|&(package, _, _)| package.clone())
            .collect();
        let mut latest = {
            let mut conn = pool.acquire().await?;
            PgBuildMeta
                .get_many(&mut conn, &target.target, &packages)
                .await?
        };
        for (package, check, force_generate) in changed {
            let summary = &batch.summaries[package];
            let previous = latest.remove(package).with_context(|| {
                format!("build metadata for {package} was removed during check")
            })?;
            ensure!(
                previous.updated_at == summary.updated_at
                    && previous.metadata.meta_md5 == summary.meta_md5,
                "build metadata for {package} changed during check"
            );
            let previous = self
                .read_text(
                    &prpa,
                    package,
                    BuildMetaKind::Last,
                    previous.metadata.contents,
                    &summary.meta_md5,
                )
                .await?;
            let result = output
                .get_mut(package)
                .expect("changed packages have a comparison");
            let next = result
                .job_meta
                .as_ref()
                .expect("changed packages have generated metadata");
            result.comparison = compare_text(previous.as_str(), &next.text, mode)?;
            if result.comparison == Comparison::Unchanged {
                result.quick = Some(check);
                if !force_generate {
                    result.job_meta = None;
                }
            }
        }
        Ok(output)
    }

    async fn read_success(
        &self,
        pool: &PgPool,
        target: &SchedulingTarget,
        prpa: &Prpa,
        packages: BTreeSet<&MultibuildName>,
    ) -> Result<BTreeMap<MultibuildName, Text>> {
        if packages.is_empty() {
            return Ok(BTreeMap::new());
        }
        let packages: Vec<_> = packages.into_iter().cloned().collect();
        let records = {
            let mut conn = pool.acquire().await?;
            PgSuccessMeta
                .get_many(&mut conn, &target.target, &packages)
                .await?
        };
        let mut result = BTreeMap::new();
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
        let text = String::from_utf8(bytes).context("build metadata is not UTF-8")?;
        ensure!(!text.contains('\0'), "build metadata contains a NUL byte");
        ensure!(
            &meta_md5(&text) == digest,
            "metadata for {prpa}/{package} changed during read"
        );
        let text = Arc::new(text);
        self.external
            .insert(digest.clone(), Arc::clone(&text))
            .await;
        Ok(Text::External(text))
    }
}

enum Text {
    Inline(String),
    External(Arc<String>),
}

impl Text {
    fn as_str(&self) -> &str {
        match self {
            Self::Inline(text) => text,
            Self::External(text) => text,
        }
    }
}

struct Dependency<'a> {
    name: &'a str,
    header: &'a Md5,
    local: Option<LocalDependency<'a>>,
}

#[derive(Clone, Copy)]
struct LocalDependency<'a> {
    package: &'a MultibuildName,
    last_import: Option<(&'a Md5, OffsetDateTime)>,
}

fn classify(source: &SrcMd5, previous: Option<&BuildMetaSummary>) -> Comparison {
    match previous {
        None => Comparison::Missing,
        Some(previous) if &previous.srcmd5 != source => Comparison::SourceChanged,
        Some(previous) if previous.is_fake => Comparison::Fake {
            updated_at: previous.updated_at.unix_timestamp(),
        },
        Some(_) => Comparison::Unchanged,
    }
}

fn dependencies<'a>(
    target: &SchedulingTarget,
    inputs: &'a [BuildDependency],
    summaries: &'a BTreeMap<MultibuildName, BuildMetaSummary>,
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
            local,
        });
    }
    dependencies
        .sort_unstable_by_key(|dep| (dep.name, dep.header, dep.local.map(|local| local.package)));
    Ok(dependencies)
}

fn fingerprint(
    previous: &Md5,
    mode: RebuildMode,
    subpackages: &[String],
    dependencies: &[Dependency<'_>],
) -> Md5 {
    let mut hash = Md5Hasher::new();
    hash.update(b"rpm-meta-v1\0");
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
    }
    let digest = u128::from_be_bytes(hash.finalize().into());
    format!("{digest:032x}")
        .try_into()
        .expect("hex-encoded MD5 is a valid checksum")
}

fn generate_meta(
    package: &MultibuildName,
    request: &MetaRequest<'_>,
    dependencies: &[Dependency<'_>],
    local: &BTreeMap<MultibuildName, Text>,
) -> Result<JobMeta> {
    let mut lines = Vec::new();
    for dependency in dependencies {
        if let Some(text) = dependency
            .local
            .and_then(|source| local.get(source.package))
        {
            add_meta(
                &mut lines,
                MetaInput::Text(text.as_str().as_bytes()),
                dependency.name.as_bytes(),
                Some(package.as_str().as_bytes()),
            );
        } else {
            // A local binary whose successful metadata is absent uses the header too.
            let mut line = Vec::with_capacity(34 + dependency.name.len());
            line.extend_from_slice(dependency.header.as_str().as_bytes());
            line.extend_from_slice(b"  ");
            line.extend_from_slice(dependency.name.as_bytes());
            lines.push(line);
        }
    }
    let lines: Vec<_> = lines.iter().map(Vec::as_slice).collect();
    let subpackages: Vec<_> = request
        .subpackages
        .iter()
        .map(|name| name.as_bytes())
        .collect();
    let lines = gen_meta(&subpackages, &lines, GenMetaAlgo::Legacy)?;
    let mut bytes = Vec::with_capacity(
        request.source.as_str().len()
            + package.as_str().len()
            + 3
            + lines.iter().map(|line| line.len() + 1).sum::<usize>(),
    );
    bytes.extend_from_slice(request.source.as_str().as_bytes());
    bytes.extend_from_slice(b"  ");
    bytes.extend_from_slice(package.as_str().as_bytes());
    bytes.push(b'\n');
    for line in lines {
        bytes.extend_from_slice(line);
        bytes.push(b'\n');
    }
    let text = String::from_utf8(bytes).context("generated build metadata is not UTF-8")?;
    Ok(JobMeta {
        md5: meta_md5(&text),
        text,
    })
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
    use super::*;

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const C: &str = "cccccccccccccccccccccccccccccccc";
    const D: &str = "dddddddddddddddddddddddddddddddd";

    #[test]
    fn job_meta_rebases_successful_source_and_prunes_duplicate_paths() -> Result<()> {
        let source = A.parse()?;
        let rpm_header = D.parse()?;
        let provider: MultibuildName = "provider".parse()?;
        let no_success_record: MultibuildName = "no-success-record".parse()?;
        let consumer: MultibuildName = "consumer".parse()?;
        let deps = [
            Dependency {
                name: "zlib",
                header: &rpm_header,
                local: Some(LocalDependency {
                    package: &no_success_record,
                    last_import: None,
                }),
            },
            Dependency {
                name: "lib",
                header: &rpm_header,
                local: Some(LocalDependency {
                    package: &provider,
                    last_import: None,
                }),
            },
        ];
        let local = BTreeMap::from([(
            provider.clone(),
            Text::Inline(format!("{B}  provider\n{C}  foo\n{C}  foo/foo\n")),
        )]);
        let request = MetaRequest {
            source: &source,
            dependencies: &[],
            subpackages: &[],
            force_generate: false,
        };

        let generated = generate_meta(&consumer, &request, &deps, &local)?;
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

        let own_build_meta = generate_meta(&provider, &request, &deps, &local)?;
        assert_eq!(own_build_meta.text, format!("{A}  provider\n{D}  zlib\n"));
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
            local: None,
        }];
        let newer = [Dependency {
            name: "helper",
            header: &new_header,
            local: None,
        }];
        let transitive = RebuildMode::Transitive;
        let original_check = fingerprint(&old, transitive, &[], &original);
        assert_ne!(
            original_check,
            fingerprint(&new_old, transitive, &[], &original)
        );
        assert_ne!(original_check, fingerprint(&old, transitive, &[], &newer));
        assert_ne!(
            original_check,
            fingerprint(&old, RebuildMode::Direct, &[], &original)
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
            local: Some(LocalDependency {
                package: &package,
                last_import: Some((&import_checksum, timestamp)),
            }),
        };
        let before = [dep(OffsetDateTime::UNIX_EPOCH)];
        let after = [dep(OffsetDateTime::from_unix_timestamp_nanos(1_000)?)];
        assert_ne!(
            fingerprint(&last_meta, RebuildMode::Transitive, &[], &before),
            fingerprint(&last_meta, RebuildMode::Transitive, &[], &after)
        );
        Ok(())
    }
}
