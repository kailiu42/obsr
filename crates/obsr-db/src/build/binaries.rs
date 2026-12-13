//! Package result files and the per-target `:full` binary index.
//!
//! The generation versions both the package results and the `:full` entries
//! for a target. Each successful write call increments it once, even when its
//! batch changes nothing. Every writer acquires the generation lock before
//! modifying either table; the increment commits with the index changes.

use std::collections::HashSet;
use std::future::Future;

use obsr_model::types::{Arch, Attempt, FileName, JobId, Md5, Producer, Sha256};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::{BuildError, Target};
use crate::error::constraint;

/// Package dependencies and source identity stored with the binary header.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BinaryDeps {
    /// Capabilities this package provides.
    pub provides: Vec<String>,
    /// Capabilities required to install this package.
    pub requires: Vec<String>,
    /// Capabilities incompatible with this package.
    pub conflicts: Vec<String>,
    /// Capabilities this package replaces.
    pub obsoletes: Vec<String>,
    /// Recommended capabilities.
    pub recommends: Vec<String>,
    /// Suggested capabilities.
    pub suggests: Vec<String>,
    /// Capabilities supplemented by this package.
    pub supplements: Vec<String>,
    /// Capabilities enhanced by this package.
    pub enhances: Vec<String>,
    /// Source package identity, when reported by the package header.
    pub source: Option<String>,
}

/// Header information for an installable result file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryPackage {
    /// Package name from the header, not the source package that produced the file.
    pub name: String,
    /// Package version epoch; zero denotes an absent epoch.
    pub epoch: u32,
    /// Package version.
    pub version: String,
    /// Package release.
    pub release: String,
    /// Package architecture, which may be different from the build target.
    pub arch: Arch,
    /// Package header checksum.
    pub hdrmd5: Md5,
    /// Capabilities and source information from the header.
    pub deps: BinaryDeps,
}

impl BinaryPackage {
    fn validate(&self) -> Result<(), BuildError> {
        let deps = &self.deps;
        let capabilities = [
            &deps.provides,
            &deps.requires,
            &deps.conflicts,
            &deps.obsoletes,
            &deps.recommends,
            &deps.suggests,
            &deps.supplements,
            &deps.enhances,
        ];
        let mut strings = [
            self.name.as_str(),
            self.version.as_str(),
            self.release.as_str(),
        ]
        .into_iter()
        .chain(deps.source.as_deref())
        .chain(capabilities.into_iter().flatten().map(String::as_str));
        // PostgreSQL cannot store NUL in either text or JSONB strings.
        if strings.any(|value| value.contains('\0')) {
            return Err(BuildError::InvalidInput);
        }
        Ok(())
    }
}

/// Fields describing the kind of result file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinaryKind {
    /// An installable package with indexed header information.
    Package(Box<BinaryPackage>),
    /// A supplementary file such as `_statistics` or `rpmlint.log`.
    Other,
}

/// How a file entered the binary index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOrigin {
    /// Build identity retained even after the job is purged.
    Job {
        /// Originating build job.
        id: JobId,
        /// Attempt that produced the file.
        attempt: Attempt,
    },
    /// Direct `_repository` upload, with no build job.
    Upload,
}

impl BinaryOrigin {
    fn decode(
        producer: &Producer,
        job_id: Option<i64>,
        job_attempt: Option<i32>,
    ) -> Result<Self, BuildError> {
        match (producer, job_id, job_attempt) {
            (Producer::Package(_), Some(id), Some(attempt)) if id > 0 && attempt > 0 => {
                Ok(Self::Job {
                    id: JobId::new(id),
                    attempt: Attempt::new(attempt.cast_unsigned()),
                })
            }
            (Producer::Volatile, None, None) => Ok(Self::Upload),
            _ => Err(BuildError::InvalidInput),
        }
    }

    /// Returns the originating job for build results only.
    #[must_use]
    pub fn job_id(self) -> Option<JobId> {
        match self {
            Self::Job { id, .. } => Some(id),
            Self::Upload => None,
        }
    }
}

/// One file in a producer's replacement result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryFile {
    /// A single result filename.
    pub filename: FileName,
    /// Indexed package metadata or a non-package file marker.
    pub kind: BinaryKind,
    /// Content checksum advertised to workers.
    pub sha256: Sha256,
    /// File length in bytes.
    pub size: u64,
    /// File modification time.
    pub mtime: OffsetDateTime,
    /// Build attempt or direct upload.
    pub origin: BinaryOrigin,
}

/// Stored file with the identity used by `:full` entries.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Binary {
    /// Identity of an immutable row. Reimporting identical stored values preserves it.
    pub id: i64,
    /// Package, multibuild flavor, or reserved upload producer.
    pub package: Producer,
    /// File details.
    pub file: BinaryFile,
}

/// A `:full` name and the exact binary it selects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullEntry {
    /// Name in the `:full` directory.
    pub name: FileName,
    /// Binary identity, which must belong to the same target.
    pub binary_id: i64,
}

/// One name-level change to the `:full` membership.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FullChange {
    /// Selects a binary for a name, replacing any previous selection.
    Select(FullEntry),
    /// Removes a name, doing nothing if it is absent.
    Remove(FileName),
}

/// A `:full` directory entry resolved to its stored binary.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FullBinary {
    /// Name in the `:full` directory.
    pub name: FileName,
    /// Selected file and its originating package.
    pub binary: Binary,
}

impl FullBinary {
    /// Filename for the default `_repository` listing and single-file downloads.
    ///
    /// In upstream OBS's flat `:full/` directory, `bs_repserver::putbinary`
    /// keeps upload filenames, while `BSSched/BuildRepo.pm` installs build
    /// results under their canonical names. `getbinarylist_repository` lists
    /// these paths by default; `view=names` uses [`Self::name`] instead.
    ///
    /// Listed names need not be unique within a target. Callers requiring
    /// unique paths should prefer build results over colliding uploads to
    /// match upstream rename semantics.
    #[must_use]
    pub fn listed_name(&self) -> &FileName {
        match self.binary.package {
            Producer::Volatile => &self.binary.file.filename,
            Producer::Package(_) => &self.name,
        }
    }
}

/// Reads and writes binary index data using caller-owned transactions.
///
/// To import a package under `READ COMMITTED`, read [`Self::full_generation`]
/// **before** reading its current package files and relevant `:full` entries.
/// Pass that generation to [`Self::replace_package_results`], read the new
/// package files, then pass the returned generation to
/// [`Self::update_full_entries`] with changes for the affected old and new
/// names. Commit both writes together.
///
/// On [`BuildError::Conflict`], roll back, reread the index, and recompute the
/// changes. A generation mismatch does not modify the index or abort the
/// transaction, but a foreign-key conflict does abort it. In repeatable read,
/// concurrent writes can instead raise SQLSTATE `40001`; use
/// [`crate::error::is_retryable`] on the database error.
///
/// When changing multiple targets in one transaction, visit them in ascending
/// `(repository_id, arch)` order.
pub trait BinaryRepository: Send + Sync {
    /// Reconciles one producer's results and returns the new target generation.
    ///
    /// [`Producer::Volatile`] accepts only [`BinaryOrigin::Upload`]; packages
    /// accept only [`BinaryOrigin::Job`]. Mismatches fail before any write.
    ///
    /// Files with identical stored values keep their IDs and selections.
    /// Changed and removed files lose their previous IDs and any `:full`
    /// entries selecting them. Use [`Self::update_full_entries`] in the same
    /// transaction to restore the affected selections. Pass `None` to replace
    /// results without checking the generation.
    ///
    /// # Errors
    ///
    /// Rejects invalid files or duplicate filenames with
    /// [`BuildError::InvalidInput`] and a stale generation with
    /// [`BuildError::Conflict`]. Also returns database failures.
    fn replace_package_results(
        &self,
        tx: &mut PgTransaction<'_>,
        target: &Target,
        package: &Producer,
        files: &[BinaryFile],
        expected_generation: Option<i64>,
    ) -> impl Future<Output = Result<i64, BuildError>> + Send;

    /// Reconciles the entire `:full` membership and returns the new target generation.
    ///
    /// Use this for a full rebuild. Unchanged selections are not rewritten.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::InvalidInput`] for invalid or duplicate names and
    /// [`BuildError::Conflict`] for a stale generation or a selection that
    /// does not identify a current binary on this target.
    /// Also returns database failures.
    fn set_full_entries(
        &self,
        tx: &mut PgTransaction<'_>,
        target: &Target,
        entries: &[FullEntry],
        expected_generation: i64,
    ) -> impl Future<Output = Result<i64, BuildError>> + Send;

    /// Changes only the given `:full` names and returns the new target generation.
    ///
    /// An empty batch still checks and advances the generation.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::InvalidInput`] for invalid or duplicate names and
    /// [`BuildError::Conflict`] for a stale generation or a selection that
    /// does not identify a current binary on this target.
    /// Also returns database failures.
    fn update_full_entries(
        &self,
        tx: &mut PgTransaction<'_>,
        target: &Target,
        changes: &[FullChange],
        expected_generation: i64,
    ) -> impl Future<Output = Result<i64, BuildError>> + Send;

    /// Reads the target's index generation, or zero if it has never been changed.
    ///
    /// Use a repeatable-read transaction for a consistent index snapshot, or
    /// read the generation first when preparing a conditional write.
    ///
    /// # Errors
    ///
    /// Returns a database failure.
    fn full_generation(
        &self,
        conn: &mut PgConnection,
        target: &Target,
    ) -> impl Future<Output = Result<i64, BuildError>> + Send;

    /// Lists all files from one producer, ordered by filename.
    ///
    /// # Errors
    ///
    /// Returns a database or stored-value decoding failure.
    fn list_package(
        &self,
        conn: &mut PgConnection,
        target: &Target,
        package: &Producer,
    ) -> impl Future<Output = Result<Vec<Binary>, BuildError>> + Send;

    /// Finds an exact target, producer and filename match, even if the file
    /// is not selected for `:full` (e.g. older uploads or `.meta`/`.iso` files).
    ///
    /// # Errors
    ///
    /// Returns a database or stored-value decoding failure.
    fn find_file(
        &self,
        conn: &mut PgConnection,
        target: &Target,
        producer: &Producer,
        filename: &FileName,
    ) -> impl Future<Output = Result<Option<Binary>, BuildError>> + Send;

    /// Lists package binaries on the target whose header names match any requested name.
    ///
    /// Results are ordered by producing package and filename, not by request
    /// order or preference. Repeated names do not duplicate results. An empty
    /// request returns no results without querying the database.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::InvalidInput`] for a name containing NUL, or a
    /// database or stored-value decoding failure.
    fn list_by_names(
        &self,
        conn: &mut PgConnection,
        target: &Target,
        names: &[&str],
    ) -> impl Future<Output = Result<Vec<Binary>, BuildError>> + Send;

    /// Lists all `:full` entries on the target in bytewise name order.
    ///
    /// Read [`Self::full_generation`] before listing when preparing a
    /// conditional write. Use a `REPEATABLE READ` transaction for a consistent
    /// snapshot across multiple reads.
    ///
    /// # Errors
    ///
    /// Returns a database or stored-value decoding failure.
    fn list_full(
        &self,
        conn: &mut PgConnection,
        target: &Target,
    ) -> impl Future<Output = Result<Vec<FullBinary>, BuildError>> + Send;

    /// Resolves the requested `:full` names, returning found entries in name order.
    ///
    /// # Errors
    ///
    /// Returns a database or stored-value decoding failure.
    fn resolve_full(
        &self,
        conn: &mut PgConnection,
        target: &Target,
        names: &[FileName],
    ) -> impl Future<Output = Result<Vec<FullBinary>, BuildError>> + Send;

    /// Resolves a package header name to its selected `:full` entry.
    ///
    /// This is the `pkgnames` fallback in upstream `bs_repserver:1543-1562`.
    /// First try [`Self::resolve_full`] with a [`FullBinary::listed_name`]
    /// match, then [`Self::find_file`] for [`Producer::Volatile`]. Use
    /// `listed_name()` for the download name and content type: it retains
    /// the upload filename or gives the canonical `<name>.<suffix>` for builds.
    ///
    /// Selection happens before lookup: `BuildResult.pm:198` excludes source
    /// RPMs and `BuildRepo.pm:153-178,306-340` keeps one entry per name
    /// (first producer, `volatile_cmp` within it). `obsr-repostore` mirrors
    /// this in `full/select.rs`; this query never re-ranks versions or arches.
    /// Empty and unknown names return `None`. Module filtering, DoD and
    /// `container:` resolution are not supported.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::InvalidInput`] for NUL or multiple selected
    /// entries for one name, or propagates database and decoding failures.
    fn resolve_full_by_package_name(
        &self,
        conn: &mut PgConnection,
        target: &Target,
        name: &str,
    ) -> impl Future<Output = Result<Option<FullBinary>, BuildError>> + Send;
}

/// Stateless PostgreSQL implementation of [`BinaryRepository`].
#[derive(Debug, Clone, Copy, Default)]
pub struct PgBinaries;

impl BinaryRepository for PgBinaries {
    async fn replace_package_results(
        &self,
        tx: &mut PgTransaction<'_>,
        target: &Target,
        package: &Producer,
        files: &[BinaryFile],
        expected_generation: Option<i64>,
    ) -> Result<i64, BuildError> {
        let batch = BinaryBatch::new(package, files)?;
        let generation = advance_generation(tx, target, expected_generation).await?;
        sqlx::query!(
            "DELETE FROM binaries b
             WHERE b.repository_id = $1 AND b.arch = $2 AND b.package_name = $3
               AND NOT EXISTS (
                   SELECT FROM unnest(
                       $4::text[], $5::text[], $6::bigint[], $7::timestamptz[], $8::bigint[], $9::integer[],
                       $10::text[], $11::bigint[], $12::text[], $13::text[], $14::text[], $15::text[], $16::jsonb[]
                   ) AS f(filename, sha256, size, mtime, job_id, job_attempt,
                          name, epoch, version, release, binary_arch, hdrmd5, deps)
                   WHERE b.filename = f.filename
                     AND (b.sha256, b.size, b.mtime, b.job_id, b.job_attempt, b.kind,
                          b.name, b.epoch, b.version, b.release, b.binary_arch, b.hdrmd5, b.deps)
                         IS NOT DISTINCT FROM
                         (f.sha256, f.size, f.mtime, f.job_id, f.job_attempt,
                          CASE WHEN f.name IS NULL THEN 'other' ELSE 'package' END,
                          f.name, f.epoch, f.version, f.release, f.binary_arch, f.hdrmd5, f.deps)
               )",
            target.repository_id,
            target.arch.as_str(),
            package.as_str(),
            &batch.filenames as _,
            &batch.sha256s as _,
            &batch.sizes,
            &batch.mtimes,
            &batch.job_ids as _,
            &batch.attempts as _,
            &batch.names as _,
            &batch.epochs as _,
            &batch.versions as _,
            &batch.releases as _,
            &batch.arches as _,
            &batch.hdrmd5s as _,
            &batch.deps as _,
        )
        .execute(&mut **tx)
        .await?;

        if !files.is_empty() {
            sqlx::query!(
                "INSERT INTO binaries (
                     repository_id, arch, package_name, filename, sha256, size, mtime,
                     job_id, job_attempt, kind, name, epoch, version, release, binary_arch, hdrmd5, deps
                 )
                 SELECT $1, $2, $3, f.filename, f.sha256, f.size, f.mtime,
                        f.job_id, f.job_attempt, CASE WHEN f.name IS NULL THEN 'other' ELSE 'package' END,
                        f.name, f.epoch, f.version, f.release, f.binary_arch, f.hdrmd5, f.deps
                 FROM unnest(
                     $4::text[], $5::text[], $6::bigint[], $7::timestamptz[], $8::bigint[], $9::integer[],
                     $10::text[], $11::bigint[], $12::text[], $13::text[], $14::text[], $15::text[], $16::jsonb[]
                 ) AS f(filename, sha256, size, mtime, job_id, job_attempt,
                        name, epoch, version, release, binary_arch, hdrmd5, deps)
                 ON CONFLICT (repository_id, arch, package_name, filename) DO NOTHING",
                target.repository_id,
                target.arch.as_str(),
                package.as_str(),
                &batch.filenames as _,
                &batch.sha256s as _,
                &batch.sizes,
                &batch.mtimes,
                &batch.job_ids as _,
                &batch.attempts as _,
                &batch.names as _,
                &batch.epochs as _,
                &batch.versions as _,
                &batch.releases as _,
                &batch.arches as _,
                &batch.hdrmd5s as _,
                &batch.deps as _,
            )
            .execute(&mut **tx)
            .await
            .map_err(mutation_error)?;
        }
        Ok(generation)
    }

    async fn set_full_entries(
        &self,
        tx: &mut PgTransaction<'_>,
        target: &Target,
        entries: &[FullEntry],
        expected_generation: i64,
    ) -> Result<i64, BuildError> {
        let mut seen = HashSet::with_capacity(entries.len());
        let mut names = Vec::with_capacity(entries.len());
        let mut binary_ids = Vec::with_capacity(entries.len());
        for entry in entries {
            validate_unique_filename(&entry.name, &mut seen)?;
            names.push(entry.name.as_str());
            binary_ids.push(entry.binary_id);
        }
        let generation = advance_generation(tx, target, Some(expected_generation)).await?;
        sqlx::query!(
            "DELETE FROM binary_full_entries e WHERE e.repository_id = $1 AND e.arch = $2
               AND NOT EXISTS (
                   SELECT FROM unnest($3::text[], $4::bigint[]) AS f(name, binary_id)
                   WHERE (e.name, e.binary_id) = (f.name, f.binary_id)
               )",
            target.repository_id,
            target.arch.as_str(),
            &names as _,
            &binary_ids,
        )
        .execute(&mut **tx)
        .await?;
        if !entries.is_empty() {
            sqlx::query!(
                "INSERT INTO binary_full_entries (repository_id, arch, name, binary_id)
                 SELECT $1, $2, f.name, f.binary_id
                 FROM unnest($3::text[], $4::bigint[]) AS f(name, binary_id)
                 ON CONFLICT (repository_id, arch, name) DO NOTHING",
                target.repository_id,
                target.arch.as_str(),
                &names as _,
                &binary_ids,
            )
            .execute(&mut **tx)
            .await
            .map_err(mutation_error)?;
        }
        Ok(generation)
    }

    async fn update_full_entries(
        &self,
        tx: &mut PgTransaction<'_>,
        target: &Target,
        changes: &[FullChange],
        expected_generation: i64,
    ) -> Result<i64, BuildError> {
        let mut seen = HashSet::with_capacity(changes.len());
        let mut removals = Vec::new();
        let mut names = Vec::new();
        let mut binary_ids = Vec::new();
        for change in changes {
            match change {
                FullChange::Select(entry) => {
                    validate_unique_filename(&entry.name, &mut seen)?;
                    names.push(entry.name.as_str());
                    binary_ids.push(entry.binary_id);
                }
                FullChange::Remove(name) => {
                    validate_unique_filename(name, &mut seen)?;
                    removals.push(name.as_str());
                }
            }
        }
        let generation = advance_generation(tx, target, Some(expected_generation)).await?;
        if !removals.is_empty() {
            sqlx::query!(
                "DELETE FROM binary_full_entries
                 WHERE repository_id = $1 AND arch = $2 AND name = ANY($3::text[])",
                target.repository_id,
                target.arch.as_str(),
                &removals as _,
            )
            .execute(&mut **tx)
            .await?;
        }
        if !names.is_empty() {
            sqlx::query!(
                "INSERT INTO binary_full_entries (repository_id, arch, name, binary_id)
                 SELECT $1, $2, f.name, f.binary_id
                 FROM unnest($3::text[], $4::bigint[]) AS f(name, binary_id)
                 ON CONFLICT (repository_id, arch, name) DO UPDATE
                 SET binary_id = EXCLUDED.binary_id
                 WHERE binary_full_entries.binary_id <> EXCLUDED.binary_id",
                target.repository_id,
                target.arch.as_str(),
                &names as _,
                &binary_ids,
            )
            .execute(&mut **tx)
            .await
            .map_err(mutation_error)?;
        }
        Ok(generation)
    }

    async fn full_generation(
        &self,
        conn: &mut PgConnection,
        target: &Target,
    ) -> Result<i64, BuildError> {
        Ok(sqlx::query_scalar!(
            "SELECT generation FROM prpa_full_state WHERE repository_id = $1 AND arch = $2",
            target.repository_id,
            target.arch.as_str(),
        )
        .fetch_optional(conn)
        .await?
        .unwrap_or_default())
    }

    async fn list_package(
        &self,
        conn: &mut PgConnection,
        target: &Target,
        package: &Producer,
    ) -> Result<Vec<Binary>, BuildError> {
        sqlx::query_as!(
            BinaryRow,
            r#"SELECT id, package_name, filename, kind, name, epoch, version, release, binary_arch,
                      hdrmd5, sha256, size, mtime, deps, job_id, job_attempt, NULL::text AS "full_name?"
               FROM binaries WHERE repository_id = $1 AND arch = $2 AND package_name = $3
               ORDER BY filename"#,
            target.repository_id,
            target.arch.as_str(),
            package.as_str(),
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(Binary::try_from)
        .collect()
    }

    async fn find_file(
        &self,
        conn: &mut PgConnection,
        target: &Target,
        producer: &Producer,
        filename: &FileName,
    ) -> Result<Option<Binary>, BuildError> {
        sqlx::query_as!(
            BinaryRow,
            r#"SELECT id, package_name, filename, kind, name, epoch, version, release, binary_arch,
                      hdrmd5, sha256, size, mtime, deps, job_id, job_attempt, NULL::text AS "full_name?"
               FROM binaries
               WHERE repository_id = $1 AND arch = $2 AND package_name = $3 AND filename = $4"#,
            target.repository_id,
            target.arch.as_str(),
            producer.as_str(),
            filename.as_str(),
        )
        .fetch_optional(conn)
        .await?
        .map(Binary::try_from)
        .transpose()
    }

    async fn list_by_names(
        &self,
        conn: &mut PgConnection,
        target: &Target,
        names: &[&str],
    ) -> Result<Vec<Binary>, BuildError> {
        if names.is_empty() {
            return Ok(Vec::new());
        }
        if names.iter().any(|name| name.contains('\0')) {
            return Err(BuildError::InvalidInput);
        }
        sqlx::query_as!(
            BinaryRow,
            r#"SELECT id, package_name, filename, kind, name, epoch, version, release, binary_arch,
                      hdrmd5, sha256, size, mtime, deps, job_id, job_attempt, NULL::text AS "full_name?"
               FROM binaries
               WHERE repository_id = $1 AND arch = $2 AND kind = 'package' AND name = ANY($3::text[])
               ORDER BY package_name, filename"#,
            target.repository_id,
            target.arch.as_str(),
            names as _,
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(Binary::try_from)
        .collect()
    }

    async fn list_full(
        &self,
        conn: &mut PgConnection,
        target: &Target,
    ) -> Result<Vec<FullBinary>, BuildError> {
        sqlx::query_as!(
            BinaryRow,
            r#"SELECT b.id, b.package_name, b.filename, b.kind, b.name, b.epoch, b.version, b.release,
                      b.binary_arch, b.hdrmd5, b.sha256, b.size, b.mtime, b.deps, b.job_id,
                      b.job_attempt, f.name AS "full_name?"
               FROM binary_full_entries f
               JOIN binaries b ON (b.id, b.repository_id, b.arch) = (f.binary_id, f.repository_id, f.arch)
               WHERE f.repository_id = $1 AND f.arch = $2
               ORDER BY f.name COLLATE "C""#,
            target.repository_id,
            target.arch.as_str(),
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(FullBinary::try_from)
        .collect()
    }

    async fn resolve_full(
        &self,
        conn: &mut PgConnection,
        target: &Target,
        names: &[FileName],
    ) -> Result<Vec<FullBinary>, BuildError> {
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let names: Vec<_> = names.iter().map(FileName::as_str).collect();
        sqlx::query_as!(
            BinaryRow,
            r#"SELECT b.id, b.package_name, b.filename, b.kind, b.name, b.epoch, b.version, b.release,
                      b.binary_arch, b.hdrmd5, b.sha256, b.size, b.mtime, b.deps, b.job_id,
                      b.job_attempt, f.name AS "full_name?"
               FROM binary_full_entries f
               JOIN binaries b ON (b.id, b.repository_id, b.arch) = (f.binary_id, f.repository_id, f.arch)
               WHERE f.repository_id = $1 AND f.arch = $2 AND f.name = ANY($3::text[])
               ORDER BY f.name"#,
            target.repository_id,
            target.arch.as_str(),
            &names as _,
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(FullBinary::try_from)
        .collect()
    }

    async fn resolve_full_by_package_name(
        &self,
        conn: &mut PgConnection,
        target: &Target,
        name: &str,
    ) -> Result<Option<FullBinary>, BuildError> {
        let Some(name) = package_lookup_name(name)? else {
            return Ok(None);
        };
        let mut rows = sqlx::query_as!(
            BinaryRow,
            r#"SELECT b.id, b.package_name, b.filename, b.kind, b.name, b.epoch, b.version, b.release,
                      b.binary_arch, b.hdrmd5, b.sha256, b.size, b.mtime, b.deps, b.job_id,
                      b.job_attempt, f.name AS "full_name?"
               FROM binaries b
               JOIN binary_full_entries f
                 ON (f.binary_id, f.repository_id, f.arch) = (b.id, b.repository_id, b.arch)
               WHERE b.repository_id = $1 AND b.arch = $2 AND b.kind = 'package' AND b.name = $3
               ORDER BY f.name
               LIMIT 2"#,
            target.repository_id,
            target.arch.as_str(),
            name,
        )
        .fetch_all(conn)
        .await?;
        if rows.len() > 1 {
            return Err(BuildError::InvalidInput);
        }
        rows.pop().map(FullBinary::try_from).transpose()
    }
}

fn package_lookup_name(name: &str) -> Result<Option<&str>, BuildError> {
    if name.contains('\0') {
        return Err(BuildError::InvalidInput);
    }
    Ok((!name.is_empty()).then_some(name))
}

async fn advance_generation(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    expected: Option<i64>,
) -> Result<i64, BuildError> {
    // Lock the repository first, matching the repository deletion lock order.
    // An existing-generation UPDATE rechecks its predicate after waiting in
    // READ COMMITTED; initialization races are resolved by the unique index.
    let generation = sqlx::query_scalar!(
        r#"WITH repository AS MATERIALIZED (
             SELECT id FROM repositories WHERE id = $1 FOR KEY SHARE
         ), bumped AS (
             UPDATE prpa_full_state s SET generation = s.generation + 1
             FROM repository r
             WHERE s.repository_id = r.id AND s.arch = $2
               AND $3::bigint > 0 AND s.generation = $3
             RETURNING s.generation
         ), initialized AS (
             INSERT INTO prpa_full_state (repository_id, arch, generation)
             SELECT id, $2, 1 FROM repository WHERE $3 IS NULL OR $3 = 0
             ON CONFLICT (repository_id, arch)
             DO UPDATE SET generation = prpa_full_state.generation + 1 WHERE $3 IS NULL
             RETURNING generation
         )
         SELECT COALESCE((SELECT generation FROM bumped),
                         (SELECT generation FROM initialized)) AS "next_generation?"
         FROM repository"#,
        target.repository_id,
        target.arch.as_str(),
        expected,
    )
    .fetch_optional(&mut **tx)
    .await
    .map_err(mutation_error)?;
    generation
        .ok_or(BuildError::InvalidInput)?
        .ok_or(BuildError::Conflict)
}

fn validate_unique_filename<'a>(
    filename: &'a FileName,
    seen: &mut HashSet<&'a str>,
) -> Result<(), BuildError> {
    let name = filename.as_str();
    if name.len() > 255 || name.contains(['\\', '\x7f']) || !seen.insert(name) {
        return Err(BuildError::InvalidInput);
    }
    Ok(())
}

fn mutation_error(error: sqlx::Error) -> BuildError {
    match constraint(&error) {
        Some("binary_full_entries_binary_fkey") => BuildError::Conflict,
        Some("prpa_full_state_arch_fkey" | "binaries_name_check" | "binaries_origin_check") => {
            BuildError::InvalidInput
        }
        _ => BuildError::Database(error),
    }
}

struct BinaryBatch<'a> {
    filenames: Vec<&'a str>,
    sha256s: Vec<&'a str>,
    sizes: Vec<i64>,
    mtimes: Vec<OffsetDateTime>,
    job_ids: Vec<Option<i64>>,
    attempts: Vec<Option<i32>>,
    names: Vec<Option<&'a str>>,
    epochs: Vec<Option<i64>>,
    versions: Vec<Option<&'a str>>,
    releases: Vec<Option<&'a str>>,
    arches: Vec<Option<&'a str>>,
    hdrmd5s: Vec<Option<&'a str>>,
    deps: Vec<Option<Value>>,
}

impl<'a> BinaryBatch<'a> {
    fn new(producer: &Producer, files: &'a [BinaryFile]) -> Result<Self, BuildError> {
        let n = files.len();
        let mut seen = HashSet::with_capacity(n);
        let mut batch = Self {
            filenames: Vec::with_capacity(n),
            sha256s: Vec::with_capacity(n),
            sizes: Vec::with_capacity(n),
            mtimes: Vec::with_capacity(n),
            job_ids: Vec::with_capacity(n),
            attempts: Vec::with_capacity(n),
            names: Vec::with_capacity(n),
            epochs: Vec::with_capacity(n),
            versions: Vec::with_capacity(n),
            releases: Vec::with_capacity(n),
            arches: Vec::with_capacity(n),
            hdrmd5s: Vec::with_capacity(n),
            deps: Vec::with_capacity(n),
        };
        for file in files {
            validate_unique_filename(&file.filename, &mut seen)?;
            let (job_id, attempt) = match (producer, file.origin) {
                (Producer::Package(_), BinaryOrigin::Job { id, attempt })
                    if id.get() > 0 && attempt.get() > 0 =>
                {
                    let attempt =
                        i32::try_from(attempt.get()).map_err(|_| BuildError::InvalidInput)?;
                    (Some(id.get()), Some(attempt))
                }
                (Producer::Volatile, BinaryOrigin::Upload) => (None, None),
                _ => return Err(BuildError::InvalidInput),
            };
            batch.filenames.push(file.filename.as_str());
            batch.sha256s.push(file.sha256.as_str());
            batch
                .sizes
                .push(i64::try_from(file.size).map_err(|_| BuildError::InvalidInput)?);
            batch.mtimes.push(file.mtime);
            batch.job_ids.push(job_id);
            batch.attempts.push(attempt);
            let package = match &file.kind {
                BinaryKind::Package(package) => {
                    package.validate()?;
                    Some(package)
                }
                BinaryKind::Other => None,
            };
            batch.names.push(package.map(|p| p.name.as_str()));
            batch.epochs.push(package.map(|p| i64::from(p.epoch)));
            batch.versions.push(package.map(|p| p.version.as_str()));
            batch.releases.push(package.map(|p| p.release.as_str()));
            batch.arches.push(package.map(|p| p.arch.as_str()));
            batch.hdrmd5s.push(package.map(|p| p.hdrmd5.as_str()));
            batch
                .deps
                .push(package.map(|p| serde_json::to_value(&p.deps)).transpose()?);
        }
        Ok(batch)
    }
}

struct BinaryRow {
    id: i64,
    package_name: String,
    filename: String,
    kind: String,
    name: Option<String>,
    epoch: Option<i64>,
    version: Option<String>,
    release: Option<String>,
    binary_arch: Option<String>,
    hdrmd5: Option<String>,
    deps: Option<Value>,
    sha256: String,
    size: i64,
    mtime: OffsetDateTime,
    job_id: Option<i64>,
    job_attempt: Option<i32>,
    full_name: Option<String>,
}

impl TryFrom<BinaryRow> for FullBinary {
    type Error = BuildError;

    fn try_from(mut row: BinaryRow) -> Result<Self, Self::Error> {
        let name = FileName::try_from(row.full_name.take().ok_or(BuildError::InvalidInput)?)?;
        Ok(Self {
            name,
            binary: Binary::try_from(row)?,
        })
    }
}

impl TryFrom<BinaryRow> for Binary {
    type Error = BuildError;

    fn try_from(row: BinaryRow) -> Result<Self, Self::Error> {
        let package = Producer::try_from(row.package_name)?;
        let origin = BinaryOrigin::decode(&package, row.job_id, row.job_attempt)?;
        let kind = match (
            row.kind.as_str(),
            row.name,
            row.epoch,
            row.version,
            row.release,
            row.binary_arch,
            row.hdrmd5,
            row.deps,
        ) {
            (
                "package",
                Some(name),
                Some(epoch),
                Some(version),
                Some(release),
                Some(arch),
                Some(hdrmd5),
                Some(deps),
            ) => BinaryKind::Package(Box::new(BinaryPackage {
                name,
                epoch: u32::try_from(epoch).map_err(|_| BuildError::InvalidInput)?,
                version,
                release,
                arch: Arch::try_from(arch)?,
                hdrmd5: Md5::try_from(hdrmd5)?,
                deps: serde_json::from_value(deps)?,
            })),
            ("other", None, None, None, None, None, None, None) => BinaryKind::Other,
            _ => return Err(BuildError::InvalidInput),
        };
        Ok(Self {
            id: row.id,
            package,
            file: BinaryFile {
                filename: FileName::try_from(row.filename)?,
                kind,
                sha256: Sha256::try_from(row.sha256)?,
                size: u64::try_from(row.size).map_err(|_| BuildError::InvalidInput)?,
                mtime: row.mtime,
                origin,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_lookup_does_not_strip_filename_suffixes() {
        assert_eq!(
            package_lookup_name("foo.rpm").expect("valid"),
            Some("foo.rpm")
        );
        assert_eq!(package_lookup_name("").expect("empty name"), None);
        assert!(matches!(
            package_lookup_name("foo\0.rpm"),
            Err(BuildError::InvalidInput)
        ));
    }

    #[test]
    fn inconsistent_stored_origins_are_not_exposed_as_uploads_or_jobs() {
        let package = "pkg".parse::<Producer>().expect("valid package");
        for (producer, id, attempt) in [
            (&package, None, None),
            (&package, Some(1), None),
            (&package, None, Some(1)),
            (&package, Some(0), Some(1)),
            (&package, Some(1), Some(-1)),
            (&Producer::Volatile, Some(1), Some(1)),
            (&Producer::Volatile, Some(1), None),
            (&Producer::Volatile, None, Some(1)),
        ] {
            assert!(matches!(
                BinaryOrigin::decode(producer, id, attempt),
                Err(BuildError::InvalidInput)
            ));
        }
    }
}
