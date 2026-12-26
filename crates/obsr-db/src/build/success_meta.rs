//! The last successful build metadata for each package and target.

use std::{collections::BTreeMap, future::Future};

use futures_util::TryStreamExt as _;
use obsr_model::types::{Attempt, JobId, Md5, MultibuildName, SrcMd5};
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::meta::{BuildMetaContents, meta_md5, sql_result_version};
use super::{BuildError, Target};
use crate::error::constraint;

/// Build metadata from a successful build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuccessMeta {
    /// Source checksum from the first metadata line.
    pub srcmd5: SrcMd5,
    /// Checksum of the metadata as defined by [`meta_md5`], even when stored externally.
    pub meta_md5: Md5,
    /// Text or reference to the volume-backed metadata size.
    pub contents: BuildMetaContents,
    /// Build job that produced the metadata.
    pub job_id: JobId,
    /// Attempt that produced the metadata.
    pub job_attempt: Attempt,
}

/// Successful build metadata with its last write time.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoredSuccessMeta {
    /// Metadata from the last successful build.
    pub metadata: SuccessMeta,
    /// Database time at which this metadata was written.
    pub updated_at: OffsetDateTime,
}

/// Stores the last successful metadata independently of later failed builds.
pub trait SuccessMetaRepository: Sync {
    /// Replaces the last successful metadata for the package in the caller's transaction.
    ///
    /// The caller must write volume-backed contents before storing their reference.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::InvalidInput`] for an incorrect inline checksum, invalid size,
    /// placement or job provenance, or a database error if storage fails.
    fn put(
        &self,
        tx: &mut PgTransaction<'_>,
        target: &Target,
        package: &MultibuildName,
        metadata: &SuccessMeta,
    ) -> impl Future<Output = Result<(), BuildError>> + Send;

    /// Reads the last successful metadata for the requested packages, omitting missing entries.
    ///
    /// # Errors
    ///
    /// Returns an error if the data cannot be read or decoded.
    fn get_many(
        &self,
        conn: &mut PgConnection,
        target: &Target,
        packages: &[MultibuildName],
    ) -> impl Future<Output = Result<BTreeMap<MultibuildName, StoredSuccessMeta>, BuildError>> + Send;

    /// Removes the requested successful metadata, returning the number of entries removed.
    ///
    /// # Errors
    ///
    /// Returns a database error if the delete fails.
    fn delete_many(
        &self,
        tx: &mut PgTransaction<'_>,
        target: &Target,
        packages: &[MultibuildName],
    ) -> impl Future<Output = Result<u64, BuildError>> + Send;
}

/// PostgreSQL successful build metadata repository.
#[derive(Debug, Default, Clone, Copy)]
pub struct PgSuccessMeta;

/// Expected metadata identities for a package's entire result.
pub struct PackageResultGuard<'a> {
    /// Package or multibuild flavor.
    pub name: &'a MultibuildName,
    /// Last metadata identity; `None` requires absence.
    pub last: Option<(JobId, Attempt)>,
    /// Successful metadata identity; `None` requires absence.
    pub success: Option<(JobId, Attempt)>,
}

/// Selects packages whose metadata and binary provenance still match the given result versions.
///
/// The caller must hold the repository writer lock. Transfers can replace binaries without
/// updating metadata, so every existing binary must also belong to the expected successful build.
///
/// # Errors
///
/// Returns a database error if the guards cannot be evaluated.
pub async fn matching_results<'a>(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    guards: impl ExactSizeIterator<Item = PackageResultGuard<'a>>,
) -> Result<Vec<MultibuildName>, BuildError> {
    let count = guards.len();
    let mut names = Vec::with_capacity(count);
    let mut last_jobs = Vec::with_capacity(count);
    let mut last_attempts = Vec::with_capacity(count);
    let mut success_jobs = Vec::with_capacity(count);
    let mut success_attempts = Vec::with_capacity(count);
    for guard in guards {
        names.push(guard.name.as_str());
        let (job, attempt) = sql_result_version(guard.last);
        last_jobs.push(job);
        last_attempts.push(attempt);
        let (job, attempt) = sql_result_version(guard.success);
        success_jobs.push(job);
        success_attempts.push(attempt);
    }
    let matched = sqlx::query_scalar!(
        r#"SELECT g.package_name AS "package_name!"
           FROM UNNEST($3::text[], $4::bigint[], $5::bigint[], $6::bigint[], $7::bigint[])
             AS g(package_name, last_job, last_attempt, success_job, success_attempt)
           LEFT JOIN build_meta m
             ON m.repository_id = $1 AND m.arch = $2 AND m.package_name = g.package_name
           LEFT JOIN build_success_meta s
             ON s.repository_id = $1 AND s.arch = $2 AND s.package_name = g.package_name
           WHERE (m.job_id, m.job_attempt) IS NOT DISTINCT FROM (g.last_job, g.last_attempt)
             AND (s.job_id, s.job_attempt) IS NOT DISTINCT FROM (g.success_job, g.success_attempt)
             AND NOT EXISTS (
                 SELECT FROM binaries b
                 WHERE b.repository_id = $1 AND b.arch = $2 AND b.package_name = g.package_name
                   AND (b.job_id, b.job_attempt) IS DISTINCT FROM (g.success_job, g.success_attempt)
             )
           ORDER BY g.package_name"#,
        target.repository_id,
        target.arch.as_str(),
        &names as _,
        &last_jobs as _,
        &last_attempts as _,
        &success_jobs as _,
        &success_attempts as _,
    )
    .fetch_all(&mut **tx)
    .await?;
    matched
        .into_iter()
        .map(|name| name.try_into().map_err(BuildError::from))
        .collect()
}

impl SuccessMetaRepository for PgSuccessMeta {
    async fn put(
        &self,
        tx: &mut PgTransaction<'_>,
        target: &Target,
        package: &MultibuildName,
        metadata: &SuccessMeta,
    ) -> Result<(), BuildError> {
        let (meta, size) = metadata.contents.to_storage()?;
        if let Some(text) = meta
            && meta_md5(text) != metadata.meta_md5
        {
            return Err(BuildError::InvalidInput);
        }
        let attempt =
            i32::try_from(metadata.job_attempt.get()).map_err(|_| BuildError::InvalidInput)?;

        sqlx::query!(
            "INSERT INTO build_success_meta
                 (repository_id, arch, package_name, srcmd5, meta_md5, meta_size, meta, job_id,
                  job_attempt)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT (repository_id, arch, package_name) DO UPDATE
             SET srcmd5 = EXCLUDED.srcmd5, meta_md5 = EXCLUDED.meta_md5,
                 meta_size = EXCLUDED.meta_size, meta = EXCLUDED.meta, job_id = EXCLUDED.job_id,
                 job_attempt = EXCLUDED.job_attempt, updated_at = clock_timestamp()",
            target.repository_id,
            target.arch.as_str(),
            package.as_str(),
            metadata.srcmd5.as_str(),
            metadata.meta_md5.as_str(),
            size,
            meta,
            metadata.job_id.get(),
            attempt,
        )
        .execute(&mut **tx)
        .await
        .map_err(|error| match constraint(&error) {
            Some(
                "build_success_meta_contents_check"
                | "build_success_meta_job_id_check"
                | "build_success_meta_job_attempt_check",
            ) => BuildError::InvalidInput,
            _ => error.into(),
        })?;
        Ok(())
    }

    async fn get_many(
        &self,
        conn: &mut PgConnection,
        target: &Target,
        packages: &[MultibuildName],
    ) -> Result<BTreeMap<MultibuildName, StoredSuccessMeta>, BuildError> {
        if packages.is_empty() {
            return Ok(BTreeMap::new());
        }
        let names: Vec<_> = packages.iter().map(MultibuildName::as_str).collect();
        let mut rows = sqlx::query!(
            "SELECT package_name, srcmd5, meta_md5, meta, meta_size, job_id, job_attempt, updated_at
             FROM build_success_meta
             WHERE repository_id = $1 AND arch = $2 AND package_name = ANY($3::text[])",
            target.repository_id,
            target.arch.as_str(),
            &names as _,
        )
        .fetch(conn);
        let mut metadata = BTreeMap::new();
        while let Some(row) = rows.try_next().await? {
            metadata.insert(
                row.package_name.try_into()?,
                StoredSuccessMeta {
                    metadata: SuccessMeta {
                        srcmd5: row
                            .srcmd5
                            .try_into()
                            .map_err(|_| BuildError::InvalidInput)?,
                        meta_md5: row
                            .meta_md5
                            .try_into()
                            .map_err(|_| BuildError::InvalidInput)?,
                        contents: BuildMetaContents::from_storage(row.meta, row.meta_size)?,
                        job_id: JobId::new(row.job_id),
                        job_attempt: Attempt::new(
                            u32::try_from(row.job_attempt).map_err(|_| BuildError::InvalidInput)?,
                        ),
                    },
                    updated_at: row.updated_at,
                },
            );
        }
        Ok(metadata)
    }

    async fn delete_many(
        &self,
        tx: &mut PgTransaction<'_>,
        target: &Target,
        packages: &[MultibuildName],
    ) -> Result<u64, BuildError> {
        if packages.is_empty() {
            return Ok(0);
        }
        let names: Vec<_> = packages.iter().map(MultibuildName::as_str).collect();
        let result = sqlx::query!(
            "DELETE FROM build_success_meta
             WHERE repository_id = $1 AND arch = $2 AND package_name = ANY($3::text[])",
            target.repository_id,
            target.arch.as_str(),
            &names as _,
        )
        .execute(&mut **tx)
        .await?;
        Ok(result.rows_affected())
    }
}
