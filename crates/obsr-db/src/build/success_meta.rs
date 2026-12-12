//! The last successful build metadata for each package and target.

use std::{collections::BTreeMap, future::Future};

use futures_util::TryStreamExt as _;
use obsr_model::types::{Attempt, JobId, Md5, MultibuildName, SrcMd5};
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::meta::{BuildMetaContents, meta_md5};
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
