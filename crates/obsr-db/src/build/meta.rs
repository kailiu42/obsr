//! Package build metadata written in the result import transaction.

use std::future::Future;

use obsr_model::types::{Attempt, JobId, Md5, MultibuildName, SrcMd5};
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::{BuildError, Target};
use crate::error::constraint;

/// Largest build metadata payload stored inline, in bytes.
pub const INLINE_META_LIMIT: usize = 65_536;

/// Where the complete metadata text is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildMetaContents {
    /// Metadata text up to and including [`INLINE_META_LIMIT`] bytes.
    Inline(String),
    /// Metadata exceeding the inline limit, already stored on the repository volume.
    OnVolume {
        /// Size of the external file in bytes.
        size: u64,
    },
}

/// Build metadata for one package or multibuild flavor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildMeta {
    /// Source checksum from the first metadata line.
    pub srcmd5: SrcMd5,
    /// MD5 checksum of the complete metadata, including when stored externally.
    pub meta_md5: Md5,
    /// Whether the importer produced fake metadata.
    pub is_fake: bool,
    /// Text or reference to the volume-backed metadata size.
    pub contents: BuildMetaContents,
    /// Build job that produced the metadata.
    pub job_id: JobId,
    /// Attempt that produced the metadata.
    pub job_attempt: Attempt,
    /// Number of consecutive failures recorded during import.
    pub consecutive_failures: u32,
}

/// Build metadata with its last import time, used to age fake metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoredBuildMeta {
    /// Last imported metadata.
    pub metadata: BuildMeta,
    /// Database time at which this metadata was written.
    pub updated_at: OffsetDateTime,
}

/// Stores package build metadata alongside the result import.
pub trait BuildMetaRepository: Sync {
    /// Reads the last imported metadata for a package or flavor.
    ///
    /// # Errors
    ///
    /// Returns an error if the data cannot be read or decoded.
    fn get(
        &self,
        conn: &mut PgConnection,
        target: &Target,
        package: &MultibuildName,
    ) -> impl Future<Output = Result<Option<StoredBuildMeta>, BuildError>> + Send;

    /// Replaces the package metadata in the caller's result import transaction.
    ///
    /// The caller must use the same transaction as the job's `finished → done`
    /// transition and write volume-backed contents before storing their reference.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::InvalidInput`] for an invalid size, placement or
    /// job provenance, or a database error if storage fails.
    fn put(
        &self,
        tx: &mut PgTransaction<'_>,
        target: &Target,
        package: &MultibuildName,
        metadata: &BuildMeta,
    ) -> impl Future<Output = Result<(), BuildError>> + Send;
}

/// PostgreSQL build metadata repository.
#[derive(Debug, Default, Clone, Copy)]
pub struct PgBuildMeta;

impl BuildMetaRepository for PgBuildMeta {
    async fn get(
        &self,
        conn: &mut PgConnection,
        target: &Target,
        package: &MultibuildName,
    ) -> Result<Option<StoredBuildMeta>, BuildError> {
        let row = sqlx::query!(
            "SELECT srcmd5, meta_md5, is_fake, meta, meta_size, job_id, job_attempt,
                    consecutive_failures, updated_at
             FROM build_meta WHERE repository_id = $1 AND arch = $2 AND package_name = $3",
            target.repository_id,
            target.arch.as_str(),
            package.as_str(),
        )
        .fetch_optional(conn)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let contents = match row.meta {
            Some(text) => BuildMetaContents::Inline(text),
            None => BuildMetaContents::OnVolume {
                size: u64::try_from(row.meta_size).map_err(|_| BuildError::InvalidInput)?,
            },
        };
        Ok(Some(StoredBuildMeta {
            metadata: BuildMeta {
                srcmd5: row
                    .srcmd5
                    .try_into()
                    .map_err(|_| BuildError::InvalidInput)?,
                meta_md5: row
                    .meta_md5
                    .try_into()
                    .map_err(|_| BuildError::InvalidInput)?,
                is_fake: row.is_fake,
                contents,
                job_id: JobId::new(row.job_id),
                job_attempt: Attempt::new(
                    u32::try_from(row.job_attempt).map_err(|_| BuildError::InvalidInput)?,
                ),
                consecutive_failures: u32::try_from(row.consecutive_failures)
                    .map_err(|_| BuildError::InvalidInput)?,
            },
            updated_at: row.updated_at,
        }))
    }

    async fn put(
        &self,
        tx: &mut PgTransaction<'_>,
        target: &Target,
        package: &MultibuildName,
        metadata: &BuildMeta,
    ) -> Result<(), BuildError> {
        let (meta, size) = match &metadata.contents {
            BuildMetaContents::Inline(text) => (Some(text.as_str()), i64::try_from(text.len())),
            BuildMetaContents::OnVolume { size } => (None, i64::try_from(*size)),
        };
        let size = size.map_err(|_| BuildError::InvalidInput)?;
        let attempt =
            i32::try_from(metadata.job_attempt.get()).map_err(|_| BuildError::InvalidInput)?;
        let failures =
            i32::try_from(metadata.consecutive_failures).map_err(|_| BuildError::InvalidInput)?;

        sqlx::query!(
            "INSERT INTO build_meta
                 (repository_id, arch, package_name, srcmd5, meta_md5, is_fake, meta_size,
                  meta, job_id, job_attempt, consecutive_failures)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             ON CONFLICT (repository_id, arch, package_name) DO UPDATE
             SET srcmd5 = EXCLUDED.srcmd5, meta_md5 = EXCLUDED.meta_md5, is_fake = EXCLUDED.is_fake,
                 meta_size = EXCLUDED.meta_size, meta = EXCLUDED.meta, job_id = EXCLUDED.job_id,
                 job_attempt = EXCLUDED.job_attempt,
                 consecutive_failures = EXCLUDED.consecutive_failures,
                 updated_at = clock_timestamp()",
            target.repository_id,
            target.arch.as_str(),
            package.as_str(),
            metadata.srcmd5.as_str(),
            metadata.meta_md5.as_str(),
            metadata.is_fake,
            size,
            meta,
            metadata.job_id.get(),
            attempt,
            failures,
        )
        .execute(&mut **tx)
        .await
        .map_err(|error| match constraint(&error) {
            Some(
                "build_meta_contents_check"
                | "build_meta_job_id_check"
                | "build_meta_job_attempt_check",
            ) => BuildError::InvalidInput,
            _ => error.into(),
        })?;
        Ok(())
    }
}
