//! Package build metadata written in the result import transaction.

use std::{collections::BTreeMap, future::Future};

use futures_util::TryStreamExt as _;
use md5::{Digest as _, Md5 as Md5Hasher};
use obsr_model::types::{Attempt, JobId, Md5, MultibuildName, SrcMd5};
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::{BuildError, Target};
use crate::error::constraint;

/// Largest build metadata payload stored inline, in bytes.
pub const INLINE_META_LIMIT: usize = 65_536;

/// Computes the OBS metadata checksum, omitting exactly one trailing LF if present.
///
/// This is the MD5 of the bytes produced by chomp and `join("\n", @meta)` in
/// [upstream `Package.pm`, lines 157–165](https://github.com/openSUSE/open-build-service/blob/master/src/backend/BSSched/BuildJob/Package.pm#L157-L165).
#[must_use]
pub fn meta_md5(meta: &str) -> Md5 {
    let text = meta.strip_suffix('\n').unwrap_or(meta);
    let digest = u128::from_be_bytes(Md5Hasher::digest(text.as_bytes()).into());
    format!("{digest:032x}")
        .try_into()
        .expect("MD5 hex encoding is a valid metadata checksum")
}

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

impl BuildMetaContents {
    pub(super) fn from_storage(meta: Option<String>, size: i64) -> Result<Self, BuildError> {
        match meta {
            Some(text) => Ok(Self::Inline(text)),
            None => Ok(Self::OnVolume {
                size: u64::try_from(size).map_err(|_| BuildError::InvalidInput)?,
            }),
        }
    }

    pub(super) fn to_storage(&self) -> Result<(Option<&str>, i64), BuildError> {
        let (meta, size) = match self {
            Self::Inline(text) => (Some(text.as_str()), i64::try_from(text.len())),
            Self::OnVolume { size } => (None, i64::try_from(*size)),
        };
        Ok((meta, size.map_err(|_| BuildError::InvalidInput)?))
    }
}

/// Build metadata for one package or multibuild flavor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildMeta {
    /// Source checksum from the first metadata line.
    pub srcmd5: SrcMd5,
    /// Checksum of the metadata as defined by [`meta_md5`], even when stored externally.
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

/// Imported metadata attributes needed to scan a target without loading metadata text.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BuildMetaSummary {
    /// Package or multibuild flavor.
    pub package_name: MultibuildName,
    /// Source checksum from the first metadata line.
    pub srcmd5: SrcMd5,
    /// Checksum of the metadata as defined by [`meta_md5`].
    pub meta_md5: Md5,
    /// Whether the importer produced fake metadata.
    pub is_fake: bool,
    /// Number of consecutive failures recorded during import.
    pub consecutive_failures: u32,
    /// Size of the complete metadata in bytes.
    pub meta_size: u64,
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

    /// Lists metadata summaries for the target, ordered by package name.
    ///
    /// # Errors
    ///
    /// Returns an error if the data cannot be read or decoded.
    fn list(
        &self,
        conn: &mut PgConnection,
        target: &Target,
    ) -> impl Future<Output = Result<Vec<BuildMetaSummary>, BuildError>> + Send;

    /// Reads the last imported metadata for the requested packages, omitting missing entries.
    ///
    /// # Errors
    ///
    /// Returns an error if the data cannot be read or decoded.
    fn get_many(
        &self,
        conn: &mut PgConnection,
        target: &Target,
        packages: &[MultibuildName],
    ) -> impl Future<Output = Result<BTreeMap<MultibuildName, StoredBuildMeta>, BuildError>> + Send;

    /// Removes the requested packages' metadata from the target, returning the number removed.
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

/// PostgreSQL build metadata repository.
#[derive(Debug, Default, Clone, Copy)]
pub struct PgBuildMeta;

/// Removes the expected last metadata, or confirms its expected absence.
///
/// Hold the repository writer lock while using this guard with other result state.
///
/// # Errors
///
/// Returns a database error if the metadata cannot be checked or removed.
pub async fn delete_if(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    package: &MultibuildName,
    expected: Option<(JobId, Attempt)>,
) -> Result<bool, BuildError> {
    let (job, attempt) = sql_result_version(expected);
    Ok(sqlx::query_scalar!(
        r#"WITH removed AS (
               DELETE FROM build_meta
               WHERE repository_id = $1 AND arch = $2 AND package_name = $3
                 AND job_id = $4::bigint AND job_attempt = $5::bigint
               RETURNING 1
           )
           SELECT CASE WHEN $4 IS NULL THEN NOT EXISTS (
               SELECT FROM build_meta
               WHERE repository_id = $1 AND arch = $2 AND package_name = $3
           ) ELSE EXISTS (SELECT FROM removed) END AS "matched!""#,
        target.repository_id,
        target.arch.as_str(),
        package.as_str(),
        job,
        attempt,
    )
    .fetch_one(&mut **tx)
    .await?)
}

pub(super) fn sql_result_version(version: Option<(JobId, Attempt)>) -> (Option<i64>, Option<i64>) {
    version
        .map(|(job, attempt)| (Some(job.get()), Some(i64::from(attempt.get()))))
        .unwrap_or_default()
}

struct BuildMetaRow {
    srcmd5: String,
    meta_md5: String,
    is_fake: bool,
    meta: Option<String>,
    meta_size: i64,
    job_id: i64,
    job_attempt: i32,
    consecutive_failures: i32,
    updated_at: OffsetDateTime,
}

impl TryFrom<BuildMetaRow> for StoredBuildMeta {
    type Error = BuildError;

    fn try_from(row: BuildMetaRow) -> Result<Self, Self::Error> {
        Ok(Self {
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
                contents: BuildMetaContents::from_storage(row.meta, row.meta_size)?,
                job_id: JobId::new(row.job_id),
                job_attempt: Attempt::new(
                    u32::try_from(row.job_attempt).map_err(|_| BuildError::InvalidInput)?,
                ),
                consecutive_failures: u32::try_from(row.consecutive_failures)
                    .map_err(|_| BuildError::InvalidInput)?,
            },
            updated_at: row.updated_at,
        })
    }
}

impl BuildMetaRepository for PgBuildMeta {
    async fn get(
        &self,
        conn: &mut PgConnection,
        target: &Target,
        package: &MultibuildName,
    ) -> Result<Option<StoredBuildMeta>, BuildError> {
        sqlx::query_as!(
            BuildMetaRow,
            "SELECT srcmd5, meta_md5, is_fake, meta, meta_size, job_id, job_attempt,
                    consecutive_failures, updated_at
             FROM build_meta WHERE repository_id = $1 AND arch = $2 AND package_name = $3",
            target.repository_id,
            target.arch.as_str(),
            package.as_str(),
        )
        .fetch_optional(conn)
        .await?
        .map(StoredBuildMeta::try_from)
        .transpose()
    }

    async fn put(
        &self,
        tx: &mut PgTransaction<'_>,
        target: &Target,
        package: &MultibuildName,
        metadata: &BuildMeta,
    ) -> Result<(), BuildError> {
        let (meta, size) = metadata.contents.to_storage()?;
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

    async fn list(
        &self,
        conn: &mut PgConnection,
        target: &Target,
    ) -> Result<Vec<BuildMetaSummary>, BuildError> {
        let mut rows = sqlx::query!(
            "SELECT package_name, srcmd5, meta_md5, is_fake, consecutive_failures, meta_size,
                    updated_at
             FROM build_meta WHERE repository_id = $1 AND arch = $2 ORDER BY package_name",
            target.repository_id,
            target.arch.as_str(),
        )
        .fetch(conn);
        let mut summaries = Vec::new();
        while let Some(row) = rows.try_next().await? {
            summaries.push(BuildMetaSummary {
                package_name: row.package_name.try_into()?,
                srcmd5: row
                    .srcmd5
                    .try_into()
                    .map_err(|_| BuildError::InvalidInput)?,
                meta_md5: row
                    .meta_md5
                    .try_into()
                    .map_err(|_| BuildError::InvalidInput)?,
                is_fake: row.is_fake,
                consecutive_failures: u32::try_from(row.consecutive_failures)
                    .map_err(|_| BuildError::InvalidInput)?,
                meta_size: u64::try_from(row.meta_size).map_err(|_| BuildError::InvalidInput)?,
                updated_at: row.updated_at,
            });
        }
        Ok(summaries)
    }

    async fn get_many(
        &self,
        conn: &mut PgConnection,
        target: &Target,
        packages: &[MultibuildName],
    ) -> Result<BTreeMap<MultibuildName, StoredBuildMeta>, BuildError> {
        if packages.is_empty() {
            return Ok(BTreeMap::new());
        }
        let names: Vec<_> = packages.iter().map(MultibuildName::as_str).collect();
        let mut rows = sqlx::query!(
            "SELECT package_name, srcmd5, meta_md5, is_fake, meta, meta_size, job_id, job_attempt,
                    consecutive_failures, updated_at
             FROM build_meta WHERE repository_id = $1 AND arch = $2 AND package_name = ANY($3::text[])",
            target.repository_id,
            target.arch.as_str(),
            &names as _,
        )
        .fetch(conn);
        let mut metadata = BTreeMap::new();
        while let Some(row) = rows.try_next().await? {
            let entry = BuildMetaRow {
                srcmd5: row.srcmd5,
                meta_md5: row.meta_md5,
                is_fake: row.is_fake,
                meta: row.meta,
                meta_size: row.meta_size,
                job_id: row.job_id,
                job_attempt: row.job_attempt,
                consecutive_failures: row.consecutive_failures,
                updated_at: row.updated_at,
            };
            metadata.insert(row.package_name.try_into()?, entry.try_into()?);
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
            "DELETE FROM build_meta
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

#[cfg(test)]
mod tests {
    use super::meta_md5;

    #[test]
    fn obs_meta_md5_omits_exactly_one_final_lf() {
        for (input, expected) in [
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("abc\n", "900150983cd24fb0d6963f7d28e17f72"),
            ("abc\n\n", "0bee89b07a248e27c83fc3d5951213c1"),
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("\n", "d41d8cd98f00b204e9800998ecf8427e"),
        ] {
            assert_eq!(meta_md5(input).as_str(), expected, "metadata {input:?}");
        }
    }
}
