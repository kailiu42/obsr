//! Reads of committed Yocto import artifact metadata.

use futures_util::TryStreamExt as _;
use obsr_model::types::{MultibuildName, Sha256};
use sqlx::PgConnection;

use crate::build::BuildError;
use crate::build::jobs::JobAttempt;

/// Verified artifact metadata attributed to a unit in an imported attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct YoctoArtifact {
    /// Relative path in the imported output.
    pub path: String,
    /// SHA-256 digest of the artifact contents.
    pub sha256: Sha256,
    /// Size in bytes.
    pub size: u64,
}

/// Reads the imported artifacts for one job attempt and unit, ordered by path.
///
/// Returns an empty list when there are no matching artifacts.
///
/// # Errors
///
/// Returns [`BuildError::Fenced`] for a nonpositive job ID or an out-of-range
/// attempt, or an error if PostgreSQL cannot read or decode the metadata.
pub async fn unit_artifacts(
    conn: &mut PgConnection,
    job: JobAttempt,
    unit: &MultibuildName,
) -> Result<Vec<YoctoArtifact>, BuildError> {
    let id = job.id.get();
    if id <= 0 {
        return Err(BuildError::Fenced);
    }
    let attempt = i32::try_from(job.attempt.get()).map_err(|_| BuildError::Fenced)?;
    sqlx::query_as::<_, (String, String, i64)>(
        "SELECT path, sha256, size FROM yocto_import_artifacts
         WHERE job_id = $1 AND attempt = $2 AND unit = $3 ORDER BY path",
    )
    .bind(id)
    .bind(attempt)
    .bind(unit.as_str())
    .fetch(conn)
    .map_err(BuildError::from)
    .and_then(|(path, sha256, size)| async move {
        Ok(YoctoArtifact {
            path,
            sha256: sha256.parse()?,
            size: u64::try_from(size).map_err(|_| BuildError::InvalidInput)?,
        })
    })
    .try_collect()
    .await
}
