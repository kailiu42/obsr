//! Durable domain-scoped BitBake package revision allocation.

use sqlx::{PgConnection, PgTransaction};

use crate::advisory;

/// Failure to allocate a package revision.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AllocationError {
    /// The reads after acquiring the allocation lock need a fresh statement snapshot.
    #[error("package revision allocation requires a read committed transaction")]
    RequiresReadCommitted,
    /// The version and architecture already reached the largest storable revision.
    #[error("package revision sequence exhausted")]
    Exhausted,
    /// PostgreSQL could not read or store the revision.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Returns the current revision if its checksum matches, otherwise appends the next revision.
///
/// The domain, package version and architecture identify an independent series that
/// starts at zero. Allocations never search ancestors. Returning to an older checksum
/// appends a revision rather than reusing its historical value.
///
/// # Errors
///
/// Returns [`AllocationError::RequiresReadCommitted`] if the transaction does not
/// take a fresh snapshot after waiting on the lock, [`AllocationError::Exhausted`]
/// if no further revision can be represented, or a database error.
pub async fn get_pr(
    tx: &mut PgTransaction<'_>,
    domain_id: i64,
    version: &str,
    pkgarch: &str,
    checksum: &str,
) -> Result<i64, AllocationError> {
    let read_committed: bool =
        sqlx::query_scalar("SELECT current_setting('transaction_isolation') = 'read committed'")
            .fetch_one(&mut **tx)
            .await?;
    if !read_committed {
        return Err(AllocationError::RequiresReadCommitted);
    }

    let lock = format!("{domain_id}:{}:{version}{pkgarch}", version.len());
    advisory::xact_lock(tx, "yocto-pr-series", &lock).await?;

    // Read in a separate statement so the snapshot includes the previous lock holder's commit.
    let value = match resolve_pr(tx, domain_id, version, pkgarch, checksum).await? {
        Revision::Reuse(value) => return Ok(value),
        Revision::Append(value) => value,
    };
    sqlx::query(
        "INSERT INTO yocto_pr_values (domain_id, version, pkgarch, checksum, value)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(domain_id)
    .bind(version)
    .bind(pkgarch)
    .bind(checksum)
    .bind(value)
    .execute(&mut **tx)
    .await?;
    Ok(value)
}

/// Returns the current checksum and revision of the local series, if any.
///
/// # Errors
///
/// Returns a database error when the lookup fails.
pub async fn current_pr(
    conn: &mut PgConnection,
    domain_id: i64,
    version: &str,
    pkgarch: &str,
) -> Result<Option<(String, i64)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT checksum, value FROM yocto_pr_values
         WHERE domain_id = $1 AND version = $2 AND pkgarch = $3
         ORDER BY value DESC
         LIMIT 1",
    )
    .bind(domain_id)
    .bind(version)
    .bind(pkgarch)
    .fetch_optional(conn)
    .await
}

/// Predicts the revision [`get_pr`] would return for the visible series state.
///
/// This does not acquire the allocation lock, write a row, or reserve the revision.
/// A concurrent allocation can change the result of a subsequent allocation.
///
/// # Errors
///
/// Returns [`AllocationError::Exhausted`] if a new revision is needed and cannot be
/// represented, or a database error if the lookup fails.
pub async fn predict_pr(
    conn: &mut PgConnection,
    domain_id: i64,
    version: &str,
    pkgarch: &str,
    checksum: &str,
) -> Result<i64, AllocationError> {
    match resolve_pr(conn, domain_id, version, pkgarch, checksum).await? {
        Revision::Reuse(value) | Revision::Append(value) => Ok(value),
    }
}

enum Revision {
    Reuse(i64),
    Append(i64),
}

async fn resolve_pr(
    conn: &mut PgConnection,
    domain_id: i64,
    version: &str,
    pkgarch: &str,
    checksum: &str,
) -> Result<Revision, AllocationError> {
    match current_pr(conn, domain_id, version, pkgarch).await? {
        Some((current_checksum, value)) if current_checksum == checksum => {
            Ok(Revision::Reuse(value))
        }
        Some((_, value)) => value
            .checked_add(1)
            .map(Revision::Append)
            .ok_or(AllocationError::Exhausted),
        None => Ok(Revision::Append(0)),
    }
}

/// Looks up the latest local revision assigned to a checksum without allocating.
///
/// A historical match can be returned even when the checksum is no longer current.
///
/// # Errors
///
/// Returns a database error when the lookup fails.
pub async fn test_pr(
    conn: &mut PgConnection,
    domain_id: i64,
    version: &str,
    pkgarch: &str,
    checksum: &str,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT value FROM yocto_pr_values
         WHERE domain_id = $1 AND version = $2 AND pkgarch = $3 AND checksum = $4
         ORDER BY value DESC
         LIMIT 1",
    )
    .bind(domain_id)
    .bind(version)
    .bind(pkgarch)
    .bind(checksum)
    .fetch_optional(conn)
    .await
}

/// Tests whether the local version and architecture have any allocated revisions.
///
/// # Errors
///
/// Returns a database error when the lookup fails.
pub async fn test_package(
    conn: &mut PgConnection,
    domain_id: i64,
    version: &str,
    pkgarch: &str,
) -> Result<bool, sqlx::Error> {
    Ok(max_package_pr(conn, domain_id, version, pkgarch)
        .await?
        .is_some())
}

/// Returns the largest revision of the local version and architecture, if any.
///
/// # Errors
///
/// Returns a database error when the lookup fails.
pub async fn max_package_pr(
    conn: &mut PgConnection,
    domain_id: i64,
    version: &str,
    pkgarch: &str,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT value FROM yocto_pr_values
         WHERE domain_id = $1 AND version = $2 AND pkgarch = $3
         ORDER BY value DESC
         LIMIT 1",
    )
    .bind(domain_id)
    .bind(version)
    .bind(pkgarch)
    .fetch_optional(conn)
    .await
}
