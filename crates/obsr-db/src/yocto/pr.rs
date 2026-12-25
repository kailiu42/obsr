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

/// Returns the checksum's existing revision or allocates the next one, starting at zero.
///
/// The domain, package version and architecture identify an independent series.
/// Allocations never search ancestors and remain stable across subsequent allocations.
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
    if let Some(value) = test_pr(tx, domain_id, version, pkgarch, checksum).await? {
        return Ok(value);
    }

    let value = match max_package_pr(tx, domain_id, version, pkgarch).await? {
        Some(max) => max.checked_add(1).ok_or(AllocationError::Exhausted)?,
        None => 0,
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

/// Looks up a checksum's local revision without allocating a new value.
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
         WHERE domain_id = $1 AND version = $2 AND pkgarch = $3 AND checksum = $4",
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
