//! Storage for the administrator-managed HTTPS egress allowlist.

use futures_util::TryStreamExt;
use obsr_model::egress::EgressOrigin;
use obsr_model::types::{Login, NameError};
use sqlx::PgConnection;
use time::OffsetDateTime;

/// An allowlisted destination and its original creation metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressEntry {
    /// HTTPS destination.
    pub origin: EgressOrigin,
    /// Stable identity of the user who added the origin.
    pub created_by: i64,
    /// Login of the user who added the origin.
    pub creator: Login,
    /// Time the origin was first added.
    pub created_at: OffsetDateTime,
}

/// Errors reading or modifying the egress allowlist.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EgressError {
    /// Stored data does not represent a valid origin.
    #[error("invalid stored HTTPS egress origin")]
    InvalidOrigin,
    /// The creator has an invalid stored login.
    #[error(transparent)]
    Login(#[from] NameError),
    /// PostgreSQL could not complete the operation.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Lists allowed destinations in hostname and port order.
///
/// # Errors
///
/// Fails if the query fails or any stored origin or creator login is invalid.
pub async fn list(conn: &mut PgConnection) -> Result<Vec<EgressEntry>, EgressError> {
    sqlx::query!(
        "SELECT e.host, e.port, e.created_by, u.login, e.created_at
         FROM egress_origins e JOIN users u ON u.id = e.created_by
         ORDER BY e.host, e.port"
    )
    .fetch(conn)
    .map_err(EgressError::from)
    .and_then(|row| async move {
        let port = u16::try_from(row.port).map_err(|_| EgressError::InvalidOrigin)?;
        Ok(EgressEntry {
            origin: EgressOrigin::new(row.host, port).map_err(|_| EgressError::InvalidOrigin)?,
            created_by: row.created_by,
            creator: row.login.try_into()?,
            created_at: row.created_at,
        })
    })
    .try_collect()
    .await
}

/// Adds an origin if absent, preserving the first creator and creation time.
///
/// # Errors
///
/// Fails if the creator does not exist or the insert fails.
pub async fn add(
    conn: &mut PgConnection,
    origin: &EgressOrigin,
    created_by: i64,
) -> Result<bool, EgressError> {
    let result = sqlx::query!(
        "INSERT INTO egress_origins (host, port, created_by) VALUES ($1, $2, $3)
         ON CONFLICT (host, port) DO NOTHING",
        origin.host(),
        i32::from(origin.port()),
        created_by
    )
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Removes an origin, returning whether it was present.
///
/// # Errors
///
/// Fails if PostgreSQL cannot delete the origin.
pub async fn remove(conn: &mut PgConnection, origin: &EgressOrigin) -> Result<bool, EgressError> {
    let result = sqlx::query!(
        "DELETE FROM egress_origins WHERE host = $1 AND port = $2",
        origin.host(),
        i32::from(origin.port())
    )
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}
