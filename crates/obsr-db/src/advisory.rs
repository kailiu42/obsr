//! PostgreSQL advisory locks for election and resource-level mutual exclusion.
//!
//! Keep namespaces fixed and free of colons; names may contain colons. Collisions
//! between derived keys serialize unrelated resources without weakening exclusion.

use sqlx::postgres::PgAdvisoryLock;
use sqlx::{Either, PgConnection, PgTransaction};

use crate::pool::Db;

/// An exclusive advisory lock held until its dedicated PostgreSQL session closes.
///
/// The connection is never returned to a pool. Session locks require a direct
/// PostgreSQL connection, not a transaction-mode pooler.
#[derive(Debug)]
#[must_use = "dropping the guard closes the session and releases the lock"]
pub struct SessionLock {
    connection: PgConnection,
}

impl SessionLock {
    pub(crate) fn connection(&mut self) -> &mut PgConnection {
        &mut self.connection
    }
}

/// Acquires an exclusive advisory lock until the transaction ends.
///
/// # Errors
///
/// Returns the database error if waiting for or acquiring the lock fails.
pub async fn xact_lock(
    tx: &mut PgTransaction<'_>,
    namespace: &str,
    name: &str,
) -> Result<(), sqlx::Error> {
    let key = lock_key(namespace, name);
    sqlx::query!("SELECT pg_advisory_xact_lock($1)", key)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Attempts an exclusive transaction lock without waiting on a competing writer.
///
/// # Errors
///
/// Returns the database error if PostgreSQL cannot check the lock.
pub(crate) async fn try_xact_lock(
    tx: &mut PgTransaction<'_>,
    namespace: &str,
    name: &str,
) -> Result<bool, sqlx::Error> {
    let key = lock_key(namespace, name);
    sqlx::query_scalar!(
        r#"SELECT pg_try_advisory_xact_lock($1) AS "acquired!""#,
        key
    )
    .fetch_one(&mut **tx)
    .await
}

/// Waits for an exclusive advisory lock on a dedicated PostgreSQL session.
///
/// # Errors
///
/// Returns the database error if connecting or acquiring the lock fails.
pub async fn session_lock(
    db: &Db,
    namespace: &str,
    name: &str,
) -> Result<SessionLock, sqlx::Error> {
    let connection = lock_connection(db).await?;
    let guard = advisory_lock(namespace, name).acquire(connection).await?;
    // Closing an owned, unpooled connection releases the lock without an unlock query.
    Ok(SessionLock {
        connection: guard.leak(),
    })
}

/// Attempts an exclusive session lock without waiting for a conflicting lock.
///
/// Returns `None` for contention, closing the unused session.
///
/// # Errors
///
/// Returns the database error if connecting or trying to acquire the lock fails.
pub async fn try_session_lock(
    db: &Db,
    namespace: &str,
    name: &str,
) -> Result<Option<SessionLock>, sqlx::Error> {
    let connection = lock_connection(db).await?;
    let result = advisory_lock(namespace, name)
        .try_acquire(connection)
        .await?;
    Ok(match result {
        Either::Left(guard) => Some(SessionLock {
            connection: guard.leak(),
        }),
        Either::Right(_) => None,
    })
}

fn advisory_lock(namespace: &str, name: &str) -> PgAdvisoryLock {
    PgAdvisoryLock::new(format!("obsr:{namespace}:{name}"))
}

pub(crate) fn lock_key(namespace: &str, name: &str) -> i64 {
    advisory_lock(namespace, name)
        .key()
        .as_bigint()
        .expect("PgAdvisoryLock::new derives a bigint key")
}

async fn lock_connection(db: &Db) -> Result<PgConnection, sqlx::Error> {
    let mut connection = db.connect_direct().await?;
    // PostgreSQL otherwise need not notice a dropped client socket while a lock
    // or epoch update is waiting for another transaction.
    sqlx::query!("SET client_connection_check_interval = '1s'")
        .execute(&mut connection)
        .await?;
    Ok(connection)
}
