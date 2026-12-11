use super::TestDb;
use crate::advisory;

/// Terminates the backend holding the named exclusive advisory lock in this test fixture.
///
/// Returns the terminated backend's PID, or `None` if no matching backend holds
/// the lock. Use a key reserved for the dedicated session under test and keep
/// the holder alive until this call: PostgreSQL does not distinguish session
/// locks from transaction locks in `pg_locks`.
///
/// # Errors
///
/// Returns a database error if the query fails, or an error if PostgreSQL does
/// not confirm that the backend exited within five seconds.
pub async fn terminate_advisory_lock_holder(
    test: &TestDb,
    namespace: &str,
    name: &str,
) -> Result<Option<i32>, sqlx::Error> {
    let key = advisory::lock_key(namespace, name);
    // PostgreSQL stores a bigint advisory key as two unsigned 32-bit halves.
    let holder = sqlx::query!(
        r#"SELECT pid AS "pid!",
                  pg_catalog.pg_terminate_backend(pid, 5000) AS "terminated!"
           FROM pg_catalog.pg_locks
           WHERE locktype = 'advisory'
             AND database = (
                 SELECT oid FROM pg_catalog.pg_database
                 WHERE datname = pg_catalog.current_database()
             )
             AND mode = 'ExclusiveLock' AND granted AND objsubid = 1
             AND ((classid::bigint << 32) | objid::bigint) = $1
             AND pid <> pg_catalog.pg_backend_pid()"#,
        key,
    )
    .fetch_optional(test.db().pool())
    .await?;
    match holder {
        None => Ok(None),
        Some(holder) if holder.terminated => Ok(Some(holder.pid)),
        Some(holder) => Err(sqlx::Error::Protocol(format!(
            "PostgreSQL did not confirm termination of advisory lock holder {}",
            holder.pid
        ))),
    }
}
