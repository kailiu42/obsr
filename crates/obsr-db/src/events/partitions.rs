use sqlx::PgPool;

use super::READ_COMMITTED;

/// Precreate UTC monthly partitions, repair DEFAULT, and purge eligible expired months.
///
/// Call after applying migrations. Nonempty partitions are retained until all
/// registered consumer groups have advanced past their events.
///
/// An idle pass records completion without taking an exclusive table lock. If
/// work is found, maintenance takes an `ACCESS EXCLUSIVE` lock on the event
/// table and its partitions and rechecks before making changes.
///
/// # Errors
///
/// Returns a database error if maintenance fails, including if a lock times out.
pub async fn maintain_partitions(pool: &PgPool) -> Result<(), sqlx::Error> {
    maintain(pool, true).await?;
    Ok(())
}

pub(super) async fn maintain(pool: &PgPool, run_now: bool) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin_with(READ_COMMITTED).await?;
    let rows = sqlx::query_scalar!("SELECT events_maintain_partitions($1)", run_now)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;

    if let Some(rows) = rows {
        // Record the backlog observed before the repair, not the empty partition after it.
        metrics::gauge!("obsr_db_events_default_partition_rows").set(rows as f64);
    }
    Ok(rows.is_some())
}
