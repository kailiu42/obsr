//! Visibility-scoped search and versioned source and publication facts.

pub mod backfill;
pub mod owner;
mod predicate;
pub mod projection;
pub mod query;
mod visibility;

use sqlx::{Connection, PgConnection, PgTransaction};

async fn read_snapshot(conn: &mut PgConnection) -> Result<PgTransaction<'_>, sqlx::Error> {
    let mut tx = conn.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL statement_timeout = '5s'")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}
