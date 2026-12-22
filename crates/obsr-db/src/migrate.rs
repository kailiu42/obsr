//! Forward-only migrations, managed independently of serving processes.
//!
//! Name migrations `YYYYMMDDHHMMSS_module_description.sql`. Never change an
//! applied migration: use expand/contract for changes across rolling updates.
//! The migration session has no statement timeout. Use `SET LOCAL lock_timeout`
//! before transactional DDL to limit lock waits. Put
//! `CREATE INDEX CONCURRENTLY` in a separate `-- no-transaction` migration
//! containing only the index statement.

use std::time::Duration;

use sqlx::PgConnection;
use sqlx::migrate::{Migrate, MigrateError, Migrator};

use crate::pool::Db;

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// Migration versions observed in a database.
#[derive(Debug)]
#[non_exhaustive]
pub struct Status {
    /// Versions already applied, including any from a newer release.
    pub applied: Vec<i64>,
    /// Migration versions known to this binary but not applied.
    pub pending: Vec<i64>,
}

/// Versions observed while holding the migration lock.
#[derive(Debug)]
#[non_exhaustive]
pub struct Report {
    /// Versions already applied when this invocation acquired the lock.
    pub previously_applied: Vec<i64>,
    /// Versions installed by this invocation.
    pub newly_applied: Vec<i64>,
}

/// Observed state does not satisfy the schema contract.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SchemaError {
    /// An application must wait for these migrations before serving.
    #[error("database schema is behind; pending migrations: {0:?}")]
    SchemaBehind(Vec<i64>),
    /// A migration is dirty, inconsistent with this release, or failed.
    #[error(transparent)]
    Migration(#[from] MigrateError),
    /// The schema status could not be read.
    #[error(transparent)]
    Sql(#[from] sqlx::Error),
}

impl Db {
    /// Confirms that all migrations needed by this release are present.
    ///
    /// # Errors
    ///
    /// Fails for missing, dirty, or modified known migrations. Newer
    /// migrations may be present because schema changes use expand/contract.
    pub async fn check_schema(&self) -> Result<(), SchemaError> {
        let state = status(self).await?;
        if !state.pending.is_empty() {
            return Err(SchemaError::SchemaBehind(state.pending));
        }
        Ok(())
    }
}

/// Reads migration status without creating any schema objects.
///
/// # Errors
///
/// Returns a query or migration validation error.
pub async fn status(db: &Db) -> Result<Status, SchemaError> {
    let mut connection = db.pool().acquire().await?;
    status_on(&mut connection).await
}

/// Applies pending migrations and precreates outbox, job history, and telemetry partitions.
///
/// Run migrations through this API, not a concurrent SQLx CLI migration.
///
/// # Errors
///
/// Fails if another release already applied an unknown migration, a known
/// migration changed, or PostgreSQL cannot apply the migration or DDL.
pub async fn run(db: &Db) -> Result<Report, SchemaError> {
    // SQLx's migration advisory lock is session-scoped. Never let a failed or
    // cancelled migration return a potentially locked connection to the pool.
    let mut connection = migration_session(db).await?;
    lock_migrations(&mut connection).await?;
    let state = status_on(&mut connection).await?;
    // SQLx re-acquires this lock on the same session and releases its own hold.
    MIGRATOR.run(&mut connection).await?;
    crate::events::maintain_partitions(db.pool()).await?;
    crate::build::history::maintain_partitions(db.pool(), None).await?;
    sqlx::query("SELECT build_resource_telemetry_maintain_partitions(NULL)")
        .execute(db.pool())
        .await?;
    connection.unlock().await?;
    Ok(Report {
        previously_applied: state.applied,
        newly_applied: state.pending,
    })
}

async fn lock_migrations(connection: &mut PgConnection) -> Result<(), sqlx::Error> {
    // A blocking pg_advisory_lock SELECT holds an MVCC snapshot while waiting,
    // deadlocking with CREATE INDEX CONCURRENTLY in the lock holder's session.
    // Match SQLx's key but give up each unsuccessful snapshot before waiting.
    let database = sqlx::query_scalar!(r#"SELECT current_database() AS "name!""#)
        .fetch_one(&mut *connection)
        .await?;
    let key = sqlx_lock_key(&database);
    while !sqlx::query_scalar!(r#"SELECT pg_try_advisory_lock($1) AS "locked!""#, key)
        .fetch_one(&mut *connection)
        .await?
    {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(())
}

fn sqlx_lock_key(database: &str) -> i64 {
    // SQLx PostgreSQL generate_lock_id: CRC-32/ISO-HDLC times its lock namespace.
    let mut crc = u32::MAX;
    for byte in database.bytes() {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    0x3d32_ad9e * i64::from(!crc)
}

async fn migration_session(db: &Db) -> Result<PgConnection, sqlx::Error> {
    let mut connection = db.connect_direct().await?;
    sqlx::query_scalar!("SELECT set_config('statement_timeout', '0', false)")
        .fetch_one(&mut connection)
        .await?;
    Ok(connection)
}

async fn status_on(connection: &mut PgConnection) -> Result<Status, SchemaError> {
    let exists =
        sqlx::query_scalar!(r#"SELECT to_regclass('_sqlx_migrations') IS NOT NULL AS "exists!""#)
            .fetch_one(&mut *connection)
            .await?;
    let versions = if exists {
        sqlx::query!("SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version")
            .fetch_all(connection)
            .await?
    } else {
        Vec::new()
    };
    let mut applied = Vec::with_capacity(versions.len());
    for version in versions {
        if !version.success {
            return Err(MigrateError::Dirty(version.version).into());
        }
        if let Some(known) = MIGRATOR
            .iter()
            .find(|known| known.version == version.version)
            && known.checksum.as_ref() != version.checksum
        {
            return Err(MigrateError::VersionMismatch(version.version).into());
        }
        applied.push(version.version);
    }
    let pending = MIGRATOR
        .iter()
        .map(|migration| migration.version)
        .filter(|version| applied.binary_search(version).is_err())
        .collect();
    Ok(Status { applied, pending })
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "testing")]
    #[tokio::test]
    async fn migration_session_disables_statement_timeout() {
        use super::migration_session;
        use crate::pool::{Db, DbOptions};
        use crate::testing::TestDb;
        use std::time::Duration;

        let fixture = TestDb::empty().await;
        let db =
            Db::connect(&DbOptions::new(fixture.url()).statement_timeout(Duration::from_secs(2)))
                .await
                .expect("connect with a statement timeout");
        let mut migration = migration_session(&db)
            .await
            .expect("open migration session");
        let timeout: String = sqlx::query_scalar("SHOW statement_timeout")
            .fetch_one(&mut migration)
            .await
            .expect("read migration timeout");
        assert_eq!(timeout, "0");
        let timeout: String = sqlx::query_scalar("SHOW statement_timeout")
            .fetch_one(db.pool())
            .await
            .expect("read pool timeout");
        assert_eq!(timeout, "2s");

        drop(migration);
        db.pool().close().await;
        fixture.close().await;
    }

    #[test]
    fn migration_files_are_forward_only() -> std::io::Result<()> {
        let mut versions = std::collections::HashSet::new();
        let entries = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/migrations"))?;
        for entry in entries {
            let name = entry?.file_name();
            let name = name.to_string_lossy();
            match name
                .strip_suffix(".sql")
                .and_then(|stem| stem.split_once('_'))
            {
                Some((version, description)) => {
                    assert!(version.len() == 14 && version.bytes().all(|c| c.is_ascii_digit()));
                    assert!(
                        versions.insert(version.to_owned()),
                        "duplicate migration version {version}: {name}"
                    );
                    assert!(
                        description.split('_').count() >= 2
                            && description.split('_').all(|word| {
                                !word.is_empty()
                                    && word
                                        .bytes()
                                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                            }),
                        "invalid migration filename: {name}"
                    );
                }
                None => panic!("invalid migration filename: {name}"),
            }
        }
        Ok(())
    }
}
