#![cfg(feature = "testing")]

use obsr_db::migrate::{self, SchemaError};
use obsr_db::pool::{Db, DbOptions};
use obsr_db::testing::TestDb;

#[tokio::test]
async fn pooled_and_dedicated_sessions_share_the_operator_policy() {
    let fixture = TestDb::empty().await;
    let db = Db::connect(
        &DbOptions::new(fixture.url())
            .application_name("obsr-test-session-policy")
            .statement_timeout(std::time::Duration::from_secs(2)),
    )
    .await
    .expect("connect with custom session policy");
    let mut pooled = db.pool().acquire().await.expect("acquire pooled session");
    let mut direct = db
        .connect_direct()
        .await
        .expect("connect dedicated session");
    for connection in [&mut *pooled, &mut direct] {
        let actual: (String, String, String, String) = sqlx::query_as(
            "SELECT current_setting('TimeZone'), current_setting('statement_timeout'),
                    current_setting('idle_in_transaction_session_timeout'),
                    current_setting('application_name')",
        )
        .fetch_one(connection)
        .await
        .expect("read session policy");
        assert_eq!(
            (&*actual.0, &*actual.1, &*actual.2, &*actual.3),
            ("UTC", "2s", "1min", "obsr-test-session-policy")
        );
    }
    drop((pooled, direct));
    db.pool().close().await;
    fixture.close().await;
}

#[tokio::test]
async fn schema_checks_do_not_migrate_and_allow_newer_versions() {
    let fixture = TestDb::empty().await;
    let db = fixture.db();
    assert!(
        matches!(db.check_schema().await, Err(SchemaError::SchemaBehind(versions)) if !versions.is_empty())
    );
    let still_empty: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NULL")
        .fetch_one(db.pool())
        .await
        .expect("read migration table state");
    assert!(still_empty, "status must not create a migration table");

    let (one, two) = tokio::join!(migrate::run(db), migrate::run(db));
    let mut reports = [
        one.expect("first concurrent migration report"),
        two.expect("second concurrent migration report"),
    ];
    reports.sort_by_key(|report| report.newly_applied.len());
    let [repeat, first] = reports;
    assert!(first.previously_applied.is_empty() && !first.newly_applied.is_empty());
    assert_eq!(repeat.previously_applied, first.newly_applied);
    assert!(repeat.newly_applied.is_empty());

    sqlx::query("INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) VALUES (9223372036854775807, 'future release', true, '', 0)")
        .execute(db.pool())
        .await
        .expect("simulate a migration from a newer release");
    db.check_schema()
        .await
        .expect("expand/contract readiness permits newer versions");
    assert!(matches!(
        migrate::run(db).await,
        Err(SchemaError::Migration(
            sqlx::migrate::MigrateError::VersionMissing(i64::MAX)
        ))
    ));
    fixture.close().await;
}
