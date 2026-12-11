#![cfg(feature = "testing")]

use std::time::Duration;

use obsr_db::migrate::{self, SchemaError};
use obsr_db::pool::{Db, DbOptions};
use obsr_db::testing::TestDb;
use sqlx::migrate::Migrate;
use tokio::time;

#[tokio::test]
async fn pooled_and_dedicated_sessions_share_the_operator_policy() {
    let fixture = TestDb::empty().await;
    let db = Db::connect(
        &DbOptions::new(fixture.url())
            .application_name("obsr-test-session-policy")
            .statement_timeout(Duration::from_secs(2)),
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
async fn migrate_waits_for_a_concurrent_migrator_beyond_statement_timeout() {
    let fixture = TestDb::empty().await;
    let statement_timeout = Duration::from_millis(200);
    let db = Db::connect(
        &DbOptions::new(fixture.url())
            .application_name("obsr-test-waiting-migrator")
            .statement_timeout(statement_timeout),
    )
    .await
    .expect("connect with a short statement timeout");
    let mut first = fixture
        .db()
        .connect_direct()
        .await
        .expect("connect first migrator");
    first.lock().await.expect("hold SQLx migration lock");

    let mut migration = std::pin::pin!(migrate::run(&db));
    tokio::select! {
        result = &mut migration => panic!("migration returned before waiting for the lock: {result:?}"),
        waited = time::timeout(Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                         SELECT FROM pg_stat_activity
                         WHERE datname = current_database() AND pid <> pg_backend_pid()
                           AND application_name = 'obsr-test-waiting-migrator'
                           AND query LIKE 'SELECT pg_try_advisory_lock(%'
                     )",
                )
                .fetch_one(fixture.db().pool())
                .await
                .expect("inspect migration lock wait");
                if waiting {
                    break;
                }
                time::sleep(Duration::from_millis(10)).await;
            }
        }) => waited.expect("second migrator did not start waiting"),
    }
    assert!(
        time::timeout(statement_timeout * 3, &mut migration)
            .await
            .is_err(),
        "migration stopped waiting while the first migrator still held the lock",
    );

    first.unlock().await.expect("release SQLx migration lock");
    let report = time::timeout(Duration::from_secs(5), migration)
        .await
        .expect("migration finishes after lock release")
        .expect("apply pending migrations");
    assert!(!report.newly_applied.is_empty());
    drop(first);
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

    let (case_insensitive, bytewise): (bool, bool) =
        sqlx::query_as(r#"SELECT 'Foo' COLLATE obsr_ci = 'foo', 'B' COLLATE "C" < 'a'"#)
            .fetch_one(db.pool())
            .await
            .expect("read case and ordering behavior");
    assert!(case_insensitive && bytewise);

    let tables = [
        "projects",
        "packages",
        "project_links",
        "repositories",
        "repository_paths",
        "repository_architectures",
        "flags",
        "role_assignments",
        "source_blobs",
        "source_trees",
        "source_tree_entries",
        "source_revisions",
        "source_uploads",
        "meta_revisions",
        "meta_revision_files",
        "project_config_revisions",
        "users",
        "user_identities",
        "user_global_roles",
        "groups",
        "group_members",
        "ui_sessions",
        "ui_login_requests",
        "storage_shards",
        "storage_shard_rules",
        "architectures",
        "configuration",
    ];
    let missing: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM unnest($1::text[]) AS t(name) WHERE to_regclass(name) IS NULL",
    )
    .bind(&tables[..])
    .fetch_all(db.pool())
    .await
    .expect("read core schema");
    assert!(missing.is_empty(), "missing core tables: {missing:?}");

    let (count, available): (i64, Vec<String>) = sqlx::query_as(
        "SELECT count(*), array_agg(name ORDER BY name) FILTER (WHERE available) FROM architectures",
    )
    .fetch_one(db.pool())
    .await
    .expect("read architecture seeds");
    assert_eq!(count, 36);
    assert_eq!(available, ["armv7l", "i586", "x86_64"]);
    let config: (String, String) = sqlx::query_as("SELECT name, title FROM configuration")
        .fetch_one(db.pool())
        .await
        .expect("read singleton configuration seed");
    assert_eq!(
        (config.0.as_str(), config.1.as_str()),
        ("private", "Open Build Service")
    );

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
