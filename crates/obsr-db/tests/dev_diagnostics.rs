#![cfg(feature = "testing")]

use std::num::NonZeroU32;
use std::panic::{AssertUnwindSafe, resume_unwind};
use std::time::Duration;

use futures_util::FutureExt;
use obsr_db::dev_diagnostics::{self, ActivityBucket, EventBacklogBucket, JobBucket, Visibility};
use obsr_db::testing::TestDb;
use sqlx::migrate::Migrator;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, Connection, PgConnection, PgPool};
use tokio::time::{sleep, timeout};

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
const DIAGNOSTICS_VERSION: i64 = 20261224000300;

#[tokio::test]
async fn opt_in_views_are_private_scoped_and_bounded() {
    let fixture = TestDb::empty().await;
    let admin = fixture.db().pool();
    let role: String = sqlx::query_scalar(
        "SELECT quote_ident('obsr_diag_' || replace(gen_random_uuid()::text, '-', ''))",
    )
    .fetch_one(admin)
    .await
    .expect("generate a cluster-unique diagnostic role");
    // PostgreSQL quoted the generated identifier above; utility SQL cannot bind identifiers.
    sqlx::query(AssertSqlSafe(format!(
        "CREATE ROLE {role} NOLOGIN NOINHERIT"
    )))
    .execute(admin)
    .await
    .expect("test administrator must be able to create roles");

    let result = AssertUnwindSafe(exercise_diagnostics(admin, &role))
        .catch_unwind()
        .await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "DROP OWNED BY {role}; DROP ROLE {role}"
    )))
    .execute(admin)
    .await
    .expect("remove the temporary diagnostic role and its grants");
    fixture.close().await;
    if let Err(panic) = result {
        resume_unwind(panic);
    }
}

async fn exercise_diagnostics(admin: &PgPool, role: &str) {
    sqlx::query("CREATE SCHEMA diagnostics_test")
        .execute(admin)
        .await
        .expect("use a non-default private application schema");

    let options = (*admin.connect_options())
        .clone()
        .options([("search_path", "diagnostics_test,public")]);
    let owner = PgPoolOptions::new()
        .connect_with(options.clone())
        .await
        .expect("connect as fixture owner");
    let previous = MIGRATOR
        .iter()
        .rfind(|migration| migration.version < DIAGNOSTICS_VERSION)
        .expect("diagnostics follows the base tables");
    MIGRATOR
        .run_to(previous.version, &owner)
        .await
        .expect("migrate application tables in the configured schema");
    sqlx::raw_sql(AssertSqlSafe(format!(
        "ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO PUBLIC, {role};
         ALTER DEFAULT PRIVILEGES GRANT USAGE ON SCHEMAS TO PUBLIC, {role}"
    )))
    .execute(&owner)
    .await
    .expect("simulate customized default table privileges");
    MIGRATOR
        .run_to(DIAGNOSTICS_VERSION, &owner)
        .await
        .expect("apply the diagnostic migration in the configured schema");

    let reader = reader(
        options.options([("search_path", "pg_catalog,pg_temp")]),
        role,
    )
    .await;
    let limit = NonZeroU32::MAX;
    assert_sqlstate(dev_diagnostics::activity(&reader, limit).await, "42501");
    assert_sqlstate(dev_diagnostics::locks(&reader, limit).await, "42501");
    assert_sqlstate(dev_diagnostics::backlog(&reader, limit).await, "42501");
    sqlx::query(AssertSqlSafe(format!(
        "GRANT USAGE ON SCHEMA obsr_dev_diagnostics TO {role}"
    )))
    .execute(&owner)
    .await
    .expect("opt in to the dedicated diagnostics schema");
    assert_sqlstate(dev_diagnostics::activity(&reader, limit).await, "42501");
    assert_sqlstate(dev_diagnostics::locks(&reader, limit).await, "42501");
    assert_sqlstate(dev_diagnostics::backlog(&reader, limit).await, "42501");
    sqlx::query(AssertSqlSafe(format!(
        "GRANT SELECT ON obsr_dev_diagnostics.activity, obsr_dev_diagnostics.locks,
         obsr_dev_diagnostics.backlog TO {role}"
    )))
    .execute(&owner)
    .await
    .expect("opt in by granting only the aggregate views");

    for statement in [
        "SELECT job_name FROM diagnostics_test.build_jobs",
        "UPDATE diagnostics_test.build_jobs SET job_name = 'forbidden'",
        "SELECT name FROM diagnostics_test.event_consumers",
        "UPDATE diagnostics_test.event_consumers SET last_id = 0",
        "SELECT payload FROM diagnostics_test.events",
        "DELETE FROM diagnostics_test.events",
        "SELECT diagnostics_test.events_maintain_partitions(false)",
        "CREATE TABLE obsr_dev_diagnostics.forbidden (id bigint)",
    ] {
        assert_sqlstate(sqlx::query(statement).execute(&reader).await, "42501");
    }
    for statement in [
        "SELECT query FROM obsr_dev_diagnostics.activity",
        "SELECT pid FROM obsr_dev_diagnostics.locks",
        "SELECT name FROM obsr_dev_diagnostics.backlog",
        "SELECT last_tx_id FROM obsr_dev_diagnostics.backlog",
        "SELECT last_id FROM obsr_dev_diagnostics.backlog",
        "SELECT job_name FROM obsr_dev_diagnostics.backlog",
    ] {
        assert_sqlstate(sqlx::query(statement).execute(&reader).await, "42703");
    }

    seed_backlog(&owner).await;
    let backlog = dev_diagnostics::backlog(&reader, limit)
        .await
        .expect("read only the anonymous backlog");
    assert_eq!(
        backlog.jobs,
        [
            JobBucket {
                state: "cancelled".into(),
                job_count: 1,
            },
            JobBucket {
                state: "scheduled".into(),
                job_count: 2,
            },
        ]
    );
    assert_eq!(backlog.jobs.len() + backlog.events.len(), 100);
    assert_eq!(
        backlog.events[0],
        EventBacklogBucket {
            pending_events: 104,
            consumer_count: 2,
        }
    );
    assert_eq!(
        backlog.events[1],
        EventBacklogBucket {
            pending_events: 103,
            consumer_count: 2,
        }
    );
    assert_eq!(backlog.events[97].pending_events, 7);

    let small = dev_diagnostics::backlog(&reader, NonZeroU32::MIN)
        .await
        .expect("honor a smaller combined cap");
    assert_eq!(small.jobs, backlog.jobs[..1]);
    assert!(small.events.is_empty());

    check_statistics_scope(admin, &reader).await;
    check_timeout_and_reuse(&owner, &reader).await;
    reader.close().await;
    owner.close().await;
}

async fn reader(options: PgConnectOptions, role: &str) -> PgPool {
    let role_statement = format!("SET ROLE {role}");
    PgPoolOptions::new()
        .max_connections(1)
        .after_connect(move |conn, _| {
            let role_statement = role_statement.clone();
            Box::pin(async move {
                sqlx::query(AssertSqlSafe(role_statement))
                    .execute(&mut *conn)
                    .await?;
                sqlx::query("SET statement_timeout = '10s'")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect_with(options)
        .await
        .expect("connect diagnostic pool as the non-owner role")
}

async fn seed_backlog(owner: &PgPool) {
    sqlx::raw_sql(
        "WITH s AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'main', 'https://src.example', 'https://src.example'),
                    ('repo', 'main', 'https://repo.example', 'https://repo.example')
             RETURNING id, kind
         ), p AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Build', src.id, repo.id FROM s src CROSS JOIN s repo
             WHERE src.kind = 'src' AND repo.kind = 'repo'
             RETURNING id, repo_shard_id
         ), r AS (
             INSERT INTO repositories (project_id, name)
             SELECT id, 'standard' FROM p RETURNING id, project_id
         )
         INSERT INTO build_jobs (repository_id, arch, package_name, repo_shard_id,
             job_name, srcmd5, versrel, bcnt, buildinfo, epoch, state)
         SELECT r.id, 'x86_64', job.name, p.repo_shard_id, job.name, 'checksum', '1-1',
                1, '<private-buildinfo/>', 1, job.state
         FROM r JOIN p ON p.id = r.project_id
         CROSS JOIN (VALUES ('private-one', 'scheduled'), ('private-two', 'scheduled'),
                            ('private-three', 'cancelled')) AS job(name, state);
         INSERT INTO event_consumers (name, last_tx_id, last_id)
         SELECT 'private-consumer-' || id, id::text::xid8, 0 FROM generate_series(2, 104) AS id;
         INSERT INTO event_consumers (name, last_tx_id, last_id)
         VALUES ('private-same-cursor', '2', 0), ('private-next-cursor', '2', 20);
         INSERT INTO events (id, tx_id, kind, version, payload)
         SELECT id * 10, id::text::xid8, 'diagnostics.test', 1, '{}'::jsonb
         FROM generate_series(2, 104) AS id;
         INSERT INTO events (id, tx_id, kind, version, payload)
         VALUES (1, '105', 'diagnostics.test', 1, '{}')",
    )
    .execute(owner)
    .await
    .expect("seed distinct and shared event cursors plus two job states");
}

async fn check_statistics_scope(admin: &PgPool, reader: &PgPool) {
    let limit = NonZeroU32::MAX;
    let baseline = dev_diagnostics::activity(reader, limit)
        .await
        .expect("read current-database activity");
    assert_eq!(baseline.visibility, Visibility::Partial);
    assert!(baseline.buckets.iter().any(|bucket| {
        bucket.state == "unknown"
            && bucket.wait_type == "unknown"
            && bucket.duration_bucket == "unknown"
    }));
    let options = (*admin.connect_options()).clone().database("template1");
    let mut other = PgConnection::connect_with(&options)
        .await
        .expect("open a second database on the same PostgreSQL server");
    let mut foreign = other.begin().await.expect("begin another database's work");
    sqlx::query("SELECT pg_advisory_xact_lock(pg_backend_pid()::bigint)")
        .execute(&mut *foreign)
        .await
        .expect("take a lock attributed to the other database");
    let scoped = dev_diagnostics::activity(reader, limit)
        .await
        .expect("read activity while a foreign session is present");
    assert_eq!(scoped.visibility, Visibility::Partial);
    assert_eq!(
        session_count(&scoped.buckets),
        session_count(&baseline.buckets)
    );

    let locks = dev_diagnostics::locks(reader, limit)
        .await
        .expect("read database-attributed locks");
    assert_eq!(locks.visibility, Visibility::Partial);
    assert!(
        locks
            .buckets
            .iter()
            .all(|bucket| bucket.mode != "ExclusiveLock"),
        "neither the foreign advisory lock nor database-less virtual transaction locks belong here"
    );
    foreign.rollback().await.expect("release the foreign lock");
}

fn session_count(buckets: &[ActivityBucket]) -> i64 {
    buckets.iter().map(|bucket| bucket.session_count).sum()
}

async fn check_timeout_and_reuse(owner: &PgPool, reader: &PgPool) {
    let limit = NonZeroU32::MAX;
    let mut blocker = owner.begin().await.expect("begin table lock holder");
    sqlx::query("LOCK TABLE event_consumers IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .expect("block reads of the event backlog");

    let mut contender = owner.acquire().await.expect("open a lock waiter");
    let contender_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *contender)
        .await
        .expect("find the waiter for synchronization");
    let wait = tokio::spawn(async move {
        let mut tx = contender.begin().await.expect("begin waiting transaction");
        sqlx::query("LOCK TABLE event_consumers IN SHARE MODE")
            .execute(&mut *tx)
            .await
            .expect("acquire the waiting lock after release");
        tx.rollback().await.expect("release the waiting lock");
    });

    timeout(Duration::from_secs(5), async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM pg_locks WHERE pid = $1 AND NOT granted)",
        )
        .bind(contender_pid)
        .fetch_one(owner)
        .await
        .expect("observe the lock wait")
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("waiter reaches the conflicting lock");

    let activity = dev_diagnostics::activity(owner, limit)
        .await
        .expect("sample a visible PostgreSQL wait event");
    assert!(activity.buckets.iter().any(|bucket| {
        bucket.state == "active"
            && bucket.wait_type == "Lock"
            && bucket.duration_bucket != "unknown"
            && bucket.session_count > 0
    }));

    let locks = dev_diagnostics::locks(reader, limit)
        .await
        .expect("sample locks without waiting on the application table");
    assert!(locks.buckets.iter().any(|bucket| {
        bucket.mode == "AccessExclusiveLock" && bucket.granted && bucket.lock_count > 0
    }));
    assert!(
        locks.buckets.iter().any(|bucket| {
            bucket.mode == "ShareLock" && !bucket.granted && bucket.lock_count > 0
        })
    );

    let session_sql = "SELECT pg_backend_pid(), current_setting('statement_timeout')";
    let before: (i32, String) = sqlx::query_as(session_sql)
        .fetch_one(reader)
        .await
        .expect("observe the diagnostic session policy");
    let blocked = timeout(
        Duration::from_secs(4),
        dev_diagnostics::backlog(reader, limit),
    )
    .await
    .expect("server should cancel the blocked diagnostic read after 1s");
    assert_sqlstate(blocked, "57014");
    blocker.rollback().await.expect("release the blocking lock");
    wait.await.expect("join the lock waiter");
    let after: (i32, String) = sqlx::query_as(session_sql)
        .fetch_one(reader)
        .await
        .expect("reuse the original diagnostic session after cancellation");
    assert_eq!(after, before, "the local timeout must not leak to the pool");
    dev_diagnostics::backlog(reader, limit)
        .await
        .expect("read the backlog on the same pool after the timeout");
}

fn assert_sqlstate<T: std::fmt::Debug>(result: Result<T, sqlx::Error>, expected: &str) {
    let error = result.expect_err("statement should fail");
    let code = error.as_database_error().and_then(|error| error.code());
    assert_eq!(code.as_deref(), Some(expected), "{error}");
}
