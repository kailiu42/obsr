#![cfg(feature = "testing")]

use obsr_db::build::history::{self, JobHistoryFilter};
use obsr_db::build::jobs::{
    BuildJobRepository, BuildJobState, FailureStage, JobAttempt, PgBuildJobs,
};
use obsr_db::build::{BuildError, SchedulerEpoch, resolve_target};
use obsr_db::leader::LeaderElector;
use obsr_db::testing::TestDb;
use obsr_model::events::BuildFinishedV1;
use obsr_model::types::{Attempt, BuildOutcome, JobId, MultibuildName, Prpa};
use serde_json::Value;
use sqlx::PgPool;

#[tokio::test]
async fn creates_months_moves_default_rows_and_applies_opt_in_retention() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let months: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_inherits
         WHERE inhparent = 'build_job_history'::regclass
           AND inhrelid <> 'build_job_history_default'::regclass",
    )
    .fetch_one(pool)
    .await
    .expect("read precreated monthly partitions");
    assert_eq!(months, 12);

    sqlx::query(
        "INSERT INTO build_job_history (
            project_name, repository_name, arch, package_name, job_id, attempt,
            srcmd5, versrel, bcnt, ready_at, finished_at, code
         ) SELECT 'A', 'repo', 'x86_64', package, id, 1,
                  '0123456789abcdef0123456789abcdef', '1-1', 1, stamp, stamp, 'succeeded'
           FROM (VALUES (1, 'pkg', now() - interval '3 months'),
                        (2, 'future', now() + interval '2 years'),
                        (3, 'pkg', now()),
                        (4, 'older', now() - interval '3 months'))
             AS fixtures(id, package, stamp)",
    )
    .execute(pool)
    .await
    .expect("insert rows in current and default partitions");
    let default_count: i64 = sqlx::query_scalar("SELECT count(*) FROM build_job_history_default")
        .fetch_one(pool)
        .await
        .expect("inspect default partition");
    assert_eq!(default_count, 3);

    history::maintain_partitions(pool, None)
        .await
        .expect("repair without retention");
    let moved: Vec<i64> = sqlx::query_scalar(
        "SELECT job_id FROM build_job_history
         WHERE tableoid <> 'build_job_history_default'::regclass ORDER BY job_id",
    )
    .fetch_all(pool)
    .await
    .expect("read rerouted rows");
    assert_eq!(moved, [1, 2, 3, 4]);

    let missing_indexes: Vec<String> = sqlx::query_scalar(
        "WITH partitions AS (
            SELECT inhrelid AS oid FROM pg_inherits
            WHERE inhparent = 'build_job_history'::regclass
            UNION SELECT 'build_job_history_default'::regclass::oid
         )
         SELECT p.oid::regclass::text FROM partitions p
         WHERE NOT EXISTS (
            SELECT FROM pg_inherits i JOIN pg_index x ON x.indexrelid = i.inhrelid
            WHERE i.inhparent = 'build_job_history_package_idx'::regclass AND x.indrelid = p.oid
         )",
    )
    .fetch_all(pool)
    .await
    .expect("check attached package indexes after DEFAULT repair");
    assert!(
        missing_indexes.is_empty(),
        "partitions missing an attached package index: {missing_indexes:?}"
    );

    {
        let prpa = "A/repo/x86_64".parse().expect("valid build target");
        let package = "pkg".parse().expect("valid package");
        let older = "older".parse().expect("valid package");
        let mut conn = pool.acquire().await.expect("history reader");
        let results = history::lastbuild_results(&mut conn, &prpa, [&package, &older])
            .await
            .expect("read results across current and repaired partitions");
        assert_eq!(
            results
                .iter()
                .map(|row| (row.package_name.as_str(), row.job_id))
                .collect::<Vec<_>>(),
            [("older", 4), ("pkg", 3)]
        );
    }

    history::maintain_partitions(pool, Some(30))
        .await
        .expect("apply explicit retention");
    let remaining: Vec<i64> =
        sqlx::query_scalar("SELECT job_id FROM build_job_history ORDER BY job_id")
            .fetch_all(pool)
            .await
            .expect("read retained rows");
    assert_eq!(remaining, [2, 3]);
    db.close().await;
}

#[tokio::test]
async fn lastbuild_results_select_latest_eligible_attempt_per_requested_package() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    sqlx::query(
        "INSERT INTO build_job_history (
            project_name, repository_name, arch, package_name, job_id, attempt,
            srcmd5, versrel, bcnt, ready_at, finished_at, code
         ) SELECT project, repo, arch, package, job, attempt,
                  '0123456789abcdef0123456789abcdef', '1-1', 1,
                  now() - hours_ago * interval '1 hour', now() - hours_ago * interval '1 hour', code
           FROM (VALUES ('A', 'repo', 'x86_64', 'pkgA',       2, 1, 2, 'succeeded'),
                        ('A', 'repo', 'x86_64', 'pkgB',       3, 1, 2, 'succeeded'),
                        ('A', 'repo', 'x86_64', 'pkgB',       9, 1, 1, 'unchanged'),
                        ('A', 'repo', 'x86_64', 'pkgA',       1, 1, 1, 'failed'),
                        ('A', 'repo', 'x86_64', 'pkg:flavor', 4, 1, 2, 'succeeded'),
                        ('A', 'repo', 'x86_64', 'pkg',        5, 1, 0, 'failed'),
                        ('A', 'repo', 'x86_64', 'fallback',   6, 1, 2, 'succeeded'),
                        ('A', 'repo', 'x86_64', 'fallback',   7, 1, 1, 'genbuildreqs'),
                        ('A', 'repo', 'x86_64', 'generated',  8, 1, 0, 'genbuildreqs'),
                        ('B', 'repo', 'x86_64', 'pkgA',      12, 1, 0, 'succeeded'),
                        ('A', 'other','x86_64', 'pkgA',      13, 1, 0, 'succeeded'),
                        ('A', 'repo', 'aarch64','pkgA',      14, 1, 0, 'succeeded'),
                        ('A', 'repo', 'x86_64', 'tie',       10, 3, 1, 'failed'),
                        ('A', 'repo', 'x86_64', 'tie',       11, 1, 1, 'failed'),
                        ('A', 'repo', 'x86_64', 'tie',       11, 2, 1, 'succeeded')
           ) AS fixtures(project, repo, arch, package, job, attempt, hours_ago, code)",
    )
    .execute(pool)
    .await
    .expect("insert completed attempts");

    let mut conn = pool.acquire().await.expect("history reader");
    let prpa = "A/repo/x86_64".parse().expect("valid build target");
    let [pkg_a, pkg_b, flavor, fallback, generated, tie, unknown] = [
        "pkgA",
        "pkgB",
        "pkg:flavor",
        "fallback",
        "generated",
        "tie",
        "unknown",
    ]
    .map(|name| name.parse::<MultibuildName>().expect("valid package"));
    let results = history::lastbuild_results(
        &mut conn,
        &prpa,
        [
            &tie, &pkg_b, &pkg_a, &flavor, &generated, &unknown, &fallback, &pkg_a,
        ],
    )
    .await
    .expect("read requested build results");
    assert_eq!(
        results
            .iter()
            .map(|row| (
                row.package_name.as_str(),
                row.job_id,
                row.attempt,
                row.code.as_str()
            ))
            .collect::<Vec<_>>(),
        [
            ("fallback", 6, 1, "succeeded"),
            ("pkg:flavor", 4, 1, "succeeded"),
            ("pkgA", 1, 1, "failed"),
            ("pkgB", 9, 1, "unchanged"),
            ("tie", 11, 2, "succeeded"),
        ]
    );

    for requested in [&[&unknown][..], &[]] {
        let results = history::lastbuild_results(&mut conn, &prpa, requested.iter().copied())
            .await
            .expect("read results without known packages");
        assert!(results.is_empty(), "unexpected results for {requested:?}");
    }
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn import_records_history_and_event_atomically_and_preserves_counts() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let (prpa, shard) = seed_target(pool).await;
    let mut conn = pool.acquire().await.expect("history reader");
    let target = resolve_target(&mut conn, &prpa)
        .await
        .expect("resolve configured target")
        .expect("configured target");
    let package: MultibuildName = "pkg:flavor".parse().expect("valid package");
    assert_eq!(
        history::next_bcnt(&mut conn, &target, &package, "1-1")
            .await
            .expect("initial counter"),
        1
    );
    let success = seed_job(pool, target.repository_id, shard, "succeeded", 4, 1).await;
    let failure = seed_job(pool, target.repository_id, shard, "failed", 5, 2).await;

    let mut tx = pool.begin().await.expect("begin rolled back import");
    PgBuildJobs
        .mark_imported(&mut tx, success)
        .await
        .expect("stage import");
    assert_completion(pool, success, false).await;
    tx.rollback().await.expect("roll back import");
    let state: String = sqlx::query_scalar("SELECT state FROM build_jobs WHERE id = $1")
        .bind(success.id.get())
        .fetch_one(pool)
        .await
        .expect("read rolled-back job state");
    assert_eq!(state, "finished");

    let mut tx = pool.begin().await.expect("begin import");
    for attempt in [success, failure] {
        PgBuildJobs
            .mark_imported(&mut tx, attempt)
            .await
            .expect("stage import");
    }
    tx.commit().await.expect("commit imports");
    assert_completion(pool, success, true).await;
    assert_completion(pool, failure, true).await;

    let results = history::lastbuild_results(&mut conn, &prpa, [&package])
        .await
        .expect("read latest imported result");
    let [latest] = results.as_slice() else {
        panic!("expected one imported result, got {results:?}");
    };
    assert_eq!(latest.package_name, package.as_str());
    assert_eq!(latest.job_id, failure.id.get());
    assert_eq!(u32::try_from(latest.attempt), Ok(failure.attempt.get()));
    assert_eq!(latest.code, "failed");
    assert_eq!(latest.bcnt, 5);

    let builds = history::package_history(&mut conn, &target, &package, 10)
        .await
        .expect("read successful builds");
    assert_eq!(
        builds.iter().map(|build| build.bcnt).collect::<Vec<_>>(),
        [4]
    );
    assert_eq!(
        history::next_bcnt(&mut conn, &target, &package, "1-1")
            .await
            .expect("next successful counter"),
        5
    );
    let counters = history::relsync(&mut conn, &target, "1-1")
        .await
        .expect("release counters");
    assert_eq!(
        counters
            .iter()
            .map(|entry| (entry.package_name.as_str(), entry.bcnt))
            .collect::<Vec<_>>(),
        [("pkg:flavor", 4)]
    );

    history::maintain_partitions(pool, Some(30))
        .await
        .expect("prune expired job history");
    let retained: Vec<i64> = sqlx::query_scalar("SELECT job_id FROM build_job_history")
        .fetch_all(pool)
        .await
        .expect("read retained job history");
    assert_eq!(retained, [failure.id.get()]);
    assert_eq!(
        history::next_bcnt(&mut conn, &target, &package, "1-1")
            .await
            .expect("counter survives attempt history retention"),
        5
    );

    sqlx::query("DELETE FROM repositories WHERE id = $1")
        .bind(target.repository_id)
        .execute(pool)
        .await
        .expect("remove repository as on meta update");
    let jobs: i64 = sqlx::query_scalar("SELECT count(*) FROM build_jobs")
        .fetch_one(pool)
        .await
        .expect("read jobs after repository removal");
    assert_eq!(jobs, 0);
    let history = history::job_history(
        &mut conn,
        &prpa,
        JobHistoryFilter {
            package: Some(&package),
            outcome: Some(&BuildOutcome::Failed),
            ..Default::default()
        },
        10,
    )
    .await
    .expect("read failure history after repository removal");
    assert_eq!(
        history.iter().map(|job| job.job_id).collect::<Vec<_>>(),
        [failure.id.get()]
    );
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn unrecoverable_import_failure_records_only_failed_attempt_history_and_event() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let (prpa, shard) = seed_target(pool).await;
    let mut conn = pool.acquire().await.expect("history reader");
    let target = resolve_target(&mut conn, &prpa)
        .await
        .expect("resolve target")
        .expect("configured target");
    let job = seed_job(pool, target.repository_id, shard, "succeeded", 4, 1).await;
    let package = "pkg:flavor".parse().expect("valid package");
    let initial_bcnt = history::next_bcnt(&mut conn, &target, &package, "1-1")
        .await
        .expect("initial counter");

    let mut tx = pool.begin().await.expect("begin failed import");
    PgBuildJobs
        .mark_failed(&mut tx, job, FailureStage::Import, "invalid header")
        .await
        .expect("stage failed import");
    assert_completion(pool, job, false).await;
    tx.rollback().await.expect("roll back failed import");
    let location = PgBuildJobs
        .locate(&mut conn, job.id)
        .await
        .expect("locate job")
        .expect("job exists");
    assert_eq!(location.state, BuildJobState::Finished);
    assert_completion(pool, job, false).await;

    let mut tx = pool.begin().await.expect("retry failed import");
    PgBuildJobs
        .mark_failed(&mut tx, job, FailureStage::Import, "invalid header")
        .await
        .expect("settle failed import");
    assert!(matches!(
        PgBuildJobs
            .mark_failed(&mut tx, job, FailureStage::Import, "duplicate")
            .await,
        Err(BuildError::InvalidTransition)
    ));
    tx.commit().await.expect("commit settlement");

    let codes: Vec<String> =
        sqlx::query_scalar("SELECT code FROM build_job_history WHERE job_id = $1")
            .bind(job.id.get())
            .fetch_all(pool)
            .await
            .expect("read import failure history");
    assert_eq!(codes, ["failed"]);
    let events: Vec<Value> = sqlx::query_scalar(
        "SELECT payload FROM events WHERE kind = 'build.finished' AND payload->>'job_id' = $1::bigint::text",
    ).bind(job.id.get()).fetch_all(pool).await.expect("read completion events");
    let [event]: [Value; 1] = events
        .try_into()
        .expect("exactly one event for this attempt");
    let event: BuildFinishedV1 = serde_json::from_value(event).expect("decode completion event");
    assert_eq!(event.job_id, job.id);
    assert_eq!(event.attempt, job.attempt);
    assert_eq!(event.outcome, BuildOutcome::Failed);
    assert!(
        history::package_history(&mut conn, &target, &package, 10)
            .await
            .expect("read successful builds")
            .is_empty()
    );
    assert_eq!(
        history::next_bcnt(&mut conn, &target, &package, "1-1")
            .await
            .expect("counter after import failure"),
        initial_bcnt
    );
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn only_finished_jobs_can_record_import_failure_and_scheduling_stays_silent() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let (prpa, shard) = seed_target(pool).await;
    let mut tx = pool.begin().await.expect("begin scheduling");
    let target = resolve_target(&mut tx, &prpa)
        .await
        .expect("resolve target")
        .expect("configured target");
    let leader = LeaderElector::new(db.db())
        .acquire("scheduler:x86_64", "history-test")
        .await
        .expect("elect scheduler")
        .expect("become scheduler");
    let epoch = SchedulerEpoch {
        arch: target.arch,
        epoch: leader.epoch(),
    };
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO build_jobs (repository_id, arch, package_name, repo_shard_id,
             job_name, srcmd5, versrel, bcnt, buildinfo, epoch)
         VALUES ($1, 'x86_64', 'pkg:flavor', $2, 'job',
             '0123456789abcdef0123456789abcdef', '1-1', 1, '<buildinfo/>', $3)
         RETURNING id",
    )
    .bind(target.repository_id)
    .bind(shard)
    .bind(epoch.epoch)
    .fetch_one(&mut *tx)
    .await
    .expect("seed scheduled job");
    let job = JobAttempt {
        id: JobId::new(id),
        attempt: Attempt::new(0),
    };
    assert!(matches!(
        PgBuildJobs
            .mark_failed(&mut tx, job, FailureStage::Import, "not committed")
            .await,
        Err(BuildError::InvalidTransition)
    ));
    tx.commit().await.expect("commit only the scheduled job");
    assert_completion(pool, job, false).await;

    let mut tx = pool.begin().await.expect("begin scheduling failure");
    PgBuildJobs
        .mark_failed(
            &mut tx,
            job,
            FailureStage::Scheduling(&epoch),
            "invalid build input",
        )
        .await
        .expect("settle scheduling failure");
    let location = PgBuildJobs
        .locate(&mut tx, job.id)
        .await
        .expect("locate job")
        .expect("job exists");
    assert_eq!(location.state, BuildJobState::Failed);
    tx.commit().await.expect("commit scheduling failure");
    assert_completion(pool, job, false).await;
    drop(leader);
    db.close().await;
}

async fn seed_target(pool: &PgPool) -> (Prpa, i64) {
    let shard: i64 = sqlx::query_scalar(
        "WITH s AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'main', 'https://src.example', 'https://src.example'),
                    ('repo', 'main', 'https://repo.example', 'https://repo.example')
             RETURNING id, kind
         ), p AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'A', src.id, repo.id FROM s src CROSS JOIN s repo
             WHERE src.kind = 'src' AND repo.kind = 'repo'
             RETURNING id
         ), r AS (
             INSERT INTO repositories (project_id, name) SELECT id, 'repo' FROM p RETURNING id
         ), a AS (
             INSERT INTO repository_architectures (repository_id, arch, position)
             SELECT id, 'x86_64', 0 FROM r
         ) SELECT id FROM s WHERE kind = 'repo'",
    )
    .fetch_one(pool)
    .await
    .expect("seed build target");
    ("A/repo/x86_64".parse().expect("valid build target"), shard)
}

async fn seed_job(
    pool: &PgPool,
    repository: i64,
    shard: i64,
    outcome: &str,
    count: i32,
    attempt: u32,
) -> JobAttempt {
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO build_jobs (
             repository_id, arch, package_name, repo_shard_id, job_name, srcmd5, versrel,
             bcnt, buildinfo, epoch, state, attempt, result, finished_at,
             manifest, manifest_digest, committed_lease_id, committed_at
         ) VALUES ($1, 'x86_64', 'pkg:flavor', $2, 'job',
                   '0123456789abcdef0123456789abcdef', '1-1', $3, '<buildinfo/>',
                   1, 'finished', $5, $4,
                   CASE WHEN $4 = 'succeeded' THEN now() - interval '3 months' ELSE now() END,
                   '[]', sha256('fixture'::bytea), nextval('build_job_lease_seq'), now())
         RETURNING id",
    )
    .bind(repository)
    .bind(shard)
    .bind(count)
    .bind(outcome)
    .bind(i32::try_from(attempt).expect("valid attempt number"))
    .fetch_one(pool)
    .await
    .expect("seed finished job");
    JobAttempt {
        id: JobId::new(id),
        attempt: Attempt::new(attempt),
    }
}

async fn assert_completion(pool: &PgPool, job: JobAttempt, committed: bool) {
    let payload: Option<Value> = sqlx::query_scalar(
        "SELECT payload FROM events WHERE kind = 'build.finished' AND payload->>'job_id' = $1::bigint::text",
    )
    .bind(job.id.get())
    .fetch_optional(pool)
    .await
    .expect("read build.finished outbox event");
    let recorded: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM build_job_history WHERE job_id = $1)")
            .bind(job.id.get())
            .fetch_one(pool)
            .await
            .expect("read job history commit status");
    assert_eq!(recorded, committed);
    assert_eq!(payload.is_some(), committed);
    if let Some(payload) = payload {
        let finished: BuildFinishedV1 =
            serde_json::from_value(payload).expect("decode completion event");
        assert_eq!(finished.job_id, job.id);
        assert_eq!(finished.attempt, job.attempt);
    }
}
