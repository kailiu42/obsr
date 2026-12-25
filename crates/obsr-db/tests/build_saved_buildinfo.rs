#![cfg(feature = "testing")]

use obsr_db::build::jobs::{
    BuildJobRepository, BuildJobState, JobAttempt, NewBuildJob, PgBuildJobs, SavedBuildInfo,
    SavedBuildInfoSelector as Selector,
};
use obsr_db::build::meta::meta_md5;
use obsr_db::build::{SchedulerEpoch, Target};
use obsr_db::leader::{LeaderElector, Leadership};
use obsr_db::testing::TestDb;
use obsr_model::types::{Attempt, JobId, MultibuildName, Rev, SrcMd5};
use sqlx::{Connection, PgConnection, PgTransaction};

const INITIAL_XML: &str = "<buildinfo>\r\n  <!-- café -->\r\n</buildinfo>\n";
const RETRY_XML: &str = "<buildinfo><!-- retry --></buildinfo>";

#[tokio::test]
async fn saved_buildinfo_reads_only_exact_live_targets_packages_and_versions() {
    let test = TestDb::start().await;
    let mut connection = test
        .db()
        .pool()
        .acquire()
        .await
        .expect("get fixture connection");
    let mut tx = connection.begin().await.expect("begin fixture setup");
    let (build_project, source_project, repo_a, repo_b) = catalog(&mut tx).await;
    let package = "pkg".parse().expect("valid package name");
    let package_id = insert_package(&mut tx, source_project, &package).await;
    let target = Target {
        repository_id: repo_a,
        arch: "x86_64".parse().expect("valid architecture"),
    };
    let other_repo = Target {
        repository_id: repo_b,
        ..target.clone()
    };
    let other_arch = Target {
        arch: "aarch64".parse().expect("valid architecture"),
        ..target.clone()
    };
    tx.commit().await.expect("commit catalog");

    let (leader, epoch) = elect(&test, &target).await;
    let (arm_leader, arm_epoch) = elect(&test, &other_arch).await;
    let flavor = "pkg:flavor".parse().expect("valid flavor name");
    let src1: SrcMd5 = "0123456789abcdef0123456789abcdef"
        .parse()
        .expect("valid source checksum");
    let src2 = "fedcba9876543210fedcba9876543210"
        .parse()
        .expect("valid source checksum");
    let missing = "00000000000000000000000000000000"
        .parse()
        .expect("valid source checksum");
    let rev1 = "1".parse().expect("valid revision");
    let rev2 = "2".parse().expect("valid revision");
    let padded = "02".parse().expect("valid revision");
    let meta_md5 = meta_md5("");
    let initial = NewBuildJob {
        target: &target,
        package_name: &package,
        job_name: "pkg",
        srcmd5: &src1,
        verifymd5: Some(&src2),
        rev: Some(&rev1),
        versrel: "1.0-7",
        recipe_type: None,
        recipe_max_jobs: None,
        bcnt: 9,
        reason: None,
        buildinfo: INITIAL_XML,
        meta: "",
        meta_md5: &meta_md5,
        sign: false,
        dispatch_score: 0.0,
    };

    let mut tx = connection.begin().await.expect("begin scheduling fixture");
    let old = schedule(&mut tx, &epoch, initial, package_id).await;
    cancel(&mut tx, old).await;
    let second_input = NewBuildJob {
        srcmd5: &src2,
        verifymd5: None,
        rev: Some(&rev2),
        buildinfo: "<buildinfo/>",
        ..initial
    };
    let second = schedule(&mut tx, &epoch, second_input, package_id).await;
    cancel(&mut tx, second).await;
    let newest_input = NewBuildJob {
        rev: Some(&padded),
        buildinfo: RETRY_XML,
        ..second_input
    };
    let newest = schedule(&mut tx, &epoch, newest_input, package_id).await;
    advance_attempts(&mut tx, newest).await;

    let mut isolated = Vec::new();
    for (destination, name, epoch) in [
        (&other_repo, &package, &epoch),
        (&other_arch, &package, &arm_epoch),
        (&target, &flavor, &epoch),
    ] {
        let id = schedule(
            &mut tx,
            epoch,
            NewBuildJob {
                target: destination,
                package_name: name,
                ..initial
            },
            package_id,
        )
        .await;
        isolated.push((destination, name, id));
    }
    let legacy_name = "legacy".parse().expect("valid legacy name");
    let legacy_id = insert_package(&mut tx, source_project, &legacy_name).await;
    let legacy = PgBuildJobs
        .create(
            &mut tx,
            &epoch,
            NewBuildJob {
                package_name: &legacy_name,
                ..initial
            },
        )
        .await
        .expect("create an unbound legacy job");
    tx.commit().await.expect("commit scheduled jobs");

    let states_before = job_states(&mut connection).await;
    let writes_before = table_writes(&mut connection).await;
    let mut read = connection
        .begin()
        .await
        .expect("begin read-only transaction");
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *read)
        .await
        .expect("enforce read-only lookup");

    for selector in [Selector::Revision(Rev::new(1)), Selector::SrcMd5(&src1)] {
        let saved = lookup(&mut read, &target, package_id, &package, selector)
            .await
            .expect("retain the original buildinfo alongside the newer revision");
        assert_eq!(saved.job, attempt(old, 0));
        assert_eq!(saved.current_attempt, Attempt::new(0));
        assert_eq!(saved.state, BuildJobState::Cancelled);
        assert_eq!(saved.package_id, package_id);
        assert_eq!(saved.srcmd5, src1);
        assert_eq!(saved.verifymd5.as_ref(), Some(&src2));
        assert_eq!(saved.rev.as_ref(), Some(&rev1));
        assert_eq!(saved.versrel, "1.0-7");
        assert_eq!(saved.bcnt, 9);
        assert_eq!(saved.buildinfo.as_bytes(), INITIAL_XML.as_bytes());
    }
    let exact_rev = lookup(
        &mut read,
        &target,
        package_id,
        &package,
        Selector::Revision(Rev::new(2)),
    )
    .await
    .expect("find revision 2, not the newer job whose stored revision is 02");
    assert_eq!(exact_rev.job, attempt(second, 0));
    let latest = lookup(&mut read, &target, package_id, &package, Selector::Latest)
        .await
        .expect("find the newest job within the exact route");
    assert_eq!(latest.job, attempt(newest, 3));
    assert_eq!(
        lookup(
            &mut read,
            &target,
            package_id,
            &package,
            Selector::SrcMd5(&src2)
        )
        .await
        .as_ref(),
        Some(&latest),
        "several jobs with the checksum select the highest ID",
    );

    for n in [1, 3] {
        let selected = attempt(newest, n);
        let saved = lookup(
            &mut read,
            &target,
            package_id,
            &package,
            Selector::Attempt(selected),
        )
        .await
        .expect("a prior or current attempt shares the job's XML");
        assert_eq!(saved.job, selected);
        assert_eq!(saved.current_attempt, Attempt::new(3));
        assert_eq!(saved.state, BuildJobState::Dispatched);
        assert_eq!(saved.buildinfo.as_bytes(), RETRY_XML.as_bytes());
    }
    for selector in [
        Selector::SrcMd5(&missing),
        Selector::Revision(Rev::new(3)),
        Selector::Attempt(attempt(newest, 0)),
        Selector::Attempt(attempt(newest, 4)),
        Selector::Attempt(attempt(newest, u32::MAX)),
        Selector::Attempt(attempt(old, 1)),
    ] {
        assert_eq!(
            lookup(&mut read, &target, package_id, &package, selector).await,
            None,
            "{selector:?}"
        );
    }
    for (destination, name, id) in isolated {
        let selected = attempt(id, 0);
        let saved = lookup(&mut read, destination, package_id, name, Selector::Latest)
            .await
            .expect("find the job for this exact route");
        assert_eq!(saved.job, selected);
        assert_eq!(
            lookup(
                &mut read,
                destination,
                package_id,
                name,
                Selector::Attempt(selected)
            )
            .await,
            Some(saved),
            "an undispatched job is addressable at attempt zero",
        );
        assert_eq!(
            lookup(
                &mut read,
                &target,
                package_id,
                &package,
                Selector::Attempt(selected)
            )
            .await,
            None,
            "an attempt ID cannot escape its exact route",
        );
    }
    for selector in [Selector::Latest, Selector::Attempt(attempt(legacy, 0))] {
        assert_eq!(
            lookup(&mut read, &target, legacy_id, &legacy_name, selector).await,
            None
        );
    }
    read.commit().await.expect("end read-only transaction");
    assert_eq!(job_states(&mut connection).await, states_before);
    assert_eq!(table_writes(&mut connection).await, writes_before);

    let mut tx = connection.begin().await.expect("begin purge");
    let cutoff = sqlx::query_scalar("SELECT clock_timestamp() + interval '1 hour'")
        .fetch_one(&mut *tx)
        .await
        .expect("get terminal job cutoff");
    assert_eq!(
        PgBuildJobs
            .purge_terminal(&mut tx, cutoff)
            .await
            .expect("purge terminal jobs"),
        2
    );
    tx.commit().await.expect("commit purge");
    for selector in [
        Selector::Revision(Rev::new(1)),
        Selector::Attempt(attempt(old, 0)),
    ] {
        assert_eq!(
            lookup(&mut connection, &target, package_id, &package, selector).await,
            None
        );
    }

    let mut tx = connection.begin().await.expect("begin package recreation");
    sqlx::query("UPDATE packages SET deleted_at = now() WHERE id = $1")
        .bind(package_id)
        .execute(&mut *tx)
        .await
        .expect("soft-delete the bound package");
    let recreated = insert_package(&mut tx, source_project, &package).await;
    for owner in [package_id, recreated] {
        for selector in [
            Selector::Latest,
            Selector::SrcMd5(&src2),
            Selector::Attempt(attempt(newest, 3)),
        ] {
            assert_eq!(
                lookup(&mut tx, &target, owner, &package, selector).await,
                None
            );
        }
    }
    // A byte-identical job in the same destination remains distinguishable by its new binding.
    cancel(&mut tx, newest).await;
    let independently_bound = schedule(&mut tx, &epoch, newest_input, recreated).await;
    let saved = lookup(
        &mut tx,
        &target,
        recreated,
        &package,
        Selector::SrcMd5(&src2),
    )
    .await
    .expect("find a job bound to the recreated package");
    assert_eq!(saved.job.id, independently_bound);
    assert_eq!(saved.srcmd5, src2);
    assert_eq!(saved.rev.as_ref(), Some(&padded));
    assert_eq!(saved.buildinfo.as_bytes(), RETRY_XML.as_bytes());
    tx.commit().await.expect("commit source package recreation");

    let mut tx = connection
        .begin()
        .await
        .expect("begin destination recreation");
    // The replacement source owner is in a separate project and is still live.
    let replacement_target = recreate_target(&mut tx, build_project, &target).await;
    tx.commit().await.expect("commit destination recreation");
    for destination in [&target, &replacement_target] {
        for selector in [
            Selector::Latest,
            Selector::Attempt(attempt(independently_bound, 0)),
        ] {
            assert_eq!(
                lookup(&mut connection, destination, recreated, &package, selector).await,
                None
            );
        }
    }

    drop(arm_leader);
    drop(leader);
    drop(connection);
    test.close().await;
}

async fn catalog(connection: &mut PgConnection) -> (i64, i64, i64, i64) {
    sqlx::query_as(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'http://src.test', 'https://src.test'),
                    ('repo', 'results', 'http://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), projects AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT name, s.id, r.id FROM shards s, shards r, (VALUES ('Build'), ('Source')) p(name)
             WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id, name
         ), repositories AS (
             INSERT INTO repositories (project_id, name)
             SELECT p.id, r.name FROM projects p, (VALUES ('a'), ('b')) r(name)
             WHERE p.name = 'Build'
             RETURNING id, name
         ), architectures AS (
             INSERT INTO repository_architectures (repository_id, arch, position)
             SELECT r.id, a.arch, a.position FROM repositories r,
                 (VALUES ('x86_64', 0), ('aarch64', 1)) a(arch, position)
         )
         SELECT (SELECT id FROM projects WHERE name = 'Build'),
                (SELECT id FROM projects WHERE name = 'Source'),
                (SELECT id FROM repositories WHERE name = 'a'),
                (SELECT id FROM repositories WHERE name = 'b')",
    )
    .fetch_one(connection)
    .await
    .expect("create source project and configured build destinations")
}

async fn insert_package(
    connection: &mut PgConnection,
    source_project: i64,
    package: &MultibuildName,
) -> i64 {
    sqlx::query_scalar("INSERT INTO packages (project_id, name) VALUES ($1, $2) RETURNING id")
        .bind(source_project)
        .bind(package.as_str())
        .fetch_one(connection)
        .await
        .expect("insert source package")
}

async fn elect(test: &TestDb, target: &Target) -> (Leadership, SchedulerEpoch) {
    let leader = LeaderElector::new(test.db())
        .acquire(
            &SchedulerEpoch::election_name(&target.arch),
            "saved-buildinfo-test",
        )
        .await
        .expect("elect fixture scheduler")
        .expect("become scheduler");
    let epoch = SchedulerEpoch {
        arch: target.arch.clone(),
        epoch: leader.epoch(),
    };
    (leader, epoch)
}

async fn schedule(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    job: NewBuildJob<'_>,
    package_id: i64,
) -> JobId {
    PgBuildJobs
        .create_with_producer(tx, epoch, job, package_id)
        .await
        .expect("schedule bound job")
}

async fn cancel(connection: &mut PgConnection, job: JobId) {
    sqlx::query(
        "UPDATE build_jobs SET state = 'cancelled', lease_id = NULL,
             lease_expires_at = NULL, session_id = NULL WHERE id = $1",
    )
    .bind(job.get())
    .execute(connection)
    .await
    .expect("make the job terminal");
}

async fn advance_attempts(connection: &mut PgConnection, job: JobId) {
    for n in 1..=3 {
        sqlx::query(
            "UPDATE build_jobs SET state = 'dispatched', attempt = attempt + 1,
                 lease_id = nextval('build_job_lease_seq'),
                 lease_expires_at = clock_timestamp() + interval '1 hour',
                 worker_id = 'fixture-worker', session_id = 'fixture-session',
                 host_arch = arch, dispatched_at = clock_timestamp()
             WHERE id = $1",
        )
        .bind(job.get())
        .execute(&mut *connection)
        .await
        .expect("simulate dispatch without starting a worker");
        if n < 3 {
            sqlx::query(
                "UPDATE build_jobs SET state = 'scheduled', lease_id = NULL,
                     lease_expires_at = NULL, worker_id = NULL, session_id = NULL, host_arch = NULL
                 WHERE id = $1",
            )
            .bind(job.get())
            .execute(&mut *connection)
            .await
            .expect("requeue the dispatched job");
        }
    }
}

fn attempt(id: JobId, n: u32) -> JobAttempt {
    JobAttempt {
        id,
        attempt: Attempt::new(n),
    }
}

async fn lookup(
    connection: &mut PgConnection,
    target: &Target,
    package_id: i64,
    package: &MultibuildName,
    selector: Selector<'_>,
) -> Option<SavedBuildInfo> {
    PgBuildJobs
        .saved_buildinfo(connection, target, package_id, package, selector)
        .await
        .expect("read saved buildinfo")
}

async fn job_states(connection: &mut PgConnection) -> Vec<(i64, String, i32)> {
    sqlx::query_as("SELECT id, state, attempt FROM build_jobs ORDER BY id")
        .fetch_all(connection)
        .await
        .expect("read job states for the read-only assertion")
}

async fn table_writes(connection: &mut PgConnection) -> Vec<(String, String, i64, i64, i64)> {
    // Setup and lookup use the same backend, so forcing a flush outside the
    // measured transaction makes its cumulative counters comparable.
    sqlx::query("SELECT pg_stat_force_next_flush()")
        .execute(&mut *connection)
        .await
        .expect("flush the fixture backend's stats");
    sqlx::query_as(
        "SELECT schemaname::text, relname::text, n_tup_ins, n_tup_upd, n_tup_del
         FROM pg_stat_user_tables ORDER BY schemaname, relname",
    )
    .fetch_all(connection)
    .await
    .expect("read cumulative user table writes")
}

async fn recreate_target(connection: &mut PgConnection, project: i64, original: &Target) -> Target {
    sqlx::query("UPDATE projects SET deleted_at = now() WHERE id = $1")
        .bind(project)
        .execute(&mut *connection)
        .await
        .expect("soft-delete the build project");
    let repository_id = sqlx::query_scalar(
        "WITH project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT name, src_shard_id, repo_shard_id FROM projects WHERE id = $1
             RETURNING id
         ), repository AS (
             INSERT INTO repositories (project_id, name)
             SELECT p.id, r.name FROM project p, repositories r WHERE r.id = $2
             RETURNING id
         )
         INSERT INTO repository_architectures (repository_id, arch, position)
         SELECT id, $3, 0 FROM repository RETURNING repository_id",
    )
    .bind(project)
    .bind(original.repository_id)
    .bind(original.arch.as_str())
    .fetch_one(connection)
    .await
    .expect("recreate the project and repository under the same names");
    Target {
        repository_id,
        arch: original.arch.clone(),
    }
}
