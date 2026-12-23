#![cfg(feature = "testing")]

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use obsr_db::build::reservations::{self, ReservationRequest};
use obsr_db::build::{BuildError, ReaperEpoch, Target, policies, profiles, telemetry};
use obsr_db::leader::LeaderElector;
use obsr_db::testing::TestDb;
use obsr_model::types::{
    IsolationPolicy, JobId, MultibuildName, ProfileSample, ResourcePolicy, ResourceProfile,
    ResourceVector, SizingMode,
};
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use tokio::time::{sleep, timeout};

struct Fixture {
    test: TestDb,
    target: Target,
    project: i64,
    package: i64,
    other_project: i64,
    other_package: i64,
    editor: i64,
}

impl Fixture {
    async fn start() -> Self {
        let test = TestDb::start().await;
        let (repository_id, project, package, other_project, other_package, editor) =
            sqlx::query_as(
                "WITH s AS (
                     INSERT INTO storage_shards (kind, name, internal_url, external_url)
                     VALUES ('src', 'main', 'https://src.example', 'https://src.example'),
                            ('repo', 'main', 'https://repo.example', 'https://repo.example')
                     RETURNING id, kind
                 ), p AS (
                     INSERT INTO projects (name, src_shard_id, repo_shard_id)
                     SELECT names.name, src.id, repo.id FROM s src CROSS JOIN s repo
                     CROSS JOIN (VALUES ('Build'), ('Other')) names(name)
                     WHERE src.kind = 'src' AND repo.kind = 'repo'
                     RETURNING id, name
                 ), r AS (
                     INSERT INTO repositories (project_id, name)
                     SELECT p.id, 'standard' FROM p WHERE p.name = 'Build'
                     RETURNING id, project_id
                 ), k AS (
                     INSERT INTO packages (project_id, name)
                     SELECT id, 'pkg' FROM p RETURNING id, project_id
                 ), u AS (
                     INSERT INTO users (login) VALUES ('editor') RETURNING id
                 )
                 SELECT r.id, r.project_id, k.id, p.id, other.id, u.id
                 FROM r JOIN k USING (project_id)
                 JOIN p ON p.name = 'Other'
                 JOIN k other ON other.project_id = p.id
                 CROSS JOIN u",
            )
            .fetch_one(test.db().pool())
            .await
            .expect("seed projects, packages, repository and editor");
        Self {
            test,
            target: Target {
                repository_id,
                arch: "x86_64".parse().expect("valid architecture"),
            },
            project,
            package,
            other_project,
            other_package,
            editor,
        }
    }

    fn pool(&self) -> &PgPool {
        self.test.db().pool()
    }
}

async fn pid(conn: &mut PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(conn)
        .await
        .expect("read transaction backend ID")
}

async fn wait_for_blocker(pool: &PgPool, blocker: i32, blocked: i32) {
    timeout(Duration::from_secs(5), async {
        while !sqlx::query_scalar::<_, bool>("SELECT $1 = ANY(pg_blocking_pids($2))")
            .bind(blocker)
            .bind(blocked)
            .fetch_one(pool)
            .await
            .expect("inspect row lock wait")
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("reader or writer must wait for the first transaction");
}

#[tokio::test]
async fn pool_stats_aggregate_only_known_samples_in_the_half_open_window() {
    let fixture = TestDb::start().await;
    let start = OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("valid fixture time");
    let stamp = |seconds| start + time::Duration::seconds(seconds);
    sqlx::query(
        "WITH grants(name, cpu, memory, disk) AS (
             VALUES ('base', 20::numeric, 256::numeric, 200::numeric),
                    ('s32', 10, 32, 100), ('s64', 10, 64, 100),
                    ('s96', 10, 96, 100), ('s128', 10, 128, 100),
                    ('huge-actual', 18446744073709551615, 9223372036854775807, 9223372036854775807),
                    ('huge-shadow', 9223372036854775807, 18446744073709551615, 9223372036854775807)
         ), samples(id, seconds, pool, mode, attempt, outcome, failure, peak, actual, shadow) AS (
             VALUES (1,  -1, 'fast', 'shadow',  1, 'succeeded', NULL, 64, 'base', 's64'),
                    (2,   0, 'fast', 'shadow',  1, 'succeeded', NULL, 64, 'base', 's128'),
                    (3,   1, 'fast', 'shadow',  1, 'failed', 'memory_strong', 128, 'base', 's64'),
                    (4,   2, 'fast', 'shadow',  1, 'failed', 'memory_weak', 128, 'base', 's96'),
                    (5,   3, 'fast', 'shadow',  1, 'failed', 'memory_weak', 64, 'base', 's64'),
                    (6,   4, 'fast', 'shadow',  1, 'failed', 'memory_strong', 64, 'base', 's128'),
                    (7,   5, 'fast', 'shadow',  2, 'failed', 'memory_strong', 128, 'base', 's32'),
                    (8,   6, 'fast', 'shadow',  1, 'succeeded', NULL, 0, 'base', 's64'),
                    (9,   7, 'fast', 'shadow',  1, 'succeeded', NULL, NULL, 'base', 's64'),
                    (10,  8, 'fast', 'shadow',  1, 'succeeded', NULL, 64, 'base', NULL),
                    (11,  9, 'fast', 'shadow',  1, 'failed', 'disk_strong', 64, 'base', 's128'),
                    (12, 10, 'fast', 'shadow',  1, 'succeeded', NULL, 64, NULL, 's64'),
                    (13, 11, 'fast', 'shadow',  1, 'succeeded', NULL, 64, 'base', 's64'),
                    (14,  2, 'fast', 'enforce', 1, 'succeeded', NULL, 128, 'base', NULL),
                    (15,  3, 'fast', 'enforce', 1, 'succeeded', NULL, 128, 'base', 's64'),
                    (16,  4, 'idle', 'off',     2, 'succeeded', NULL, 128, 'base', 's64'),
                    (17,  5, 'idle', 'off',     3, 'succeeded', NULL, 128, 'base', NULL),
                    (18,  4, 'huge', 'off',     2, 'succeeded', NULL, NULL, 'huge-actual', 'huge-shadow'),
                    (19,  5, 'huge', 'off',     3, 'succeeded', NULL, NULL, 'huge-actual', 'huge-shadow'),
                    (20,  6, 'solo', 'enforce', 1, 'succeeded', NULL, NULL, 'base', NULL),
                    (21,  7, 'fast', 'shadow',  1, 'badhost', 'memory_strong', 128, 'base', 's64'),
                    (22,  7, 'only-bad', 'off', 1, 'badhost', NULL, 64, 'base', 's64'),
                    (23,  8, NULL, 'shadow',    1, 'succeeded', NULL, 64, 'base', 's64'),
                    (24,  8, 'fast', NULL,      1, 'succeeded', NULL, 64, 'base', 's64')
         ), resource_grants AS (
             SELECT name, jsonb_build_object(
                 'charged', jsonb_build_object('cpu_millis', cpu, 'memory_bytes', memory, 'disk_bytes', disk),
                 'jobs', 1, 'cpu_limit_millis', 1000
             ) AS value FROM grants
         )
         INSERT INTO build_resource_telemetry (
             finished_at, job_id, attempt, repository_id, arch, package_name, srcmd5,
             versrel, worker_id, worker_pool, sizing_mode, outcome, failure_class,
             working_set_peak, resource_grant, shadow_grant
         )
         SELECT $1::timestamptz + s.seconds * interval '1 second', s.id, s.attempt, 1, 'x86_64',
                'pkg', '0123456789abcdef0123456789abcdef', '1-1', 'worker',
                s.pool, s.mode, s.outcome, s.failure, s.peak, a.value, r.value
         FROM samples s
         LEFT JOIN resource_grants a ON a.name = s.actual
         LEFT JOIN resource_grants r ON r.name = s.shadow",
    )
    .bind(start)
    .execute(fixture.db().pool())
    .await
    .expect("seed timestamped telemetry");

    let mut conn = fixture.db().pool().acquire().await.expect("stats reader");
    let stats = telemetry::pool_stats(&mut conn, start..stamp(11))
        .await
        .expect("aggregate saved attempts");
    assert_eq!(
        stats.len(),
        5,
        "exclude unknown attribution and badhost-only groups"
    );
    let group = |pool: &str, mode| {
        stats
            .iter()
            .find(|row| row.pool == pool && row.mode == mode)
            .unwrap_or_else(|| panic!("missing stats for {pool}:{mode:?}"))
    };
    let shadow = group("fast", SizingMode::Shadow);
    assert_eq!(shadow.samples, 11);
    assert_eq!(shadow.first_finished_at, start);
    assert_eq!(shadow.last_finished_at, stamp(10));
    let coverage = shadow.memory_coverage.as_ref().expect("known working sets");
    assert_eq!((coverage.covered, coverage.known), (4, 7));
    assert_eq!(shadow.memory_ratio_median, Some(0.875));
    let first = shadow.first_attempts.as_ref().expect("first attempts");
    assert_eq!((first.total, first.oom_strong, first.oom_weak), (10, 2, 2));
    let paired = shadow.shadow.as_ref().expect("paired grants");
    assert_eq!(paired.samples, 9);
    assert_eq!(
        paired.recommended,
        ResourceVector {
            cpu_millis: 90,
            memory_bytes: 768,
            disk_bytes: 900,
        },
    );
    assert_eq!(
        paired.actual,
        ResourceVector {
            cpu_millis: 180,
            memory_bytes: 2304,
            disk_bytes: 1800,
        },
    );

    let enforce = group("fast", SizingMode::Enforce);
    assert_eq!(enforce.samples, 2);
    let coverage = enforce
        .memory_coverage
        .as_ref()
        .expect("enforce suggestions");
    assert_eq!((coverage.covered, coverage.known), (1, 2));
    assert_eq!(enforce.memory_ratio_median, Some(1.25));
    let first = enforce.first_attempts.as_ref().expect("first attempts");
    assert_eq!((first.total, first.oom_strong, first.oom_weak), (2, 0, 0));
    let paired = enforce
        .shadow
        .as_ref()
        .expect("paired grants even in enforce");
    assert_eq!(paired.samples, 1);
    assert_eq!(
        paired.recommended,
        ResourceVector {
            cpu_millis: 10,
            memory_bytes: 64,
            disk_bytes: 100,
        },
    );
    assert_eq!(
        paired.actual,
        ResourceVector {
            cpu_millis: 20,
            memory_bytes: 256,
            disk_bytes: 200,
        },
    );

    let off = group("idle", SizingMode::Off);
    assert_eq!(off.samples, 2);
    let coverage = off
        .memory_coverage
        .as_ref()
        .expect("explicit recommendation in off mode");
    assert_eq!((coverage.covered, coverage.known), (0, 1));
    assert_eq!(off.memory_ratio_median, Some(0.5));
    assert!(off.first_attempts.is_none(), "retry-only group");
    assert_eq!(
        off.shadow
            .as_ref()
            .expect("paired grants in off mode")
            .samples,
        1
    );

    let huge = group("huge", SizingMode::Off);
    assert!(huge.memory_coverage.is_none());
    assert!(huge.memory_ratio_median.is_none());
    let paired = huge
        .shadow
        .as_ref()
        .expect("paired grants with unsigned values");
    let limit = i64::MAX.unsigned_abs();
    let saturated = ResourceVector {
        cpu_millis: limit,
        memory_bytes: limit,
        disk_bytes: limit,
    };
    assert_eq!(paired.samples, 2);
    assert_eq!(paired.recommended, saturated);
    assert_eq!(paired.actual, saturated);

    let solo = group("solo", SizingMode::Enforce);
    assert!(solo.memory_coverage.is_none());
    assert!(solo.memory_ratio_median.is_none());
    assert!(
        solo.shadow.is_none(),
        "an unpaired actual grant is not a comparison"
    );

    assert!(
        telemetry::pool_stats(&mut conn, stamp(12)..stamp(13))
            .await
            .expect("query an empty window")
            .is_empty()
    );
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn policy_merge_uses_only_the_live_destination_package() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let mut tx = pool.begin().await.expect("begin policy setup");
    for capability in ["avx512", "gpu"] {
        assert!(
            policies::register_capability(&mut tx, capability)
                .await
                .expect("register capability")
        );
    }
    let project = ResourcePolicy {
        isolation_policy: Some(IsolationPolicy::Kvm),
        worker_pool: Some("default".into()),
        capabilities: BTreeSet::from(["avx512".into()]),
        max_jobs: Some(8),
        cap_cpu: Some(8000),
        cap_memory: Some(1000),
        cap_disk: Some(3000),
    };
    let package = ResourcePolicy {
        isolation_policy: Some(IsolationPolicy::Any),
        worker_pool: Some("fast".into()),
        capabilities: BTreeSet::from(["gpu".into()]),
        max_jobs: Some(16),
        cap_cpu: Some(4000),
        cap_memory: None,
        cap_disk: Some(6000),
    };
    policies::write(&mut tx, fixture.project, None, &project, fixture.editor)
        .await
        .expect("write project override");
    policies::write(
        &mut tx,
        fixture.project,
        Some(fixture.package),
        &package,
        fixture.editor,
    )
    .await
    .expect("write package override");
    policies::write(
        &mut tx,
        fixture.other_project,
        Some(fixture.other_package),
        &ResourcePolicy {
            worker_pool: Some("foreign".into()),
            ..ResourcePolicy::default()
        },
        fixture.editor,
    )
    .await
    .expect("write same-name package's override in a different project");
    assert!(matches!(
        policies::unregister_capability(&mut tx, "gpu").await,
        Err(BuildError::Conflict)
    ));
    assert!(matches!(
        policies::write(
            &mut tx,
            fixture.project,
            Some(fixture.other_package),
            &package,
            fixture.editor,
        )
        .await,
        Err(BuildError::InvalidInput)
    ));
    tx.commit()
        .await
        .expect("commit project and package policy");

    let mut conn = pool.acquire().await.expect("acquire lookup connection");
    let flavor: MultibuildName = "pkg:flavor".parse().expect("valid flavored package");
    let missing = "not-present".parse().expect("valid missing package name");
    let keys = [
        (fixture.target.repository_id, &missing),
        (fixture.target.repository_id, &flavor),
    ];
    let mut effective = policies::load_effective_batch(&mut conn, &keys)
        .await
        .expect("load merged policies");
    let merged = effective.pop().expect("effective flavor policy");
    let project_only = effective.pop().expect("effective project policy");
    assert_eq!(merged.isolation_policy, IsolationPolicy::Kvm);
    assert_eq!(merged.worker_pool.as_deref(), Some("fast"));
    assert_eq!(
        merged.capabilities,
        BTreeSet::from(["avx512".into(), "gpu".into()])
    );
    assert_eq!(merged.max_jobs, Some(8));
    assert_eq!(merged.cap_cpu, Some(4000));
    assert_eq!(merged.cap_memory, Some(1000));
    assert_eq!(merged.cap_disk, Some(3000));
    assert_eq!(project_only.worker_pool.as_deref(), Some("default"));

    let error = sqlx::query(
        "INSERT INTO resource_policies (project_id, package_id, updated_by) VALUES ($1, $2, $3)",
    )
    .bind(fixture.project)
    .bind(fixture.other_package)
    .bind(fixture.editor)
    .execute(&mut *conn)
    .await
    .expect_err("database must reject cross-project package policies");
    assert_eq!(
        error
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("23503")
    );

    sqlx::query("UPDATE packages SET deleted_at = clock_timestamp() WHERE id = $1")
        .bind(fixture.package)
        .execute(&mut *conn)
        .await
        .expect("soft delete the target package");
    assert_eq!(
        policies::load_effective_batch(&mut conn, &keys)
            .await
            .expect("load effective policy after soft delete"),
        [project_only.clone(), project_only],
        "neither a deleted target package nor a same-name foreign package applies",
    );
    drop(conn);
    fixture.test.close().await;
}

#[tokio::test]
async fn locked_policy_decisions_see_concurrent_creation_and_deletion() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let policy = ResourcePolicy {
        isolation_policy: Some(IsolationPolicy::Kvm),
        ..ResourcePolicy::default()
    };
    let mut writer = pool.begin().await.expect("begin policy creation");
    assert!(
        policies::read_locked(&mut writer, fixture.project, None)
            .await
            .expect("lock a scope with no override")
            .0
            .is_none()
    );
    policies::write(&mut writer, fixture.project, None, &policy, fixture.editor)
        .await
        .expect("create previously absent override");
    let mut reader = pool
        .begin()
        .await
        .expect("begin concurrent package decision");
    let (blocker, blocked) = (pid(&mut writer).await, pid(&mut reader).await);
    let (created, ()) = tokio::join!(
        policies::read_locked(&mut reader, fixture.project, Some(fixture.package)),
        async {
            wait_for_blocker(pool, blocker, blocked).await;
            writer.commit().await.expect("commit creation");
        },
    );
    let (created, package) = created.expect("read after creation");
    assert_eq!(created.expect("see committed override").policy, policy);
    assert!(package.is_none());
    assert!(
        policies::delete(&mut reader, fixture.project, None)
            .await
            .expect("delete the project override")
    );
    let mut follower = pool
        .begin()
        .await
        .expect("begin decision concurrent with delete");
    let blocked = pid(&mut follower).await;
    let (deleted, ()) = tokio::join!(
        policies::read_locked(&mut follower, fixture.project, Some(fixture.package)),
        async {
            wait_for_blocker(pool, pid(&mut reader).await, blocked).await;
            reader.commit().await.expect("commit deletion");
        },
    );
    assert_eq!(deleted.expect("read after deletion"), (None, None));
    follower.rollback().await.expect("end decision transaction");
    fixture.test.close().await;
}

#[tokio::test]
async fn unlocked_policy_reads_keep_their_snapshot() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let project = fixture.project;
    let package = Some(fixture.package);
    let other_package = Some(fixture.other_package);
    let policy = |max_jobs| ResourcePolicy {
        max_jobs: Some(max_jobs),
        ..ResourcePolicy::default()
    };

    let mut seed = pool.begin().await.expect("begin policy setup");
    for (project, package, max_jobs) in [
        (project, None, 2),
        (project, package, 3),
        (fixture.other_project, other_package, 6),
    ] {
        policies::write(
            &mut seed,
            project,
            package,
            &policy(max_jobs),
            fixture.editor,
        )
        .await
        .expect("seed scope override");
    }
    seed.commit().await.expect("commit initial overrides");

    let mut writer = pool.begin().await.expect("begin policy update");
    let baseline = policies::read_locked(&mut writer, project, package)
        .await
        .expect("lock project and package");
    for (package, max_jobs) in [(None, 4), (package, 5)] {
        policies::write(
            &mut writer,
            project,
            package,
            &policy(max_jobs),
            fixture.editor,
        )
        .await
        .expect("update scope override");
    }

    let snapshot_sql = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY";
    let mut reader = pool.begin_with(snapshot_sql).await.expect("begin snapshot");
    let before = timeout(
        Duration::from_secs(5),
        policies::read(&mut reader, project, package),
    )
    .await
    .expect("snapshot read must not wait on the writer")
    .expect("read both overrides while writer holds locks");
    assert_eq!(before, baseline);
    let (old_project, old_package) = (&before.0, &before.1);
    let old_project = old_project.as_ref().expect("old project override");
    let old_package = old_package.as_ref().expect("old package override");
    assert_eq!(old_project.policy, policy(2));
    assert_eq!(old_package.policy, policy(3));
    assert_eq!(old_project.updated_by, fixture.editor);
    assert_eq!(old_package.updated_by, fixture.editor);

    writer.commit().await.expect("commit new overrides");
    assert_eq!(
        policies::read(&mut reader, project, package)
            .await
            .expect("reread original snapshot"),
        before
    );
    reader.commit().await.expect("end original snapshot");

    let mut fresh = pool
        .begin_with(snapshot_sql)
        .await
        .expect("begin new snapshot");
    let (new_project, new_package) = policies::read(&mut fresh, project, package)
        .await
        .expect("read updated overrides");
    assert_eq!(
        new_project.as_ref().expect("new project override").policy,
        policy(4)
    );
    assert_eq!(new_package.expect("new package override").policy, policy(5));
    assert_eq!(
        policies::read(&mut fresh, project, None)
            .await
            .expect("read project only"),
        (new_project, None)
    );
    let (other_project, other_package) =
        policies::read(&mut fresh, fixture.other_project, other_package)
            .await
            .expect("read package without a project override");
    assert!(other_project.is_none());
    assert_eq!(
        other_package.expect("other package override").policy,
        policy(6)
    );
    fresh.commit().await.expect("end new snapshot");
    fixture.test.close().await;
}

fn fit(samples: &[ProfileSample]) -> ResourceProfile {
    ResourceProfile {
        model_version: 1,
        samples: Vec::new(),
        serial_ms: samples
            .last()
            .and_then(|sample| sample.main_wall_ms)
            .map(|ms| ms as f64 + 0.5),
        parallel_ms: None,
        mem_base: None,
        mem_per_job: None,
        disk_bound: None,
        mem_floor: None,
        race_cap: None,
        confidence: Some(0.75),
    }
}

async fn read_profile(fixture: &Fixture, package: &MultibuildName) -> Option<ResourceProfile> {
    let mut conn = fixture
        .pool()
        .acquire()
        .await
        .expect("acquire connection to read profile");
    profiles::load_batch(
        &mut conn,
        &fixture.target.arch,
        &[(fixture.target.repository_id, package)],
    )
    .await
    .expect("load package profile")
    .pop()
    .expect("lookup returns a slot for the requested key")
}

async fn fold_committed(pool: &PgPool, fence: &ReaperEpoch, limit: u32) -> u64 {
    let mut tx = pool.begin().await.expect("begin profile fold");
    let folded = profiles::fold_pending(&mut tx, fence, limit, fit)
        .await
        .expect("fold pending telemetry");
    tx.commit().await.expect("commit profile fold");
    folded
}

#[tokio::test]
async fn profile_fold_is_fenced_atomic_and_keeps_latest_distinct_attempts() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let repository = fixture.target.repository_id;
    let package = "pkg:flavor".parse().expect("valid flavored package");
    let leader = LeaderElector::new(fixture.test.db())
        .acquire(ReaperEpoch::ELECTION_NAME, "profiles-test")
        .await
        .expect("acquire reaper leadership")
        .expect("elect profile folder");
    let fence = ReaperEpoch {
        epoch: leader.epoch(),
    };
    let start: OffsetDateTime = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(pool)
        .await
        .expect("read database time");
    sqlx::query(
        "INSERT INTO build_resource_telemetry (finished_at, job_id, attempt, repository_id, arch,
             package_name, srcmd5, versrel, recipe_type, execution_class, worker_id, outcome, main_wall_ms)
         SELECT $1::timestamptz + n * interval '1 millisecond', n, 1, $2, 'x86_64', 'pkg:flavor',
                'checksum', '1-1', 'spec', CASE WHEN n <> 24 THEN 'kvm' END, 'worker',
                CASE WHEN n = 23 THEN 'badhost' ELSE 'succeeded' END, n
         FROM generate_series(1, 24) AS n",
    )
    .bind(start)
    .bind(repository)
    .execute(pool)
    .await
    .expect("seed successful, bad-host and unknown-provenance attempts");

    let mut tx = pool.begin().await.expect("begin fenced profile fold");
    let stale = ReaperEpoch {
        epoch: fence.epoch - 1,
    };
    assert!(matches!(
        profiles::fold_pending(&mut tx, &stale, 24, fit).await,
        Err(BuildError::Fenced)
    ));
    tx.rollback().await.expect("end fenced fold");
    let mut tx = pool.begin().await.expect("begin rollback fold");
    assert_eq!(
        profiles::fold_pending(&mut tx, &fence, 24, fit)
            .await
            .expect("stage fold before rollback"),
        24
    );
    tx.rollback()
        .await
        .expect("roll back profile and fold markers");
    assert!(read_profile(&fixture, &package).await.is_none());
    assert_eq!(fold_committed(pool, &fence, 24).await, 24);
    let first = read_profile(&fixture, &package)
        .await
        .expect("profile after first fold");
    assert_eq!(
        first.samples.iter().map(|s| s.job_id).collect::<Vec<_>>(),
        (3..=22).collect::<Vec<_>>()
    );
    assert_eq!(first.serial_ms, Some(22.5));
    assert_eq!(fold_committed(pool, &fence, 24).await, 0);
    assert_eq!(read_profile(&fixture, &package).await, Some(first));

    sqlx::query(
        "INSERT INTO build_resource_telemetry (finished_at, job_id, attempt, repository_id, arch,
             package_name, srcmd5, versrel, recipe_type, execution_class, worker_id, outcome, main_wall_ms)
         SELECT $1::timestamptz + offset_ms * interval '1 millisecond', id, attempt, $2, 'x86_64', 'pkg:flavor',
                'checksum', '1-1', 'spec', 'kvm', 'worker', 'succeeded', wall
         FROM (VALUES (21, 2, 25, 25), (20, 1, 26, 26), (999, 1, 0, 999)) v(id, attempt, offset_ms, wall)",
    )
    .bind(start)
    .bind(repository)
    .execute(pool)
    .await
    .expect("insert an old attempt, a retry and a duplicate");
    assert_eq!(fold_committed(pool, &fence, 2).await, 2);
    assert_eq!(fold_committed(pool, &fence, 2).await, 1);
    let updated = read_profile(&fixture, &package)
        .await
        .expect("profile after deduplication");
    let ids = updated
        .samples
        .iter()
        .map(|s| (s.job_id, s.attempt))
        .collect::<Vec<_>>();
    assert_eq!(
        ids,
        (4..=22)
            .filter(|&id| id != 20)
            .map(|id| (id, 1))
            .chain([(21, 2), (20, 1)])
            .collect::<Vec<_>>()
    );
    assert_eq!(updated.serial_ms, Some(26.5));

    sqlx::query(
        "UPDATE build_resource_telemetry SET folded = false
         WHERE repository_id = $1 AND job_id = 22",
    )
    .bind(repository)
    .execute(pool)
    .await
    .expect("expose a pending attempt before reset");
    let mut reset = pool.begin().await.expect("begin reset");
    profiles::reset(&mut reset, &fixture.target, &package)
        .await
        .expect("stage reset and pending-sample consumption");
    assert_eq!(
        fold_committed(pool, &fence, 24).await,
        0,
        "a pending reset must not permit another transaction to refold its telemetry",
    );
    reset.commit().await.expect("finish reset");
    assert_eq!(fold_committed(pool, &fence, 24).await, 0);
    assert!(read_profile(&fixture, &package).await.is_none());
    let archived: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM build_resource_telemetry WHERE repository_id = $1 AND folded",
    )
    .bind(repository)
    .fetch_one(pool)
    .await
    .expect("count the retained telemetry history");
    assert_eq!(archived, 27, "reset keeps folded telemetry history intact");

    sqlx::query("UPDATE build_resource_telemetry SET folded = false WHERE repository_id = $1 AND job_id = 22")
        .bind(repository)
        .execute(pool)
        .await
        .expect("expose a pending attempt to rebuild the profile");
    assert_eq!(fold_committed(pool, &fence, 24).await, 1);
    sqlx::query("DELETE FROM repositories WHERE id = $1")
        .bind(repository)
        .execute(pool)
        .await
        .expect("delete repository");
    assert!(read_profile(&fixture, &package).await.is_none());
    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM build_resource_telemetry WHERE repository_id = $1",
    )
    .bind(repository)
    .fetch_one(pool)
    .await
    .expect("count telemetry after repository deletion");
    assert_eq!(
        remaining, 0,
        "deleting the repository removes its telemetry"
    );
    drop(leader);
    fixture.test.close().await;
}

const REFIT_VERSION: i32 = 2;

#[tokio::test]
async fn recipe_medians_use_latest_sample_and_filter_coefficients_independently() {
    let fixture = Fixture::start().await;
    sqlx::query(
        "WITH sample(data) AS (
             SELECT jsonb_build_object('job_id', 1, 'attempt', 1, 'finished_at_micros', 0,
                                       'recipe_type', 'previous', 'execution_class', 'kvm',
                                       'outcome', 'succeeded')
         ), cases(name, recipe, version, serial, parallel, base, per_job, disk, overrides, history) AS (
             VALUES ('one', 'spec', 2, 10::float8, 5::float8, NULL::float8, NULL::float8,
                     0::float8, '{}'::jsonb, NULL::jsonb),
                    ('two', 'spec', 2, 30, 9, -1, '-Infinity', 8, '{}', NULL),
                    ('three', 'spec', 2, 'NaN', 15, 6, -1, 16, '{}', NULL),
                    ('four', 'spec', 2, NULL, 'Infinity', 'NaN', 'NaN', 24, '{}', NULL),
                    ('future', 'future_recipe', 2, 40, NULL, NULL, 2, NULL, '{}', NULL),
                    ('old-version', 'spec', 1, 1000, 1000, 1000, 1000, 1000, '{}', NULL),
                    ('unknown', 'unknown', 2, 1000, 1000, 1000, 1000, 1000, '{}', NULL),
                    ('empty', '', 2, 1000, 1000, 1000, 1000, 1000, '{}', NULL),
                    ('null-recipe', NULL, 2, 1000, 1000, 1000, 1000, 1000, '{}', NULL),
                    ('no-samples', 'spec', 2, 1000, 1000, 1000, 1000, 1000, '{}', '[]'),
                    ('not-array', 'spec', 2, 1000, 1000, 1000, 1000, 1000, '{}',
                     '{\"recipe_type\":\"spec\"}'),
                    ('null-sample', 'spec', 2, 1000, 1000, 1000, 1000, 1000, '{}', '[null]'),
                    ('bad-sample', 'spec', 2, 1000, 1000, 1000, 1000, 1000,
                     '{\"job_id\":\"invalid\"}', NULL)
         )
         INSERT INTO package_resource_profiles (
             repository_id, arch, package_name, model_version, samples, serial_ms, parallel_ms,
             mem_base, mem_per_job, disk_bound, mem_floor, race_cap, confidence
         )
         SELECT $1, $2, name, version,
                COALESCE(history, jsonb_build_array(data, data || jsonb_build_object(
                    'recipe_type', recipe, 'job_id', 2, 'finished_at_micros', 1
                ) || overrides)),
                serial, parallel, base, per_job, disk, 100, 4, 0.5
         FROM cases CROSS JOIN sample",
    )
    .bind(fixture.target.repository_id)
    .bind(fixture.target.arch.as_str())
    .execute(fixture.pool())
    .await
    .expect("seed profile coefficients and sample histories");

    let mut conn = fixture.pool().acquire().await.expect("acquire connection");
    let medians = profiles::recipe_medians(&mut conn, REFIT_VERSION)
        .await
        .expect("load recipe medians");
    let spec = ResourceProfile {
        model_version: REFIT_VERSION,
        samples: Vec::new(),
        serial_ms: Some(20.0),
        parallel_ms: Some(9.0),
        mem_base: Some(6.0),
        mem_per_job: None,
        disk_bound: Some(12.0),
        mem_floor: None,
        race_cap: None,
        confidence: None,
    };
    let future = ResourceProfile {
        serial_ms: Some(40.0),
        parallel_ms: None,
        mem_base: None,
        mem_per_job: Some(2.0),
        disk_bound: None,
        ..spec.clone()
    };
    assert_eq!(
        medians,
        BTreeMap::from([
            ("future_recipe".to_owned(), future),
            ("spec".to_owned(), spec)
        ])
    );
    drop(conn);
    fixture.test.close().await;
}

fn refit(samples: &[ProfileSample]) -> ResourceProfile {
    ResourceProfile {
        model_version: REFIT_VERSION,
        parallel_ms: samples
            .first()
            .and_then(|sample| sample.main_wall_ms)
            .map(|ms| ms as f64),
        mem_base: Some(100.0),
        mem_per_job: Some(10.0),
        disk_bound: Some(200.0),
        mem_floor: Some(125),
        race_cap: Some(4),
        confidence: None,
        ..fit(samples)
    }
}

async fn seed_profiles_without_telemetry(pool: &PgPool, fence: &ReaperEpoch, keys: &[(i64, &str)]) {
    let (repositories, packages): (Vec<_>, Vec<_>) = keys.iter().copied().unzip();
    let inserted = sqlx::query(
        "INSERT INTO build_resource_telemetry (finished_at, job_id, attempt, repository_id, arch,
             package_name, srcmd5, versrel, recipe_type, execution_class, worker_id, outcome, main_wall_ms)
         SELECT statement_timestamp() + a.wall * interval '1 millisecond', p.ord * 10 + a.id, 1,
                p.repository_id, 'x86_64', p.package_name, 'checksum', '1-1',
                'spec', 'kvm', 'worker', 'succeeded', a.wall
         FROM unnest($1::bigint[], $2::text[]) WITH ORDINALITY p(repository_id, package_name, ord)
         CROSS JOIN (VALUES (2, 10), (1, 20)) a(id, wall)",
    )
    .bind(&repositories)
    .bind(&packages)
    .execute(pool)
    .await
    .expect("seed two attempts per profile");
    let attempts = u32::try_from(inserted.rows_affected()).expect("few test attempts");
    assert_eq!(
        fold_committed(pool, fence, attempts).await,
        u64::from(attempts)
    );
    sqlx::query("DELETE FROM build_resource_telemetry")
        .execute(pool)
        .await
        .expect("discard telemetry after the initial fit");
}

async fn refit_committed(pool: &PgPool, fence: &ReaperEpoch, limit: u32) -> u64 {
    let mut tx = pool.begin().await.expect("begin profile refit");
    let count = profiles::refit_outdated(&mut tx, fence, REFIT_VERSION, limit, refit)
        .await
        .expect("refit outdated profiles");
    tx.commit().await.expect("commit profile refit");
    count
}

async fn sample_history(
    fixture: &Fixture,
    package: &MultibuildName,
) -> (serde_json::Value, OffsetDateTime) {
    sqlx::query_as(
        "SELECT samples, updated_at FROM package_resource_profiles
         WHERE repository_id = $1 AND arch = $2 AND package_name = $3",
    )
    .bind(fixture.target.repository_id)
    .bind(fixture.target.arch.as_str())
    .bind(package.as_str())
    .fetch_one(fixture.pool())
    .await
    .expect("read saved sample history and update timestamp")
}

#[tokio::test]
async fn profile_refit_is_bounded_reentrant_and_uses_only_saved_samples() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let repository = fixture.target.repository_id;
    let leader = LeaderElector::new(fixture.test.db())
        .acquire(ReaperEpoch::ELECTION_NAME, "profile-refit-test")
        .await
        .expect("acquire reaper leadership")
        .expect("elect profile refitter");
    let fence = ReaperEpoch {
        epoch: leader.epoch(),
    };
    seed_profiles_without_telemetry(
        pool,
        &fence,
        &[
            (repository, "z-oldest"),
            (repository, "a-older"),
            (repository, "newer"),
        ],
    )
    .await;
    sqlx::query(
        "UPDATE package_resource_profiles SET updated_at = 'epoch',
             model_version = CASE package_name WHEN 'z-oldest' THEN 0
                              WHEN 'newer' THEN $1 + 1 ELSE model_version END",
    )
    .bind(REFIT_VERSION)
    .execute(pool)
    .await
    .expect("establish model version order distinct from package order");
    let oldest = "z-oldest".parse().expect("valid oldest package");
    let older = "a-older".parse().expect("valid older package");
    let newer = "newer".parse().expect("valid newer package");
    let original = read_profile(&fixture, &oldest)
        .await
        .expect("oldest profile");
    let higher = read_profile(&fixture, &newer)
        .await
        .expect("higher-version profile");
    let (saved, updated_at) = sample_history(&fixture, &oldest).await;
    let higher_history = sample_history(&fixture, &newer).await;

    let mut tx = pool.begin().await.expect("begin rollback refit");
    assert_eq!(
        profiles::refit_outdated(&mut tx, &fence, REFIT_VERSION, 1, refit)
            .await
            .expect("stage a single refit"),
        1
    );
    tx.rollback().await.expect("roll back staged refit");
    assert_eq!(
        read_profile(&fixture, &oldest).await.as_ref(),
        Some(&original)
    );
    assert_eq!(refit_committed(pool, &fence, 0).await, 0);
    assert_eq!(refit_committed(pool, &fence, 1).await, 1);
    let updated = read_profile(&fixture, &oldest)
        .await
        .expect("refitted oldest profile");
    let mut expected = refit(&original.samples);
    expected.samples = original.samples;
    assert_eq!(updated, expected);
    assert_eq!(
        updated.parallel_ms,
        Some(10.0),
        "fit saw the oldest sample first"
    );
    assert_eq!(
        updated
            .samples
            .iter()
            .map(|sample| sample.job_id)
            .collect::<Vec<_>>(),
        [12, 11],
        "samples are chronological, not sorted by job ID",
    );
    let (refitted_history, refitted_at) = sample_history(&fixture, &oldest).await;
    assert_eq!(
        refitted_history, saved,
        "stored timestamps and samples are untouched"
    );
    assert!(refitted_at > updated_at);
    assert_eq!(
        read_profile(&fixture, &older)
            .await
            .expect("older profile")
            .model_version,
        1
    );
    assert_eq!(refit_committed(pool, &fence, 1).await, 1);
    assert_eq!(
        read_profile(&fixture, &older)
            .await
            .expect("refitted older profile")
            .model_version,
        REFIT_VERSION,
    );
    assert_eq!(refit_committed(pool, &fence, 1).await, 0);
    assert_eq!(
        sample_history(&fixture, &oldest).await,
        (saved, refitted_at)
    );
    assert_eq!(read_profile(&fixture, &newer).await, Some(higher));
    assert_eq!(sample_history(&fixture, &newer).await, higher_history);
    drop(leader);
    fixture.test.close().await;
}

#[tokio::test]
async fn profile_refit_rejects_stale_fence_and_rolls_back_wrong_version_batch() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let repository = fixture.target.repository_id;
    let leader = LeaderElector::new(fixture.test.db())
        .acquire(ReaperEpoch::ELECTION_NAME, "profile-refit-errors-test")
        .await
        .expect("acquire reaper leadership")
        .expect("elect profile refitter");
    let fence = ReaperEpoch {
        epoch: leader.epoch(),
    };
    seed_profiles_without_telemetry(
        pool,
        &fence,
        &[(repository, "first"), (repository, "second")],
    )
    .await;

    let mut tx = pool.begin().await.expect("begin rejected refits");
    let stale = ReaperEpoch {
        epoch: fence.epoch - 1,
    };
    assert!(matches!(
        profiles::refit_outdated(&mut tx, &stale, REFIT_VERSION, 2, |_| {
            panic!("stale leadership must not run the fitter")
        })
        .await,
        Err(BuildError::Fenced),
    ));
    let mut calls = 0;
    assert!(matches!(
        profiles::refit_outdated(&mut tx, &fence, REFIT_VERSION, 2, |samples| {
            calls += 1;
            if calls == 1 {
                refit(samples)
            } else {
                fit(samples)
            }
        })
        .await,
        Err(BuildError::InvalidInput),
    ));
    assert_eq!(calls, 2, "reject the second fit after staging the first");
    tx.commit()
        .await
        .expect("commit the outer transaction after rejected savepoints");
    assert_eq!(
        refit_committed(pool, &fence, 2).await,
        2,
        "neither rejected refit saved a profile"
    );
    drop(leader);
    fixture.test.close().await;
}

#[tokio::test]
async fn profile_refit_skips_concurrent_reset_without_resurrecting_its_profile() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let repository = fixture.target.repository_id;
    let other: i64 = sqlx::query_scalar(
        "INSERT INTO repositories (project_id, name) VALUES ($1, 'standard') RETURNING id",
    )
    .bind(fixture.other_project)
    .fetch_one(pool)
    .await
    .expect("create a second repository");
    let leader = LeaderElector::new(fixture.test.db())
        .acquire(ReaperEpoch::ELECTION_NAME, "profile-refit-reset-test")
        .await
        .expect("acquire reaper leadership")
        .expect("elect profile refitter");
    let fence = ReaperEpoch {
        epoch: leader.epoch(),
    };
    seed_profiles_without_telemetry(
        pool,
        &fence,
        &[
            (repository, "removed"),
            (repository, "sibling"),
            (other, "available"),
        ],
    )
    .await;
    let removed = "removed".parse().expect("valid reset package");
    let sibling = "sibling".parse().expect("valid sibling package");
    let mut reset = pool.begin().await.expect("begin concurrent reset");
    profiles::reset(&mut reset, &fixture.target, &removed)
        .await
        .expect("stage deletion while holding the repository advisory lock");

    assert_eq!(
        timeout(Duration::from_secs(5), refit_committed(pool, &fence, 2))
            .await
            .expect("refit must not wait for the reset"),
        0,
        "busy candidates must not be replaced by profiles beyond the limit",
    );
    assert_eq!(
        timeout(Duration::from_secs(5), refit_committed(pool, &fence, 3))
            .await
            .expect("refit must make progress in another repository without waiting for reset"),
        1,
    );
    let other_version: i32 = sqlx::query_scalar(
        "SELECT model_version FROM package_resource_profiles
         WHERE repository_id = $1 AND arch = 'x86_64' AND package_name = 'available'",
    )
    .bind(other)
    .fetch_one(pool)
    .await
    .expect("read the profile in the available repository");
    assert_eq!(other_version, REFIT_VERSION);
    assert_eq!(
        read_profile(&fixture, &sibling)
            .await
            .expect("sibling profile")
            .model_version,
        1,
        "reset excludes refits of other packages in its repository",
    );
    reset.commit().await.expect("commit profile reset");
    assert_eq!(refit_committed(pool, &fence, 3).await, 1);
    assert_eq!(
        read_profile(&fixture, &sibling)
            .await
            .expect("refitted sibling profile")
            .model_version,
        REFIT_VERSION,
    );
    assert!(read_profile(&fixture, &removed).await.is_none());
    drop(leader);
    fixture.test.close().await;
}

#[tokio::test]
async fn reservations_serialize_conflicts_and_expired_holds_cannot_release_replacements() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    sqlx::query(
        "INSERT INTO workers (worker_id, auth_subject, pool, host_arch, build_arches, sandbox,
                             host_labels, worker_version, protocol_revision, slots)
         SELECT worker_id, 'owner', 'default', 'x86_64', ARRAY['x86_64'], 'kvm', '{}', 'test', 2, 1
         FROM (VALUES ('worker'), ('spare')) AS workers(worker_id)",
    )
    .execute(pool)
    .await
    .expect("register two workers");
    let jobs: Vec<i64> = sqlx::query_scalar(
        "INSERT INTO build_jobs (repository_id, arch, package_name, repo_shard_id,
             job_name, srcmd5, versrel, bcnt, buildinfo, epoch)
         SELECT $1, 'x86_64', n, repo_shard_id, n, 'checksum', '1-1', 1, '<buildinfo/>', 1
         FROM projects CROSS JOIN (VALUES ('one'), ('two')) names(n) WHERE projects.id = $2
         RETURNING id",
    )
    .bind(fixture.target.repository_id)
    .bind(fixture.project)
    .fetch_all(pool)
    .await
    .expect("seed two scheduled jobs");
    let now: OffsetDateTime = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(pool)
        .await
        .expect("read database time");
    let request = ReservationRequest {
        worker_id: "worker",
        job_id: JobId::new(jobs[0]),
        reserved: ResourceVector {
            cpu_millis: 2000,
            memory_bytes: 8 << 30,
            disk_bytes: 20 << 30,
        },
        starts_at: now + time::Duration::minutes(10),
        expires_at: now + time::Duration::minutes(20),
    };
    let mut tx = pool.begin().await.expect("begin original reservation");
    let old = reservations::reserve(&mut tx, &request)
        .await
        .expect("write original hold")
        .expect("worker and job were unreserved");
    tx.commit().await.expect("commit original hold");
    sqlx::query(
        "UPDATE dispatch_reservations SET starts_at = $1::timestamptz - interval '2 minutes',
             expires_at = $1::timestamptz - interval '1 minute' WHERE worker_id = 'worker'",
    )
    .bind(now)
    .execute(pool)
    .await
    .expect("expire the original hold without deleting it");
    let mut conn = pool
        .acquire()
        .await
        .expect("acquire reservation lookup connection");
    assert!(
        reservations::list_active(&mut conn)
            .await
            .expect("read active holds after expiry")
            .is_empty()
    );
    let mut winner = pool
        .begin()
        .await
        .expect("begin expiry cleanup and replacement");
    let replacement = reservations::reserve(&mut winner, &request)
        .await
        .expect("reclaim expired worker")
        .expect("expired hold did not block the same job and worker");
    let mut loser = pool.begin().await.expect("begin competing reservation");
    let (blocker, blocked) = (pid(&mut winner).await, pid(&mut loser).await);
    let competing = ReservationRequest {
        job_id: JobId::new(jobs[1]),
        ..request
    };
    let (lost, ()) = tokio::join!(reservations::reserve(&mut loser, &competing), async {
        wait_for_blocker(pool, blocker, blocked).await;
        winner
            .commit()
            .await
            .expect("commit expiry cleanup and replacement");
    },);
    assert!(
        lost.expect("complete competing reservation").is_none(),
        "one worker cannot be reserved for both jobs"
    );
    assert!(
        !reservations::release(&mut loser, &old)
            .await
            .expect("try to release with old token"),
        "an old token cannot release the same worker and job's new hold"
    );
    let alternate = ReservationRequest {
        worker_id: "spare",
        ..request
    };
    assert!(
        reservations::reserve(&mut loser, &alternate)
            .await
            .expect("check whether the same job can hold another worker")
            .is_none(),
        "one job cannot hold multiple workers"
    );
    loser.commit().await.expect("end competing reservation");
    let active = reservations::list_active(&mut conn)
        .await
        .expect("read active replacement");
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].job_id, replacement.job_id);
    assert_eq!(active[0].reserved, replacement.reserved);
    let mut tx = pool.begin().await.expect("begin release");
    assert!(
        reservations::release(&mut tx, &replacement)
            .await
            .expect("release with current token")
    );
    tx.commit().await.expect("commit release");
    assert!(
        reservations::list_active(&mut conn)
            .await
            .expect("read active reservations after release")
            .is_empty()
    );

    let mut assign = pool.begin().await.expect("begin assignment");
    sqlx::query(
        "UPDATE build_jobs SET state = 'dispatched', attempt = 1, lease_id = 1,
             lease_expires_at = statement_timestamp() + interval '1 minute', session_id = 'session',
             worker_id = 'worker', host_arch = 'x86_64', dispatched_at = statement_timestamp()
         WHERE id = $1",
    )
    .bind(competing.job_id.get())
    .execute(&mut *assign)
    .await
    .expect("stage assignment of the second job");
    let mut late = pool.begin().await.expect("begin late reservation");
    let (blocker, blocked) = (pid(&mut assign).await, pid(&mut late).await);
    let (late_result, ()) = tokio::join!(reservations::reserve(&mut late, &competing), async {
        wait_for_blocker(pool, blocker, blocked).await;
        assign.commit().await.expect("commit winning assignment");
    },);
    assert!(
        late_result.expect("complete late reservation").is_none(),
        "a racing reservation cannot outlive assignment of its job"
    );
    late.rollback().await.expect("end late reservation");
    drop(conn);
    fixture.test.close().await;
}
