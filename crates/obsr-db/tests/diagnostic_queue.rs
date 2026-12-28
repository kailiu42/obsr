#![cfg(feature = "testing")]

use std::error::Error;
use std::time::Duration;

use obsr_db::build::diagnostic_queue::{AttemptSource, MAX_QUEUE_PAGE, QueueCursor, QueueFilter};
use obsr_db::build::jobs::{
    BuildJobSelector, BuildJobState, JobAttempt, JobLease, PgBuildJobQueue,
};
use obsr_db::build::{BuildError, ReaperEpoch};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::leader::LeaderElector;
use obsr_db::testing::TestDb;
use obsr_model::types::{Arch, Attempt, BuildOutcome, JobId, WaitReason};

type TestResult = Result<(), Box<dyn Error>>;

struct Fixture {
    test: TestDb,
    queue: PgBuildJobQueue,
    repository: i64,
    shard: i64,
}

impl Fixture {
    async fn start() -> Result<Self, sqlx::Error> {
        let test = TestDb::start().await;
        let (repository, shard) = sqlx::query_as(
            "WITH shards AS (
                 INSERT INTO storage_shards (kind, name, internal_url, external_url)
                 VALUES ('src', 'test', 'http://src.test', 'https://src.test'),
                        ('repo', 'test', 'http://repo.test', 'https://repo.test')
                 RETURNING id, kind
             ), project AS (
                 INSERT INTO projects (name, src_shard_id, repo_shard_id)
                 SELECT 'Test', src.id, repo.id FROM shards src, shards repo
                 WHERE src.kind = 'src' AND repo.kind = 'repo' RETURNING id, repo_shard_id
             ), repo AS (
                 INSERT INTO repositories (project_id, name)
                 SELECT id, 'standard' FROM project RETURNING id
             )
             SELECT repo.id, project.repo_shard_id FROM repo, project",
        )
        .fetch_one(test.db().pool())
        .await?;
        Ok(Self {
            queue: PgBuildJobQueue::new(test.db()),
            test,
            repository,
            shard,
        })
    }

    async fn schedule(
        &self,
        arch: &str,
        package: &str,
        age_seconds: i32,
    ) -> Result<JobId, sqlx::Error> {
        sqlx::query_scalar(
            "INSERT INTO build_jobs (
                 repository_id, repo_shard_id, arch, package_name, job_name, srcmd5,
                 versrel, bcnt, buildinfo, epoch, ready_at
             ) VALUES (
                 $1, $2, $3, $4, $4, 'd41d8cd98f00b204e9800998ecf8427e',
                 '1-1', 1, '<buildinfo/>', 1, statement_timestamp() - make_interval(secs => $5)
             ) RETURNING id",
        )
        .bind(self.repository)
        .bind(self.shard)
        .bind(arch)
        .bind(package)
        .bind(f64::from(age_seconds))
        .fetch_one(self.test.db().pool())
        .await
        .map(JobId::new)
    }

    async fn seed_pools(&self) -> Result<(), sqlx::Error> {
        sqlx::query(
            "WITH project AS (
                 SELECT project_id AS id FROM repositories WHERE id = $1
             ), policy_user AS (
                 INSERT INTO users (login) VALUES ('queue-policy') RETURNING id
             ), pkg AS (
                 INSERT INTO packages (project_id, name)
                 SELECT id, 'override' FROM project RETURNING id, project_id
             ), worker AS (
                 INSERT INTO workers (
                     worker_id, auth_subject, pool, host_arch, build_arches, sandbox, host_labels,
                     worker_version, protocol_revision, slots
                 ) VALUES (
                     'assigned-worker', 'subject', 'actual', 'aarch64', ARRAY['x86_64'], 'kvm',
                     '{}', '1', 1, 1
                 )
             )
             INSERT INTO resource_policies (project_id, package_id, worker_pool, updated_by)
             SELECT project.id, NULL, 'default', policy_user.id FROM project, policy_user
             UNION ALL
             SELECT pkg.project_id, pkg.id, 'override', policy_user.id FROM pkg, policy_user",
        )
        .bind(self.repository)
        .execute(self.test.db().pool())
        .await?;
        Ok(())
    }

    async fn claim(&self, worker_id: &str) -> Result<JobLease, Box<dyn Error>> {
        let arch: Arch = "x86_64".parse()?;
        let mut claims = self
            .queue
            .claim(
                &BuildJobSelector {
                    worker_incarnation: None,
                    arch,
                    host_arch: "aarch64".parse()?,
                    session_id: format!("session-{worker_id}"),
                },
                1,
                Duration::from_secs(600),
                worker_id,
            )
            .await?;
        Ok(claims.pop().expect("one eligible scheduled job").item.lease)
    }
}

#[tokio::test]
async fn queue_filters_and_stable_pages_preserve_waiting_summary_and_lease() -> TestResult {
    let fixture = Fixture::start().await?;
    fixture.seed_pools().await?;
    let assigned = fixture.schedule("x86_64", "assigned", 600).await?;
    let lease = fixture.claim("assigned-worker").await?;
    assert_eq!(lease.job.id, assigned);
    let overridden = fixture.schedule("x86_64", "override:flavor", 120).await?;
    let inherited = fixture.schedule("x86_64", "inherited", 60).await?;
    let other_arch = fixture.schedule("aarch64", "other-arch", 300).await?;
    let exhausted = fixture.schedule("x86_64", "exhausted", 900).await?;
    sqlx::query(
        "UPDATE build_jobs
         SET attempt = CASE WHEN id = $1 THEN max_attempts ELSE attempt END,
             wait_reason = CASE WHEN id = $2 THEN 'capacity' END
         WHERE id IN ($1, $2)",
    )
    .bind(exhausted.get())
    .bind(overridden.get())
    .execute(fixture.test.db().pool())
    .await?;

    let queue = &fixture.queue;
    let x86_64 = "x86_64".parse()?;
    let arch_filter = QueueFilter {
        arch: Some(&x86_64),
        ..QueueFilter::default()
    };
    for limit in [0, MAX_QUEUE_PAGE + 1] {
        assert!(matches!(
            queue.diagnostic_queue(arch_filter, None, limit).await,
            Err(BuildError::InvalidInput)
        ));
    }
    let first = queue.diagnostic_queue(arch_filter, None, 1).await?;
    assert_eq!(first.waiting, 2);
    let [first_job] = first.jobs.as_slice() else {
        panic!("expected one assignment, got {:?}", first.jobs);
    };
    assert_eq!(first_job.job, lease.job);
    assert_eq!(first_job.state, BuildJobState::Dispatched);
    assert_eq!(first_job.worker_id.as_deref(), Some("assigned-worker"));
    assert_eq!(first_job.pool.as_deref(), Some("actual"));
    let observed_lease = first_job.lease.expect("assignment has a lease");
    assert_eq!(observed_lease.id, lease.lease_id);
    assert!(observed_lease.expires_at > first.observed_at);
    assert_eq!(first.next_cursor, Some(QueueCursor { after: assigned }));

    sqlx::query("UPDATE build_jobs SET dispatch_score = 1000 WHERE id = $1")
        .bind(inherited.get())
        .execute(fixture.test.db().pool())
        .await?;
    let next = queue
        .diagnostic_queue(arch_filter, first.next_cursor, 1)
        .await?;
    assert_eq!(next.waiting, 2);
    let [next_job] = next.jobs.as_slice() else {
        panic!("expected one waiting job, got {:?}", next.jobs);
    };
    assert_eq!(next_job.job.id, overridden);
    assert_eq!(next_job.wait_reason, Some(WaitReason::Capacity));
    assert_eq!(next_job.job.attempt, Attempt::new(0));
    assert!(next_job.lease.is_none());
    assert_eq!(next.oldest_wait, Some(next.observed_at - next_job.ready_at));
    let last = queue
        .diagnostic_queue(arch_filter, next.next_cursor, 1)
        .await?;
    assert_eq!(last.jobs[0].job.id, inherited);
    assert_eq!(last.next_cursor, None);
    let exhausted_page = queue
        .diagnostic_queue(arch_filter, Some(QueueCursor { after: inherited }), 1)
        .await?;
    assert!(exhausted_page.jobs.is_empty());
    assert_eq!(exhausted_page.waiting, 2);
    assert!(exhausted_page.oldest_wait.is_some());

    for (pool, job, waiting) in [
        ("override", overridden, 1),
        ("default", inherited, 1),
        ("actual", assigned, 0),
    ] {
        let filtered = queue
            .diagnostic_queue(
                QueueFilter {
                    pool: Some(pool),
                    ..arch_filter
                },
                None,
                10,
            )
            .await?;
        assert_eq!(filtered.waiting, waiting, "pool {pool}");
        assert_eq!(filtered.jobs[0].job.id, job, "pool {pool}");
        assert_eq!(filtered.jobs.len(), 1);
        assert_eq!(filtered.oldest_wait.is_some(), waiting != 0);
    }
    let by_id = queue
        .diagnostic_queue(
            QueueFilter {
                job_id: Some(other_arch),
                ..QueueFilter::default()
            },
            None,
            1,
        )
        .await?;
    assert_eq!(by_id.jobs[0].job.id, other_arch);
    assert_eq!(by_id.waiting, 1);
    let empty = queue
        .diagnostic_queue(
            QueueFilter {
                job_id: Some(other_arch),
                ..arch_filter
            },
            None,
            1,
        )
        .await?;
    assert!(empty.jobs.is_empty());
    assert_eq!(empty.waiting, 0);
    assert_eq!(empty.oldest_wait, None);
    fixture.test.close().await;
    Ok(())
}

#[tokio::test]
async fn exact_attempt_never_falls_back_across_retries_or_to_attempt_zero() -> TestResult {
    let fixture = Fixture::start().await?;
    let id = fixture.schedule("x86_64", "retry:flavor", 30).await?;
    let queue = &fixture.queue;
    let zero = JobAttempt {
        id,
        attempt: Attempt::new(0),
    };
    assert!(queue.diagnostic_attempt(zero).await?.is_none());
    let first = fixture.claim("first-worker").await?;
    let found = queue
        .diagnostic_attempt(first.job)
        .await?
        .expect("first exact attempt");
    assert_eq!(found.job, first.job);
    assert_eq!(found.worker_id.as_deref(), Some("first-worker"));
    assert!(matches!(
        found.source,
        AttemptSource::Current { state: BuildJobState::Dispatched, lease: Some(observed), .. }
            if observed.id == first.lease_id
    ));

    sqlx::query(
        "UPDATE build_jobs SET lease_expires_at = statement_timestamp() - interval '1 second'
         WHERE id = $1",
    )
    .bind(id.get())
    .execute(fixture.test.db().pool())
    .await?;
    let leader = LeaderElector::new(fixture.test.db())
        .acquire(ReaperEpoch::ELECTION_NAME, "queue-test")
        .await?
        .expect("become dispatcher reaper");
    let reaped = queue
        .reap(
            &ReaperEpoch {
                epoch: leader.epoch(),
            },
            &[first],
        )
        .await?;
    assert_eq!(reaped.len(), 1);
    assert_eq!(reaped[0].state, BuildJobState::Scheduled);
    assert!(queue.diagnostic_attempt(first.job).await?.is_none());
    let retry_queue = queue
        .diagnostic_queue(QueueFilter::default(), None, 1)
        .await?;
    assert_eq!(retry_queue.waiting, 1);
    assert_eq!(retry_queue.jobs[0].job, first.job);
    assert!(retry_queue.jobs[0].lease.is_none());
    assert!(retry_queue.jobs[0].worker_id.is_none());

    let second = fixture.claim("second-worker").await?;
    assert_eq!(second.job.attempt, Attempt::new(2));
    assert!(queue.diagnostic_attempt(first.job).await?.is_none());
    assert!(queue.diagnostic_attempt(zero).await?.is_none());
    // Seed a retained record for the first attempt alongside the current retry.
    sqlx::query(
        "INSERT INTO build_job_history (
             project_name, repository_name, arch, package_name, job_id, attempt,
             srcmd5, versrel, bcnt, ready_at, finished_at, code, worker_id
         ) SELECT 'Former', 'archive', arch, package_name, id, 1, srcmd5, versrel,
                  bcnt, ready_at, statement_timestamp(), 'failed', 'first-worker'
           FROM build_jobs WHERE id = $1",
    )
    .bind(id.get())
    .execute(fixture.test.db().pool())
    .await?;
    let historical = queue
        .diagnostic_attempt(first.job)
        .await?
        .expect("retained first attempt");
    assert_eq!(historical.job, first.job);
    assert_eq!(historical.source, AttemptSource::History);
    assert_eq!(historical.prpa.project().as_str(), "Former");
    assert_eq!(historical.outcome, Some(BuildOutcome::Failed));
    assert_eq!(historical.worker_id.as_deref(), Some("first-worker"));
    let current = queue
        .diagnostic_attempt(second.job)
        .await?
        .expect("current retry");
    assert_eq!(current.job, second.job);
    assert_eq!(current.worker_id.as_deref(), Some("second-worker"));
    assert_eq!(current.prpa.project().as_str(), "Test");
    let absent = JobAttempt {
        id,
        attempt: Attempt::new(3),
    };
    assert!(queue.diagnostic_attempt(absent).await?.is_none());
    drop(leader);
    fixture.test.close().await;
    Ok(())
}

#[cfg(feature = "redis")]
mod scheduler {
    use super::{Fixture, TestResult};
    use obsr_db::build::SchedulerEpoch;
    use obsr_db::build::diagnostic_queue::{
        HeartbeatFreshness, QueueFilter, scheduler_queue_evidence,
    };
    use obsr_db::leader::LeaderElector;
    use obsr_db::redis::{
        DaemonHeartbeat, DaemonKind, DaemonState, Redis, RedisOptions, SchedulerStats,
    };
    use obsr_db::testing::TestRedis;
    use obsr_model::types::Arch;
    use redis::{ConnectionAddr, ConnectionInfo};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::JoinSet;

    #[tokio::test]
    async fn scheduler_distinguishes_zero_missing_wrong_epoch_and_expired_evidence() -> TestResult {
        let fixture = Fixture::start().await?;
        let test = TestRedis::start().await;
        let redis = test.redis();
        let db = fixture.test.db();
        let arch: Arch = "x86_64".parse()?;
        let leader = LeaderElector::new(db)
            .acquire(&SchedulerEpoch::election_name(&arch), "queue-test")
            .await?
            .expect("become scheduler");
        let missing = scheduler_queue_evidence(db, Some(redis), &arch).await?;
        assert_eq!(missing.freshness, HeartbeatFreshness::Unavailable);
        assert!(missing.observed_at.is_none());
        assert!(missing.stats.is_none());

        let mut heartbeat = DaemonHeartbeat {
            kind: DaemonKind::Scheduler,
            arch: Some(arch.clone()),
            instance: "scheduler-current".into(),
            started_at: 1,
            state: DaemonState::Running,
            scheduler: None,
        };
        redis.set_daemon_heartbeat(&heartbeat).await?;
        let standby = scheduler_queue_evidence(db, Some(redis), &arch).await?;
        assert_eq!(standby.freshness, HeartbeatFreshness::Unavailable);
        assert!(standby.observed_at.is_some());
        assert!(standby.stats.is_none());

        let zero = SchedulerStats {
            epoch: leader.epoch(),
            high: 0,
            med: 0,
            low: 0,
            next: 0,
            notready: 0,
            buildavg: 0.0,
        };
        heartbeat.scheduler = Some(SchedulerStats {
            epoch: zero.epoch + 1,
            ..zero.clone()
        });
        redis.set_daemon_heartbeat(&heartbeat).await?;
        let wrong = scheduler_queue_evidence(db, Some(redis), &arch).await?;
        assert_eq!(wrong.freshness, HeartbeatFreshness::Stale);
        assert!(wrong.observed_at.is_some());
        assert!(wrong.stats.is_none());

        heartbeat.instance = "scheduler-valid".into();
        heartbeat.scheduler = Some(zero.clone());
        redis.set_daemon_heartbeat(&heartbeat).await?;
        let fresh = scheduler_queue_evidence(db, Some(redis), &arch).await?;
        assert_eq!(fresh.freshness, HeartbeatFreshness::Fresh);
        assert!(fresh.observed_at.is_some());
        assert_eq!(fresh.stats, Some(zero));

        // Expire this fixture's live instances without changing its retained registry.
        let mut conn = redis::Client::open(test.url())?
            .get_multiplexed_async_connection()
            .await?;
        let changed: u64 = redis::cmd("ZADD")
            .arg(format!("{}daemon:live", test.key_prefix()))
            .arg("CH")
            .arg(0)
            .arg("scheduler:x86_64:scheduler-current")
            .arg(0)
            .arg("scheduler:x86_64:scheduler-valid")
            .query_async(&mut conn)
            .await?;
        assert_eq!(changed, 2);
        let expired = scheduler_queue_evidence(db, Some(redis), &arch).await?;
        assert_eq!(expired.freshness, HeartbeatFreshness::Stale);
        assert_eq!(expired.observed_at, fresh.observed_at);
        assert!(expired.stats.is_none());
        drop(leader);
        test.close().await;
        fixture.test.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn valkey_disconnect_does_not_replace_postgres_evidence() -> TestResult {
        let fixture = Fixture::start().await?;
        let id = fixture.schedule("x86_64", "waiting", 30).await?;
        let test = TestRedis::start().await;
        let db = fixture.test.db();
        let arch: Arch = "x86_64".parse()?;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let upstream: ConnectionInfo = test.url().parse()?;
        let proxy = upstream.clone().set_addr(ConnectionAddr::Tcp(
            "127.0.0.1".to_owned(),
            listener.local_addr()?.port(),
        ));
        let mut relay = JoinSet::new();
        relay.spawn(async move {
            let (mut downstream, _) = listener.accept().await?;
            match upstream.addr() {
                ConnectionAddr::Tcp(host, port) => {
                    let mut upstream = TcpStream::connect((host.as_str(), *port)).await?;
                    tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await
                }
                #[cfg(unix)]
                ConnectionAddr::Unix(path) => {
                    let mut upstream = tokio::net::UnixStream::connect(path).await?;
                    tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await
                }
                _ => Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "unsupported Valkey address",
                )),
            }
        });
        let redis = Redis::new(
            proxy,
            RedisOptions {
                key_prefix: test.key_prefix().to_owned(),
                ..RedisOptions::default()
            },
        )?;
        test.redis()
            .set_daemon_heartbeat(&DaemonHeartbeat {
                kind: DaemonKind::Scheduler,
                arch: Some(arch.clone()),
                instance: "standby".into(),
                started_at: 1,
                state: DaemonState::Running,
                scheduler: None,
            })
            .await?;
        let connected = scheduler_queue_evidence(db, Some(&redis), &arch).await?;
        assert!(
            connected.observed_at.is_some(),
            "actual Valkey read through relay"
        );
        relay.shutdown().await;

        let (heartbeat, queue) = tokio::join!(
            scheduler_queue_evidence(db, Some(&redis), &arch),
            fixture
                .queue
                .diagnostic_queue(QueueFilter::default(), None, 1),
        );
        let heartbeat = heartbeat?;
        assert_eq!(heartbeat.freshness, HeartbeatFreshness::Unavailable);
        assert!(heartbeat.observed_at.is_none());
        assert!(heartbeat.stats.is_none());
        let queue = queue?;
        assert_eq!(queue.waiting, 1);
        assert_eq!(queue.jobs[0].job.id, id);
        assert!(queue.oldest_wait.is_some());
        test.close().await;
        fixture.test.close().await;
        Ok(())
    }
}
