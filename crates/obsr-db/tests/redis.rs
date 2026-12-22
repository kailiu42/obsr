#![cfg(all(feature = "redis", feature = "testing"))]

use std::error::Error;
use std::io;
use std::num::NonZeroUsize;
use std::ops::Bound;
use std::sync::Arc;
use std::time::Duration;

use obsr_db::redis::{
    DaemonHeartbeat, DaemonKind, DaemonState, DaemonStatus, LogChunk, MAX_LOG_END, Redis, RedisOp,
    RedisOptions, SchedulerStats, WorkerBuildMetadata, best_effort,
};
use obsr_db::testing::TestRedis;
use redis::aio::MultiplexedConnection;
use redis::{AsyncConnectionConfig, Client, ConnectionAddr, ConnectionInfo, RedisResult};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

type TestResult = Result<(), Box<dyn Error>>;

const WAIT: Duration = Duration::from_secs(2);
const DAEMON_INTERVAL: Duration = Duration::from_millis(200);
const DAEMON_RETENTION: Duration = Duration::from_secs(2);
const SCHEDULER_STATS: SchedulerStats = SchedulerStats {
    epoch: 17,
    high: 3,
    med: 5,
    low: 7,
    next: 11,
    notready: 13,
    buildavg: 2.5,
};

async fn wire(test: &TestRedis) -> RedisResult<MultiplexedConnection> {
    let config = AsyncConnectionConfig::new()
        .set_connection_timeout(Some(WAIT))
        .set_response_timeout(Some(WAIT));
    Client::open(test.url())?
        .get_multiplexed_async_connection_with_config(&config)
        .await
}

#[tokio::test]
async fn component_status_retains_metadata_after_heartbeat_and_expires_snapshot() -> TestResult {
    let test = TestRedis::start().await;
    let mut conn = wire(&test).await?;
    let redis = daemon_client(&test)?;
    let key = format!("{}worker:idle:component", test.key_prefix());
    let metadata = WorkerBuildMetadata {
        git_commit: "abcdef012345".into(),
        crates: Vec::new(),
    };
    let generation = (1 << 53) + 1;
    assert!(
        redis
            .register_worker_build("idle", generation, "old", Some(&metadata))
            .await?
    );
    assert!(
        !redis
            .register_worker_build("idle", generation - 1, "older", None)
            .await?
    );
    assert!(redis.refresh_worker_build("idle", "old").await?);
    assert!(
        redis
            .register_worker_build("idle", generation, "old", Some(&metadata))
            .await?
    );
    let view = redis.worker_build_snapshots(&["missing", "idle"]).await?;
    assert!(view[0].is_none());
    let hb = view[1].as_ref().expect("registered worker snapshot");
    assert_eq!(hb.metadata.as_ref(), Some(&metadata));
    assert!(
        hb.last_seen_at.is_some(),
        "registration retry must not erase heartbeat"
    );

    let ttl_ms: i64 = redis::cmd("PTTL").arg(&key).query_async(&mut conn).await?;
    assert!(
        (86_390_000..=86_400_000).contains(&ttl_ms),
        "snapshot TTL {ttl_ms}"
    );
    timeout(WAIT, async {
        loop {
            let mut current = redis.worker_build_snapshots(&["idle"]).await?;
            let hb = current
                .pop()
                .flatten()
                .expect("offline snapshot is retained");
            if !hb.online {
                assert_eq!(hb.metadata.as_ref(), Some(&metadata));
                assert!(hb.last_seen_at.is_some());
                return Ok::<_, redis::RedisError>(());
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    let expiring: bool = redis::cmd("PEXPIRE")
        .arg(&key)
        .arg(1)
        .query_async(&mut conn)
        .await?;
    assert!(expiring);
    timeout(WAIT, async {
        while redis.worker_build_snapshots(&["idle"]).await?[0].is_some() {
            sleep(Duration::from_millis(10)).await;
        }
        Ok::<_, redis::RedisError>(())
    })
    .await??;
    assert!(!redis.refresh_worker_build("idle", "old").await?);
    test.close().await;
    Ok(())
}

fn daemon_client(test: &TestRedis) -> RedisResult<Redis> {
    Redis::new(
        test.url(),
        RedisOptions {
            key_prefix: test.key_prefix().to_owned(),
            heartbeat_interval: DAEMON_INTERVAL,
            daemon_retention: DAEMON_RETENTION,
            ..RedisOptions::default()
        },
    )
}

fn daemon_heartbeat(kind: DaemonKind, instance: &str) -> DaemonHeartbeat {
    DaemonHeartbeat {
        kind,
        arch: None,
        instance: instance.to_owned(),
        started_at: 42,
        state: DaemonState::Running,
        scheduler: None,
    }
}

async fn daemon_key_count(test: &TestRedis) -> RedisResult<usize> {
    let mut conn = wire(test).await?;
    let prefix = test.key_prefix();
    redis::cmd("EXISTS")
        .arg(format!("{prefix}daemon:live"))
        .arg(format!("{prefix}daemon:hb"))
        .arg(format!("{prefix}daemon:registry"))
        .query_async(&mut conn)
        .await
}

async fn unresponsive_daemon_client() -> Result<(TcpListener, Redis), Box<dyn Error>> {
    // Hold the address open but never accept or respond to connections.
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let redis = Redis::new(
        format!("redis://{}/", listener.local_addr()?),
        RedisOptions::default(),
    )?;
    Ok((listener, redis))
}

fn only_daemon(snapshot: &[DaemonStatus]) -> &DaemonStatus {
    let [daemon] = snapshot else {
        panic!("expected one daemon, got {snapshot:?}");
    };
    daemon
}

#[tokio::test]
async fn daemon_heartbeats_round_trip_in_snapshot_order() -> TestResult {
    let test = TestRedis::start().await;
    let redis = daemon_client(&test)?;
    let mut conn = wire(&test).await?;
    let publisher = daemon_heartbeat(DaemonKind::Publisher, "publisher-1");
    let x86_64 = DaemonHeartbeat {
        arch: Some("x86_64".parse()?),
        scheduler: Some(SCHEDULER_STATS),
        ..daemon_heartbeat(DaemonKind::Scheduler, "scheduler-x86-1")
    };
    let aarch64 = DaemonHeartbeat {
        arch: Some("aarch64".parse()?),
        ..daemon_heartbeat(DaemonKind::Scheduler, "scheduler-arm-1")
    };

    let (before, _): (u64, u64) = redis::cmd("TIME").query_async(&mut conn).await?;
    for heartbeat in [&publisher, &x86_64, &aarch64] {
        redis.set_daemon_heartbeat(heartbeat).await?;
    }
    let snapshot = redis.daemon_snapshot().await?;
    let (after, _): (u64, u64) = redis::cmd("TIME").query_async(&mut conn).await?;

    assert_eq!(snapshot.len(), 3);
    for (status, heartbeat) in snapshot.iter().zip([aarch64, x86_64, publisher]) {
        assert_eq!(status.kind, heartbeat.kind);
        assert_eq!(status.arch, heartbeat.arch);
        assert!(
            (before..=after).contains(&status.last_seen),
            "last_seen must be Valkey write time: {status:?}"
        );
        assert_eq!(status.instances, [heartbeat]);
    }

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn daemon_expiration_preserves_dead_status_and_last_seen() -> TestResult {
    let test = TestRedis::start().await;
    let redis = daemon_client(&test)?;
    let heartbeat = daemon_heartbeat(DaemonKind::Publisher, "publisher-1");
    redis.set_daemon_heartbeat(&heartbeat).await?;
    let snapshot = redis.daemon_snapshot().await?;
    let alive = only_daemon(&snapshot);
    assert_eq!(alive.instances, [heartbeat]);

    sleep(DAEMON_INTERVAL * 3).await;

    let snapshot = redis.daemon_snapshot().await?;
    let dead = only_daemon(&snapshot);
    assert_eq!(dead.kind, alive.kind);
    assert_eq!(dead.arch, alive.arch);
    assert_eq!(dead.last_seen, alive.last_seen);
    assert!(dead.instances.is_empty(), "expired instance: {dead:?}");

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn daemon_snapshot_keeps_a_live_instance_when_its_sibling_expires() -> TestResult {
    let test = TestRedis::start().await;
    let redis = daemon_client(&test)?;
    let mut conn = wire(&test).await?;
    let older = daemon_heartbeat(DaemonKind::Publisher, "publisher-z");
    let current = daemon_heartbeat(DaemonKind::Publisher, "publisher-a");
    redis.set_daemon_heartbeat(&older).await?;
    redis.set_daemon_heartbeat(&current).await?;
    let snapshot = redis.daemon_snapshot().await?;
    let alive = only_daemon(&snapshot);
    let [first, second] = alive.instances.as_slice() else {
        panic!("expected both publisher instances, got {alive:?}");
    };
    assert_eq!([first, second], [&current, &older]);

    // Simulate one elapsed deadline without letting a heartbeat writer clean it up.
    redis::cmd("ZADD")
        .arg(format!("{}daemon:live", test.key_prefix()))
        .arg(0)
        .arg("publisher::publisher-z")
        .exec_async(&mut conn)
        .await?;

    let snapshot = redis.daemon_snapshot().await?;
    let status = only_daemon(&snapshot);
    assert_eq!(status.kind, DaemonKind::Publisher);
    assert_eq!(status.instances, [current]);

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn daemon_snapshot_filters_retention_before_the_next_write_reaps_it() -> TestResult {
    let test = TestRedis::start().await;
    let redis = daemon_client(&test)?;
    let mut conn = wire(&test).await?;
    let registry = format!("{}daemon:registry", test.key_prefix());
    let older = daemon_heartbeat(DaemonKind::Publisher, "publisher-1");
    let newer = daemon_heartbeat(DaemonKind::Signer, "signer-1");
    let delay = DAEMON_RETENTION * 3 / 5;

    redis.set_daemon_heartbeat(&older).await?;
    sleep(delay).await;
    // At 0.6R, refresh the keys without refreshing the publisher's registry score.
    redis.set_daemon_heartbeat(&newer).await?;
    sleep(delay).await;

    // At 1.2R, the publisher is too old to report but the registry key is live.
    let snapshot = redis.daemon_snapshot().await?;
    assert_eq!(only_daemon(&snapshot).kind, DaemonKind::Signer);
    let older_score: Option<f64> = redis::cmd("ZSCORE")
        .arg(&registry)
        .arg("publisher")
        .query_async(&mut conn)
        .await?;
    assert!(
        older_score.is_some(),
        "snapshot must not reap stale entries"
    );

    redis.set_daemon_heartbeat(&newer).await?;
    let (older_score, newer_score): (Option<f64>, Option<f64>) = redis::pipe()
        .cmd("ZSCORE")
        .arg(&registry)
        .arg("publisher")
        .cmd("ZSCORE")
        .arg(&registry)
        .arg("signer")
        .query_async(&mut conn)
        .await?;
    assert!(older_score.is_none(), "write must reap stale entries");
    assert!(newer_score.is_some(), "write must retain the fresh entry");

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn daemon_heartbeat_rejects_invalid_documents_without_writing_keys() -> TestResult {
    let test = TestRedis::start().await;
    let redis = daemon_client(&test)?;
    let publisher = || daemon_heartbeat(DaemonKind::Publisher, "publisher-1");
    let scheduler = || daemon_heartbeat(DaemonKind::Scheduler, "scheduler-1");

    for (case, heartbeat) in [
        (
            "empty instance",
            daemon_heartbeat(DaemonKind::Publisher, ""),
        ),
        ("scheduler without arch", scheduler()),
        (
            "publisher with arch",
            DaemonHeartbeat {
                arch: Some("x86_64".parse()?),
                ..publisher()
            },
        ),
        (
            "publisher with scheduler stats",
            DaemonHeartbeat {
                scheduler: Some(SCHEDULER_STATS),
                ..publisher()
            },
        ),
    ] {
        let error = redis
            .set_daemon_heartbeat(&heartbeat)
            .await
            .expect_err(case);
        assert_eq!(error.kind(), redis::ErrorKind::Client, "{case}");
    }
    for buildavg in [-1.0, f64::INFINITY, f64::NAN] {
        let heartbeat = DaemonHeartbeat {
            arch: Some("x86_64".parse()?),
            scheduler: Some(SchedulerStats {
                buildavg,
                ..SCHEDULER_STATS
            }),
            ..scheduler()
        };
        let error = redis
            .set_daemon_heartbeat(&heartbeat)
            .await
            .expect_err("invalid build average must be rejected");
        assert_eq!(
            error.kind(),
            redis::ErrorKind::Client,
            "buildavg {buildavg}"
        );
    }

    assert_eq!(
        daemon_key_count(&test).await?,
        0,
        "invalid heartbeats must not write any keys"
    );

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn daemon_heartbeat_removal_marks_the_role_dead_but_keeps_registration() -> TestResult {
    let test = TestRedis::start().await;
    let redis = test.redis();
    let mut conn = wire(&test).await?;
    let heartbeat = DaemonHeartbeat {
        arch: Some("x86_64".parse()?),
        ..daemon_heartbeat(DaemonKind::Scheduler, "a")
    };
    redis.set_daemon_heartbeat(&heartbeat).await?;

    // Make a clock refresh detectable even if the write and removal run in the same second.
    let (seconds, micros): (u64, u64) = redis::cmd("TIME").query_async(&mut conn).await?;
    let last_seen_ms = (seconds - 1) * 1_000 + micros / 1_000;
    let prefix = test.key_prefix();
    let registry = format!("{prefix}daemon:registry");
    let role = "scheduler:x86_64";
    let member = "scheduler:x86_64:a";
    redis::cmd("ZADD")
        .arg(&registry)
        .arg(last_seen_ms)
        .arg(role)
        .exec_async(&mut conn)
        .await?;

    let snapshot = redis.daemon_snapshot().await?;
    let alive = only_daemon(&snapshot);
    assert_eq!(alive.instances.as_slice(), std::slice::from_ref(&heartbeat));

    // Removal uses the identity, not the validity of the accompanying stats.
    let heartbeat = DaemonHeartbeat {
        scheduler: Some(SchedulerStats {
            buildavg: -1.0,
            ..SCHEDULER_STATS
        }),
        ..heartbeat
    };
    redis.remove_daemon_heartbeat(&heartbeat).await?;

    let snapshot = redis.daemon_snapshot().await?;
    let dead = only_daemon(&snapshot);
    assert_eq!(dead.kind, alive.kind);
    assert_eq!(dead.arch, alive.arch);
    assert_eq!(dead.last_seen, alive.last_seen);
    assert!(dead.instances.is_empty(), "removed instance: {dead:?}");

    let (deadline, document_exists, last_seen): (Option<u64>, usize, Option<u64>) = redis::pipe()
        .cmd("ZSCORE")
        .arg(format!("{prefix}daemon:live"))
        .arg(member)
        .cmd("HEXISTS")
        .arg(format!("{prefix}daemon:hb"))
        .arg(member)
        .cmd("ZSCORE")
        .arg(&registry)
        .arg(role)
        .query_async(&mut conn)
        .await?;
    assert_eq!(deadline, None, "removed instance still has a deadline");
    assert_eq!(document_exists, 0, "removed instance still has a document");
    assert_eq!(
        last_seen,
        Some(last_seen_ms),
        "registration must not change"
    );

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn daemon_heartbeat_removal_only_affects_its_instance() -> TestResult {
    let test = TestRedis::start().await;
    let redis = test.redis();
    let publisher_a = daemon_heartbeat(DaemonKind::Publisher, "a");
    let publisher_b = daemon_heartbeat(DaemonKind::Publisher, "b");
    let signer = daemon_heartbeat(DaemonKind::Signer, "a");
    let scheduler = DaemonHeartbeat {
        arch: Some("x86_64".parse()?),
        ..daemon_heartbeat(DaemonKind::Scheduler, "a")
    };
    for heartbeat in [&publisher_a, &publisher_b, &signer, &scheduler] {
        redis.set_daemon_heartbeat(heartbeat).await?;
    }

    redis.remove_daemon_heartbeat(&publisher_a).await?;

    let snapshot = redis.daemon_snapshot().await?;
    assert_eq!(snapshot.len(), 3, "unexpected registrations: {snapshot:?}");
    for (status, heartbeat) in snapshot.iter().zip([scheduler, publisher_b, signer]) {
        assert_eq!(status.kind, heartbeat.kind);
        assert_eq!(status.arch, heartbeat.arch);
        assert_eq!(status.instances, [heartbeat]);
    }

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn removing_an_absent_daemon_heartbeat_succeeds() -> TestResult {
    let test = TestRedis::start().await;
    let redis = daemon_client(&test)?;
    let heartbeat = daemon_heartbeat(DaemonKind::Publisher, "a");

    redis.remove_daemon_heartbeat(&heartbeat).await?;
    assert_eq!(
        daemon_key_count(&test).await?,
        0,
        "removing a missing instance must not create any daemon keys"
    );

    redis.set_daemon_heartbeat(&heartbeat).await?;
    redis.remove_daemon_heartbeat(&heartbeat).await?;
    redis.remove_daemon_heartbeat(&heartbeat).await?;

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn daemon_heartbeat_removal_rejects_invalid_identity() -> TestResult {
    let test = TestRedis::start().await;
    let redis = test.redis();
    let publisher = daemon_heartbeat(DaemonKind::Publisher, "a");
    let scheduler = DaemonHeartbeat {
        arch: Some("x86_64".parse()?),
        ..daemon_heartbeat(DaemonKind::Scheduler, "a")
    };
    for heartbeat in [&publisher, &scheduler] {
        redis.set_daemon_heartbeat(heartbeat).await?;
    }
    let snapshot = redis.daemon_snapshot().await?;

    for (case, heartbeat) in [
        (
            "empty instance",
            daemon_heartbeat(DaemonKind::Publisher, ""),
        ),
        (
            "scheduler without arch",
            daemon_heartbeat(DaemonKind::Scheduler, "a"),
        ),
    ] {
        let error = redis
            .remove_daemon_heartbeat(&heartbeat)
            .await
            .expect_err(case);
        assert_eq!(error.kind(), redis::ErrorKind::Client, "{case}");
        assert_eq!(
            redis.daemon_snapshot().await?,
            snapshot,
            "{case} must not change existing heartbeats or registrations"
        );
    }

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn daemon_heartbeat_removal_fails_when_valkey_does_not_reply() -> TestResult {
    let (_listener, redis) = unresponsive_daemon_client().await?;
    let heartbeat = daemon_heartbeat(DaemonKind::Publisher, "a");
    let removal = timeout(WAIT, redis.remove_daemon_heartbeat(&heartbeat)).await?;
    assert!(removal.is_err(), "the strict removal must report failure");
    assert!(best_effort(RedisOp::RemoveDaemonHeartbeat, removal).is_none());
    Ok(())
}

#[tokio::test]
async fn daemon_snapshot_can_degrade_when_valkey_does_not_reply() -> TestResult {
    let (_listener, redis) = unresponsive_daemon_client().await?;
    let snapshot = timeout(WAIT, redis.daemon_snapshot()).await?;
    assert!(snapshot.is_err(), "the strict snapshot must report failure");
    assert!(
        best_effort(RedisOp::DaemonSnapshot, snapshot)
            .unwrap_or_default()
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn daemon_snapshot_skips_corrupt_wire_entries() -> TestResult {
    let test = TestRedis::start().await;
    let redis = daemon_client(&test)?;
    let mut conn = wire(&test).await?;
    let heartbeat = daemon_heartbeat(DaemonKind::Publisher, "publisher-1");
    let prefix = test.key_prefix();
    let docs = format!("{prefix}daemon:hb");
    redis.set_daemon_heartbeat(&heartbeat).await?;

    let valid_doc: String = redis::cmd("HGET")
        .arg(&docs)
        .arg("publisher::publisher-1")
        .query_async(&mut conn)
        .await?;
    let (seconds, micros): (u64, u64) = redis::cmd("TIME").query_async(&mut conn).await?;
    let now = seconds * 1000 + micros / 1000;
    let deadline = now + u64::try_from(DAEMON_RETENTION.as_millis())?;
    let unknown = r#"{
        "kind":"future","arch":null,"instance":"unknown","started_at":42,
        "state":"running","scheduler":null
    }"#;

    redis::pipe()
        .atomic()
        .cmd("ZADD")
        .arg(format!("{prefix}daemon:live"))
        .arg(deadline)
        .arg("scheduler:x86_64:malformed")
        .arg(deadline)
        .arg("future::unknown")
        .arg(deadline)
        .arg("signer::misfiled")
        .cmd("HSET")
        .arg(&docs)
        .arg("scheduler:x86_64:malformed")
        .arg("{")
        .arg("future::unknown")
        .arg(unknown)
        .arg("signer::misfiled")
        .arg(valid_doc)
        .cmd("ZADD")
        .arg(format!("{prefix}daemon:registry"))
        .arg(now)
        .arg("future")
        .exec_async(&mut conn)
        .await?;

    let snapshot = redis.daemon_snapshot().await?;
    let status = only_daemon(&snapshot);
    assert_eq!(status.kind, DaemonKind::Publisher);
    assert_eq!(status.instances, [heartbeat]);

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn worker_hints_cache_and_abandoned_logs_expire() -> TestResult {
    let test = TestRedis::start().await;
    let worker_interval = Duration::from_millis(600);
    let ttl = worker_interval * 3;
    let redis = Redis::new(
        test.url(),
        RedisOptions {
            key_prefix: test.key_prefix().to_owned(),
            heartbeat_interval: worker_interval,
            log_ttl: ttl,
            ..RedisOptions::default()
        },
    )?;
    let json = r#"{"busy":true}"#;
    let bytes = b"\0\xff";
    redis.set_heartbeat("worker", json).await?;
    redis.set_route("worker", "dispatcher-2").await?;
    redis.put_cache("metadata", 1, "entry", bytes, ttl).await?;
    redis.append_log("abandoned", 1, 0, bytes).await?;

    assert_eq!(redis.heartbeat("worker").await?.as_deref(), Some(json));
    assert_eq!(
        redis.route("worker").await?.as_deref(),
        Some("dispatcher-2")
    );
    assert_eq!(
        redis.get_cache("metadata", 1, "entry").await?.as_deref(),
        Some(bytes.as_slice())
    );
    assert_eq!(redis.get_cache("metadata", 2, "entry").await?, None);
    assert!(
        redis
            .put_cache("metadata", 1, "invalid", b"no", Duration::ZERO)
            .await
            .is_err()
    );
    assert_eq!(redis.get_cache("metadata", 1, "invalid").await?, None);

    let mut conn = wire(&test).await?;
    for suffix in [
        "worker:worker:hb",
        "worker:worker:route",
        "cache:metadata:v1:entry",
        "log:abandoned:1",
    ] {
        let remaining: u128 = redis::cmd("PTTL")
            .arg(format!("{}{suffix}", test.key_prefix()))
            .query_async::<i64>(&mut conn)
            .await?
            .try_into()?;
        assert!(
            ((ttl / 2).as_millis()..=ttl.as_millis()).contains(&remaining),
            "{suffix} should already have a TTL; remaining {remaining}ms"
        );
    }

    timeout(ttl + WAIT, async {
        loop {
            if redis.heartbeat("worker").await?.is_none()
                && redis.route("worker").await?.is_none()
                && redis.get_cache("metadata", 1, "entry").await?.is_none()
                && redis
                    .read_log("abandoned", 1, .., NonZeroUsize::MIN)
                    .await?
                    .is_empty()
            {
                // The crashed producer never called finish_log.
                return Ok::<_, redis::RedisError>(());
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn stream_ranges_by_byte_offset() -> TestResult {
    let test = TestRedis::start().await;
    let redis = test.redis();
    redis.append_log("job", 1, 0, b"zero").await?;
    assert_eq!(redis.log_end("job", 1).await?, Some(4));
    redis.append_log("job", 1, 4, b"\0\xff").await?;
    redis.append_log("job", 1, 6, b"last").await?;
    assert_eq!(redis.append_log("job", 1, 6, b"last").await?, 10);
    assert_eq!(redis.append_log("job", 1, 5, b"late").await?, 9);
    assert_eq!(redis.log_end("job", 1).await?, Some(10));
    assert_eq!(redis.log_end("job", 2).await?, None);

    let two = NonZeroUsize::new(2).expect("range limit is nonzero");
    let chunks = redis.read_log("job", 1, 4..6, two).await?;
    assert_eq!(
        chunks,
        [LogChunk {
            offset: 4,
            data: b"\0\xff".to_vec(),
        }]
    );
    let chunks = redis
        .read_log(
            "job",
            1,
            (Bound::Excluded(4), Bound::Unbounded),
            NonZeroUsize::MIN,
        )
        .await?;
    assert_eq!(
        chunks,
        [LogChunk {
            offset: 6,
            data: b"last".to_vec(),
        }]
    );
    assert!(
        redis
            .read_log("job", 2, .., NonZeroUsize::MIN)
            .await?
            .is_empty()
    );

    let mut conn = wire(&test).await?;
    let key = format!("{}log:job:1", test.key_prefix());
    redis::cmd("XADD")
        .arg(&key)
        .arg(format!("{}-1", u64::MAX))
        .arg("d")
        .arg(b"highest")
        .query_async::<String>(&mut conn)
        .await?;
    assert!(
        redis
            .log_end("job", 1)
            .await
            .is_err_and(|error| error.kind() == redis::ErrorKind::UnexpectedReturnType)
    );
    let chunks = redis.read_log("job", 1, .., NonZeroUsize::MIN).await?;
    assert_eq!(
        chunks,
        [LogChunk {
            offset: 0,
            data: b"zero".to_vec(),
        }]
    );
    let chunks = redis
        .read_log("job", 1, u64::MAX..=u64::MAX, NonZeroUsize::MIN)
        .await?;
    assert_eq!(
        chunks,
        [LogChunk {
            offset: u64::MAX,
            data: b"highest".to_vec(),
        }]
    );

    assert!(
        redis::cmd("PEXPIRE")
            .arg(&key)
            .arg(20_000)
            .query_async::<bool>(&mut conn)
            .await?
    );
    assert!(redis.finish_log("job", 1).await?);
    let remaining: i64 = redis::cmd("PTTL").arg(key).query_async(&mut conn).await?;
    assert!((3_590_000..=3_600_000).contains(&remaining));
    assert!(!redis.finish_log("job", 2).await?);

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn append_log_deduplicates_retries_without_refreshing_expiration() -> TestResult {
    let test = TestRedis::start().await;
    let redis = test.redis();
    let mut conn = wire(&test).await?;
    let key = format!("{}log:job:1", test.key_prefix());
    let empty_key = format!("{}log:job:2", test.key_prefix());
    assert_eq!(redis.append_log("job", 2, 8, b"").await?, 0);
    assert_eq!(
        redis::cmd("EXISTS")
            .arg(empty_key)
            .query_async::<usize>(&mut conn)
            .await?,
        0
    );

    assert_eq!(redis.append_log("job", 1, 0, b"abcd").await?, 4);
    // Shorten the deadline so even an immediate refresh to the configured TTL changes it.
    assert!(
        redis::cmd("PEXPIRE")
            .arg(&key)
            .arg(20_000)
            .query_async::<bool>(&mut conn)
            .await?
    );
    let deadline: i64 = redis::cmd("PEXPIRETIME")
        .arg(&key)
        .query_async(&mut conn)
        .await?;

    assert_eq!(redis.append_log("job", 1, 0, b"abcd").await?, 4);
    assert_eq!(redis.append_log("job", 1, 1, b"bc").await?, 3);
    assert_eq!(redis.append_log("job", 1, 2, b"").await?, 2);
    assert_eq!(redis.append_log("job", 1, 8, b"").await?, 4);
    assert_eq!(
        redis::cmd("XLEN")
            .arg(&key)
            .query_async::<usize>(&mut conn)
            .await?,
        1
    );
    assert_eq!(
        redis::cmd("PEXPIRETIME")
            .arg(&key)
            .query_async::<i64>(&mut conn)
            .await?,
        deadline
    );

    assert_eq!(redis.append_log("job", 1, 2, b"cdef").await?, 6);
    assert_eq!(redis.append_log("job", 1, 8, b"ghi").await?, 11);
    let limit = NonZeroUsize::new(4).expect("range limit is nonzero");
    assert_eq!(
        redis.read_log("job", 1, .., limit).await?,
        [
            LogChunk {
                offset: 0,
                data: b"abcd".to_vec(),
            },
            LogChunk {
                offset: 4,
                data: b"ef".to_vec(),
            },
            LogChunk {
                offset: 8,
                data: b"ghi".to_vec(),
            },
        ]
    );
    let remaining: i64 = redis::cmd("PTTL").arg(key).query_async(&mut conn).await?;
    let ttl_ms = i64::try_from(RedisOptions::default().log_ttl.as_millis())?;
    assert!(
        (ttl_ms / 2..=ttl_ms).contains(&remaining),
        "new bytes should reset the TTL; remaining {remaining}ms"
    );

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn append_log_validates_its_offset_range_before_sending() -> TestResult {
    let test = TestRedis::start().await;
    let redis = test.redis();
    let offset = MAX_LOG_END - 2;
    assert_eq!(
        redis.append_log("job", 1, offset, b"ab").await?,
        MAX_LOG_END
    );
    assert_eq!(
        redis
            .read_log("job", 1, offset..=offset, NonZeroUsize::MIN)
            .await?,
        [LogChunk {
            offset,
            data: b"ab".to_vec(),
        }]
    );

    // Nothing accepts connections or replies at this address.
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let unresponsive = Redis::new(
        format!("redis://{}/", listener.local_addr()?),
        RedisOptions {
            key_prefix: test.key_prefix().to_owned(),
            ..RedisOptions::default()
        },
    )?;
    for client in [redis, &unresponsive] {
        for offset in [MAX_LOG_END, u64::MAX] {
            let error = timeout(WAIT, client.append_log("job", 2, offset, b"x"))
                .await?
                .expect_err("the end is outside the permitted append range");
            assert_eq!(error.kind(), redis::ErrorKind::Client, "offset {offset}");
        }
    }

    let mut conn = wire(&test).await?;
    assert_eq!(
        redis::cmd("EXISTS")
            .arg(format!("{}log:job:2", test.key_prefix()))
            .query_async::<usize>(&mut conn)
            .await?,
        0
    );

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn append_log_rejects_a_tail_beyond_the_exact_integer_range() -> TestResult {
    let test = TestRedis::start().await;
    let redis = test.redis();
    let mut conn = wire(&test).await?;
    // Both an out-of-range start and an in-range start with an out-of-range end
    // must be rejected rather than rounded down and treated as a duplicate.
    for (attempt, offset) in [(1, MAX_LOG_END + 1), (2, MAX_LOG_END)] {
        let key = format!("{}log:job:{attempt}", test.key_prefix());
        redis::cmd("XADD")
            .arg(&key)
            .arg(format!("{offset}-1"))
            .arg("d")
            .arg(b"x")
            .query_async::<String>(&mut conn)
            .await?;
        redis::cmd("PEXPIRE")
            .arg(&key)
            .arg(20_000)
            .query_async::<bool>(&mut conn)
            .await?;
        assert!(
            redis.append_log("job", attempt, 0, b"x").await.is_err(),
            "accepted invalid tail starting at {offset}"
        );
        assert_eq!(
            redis::cmd("XLEN")
                .arg(key)
                .query_async::<usize>(&mut conn)
                .await?,
            1,
            "tail at offset {offset} should be untouched"
        );
    }

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn concurrent_log_writers_acknowledge_their_own_windows() -> TestResult {
    async fn append_windows(
        redis: &Redis,
        source: &[u8],
        step: usize,
        width: usize,
    ) -> RedisResult<()> {
        for start in (0..source.len()).step_by(step) {
            let end = (start + width).min(source.len());
            let ack = redis
                .append_log("job", 1, start as u64, &source[start..end])
                .await?;
            assert_eq!(ack, end as u64, "window {start}..{end}");
        }
        Ok(())
    }

    let test = TestRedis::start().await;
    let redis = test.redis();
    let other = Redis::new(
        test.url(),
        RedisOptions {
            key_prefix: test.key_prefix().to_owned(),
            ..RedisOptions::default()
        },
    )?;
    let source: Vec<u8> = (0..=u8::MAX).cycle().take(2048).collect();
    let (first, second) = tokio::join!(
        append_windows(redis, &source, 7, 7),
        append_windows(&other, &source, 5, 11),
    );
    first?;
    second?;

    let limit = NonZeroUsize::new(source.len() + 1).expect("range limit is nonzero");
    let chunks = redis.read_log("job", 1, .., limit).await?;
    let mut end = 0;
    for LogChunk { offset, data } in chunks {
        assert_eq!(offset, end as u64, "chunks must be contiguous");
        assert!(!data.is_empty(), "empty chunk at offset {offset}");
        let start = end;
        end += data.len();
        assert_eq!(
            source.get(start..end),
            Some(data.as_slice()),
            "bytes at offsets {start}..{end}"
        );
    }
    assert_eq!(end, source.len());
    assert_eq!(redis.log_end("job", 1).await?, Some(source.len() as u64));

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn seek_log_finds_the_last_retained_chunk_at_or_before_an_offset() -> TestResult {
    let test = TestRedis::start().await;
    let redis = test.redis();
    let first = LogChunk {
        offset: 10,
        data: b"abcd".to_vec(),
    };
    let second = LogChunk {
        offset: 14,
        data: b"ef".to_vec(),
    };
    let last = LogChunk {
        offset: 20,
        data: b"ghi".to_vec(),
    };
    for chunk in [&first, &second, &last] {
        redis
            .append_log("job", 1, chunk.offset, &chunk.data)
            .await?;
    }
    for (offset, expected) in [
        (9, None),
        (10, Some(&first)),
        (12, Some(&first)),
        (16, Some(&second)),
        (25, Some(&last)),
        (u64::MAX, Some(&last)),
    ] {
        assert_eq!(
            redis.seek_log("job", 1, offset).await?.as_ref(),
            expected,
            "seek offset {offset}"
        );
    }
    assert_eq!(redis.seek_log("job", 2, 12).await?, None);

    let mut conn = wire(&test).await?;
    redis.append_log("job", 2, 0, b"x").await?;
    assert_eq!(
        redis::cmd("XTRIM")
            .arg(format!("{}log:job:2", test.key_prefix()))
            .arg("MAXLEN")
            .arg(0)
            .query_async::<usize>(&mut conn)
            .await?,
        1
    );
    assert_eq!(redis.seek_log("job", 2, 12).await?, None);

    let key = format!("{}log:job:1", test.key_prefix());
    redis::cmd("XTRIM")
        .arg(&key)
        .arg("MAXLEN")
        .arg(1)
        .query_async::<usize>(&mut conn)
        .await?;
    assert_eq!(redis.seek_log("job", 1, 12).await?, None);
    assert_eq!(redis.seek_log("job", 1, 25).await?, Some(last));

    assert!(
        redis::cmd("PEXPIRE")
            .arg(key)
            .arg(1)
            .query_async::<bool>(&mut conn)
            .await?
    );
    timeout(WAIT, async {
        while redis.seek_log("job", 1, 25).await?.is_some() {
            sleep(Duration::from_millis(20)).await;
        }
        Ok::<_, redis::RedisError>(())
    })
    .await??;

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn log_end_survives_trimming_until_the_finished_log_expires() -> TestResult {
    let test = TestRedis::start().await;
    let redis = test.redis();
    redis.append_log("job", 1, 12, b"first").await?;
    redis.append_log("job", 1, 32, b"\0\xff").await?;
    assert_eq!(redis.log_end("job", 1).await?, Some(34));

    let mut conn = wire(&test).await?;
    let key = format!("{}log:job:1", test.key_prefix());
    let trimmed: usize = redis::cmd("XTRIM")
        .arg(key)
        .arg("MAXLEN")
        .arg(1)
        .query_async(&mut conn)
        .await?;
    assert_eq!(trimmed, 1);
    let chunks = redis.read_log("job", 1, .., NonZeroUsize::MIN).await?;
    assert_eq!(
        chunks,
        [LogChunk {
            offset: 32,
            data: b"\0\xff".to_vec(),
        }]
    );
    assert_eq!(redis.log_end("job", 1).await?, Some(34));

    let ttl = Duration::from_millis(600);
    let finisher = Redis::new(
        test.url(),
        RedisOptions {
            key_prefix: test.key_prefix().to_owned(),
            log_ttl: ttl,
            ..RedisOptions::default()
        },
    )?;
    assert!(finisher.finish_log("job", 1).await?);
    timeout(ttl + WAIT, async {
        while redis.log_end("job", 1).await?.is_some() {
            sleep(Duration::from_millis(20)).await;
        }
        Ok::<_, redis::RedisError>(())
    })
    .await??;

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn hints_round_trip_only_within_their_namespace() -> TestResult {
    let test = TestRedis::start().await;
    let redis = test.redis();
    let other = Redis::new(
        test.url(),
        RedisOptions {
            key_prefix: format!("{}other:", test.key_prefix()),
            ..RedisOptions::default()
        },
    )?;
    let mut subscription = redis.subscribe("events").await?;
    assert_eq!(other.publish("events", b"other namespace").await?, 0);
    assert_eq!(redis.publish("events", b"\0\xff").await?, 1);
    assert_eq!(timeout(WAIT, subscription.recv()).await??, b"\0\xff");
    drop(subscription);

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn disconnect_bounds_commands_and_requires_resubscription() -> TestResult {
    let test = TestRedis::start().await;
    let listener = Arc::new(TcpListener::bind(("127.0.0.1", 0)).await?);
    let upstream: ConnectionInfo = test.url().parse()?;
    let proxy = upstream.clone().set_addr(ConnectionAddr::Tcp(
        "127.0.0.1".to_owned(),
        listener.local_addr()?.port(),
    ));
    let mut relay = JoinSet::new();
    relay.spawn(relay_connections(
        Arc::clone(&listener),
        upstream.addr().clone(),
    ));
    let redis = Redis::new(
        proxy,
        RedisOptions {
            key_prefix: test.key_prefix().to_owned(),
            ..RedisOptions::default()
        },
    )?;

    redis.set_route("worker", "dispatcher").await?;
    let mut subscription = redis.subscribe("events").await?;
    relay.shutdown().await;
    // The listener remains bound but no commands receive replies, even after a reconnect.
    assert!(timeout(WAIT, subscription.recv()).await?.is_err());

    let (route, cache, append, range, finish, publish, subscribe) = timeout(WAIT, async {
        tokio::join!(
            redis.route("worker"),
            redis.put_cache("metadata", 1, "unavailable", b"x", WAIT),
            redis.append_log("unavailable", 1, 0, b"x"),
            redis.read_log("unavailable", 1, .., NonZeroUsize::MIN),
            redis.finish_log("unavailable", 1),
            redis.publish("events", b"unavailable"),
            redis.subscribe("events"),
        )
    })
    .await?;
    assert!(route.is_err());
    assert!(cache.is_err());
    assert!(append.is_err());
    assert!(range.is_err());
    assert!(finish.is_err());
    assert!(publish.is_err());
    assert!(subscribe.is_err_and(|error| error.is_timeout()));
    assert!(best_effort(RedisOp::Route, route).is_none());

    relay.spawn(relay_connections(listener, upstream.addr().clone()));
    let route = timeout(WAIT, async {
        loop {
            if let Ok(route) = redis.route("worker").await {
                break route;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    assert_eq!(route.as_deref(), Some("dispatcher"));
    assert_eq!(redis.publish("events", b"before resubscribe").await?, 0);
    let mut subscription = redis.subscribe("events").await?;
    assert_eq!(redis.publish("events", b"after resubscribe").await?, 1);
    assert_eq!(
        timeout(WAIT, subscription.recv()).await??,
        b"after resubscribe"
    );
    relay.shutdown().await;

    test.close().await;
    Ok(())
}

// Fail only this test's connections, including with a shared OBSR_TEST_REDIS_URL.
async fn relay_connections(listener: Arc<TcpListener>, target: ConnectionAddr) -> io::Result<()> {
    let mut sockets = JoinSet::new();
    loop {
        tokio::select! {
            incoming = listener.accept() => {
                let (mut downstream, _) = incoming?;
                let target = target.clone();
                sockets.spawn(async move {
                    match target {
                        ConnectionAddr::Tcp(host, port) => {
                            let mut upstream = TcpStream::connect((host, port)).await?;
                            tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await
                        }
                        #[cfg(unix)]
                        ConnectionAddr::Unix(path) => {
                            let mut upstream = tokio::net::UnixStream::connect(path).await?;
                            tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await
                        }
                        _ => Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported Valkey address")),
                    }
                });
            }
            _ = sockets.join_next(), if !sockets.is_empty() => {}
        }
    }
}
