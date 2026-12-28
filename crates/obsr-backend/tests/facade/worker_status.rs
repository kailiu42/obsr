use std::net::TcpListener;
use std::time::Duration;

use anyhow::Result;
use obsr_backend::{Backend, WorkerComponentStatus, WorkerStatusService};
use obsr_db::build::jobs::{BuildJobRepository, PgBuildJobs};
use obsr_db::build::workers::{
    PgWorkers, WorkerAvailability, WorkerHello, WorkerRepository, next_component_registration,
};
use obsr_db::redis::{
    DaemonHeartbeat, DaemonKind, DaemonState, Redis, RedisOptions, SchedulerStats,
    WorkerBuildCrate, WorkerBuildMetadata,
};
use obsr_db::testing::{TestDb, TestRedis};
use obsr_model::types::Arch;
use obsr_model::xml::worker::{
    WorkerBuildAverage, WorkerDaemon, WorkerJobCount, WorkerPartition, WorkerQueue,
};
use serde_json::json;
use tokio::time::sleep;
use wiremock::MockServer;

use super::Fixture;

const INITIAL_STATS: SchedulerStats = SchedulerStats {
    epoch: 1,
    high: 0,
    med: 0,
    low: 0,
    next: 0,
    notready: 0,
    buildavg: 1200.0,
};

fn heartbeat(kind: DaemonKind, instance: &str, started_at: u64) -> DaemonHeartbeat {
    DaemonHeartbeat {
        kind,
        arch: None,
        instance: instance.to_owned(),
        started_at,
        state: DaemonState::Running,
        scheduler: None,
    }
}

fn scheduler(arch: &str, instance: &str, started_at: u64) -> DaemonHeartbeat {
    DaemonHeartbeat {
        arch: Some(arch.parse().expect("valid test architecture")),
        ..heartbeat(DaemonKind::Scheduler, instance, started_at)
    }
}

fn backend(db: &TestDb, redis: Redis) -> Result<Backend> {
    // Worker status never needs storage credentials.
    Ok(Backend::connect(db.db().clone(), "unused-status-service-token")?.with_redis(redis))
}

async fn register_worker(
    tx: &mut sqlx::PgTransaction<'_>,
    arch: &Arch,
    worker_id: &str,
    slots: u32,
) -> Result<()> {
    PgWorkers
        .register(
            tx,
            &WorkerHello {
                capacity: None,
                execution_class: None,
                capabilities: Default::default(),
                worker_id: worker_id.to_owned(),
                pool: "default".to_owned(),
                host_arch: arch.clone(),
                build_arches: vec![arch.clone()],
                hardware: None,
                sandbox: "kvm".to_owned(),
                host_labels: Vec::new(),
                linux: None,
                worker_version: "test".to_owned(),
                protocol_revision: 1,
                slots,
            },
            "facade-worker-pool",
        )
        .await?;
    Ok(())
}

async fn put_availability(
    redis: &Redis,
    worker_id: &str,
    generation: i64,
    session: &str,
    accepting: bool,
) -> Result<()> {
    redis
        .put_cache(
            "worker-availability",
            1,
            &format!("{worker_id}:{generation}"),
            &serde_json::to_vec(&json!({"session": session, "accepting": accepting}))?,
            Duration::from_secs(45),
        )
        .await?;
    Ok(())
}

fn availability_heartbeat(generation: i64, session: &str, accepting: bool) -> String {
    json!({
        "session": session,
        "assignments": {},
        "generation": generation,
        "accepting": accepting,
    })
    .to_string()
}

#[tokio::test]
async fn component_status_fences_previous_sessions_and_degrades_without_valkey() -> Result<()> {
    let (db, valkey) = tokio::join!(TestDb::start(), TestRedis::start());
    let redis = valkey.redis();
    let unreachable = TcpListener::bind(("127.0.0.1", 0))?;
    let failing = backend(
        &db,
        Redis::new(
            format!("redis://{}/", unreachable.local_addr()?),
            RedisOptions {
                command_timeout: Duration::from_millis(30),
                ..RedisOptions::default()
            },
        )?,
    )?;
    let backend = backend(&db, redis.clone())?;
    let mut hello = WorkerHello {
        capacity: None,
        execution_class: None,
        capabilities: Default::default(),
        worker_id: "first".into(),
        pool: "default".into(),
        host_arch: "x86_64".parse()?,
        build_arches: vec!["x86_64".parse()?],
        hardware: None,
        sandbox: "kvm".into(),
        host_labels: Vec::new(),
        linux: None,
        worker_version: "1.2.3".into(),
        protocol_revision: 1,
        slots: 2,
    };
    let mut tx = db.db().pool().begin().await?;
    PgWorkers.register(&mut tx, &hello, "worker-pool").await?;
    let first = next_component_registration(&mut tx, "first").await?;
    hello.worker_id = "legacy".into();
    PgWorkers.register(&mut tx, &hello, "worker-pool").await?;
    let legacy = next_component_registration(&mut tx, "legacy").await?;
    tx.commit().await?;

    let metadata = WorkerBuildMetadata {
        git_commit: "abcdef012345".into(),
        crates: vec![WorkerBuildCrate {
            name: "obsr-model".into(),
            version: "0.1.0".into(),
        }],
    };
    assert!(
        redis
            .register_worker_build("first", first, "s1", Some(&metadata))
            .await?
    );
    assert!(
        redis
            .register_worker_build("legacy", legacy, "s0", None)
            .await?
    );
    let view = backend.worker_components().await?;
    assert_eq!(view[0].status, WorkerComponentStatus::Offline);
    assert_eq!(
        view[0].last_seen_at, None,
        "registration is not a heartbeat"
    );
    assert_eq!(view[0].git_commit.as_deref(), Some("abcdef012345"));
    assert_eq!(view[0].crates[0].name, "obsr-model");
    assert_eq!(view[0].slots, 2);
    assert!(redis.refresh_worker_build("first", "s1").await?);
    assert!(redis.refresh_worker_build("legacy", "s0").await?);
    let view = backend.worker_components().await?;
    assert_eq!(view[0].status, WorkerComponentStatus::Online);
    assert!(view[0].last_seen_at.is_some());
    assert_eq!(view[1].status, WorkerComponentStatus::Online);
    assert_eq!(view[1].version.as_deref(), Some("1.2.3"));
    assert_eq!(view[1].git_commit, None);
    assert!(view[1].crates.is_empty());

    // During a rolling upgrade a legacy dispatcher still updates capabilities
    // through this upsert, but does not allocate a component generation.
    hello.worker_id = "first".into();
    hello.worker_version = "2.0.0".into();
    let mut tx = db.db().pool().begin().await?;
    assert!(PgWorkers.register(&mut tx, &hello, "worker-pool").await?);
    tx.commit().await?;
    assert!(redis.refresh_worker_build("first", "s1").await?);
    let view = backend.worker_components().await?;
    assert_eq!(view[0].version.as_deref(), Some("2.0.0"));
    assert_eq!(view[0].git_commit, None);
    assert!(view[0].crates.is_empty());
    assert_eq!(view[0].last_seen_at, None);
    assert_eq!(view[0].status, WorkerComponentStatus::Unknown);

    // The newer PostgreSQL registration must already hide the old cached snapshot,
    // even if publication for the replacement session has not succeeded yet.
    let mut tx = db.db().pool().begin().await?;
    PgWorkers.register(&mut tx, &hello, "worker-pool").await?;
    let latest = next_component_registration(&mut tx, "first").await?;
    tx.commit().await?;
    assert!(latest > first);
    assert_eq!(backend.worker_components().await?[0].git_commit, None);
    assert!(
        redis
            .register_worker_build("first", latest, "s2", None)
            .await?
    );
    assert!(
        !redis
            .register_worker_build("first", first, "s1", Some(&metadata))
            .await?
    );
    assert!(!redis.refresh_worker_build("first", "s1").await?);
    let view = backend.worker_components().await?;
    assert_eq!(view[0].git_commit, None);
    assert_eq!(view[0].last_seen_at, None);
    assert_eq!(view[0].status, WorkerComponentStatus::Offline);

    let offline = failing.worker_components().await?;
    assert_eq!(offline.len(), 2);
    assert!(
        offline
            .iter()
            .all(|entry| entry.status == WorkerComponentStatus::Unknown)
    );
    assert_eq!(offline[0].version.as_deref(), Some("2.0.0"));
    valkey.close().await;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn worker_status_counts_building_and_idle_entries_and_keeps_jobs_without_a_scheduler()
-> Result<()> {
    let shard = MockServer::start().await;
    let (fixture, valkey) = tokio::join!(Fixture::start(&shard), TestRedis::start());
    let mut tx = fixture.db.db().pool().begin().await?;
    for (worker_id, slots) in [
        ("away", 1),
        ("busy", 1),
        ("down", 1),
        ("idle", 1),
        ("partial", 2),
    ] {
        register_worker(&mut tx, fixture.prpa.arch(), worker_id, slots).await?;
    }
    let partial_generation = next_component_registration(&mut tx, "partial").await?;
    let busy_generation = next_component_registration(&mut tx, "busy").await?;
    let away_generation = next_component_registration(&mut tx, "away").await?;
    PgWorkers
        .set_disabled(
            &mut tx,
            "away",
            WorkerAvailability::Disabled { reason: None },
        )
        .await?;
    tx.commit().await?;

    let partial = "partial:flavor".parse()?;
    let waiting = "waiting".parse()?;
    fixture
        .enqueue_jobs(&[&fixture.package, &partial, &waiting])
        .await;
    let started = fixture.claim_job("busy").await;
    let mut tx = fixture.db.db().pool().begin().await?;
    PgBuildJobs.mark_started(&mut tx, started).await?;
    tx.commit().await?;
    fixture.claim_job("partial").await;

    let redis = valkey.redis();
    redis.set_heartbeat("idle", "{}").await?;
    for (worker, generation) in [
        ("away", away_generation),
        ("busy", busy_generation),
        ("partial", partial_generation),
    ] {
        redis
            .set_heartbeat(worker, &availability_heartbeat(generation, "s1", true))
            .await?;
    }
    for (worker, generation) in [("away", away_generation), ("busy", busy_generation)] {
        put_availability(redis, worker, generation, "s1", true).await?;
    }
    redis
        .set_daemon_heartbeat(&scheduler("aarch64", "standby", 42))
        .await?;

    let backend = fixture.backend.with_redis(redis.clone());
    let mut wire = redis::Client::open(valkey.url())?
        .get_multiplexed_async_connection()
        .await?;
    let key = format!("{}worker:partial:hb", valkey.key_prefix());
    // Shorten the deadline so a refresh to the configured TTL cannot go unnoticed.
    assert!(
        redis::cmd("PEXPIRE")
            .arg(&key)
            .arg(20_000)
            .query_async::<bool>(&mut wire)
            .await?
    );
    let deadline: i64 = redis::cmd("PEXPIRETIME")
        .arg(&key)
        .query_async(&mut wire)
        .await?;
    let heartbeat = redis.heartbeat("partial").await?;
    let status = backend.worker_status().await?;
    assert_eq!(
        status.clients,
        Some(4),
        "count the partially busy worker's building entry and its idle entry"
    );
    assert_eq!(
        status
            .idle
            .iter()
            .map(|worker| worker.worker_id.as_str())
            .collect::<Vec<_>>(),
        ["idle", "partial"]
    );
    assert!(status.idle.iter().all(|worker| worker.uri.is_none()));
    assert_eq!(status.building.len(), 2);
    for (building, (worker, package)) in status
        .building
        .iter()
        .zip([("busy", &fixture.package), ("partial", &partial)])
    {
        assert_eq!(building.worker_id, worker);
        assert_eq!(building.package.value(), Some(package));
        assert_eq!(building.project.value(), Some(fixture.prpa.project()));
        assert_eq!(building.repository.value(), Some(fixture.prpa.repository()));
        assert_eq!(&building.arch, fixture.prpa.arch());
        assert_eq!(&building.host_arch, fixture.prpa.arch());
        assert!(building.start_time > 0, "missing assignment timestamp");
        assert!(building.uri.is_none(), "do not expose internal worker URLs");
    }
    assert_eq!(
        status
            .down
            .iter()
            .map(|worker| worker.worker_id.as_str())
            .collect::<Vec<_>>(),
        ["down"]
    );
    assert_eq!(
        status
            .away
            .iter()
            .map(|worker| worker.worker_id.as_str())
            .collect::<Vec<_>>(),
        ["away"]
    );
    assert_eq!(
        status.waiting,
        [
            WorkerJobCount {
                arch: "aarch64".parse()?,
                jobs: 0
            },
            WorkerJobCount {
                arch: fixture.prpa.arch().clone(),
                jobs: 1
            },
        ]
    );

    put_availability(redis, "partial", partial_generation, "s1", false).await?;
    let withdrawn = backend.worker_status().await?;
    assert_eq!(withdrawn.idle.as_slice(), &status.idle[..1]);
    assert_eq!(withdrawn.building, status.building);
    assert_eq!(withdrawn.down, status.down);
    assert_eq!(withdrawn.away, status.away);
    assert_eq!(withdrawn.clients, Some(3));

    put_availability(redis, "partial", partial_generation, "s1", true).await?;
    let restored = backend.worker_status().await?;
    assert_eq!(restored.idle, status.idle);
    assert_eq!(restored.building, status.building);
    assert_eq!(restored.down, status.down);
    assert_eq!(restored.away, status.away);
    assert_eq!(restored.clients, Some(4));
    assert_eq!(redis.heartbeat("partial").await?, heartbeat);
    assert_eq!(
        redis::cmd("PEXPIRETIME")
            .arg(&key)
            .query_async::<i64>(&mut wire)
            .await?,
        deadline
    );

    valkey.close().await;
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn worker_status_fences_stale_readiness_and_heartbeats_across_registrations() -> Result<()> {
    let (db, valkey) = tokio::join!(TestDb::start(), TestRedis::start());
    let redis = valkey.redis();
    let backend = backend(&db, redis.clone())?;
    let arch = "x86_64".parse()?;
    let mut tx = db.db().pool().begin().await?;
    register_worker(&mut tx, &arch, "worker", 1).await?;
    let first = next_component_registration(&mut tx, "worker").await?;
    tx.commit().await?;

    redis
        .set_heartbeat("worker", &availability_heartbeat(first, "old", false))
        .await?;
    let unavailable = backend.worker_status().await?;
    assert!(unavailable.idle.is_empty());
    assert!(unavailable.down.is_empty());

    let old_heartbeat = availability_heartbeat(first, "old", true);
    redis.set_heartbeat("worker", &old_heartbeat).await?;
    put_availability(redis, "worker", first, "old", true).await?;
    assert_eq!(backend.worker_status().await?.idle[0].worker_id, "worker");

    let mut tx = db.db().pool().begin().await?;
    register_worker(&mut tx, &arch, "worker", 1).await?;
    let current = next_component_registration(&mut tx, "worker").await?;
    tx.commit().await?;
    let replaced = backend.worker_status().await?;
    assert!(replaced.idle.is_empty());
    assert_eq!(replaced.down[0].worker_id, "worker");

    // A legacy dispatcher heartbeat can keep an upgraded registration online,
    // but current-generation unavailability still suppresses the idle entry.
    redis.set_heartbeat("worker", "{}").await?;
    assert_eq!(backend.worker_status().await?.idle[0].worker_id, "worker");
    put_availability(redis, "worker", current, "current", false).await?;
    let legacy_unavailable = backend.worker_status().await?;
    assert!(legacy_unavailable.idle.is_empty());
    assert!(legacy_unavailable.down.is_empty());

    put_availability(redis, "worker", current, "current", true).await?;
    redis
        .set_heartbeat("worker", r#"{"session":"old","assignments":{}}"#)
        .await?;
    let old_legacy = backend.worker_status().await?;
    assert!(old_legacy.idle.is_empty());
    assert!(old_legacy.down.is_empty());

    redis.set_heartbeat("worker", &old_heartbeat).await?;
    let stale = backend.worker_status().await?;
    assert!(stale.idle.is_empty());
    assert_eq!(stale.down[0].worker_id, "worker");

    redis
        .set_heartbeat("worker", &availability_heartbeat(current, "current", false))
        .await?;
    put_availability(redis, "worker", first, "old", false).await?;
    let fresh = backend.worker_status().await?;
    assert_eq!(fresh.idle[0].worker_id, "worker");
    assert!(fresh.down.is_empty());

    valkey.close().await;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn worker_status_requires_live_heartbeats_even_with_readiness_cached() -> Result<()> {
    let (db, valkey) = tokio::join!(TestDb::start(), TestRedis::start());
    let redis = valkey.redis();
    let backend = backend(&db, redis.clone())?;
    let arch = "x86_64".parse()?;
    let mut tx = db.db().pool().begin().await?;
    register_worker(&mut tx, &arch, "current", 1).await?;
    register_worker(&mut tx, &arch, "legacy", 1).await?;
    let generation = next_component_registration(&mut tx, "current").await?;
    tx.commit().await?;

    put_availability(redis, "current", generation, "s1", true).await?;
    let missing = backend.worker_status().await?;
    assert!(missing.idle.is_empty());
    assert_eq!(missing.down[0].worker_id, "current");
    assert_eq!(missing.down[1].worker_id, "legacy");

    redis
        .set_heartbeat("current", &availability_heartbeat(generation, "s1", true))
        .await?;
    redis.set_heartbeat("legacy", "{}").await?;
    let live = backend.worker_status().await?;
    assert_eq!(live.idle[0].worker_id, "current");
    assert_eq!(live.idle[1].worker_id, "legacy");
    assert!(live.down.is_empty());

    let mut wire = redis::Client::open(valkey.url())?
        .get_multiplexed_async_connection()
        .await?;
    for worker in ["current", "legacy"] {
        assert!(
            redis::cmd("PEXPIREAT")
                .arg(format!("{}worker:{worker}:hb", valkey.key_prefix()))
                .arg(1)
                .query_async::<bool>(&mut wire)
                .await?
        );
        assert!(redis.heartbeat(worker).await?.is_none());
    }
    assert!(
        redis
            .get_cache("worker-availability", 1, &format!("current:{generation}"))
            .await?
            .is_some()
    );
    let expired = backend.worker_status().await?;
    assert!(expired.idle.is_empty());
    assert_eq!(expired.down, missing.down);
    assert_eq!(expired.clients, Some(0));

    valkey.close().await;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn worker_status_lists_waiting_blocked_and_average_for_each_scheduler_leader() -> Result<()> {
    let shard = MockServer::start().await;
    let (fixture, valkey) = tokio::join!(Fixture::start(&shard), TestRedis::start());
    fixture.enqueue_jobs(&[&fixture.package]).await;
    let redis = valkey.redis();
    for leader in [
        DaemonHeartbeat {
            scheduler: Some(SchedulerStats {
                high: 1,
                med: 2,
                low: 3,
                next: 4,
                notready: 5,
                buildavg: 1_140.000_000_000_000_2,
                ..INITIAL_STATS
            }),
            ..scheduler("x86_64", "leader-x86", 84)
        },
        DaemonHeartbeat {
            scheduler: Some(INITIAL_STATS),
            ..scheduler("aarch64", "leader-arm", 42)
        },
    ] {
        redis.set_daemon_heartbeat(&leader).await?;
    }

    let status = fixture
        .backend
        .with_redis(redis.clone())
        .worker_status()
        .await?;
    let arm = "aarch64".parse::<obsr_model::types::Arch>()?;
    let x86 = fixture.prpa.arch().clone();
    assert_eq!(
        status.waiting,
        [
            WorkerJobCount {
                arch: arm.clone(),
                jobs: 0
            },
            WorkerJobCount {
                arch: x86.clone(),
                jobs: 1
            },
        ]
    );
    assert_eq!(
        status.blocked,
        [
            WorkerJobCount {
                arch: arm.clone(),
                jobs: 0
            },
            WorkerJobCount {
                arch: x86.clone(),
                jobs: 5
            },
        ]
    );
    assert_eq!(
        status.build_averages,
        [
            WorkerBuildAverage {
                arch: arm.clone(),
                value: "1200".to_owned()
            },
            WorkerBuildAverage {
                arch: x86.clone(),
                value: "1140".to_owned()
            },
        ]
    );
    assert_eq!(
        status.partitions,
        [WorkerPartition {
            name: None,
            daemons: vec![
                WorkerDaemon {
                    kind: "scheduler".to_owned(),
                    arch: Some(arm),
                    state: "running".to_owned(),
                    start_time: Some(42),
                    queue: Some(WorkerQueue {
                        high: Some(0),
                        medium: Some(0),
                        low: Some(0),
                        next: Some(0)
                    }),
                },
                WorkerDaemon {
                    kind: "scheduler".to_owned(),
                    arch: Some(x86),
                    state: "running".to_owned(),
                    start_time: Some(84),
                    queue: Some(WorkerQueue {
                        high: Some(1),
                        medium: Some(2),
                        low: Some(3),
                        next: Some(4)
                    }),
                },
            ],
        }]
    );

    valkey.close().await;
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn worker_status_orders_registered_daemons_and_uses_earliest_live_start() -> Result<()> {
    let (db, valkey) = tokio::join!(TestDb::start(), TestRedis::start());
    let redis = valkey.redis();
    for daemon in [
        heartbeat(DaemonKind::Signer, "signer", 50),
        heartbeat(DaemonKind::Publisher, "publisher", 45),
        heartbeat(DaemonKind::Dispatcher, "dispatcher", 40),
        heartbeat(DaemonKind::Repserver, "repserver", 35),
        scheduler("x86_64", "standby-x86", 30),
        scheduler("aarch64", "standby-arm", 25),
        heartbeat(DaemonKind::Service, "service", 20),
        heartbeat(DaemonKind::Servicedispatch, "servicedispatch", 15),
        heartbeat(DaemonKind::Srcserver, "src-a", 10),
        DaemonHeartbeat {
            state: DaemonState::Booting,
            ..heartbeat(DaemonKind::Srcserver, "src-z", 5)
        },
    ] {
        redis.set_daemon_heartbeat(&daemon).await?;
    }
    let status = backend(&db, redis.clone())?.worker_status().await?;
    let [partition] = status.partitions.as_slice() else {
        panic!(
            "expected exactly one partition, got {:?}",
            status.partitions
        );
    };
    assert_eq!(partition.name, None);
    let daemons: Vec<_> = partition
        .daemons
        .iter()
        .map(|d| {
            (
                d.kind.as_str(),
                d.arch.as_ref().map(obsr_model::types::Arch::as_str),
                d.state.as_str(),
                d.start_time,
            )
        })
        .collect();
    assert_eq!(
        daemons,
        [
            ("srcserver", None, "running", Some(5)),
            ("servicedispatch", None, "running", Some(15)),
            ("service", None, "running", Some(20)),
            ("scheduler", Some("aarch64"), "dead", None),
            ("scheduler", Some("x86_64"), "dead", None),
            ("repserver", None, "running", Some(35)),
            ("dispatcher", None, "running", Some(40)),
            ("publisher", None, "running", Some(45)),
            ("signer", None, "running", Some(50)),
        ]
    );
    assert!(
        partition
            .daemons
            .iter()
            .all(|daemon| daemon.queue.is_none())
    );
    assert!(status.blocked.is_empty());
    assert!(status.build_averages.is_empty());

    valkey.close().await;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn worker_status_uses_the_highest_epoch_leader_even_when_it_is_booting() -> Result<()> {
    let (db, valkey) = tokio::join!(TestDb::start(), TestRedis::start());
    let redis = valkey.redis();
    for daemon in [
        DaemonHeartbeat {
            state: DaemonState::Booting,
            scheduler: Some(SchedulerStats {
                epoch: 8,
                ..INITIAL_STATS
            }),
            ..scheduler("aarch64", "leader-a", 20)
        },
        DaemonHeartbeat {
            scheduler: Some(SchedulerStats {
                epoch: 7,
                high: 9,
                med: 8,
                low: 7,
                next: 6,
                notready: 5,
                buildavg: 433.0,
            }),
            ..scheduler("aarch64", "leader-z", 10)
        },
        scheduler("aarch64", "standby", 30),
    ] {
        redis.set_daemon_heartbeat(&daemon).await?;
    }
    let status = backend(&db, redis.clone())?.worker_status().await?;
    let arch = "aarch64".parse::<obsr_model::types::Arch>()?;
    assert_eq!(
        status.blocked,
        [WorkerJobCount {
            arch: arch.clone(),
            jobs: 0
        }]
    );
    assert_eq!(
        status.build_averages,
        [WorkerBuildAverage {
            arch: arch.clone(),
            value: "1200".to_owned()
        }]
    );
    assert_eq!(
        status.partitions,
        [WorkerPartition {
            name: None,
            daemons: vec![WorkerDaemon {
                kind: "scheduler".to_owned(),
                arch: Some(arch),
                state: "booting".to_owned(),
                start_time: Some(20),
                queue: Some(WorkerQueue {
                    high: Some(0),
                    medium: Some(0),
                    low: Some(0),
                    next: Some(0)
                }),
            }],
        }]
    );

    valkey.close().await;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn worker_status_keeps_expired_daemon_registrations_but_drops_leader_stats() -> Result<()> {
    const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(300);
    let (db, valkey) = tokio::join!(TestDb::start(), TestRedis::start());
    let redis = Redis::new(
        valkey.url(),
        RedisOptions {
            key_prefix: valkey.key_prefix().to_owned(),
            heartbeat_interval: HEARTBEAT_INTERVAL,
            ..RedisOptions::default()
        },
    )?;
    for daemon in [
        DaemonHeartbeat {
            scheduler: Some(INITIAL_STATS),
            ..scheduler("aarch64", "leader", 10)
        },
        heartbeat(DaemonKind::Publisher, "publisher", 20),
    ] {
        redis.set_daemon_heartbeat(&daemon).await?;
    }
    sleep(HEARTBEAT_INTERVAL * 3).await;

    let status = backend(&db, redis)?.worker_status().await?;
    let arch = "aarch64".parse::<obsr_model::types::Arch>()?;
    assert_eq!(
        status.waiting,
        [WorkerJobCount {
            arch: arch.clone(),
            jobs: 0
        }]
    );
    assert!(status.blocked.is_empty());
    assert!(status.build_averages.is_empty());
    assert_eq!(
        status.partitions,
        [WorkerPartition {
            name: None,
            daemons: vec![
                WorkerDaemon {
                    kind: "scheduler".to_owned(),
                    arch: Some(arch),
                    state: "dead".to_owned(),
                    start_time: None,
                    queue: None,
                },
                WorkerDaemon {
                    kind: "publisher".to_owned(),
                    arch: None,
                    state: "dead".to_owned(),
                    start_time: None,
                    queue: None,
                },
            ],
        }]
    );

    valkey.close().await;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn worker_status_returns_an_empty_partition_and_keeps_jobs_when_valkey_is_unavailable()
-> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    fixture.enqueue_jobs(&[&fixture.package]).await;
    // Keep the port reserved without answering any Valkey commands.
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let redis = Redis::new(
        format!("redis://{}/", listener.local_addr()?),
        RedisOptions {
            command_timeout: Duration::from_millis(50),
            ..RedisOptions::default()
        },
    )?;

    let status = fixture.backend.with_redis(redis).worker_status().await?;
    assert_eq!(status.partitions, [WorkerPartition::default()]);
    assert!(status.blocked.is_empty());
    assert!(status.build_averages.is_empty());
    assert_eq!(
        status.waiting,
        [WorkerJobCount {
            arch: fixture.prpa.arch().clone(),
            jobs: 1
        }]
    );
    fixture.db.close().await;
    Ok(())
}
