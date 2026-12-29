#![cfg(feature = "testing")]
#![allow(clippy::unwrap_used, reason = "assert fixture operations succeed")]

mod common;

use std::time::Duration;

use common::{DEADLINE, Fixture, Replica, assign, assigned, commit};
use obsr_config::components::DispatcherSettings;
use obsr_db::build::jobs::{BuildJobRepository, BuildJobState, CancelMode, JobLease, PgBuildJobs};
use obsr_db::build::{profiles, reservations, sizing_pools};
use obsr_db::testing::TestRedis;
use obsr_dispatcher::Clock;
use obsr_dispatcher::testing::{
    FakeWorker, WORKER_BEARER, hello, lane_hooks, maintain_reservations, settings,
};
use obsr_model::types::{
    BuildOutcome, IsolationPolicy, ResourcePolicy, ResourceTelemetry, ResourceVector as Resources,
};
use obsr_proto::recipe_check::RecipeCheckFormat;
use obsr_proto::worker::v1::session_request::Message;
use obsr_proto::worker::v1::{
    AssignJob, ExecutionClass, Heartbeat, Hello, JobStarted, Ready, ResourceVector,
};
use serde_json::json;
use time::OffsetDateTime;
use tokio::time::{self as tokio_time, timeout};

const POOL: &str = "fixture";
const GIB: u64 = 1 << 30;
const CAPACITY: Resources = Resources {
    cpu_millis: 4_000,
    memory_bytes: 48 * GIB,
    disk_bytes: 96 * GIB,
};

async fn setup() -> Fixture {
    let fixture = Fixture::start().await;
    fixture
        .jobs
        .set_policy(&ResourcePolicy {
            isolation_policy: Some(IsolationPolicy::Any),
            ..ResourcePolicy::default()
        })
        .await
        .unwrap();
    let (_leader, fence) = fixture.elect_reaper("packing-fixture").await;
    let mut tx = fixture.db().pool().begin().await.unwrap();
    sizing_pools::reconcile(&mut tx, &fence, &[POOL.to_owned()])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    fixture
}

fn config() -> DispatcherSettings {
    let mut settings = settings();
    settings.sizing.pools.insert(
        POOL.into(),
        serde_json::from_value(json!({
            "mode": "enforce", "enforce": ["jobs"]
        }))
        .unwrap(),
    );
    settings
        .sizing
        .params
        .insert("starvation_wait_seconds".to_owned(), json!(1));
    settings
        .sizing
        .params
        .insert("reservation_grace_seconds".to_owned(), json!(1));
    settings
        .sizing
        .params
        .insert("default_duration_seconds".to_owned(), json!(5));
    settings
}

fn worker_hello(id: &str, revision: u32) -> Hello {
    let mut hello = hello(id, 3);
    hello.protocol_revision = revision;
    hello.execution_class = ExecutionClass::Container.into();
    hello.sandbox = "podman".into();
    hello.capacity = Some(vector(CAPACITY));
    let hardware = hello.hardware.as_mut().unwrap();
    hardware.processors = 4;
    hardware.jobs = 4;
    hardware.memory = CAPACITY.memory_bytes;
    hardware.disk = CAPACITY.disk_bytes;
    hello
}

async fn connect(replica: &Replica, id: &str) -> FakeWorker {
    replica.connect(WORKER_BEARER, worker_hello(id, 2)).await.0
}

fn vector(free: Resources) -> ResourceVector {
    ResourceVector {
        cpu_millis: free.cpu_millis,
        memory_bytes: free.memory_bytes,
        disk_bytes: free.disk_bytes,
    }
}

fn remaining(assignment: &AssignJob) -> Resources {
    let charge = assignment.grant.as_ref().unwrap().charged.as_ref().unwrap();
    Resources {
        cpu_millis: CAPACITY.cpu_millis - charge.cpu_millis,
        memory_bytes: CAPACITY.memory_bytes - charge.memory_bytes,
        disk_bytes: CAPACITY.disk_bytes - charge.disk_bytes,
    }
}

async fn ready(worker: &FakeWorker, free: Resources) {
    worker
        .send(Message::Ready(Ready {
            free_slots: 3,
            free: Some(vector(free)),
        }))
        .await
        .unwrap();
}

async fn started(worker: &FakeWorker, assignment: &AssignJob) {
    worker
        .send(Message::JobStarted(JobStarted {
            job_id: assignment.job_id,
            attempt: assignment.attempt,
            slot: 0,
        }))
        .await
        .unwrap();
}

#[tokio::test]
async fn packing_can_overtake_within_a_tier_but_not_across_tiers() {
    let fixture = setup().await;
    let high = (1_u64 << 27) as f64;
    let first = fixture
        .jobs
        .enqueue_ranked("first", 1, high + 1.0)
        .await
        .unwrap();
    let aligned = fixture
        .jobs
        .enqueue_ranked("aligned", 2, high)
        .await
        .unwrap();
    let low = fixture
        .jobs
        .enqueue_ranked("low", 4, high - 1.0)
        .await
        .unwrap();
    let replica = fixture.replica_with(fixture.db().clone(), config()).await;
    let mut worker = connect(&replica, "packing").await;
    ready(&worker, CAPACITY).await;
    assert_eq!(
        assigned(&mut worker).await.job_id,
        aligned.get().cast_unsigned()
    );
    assert_eq!(
        fixture.location(first).await.state,
        BuildJobState::Scheduled
    );
    assert_eq!(fixture.location(low).await.state, BuildJobState::Scheduled);
    drop((worker, replica));
    fixture.close().await;
}

#[tokio::test]
async fn expired_hold_survives_replica_exit_until_deadline_and_rev_one_uses_slots() {
    let fixture = setup().await;
    let reserved = fixture
        .jobs
        .enqueue_ranked("reserved", 4, 0.0)
        .await
        .unwrap();
    let backfill = fixture
        .jobs
        .enqueue_ranked("backfill", 1, 1.0)
        .await
        .unwrap();
    let first = fixture.replica_with(fixture.db().clone(), config()).await;
    let worker = connect(&first, "reconnecting").await;
    let now = OffsetDateTime::now_utc();
    let expires = now + time::Duration::seconds(2);
    let mut tx = fixture.db().pool().begin().await.unwrap();
    assert!(
        reservations::reserve(
            &mut tx,
            &reservations::ReservationRequest {
                worker_id: "reconnecting",
                worker_incarnation: None,
                job_id: reserved,
                reserved: CAPACITY,
                starts_at: now,
                expires_at: expires,
            }
        )
        .await
        .unwrap()
        .is_some()
    );
    tx.commit().await.unwrap();
    drop((worker, first));

    let second = fixture.replica_with(fixture.db().clone(), config()).await;
    let mut switched = connect(&second, "reconnecting").await;
    let limited = Resources {
        cpu_millis: 1_000,
        ..CAPACITY
    };
    let hooks = lane_hooks(&second.gateway);
    let (_, batches) = hooks.batch_counts();
    ready(&switched, limited).await;
    timeout(DEADLINE, hooks.wait_for_batches(batches + 1))
        .await
        .unwrap();
    assert_eq!(
        fixture.location(backfill).await.state,
        BuildJobState::Scheduled
    );
    timeout(DEADLINE, async {
        let mut conn = fixture.db().pool().acquire().await.unwrap();
        while reservations::active_for_worker(&mut conn, "reconnecting")
            .await
            .unwrap()
            .is_some()
        {
            tokio_time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    ready(
        &switched,
        Resources {
            cpu_millis: 2_000,
            ..CAPACITY
        },
    )
    .await;
    assert_eq!(
        assigned(&mut switched).await.job_id,
        backfill.get().cast_unsigned()
    );
    drop(switched);

    let (mut legacy, _) = second
        .connect(WORKER_BEARER, worker_hello("legacy-packing", 1))
        .await;
    let mut tx = fixture.db().pool().begin().await.unwrap();
    let now = OffsetDateTime::now_utc();
    assert!(
        reservations::reserve(
            &mut tx,
            &reservations::ReservationRequest {
                worker_id: "legacy-packing",
                worker_incarnation: None,
                job_id: reserved,
                reserved: CAPACITY,
                starts_at: now,
                expires_at: now + time::Duration::minutes(1),
            }
        )
        .await
        .unwrap()
        .is_some()
    );
    tx.commit().await.unwrap();
    let legacy_assignment = assign(&mut legacy).await;
    assert_eq!(legacy_assignment.job_id, reserved.get().cast_unsigned());
    assert!(legacy_assignment.grant.is_none());
    drop((legacy, second));
    fixture.close().await;
}

#[tokio::test]
async fn incompatible_check_reservation_does_not_block_the_next_job() {
    let fixture = setup().await;
    let replica = fixture.replica_with(fixture.db().clone(), config()).await;
    let disabled = fixture
        .jobs
        .enqueue_with_buildinfo(
            "reserved",
            false,
            r#"<buildinfo project="Test" repository="standard" package="reserved">
                <arch>x86_64</arch><file>reserved.spec</file><check>0</check>
                <srcmd5>0123456789abcdef0123456789abcdef</srcmd5>
            </buildinfo>"#,
        )
        .await
        .unwrap();
    let enabled = fixture.enqueue("available").await;
    let mut worker = connect(&replica, "downgraded").await;
    let mut tx = fixture.db().pool().begin().await.unwrap();
    let now = OffsetDateTime::now_utc();
    assert!(
        reservations::reserve(
            &mut tx,
            &reservations::ReservationRequest {
                worker_id: "downgraded",
                worker_incarnation: None,
                job_id: disabled,
                reserved: CAPACITY,
                starts_at: now,
                expires_at: now + time::Duration::minutes(1),
            },
        )
        .await
        .unwrap()
        .is_some()
    );
    tx.commit().await.unwrap();

    ready(&worker, CAPACITY).await;
    assert_eq!(
        assigned(&mut worker).await.job_id,
        enabled.get().cast_unsigned()
    );
    assert_eq!(fixture.location(disabled).await.job.attempt.get(), 0);
    let mut conn = fixture.db().pool().acquire().await.unwrap();
    assert!(
        reservations::active_for_worker(&mut conn, "downgraded")
            .await
            .unwrap()
            .is_none()
    );
    drop(conn);

    let mut capable = worker_hello("capable", 2);
    capable
        .capabilities
        .push(RecipeCheckFormat::Rpm.capability().into());
    let (mut capable, _) = replica.connect(WORKER_BEARER, capable).await;
    ready(&capable, CAPACITY).await;
    assert_eq!(
        assigned(&mut capable).await.job_id,
        disabled.get().cast_unsigned()
    );
    drop((worker, capable, replica));
    fixture.close().await;
}

#[tokio::test]
async fn aged_job_waits_for_drain_and_two_replicas_do_not_overcommit() {
    let fixture = setup().await;
    let valkey = TestRedis::start().await;
    let (left, right) = tokio::join!(
        fixture.start_replica(fixture.db().clone(), config(), Some(valkey.redis().clone())),
        fixture.start_replica(fixture.db().clone(), config(), Some(valkey.redis().clone())),
    );
    let (mut a, mut b) = tokio::join!(connect(&left, "drain-a"), connect(&right, "drain-b"));
    fixture.jobs.enqueue_priced("occupant-a", 2).await.unwrap();
    fixture.jobs.enqueue_priced("occupant-b", 2).await.unwrap();
    tokio::join!(ready(&a, CAPACITY), ready(&b, CAPACITY));
    let (first, second) = tokio::join!(assigned(&mut a), assigned(&mut b));
    assert_ne!(first.job_id, second.job_id);
    tokio::join!(started(&a, &first), started(&b, &second));

    let held_id = fixture.jobs.enqueue_ranked("large", 4, 2.0).await.unwrap();
    let smaller = fixture
        .jobs
        .enqueue_ranked("unknown-duration", 1, 1.0)
        .await
        .unwrap();
    // Age the queue head on the dispatcher's injected clock past the PG insertion time.
    let elapsed: Duration = (OffsetDateTime::now_utc() - fixture.clock.now())
        .try_into()
        .unwrap_or_default();
    fixture.clock.advance(elapsed + Duration::from_secs(2));
    ready(&a, remaining(&first)).await;
    let hold = timeout(DEADLINE, async {
        loop {
            let mut conn = fixture.db().pool().acquire().await.unwrap();
            if let Some(hold) = reservations::active_for_worker(&mut conn, "drain-a")
                .await
                .unwrap()
            {
                break hold;
            }
            tokio_time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(hold.job_id, held_id);
    assert_eq!(
        fixture.location(smaller).await.state,
        BuildJobState::Scheduled
    );

    // The hold does not stop other workers from using their remaining capacity.
    ready(&b, remaining(&second)).await;
    let small = assigned(&mut b).await;
    assert_eq!(small.job_id, smaller.get().cast_unsigned());
    let mut conn = fixture.db().pool().acquire().await.unwrap();
    for grants in PgBuildJobs.active_grants(&mut conn).await.unwrap() {
        let charged = grants.charged.expect("each active attempt was priced");
        assert!(charged.cpu_millis <= CAPACITY.cpu_millis);
        assert!(charged.memory_bytes <= CAPACITY.memory_bytes);
        assert!(charged.disk_bytes <= CAPACITY.disk_bytes);
    }
    drop(conn);
    commit(&left, &first).await.unwrap();
    ready(&a, CAPACITY).await;
    let last = assigned(&mut a).await;
    assert_eq!(last.job_id, held_id.get().cast_unsigned());
    let mut conn = fixture.db().pool().acquire().await.unwrap();
    assert!(
        reservations::active_for_worker(&mut conn, "drain-a")
            .await
            .unwrap()
            .is_none()
    );
    drop((conn, a, b, left, right, valkey));
    fixture.close().await;
}

#[tokio::test]
async fn kvm_reservation_survives_overhead_until_both_vms_finish() {
    let fixture = setup().await;
    let cap = Resources {
        memory_bytes: 16 * GIB,
        ..CAPACITY
    };
    let mut profile = worker_hello("kvm-drain", 2);
    profile.execution_class = ExecutionClass::Kvm.into();
    profile.sandbox = "kvm".into();
    profile.capacity = Some(vector(cap));
    let hardware = profile.hardware.as_mut().unwrap();
    hardware.memory = cap.memory_bytes;
    hardware.disk = 16 * GIB;
    for package in ["vm-first", "vm-second", "long-candidate"] {
        fixture
            .jobs
            .set_new_package_policy(
                package,
                &ResourcePolicy {
                    cap_memory: Some(4 * GIB),
                    ..ResourcePolicy::default()
                },
            )
            .await
            .unwrap();
    }
    let replica = fixture.replica_with(fixture.db().clone(), config()).await;
    let (mut training, _) = replica.connect(WORKER_BEARER, profile.clone()).await;
    fixture
        .jobs
        .enqueue_priced("long-candidate", 1)
        .await
        .unwrap();
    ready(&training, cap).await;
    let sample = assigned(&mut training).await;
    let lease = JobLease::from_wire(sample.job_id, sample.attempt, sample.lease_id).unwrap();
    let (leader, fence) = fixture.elect_reaper("kvm-profile").await;
    let mut tx = fixture.db().pool().begin().await.unwrap();
    PgBuildJobs
        .commit_result_with_telemetry(
            &mut tx,
            lease,
            &BuildOutcome::Succeeded,
            &[],
            Some(ResourceTelemetry {
                main_wall_ms: Some(120_000),
                main_cpu_ms: Some(120_000),
                ..ResourceTelemetry::default()
            }),
            None,
        )
        .await
        .unwrap();
    profiles::fold_pending(&mut tx, &fence, 8, obsr_sizing::fit)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    drop((training, leader));
    let (mut worker, _) = replica.connect(WORKER_BEARER, profile).await;

    let id = fixture.jobs.enqueue_priced("vm-first", 1).await.unwrap();
    ready(&worker, cap).await;
    let first = assigned(&mut worker).await;
    assert_eq!(first.job_id, id.get().cast_unsigned());
    started(&worker, &first).await;
    let id = fixture.jobs.enqueue_priced("vm-second", 1).await.unwrap();
    // Hello already excludes the overhead of the next VM; an active VM
    // costs another 1 GiB on top of its stored grant.
    let one_running = Resources {
        cpu_millis: 3_000,
        memory_bytes: 11 * GIB,
        disk_bytes: 80 * GIB,
    };
    ready(&worker, one_running).await;
    let second = assigned(&mut worker).await;
    assert_eq!(second.job_id, id.get().cast_unsigned());
    worker
        .send(Message::JobStarted(JobStarted {
            job_id: second.job_id,
            attempt: second.attempt,
            slot: 1,
        }))
        .await
        .unwrap();
    for assignment in [&first, &second] {
        assert_eq!(
            assignment
                .grant
                .as_ref()
                .unwrap()
                .charged
                .as_ref()
                .unwrap()
                .memory_bytes,
            4 * GIB
        );
    }

    let large = fixture
        .jobs
        .enqueue_ranked("vm-large", 1, 2.0)
        .await
        .unwrap();
    let long = fixture
        .jobs
        .enqueue_ranked("long-candidate", 1, 1.0)
        .await
        .unwrap();
    let elapsed: Duration = (OffsetDateTime::now_utc() - fixture.clock.now())
        .try_into()
        .unwrap_or_default();
    fixture.clock.advance(elapsed + Duration::from_secs(2));
    let hooks = lane_hooks(&replica.gateway);
    let (_, batches) = hooks.batch_counts();
    ready(
        &worker,
        Resources {
            cpu_millis: 2_000,
            memory_bytes: 6 * GIB,
            disk_bytes: 64 * GIB,
        },
    )
    .await;
    timeout(DEADLINE, hooks.wait_for_batches(batches + 1))
        .await
        .unwrap();
    let mut conn = fixture.db().pool().acquire().await.unwrap();
    let hold = reservations::active_for_worker(&mut conn, "kvm-drain")
        .await
        .unwrap()
        .expect("hold despite unreported overhead");
    assert_eq!(hold.job_id, large);
    assert_eq!(hold.reserved.memory_bytes, cap.memory_bytes);
    assert_eq!(fixture.location(long).await.state, BuildJobState::Scheduled);

    // One build finishing is not enough: the long job fits, but would push
    // the reserved build beyond its predicted start.
    commit(&replica, &first).await.unwrap();
    let (_, batches) = hooks.batch_counts();
    ready(&worker, one_running).await;
    timeout(DEADLINE, hooks.wait_for_batches(batches + 1))
        .await
        .unwrap();
    assert_eq!(fixture.location(long).await.state, BuildJobState::Scheduled);
    commit(&replica, &second).await.unwrap();
    ready(&worker, cap).await;
    assert_eq!(
        assigned(&mut worker).await.job_id,
        large.get().cast_unsigned()
    );
    assert!(
        reservations::active_for_worker(&mut conn, "kvm-drain")
            .await
            .unwrap()
            .is_none()
    );
    drop((conn, worker, replica));
    fixture.close().await;
}

#[tokio::test]
async fn only_a_short_profiled_job_backfills_a_hold() {
    let fixture = setup().await;
    let replica = fixture.replica_with(fixture.db().clone(), config()).await;
    let mut training = connect(&replica, "training").await;
    let (leader, fence) = fixture.elect_reaper("profile-fixture").await;
    for (package, duration) in [("long-backfill", 120_000), ("short-backfill", 250)] {
        let job = fixture.jobs.enqueue_priced(package, 1).await.unwrap();
        ready(&training, CAPACITY).await;
        let assignment = assigned(&mut training).await;
        assert_eq!(assignment.job_id, job.get().cast_unsigned());
        let lease = JobLease::from_wire(assignment.job_id, assignment.attempt, assignment.lease_id)
            .unwrap();
        let mut tx = fixture.db().pool().begin().await.unwrap();
        PgBuildJobs
            .commit_result_with_telemetry(
                &mut tx,
                lease,
                &BuildOutcome::Succeeded,
                &[],
                Some(ResourceTelemetry {
                    main_wall_ms: Some(duration),
                    main_cpu_ms: Some(duration),
                    ..ResourceTelemetry::default()
                }),
                None,
            )
            .await
            .unwrap();
        profiles::fold_pending(&mut tx, &fence, 8, obsr_sizing::fit)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        drop(training);
        training = connect(&replica, "training").await;
    }
    drop(training);
    let mut worker = connect(&replica, "backfilling").await;
    let large = fixture.jobs.enqueue_ranked("held", 4, 3.0).await.unwrap();
    let long = fixture
        .jobs
        .enqueue_ranked("long-backfill", 1, 2.0)
        .await
        .unwrap();
    let short = fixture
        .jobs
        .enqueue_ranked("short-backfill", 1, 1.0)
        .await
        .unwrap();
    let now = OffsetDateTime::now_utc();
    let mut tx = fixture.db().pool().begin().await.unwrap();
    reservations::reserve(
        &mut tx,
        &reservations::ReservationRequest {
            worker_id: "backfilling",
            worker_incarnation: None,
            job_id: large,
            reserved: CAPACITY,
            starts_at: now + time::Duration::seconds(30),
            expires_at: now + time::Duration::seconds(60),
        },
    )
    .await
    .unwrap()
    .expect("hold for large job");
    tx.commit().await.unwrap();
    ready(
        &worker,
        Resources {
            cpu_millis: 2_000,
            ..CAPACITY
        },
    )
    .await;
    assert_eq!(
        assigned(&mut worker).await.job_id,
        short.get().cast_unsigned()
    );
    assert_eq!(fixture.location(long).await.state, BuildJobState::Scheduled);
    drop((worker, replica));
    drop(leader);
    fixture.close().await;
}

#[tokio::test]
async fn leader_releases_cancelled_offline_and_shadow_reservations() {
    let fixture = setup().await;
    let valkey = TestRedis::start().await;
    let enforced = fixture
        .start_replica(fixture.db().clone(), config(), Some(valkey.redis().clone()))
        .await;
    let cancelled_worker = connect(&enforced, "cancelled").await;
    let shadow_worker = connect(&enforced, "now-shadow").await;
    let offline_worker = connect(&enforced, "offline").await;
    for (id, worker) in [
        ("cancelled", &cancelled_worker),
        ("now-shadow", &shadow_worker),
    ] {
        worker
            .send(Message::Heartbeat(Heartbeat { slots: Vec::new() }))
            .await
            .unwrap();
        timeout(DEADLINE, async {
            while valkey.redis().heartbeat(id).await.unwrap().is_none() {
                tokio_time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    let mut shadow_settings = config();
    shadow_settings.sizing.pools.insert(
        POOL.into(),
        serde_json::from_value(json!({"mode": "shadow"})).unwrap(),
    );
    let shadow = fixture
        .start_replica(
            fixture.db().clone(),
            shadow_settings,
            Some(valkey.redis().clone()),
        )
        .await;
    let (leader, fence) = fixture.elect_reaper("reservation-maintenance").await;

    for (id, worker, replica) in [
        ("cancelled-job", "cancelled", &enforced),
        ("offline-job", "offline", &enforced),
        ("shadow-job", "now-shadow", &shadow),
    ] {
        let job = fixture.enqueue(id).await;
        let now = OffsetDateTime::now_utc();
        let mut tx = fixture.db().pool().begin().await.unwrap();
        reservations::reserve(
            &mut tx,
            &reservations::ReservationRequest {
                worker_id: worker,
                worker_incarnation: None,
                job_id: job,
                reserved: CAPACITY,
                starts_at: now,
                expires_at: now + time::Duration::minutes(5),
            },
        )
        .await
        .unwrap()
        .expect("eligible hold");
        tx.commit().await.unwrap();
        if worker == "cancelled" {
            let location = fixture.location(job).await;
            let mut tx = fixture.db().pool().begin().await.unwrap();
            PgBuildJobs
                .cancel(
                    &mut tx,
                    &fixture.jobs.epoch,
                    location.job,
                    CancelMode::Discard,
                )
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
        // Hello registers workers, but without a heartbeat the offline
        // worker does not have a live heartbeat document in Valkey.
        maintain_reservations(&replica.gateway, &fence)
            .await
            .unwrap();
        let mut conn = fixture.db().pool().acquire().await.unwrap();
        assert!(
            reservations::active_for_worker(&mut conn, worker)
                .await
                .unwrap()
                .is_none(),
            "{worker}"
        );
    }
    drop((
        cancelled_worker,
        offline_worker,
        shadow_worker,
        leader,
        enforced,
        shadow,
        valkey,
    ));
    fixture.close().await;
}
