#![cfg(feature = "testing")]
#![allow(clippy::unwrap_used, reason = "assert fixture operations succeed")]

mod common;

use std::{num::NonZeroU32, time::Duration};

use obsr_config::components::DispatcherSettings;
use obsr_db::build::jobs::{
    BuildJobRepository, BuildJobState, CommitStatus, JobLease, PgBuildJobs,
};
use obsr_db::build::{profiles, sizing_pools};
use obsr_db::redis::Redis;
use obsr_db::testing::TestRedis;
use obsr_dispatcher::testing::{FakeWorker, WORKER_BEARER, hello, lane_hooks, settings};
use obsr_model::types::{
    BuildOutcome, FailureClass, FailureResolution, GrantRecord, IsolationPolicy, JobId,
    ResourcePolicy, ResourceTelemetry, ResourceVector as ModelResources, RetryState, SizingMode,
};
use obsr_proto::worker::v1::{
    AssignJob, ExecutionClass, Heartbeat, Hello, JobStarted, Ready, RejectJob, RejectReason,
    ResourceVector, session_request::Message,
};
use serde_json::Value;
use tokio::time::timeout;

use common::{DEADLINE, Fixture, Replica, assign, assigned, heartbeat};

const POOL: &str = "fixture";
const GIB: u64 = 1 << 30;
const CAPACITY: ResourceVector = ResourceVector {
    cpu_millis: 16_000,
    memory_bytes: 64 * GIB,
    disk_bytes: 128 * GIB,
};

#[tokio::test]
async fn only_enabled_dimensions_change_the_wire_and_recorded_grant() {
    let fixture = fixture(None).await;
    enable_pool(&fixture).await;
    for (dimension, jobs, memory_gib, disk_gib) in [
        ("memory", 8, 8, 48),
        ("disk", 8, 24, 20),
        ("jobs", 4, 24, 48),
    ] {
        let id = fixture.jobs.enqueue_priced(dimension, 8).await.unwrap();
        let replica = fixture
            .replica_with(fixture.db().clone(), configure(&[dimension]))
            .await;
        let (mut worker, _) = replica.connect(WORKER_BEARER, worker(dimension)).await;
        ready(&mut worker, Some(CAPACITY)).await;
        let assignment = assigned(&mut worker).await;
        assert_eq!(assignment.job_id, id.get().cast_unsigned());
        let record = record(&fixture, &assignment).await;
        assert_eq!(record.mode, SizingMode::Enforce, "{dimension}");
        let grant = assignment.grant.expect("enforced assignment has a grant");
        let charged = grant.charged.expect("grant contains its charge");
        assert_eq!(grant.jobs, jobs, "{dimension}");
        assert_eq!(
            grant.cpu_limit_millis,
            u64::from(jobs) * 1_000,
            "{dimension}"
        );
        assert_eq!(charged.cpu_millis, u64::from(jobs) * 1_000, "{dimension}");
        assert_eq!(charged.memory_bytes, memory_gib * GIB, "{dimension}");
        assert_eq!(charged.disk_bytes, disk_gib * GIB, "{dimension}");
        assert_eq!(record.actual.jobs, grant.jobs);
        assert_eq!(record.actual.cpu_limit_millis, grant.cpu_limit_millis);
        assert_eq!(record.actual.charged.cpu_millis, charged.cpu_millis);
        assert_eq!(record.actual.charged.memory_bytes, charged.memory_bytes);
        assert_eq!(record.actual.charged.disk_bytes, charged.disk_bytes);
        drop((worker, replica));
    }
    fixture.close().await;
}

#[tokio::test]
async fn empty_rollouts_and_suspended_or_unreconciled_pools_use_slots() {
    let fixture = fixture(None).await;
    assert_shadow(&fixture, "unreconciled", &["memory"]).await;

    enable_pool(&fixture).await;
    assert_shadow(&fixture, "empty-rollout", &[]).await;
    suspend_pool(&fixture).await;
    assert_shadow(&fixture, "suspended", &["memory"]).await;
    fixture.close().await;
}

#[tokio::test]
async fn legacy_memory_admission_is_independent_of_rollout() {
    let fixture = fixture(None).await;
    enable_pool(&fixture).await;
    // At the worker's fixed four jobs, the first package needs 12 GiB,
    // though it would fit the small worker if it could lower parallelism.
    train_profiles(
        &fixture,
        &[
            ("memory-heavy", 1, 3 * GIB, 4),
            ("boundary", 4, 12 * GIB - 1, 10),
        ],
    )
    .await;

    for (mode, recorded_mode) in [
        (SizingMode::Off, SizingMode::Off),
        (SizingMode::Shadow, SizingMode::Shadow),
        (SizingMode::Enforce, SizingMode::Shadow),
    ] {
        let replica = fixture
            .replica_with(
                fixture.db().clone(),
                configure_mode(mode, &["memory", "disk", "jobs"]),
            )
            .await;
        let heavy = fixture
            .jobs
            .enqueue_ranked("memory-heavy", 4, 2.0)
            .await
            .unwrap();
        let fitting = fixture
            .jobs
            .enqueue_ranked("boundary", 4, 1.0)
            .await
            .unwrap();

        let mut hello = legacy_hello("small-kvm", 1, 4, 12, 32);
        hello.hardware.as_mut().unwrap().memory -= 1;
        let mut small = connect_legacy(&replica, hello).await;
        let assignment = assert_legacy_assignment(&mut small, fitting, 1).await;
        assert_legacy_unassigned(&fixture, heavy, 0).await;
        assert_eq!(record(&fixture, &assignment).await.mode, recorded_mode);
        finish_success(&fixture, &assignment, None).await;

        let mut large = connect_legacy(&replica, legacy_hello("large-kvm", 1, 4, 12, 32)).await;
        let assignment = assert_legacy_assignment(&mut large, heavy, 1).await;
        finish_success(&fixture, &assignment, None).await;
    }
    fixture.close().await;
}

#[tokio::test]
async fn legacy_admission_honors_the_memory_floor_learned_from_a_previous_build() {
    const PACKAGE: &str = "learned-oom";
    let fixture = fixture(None).await;
    train_profiles(&fixture, &[(PACKAGE, 4, 4 * GIB, 4)]).await;
    let replica = fixture.replica(None).await;

    let failed = fixture.jobs.enqueue_priced(PACKAGE, 4).await.unwrap();
    let mut modern = worker("oom-rev2");
    modern.hardware.as_mut().unwrap().memory = 16 * GIB; // 8 GiB per podman slot.
    let (mut modern, _) = replica.connect(WORKER_BEARER, modern).await;
    let assignment = assign(&mut modern).await;
    assert_eq!(assignment.job_id, failed.get().cast_unsigned());
    assert_eq!(
        record(&fixture, &assignment)
            .await
            .actual
            .charged
            .memory_bytes,
        8 * GIB
    );
    assert_eq!(
        commit_oom(&fixture, &assignment, None).await,
        CommitStatus::Accepted
    );
    drop(modern);
    fold_profiles(&fixture, 1).await;

    let learned = fixture.jobs.enqueue_ranked(PACKAGE, 4, 2.0).await.unwrap();
    let fitting = fixture
        .jobs
        .enqueue_ranked("fits-at-eight", 4, 1.0)
        .await
        .unwrap();
    let mut small = connect_legacy(&replica, legacy_hello("oom-capacity", 1, 4, 8, 32)).await;
    let assignment = assert_legacy_assignment(&mut small, fitting, 1).await;
    assert_legacy_unassigned(&fixture, learned, 0).await;
    finish_success(&fixture, &assignment, None).await;

    let mut larger = legacy_hello("learned-floor-capacity", 1, 4, 8, 32);
    larger.hardware.as_mut().unwrap().memory += 1;
    let mut larger = connect_legacy(&replica, larger).await;
    let assignment = assert_legacy_assignment(&mut larger, learned, 1).await;
    finish_success(&fixture, &assignment, None).await;
    drop((small, larger, replica));
    fixture.close().await;
}

#[tokio::test]
async fn legacy_podman_checks_per_slot_limits_even_with_one_free_slot_or_unknown_hardware() {
    let fixture = fixture(None).await;
    train_profiles(
        &fixture,
        &[
            ("memory-heavy", 4, 12 * GIB, 4),
            ("disk-heavy", 4, 4 * GIB, 20),
            ("boundary", 4, 8 * GIB, 10),
        ],
    )
    .await;
    let replica = fixture.replica(None).await;

    for (name, memory, disk, packages) in [
        ("known", 16, 32, &["memory-heavy", "disk-heavy"][..]),
        ("unknown-memory", 0, 32, &["disk-heavy"][..]),
        ("unknown-disk", 16, 0, &["memory-heavy"][..]),
    ] {
        let mut blocked = Vec::with_capacity(packages.len());
        for (score, package) in [3.0, 2.0].into_iter().zip(packages) {
            blocked.push(
                fixture
                    .jobs
                    .enqueue_ranked(package, 4, score)
                    .await
                    .unwrap(),
            );
        }
        let fitting = fixture
            .jobs
            .enqueue_ranked("boundary", 4, 1.0)
            .await
            .unwrap();
        let mut small = connect_legacy(
            &replica,
            Hello {
                sandbox: "podman".into(),
                ..legacy_hello(name, 2, 4, memory, disk)
            },
        )
        .await;
        // The two advertised slots divide the host limits even though Ready
        // reports just one free slot.
        let assignment = assert_legacy_assignment(&mut small, fitting, 1).await;
        for &job in &blocked {
            assert_legacy_unassigned(&fixture, job, 0).await;
        }
        finish_success(&fixture, &assignment, None).await;

        for (name, job) in ["large-podman-a", "large-podman-b"]
            .into_iter()
            .zip(blocked)
        {
            let mut worker = connect_legacy(
                &replica,
                Hello {
                    sandbox: "podman".into(),
                    ..legacy_hello(name, 2, 4, 24, 64)
                },
            )
            .await;
            let assignment = assert_legacy_assignment(&mut worker, job, 1).await;
            finish_success(&fixture, &assignment, None).await;
        }
    }
    drop(replica);
    fixture.close().await;
}

#[tokio::test]
async fn legacy_retry_requires_room_for_its_floors_and_compatible_fixed_jobs() {
    let fixture = fixture(None).await;
    let replica = fixture.replica(None).await;
    let retry = fixture.jobs.enqueue_ranked("retry", 8, 2.0).await.unwrap();
    let mut previous = connect_legacy(&replica, legacy_hello("previous", 1, 8, 16, 64)).await;
    let assignment = assert_legacy_assignment(&mut previous, retry, 1).await;
    let resolution = retry_with_floor(
        ModelResources {
            cpu_millis: 4_000,
            memory_bytes: 12 * GIB,
            disk_bytes: 32 * GIB,
        },
        NonZeroU32::new(4).unwrap(),
    );
    assert_eq!(
        commit_oom(&fixture, &assignment, Some(resolution)).await,
        CommitStatus::Requeued
    );
    drop(previous);

    for (name, jobs, memory, disk) in [
        ("small-cpu", 2, 12, 32),
        ("small-memory", 4, 8, 32),
        ("small-disk", 4, 12, 24),
        ("unknown-memory", 4, 0, 32),
        ("unknown-disk", 4, 12, 0),
        ("too-many-jobs", 8, 16, 64),
    ] {
        let fitting = fixture.jobs.enqueue_ranked(name, 1, 1.0).await.unwrap();
        let mut worker = connect_legacy(&replica, legacy_hello(name, 1, jobs, memory, disk)).await;
        let assignment = assert_legacy_assignment(&mut worker, fitting, 1).await;
        assert_legacy_unassigned(&fixture, retry, 1).await;
        finish_success(&fixture, &assignment, None).await;
    }

    let mut worker = connect_legacy(&replica, legacy_hello("compatible", 1, 4, 12, 32)).await;
    let assignment = assert_legacy_assignment(&mut worker, retry, 2).await;
    finish_success(&fixture, &assignment, None).await;
    drop((worker, replica));
    fixture.close().await;
}

#[tokio::test]
async fn charged_assignment_requires_a_fresh_ready_after_start() {
    let fixture = fixture(None).await;
    enable_pool(&fixture).await;
    let redis = TestRedis::start().await;
    let cache = redis.redis();
    let replica = fixture
        .start_replica(
            fixture.db().clone(),
            configure(&["memory"]),
            Some(cache.clone()),
        )
        .await;
    for (name, capacity) in [
        ("known", CAPACITY),
        (
            "unknown",
            ResourceVector {
                memory_bytes: 0,
                ..CAPACITY
            },
        ),
    ] {
        let first = fixture
            .jobs
            .enqueue_priced(&format!("{name}-first"), 1)
            .await
            .unwrap();
        let second = fixture
            .jobs
            .enqueue_priced(&format!("{name}-second"), 1)
            .await
            .unwrap();
        let (mut worker, welcome) = replica
            .connect(
                WORKER_BEARER,
                Hello {
                    capacity: Some(capacity),
                    ..worker(name)
                },
            )
            .await;
        // Both jobs would fit the initial snapshot; only one may be assigned.
        ready(&mut worker, Some(CAPACITY)).await;
        let assignment = assigned(&mut worker).await;
        assert_eq!(assignment.job_id, first.get().cast_unsigned());
        assert_eq!(assignment.grant.is_some(), name == "known");
        assert_waiting(&fixture, &mut worker, second, 0).await;
        worker
            .send(Message::Heartbeat(Heartbeat::default()))
            .await
            .unwrap();
        let initial = heartbeat_document(cache, name, |_| true).await;
        assert_eq!(initial["accepting"], true);
        let generation = initial["generation"].as_i64().unwrap();
        let key = format!("{name}:{generation}");
        worker.send(Message::Ready(Ready::default())).await.unwrap();
        timeout(DEADLINE, async {
            loop {
                let hint = cache
                    .get_cache("worker-availability", 1, &key)
                    .await
                    .unwrap()
                    .unwrap();
                let hint: Value = serde_json::from_slice(&hint).unwrap();
                if hint["accepting"] == false {
                    assert_eq!(hint["session"], welcome.session_id);
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("Ready(0) withdraws while an enforced assignment awaits resolution");
        assert_eq!(
            serde_json::from_str::<Value>(&cache.heartbeat(name).await.unwrap().unwrap()).unwrap(),
            initial
        );

        // This snapshot still comes from before the worker saw the first assignment.
        ready(&mut worker, Some(CAPACITY)).await;
        worker.send(heartbeat(&assignment)).await.unwrap();
        let busy = heartbeat_document(cache, name, |document| {
            document["assignments"]
                .as_object()
                .is_some_and(|assignments| !assignments.is_empty())
        })
        .await;
        assert_eq!(busy["accepting"], false);
        assert_waiting(&fixture, &mut worker, second, 0).await;
        started(&mut worker, &assignment).await;
        assert_waiting(&fixture, &mut worker, second, 0).await;

        // Same advertised bytes, now net of the acknowledged assignment.
        ready(&mut worker, Some(CAPACITY)).await;
        let assignment = assigned(&mut worker).await;
        assert_eq!(assignment.job_id, second.get().cast_unsigned());
        assert_eq!(assignment.grant.is_some(), name == "known");
    }
    drop(replica);
    redis.close().await;
    fixture.close().await;
}

async fn heartbeat_document(
    redis: &Redis,
    worker: &str,
    observed: impl Fn(&Value) -> bool,
) -> Value {
    timeout(DEADLINE, async {
        loop {
            if let Some(json) = redis.heartbeat(worker).await.unwrap() {
                let document = serde_json::from_str(&json).unwrap();
                if observed(&document) {
                    return document;
                }
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("observe the expected heartbeat on the ordered stream")
}

#[tokio::test]
async fn charged_assignment_requires_a_fresh_ready_after_reject_and_retries_only_once() {
    let fixture = fixture(None).await;
    enable_pool(&fixture).await;
    let replica = fixture
        .replica_with(fixture.db().clone(), configure(&["memory"]))
        .await;
    let rejected = fixture.jobs.enqueue_priced("rejected", 1).await.unwrap();
    let (mut worker, _) = replica.connect(WORKER_BEARER, worker("rejecting")).await;
    ready(&mut worker, Some(CAPACITY)).await;
    let mut assignment = assigned(&mut worker).await;
    let first_attempt = assignment.attempt;
    let second_attempt = first_attempt + 1;

    let fitting = fixture.jobs.enqueue_priced("fitting", 1).await.unwrap();
    for attempt in [first_attempt, second_attempt] {
        if attempt == second_attempt {
            ready(&mut worker, Some(CAPACITY)).await;
            assignment = assigned(&mut worker).await;
        }
        assert_eq!(assignment.job_id, rejected.get().cast_unsigned());
        assert_eq!(assignment.attempt, attempt);
        assert!(assignment.grant.is_some());

        // Ready sent ahead of the rejection cannot admit the fitting job.
        ready(&mut worker, Some(CAPACITY)).await;
        worker
            .send(Message::RejectJob(RejectJob {
                job_id: assignment.job_id,
                attempt: assignment.attempt,
                lease_id: assignment.lease_id,
                reason: RejectReason::InsufficientResources.into(),
            }))
            .await
            .unwrap();
        assert_waiting(&fixture, &mut worker, rejected, attempt).await;
        assert_eq!(fixture.location(fitting).await.job.attempt.get(), 0);
    }

    ready(&mut worker, Some(CAPACITY)).await;
    let assignment = assigned(&mut worker).await;
    assert_eq!(assignment.job_id, fitting.get().cast_unsigned());
    started(&mut worker, &assignment).await;
    ready(&mut worker, Some(CAPACITY)).await;
    assert_waiting(&fixture, &mut worker, rejected, second_attempt).await;

    drop((worker, replica));
    fixture.close().await;
}

#[tokio::test]
async fn retry_waits_for_known_capacity_and_larger_ready_without_blocking_fitting_jobs() {
    let fixture = fixture(Some(10 * GIB)).await;
    enable_pool(&fixture).await;
    let retry = fixture.jobs.enqueue_priced("large-retry", 1).await.unwrap();
    requeue_with_floor(&fixture, retry).await;
    let replica = fixture
        .replica_with(fixture.db().clone(), configure(&["memory"]))
        .await;
    let hooks = lane_hooks(&replica.gateway);
    for (name, capacity_gib) in [("small", 8), ("unknown", 0)] {
        let (mut worker, _) = replica
            .connect(
                WORKER_BEARER,
                Hello {
                    capacity: Some(ResourceVector {
                        memory_bytes: capacity_gib * GIB,
                        ..CAPACITY
                    }),
                    ..worker(name)
                },
            )
            .await;
        let (_, batches) = hooks.batch_counts();
        ready(&mut worker, Some(CAPACITY)).await;
        timeout(DEADLINE, hooks.wait_for_batches(batches + 1))
            .await
            .unwrap();
        assert_waiting(&fixture, &mut worker, retry, 1).await;
    }

    let smaller = fixture.jobs.enqueue_priced("smaller", 1).await.unwrap();
    let (mut worker, _) = replica.connect(WORKER_BEARER, worker("large")).await;
    ready(
        &mut worker,
        Some(ResourceVector {
            memory_bytes: 8 * GIB,
            ..CAPACITY
        }),
    )
    .await;
    let assignment = assigned(&mut worker).await;
    assert_eq!(assignment.job_id, smaller.get().cast_unsigned());
    started(&mut worker, &assignment).await;
    ready(
        &mut worker,
        Some(ResourceVector {
            memory_bytes: 10 * GIB,
            ..CAPACITY
        }),
    )
    .await;
    let assignment = assigned(&mut worker).await;
    assert_eq!(assignment.job_id, retry.get().cast_unsigned());
    assert_eq!(
        assignment.grant.unwrap().charged.unwrap().memory_bytes,
        10 * GIB,
        "the policy ceiling, not worker capacity, clips the retry floor"
    );
    drop((worker, replica));
    fixture.close().await;
}

async fn fixture(cap_memory: Option<u64>) -> Fixture {
    let fixture = Fixture::start().await;
    fixture
        .jobs
        .set_policy(&ResourcePolicy {
            isolation_policy: Some(IsolationPolicy::Any),
            cap_memory,
            ..ResourcePolicy::default()
        })
        .await
        .unwrap();
    fixture
}

async fn enable_pool(fixture: &Fixture) {
    let (_leader, fence) = fixture.elect_reaper("sizing-fixture").await;
    let mut tx = fixture.db().pool().begin().await.unwrap();
    sizing_pools::reconcile(&mut tx, &fence, &[POOL.to_owned()])
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn suspend_pool(fixture: &Fixture) {
    let id = fixture.jobs.enqueue_priced("oom-attempt", 1).await.unwrap();
    let replica = fixture
        .replica_with(fixture.db().clone(), configure(&["memory"]))
        .await;
    let (mut worker, _) = replica.connect(WORKER_BEARER, worker("oom-worker")).await;
    ready(&mut worker, Some(CAPACITY)).await;
    let assignment = assigned(&mut worker).await;
    assert_eq!(assignment.job_id, id.get().cast_unsigned());
    assert!(assignment.grant.is_some());
    assert_eq!(
        commit_oom(fixture, &assignment, None).await,
        CommitStatus::Accepted
    );
    drop((worker, replica));

    let (_leader, fence) = fixture.elect_reaper("sizing-suspension").await;
    let mut tx = fixture.db().pool().begin().await.unwrap();
    let suspended = sizing_pools::suspend_unhealthy(
        &mut tx,
        &fence,
        &[POOL.to_owned()],
        sizing_pools::SuspensionLimits {
            window_seconds: 60,
            min_oom_attempts: 1,
            oom_percent: 50,
        },
    )
    .await
    .unwrap();
    assert_eq!(suspended.len(), 1);
    tx.commit().await.unwrap();
}

async fn requeue_with_floor(fixture: &Fixture, id: JobId) {
    let replica = fixture.replica(None).await;
    let mut worker = replica.worker("previous-attempt", 1).await;
    let assignment = assign(&mut worker).await;
    assert_eq!(assignment.job_id, id.get().cast_unsigned());
    let retry = retry_with_floor(
        ModelResources {
            memory_bytes: 12 * GIB,
            ..ModelResources::default()
        },
        NonZeroU32::MIN,
    );
    assert_eq!(
        commit_oom(fixture, &assignment, Some(retry)).await,
        CommitStatus::Requeued
    );
}

fn retry_with_floor(floor: ModelResources, jobs_cap: NonZeroU32) -> FailureResolution {
    FailureResolution::Retry {
        state: RetryState {
            resource_retries: 1,
            ..RetryState::default()
        },
        floor,
        jobs_cap,
        reason: "increase resources".into(),
    }
}

async fn commit_oom(
    fixture: &Fixture,
    assignment: &AssignJob,
    resolution: Option<FailureResolution>,
) -> CommitStatus {
    let lease = JobLease::from_wire(assignment.job_id, assignment.attempt, assignment.lease_id)
        .expect("valid lease");
    let mut tx = fixture.db().pool().begin().await.unwrap();
    let outcome = PgBuildJobs
        .commit_result_with_telemetry(
            &mut tx,
            lease,
            &BuildOutcome::Failed,
            &[],
            Some(ResourceTelemetry {
                failure_class: Some(FailureClass::MemoryStrong),
                oom_kills: Some(1),
                ..ResourceTelemetry::default()
            }),
            resolution,
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    outcome
}

fn configure(dimensions: &[&str]) -> DispatcherSettings {
    configure_mode(SizingMode::Enforce, dimensions)
}

fn configure_mode(mode: SizingMode, dimensions: &[&str]) -> DispatcherSettings {
    let mut settings = settings();
    settings.sizing.pools.insert(
        POOL.into(),
        serde_json::from_value(serde_json::json!({
            "mode": mode,
            "enforce": dimensions,
        }))
        .unwrap(),
    );
    settings
}

fn legacy_hello(id: &str, slots: u32, jobs: u32, memory_gib: u64, disk_gib: u64) -> Hello {
    let mut hello = hello(id, slots);
    let hardware = hello.hardware.as_mut().unwrap();
    hardware.processors = jobs;
    hardware.jobs = jobs;
    hardware.memory = memory_gib * GIB;
    hardware.disk = disk_gib * GIB;
    hello
}

async fn connect_legacy(replica: &Replica, hello: Hello) -> FakeWorker {
    let (worker, welcome) = replica.connect(WORKER_BEARER, hello).await;
    assert_eq!(welcome.protocol_revision, 1);
    worker
}

async fn assert_legacy_assignment(worker: &mut FakeWorker, job: JobId, attempt: u32) -> AssignJob {
    let assignment = assign(worker).await;
    assert_eq!(assignment.job_id, job.get().cast_unsigned());
    assert_eq!(assignment.attempt, attempt);
    assert!(assignment.grant.is_none(), "rev1 has no wire grant");
    assignment
}

async fn assert_legacy_unassigned(fixture: &Fixture, job: JobId, attempt: u32) {
    let mut conn = fixture.db().pool().acquire().await.unwrap();
    let input = PgBuildJobs
        .dispatch_inputs(&mut conn, job)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(input.state, BuildJobState::Scheduled, "job {job:?}");
    assert_eq!(input.job.attempt.get(), attempt, "job {job:?}");
    assert!(input.lease_id.is_none(), "job {job:?} has a worker lease");
    assert!(
        !PgBuildJobs
            .active_jobs(&mut conn)
            .await
            .unwrap()
            .iter()
            .any(|active| active.job.id == job),
        "job {job:?} has an active worker"
    );
}

async fn train_profiles(fixture: &Fixture, samples: &[(&str, u32, u64, u64)]) {
    let replica = fixture.replica(None).await;
    for &(package, jobs, memory_bytes, disk_gib) in samples {
        let job = fixture.jobs.enqueue_priced(package, jobs).await.unwrap();
        let (mut worker, _) = replica.connect(WORKER_BEARER, worker("training")).await;
        let assignment = assign(&mut worker).await;
        assert_eq!(assignment.job_id, job.get().cast_unsigned());
        finish_success(
            fixture,
            &assignment,
            Some(ResourceTelemetry {
                working_set_peak: Some(memory_bytes),
                disk_peak: Some(disk_gib * GIB),
                ..ResourceTelemetry::default()
            }),
        )
        .await;
    }
    fold_profiles(fixture, samples.len() as u64).await;
}

async fn fold_profiles(fixture: &Fixture, expected: u64) {
    let (_leader, fence) = fixture.elect_reaper("legacy-profiles").await;
    let mut tx = fixture.db().pool().begin().await.unwrap();
    assert_eq!(
        profiles::fold_pending(&mut tx, &fence, 8, obsr_sizing::fit)
            .await
            .unwrap(),
        expected
    );
    tx.commit().await.unwrap();
}

async fn finish_success(
    fixture: &Fixture,
    assignment: &AssignJob,
    telemetry: Option<ResourceTelemetry>,
) {
    let lease = JobLease::from_wire(assignment.job_id, assignment.attempt, assignment.lease_id)
        .expect("valid lease");
    let mut tx = fixture.db().pool().begin().await.unwrap();
    assert_eq!(
        PgBuildJobs
            .commit_result_with_telemetry(
                &mut tx,
                lease,
                &BuildOutcome::Succeeded,
                &[],
                telemetry,
                None,
            )
            .await
            .unwrap(),
        CommitStatus::Accepted
    );
    tx.commit().await.unwrap();
}

fn worker(id: &str) -> Hello {
    let mut worker = hello(id, 2);
    worker.protocol_revision = 2;
    worker.sandbox = "podman".into();
    worker.execution_class = ExecutionClass::Container.into();
    worker.capacity = Some(CAPACITY);
    let hardware = worker.hardware.as_mut().unwrap();
    hardware.jobs = 8;
    hardware.processors = 16;
    hardware.memory = 48 * GIB;
    hardware.disk = 96 * GIB;
    worker
}

async fn ready(worker: &mut FakeWorker, free: Option<ResourceVector>) {
    worker
        .send(Message::Ready(Ready {
            free_slots: 2,
            free,
        }))
        .await
        .unwrap();
}

async fn started(worker: &mut FakeWorker, assignment: &AssignJob) {
    worker
        .send(Message::JobStarted(JobStarted {
            job_id: assignment.job_id,
            attempt: assignment.attempt,
            slot: 0,
        }))
        .await
        .unwrap();
}

async fn assert_waiting(fixture: &Fixture, worker: &mut FakeWorker, job: JobId, attempt: u32) {
    assert!(
        timeout(Duration::from_millis(40), worker.recv())
            .await
            .is_err()
    );
    let location = fixture.location(job).await;
    assert_eq!(location.state, BuildJobState::Scheduled);
    assert_eq!(location.job.attempt.get(), attempt);
}

async fn record(fixture: &Fixture, assignment: &AssignJob) -> GrantRecord {
    let lease = JobLease::from_wire(assignment.job_id, assignment.attempt, assignment.lease_id)
        .expect("valid lease");
    let mut conn = fixture.db().pool().acquire().await.unwrap();
    PgBuildJobs
        .resource_grant(&mut conn, lease.job)
        .await
        .unwrap()
        .unwrap()
}

async fn assert_shadow(fixture: &Fixture, name: &str, dimensions: &[&str]) {
    let job = fixture.jobs.enqueue_priced(name, 1).await.unwrap();
    let replica = fixture
        .replica_with(fixture.db().clone(), configure(dimensions))
        .await;
    let (mut worker, welcome) = replica.connect(WORKER_BEARER, worker(name)).await;
    assert_eq!(welcome.protocol_revision, 2);
    ready(&mut worker, None).await;
    let assignment = assigned(&mut worker).await;
    assert_eq!(assignment.job_id, job.get().cast_unsigned());
    assert!(assignment.grant.is_none());
    assert_eq!(record(fixture, &assignment).await.mode, SizingMode::Shadow);
}
