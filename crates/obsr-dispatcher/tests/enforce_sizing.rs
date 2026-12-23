#![cfg(feature = "testing")]
#![allow(clippy::unwrap_used, reason = "assert fixture operations succeed")]

mod common;

use std::{num::NonZeroU32, time::Duration};

use obsr_config::components::DispatcherSettings;
use obsr_db::build::jobs::{BuildJobState, CommitStatus, JobLease, PgBuildJobs};
use obsr_db::build::sizing_pools;
use obsr_dispatcher::testing::{FakeWorker, WORKER_BEARER, hello, lane_hooks, settings};
use obsr_model::types::{
    BuildOutcome, FailureClass, FailureResolution, GrantRecord, IsolationPolicy, JobId,
    ResourcePolicy, ResourceTelemetry, ResourceVector as ModelResources, RetryState, SizingMode,
};
use obsr_proto::worker::v1::{
    AssignJob, ExecutionClass, Hello, JobStarted, Ready, RejectJob, RejectReason, ResourceVector,
    session_request::Message,
};
use tokio::time::timeout;

use common::{DEADLINE, Fixture, assign, assigned};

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
async fn legacy_workers_empty_rollouts_and_suspended_or_unreconciled_pools_use_slots() {
    let fixture = fixture(None).await;
    assert_shadow(&fixture, "unreconciled", 2, &["memory"]).await;

    enable_pool(&fixture).await;
    assert_shadow(&fixture, "legacy", 1, &["memory"]).await;
    assert_shadow(&fixture, "empty-rollout", 2, &[]).await;
    suspend_pool(&fixture).await;
    assert_shadow(&fixture, "suspended", 2, &["memory"]).await;
    fixture.close().await;
}

#[tokio::test]
async fn charged_assignment_requires_a_fresh_ready_after_start() {
    let fixture = fixture(None).await;
    enable_pool(&fixture).await;
    let replica = fixture
        .replica_with(fixture.db().clone(), configure(&["memory"]))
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
        let (mut worker, _) = replica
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

        // This snapshot still comes from before the worker saw the first assignment.
        ready(&mut worker, Some(CAPACITY)).await;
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
    fixture.close().await;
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
    let retry = FailureResolution::Retry {
        state: RetryState {
            resource_retries: 1,
            ..RetryState::default()
        },
        floor: ModelResources {
            memory_bytes: 12 * GIB,
            ..ModelResources::default()
        },
        jobs_cap: NonZeroU32::MIN,
        reason: "increase memory".into(),
    };
    assert_eq!(
        commit_oom(fixture, &assignment, Some(retry)).await,
        CommitStatus::Requeued
    );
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
    let mut settings = settings();
    settings.sizing.pools.insert(
        POOL.into(),
        serde_json::from_value(serde_json::json!({
            "mode": "enforce",
            "enforce": dimensions,
        }))
        .unwrap(),
    );
    settings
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

async fn assert_shadow(fixture: &Fixture, name: &str, revision: u32, dimensions: &[&str]) {
    let job = fixture.jobs.enqueue_priced(name, 1).await.unwrap();
    let replica = fixture
        .replica_with(fixture.db().clone(), configure(dimensions))
        .await;
    let (mut worker, welcome) = replica
        .connect(
            WORKER_BEARER,
            Hello {
                protocol_revision: revision,
                ..worker(name)
            },
        )
        .await;
    assert_eq!(welcome.protocol_revision, revision);
    ready(&mut worker, None).await;
    let assignment = assigned(&mut worker).await;
    assert_eq!(assignment.job_id, job.get().cast_unsigned());
    assert!(assignment.grant.is_none());
    assert_eq!(record(fixture, &assignment).await.mode, SizingMode::Shadow);
}
