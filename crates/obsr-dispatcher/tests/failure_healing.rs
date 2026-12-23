#![cfg(feature = "testing")]

mod common;

use std::time::Duration;

use common::{DEADLINE, Fixture, Replica, assigned, failed_result, heartbeat, reply, resume};
use obsr_config::components::DispatcherSettings;
use obsr_db::build::jobs::{BuildJobState, CancelMode, JobLease, PgBuildJobs};
use obsr_db::build::{profiles, sizing_pools, telemetry};
use obsr_db::testing::{TestRedis, expire_build_job_lease};
use obsr_dispatcher::liveness::{Heartbeat, Liveness, RedisLiveness};
use obsr_dispatcher::reaper;
use obsr_dispatcher::testing::{FakeWorker, WORKER_BEARER, hello, rpc_request, settings};
use obsr_model::types::{BuildOutcome, FailureClass, IsolationPolicy, JobId, ResourcePolicy};
use obsr_proto::worker::v1::{
    AssignJob, CommitResultStatus, ExecutionClass, JobFinished, JobOutcome, JobStarted, LogSignal,
    Ready, ResourceTelemetry, ResourceVector, session_request::Message, session_response,
};
use serde_json::json;
use tokio::time::{sleep, timeout};
use tonic::Code;

const GIB: u64 = 1 << 30;
const FREE: ResourceVector = ResourceVector {
    cpu_millis: 16_000,
    memory_bytes: 64 * GIB,
    disk_bytes: 128 * GIB,
};

fn config(dimensions: &[&str]) -> DispatcherSettings {
    let mut config = settings();
    config.sizing.pools.insert(
        "fixture".into(),
        serde_json::from_value(json!({"mode": "enforce", "enforce": dimensions}))
            .expect("valid rollout config"),
    );
    config
}

async fn setup(policy: ResourcePolicy, dimensions: &[&str]) -> anyhow::Result<(Fixture, Replica)> {
    let fixture = Fixture::start().await;
    fixture
        .jobs
        .set_policy(&ResourcePolicy {
            isolation_policy: Some(IsolationPolicy::Any),
            ..policy
        })
        .await?;
    {
        let (_leader, epoch) = fixture.elect_reaper("enforce").await;
        let mut tx = fixture.db().pool().begin().await?;
        sizing_pools::reconcile(&mut tx, &epoch, &["fixture".into()]).await?;
        tx.commit().await?;
    }
    let replica = fixture
        .replica_with(fixture.db().clone(), config(dimensions))
        .await;
    Ok((fixture, replica))
}

fn profile(class: ExecutionClass) -> obsr_proto::worker::v1::Hello {
    let mut worker = hello("healing", 1);
    worker.protocol_revision = 2;
    worker.execution_class = class.into();
    worker.sandbox = if class == ExecutionClass::Kvm {
        "kvm"
    } else {
        "podman"
    }
    .into();
    if let Some(hardware) = &mut worker.hardware {
        hardware.jobs = 4;
    }
    worker.capacity = Some(FREE);
    worker
}

async fn connect(replica: &Replica, class: ExecutionClass) -> FakeWorker {
    replica.connect(WORKER_BEARER, profile(class)).await.0
}

async fn next(
    fixture: &Fixture,
    worker: &mut FakeWorker,
    expected: JobId,
) -> anyhow::Result<AssignJob> {
    next_with_capacity(fixture, worker, expected, FREE).await
}

async fn next_with_capacity(
    fixture: &Fixture,
    worker: &mut FakeWorker,
    expected: JobId,
    capacity: ResourceVector,
) -> anyhow::Result<AssignJob> {
    worker
        .send(Message::Ready(Ready {
            free_slots: 1,
            free: Some(capacity),
        }))
        .await?;
    let assignment = assigned(worker).await;
    assert_eq!(assignment.job_id, u64::try_from(expected.get())?);
    worker
        .send(Message::JobStarted(JobStarted {
            job_id: assignment.job_id,
            attempt: assignment.attempt,
            slot: 0,
        }))
        .await?;
    timeout(DEADLINE, async {
        while fixture.location(expected).await.state != BuildJobState::Building {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    Ok(assignment)
}

async fn submit(
    replica: &Replica,
    assignment: &AssignJob,
    outcome: JobOutcome,
    sample: Option<ResourceTelemetry>,
) -> Result<i32, tonic::Status> {
    let mut request = failed_result(assignment);
    request.outcome = outcome.into();
    request.telemetry = sample;
    let request = rpc_request(request, WORKER_BEARER, Some(&assignment.capability_token))
        .expect("valid test capability");
    timeout(DEADLINE, replica.rpc().commit_result(request))
        .await
        .expect("commit RPC responded in time")
        .map(|response| response.into_inner().status)
}

async fn finished(
    worker: &FakeWorker,
    assignment: &AssignJob,
    outcome: JobOutcome,
) -> anyhow::Result<()> {
    worker
        .send(Message::JobFinished(JobFinished {
            job_id: assignment.job_id,
            attempt: assignment.attempt,
            outcome: outcome.into(),
            committed: true,
        }))
        .await?;
    Ok(())
}

fn usage(assignment: &AssignJob) -> ResourceVector {
    assignment
        .grant
        .as_ref()
        .expect("enforced grant")
        .charged
        .expect("charged resources")
}

async fn history(fixture: &Fixture, package: &str) -> anyhow::Result<Vec<telemetry::TelemetryRow>> {
    let mut conn = fixture.db().pool().acquire().await?;
    Ok(telemetry::package_history(&mut conn, &fixture.jobs.target, &package.parse()?, 16).await?)
}

fn oom() -> ResourceTelemetry {
    ResourceTelemetry {
        oom_kills: Some(1),
        ..ResourceTelemetry::default()
    }
}

fn log(signal: LogSignal) -> ResourceTelemetry {
    ResourceTelemetry {
        log_signals: vec![signal.into()],
        ..ResourceTelemetry::default()
    }
}

#[tokio::test]
async fn memory_and_disk_retries_apply_the_floor_before_folding() -> anyhow::Result<()> {
    let (fixture, bootstrap) =
        setup(ResourcePolicy::default(), &["memory", "disk", "jobs"]).await?;
    drop(bootstrap);
    let redis = TestRedis::start().await;
    let liveness = RedisLiveness::new(Some(redis.redis().clone()));
    let replica = fixture
        .start_replica(
            fixture.db().clone(),
            config(&["memory", "disk", "jobs"]),
            Some(redis.redis().clone()),
        )
        .await;
    let mut worker = connect(&replica, ExecutionClass::Container).await;
    for (package, failure, memory, strong) in [
        ("oom-strong", oom(), true, true),
        ("oom-weak", log(LogSignal::KernelOom), true, false),
        (
            "disk-strong",
            ResourceTelemetry {
                disk_evictions: Some(1),
                ..ResourceTelemetry::default()
            },
            false,
            true,
        ),
        ("disk-weak", log(LogSignal::NoSpace), false, false),
    ] {
        let id = fixture.enqueue(package).await;
        let first = next(&fixture, &mut worker, id).await?;
        let lease = JobLease::from_wire(first.job_id, first.attempt, first.lease_id)?;
        worker.send(heartbeat(&first)).await?;
        timeout(DEADLINE, async {
            while !matches!(
                liveness.heartbeat("healing").await,
                Heartbeat::Present(document) if document.last_seen(lease).is_some()
            ) {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await?;
        let (a, b) = tokio::join!(
            submit(&replica, &first, JobOutcome::Failed, Some(failure.clone())),
            submit(&replica, &first, JobOutcome::Failed, Some(failure)),
        );
        let mut statuses = [a?, b?];
        statuses.sort_unstable();
        let mut once = [
            CommitResultStatus::Accepted as i32,
            CommitResultStatus::AlreadyCommitted as i32,
        ];
        once.sort_unstable();
        assert_eq!(statuses, once);
        assert_eq!(
            fixture.location(id).await.state,
            BuildJobState::Scheduled,
            "{package}"
        );
        finished(&worker, &first, JobOutcome::Failed).await?;
        let second = next(&fixture, &mut worker, id).await?;
        assert_eq!(second.attempt, first.attempt + 1);
        assert_ne!(first.lease_id, second.lease_id);
        let charged = usage(&first);
        let upgraded = usage(&second);
        if memory {
            assert!(
                upgraded.memory_bytes
                    >= if strong {
                        charged.memory_bytes * 3 / 2
                    } else {
                        charged.memory_bytes * 2
                    }
            );
        } else {
            assert!(upgraded.disk_bytes >= charged.disk_bytes * 2);
        }
        let lease = JobLease::from_wire(second.job_id, second.attempt, second.lease_id)?;
        let context = {
            let mut conn = fixture.db().pool().acquire().await?;
            PgBuildJobs
                .retry_context(&mut conn, lease.job)
                .await?
                .expect("active retry context")
        };
        assert!(context.badhosts.is_empty());
        assert_eq!(context.state.resource_retries, 1);
        assert_eq!(context.state.weak_used, !strong);
        assert_eq!(
            submit(&replica, &first, JobOutcome::Failed, None)
                .await
                .expect_err("old attempt was fenced")
                .code(),
            Code::FailedPrecondition
        );
        assert_eq!(
            submit(
                &replica,
                &second,
                JobOutcome::Succeeded,
                Some(ResourceTelemetry::default())
            )
            .await?,
            CommitResultStatus::Accepted as i32
        );
        finished(&worker, &second, JobOutcome::Succeeded).await?;
        let observations = history(&fixture, package).await?;
        assert_eq!(observations.len(), 2);
        assert_eq!(observations[0].outcome, BuildOutcome::Succeeded);
        assert!(observations[1].decision.as_ref().is_some_and(|decision| {
            decision.reasons.iter().any(|reason| {
                reason.contains("retry with up to")
                    && reason.contains("at least")
                    && reason.contains("bytes of memory")
                    && reason.contains("bytes of disk")
            })
        }));
    }
    drop((worker, replica));
    redis.close().await;
    fixture.close().await;
    Ok(())
}

async fn sized_worker(
    replica: &Replica,
    liveness: &RedisLiveness,
    id: &str,
    memory_gib: u64,
    static_disk_gib: u64,
) -> anyhow::Result<(FakeWorker, ResourceVector)> {
    let capacity = ResourceVector {
        memory_bytes: memory_gib * GIB,
        ..FREE
    };
    let mut profile = profile(ExecutionClass::Container);
    profile.worker_id = id.into();
    profile.capacity = Some(capacity);
    profile.hardware.as_mut().expect("fixture hardware").disk = static_disk_gib * GIB;
    let (worker, _) = replica.connect(WORKER_BEARER, profile).await;
    worker.send(Message::Heartbeat(Default::default())).await?;
    timeout(DEADLINE, async {
        while !matches!(liveness.heartbeat(id).await, Heartbeat::Present(_)) {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    Ok((worker, capacity))
}

#[tokio::test]
async fn memory_retry_does_not_require_the_original_workers_static_disk() -> anyhow::Result<()> {
    let dimensions = &["memory"];
    let (fixture, bootstrap) = setup(ResourcePolicy::default(), dimensions).await?;
    drop(bootstrap);
    let redis = TestRedis::start().await;
    let liveness = RedisLiveness::new(Some(redis.redis().clone()));
    let replica = fixture
        .start_replica(
            fixture.db().clone(),
            config(dimensions),
            Some(redis.redis().clone()),
        )
        .await;
    let (mut first, first_capacity) = sized_worker(&replica, &liveness, "first", 10, 96).await?;
    let (mut larger, larger_capacity) = sized_worker(&replica, &liveness, "larger", 64, 48).await?;
    let id = fixture.enqueue("memory-with-static-disk").await;
    let attempt = next_with_capacity(&fixture, &mut first, id, first_capacity).await?;
    assert_eq!(usage(&attempt).disk_bytes, 96 * GIB);
    assert_eq!(
        submit(&replica, &attempt, JobOutcome::Failed, Some(oom())).await?,
        CommitResultStatus::Accepted as i32
    );
    assert_eq!(fixture.location(id).await.state, BuildJobState::Scheduled);
    let retried = next_with_capacity(&fixture, &mut larger, id, larger_capacity).await?;
    assert_eq!(retried.attempt, attempt.attempt + 1);
    assert_eq!(usage(&retried).memory_bytes, 12 * GIB);
    assert_eq!(usage(&retried).disk_bytes, 48 * GIB);
    drop((first, larger, replica));
    redis.close().await;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn memory_ceiling_retry_keeps_the_larger_quota_at_equal_parallelism() -> anyhow::Result<()> {
    let dimensions = &["memory", "jobs"];
    let (fixture, bootstrap) = setup(ResourcePolicy::default(), dimensions).await?;
    drop(bootstrap);
    let redis = TestRedis::start().await;
    let liveness = RedisLiveness::new(Some(redis.redis().clone()));
    let replica = fixture
        .start_replica(
            fixture.db().clone(),
            config(dimensions),
            Some(redis.redis().clone()),
        )
        .await;
    // PostgreSQL lists workers by ID, so the small worker is considered first.
    let (small, small_capacity) = sized_worker(&replica, &liveness, "a-small", 4, 48).await?;
    let (mut large, large_capacity) = sized_worker(&replica, &liveness, "z-large", 8, 48).await?;
    let id = fixture.enqueue("keep-memory").await;
    let attempt = next_with_capacity(&fixture, &mut large, id, large_capacity).await?;
    assert_eq!(usage(&attempt).memory_bytes, 8 * GIB);
    assert_eq!(attempt.grant.as_ref().expect("enforced grant").jobs, 4);
    submit(&replica, &attempt, JobOutcome::Failed, Some(oom())).await?;
    assert_eq!(fixture.location(id).await.state, BuildJobState::Scheduled);
    let rows = history(&fixture, "keep-memory").await?;
    assert!(
        rows[0]
            .decision
            .as_ref()
            .expect("retry decision")
            .reasons
            .iter()
            .any(|reason| reason.contains("at least 8589934592 bytes of memory"))
    );
    small
        .send(Message::Ready(Ready {
            free_slots: 1,
            free: Some(small_capacity),
        }))
        .await?;
    finished(&large, &attempt, JobOutcome::Failed).await?;
    let retried = next_with_capacity(&fixture, &mut large, id, large_capacity).await?;
    assert_eq!(retried.grant.as_ref().expect("enforced retry").jobs, 2);
    assert_eq!(usage(&retried).memory_bytes, 8 * GIB);
    drop((small, large, replica));
    redis.close().await;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn ordinary_failures_and_exhausted_evidence_budgets_stay_failed() -> anyhow::Result<()> {
    let (fixture, replica) = setup(ResourcePolicy::default(), &["memory", "disk", "jobs"]).await?;
    for (package, class, sample, requeues) in [
        ("no-telemetry", ExecutionClass::Container, None, 0),
        (
            "compiler-error",
            ExecutionClass::Container,
            Some(ResourceTelemetry::default()),
            0,
        ),
        (
            "weak-budget",
            ExecutionClass::Kvm,
            Some(ResourceTelemetry {
                oom_kills: Some(1),
                ..log(LogSignal::KernelOom)
            }),
            1,
        ),
        ("strong-budget", ExecutionClass::Container, Some(oom()), 3),
    ] {
        let mut worker = connect(&replica, class).await;
        let id = fixture.enqueue(package).await;
        for attempt in 0..=requeues {
            let assignment = next(&fixture, &mut worker, id).await?;
            assert_eq!(
                submit(&replica, &assignment, JobOutcome::Failed, sample.clone()).await?,
                CommitResultStatus::Accepted as i32
            );
            let expected = if attempt == requeues {
                BuildJobState::Finished
            } else {
                BuildJobState::Scheduled
            };
            assert_eq!(
                fixture.location(id).await.state,
                expected,
                "{package} attempt {attempt}"
            );
            finished(&worker, &assignment, JobOutcome::Failed).await?;
        }
        if class == ExecutionClass::Kvm {
            let rows = history(&fixture, package).await?;
            assert_eq!(rows.len(), 2);
            assert_eq!(
                rows[0].observations.failure_class,
                Some(FailureClass::MemoryWeak)
            );
        }
    }
    drop(replica);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn memory_ceiling_reduces_jobs_until_the_final_failure_explains_the_limit()
-> anyhow::Result<()> {
    let (fixture, replica) = setup(
        ResourcePolicy {
            cap_memory: Some(8 * GIB),
            ..ResourcePolicy::default()
        },
        &["memory", "jobs"],
    )
    .await?;
    let mut worker = connect(&replica, ExecutionClass::Container).await;
    let id = fixture.enqueue("ceiling").await;
    for jobs in [4, 2, 1] {
        let assignment = next(&fixture, &mut worker, id).await?;
        assert_eq!(assignment.grant.as_ref().expect("enforced").jobs, jobs);
        assert_eq!(usage(&assignment).memory_bytes, 8 * GIB);
        submit(&replica, &assignment, JobOutcome::Failed, Some(oom())).await?;
        finished(&worker, &assignment, JobOutcome::Failed).await?;
    }
    assert_eq!(fixture.location(id).await.state, BuildJobState::Finished);
    let rows = history(&fixture, "ceiling").await?;
    assert!(
        rows[0]
            .decision
            .as_ref()
            .expect("final decision")
            .reasons
            .iter()
            .any(|reason| reason
                == "insufficient memory: needs more than 8589934592 bytes, limit 8589934592 bytes")
    );
    drop((worker, replica));
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn cancelled_superseded_and_expired_leases_cannot_requeue_a_failure() -> anyhow::Result<()> {
    let (fixture, replica) = setup(ResourcePolicy::default(), &["memory"]).await?;
    let mut worker = connect(&replica, ExecutionClass::Container).await;
    let cancelled = fixture.enqueue("cancelled").await;
    let assignment = next(&fixture, &mut worker, cancelled).await?;
    fixture.cancel(&assignment, CancelMode::Kill).await;
    assert_eq!(
        submit(&replica, &assignment, JobOutcome::Failed, Some(oom())).await?,
        CommitResultStatus::Accepted as i32
    );
    assert_eq!(
        fixture.location(cancelled).await.state,
        BuildJobState::Finished
    );
    // Use a new stream; the old session has a pending Cancel control message.
    drop(worker);
    let mut worker = connect(&replica, ExecutionClass::Container).await;
    let expired = fixture.enqueue("expired").await;
    let assignment = next(&fixture, &mut worker, expired).await?;
    let mut takeover = profile(ExecutionClass::Container);
    takeover.resume.push(resume(&assignment));
    let (mut successor, _) = replica.connect(WORKER_BEARER, takeover).await;
    let session_response::Message::LeaseRenewed(renewal) = reply(&mut successor).await else {
        panic!("new session must take over the attempt");
    };
    assert_ne!(renewal.lease_id, assignment.lease_id);
    assert_eq!(
        submit(&replica, &assignment, JobOutcome::Failed, Some(oom()))
            .await
            .expect_err("superseded lease was fenced")
            .code(),
        Code::FailedPrecondition
    );
    let assignment = AssignJob {
        lease_id: renewal.lease_id,
        capability_token: renewal.capability_token,
        ..assignment
    };
    assert!(expire_build_job_lease(fixture.db().pool(), expired).await?);
    assert_eq!(
        submit(&replica, &assignment, JobOutcome::Failed, Some(oom()))
            .await
            .expect_err("expired lease was fenced")
            .code(),
        Code::FailedPrecondition
    );
    assert_eq!(
        fixture.location(expired).await.state,
        BuildJobState::Building
    );
    assert!(history(&fixture, "expired").await?.is_empty());
    drop((worker, successor, replica));
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn two_parallelism_failures_followed_by_lower_successes_produce_a_race_cap()
-> anyhow::Result<()> {
    let (fixture, replica) = setup(ResourcePolicy::default(), &["jobs"]).await?;
    let mut worker = connect(&replica, ExecutionClass::Container).await;
    let name = "racy";
    for _ in 0..2 {
        let id = fixture.enqueue(name).await;
        let high = next(&fixture, &mut worker, id).await?;
        assert_eq!(high.grant.as_ref().expect("enforced").jobs, 4);
        submit(
            &replica,
            &high,
            JobOutcome::Failed,
            Some(log(LogSignal::ParallelRace)),
        )
        .await?;
        finished(&worker, &high, JobOutcome::Failed).await?;
        let low = next(&fixture, &mut worker, id).await?;
        assert_eq!(low.grant.as_ref().expect("enforced").jobs, 2);
        submit(
            &replica,
            &low,
            JobOutcome::Succeeded,
            Some(ResourceTelemetry::default()),
        )
        .await?;
        finished(&worker, &low, JobOutcome::Succeeded).await?;
    }
    let (leader, epoch) = fixture.elect_reaper("fold-races").await;
    let mut tx = fixture.db().pool().begin().await?;
    profiles::fold_pending(&mut tx, &epoch, 16, obsr_sizing::fit).await?;
    tx.commit().await?;
    let target = &fixture.jobs.target;
    let mut conn = fixture.db().pool().acquire().await?;
    let folded = profiles::load_batch(
        &mut conn,
        &target.arch,
        &[(target.repository_id, &name.parse()?)],
    )
    .await?;
    assert_eq!(
        folded[0].as_ref().expect("folded profile").race_cap,
        Some(2)
    );
    drop((conn, leader, worker, replica));
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn health_pass_suspends_memory_enforcement_and_other_replicas_use_shadow()
-> anyhow::Result<()> {
    let (fixture, replica) = setup(ResourcePolicy::default(), &["memory"]).await?;
    let mut worker = connect(&replica, ExecutionClass::Container).await;
    let id = fixture.enqueue("oom").await;
    let assignment = next(&fixture, &mut worker, id).await?;
    submit(&replica, &assignment, JobOutcome::Failed, Some(oom())).await?;
    let mut settings = config(&["memory"]);
    settings
        .sizing
        .params
        .insert("suspension_min_oom_attempts".into(), json!(1));
    let leader = fixture.replica_with(fixture.db().clone(), settings).await;
    let task = tokio::spawn(reaper::run(leader.gateway.clone()));
    let suspended = timeout(DEADLINE, async {
        loop {
            let mut conn = fixture.db().pool().acquire().await?;
            if sizing_pools::load(&mut conn)
                .await?
                .iter()
                .any(|state| state.suspended_at.is_some())
            {
                return Ok::<_, anyhow::Error>(());
            }
            drop(conn);
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    task.abort();
    let _ = task.await;
    suspended??;
    let other = fixture
        .replica_with(fixture.db().clone(), config(&["memory"]))
        .await;
    drop(worker);
    let mut worker = connect(&other, ExecutionClass::Container).await;
    let assignment = next(&fixture, &mut worker, id).await?;
    assert!(
        assignment.grant.is_none(),
        "a new replica reads the shared suspension"
    );
    assert_eq!(assignment.attempt, 2);
    drop((worker, other, leader, replica));
    fixture.close().await;
    Ok(())
}
