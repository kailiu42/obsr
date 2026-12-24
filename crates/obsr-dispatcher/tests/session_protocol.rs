#![cfg(feature = "testing")]

mod common;

use common::{
    DEADLINE, Fixture, Replica, assign, assigned, commit, failed_result, heartbeat, reply, resume,
};
use obsr_db::build::jobs::BuildJobState;
use obsr_db::build::{profiles, telemetry};
use obsr_db::testing::expire_build_job_lease;
use obsr_dispatcher::Clock as _;
use obsr_dispatcher::capability::test_keys;
use obsr_dispatcher::testing::{
    FakeWorker, WORKER_BEARER, hello, lane_hooks, rpc_request, settings,
};
use obsr_model::types::{IsolationPolicy, ResourcePolicy};
use obsr_proto::worker::v1::session_request::Message as Request;
use obsr_proto::worker::v1::session_response::Message as Reply;
use obsr_proto::worker::v1::{
    AssignJob, CommitResultStatus, ExecutionClass, Hardware, JobOutcome, JobStarted, Ready,
    RejectJob, RejectReason, ResourceTelemetry, ResourceVector,
};
use obsr_proto::{PROJECT_BOOT_PROTOCOL_REVISION, RESOURCE_PROTOCOL_REVISION};
use tokio::time::timeout;
use tonic::Code;

fn rejection(job: &AssignJob, reason: RejectReason) -> RejectJob {
    RejectJob {
        job_id: job.job_id,
        attempt: job.attempt,
        lease_id: job.lease_id,
        reason: reason.into(),
    }
}

async fn reject(worker: &FakeWorker, message: RejectJob) {
    worker
        .send(Request::RejectJob(message))
        .await
        .expect("send RejectJob");
}

async fn ready(worker: &FakeWorker, free_slots: u32) {
    worker
        .send(Request::Ready(Ready {
            free_slots,
            free: None,
        }))
        .await
        .expect("send Ready");
}

async fn kvm_v2(replica: &Replica, id: &str, slots: u32) -> FakeWorker {
    let mut hello = hello(id, slots);
    hello.protocol_revision = RESOURCE_PROTOCOL_REVISION;
    hello.execution_class = ExecutionClass::Kvm.into();
    let (worker, welcome) = replica.connect(WORKER_BEARER, hello).await;
    assert_eq!(welcome.protocol_revision, RESOURCE_PROTOCOL_REVISION);
    worker
}

async fn start(worker: &FakeWorker, job: &AssignJob) {
    worker
        .send(Request::JobStarted(JobStarted {
            job_id: job.job_id,
            attempt: job.attempt,
            slot: 0,
        }))
        .await
        .expect("send JobStarted");
}

// A heartbeat renewal acknowledges all preceding reports on the worker stream.
async fn renew(fixture: &Fixture, worker: &mut FakeWorker, job: &AssignJob) {
    fixture.advance_to_renewal(job);
    worker
        .send(heartbeat(job))
        .await
        .expect("send renewal heartbeat");
    let Reply::LeaseRenewed(lease) = reply(worker).await else {
        panic!("expected the existing assignment to renew");
    };
    assert_eq!((lease.job_id, lease.lease_id), (job.job_id, job.lease_id));
}

#[tokio::test]
async fn revision_one_uses_legacy_kvm_and_cannot_reject_jobs() -> anyhow::Result<()> {
    const PACKAGE: &str = "legacy";
    const GIB: u64 = 1 << 30;

    let fixture = Fixture::start().await;
    let mut config = settings();
    config.sizing.pools.insert(
        "fixture".into(),
        serde_json::from_value(serde_json::json!({"mode": "shadow"}))?,
    );
    let replica = fixture.replica_with(fixture.db().clone(), config).await;
    let mut legacy = hello("legacy-kvm", 1);
    legacy.hardware = Some(Hardware {
        processors: 4,
        jobs: 4,
        memory: 16 * GIB,
        disk: 64 * GIB,
        ..Hardware::default()
    });

    // A modern commit for the same package proves this fixture can archive
    // telemetry and supplies the profile that the legacy build must not change.
    let observed_id = fixture.jobs.enqueue_priced(PACKAGE, 2).await?;
    let mut modern = legacy.clone();
    modern.worker_id = "modern-kvm".into();
    modern.protocol_revision = RESOURCE_PROTOCOL_REVISION;
    modern.execution_class = ExecutionClass::Kvm.into();
    modern.capacity = Some(ResourceVector {
        cpu_millis: 4_000,
        memory_bytes: 16 * GIB,
        disk_bytes: 64 * GIB,
    });
    let (mut modern, welcome) = replica.connect(WORKER_BEARER, modern).await;
    assert_eq!(welcome.protocol_revision, RESOURCE_PROTOCOL_REVISION);
    let observed = assign(&mut modern).await;
    assert_eq!(observed.job_id, u64::try_from(observed_id.get())?);
    let mut result = failed_result(&observed);
    result.outcome = JobOutcome::Succeeded.into();
    result.telemetry = Some(ResourceTelemetry {
        working_set_peak_bytes: Some(GIB),
        disk_peak_bytes: Some(2 * GIB),
        ..ResourceTelemetry::default()
    });
    let request = rpc_request(result, WORKER_BEARER, Some(&observed.capability_token))?;
    let accepted = timeout(DEADLINE, replica.rpc().commit_result(request)).await??;
    assert_eq!(
        accepted.into_inner().status,
        i32::from(CommitResultStatus::Accepted)
    );
    drop(modern);

    let (leader, epoch) = fixture.elect_reaper("legacy-telemetry").await;
    let target = &fixture.jobs.target;
    let package = PACKAGE.parse()?;
    let keys = [(target.repository_id, &package)];
    let mut tx = fixture.db().pool().begin().await?;
    assert_eq!(
        profiles::fold_pending(&mut tx, &epoch, 16, obsr_sizing::fit).await?,
        1
    );
    let before = profiles::load_batch(&mut tx, &target.arch, &keys)
        .await?
        .pop()
        .flatten()
        .expect("the modern commit produced a learned profile");
    tx.commit().await?;

    let legacy_id = fixture.jobs.enqueue_priced(PACKAGE, 2).await?;
    let (mut worker, welcome) = replica.connect(WORKER_BEARER, legacy).await;
    assert_eq!(welcome.protocol_revision, 1);

    let job = assign(&mut worker).await;
    assert_eq!(job.job_id, u64::try_from(legacy_id.get())?);
    assert!(
        job.grant.is_none(),
        "revision 1 receives a slot, not a grant"
    );
    let committed = commit(&replica, &job)
        .await
        .expect("legacy worker can commit on a revision-3 gateway");
    assert_eq!(committed.status, i32::from(CommitResultStatus::Accepted));

    let mut tx = fixture.db().pool().begin().await?;
    profiles::fold_pending(&mut tx, &epoch, 16, obsr_sizing::fit).await?;
    let history = telemetry::package_history(&mut tx, target, &package, 16).await?;
    assert_eq!(history.len(), 1, "legacy commit must not archive telemetry");
    assert_eq!(history[0].job.id, observed_id);
    let after = profiles::load_batch(&mut tx, &target.arch, &keys).await?;
    assert_eq!(
        after.as_slice(),
        &[Some(before)],
        "legacy commit must not change the profile"
    );
    tx.commit().await?;

    reject(&worker, rejection(&job, RejectReason::InvalidGrant)).await;
    let error = timeout(DEADLINE, worker.recv())
        .await
        .expect("gateway terminates the incompatible session")
        .expect_err("revision 1 cannot send RejectJob");
    assert_eq!(error.code(), Code::InvalidArgument);

    drop((leader, worker, replica));
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn negotiated_revision_two_dispatches_with_slots_even_if_free_vector_is_empty() {
    let fixture = Fixture::start().await;
    fixture
        .jobs
        .set_policy(&ResourcePolicy {
            isolation_policy: Some(IsolationPolicy::Any),
            ..ResourcePolicy::default()
        })
        .await
        .expect("allow the test project to use a container");
    fixture.enqueue("container").await;
    let replica = fixture.replica(None).await;
    let mut hello = hello("container", 1);
    hello.protocol_revision = RESOURCE_PROTOCOL_REVISION;
    hello.sandbox = "podman".into();
    hello.execution_class = ExecutionClass::Container.into();
    let (mut worker, welcome) = replica.connect(WORKER_BEARER, hello).await;
    assert_eq!(welcome.protocol_revision, RESOURCE_PROTOCOL_REVISION);

    worker
        .send(Request::Ready(Ready {
            free_slots: 1,
            free: Some(ResourceVector {
                cpu_millis: 1_000,
                memory_bytes: 0,
                disk_bytes: 0,
            }),
        }))
        .await
        .expect("send Ready with a free slot");
    let job = assigned(&mut worker).await;
    assert_eq!(job.job_name, "container");
    assert!(job.grant.is_none());

    drop((worker, replica));
    fixture.close().await;
}

#[tokio::test]
async fn project_boot_capability_follows_the_negotiation_of_each_lease() -> anyhow::Result<()> {
    let fixture = Fixture::start().await;
    let replica = fixture.replica(None).await;
    fixture.enqueue("project-kernel").await;
    let mut modern = hello("project-boot-worker", 1);
    modern.protocol_revision = PROJECT_BOOT_PROTOCOL_REVISION + 1;
    modern.execution_class = ExecutionClass::Kvm.into();
    let (mut worker, welcome) = replica.connect(WORKER_BEARER, modern.clone()).await;
    assert_eq!(welcome.protocol_revision, PROJECT_BOOT_PROTOCOL_REVISION);
    let job = assign(&mut worker).await;

    let (_, keys) = test_keys();
    let capable = |token: &str| -> anyhow::Result<bool> {
        let now = u64::try_from(fixture.clock.now().unix_timestamp())?;
        Ok(keys.verify(token, now)?.project_boot_capable())
    };
    assert!(capable(&job.capability_token)?);

    fixture.advance_to_renewal(&job);
    worker.send(heartbeat(&job)).await?;
    let Reply::LeaseRenewed(renewed) = reply(&mut worker).await else {
        panic!("expected a renewal from the revision-3 session");
    };
    assert_eq!(renewed.lease_id, job.lease_id);
    assert!(capable(&renewed.capability_token)?);

    modern.protocol_revision = RESOURCE_PROTOCOL_REVISION;
    modern.resume.push(resume(&job));
    let (mut successor, welcome) = replica.connect(WORKER_BEARER, modern).await;
    assert_eq!(welcome.protocol_revision, RESOURCE_PROTOCOL_REVISION);
    let Reply::LeaseRenewed(handed) = reply(&mut successor).await else {
        panic!("expected handover to the revision-2 session");
    };
    assert_ne!(handed.lease_id, job.lease_id);
    assert!(!capable(&handed.capability_token)?);

    drop((successor, worker, replica));
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn insufficient_resources_blocks_in_flight_claims_until_next_ready() {
    let fixture = Fixture::start().await;
    fixture.enqueue("running").await;
    let id = fixture.enqueue("rejected").await;
    fixture.enqueue("fallback").await;
    let replica = fixture.replica(None).await;
    let mut worker = kvm_v2(&replica, "concurrent", 3).await;
    ready(&worker, 2).await;
    let running = assigned(&mut worker).await;
    let original = assigned(&mut worker).await;
    assert_eq!(original.job_name, "rejected");
    start(&worker, &running).await;

    let mut scan = lane_hooks(&replica.gateway).hold_next_batch();
    ready(&worker, 3).await;
    timeout(DEADLINE, scan.entered())
        .await
        .expect("claim request enters lane before rejection");

    for _ in 0..2 {
        reject(
            &worker,
            rejection(&original, RejectReason::InsufficientResources),
        )
        .await;
    }
    renew(&fixture, &mut worker, &running).await;
    let released = fixture.location(id).await;
    assert_eq!(released.state, BuildJobState::Scheduled);
    assert_eq!(released.job.attempt.get(), original.attempt);

    scan.release();
    let fallback = assigned(&mut worker).await;
    assert_eq!(fallback.job_name, "fallback");
    ready(&worker, 2).await;
    let retried = assigned(&mut worker).await;
    assert_eq!(retried.job_id, original.job_id);
    assert_eq!(retried.attempt, original.attempt + 1);

    reject(&worker, rejection(&original, RejectReason::InvalidGrant)).await;
    renew(&fixture, &mut worker, &retried).await;
    assert_eq!(fixture.location(id).await.state, BuildJobState::Dispatched);

    drop((worker, replica));
    fixture.close().await;
}

#[tokio::test]
async fn other_rejections_survive_ready_but_do_not_exclude_a_new_session() {
    let fixture = Fixture::start().await;
    let reasons = [
        ("over-capacity", i32::from(RejectReason::ExceedsCapacity)),
        ("bad-grant", i32::from(RejectReason::InvalidGrant)),
        ("unknown-reason", i32::MAX),
    ];
    for (name, _) in reasons {
        fixture.enqueue(name).await;
    }
    fixture.enqueue("fits").await;
    let replica = fixture.replica(None).await;
    let mut worker = kvm_v2(&replica, "rejecting", 1).await;

    for (name, reason) in reasons {
        let job = assign(&mut worker).await;
        assert_eq!(job.job_name, name);
        reject(
            &worker,
            RejectJob {
                reason,
                ..rejection(&job, RejectReason::Unspecified)
            },
        )
        .await;
    }
    assert_eq!(assign(&mut worker).await.job_name, "fits");

    let mut replacement = kvm_v2(&replica, "rejecting", 1).await;
    let retried = assign(&mut replacement).await;
    assert_eq!(retried.job_name, "over-capacity");
    assert_eq!(retried.attempt, 2);

    drop((worker, replacement, replica));
    fixture.close().await;
}

#[tokio::test]
async fn wrong_expired_and_started_leases_are_not_released() {
    let fixture = Fixture::start().await;
    let running_id = fixture.enqueue("running").await;
    let expired_id = fixture.enqueue("expired").await;
    let replica = fixture.replica(None).await;
    let mut worker = kvm_v2(&replica, "fenced", 2).await;
    ready(&worker, 2).await;
    let running = assigned(&mut worker).await;
    let expired = assigned(&mut worker).await;
    assert_eq!(expired.job_name, "expired");
    assert!(
        expire_build_job_lease(fixture.db().pool(), expired_id)
            .await
            .expect("backdate the active lease")
    );

    let report = || rejection(&running, RejectReason::InvalidGrant);
    for wrong in [
        RejectJob {
            job_id: running.job_id + 100,
            ..report()
        },
        RejectJob {
            attempt: running.attempt + 1,
            ..report()
        },
        RejectJob {
            lease_id: running.lease_id + 1,
            ..report()
        },
    ] {
        reject(&worker, wrong).await;
    }
    start(&worker, &running).await;
    reject(&worker, report()).await;
    reject(&worker, rejection(&expired, RejectReason::InvalidGrant)).await;
    renew(&fixture, &mut worker, &running).await;
    assert_eq!(
        fixture.location(running_id).await.state,
        BuildJobState::Building
    );
    assert_eq!(
        fixture.location(expired_id).await.state,
        BuildJobState::Dispatched
    );

    drop((worker, replica));
    fixture.close().await;
}
