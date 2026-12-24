#![cfg(feature = "testing")]

mod common;

use common::{DEADLINE, Fixture, assign, commit, failed_result, heartbeat, reply, resume};
use obsr_db::build::jobs::{BuildJobRepository, PgBuildJobs};
use obsr_dispatcher::testing::{
    FakeWorker, OTHER_WORKER_BEARER, WORKER_BEARER, hello, rpc_request,
};
use obsr_proto::worker::v1::session_response::Message;
use obsr_proto::worker::v1::{CancelMode, CommitResultRequest, CommitResultStatus, ResumeJob};
use tokio::time::timeout;
use tonic::Code;

#[tokio::test]
async fn only_the_owner_can_resume_and_old_session_and_lease_are_fenced() {
    let fixture = Fixture::start().await;
    let a = fixture.replica(None).await;
    let b = fixture.replica(None).await;
    fixture.enqueue("recoverable").await;
    let (mut first, welcome) = a.connect(WORKER_BEARER, hello("original", 1)).await;
    let original = assign(&mut first).await;

    for (bearer, worker_id) in [
        (OTHER_WORKER_BEARER, "other-pool"),
        (WORKER_BEARER, "same-pool"),
    ] {
        let mut outsider_hello = hello(worker_id, 1);
        outsider_hello.resume.push(resume(&original));
        let (mut outsider, _) = b.connect(bearer, outsider_hello).await;
        let Message::CancelJob(rejected) = reply(&mut outsider).await else {
            panic!("a different worker must not inherit the live lease");
        };
        assert_eq!(rejected.job_id, original.job_id);
        assert_eq!(rejected.attempt, original.attempt);
        assert_eq!(rejected.mode, CancelMode::Discard as i32);
    }

    let mut returning = hello("original", 1);
    returning.resume.push(resume(&original));
    let (mut successor, replacement_welcome) = b.connect(WORKER_BEARER, returning).await;
    assert_ne!(welcome.session_id, replacement_welcome.session_id);
    let Message::LeaseRenewed(replacement) = reply(&mut successor).await else {
        panic!("the original worker must successfully resume the live assignment");
    };
    assert_eq!(replacement.job_id, original.job_id);
    assert_eq!(replacement.attempt, original.attempt);
    assert_eq!(
        replacement.lease_id,
        original.lease_id + 1,
        "outsider must not consume a lease"
    );
    assert!(
        replacement.capability_token != original.capability_token,
        "handover did not rotate token"
    );

    let old_stream = timeout(DEADLINE, first.recv())
        .await
        .expect("old replica closes the stream");
    match old_stream {
        Ok(None) => {}
        Err(status) => assert_eq!(status.code(), Code::Unavailable),
        Ok(Some(_)) => panic!("superseded stream remained open"),
    }

    let stale = commit(&a, &original)
        .await
        .expect_err("previous generation cannot commit");
    assert_eq!(stale.code(), Code::FailedPrecondition);
    let request = rpc_request(
        CommitResultRequest {
            lease_id: replacement.lease_id,
            boot_failure: None,
            ..failed_result(&original)
        },
        WORKER_BEARER,
        Some(&replacement.capability_token),
    )
    .expect("valid replacement metadata");
    let committed = b
        .rpc()
        .commit_result(request)
        .await
        .expect("resumed attempt can commit");
    assert_eq!(
        committed.into_inner().status,
        CommitResultStatus::Accepted as i32
    );

    drop((successor, first, a, b));
    fixture.close().await;
}

#[tokio::test]
async fn duplicate_entries_resume_only_the_newest_lease_for_an_attempt() {
    let fixture = Fixture::start().await;
    let replica = fixture.replica(None).await;
    fixture.enqueue("recoverable").await;
    let mut first = replica.worker("original", 1).await;
    let original = assign(&mut first).await;

    let mut reconnect = hello("original", 1);
    reconnect.resume.push(resume(&original));
    let (mut second, _) = replica.connect(WORKER_BEARER, reconnect).await;
    let Message::LeaseRenewed(current) = reply(&mut second).await else {
        panic!("the first reconnection must rotate the lease");
    };

    let mut reconnect = hello("original", 3);
    reconnect.resume.push(resume(&original));
    reconnect.resume.resize(
        3,
        ResumeJob {
            lease_id: current.lease_id,
            ..resume(&original)
        },
    );
    let (mut third, _) = replica.connect(WORKER_BEARER, reconnect).await;
    let Message::LeaseRenewed(renewed) = reply(&mut third).await else {
        panic!("the old generation must not produce a cancellation for the live attempt");
    };
    assert_eq!(
        (renewed.job_id, renewed.attempt),
        (original.job_id, original.attempt)
    );
    assert_ne!(renewed.lease_id, current.lease_id);

    // A new assignment follows all resume replies, without relying on a silence timeout.
    fixture.enqueue("after-resume").await;
    let next = assign(&mut third).await;
    assert_ne!(next.job_id, original.job_id);

    drop((first, second, third, replica));
    fixture.close().await;
}

#[tokio::test]
async fn resume_entries_over_slots_are_rejected_without_rotating_the_lease() {
    let fixture = Fixture::start().await;
    let replica = fixture.replica(None).await;
    let job = fixture.enqueue("recoverable").await;
    let mut first = replica.worker("original", 1).await;
    let original = assign(&mut first).await;

    let mut reconnect = hello("original", 1);
    reconnect.resume = vec![resume(&original), resume(&original)];
    let rejected = timeout(DEADLINE, async {
        let mut worker = FakeWorker::connect(&mut replica.rpc(), WORKER_BEARER, reconnect).await?;
        worker.recv().await
    })
    .await
    .expect("gateway rejects oversized resume promptly")
    .expect_err("an oversized resume must fail before Welcome");
    assert_eq!(rejected.code(), Code::InvalidArgument);

    let inputs = {
        let mut conn = fixture
            .db()
            .pool()
            .acquire()
            .await
            .expect("acquire DB connection");
        PgBuildJobs
            .dispatch_inputs(&mut conn, job)
            .await
            .expect("read durable assignment")
            .expect("original job still exists")
    };
    assert_eq!(
        inputs.lease_id.map(|lease| lease.get()),
        Some(original.lease_id)
    );

    fixture.advance_to_renewal(&original);
    first
        .send(heartbeat(&original))
        .await
        .expect("send heartbeat");
    let Message::LeaseRenewed(renewed) = reply(&mut first).await else {
        panic!("rejecting a Hello must not supersede the original session");
    };
    assert_eq!(renewed.lease_id, original.lease_id);

    drop((first, replica));
    fixture.close().await;
}
