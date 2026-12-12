#![cfg(feature = "testing")]

mod common;

use common::{DEADLINE, Fixture, assign, commit, failed_result, reply, resume};
use obsr_dispatcher::testing::{OTHER_WORKER_BEARER, WORKER_BEARER, hello, rpc_request};
use obsr_proto::worker::v1::session_response::Message;
use obsr_proto::worker::v1::{CancelMode, CommitResultRequest, CommitResultStatus};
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
