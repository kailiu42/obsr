#![cfg(feature = "testing")]

mod common;

use std::time::Duration;

use common::{Fixture, assign, heartbeat, reply, resume};
use obsr_db::build::jobs::CancelMode;
use obsr_dispatcher::testing::{FakeWorker, WORKER_BEARER, hello, suppress_cancel_hints};
use obsr_proto::worker::v1::session_response::Message;
use obsr_proto::worker::v1::{AssignJob, CancelMode as WireCancel};
use tokio::time::timeout;

async fn expect_cancel(worker: &mut FakeWorker, assignment: &AssignJob, mode: WireCancel) {
    let Message::CancelJob(cancel) = reply(worker).await else {
        panic!("expected a job cancellation");
    };
    assert_eq!(cancel.job_id, assignment.job_id);
    assert_eq!(cancel.attempt, assignment.attempt);
    assert_eq!(cancel.mode, mode as i32);
}

#[tokio::test]
async fn postgres_routes_cancellations_and_a_lost_hint_is_recovered_on_heartbeat() {
    let fixture = Fixture::start().await;
    let a = fixture.replica(None).await;
    let b = fixture.replica(None).await;
    let first = fixture.enqueue("notified").await;
    let mut notified = a.worker("notified", 1).await;
    let assigned = assign(&mut notified).await;
    fixture.cancel(&assigned, CancelMode::Discard).await;
    expect_cancel(&mut notified, &assigned, WireCancel::Discard).await;

    fixture.cancel(&assigned, CancelMode::Kill).await;
    assert_eq!(
        fixture.location(first).await.cancel_mode,
        Some(CancelMode::Discard)
    );
    let mut returning = hello("notified", 1);
    returning.resume.push(resume(&assigned));
    let (mut successor, _) = b.connect(WORKER_BEARER, returning).await;
    expect_cancel(&mut successor, &assigned, WireCancel::Discard).await;

    suppress_cancel_hints(&b.gateway);
    fixture.enqueue("blind").await;
    let mut blind = b.worker("blind", 1).await;
    let missing = assign(&mut blind).await;
    fixture.cancel(&missing, CancelMode::Kill).await;
    assert!(
        timeout(Duration::from_millis(200), blind.recv())
            .await
            .is_err(),
        "cancellation must not arrive via the suppressed notification path"
    );
    fixture.advance_to_renewal(&missing);
    blind
        .send(heartbeat(&missing))
        .await
        .expect("send renewal heartbeat");
    expect_cancel(&mut blind, &missing, WireCancel::Kill).await;

    drop((blind, successor, notified, a, b));
    fixture.close().await;
}
