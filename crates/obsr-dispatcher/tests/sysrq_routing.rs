#![cfg(feature = "testing")]

mod common;

use std::time::Duration;

use common::{DEADLINE, Fixture, assign, reply};
use obsr_db::build::jobs::{BuildJobState, JobAttempt, notify_sysrq};
use obsr_dispatcher::testing::FakeWorker;
use obsr_model::types::{Attempt, JobId};
use obsr_proto::worker::v1::session_request::Message as Request;
use obsr_proto::worker::v1::session_response::Message as Response;
use obsr_proto::worker::v1::{AssignJob, JobFinished, JobOutcome, JobStarted};
use tokio::time::{sleep, timeout};

async fn start(
    fixture: &Fixture,
    worker: &mut FakeWorker,
    id: JobId,
    assignment: &AssignJob,
) -> JobAttempt {
    worker
        .send(Request::JobStarted(JobStarted {
            job_id: assignment.job_id,
            attempt: assignment.attempt,
            slot: 0,
        }))
        .await
        .expect("send JobStarted");
    timeout(DEADLINE, async {
        loop {
            let location = fixture.location(id).await;
            if location.state == BuildJobState::Building {
                return location.job;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("gateway marked JobStarted in PostgreSQL")
}

async fn expect_sysrq(worker: &mut FakeWorker, assignment: &AssignJob, key: &str) {
    let Response::Sysrq(request) = reply(worker).await else {
        panic!("expected a SysRq command");
    };
    assert_eq!(
        (request.job_id, request.attempt),
        (assignment.job_id, assignment.attempt)
    );
    assert_eq!(request.key, key);
}

#[tokio::test]
async fn postgres_routes_sysrq_only_to_the_session_running_the_exact_attempt() {
    let fixture = Fixture::start().await;
    let a = fixture.replica(None).await;
    let b = fixture.replica(None).await;
    let mut worker_a = a.worker("sysrq-a", 2).await;
    let mut worker_b = b.worker("sysrq-b", 1).await;

    let id = fixture.enqueue("running-a").await;
    let abandoned = assign(&mut worker_a).await;
    worker_a
        .send(Request::JobFinished(JobFinished {
            job_id: abandoned.job_id,
            attempt: abandoned.attempt,
            outcome: JobOutcome::Badhost.into(),
            committed: false,
        }))
        .await
        .expect("release the old attempt without a result");
    let assigned_a = assign(&mut worker_a).await;
    assert_eq!(assigned_a.job_id, abandoned.job_id);
    assert!(assigned_a.attempt > abandoned.attempt);
    let running_a = start(&fixture, &mut worker_a, id, &assigned_a).await;
    let stale = JobAttempt {
        attempt: Attempt::new(abandoned.attempt),
        ..running_a
    };

    let pending = fixture.enqueue("pending-a").await;
    let _assigned = assign(&mut worker_a).await;
    let pending = fixture.location(pending).await.job;
    let id = fixture.enqueue("running-b").await;
    let assigned_b = assign(&mut worker_b).await;
    let running_b = start(&fixture, &mut worker_b, id, &assigned_b).await;

    // PostgreSQL delivers the hints in transaction order. Each expected reply
    // proves the actor processed earlier hints without forwarding them.
    let mut tx = fixture
        .db()
        .pool()
        .begin()
        .await
        .expect("begin SysRq batch");
    for (job, key) in [
        (stale, "t"),
        (pending, "w"),
        (running_a, " "),
        (running_b, "t"),
        (running_a, "l"),
    ] {
        notify_sysrq(&mut tx, job, key.parse().expect("valid SysRq key"))
            .await
            .expect("queue SysRq");
    }
    tx.commit().await.expect("commit SysRq batch");

    expect_sysrq(&mut worker_a, &assigned_a, " ").await;
    expect_sysrq(&mut worker_b, &assigned_b, "t").await;
    expect_sysrq(&mut worker_a, &assigned_a, "l").await;

    drop((worker_a, worker_b, a, b));
    fixture.close().await;
}
