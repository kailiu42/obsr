#![cfg(feature = "testing")]

mod common;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use common::{DEADLINE, Fixture, assigned, commit};
use obsr_db::build::jobs::BuildJobState;
use obsr_dispatcher::testing::{FakeWorker, lane_hooks};
use obsr_model::types::JobId;
use obsr_proto::worker::v1::session_request::Message;
use obsr_proto::worker::v1::session_response::Message as Reply;
use obsr_proto::worker::v1::{
    AssignJob, CommitResultStatus, JobFinished, JobOutcome, JobStarted, Ready,
};
use tokio::sync::Barrier;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};

async fn receive_claim(
    worker: &mut FakeWorker,
    index: usize,
    slot: usize,
) -> Result<AssignJob, String> {
    let start = Instant::now();
    // Don't print arbitrary reply payloads (AssignJob contains a capability).
    let failure = match timeout(DEADLINE, worker.recv()).await {
        Ok(Ok(Some(Reply::AssignJob(claim)))) => return Ok(claim),
        Err(_) => "timed out",
        Ok(Err(_)) => "session returned an error",
        Ok(Ok(None)) => "session closed",
        Ok(Ok(Some(_))) => "unexpected control message",
    };
    Err(format!(
        "replica {} worker concurrent-{index} slot {slot}: {failure} after {:?}",
        index % 2,
        start.elapsed()
    ))
}

#[tokio::test]
async fn concurrent_replicas_claim_each_job_once_and_respect_pending_credit() {
    let fixture = Fixture::start().await;
    let a = fixture.replica(None).await;
    let b = fixture.replica(None).await;
    let mut scheduled = HashSet::new();
    for index in 0..9 {
        let id = fixture.enqueue(&format!("pkg-{index}")).await;
        scheduled.insert(u64::try_from(id.get()).expect("job ID is positive"));
    }

    let mut claims = JoinSet::new();
    let ready = Arc::new(Barrier::new(4));
    for (index, replica) in [&a, &b, &a, &b].into_iter().enumerate() {
        let mut worker = replica.worker(&format!("concurrent-{index}"), 2).await;
        let ready = ready.clone();
        claims.spawn(async move {
            ready.wait().await;
            worker
                .send(Message::Ready(Ready {
                    free_slots: 2,
                    free: None,
                }))
                .await
                .expect("advertise two free slots");
            let first = receive_claim(&mut worker, index, 0).await?;
            let second = receive_claim(&mut worker, index, 1).await?;

            // An unacknowledged assignment already consumes a reported free slot.
            worker
                .send(Message::Ready(Ready {
                    free_slots: 2,
                    free: None,
                }))
                .await
                .expect("repeat Ready before acknowledging assignments");
            assert!(
                timeout(Duration::from_millis(200), worker.recv())
                    .await
                    .is_err(),
                "replica assigned more than two jobs before the worker acknowledged either"
            );
            Ok::<_, String>((worker, [first, second]))
        });
    }

    let mut lease_ids = HashSet::new();
    let mut workers = Vec::new();
    while let Some(joined) = claims.join_next().await {
        let (worker, assignments) = match joined.expect("worker task completed") {
            Ok(result) => result,
            Err(failure) => {
                for (index, replica) in [&a, &b].into_iter().enumerate() {
                    let hooks = lane_hooks(&replica.gateway);
                    eprintln!(
                        "replica {index}: (requests, batches) = {:?}, (scans, checks) = {:?}",
                        hooks.batch_counts(),
                        hooks.scan_counts()
                    );
                }
                let snapshot = async {
                    for &id in &scheduled {
                        let location = fixture.location(JobId::new(id.cast_signed())).await;
                        eprintln!(
                            "job {id}: {:?}, attempt {}",
                            location.state,
                            location.job.attempt.get()
                        );
                    }
                };
                if timeout(DEADLINE, snapshot).await.is_err() {
                    eprintln!("timed out reading remaining job state");
                }
                panic!("{failure}");
            }
        };
        for assignment in &assignments {
            assert!(
                scheduled.remove(&assignment.job_id),
                "job assigned twice or never queued"
            );
            assert_eq!(assignment.attempt, 1, "dispatch must not burn attempts");
            assert!(
                lease_ids.insert(assignment.lease_id),
                "duplicate lease generation"
            );
        }
        workers.push((worker, assignments));
    }
    assert_eq!(
        scheduled.len(),
        1,
        "four two-slot workers must leave one job queued"
    );
    let last_id = scheduled
        .into_iter()
        .next()
        .expect("one queued job remains");
    let last = JobId::new(i64::try_from(last_id).expect("valid job ID"));
    let location = fixture.location(last).await;
    assert_eq!(location.state, BuildJobState::Scheduled);
    assert_eq!(
        location.job.attempt.get(),
        0,
        "unclaimed job consumed an attempt"
    );

    let (worker, assignments) = &mut workers[0];
    let [finished, retained] = &*assignments;
    for (slot, assignment) in [(0, finished), (1, retained)] {
        worker
            .send(Message::JobStarted(JobStarted {
                job_id: assignment.job_id,
                attempt: assignment.attempt,
                slot,
            }))
            .await
            .expect("acknowledge the assignments in their occupied slots");
    }
    // A worker must not commit until the gateway has consumed JobStarted:
    // the unary commit RPC and the session stream have independent ordering.
    let id = JobId::new(i64::try_from(finished.job_id).expect("valid job ID"));
    timeout(DEADLINE, async {
        while fixture.location(id).await.state != BuildJobState::Building {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("gateway marked JobStarted in PostgreSQL");
    let committed = commit(&a, finished).await.expect("publish completed job");
    assert_eq!(committed.status, CommitResultStatus::Accepted as i32);
    worker
        .send(Message::JobFinished(JobFinished {
            job_id: finished.job_id,
            attempt: finished.attempt,
            outcome: JobOutcome::Failed as i32,
            committed: true,
        }))
        .await
        .expect("report the newly free slot");
    worker
        .send(Message::Ready(Ready {
            free_slots: 1,
            free: None,
        }))
        .await
        .expect("request work for the freed slot");
    let replacement = assigned(worker).await;
    assert_eq!(replacement.job_id, last_id);
    assert_eq!(replacement.attempt, 1);
    assert!(lease_ids.insert(replacement.lease_id));

    drop((workers, a, b));
    fixture.close().await;
}
