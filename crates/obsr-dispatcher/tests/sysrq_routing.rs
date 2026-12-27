#![cfg(feature = "testing")]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{DEADLINE, Fixture, assign, reply};
use obsr_db::build::jobs::{BuildJobState, JobAttempt, notify_sysrq};
use obsr_dispatcher::testing::FakeWorker;
use obsr_model::types::{Attempt, JobId};
use obsr_proto::worker::v1::session_request::Message as Request;
use obsr_proto::worker::v1::session_response::Message as Response;
use obsr_proto::worker::v1::{AssignJob, JobFinished, JobOutcome, JobStarted};
use tokio::time::{sleep, timeout};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

#[derive(Default)]
struct DispatchFields {
    is_sysrq_dispatch: bool,
    is_queued: bool,
    job_id: Option<u64>,
    attempt: Option<u64>,
}

impl Visit for DispatchFields {
    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "event" => self.is_sysrq_dispatch = value == "sysrq_dispatch",
            "stage" => self.is_queued = value == "queued_to_worker_stream",
            _ => {}
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        match field.name() {
            "job_id" => self.job_id = Some(value),
            "attempt" => self.attempt = Some(value),
            _ => {}
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        if let Ok(value) = u64::try_from(value) {
            self.record_u64(field, value);
        }
    }

    fn record_debug(&mut self, _: &Field, _: &dyn std::fmt::Debug) {}
}

#[derive(Clone, Default)]
struct DispatchCapture(Arc<Mutex<Vec<(Level, DispatchFields)>>>);

impl<S: Subscriber> Layer<S> for DispatchCapture {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let mut fields = DispatchFields::default();
        event.record(&mut fields);
        if fields.is_sysrq_dispatch {
            self.0
                .lock()
                .expect("lock SysRq dispatch events")
                .push((*event.metadata().level(), fields));
        }
    }
}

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

async fn expect_sysrq(worker: &mut FakeWorker, assignment: &AssignJob, key: &str) -> (u64, u64) {
    let Response::Sysrq(request) = reply(worker).await else {
        panic!("expected a SysRq command");
    };
    let identity = (request.job_id, request.attempt);
    assert_eq!(identity, (assignment.job_id, assignment.attempt));
    assert_eq!(request.key, key);
    (identity.0, u64::from(identity.1))
}

#[tokio::test(flavor = "current_thread")]
async fn postgres_routes_sysrq_only_to_the_session_running_the_exact_attempt() {
    // This test binary owns its subscriber, including events from spawned actors.
    let capture = DispatchCapture::default();
    tracing::subscriber::set_global_default(tracing_subscriber::registry().with(capture.clone()))
        .expect("install SysRq dispatch event capture");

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

    // PostgreSQL delivers the hints in transaction order. Replies on both
    // sessions act as barriers after the stale, pending, and wrong-session
    // hints; the current-thread actors log the enqueue before we read its reply.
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

    let mut expected = [
        expect_sysrq(&mut worker_a, &assigned_a, " ").await,
        expect_sysrq(&mut worker_b, &assigned_b, "t").await,
        expect_sysrq(&mut worker_a, &assigned_a, "l").await,
    ];
    expected.sort_unstable();

    let mut logged: Vec<_> = capture
        .0
        .lock()
        .expect("lock SysRq dispatch events")
        .iter()
        .map(|(level, fields)| {
            assert_eq!(*level, Level::INFO);
            assert!(fields.is_queued, "expected queued_to_worker_stream stage");
            (
                fields.job_id.expect("numeric SysRq job_id"),
                fields.attempt.expect("numeric SysRq attempt"),
            )
        })
        .collect();
    logged.sort_unstable();
    assert_eq!(logged, expected, "one dispatch event per SysRq reply");

    drop((worker_a, worker_b, a, b));
    fixture.close().await;
}
