#![cfg(feature = "testing")]

mod common;

use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use common::{DEADLINE, Fixture, assign, assigned, failed_result, heartbeat, reply, resume};
use obsr_config::components::DispatcherSettings;
use obsr_db::build::jobs::{
    BuildJobRepository, BuildJobState, CancelMode, DispatchInputs, PgBuildJobs,
};
use obsr_db::build::workers::{PgWorkers, WorkerAvailability, WorkerRepository};
use obsr_db::pool::{Db, DbOptions};
use obsr_db::redis::Redis;
use obsr_db::testing::TestRedis;
use obsr_dispatcher::Clock;
use obsr_dispatcher::liveness::{Heartbeat as LivenessHeartbeat, Liveness};
use obsr_dispatcher::testing::{
    FakeWorker, FaultLiveness, LaneHold, Loopback, WORKER_BEARER, gateway, hello, lane_hooks,
    rpc_request, settings,
};
use obsr_model::types::JobId;
use obsr_proto::worker::v1::session_request::Message as Request;
use obsr_proto::worker::v1::session_response::Message as Reply;
use obsr_proto::worker::v1::{
    AssignJob, CommitResultRequest, CommitResultStatus, Heartbeat, JobFinished, JobOutcome, Ready,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;
use tonic::Code;

async fn ready(worker: &FakeWorker, free_slots: u32) {
    worker
        .send(Request::Ready(Ready {
            free_slots,
            free: None,
        }))
        .await
        .expect("send worker credit");
}

async fn entered(gate: &mut LaneHold) {
    timeout(DEADLINE, gate.entered())
        .await
        .expect("claim lane reached its gate");
}

async fn dispatch_inputs(fixture: &Fixture, id: JobId) -> DispatchInputs {
    let mut conn = fixture
        .db()
        .pool()
        .acquire()
        .await
        .expect("take an observer connection");
    PgBuildJobs
        .dispatch_inputs(&mut conn, id)
        .await
        .expect("read the durable claim")
        .expect("the fixture job exists")
}

async fn limited_pool(fixture: &Fixture) -> Db {
    let options = DbOptions::new(fixture.test.url())
        .max_connections(NonZeroU32::new(2).expect("pool has two connections"))
        .acquire_timeout(Duration::from_millis(200));
    Db::connect(&options)
        .await
        .expect("connect the dispatcher pool")
}

fn short_lease_settings() -> DispatcherSettings {
    let mut config = settings();
    config.heartbeat_ttl = serde_json::from_str(r#""6s""#).expect("valid heartbeat TTL");
    config.lease_duration = serde_json::from_str(r#""12s""#).expect("valid lease duration");
    config
}

async fn pause_and_renew(fixture: &Fixture, worker: &mut FakeWorker, already_assigned: &AssignJob) {
    let lease_deadline = || async {
        sqlx::query_scalar::<_, OffsetDateTime>(
            "SELECT lease_expires_at FROM build_jobs WHERE id = $1",
        )
        .bind(i64::try_from(already_assigned.job_id).expect("job ID fits in PostgreSQL"))
        .fetch_one(fixture.db().pool())
        .await
        .expect("read the busy assignment's durable deadline")
    };
    let before = lease_deadline().await;
    ready(worker, 0).await;
    // A renewal of the earlier assignment acknowledges the heartbeat sent
    // after Ready(0) on the ordered stream, without opening the claim gate.
    fixture.advance_to_renewal(already_assigned);
    worker
        .send(heartbeat(already_assigned))
        .await
        .expect("send a barrier heartbeat");
    let Reply::LeaseRenewed(renewal) = reply(worker).await else {
        panic!("the earlier assignment should renew while new credit is zero");
    };
    assert_eq!(renewal.job_id, already_assigned.job_id);
    assert_eq!(renewal.lease_id, already_assigned.lease_id);
    // The wire deadline is rounded to seconds, but the renewal may take less than a second.
    assert!(lease_deadline().await > before);
}

async fn observe_heartbeat(live: &FaultLiveness, worker: &str, accepting: bool) {
    timeout(DEADLINE, async {
        loop {
            if let LivenessHeartbeat::Present(document) = live.heartbeat(worker).await
                && document.accepting() == Some(accepting)
            {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("busy heartbeat records whether the worker is accepting new builds");
}

async fn registration_generation(redis: &Redis, worker: &str) -> i64 {
    timeout(DEADLINE, async {
        loop {
            let snapshots = redis
                .worker_build_snapshots(&[worker])
                .await
                .expect("read worker registration cache");
            if let Some(snapshot) = snapshots.into_iter().flatten().next() {
                return snapshot.generation;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("observe registration generation")
}

async fn availability_hint(redis: &Redis, key: &str) -> Value {
    let hint = redis
        .get_cache("worker-availability", 1, key)
        .await
        .expect("read worker availability")
        .expect("the current generation has a worker availability hint");
    serde_json::from_slice(&hint).expect("decode worker availability")
}

async fn assert_unclaimed(fixture: &Fixture, id: JobId) {
    let inputs = dispatch_inputs(fixture, id).await;
    assert_eq!(inputs.state, BuildJobState::Scheduled);
    assert_eq!(inputs.job.attempt.get(), 0);
}

#[tokio::test]
async fn existing_credit_claims_a_job_after_its_row_unlocks() {
    let fixture = Fixture::start().await;
    let id = fixture.enqueue("locked").await;
    let replica = fixture.replica(None).await;
    let mut worker = replica.worker("waiting-for-lock", 1).await;
    let hooks = lane_hooks(&replica.gateway);
    let job = fixture.location(id).await.job;
    let mut locker = fixture
        .db()
        .pool()
        .begin()
        .await
        .expect("start independent locking transaction");
    PgBuildJobs
        .cancel(&mut locker, &fixture.jobs.epoch, job, CancelMode::Discard)
        .await
        .expect("lock and update the job without committing");

    let deadline = Instant::now() + DEADLINE;
    ready(&worker, 1).await;
    tokio::time::timeout_at(deadline, hooks.wait_for_batches(1))
        .await
        .expect("lane completed its first batch while the job was locked");
    let scans = hooks.scan_counts();
    assert!(
        scans.0 > 0 && scans.1 > 0,
        "expected a scan and a claimability check, got {scans:?}"
    );
    assert_unclaimed(&fixture, id).await;
    locker
        .rollback()
        .await
        .expect("unlock without a queue notification");

    let assignment = tokio::time::timeout_at(deadline, assigned(&mut worker))
        .await
        .expect("outstanding Ready credit should dispatch the unlocked job");
    assert_eq!(assignment.job_id, id.get().cast_unsigned());
    assert_eq!(assignment.attempt, 1);

    drop((worker, replica));
    fixture.close().await;
}

#[tokio::test]
async fn a_persistent_miss_stops_rescanning_without_a_new_wake() {
    let fixture = Fixture::start().await;
    let id = fixture.enqueue("still-locked").await;
    let replica = fixture.replica(None).await;
    let worker = replica.worker("bounded-rescans", 1).await;
    let hooks = lane_hooks(&replica.gateway);
    let job = fixture.location(id).await.job;
    let mut locker = fixture
        .db()
        .pool()
        .begin()
        .await
        .expect("start independent locking transaction");
    PgBuildJobs
        .cancel(&mut locker, &fixture.jobs.epoch, job, CancelMode::Discard)
        .await
        .expect("keep the row locked throughout the retry window");

    ready(&worker, 1).await;
    timeout(DEADLINE, hooks.wait_for_batches(6))
        .await
        .expect("initial scan and five rescans completed");
    assert!(
        timeout(Duration::from_secs(1), hooks.wait_for_requests(7))
            .await
            .is_err(),
        "a miss must not regenerate its own rescan budget"
    );
    assert_unclaimed(&fixture, id).await;
    locker.rollback().await.expect("unlock the unclaimed job");

    drop((worker, replica));
    fixture.close().await;
}

#[tokio::test]
async fn queued_claim_is_withdrawn_by_ready_zero() {
    const WORKER: &str = "paused";
    let fixture = Fixture::start().await;
    let live = Arc::new(FaultLiveness::new());
    let gateway = gateway(
        fixture.db().clone(),
        None,
        settings(),
        fixture.clock.clone(),
        live.clone(),
        CancellationToken::new(),
    )
    .await
    .expect("start dispatcher gateway");
    let loopback = Loopback::start(gateway.clone())
        .await
        .expect("serve the loopback gateway");
    let mut worker = timeout(
        DEADLINE,
        FakeWorker::connect(&mut loopback.client(), WORKER_BEARER, hello(WORKER, 2)),
    )
    .await
    .expect("connect before the deadline")
    .expect("open the worker session");
    assert!(matches!(reply(&mut worker).await, Reply::Welcome(_)));
    fixture.enqueue("already-assigned").await;
    let already_assigned = assign(&mut worker).await;

    let id = fixture.enqueue("queued").await;
    let hooks = lane_hooks(&gateway);
    let mut gate = hooks.hold_next_batch();
    ready(&worker, 2).await;
    entered(&mut gate).await;
    worker
        .send(heartbeat(&already_assigned))
        .await
        .expect("report a busy slot with one slot still available");
    observe_heartbeat(&live, WORKER, true).await;
    pause_and_renew(&fixture, &mut worker, &already_assigned).await;
    observe_heartbeat(&live, WORKER, false).await;
    let scans = hooks.scan_counts();
    gate.release();
    timeout(DEADLINE, hooks.wait_for_batches(2))
        .await
        .expect("the paused request left the lane");
    assert_eq!(hooks.scan_counts(), scans);
    assert_unclaimed(&fixture, id).await;

    ready(&worker, 2).await;
    let assignment = assigned(&mut worker).await;
    assert_eq!(assignment.job_id, id.get().cast_unsigned());
    assert_eq!(assignment.attempt, 1);
    worker
        .send(heartbeat(&already_assigned))
        .await
        .expect("report the still-running build after restoring capacity");
    observe_heartbeat(&live, WORKER, true).await;

    drop((worker, loopback, gateway));
    fixture.close().await;
}

#[tokio::test]
async fn committed_claim_survives_pause() {
    let fixture = Fixture::start().await;
    let replica = fixture.replica(None).await;
    let mut worker = replica.worker("paused", 2).await;
    fixture.enqueue("already-assigned").await;
    let already_assigned = assign(&mut worker).await;

    let id = fixture.enqueue("about-to-be-paused").await;
    let mut gate = lane_hooks(&replica.gateway).hold_next_claim();
    // Report both slots free; the earlier pending assignment reserves one credit.
    ready(&worker, 2).await;
    entered(&mut gate).await;
    let committed = dispatch_inputs(&fixture, id).await;
    assert_eq!(committed.state, BuildJobState::Dispatched);
    let lease = committed.lease_id.expect("the claim has committed a lease");

    pause_and_renew(&fixture, &mut worker, &already_assigned).await;
    gate.release();
    let assignment = assigned(&mut worker).await;
    assert_eq!(assignment.job_id, id.get().cast_unsigned());
    assert_eq!(assignment.attempt, 1);
    assert_eq!(assignment.lease_id, lease.get());

    drop((worker, replica));
    fixture.close().await;
}

#[tokio::test]
async fn committed_claim_at_cutoff_is_assigned_and_resumable() {
    const WORKER: &str = "at-cutoff";
    let fixture = Fixture::start().await;
    let id = fixture.enqueue("cutoff").await;
    let redis = TestRedis::start().await;
    let cache = redis.redis();
    let mut config = short_lease_settings();
    config.max_connection_age = serde_json::from_str(r#""3s""#).expect("valid connection age");
    let replica = fixture
        .start_replica(fixture.db().clone(), config, Some(cache.clone()))
        .await;
    let mut gate = lane_hooks(&replica.gateway).hold_next_claim();
    let (mut worker, welcome) = replica.connect(WORKER_BEARER, hello(WORKER, 1)).await;
    ready(&worker, 1).await;
    entered(&mut gate).await;
    let generation = registration_generation(cache, WORKER).await;
    let key = format!("{WORKER}:{generation}");
    assert_eq!(
        availability_hint(cache, &key).await,
        json!({"session": welcome.session_id, "accepting": true})
    );
    let committed = dispatch_inputs(&fixture, id).await;
    let lease = committed.lease_id.expect("claim committed before cutoff");
    timeout(DEADLINE, async {
        while availability_hint(cache, &key).await["accepting"] != false {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("cutoff withdraws availability before releasing the committed claim");
    gate.release();
    let assignment = assigned(&mut worker).await;
    assert_eq!(assignment.job_id, id.get().cast_unsigned());
    assert_eq!(assignment.attempt, 1);
    assert_eq!(assignment.lease_id, lease.get());

    let expired = timeout(DEADLINE, worker.recv())
        .await
        .expect("short-lived worker session expired")
        .expect_err("the gateway reports session expiry");
    assert_eq!(expired.code(), Code::Unavailable);
    let mut returning = hello(WORKER, 1);
    returning.resume.push(resume(&assignment));
    let (mut successor, _) = replica.connect(WORKER_BEARER, returning).await;
    let Reply::LeaseRenewed(renewed) = reply(&mut successor).await else {
        panic!("the next session should inherit the committed claim");
    };
    assert_eq!(renewed.job_id, assignment.job_id);
    assert_eq!(renewed.attempt, 1);
    assert!(renewed.lease_id > lease.get());

    drop((successor, worker, replica));
    redis.close().await;
    fixture.close().await;
}

async fn drain_worker(fixture: &Fixture, worker: &mut FakeWorker) {
    let mut tx = fixture.db().pool().begin().await.expect("start disable");
    assert!(
        PgWorkers
            .set_disabled(
                &mut tx,
                "disabled",
                WorkerAvailability::Disabled {
                    reason: Some("test drain"),
                },
            )
            .await
            .expect("disable worker"),
        "the worker must change from enabled to disabled"
    );
    tx.commit().await.expect("commit disable");
    fixture.clock.advance(Duration::from_secs(61));
    worker
        .send(Request::Heartbeat(Heartbeat::default()))
        .await
        .expect("trigger registration refresh");
    assert!(matches!(reply(worker).await, Reply::Drain(_)));
}

#[tokio::test]
async fn queued_claim_is_withdrawn_by_drain() {
    const WORKER: &str = "disabled";
    let fixture = Fixture::start().await;
    let id = fixture.enqueue("queued").await;
    let redis = TestRedis::start().await;
    let cache = redis.redis();
    let replica = fixture.replica(Some(cache.clone())).await;
    let (mut worker, welcome) = replica.connect(WORKER_BEARER, hello(WORKER, 1)).await;
    let hooks = lane_hooks(&replica.gateway);
    let mut gate = hooks.hold_next_batch();
    ready(&worker, 1).await;
    entered(&mut gate).await;
    let generation = registration_generation(cache, WORKER).await;
    let key = format!("{WORKER}:{generation}");
    let withdrawn = json!({"session": welcome.session_id, "accepting": false});
    assert_eq!(
        availability_hint(cache, &key).await,
        json!({"session": welcome.session_id, "accepting": true})
    );
    drain_worker(&fixture, &mut worker).await;
    assert_eq!(availability_hint(cache, &key).await, withdrawn);
    gate.release();
    timeout(DEADLINE, hooks.wait_for_batches(1))
        .await
        .expect("the drained request left the lane");
    assert_eq!(hooks.scan_counts(), (0, 0));
    assert_unclaimed(&fixture, id).await;

    ready(&worker, 1).await;
    worker
        .send(Request::Heartbeat(Heartbeat::default()))
        .await
        .expect("report after a late Ready on the drained session");
    // A second Hello terminates the stream only after the late Ready and
    // heartbeat were processed, without relying on a quiet receive timeout.
    worker
        .send(Request::Hello(hello(WORKER, 1)))
        .await
        .expect("send a terminal marker on the ordered stream");
    let rejected = timeout(DEADLINE, worker.recv())
        .await
        .expect("the gateway processed the terminal marker")
        .expect_err("no assignment should precede the rejection of a second Hello");
    assert_eq!(rejected.code(), Code::InvalidArgument);
    let document = cache
        .heartbeat(WORKER)
        .await
        .expect("read worker heartbeat")
        .expect("the drained worker still sends heartbeats");
    let document: Value = serde_json::from_str(&document).expect("decode worker heartbeat");
    assert_eq!(document["accepting"], false);
    assert_eq!(document["generation"], generation);
    assert_eq!(availability_hint(cache, &key).await, withdrawn);

    drop((worker, replica));
    redis.close().await;
    fixture.close().await;
}

#[tokio::test]
async fn committed_claim_after_drain_is_released() {
    let fixture = Fixture::start().await;
    let id = fixture.enqueue("drained").await;
    let replica = fixture.replica(None).await;
    let mut worker = replica.worker("disabled", 1).await;
    let mut gate = lane_hooks(&replica.gateway).hold_next_claim();
    ready(&worker, 1).await;
    entered(&mut gate).await;
    assert_eq!(fixture.location(id).await.state, BuildJobState::Dispatched);

    drain_worker(&fixture, &mut worker).await;
    gate.release();
    timeout(DEADLINE, async {
        loop {
            let inputs = dispatch_inputs(&fixture, id).await;
            if inputs.state == BuildJobState::Scheduled {
                assert_eq!(inputs.job.attempt.get(), 1);
                assert_eq!(inputs.lease_id, None);
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the dispatcher requeued the committed claim without waiting for expiry");
    assert!(
        timeout(Duration::from_millis(100), worker.recv())
            .await
            .is_err(),
        "the drained worker must remain connected without an assignment"
    );

    drop((worker, replica));
    fixture.close().await;
}

#[tokio::test]
async fn badhost_for_one_worker_does_not_exhaust_the_arch() {
    let fixture = Fixture::start().await;
    let id = fixture.enqueue("badhost").await;
    let replica = fixture.replica(None).await;
    let mut first = replica.worker("badhost-first", 1).await;
    let mut second = replica.worker("badhost-second", 1).await;
    let original = assign(&mut first).await;
    let hooks = lane_hooks(&replica.gateway);
    let request = rpc_request(
        CommitResultRequest {
            outcome: JobOutcome::Badhost.into(),
            boot_failure: None,
            ..failed_result(&original)
        },
        WORKER_BEARER,
        Some(&original.capability_token),
    )
    .expect("build BADHOST result");
    let result = replica
        .rpc()
        .commit_result(request)
        .await
        .expect("publish BADHOST result");
    assert_eq!(
        result.into_inner().status,
        i32::from(CommitResultStatus::Accepted)
    );
    assert_eq!(fixture.location(id).await.state, BuildJobState::Scheduled);
    first
        .send(Request::JobFinished(JobFinished {
            job_id: original.job_id,
            attempt: original.attempt,
            outcome: JobOutcome::Badhost.into(),
            committed: true,
        }))
        .await
        .expect("report finished BADHOST attempt");

    let mut gate = hooks.hold_next_batch();
    ready(&first, 1).await;
    entered(&mut gate).await;
    ready(&second, 1).await;
    timeout(DEADLINE, hooks.wait_for_requests(3))
        .await
        .expect("both workers enqueued their requests in order");
    gate.release();
    let reassigned = timeout(Duration::from_secs(2), assigned(&mut second))
        .await
        .expect("the eligible worker is not deferred to the idle poll");
    assert_eq!(reassigned.job_id, original.job_id);
    assert_eq!(reassigned.attempt, 2);

    drop((first, second, replica));
    fixture.close().await;
}

#[tokio::test]
async fn a_worker_with_outstanding_credit_can_claim_after_badhost_clear() {
    const WORKER: &str = "pool:clear-badhost";
    let fixture = Fixture::start().await;
    let replica = fixture.replica(None).await;
    let mut worker = replica.worker(WORKER, 1).await;
    let id = fixture.enqueue("badhost-clear").await;
    let initial = assign(&mut worker).await;
    let request = rpc_request(
        CommitResultRequest {
            outcome: JobOutcome::Badhost.into(),
            boot_failure: None,
            ..failed_result(&initial)
        },
        WORKER_BEARER,
        Some(&initial.capability_token),
    )
    .expect("build BADHOST result");
    let result = replica
        .rpc()
        .commit_result(request)
        .await
        .expect("publish BADHOST result");
    assert_eq!(
        result.into_inner().status,
        i32::from(CommitResultStatus::Accepted)
    );
    worker
        .send(Request::JobFinished(JobFinished {
            job_id: initial.job_id,
            attempt: initial.attempt,
            outcome: JobOutcome::Badhost.into(),
            committed: true,
        }))
        .await
        .expect("report finished BADHOST attempt");

    let hooks = lane_hooks(&replica.gateway);
    let (_, batches) = hooks.batch_counts();
    ready(&worker, 1).await;
    timeout(DEADLINE, hooks.wait_for_batches(batches + 1))
        .await
        .expect("dispatcher scanned with the exclusion still in effect");
    let before_clear = fixture.location(id).await;
    assert_eq!(before_clear.state, BuildJobState::Scheduled);
    assert_eq!(before_clear.job.attempt.get(), 1);

    let mut tx = fixture.db().pool().begin().await.expect("start clear");
    PgWorkers
        .clear_badhost(&mut tx, WORKER)
        .await
        .expect("clear worker exclusion")
        .expect("worker exists");
    tx.commit().await.expect("commit clear and wakeup");

    let retried = timeout(Duration::from_secs(2), assigned(&mut worker))
        .await
        .expect("worker reclaimed the job without another Ready or the idle poll");
    assert_eq!(retried.job_id, initial.job_id);
    assert_eq!(retried.attempt, initial.attempt + 1);
    assert_ne!(retried.lease_id, initial.lease_id);

    drop((worker, replica));
    fixture.close().await;
}

#[tokio::test]
async fn badhost_survives_reconnect_and_clears_after_worker_restart() -> anyhow::Result<()> {
    const WORKER: &str = "pool:restart-badhost";
    const ORIGINAL: &str = "original-process";
    let fixture = Fixture::start().await;
    let replica = fixture.replica(None).await;
    let mut profile = hello(WORKER, 1);
    profile.incarnation = Some(ORIGINAL.into());
    let (mut worker, _) = replica.connect(WORKER_BEARER, profile.clone()).await;
    let id = fixture.enqueue("badhost-restart").await;
    let initial = assign(&mut worker).await;
    let request = rpc_request(
        CommitResultRequest {
            outcome: JobOutcome::Badhost.into(),
            ..failed_result(&initial)
        },
        WORKER_BEARER,
        Some(&initial.capability_token),
    )?;
    let result = replica.rpc().commit_result(request).await?.into_inner();
    assert_eq!(result.status, i32::from(CommitResultStatus::Accepted));
    drop(worker);

    for incarnation in [Some(ORIGINAL), None, Some(ORIGINAL)] {
        // Observe this connection's first scan, not a previous session's rescan.
        let peer = fixture.replica(None).await;
        let hooks = lane_hooks(&peer.gateway);
        profile.incarnation = incarnation.map(str::to_owned);
        let (worker, _) = peer.connect(WORKER_BEARER, profile.clone()).await;
        ready(&worker, 1).await;
        timeout(DEADLINE, hooks.wait_for_batches(1)).await?;
        let location = fixture.location(id).await;
        assert_eq!(location.state, BuildJobState::Scheduled);
        assert_eq!(location.job.attempt.get(), initial.attempt);
    }

    profile.incarnation = Some("replacement-process".into());
    let (mut worker, _) = replica.connect(WORKER_BEARER, profile).await;
    let retried = assign(&mut worker).await;
    assert_eq!(retried.job_id, initial.job_id);
    assert_eq!(retried.attempt, initial.attempt + 1);
    assert_ne!(retried.lease_id, initial.lease_id);

    drop((worker, replica));
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn empty_arch_still_short_circuits() {
    let fixture = Fixture::start().await;
    let replica = fixture.replica(None).await;
    let first = replica.worker("empty-first", 1).await;
    let second = replica.worker("empty-second", 1).await;
    let third = replica.worker("empty-third", 1).await;
    let hooks = lane_hooks(&replica.gateway);
    let mut gate = hooks.hold_next_batch();
    ready(&first, 1).await;
    entered(&mut gate).await;
    ready(&second, 1).await;
    ready(&third, 1).await;
    timeout(DEADLINE, hooks.wait_for_requests(3))
        .await
        .expect("all three requests entered the same batch");
    gate.release();
    timeout(DEADLINE, hooks.wait_for_batches(1))
        .await
        .expect("lane answered the empty batch");
    assert_eq!(
        hooks.scan_counts(),
        (1, 1),
        "an empty architecture only needs a scan and one claimability check per batch"
    );

    drop((first, second, third, replica));
    fixture.close().await;
}

#[tokio::test]
async fn claim_survives_pool_exhaustion() {
    let fixture = Fixture::start().await;
    let id = fixture.enqueue("blocked-claim").await;
    let other = fixture.enqueue("deferred-claim").await;
    let db = limited_pool(&fixture).await;
    let replica = fixture.replica_with(db.clone(), settings()).await;
    let mut worker = replica.worker("blocked-claim", 1).await;
    let mut deferred = replica.worker("deferred-claim", 1).await;
    let held = tokio::try_join!(db.pool().acquire(), db.pool().acquire())
        .expect("hold every dispatcher pool connection");

    let hooks = lane_hooks(&replica.gateway);
    let mut gate = hooks.hold_next_batch();
    ready(&worker, 1).await;
    entered(&mut gate).await;
    ready(&deferred, 1).await;
    timeout(DEADLINE, hooks.wait_for_requests(2))
        .await
        .expect("both sessions requested work");
    gate.release();
    timeout(DEADLINE, hooks.wait_for_batches(1))
        .await
        .expect("claim lane answered while no connection was available");
    assert_eq!(
        hooks.scan_counts(),
        (1, 0),
        "only one pool timeout per batch"
    );
    assert!(
        timeout(Duration::from_secs(1), worker.recv())
            .await
            .is_err(),
        "the session must stay open while claims cannot reach PostgreSQL"
    );
    assert_eq!(fixture.location(id).await.state, BuildJobState::Scheduled);

    drop(held);
    let first = assigned(&mut worker).await;
    let second = assigned(&mut deferred).await;
    let mut jobs = [first.job_id, second.job_id];
    jobs.sort_unstable();
    assert_eq!(
        jobs,
        [id.get().cast_unsigned(), other.get().cast_unsigned()]
    );
    assert_eq!((first.attempt, second.attempt), (1, 1));

    drop((worker, deferred, replica, db));
    fixture.close().await;
}

#[tokio::test]
async fn heartbeat_survives_pool_exhaustion() {
    let fixture = Fixture::start().await;
    fixture.enqueue("blocked-heartbeat").await;
    let db = limited_pool(&fixture).await;
    let replica = fixture
        .replica_with(db.clone(), short_lease_settings())
        .await;
    let mut worker = replica.worker("blocked-heartbeat", 1).await;
    let assignment = assign(&mut worker).await;
    let deadline = OffsetDateTime::from_unix_timestamp(
        i64::try_from(assignment.lease_expires_at).expect("valid deadline"),
    )
    .expect("representable deadline");
    // Make the lease due for renewal without making registration refresh due.
    let advance = (deadline - time::Duration::seconds(6) - fixture.clock.now())
        .try_into()
        .expect("the fixture clock starts before the renewal window");
    fixture.clock.advance(advance);

    let held = tokio::try_join!(db.pool().acquire(), db.pool().acquire())
        .expect("hold every dispatcher pool connection");
    worker
        .send(heartbeat(&assignment))
        .await
        .expect("report a busy slot whose lease is due for renewal");
    assert!(
        timeout(Duration::from_secs(1), worker.recv())
            .await
            .is_err(),
        "a timed-out renewal must not end the worker session"
    );

    drop(held);
    let response = timeout(DEADLINE, async {
        loop {
            worker
                .send(heartbeat(&assignment))
                .await
                .expect("report the busy slot again");
            if let Ok(response) = timeout(Duration::from_millis(100), worker.recv()).await {
                break response;
            }
        }
    })
    .await
    .expect("renewal resumed after database backoff")
    .expect("the worker session remains open")
    .expect("the gateway sent a control message");
    let Reply::LeaseRenewed(renewal) = response else {
        panic!("the same worker session should renew its assignment");
    };
    assert_eq!(renewal.job_id, assignment.job_id);
    assert_eq!(renewal.attempt, assignment.attempt);
    assert_eq!(renewal.lease_id, assignment.lease_id);
    assert!(renewal.lease_expires_at > assignment.lease_expires_at);

    drop((worker, replica, db));
    fixture.close().await;
}

#[tokio::test]
async fn invalid_buildinfo_is_released_without_ending_session() {
    let fixture = Fixture::start().await;
    let invalid = fixture
        .jobs
        .enqueue_with_buildinfo(
            "missing-srcmd5",
            false,
            r#"<buildinfo project="Test" repository="standard" package="missing-srcmd5"><arch>x86_64</arch></buildinfo>"#,
        )
        .await
        .expect("schedule buildinfo without a source checksum");
    let valid = fixture.enqueue("valid-after-invalid").await;
    let replica = fixture.replica(None).await;
    let mut worker = replica.worker("survives-invalid", 1).await;
    let assignment = assign(&mut worker).await;
    assert_eq!(assignment.job_id, valid.get().cast_unsigned());
    assert_eq!(assignment.attempt, 1);

    let inputs = dispatch_inputs(&fixture, invalid).await;
    assert_eq!(inputs.state, BuildJobState::Scheduled);
    assert_eq!(inputs.lease_id, None);
    let mut conn = fixture
        .db()
        .pool()
        .acquire()
        .await
        .expect("read exhausted jobs");
    let exhausted = PgBuildJobs
        .exhausted(&mut conn, &fixture.jobs.target.arch, 2)
        .await
        .expect("list jobs ready for scheduler failure");
    assert_eq!(
        exhausted,
        [inputs.job],
        "the invalid job should have reached its attempt cap"
    );

    drop((conn, worker, replica));
    fixture.close().await;
}
