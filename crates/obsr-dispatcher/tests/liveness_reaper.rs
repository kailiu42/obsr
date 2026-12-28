#![cfg(feature = "testing")]

mod common;

use std::time::Duration;

use common::{DEADLINE, Fixture, assign, commit, heartbeat, reply, resume};
use obsr_db::build::jobs::BuildJobState;
use obsr_db::build::{BuildError, ReaperEpoch};
use obsr_db::redis::{Redis, WorkerBuildSnapshot};
use obsr_db::testing::{TestRedis, expire_build_job_lease, terminate_advisory_lock_holder};
use obsr_dispatcher::reaper;
use obsr_dispatcher::testing::{WORKER_BEARER, hello};
use obsr_proto::worker::v1::session_request::Message as WorkerMessage;
use obsr_proto::worker::v1::session_response::Message;
use obsr_proto::worker::v1::{CancelMode, CrateVersion, Heartbeat, Ready, SlotState, SlotStatus};
use serde_json::{Value, json};
use tokio::time::{sleep, timeout};
use tonic::Code;

async fn build_snapshot(
    redis: &Redis,
    worker: &str,
    ready: impl Fn(&WorkerBuildSnapshot) -> bool,
) -> WorkerBuildSnapshot {
    timeout(DEADLINE, async {
        loop {
            let snapshots = redis
                .worker_build_snapshots(&[worker])
                .await
                .expect("read worker build cache");
            if let Some(snapshot) = snapshots.into_iter().flatten().next()
                && ready(&snapshot)
            {
                return snapshot;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("observe the worker build cache update")
}

async fn availability_hint(redis: &Redis, worker: &str, generation: i64) -> Value {
    let hint = redis
        .get_cache("worker-availability", 1, &format!("{worker}:{generation}"))
        .await
        .expect("read worker availability")
        .expect("the session publishes availability for its generation");
    serde_json::from_slice(&hint).expect("decode worker availability")
}

#[tokio::test]
async fn registration_and_idle_heartbeat_publish_status_without_requiring_valid_metadata() {
    const WORKER: &str = "build-metadata-worker";
    const COMMIT: &str = "012345abcdef";
    let fixture = Fixture::start().await;
    let redis = TestRedis::start().await;
    let cache = redis.redis();
    let a = fixture.replica(Some(cache.clone())).await;
    let b = fixture.replica(Some(cache.clone())).await;

    let mut reported = hello(WORKER, 1);
    reported.worker_version = "1.2.3".into();
    reported.git_commit = COMMIT.into();
    reported.crates.push(CrateVersion {
        name: "obsr-proto".into(),
        version: "1.2.3".into(),
    });
    let (mut worker, welcome) = a.connect(WORKER_BEARER, reported.clone()).await;
    let registered = build_snapshot(cache, WORKER, |_| true).await;
    let metadata = registered.metadata.expect("valid Hello was published");
    assert_eq!(metadata.git_commit, COMMIT);
    assert_eq!(metadata.crates[0].name, "obsr-proto");
    assert_eq!(metadata.crates[0].version, "1.2.3");
    assert_eq!(registered.last_seen_at, None);
    assert!(!registered.online);
    assert_eq!(
        availability_hint(cache, WORKER, registered.generation).await,
        json!({"session": welcome.session_id, "accepting": false})
    );
    assert_eq!(cache.heartbeat(WORKER).await.expect("read heartbeat"), None);

    worker
        .send(WorkerMessage::Ready(Ready {
            free_slots: 1,
            free: None,
        }))
        .await
        .expect("advertise capacity in the original registration");
    worker
        .send(WorkerMessage::Heartbeat(Heartbeat {
            slots: vec![SlotStatus {
                state: SlotState::Idle.into(),
                ..SlotStatus::default()
            }],
        }))
        .await
        .expect("report an idle slot");
    let seen = build_snapshot(cache, WORKER, |snapshot| snapshot.last_seen_at.is_some()).await;
    assert_eq!(seen.generation, registered.generation);
    assert!(seen.online);
    assert_eq!(seen.metadata.as_ref(), Some(&metadata));
    assert_eq!(
        availability_hint(cache, WORKER, seen.generation).await,
        json!({"session": welcome.session_id, "accepting": true})
    );

    // Supersede a session that never sent Ready(0). The successor can still
    // dispatch work without inheriting the old session's build status.
    reported.crates[0].name = "obsr-not-in-workspace".into();
    let (mut replacement, successor) = b.connect(WORKER_BEARER, reported).await;
    let replaced = build_snapshot(cache, WORKER, |snapshot| {
        snapshot.generation > seen.generation
    })
    .await;
    assert_eq!(replaced.metadata, None);
    assert_eq!(replaced.last_seen_at, None);
    assert!(!replaced.online);
    assert_eq!(
        availability_hint(cache, WORKER, replaced.generation).await,
        json!({"session": successor.session_id, "accepting": false})
    );
    let superseded = timeout(DEADLINE, worker.recv())
        .await
        .expect("the old session terminates after supersession")
        .expect_err("the old session receives a terminal status");
    assert_eq!(superseded.code(), Code::Unavailable);
    assert_eq!(
        availability_hint(cache, WORKER, seen.generation).await,
        json!({"session": welcome.session_id, "accepting": false})
    );
    let id = fixture.enqueue("invalid-build-metadata").await;
    assert_eq!(
        assign(&mut replacement).await.job_id,
        u64::try_from(id.get()).expect("fixture job has a positive ID")
    );
    assert_eq!(
        availability_hint(cache, WORKER, replaced.generation).await,
        json!({"session": successor.session_id, "accepting": true})
    );

    let legacy = a.worker("legacy-build-worker", 1).await;
    legacy
        .send(WorkerMessage::Heartbeat(Heartbeat::default()))
        .await
        .expect("report a heartbeat from a worker without build metadata");
    let legacy_status = build_snapshot(cache, "legacy-build-worker", |snapshot| {
        snapshot.last_seen_at.is_some()
    })
    .await;
    assert_eq!(legacy_status.metadata, None);
    assert!(legacy_status.online);

    drop((worker, replacement, legacy, a, b));
    redis.close().await;
    fixture.close().await;
}

#[tokio::test]
async fn live_heartbeat_delays_reaping_then_the_new_leader_fences_the_old_attempt() {
    const WORKER: &str = "crashed";
    let fixture = Fixture::start().await;
    let redis = TestRedis::start().await;
    let a = fixture.replica(Some(redis.redis().clone())).await;
    let b = fixture.replica(Some(redis.redis().clone())).await;
    let id = fixture.enqueue("reap").await;
    let cache = redis.redis();
    let (mut crashed, welcome) = a.connect(WORKER_BEARER, hello(WORKER, 1)).await;
    let abandoned = assign(&mut crashed).await;
    crashed
        .send(heartbeat(&abandoned))
        .await
        .expect("report the busy assignment");
    let last_heartbeat = timeout(DEADLINE, async {
        loop {
            if let Some(document) = cache.heartbeat(WORKER).await.expect("read Redis heartbeat") {
                break document;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("busy heartbeat was written before the worker disconnected");
    let document: Value = serde_json::from_str(&last_heartbeat).expect("decode heartbeat");
    let generation = document["generation"]
        .as_i64()
        .expect("heartbeat generation");
    assert_eq!(document["session"], welcome.session_id);
    assert_eq!(document["accepting"], true);

    // The transport can close before the gateway handles the final Ready(0).
    // Readiness still needs to be withdrawn without changing liveness.
    crashed
        .send(WorkerMessage::Ready(Ready::default()))
        .await
        .expect("withdraw before disconnecting");
    drop(crashed);
    timeout(DEADLINE, async {
        while availability_hint(cache, WORKER, generation).await["accepting"] != false {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("observe withdrawal after disconnect without a follow-up heartbeat");
    assert_eq!(
        cache.heartbeat(WORKER).await.expect("read heartbeat"),
        Some(last_heartbeat),
        "withdrawing availability must not replace the liveness document"
    );
    assert!(
        expire_build_job_lease(fixture.db().pool(), id)
            .await
            .expect("expire abandoned PG lease")
    );

    let (former_leader, former) = fixture.elect_reaper("replica-a").await;
    reaper::tick(&a.gateway, &former)
        .await
        .expect("scan with a recent heartbeat");
    assert_eq!(fixture.location(id).await.state, BuildJobState::Dispatched);

    fixture.advance_past_heartbeat_ttl();
    assert!(
        terminate_advisory_lock_holder(&fixture.test, "leader", ReaperEpoch::ELECTION_NAME)
            .await
            .expect("terminate the old reaper's PostgreSQL session")
            .is_some()
    );
    let (new_leader, new_epoch) = fixture.elect_reaper("replica-b").await;
    assert!(new_epoch.epoch > former.epoch);
    assert!(matches!(
        reaper::tick(&a.gateway, &former).await,
        Err(BuildError::Fenced)
    ));
    assert_eq!(fixture.location(id).await.state, BuildJobState::Dispatched);
    reaper::tick(&b.gateway, &new_epoch)
        .await
        .expect("reap expired, silent assignment");
    assert_eq!(fixture.location(id).await.state, BuildJobState::Scheduled);

    let mut replacement = b.worker("replacement", 1).await;
    let current = assign(&mut replacement).await;
    assert_eq!(current.job_id, abandoned.job_id);
    assert_eq!(current.attempt, abandoned.attempt + 1);
    assert!(current.lease_id > abandoned.lease_id);
    let stale = commit(&a, &abandoned)
        .await
        .expect_err("the old attempt cannot publish");
    assert_eq!(stale.code(), Code::FailedPrecondition);

    let mut old_worker = hello(WORKER, 1);
    old_worker.resume.push(resume(&abandoned));
    let (mut reconnected, _) = a.connect(WORKER_BEARER, old_worker).await;
    let Message::CancelJob(cancel) = reply(&mut reconnected).await else {
        panic!("a reaped assignment must not be resumed");
    };
    assert_eq!(cancel.job_id, abandoned.job_id);
    assert_eq!(cancel.attempt, abandoned.attempt);
    assert_eq!(cancel.mode, CancelMode::Discard as i32);

    drop((reconnected, replacement, new_leader, former_leader, a, b));
    redis.close().await;
    fixture.close().await;
}
