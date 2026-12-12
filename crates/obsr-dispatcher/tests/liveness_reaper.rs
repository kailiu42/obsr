#![cfg(feature = "testing")]

mod common;

use std::time::Duration;

use common::{DEADLINE, Fixture, assign, commit, heartbeat, reply, resume};
use obsr_db::build::jobs::BuildJobState;
use obsr_db::build::{BuildError, ReaperEpoch};
use obsr_db::testing::{TestRedis, expire_build_job_lease, terminate_advisory_lock_holder};
use obsr_dispatcher::reaper;
use obsr_dispatcher::testing::{WORKER_BEARER, hello};
use obsr_proto::worker::v1::CancelMode;
use obsr_proto::worker::v1::session_response::Message;
use tokio::time::{sleep, timeout};
use tonic::Code;

#[tokio::test]
async fn live_heartbeat_delays_reaping_then_the_new_leader_fences_the_old_attempt() {
    let fixture = Fixture::start().await;
    let redis = TestRedis::start().await;
    let a = fixture.replica(Some(redis.redis().clone())).await;
    let b = fixture.replica(Some(redis.redis().clone())).await;
    let id = fixture.enqueue("reap").await;
    let mut crashed = a.worker("crashed", 1).await;
    let abandoned = assign(&mut crashed).await;
    crashed
        .send(heartbeat(&abandoned))
        .await
        .expect("report the busy assignment");
    timeout(DEADLINE, async {
        loop {
            if redis
                .redis()
                .heartbeat("crashed")
                .await
                .expect("read Redis heartbeat")
                .is_some()
            {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("busy heartbeat was written before the worker disconnected");
    drop(crashed);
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

    let mut old_worker = hello("crashed", 1);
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
