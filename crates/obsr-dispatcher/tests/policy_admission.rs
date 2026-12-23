#![cfg(feature = "testing")]
#![allow(clippy::unwrap_used, reason = "assert fixture operations succeed")]

mod common;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use obsr_db::build::scheduling::list_target_jobs;
use obsr_db::testing::TestRedis;
use obsr_dispatcher::{
    reaper,
    testing::{FaultLiveness, WORKER_BEARER, gateway, hello, lane_hooks, settings},
};
use obsr_model::types::WaitReason;
use obsr_proto::worker::v1::{ExecutionClass, Heartbeat, Ready, session_request::Message};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use common::{DEADLINE, Fixture, assign};

#[tokio::test]
async fn vm_job_waits_for_a_vm_and_clears_its_reason_when_claimed() {
    let fixture = Fixture::start().await;
    let redis = TestRedis::start().await;
    let redis_client = redis.redis();
    let replica = fixture.replica(Some(redis_client.clone())).await;
    let id = fixture.enqueue("requires-vm").await;
    let mut podman = hello("container", 1);
    podman.sandbox = "podman".into();
    podman.protocol_revision = 2;
    podman.execution_class = ExecutionClass::Container.into();
    let (mut container, _) = replica.connect(WORKER_BEARER, podman).await;
    container
        .send(Message::Heartbeat(Heartbeat::default()))
        .await
        .unwrap();
    timeout(DEADLINE, async {
        while redis_client.heartbeat("container").await.unwrap().is_none() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("container heartbeat");

    let leader = tokio::spawn(reaper::run(replica.gateway.clone()));
    let mut conn = fixture.db().pool().acquire().await.unwrap();
    timeout(DEADLINE, async {
        loop {
            let jobs = list_target_jobs(&mut conn, &fixture.jobs.target)
                .await
                .unwrap();
            if jobs
                .iter()
                .any(|job| job.job.id == id && job.wait_reason == Some(WaitReason::Isolation))
            {
                break;
            }
            assert!(jobs.iter().all(|job| job.job.attempt.get() == 0));
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("leader classifies the unmatched VM job");

    // A claim scan can lock the row even when policy rejects the worker.
    // Offer credit only after maintenance has classified the unlocked row.
    let hooks = lane_hooks(&replica.gateway);
    container
        .send(Message::Ready(Ready {
            free_slots: 1,
            free: None,
        }))
        .await
        .unwrap();
    timeout(DEADLINE, hooks.wait_for_batches(1))
        .await
        .expect("container completed a claim batch");
    assert_eq!(fixture.location(id).await.job.attempt.get(), 0);

    let (mut vm, welcome) = replica.connect(WORKER_BEARER, hello("legacy-kvm", 1)).await;
    assert_eq!(welcome.protocol_revision, 1);
    let assignment = assign(&mut vm).await;
    assert_eq!(assignment.job_id, u64::try_from(id.get()).unwrap());
    let jobs = list_target_jobs(&mut conn, &fixture.jobs.target)
        .await
        .unwrap();
    let job = jobs.iter().find(|job| job.job.id == id).unwrap();
    assert_eq!(job.worker_id.as_deref(), Some("legacy-kvm"));
    assert_eq!(job.wait_reason, None);
    assert!(
        timeout(Duration::from_millis(30), container.recv())
            .await
            .is_err()
    );

    drop((conn, container, vm, replica));
    leader.await.unwrap();
    redis.close().await;
    fixture.close().await;
}

#[tokio::test]
async fn reaper_classifies_wait_reasons_across_multiple_batches() {
    // Two full 256-job batches and one job in the final partial batch.
    const JOB_COUNT: usize = 2 * 256 + 1;
    let fixture = Fixture::start().await;
    let mut seeded = HashSet::with_capacity(JOB_COUNT);
    for index in 0..JOB_COUNT {
        seeded.insert(fixture.enqueue(&format!("no-worker-{index}")).await);
    }

    let shutdown = CancellationToken::new();
    let gateway = gateway(
        fixture.db().clone(),
        None,
        settings(),
        fixture.clock.clone(),
        Arc::new(FaultLiveness::new()),
        shutdown.clone(),
    )
    .await
    .expect("start dispatcher gateway without workers");
    let leader = tokio::spawn(reaper::run(gateway));

    let mut classified = 0;
    let result = timeout(DEADLINE, async {
        let mut conn = fixture.db().pool().acquire().await.unwrap();
        loop {
            classified = list_target_jobs(&mut conn, &fixture.jobs.target)
                .await
                .unwrap()
                .iter()
                .filter(|job| {
                    seeded.contains(&job.job.id) && job.wait_reason == Some(WaitReason::NoWorker)
                })
                .count();
            if classified == JOB_COUNT {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;

    shutdown.cancel();
    leader.await.unwrap();
    fixture.close().await;
    assert!(
        result.is_ok(),
        "only {classified} of {JOB_COUNT} seeded jobs had a NoWorker wait reason before the deadline"
    );
}
