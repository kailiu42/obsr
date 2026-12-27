use std::{num::NonZeroU16, time::Duration};

use obsr_db::yocto::{
    planning::TaskState,
    plans::{self, PlanIndex},
    rebuilds::{pending_rebuilds, request_rebuild},
    results::{enqueue_wave, unsettled_job},
    tasks::{self, Completion, TaskKind},
};
use obsr_model::{types::MultibuildName, yocto::YoctoJobMode};
use serde_json::json;
use sqlx::PgConnection;
use tokio::{sync::Barrier, time::timeout};

use super::{A, B, DEADLINE, Fixture, job, plan_unit, signature, spec, unit};

async fn pending(conn: &mut PgConnection, f: &Fixture) -> Vec<MultibuildName> {
    pending_rebuilds(conn, &f.target)
        .await
        .expect("read pending rebuild requests")
        .into_iter()
        .map(|(unit, _)| unit)
        .collect()
}

#[tokio::test]
async fn a_wave_consumes_only_requests_covered_by_its_plan() {
    let f = Fixture::new().await;
    let mut tx = f.pool().begin().await.unwrap();
    let generation = request_rebuild(
        &mut tx,
        &f.epoch,
        &f.target,
        &[unit("a"), unit("b"), unit("b"), unit("c")],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let mut tx = f.pool().begin().await.unwrap();
    let task_id = plans::start_plan(
        &mut tx,
        &f.epoch,
        &f.target,
        generation,
        f.context,
        NonZeroU16::MIN,
    )
    .await
    .unwrap()
    .unwrap();
    let task = tasks::claim(&mut tx, TaskKind::Plan, 1, Duration::from_secs(30))
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(task.lease.task_id, task_id);
    let blob = signature(B);
    tasks::complete(
        &mut tx,
        task.lease,
        Completion::Planned {
            blob_sha256: &blob,
            stats: &json!({}),
        },
    )
    .await
    .unwrap();
    let plan = plans::ingest(
        &mut tx,
        &f.epoch,
        &f.target,
        task_id,
        Some(PlanIndex {
            blob_sha256: &blob,
            units: &[plan_unit("a", A), plan_unit("b", B), plan_unit("c", A)],
        }),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let units = [unit("a"), unit("b")];
    let wave = [job("batch", &units)];
    let spec = spec(plan, YoctoJobMode::Batch);

    // Refresh a request after the scheduler has selected the plan and units.
    let mut tx = f.pool().begin().await.unwrap();
    assert_eq!(
        pending(&mut tx, &f).await,
        [unit("a"), unit("b"), unit("c")],
    );
    assert_eq!(
        request_rebuild(&mut tx, &f.epoch, &f.target, &[unit("b")])
            .await
            .unwrap(),
        generation + 1,
    );
    tx.commit().await.unwrap();

    let mut tx = f.pool().begin().await.unwrap();
    assert_eq!(
        plans::dispatched_rounds(&mut tx, &f.target, f.context)
            .await
            .unwrap(),
        0,
    );
    enqueue_wave(&mut tx, &f.epoch, &f.target, &spec, &wave)
        .await
        .unwrap();
    assert_eq!(pending(&mut tx, &f).await, [unit("b"), unit("c")]);
    tx.rollback().await.unwrap();

    let mut tx = f.pool().begin().await.unwrap();
    assert_eq!(
        pending(&mut tx, &f).await,
        [unit("a"), unit("b"), unit("c")],
    );
    assert!(!unsettled_job(&mut tx, &f.target).await.unwrap());

    // A request arriving while the wave holds the target lock must survive its commit.
    let ready = Barrier::new(2);
    timeout(DEADLINE, async {
        tokio::join!(
            async {
                enqueue_wave(&mut tx, &f.epoch, &f.target, &spec, &wave)
                    .await
                    .unwrap();
                assert_eq!(pending(&mut tx, &f).await, [unit("b"), unit("c")]);
                ready.wait().await;
                tx.commit().await.unwrap();
            },
            async {
                let mut request = f.pool().begin().await.unwrap();
                ready.wait().await;
                assert_eq!(
                    request_rebuild(&mut request, &f.epoch, &f.target, &[unit("a")])
                        .await
                        .unwrap(),
                    generation + 2,
                );
                request.commit().await.unwrap();
            },
        )
    })
    .await
    .expect("wave and rebuild request finish without a lock cycle");
    let mut conn = f.pool().acquire().await.unwrap();
    assert_eq!(
        pending(&mut conn, &f).await,
        [unit("a"), unit("b"), unit("c")],
    );
    assert!(unsettled_job(&mut conn, &f.target).await.unwrap());
    let history = plans::dispatch_history(&mut conn, &f.target, f.context)
        .await
        .unwrap();
    assert_eq!(history.cycle.rebuild_generation, generation);
    assert_eq!(history.rounds.unwrap().batch_rounds, 1);
    assert_eq!(
        plans::dispatched_rounds(&mut conn, &f.target, f.context)
            .await
            .unwrap(),
        1,
    );
    drop(conn);
    f.db.close().await;
}

#[tokio::test]
async fn scheduling_reads_keep_contexts_separate_and_fetch_cursor_exclusive() {
    let f = Fixture::new().await;
    let plan = f.install_plan(1, 0, &[("a", A)]).await;
    let units = [unit("a")];
    f.enqueue(plan, &[job("batch", &units)]).await.unwrap();

    let mut tx = f.pool().begin().await.unwrap();
    let other = tasks::store_context(&mut tx, &f.target, &signature(B), &json!({}))
        .await
        .unwrap();
    let first = tasks::enqueue(&mut tx, TaskKind::Fetch, f.context, NonZeroU16::MIN)
        .await
        .unwrap();
    let lease = tasks::claim(&mut tx, TaskKind::Fetch, 1, Duration::from_secs(30))
        .await
        .unwrap()[0]
        .lease;
    tasks::complete(&mut tx, lease, Completion::Succeeded(&json!({})))
        .await
        .unwrap();
    assert_eq!(
        tasks::latest_fetch(&mut tx, &f.target, f.context, 0)
            .await
            .unwrap(),
        Some((first, TaskState::Succeeded)),
    );
    let newest = tasks::enqueue(&mut tx, TaskKind::Fetch, f.context, NonZeroU16::MIN)
        .await
        .unwrap();
    tasks::enqueue(&mut tx, TaskKind::Resolve, f.context, NonZeroU16::MIN)
        .await
        .unwrap();
    let other_fetch = tasks::enqueue(&mut tx, TaskKind::Fetch, other, NonZeroU16::MIN)
        .await
        .unwrap();
    assert_eq!(
        tasks::latest_fetch(&mut tx, &f.target, f.context, first)
            .await
            .unwrap(),
        Some((newest, TaskState::Pending)),
    );
    assert_eq!(
        tasks::latest_fetch(&mut tx, &f.target, f.context, newest)
            .await
            .unwrap(),
        None,
    );
    assert_eq!(
        tasks::latest_fetch(&mut tx, &f.target, other, newest)
            .await
            .unwrap(),
        Some((other_fetch, TaskState::Pending)),
    );
    assert_eq!(
        plans::dispatched_rounds(&mut tx, &f.target, other)
            .await
            .unwrap(),
        0,
    );
    tx.commit().await.unwrap();
    f.db.close().await;
}
