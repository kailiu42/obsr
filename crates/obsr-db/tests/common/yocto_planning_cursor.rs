use super::{LEASE, attempts, claim, digest, expire, finish, json, other_arch, set_epoch, setup};
use obsr_db::build::{BuildError, SchedulerEpoch, Target};
use obsr_db::yocto::{
    planning::{self, Input, InputAction, PlanReceipt, Reconcile, Snapshot, TaskState, Version},
    plans::{self, PlanError},
    tasks::{self, Completion, TaskKind, TaskLease},
};
use sqlx::PgPool;

async fn read(pool: &PgPool, target: &Target) -> Snapshot {
    planning::snapshot(&mut pool.acquire().await.expect("connection"), target)
        .await
        .expect("read planning snapshot")
        .expect("existing target")
}

async fn apply(
    pool: &PgPool,
    epoch: &SchedulerEpoch,
    target: &Target,
    version: Option<Version>,
    action: InputAction<'_>,
) -> Result<Reconcile, PlanError> {
    let mut tx = pool.begin().await.expect("begin scheduler transaction");
    let outcome = planning::reconcile(&mut tx, epoch, target, version, action, attempts(1)).await;
    tx.commit().await.expect("commit scheduler transaction");
    outcome
}

async fn complete_resolve(pool: &PgPool, lease: TaskLease, completion: Completion<'_>) {
    let mut tx = pool.begin().await.expect("begin worker completion");
    tasks::complete(&mut tx, lease, completion)
        .await
        .expect("record resolve receipt");
    tx.commit().await.expect("commit resolve receipt");
}

#[tokio::test]
async fn resolve_single_flight_survives_newer_inputs_and_leader_turnover() {
    let (db, target, epoch) = setup().await;
    let pool = db.db().pool();
    let a_digest = digest("a");
    let a_inputs = json!({"layer":"A", "revision":"AUTOREV"});
    let a = Input {
        digest: &a_digest,
        inputs: &a_inputs,
    };
    let b_digest = digest("b");
    let b_inputs = json!({"layer":"B", "revision":"AUTOREV"});
    let b = Input {
        digest: &b_digest,
        inputs: &b_inputs,
    };

    let (one, two) = tokio::join!(
        apply(pool, &epoch, &target, None, InputAction::Resolve(a)),
        apply(pool, &epoch, &target, None, InputAction::Resolve(a)),
    );
    let id = match (one.expect("first event"), two.expect("duplicate event")) {
        (Reconcile::ResolveQueued(id), Reconcile::Stale)
        | (Reconcile::Stale, Reconcile::ResolveQueued(id)) => id,
        pair => panic!("expected single resolve, got {pair:?}"),
    };
    let pending = read(pool, &target).await;
    assert_eq!(
        pending
            .active_resolve
            .as_ref()
            .expect("pending resolve")
            .receipt
            .task_id,
        id
    );
    assert_eq!(
        apply(
            pool,
            &epoch,
            &target,
            Some(pending.version),
            InputAction::Resolve(a)
        )
        .await
        .expect("redelivery with fresh token"),
        Reconcile::Unchanged,
    );

    let mut worker = pool.begin().await.expect("begin worker claim");
    let lease = claim(&mut worker, TaskKind::Resolve).await.lease;
    assert_eq!(lease.task_id, id);
    worker.commit().await.expect("commit worker claim");
    let running = read(pool, &target).await;
    let task = running.active_resolve.expect("recover running claim");
    assert_eq!(task.state, TaskState::Running);
    assert_eq!(task.receipt.attempt, lease.attempt);
    assert_eq!(task.input.inputs, a_inputs);

    for input in [b, a] {
        let version = read(pool, &target).await.version;
        assert_eq!(
            apply(
                pool,
                &epoch,
                &target,
                Some(version),
                InputAction::Resolve(input)
            )
            .await
            .expect("replace pending intent"),
            Reconcile::Unchanged,
        );
    }
    let alt = other_arch(&target);
    assert!(
        planning::snapshot(&mut pool.acquire().await.expect("connection"), &alt)
            .await
            .expect("read alternate arch")
            .is_none()
    );

    let reported = json!({"revision":"old", "layer":"untrusted"});
    complete_resolve(pool, lease, Completion::Succeeded(&reported)).await;
    let after = read(pool, &target).await;
    let old = after.completed_resolve.expect("historical resolve receipt");
    assert_eq!(old.input.inputs, a_inputs);
    assert_eq!(old.output.as_ref(), Some(&reported));
    assert!(
        !after.resolve_consumable,
        "old A must not satisfy the newer A round"
    );

    let mut takeover = pool.begin().await.expect("begin leader takeover");
    let next = set_epoch(&mut takeover, &target, epoch.epoch + 1).await;
    takeover.commit().await.expect("commit leader takeover");
    assert!(matches!(
        apply(
            pool,
            &epoch,
            &target,
            Some(after.version.clone()),
            InputAction::Resume
        )
        .await,
        Err(PlanError::Scheduler(BuildError::Fenced))
    ));
    let fixed_digest = digest("c");
    let fixed_inputs = json!({"layer":"A","revision":"fixed"});
    let fixed = Input {
        digest: &fixed_digest,
        inputs: &fixed_inputs,
    };
    assert_eq!(
        apply(
            pool,
            &next,
            &target,
            Some(after.version.clone()),
            InputAction::Resolved {
                receipt: old.receipt,
                input: fixed
            }
        )
        .await
        .expect("reject stale resolve"),
        Reconcile::Stale,
    );
    let Reconcile::ResolveQueued(replacement) = apply(
        pool,
        &next,
        &target,
        Some(after.version),
        InputAction::Resume,
    )
    .await
    .expect("queue only latest inputs") else {
        panic!("expected replacement resolve")
    };
    assert_ne!(replacement, id);
    let mut worker = pool.begin().await.expect("begin replacement claim");
    let replacement_claim = claim(&mut worker, TaskKind::Resolve).await;
    assert_eq!(replacement_claim.lease.task_id, replacement);
    worker.commit().await.expect("commit replacement claim");
    complete_resolve(
        pool,
        replacement_claim.lease,
        Completion::Succeeded(&json!({"revision":"fixed"})),
    )
    .await;

    let resolved = read(pool, &target).await;
    assert!(resolved.resolve_consumable);
    let receipt = resolved
        .completed_resolve
        .expect("recover replacement receipt")
        .receipt;
    let Reconcile::PlanStarted(plan_task) = apply(
        pool,
        &next,
        &target,
        Some(resolved.version),
        InputAction::Resolved {
            receipt,
            input: fixed,
        },
    )
    .await
    .expect("start plan from matching result") else {
        panic!("expected plan task")
    };

    let mut worker = pool.begin().await.expect("begin plan claim");
    let plan = claim(&mut worker, TaskKind::Plan).await;
    assert_eq!(plan.lease.task_id, plan_task);
    let artifact = digest("d");
    finish(&mut worker, plan.lease, &artifact).await;
    worker.commit().await.expect("commit plan receipt");
    let ready = read(pool, &target).await;
    let pending_plan = ready.ready_plan.expect("recover ready plan from target");
    assert_eq!(pending_plan.task_id, plan_task);
    assert_eq!(pending_plan.generation, ready.state.requested_generation);
    assert_eq!(pending_plan.settled_at, ready.state.settle_seq);
    assert_eq!(pending_plan.input.inputs, fixed_inputs);
    assert_eq!(pending_plan.receipt, PlanReceipt::Artifact(artifact));

    assert!(matches!(
        apply(pool, &next, &target, Some(ready.version), InputAction::Poll)
            .await
            .expect("poll resolved inputs"),
        Reconcile::ResolveQueued(_),
    ));
    let mut worker = pool.begin().await.expect("claim poll task");
    let poll = claim(&mut worker, TaskKind::Resolve).await;
    worker.commit().await.expect("commit poll claim");
    complete_resolve(
        pool,
        poll.lease,
        Completion::Succeeded(&json!({"revision":"fixed"})),
    )
    .await;
    let polled = read(pool, &target).await;
    let receipt = polled.completed_resolve.expect("poll receipt").receipt;
    assert_eq!(
        apply(
            pool,
            &next,
            &target,
            Some(polled.version),
            InputAction::Resolved {
                receipt,
                input: fixed
            }
        )
        .await
        .expect("unchanged polling revision"),
        Reconcile::Unchanged,
    );
    let deduped = read(pool, &target).await;
    assert_eq!(deduped.state, ready.state);
    assert_eq!(
        deduped.effective.expect("same effective inputs").input.id,
        pending_plan.input.context_id
    );
    assert!(!deduped.resolve_consumable);
    db.close().await;
}

#[tokio::test]
async fn legacy_resolve_cannot_authorize_a_plan_and_cancelled_resolve_can_be_replaced() {
    let (db, target, epoch) = setup().await;
    let pool = db.db().pool();
    let checksum = digest("e");
    let inputs = json!({"revision":"AUTOREV","trusted":true});
    let input = Input {
        digest: &checksum,
        inputs: &inputs,
    };
    let mut legacy = pool.begin().await.expect("legacy transaction");
    let id = tasks::store_context(&mut legacy, &target, &checksum, &inputs)
        .await
        .expect("input");
    let initial = tasks::enqueue(&mut legacy, TaskKind::Resolve, id, attempts(1))
        .await
        .expect("legacy resolve");
    assert_eq!(
        tasks::enqueue(&mut legacy, TaskKind::Resolve, id, attempts(1))
            .await
            .expect("deduplicate legacy resolve"),
        initial
    );
    let other_context = tasks::store_context(&mut legacy, &target, &digest("f"), &json!({}))
        .await
        .expect("distinct input");
    assert!(matches!(
        tasks::enqueue(&mut legacy, TaskKind::Resolve, other_context, attempts(1)).await,
        Err(tasks::TaskError::ResolveInFlight)
    ));
    legacy.commit().await.expect("persist historical task");
    let mut tx = pool.begin().await.expect("claim historical task");
    let lease = claim(&mut tx, TaskKind::Resolve).await.lease;
    tx.commit().await.expect("persist claim");
    complete_resolve(
        pool,
        lease,
        Completion::Succeeded(&json!({"revision":"legacy"})),
    )
    .await;
    let legacy = read(pool, &target).await;
    assert!(!legacy.resolve_consumable);
    let first = apply(
        pool,
        &epoch,
        &target,
        Some(legacy.version),
        InputAction::Resolve(input),
    )
    .await
    .expect("register new resolve round");
    let Reconcile::ResolveQueued(first) = first else {
        panic!("expected new resolve")
    };
    let mut tx = pool.begin().await.expect("claim new resolve");
    let lease = claim(&mut tx, TaskKind::Resolve).await.lease;
    assert_eq!(lease.task_id, first);
    expire(&mut tx, lease).await;
    assert_eq!(
        tasks::reap_expired(&mut tx, 1)
            .await
            .expect("cancel exhausted resolve"),
        1
    );
    tx.commit().await.expect("commit cancellation");

    let cancelled = read(pool, &target).await;
    assert!(!cancelled.resolve_consumable);
    assert_eq!(
        cancelled.completed_resolve.expect("cancelled task").state,
        TaskState::Cancelled
    );
    let mut tx = pool.begin().await.expect("begin rollback test");
    assert!(matches!(
        planning::reconcile(
            &mut tx,
            &epoch,
            &target,
            Some(cancelled.version.clone()),
            InputAction::Resume,
            attempts(1)
        )
        .await
        .expect("queue replacement inside caller transaction"),
        Reconcile::ResolveQueued(_)
    ));
    tx.rollback().await.expect("discard scheduler transition");
    let retry = apply(
        pool,
        &epoch,
        &target,
        Some(cancelled.version),
        InputAction::Resume,
    )
    .await
    .expect("retry discarded scheduler transition");
    let Reconcile::ResolveQueued(retry) = retry else {
        panic!("expected retried resolve")
    };

    let mut worker = pool.begin().await.expect("claim retried resolve");
    let retried = tasks::claim(&mut worker, TaskKind::Resolve, 1, LEASE)
        .await
        .expect("claim retry");
    assert_eq!(retried[0].lease.task_id, retry);
    worker.commit().await.expect("commit retry claim");
    let failure = json!({"kind":"missing_revision"});
    complete_resolve(pool, retried[0].lease, Completion::Failed(&failure)).await;
    let failed = read(pool, &target).await;
    assert!(failed.resolve_consumable);
    let receipt = failed.completed_resolve.expect("failed receipt");
    assert_eq!(receipt.output.as_ref(), Some(&failure));
    assert_eq!(
        apply(
            pool,
            &epoch,
            &target,
            Some(failed.version),
            InputAction::ResolveFailed(receipt.receipt)
        )
        .await
        .expect("consume resolve failure"),
        Reconcile::Unchanged
    );
    let consumed = read(pool, &target).await;
    assert!(!consumed.resolve_consumable);
    assert!(consumed.active_resolve.is_none());
    assert!(consumed.ready_plan.is_none());
    assert!(
        plans::ready_plan(&mut pool.acquire().await.expect("connection"), &target)
            .await
            .expect("no installed planner task for failed resolve")
            .is_none()
    );
    db.close().await;
}
