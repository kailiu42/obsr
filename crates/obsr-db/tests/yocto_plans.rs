#![cfg(feature = "testing")]

use std::{collections::BTreeMap, num::NonZeroU16, time::Duration};

use obsr_db::advisory;
use obsr_db::build::{
    BuildError, SchedulerEpoch, Target,
    jobs::{
        BuildJobRepository, CancelMode, CancelOutcome, JobAttempt, NewYoctoBuildJob, PgBuildJobs,
    },
};
use obsr_db::testing::TestDb;
use obsr_db::wakeup::{self, PgWakeupBus, Subscription, Topic, Wakeup, WakeupBus};
use obsr_db::yocto::{
    domains, planning,
    plans::{self, PlanError, PlanIndex},
    projects, publications, rebuilds, results,
    tasks::{self, Completion, LeasedTask, TaskError, TaskKind, TaskLease},
};
use obsr_model::types::{Attempt, JobId, MultibuildName, Sha256};
use obsr_model::yocto::{
    YoctoCause, YoctoDirectCause, YoctoJobMode, YoctoJobSpec, YoctoPackageKind, YoctoPlanUnit,
    YoctoRole, YoctoSchemaVersion,
};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool, PgTransaction};
use tokio::time::timeout;

const LEASE: Duration = Duration::from_secs(30);
const WAKEUP_DEADLINE: Duration = Duration::from_secs(5);

#[path = "common/yocto_planning_cursor.rs"]
mod planning_cursor;
#[path = "common/yocto_planning_indexes.rs"]
mod planning_indexes;

#[tokio::test]
async fn rebuild_requests_create_target_state_only_for_live_epochs_and_valid_batches() {
    let (fixture, target, epoch) = setup().await;
    let pool = fixture.db().pool();
    let unit = "demo".parse().unwrap();
    let stale = SchedulerEpoch {
        epoch: epoch.epoch - 1,
        ..epoch.clone()
    };
    let mut tx = pool.begin().await.unwrap();
    assert!(matches!(
        rebuilds::request_rebuild(&mut tx, &stale, &target, std::slice::from_ref(&unit)).await,
        Err(PlanError::Scheduler(BuildError::Fenced)),
    ));
    for count in [0, 257] {
        let units = vec![unit.clone(); count];
        assert!(matches!(
            rebuilds::request_rebuild(&mut tx, &epoch, &target, &units).await,
            Err(PlanError::Scheduler(BuildError::InvalidInput)),
        ));
    }
    assert!(plans::state(&mut tx, &target).await.unwrap().is_none());
    assert_eq!(
        rebuilds::request_rebuild(&mut tx, &epoch, &target, std::slice::from_ref(&unit))
            .await
            .unwrap(),
        1,
    );
    tx.commit().await.unwrap();
    let mut conn = pool.acquire().await.unwrap();
    let rows = rebuilds::pending_rebuilds(&mut conn, &target)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, unit);
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn contexts_are_immutable_and_scoped_and_queue_claims_skip_locked_rows() {
    let (fixture, target, _) = setup().await;
    let pool = fixture.db().pool();
    let alt = other_arch(&target);
    let checksum = digest("a");
    let mut tx = pool.begin().await.expect("begin context setup");
    let fixed = json!({"commit": "first", "revision": 1});
    let id = tasks::store_context(&mut tx, &target, &checksum, &fixed)
        .await
        .expect("store primary context");
    assert_eq!(
        tasks::store_context(
            &mut tx,
            &target,
            &checksum,
            &json!({"revision": 1, "commit": "first"}),
        )
        .await
        .expect("reuse identical immutable inputs"),
        id,
        "structurally matching inputs should reuse the existing immutable row",
    );
    let replaced = json!({"commit": "later"});
    assert!(matches!(
        tasks::store_context(&mut tx, &target, &checksum, &replaced).await,
        Err(TaskError::ContextConflict),
    ));
    let alt_id = tasks::store_context(&mut tx, &alt, &checksum, &replaced)
        .await
        .expect("store independent context for the other architecture");
    let first = tasks::enqueue(&mut tx, TaskKind::Fetch, id, attempts(1))
        .await
        .expect("enqueue primary fetch task");
    let second = tasks::enqueue(&mut tx, TaskKind::Fetch, alt_id, attempts(1))
        .await
        .expect("enqueue alternate fetch task");
    tx.commit().await.expect("commit both pending fetch tasks");

    let mut worker_one = pool.begin().await.expect("begin first worker claim");
    let mut worker_two = pool.begin().await.expect("begin competing worker claim");
    sqlx::query("SET LOCAL lock_timeout = '500ms'")
        .execute(&mut *worker_two)
        .await
        .expect("bound the competing worker's lock wait");
    let one = claim(&mut worker_one, TaskKind::Fetch).await;
    let two = claim(&mut worker_two, TaskKind::Fetch).await;
    assert_eq!((one.lease.task_id, two.lease.task_id), (first, second));
    assert_eq!(one.target, target);
    assert_eq!(two.target, alt);
    assert_eq!(
        tasks::context(&mut worker_two, two.context_id)
            .await
            .expect("read alternate task context")
            .expect("alternate context exists")
            .inputs,
        replaced,
    );
    assert_eq!(
        tasks::context(&mut worker_one, one.context_id)
            .await
            .expect("read primary task context")
            .expect("primary context exists")
            .inputs,
        fixed,
        "deduplication must not replace the original target's inputs",
    );
    worker_two
        .commit()
        .await
        .expect("commit competing worker claim");
    worker_one
        .commit()
        .await
        .expect("commit first worker claim");
    fixture.close().await;
}

#[tokio::test]
async fn lease_fences_expiration_retries_and_replacement_with_the_same_attempt_number() {
    let (fixture, target, epoch) = setup().await;
    let pool = fixture.db().pool();
    let context = context(pool, &target).await;
    let generation = request(pool, &target).await;
    let mut conn = pool.acquire().await.expect("read initial planning state");
    assert!(!plan_active(&mut conn, &target).await, "no plan task yet");
    let task = start(pool, &epoch, &target, generation, context, 2).await;
    assert!(plan_active(&mut conn, &target).await, "pending plan");
    let mut tx = pool.begin().await.expect("begin first planning claim");
    let first = claim(&mut tx, TaskKind::Plan).await.lease;
    assert_eq!(first.task_id, task);
    tx.commit().await.expect("commit first planning claim");
    assert!(plan_active(&mut conn, &target).await, "running plan");
    drop(conn);

    let mut blocker = pool.begin().await.expect("begin lease blocker");
    tasks::lock_lease(&mut blocker, first)
        .await
        .expect("lock the first lease before renewal");
    let mut waiter = pool.begin().await.expect("begin waiting renewal");
    let waiter_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *waiter)
        .await
        .expect("identify the renewing PostgreSQL backend");
    let renewal = tokio::spawn(async move {
        let result = tasks::renew(&mut waiter, first, LEASE).await;
        waiter
            .rollback()
            .await
            .expect("close waiting renewal transaction");
        result
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let blocked: bool = sqlx::query_scalar("SELECT cardinality(pg_blocking_pids($1)) > 0")
                .bind(waiter_pid)
                .fetch_one(&mut *blocker)
                .await
                .expect("inspect the renewing backend's blockers");
            if blocked {
                break;
            }
        }
    })
    .await
    .expect("renewal should wait for the locked task");
    expire(&mut blocker, first).await;
    blocker
        .commit()
        .await
        .expect("commit lease expiration and release the lock");
    assert!(matches!(
        renewal.await.expect("join renewal worker"),
        Err(TaskError::LeaseLost)
    ));

    let mut tx = pool.begin().await.expect("begin expired lease recovery");
    assert!(matches!(
        tasks::complete(
            &mut tx,
            first,
            Completion::Failed(&json!({"error": "late"}))
        )
        .await,
        Err(TaskError::LeaseLost)
    ));
    assert_eq!(
        tasks::reap_expired(&mut tx, 1)
            .await
            .expect("requeue the first expired claim"),
        1,
    );
    assert!(plan_active(&mut tx, &target).await, "requeued plan");
    let retry = claim(&mut tx, TaskKind::Plan).await.lease;
    assert_eq!(retry.task_id, first.task_id);
    assert_eq!(retry.attempt, first.attempt + 1);
    for invalid in [
        first,
        TaskLease {
            lease_id: first.lease_id,
            ..retry
        },
    ] {
        assert!(matches!(
            tasks::renew(&mut tx, invalid, LEASE).await,
            Err(TaskError::LeaseLost)
        ));
    }
    tasks::renew(&mut tx, retry, LEASE)
        .await
        .expect("renew the current retry lease");
    expire(&mut tx, retry).await;
    assert_eq!(
        tasks::reap_expired(&mut tx, 1)
            .await
            .expect("reap the exhausted retry"),
        1,
    );
    assert!(!plan_active(&mut tx, &target).await, "cancelled plan");
    tx.commit().await.expect("commit exhausted planning task");

    let replacement = start(pool, &epoch, &target, generation, context, 1).await;
    let mut tx = pool.begin().await.expect("begin replacement task claim");
    let current = claim(&mut tx, TaskKind::Plan).await.lease;
    assert_eq!(current.task_id, replacement);
    assert_ne!(current.task_id, first.task_id);
    assert_eq!(current.attempt, first.attempt);
    assert!(matches!(
        tasks::complete(
            &mut tx,
            TaskLease {
                lease_id: current.lease_id,
                ..first
            },
            Completion::Failed(&json!({"error": "replacement must not accept old task ID"})),
        )
        .await,
        Err(TaskError::LeaseLost)
    ));
    tasks::complete(
        &mut tx,
        current,
        Completion::Failed(&json!({"error": "parse failure"})),
    )
    .await
    .expect("record the replacement task's parse failure");
    assert!(!plan_active(&mut tx, &target).await, "completed plan");
    let ready = plans::ready_plan(&mut tx, &target)
        .await
        .expect("look up the completed replacement task")
        .expect("replacement failure is ready to install");
    assert_eq!((ready.task_id, ready.blob_sha256), (replacement, None));
    assert!(matches!(
        plans::reject_invalid(
            &mut tx,
            &epoch,
            &target,
            replacement,
            &digest("a"),
            &json!({"error": "invalid graph"}),
        )
        .await,
        Err(PlanError::ArtifactMismatch),
    ));
    let broken = plans::ingest(&mut tx, &epoch, &target, replacement, None)
        .await
        .expect("install the failed plan");
    assert_eq!(
        plans::ingest(&mut tx, &epoch, &target, replacement, None)
            .await
            .expect("replay a terminal task failure"),
        broken,
    );
    assert_eq!(
        plans::state(&mut tx, &target)
            .await
            .expect("load the target after failed plan ingestion")
            .expect("target remains registered")
            .current_plan_id,
        Some(broken),
    );
    assert!(
        plans::ready_plan(&mut tx, &target)
            .await
            .expect("look for work after installing the failed plan")
            .is_none()
    );
    tx.commit()
        .await
        .expect("commit the replacement's failed plan");
    fixture.close().await;
}

#[tokio::test]
async fn planner_completion_hints_are_committed_and_fetch_stays_silent() {
    let (fixture, target, epoch) = setup().await;
    let pool = fixture.db().pool();
    let bus = PgWakeupBus::connect(fixture.db()).await.unwrap();
    let mut subscription = bus.subscribe(&[Topic::Dispatch]).await.unwrap();
    let alt = other_arch(&target);
    let fixed = context(pool, &target).await;
    let alt_context = context(pool, &alt).await;
    let generation = request(pool, &target).await;
    start(pool, &epoch, &target, generation, fixed, 1).await;

    let mut tx = pool.begin().await.unwrap();
    tasks::enqueue(&mut tx, TaskKind::Resolve, alt_context, attempts(1))
        .await
        .unwrap();
    tasks::enqueue(&mut tx, TaskKind::Fetch, fixed, attempts(1))
        .await
        .unwrap();
    let resolve = claim(&mut tx, TaskKind::Resolve).await.lease;
    let plan = claim(&mut tx, TaskKind::Plan).await.lease;
    let fetch = claim(&mut tx, TaskKind::Fetch).await.lease;
    tx.commit().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    let result = json!({"resolved": "revision"});
    tasks::complete(&mut tx, resolve, Completion::Succeeded(&result))
        .await
        .unwrap();
    dispatch_sentinel(pool).await;
    assert_dispatch(&mut subscription, "sentinel").await;
    tx.rollback().await.unwrap();
    dispatch_sentinel(pool).await;
    assert_dispatch(&mut subscription, "sentinel").await;

    let mut tx = pool.begin().await.unwrap();
    tasks::complete(&mut tx, resolve, Completion::Succeeded(&result))
        .await
        .unwrap();
    tasks::complete(
        &mut tx,
        plan,
        Completion::Failed(&json!({"error": "invalid metadata"})),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_planner_dispatch(&mut subscription, &alt).await;
    assert_planner_dispatch(&mut subscription, &target).await;

    let mut tx = pool.begin().await.unwrap();
    let fetched = json!({"downloads": 2});
    tasks::complete(&mut tx, fetch, Completion::Succeeded(&fetched))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        tasks::output(&mut pool.acquire().await.unwrap(), fetch.task_id)
            .await
            .unwrap(),
        Some(fetched),
    );
    dispatch_sentinel(pool).await;
    assert_dispatch(&mut subscription, "sentinel").await;
    drop(bus);
    fixture.close().await;
}

#[tokio::test]
async fn reap_hints_only_committed_cancellations_for_planner_tasks() {
    let (fixture, target, epoch) = setup().await;
    let pool = fixture.db().pool();
    let bus = PgWakeupBus::connect(fixture.db()).await.unwrap();
    let mut subscription = bus.subscribe(&[Topic::Dispatch]).await.unwrap();
    let alt = other_arch(&target);
    let fixed = context(pool, &target).await;
    let alt_context = context(pool, &alt).await;
    let generation = request(pool, &target).await;
    start(pool, &epoch, &target, generation, fixed, 2).await;
    let mut tx = pool.begin().await.unwrap();
    tasks::enqueue(&mut tx, TaskKind::Resolve, alt_context, attempts(1))
        .await
        .unwrap();
    tasks::enqueue(&mut tx, TaskKind::Fetch, fixed, attempts(1))
        .await
        .unwrap();
    let plan = claim(&mut tx, TaskKind::Plan).await.lease;
    let fetch = claim(&mut tx, TaskKind::Fetch).await.lease;
    expire(&mut tx, plan).await;
    expire(&mut tx, fetch).await;
    assert_eq!(tasks::reap_expired(&mut tx, 2).await.unwrap(), 2);
    tx.commit().await.unwrap();
    dispatch_sentinel(pool).await;
    assert_dispatch(&mut subscription, "sentinel").await;

    let mut tx = pool.begin().await.unwrap();
    assert!(
        tasks::claim(&mut tx, TaskKind::Fetch, 1, LEASE)
            .await
            .unwrap()
            .is_empty(),
    );
    let retry = claim(&mut tx, TaskKind::Plan).await.lease;
    assert_eq!(retry.task_id, plan.task_id);
    let resolve = claim(&mut tx, TaskKind::Resolve).await.lease;
    expire(&mut tx, retry).await;
    expire(&mut tx, resolve).await;
    tx.commit().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    assert_eq!(tasks::reap_expired(&mut tx, 2).await.unwrap(), 2);
    tx.rollback().await.unwrap();
    dispatch_sentinel(pool).await;
    assert_dispatch(&mut subscription, "sentinel").await;

    let mut tx = pool.begin().await.unwrap();
    assert_eq!(tasks::reap_expired(&mut tx, 2).await.unwrap(), 2);
    assert_eq!(tasks::reap_expired(&mut tx, 2).await.unwrap(), 0);
    tx.commit().await.unwrap();
    dispatch_sentinel(pool).await;
    let mut cancelled = [
        recv_dispatch(&mut subscription).await,
        recv_dispatch(&mut subscription).await,
    ];
    cancelled.sort();
    assert_eq!(
        cancelled,
        [
            format!("yocto:aarch64:{}", alt.repository_id),
            format!("yocto:x86_64:{}", target.repository_id),
        ],
    );
    assert_dispatch(&mut subscription, "sentinel").await;
    drop(bus);
    fixture.close().await;
}

#[test]
fn planner_hint_parser_ignores_unrelated_and_malformed_hints() {
    assert_eq!(
        tasks::parse_planner_hint("yocto:x86_64:42"),
        Some(("x86_64", 42)),
    );
    for hint in [
        "x86_64",
        "yocto",
        "yocto:x86_64",
        "yocto::42",
        "yocto:x86_64:0",
        "yocto:x86_64:-1",
        "yocto:x86_64:+1",
        "yocto:x86_64:9223372036854775808",
        "yocto:x86_64:42:extra",
    ] {
        assert_eq!(tasks::parse_planner_hint(hint), None, "{hint}");
    }
}

#[tokio::test]
async fn newer_requests_and_settlements_survive_inflight_planning_and_old_epochs() {
    let (fixture, target, epoch) = setup().await;
    let pool = fixture.db().pool();
    let context = context(pool, &target).await;
    let generation = request(pool, &target).await;
    let old_task = start(pool, &epoch, &target, generation, context, 1).await;
    let mut planner = pool.begin().await.expect("begin original planner claim");
    let lease = claim(&mut planner, TaskKind::Plan).await.lease;
    planner
        .commit()
        .await
        .expect("commit the original planner claim");
    let mut writer = pool.begin().await.expect("begin writes during planning");
    let after_commit = plans::request(&mut writer, &target)
        .await
        .expect("request a plan for a newer source revision");
    // The settlement writer advances both counters under the same target lock.
    let latest: i64 = sqlx::query_scalar(
        "UPDATE yocto_targets
         SET settle_seq = settle_seq + 1, requested_generation = requested_generation + 1
         WHERE repository_id = $1 AND arch = $2 RETURNING requested_generation",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_one(&mut *writer)
    .await
    .expect("advance settlement and request watermarks");
    writer
        .commit()
        .await
        .expect("commit the newer source request and settlement");
    assert_eq!(latest, after_commit + 1);

    let mut tx = pool.begin().await.expect("begin planner handoff");
    assert_eq!(
        plans::start_plan(&mut tx, &epoch, &target, latest, context, attempts(1))
            .await
            .expect("check the newer request while the original task is running"),
        None,
        "a source update does not cancel or replace a running plan",
    );
    let blob = digest("b");
    finish(&mut tx, lease, &blob).await;
    let next = plans::start_plan(&mut tx, &epoch, &target, latest, context, attempts(1))
        .await
        .expect("start planning after the original task completes")
        .expect("the newer request is still pending");
    let next_lease = claim(&mut tx, TaskKind::Plan).await.lease;
    assert_eq!(next_lease.task_id, next);
    finish(&mut tx, next_lease, &blob).await;
    tx.commit().await.expect("commit both planner completions");

    let mut tx = pool
        .begin()
        .await
        .expect("begin ingestion with successor epoch");
    let successor = set_epoch(&mut tx, &target, 2).await;
    let units = [unit("demo:native", "b")];
    let index = PlanIndex {
        blob_sha256: &blob,
        units: &units,
    };
    assert!(matches!(
        plans::ingest(&mut tx, &epoch, &target, next, Some(index)).await,
        Err(PlanError::Scheduler(BuildError::Fenced)),
    ));
    let ready = plans::ready_plan(&mut tx, &target)
        .await
        .expect("look up completed plans after the rejected write")
        .expect("the newest completed plan is ready");
    assert_eq!(ready.task_id, next);
    let plan_id = plans::ingest(&mut tx, &successor, &target, next, Some(index))
        .await
        .expect("install the newest plan with the successor epoch");
    assert_eq!(
        plans::ingest(&mut tx, &successor, &target, next, Some(index))
            .await
            .expect("replay ingestion of the installed plan"),
        plan_id,
    );
    assert!(matches!(
        plans::ingest(&mut tx, &successor, &target, old_task, Some(index)).await,
        Err(PlanError::Superseded),
    ));
    let watermarks: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT generation, settled_at FROM yocto_tasks WHERE id IN ($1, $2) ORDER BY id",
    )
    .bind(old_task)
    .bind(next)
    .fetch_all(&mut *tx)
    .await
    .expect("read the original and successor planning watermarks");
    assert_eq!(watermarks, [(generation, 0), (latest, 1)]);
    let installed: (i64, i64, i64) =
        sqlx::query_as("SELECT epoch, generation, settled_at FROM yocto_plans WHERE id = $1")
            .bind(plan_id)
            .fetch_one(&mut *tx)
            .await
            .expect("read the installed plan's epoch and watermarks");
    assert_eq!(installed, (successor.epoch, latest, 1));
    tx.commit().await.expect("commit successor plan ingestion");
    fixture.close().await;
}

#[tokio::test]
async fn invalid_unit_index_rolls_back_and_a_correct_artifact_can_be_installed() {
    let (fixture, target, epoch) = setup().await;
    let pool = fixture.db().pool();
    let context = context(pool, &target).await;
    let generation = request(pool, &target).await;
    let task = start(pool, &epoch, &target, generation, context, 1).await;
    let mut tx = pool
        .begin()
        .await
        .expect("begin index validation transaction");
    let lease = claim(&mut tx, TaskKind::Plan).await.lease;
    let blob = digest("a");
    finish(&mut tx, lease, &blob).await;
    assert!(matches!(
        plans::ingest(
            &mut tx,
            &epoch,
            &target,
            task,
            Some(PlanIndex {
                blob_sha256: &digest("b"),
                units: &[],
            }),
        )
        .await,
        Err(PlanError::ArtifactMismatch),
    ));
    let mut oversized = unit("demo", "a");
    oversized.reason = Some(YoctoCause {
        direct: vec![YoctoDirectCause::Variable {
            // Fewer than 8,192 code points but more than 8,192 UTF-8 bytes.
            name: "λ".repeat(4_100),
        }],
        root_unit: None,
        origin: None,
    });
    for index in [vec![oversized], vec![unit("demo", "a"), unit("demo", "b")]] {
        assert!(matches!(
            plans::ingest(
                &mut tx,
                &epoch,
                &target,
                task,
                Some(PlanIndex {
                    blob_sha256: &blob,
                    units: &index,
                }),
            )
            .await,
            Err(PlanError::Database(sqlx::Error::Database(_))),
        ));
        assert_eq!(
            plans::state(&mut tx, &target)
                .await
                .expect("read target state after a rejected index")
                .expect("target still exists after the savepoint rollback")
                .current_plan_id,
            None,
            "an invalid unit must not leave a partial current plan",
        );
    }
    plans::ingest(
        &mut tx,
        &epoch,
        &target,
        task,
        Some(PlanIndex {
            blob_sha256: &blob,
            units: &[unit("demo", "a")],
        }),
    )
    .await
    .expect("install the corrected unit index");
    tx.commit().await.expect("commit the corrected plan");
    fixture.close().await;
}

#[tokio::test]
async fn invalid_artifact_rejection_rolls_back_and_projects_only_a_failed_plan() {
    let (fixture, target, epoch) = setup().await;
    let pool = fixture.db().pool();
    let context_id = context(pool, &target).await;
    let previous = install(pool, &epoch, &target, context_id, "a").await;
    let generation = request(pool, &target).await;
    let task = start(pool, &epoch, &target, generation, context_id, 1).await;
    let mut tx = pool.begin().await.expect("begin rejection transaction");
    let job = reference_job(&mut tx, &epoch, &target, previous, 1).await;
    let blob = digest("b");
    sqlx::query(
        "INSERT INTO yocto_unit_results
             (repository_id, arch, unit, plan_id, job_id, job_attempt, expected_signature,
              actual_signature, status, last_success_signature)
         VALUES ($1, $2, 'demo', $3, $4, 0, $5, $6, 'finished', $5)",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(previous)
    .bind(job)
    .bind(digest("a").as_str())
    .bind(blob.as_str())
    .execute(&mut *tx)
    .await
    .expect("record a unit result awaiting signature confirmation");
    let lease = claim(&mut tx, TaskKind::Plan).await.lease;
    assert_eq!(lease.task_id, task);
    finish(&mut tx, lease, &blob).await;

    // Fail the final target update, after the plan row has been inserted.
    sqlx::query(
        "ALTER TABLE yocto_targets ADD CONSTRAINT keep_previous_plan
         CHECK (current_plan_id IS NULL) NOT VALID",
    )
    .execute(&mut *tx)
    .await
    .expect("prevent changing the current plan");
    let failure = json!({"error": "invalid graph"});
    assert!(matches!(
        plans::reject_invalid(&mut tx, &epoch, &target, task, &blob, &failure).await,
        Err(PlanError::Database(sqlx::Error::Database(error)))
            if error.constraint() == Some("keep_previous_plan"),
    ));
    assert_eq!(remaining(&mut tx).await, [previous]);
    let ready = plans::ready_plan(&mut tx, &target)
        .await
        .expect("inspect the task after the savepoint rollback")
        .expect("rolled-back task is still ready");
    assert_eq!(
        (ready.task_id, ready.blob_sha256),
        (task, Some(blob.clone()))
    );
    sqlx::query("ALTER TABLE yocto_targets DROP CONSTRAINT keep_previous_plan")
        .execute(&mut *tx)
        .await
        .expect("allow updating the current plan");

    let plan = plans::reject_invalid(&mut tx, &epoch, &target, task, &blob, &failure)
        .await
        .expect("install a failed plan for the invalid artifact");
    tx.commit().await.expect("commit the failed projection");

    let mut conn = pool.acquire().await.expect("read the committed rejection");
    let state = plans::state(&mut conn, &target)
        .await
        .expect("read target state")
        .expect("composition target");
    assert_eq!(state.current_plan_id, Some(plan));
    assert!(
        plans::ready_plan(&mut conn, &target)
            .await
            .expect("look for later planning tasks")
            .is_none(),
    );
    let projection: (i64, i64, i64, i64, Option<String>, Value, Value) = sqlx::query_as(
        "SELECT context_id, epoch, generation, settled_at, blob_sha256, stats, failure
         FROM yocto_plans WHERE id = $1 AND task_id = $2",
    )
    .bind(plan)
    .bind(task)
    .fetch_one(&mut *conn)
    .await
    .expect("read the rejected plan projection");
    assert_eq!(
        projection,
        (
            context_id,
            epoch.epoch,
            generation,
            0,
            None,
            json!({}),
            failure
        ),
    );
    let receipt: (String, Value) =
        sqlx::query_as("SELECT state, output FROM yocto_tasks WHERE id = $1")
            .bind(task)
            .fetch_one(&mut *conn)
            .await
            .expect("read the original planner receipt");
    assert_eq!(
        receipt,
        (
            "succeeded".to_owned(),
            json!({"blob_sha256": blob.as_str(), "stats": {"units": 2}}),
        ),
    );
    let units: Vec<i64> = sqlx::query_scalar("SELECT plan_id FROM yocto_plan_units")
        .fetch_all(&mut *conn)
        .await
        .expect("inspect old and new plan units");
    assert_eq!(units, [previous, previous]);
    let signature: (String, String, String) = sqlx::query_as(
        "SELECT status, actual_signature, last_success_signature FROM yocto_unit_results
         WHERE repository_id = $1 AND arch = $2 AND unit = 'demo'",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_one(&mut *conn)
    .await
    .expect("read the untouched unit result");
    assert_eq!(
        signature,
        (
            "finished".to_owned(),
            blob.to_string(),
            digest("a").to_string()
        ),
    );
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn invalid_artifact_rejection_replays_but_conflicts_and_stale_writes_do_not() {
    let (fixture, target, epoch) = setup().await;
    let pool = fixture.db().pool();
    let context_id = context(pool, &target).await;
    let generation = request(pool, &target).await;
    let task = start(pool, &epoch, &target, generation, context_id, 1).await;
    let blob = digest("a");
    let failure = json!({"error": "invalid graph"});
    let units = [unit("demo", "a")];
    let index = PlanIndex {
        blob_sha256: &blob,
        units: &units,
    };
    let mut tx = pool.begin().await.expect("begin first artifact rejection");
    let lease = claim(&mut tx, TaskKind::Plan).await.lease;
    assert_eq!(lease.task_id, task);
    finish(&mut tx, lease, &blob).await;
    assert!(matches!(
        plans::reject_invalid(&mut tx, &epoch, &target, task, &digest("b"), &failure).await,
        Err(PlanError::ArtifactMismatch),
    ));
    let rejected = plans::reject_invalid(&mut tx, &epoch, &target, task, &blob, &failure)
        .await
        .expect("install a rejection for the matching artifact");
    tx.commit().await.expect("commit the first rejection");

    let mut tx = pool.begin().await.expect("begin successor scheduler term");
    let successor = set_epoch(&mut tx, &target, 2).await;
    assert!(matches!(
        plans::reject_invalid(&mut tx, &epoch, &target, task, &blob, &failure).await,
        Err(PlanError::Scheduler(BuildError::Fenced)),
    ));
    assert_eq!(
        plans::reject_invalid(&mut tx, &successor, &target, task, &blob, &failure)
            .await
            .expect("replay the persisted rejection under the current epoch"),
        rejected,
    );
    assert!(matches!(
        plans::reject_invalid(
            &mut tx,
            &successor,
            &target,
            task,
            &blob,
            &json!({"error": "invalid schema"}),
        )
        .await,
        Err(PlanError::ArtifactMismatch),
    ));
    assert!(matches!(
        plans::ingest(&mut tx, &successor, &target, task, Some(index)).await,
        Err(PlanError::ArtifactMismatch),
    ));
    assert!(matches!(
        plans::ingest(&mut tx, &successor, &target, task, None).await,
        Err(PlanError::ArtifactMismatch),
    ));

    let generation = plans::request(&mut tx, &target)
        .await
        .expect("request the next generation");
    let next = plans::start_plan(
        &mut tx,
        &successor,
        &target,
        generation,
        context_id,
        attempts(1),
    )
    .await
    .expect("start the next generation")
    .expect("new generation needs planning");
    let lease = claim(&mut tx, TaskKind::Plan).await.lease;
    assert_eq!(lease.task_id, next);
    finish(&mut tx, lease, &blob).await;
    let accepted = plans::ingest(&mut tx, &successor, &target, next, Some(index))
        .await
        .expect("install the next generation");
    assert!(matches!(
        plans::reject_invalid(&mut tx, &successor, &target, next, &blob, &failure).await,
        Err(PlanError::ArtifactMismatch),
    ));
    assert!(matches!(
        plans::reject_invalid(&mut tx, &successor, &target, task, &blob, &failure).await,
        Err(PlanError::Superseded),
    ));
    let state = plans::state(&mut tx, &target)
        .await
        .expect("read target after conflicting requests")
        .expect("composition target");
    assert_eq!(state.current_plan_id, Some(accepted));
    assert_eq!(remaining(&mut tx).await, [rejected, accepted]);
    tx.commit().await.expect("commit successor plan");
    fixture.close().await;
}

#[tokio::test]
async fn context_ids_omit_missing_pruned_and_other_target_plans() {
    let (fixture, target, epoch) = setup().await;
    let pool = fixture.db().pool();
    let old_context = context(pool, &target).await;
    let old = install(pool, &epoch, &target, old_context, "a").await;
    let alt = other_arch(&target);

    let mut tx = pool
        .begin()
        .await
        .expect("begin context lookup fixture setup");
    let current_context =
        tasks::store_context(&mut tx, &target, &digest("e"), &json!({"config": 4}))
            .await
            .expect("register a different context for the primary target");
    let alt_epoch = set_epoch(&mut tx, &alt, 1).await;
    let (_, other) = add_composition(&mut tx, "OtherComposition").await;
    tx.commit().await.expect("commit context lookup fixture");

    let current = install(pool, &epoch, &target, current_context, "b").await;
    let alt_context = context(pool, &alt).await;
    let alt_plan = install(pool, &alt_epoch, &alt, alt_context, "c").await;
    let other_context = context(pool, &other).await;
    let other_plan = install(pool, &epoch, &other, other_context, "d").await;
    let plan_ids = [current, alt_plan, current, old, other_plan, -1];

    let mut tx = pool.begin().await.expect("begin plan context lookup");
    assert_eq!(
        plans::context_ids(&mut tx, &target, &plan_ids)
            .await
            .expect("read retained contexts for the exact target"),
        BTreeMap::from([(old, old_context), (current, current_context)]),
    );
    assert_eq!(
        plans::prune(&mut tx, target.repository_id, Some(0))
            .await
            .expect("prune the sole noncurrent plan"),
        1,
    );
    assert_eq!(
        plans::context_ids(&mut tx, &target, &plan_ids)
            .await
            .expect("read the same plans after pruning"),
        BTreeMap::from([(current, current_context)]),
    );
    assert!(
        plans::context_ids(&mut tx, &target, &[])
            .await
            .expect("look up no plans")
            .is_empty()
    );
    tx.commit().await.expect("commit plan pruning");
    fixture.close().await;
}

#[tokio::test]
async fn retention_preserves_references_and_confirms_only_matching_actual_signatures() {
    let (fixture, target, epoch) = setup().await;
    let pool = fixture.db().pool();
    let context_id = context(pool, &target).await;
    let alt = other_arch(&target);
    let alt_epoch = {
        let mut tx = pool
            .begin()
            .await
            .expect("begin alternate scheduler epoch setup");
        let epoch = set_epoch(&mut tx, &alt, 1).await;
        tx.commit().await.expect("commit alternate scheduler epoch");
        epoch
    };
    let alt_context = context(pool, &alt).await;
    let old_arch = install(pool, &alt_epoch, &alt, alt_context, "a").await;
    let old = install(pool, &epoch, &target, context_id, "a").await;
    let published = install(pool, &epoch, &target, context_id, "a").await;
    let unsettled = install(pool, &epoch, &target, context_id, "a").await;
    let result_plan = install(pool, &epoch, &target, context_id, "a").await;
    let retained_arch = install(pool, &alt_epoch, &alt, alt_context, "a").await;

    let mut tx = pool.begin().await.expect("begin retention reference setup");
    publications::retain(
        &mut tx,
        target.repository_id,
        Some(("snapshot-1", &[(target.arch.clone(), published)])),
    )
    .await
    .expect("retain the published plan");
    let pending_job = reference_job(&mut tx, &epoch, &target, unsettled, 1).await;
    let result_job = reference_job(&mut tx, &epoch, &target, result_plan, 2).await;
    sqlx::query("UPDATE build_jobs SET state = 'cancelled' WHERE id IN ($1, $2)")
        .bind(pending_job)
        .bind(result_job)
        .execute(&mut *tx)
        .await
        .expect("cancel both referenced jobs");
    mark_settled(&mut tx, result_job).await;
    sqlx::query(
        "INSERT INTO yocto_unit_results
             (repository_id, arch, unit, plan_id, job_id, job_attempt, expected_signature,
              actual_signature, status)
         VALUES ($1, $2, 'demo', $3, $4, 0, $5, $6, 'finished'),
                ($1, $2, 'another', $3, $4, 0, $5, $7, 'finished')",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(result_plan)
    .bind(result_job)
    .bind(digest("a").as_str())
    .bind(digest("b").as_str())
    .bind(digest("c").as_str())
    .execute(&mut *tx)
    .await
    .expect("record actual signatures awaiting confirmation");
    tx.commit().await.expect("commit retention references");

    let confirming_context = store_context(pool, &target, "e").await;
    let recent = install(pool, &epoch, &target, confirming_context, "d").await;
    let history = plans::dispatch_history(
        &mut pool.acquire().await.unwrap(),
        &target,
        confirming_context,
    )
    .await
    .unwrap();
    assert_eq!(history.last_success_context_id, None);
    let current = install(pool, &epoch, &target, confirming_context, "b").await;
    let mut tx = pool.begin().await.expect("begin retention cleanup");
    let history = plans::dispatch_history(&mut tx, &target, confirming_context)
        .await
        .unwrap();
    assert_eq!(history.last_success_context_id, Some(context_id));
    let results: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT unit, status, last_success_signature FROM yocto_unit_results
         WHERE repository_id = $1 AND arch = $2 ORDER BY unit",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_all(&mut *tx)
    .await
    .expect("read results after signature confirmation");
    assert_eq!(
        results,
        [
            ("another".to_owned(), "finished".to_owned(), None),
            (
                "demo".to_owned(),
                "succeeded".to_owned(),
                Some(digest("b").to_string()),
            ),
        ],
    );
    assert_eq!(
        plans::prune(&mut tx, target.repository_id, None)
            .await
            .expect("prune plans with the default history window"),
        0,
        "the fixture is within the default repository history window",
    );
    assert_eq!(
        plans::prune(&mut tx, target.repository_id, Some(2))
            .await
            .expect("prune old unreferenced plans across both architectures"),
        2,
    );
    assert_eq!(
        remaining(&mut tx).await,
        [
            published,
            unsettled,
            result_plan,
            retained_arch,
            recent,
            current
        ],
        "only the old unreferenced plans {old} and {old_arch} should be deleted",
    );
    publications::retain(&mut tx, target.repository_id, None)
        .await
        .expect("release the published plan when withdrawing the repository");
    mark_settled(&mut tx, pending_job).await;
    assert_eq!(
        plans::prune(&mut tx, target.repository_id, Some(0))
            .await
            .expect("prune plans whose final references were released"),
        3,
    );
    assert_eq!(
        remaining(&mut tx).await,
        [result_plan, retained_arch, current]
    );
    let receipt: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM yocto_job_settlements WHERE job_id = $1)")
            .bind(pending_job)
            .fetch_one(&mut *tx)
            .await
            .expect("check the settlement receipt after plan pruning");
    assert!(
        receipt,
        "the durable settlement receipt must outlive its plan"
    );
    tx.commit().await.expect("commit retention cleanup");
    fixture.close().await;
}

#[tokio::test]
async fn dispatch_budget_survives_reconnection_and_retention_until_a_new_cycle() {
    let (fixture, target, epoch) = setup().await;
    let pool = fixture.db().pool();
    let context_id = context(pool, &target).await;
    let first = install(pool, &epoch, &target, context_id, "a").await;
    let demo = ["demo".parse::<MultibuildName>().unwrap()];
    let another = ["another".parse::<MultibuildName>().unwrap()];
    let job = |name, members| results::YoctoWaveJob {
        job_name: name,
        units: members,
        dispatch_score: 0.0,
    };
    let precise_spec = |name: &str| {
        let mut spec = wave_spec(first, YoctoJobMode::Precise);
        spec.execution.as_mut().unwrap().targets = vec![name.to_owned()];
        spec
    };
    let mut tx = pool.begin().await.unwrap();
    let jobs = results::enqueue_precise_wave(
        &mut tx,
        &epoch,
        &target,
        &[
            (job("demo", &demo), &precise_spec("demo")),
            (job("another", &another), &precise_spec("another")),
        ],
    )
    .await
    .unwrap();
    assert_rounds(&mut tx, &target, context_id, (1, 0, false)).await;
    cancel_and_settle(&mut tx, &epoch, &target, &jobs).await;
    tx.commit().await.unwrap();

    let second = install(pool, &epoch, &target, context_id, "a").await;
    let both = ["demo".parse().unwrap(), "another".parse().unwrap()];
    let mut tx = pool.begin().await.unwrap();
    let jobs = results::enqueue_wave(
        &mut tx,
        &epoch,
        &target,
        &wave_spec(second, YoctoJobMode::Batch),
        &[results::YoctoWaveJob {
            job_name: "batch",
            units: &both,
            dispatch_score: 0.0,
        }],
    )
    .await
    .unwrap();
    cancel_and_settle(&mut tx, &epoch, &target, &jobs).await;
    tx.commit().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    assert_eq!(
        plans::prune(&mut tx, target.repository_id, Some(0))
            .await
            .unwrap(),
        1
    );
    assert_eq!(remaining(&mut tx).await, [second]);
    let cutoff = sqlx::query_scalar("SELECT clock_timestamp() + interval '1 second'")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(
        PgBuildJobs.purge_terminal(&mut tx, cutoff).await.unwrap(),
        3
    );
    tx.commit().await.unwrap();
    let mut restarted = fixture.db().connect_direct().await.unwrap();
    assert_rounds(&mut restarted, &target, context_id, (1, 1, true)).await;

    let mut tx = pool.begin().await.unwrap();
    let rebuild = rebuilds::request_rebuild(&mut tx, &epoch, &target, &demo)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_rounds(&mut restarted, &target, context_id, (1, 1, true)).await;
    let rebuilt = install(pool, &epoch, &target, context_id, "b").await;
    assert_rounds(&mut restarted, &target, context_id, (0, 0, false)).await;
    assert_eq!(
        plans::dispatch_history(&mut restarted, &target, context_id)
            .await
            .unwrap()
            .cycle
            .rebuild_generation,
        rebuild
    );
    let mut tx = pool.begin().await.unwrap();
    let jobs = results::enqueue_wave(
        &mut tx,
        &epoch,
        &target,
        &wave_spec(rebuilt, YoctoJobMode::Batch),
        &[job("rebuilt", &demo)],
    )
    .await
    .unwrap();
    cancel_and_settle(&mut tx, &epoch, &target, &jobs).await;
    tx.commit().await.unwrap();
    install(pool, &epoch, &target, context_id, "b").await;
    assert_rounds(&mut restarted, &target, context_id, (0, 1, false)).await;

    let next_context = store_context(pool, &target, "e").await;
    install(pool, &epoch, &target, next_context, "b").await;
    assert_rounds(&mut restarted, &target, next_context, (0, 0, false)).await;
    install(pool, &epoch, &target, context_id, "b").await;
    assert_rounds(&mut restarted, &target, context_id, (0, 0, false)).await;
    drop(restarted);
    fixture.close().await;
}

fn wave_spec(plan_id: i64, mode: YoctoJobMode) -> YoctoJobSpec {
    let mut execution = obsr_db::testing::yocto_execution();
    execution.context_digest = digest("f");
    YoctoJobSpec {
        version: YoctoSchemaVersion::V1,
        plan_id,
        mode,
        mode_reason: None,
        execution: Some(execution),
        inputs: Vec::new(),
        ignore_sstate: Vec::new(),
        check_disabled_units: Vec::new(),
    }
}

async fn assert_rounds(
    conn: &mut PgConnection,
    target: &Target,
    context_id: i64,
    expected: (i64, i64, bool),
) {
    let history = plans::dispatch_history(conn, target, context_id)
        .await
        .expect("read the target's dispatch history");
    assert_eq!(history.cycle.context_id, context_id);
    let rounds = history.rounds.expect("complete cycle history");
    assert_eq!(
        (rounds.precise_waves, rounds.batch_rounds, rounds.fell_back),
        expected
    );
}

async fn cancel_and_settle(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    jobs: &[JobId],
) {
    for &id in jobs {
        let job = JobAttempt {
            id,
            attempt: Attempt::new(0),
        };
        assert_eq!(
            PgBuildJobs
                .cancel_yocto(tx, epoch, target, job, None, CancelMode::Discard)
                .await
                .expect("cancel the scheduled Yocto job"),
            Some(CancelOutcome::Cancelled)
        );
        results::settle_lost(tx, epoch, target, job, "cancelled")
            .await
            .expect("settle the cancelled job");
    }
}

#[tokio::test]
async fn migration_marks_legacy_dispatch_budget_and_timing_unknown() {
    static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");
    let fixture = TestDb::empty().await;
    MIGRATOR
        .run_to(20261227073113, fixture.db().pool())
        .await
        .unwrap();
    let (fixture, target, epoch) = setup_on(fixture).await;
    let pool = fixture.db().pool();
    let context_id = context(pool, &target).await;
    let generation = sqlx::query_scalar(
        "UPDATE yocto_targets SET requested_generation = 1
         WHERE repository_id = $1 AND arch = $2 RETURNING requested_generation",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_one(pool)
    .await
    .unwrap();
    let task = start(pool, &epoch, &target, generation, context_id, 1).await;
    let mut tx = pool.begin().await.unwrap();
    let lease = claim(&mut tx, TaskKind::Plan).await.lease;
    assert_eq!(lease.task_id, task);
    let blob = digest("a");
    finish(&mut tx, lease, &blob).await;
    sqlx::query(
        "WITH legacy AS (
             INSERT INTO yocto_plans (
                 context_id, repository_id, arch, epoch, generation, settled_at,
                 task_id, blob_sha256, dispatched, dispatched_job_count
             )
             SELECT context_id, repository_id, arch, $2, generation, settled_at,
                    id, $3, true, 1 FROM yocto_tasks WHERE id = $1
             RETURNING id, repository_id, arch
         )
         UPDATE yocto_targets t SET current_plan_id = legacy.id FROM legacy
         WHERE t.repository_id = legacy.repository_id AND t.arch = legacy.arch",
    )
    .bind(task)
    .bind(epoch.epoch)
    .bind(blob.as_str())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    MIGRATOR.run(pool).await.unwrap();

    let mut conn = pool.acquire().await.unwrap();
    let history = plans::dispatch_history(&mut conn, &target, context_id)
        .await
        .unwrap();
    assert!(history.rounds.is_none());
    assert_eq!(history.last_success_context_id, None);
    let project_id = sqlx::query_scalar("SELECT project_id FROM repositories WHERE id = $1")
        .bind(target.repository_id)
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    let waves = obsr_db::yocto::views::plan_waves(
        &mut conn,
        project_id,
        &target,
        &obsr_db::yocto::views::WaveFilter {
            after: None,
            limit: 1,
        },
    )
    .await
    .unwrap();
    assert_eq!(waves.len(), 1);
    assert_eq!(
        (waves[0].mode, waves[0].mode_reason, waves[0].elapsed),
        (None, None, None)
    );
    drop(conn);

    let same_context = install(pool, &epoch, &target, context_id, "b").await;
    let mut tx = pool.begin().await.unwrap();
    results::enqueue_wave(
        &mut tx,
        &epoch,
        &target,
        &wave_spec(same_context, YoctoJobMode::Batch),
        &[results::YoctoWaveJob {
            job_name: "first-observed-batch",
            units: &["demo".parse().unwrap()],
            dispatch_score: 0.0,
        }],
    )
    .await
    .unwrap();
    let history = plans::dispatch_history(&mut tx, &target, context_id)
        .await
        .unwrap();
    assert!(history.rounds.is_none());
    assert_eq!(history.observed_rounds.batch_rounds, 1);
    tx.rollback().await.unwrap();
    fixture.close().await;
}

#[tokio::test]
async fn publication_retention_replaces_the_exact_repository_plan_set() {
    let (fixture, target, epoch) = setup().await;
    let pool = fixture.db().pool();
    let alt = other_arch(&target);
    let mut tx = pool.begin().await.expect("begin publication fixture setup");
    let alt_epoch = set_epoch(&mut tx, &alt, 1).await;
    let (_, other) = add_composition(&mut tx, "OtherComposition").await;
    tx.commit().await.expect("commit publication fixture");

    let context_id = context(pool, &target).await;
    let first = install(pool, &epoch, &target, context_id, "a").await;
    let second = install(pool, &epoch, &target, context_id, "b").await;
    let current = install(pool, &epoch, &target, context_id, "c").await;
    let alt_context = context(pool, &alt).await;
    let alt_plan = install(pool, &alt_epoch, &alt, alt_context, "d").await;
    let other_context = context(pool, &other).await;
    let other_plan = install(pool, &epoch, &other, other_context, "e").await;

    let repo = target.repository_id;
    let mut tx = pool.begin().await.expect("begin retention updates");
    publications::retain(
        &mut tx,
        other.repository_id,
        Some(("snapshot-1", &[(other.arch.clone(), other_plan)])),
    )
    .await
    .expect("retain the other repository's plan under the same snapshot name");
    for served in [
        [
            (target.arch.clone(), second),
            (alt.arch.clone(), alt_plan),
            (target.arch.clone(), first),
            (target.arch.clone(), second),
        ],
        [
            (target.arch.clone(), first),
            (target.arch.clone(), second),
            (alt.arch.clone(), alt_plan),
            (alt.arch.clone(), alt_plan),
        ],
    ] {
        publications::retain(&mut tx, repo, Some(("snapshot-1", &served)))
            .await
            .expect("retain the same set regardless of ordering and duplicates");
        assert_publication_refs(
            &mut tx,
            repo,
            &[
                ("snapshot-1", alt.arch.as_str(), alt_plan),
                ("snapshot-1", target.arch.as_str(), first),
                ("snapshot-1", target.arch.as_str(), second),
            ],
        )
        .await;
    }
    assert_eq!(
        plans::prune(&mut tx, repo, Some(0))
            .await
            .expect("prune with both old primary plans still served"),
        0,
    );

    publications::retain(
        &mut tx,
        repo,
        Some(("snapshot-1", &[(target.arch.clone(), second)])),
    )
    .await
    .expect("shrink the set without changing its snapshot name");
    assert_publication_refs(
        &mut tx,
        repo,
        &[("snapshot-1", target.arch.as_str(), second)],
    )
    .await;
    assert_eq!(
        plans::prune(&mut tx, repo, Some(0))
            .await
            .expect("prune the old plan that disappeared from the served set"),
        1,
    );
    assert_eq!(
        remaining(&mut tx).await,
        [second, current, alt_plan, other_plan],
    );

    publications::retain(
        &mut tx,
        repo,
        Some(("snapshot-2", &[(alt.arch.clone(), alt_plan)])),
    )
    .await
    .expect("replace the previous snapshot's references");
    assert_publication_refs(
        &mut tx,
        repo,
        &[("snapshot-2", alt.arch.as_str(), alt_plan)],
    )
    .await;
    publications::retain(&mut tx, repo, Some(("snapshot-2", &[])))
        .await
        .expect("clear the references when a served snapshot contains no plans");
    assert_publication_refs(&mut tx, repo, &[]).await;
    assert_publication_refs(
        &mut tx,
        other.repository_id,
        &[("snapshot-1", other.arch.as_str(), other_plan)],
    )
    .await;
    tx.commit().await.expect("commit exact retention updates");
    fixture.close().await;
}

#[tokio::test]
async fn invalid_publication_updates_preserve_refs_and_leave_the_transaction_usable() {
    let (fixture, target, epoch) = setup().await;
    let pool = fixture.db().pool();
    let alt = other_arch(&target);
    let mut tx = pool
        .begin()
        .await
        .expect("begin invalid publication fixture");
    let alt_epoch = set_epoch(&mut tx, &alt, 1).await;
    let (_, other) = add_composition(&mut tx, "OtherComposition").await;
    tx.commit()
        .await
        .expect("commit invalid publication fixture");

    let context_id = context(pool, &target).await;
    let original = install(pool, &epoch, &target, context_id, "a").await;
    let replacement = install(pool, &epoch, &target, context_id, "b").await;
    let alt_context = context(pool, &alt).await;
    let alt_plan = install(pool, &alt_epoch, &alt, alt_context, "c").await;
    let other_context = context(pool, &other).await;
    let other_plan = install(pool, &epoch, &other, other_context, "d").await;

    let repo = target.repository_id;
    let mut tx = pool
        .begin()
        .await
        .expect("begin invalid publication updates");
    publications::retain(
        &mut tx,
        repo,
        Some(("served", &[(target.arch.clone(), original)])),
    )
    .await
    .expect("retain the currently served plan");
    let expected = [("served", target.arch.as_str(), original)];
    let candidate = (target.arch.clone(), replacement);
    let oversized = "a".repeat(256);
    for bad_snapshot in ["", "../snapshot", "nul\0byte", "snápshot", &oversized] {
        assert!(
            matches!(
                publications::retain(
                    &mut tx,
                    repo,
                    Some((bad_snapshot, std::slice::from_ref(&candidate))),
                )
                .await,
                Err(PlanError::InvalidPublication),
            ),
            "unexpected result for snapshot {bad_snapshot:?}",
        );
        assert_publication_refs(&mut tx, repo, &expected).await;
    }

    let unknown_arch = "riscv64"
        .parse()
        .expect("valid but unconfigured architecture");
    for invalid in [
        (alt.arch.clone(), -1),
        (target.arch.clone(), alt_plan),
        (target.arch.clone(), other_plan),
        (unknown_arch, replacement),
    ] {
        let pairs = [candidate.clone(), invalid];
        assert!(
            matches!(
                publications::retain(&mut tx, repo, Some(("replacement", &pairs))).await,
                Err(PlanError::InvalidPublication),
            ),
            "unexpected result for invalid plan reference {:?}",
            pairs[1],
        );
        assert_publication_refs(&mut tx, repo, &expected).await;
    }

    sqlx::query(
        "ALTER TABLE yocto_plan_publication_refs
         ADD CONSTRAINT refuse_snapshot CHECK (snapshot <> 'blocked')",
    )
    .execute(&mut *tx)
    .await
    .expect("force a PostgreSQL write error for an otherwise valid snapshot");
    let refs = std::slice::from_ref(&candidate);
    let Err(PlanError::Database(sqlx::Error::Database(error))) =
        publications::retain(&mut tx, repo, Some(("blocked", refs))).await
    else {
        panic!("expected PostgreSQL to reject the write");
    };
    assert_eq!(error.constraint(), Some("refuse_snapshot"));
    assert_publication_refs(&mut tx, repo, &expected).await;

    publications::retain(&mut tx, repo, Some(("replacement", refs)))
        .await
        .expect("replace the snapshot after the failed updates");
    assert_publication_refs(
        &mut tx,
        repo,
        &[("replacement", target.arch.as_str(), replacement)],
    )
    .await;
    tx.commit()
        .await
        .expect("commit after failed retention updates");
    fixture.close().await;
}

#[tokio::test]
async fn publication_locks_all_targets_in_arch_order_before_the_publish_request() {
    let (fixture, target, epoch) = setup().await;
    let pool = fixture.db().pool();
    let alt = other_arch(&target);
    request(pool, &alt).await;
    let context_id = context(pool, &target).await;
    let plan = install(pool, &epoch, &target, context_id, "a").await;
    let repo = target.repository_id;
    let request_key = repo.to_string();

    let mut first_arch_guard = pool.begin().await.expect("begin first arch lock guard");
    advisory::xact_lock(
        &mut first_arch_guard,
        "yocto-target",
        &format!("{repo}:{}", alt.arch),
    )
    .await
    .expect("lock the lexically first architecture");
    let first_pid = publication_backend_pid(&mut first_arch_guard).await;

    let mut settlement = pool.begin().await.expect("begin settlement transaction");
    advisory::xact_lock(
        &mut settlement,
        "yocto-target",
        &format!("{repo}:{}", target.arch),
    )
    .await
    .expect("settlement locks the primary target");
    let settlement_pid = publication_backend_pid(&mut settlement).await;

    let mut publication = pool.begin().await.expect("begin publication transaction");
    let publication_pid = publication_backend_pid(&mut publication).await;
    timeout(Duration::from_secs(5), async {
        tokio::join!(
            async {
                publications::retain(
                    &mut publication,
                    repo,
                    Some(("published", &[(target.arch.clone(), plan)])),
                )
                .await
                .expect("retain even while settlement follows the target-to-request lock order");
                advisory::xact_lock(&mut publication, "publish-request", &request_key)
                    .await
                    .expect("publisher locks the request after all targets");
                publication.commit().await.expect("commit publication");
            },
            async {
                // The alternate architecture is not served, but must be locked first.
                wait_for_publication_blocker(pool, first_pid, publication_pid).await;
                first_arch_guard.commit().await.expect("release first arch");
                wait_for_publication_blocker(pool, settlement_pid, publication_pid).await;
                advisory::xact_lock(&mut settlement, "publish-request", &request_key)
                    .await
                    .expect("settlement locks the request while publication waits on its target");
                settlement.commit().await.expect("commit settlement");
            },
        );
    })
    .await
    .expect("observe ordered lock waits and complete both transactions");

    let mut tx = pool.begin().await.expect("read committed publication");
    assert_publication_refs(&mut tx, repo, &[("published", target.arch.as_str(), plan)]).await;
    tx.commit()
        .await
        .expect("finish reading publication references");
    fixture.close().await;
}

#[tokio::test]
async fn fetch_source_requires_the_current_plan_artifact_for_the_exact_context() {
    let (fixture, target, epoch) = setup().await;
    let pool = fixture.db().pool();
    let context_a = context(pool, &target).await;
    let mut tx = pool
        .begin()
        .await
        .expect("begin second context registration");
    let context_b = tasks::store_context(&mut tx, &target, &digest("e"), &json!({"config": 4}))
        .await
        .expect("register a different context for the same target");
    tx.commit().await.expect("commit the second context");

    let generation = request(pool, &target).await;
    let mut conn = pool.acquire().await.expect("connect to read fetch sources");
    assert_eq!(
        plans::fetch_source(&mut conn, context_a).await.unwrap(),
        None,
        "a requested target has no fetch source before a plan is installed",
    );

    let task = start(pool, &epoch, &target, generation, context_a, 1).await;
    let mut tx = pool.begin().await.expect("begin first plan installation");
    let lease = claim(&mut tx, TaskKind::Plan).await.lease;
    assert_eq!(lease.task_id, task);
    let blob_a = digest("a");
    finish(&mut tx, lease, &blob_a).await;
    let plan_a = plans::ingest(
        &mut tx,
        &epoch,
        &target,
        task,
        Some(PlanIndex {
            blob_sha256: &blob_a,
            units: &[unit("demo", "a")],
        }),
    )
    .await
    .expect("install the first context's plan");
    tx.commit().await.expect("commit the first plan");

    let source = plans::fetch_source(&mut conn, context_a)
        .await
        .unwrap()
        .expect("current plan supplies a fetch source for the first context");
    assert_eq!((source.plan_id, source.blob_sha256), (plan_a, blob_a));
    assert_eq!(plans::fetch_source(&mut conn, -1).await.unwrap(), None);

    let plan_b = install(pool, &epoch, &target, context_b, "b").await;
    assert_eq!(
        plans::fetch_source(&mut conn, context_a).await.unwrap(),
        None
    );
    let source = plans::fetch_source(&mut conn, context_b)
        .await
        .unwrap()
        .expect("current plan supplies a fetch source for the second context");
    assert_eq!((source.plan_id, source.blob_sha256), (plan_b, digest("b")));

    let generation = request(pool, &target).await;
    let failed = start(pool, &epoch, &target, generation, context_b, 1).await;
    let mut tx = pool.begin().await.expect("begin failed plan installation");
    let lease = claim(&mut tx, TaskKind::Plan).await.lease;
    assert_eq!(lease.task_id, failed);
    tasks::complete(
        &mut tx,
        lease,
        Completion::Failed(&json!({"error": "planning failed"})),
    )
    .await
    .expect("record the failed task");
    plans::ingest(&mut tx, &epoch, &target, failed, None)
        .await
        .expect("install the failed plan");
    tx.commit().await.expect("commit the failed plan");

    for context_id in [context_a, context_b] {
        assert_eq!(
            plans::fetch_source(&mut conn, context_id).await.unwrap(),
            None
        );
    }
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn fetch_success_since_plan_requires_another_matching_completed_fetch() {
    let (fixture, target, epoch) = setup().await;
    let pool = fixture.db().pool();
    let context_id = context(pool, &target).await;
    let first_plan = install(pool, &epoch, &target, context_id, "a").await;
    let mut conn = pool.acquire().await.unwrap();
    assert!(
        !tasks::fetch_succeeded_since_plan(&mut conn, first_plan, -1)
            .await
            .unwrap(),
        "no fetch has run",
    );

    let output = json!({});
    let mut tx = pool.begin().await.unwrap();
    let early = claim_fetch(&mut tx, context_id).await;
    tasks::complete(&mut tx, early, Completion::Succeeded(&output))
        .await
        .unwrap();
    let current = claim_fetch(&mut tx, context_id).await;
    tx.commit().await.unwrap();

    let plan = install(pool, &epoch, &target, context_id, "b").await;
    assert!(
        !tasks::fetch_succeeded_since_plan(&mut conn, plan, current.task_id)
            .await
            .unwrap(),
        "the only successful fetch completed before this plan was installed",
    );
    let mut tx = pool.begin().await.unwrap();
    let other_context = tasks::store_context(&mut tx, &target, &digest("e"), &json!({"config": 4}))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let other_target = context(pool, &other_arch(&target)).await;

    let mut tx = pool.begin().await.unwrap();
    for id in [other_context, other_target] {
        let lease = claim_fetch(&mut tx, id).await;
        tasks::complete(&mut tx, lease, Completion::Succeeded(&output))
            .await
            .unwrap();
    }
    let failed = claim_fetch(&mut tx, context_id).await;
    tasks::complete(&mut tx, failed, Completion::Failed(&output))
        .await
        .unwrap();
    let running = claim_fetch(&mut tx, context_id).await;
    tx.commit().await.unwrap();
    assert!(
        !tasks::fetch_succeeded_since_plan(&mut conn, plan, current.task_id)
            .await
            .unwrap(),
        "other contexts and targets, failed fetches, and running fetches do not count",
    );

    let mut tx = pool.begin().await.unwrap();
    tasks::complete(&mut tx, current, Completion::Succeeded(&output))
        .await
        .unwrap();
    assert!(
        tasks::fetch_succeeded_since_plan(&mut tx, plan, running.task_id)
            .await
            .unwrap(),
        "completion after installation counts even for a task enqueued earlier",
    );
    sqlx::query(
        "UPDATE yocto_tasks SET updated_at = (SELECT created_at FROM yocto_plans WHERE id = $1)
         WHERE id = $2",
    )
    .bind(plan)
    .bind(current.task_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    assert!(
        !tasks::fetch_succeeded_since_plan(&mut conn, plan, current.task_id)
            .await
            .unwrap(),
        "a task's own success does not count",
    );
    assert!(
        tasks::fetch_succeeded_since_plan(&mut conn, plan, running.task_id)
            .await
            .unwrap(),
        "completion exactly at installation also counts",
    );
    assert!(
        !tasks::fetch_succeeded_since_plan(&mut conn, -1, running.task_id)
            .await
            .unwrap(),
        "an unknown plan does not match a successful fetch",
    );
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn retained_blobs_pages_distinct_pairs_in_requested_domains() {
    let (fixture, root_target, epoch) = setup().await;
    let pool = fixture.db().pool();
    let mut tx = pool
        .begin()
        .await
        .expect("begin domain and repository setup");
    let root = domains::create_domain(&mut tx, "root", None).await.unwrap();
    let child = domains::create_domain(&mut tx, "child", None)
        .await
        .unwrap();
    let unrelated = domains::create_domain(&mut tx, "unrelated", None)
        .await
        .unwrap();
    domains::set_parent(&mut tx, child.id, Some(root.id))
        .await
        .unwrap();
    let (_, child_target) = add_composition(&mut tx, "ChildComposition").await;
    let (_, unrelated_target) = add_composition(&mut tx, "UnrelatedComposition").await;
    for (domain, target) in [
        (root.id, &root_target),
        (child.id, &child_target),
        (unrelated.id, &unrelated_target),
    ] {
        let project: i64 = sqlx::query_scalar("SELECT project_id FROM repositories WHERE id = $1")
            .bind(target.repository_id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        projects::set_domain(&mut tx, project, Some(domain))
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    let root_context = context(pool, &root_target).await;
    let child_context = context(pool, &child_target).await;
    let unrelated_context = context(pool, &unrelated_target).await;
    install(pool, &epoch, &root_target, root_context, "b").await;
    install(pool, &epoch, &root_target, root_context, "b").await;
    install(pool, &epoch, &root_target, root_context, "a").await;
    install(pool, &epoch, &child_target, child_context, "a").await;
    install(pool, &epoch, &unrelated_target, unrelated_context, "c").await;
    let generation = request(pool, &child_target).await;
    let failed = start(pool, &epoch, &child_target, generation, child_context, 1).await;
    let mut tx = pool.begin().await.unwrap();
    let lease = claim(&mut tx, TaskKind::Plan).await.lease;
    assert_eq!(lease.task_id, failed);
    tasks::complete(
        &mut tx,
        lease,
        Completion::Failed(&json!({"error": "failed"})),
    )
    .await
    .unwrap();
    plans::ingest(&mut tx, &epoch, &child_target, failed, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await
        .unwrap();
    let scope = [child.id, root.id];
    let mut cursor = None;
    for expected in [
        (root.id, digest("a")),
        (root.id, digest("b")),
        (child.id, digest("a")),
    ] {
        let page = plans::retained_blobs(&mut tx, &scope, cursor.as_ref(), 1)
            .await
            .unwrap();
        assert_eq!(page, [expected]);
        cursor = page.into_iter().next();
    }
    assert!(
        plans::retained_blobs(&mut tx, &scope, cursor.as_ref(), 1)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        plans::retained_blobs(&mut tx, &[root.id], None, 10)
            .await
            .unwrap(),
        [(root.id, digest("a")), (root.id, digest("b"))],
        "the query only includes explicit domains and does not infer ancestry",
    );
    tx.commit().await.unwrap();
    fixture.close().await;
}

async fn setup() -> (TestDb, Target, SchedulerEpoch) {
    setup_on(TestDb::start().await).await
}

async fn setup_on(fixture: TestDb) -> (TestDb, Target, SchedulerEpoch) {
    let pool = fixture.db().pool();
    let mut tx = pool.begin().await.expect("begin composition fixture setup");
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url) VALUES
         ('src', 'source', 'https://src.invalid', 'https://src.invalid'),
         ('repo', 'repo', 'https://repo.invalid', 'https://repo.invalid')",
    )
    .execute(&mut *tx)
    .await
    .expect("create source and repository shards");
    let (_, target) = add_composition(&mut tx, "Composition").await;
    let epoch = set_epoch(&mut tx, &target, 1).await;
    tx.commit().await.expect("commit composition fixture");
    (fixture, target, epoch)
}

async fn add_composition(tx: &mut PgTransaction<'_>, name: &str) -> (i64, Target) {
    let project: i64 = sqlx::query_scalar(
        "INSERT INTO projects (name, src_shard_id, repo_shard_id)
         VALUES ($1, (SELECT id FROM storage_shards WHERE kind = 'src'),
                 (SELECT id FROM storage_shards WHERE kind = 'repo')) RETURNING id",
    )
    .bind(name)
    .fetch_one(&mut **tx)
    .await
    .expect("create the composition project");
    projects::install_role(tx, project, YoctoRole::Composition)
        .await
        .expect("enable the Yocto composition role");
    let repository_id = sqlx::query_scalar(
        "INSERT INTO repositories (project_id, name) VALUES ($1, 'machine') RETURNING id",
    )
    .bind(project)
    .fetch_one(&mut **tx)
    .await
    .expect("create the composition repository");
    sqlx::query(
        "INSERT INTO repository_architectures (repository_id, arch, position)
         VALUES ($1, 'x86_64', 0), ($1, 'aarch64', 1)",
    )
    .bind(repository_id)
    .execute(&mut **tx)
    .await
    .expect("configure both repository architectures");
    let target = Target {
        repository_id,
        arch: "x86_64".parse().expect("valid primary architecture"),
    };
    (project, target)
}

fn other_arch(target: &Target) -> Target {
    Target {
        repository_id: target.repository_id,
        arch: "aarch64".parse().expect("valid alternate architecture"),
    }
}

async fn set_epoch(tx: &mut PgTransaction<'_>, target: &Target, epoch: i64) -> SchedulerEpoch {
    sqlx::query(
        "INSERT INTO leader_epochs (name, epoch, holder, acquired_at)
         VALUES ($1, $2, 'test', clock_timestamp())
         ON CONFLICT (name) DO UPDATE SET epoch = EXCLUDED.epoch",
    )
    .bind(SchedulerEpoch::election_name(&target.arch))
    .bind(epoch)
    .execute(&mut **tx)
    .await
    .expect("record the fixture scheduler epoch");
    SchedulerEpoch {
        arch: target.arch.clone(),
        epoch,
    }
}

fn attempts(value: u16) -> NonZeroU16 {
    NonZeroU16::new(value).expect("positive task attempt limit")
}

fn digest(hex: &str) -> Sha256 {
    hex.repeat(64).try_into().expect("valid fixture SHA-256")
}

async fn context(pool: &PgPool, target: &Target) -> i64 {
    store_context(pool, target, "f").await
}

async fn store_context(pool: &PgPool, target: &Target, hex: &str) -> i64 {
    let mut tx = pool.begin().await.expect("begin context registration");
    let context = tasks::store_context(&mut tx, target, &digest(hex), &json!({"config": hex}))
        .await
        .expect("register the immutable planning context");
    tx.commit().await.expect("commit planning context");
    context
}

async fn plan_active(conn: &mut PgConnection, target: &Target) -> bool {
    planning::snapshot(conn, target)
        .await
        .expect("read the planning snapshot")
        .expect("target has a planning snapshot")
        .plan_active
}

async fn dispatch_sentinel(pool: &PgPool) {
    wakeup::notify(
        &mut pool.acquire().await.expect("acquire sentinel connection"),
        Topic::Dispatch,
        "sentinel",
    )
    .await
    .expect("send dispatch sentinel");
}

async fn recv_dispatch(subscription: &mut impl Subscription) -> String {
    match timeout(WAKEUP_DEADLINE, subscription.recv())
        .await
        .expect("receive dispatch hint before deadline")
    {
        Some(Wakeup::Hint {
            topic: Topic::Dispatch,
            hint,
        }) => hint,
        other => panic!("expected dispatch hint, got {other:?}"),
    }
}

async fn assert_dispatch(subscription: &mut impl Subscription, expected: &str) {
    assert_eq!(recv_dispatch(subscription).await, expected);
}

async fn assert_planner_dispatch(subscription: &mut impl Subscription, target: &Target) {
    let hint = recv_dispatch(subscription).await;
    assert_eq!(
        tasks::parse_planner_hint(&hint),
        Some((target.arch.as_str(), target.repository_id)),
    );
}

async fn request(pool: &PgPool, target: &Target) -> i64 {
    let mut tx = pool.begin().await.expect("begin planning request");
    let generation = plans::request(&mut tx, target)
        .await
        .expect("register the planning request");
    tx.commit().await.expect("commit planning request");
    generation
}

async fn start(
    pool: &PgPool,
    epoch: &SchedulerEpoch,
    target: &Target,
    generation: i64,
    context_id: i64,
    limit: u16,
) -> i64 {
    let mut tx = pool.begin().await.expect("begin planning task setup");
    let task = plans::start_plan(
        &mut tx,
        epoch,
        target,
        generation,
        context_id,
        attempts(limit),
    )
    .await
    .expect("start a plan for the requested generation")
    .expect("new generation needs a planning task");
    tx.commit().await.expect("commit pending planning task");
    task
}

async fn claim(tx: &mut PgTransaction<'_>, kind: TaskKind) -> LeasedTask {
    tasks::claim(tx, kind, 1, LEASE)
        .await
        .expect("claim a task from the Planner queue")
        .pop()
        .expect("one pending Planner task")
}

async fn claim_fetch(tx: &mut PgTransaction<'_>, context_id: i64) -> TaskLease {
    let id = tasks::enqueue(tx, TaskKind::Fetch, context_id, attempts(1))
        .await
        .expect("enqueue a fetch for the test context");
    let lease = claim(tx, TaskKind::Fetch).await.lease;
    assert_eq!(lease.task_id, id);
    lease
}

async fn expire(tx: &mut PgTransaction<'_>, lease: TaskLease) {
    sqlx::query("UPDATE yocto_tasks SET lease_expires_at = clock_timestamp() WHERE id = $1")
        .bind(lease.task_id)
        .execute(&mut **tx)
        .await
        .expect("expire the leased task using the database clock");
}

async fn finish(tx: &mut PgTransaction<'_>, lease: TaskLease, blob_sha256: &Sha256) {
    tasks::complete(
        tx,
        lease,
        Completion::Planned {
            blob_sha256,
            stats: &json!({"units": 2}),
        },
    )
    .await
    .expect("complete the Planner task with its artifact receipt");
}

fn unit(name: &str, signature: &str) -> YoctoPlanUnit {
    YoctoPlanUnit {
        unit: name.parse().expect("valid fixture unit name"),
        pn: name.to_owned(),
        kind: YoctoPackageKind::Recipe,
        layer: "TestLayer".parse().expect("valid fixture layer name"),
        recipe_path: "recipes/demo.bb".parse().expect("valid fixture layer path"),
        appends: Vec::new(),
        signature: digest(signature),
        dependencies: Vec::new(),
        missing_sstate: Vec::new(),
        downloads: Vec::new(),
        skip_reason: None,
        reason: None,
    }
}

async fn install(
    pool: &PgPool,
    epoch: &SchedulerEpoch,
    target: &Target,
    context_id: i64,
    signature: &str,
) -> i64 {
    let generation = request(pool, target).await;
    let task = start(pool, epoch, target, generation, context_id, 1).await;
    let mut tx = pool
        .begin()
        .await
        .expect("begin plan artifact installation");
    let lease = claim(&mut tx, TaskKind::Plan).await.lease;
    assert_eq!(lease.task_id, task);
    let blob = digest(signature);
    finish(&mut tx, lease, &blob).await;
    let plan = plans::ingest(
        &mut tx,
        epoch,
        target,
        task,
        Some(PlanIndex {
            blob_sha256: &blob,
            units: &[unit("demo", signature), unit("another", signature)],
        }),
    )
    .await
    .expect("install the completed plan and its unit index");
    tx.commit().await.expect("commit the installed plan");
    plan
}

async fn reference_job(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    plan_id: i64,
    slot: u32,
) -> i64 {
    let signature = digest("a");
    let job = PgBuildJobs
        .create_yocto(
            tx,
            epoch,
            NewYoctoBuildJob {
                target,
                slot,
                job_name: &format!("retention-job-{slot}"),
                plan_digest: &signature,
                task_spec: &YoctoJobSpec {
                    version: YoctoSchemaVersion::V1,
                    plan_id,
                    mode: YoctoJobMode::Precise,
                    mode_reason: None,
                    execution: Some(obsr_db::testing::yocto_execution()),
                    inputs: Vec::new(),
                    ignore_sstate: Vec::new(),
                    check_disabled_units: Vec::new(),
                },
                dispatch_score: 0.0,
            },
        )
        .await
        .expect("create a build job referencing the plan")
        .get();
    sqlx::query(
        "INSERT INTO yocto_job_units (job_id, plan_id, unit, expected_signature)
         VALUES ($1, $2, 'demo', $3), ($1, $2, 'another', $3)",
    )
    .bind(job)
    .bind(plan_id)
    .bind(signature.as_str())
    .execute(&mut **tx)
    .await
    .expect("record the job's plan-unit membership");
    job
}

async fn mark_settled(tx: &mut PgTransaction<'_>, job: i64) {
    sqlx::query("INSERT INTO yocto_job_settlements (job_id, attempt) VALUES ($1, 0)")
        .bind(job)
        .execute(&mut **tx)
        .await
        .expect("record the job's settlement receipt");
}

async fn remaining(tx: &mut PgTransaction<'_>) -> Vec<i64> {
    sqlx::query_scalar("SELECT id FROM yocto_plans ORDER BY id")
        .fetch_all(&mut **tx)
        .await
        .expect("read plan IDs remaining after retention")
}

async fn assert_publication_refs(
    tx: &mut PgTransaction<'_>,
    repository_id: i64,
    expected: &[(&str, &str, i64)],
) {
    let rows: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT snapshot, arch, plan_id FROM yocto_plan_publication_refs
         WHERE repository_id = $1 ORDER BY snapshot, arch, plan_id",
    )
    .bind(repository_id)
    .fetch_all(&mut **tx)
    .await
    .expect("read the repository's publication references");
    assert!(
        rows.iter()
            .map(|(snapshot, arch, plan)| (snapshot.as_str(), arch.as_str(), *plan))
            .eq(expected.iter().copied()),
        "expected publication references {expected:?}, got {rows:?}",
    );
}

async fn publication_backend_pid(tx: &mut PgTransaction<'_>) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **tx)
        .await
        .expect("read the transaction's PostgreSQL backend PID")
}

async fn wait_for_publication_blocker(pool: &PgPool, blocker: i32, publication: i32) {
    while !sqlx::query_scalar::<_, bool>("SELECT $1 = ANY(pg_blocking_pids($2))")
        .bind(blocker)
        .bind(publication)
        .fetch_one(pool)
        .await
        .expect("observe the publisher's PostgreSQL lock wait")
    {}
}
