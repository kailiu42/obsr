#![cfg(feature = "testing")]

use std::error::Error;
use std::fmt::Debug;
use std::future::Future;
use std::pin::{Pin, pin};
use std::time::Duration;

use obsr_db::lease::{Attempt, Claim};
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::source::revisions::{
    NewRevision, PgSources, PseudoEntry, RevisionSelector, SourceError, SourceRepository,
    SourceRevision, TreeEntry,
};
use obsr_db::source::services::{
    self, AttemptIdentity, CheckedAttempt, Failure, NewRun, Outcome, QUEUE, Receipt, RunSelector,
    RunState, ServiceError, ServiceRun,
};
use obsr_db::tasks::{PgTaskQueue, Task};
use obsr_db::testing::TestDb;
use obsr_model::service::{ServiceMark, ServiceMode, ServicePlan, ServiceRunId, ServiceStep};
use obsr_model::types::{Login, Rev, SrcMd5};
use serde_json::{Value, json};
use sqlx::postgres::PgListener;
use sqlx::{PgConnection, PgPool, PgTransaction};
use time::OffsetDateTime;
use tokio::time::timeout;

const OWNER: &str = "runner";
const LEASE: Duration = Duration::from_secs(60);
const WAIT: Duration = Duration::from_secs(5);
const EVENT: &str = "source.service.changed";
const EVENTS: &str = "obsr_events";
const TASKS: &str = "obsr_tasks";

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

#[tokio::test]
async fn concurrent_enqueue_deduplicates_pending_and_running_but_allows_a_new_revision()
-> TestResult {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let fixture = Fixture::create(pool).await?;
    let first_mark = mark(1);
    let mut first = pool.begin().await?;
    let revision = fixture
        .write_revision(&mut first, fixture.package, 1, &first_mark)
        .await?;
    let input = fixture.input(&revision, &first_mark);
    let id = services::enqueue(&mut first, input).await?;

    let mut second = pool.begin().await?;
    let pid = backend_pid(&mut second).await?;
    {
        let mut repeat = pin!(services::enqueue(&mut second, input));
        wait_for_lock(&mut first, pid, repeat.as_mut()).await?;
        first.commit().await?;
        assert_eq!(timeout(WAIT, repeat).await??, id);
    }
    second.commit().await?;

    let pending = run(pool, RunSelector::Revision(fixture.package, revision.rev)).await?;
    assert_eq!(pending.id, id);
    assert_eq!(pending.state, RunState::Pending);
    assert_eq!(pending.plan, fixture.plan);
    assert_eq!(pending.actor, fixture.actor);
    let unclaimed = AttemptIdentity {
        run_id: id,
        task_id: pending.task_id.ok_or("missing pending task")?,
        attempt: Attempt::new(0),
        owner: OWNER,
    };
    assert_lease_lost(check(pool, unclaimed).await);

    let queue = PgTaskQueue::new(test.db());
    let claim = claim_one(&queue, id).await?;
    assert_eq!(Some(claim.id), pending.task_id);
    let running = run(pool, RunSelector::Mark(fixture.package, &first_mark)).await?;
    assert_eq!(running.id, id);
    assert_eq!(running.state, RunState::Running);
    let mut tx = pool.begin().await?;
    assert_eq!(services::enqueue(&mut tx, input).await?, id);
    tx.commit().await?;

    let mut tx = pool.begin().await?;
    let different_plan = plan(ServiceMode::ServerOnly)?;
    assert!(matches!(
        services::enqueue(
            &mut tx,
            NewRun {
                plan: &different_plan,
                ..input
            }
        )
        .await,
        Err(ServiceError::Conflict)
    ));
    let reused = fixture
        .write_revision(&mut tx, fixture.package, 2, &first_mark)
        .await?;
    assert!(matches!(
        services::enqueue(&mut tx, fixture.input(&reused, &first_mark)).await,
        Err(ServiceError::Conflict)
    ));
    tx.rollback().await?;
    assert_eq!(
        event_count(pool).await?,
        1,
        "duplicates must not emit events"
    );
    assert!(queue.claim(QUEUE, 1, LEASE, OWNER).await?.is_empty());

    let next_mark = mark(2);
    let mut tx = pool.begin().await?;
    let next = fixture
        .write_revision(&mut tx, fixture.package, 2, &next_mark)
        .await?;
    let next_run = services::enqueue(&mut tx, fixture.input(&next, &next_mark)).await?;
    tx.commit().await?;
    assert_ne!(next_run, id);

    let snapshot = || {
        sqlx::query_as::<_, (Value, Value, i64)>(
            "SELECT to_jsonb(t), to_jsonb(s), (SELECT count(*) FROM events)
             FROM source_service_runs s JOIN tasks t ON t.id = s.task_id WHERE s.id = $1",
        )
        .bind(id.get())
        .fetch_one(pool)
    };
    let before = snapshot().await?;
    let attempt = identity(id, &claim);
    let checked = check(pool, attempt).await?;
    assert_eq!(checked.project_id, fixture.project);
    assert_eq!(checked.package_id, fixture.package);
    assert_eq!(checked.project.as_str(), "SourceTest");
    assert_eq!(checked.package.as_str(), "pkg");
    assert_eq!(checked.src_shard_id, fixture.src_shard_id);
    assert_eq!(checked.revision_id, revision.id);
    assert_eq!(checked.rev, revision.rev);
    assert_eq!(checked.srcmd5, revision.srcmd5);
    assert_eq!(checked.mark, first_mark);
    assert_eq!(checked.plan_digest, running.plan_digest);
    assert_eq!(check(pool, attempt).await?, checked);
    assert_eq!(
        snapshot().await?,
        before,
        "checking must not write or renew"
    );

    let output = result_entries(&revision)?;
    assert_eq!(
        finish(pool, receipt(&running, &claim), Outcome::Success(&output)).await?,
        RunState::Succeeded
    );
    let mut conn = pool.acquire().await?;
    assert_eq!(
        PgSources
            .get_revision(&mut conn, fixture.package, RevisionSelector::Latest)
            .await?,
        Some(next),
        "a late result must not replace or advance HEAD"
    );
    assert_eq!(
        run(pool, RunSelector::Id(next_run)).await?.state,
        RunState::Pending
    );
    assert_eq!(event_count(pool).await?, 3);
    drop(conn);
    test.close().await;
    Ok(())
}

#[tokio::test]
async fn check_attempt_requires_the_exact_claim_and_its_task_metadata() -> TestResult {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let fixture = Fixture::create(pool).await?;
    let (revision, id) = fixture.enqueue(pool, &mark(1)).await?;
    let queue = PgTaskQueue::new(test.db());
    let claim = claim_one(&queue, id).await?;
    let attempt = identity(id, &claim);
    assert_eq!(check(pool, attempt).await?.revision_id, revision.id);

    let next_mark = mark(2);
    let mut tx = pool.begin().await?;
    let next = fixture
        .write_revision(&mut tx, fixture.package, 2, &next_mark)
        .await?;
    let next_id = services::enqueue(&mut tx, fixture.input(&next, &next_mark)).await?;
    tx.commit().await?;
    let other = claim_one(&queue, next_id).await?;
    let wrong_task = AttemptIdentity {
        task_id: other.id,
        ..attempt
    };

    for (case, invalid) in [
        (
            "owner",
            AttemptIdentity {
                owner: "other-runner",
                ..attempt
            },
        ),
        (
            "attempt",
            AttemptIdentity {
                attempt: Attempt::new(claim.attempt.number() + 1),
                ..attempt
            },
        ),
        ("task", wrong_task),
    ] {
        let result = check(pool, invalid).await;
        assert!(
            matches!(result, Err(ServiceError::LeaseLost)),
            "wrong {case}: {result:?}"
        );
    }

    let kind = claim.item.kind.as_str();
    let payload = &claim.item.payload;
    for (case, invalid, queue, kind, payload) in [
        ("queue", attempt, "unrelated", kind, payload),
        ("kind", attempt, QUEUE, "unrelated", payload),
        ("payload", attempt, QUEUE, kind, &other.item.payload),
        (
            "task with matching payload",
            wrong_task,
            QUEUE,
            kind,
            payload,
        ),
    ] {
        let mut tx = pool.begin().await?;
        sqlx::query("UPDATE tasks SET queue = $2, kind = $3, payload = $4 WHERE id = $1")
            .bind(invalid.task_id)
            .bind(queue)
            .bind(kind)
            .bind(payload)
            .execute(&mut *tx)
            .await?;
        let result = services::check_attempt(&mut tx, invalid).await;
        assert!(
            matches!(result, Err(ServiceError::LeaseLost)),
            "wrong {case}: {result:?}"
        );
        tx.rollback().await?;
    }

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn enqueue_rollback_discards_source_run_task_outbox_and_hints() -> TestResult {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let fixture = Fixture::create(pool).await?;
    let queue = PgTaskQueue::new(test.db());
    let mut events = listen(&test, EVENTS).await?;
    let mut tasks = listen(&test, TASKS).await?;
    let mark = mark(1);

    let mut tx = pool.begin().await?;
    let revision = fixture
        .write_revision(&mut tx, fixture.package, 1, &mark)
        .await?;
    let rolled_back = services::enqueue(&mut tx, fixture.input(&revision, &mark)).await?;
    assert!(queue.claim(QUEUE, 1, LEASE, OWNER).await?.is_empty());
    assert_hints(pool, &mut events, EVENTS, &[]).await?;
    assert_hints(pool, &mut tasks, TASKS, &[]).await?;
    tx.rollback().await?;

    let mut conn = pool.acquire().await?;
    assert!(
        services::get(&mut conn, RunSelector::Id(rolled_back))
            .await?
            .is_none()
    );
    assert!(
        PgSources
            .get_tree(&mut conn, fixture.package, &revision.srcmd5)
            .await?
            .is_none()
    );
    assert!(
        PgSources
            .get_revision(&mut conn, fixture.package, RevisionSelector::Latest)
            .await?
            .is_none()
    );
    drop(conn);
    assert!(queue.claim(QUEUE, 1, LEASE, OWNER).await?.is_empty());
    assert_eq!(event_count(pool).await?, 0);
    assert_hints(pool, &mut events, EVENTS, &[]).await?;
    assert_hints(pool, &mut tasks, TASKS, &[]).await?;

    let (_, id) = fixture.enqueue(pool, &mark).await?;
    assert_hints(pool, &mut tasks, TASKS, &[QUEUE]).await?;
    assert_hints(pool, &mut events, EVENTS, &[EVENT]).await?;
    let payload: serde_json::Value =
        sqlx::query_scalar("SELECT payload FROM events WHERE kind = $1 AND version = 1")
            .bind(EVENT)
            .fetch_one(pool)
            .await?;
    assert_eq!(
        payload,
        json!({"project": "SourceTest", "package": "pkg", "rev": 1, "run_id": id.get(), "mark": mark})
    );
    claim_one(&queue, id).await?;
    drop((events, tasks));
    test.close().await;
    Ok(())
}

#[tokio::test]
async fn finish_rollback_and_receipt_replay_do_not_publish_extra_results() -> TestResult {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let fixture = Fixture::create(pool).await?;
    let wrong_mark = mark(2);
    let mark = mark(1);
    let (revision, id) = fixture.enqueue(pool, &mark).await?;
    let queue = PgTaskQueue::new(test.db());
    let claim = claim_one(&queue, id).await?;
    let running = run(pool, RunSelector::Id(id)).await?;
    let mut events = listen(&test, EVENTS).await?;
    let entries = result_entries(&revision)?;
    let outcome = Outcome::Success(&entries);
    let valid = receipt(&running, &claim);

    for invalid in [
        Receipt {
            owner: "other-runner",
            ..valid
        },
        Receipt {
            task_id: claim.id + 1,
            ..valid
        },
        Receipt {
            attempt: Attempt::new(2),
            ..valid
        },
    ] {
        assert!(matches!(
            reject(pool, invalid, outcome).await?,
            ServiceError::LeaseLost
        ));
    }
    let wrong_digest =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".parse()?;
    for invalid in [
        Receipt {
            mark: &wrong_mark,
            ..valid
        },
        Receipt {
            plan_digest: &wrong_digest,
            ..valid
        },
    ] {
        assert!(matches!(
            reject(pool, invalid, outcome).await?,
            ServiceError::Conflict
        ));
    }
    assert!(matches!(
        reject(pool, valid, Outcome::Success(&entries[1..])).await?,
        ServiceError::Conflict
    ));

    let mut first = pool.begin().await?;
    assert_eq!(
        services::finish(&mut first, valid, outcome).await?,
        RunState::Succeeded
    );
    assert_hints(pool, &mut events, EVENTS, &[]).await?;
    first.rollback().await?;
    assert_eq!(run(pool, RunSelector::Id(id)).await?, running);
    assert_eq!(task_state(pool, claim.id).await?, "running");
    assert!(result_tree(pool, fixture.package, &mark).await?.is_none());
    assert_eq!(event_count(pool).await?, 1);
    assert_hints(pool, &mut events, EVENTS, &[]).await?;

    let mut first = pool.begin().await?;
    assert_eq!(
        services::finish(&mut first, valid, outcome).await?,
        RunState::Succeeded
    );
    let mut second = pool.begin().await?;
    let pid = backend_pid(&mut second).await?;
    {
        let mut replay = pin!(services::finish(&mut second, valid, outcome));
        wait_for_lock(&mut first, pid, replay.as_mut()).await?;
        first.commit().await?;
        assert_eq!(timeout(WAIT, replay).await??, RunState::Succeeded);
    }
    second.commit().await?;
    assert_eq!(task_state(pool, claim.id).await?, "succeeded");
    assert_eq!(
        result_tree(pool, fixture.package, &mark).await?.as_deref(),
        Some(entries.as_slice())
    );

    let done = run(pool, RunSelector::Id(id)).await?;
    assert_eq!(done.state, RunState::Succeeded);
    assert!(done.finished_at.is_some());
    let attempt = identity(id, &claim);
    assert_lease_lost(check(pool, attempt).await);
    purge_task(pool, &queue, claim.id).await?;
    assert_lease_lost(check(pool, attempt).await);
    assert_eq!(finish(pool, valid, outcome).await?, RunState::Succeeded);
    // A task purge neither weakens the receipt fence nor makes the mark a content hash.
    assert!(matches!(
        reject(pool, valid, Outcome::Success(&entries[..1])).await?,
        ServiceError::Source(SourceError::TreeMismatch) | ServiceError::Conflict
    ));
    assert!(matches!(
        reject(
            pool,
            Receipt {
                owner: "other-runner",
                ..valid
            },
            outcome
        )
        .await?,
        ServiceError::LeaseLost
    ));
    let history = run(pool, RunSelector::Revision(fixture.package, revision.rev)).await?;
    assert_eq!(
        history,
        run(pool, RunSelector::Mark(fixture.package, &mark)).await?
    );
    assert_eq!(history.id, id);
    assert_eq!(history.task_id, None);
    assert_eq!(history.state, RunState::Succeeded);
    assert_eq!(history.finished_at, done.finished_at);
    assert_eq!(event_count(pool).await?, 2);
    assert_hints(pool, &mut events, EVENTS, &[EVENT]).await?;

    drop(events);
    test.close().await;
    Ok(())
}

#[tokio::test]
async fn expired_finish_waiter_loses_its_lease_and_recovery_exhausts_three_attempts() -> TestResult
{
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let fixture = Fixture::create(pool).await?;
    let mark = mark(1);
    let (revision, id) = fixture.enqueue(pool, &mark).await?;
    let queue = PgTaskQueue::new(test.db());
    let first = claim_one(&queue, id).await?;
    let running = run(pool, RunSelector::Id(id)).await?;
    let entries = result_entries(&revision)?;
    let success = Outcome::Success(&entries);
    let late = receipt(&running, &first);
    let first_attempt = identity(id, &first);
    let checked = check(pool, first_attempt).await?;

    let mut lock = pool.begin().await?;
    PgSources
        .lock_for_commit(&mut lock, fixture.package)
        .await?;
    let mut worker = pool.begin().await?;
    let (pid, started): (i32, OffsetDateTime) =
        sqlx::query_as("SELECT pg_backend_pid(), transaction_timestamp()")
            .fetch_one(&mut *worker)
            .await?;
    assert!(started < first.lease_expires_at);
    {
        let mut completion = pin!(services::finish(&mut worker, late, success));
        wait_for_lock(&mut lock, pid, completion.as_mut()).await?;
        // The replacement deadline is after the worker's transaction timestamp but
        // before it can take the package lock. A transaction-clock check would pass.
        assert!(expire(&mut lock, first.id).await? > started);
        assert_lease_lost(services::check_attempt(&mut lock, first_attempt).await);
        lock.commit().await?;
        assert!(matches!(
            timeout(WAIT, completion).await?,
            Err(ServiceError::LeaseLost)
        ));
    }
    worker.rollback().await?;
    assert_eq!(services::reap_expired(pool, 1).await?, 1);
    assert_eq!(
        run(pool, RunSelector::Id(id)).await?.state,
        RunState::Pending
    );
    assert_eq!(event_count(pool).await?, 1);
    assert!(result_tree(pool, fixture.package, &mark).await?.is_none());
    assert_lease_lost(check(pool, first_attempt).await);

    let second = retry_claim(pool, &queue, id, first.id, 2).await?;
    assert_lease_lost(check(pool, first_attempt).await);
    assert_eq!(check(pool, identity(id, &second)).await?, checked);
    assert!(matches!(
        reject(pool, late, success).await?,
        ServiceError::LeaseLost
    ));
    let retry = Outcome::Failure(Failure::Infrastructure);
    let second_receipt = receipt(&running, &second);
    assert_eq!(
        finish(pool, second_receipt, retry).await?,
        RunState::Pending
    );
    let scheduled = run_at(pool, second.id).await?;
    assert_eq!(
        finish(pool, second_receipt, retry).await?,
        RunState::Pending
    );
    assert_eq!(
        run_at(pool, second.id).await?,
        scheduled,
        "replay must not reschedule backoff"
    );

    let third = retry_claim(pool, &queue, id, first.id, 3).await?;
    expire(&mut *pool.acquire().await?, third.id).await?;
    assert_eq!(
        queue.requeue_expired(1).await?,
        0,
        "generic reaper must not split service settlement"
    );
    assert_eq!(
        run(pool, RunSelector::Id(id)).await?.state,
        RunState::Running
    );
    let (stale, swept) = timeout(WAIT, async {
        tokio::join!(
            reject(pool, receipt(&running, &third), success),
            services::reap_expired(pool, 1),
        )
    })
    .await?;
    assert!(matches!(stale?, ServiceError::LeaseLost));
    assert_eq!(swept?, 1, "the reaper alone can settle the expired attempt");
    assert_eq!(services::reap_expired(pool, 1).await?, 0);
    let failed = run(pool, RunSelector::Id(id)).await?;
    assert_eq!(failed.state, RunState::Failed);
    assert_eq!(failed.error.as_deref(), Some("lease_expired"));
    assert!(failed.finished_at.is_some());
    assert_eq!(task_state(pool, third.id).await?, "failed");
    assert_eq!(event_count(pool).await?, 2);
    assert!(queue.claim(QUEUE, 1, LEASE, OWNER).await?.is_empty());
    assert!(result_tree(pool, fixture.package, &mark).await?.is_none());

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn a_deleted_package_run_cannot_write_into_a_recreated_package() -> TestResult {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let fixture = Fixture::create(pool).await?;
    let mark = mark(1);
    let (old, id) = fixture.enqueue(pool, &mark).await?;
    let queue = PgTaskQueue::new(test.db());
    let old_claim = claim_one(&queue, id).await?;
    let old_run = run(pool, RunSelector::Id(id)).await?;

    let mut tx = pool.begin().await?;
    PgPackages.soft_delete(&mut tx, fixture.package).await?;
    let replacement = create_package(&mut tx, fixture.project).await?;
    let replacement_revision = fixture
        .write_revision(&mut tx, replacement, 1, &mark)
        .await?;
    let new_id = services::enqueue(&mut tx, fixture.input(&replacement_revision, &mark)).await?;
    tx.commit().await?;
    assert_ne!(id, new_id);
    assert_lease_lost(check(pool, identity(id, &old_claim)).await);

    let mut tx = pool.begin().await?;
    // The DB itself must reject assigning an existing revision to another package.
    let err = sqlx::query("UPDATE source_service_runs SET revision_id = $1 WHERE id = $2")
        .bind(old.id)
        .bind(new_id.get())
        .execute(&mut *tx)
        .await
        .expect_err("a revision ID is valid only in its owning package");
    assert_eq!(
        err.as_database_error()
            .and_then(|err| err.code())
            .as_deref(),
        Some("23503")
    );
    tx.rollback().await?;

    let entries = result_entries(&old)?;
    assert!(matches!(
        reject(
            pool,
            receipt(&old_run, &old_claim),
            Outcome::Success(&entries)
        )
        .await?,
        ServiceError::NotFound
    ));
    assert!(result_tree(pool, replacement, &mark).await?.is_none());
    expire(&mut *pool.acquire().await?, old_claim.id).await?;
    assert_eq!(services::reap_expired(pool, 1).await?, 1);
    let failed = run(pool, RunSelector::Mark(fixture.package, &mark)).await?;
    assert_eq!(failed.state, RunState::Failed);
    assert_eq!(failed.error.as_deref(), Some("deleted"));
    assert_eq!(task_state(pool, old_claim.id).await?, "failed");

    let new_claim = claim_one(&queue, new_id).await?;
    let new_run = run(pool, RunSelector::Mark(replacement, &mark)).await?;
    let denied = Outcome::Failure(Failure::Policy);
    let new_receipt = receipt(&new_run, &new_claim);
    let new_attempt = identity(new_id, &new_claim);
    let checked = check(pool, new_attempt).await?;
    assert_eq!(checked.package_id, replacement);
    assert_eq!(checked.revision_id, replacement_revision.id);
    assert_eq!(finish(pool, new_receipt, denied).await?, RunState::Failed);
    assert_lease_lost(check(pool, new_attempt).await);
    assert_eq!(finish(pool, new_receipt, denied).await?, RunState::Failed);
    assert_eq!(task_state(pool, new_claim.id).await?, "failed");
    purge_task(pool, &queue, new_claim.id).await?;
    assert_eq!(run(pool, RunSelector::Id(new_id)).await?.task_id, None);
    assert_lease_lost(check(pool, new_attempt).await);
    assert_eq!(finish(pool, new_receipt, denied).await?, RunState::Failed);
    assert_eq!(
        run(pool, RunSelector::Id(new_id)).await?.error.as_deref(),
        Some("policy")
    );
    assert!(result_tree(pool, replacement, &mark).await?.is_none());
    assert!(queue.claim(QUEUE, 1, LEASE, OWNER).await?.is_empty());
    assert_eq!(event_count(pool).await?, 4);

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn check_attempt_rejects_an_archived_project_after_its_name_is_reused() -> TestResult {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let fixture = Fixture::create(pool).await?;
    let mark = mark(1);
    let (_, id) = fixture.enqueue(pool, &mark).await?;
    let queue = PgTaskQueue::new(test.db());
    let old_claim = claim_one(&queue, id).await?;

    let mut tx = pool.begin().await?;
    PgProjects.soft_delete(&mut tx, fixture.project).await?;
    // Isolate project liveness from the package tombstone set by the cascade.
    sqlx::query(
        "UPDATE packages SET deleted_at = NULL, deleted_with_project = false WHERE id = $1",
    )
    .bind(fixture.package)
    .execute(&mut *tx)
    .await?;
    let (project, _) = create_project(&mut tx).await?;
    let package = create_package(&mut tx, project).await?;
    let revision = fixture.write_revision(&mut tx, package, 1, &mark).await?;
    let replacement = services::enqueue(&mut tx, fixture.input(&revision, &mark)).await?;
    tx.commit().await?;

    assert_ne!(project, fixture.project);
    assert_lease_lost(check(pool, identity(id, &old_claim)).await);
    let new_claim = claim_one(&queue, replacement).await?;
    let checked = check(pool, identity(replacement, &new_claim)).await?;
    assert_eq!(checked.project_id, project);
    assert_eq!(checked.package_id, package);
    assert_eq!(checked.revision_id, revision.id);

    test.close().await;
    Ok(())
}

struct Fixture {
    project: i64,
    package: i64,
    src_shard_id: i64,
    actor: Login,
    plan: ServicePlan,
}

impl Fixture {
    async fn create(pool: &PgPool) -> TestResult<Self> {
        let mut tx = pool.begin().await?;
        sqlx::query(
            "INSERT INTO storage_shards (kind, name, internal_url, external_url) VALUES
             ('src', 'source', 'https://src.invalid', 'https://src.invalid'),
             ('repo', 'repo', 'https://repo.invalid', 'https://repo.invalid')",
        )
        .execute(&mut *tx)
        .await?;
        let (project, src_shard_id) = create_project(&mut tx).await?;
        let package = create_package(&mut tx, project).await?;
        tx.commit().await?;
        Ok(Self {
            project,
            package,
            src_shard_id,
            actor: Login::try_from("unknown")?,
            plan: plan(ServiceMode::Default)?,
        })
    }

    async fn write_revision(
        &self,
        tx: &mut PgTransaction<'_>,
        package: i64,
        number: u64,
        mark: &ServiceMark,
    ) -> TestResult<SourceRevision> {
        let srcmd5 = SrcMd5::try_from(format!("{:032x}", 100 + number))?;
        PgSources
            .put_tree(
                tx,
                package,
                &srcmd5,
                &[
                    TreeEntry::Pseudo {
                        kind: PseudoEntry::Service,
                        md5: mark.0.clone(),
                    },
                    file("input.tar")?,
                ],
            )
            .await?;
        Ok(PgSources
            .insert_revision(
                tx,
                package,
                NewRevision {
                    rev: Rev::new(number),
                    vrev: None,
                    srcmd5: &srcmd5,
                    version: None,
                    user_login: &self.actor,
                    comment: None,
                    request_id: None,
                },
                None,
            )
            .await?)
    }

    fn input<'a>(&'a self, revision: &SourceRevision, mark: &'a ServiceMark) -> NewRun<'a> {
        NewRun {
            package_id: revision.package_id,
            revision_id: revision.id,
            mark,
            plan: &self.plan,
            projects: &[],
            actor: &self.actor,
        }
    }

    async fn enqueue(
        &self,
        pool: &PgPool,
        mark: &ServiceMark,
    ) -> TestResult<(SourceRevision, ServiceRunId)> {
        let mut tx = pool.begin().await?;
        let revision = self.write_revision(&mut tx, self.package, 1, mark).await?;
        let id = services::enqueue(&mut tx, self.input(&revision, mark)).await?;
        tx.commit().await?;
        Ok((revision, id))
    }
}

async fn create_project(tx: &mut PgTransaction<'_>) -> TestResult<(i64, i64)> {
    Ok(sqlx::query_as(
        "INSERT INTO projects (name, src_shard_id, repo_shard_id)
         VALUES ('SourceTest', (SELECT id FROM storage_shards WHERE kind = 'src'),
                 (SELECT id FROM storage_shards WHERE kind = 'repo'))
         RETURNING id, src_shard_id",
    )
    .fetch_one(&mut **tx)
    .await?)
}

async fn create_package(tx: &mut PgTransaction<'_>, project: i64) -> TestResult<i64> {
    Ok(sqlx::query_scalar(
        "INSERT INTO packages (project_id, name) VALUES ($1, 'pkg') RETURNING id",
    )
    .bind(project)
    .fetch_one(&mut **tx)
    .await?)
}

fn plan(mode: ServiceMode) -> TestResult<ServicePlan> {
    Ok(ServicePlan::new(vec![ServiceStep {
        name: "download_files".parse()?,
        mode,
        params: vec![],
    }])?)
}

fn mark(number: u8) -> ServiceMark {
    ServiceMark(
        format!("{number:032x}")
            .parse()
            .expect("generated service mark is MD5"),
    )
}

fn file(name: &str) -> TestResult<TreeEntry> {
    Ok(TreeEntry::File {
        name: name.parse()?,
        md5: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".parse()?,
        sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".parse()?,
        size: 7,
    })
}

fn result_entries(input: &SourceRevision) -> TestResult<[TreeEntry; 2]> {
    Ok([
        TreeEntry::Pseudo {
            kind: PseudoEntry::LService,
            md5: input.srcmd5.as_str().parse()?,
        },
        file("generated.tar")?,
    ])
}

async fn run(pool: &PgPool, selector: RunSelector<'_>) -> TestResult<ServiceRun> {
    Ok(services::get(&mut *pool.acquire().await?, selector)
        .await?
        .expect("expected durable run"))
}

async fn result_tree(
    pool: &PgPool,
    package: i64,
    mark: &ServiceMark,
) -> TestResult<Option<Vec<TreeEntry>>> {
    let key = mark.0.as_str().parse()?;
    Ok(PgSources
        .get_tree(&mut *pool.acquire().await?, package, &key)
        .await?)
}

async fn claim_one(queue: &PgTaskQueue, id: ServiceRunId) -> TestResult<Claim<Task>> {
    let mut claims = queue.claim(QUEUE, 2, LEASE, OWNER).await?;
    assert_eq!(claims.len(), 1, "exactly one service task is ready");
    let claim = claims.pop().expect("one claim");
    assert_eq!(claim.item.payload, json!({"run_id": id.get()}));
    Ok(claim)
}

fn identity(run_id: ServiceRunId, claim: &Claim<Task>) -> AttemptIdentity<'static> {
    AttemptIdentity {
        run_id,
        task_id: claim.id,
        attempt: claim.attempt,
        owner: OWNER,
    }
}

async fn check(
    pool: &PgPool,
    attempt: AttemptIdentity<'_>,
) -> Result<CheckedAttempt, ServiceError> {
    services::check_attempt(&mut *pool.acquire().await?, attempt).await
}

#[track_caller]
fn assert_lease_lost(result: Result<CheckedAttempt, ServiceError>) {
    assert!(matches!(result, Err(ServiceError::LeaseLost)), "{result:?}");
}

fn receipt<'a>(run: &'a ServiceRun, claim: &Claim<Task>) -> Receipt<'a> {
    Receipt {
        run_id: run.id,
        mark: &run.mark,
        plan_digest: &run.plan_digest,
        task_id: claim.id,
        attempt: claim.attempt,
        owner: OWNER,
    }
}

async fn finish(pool: &PgPool, receipt: Receipt<'_>, outcome: Outcome<'_>) -> TestResult<RunState> {
    let mut tx = pool.begin().await?;
    let state = services::finish(&mut tx, receipt, outcome).await?;
    tx.commit().await?;
    Ok(state)
}

async fn reject(
    pool: &PgPool,
    receipt: Receipt<'_>,
    outcome: Outcome<'_>,
) -> TestResult<ServiceError> {
    let mut tx = pool.begin().await?;
    let error = services::finish(&mut tx, receipt, outcome)
        .await
        .expect_err("receipt must be rejected");
    tx.rollback().await?;
    Ok(error)
}

async fn backend_pid(tx: &mut PgTransaction<'_>) -> TestResult<i32> {
    Ok(sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **tx)
        .await?)
}

async fn wait_for_lock<T: Debug>(
    blocker: &mut PgTransaction<'_>,
    waiter: i32,
    operation: Pin<&mut impl Future<Output = T>>,
) -> TestResult {
    let blocker_pid = backend_pid(blocker).await?;
    timeout(WAIT, async {
        tokio::select! {
            result = operation => panic!("worker finished without waiting for the package lock: {result:?}"),
            blocked = async {
                while !sqlx::query_scalar::<_, bool>("SELECT $1 = ANY(pg_blocking_pids($2))")
                    .bind(blocker_pid)
                    .bind(waiter)
                    .fetch_one(&mut **blocker)
                    .await?
                {}
                Ok::<_, sqlx::Error>(())
            } => blocked,
        }
    })
    .await??;
    Ok(())
}

async fn retry_claim(
    pool: &PgPool,
    queue: &PgTaskQueue,
    run_id: ServiceRunId,
    task_id: i64,
    attempt: i32,
) -> TestResult<Claim<Task>> {
    // Advance only this task instead of waiting out the jittered backoff.
    sqlx::query("UPDATE tasks SET run_at = now() WHERE id = $1")
        .bind(task_id)
        .execute(pool)
        .await?;
    let claim = claim_one(queue, run_id).await?;
    assert_eq!(claim.id, task_id);
    assert_eq!(claim.attempt.number(), attempt);
    Ok(claim)
}

async fn expire(conn: &mut PgConnection, task: i64) -> TestResult<OffsetDateTime> {
    Ok(sqlx::query_scalar("UPDATE tasks SET lease_expires_at = clock_timestamp() WHERE id = $1 RETURNING lease_expires_at")
        .bind(task)
        .fetch_one(conn)
        .await?)
}

async fn run_at(pool: &PgPool, task: i64) -> TestResult<OffsetDateTime> {
    Ok(sqlx::query_scalar("SELECT run_at FROM tasks WHERE id = $1")
        .bind(task)
        .fetch_one(pool)
        .await?)
}

async fn task_state(pool: &PgPool, task: i64) -> TestResult<String> {
    Ok(sqlx::query_scalar("SELECT state FROM tasks WHERE id = $1")
        .bind(task)
        .fetch_one(pool)
        .await?)
}

async fn purge_task(pool: &PgPool, queue: &PgTaskQueue, task: i64) -> TestResult {
    // Failed tasks have the longer, 30-day retention window.
    sqlx::query("UPDATE tasks SET finished_at = now() - interval '31 days' WHERE id = $1")
        .bind(task)
        .execute(pool)
        .await?;
    assert_eq!(queue.purge().await?, 1);
    Ok(())
}

async fn event_count(pool: &PgPool) -> TestResult<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = $1")
            .bind(EVENT)
            .fetch_one(pool)
            .await?,
    )
}

async fn listen(test: &TestDb, channel: &str) -> TestResult<PgListener> {
    let mut listener = PgListener::connect(test.url()).await?;
    listener.listen(channel).await?;
    Ok(listener)
}

async fn assert_hints(
    pool: &PgPool,
    listener: &mut PgListener,
    channel: &str,
    expected: &[&str],
) -> TestResult {
    const BOUNDARY: &str = "source service test boundary";
    // A later committed notification lets us check absence without a timed sleep.
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(channel)
        .bind(BOUNDARY)
        .execute(pool)
        .await?;
    timeout(WAIT, async {
        for &payload in expected.iter().chain([&BOUNDARY]) {
            assert_eq!(
                listener.recv().await?.payload(),
                payload,
                "hint on {channel}"
            );
        }
        Ok::<_, sqlx::Error>(())
    })
    .await??;
    Ok(())
}
