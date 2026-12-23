#![cfg(feature = "testing")]

#[path = "common/paused_runtime.rs"]
mod paused_runtime;

use std::error::Error;
use std::num::NonZeroU32;
use std::time::Duration;

use obsr_db::source::projects::{PgProjects, ProjectError, ProjectMetaSpec, ProjectRepository};
use obsr_db::source::scm::credentials::{CredentialError, GrantTarget, PgScmCredentials};
use obsr_db::source::scm::queue::{self, PgScmQueue, RetryPolicy, ScmClaim, ScmError, ScmFailure};
use obsr_db::source::scm::{self, ManagedSource, ScmState};
use obsr_db::testing::TestDb;
use obsr_db::transitions::StateMachine;
use obsr_db::wakeup::{self, PgWakeupBus, Subscription, Topic, Wakeup, WakeupBus};
use obsr_model::scm::{CommitSha, CredentialScope, ScmUrl};
use sqlx::{PgPool, PgTransaction};
use time::OffsetDateTime;

use paused_runtime::run_with_paused_queue_cleanup;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const LEASE: Duration = Duration::from_secs(60);
const INTERVAL: Duration = Duration::from_secs(300);
const WAIT: Duration = Duration::from_secs(5);
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const OTHER_SHA: &str = "0123456789abcdef0123456789abcdef01234568";
const BRANCH: &str = "https://example.invalid/repo#main";
const MAX_TWO: RetryPolicy = RetryPolicy {
    max_attempts: NonZeroU32::new(2).expect("two attempts is nonzero"),
    delay: Duration::ZERO,
};

#[tokio::test]
async fn claims_skip_locked_sources_and_do_not_duplicate_work() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let fixture = Fixture::create(pool).await?;
    let one = fixture.set(pool, None, BRANCH).await?;
    let two = fixture.set(pool, Some(fixture.first), BRANCH).await?;
    let three = fixture.set(pool, Some(fixture.second), BRANCH).await?;
    let queue = PgScmQueue::new(db.db());
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT id FROM scm_sources WHERE id = $1 FOR UPDATE")
        .bind(one)
        .execute(&mut *tx)
        .await?;

    let (a, b) = tokio::time::timeout(WAIT, async {
        tokio::try_join!(queue.claim(1, LEASE, "a"), queue.claim(1, LEASE, "b"))
    })
    .await??;
    let mut claimed: Vec<_> = a.into_iter().chain(b).map(|claim| claim.id).collect();
    claimed.sort_unstable();
    assert_eq!(claimed, [two, three]);
    tx.commit().await?;
    assert_eq!(claim_one(&queue, "c").await?.id, one);
    assert!(queue.claim(1, LEASE, "c").await?.is_empty());
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn active_claim_lookup_reads_live_scope_without_waiting_for_source_row_lock() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let fixture = Fixture::create(pool).await?;
    let project_id = fixture.set(pool, None, BRANCH).await?;
    let package_id = fixture.set(pool, Some(fixture.first), BRANCH).await?;
    let queue = PgScmQueue::new(db.db());
    let claims = queue.claim(2, LEASE, "worker").await?;
    assert_eq!(claims.len(), 2);
    let src_shard_id: i64 =
        sqlx::query_scalar("SELECT id FROM storage_shards WHERE name = 'source'")
            .fetch_one(pool)
            .await?;
    let mut locked = pool.begin().await?;
    sqlx::query("SELECT id FROM scm_sources WHERE id IN ($1, $2) FOR UPDATE")
        .bind(project_id)
        .bind(package_id)
        .fetch_all(&mut *locked)
        .await?;
    let mut conn = pool.acquire().await?;
    for (id, package) in [(project_id, None), (package_id, Some(fixture.first))] {
        let claim = claims
            .iter()
            .find(|claim| claim.id == id)
            .ok_or("missing claim for scope")?;
        let active = tokio::time::timeout(
            WAIT,
            queue::find_claim(&mut conn, id, claim.attempt, "worker"),
        )
        .await??;
        assert_eq!(&active.claim, claim);
        assert_eq!(active.claim.item.project_id, fixture.project);
        assert_eq!(active.claim.item.package_id, package);
        assert_eq!(active.project.as_str(), "Scm");
        assert_eq!(active.src_shard_id, src_shard_id);
    }
    locked.rollback().await?;
    assert!(matches!(
        queue::find_claim(&mut conn, -1, claims[0].attempt, "worker").await,
        Err(ScmError::LeaseLost(lost)) if lost.id == -1 && lost.attempt == claims[0].attempt
    ));
    drop(conn);
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn active_claim_lookup_rejects_deleted_registrations_and_archived_scopes() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let fixture = Fixture::create(pool).await?;
    let project_id = fixture.set(pool, None, BRANCH).await?;
    let package_id = fixture.set(pool, Some(fixture.first), BRANCH).await?;
    let queue = PgScmQueue::new(db.db());
    let claims = queue.claim(2, LEASE, "worker").await?;
    let project = claims
        .iter()
        .find(|claim| claim.id == project_id)
        .ok_or("missing project claim")?;
    let package = claims
        .iter()
        .find(|claim| claim.id == package_id)
        .ok_or("missing package claim")?;

    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE packages SET deleted_at = clock_timestamp() WHERE id = $1")
        .bind(fixture.first)
        .execute(&mut *tx)
        .await?;
    assert!(matches!(
        queue::find_claim(&mut tx, package.id, package.attempt, "worker").await,
        Err(ScmError::LeaseLost(_))
    ));
    let active = queue::find_claim(&mut tx, project.id, project.attempt, "worker").await?;
    assert_eq!(&active.claim, project);
    tx.rollback().await?;

    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE projects SET deleted_at = clock_timestamp() WHERE id = $1")
        .bind(fixture.project)
        .execute(&mut *tx)
        .await?;
    for claim in &claims {
        assert!(matches!(
            queue::find_claim(&mut tx, claim.id, claim.attempt, "worker").await,
            Err(ScmError::LeaseLost(_))
        ));
    }
    tx.rollback().await?;

    let mut tx = pool.begin().await?;
    assert!(scm::remove_source(&mut tx, fixture.project, Some(fixture.first)).await?);
    tx.commit().await?;
    let mut conn = pool.acquire().await?;
    assert!(matches!(
        queue::find_claim(&mut conn, package.id, package.attempt, "worker").await,
        Err(ScmError::LeaseLost(_))
    ));
    drop(conn);
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn requests_coalesce_and_a_source_edit_revokes_a_live_claim() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let fixture = Fixture::create(pool).await?;
    let id = fixture.set(pool, None, BRANCH).await?;
    fixture.request(pool).await?;
    let queue = PgScmQueue::new(db.db());
    let first = claim_one(&queue, "worker").await?;
    fixture.request(pool).await?;
    fixture.request(pool).await?;
    let sha = SHA.parse()?;
    finish(pool, &first, &sha).await?;
    let after_rerun = fixture.find(pool).await?;
    assert_eq!(after_rerun.state, ScmState::Pending);
    assert_eq!(after_rerun.current_commit.as_ref(), Some(&sha));

    let next = claim_one(&queue, "worker").await?;
    assert_eq!(next.id, id);
    assert!(next.attempt.number() > first.attempt.number());
    assert_eq!(fixture.set(pool, None, BRANCH).await?, id);
    assert_eq!(fixture.find(pool).await?.state, ScmState::Running);
    assert_eq!(
        fixture
            .set(pool, None, "https://example.invalid/other#main")
            .await?,
        id
    );
    let edited = fixture.find(pool).await?;
    assert_eq!(edited.state, ScmState::Pending);
    assert_eq!(edited.current_commit, None);
    assert_eq!(edited.checked_at, None);
    assert_eq!(edited.synced_at, None);
    assert!(matches!(
        finish(pool, &next, &sha).await,
        Err(ScmError::LeaseLost(_))
    ));
    let mut conn = pool.acquire().await?;
    assert!(matches!(
        queue::find_claim(&mut conn, id, next.attempt, "worker").await,
        Err(ScmError::LeaseLost(_))
    ));
    let current = claim_one(&queue, "worker").await?;
    assert!(current.attempt.number() > next.attempt.number());
    let active = queue::find_claim(&mut conn, id, current.attempt, "worker").await?;
    assert_eq!(active.claim.item.url, edited.url);
    drop(conn);
    let mut rolled_back = pool.begin().await?;
    lock_project(&mut rolled_back, fixture.project).await?;
    queue::finish(&mut rolled_back, &current, &sha).await?;
    rolled_back.rollback().await?;
    let after_rollback = fixture.find(pool).await?;
    assert_eq!(after_rollback.state, ScmState::Running);
    assert_eq!(after_rollback.current_commit, None);
    finish(pool, &current, &sha).await?;
    assert_eq!(fixture.find(pool).await?.state, ScmState::Idle);
    assert!(queue.claim(1, LEASE, "worker").await?.is_empty());
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn project_metadata_preserves_an_unchanged_registration_and_revokes_changed_leases()
-> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let fixture = Fixture::create(pool).await?;
    let mut spec = ProjectMetaSpec {
        scmsync: Some(ScmUrl::parse(BRANCH)?),
        ..Default::default()
    };
    let mut tx = pool.begin().await?;
    PgProjects
        .replace_meta(&mut tx, fixture.project, &spec)
        .await?;
    tx.commit().await?;
    let registered = fixture.find(pool).await?;
    assert_eq!(registered.state, ScmState::Pending);
    assert_eq!(spec.scmsync.as_ref(), Some(&registered.url));

    let mut tx = pool.begin().await?;
    let schedule = "SELECT run_at FROM scm_sources WHERE id = $1";
    let run_at: OffsetDateTime = sqlx::query_scalar(schedule)
        .bind(registered.id)
        .fetch_one(&mut *tx)
        .await?;
    PgProjects.lock(&mut tx, fixture.project).await?;
    spec = PgProjects.load_meta(&mut tx, fixture.project).await?;
    assert_eq!(spec.scmsync.as_ref(), Some(&registered.url));
    spec.fields.title = "Renamed while pending".into();
    PgProjects
        .replace_meta(&mut tx, fixture.project, &spec)
        .await?;
    let after_edit: OffsetDateTime = sqlx::query_scalar(schedule)
        .bind(registered.id)
        .fetch_one(&mut *tx)
        .await?;
    assert_eq!(
        run_at, after_edit,
        "editing metadata must not reschedule work"
    );
    tx.commit().await?;

    let queue = PgScmQueue::new(db.db());
    let first = claim_one(&queue, "worker").await?;
    let sha = SHA.parse()?;
    finish(pool, &first, &sha).await?;
    fixture.request(pool).await?;
    let running = claim_one(&queue, "worker").await?;
    fixture.request(pool).await?;
    let before = fixture.find(pool).await?;
    assert_eq!(before.current_commit.as_ref(), Some(&sha));

    let mut tx = pool.begin().await?;
    spec.fields.title = "Renamed while running".into();
    PgProjects
        .replace_meta(&mut tx, fixture.project, &spec)
        .await?;
    tx.commit().await?;
    assert_eq!(fixture.find(pool).await?, before);
    let mut conn = pool.acquire().await?;
    let active = queue::find_claim(&mut conn, running.id, running.attempt, "worker").await?;
    assert_eq!(active.claim, running);
    finish(pool, &running, &sha).await?;
    assert_eq!(
        fixture.find(pool).await?.state,
        ScmState::Pending,
        "the queued follow-up check survives an unchanged URL"
    );

    let running = claim_one(&queue, "worker").await?;
    spec.scmsync = Some(ScmUrl::parse("https://example.invalid/repo#next")?);
    let mut tx = pool.begin().await?;
    PgProjects
        .replace_meta(&mut tx, fixture.project, &spec)
        .await?;
    tx.commit().await?;
    let changed = fixture.find(pool).await?;
    assert_eq!(changed.id, registered.id);
    assert_eq!(spec.scmsync.as_ref(), Some(&changed.url));
    assert_eq!(changed.state, ScmState::Pending);
    assert_eq!(changed.current_commit, None);
    assert!(matches!(
        finish(pool, &running, &sha).await,
        Err(ScmError::LeaseLost(_))
    ));

    let running = claim_one(&queue, "worker").await?;
    let package_id = fixture.set(pool, Some(fixture.first), BRANCH).await?;
    spec.scmsync = None;
    let mut tx = pool.begin().await?;
    PgProjects
        .replace_meta(&mut tx, fixture.project, &spec)
        .await?;
    tx.commit().await?;
    assert!(matches!(
        finish(pool, &running, &sha).await,
        Err(ScmError::LeaseLost(_))
    ));
    assert_eq!(
        PgProjects.load_meta(&mut conn, fixture.project).await?,
        spec
    );
    assert!(
        scm::find_source(&mut conn, fixture.project, None)
            .await?
            .is_none()
    );
    assert_eq!(
        scm::find_source(&mut conn, fixture.project, Some(fixture.first))
            .await?
            .map(|source| source.id),
        Some(package_id)
    );
    drop(conn);
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn project_metadata_requires_read_committed_to_set_a_source() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let fixture = Fixture::create(pool).await?;
    let spec = ProjectMetaSpec {
        scmsync: Some(ScmUrl::parse(BRANCH)?),
        ..Default::default()
    };
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
        .await?;
    assert!(matches!(
        PgProjects
            .replace_meta(&mut tx, fixture.project, &spec)
            .await,
        Err(ProjectError::Scm(ScmError::RequiresReadCommitted))
    ));
    tx.rollback().await?;

    let mut snapshot = pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let before = PgProjects.load_meta(&mut snapshot, fixture.project).await?;
    assert_eq!(before.scmsync, None);

    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    PgProjects
        .replace_meta(&mut tx, fixture.project, &spec)
        .await?;
    tx.commit().await?;
    assert_eq!(
        PgProjects.load_meta(&mut snapshot, fixture.project).await?,
        before
    );
    snapshot.commit().await?;
    let mut conn = pool.acquire().await?;
    assert_eq!(
        PgProjects.load_meta(&mut conn, fixture.project).await?,
        spec
    );
    drop(conn);
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn invalid_stored_project_scm_url_is_an_invalid_metadata_error() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let fixture = Fixture::create(pool).await?;
    let id = fixture.set(pool, None, BRANCH).await?;
    sqlx::query("UPDATE scm_sources SET url = 'invalid stored URL' WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?;
    let mut conn = pool.acquire().await?;
    assert!(matches!(
        PgProjects.load_meta(&mut conn, fixture.project).await,
        Err(ProjectError::InvalidMetadata)
    ));
    drop(conn);
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn each_claim_observes_current_credentials_and_preserves_url_scope_evidence() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let fixture = Fixture::create(pool).await?;
    let source = fixture.set(pool, None, BRANCH).await?;
    let queue = PgScmQueue::new(db.db());
    let mut conn = pool.acquire().await?;
    let name = "repo-access".parse()?;
    let scope = CredentialScope::new("example.invalid", 443, "/repo")?;
    let credential = PgScmCredentials
        .register_credential(&mut conn, &name, &scope)
        .await?;
    let target = GrantTarget::Project(fixture.project);
    PgScmCredentials
        .grant_credential(&mut conn, credential, target)
        .await?;
    let first = claim_one(&queue, "worker").await?;
    assert_eq!(first.item.credential_name.as_ref(), Some(&name));
    let audited: Option<String> =
        sqlx::query_scalar("SELECT credential_name FROM scm_sources WHERE id = $1")
            .bind(source)
            .fetch_one(&mut *conn)
            .await?;
    assert_eq!(audited.as_deref(), Some(name.as_str()));
    PgScmCredentials
        .revoke_credential(&mut conn, credential, target)
        .await?;
    let active = queue::find_claim(&mut conn, source, first.attempt, "worker").await?;
    assert_eq!(active.claim.item.credential_name.as_ref(), Some(&name));
    queue
        .fail(&first, ScmFailure::FetchFailed, &MAX_TWO)
        .await?;
    let retry = claim_one(&queue, "worker").await?;
    assert_eq!(retry.item.credential_name, None);
    let audited: Option<String> =
        sqlx::query_scalar("SELECT credential_name FROM scm_sources WHERE id = $1")
            .bind(source)
            .fetch_one(&mut *conn)
            .await?;
    assert_eq!(audited, None);

    PgScmCredentials
        .grant_credential(&mut conn, credential, target)
        .await?;
    drop(conn);
    fixture
        .set(pool, None, "https://example.invalid/other/../repo#main")
        .await?;
    assert_eq!(
        claim_one(&queue, "worker").await?.item.credential_name,
        None,
        "a normalized URL must not discard ambiguous credential path evidence"
    );
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn rejected_claim_releases_source_before_retry() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let fixture = Fixture::create(pool).await?;
    let source = fixture.set(pool, None, BRANCH).await?;
    let credential = {
        let mut conn = pool.acquire().await?;
        let name = "repo-access".parse()?;
        let scope = CredentialScope::new("example.invalid", 443, "/repo")?;
        let id = PgScmCredentials
            .register_credential(&mut conn, &name, &scope)
            .await?;
        PgScmCredentials
            .grant_credential(&mut conn, id, GrantTarget::Project(fixture.project))
            .await?;
        id
    };
    let update_prefix = "UPDATE scm_credentials SET path_prefix = $2 WHERE id = $1";
    sqlx::query(update_prefix)
        .bind(credential)
        .bind("repo")
        .execute(pool)
        .await?;

    let (paused_runtime, rejected) = run_with_paused_queue_cleanup(&db, |db| async move {
        PgScmQueue::new(&db).claim(1, LEASE, "worker").await
    })
    .await;
    assert!(
        matches!(
            rejected,
            Err(ScmError::Credential(CredentialError::InvalidStoredValue(_)))
        ),
        "claim must return the invalid credential error, got {rejected:?}"
    );

    sqlx::query(update_prefix)
        .bind(credential)
        .bind("/repo")
        .execute(pool)
        .await?;
    let retry = claim_one(&PgScmQueue::new(db.db()), "retry").await?;
    assert_eq!(retry.id, source);
    assert_eq!(
        retry.attempt.number(),
        1,
        "the rejected claim must roll back"
    );

    drop(paused_runtime);
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn only_committed_new_work_emits_an_scm_task_hint() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let fixture = Fixture::create(pool).await?;
    let bus = PgWakeupBus::connect(db.db()).await?;
    let mut subscription = bus.subscribe(&[Topic::Tasks]).await?;
    let url = ScmUrl::parse(BRANCH)?;
    let mut rolled_back = pool.begin().await?;
    scm::set_source(&mut rolled_back, fixture.project, None, &url).await?;
    rolled_back.rollback().await?;

    let mut barrier = pool.begin().await?;
    wakeup::notify(&mut barrier, Topic::Tasks, "barrier").await?;
    barrier.commit().await?;
    assert_eq!(
        tokio::time::timeout(WAIT, subscription.recv()).await?,
        Some(Wakeup::Hint {
            topic: Topic::Tasks,
            hint: "barrier".to_owned(),
        })
    );

    fixture.set(pool, None, BRANCH).await?;
    assert_eq!(
        tokio::time::timeout(WAIT, subscription.recv()).await?,
        Some(Wakeup::Hint {
            topic: Topic::Tasks,
            hint: queue::QUEUE.to_owned(),
        })
    );
    let mut duplicate = pool.begin().await?;
    scm::request_sync(&mut duplicate, fixture.project, None).await?;
    wakeup::notify(&mut duplicate, Topic::Tasks, "coalesced").await?;
    duplicate.commit().await?;
    assert_eq!(
        tokio::time::timeout(WAIT, subscription.recv()).await?,
        Some(Wakeup::Hint {
            topic: Topic::Tasks,
            hint: "coalesced".to_owned(),
        })
    );
    drop(bus);
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn lease_expiry_and_takeover_fence_owner_and_attempt_even_when_owner_is_reused() -> TestResult
{
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let fixture = Fixture::create(pool).await?;
    let id = fixture.set(pool, None, BRANCH).await?;
    let queue = PgScmQueue::new(db.db());
    let first = claim_one(&queue, "worker").await?;
    let mut wrong_owner = first.clone();
    wrong_owner.item.owner = "other".to_owned();
    assert!(matches!(
        queue.renew(&wrong_owner, LEASE).await,
        Err(ScmError::LeaseLost(_))
    ));
    let mut conn = pool.acquire().await?;
    assert!(matches!(
        queue::find_claim(&mut conn, id, first.attempt, &wrong_owner.item.owner).await,
        Err(ScmError::LeaseLost(_))
    ));
    let renewed = queue.renew(&first, LEASE * 2).await?;
    assert!(renewed > first.lease_expires_at);
    let active = queue::find_claim(&mut conn, id, first.attempt, "worker").await?;
    assert_eq!(active.claim.lease_expires_at, renewed);

    // The next write in this transaction sees database-clock expiry, even
    // though the transaction itself began before that expiry timestamp.
    let mut tx = pool.begin().await?;
    lock_project(&mut tx, fixture.project).await?;
    sqlx::query("UPDATE scm_sources SET lease_expires_at = clock_timestamp() WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    assert!(matches!(
        queue::find_claim(&mut tx, id, first.attempt, "worker").await,
        Err(ScmError::LeaseLost(_))
    ));
    let stale_sha = SHA.parse()?;
    assert!(matches!(
        queue::finish(&mut tx, &first, &stale_sha).await,
        Err(ScmError::LeaseLost(_))
    ));
    tx.commit().await?;
    assert_eq!(queue.requeue_expired(&MAX_TWO, 1).await?, 1);
    let takeover = claim_one(&queue, "worker").await?;
    assert!(takeover.attempt.number() > first.attempt.number());
    assert!(matches!(
        queue::find_claim(&mut conn, id, first.attempt, "worker").await,
        Err(ScmError::LeaseLost(_))
    ));
    let active = queue::find_claim(&mut conn, id, takeover.attempt, "worker").await?;
    assert_eq!(active.claim, takeover);
    drop(conn);
    assert!(matches!(
        queue.fail(&first, ScmFailure::FetchFailed, &MAX_TWO).await,
        Err(ScmError::LeaseLost(_))
    ));
    assert!(matches!(
        finish(pool, &first, &stale_sha).await,
        Err(ScmError::LeaseLost(_))
    ));
    let good_sha = OTHER_SHA.parse()?;
    finish(pool, &takeover, &good_sha).await?;
    assert_eq!(fixture.find(pool).await?.current_commit, Some(good_sha));
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn rejected_expired_operations_release_source_before_requeue() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let fixture = Fixture::create(pool).await?;
    let id = fixture.set(pool, None, BRANCH).await?;
    let queue = PgScmQueue::new(db.db());

    for renew in [true, false] {
        let operation = if renew { "renew" } else { "fail" };
        let claim = claim_one(&queue, "worker").await?;
        sqlx::query("UPDATE scm_sources SET lease_expires_at = clock_timestamp() WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await?;

        let (paused_runtime, rejected) = run_with_paused_queue_cleanup(&db, move |db| async move {
            let queue = PgScmQueue::new(&db);
            if renew {
                queue.renew(&claim, LEASE).await.map(|_| ())
            } else {
                queue.fail(&claim, ScmFailure::FetchFailed, &MAX_TWO).await
            }
        })
        .await;
        assert!(
            matches!(rejected, Err(ScmError::LeaseLost(_))),
            "{operation} must return LeaseLost for the expired source, got {rejected:?}"
        );
        assert_eq!(
            queue.requeue_expired(&MAX_TWO, 1).await?,
            1,
            "the reaper must not skip the source after {operation} was rejected"
        );
        drop(paused_runtime);
    }
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn failed_checks_obey_retry_budget_rerun_and_polling_limits() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let fixture = Fixture::create(pool).await?;
    let project_source = fixture.set(pool, None, BRANCH).await?;
    fixture.set(pool, Some(fixture.first), BRANCH).await?;
    fixture
        .set(
            pool,
            Some(fixture.second),
            &format!("https://example.invalid/pinned#{SHA}"),
        )
        .await?;
    let queue = PgScmQueue::new(db.db());
    let claims = queue.claim(3, LEASE, "worker").await?;
    let mut project_claim = None;
    let sha = SHA.parse()?;
    for claim in claims {
        if claim.id == project_source {
            project_claim = Some(claim);
        } else {
            finish(pool, &claim, &sha).await?;
        }
    }
    let first = project_claim.ok_or("expected project claim")?;
    queue
        .fail(&first, ScmFailure::FetchFailed, &MAX_TWO)
        .await?;
    let retry = claim_one(&queue, "worker").await?;
    fixture.request(pool).await?;
    queue
        .fail(&retry, ScmFailure::InvalidResult, &MAX_TWO)
        .await?;
    let rerun = claim_one(&queue, "worker").await?;
    queue
        .fail(&rerun, ScmFailure::FetchFailed, &MAX_TWO)
        .await?;
    let last = claim_one(&queue, "worker").await?;
    queue.fail(&last, ScmFailure::FetchFailed, &MAX_TWO).await?;
    let failed = fixture.find(pool).await?;
    assert_eq!(failed.state, ScmState::Failed);
    let failed_at = failed.checked_at.ok_or("missing failure check time")?;
    assert_eq!(failed.synced_at, None);
    let diagnostic = failed.last_error.ok_or("missing failure diagnostic")?;
    assert_eq!(diagnostic.code, "fetch_failed");
    assert_eq!(diagnostic.detail, "repository fetch failed");
    assert!(queue.claim(1, LEASE, "worker").await?.is_empty());
    assert_eq!(queue.enqueue_due(INTERVAL, 3).await?, 0);

    sqlx::query("UPDATE scm_sources SET checked_at = clock_timestamp() - interval '1 hour'")
        .execute(pool)
        .await?;
    assert_eq!(queue.enqueue_due(INTERVAL, 1).await?, 1);
    assert_eq!(queue.enqueue_due(INTERVAL, 3).await?, 1);
    let due = queue.claim(3, LEASE, "worker").await?;
    assert_eq!(due.len(), 2);
    assert!(
        due.iter()
            .all(|claim| claim.item.package_id != Some(fixture.second))
    );
    let fresh = due
        .iter()
        .find(|claim| claim.id == project_source)
        .ok_or("expected poll of failed project source")?;
    queue.fail(fresh, ScmFailure::FetchFailed, &MAX_TWO).await?;
    assert_eq!(fixture.find(pool).await?.state, ScmState::Pending);
    let recovered = claim_one(&queue, "worker").await?;
    finish(pool, &recovered, &sha).await?;
    let idle = fixture.find(pool).await?;
    assert_eq!(idle.state, ScmState::Idle);
    assert_eq!(idle.last_error, None);
    let checked_at = idle.checked_at.ok_or("missing recovery check time")?;
    let synced_at = idle.synced_at.ok_or("missing first sync time")?;
    assert!(failed_at <= synced_at && synced_at <= checked_at);
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn permanent_failures_save_diagnostics_and_only_rerun_on_request() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let fixture = Fixture::create(pool).await?;
    fixture.set(pool, None, BRANCH).await?;
    let queue = PgScmQueue::new(db.db());

    for (failure, code, detail) in [
        (
            ScmFailure::SshUnsupported,
            "ssh_unsupported",
            "SSH repository address is not available over HTTPS",
        ),
        (
            ScmFailure::AccessDenied,
            "access_denied",
            "repository not found or access denied",
        ),
        (
            ScmFailure::RefNotFound,
            "ref_not_found",
            "Git ref not found in the repository",
        ),
        (
            ScmFailure::Submodule,
            "submodule_unsupported",
            "repository contains unsupported submodules",
        ),
        (
            ScmFailure::Lfs,
            "lfs_unsupported",
            "repository contains unsupported Git LFS files",
        ),
        (
            ScmFailure::UnsafePath,
            "unsafe_path",
            "repository contains an unsafe path or symbolic link",
        ),
        (
            ScmFailure::LimitExceeded,
            "limit_exceeded",
            "repository exceeds the configured limits",
        ),
        (
            ScmFailure::MissingLayout,
            "missing_layout",
            "conf/layer.conf or bin/bitbake not found",
        ),
        (
            ScmFailure::ProjectLocked,
            "project_locked",
            "project is locked",
        ),
    ] {
        let first = claim_one(&queue, "worker").await?;
        queue.fail(&first, failure, &MAX_TWO).await?;
        let failed = fixture.find(pool).await?;
        assert_eq!(failed.state, ScmState::Failed, "{failure:?}");
        let diagnostic = failed.last_error.ok_or("missing failure diagnostic")?;
        assert_eq!(diagnostic.code, code, "{failure:?}");
        assert_eq!(diagnostic.detail, detail, "{failure:?}");
        assert!(queue.claim(1, LEASE, "worker").await?.is_empty());

        fixture.request(pool).await?;
        let next = claim_one(&queue, "worker").await?;
        fixture.request(pool).await?;
        queue.fail(&next, failure, &MAX_TWO).await?;
        assert_eq!(
            fixture.find(pool).await?.state,
            ScmState::Pending,
            "{failure:?} must preserve an explicit follow-up request"
        );
    }

    let claim = claim_one(&queue, "worker").await?;
    queue.fail(&claim, ScmFailure::Lock, &MAX_TWO).await?;
    assert_eq!(fixture.find(pool).await?.state, ScmState::Pending);
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn registration_lookup_checks_precedence_and_live_scope() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let fixture = Fixture::create(pool).await?;
    let mut old_snapshot = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *old_snapshot)
        .await?;
    assert!(matches!(
        scm::set_source(
            &mut old_snapshot,
            fixture.project,
            None,
            &ScmUrl::parse(BRANCH)?,
        )
        .await,
        Err(ScmError::RequiresReadCommitted)
    ));
    old_snapshot.rollback().await?;
    let shared = fixture.set(pool, None, BRANCH).await?;
    let direct = fixture.set(pool, Some(fixture.first), BRANCH).await?;
    let mut conn = pool.acquire().await?;
    for (package_id, expected) in [(fixture.first, direct), (fixture.second, shared)] {
        let matched = scm::find_managing_source(&mut conn, fixture.project, Some(package_id))
            .await?
            .ok_or("missing managing source")?;
        assert_eq!(matched.id, expected);
    }
    assert!(
        scm::find_source(&mut conn, fixture.project, Some(fixture.second))
            .await?
            .is_none()
    );
    drop(conn);
    let mut tx = pool.begin().await?;
    assert!(scm::remove_source(&mut tx, fixture.project, Some(fixture.first)).await?);
    assert!(!scm::remove_source(&mut tx, fixture.project, Some(fixture.first)).await?);
    assert_eq!(
        scm::find_managing_source(&mut tx, fixture.project, Some(fixture.first))
            .await?
            .ok_or("project fallback after removal")?
            .id,
        shared
    );
    tx.commit().await?;
    fixture.set(pool, Some(fixture.first), BRANCH).await?;
    sqlx::query("UPDATE packages SET deleted_at = clock_timestamp() WHERE id = $1")
        .bind(fixture.first)
        .execute(pool)
        .await?;
    let mut conn = pool.acquire().await?;
    assert!(
        scm::find_managing_source(&mut conn, fixture.project, Some(fixture.first))
            .await?
            .is_none()
    );
    drop(conn);
    let queue = PgScmQueue::new(db.db());
    let claims = queue.claim(2, LEASE, "worker").await?;
    assert_eq!(claims.first().map(|claim| claim.id), Some(shared));
    assert_eq!(claims.len(), 1);
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn live_state_sequence_respects_the_persisted_transition_contract() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let fixture = Fixture::create(pool).await?;
    fixture.set(pool, None, BRANCH).await?;
    let queue = PgScmQueue::new(db.db());
    let sha = SHA.parse()?;
    let mut state = fixture.find(pool).await?.state;
    assert!(ScmState::INITIAL.contains(&state));
    let mut observed = Vec::new();
    for settlement in [
        ScmState::Idle,
        ScmState::Pending,
        ScmState::Failed,
        ScmState::Idle,
    ] {
        if state != ScmState::Pending {
            fixture.request(pool).await?;
            record(&fixture, pool, &mut state, &mut observed).await?;
        }
        let claim = claim_one(&queue, "worker").await?;
        record(&fixture, pool, &mut state, &mut observed).await?;
        match settlement {
            ScmState::Idle => finish(pool, &claim, &sha).await?,
            ScmState::Pending => {
                queue
                    .fail(&claim, ScmFailure::FetchFailed, &MAX_TWO)
                    .await?
            }
            ScmState::Failed => {
                queue
                    .fail(&claim, ScmFailure::FetchRejected, &MAX_TWO)
                    .await?
            }
            ScmState::Running => unreachable!("running work cannot be settled into running"),
        }
        record(&fixture, pool, &mut state, &mut observed).await?;
        assert_eq!(state, settlement);
    }
    assert!(
        ScmState::TRANSITIONS
            .iter()
            .all(|edge| observed.contains(edge))
    );
    db.close().await;
    Ok(())
}

async fn record(
    fixture: &Fixture,
    pool: &PgPool,
    state: &mut ScmState,
    observed: &mut Vec<(ScmState, ScmState)>,
) -> TestResult {
    let next = fixture.find(pool).await?.state;
    assert!(ScmState::allows(*state, next), "{state:?} -> {next:?}");
    observed.push((*state, next));
    *state = next;
    Ok(())
}

async fn claim_one(queue: &PgScmQueue, owner: &str) -> TestResult<ScmClaim> {
    queue
        .claim(1, LEASE, owner)
        .await?
        .pop()
        .ok_or_else(|| "expected ready SCM source".into())
}

async fn lock_project(tx: &mut PgTransaction<'_>, project_id: i64) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT id FROM projects WHERE id = $1 AND deleted_at IS NULL FOR SHARE")
        .bind(project_id)
        .fetch_one(&mut **tx)
        .await?;
    Ok(())
}

async fn finish(pool: &PgPool, claim: &ScmClaim, sha: &CommitSha) -> Result<(), ScmError> {
    let mut tx = pool.begin().await?;
    lock_project(&mut tx, claim.item.project_id).await?;
    if let Some(package_id) = claim.item.package_id {
        sqlx::query("SELECT id FROM packages WHERE id = $1 FOR NO KEY UPDATE")
            .bind(package_id)
            .fetch_one(&mut *tx)
            .await?;
    }
    queue::finish(&mut tx, claim, sha).await?;
    tx.commit().await?;
    Ok(())
}

struct Fixture {
    project: i64,
    first: i64,
    second: i64,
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
        let project = sqlx::query_scalar(
            "INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Scm', s.id, r.id FROM storage_shards s CROSS JOIN storage_shards r
             WHERE s.name = 'source' AND r.name = 'repo' RETURNING projects.id",
        )
        .fetch_one(&mut *tx)
        .await?;
        let packages: Vec<i64> = sqlx::query_scalar(
            "INSERT INTO packages (project_id, name) VALUES ($1, 'one'), ($1, 'two') RETURNING id",
        )
        .bind(project)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Self {
            project,
            first: packages[0],
            second: packages[1],
        })
    }

    async fn set(&self, pool: &PgPool, package_id: Option<i64>, url: &str) -> TestResult<i64> {
        let mut tx = pool.begin().await?;
        let id = scm::set_source(&mut tx, self.project, package_id, &ScmUrl::parse(url)?).await?;
        tx.commit().await?;
        Ok(id)
    }

    async fn request(&self, pool: &PgPool) -> TestResult {
        let mut tx = pool.begin().await?;
        scm::request_sync(&mut tx, self.project, None).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn find(&self, pool: &PgPool) -> TestResult<ManagedSource> {
        let mut conn = pool.acquire().await?;
        scm::find_source(&mut conn, self.project, None)
            .await?
            .ok_or_else(|| "expected registered project source".into())
    }
}
