#![cfg(feature = "testing")]

use std::error::Error;
use std::num::NonZeroU32;
use std::time::Duration;

use obsr_db::source::scm::queue::{self, PgScmQueue, RetryPolicy, ScmClaim, ScmError, ScmFailure};
use obsr_db::source::scm::{self, ManagedSource, ScmState};
use obsr_db::testing::TestDb;
use serde_json::{Value, json};
use sqlx::{PgPool, PgTransaction};
use time::OffsetDateTime;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const BRANCH: &str = "https://example.invalid/repo#main";
const FIXED: &str = "https://example.invalid/repo#0123456789abcdef0123456789abcdef01234567";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const LEASE: Duration = Duration::from_secs(60);
const INTERVAL: Duration = Duration::from_secs(300);
const MAX_TWO: RetryPolicy = RetryPolicy {
    max_attempts: NonZeroU32::new(2).expect("two attempts is nonzero"),
    delay: Duration::ZERO,
};

#[tokio::test]
async fn update_requests_coalesce_in_every_state_without_losing_staleness() -> TestResult {
    use ScmState::{Failed, Idle, Pending, Running};

    let db = TestDb::start().await;
    let pool = db.db().pool();
    let project = create_project(pool).await?;
    let package = Some(create_package(pool, project, "pkg").await?);
    let id = set(pool, project, package, BRANCH).await?;
    let queue = PgScmQueue::new(db.db());
    assert_state(pool, project, package, Pending, true).await?;
    assert!(!request_update(pool, project, package).await?);

    finish(pool, &claim_one(&queue).await?).await?;
    expect_events(pool, &["pkg"]).await?;

    request_sync(pool, project, package).await?;
    let run_at: OffsetDateTime = sqlx::query_scalar("SELECT run_at FROM scm_sources WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await?;
    assert_state(pool, project, package, Pending, false).await?;
    assert!(request_update(pool, project, package).await?);
    assert!(!request_update(pool, project, package).await?);
    assert_eq!(
        sqlx::query_scalar::<_, OffsetDateTime>("SELECT run_at FROM scm_sources WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await?,
        run_at,
    );
    let claim = claim_one(&queue).await?;
    assert_state(pool, project, package, Running, true).await?;
    assert!(!request_update(pool, project, package).await?);
    finish(pool, &claim).await?;
    assert_state(pool, project, package, Pending, true).await?;
    expect_events(pool, &["pkg"]).await?;
    finish(pool, &claim_one(&queue).await?).await?;
    expect_events(pool, &["pkg", "pkg"]).await?;

    for request in [Running, Idle, Failed] {
        match request {
            Running => {
                request_sync(pool, project, package).await?;
                let claim = claim_one(&queue).await?;
                request_sync(pool, project, package).await?;
                finish(pool, &claim).await?;
                assert_state(pool, project, package, Pending, false).await?;
                let claim = claim_one(&queue).await?;
                request_sync(pool, project, package).await?;
                assert_state(pool, project, package, Running, false).await?;
                assert!(request_update(pool, project, package).await?);
                assert!(!request_update(pool, project, package).await?);
                finish(pool, &claim).await?;
                assert_state(pool, project, package, Pending, true).await?;
            }
            Idle => {
                assert_state(pool, project, package, Idle, false).await?;
                assert!(request_update(pool, project, package).await?);
                assert_state(pool, project, package, Pending, true).await?;
            }
            Failed => {
                request_sync(pool, project, package).await?;
                let claim = claim_one(&queue).await?;
                queue
                    .fail(&claim, ScmFailure::PackageLocked, &MAX_TWO)
                    .await?;
                assert_state(pool, project, package, Failed, false).await?;
                assert!(request_update(pool, project, package).await?);
                assert_state(pool, project, package, Pending, true).await?;
            }
            Pending => unreachable!("pending requests were covered separately"),
        }
        finish(pool, &claim_one(&queue).await?).await?;
    }
    expect_events(pool, &["pkg", "pkg", "pkg", "pkg", "pkg"]).await?;
    assert_state(pool, project, package, Idle, false).await?;
    assert_eq!(set(pool, project, package, BRANCH).await?, id);
    assert_state(pool, project, package, Idle, false).await?;
    assert_eq!(set(pool, project, package, FIXED).await?, id);
    let source = assert_state(pool, project, package, Pending, true).await?;
    assert_eq!(source.current_commit, None);
    expect_events(pool, &["pkg", "pkg", "pkg", "pkg", "pkg"]).await?;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn only_stale_terminal_package_failures_and_cleared_updates_append_events() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let project = create_project(pool).await?;
    let package = Some(create_package(pool, project, "pkg").await?);
    let source = set(pool, project, package, BRANCH).await?;
    let queue = PgScmQueue::new(db.db());

    let claim = claim_one(&queue).await?;
    queue
        .fail(&claim, ScmFailure::FetchFailed, &MAX_TWO)
        .await?;
    assert_state(pool, project, package, ScmState::Pending, true).await?;
    expect_events(pool, &[]).await?;
    let claim = claim_one(&queue).await?;
    assert!(!request_update(pool, project, package).await?);
    queue
        .fail(&claim, ScmFailure::PackageLocked, &MAX_TWO)
        .await?;
    assert_state(pool, project, package, ScmState::Pending, true).await?;
    expect_events(pool, &[]).await?;
    let claim = claim_one(&queue).await?;
    queue
        .fail(&claim, ScmFailure::PackageLocked, &MAX_TWO)
        .await?;
    let failed = assert_state(pool, project, package, ScmState::Failed, true).await?;
    let diagnostic = failed.last_error.ok_or("missing package lock diagnostic")?;
    assert_eq!(
        (diagnostic.code.as_str(), diagnostic.detail.as_str()),
        ("package_locked", "package is locked"),
    );
    expect_events(pool, &["pkg"]).await?;
    assert!(!request_update(pool, project, package).await?);
    finish(pool, &claim_one(&queue).await?).await?;
    expect_events(pool, &["pkg", "pkg"]).await?;

    for fail in [false, true] {
        age_check(pool, source).await?;
        assert_eq!(queue.enqueue_due(INTERVAL, 1).await?, 1);
        let claim = claim_one(&queue).await?;
        if fail {
            queue
                .fail(&claim, ScmFailure::PackageLocked, &MAX_TWO)
                .await?;
            assert_state(pool, project, package, ScmState::Failed, false).await?;
        } else {
            finish(pool, &claim).await?;
            assert_state(pool, project, package, ScmState::Idle, false).await?;
        }
        expect_events(pool, &["pkg", "pkg"]).await?;
    }

    set(pool, project, None, BRANCH).await?;
    finish(pool, &claim_one(&queue).await?).await?;
    assert!(request_update(pool, project, None).await?);
    queue
        .fail(
            &claim_one(&queue).await?,
            ScmFailure::FetchRejected,
            &MAX_TWO,
        )
        .await?;
    assert_state(pool, project, None, ScmState::Failed, true).await?;
    expect_events(pool, &["pkg", "pkg"]).await?;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn expiry_retries_then_emits_once_for_each_stale_live_package_that_exhausts() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let project = create_project(pool).await?;
    let fresh = create_package(pool, project, "fresh").await?;
    let fresh_id = set(pool, project, Some(fresh), BRANCH).await?;
    let queue = PgScmQueue::new(db.db());
    finish(pool, &claim_one(&queue).await?).await?;
    request_sync(pool, project, Some(fresh)).await?;

    let mut stale_ids = Vec::new();
    for name in ["alpha", "beta"] {
        let package = create_package(pool, project, name).await?;
        stale_ids.push((package, set(pool, project, Some(package), FIXED).await?));
    }
    let project_source = set(pool, project, None, FIXED).await?;
    let archived = create_package(pool, project, "archived").await?;
    let archived_source = set(pool, project, Some(archived), BRANCH).await?;
    let rerun = Some(create_package(pool, project, "rerun").await?);
    let rerun_id = set(pool, project, rerun, FIXED).await?;
    let claims = queue.claim(6, LEASE, "worker").await?;
    assert_eq!(claims.len(), 6);

    let mut wrong_scope = claims
        .iter()
        .find(|claim| claim.id == stale_ids[0].1)
        .ok_or("missing alpha claim")?
        .clone();
    wrong_scope.item.package_id = Some(fresh);
    assert!(matches!(
        queue
            .fail(&wrong_scope, ScmFailure::PackageLocked, &MAX_TWO)
            .await,
        Err(ScmError::LeaseLost(_))
    ));
    sqlx::query("UPDATE packages SET deleted_at = clock_timestamp() WHERE id = $1")
        .bind(archived)
        .execute(pool)
        .await?;
    let archived_claim = claims
        .iter()
        .find(|claim| claim.id == archived_source)
        .ok_or("missing archived claim")?;
    assert!(matches!(
        queue
            .fail(archived_claim, ScmFailure::PackageLocked, &MAX_TWO)
            .await,
        Err(ScmError::LeaseLost(_))
    ));
    for claim in &claims {
        expire(pool, claim.id).await?;
    }

    assert_eq!(queue.requeue_expired(&MAX_TWO, 6).await?, 5);
    for (package, _) in &stale_ids {
        assert_state(pool, project, Some(*package), ScmState::Pending, true).await?;
    }
    assert_state(pool, project, Some(fresh), ScmState::Pending, false).await?;
    expect_events(pool, &["fresh"]).await?;
    assert_eq!(queue.claim(6, LEASE, "worker").await?.len(), 5);
    assert!(!request_update(pool, project, rerun).await?);

    // Give the stale package leases the earliest deadlines so a bounded sweep
    // must handle one, then the next sweep mixes a stale failure with quiet ones.
    for id in [fresh_id, project_source, rerun_id] {
        expire(pool, id).await?;
    }
    for (_, id) in &stale_ids {
        sqlx::query(
            "UPDATE scm_sources SET lease_expires_at = TIMESTAMPTZ '2000-01-01 00:00:00+00'
                                   + id * interval '1 millisecond' WHERE id = $1",
        )
        .bind(id)
        .execute(pool)
        .await?;
    }
    assert_eq!(queue.requeue_expired(&MAX_TWO, 1).await?, 1);
    expect_events(pool, &["alpha", "fresh"]).await?;
    assert_eq!(queue.requeue_expired(&MAX_TWO, 6).await?, 4);
    assert_eq!(queue.requeue_expired(&MAX_TWO, 6).await?, 0);
    expect_events(pool, &["alpha", "beta", "fresh"]).await?;
    for (package, _) in stale_ids {
        let source = assert_state(pool, project, Some(package), ScmState::Failed, true).await?;
        assert_eq!(
            source.last_error.ok_or("missing lease diagnostic")?.code,
            "lease_expired",
        );
    }
    assert_state(pool, project, Some(fresh), ScmState::Failed, false).await?;
    assert_state(pool, project, None, ScmState::Failed, true).await?;
    assert_state(pool, project, rerun, ScmState::Pending, true).await?;
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT state FROM scm_sources WHERE id = $1")
            .bind(archived_source)
            .fetch_one(pool)
            .await?,
        "running",
    );
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn settlements_and_events_rollback_together() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let project = create_project(pool).await?;
    let package = Some(create_package(pool, project, "pkg").await?);
    let id = set(pool, project, package, BRANCH).await?;
    let queue = PgScmQueue::new(db.db());

    let claim = claim_one(&queue).await?;
    let mut tx = pool.begin().await?;
    finish_in(&mut tx, &claim).await?;
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM events WHERE kind = 'source.changed'")
            .fetch_one(&mut *tx)
            .await?,
        1,
    );
    expect_events(pool, &[]).await?;
    tx.rollback().await?;
    assert_state(pool, project, package, ScmState::Running, true).await?;
    expect_events(pool, &[]).await?;

    sqlx::raw_sql(
        "CREATE FUNCTION reject_source_change() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN RAISE EXCEPTION 'test rejected source.changed'; END; $$;
         CREATE TRIGGER reject_source_change BEFORE INSERT ON events FOR EACH ROW
         WHEN (NEW.kind = 'source.changed') EXECUTE FUNCTION reject_source_change();",
    )
    .execute(pool)
    .await?;
    assert!(matches!(
        queue.fail(&claim, ScmFailure::PackageLocked, &MAX_TWO).await,
        Err(ScmError::Database(sqlx::Error::Database(error))) if error.message() == "test rejected source.changed"
    ));
    assert_state(pool, project, package, ScmState::Running, true).await?;
    expire(pool, id).await?;
    let no_retry = RetryPolicy {
        max_attempts: NonZeroU32::MIN,
        ..MAX_TWO
    };
    assert!(matches!(
        queue.requeue_expired(&no_retry, 1).await,
        Err(ScmError::Database(sqlx::Error::Database(error))) if error.message() == "test rejected source.changed"
    ));
    assert_state(pool, project, package, ScmState::Running, true).await?;
    expect_events(pool, &[]).await?;
    sqlx::query("DROP TRIGGER reject_source_change ON events")
        .execute(pool)
        .await?;
    assert_eq!(queue.requeue_expired(&no_retry, 1).await?, 1);
    assert_state(pool, project, package, ScmState::Failed, true).await?;
    expect_events(pool, &["pkg"]).await?;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn managed_polling_retries_only_due_stale_failures_and_reverts_on_detach() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let project = create_project(pool).await?;
    set(pool, project, None, FIXED).await?;
    let queue = PgScmQueue::new(db.db());

    let mut cases = Vec::new();
    for (name, url, state, stale, due_while_managed, due_when_ordinary) in [
        ("idle", BRANCH, "idle", false, false, true),
        ("idle-stale", BRANCH, "idle", true, false, true),
        ("idle-fixed", FIXED, "idle", true, false, false),
        ("failed", BRANCH, "failed", false, false, true),
        ("failed-fixed", FIXED, "failed", false, false, false),
        ("stale", BRANCH, "failed", true, true, true),
        ("stale-fixed", FIXED, "failed", true, true, false),
    ] {
        let package = Some(create_package(pool, project, name).await?);
        let id = set(pool, project, package, url).await?;
        cases.push((
            package,
            id,
            state,
            stale,
            due_while_managed,
            due_when_ordinary,
        ));
        sqlx::query(
            "UPDATE scm_sources SET state = $2, stale = $3, run_at = NULL,
                 checked_at = statement_timestamp(),
                 last_error_code = CASE WHEN $2 = 'failed' THEN 'fetch_failed' END,
                 last_error_detail = CASE WHEN $2 = 'failed' THEN 'repository fetch failed' END
             WHERE id = $1",
        )
        .bind(id)
        .bind(state)
        .bind(stale)
        .execute(pool)
        .await?;
    }
    assert_eq!(queue.enqueue_due(INTERVAL, 10).await?, 0);
    for (_, id, ..) in &cases {
        age_check(pool, *id).await?;
    }
    assert_eq!(queue.enqueue_due(INTERVAL, 10).await?, 2);

    for &(package, id, state, stale, due_while_managed, _) in &cases {
        let source = find(pool, project, package).await?;
        assert_eq!(source.stale, stale);
        assert_eq!(source.state == ScmState::Pending, due_while_managed, "{id}");
        // Put managed candidates back in their original state to exercise the
        // ordinary rule against the same (unmodified) mix after detaching.
        if due_while_managed {
            sqlx::query("UPDATE scm_sources SET state = $2, run_at = NULL WHERE id = $1")
                .bind(id)
                .bind(state)
                .execute(pool)
                .await?;
        }
    }
    let mut tx = pool.begin().await?;
    assert!(scm::remove_source(&mut tx, project, None).await?);
    tx.commit().await?;
    assert_eq!(queue.enqueue_due(INTERVAL, 10).await?, 4);
    for (package, id, _, stale, _, due_when_ordinary) in cases {
        let source = find(pool, project, package).await?;
        assert_eq!(source.stale, stale);
        assert_eq!(source.state == ScmState::Pending, due_when_ordinary, "{id}");
    }
    expect_events(pool, &[]).await?;
    db.close().await;
    Ok(())
}

async fn create_project(pool: &PgPool) -> TestResult<i64> {
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url) VALUES
         ('src', 'source', 'https://src.invalid', 'https://src.invalid'),
         ('repo', 'repo', 'https://repo.invalid', 'https://repo.invalid')",
    )
    .execute(pool)
    .await?;
    Ok(sqlx::query_scalar(
        "INSERT INTO projects (name, src_shard_id, repo_shard_id)
         SELECT 'Scm', s.id, r.id FROM storage_shards s CROSS JOIN storage_shards r
         WHERE s.name = 'source' AND r.name = 'repo' RETURNING projects.id",
    )
    .fetch_one(pool)
    .await?)
}

async fn create_package(pool: &PgPool, project: i64, name: &str) -> TestResult<i64> {
    Ok(
        sqlx::query_scalar("INSERT INTO packages (project_id, name) VALUES ($1, $2) RETURNING id")
            .bind(project)
            .bind(name)
            .fetch_one(pool)
            .await?,
    )
}

async fn set(pool: &PgPool, project: i64, package: Option<i64>, url: &str) -> TestResult<i64> {
    let mut tx = pool.begin().await?;
    let id = scm::set_source(&mut tx, project, package, &url.parse()?).await?;
    tx.commit().await?;
    Ok(id)
}

async fn request_update(pool: &PgPool, project: i64, package: Option<i64>) -> TestResult<bool> {
    let mut tx = pool.begin().await?;
    let changed = scm::request_update(&mut tx, project, package).await?;
    tx.commit().await?;
    Ok(changed)
}

async fn request_sync(pool: &PgPool, project: i64, package: Option<i64>) -> TestResult {
    let mut tx = pool.begin().await?;
    scm::request_sync(&mut tx, project, package).await?;
    tx.commit().await?;
    Ok(())
}

async fn find(pool: &PgPool, project: i64, package: Option<i64>) -> TestResult<ManagedSource> {
    let mut conn = pool.acquire().await?;
    scm::find_source(&mut conn, project, package)
        .await?
        .ok_or_else(|| "missing SCM registration".into())
}

async fn assert_state(
    pool: &PgPool,
    project: i64,
    package: Option<i64>,
    state: ScmState,
    stale: bool,
) -> TestResult<ManagedSource> {
    let source = find(pool, project, package).await?;
    assert_eq!((source.state, source.stale), (state, stale), "{source:?}");
    Ok(source)
}

async fn claim_one(queue: &PgScmQueue) -> TestResult<ScmClaim> {
    queue
        .claim(1, LEASE, "worker")
        .await?
        .pop()
        .ok_or_else(|| "missing ready SCM claim".into())
}

async fn finish(pool: &PgPool, claim: &ScmClaim) -> TestResult {
    let mut tx = pool.begin().await?;
    finish_in(&mut tx, claim).await?;
    tx.commit().await?;
    Ok(())
}

async fn finish_in(tx: &mut PgTransaction<'_>, claim: &ScmClaim) -> TestResult {
    sqlx::query("SELECT id FROM projects WHERE id = $1 AND deleted_at IS NULL FOR SHARE")
        .bind(claim.item.project_id)
        .fetch_one(&mut **tx)
        .await?;
    if let Some(package) = claim.item.package_id {
        sqlx::query(
            "SELECT id FROM packages WHERE id = $1 AND deleted_at IS NULL FOR NO KEY UPDATE",
        )
        .bind(package)
        .fetch_one(&mut **tx)
        .await?;
    }
    queue::finish(tx, claim, &SHA.parse()?).await?;
    Ok(())
}

async fn expire(pool: &PgPool, id: i64) -> TestResult {
    sqlx::query(
        "UPDATE scm_sources SET lease_expires_at = statement_timestamp() - interval '1 hour'
         WHERE id = $1",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

async fn age_check(pool: &PgPool, id: i64) -> TestResult {
    sqlx::query(
        "UPDATE scm_sources SET checked_at = statement_timestamp() - interval '1 hour'
         WHERE id = $1",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

async fn expect_events(pool: &PgPool, packages: &[&str]) -> TestResult {
    let events: Vec<(i16, Value)> = sqlx::query_as(
        "SELECT version, payload FROM events WHERE kind = 'source.changed'
         ORDER BY payload->>'package', id",
    )
    .fetch_all(pool)
    .await?;
    let expected: Vec<_> = packages
        .iter()
        .map(|name| {
            (
                1,
                json!({"project": "Scm", "package": name, "change": "commit"}),
            )
        })
        .collect();
    assert_eq!(events, expected);
    Ok(())
}
