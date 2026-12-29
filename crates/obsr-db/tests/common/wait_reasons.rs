use std::sync::mpsc;

use obsr_db::build::jobs::{CheckFormat, FrozenCheck};
use obsr_db::build::{BuildError, ReaperEpoch};
use obsr_db::dispatch::DispatchQueue;
use obsr_model::types::{JobId, WaitReason};
use tokio::sync::oneshot;
use tokio::time::timeout;

use super::{DEADLINE, Fixture, LEASE, selector};

#[tokio::test]
async fn wait_reason_refresh_rejects_an_expired_fence_before_classifying() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("waiting", false).await;
    let (leader, fence) = fixture.elect_reaper().await;
    sqlx::query("UPDATE leader_epochs SET epoch = epoch + 1 WHERE name = $1")
        .bind(ReaperEpoch::ELECTION_NAME)
        .execute(fixture.test.db().pool())
        .await
        .expect("supersede the old reaper epoch");

    let result = fixture
        .queue
        .refresh_wait_reasons(&fence, None, 1, |_| {
            panic!("a fenced reaper must not classify a job")
        })
        .await;
    assert!(matches!(result, Err(BuildError::Fenced)), "{result:?}");
    assert_eq!(job_reason(&fixture, id).await, None);
    drop(leader);
    fixture.close().await;
}

#[tokio::test]
async fn wait_reason_pages_skip_locked_rows_and_do_not_rewrite_unchanged_rows() {
    let fixture = Fixture::start().await;
    let locked = fixture.schedule("locked", false).await;
    let same = fixture.schedule("unchanged", false).await;
    let set = fixture.schedule("set", false).await;
    let clear = fixture.schedule("clear", false).await;
    let later = fixture.schedule("later", false).await;
    let pool = fixture.test.db().pool();
    sqlx::query(
        "UPDATE build_jobs AS job SET buildinfo = frozen.buildinfo, recipe_type = 'spec'
         FROM (VALUES ($1::bigint, '<buildinfo><check>1</check></buildinfo>'),
                      ($2::bigint, '<buildinfo><file>recipe.spec</file><check>0</check></buildinfo>'),
                      ($3::bigint, '<buildinfo><check>true</check></buildinfo>'))
             AS frozen(id, buildinfo)
         WHERE job.id = frozen.id",
    )
    .bind(same.get())
    .bind(set.get())
    .bind(clear.get())
    .execute(pool)
    .await
    .expect("seed explicit and invalid frozen check settings");
    sqlx::query("UPDATE build_jobs SET wait_reason = 'isolation' WHERE id IN ($1, $2, $3)")
        .bind(locked.get())
        .bind(same.get())
        .bind(clear.get())
        .execute(pool)
        .await
        .expect("seed reasons from a previous refresh");
    sqlx::query(
        "WITH editor AS (INSERT INTO users (login) VALUES ('editor') RETURNING id)
         INSERT INTO resource_policies (project_id, worker_pool, updated_by)
         SELECT repository.project_id, 'preferred', editor.id
         FROM repositories repository CROSS JOIN editor WHERE repository.id = $1",
    )
    .bind(fixture.target.repository_id)
    .execute(pool)
    .await
    .expect("configure a worker pool for the waiting jobs");

    let (leader, fence) = fixture.elect_reaper().await;
    let original_xmin = xmin(&fixture, same).await;
    let mut holder = fixture.begin().await;
    sqlx::query("SELECT id FROM build_jobs WHERE id = $1 FOR UPDATE")
        .bind(locked.get())
        .fetch_one(&mut *holder)
        .await
        .expect("lock the first row in the page");

    let mut seen = Vec::new();
    let cursor = timeout(
        DEADLINE,
        fixture.queue.refresh_wait_reasons(&fence, None, 3, |job| {
            seen.push(job.id);
            assert_eq!(job.arch, fixture.target.arch);
            assert_eq!(job.repository_id, fixture.target.repository_id);
            assert_eq!(job.policy.worker_pool.as_deref(), Some("preferred"));
            let check = if job.id == set {
                FrozenCheck::Disabled(CheckFormat::Rpm)
            } else {
                FrozenCheck::Enabled
            };
            assert_eq!(job.check, check);
            if job.id == same {
                Some(WaitReason::Isolation.into())
            } else {
                Some(WaitReason::WorkerPool.into())
            }
        }),
    )
    .await
    .expect("a locked row must not block refresh")
    .expect("refresh the first page");
    assert_eq!(seen, [locked, same, set]);
    assert_eq!(cursor, Some(set));
    assert_eq!(
        job_reason(&fixture, locked).await.as_deref(),
        Some("isolation")
    );
    assert_eq!(
        job_reason(&fixture, set).await.as_deref(),
        Some("worker_pool")
    );
    assert_eq!(job_reason(&fixture, later).await, None);
    assert_eq!(xmin(&fixture, same).await, original_xmin);

    holder.rollback().await.expect("release the skipped row");
    seen.clear();
    let next = fixture
        .queue
        .refresh_wait_reasons(&fence, cursor, 3, |job| {
            seen.push(job.id);
            match job.package_name.as_str() {
                "clear" => {
                    assert_eq!(job.check, FrozenCheck::Invalid);
                    None
                }
                "later" => {
                    assert_eq!(job.check, FrozenCheck::Enabled);
                    Some(WaitReason::Capabilities.into())
                }
                package => panic!("unexpected package in second page: {package}"),
            }
        })
        .await
        .expect("refresh the last page");
    assert_eq!(seen, [clear, later]);
    assert_eq!(next, None);
    assert_eq!(job_reason(&fixture, clear).await, None);
    assert_eq!(
        job_reason(&fixture, later).await.as_deref(),
        Some("capabilities")
    );
    assert_eq!(
        job_reason(&fixture, locked).await.as_deref(),
        Some("isolation")
    );
    drop(leader);
    fixture.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wait_reason_refresh_cannot_stamp_a_job_claimed_during_classification() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("claimed-during-refresh", false).await;
    let (leader, fence) = fixture.elect_reaper().await;
    fixture
        .queue
        .refresh_wait_reasons(&fence, None, 2, |_| Some(WaitReason::NoWorker.into()))
        .await
        .expect("seed the reason before assignment");
    assert_eq!(job_reason(&fixture, id).await.as_deref(), Some("no_worker"));

    let (classifying, start_claim) = oneshot::channel();
    let (claimed, committed) = mpsc::channel();
    let queue = fixture.queue.clone();
    let claim = tokio::spawn(async move {
        start_claim.await.expect("wait until refresh reads the job");
        let assignments = queue
            .claim(&selector("racing-worker"), 1, LEASE, "racing-worker")
            .await
            .expect("claim the job observed by refresh");
        assert_eq!(assignments.len(), 1);
        claimed
            .send(assignments[0].item.lease.job.id)
            .expect("tell the classifier that the claim committed");
    });
    let mut classifying = Some(classifying);
    fixture
        .queue
        .refresh_wait_reasons(&fence, None, 2, move |job| {
            assert_eq!(job.id, id);
            classifying
                .take()
                .expect("classify the job once")
                .send(())
                .expect("wake the racing claimer");
            assert_eq!(
                committed
                    .recv_timeout(DEADLINE)
                    .expect("claim must commit before the classifier returns"),
                id,
            );
            Some(WaitReason::Combined.into())
        })
        .await
        .expect("finish refresh after the concurrent claim");
    claim.await.expect("join racing claimer");
    assert_eq!(fixture.state(id).await, "dispatched");
    assert_eq!(job_reason(&fixture, id).await, None);
    drop(leader);
    fixture.close().await;
}

async fn job_reason(fixture: &Fixture, id: JobId) -> Option<String> {
    sqlx::query_scalar("SELECT wait_reason FROM build_jobs WHERE id = $1")
        .bind(id.get())
        .fetch_one(fixture.test.db().pool())
        .await
        .expect("read persisted wait reason")
}

async fn xmin(fixture: &Fixture, id: JobId) -> String {
    sqlx::query_scalar("SELECT xmin::text FROM build_jobs WHERE id = $1")
        .bind(id.get())
        .fetch_one(fixture.test.db().pool())
        .await
        .expect("read row version")
}
