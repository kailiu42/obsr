use std::num::NonZeroU32;

use obsr_db::build::scc::{
    roots::{self, Root, RootKind, RootScan, SweepPermitId},
    views::{BinaryIdentity, InterfaceEvidence, PinKind},
};
use sqlx::PgTransaction;
use tokio::time::timeout;

use super::{
    Fixture, JobId, OnLimit, PgPool, PolicyMode, RunState, SccError, Stop, Target, TestResult,
    ViewKind, ViewRevision, artifact, component, guard, json, ledger, views,
};

const PAGE: NonZeroU32 = NonZeroU32::MIN;

async fn other_shard(pool: &PgPool, project: i64) -> TestResult<Target> {
    let repository_id = sqlx::query_scalar(
        "WITH shard AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('repo', 'other-results', 'https://other.test', 'https://other.test')
             RETURNING id
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Other', p.src_shard_id, s.id FROM projects p, shard s WHERE p.id = $1
             RETURNING id
         )
         INSERT INTO repositories (project_id, name)
         SELECT id, 'standard' FROM project RETURNING id",
    )
    .bind(project)
    .fetch_one(pool)
    .await?;
    let target = Target {
        repository_id,
        arch: "aarch64".parse()?,
    };
    sqlx::query("INSERT INTO repository_architectures VALUES ($1, $2, 0)")
        .bind(repository_id)
        .bind(target.arch.as_str())
        .execute(pool)
        .await?;
    Ok(target)
}

async fn ordinary_view(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    base: Option<ViewRevision>,
    key: &str,
) -> TestResult<ViewRevision> {
    Ok(views::create_view(tx, target, ViewKind::Ordinary, base, &artifact(key)).await?)
}

async fn ordinary_input(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    key: &str,
) -> TestResult<JobId> {
    let id = sqlx::query_scalar(
        "INSERT INTO build_jobs (repository_id, arch, package_name, repo_shard_id, job_name,
            srcmd5, versrel, bcnt, buildinfo, epoch)
         SELECT r.id, $2, 'one', p.repo_shard_id, 'one', repeat('0',32),
                '1-1', 1, '<buildinfo/>', 1
         FROM repositories r JOIN projects p ON p.id = r.project_id WHERE r.id = $1 RETURNING build_jobs.id",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_one(&mut **tx)
    .await?;
    let job = JobId::new(id);
    ledger::record_actual_inputs(tx, job, &artifact(key)).await?;
    Ok(job)
}

async fn scan(pool: &PgPool) -> TestResult<(RootScan<'_>, Vec<Root>)> {
    let mut scan = roots::begin_scan(pool)
        .await?
        .expect("no concurrent admission");
    let mut all = Vec::new();
    loop {
        let page = scan.next_page(PAGE).await?;
        if page.is_empty() {
            return Ok((scan, all));
        }
        all.extend(page);
    }
}

async fn shared_kinds(pool: &PgPool) -> TestResult<Vec<RootKind>> {
    Ok(scan(pool)
        .await?
        .1
        .into_iter()
        .filter_map(|root| (root.artifact == artifact("shared")).then_some(root.kind))
        .collect())
}

#[tokio::test]
async fn first_reader_registration_invalidates_an_empty_scan() -> TestResult {
    let db = obsr_db::testing::TestDb::start().await;
    let pool = db.db().pool();
    // Reserve a separate connection for the writer before reading any roots.
    let mut writer = pool.begin().await?;
    let (empty, roots_before) = scan(pool).await?;
    assert!(roots_before.is_empty());

    let artifact = artifact("first-reader");
    let pin = roots::pin_reader(&mut writer, &artifact).await?;
    writer.commit().await?;

    assert!(empty.admit(PAGE).await?.is_none());
    assert_eq!(
        scan(pool).await?.1,
        [Root {
            kind: RootKind::Reader,
            artifact,
        }]
    );
    assert!(roots::release_reader(pool, pin).await?);
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn global_pages_keep_shared_objects_until_each_retention_path_releases() -> TestResult {
    let fixture = Fixture::start(1, OnLimit::Held, PolicyMode::Bounded).await?;
    let pool = fixture.pool();
    let other = other_shard(pool, fixture.project).await?;
    let names = ["one".parse()?, "two".parse()?];
    let run = fixture.runs("roots", &[component("ring", &names)]).await?[0];
    let candidate = fixture.candidate(None, "shared").await?;
    let mut tx = fixture.begin().await?;
    let [held]: [_; 1] = ledger::reconcile(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        None,
        &[run],
        &[ledger::Component {
            candidate: Some(candidate),
            ..component("ring", &names)
        }],
    )
    .await?
    .try_into()
    .expect("one replacement run");
    let baseline = ordinary_input(&mut tx, &fixture.target, "shared").await?;
    ordinary_input(&mut tx, &other, "other-input").await?;
    for (key, root) in [("a", "shared"), ("b", "other-difference")] {
        ledger::record_suppression(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            guard(held, None),
            ledger::Suppression {
                member: &names[0],
                baseline,
                key,
                differences: &artifact(root),
            },
        )
        .await?;
    }
    assert_eq!(
        ledger::stop(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            guard(held, None),
            Stop::Limit,
            &json!({}),
        )
        .await?,
        RunState::Held
    );

    let rolled_back = ordinary_view(&mut tx, &other, None, "shared").await?;
    views::publish_ordinary_with_writer(&mut tx, &other, None, rolled_back).await?;
    let rollback = views::pin_view(&mut tx, &other, rolled_back, PinKind::Rollback)
        .await?
        .expect("rollback pin");
    let reader = roots::pin_reader(&mut tx, &artifact("shared")).await?;
    let stable = ordinary_view(&mut tx, &other, Some(rolled_back), "current").await?;
    views::publish_ordinary_with_writer(&mut tx, &other, Some(rolled_back), stable).await?;
    let binary = BinaryIdentity("12".repeat(32).parse()?);
    for (algorithm, evidence) in [
        ("1", InterfaceEvidence::Failed(None)),
        (
            "2",
            InterfaceEvidence::Unsupported(Some(artifact("unsupported-detail"))),
        ),
        (
            "3",
            InterfaceEvidence::Failed(Some(artifact("failed-detail"))),
        ),
    ] {
        views::record_interface_evidence(&mut tx, &binary, algorithm, &evidence).await?;
    }
    tx.commit().await?;
    let prepare = roots::begin_prepare(pool, &artifact("shared")).await?;

    let (pending, all) = scan(pool).await?;
    let expected = [
        (RootKind::View, "shared"),
        (RootKind::View, "shared"),
        (RootKind::View, "current"),
        (RootKind::ActualInput, "shared"),
        (RootKind::ActualInput, "other-input"),
        (RootKind::Suppression, "shared"),
        (RootKind::Suppression, "other-difference"),
        (RootKind::Evidence, "unsupported-detail"),
        (RootKind::Evidence, "failed-detail"),
        (RootKind::Reader, "shared"),
        (RootKind::Prepare, "shared"),
    ]
    .map(|(kind, key)| Root {
        kind,
        artifact: artifact(key),
    });
    assert_eq!(all, expected);
    assert!(pending.admit(PAGE).await?.is_none());

    assert!(!views::collect_view(pool, &fixture.target, candidate).await?);
    assert!(!views::collect_view(pool, &other, rolled_back).await?);
    let mut tx = fixture.begin().await?;
    let cutoff = time::OffsetDateTime::now_utc() + time::Duration::minutes(1);
    assert_eq!(
        ledger::retire_terminal(&mut tx, &fixture.target, cutoff).await?,
        2
    );
    tx.commit().await?;
    assert!(views::collect_view(pool, &fixture.target, candidate).await?);
    assert_eq!(
        shared_kinds(pool).await?,
        [
            RootKind::View,
            RootKind::ActualInput,
            RootKind::Reader,
            RootKind::Prepare
        ]
    );

    let mut tx = fixture.begin().await?;
    assert!(views::release_pin(&mut tx, rollback).await?);
    tx.commit().await?;
    assert!(views::collect_view(pool, &other, rolled_back).await?);
    assert_eq!(
        shared_kinds(pool).await?,
        [RootKind::ActualInput, RootKind::Reader, RootKind::Prepare]
    );

    let mut tx = fixture.begin().await?;
    sqlx::query("DELETE FROM build_jobs WHERE id = $1")
        .bind(baseline.get())
        .execute(&mut *tx)
        .await?;
    assert_eq!(
        ledger::collect_actual_inputs(&mut tx, &fixture.target).await?,
        1
    );
    tx.commit().await?;
    assert_eq!(
        shared_kinds(pool).await?,
        [RootKind::Reader, RootKind::Prepare]
    );

    let mut tx = fixture.begin().await?;
    assert!(roots::release_prepare(&mut tx, prepare).await?);
    tx.commit().await?;
    assert_eq!(shared_kinds(pool).await?, [RootKind::Reader]);
    assert!(roots::release_reader(pool, reader).await?);
    let (unrooted, remaining) = scan(pool).await?;
    assert!(remaining.iter().all(|root| root.artifact.key != "shared"));
    assert!(!views::collect_view(pool, &other, stable).await?);
    let permit = unrooted
        .admit(PAGE)
        .await?
        .expect("shared object is no longer rooted");
    assert!(roots::finish_sweep(pool, permit.id).await?);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn repository_reader_manifest_survives_repository_retirement() -> TestResult {
    let fixture = Fixture::start(1, OnLimit::Held, PolicyMode::Bounded).await?;
    let pool = fixture.pool();
    let mut tx = fixture.begin().await?;
    let view = ordinary_view(&mut tx, &fixture.target, None, "in-flight-reader").await?;
    let pin = views::pin_view(&mut tx, &fixture.target, view, PinKind::Reader)
        .await?
        .expect("reader of the existing view");
    tx.commit().await?;

    sqlx::query("DELETE FROM repositories WHERE id = $1")
        .bind(fixture.target.repository_id)
        .execute(pool)
        .await?;
    assert_eq!(
        scan(pool).await?.1,
        [Root {
            kind: RootKind::Reader,
            artifact: artifact("in-flight-reader"),
        }]
    );
    let mut tx = fixture.begin().await?;
    assert!(views::release_pin(&mut tx, pin).await?);
    assert!(!views::release_pin(&mut tx, pin).await?);
    tx.commit().await?;
    assert!(scan(pool).await?.1.is_empty());
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn cross_shard_bind_wins_and_invalidates_in_flight_scans() -> TestResult {
    let fixture = Fixture::start(1, OnLimit::Held, PolicyMode::Bounded).await?;
    let pool = fixture.pool();
    let other = other_shard(pool, fixture.project).await?;
    let (early, _) = scan(pool).await?;
    let (after_commit, _) = scan(pool).await?;

    let prepare = roots::begin_prepare(pool, &artifact("cross-shard")).await?;
    let (while_prepared, prepared) = scan(pool).await?;
    assert_eq!(prepared[0].kind, RootKind::Prepare);
    let mut writer = fixture.begin().await?;
    ordinary_view(&mut writer, &other, None, "cross-shard").await?;
    assert!(roots::release_prepare(&mut writer, prepare).await?);
    assert!(roots::begin_scan(pool).await?.is_none());
    assert!(early.admit(PAGE).await?.is_none());
    writer.commit().await?;

    assert!(after_commit.admit(PAGE).await?.is_none());
    assert!(while_prepared.admit(PAGE).await?.is_none());
    let (_, roots) = scan(pool).await?;
    assert_eq!(
        roots,
        [Root {
            kind: RootKind::View,
            artifact: artifact("cross-shard"),
        }]
    );
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn rolled_back_prepare_leaves_no_root_and_allows_sweep() -> TestResult {
    let db = obsr_db::testing::TestDb::start().await;
    let pool = db.db().pool();
    let (before, _) = scan(pool).await?;
    let mut tx = pool.begin().await?;
    roots::register_prepare(&mut tx, &artifact("aborted-prepare")).await?;
    assert!(before.admit(PAGE).await?.is_none());
    tx.rollback().await?;

    let (after, all) = scan(pool).await?;
    assert!(all.is_empty());
    let permit = after
        .admit(PAGE)
        .await?
        .expect("a rolled back prepare cannot block a fresh sweep");
    assert!(roots::finish_sweep(pool, permit.id).await?);
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn committed_prepare_blocks_sweep_until_atomic_binding_and_release() -> TestResult {
    let fixture = Fixture::start(1, OnLimit::Held, PolicyMode::Bounded).await?;
    let pool = fixture.pool();
    let artifact = artifact("prepared-view");
    let pending = Root {
        kind: RootKind::Prepare,
        artifact: artifact.clone(),
    };
    let mut tx = fixture.begin().await?;
    let prepare = roots::register_prepare(&mut tx, &artifact).await?;
    tx.commit().await?;

    let (while_prepared, all) = scan(pool).await?;
    assert_eq!(all.as_slice(), std::slice::from_ref(&pending));
    assert!(while_prepared.admit(PAGE).await?.is_none());

    let mut tx = fixture.begin().await?;
    ordinary_view(&mut tx, &fixture.target, None, &artifact.key).await?;
    assert!(roots::release_prepare(&mut tx, prepare).await?);
    tx.rollback().await?;
    let (after_rollback, all) = scan(pool).await?;
    assert_eq!(all.as_slice(), std::slice::from_ref(&pending));
    assert!(after_rollback.admit(PAGE).await?.is_none());

    let mut tx = fixture.begin().await?;
    ordinary_view(&mut tx, &fixture.target, None, &artifact.key).await?;
    assert!(roots::release_prepare(&mut tx, prepare).await?);
    tx.commit().await?;
    let bound = Root {
        kind: RootKind::View,
        artifact: artifact.clone(),
    };
    let (after_binding, all) = scan(pool).await?;
    assert_eq!(all.as_slice(), std::slice::from_ref(&bound));
    let permit = after_binding
        .admit(PAGE)
        .await?
        .expect("binding replaced the prepare root");
    assert!(roots::finish_sweep(pool, permit.id).await?);

    let mut tx = fixture.begin().await?;
    let successor = roots::register_prepare(&mut tx, &artifact).await?;
    tx.commit().await?;
    let mut tx = fixture.begin().await?;
    assert!(!roots::release_prepare(&mut tx, prepare).await?);
    tx.commit().await?;
    let (after_replay, all) = scan(pool).await?;
    assert_eq!(all, [bound, pending]);
    assert!(after_replay.admit(PAGE).await?.is_none());

    let mut tx = fixture.begin().await?;
    assert!(roots::release_prepare(&mut tx, successor).await?);
    tx.commit().await?;
    fixture.close().await;
    Ok(())
}

fn assert_admission_busy<T>(result: Result<T, SccError>) {
    assert!(matches!(
        result,
        Err(SccError::Database(sqlx::Error::Database(error))) if error.code().as_deref() == Some("55P03")
    ));
}

#[tokio::test]
async fn sweep_wins_against_a_statement_with_an_older_snapshot_and_recovers_by_id() -> TestResult {
    let fixture = Fixture::start(1, OnLimit::Held, PolicyMode::Bounded).await?;
    let pool = fixture.pool();
    let view = fixture.candidate(None, "initial-root").await?;
    let (admission, _) = scan(pool).await?;
    let (competing, _) = scan(pool).await?;

    let mut blocker = fixture.begin().await?;
    let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await?;
    sqlx::query("SELECT FROM repo_view WHERE revision = $1 FOR UPDATE")
        .bind(view.0)
        .execute(&mut *blocker)
        .await?;
    let mut writer = fixture.begin().await?;
    let writer_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *writer)
        .await?;
    let (permit, update) = timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(
            async {
                loop {
                    let blocked: bool = sqlx::query_scalar("SELECT $1 = ANY(pg_blocking_pids($2))")
                        .bind(blocker_pid)
                        .bind(writer_pid)
                        .fetch_one(&mut *blocker)
                        .await?;
                    if blocked {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                let permit = admission
                    .admit(PAGE)
                    .await?
                    .expect("sweep gets exclusive admission");
                blocker.commit().await?;
                Ok::<_, Box<dyn std::error::Error>>(permit)
            },
            sqlx::query("UPDATE repo_view SET manifest_key = 'new-root' WHERE revision = $1")
                .bind(view.0)
                .execute(&mut *writer)
        )
    })
    .await?;
    let permit = permit?;
    assert_admission_busy(update.map_err(SccError::from));
    writer.rollback().await?;

    assert_eq!(roots::active_sweep(pool).await?, Some(permit));
    assert!(competing.admit(PAGE).await?.is_none());
    assert!(roots::begin_scan(pool).await?.is_none());
    assert_admission_busy(roots::begin_prepare(pool, &artifact("new-prepare")).await);
    let mut tx = fixture.begin().await?;
    assert_admission_busy(roots::register_prepare(&mut tx, &artifact("new-prepare")).await);
    tx.rollback().await?;
    let mut tx = fixture.begin().await?;
    assert_admission_busy(roots::pin_reader(&mut tx, &artifact("initial-root")).await);
    tx.rollback().await?;
    assert!(!roots::finish_sweep(pool, SweepPermitId(permit.id.0 + 1)).await?);
    assert_eq!(roots::active_sweep(pool).await?, Some(permit));
    assert!(roots::finish_sweep(pool, permit.id).await?);
    assert_eq!(roots::active_sweep(pool).await?, None);

    let (retry, all) = scan(pool).await?;
    assert_eq!(all[0].artifact, artifact("initial-root"));
    let successor = retry
        .admit(PAGE)
        .await?
        .expect("new sweep after reconciliation");
    assert_ne!(successor.id, permit.id);
    assert!(!roots::finish_sweep(pool, permit.id).await?);
    assert!(roots::finish_sweep(pool, successor.id).await?);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn incomplete_or_invalid_root_walk_cannot_authorize_sweep() -> TestResult {
    let fixture = Fixture::start(1, OnLimit::Held, PolicyMode::Bounded).await?;
    let pool = fixture.pool();
    let mut tx = fixture.begin().await?;
    let job = ordinary_input(&mut tx, &fixture.target, "valid").await?;
    sqlx::query("UPDATE scc_job_input SET actual_ref = '{\"key\":\"invalid\"}' WHERE job_id = $1")
        .bind(job.get())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    let mut scan = roots::begin_scan(pool).await?.expect("scan token");
    assert!(scan.next_page(PAGE).await.is_err());
    assert!(matches!(
        scan.admit(PAGE).await,
        Err(SccError::InvalidInput)
    ));
    assert_eq!(roots::active_sweep(pool).await?, None);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn repeatable_read_cannot_register_a_root_from_an_old_snapshot() -> TestResult {
    let fixture = Fixture::start(1, OnLimit::Held, PolicyMode::Bounded).await?;
    let pool = fixture.pool();
    let mut reader = fixture.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *reader)
        .await?;
    sqlx::query("SELECT 1").execute(&mut *reader).await?;

    let (scan, _) = scan(pool).await?;
    let permit = scan.admit(PAGE).await?.expect("no root registration yet");
    let result = roots::pin_reader(&mut reader, &artifact("stale-reader")).await;
    assert!(matches!(
        result,
        Err(SccError::Database(sqlx::Error::Database(error))) if error.code().as_deref() == Some("0A000")
    ));
    reader.rollback().await?;
    assert!(roots::finish_sweep(pool, permit.id).await?);
    fixture.close().await;
    Ok(())
}
