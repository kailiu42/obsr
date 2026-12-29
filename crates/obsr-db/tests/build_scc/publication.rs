use obsr_db::build::binaries::{
    BinaryDeps, BinaryFile, BinaryKind, BinaryOrigin, BinaryPackage, BinaryRepository, FullEntry,
    PgBinaries,
};
use obsr_model::types::{Attempt, Producer};
use sqlx::PgConnection;
use time::OffsetDateTime;
use tokio::time::timeout;

use super::*;

const MEMBER: &str = "one";

async fn ordinary(
    fixture: &Fixture,
    base: Option<ViewRevision>,
    key: &str,
) -> TestResult<ViewRevision> {
    let mut conn = fixture.pool().acquire().await?;
    Ok(views::create_view(
        &mut conn,
        &fixture.target,
        ViewKind::Ordinary,
        base,
        &artifact(key),
    )
    .await?)
}

async fn seed_ordinary(fixture: &Fixture) -> TestResult<(ViewRevision, i64)> {
    let base = ordinary(fixture, None, "manifests/ordinary-base").await?;
    let target = &fixture.target;
    let producer = MEMBER.parse()?;
    let file = BinaryFile {
        filename: "one-1-1.x86_64.rpm".parse()?,
        kind: BinaryKind::Package(Box::new(BinaryPackage {
            name: MEMBER.into(),
            epoch: 0,
            version: "1".into(),
            release: "1".into(),
            arch: target.arch.clone(),
            hdrmd5: fixture.meta.clone(),
            deps: BinaryDeps::default(),
        })),
        sha256: "ab".repeat(32).parse()?,
        size: 42,
        mtime: OffsetDateTime::UNIX_EPOCH,
        origin: BinaryOrigin::Job {
            id: JobId::new(11),
            attempt: Attempt::new(1),
        },
    };
    let mut tx = fixture.begin().await?;
    views::publish_ordinary_with_writer(&mut tx, target, None, base).await?;
    let generation = PgBinaries
        .replace_package_results(&mut tx, target, &producer, &[file], None)
        .await?;
    let binary = PgBinaries.list_package(&mut tx, target, &producer).await?[0].id;
    PgBinaries
        .set_full_entries(
            &mut tx,
            target,
            &[FullEntry {
                name: "one.rpm".parse()?,
                binary_id: binary,
            }],
            generation,
        )
        .await?;
    tx.commit().await?;
    Ok((base, binary))
}

async fn ready_candidate(
    fixture: &Fixture,
    base: ViewRevision,
) -> TestResult<(RunVersion, ViewRevision)> {
    let names = [MEMBER.parse()?];
    let mut tx = fixture.begin().await?;
    let Started::New(_, runs) = ledger::start(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        Start {
            events: &["source:publication-race"],
            policy_revision: fixture.revision,
            stable: Some(base),
            replaces: &[],
            components: &[component("ring", &names)],
        },
    )
    .await?
    else {
        panic!("expected a new generation");
    };
    tx.commit().await?;
    let candidate = fixture.candidate(Some(base), "manifests/candidate").await?;
    let mut tx = fixture.begin().await?;
    let run = attach(&mut tx, fixture, base, runs[0], candidate).await?;
    tx.commit().await?;
    Ok((run, candidate))
}

async fn attach(
    tx: &mut PgTransaction<'_>,
    fixture: &Fixture,
    base: ViewRevision,
    run: RunVersion,
    candidate: ViewRevision,
) -> Result<RunVersion, SccError> {
    let names = [MEMBER.parse().expect("valid member name")];
    Ok(ledger::reconcile(
        tx,
        &fixture.epoch,
        &fixture.target,
        Some(base),
        &[run],
        &[Component {
            candidate: Some(candidate),
            ..component("ring", &names)
        }],
    )
    .await?[0])
}

async fn assert_publication(
    conn: &mut PgConnection,
    target: &Target,
    view: ViewRevision,
    binary: Option<i64>,
) -> TestResult {
    // Reading the committed pointer without pinning is intentional: pinning would wait for the writer.
    let stable: i64 = sqlx::query_scalar(
        "SELECT revision FROM repo_stable_view WHERE repository_id = $1 AND arch = $2",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_one(&mut *conn)
    .await?;
    assert_eq!(stable, view.0);
    let producer: Producer = MEMBER.parse()?;
    let files = PgBinaries.list_package(conn, target, &producer).await?;
    let full = PgBinaries.list_full(conn, target).await?;
    assert!(
        files.iter().map(|file| file.id).eq(binary),
        "expected package result {binary:?}, got {files:?}"
    );
    assert!(
        full.iter().map(|entry| entry.binary.id).eq(binary),
        "expected :full result {binary:?}, got {full:?}"
    );
    Ok(())
}

async fn assert_run(
    conn: &mut PgConnection,
    target: &Target,
    run: RunVersion,
    state: RunState,
) -> TestResult {
    let current = ledger::read_run(conn, target, run.id)
        .await?
        .expect("publication run");
    assert_eq!(current.state, state);
    if state == RunState::Running {
        assert_eq!(current.version, run);
    }
    Ok(())
}

async fn wipe(tx: &mut PgTransaction<'_>, target: &Target) -> TestResult {
    let generation = PgBinaries.full_generation(tx, target).await?;
    PgBinaries
        .replace_package_results(tx, target, &MEMBER.parse()?, &[], Some(generation))
        .await?;
    Ok(())
}

async fn backend_pid(tx: &mut PgTransaction<'_>) -> TestResult<i32> {
    Ok(sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **tx)
        .await?)
}

async fn commit_when_blocked(
    mut winner: PgTransaction<'_>,
    waiter_pid: i32,
    observer: &mut PgConnection,
) -> TestResult {
    let winner_pid = backend_pid(&mut winner).await?;
    loop {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT FROM pg_locks
                 WHERE pid = $1 AND locktype = 'advisory' AND NOT granted
                   AND $2 = ANY(pg_blocking_pids(pid))
             )",
        )
        .bind(waiter_pid)
        .bind(winner_pid)
        .fetch_one(&mut *observer)
        .await?;
        if waiting {
            break;
        }
        tokio::task::yield_now().await;
    }
    winner.commit().await?;
    Ok(())
}

#[tokio::test]
async fn wipe_wins_and_rebased_promotion_does_not_restore_deleted_results() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let target = &fixture.target;
    let (base, binary) = seed_ordinary(&fixture).await?;
    let (run, candidate) = ready_candidate(&fixture, base).await?;
    let wiped = ordinary(&fixture, Some(base), "manifests/wiped").await?;
    let mut writer = fixture.begin().await?;
    views::publish_ordinary_with_writer(&mut writer, target, Some(base), wiped).await?;
    wipe(&mut writer, target).await?;
    assert_publication(&mut writer, target, wiped, None).await?;

    let mut reader = fixture.pool().acquire().await?;
    assert_publication(&mut reader, target, base, Some(binary)).await?;
    assert_run(&mut reader, target, run, RunState::Running).await?;
    let mut promotion = fixture.begin().await?;
    let pid = backend_pid(&mut promotion).await?;
    let (committed, promoted) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            commit_when_blocked(writer, pid, &mut reader),
            ledger::promote(
                &mut promotion,
                &fixture.epoch,
                target,
                guard(run, Some(base)),
                candidate,
                &[],
                None,
            )
        )
    })
    .await
    .expect("promotion must wait on the ordinary writer's advisory lock");
    committed?;
    assert!(matches!(promoted, Err(SccError::Conflict)));
    assert_publication(&mut promotion, target, wiped, None).await?;
    assert_run(&mut promotion, target, run, RunState::Running).await?;
    promotion.commit().await?;
    assert_publication(&mut reader, target, wiped, None).await?;

    let merged = fixture.candidate(Some(wiped), "manifests/rebased").await?;
    let mut tx = fixture.begin().await?;
    assert!(matches!(
        attach(&mut tx, &fixture, wiped, run, candidate).await,
        Err(SccError::Conflict)
    ));
    let rebased = attach(&mut tx, &fixture, wiped, run, merged).await?;
    ledger::promote(
        &mut tx,
        &fixture.epoch,
        target,
        guard(rebased, Some(wiped)),
        merged,
        &[],
        None,
    )
    .await?;
    assert_publication(&mut tx, target, merged, None).await?;
    tx.commit().await?;
    assert_publication(&mut reader, target, merged, None).await?;
    assert_run(&mut reader, target, rebased, RunState::Stable).await?;
    drop(reader);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn promotion_wins_and_ordinary_wipe_requires_a_fresh_base() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let target = &fixture.target;
    let (base, binary) = seed_ordinary(&fixture).await?;
    let (run, candidate) = ready_candidate(&fixture, base).await?;
    let stale_wipe = ordinary(&fixture, Some(base), "manifests/stale-wipe").await?;

    let mut promotion = fixture.begin().await?;
    ledger::promote(
        &mut promotion,
        &fixture.epoch,
        target,
        guard(run, Some(base)),
        candidate,
        &[],
        None,
    )
    .await?;
    assert_publication(&mut promotion, target, candidate, Some(binary)).await?;
    assert_run(&mut promotion, target, run, RunState::Stable).await?;

    let mut reader = fixture.pool().acquire().await?;
    assert_publication(&mut reader, target, base, Some(binary)).await?;
    assert_run(&mut reader, target, run, RunState::Running).await?;
    let mut writer = fixture.begin().await?;
    let pid = backend_pid(&mut writer).await?;
    let (committed, published) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            commit_when_blocked(promotion, pid, &mut reader),
            views::publish_ordinary_with_writer(&mut writer, target, Some(base), stale_wipe)
        )
    })
    .await
    .expect("ordinary publication must wait on promotion's advisory lock");
    committed?;
    assert!(matches!(published, Err(SccError::Conflict)));
    assert!(matches!(
        views::publish_ordinary_with_writer(&mut writer, target, Some(candidate), stale_wipe).await,
        Err(SccError::Conflict)
    ));
    assert_publication(&mut writer, target, candidate, Some(binary)).await?;
    assert_run(&mut writer, target, run, RunState::Stable).await?;
    writer.rollback().await?;
    assert_publication(&mut reader, target, candidate, Some(binary)).await?;

    let wiped = ordinary(&fixture, Some(candidate), "manifests/rebased-wipe").await?;
    let mut writer = fixture.begin().await?;
    views::publish_ordinary_with_writer(&mut writer, target, Some(candidate), wiped).await?;
    wipe(&mut writer, target).await?;
    assert_publication(&mut writer, target, wiped, None).await?;
    writer.commit().await?;
    assert_publication(&mut reader, target, wiped, None).await?;
    drop(reader);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn stale_scheduler_cannot_publish_but_writer_only_wipe_can() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let target = &fixture.target;
    let (base, binary) = seed_ordinary(&fixture).await?;
    let (run, candidate) = ready_candidate(&fixture, base).await?;
    let wiped = ordinary(&fixture, Some(base), "manifests/epoch-wipe").await?;
    let bumped = sqlx::query("UPDATE leader_epochs SET epoch = epoch + 1 WHERE name = $1")
        .bind(ELECTION)
        .execute(fixture.pool())
        .await?;
    assert_eq!(bumped.rows_affected(), 1);

    let mut tx = fixture.begin().await?;
    assert!(matches!(
        ledger::promote(
            &mut tx,
            &fixture.epoch,
            target,
            guard(run, Some(base)),
            candidate,
            &[],
            None,
        )
        .await,
        Err(SccError::Build(BuildError::Fenced))
    ));
    assert!(matches!(
        views::publish_ordinary(&mut tx, &fixture.epoch, target, Some(base), wiped).await,
        Err(SccError::Build(BuildError::Fenced))
    ));
    assert_publication(&mut tx, target, base, Some(binary)).await?;
    assert_run(&mut tx, target, run, RunState::Running).await?;
    tx.commit().await?;

    let mut tx = fixture.begin().await?;
    views::publish_ordinary_with_writer(&mut tx, target, Some(base), wiped).await?;
    wipe(&mut tx, target).await?;
    tx.commit().await?;
    let mut reader = fixture.pool().acquire().await?;
    assert_publication(&mut reader, target, wiped, None).await?;
    assert_run(&mut reader, target, run, RunState::Running).await?;
    drop(reader);
    fixture.close().await;
    Ok(())
}
