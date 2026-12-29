use super::*;

#[tokio::test]
async fn superseded_lease_cannot_pin_private_inputs_from_an_old_snapshot() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let names = ["one".parse()?];
    let ring = component("ring", &names);
    let initial = fixture.runs("source:initial", &[ring]).await?[0];
    let manifest = artifact("manifests/private-input");
    let candidate = fixture.candidate(None, &manifest.key).await?;
    let actual = artifact("inputs/actual");
    let mut tx = fixture.begin().await?;
    let with_candidate = ledger::reconcile(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        None,
        &[initial],
        &[Component {
            candidate: Some(candidate),
            ..ring
        }],
    )
    .await?[0];
    let Dispatched::New(job, run) = ledger::dispatch(
        &mut tx,
        &fixture.epoch,
        guard(with_candidate, None),
        fixture.dispatch(&names[0], 0, &actual, Some(candidate)),
    )
    .await?
    else {
        panic!("expected a new bounded job");
    };
    tx.commit().await?;
    let lease = fixture.claim_job(job).await?;

    let pool = fixture.pool();
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    let inputs = ledger::inputs_for_lease(&mut tx, &fixture.target, lease)
        .await?
        .expect("live bounded job inputs");
    assert_eq!(inputs.actual, actual);
    let (revision, pin) = inputs
        .input_view
        .expect("private candidate and its reader pin");
    assert_eq!(revision, candidate);
    tx.commit().await?;
    {
        let mut conn = pool.acquire().await?;
        assert_eq!(
            views::read_view(&mut conn, &fixture.target, revision).await?,
            Some(manifest)
        );
        assert!(views::release_pin(&mut conn, pin).await?);
    }

    let mut snapshot = pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
        .await?;
    // BEGIN alone does not take a PostgreSQL snapshot.
    assert_eq!(
        ledger::read_run(&mut snapshot, &fixture.target, run.id)
            .await?
            .expect("run in old snapshot")
            .state,
        RunState::Running
    );
    let mut writer = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    let Started::New(_, _) = ledger::start(
        &mut writer,
        &fixture.epoch,
        &fixture.target,
        Start {
            events: &["source:replacement"],
            policy_revision: fixture.revision,
            stable: None,
            replaces: &[run],
            components: &[ring],
        },
    )
    .await?
    else {
        panic!("expected a replacement generation");
    };
    writer.commit().await?;

    let old_result = ledger::inputs_for_lease(&mut snapshot, &fixture.target, lease).await;
    snapshot.commit().await?;
    assert!(matches!(old_result, Err(SccError::InvalidInput)));
    let pinned: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM repo_view_pin WHERE revision = $1 AND kind = 'reader')",
    )
    .bind(candidate.0)
    .fetch_one(pool)
    .await?;
    assert!(!pinned, "the rejected read must not leave a durable pin");

    let mut fresh = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    assert!(matches!(
        ledger::inputs_for_lease(&mut fresh, &fixture.target, lease).await,
        Err(SccError::Stale)
    ));
    fresh.commit().await?;
    fixture.close().await;
    Ok(())
}
