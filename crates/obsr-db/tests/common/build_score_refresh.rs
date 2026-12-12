use super::*;

#[tokio::test]
async fn refresh_skips_claimed_locked_and_unchanged_jobs() {
    let fixture = Fixture::start().await;
    let claimed = fixture.schedule("claimed", false).await;
    assert_eq!(fixture.claim_one().await.item.lease.job.id, claimed);
    let locked = fixture.schedule("locked", false).await;
    let unchanged = fixture.schedule("unchanged", false).await;
    let changed = fixture.schedule("changed", false).await;
    let mut dispatcher = fixture.begin().await;
    sqlx::query("SELECT id FROM build_jobs WHERE id = $1 FOR UPDATE")
        .bind(locked.get())
        .fetch_one(&mut *dispatcher)
        .await
        .expect("lock pending dispatch");
    let mut tx = fixture.begin().await;
    let scores = [
        (claimed, 5.0),
        (locked, 4.0),
        (unchanged, 0.0),
        (changed, 3.0),
    ];
    let updated = timeout(
        DEADLINE,
        PgBuildJobs.refresh_dispatch_scores(&mut tx, &fixture.epoch, &scores),
    )
    .await
    .expect("refresh must not wait for dispatcher")
    .expect("refresh scores");
    assert_eq!(updated, 1);
    tx.commit().await.expect("commit scores");
    dispatcher.rollback().await.expect("release lock");
    let actual = sqlx::query_scalar::<_, f64>("SELECT dispatch_score FROM build_jobs ORDER BY id")
        .fetch_all(fixture.test.db().pool())
        .await
        .expect("read scores");
    assert_eq!(actual, [0.0, 0.0, 0.0, 3.0]);
    fixture.close().await;
}

#[tokio::test]
async fn refresh_rejects_invalid_scores_before_updating() {
    let fixture = Fixture::start().await;
    let id = fixture.schedule("pkg", false).await;
    let mut tx = fixture.begin().await;
    for invalid in [
        (id, 2.0),
        (JobId::new(0), 1.0),
        (JobId::new(-1), 1.0),
        (JobId::new(2), f64::NAN),
        (JobId::new(2), f64::INFINITY),
    ] {
        assert!(matches!(
            PgBuildJobs
                .refresh_dispatch_scores(&mut tx, &fixture.epoch, &[(id, 1.0), invalid])
                .await,
            Err(BuildError::InvalidInput)
        ));
    }
    assert_eq!(
        PgBuildJobs
            .refresh_dispatch_scores(&mut tx, &fixture.epoch, &[(id, 0.0)])
            .await
            .expect("score unchanged"),
        0
    );
    tx.rollback().await.expect("release scheduler fence");
    fixture.close().await;
}
