use super::*;

#[tokio::test]
async fn checker_stall_warning_survives_leader_failover_without_charging_slots() -> Result<()> {
    let mut f = fixture(2, OnLimit::Held).await?;
    let target = f.target(BOUNDED).target.clone();
    check(&mut f, BOUNDED, None, 0).await?;
    let initial = active(&f, BOUNDED).await?;
    check(&mut f, BOUNDED, Some(&initial), MEMBERS.len()).await?;
    let run = active(&f, BOUNDED).await?;
    let run_id = run.version.id.to_string();
    let mut waiting = check(&mut f, BOUNDED, Some(&run), 0).await?.state;
    let checkpoint = waiting.lastcheck.as_mut().context("SCC checkpoint")?;
    let progress = &mut checkpoint["scc"]["progress"][&run_id];
    assert_eq!(progress["warned"], false);
    let since = progress["since_us"].as_i64().context("stall start time")?;
    // Expire the interval against PostgreSQL time without sleeping.
    progress["since_us"] = json!(since - 25 * 60 * 60 * 1_000_000);
    let mut tx = f.pool().begin().await?;
    let slots = ledger::spent_slots(&mut tx, &target, run.version.generation).await?;
    PgPrpaState
        .store_if_changed(&mut tx, &f.epoch, &target, &waiting)
        .await?;
    tx.commit().await?;

    let election = SchedulerEpoch::election_name(&f.epoch.arch);
    assert!(
        terminate_advisory_lock_holder(&f.db, "leader", &election)
            .await?
            .is_some()
    );
    let successor = LeaderElector::new(f.db.db())
        .acquire(&election, "scc-warning-successor")
        .await?
        .context("acquire scheduler leadership after failover")?;
    tokio::time::timeout(Duration::from_secs(5), f.leader.lost()).await?;
    let old_leader = check(&mut f, BOUNDED, Some(&run), 0)
        .await
        .err()
        .context("the old leader must not record the warning")?;
    assert!(
        matches!(
            old_leader.downcast_ref::<BuildError>(),
            Some(BuildError::Fenced)
        ),
        "{old_leader:#}"
    );

    f.epoch.epoch = successor.epoch();
    f.leader = successor;
    f.restart_checker();
    let alerted = check(&mut f, BOUNDED, Some(&run), 0)
        .await?
        .state
        .lastcheck
        .context("committed SCC checkpoint")?;
    assert_eq!(alerted["scc"]["progress"][&run_id]["warned"], true);
    assert_eq!(
        alerted["scc"]["progress"][&run_id]["since_us"],
        since - 25 * 60 * 60 * 1_000_000
    );

    f.restart_checker();
    let repeated = check(&mut f, BOUNDED, Some(&run), 0)
        .await?
        .state
        .lastcheck
        .context("restored SCC checkpoint")?;
    assert_eq!(
        repeated["scc"]["progress"][&run_id],
        alerted["scc"]["progress"][&run_id]
    );
    let unchanged = active(&f, BOUNDED).await?;
    assert_eq!(unchanged.version, run.version);
    assert_eq!(unchanged.wave, run.wave);
    let mut conn = f.pool().acquire().await?;
    assert_eq!(
        ledger::spent_slots(&mut conn, &target, run.version.generation).await?,
        slots
    );
    drop(conn);

    finish(&f, &run, MEMBERS[0], BuildOutcome::Unchanged, None).await?;
    let settled = active(&f, BOUNDED).await?;
    let resumed = check(&mut f, BOUNDED, Some(&settled), 0)
        .await?
        .state
        .lastcheck
        .context("SCC checkpoint after slot settlement")?;
    assert_eq!(resumed["scc"]["progress"][&run_id]["warned"], false);
    assert_eq!(
        resumed["scc"]["progress"][&run_id]["revision"],
        settled.version.revision
    );
    f.close().await;
    Ok(())
}
