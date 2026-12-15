use obsr_db::advisory;
use obsr_db::source::{
    meta::FlagSpec,
    projects::{PgProjects, ProjectRepository},
};
use obsr_model::types::{FlagKind, FlagState};

use super::*;

#[tokio::test]
async fn checked_settlement_reloads_caller_facts_after_waiting_for_metadata_writer() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let project = fixture.destination_project;
    let mut preflight = pool.begin().await.expect("begin preflight");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *preflight)
        .await
        .expect("use a consistent preflight snapshot");
    let frozen = PgTransfers
        .freeze(&mut preflight, &fixture.plan, TargetSelection::All)
        .await
        .expect("freeze the selected targets");
    let fact: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM flags WHERE project_id=$1 AND kind='lock')")
            .bind(project)
            .fetch_one(&mut *preflight)
            .await
            .expect("read destination protection");
    preflight.rollback().await.expect("close preflight");
    let transfer = PgTransfers
        .register(pool, fixture.plan.clone(), frozen, json!(fact))
        .await
        .expect("save frozen facts");
    let lease = PgTransfers
        .claim(pool, transfer.id, "worker", LEASE_SECONDS)
        .await
        .expect("claim release");
    verify(pool, &lease, &receipts(&fixture.plan, &lease))
        .await
        .expect("verify staged bytes and sources");

    let mut writer = pool.begin().await.expect("begin metadata update");
    let writer_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *writer)
        .await
        .expect("identify the project metadata writer connection");
    let mut meta = PgProjects
        .load_meta(&mut writer, project)
        .await
        .expect("load destination metadata");
    meta.children.flags.push(FlagSpec {
        kind: FlagKind::Lock,
        state: FlagState::Enable,
        repository: None,
        arch: None,
    });
    PgProjects
        .replace_meta(&mut writer, project, &meta)
        .await
        .expect("enable destination lock");
    let worker = tokio::spawn({
        let pool = pool.clone();
        async move {
            PgTransfers
                .commit_checked(&pool, &lease, async |tx, _, frozen| {
                    let current: bool = sqlx::query_scalar(
                        "SELECT EXISTS (SELECT FROM flags WHERE project_id=$1 AND kind='lock')",
                    )
                    .bind(project)
                    .fetch_one(&mut **tx)
                    .await?;
                    if frozen.as_bool() != Some(current) {
                        return Err(TransferError::Conflict);
                    }
                    Ok(())
                })
                .await
        }
    });
    wait_for_blocker(pool, writer_pid).await;
    writer.commit().await.expect("commit protection change");
    assert!(matches!(
        worker.await.expect("settlement worker completes"),
        Err(TransferError::Conflict)
    ));
    assert_no_release_import(pool, &fixture).await;
    fixture.db.close().await;
}

#[tokio::test]
async fn settlement_rechecks_lease_after_caller_validation() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let lease = register_and_verify(pool, &fixture.plan).await;
    PgTransfers
        .renew(pool, &lease, 2)
        .await
        .expect("set a short deadline");
    let result = PgTransfers
        .commit_checked(pool, &lease, async |tx, transfer, _| {
            sqlx::query("SELECT pg_sleep_until(lease_until) FROM artifact_transfers WHERE id=$1")
                .bind(transfer.id)
                .execute(&mut **tx)
                .await?;
            Ok(())
        })
        .await;
    assert!(matches!(result, Err(TransferError::Fenced)));
    assert_no_release_import(pool, &fixture).await;
    fixture.db.close().await;
}

#[tokio::test]
async fn a_legacy_unfrozen_attempt_has_to_abort_and_replan() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let lease = register_and_verify(pool, &fixture.plan).await;
    // Model a previously verified row from before the forward migrations.
    sqlx::query("UPDATE artifact_transfer_targets SET prepared_tree=NULL WHERE transfer_id=$1")
        .bind(lease.id)
        .execute(pool)
        .await
        .expect("clear preparation records absent before the migration");
    sqlx::query("UPDATE artifact_transfers SET frozen_conditions=NULL WHERE id=$1")
        .bind(lease.id)
        .execute(pool)
        .await
        .expect("mark the old plan as unfrozen");
    assert!(matches!(
        commit(pool, &lease).await,
        Err(TransferError::Conflict)
    ));
    assert_no_release_import(pool, &fixture).await;
    PgTransfers
        .abort(pool, &lease)
        .await
        .expect("abort stale operation");
    let retry = register_and_verify(pool, &fixture.plan).await;
    assert_ne!(lease.id, retry.id);
    commit(pool, &retry)
        .await
        .expect("settle the newly frozen plan");
    fixture.db.close().await;
}

#[tokio::test]
async fn recovery_cannot_pass_writer_fence_while_settlement_commit_is_pending() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let lease = register_and_verify(pool, &fixture.plan).await;
    sqlx::raw_sql(
        "CREATE FUNCTION hold_transfer_commit() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN
               PERFORM pg_advisory_xact_lock(276);
               RETURN NULL;
           END
         $$;
         CREATE CONSTRAINT TRIGGER hold_transfer_commit AFTER UPDATE ON artifact_transfers
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
         WHEN (NEW.state='committed') EXECUTE FUNCTION hold_transfer_commit();",
    )
    .execute(pool)
    .await
    .expect("install a test barrier at COMMIT");
    let mut barrier = pool.begin().await.expect("hold the commit barrier");
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *barrier)
        .await
        .expect("get barrier connection");
    sqlx::query("SELECT pg_advisory_xact_lock(276)")
        .execute(&mut *barrier)
        .await
        .expect("acquire barrier lock");
    let worker = tokio::spawn({
        let pool = pool.clone();
        let lease = lease.clone();
        async move { commit(&pool, &lease).await }
    });
    wait_for_blocker(pool, blocker).await;
    let db = fixture.db.db();
    for dest in &fixture.plan.targets {
        let key = format!("{}/{}", dest.repository_id, dest.arch);
        assert!(
            advisory::try_session_lock(db, "repository-writer", &key)
                .await
                .expect("try the volume recovery fence")
                .is_none(),
            "pending commit must exclude recovery for {key}",
        );
    }
    assert_no_release_import(pool, &fixture).await;
    barrier.rollback().await.expect("unblock COMMIT");
    worker
        .await
        .expect("settlement worker completes")
        .expect("commit release");
    for dest in &fixture.plan.targets {
        let key = format!("{}/{}", dest.repository_id, dest.arch);
        assert!(
            advisory::try_session_lock(db, "repository-writer", &key)
                .await
                .expect("try the volume recovery fence after commit")
                .is_some(),
            "commit must release recovery fence for {key}",
        );
    }
    assert_eq!(
        PgTransfers
            .results(pool, lease.id)
            .await
            .expect("read committed targets")
            .len(),
        2
    );
    fixture.db.close().await;
}

#[tokio::test]
async fn a_busy_second_writer_rolls_back_all_targets_and_releases_prior_fences() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let lease = register_and_verify(pool, &fixture.plan).await;
    let [first, second] = fixture.plan.targets.as_slice() else {
        panic!("expected two destination repositories");
    };
    let contested = format!("{}/{}", second.repository_id, second.arch);
    let mut held = pool.begin().await.expect("begin competing writer");
    advisory::xact_lock(&mut held, "repository-writer", &contested)
        .await
        .expect("hold the second target's repository writer fence");
    let result = tokio::time::timeout(WAIT, commit(pool, &lease))
        .await
        .expect("settlement must not wait for a concurrent writer");
    assert!(matches!(result, Err(TransferError::WriterBusy)));
    assert_no_release_import(pool, &fixture).await;
    let uncontested = format!("{}/{}", first.repository_id, first.arch);
    tokio::time::timeout(
        WAIT,
        advisory::xact_lock(&mut held, "repository-writer", &uncontested),
    )
    .await
    .expect("rollback releases the first target's fence")
    .expect("recovery can lock the first destination");
    held.rollback()
        .await
        .expect("release competing writer fences");
    commit(pool, &lease)
        .await
        .expect("retry after both fences are released");
    fixture.db.close().await;
}

async fn wait_for_blocker(pool: &PgPool, blocker: i32) {
    tokio::time::timeout(WAIT, async {
        loop {
            let pending: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                   SELECT FROM pg_stat_activity
                   WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid))
                 )",
            )
            .bind(blocker)
            .fetch_one(pool)
            .await
            .expect("inspect worker waiting on the expected PostgreSQL lock");
            if pending {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("settlement reached the barrier");
}
