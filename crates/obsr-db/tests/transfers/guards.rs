use obsr_db::source::projects::{PgProjects, ProjectRepository};
use tokio::sync::oneshot;

use super::*;

const NEXT_SIGNER: &str = "2222222222222222222222222222222222222222";

async fn snapshot(pool: &PgPool) -> PgTransaction<'_> {
    let mut tx = pool.begin().await.expect("begin stable transfer preflight");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await
        .expect("use one snapshot for database and caller facts");
    tx
}

async fn claim(pool: &PgPool, transfer: &Transfer) -> Lease {
    PgTransfers
        .claim(pool, transfer.id, "checked-worker", LEASE_SECONDS)
        .await
        .expect("claim registered transfer")
}

async fn wait_for_waiter(pool: &PgPool, holder_pid: i32) {
    tokio::time::timeout(WAIT, async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                     SELECT FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))
                 )",
            )
            .bind(holder_pid)
            .fetch_one(pool)
            .await
            .expect("observe the transaction blocked on the guard");
            if waiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the competing transaction must wait for the guard");
}

async fn add_destination(fixture: &Fixture) -> i64 {
    let pool = fixture.pool();
    sqlx::query_scalar(
        "WITH repo AS (
             INSERT INTO repositories (project_id, name) VALUES ($1, 'extra') RETURNING id
         ), arch AS (
             INSERT INTO repository_architectures (repository_id, arch, position)
             SELECT id, 'x86_64', 0 FROM repo
         ), edge AS (
             INSERT INTO repository_release_targets (repository_id, position, target_repository_id)
             SELECT $2, 2, id FROM repo
         ) SELECT id FROM repo",
    )
    .bind(fixture.destination_project)
    .bind(fixture.plan.inputs[0].repository_id)
    .fetch_one(pool)
    .await
    .expect("add another available manual destination")
}

#[tokio::test]
async fn implicit_release_rejects_an_added_manual_destination() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let lease = register_and_verify(pool, &fixture.plan).await;
    add_destination(&fixture).await;

    assert!(matches!(
        commit(pool, &lease).await,
        Err(TransferError::Conflict)
    ));
    assert_no_release_import(pool, &fixture).await;
    fixture.db.close().await;
}

#[tokio::test]
async fn explicit_release_ignores_new_out_of_scope_destinations() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let mut plan = fixture.plan.clone();
    plan.targets.truncate(1);
    let selected = plan.targets[0].repository_id;
    let mut tx = snapshot(pool).await;
    let frozen = PgTransfers
        .freeze(
            &mut tx,
            &plan,
            TargetSelection::Explicit(vec![target(selected)]),
        )
        .await
        .expect("freeze the explicitly selected destination");
    tx.commit().await.expect("close preflight");
    let transfer = PgTransfers
        .register(pool, plan.clone(), frozen, Value::Null)
        .await
        .expect("register explicitly scoped transfer");
    let lease = claim(pool, &transfer).await;
    verify(pool, &lease, &receipts(&plan, &lease))
        .await
        .expect("verify selected target");
    let extra = add_destination(&fixture).await;

    let results = PgTransfers
        .commit_checked(pool, &lease, async |_, _, _| Ok(()))
        .await
        .expect("settle only the explicitly selected destination");
    assert_eq!(
        results
            .iter()
            .map(|row| row.receipt.repository_id)
            .collect::<Vec<_>>(),
        [selected],
    );
    let unexpected: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM binaries WHERE repository_id IN ($1, $2))")
            .bind(fixture.plan.targets[1].repository_id)
            .bind(extra)
            .fetch_one(pool)
            .await
            .expect("inspect both out-of-scope repositories");
    assert!(!unexpected);
    fixture.db.close().await;
}

#[tokio::test]
async fn explicit_release_rejects_removing_the_selected_edge() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let mut plan = fixture.plan.clone();
    plan.targets.truncate(1);
    let selected = plan.targets[0].repository_id;
    let mut tx = snapshot(pool).await;
    let frozen = PgTransfers
        .freeze(
            &mut tx,
            &plan,
            TargetSelection::Explicit(vec![target(selected)]),
        )
        .await
        .expect("freeze an available explicit destination");
    tx.commit().await.expect("close preflight");
    let transfer = PgTransfers
        .register(pool, plan.clone(), frozen, Value::Null)
        .await
        .expect("register explicitly scoped transfer");
    let lease = claim(pool, &transfer).await;
    verify(pool, &lease, &receipts(&plan, &lease))
        .await
        .expect("verify selected target");
    sqlx::query("DELETE FROM repository_release_targets WHERE repository_id = $1 AND target_repository_id = $2")
        .bind(plan.inputs[0].repository_id)
        .bind(selected)
        .execute(pool)
        .await
        .expect("remove the selected release edge");

    assert!(matches!(
        commit(pool, &lease).await,
        Err(TransferError::Conflict)
    ));
    assert_no_release_import(pool, &fixture).await;
    fixture.db.close().await;
}

#[tokio::test]
async fn settlement_rereads_first_architecture_after_waiting_for_metadata() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let project = fixture.destination_project;
    let repository = fixture.plan.targets[1].repository_id;
    sqlx::query(
        "INSERT INTO repository_architectures (repository_id, arch, position) VALUES ($1, 'aarch64', 1)",
    )
    .bind(repository)
    .execute(pool)
    .await
    .expect("configure a second architecture on a selected target");
    let lease = register_and_verify(pool, &fixture.plan).await;
    let mut writer = pool
        .begin()
        .await
        .expect("begin destination metadata writer");
    PgProjects
        .lock(&mut writer, project)
        .await
        .expect("lock destination project");
    let writer_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *writer)
        .await
        .expect("identify the metadata writer");
    let mut meta = PgProjects
        .load_meta(&mut writer, project)
        .await
        .expect("read destination metadata");
    meta.children
        .repositories
        .iter_mut()
        .find(|repo| repo.name.as_str() == "updates")
        .expect("find the updates repository")
        .architectures
        .reverse();
    PgProjects
        .replace_meta(&mut writer, project, &meta)
        .await
        .expect("change the first architecture without removing the selected one");

    let worker = tokio::spawn({
        let pool = pool.clone();
        async move { commit(&pool, &lease).await }
    });
    wait_for_waiter(pool, writer_pid).await;
    writer
        .commit()
        .await
        .expect("publish the reordered architecture list");
    let result = tokio::time::timeout(WAIT, worker)
        .await
        .expect("settlement completes")
        .expect("settlement task did not panic");
    assert!(matches!(result, Err(TransferError::Conflict)), "{result:?}");
    assert_no_release_import(pool, &fixture).await;
    fixture.db.close().await;
}

async fn aggregate_plan(fixture: &Fixture, resign: Option<bool>) -> TransferPlan {
    let pool = fixture.pool();
    let mut plan = fixture.plan.clone();
    let mut tx = pool.begin().await.expect("begin aggregate definition");
    let package: i64 = sqlx::query_scalar(
        "INSERT INTO packages (project_id, name) VALUES ($1, 'bundle') RETURNING id",
    )
    .bind(fixture.destination_project)
    .fetch_one(&mut *tx)
    .await
    .expect("create an aggregate definition package");
    let revision = seed_revision(&mut tx, package, "_aggregate").await;
    plan.kind = TransferKind::Aggregate;
    plan.source_package_id = package;
    plan.source_revision_id = revision;
    plan.targets.truncate(1);
    let destination = &mut plan.targets[0];
    destination.producer = "bundle".parse().expect("valid aggregate producer");
    destination.package_id = Some(package);
    destination.head_id = Some(revision);
    sqlx::query(
        "INSERT INTO aggregate_inputs (
             revision_id, repository_id, arch, position, source_repository_id, source_arch,
             source_package, binaries, no_sources, no_updateinfo, resign
         ) VALUES ($1, $2, 'x86_64', 0, $3, 'x86_64', 'app:extras', ARRAY[]::text[], false, false, $4)",
    )
    .bind(revision)
    .bind(destination.repository_id)
    .bind(plan.inputs[0].repository_id)
    .bind(resign)
    .execute(&mut *tx)
    .await
    .expect("configure the exact upstream flavor");
    tx.commit().await.expect("store aggregate definition");
    plan
}

#[tokio::test]
async fn aggregate_rejects_filter_drift_under_an_unchanged_upstream_edge() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let plan = aggregate_plan(&fixture, None).await;
    let revision = plan.source_revision_id;
    let lease = register_and_verify(pool, &plan).await;
    sqlx::query(
        "UPDATE aggregate_inputs SET binaries = ARRAY['other'], no_sources = true, no_updateinfo = true
         WHERE revision_id = $1",
    )
    .bind(revision)
    .execute(pool)
    .await
    .expect("change the artifact selectors without changing the upstream mapping");

    assert!(matches!(
        commit(pool, &lease).await,
        Err(TransferError::Conflict)
    ));
    let mut conn = pool.acquire().await.expect("inspect aggregate target");
    let history = PgSources
        .history(&mut conn, plan.source_package_id)
        .await
        .expect("read aggregate source history");
    assert_eq!(
        history.iter().map(|row| row.id).collect::<Vec<_>>(),
        [revision]
    );
    let unchanged: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT FROM binaries WHERE repository_id = $1)
            AND NOT EXISTS (SELECT FROM binary_full_entries WHERE repository_id = $1)",
    )
    .bind(plan.targets[0].repository_id)
    .fetch_one(&mut *conn)
    .await
    .expect("read aggregate binary indexes");
    assert!(unchanged);
    drop(conn);
    assert!(
        event_payloads(pool, "artifact.transferred")
            .await
            .is_empty()
    );
    assert!(event_payloads(pool, "repo.finished").await.is_empty());
    fixture.db.close().await;
}

#[tokio::test]
async fn aggregate_cannot_preserve_unsigned_rpm_when_the_target_requires_signing() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let plan = aggregate_plan(&fixture, Some(false)).await;
    let destination = target(plan.targets[0].repository_id);
    // An unsigned receipt staged before key installation must also be rejected
    // at settlement, not only when starting a fresh preflight.
    let lease = register_and_verify(pool, &plan).await;
    install_key(pool, Some(fixture.destination_project), TARGET_SIGNER).await;

    let mut tx = snapshot(pool).await;
    assert!(matches!(
        PgTransfers
            .freeze(&mut tx, &plan, TargetSelection::All)
            .await,
        Err(TransferError::Conflict)
    ));
    tx.rollback().await.expect("close rejected preflight");
    assert!(matches!(
        commit(pool, &lease).await,
        Err(TransferError::Conflict)
    ));

    let mut conn = pool
        .acquire()
        .await
        .expect("inspect the aggregate destination");
    let producer = Producer::Package(plan.targets[0].producer.clone());
    assert!(
        PgBinaries
            .list_package(&mut conn, &destination, &producer)
            .await
            .expect("read aggregate binaries")
            .is_empty()
    );
    assert!(
        PgBinaries
            .resolve_full(
                &mut conn,
                &destination,
                &["app.rpm".parse().expect("valid full name")]
            )
            .await
            .expect("read aggregate full selection")
            .is_empty()
    );
    assert_eq!(
        PgBinaries
            .full_generation(&mut conn, &destination)
            .await
            .expect("read destination generation"),
        plan.targets[0].generation,
    );
    drop(conn);
    for kind in ["artifact.transferred", "repo.finished", "source.changed"] {
        assert!(
            event_payloads(pool, kind).await.is_empty(),
            "unexpected {kind} event"
        );
    }
    fixture.db.close().await;
}

#[tokio::test]
async fn registration_rejects_reusing_a_snapshot_for_different_input_evidence() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let mut tx = snapshot(pool).await;
    let frozen = PgTransfers
        .freeze(&mut tx, &fixture.plan, TargetSelection::All)
        .await
        .expect("freeze the original input evidence");
    tx.commit().await.expect("close preflight");
    let mut changed = fixture.plan.clone();
    changed.inputs[0].selection = SHA.parse().expect("valid replacement selector digest");
    assert!(matches!(
        PgTransfers
            .register(pool, changed, frozen, Value::Null)
            .await,
        Err(TransferError::Conflict)
    ));
    fixture.db.close().await;
}

#[tokio::test]
async fn settlement_fences_creating_a_missing_permission_ancestor() {
    let fixture = Fixture::start_in("Missing:Destination").await;
    let pool = fixture.pool();
    sqlx::query("UPDATE storage_shards SET is_default = true")
        .execute(pool)
        .await
        .expect("enable default placement for the new ancestor");
    let lease = register_and_verify(pool, &fixture.plan).await;
    let (ready, started) = oneshot::channel();
    let (continue_commit, pause) = oneshot::channel();
    let worker = tokio::spawn({
        let pool = pool.clone();
        async move {
            PgTransfers.commit_checked(&pool, &lease, async move |tx, _, _| {
                let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                    .fetch_one(&mut **tx)
                    .await?;
                ready.send(pid).expect("guarded callback has a waiter");
                pause.await.expect("resume caller-fact recheck");
                let exists: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT FROM projects WHERE name = 'Missing' AND deleted_at IS NULL)",
                )
                .fetch_one(&mut **tx)
                .await?;
                if exists { Err(TransferError::Conflict) } else { Ok(()) }
            }).await
        }
    });
    let holder_pid = tokio::time::timeout(WAIT, started)
        .await
        .expect("settlement enters the guarded callback")
        .expect("callback reports its connection");
    let creator = tokio::spawn({
        let pool = pool.clone();
        async move {
            let mut tx = pool.begin().await.expect("begin missing ancestor creation");
            PgProjects
                .create(&mut tx, &"Missing".parse().expect("valid ancestor name"))
                .await
                .expect("create the missing ancestor after settlement");
            tx.commit().await.expect("publish the new ancestor");
        }
    });
    wait_for_waiter(pool, holder_pid).await;
    continue_commit
        .send(())
        .expect("guarded callback is still active");
    tokio::time::timeout(WAIT, worker)
        .await
        .expect("settlement completes")
        .expect("settlement task did not panic")
        .expect("settle while the missing ancestor is fenced");
    tokio::time::timeout(WAIT, creator)
        .await
        .expect("project creation resumes after settlement")
        .expect("creation task did not panic");
    fixture.db.close().await;
}

#[tokio::test]
async fn signed_receipt_requires_the_frozen_fingerprint_not_just_its_policy_digest() {
    let mut fixture = Fixture::start().await;
    require_target_signing(&mut fixture).await;
    let pool = fixture.pool();
    let lease = register_and_claim(pool, &fixture.plan).await;
    let mut staging = receipts(&fixture.plan, &lease);
    for (target, receipt) in fixture.plan.targets.iter().zip(&mut staging) {
        receipt.signature = Some(Signature {
            policy_digest: target.policy_digest.clone().expect("required signing"),
            fingerprint: NEXT_SIGNER.to_owned(),
            sign_attempt: 1,
            signed_outputs: None,
        });
    }
    verify(pool, &lease, &staging)
        .await
        .expect("record the attested staging receipts");
    assert!(matches!(
        commit(pool, &lease).await,
        Err(TransferError::InvalidInput)
    ));
    assert_no_release_import(pool, &fixture).await;
    fixture.db.close().await;
}

async fn install_key(pool: &PgPool, project: Option<i64>, fingerprint: &str) {
    let mut tx = pool.begin().await.expect("begin target signing rotation");
    PgSigningKeys
        .create_or_replace(
            &mut tx,
            project,
            &NewSigningKey {
                fingerprint,
                algorithm: "RSA",
                key_size: 4096,
                user_id: "transfer guard fixture",
                public_key: "fixture public key",
                ssl_certificate: None,
                expires_at: None,
            },
            &WrappedSecret::new("guard-fixture-kek".to_owned(), vec![1]),
        )
        .await
        .expect("install active signing key");
    tx.commit().await.expect("commit signing rotation");
}

#[tokio::test]
async fn unsigned_receipt_is_stale_after_first_global_key_installation() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let lease = register_and_verify(pool, &fixture.plan).await;
    install_key(pool, None, NEXT_SIGNER).await;

    assert!(matches!(
        commit(pool, &lease).await,
        Err(TransferError::Conflict)
    ));
    assert_no_release_import(pool, &fixture).await;
    fixture.db.close().await;
}

#[tokio::test]
async fn signed_receipt_is_stale_after_inherited_key_rotation() {
    let fixture = Fixture::start_in("Release:Child").await;
    let pool = fixture.pool();
    let ancestor: i64 = sqlx::query_scalar(
        "INSERT INTO projects (name, src_shard_id, repo_shard_id)
         SELECT 'Release', src_shard_id, repo_shard_id FROM projects WHERE id=$1 RETURNING id",
    )
    .bind(fixture.destination_project)
    .fetch_one(pool)
    .await
    .expect("create a signing ancestor for both destination repositories");
    install_key(pool, Some(ancestor), TARGET_SIGNER).await;
    let mut tx = snapshot(pool).await;
    let mut plan = fixture.plan.clone();
    let frozen = PgTransfers
        .freeze(&mut tx, &plan, TargetSelection::All)
        .await
        .expect("resolve inherited signing policy");
    for target in &mut plan.targets {
        target.policy_digest = Some(
            frozen
                .policy_digest(target)
                .expect("inherited policy")
                .clone(),
        );
    }
    tx.commit().await.expect("close signing preflight");
    let transfer = PgTransfers
        .register(pool, plan.clone(), frozen, Value::Null)
        .await
        .expect("register with inherited signing policy");
    let lease = claim(pool, &transfer).await;
    let mut staging = receipts(&plan, &lease);
    for (target, receipt) in plan.targets.iter().zip(&mut staging) {
        receipt.signature = Some(Signature {
            policy_digest: target
                .policy_digest
                .clone()
                .expect("target requires signing"),
            fingerprint: TARGET_SIGNER.to_owned(),
            sign_attempt: 1,
            signed_outputs: None,
        });
    }
    verify(pool, &lease, &staging)
        .await
        .expect("verify originally active signing key");
    // A new key ID must invalidate the plan even when the fingerprint is unchanged.
    install_key(pool, Some(ancestor), TARGET_SIGNER).await;

    assert!(matches!(
        commit(pool, &lease).await,
        Err(TransferError::Conflict)
    ));
    assert_no_release_import(pool, &fixture).await;
    fixture.db.close().await;
}
