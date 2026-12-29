use obsr_db::build::{
    SchedulerEpoch, lock_repository_writer,
    scc::{
        SccError,
        ledger::{self, Component, Guard, Start, Started},
        policy::write_policy,
        views::{self as repo_views, ViewKind},
    },
    transfers::TransferViewUpdate,
};
use obsr_model::{
    scc::{ArtifactRef, PolicyMode, PolicyOptions, PolicyRevision, RunState, ViewRevision},
    types::MultibuildName,
};

use super::*;

const KINDS: [TransferKind; 2] = [TransferKind::Aggregate, TransferKind::Release];

async fn make_plan(fixture: &Fixture, kind: TransferKind) -> TransferPlan {
    let mut plan = fixture.plan.clone();
    plan.targets.sort_unstable_by_key(|t| t.repository_id);
    if kind == TransferKind::Release {
        return plan;
    }
    let mut tx = fixture.pool().begin().await.expect("begin aggregate setup");
    let package: i64 = sqlx::query_scalar(
        "INSERT INTO packages (project_id, name) VALUES ($1, 'bundle') RETURNING id",
    )
    .bind(fixture.destination_project)
    .fetch_one(&mut *tx)
    .await
    .expect("create aggregate definition package");
    let revision = seed_revision(&mut tx, package, "_aggregate").await;
    for destination in &mut plan.targets {
        sqlx::query(
            "INSERT INTO aggregate_inputs (
                 revision_id, repository_id, arch, position, source_repository_id, source_arch,
                 source_package, binaries, no_sources, no_updateinfo, resign
             ) VALUES ($1, $2, $3, 0, $4, $3, $5, ARRAY[]::text[], false, false, NULL)",
        )
        .bind(revision)
        .bind(destination.repository_id)
        .bind(destination.arch.as_str())
        .bind(plan.inputs[0].repository_id)
        .bind(plan.inputs[0].producer.as_str())
        .execute(&mut *tx)
        .await
        .expect("configure the upstream producer for each aggregate destination");
        destination.producer = "bundle:extras".parse().expect("aggregate producer");
        destination.package_id = Some(package);
        destination.head_id = Some(revision);
    }
    tx.commit().await.expect("store aggregate definition");
    plan.kind = kind;
    plan.source_package_id = package;
    plan.source_revision_id = revision;
    plan
}

fn manifest(key: &str) -> ArtifactRef {
    ArtifactRef {
        key: format!("manifests/{key}"),
        sha256: SHA.to_owned(),
        size_bytes: 42,
    }
}

fn update(destination: &Target, expected: Option<ViewRevision>, key: &str) -> TransferViewUpdate {
    TransferViewUpdate {
        target: destination.clone(),
        expected,
        manifest: manifest(key),
    }
}

async fn ordinary(
    pool: &PgPool,
    destination: &Target,
    base: Option<ViewRevision>,
    key: &str,
) -> ViewRevision {
    let mut tx = pool.begin().await.expect("begin ordinary writer");
    lock_repository_writer(&mut tx, destination)
        .await
        .expect("lock ordinary target");
    let revision = repo_views::create_view(
        &mut tx,
        destination,
        ViewKind::Ordinary,
        base,
        &manifest(key),
    )
    .await
    .expect("create ordinary view");
    repo_views::publish_ordinary_with_writer(&mut tx, destination, base, revision)
        .await
        .expect("publish ordinary view");
    tx.commit().await.expect("commit ordinary view");
    revision
}

async fn settle(
    pool: &PgPool,
    lease: &Lease,
    updates: &[TransferViewUpdate],
) -> Result<Vec<CommittedTarget>, TransferError> {
    PgTransfers
        .commit_checked_with_views(pool, lease, updates, async |_, _, _| Ok(()))
        .await
}

async fn stable(pool: &PgPool, destination: &Target) -> Option<ViewRevision> {
    sqlx::query_scalar(
        "SELECT revision FROM repo_stable_view WHERE repository_id = $1 AND arch = $2",
    )
    .bind(destination.repository_id)
    .bind(destination.arch.as_str())
    .fetch_optional(pool)
    .await
    .expect("read committed stable pointer")
    .map(ViewRevision)
}

async fn assert_published(pool: &PgPool, update: &TransferViewUpdate) -> ViewRevision {
    let revision = stable(pool, &update.target)
        .await
        .expect("settlement must publish a stable view");
    assert_ne!(Some(revision), update.expected);
    let row: (String, Option<i64>, i64) = sqlx::query_as(
        "SELECT kind, base_revision,
                (SELECT count(*) FROM repo_view WHERE repository_id = $1 AND arch = $2
                    AND manifest_key = $4)
         FROM repo_view WHERE repository_id = $1 AND arch = $2 AND revision = $3",
    )
    .bind(update.target.repository_id)
    .bind(update.target.arch.as_str())
    .bind(revision.0)
    .bind(&update.manifest.key)
    .fetch_one(pool)
    .await
    .expect("read stable view metadata");
    assert_eq!(
        row,
        ("ordinary".to_owned(), update.expected.map(|r| r.0), 1)
    );
    let mut conn = pool.acquire().await.expect("read published manifest");
    assert_eq!(
        repo_views::read_view(&mut conn, &update.target, revision)
            .await
            .expect("load durable manifest reference")
            .as_ref(),
        Some(&update.manifest)
    );
    revision
}

async fn durable_state(pool: &PgPool) -> Value {
    // Compare committed rows, including the pending result columns that the result API
    // deliberately hides. Each fixture has its own database.
    sqlx::query_scalar(
        "SELECT jsonb_build_object(
            'transfer', (SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM artifact_transfers t),
            'results', (SELECT jsonb_agg(to_jsonb(t) ORDER BY transfer_id, position)
                        FROM artifact_transfer_targets t),
            'evidence', (SELECT jsonb_agg(to_jsonb(t) ORDER BY transfer_id, position, binary_id)
                         FROM artifact_transfer_files t),
            'packages', (SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM packages t),
            'revisions', (SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM source_revisions t),
            'blobs', (SELECT jsonb_agg(to_jsonb(t) ORDER BY package_id, md5) FROM source_blobs t),
            'trees', (SELECT jsonb_agg(to_jsonb(t) ORDER BY package_id, srcmd5) FROM source_trees t),
            'tree_entries', (SELECT jsonb_agg(to_jsonb(t) ORDER BY package_id, srcmd5, name)
                             FROM source_tree_entries t),
            'binaries', (SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM binaries t),
            'full', (SELECT jsonb_agg(to_jsonb(t) ORDER BY repository_id, arch, name)
                     FROM binary_full_entries t),
            'generations', (SELECT jsonb_agg(to_jsonb(t) ORDER BY repository_id, arch)
                            FROM prpa_full_state t),
            'views', (SELECT jsonb_agg(to_jsonb(t) ORDER BY revision) FROM repo_view t),
            'stable', (SELECT jsonb_agg(to_jsonb(t) ORDER BY repository_id, arch)
                       FROM repo_stable_view t),
            'events', (SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM events t)
        )",
    )
    .fetch_one(pool)
    .await
    .expect("snapshot durable settlement state")
}

async fn assert_unchanged(pool: &PgPool, before: &Value) {
    let after = durable_state(pool).await;
    for (table, rows) in before.as_object().expect("snapshot object") {
        assert_eq!(
            &after[table.as_str()],
            rows,
            "{table} changed during settlement"
        );
    }
}

fn assert_results_eq(actual: &[CommittedTarget], expected: &[CommittedTarget]) {
    assert_eq!(actual.len(), expected.len());
    for (actual, expected) in actual.iter().zip(expected) {
        assert_eq!(actual.package_id, expected.package_id);
        assert_eq!(actual.revision_id, expected.revision_id);
        assert_eq!(actual.generation, expected.generation);
        assert_eq!(actual.files, expected.files);
        assert_eq!(actual.receipt, expected.receipt);
    }
}

async fn assert_committed(
    pool: &PgPool,
    plan: &TransferPlan,
    lease: &Lease,
    receipts: &[Receipt],
    results: &[CommittedTarget],
) {
    let saved = PgTransfers
        .results(pool, lease.id)
        .await
        .expect("saved results");
    assert_results_eq(&saved, results);
    assert_eq!(results.len(), plan.targets.len());
    let (package, revision) = (results[0].package_id, results[0].revision_id);
    let mut conn = pool.acquire().await.expect("read committed catalog");
    let history = PgSources
        .history(&mut conn, package)
        .await
        .expect("load the destination source history");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].id, revision);
    if plan.kind == TransferKind::Aggregate {
        assert_eq!(
            (package, revision),
            (plan.source_package_id, plan.source_revision_id)
        );
    } else {
        assert_ne!(package, plan.source_package_id);
    }
    for ((result, receipt), destination) in results.iter().zip(receipts).zip(&plan.targets) {
        assert_eq!((result.package_id, result.revision_id), (package, revision));
        assert_eq!(&result.receipt, receipt);
        let dest = target(destination.repository_id);
        let [Selection::Output { name, filename }] = receipt.full.as_slice() else {
            panic!("expected one selected output per producer");
        };
        let rows = PgBinaries
            .resolve_full(&mut conn, &dest, std::slice::from_ref(name))
            .await
            .expect("read selected output");
        assert_eq!(rows.len(), 1);
        let binary = &rows[0].binary;
        assert_eq!(binary.package.as_package(), Some(&destination.producer));
        assert_eq!(&binary.file.filename, filename);
        assert_eq!(binary.file.sha256, receipt.files[0].sha256);
        assert_eq!(
            result.files,
            [InputFile {
                binary_id: binary.id,
                filename: filename.clone(),
                sha256: binary.file.sha256.clone(),
            }]
        );
        let generation = PgBinaries
            .full_generation(&mut conn, &dest)
            .await
            .expect("read destination generation");
        assert!(generation > destination.generation);
        assert_eq!(result.generation, generation);
        let proof: (i64, i64, i64, i64) = sqlx::query_as(
            "SELECT generation, input_binary_id, repository_id, size
             FROM artifact_transfer_files WHERE transfer_id = $1 AND binary_id = $2",
        )
        .bind(lease.id)
        .bind(binary.id)
        .fetch_one(&mut *conn)
        .await
        .expect("read durable transfer evidence for this output");
        assert_eq!(
            proof,
            (
                generation,
                receipt.files[0].binary_id,
                destination.repository_id,
                i64::try_from(SIZE).expect("fixture size fits"),
            )
        );
    }
    drop(conn);
    let transferred = event_payloads(pool, "artifact.transferred").await;
    assert_eq!(transferred.len(), 1);
    assert_eq!(transferred[0].1["kind"], json!(plan.kind));
    let finished = event_payloads(pool, "repo.finished").await;
    assert_eq!(finished.len(), 2, "one publication intent per repository");
    assert_eq!(finished[0].1["repository"], "standard");
    assert_eq!(finished[1].1["repository"], "updates");
    let source_changes = event_payloads(pool, "source.changed").await;
    if plan.kind == TransferKind::Release {
        assert_eq!(source_changes.len(), 1);
        assert_eq!(source_changes[0].1["package"], "released-app");
    } else {
        assert!(source_changes.is_empty());
    }
}

async fn add_second_producer(pool: &PgPool, plan: &mut TransferPlan) {
    let input = &mut plan.inputs[0];
    let mut tx = pool.begin().await.expect("begin second producer setup");
    let job: i64 = sqlx::query_scalar(
        "INSERT INTO build_jobs (
             repository_id, arch, package_name, repo_shard_id, job_name, srcmd5, rev, versrel,
             bcnt, buildinfo, epoch, state, attempt, result, finished_at,
             manifest, manifest_digest, committed_lease_id, committed_at
         )
         SELECT j.repository_id, j.arch, 'app:other', j.repo_shard_id, 'other-job', j.srcmd5,
                j.rev, j.versrel, j.bcnt, j.buildinfo, j.epoch, 'done', 1, 'succeeded', now(),
                j.manifest, j.manifest_digest, nextval('build_job_lease_seq'), now()
         FROM build_jobs j JOIN binaries b ON b.job_id = j.id WHERE b.id = $1
         RETURNING id",
    )
    .bind(input.files[0].binary_id)
    .fetch_one(&mut *tx)
    .await
    .expect("create the second source flavor's committed job");
    let producer: MultibuildName = "app:other".parse().expect("second producer");
    let file = rpm(
        RPM,
        BinaryOrigin::Job {
            id: JobId::new(job),
            attempt: Attempt::new(1),
        },
    );
    let (generation, binary_id) = index(
        &mut tx,
        input.repository_id,
        &Producer::Package(producer.clone()),
        &file,
        "other.rpm",
    )
    .await;
    seed_provenance(&mut tx, input.package_id, &[binary_id]).await;
    if plan.kind == TransferKind::Aggregate {
        sqlx::query(
            "INSERT INTO aggregate_inputs (
                 revision_id, repository_id, arch, position, source_repository_id, source_arch,
                 source_package, binaries, no_sources, no_updateinfo, resign
             )
             SELECT revision_id, repository_id, arch, 1, source_repository_id, source_arch,
                    'app:other', binaries, no_sources, no_updateinfo, resign
             FROM aggregate_inputs WHERE revision_id = $1 AND repository_id = $2",
        )
        .bind(plan.source_revision_id)
        .bind(plan.targets[0].repository_id)
        .execute(&mut *tx)
        .await
        .expect("bind the second upstream flavor to the first aggregate target");
    }
    tx.commit().await.expect("commit second producer fixture");
    input.generation = generation;
    let mut other_input = input.clone();
    other_input.producer = producer;
    other_input.files[0].binary_id = binary_id;
    plan.inputs.push(other_input);
    let mut other_target = plan.targets[0].clone();
    other_target.producer = match plan.kind {
        TransferKind::Aggregate => "bundle:other",
        TransferKind::Release => "released-app:other",
    }
    .parse()
    .expect("second destination producer");
    other_target.inputs = vec![1];
    plan.targets.insert(1, other_target);
}

#[tokio::test]
async fn transfer_publishes_one_view_per_target_and_replay_does_not_publish_again() {
    for kind in KINDS {
        let fixture = Fixture::start().await;
        let pool = fixture.pool();
        let mut plan = make_plan(&fixture, kind).await;
        let first = target(plan.targets[0].repository_id);
        let last = target(plan.targets[1].repository_id);
        add_second_producer(pool, &mut plan).await;
        let base = ordinary(pool, &first, None, "base").await;
        let lease = register_and_claim(pool, &plan).await;
        let mut receipts = receipts(&plan, &lease);
        receipts[1].files[0].binary_id = plan.inputs[1].files[0].binary_id;
        let Selection::Output { name, .. } = &mut receipts[1].full[0] else {
            panic!("expected a selected output");
        };
        *name = "other.rpm".parse().expect("second selection");
        verify(pool, &lease, &receipts)
            .await
            .expect("verify both producers and both targets");

        // Updates are keyed by repository and architecture, not receipt index.
        let updates = [
            update(&last, None, "initial-last"),
            update(&first, Some(base), "both-producers"),
        ];
        let results = settle(pool, &lease, &updates)
            .await
            .expect("settle all targets");
        for change in &updates {
            assert_published(pool, change).await;
        }
        assert_committed(pool, &plan, &lease, &receipts, &results).await;

        let before_replay = durable_state(pool).await;
        let replay = PgTransfers
            .commit_checked_with_views(
                pool,
                &lease,
                &[update(&first, Some(base), "must-not-create")],
                async |_, _, _| panic!("committed replay must skip caller validation"),
            )
            .await
            .expect("return historical results despite stale view inputs");
        assert_results_eq(&replay, &results);
        assert_unchanged(pool, &before_replay).await;
        fixture.db.close().await;
    }
}

#[tokio::test]
async fn stale_last_view_leaves_every_target_and_all_settlement_state_unchanged() {
    for kind in KINDS {
        let fixture = Fixture::start().await;
        let pool = fixture.pool();
        let plan = make_plan(&fixture, kind).await;
        let first = target(plan.targets[0].repository_id);
        let last = target(plan.targets[1].repository_id);
        let first_base = ordinary(pool, &first, None, "first-base").await;
        let last_base = ordinary(pool, &last, None, "last-base").await;
        let lease = register_and_verify(pool, &plan).await;
        let winner = ordinary(pool, &last, Some(last_base), "last-winner").await;
        let mut updates = [
            update(&first, Some(first_base), "first-update"),
            update(&last, Some(last_base), "last-update"),
        ];
        let before = durable_state(pool).await;
        let error = settle(pool, &lease, &updates)
            .await
            .expect_err("the last target's stable pointer changed");
        assert!(matches!(error, TransferError::Conflict), "{error:?}");
        assert_unchanged(pool, &before).await;

        updates[1].expected = Some(winner);
        let results = settle(pool, &lease, &updates)
            .await
            .expect("retry with current base");
        for change in &updates {
            assert_published(pool, change).await;
        }
        assert_committed(pool, &plan, &lease, &receipts(&plan, &lease), &results).await;
        fixture.db.close().await;
    }
}

#[tokio::test]
async fn a_late_initial_pointer_requires_an_explicit_update_but_legacy_targets_do_not() {
    for kind in KINDS {
        let fixture = Fixture::start().await;
        let pool = fixture.pool();
        let plan = make_plan(&fixture, kind).await;
        let first = target(plan.targets[0].repository_id);
        let legacy = target(plan.targets[1].repository_id);
        let lease = register_and_verify(pool, &plan).await;
        let base = ordinary(pool, &first, None, "appeared-after-verification").await;
        let before = durable_state(pool).await;

        assert!(matches!(
            commit(pool, &lease).await,
            Err(TransferError::Conflict)
        ));
        assert_unchanged(pool, &before).await;
        assert!(matches!(
            settle(pool, &lease, &[]).await,
            Err(TransferError::Conflict)
        ));
        assert_unchanged(pool, &before).await;
        let change = update(&first, None, "stale-initial-update");
        assert!(matches!(
            settle(pool, &lease, &[change]).await,
            Err(TransferError::Conflict)
        ));
        assert_unchanged(pool, &before).await;

        let change = update(&first, Some(base), "mixed-settlement");
        let results = settle(pool, &lease, std::slice::from_ref(&change))
            .await
            .expect("settle versioned and legacy targets together");
        assert_published(pool, &change).await;
        assert_eq!(stable(pool, &legacy).await, None);
        let legacy_views: i64 =
            sqlx::query_scalar("SELECT count(*) FROM repo_view WHERE repository_id = $1")
                .bind(legacy.repository_id)
                .fetch_one(pool)
                .await
                .expect("look for accidental legacy view creation");
        assert_eq!(legacy_views, 0);
        assert_committed(pool, &plan, &lease, &receipts(&plan, &lease), &results).await;
        fixture.db.close().await;
    }
}

#[tokio::test]
async fn invalid_updates_do_not_partially_initialize_views_or_import_targets() {
    for kind in KINDS {
        let fixture = Fixture::start().await;
        let pool = fixture.pool();
        let plan = make_plan(&fixture, kind).await;
        let first = target(plan.targets[0].repository_id);
        let last = target(plan.targets[1].repository_id);
        let lease = register_and_verify(pool, &plan).await;
        let mut wrong_arch = last.clone();
        wrong_arch.arch = "aarch64".parse().expect("known architecture");
        let mut malformed = update(&last, None, "malformed");
        malformed.manifest.sha256 = "not-a-digest".to_owned();
        let before = durable_state(pool).await;
        for invalid in [
            update(&first, None, "duplicate"),
            update(&target(plan.inputs[0].repository_id), None, "source-only"),
            update(&wrong_arch, None, "not-this-architecture"),
            malformed,
        ] {
            let error = settle(pool, &lease, &[update(&first, None, "valid"), invalid])
                .await
                .expect_err("reject an invalid view update");
            assert!(matches!(error, TransferError::InvalidInput), "{error:?}");
            assert_unchanged(pool, &before).await;
        }
        fixture.db.close().await;
    }
}

#[tokio::test]
async fn a_held_last_writer_returns_busy_and_releases_the_other_writer_fence() {
    for kind in KINDS {
        let fixture = Fixture::start().await;
        let pool = fixture.pool();
        let plan = make_plan(&fixture, kind).await;
        let first = target(plan.targets[0].repository_id);
        let last = target(plan.targets[1].repository_id);
        let lease = register_and_verify(pool, &plan).await;
        let updates = [update(&first, None, "first"), update(&last, None, "last")];
        let before = durable_state(pool).await;
        let mut held = pool.begin().await.expect("begin competing writer");
        lock_repository_writer(&mut held, &last)
            .await
            .expect("hold last destination's writer fence");
        let error = tokio::time::timeout(WAIT, settle(pool, &lease, &updates))
            .await
            .expect("settlement must not wait for the held writer")
            .expect_err("the last destination's writer is busy");
        assert!(matches!(error, TransferError::WriterBusy), "{error:?}");
        assert_unchanged(pool, &before).await;
        tokio::time::timeout(WAIT, lock_repository_writer(&mut held, &first))
            .await
            .expect("rollback released the first destination's writer fence")
            .expect("acquire the released writer fence");
        held.rollback().await.expect("release held writer fence");
        let results = settle(pool, &lease, &updates)
            .await
            .expect("retry after contention");
        for change in &updates {
            assert_published(pool, change).await;
        }
        assert_committed(pool, &plan, &lease, &receipts(&plan, &lease), &results).await;
        fixture.db.close().await;
    }
}

#[tokio::test]
async fn a_reclaimed_lease_cannot_publish_views_or_transfer_results() {
    for kind in KINDS {
        let fixture = Fixture::start().await;
        let pool = fixture.pool();
        let plan = make_plan(&fixture, kind).await;
        let first = target(plan.targets[0].repository_id);
        let last = target(plan.targets[1].repository_id);
        let old = register_and_verify(pool, &plan).await;
        sqlx::query("UPDATE artifact_transfers SET lease_until = '-infinity' WHERE id = $1")
            .bind(old.id)
            .execute(pool)
            .await
            .expect("expire the first lease without sleeping");
        let lease = PgTransfers
            .claim(pool, old.id, "successor", LEASE_SECONDS)
            .await
            .expect("reclaim the transfer");
        assert_ne!(lease.attempt, old.attempt);
        let receipts = receipts(&plan, &lease);
        verify(pool, &lease, &receipts)
            .await
            .expect("verify successor's receipts");
        let updates = [update(&first, None, "first"), update(&last, None, "last")];
        let before = durable_state(pool).await;
        assert!(matches!(
            settle(pool, &old, &updates).await,
            Err(TransferError::Fenced)
        ));
        assert_unchanged(pool, &before).await;

        let results = settle(pool, &lease, &updates)
            .await
            .expect("settle under current lease");
        for change in &updates {
            assert_published(pool, change).await;
        }
        assert_committed(pool, &plan, &lease, &receipts, &results).await;
        fixture.db.close().await;
    }
}

async fn ready_candidate(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    destination: &Target,
    policy: PolicyRevision,
    base: ViewRevision,
    key: &str,
) -> (Guard, ViewRevision) {
    let member = ["one".parse().expect("SCC member")];
    let component = Component {
        key: "ring",
        graph_hash: "ring",
        members: &member,
        candidate: None,
    };
    let Started::New(_, runs) = ledger::start(
        tx,
        epoch,
        destination,
        Start {
            events: &[key],
            policy_revision: policy,
            stable: Some(base),
            replaces: &[],
            components: &[component],
        },
    )
    .await
    .expect("start SCC generation from the same base") else {
        panic!("expected a new SCC run");
    };
    let candidate = repo_views::create_view(
        tx,
        destination,
        ViewKind::Candidate,
        Some(base),
        &manifest(key),
    )
    .await
    .expect("register the candidate manifest");
    let runs = ledger::reconcile(
        tx,
        epoch,
        destination,
        Some(base),
        &runs,
        &[Component {
            candidate: Some(candidate),
            ..component
        }],
    )
    .await
    .expect("attach the SCC candidate");
    (
        Guard {
            run: runs[0],
            stable: Some(base),
        },
        candidate,
    )
}

#[tokio::test]
async fn transfers_and_candidate_promotion_cannot_overwrite_each_others_stable_view() {
    for kind in KINDS {
        let fixture = Fixture::start().await;
        let pool = fixture.pool();
        let plan = make_plan(&fixture, kind).await;
        let first = target(plan.targets[0].repository_id);
        let last = target(plan.targets[1].repository_id);
        let base = ordinary(pool, &last, None, "scc-base").await;
        let epoch = SchedulerEpoch {
            arch: last.arch.clone(),
            epoch: 1,
        };
        let mut tx = pool.begin().await.expect("begin SCC setup");
        sqlx::query(
            "INSERT INTO leader_epochs (name, epoch, holder, acquired_at)
             VALUES ($1, 1, 'test', now())",
        )
        .bind(SchedulerEpoch::election_name(&epoch.arch))
        .execute(&mut *tx)
        .await
        .expect("register scheduler epoch");
        let policy = write_policy(
            &mut tx,
            fixture.destination_project,
            PolicyRevision(0),
            PolicyOptions {
                mode: Some(PolicyMode::Bounded),
                ..PolicyOptions::default()
            },
            &plan.actor,
        )
        .await
        .expect("enable SCC policy")
        .revision;
        let (guard, candidate) =
            ready_candidate(&mut tx, &epoch, &last, policy, base, "scc-wins").await;
        tx.commit().await.expect("commit the first candidate");
        let lease = register_and_verify(pool, &plan).await;
        let mut updates = [
            update(&first, None, "first"),
            update(&last, Some(base), "last"),
        ];

        let mut tx = pool.begin().await.expect("begin winning promotion");
        ledger::promote(&mut tx, &epoch, &last, guard, candidate, &[], None)
            .await
            .expect("promote candidate before transfer CAS");
        tx.commit().await.expect("commit winning promotion");
        assert_eq!(stable(pool, &last).await, Some(candidate));
        let before = durable_state(pool).await;
        assert!(matches!(
            settle(pool, &lease, &updates).await,
            Err(TransferError::Conflict)
        ));
        assert_unchanged(pool, &before).await;

        let mut tx = pool.begin().await.expect("begin second candidate");
        let (guard, candidate_loser) =
            ready_candidate(&mut tx, &epoch, &last, policy, candidate, "transfer-wins").await;
        tx.commit().await.expect("commit the second candidate");
        updates[1].expected = Some(candidate);
        let results = settle(pool, &lease, &updates)
            .await
            .expect("transfer wins on rebased view");
        assert_published(pool, &updates[0]).await;
        let transfer_view = assert_published(pool, &updates[1]).await;

        let before = durable_state(pool).await;
        let mut tx = pool.begin().await.expect("begin losing promotion");
        assert!(matches!(
            ledger::promote(&mut tx, &epoch, &last, guard, candidate_loser, &[], None).await,
            Err(SccError::Conflict)
        ));
        let run = ledger::read_run(&mut tx, &last, guard.run.id)
            .await
            .expect("read candidate run")
            .expect("candidate run still exists");
        assert_eq!((run.state, run.version), (RunState::Running, guard.run));
        tx.commit().await.expect("close losing promotion");
        assert_eq!(stable(pool, &last).await, Some(transfer_view));
        assert_unchanged(pool, &before).await;
        assert_committed(pool, &plan, &lease, &receipts(&plan, &lease), &results).await;
        fixture.db.close().await;
    }
}
