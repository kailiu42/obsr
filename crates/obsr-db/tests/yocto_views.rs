#![cfg(feature = "testing")]

use std::{collections::BTreeMap, num::NonZeroU16, time::Duration};

use obsr_db::build::{
    SchedulerEpoch, Target,
    prpa_state::{
        PackStatusSnapshot, PackageStatus, PgPrpaState, PrpaStateRepository, PrpaStateUpdate,
    },
};
use obsr_db::testing::TestDb;
use obsr_db::yocto::{
    planning::TaskState,
    plans::{self, PlanIndex},
    projects,
    tasks::{self, Completion, TaskKind, TaskLease},
    views::{self, PlanRef, RootGroup, UnitFilter, UnitRow, ViewError},
};
use obsr_model::types::{PackageCode, RepoStateCode, Sha256};
use obsr_model::yocto::{
    YoctoAppend, YoctoCause, YoctoChangeOrigin, YoctoDirectCause, YoctoPackageKind, YoctoPlanUnit,
    YoctoRole, YoctoSchemaVersion,
};
use serde_json::{Value, json};
use sqlx::{PgPool, PgTransaction};

// Keep this input identical to obsr-yocto/src/context/tests.rs.
const INPUT: &str = r#"{
    "config_rev": 17,
    "schema_version": 1,
    "targets": ["image", "image:do_populate_sdk"],
    "domain_id": 3,
    "release": "scarthgap",
    "executor_image": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "bitbake": {
        "snapshot_id": 91,
        "commit": "1111111111111111111111111111111111111111",
        "project": "Tool:BitBake"
    },
    "core_snapshot": {
        "project": "obsr:oe-core",
        "snapshot_id": 100,
        "commit": "1111111111111111111111111111111111111111"
    },
    "layers": [
        {
            "project": "Acme:Layer",
            "snapshot_id": 92,
            "commit": "1111111111111111111111111111111111111111",
            "subdir": "meta-acme",
            "mount": "first"
        },
        {
            "project": "Upstream:Layer",
            "snapshot_id": 93,
            "commit": "2222222222222222222222222222222222222222",
            "mount": "second"
        }
    ],
    "machine": "qemuarm64",
    "distro": "poky",
    "local_conf": "TOKEN = \"sensitive\"\n",
    "revisions": {
        "zeta": "1111111111111111111111111111111111111111",
        "alpha": "2222222222222222222222222222222222222222"
    }
}"#;

#[tokio::test]
async fn targets_report_configured_compositions_and_active_work() {
    let (db, project, zeta, epoch) = setup().await;
    let pool = db.db().pool();
    let mut tx = pool.begin().await.unwrap();
    let alpha = add_repository(&mut tx, project, "alpha").await;
    let ordinary = add_project(&mut tx, "Ordinary", None).await;
    add_repository(&mut tx, ordinary, "ordinary").await;
    let layer = add_project(&mut tx, "Layer", Some(YoctoRole::Layer)).await;
    add_repository(&mut tx, layer, "layer").await;
    let deleted = add_project(&mut tx, "Deleted", Some(YoctoRole::Composition)).await;
    add_repository(&mut tx, deleted, "deleted").await;
    sqlx::query("UPDATE projects SET deleted_at = now() WHERE id = $1")
        .bind(deleted)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let ctx = store_context(pool, &zeta, "a", &inputs()).await;
    let (installed, _) = install(pool, &epoch, &zeta, ctx, None).await;
    project_status(pool, &epoch, &zeta, Some(installed), &[]).await;
    let mut tx = pool.begin().await.unwrap();
    let resolve_id = tasks::enqueue(&mut tx, TaskKind::Resolve, ctx, attempts())
        .await
        .unwrap();
    let resolve_lease = claim(&mut tx, TaskKind::Resolve).await;
    assert_eq!(resolve_lease.task_id, resolve_id);
    tasks::enqueue(&mut tx, TaskKind::Fetch, ctx, attempts())
        .await
        .unwrap();
    let generation = plans::request(&mut tx, &zeta).await.unwrap();
    let plan_task = plans::start_plan(&mut tx, &epoch, &zeta, generation, ctx, attempts())
        .await
        .unwrap()
        .unwrap();
    let requested = plans::request(&mut tx, &zeta).await.unwrap();
    tx.commit().await.unwrap();

    let mut read = snapshot(pool).await;
    let targets = views::targets(&mut read, project, None, None)
        .await
        .unwrap();
    assert_eq!(
        targets
            .iter()
            .map(|r| (r.repository.as_str(), r.target.arch.as_str()))
            .collect::<Vec<_>>(),
        [
            ("alpha", "x86_64"),
            ("alpha", "aarch64"),
            ("zeta", "x86_64"),
            ("zeta", "aarch64")
        ]
    );
    for row in [&targets[0], &targets[1], &targets[3]] {
        assert_eq!(row.requested_generation, 0);
        assert!(row.installed.is_none());
        assert!(row.active_resolve.is_none());
        assert!(row.active_plan.is_none());
        assert!(row.prpa.is_none());
    }
    assert_eq!(targets[0].target, alpha);
    let observed = &targets[2];
    assert_eq!(observed.target, zeta);
    assert_eq!(observed.requested_generation, requested);
    let summary = observed.installed.as_ref().unwrap();
    assert_eq!(
        (summary.id, summary.generation, summary.failed),
        (installed, 1, true)
    );
    let plan = views::plan(&mut read, &zeta, PlanRef::Current)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(summary.created_at, plan.created_at);
    let resolve = observed.active_resolve.as_ref().unwrap();
    assert_eq!(
        (resolve.task_id, resolve.state),
        (resolve_id, TaskState::Running)
    );
    let pending = observed.active_plan.as_ref().unwrap();
    assert_eq!(
        (pending.task.task_id, pending.task.state, pending.generation),
        (plan_task, TaskState::Pending, generation)
    );
    let prpa = observed.prpa.as_ref().unwrap();
    assert_eq!(prpa.state, RepoStateCode::Scheduling);
    assert_eq!(prpa.details.as_deref(), Some("scheduler checkpoint"));
    assert!(prpa.dirty);
    assert_eq!(prpa.plan_id, Some(installed));
    let persisted = PgPrpaState.load(&mut read, &zeta).await.unwrap().unwrap();
    assert_eq!(prpa.checked_at, persisted.checked_at);

    let repo = "zeta".parse().unwrap();
    let arm = "aarch64".parse().unwrap();
    assert_eq!(
        views::targets(&mut read, project, Some(&repo), None)
            .await
            .unwrap(),
        targets[2..]
    );
    assert_eq!(
        views::targets(&mut read, project, None, Some(&arm))
            .await
            .unwrap(),
        [targets[1].clone(), targets[3].clone()]
    );
    assert_eq!(
        views::targets(&mut read, project, Some(&repo), Some(&arm))
            .await
            .unwrap(),
        targets[3..]
    );
    for hidden in [ordinary, layer, deleted] {
        assert!(
            views::targets(&mut read, hidden, None, None)
                .await
                .unwrap()
                .is_empty()
        );
    }
    read.commit().await.unwrap();
    db.close().await;
}

#[tokio::test]
async fn plans_report_pinned_contexts_and_only_current_matching_status_counts() {
    let (db, _, target, epoch) = setup().await;
    let pool = db.db().pool();
    let sample = inputs();
    let original = store_context(pool, &target, "a", &sample).await;
    let mut variant = sample.clone();
    variant["core_project"] = json!("Tools:CustomCore");
    let producer = store_context(pool, &target, "b", &variant).await;
    let mut read = snapshot(pool).await;
    assert!(
        views::plan(&mut read, &target, PlanRef::Current)
            .await
            .unwrap()
            .is_none()
    );
    read.commit().await.unwrap();

    let (historical, historical_task) = install(pool, &epoch, &target, original, Some(&[])).await;
    let (current, current_task) = install(pool, &epoch, &target, producer, None).await;
    let other_arch = Target {
        repository_id: target.repository_id,
        arch: "aarch64".parse().unwrap(),
    };
    let packages = [
        ("image", PackageCode::Succeeded),
        ("kernel", PackageCode::Failed),
        ("kernel:native", PackageCode::Failed),
    ];
    for checkpoint in [None, Some(historical), Some(current)] {
        project_status(pool, &epoch, &target, checkpoint, &packages).await;
        let mut read = snapshot(pool).await;
        let current_view = views::plan(&mut read, &target, PlanRef::Current)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            current_view.status_counts,
            (checkpoint == Some(current)).then(|| {
                BTreeMap::from([(PackageCode::Failed, 2), (PackageCode::Succeeded, 1)])
            })
        );
        let historical_view = views::plan(&mut read, &target, PlanRef::Id(historical))
            .await
            .unwrap()
            .unwrap();
        assert!(historical_view.status_counts.is_none());
        if checkpoint == Some(current) {
            assert_eq!(
                current_view,
                views::plan(&mut read, &target, PlanRef::Id(current))
                    .await
                    .unwrap()
                    .unwrap()
            );
            assert_eq!(
                (
                    current_view.id,
                    current_view.task_id,
                    current_view.generation
                ),
                (current, current_task, 2)
            );
            assert!(current_view.is_current);
            assert!(current_view.blob_sha256.is_none());
            assert_eq!(
                current_view.failure,
                Some(json!({"code": "missing_target"}))
            );
            assert_eq!(current_view.stats, json!({}));
            assert_eq!(current_view.context.id, producer);
            assert_eq!(current_view.context.digest, digest("b"));
            assert_eq!(
                current_view
                    .context
                    .core_project
                    .as_ref()
                    .map(|v| v.as_str()),
                Some("Tools:CustomCore")
            );
            assert!(current_view.context.bitbake.subdir.is_none());
            assert!(current_view.context.layers[1].subdir.is_none());

            assert_eq!(
                (
                    historical_view.id,
                    historical_view.task_id,
                    historical_view.generation,
                    historical_view.settled_at
                ),
                (historical, historical_task, 1, 0)
            );
            assert!(!historical_view.is_current);
            assert_eq!(historical_view.blob_sha256, Some(digest("f")));
            assert!(historical_view.failure.is_none());
            assert_eq!(historical_view.stats, json!({"fixture_stat": 13}));
            assert_eq!(historical_view.domain_id, 3);
            let context = historical_view.context;
            assert_eq!(context.id, original);
            assert_eq!(context.digest, digest("a"));
            assert!(context.core_project.is_none());
            assert_eq!(context.schema_version, YoctoSchemaVersion::V1);
            assert_eq!(context.release.as_str(), "scarthgap");
            assert_eq!(
                context.executor_image,
                sample["executor_image"].as_str().unwrap()
            );
            assert_eq!(context.config_rev, 17);
            assert_eq!(context.machine, "qemuarm64");
            assert_eq!(context.distro, "poky");
            assert_eq!(context.targets, ["image", "image:do_populate_sdk"]);
            assert_eq!(
                (
                    context.bitbake.project.as_str(),
                    context.bitbake.snapshot_id,
                    context.bitbake.commit.as_str()
                ),
                (
                    "Tool:BitBake",
                    91,
                    "1111111111111111111111111111111111111111"
                )
            );
            assert_eq!(
                (
                    context.core_snapshot.project.as_str(),
                    context.core_snapshot.snapshot_id
                ),
                ("obsr:oe-core", 100)
            );
            assert_eq!(
                context
                    .layers
                    .iter()
                    .map(|l| (l.project.as_str(), l.snapshot_id, l.mount.as_str()))
                    .collect::<Vec<_>>(),
                [
                    ("Acme:Layer", 92, "first"),
                    ("Upstream:Layer", 93, "second")
                ]
            );
            assert_eq!(
                context.layers[0].subdir.as_ref().map(|v| v.as_str()),
                Some("meta-acme")
            );
            assert_eq!(
                context.revisions["alpha"].as_str(),
                "2222222222222222222222222222222222222222"
            );
            assert_eq!(
                context.revisions["zeta"].as_str(),
                "1111111111111111111111111111111111111111"
            );
            let debug = format!("{context:?}");
            assert!(!debug.contains("local_conf") && !debug.contains("sensitive"));
            assert!(
                views::plan(&mut read, &other_arch, PlanRef::Id(current))
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                views::plan(&mut read, &target, PlanRef::Id(-1))
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        read.commit().await.unwrap();
    }
    project_status(pool, &epoch, &target, Some(current), &[]).await;
    let mut read = snapshot(pool).await;
    assert_eq!(
        views::plan(&mut read, &target, PlanRef::Current)
            .await
            .unwrap()
            .unwrap()
            .status_counts,
        Some(BTreeMap::new())
    );
    read.commit().await.unwrap();
    db.close().await;
}

#[tokio::test]
async fn plan_rejects_invalid_fixed_inputs() {
    let (db, _, target, epoch) = setup().await;
    let pool = db.db().pool();
    let mut missing = inputs();
    missing.as_object_mut().unwrap().remove("local_conf");
    let mut unknown = inputs();
    unknown["layers"][0]["extra"] = json!("unknown context field");
    let mut unsupported = inputs();
    unsupported["schema_version"] = json!(2);
    let mut wrong_type = inputs();
    wrong_type["local_conf"] = json!(false);
    for (digest_char, document) in [
        ("1", missing),
        ("2", unknown),
        ("3", unsupported),
        ("4", wrong_type),
    ] {
        let context = store_context(pool, &target, digest_char, &document).await;
        let (plan, _) = install(pool, &epoch, &target, context, Some(&[])).await;
        let mut read = snapshot(pool).await;
        assert!(
            matches!(
                views::plan(&mut read, &target, PlanRef::Id(plan)).await,
                Err(ViewError::InvalidStoredValue(_))
            ),
            "malformed fixture {digest_char}"
        );
        read.commit().await.unwrap();
    }
    db.close().await;
}

#[tokio::test]
async fn units_page_filter_and_explain_attribution_without_mixing_live_status() {
    let (db, _, target, epoch) = setup().await;
    let pool = db.db().pool();
    let ctx = store_context(pool, &target, "a", &inputs()).await;
    let origin = YoctoChangeOrigin::LayerCommit {
        layer: "Upstream:Layer".parse().unwrap(),
        commit: "1111111111111111111111111111111111111111".parse().unwrap(),
    };
    let dependent_origin = YoctoChangeOrigin::Autorev {
        pn: "base-image".into(),
        revision: "2222222222222222222222222222222222222222".parse().unwrap(),
    };
    let mut detail_unit = recipe("b:native", Some(Some("z")));
    detail_unit.reason.as_mut().unwrap().origin = Some(dependent_origin);
    detail_unit.appends = [
        ("Upstream:Layer", "meta/image.bbappend"),
        ("Acme:Layer", "meta/local/image.bbappend"),
    ]
    .into_iter()
    .map(|(layer, path)| YoctoAppend {
        layer: layer.parse().unwrap(),
        path: path.parse().unwrap(),
    })
    .collect();
    let mut root = recipe("z", Some(Some("z")));
    root.reason.as_mut().unwrap().origin = Some(origin.clone());
    let index = [
        root,
        recipe("c", Some(Some("z"))),
        detail_unit.clone(),
        recipe("B", Some(Some("B"))),
        recipe("B-child", Some(Some("B"))),
        recipe("a", Some(Some("a"))),
        recipe("a-child", Some(Some("a"))),
        recipe("m", Some(None)),
        recipe("n", Some(None)),
        recipe("o", None),
    ];
    let (old, _) = install(pool, &epoch, &target, ctx, Some(&index)).await;
    let (current, _) = install(pool, &epoch, &target, ctx, Some(&index)).await;
    let success = digest("d");
    // Results can outlive the plan that originally produced their successful signature.
    sqlx::query(
        "INSERT INTO yocto_unit_results
         (repository_id, arch, unit, plan_id, job_id, job_attempt, expected_signature,
          actual_signature, status, last_success_signature)
         VALUES ($1, $2, 'b:native', $3, 1, 1, $4, $4, 'succeeded', $4)",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(old)
    .bind(success.as_str())
    .execute(pool)
    .await
    .unwrap();

    let packages = [
        ("B", PackageCode::Failed),
        ("b:native", PackageCode::Failed),
        ("z", PackageCode::Succeeded),
    ];
    for checkpoint in [None, Some(old), Some(current)] {
        project_status(pool, &epoch, &target, checkpoint, &packages).await;
        let mut read = snapshot(pool).await;
        for plan in [old, current] {
            let visible = plan == current && checkpoint == Some(current);
            let detail = views::unit(&mut read, plan, &detail_unit.unit)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(detail.unit, detail_unit.unit);
            assert_eq!(detail.pn, detail_unit.pn);
            assert_eq!(detail.layer, detail_unit.layer);
            assert_eq!(detail.recipe_path, detail_unit.recipe_path);
            assert_eq!(detail.appends, detail_unit.appends);
            assert_eq!(detail.signature, detail_unit.signature);
            assert_eq!(detail.reason, detail_unit.reason);
            assert_eq!(detail.status, visible.then(|| status(PackageCode::Failed)));
            assert_eq!(
                detail.last_success_signature.as_ref(),
                visible.then_some(&success)
            );
            let mut filtered = page(10, None);
            filtered.status = Some(PackageCode::Failed);
            let filtered = views::units(&mut read, plan, &filtered)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                names(&filtered),
                if visible { &["B", "b:native"][..] } else { &[] }
            );
        }
        read.commit().await.unwrap();
    }

    let mut read = snapshot(pool).await;
    for (limit, after, expected) in [
        (4, None, &["B", "B-child", "a", "a-child"][..]),
        (4, Some("a-child"), &["b:native", "c", "m", "n"][..]),
        (4, Some("n"), &["o", "z"][..]),
        (4, Some("z"), &[][..]),
        (1, Some("b:missing"), &["b:native"][..]),
    ] {
        let rows = views::units(&mut read, current, &page(limit, after))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(names(&rows), expected);
    }
    let mut filter = page(3, None);
    filter.root = Some("z".parse().unwrap());
    let rows = views::units(&mut read, current, &filter)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(names(&rows), ["b:native", "c", "z"]);
    assert_eq!(rows[0].pn, detail_unit.pn);
    assert_eq!(rows[0].layer, detail_unit.layer);
    assert_eq!(rows[0].root_unit, filter.root);
    assert_eq!(rows[0].status, Some(status(PackageCode::Failed)));
    assert!(rows[1].status.is_none());
    filter.status = Some(PackageCode::Failed);
    assert_eq!(
        names(
            &views::units(&mut read, current, &filter)
                .await
                .unwrap()
                .unwrap()
        ),
        ["b:native"]
    );

    assert!(
        views::unit(&mut read, current, &"missing".parse().unwrap())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        views::unit(&mut read, -1, &detail_unit.unit)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        views::units(&mut read, -1, &page(10, None))
            .await
            .unwrap()
            .is_none()
    );
    for limit in [0, 1001] {
        assert!(matches!(
            views::units(&mut read, current, &page(limit, None)).await,
            Err(ViewError::InvalidInput)
        ));
        assert!(matches!(
            views::root_groups(&mut read, current, limit).await,
            Err(ViewError::InvalidInput)
        ));
    }
    let roots = [
        group(Some("z"), 3, Some(origin)),
        group(Some("B"), 2, None),
        group(Some("a"), 2, None),
        group(None, 2, None),
    ];
    assert_eq!(
        views::root_groups(&mut read, current, 10).await.unwrap(),
        roots
    );
    assert_eq!(
        views::root_groups(&mut read, old, 2).await.unwrap(),
        roots[..2]
    );
    assert!(
        views::root_groups(&mut read, -1, 10)
            .await
            .unwrap()
            .is_empty()
    );
    read.commit().await.unwrap();
    let (empty, _) = install(pool, &epoch, &target, ctx, Some(&[])).await;
    let mut read = snapshot(pool).await;
    assert_eq!(
        views::units(&mut read, empty, &page(10, None))
            .await
            .unwrap(),
        Some(Vec::new())
    );
    assert!(
        views::root_groups(&mut read, empty, 10)
            .await
            .unwrap()
            .is_empty()
    );
    read.commit().await.unwrap();
    db.close().await;
}

#[tokio::test]
async fn repeatable_read_keeps_plan_and_unit_pages_visible_across_pruning() {
    let (db, _, target, epoch) = setup().await;
    let pool = db.db().pool();
    let ctx = store_context(pool, &target, "a", &inputs()).await;
    let index = [recipe("b", Some(Some("a"))), recipe("a", Some(Some("a")))];
    let (old, _) = install(pool, &epoch, &target, ctx, Some(&index)).await;
    let (current, _) = install(pool, &epoch, &target, ctx, Some(&[])).await;

    let mut stable = snapshot(pool).await;
    let mut changing = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY")
        .await
        .unwrap();
    for reader in [&mut stable, &mut changing] {
        let plan = views::plan(reader, &target, PlanRef::Id(old))
            .await
            .unwrap()
            .unwrap();
        let first = views::units(reader, plan.id, &page(1, None))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(names(&first), ["a"]);
    }
    let mut writer = pool.begin().await.unwrap();
    assert_eq!(
        plans::prune(&mut writer, target.repository_id, Some(1))
            .await
            .unwrap(),
        1
    );
    writer.commit().await.unwrap();

    let next = page(1, Some("a"));
    assert!(
        views::plan(&mut changing, &target, PlanRef::Id(old))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        views::units(&mut changing, old, &next)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        views::root_groups(&mut changing, old, 1)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        views::plan(&mut changing, &target, PlanRef::Current)
            .await
            .unwrap()
            .unwrap()
            .id,
        current
    );
    assert!(
        views::plan(&mut stable, &target, PlanRef::Id(old))
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        names(
            &views::units(&mut stable, old, &next)
                .await
                .unwrap()
                .unwrap()
        ),
        ["b"]
    );
    assert_eq!(
        views::root_groups(&mut stable, old, 1).await.unwrap(),
        [group(Some("a"), 2, None)]
    );
    changing.commit().await.unwrap();
    stable.commit().await.unwrap();
    db.close().await;
}

async fn setup() -> (TestDb, i64, Target, SchedulerEpoch) {
    let db = TestDb::start().await;
    let mut tx = db.db().pool().begin().await.expect("begin view fixture");
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url) VALUES
         ('src', 'source', 'https://src.invalid', 'https://src.invalid'),
         ('repo', 'repo', 'https://repo.invalid', 'https://repo.invalid')",
    )
    .execute(&mut *tx)
    .await
    .expect("register fixture storage shards");
    let project = add_project(&mut tx, "Composition", Some(YoctoRole::Composition)).await;
    let target = add_repository(&mut tx, project, "zeta").await;
    let epoch = SchedulerEpoch {
        arch: target.arch.clone(),
        epoch: 1,
    };
    sqlx::query("INSERT INTO leader_epochs (name, epoch, holder, acquired_at) VALUES ($1, 1, 'test', now())")
        .bind(SchedulerEpoch::election_name(&epoch.arch))
        .execute(&mut *tx)
        .await
        .expect("register the scheduler epoch");
    tx.commit().await.expect("commit view fixture");
    (db, project, target, epoch)
}

async fn add_project(tx: &mut PgTransaction<'_>, name: &str, role: Option<YoctoRole>) -> i64 {
    let project = sqlx::query_scalar(
        "INSERT INTO projects (name, src_shard_id, repo_shard_id)
         VALUES ($1, (SELECT id FROM storage_shards WHERE kind = 'src'),
                     (SELECT id FROM storage_shards WHERE kind = 'repo')) RETURNING id",
    )
    .bind(name)
    .fetch_one(&mut **tx)
    .await
    .expect("insert fixture project");
    if let Some(role) = role {
        projects::install_role(tx, project, role)
            .await
            .expect("install project role");
    }
    project
}

async fn add_repository(tx: &mut PgTransaction<'_>, project: i64, name: &str) -> Target {
    let repository_id = sqlx::query_scalar(
        "INSERT INTO repositories (project_id, name) VALUES ($1, $2) RETURNING id",
    )
    .bind(project)
    .bind(name)
    .fetch_one(&mut **tx)
    .await
    .expect("insert fixture repository");
    sqlx::query(
        "INSERT INTO repository_architectures (repository_id, arch, position)
         VALUES ($1, 'x86_64', 0), ($1, 'aarch64', 1)",
    )
    .bind(repository_id)
    .execute(&mut **tx)
    .await
    .expect("configure fixture architectures");
    Target {
        repository_id,
        arch: "x86_64".parse().expect("valid fixture architecture"),
    }
}

async fn snapshot(pool: &PgPool) -> PgTransaction<'_> {
    pool.begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .expect("begin read-only snapshot")
}

fn digest(digit: &str) -> Sha256 {
    digit.repeat(64).parse().expect("valid fixture digest")
}

fn inputs() -> Value {
    serde_json::from_str(INPUT).expect("valid ContextInputs fixture")
}

fn attempts() -> NonZeroU16 {
    NonZeroU16::MIN
}

async fn store_context(pool: &PgPool, target: &Target, hex: &str, input: &Value) -> i64 {
    let mut tx = pool.begin().await.expect("begin context setup");
    let id = tasks::store_context(&mut tx, target, &digest(hex), input)
        .await
        .expect("store context");
    tx.commit().await.expect("commit context");
    id
}

async fn claim(tx: &mut PgTransaction<'_>, kind: TaskKind) -> TaskLease {
    tasks::claim(tx, kind, 1, Duration::from_secs(30))
        .await
        .expect("claim queued task")
        .pop()
        .expect("one task is ready")
        .lease
}

async fn install(
    pool: &PgPool,
    epoch: &SchedulerEpoch,
    target: &Target,
    ctx: i64,
    units: Option<&[YoctoPlanUnit]>,
) -> (i64, i64) {
    let mut tx = pool.begin().await.expect("begin plan installation");
    let generation = plans::request(&mut tx, target)
        .await
        .expect("request plan generation");
    let task = plans::start_plan(&mut tx, epoch, target, generation, ctx, attempts())
        .await
        .expect("start plan task")
        .expect("generation has no active plan task");
    let lease = claim(&mut tx, TaskKind::Plan).await;
    assert_eq!(lease.task_id, task);
    let blob = digest("f");
    if units.is_some() {
        tasks::complete(
            &mut tx,
            lease,
            Completion::Planned {
                blob_sha256: &blob,
                stats: &json!({"fixture_stat": 13}),
            },
        )
        .await
        .expect("complete successful plan task");
    } else {
        tasks::complete(
            &mut tx,
            lease,
            Completion::Failed(&json!({"code": "missing_target"})),
        )
        .await
        .expect("complete failed plan task");
    }
    let plan = plans::ingest(
        &mut tx,
        epoch,
        target,
        task,
        units.map(|units| PlanIndex {
            blob_sha256: &blob,
            units,
        }),
    )
    .await
    .expect("ingest plan");
    tx.commit().await.expect("commit installed plan");
    (plan, task)
}

fn status(code: PackageCode) -> PackageStatus {
    PackageStatus {
        code,
        details: Some("fixture package status".into()),
    }
}

async fn project_status(
    pool: &PgPool,
    epoch: &SchedulerEpoch,
    target: &Target,
    plan_id: Option<i64>,
    packages: &[(&str, PackageCode)],
) {
    let mut tx = pool.begin().await.expect("begin scheduler checkpoint");
    let update = PrpaStateUpdate {
        state: RepoStateCode::Scheduling,
        details: Some("scheduler checkpoint".into()),
        dirty: true,
        packstatus: PackStatusSnapshot {
            format: 1,
            packages: packages
                .iter()
                .map(|(name, code)| {
                    (
                        name.parse().expect("valid fixture unit"),
                        status(code.clone()),
                    )
                })
                .collect(),
        },
        lastcheck: plan_id.map(|id| json!({"yocto_plan_id": id})),
    };
    PgPrpaState
        .store_if_changed(&mut tx, epoch, target, &update)
        .await
        .expect("store scheduler checkpoint");
    tx.commit().await.expect("commit scheduler checkpoint");
}

fn recipe(name: &str, root: Option<Option<&str>>) -> YoctoPlanUnit {
    YoctoPlanUnit {
        unit: name.parse().expect("valid fixture unit"),
        pn: "base-image".into(),
        kind: YoctoPackageKind::Recipe,
        layer: "Acme:Layer".parse().expect("valid fixture layer"),
        recipe_path: "recipes/image.bb".parse().expect("valid fixture path"),
        appends: Vec::new(),
        signature: digest("e"),
        dependencies: Vec::new(),
        missing_sstate: Vec::new(),
        downloads: Vec::new(),
        skip_reason: None,
        reason: root.map(|root| YoctoCause {
            direct: vec![YoctoDirectCause::Variable {
                name: "SRCREV".into(),
            }],
            root_unit: root.map(|name| name.parse().expect("valid fixture root unit")),
            origin: None,
        }),
    }
}

fn page(limit: u32, after: Option<&str>) -> UnitFilter {
    UnitFilter {
        status: None,
        root: None,
        after: after.map(|name| name.parse().expect("valid fixture unit cursor")),
        limit,
    }
}

fn names(rows: &[UnitRow]) -> Vec<&str> {
    rows.iter().map(|row| row.unit.as_str()).collect()
}

fn group(root: Option<&str>, affected: u64, origin: Option<YoctoChangeOrigin>) -> RootGroup {
    RootGroup {
        root_unit: root.map(|name| name.parse().expect("valid fixture root unit")),
        affected,
        origin,
    }
}
