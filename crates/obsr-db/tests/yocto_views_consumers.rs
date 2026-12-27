#![cfg(feature = "testing")]

use obsr_db::build::prpa_state::PackageStatus;
use obsr_db::testing::TestDb;
use obsr_db::yocto::views::{self, ConsumerMatch, LayerConsumer};
use obsr_model::types::{PackageCode, PackageName};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool, PgTransaction};

const LAYER_NAME: &str = "Layers:Demo";
const OTHER_NAME: &str = "Layers:Other";
const SUBDIR: &str = "layers/meta";
const RECIPE: &str = "recipes/demo_1.0.bb";
const APPEND: &str = "recipes/demo_%.bbappend";
const SECOND_APPEND: &str = "extra/demo_1.0.bbappend";
const FIRST_UNIT: &str = "alpha:board";
const ARM: &str = "aarch64";
const X86: &str = "x86_64";

#[tokio::test]
async fn layer_consumers_follow_pinned_sources_and_page_current_live_units() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut setup = setup(pool).await;

    let old_commit = "a".repeat(40);
    let head_commit = "b".repeat(40);
    let other_commit = "c".repeat(40);
    let old_recipe = format!("{SUBDIR}/{RECIPE}");
    let old_append = format!("{SUBDIR}/{APPEND}");
    let old_second_append = format!("{SUBDIR}/{SECOND_APPEND}");
    let layer = project(&mut setup, LAYER_NAME, "layer").await;
    let old = snapshot(
        &mut setup,
        layer,
        &old_commit,
        SUBDIR,
        &[
            (RECIPE, "recipe"),
            (APPEND, "append"),
            (SECOND_APPEND, "append"),
        ],
    )
    .await;
    let head = snapshot(&mut setup, layer, &head_commit, SUBDIR, &[]).await;
    let other = project(&mut setup, OTHER_NAME, "layer").await;
    let other_snapshot = snapshot(
        &mut setup,
        other,
        &other_commit,
        "",
        &[
            (RECIPE, "recipe"),
            (APPEND, "append"),
            (&old_recipe, "recipe"),
            (&old_append, "append"),
        ],
    )
    .await;

    let composition = project(&mut setup, "Composition", "composition").await;
    let first_repo = repository(&mut setup, composition, "machine").await;
    let second_repo = repository(&mut setup, composition, "other-machine").await;
    let missing_repo = repository(&mut setup, composition, "head").await;
    let failed_repo = repository(&mut setup, composition, "failed").await;

    let pinned = json!({"layers": [
        pin(LAYER_NAME, old, &old_commit, Some(SUBDIR)),
        pin(OTHER_NAME, other_snapshot, &other_commit, None),
    ]});
    let advanced = json!({"layers": [
        pin(LAYER_NAME, head, &head_commit, Some(SUBDIR)),
        pin(OTHER_NAME, other_snapshot, &other_commit, None),
    ]});
    let no_appends = json!([]);

    let arm_plan = plan(&mut setup, first_repo, ARM, 1, &pinned, false).await;
    unit(
        &mut setup,
        arm_plan,
        "gamma",
        LAYER_NAME,
        &old_recipe,
        &json!([
            {"layer": OTHER_NAME, "path": old_append},
            {"layer": LAYER_NAME, "path": old_second_append},
            {"layer": LAYER_NAME, "path": old_append},
        ]),
    )
    .await;
    unit(
        &mut setup,
        arm_plan,
        "beta",
        OTHER_NAME,
        RECIPE,
        &json!([{"layer": LAYER_NAME, "path": old_append}]),
    )
    .await;
    unit(
        &mut setup,
        arm_plan,
        FIRST_UNIT,
        LAYER_NAME,
        &old_recipe,
        &no_appends,
    )
    .await;
    unit(
        &mut setup,
        arm_plan,
        "foreign",
        OTHER_NAME,
        RECIPE,
        &no_appends,
    )
    .await;
    unit(
        &mut setup,
        arm_plan,
        "collision",
        OTHER_NAME,
        &old_recipe,
        &no_appends,
    )
    .await;

    let stale = plan(&mut setup, first_repo, X86, 1, &pinned, false).await;
    unit(
        &mut setup,
        stale,
        "superseded",
        LAYER_NAME,
        &old_recipe,
        &no_appends,
    )
    .await;
    let x86_plan = plan(&mut setup, first_repo, X86, 2, &pinned, false).await;
    unit(
        &mut setup,
        x86_plan,
        FIRST_UNIT,
        LAYER_NAME,
        &old_recipe,
        &no_appends,
    )
    .await;
    let second_plan = plan(&mut setup, second_repo, X86, 1, &pinned, false).await;
    unit(
        &mut setup,
        second_plan,
        FIRST_UNIT,
        LAYER_NAME,
        &old_recipe,
        &no_appends,
    )
    .await;
    store_status(&mut setup, first_repo, ARM, arm_plan).await;
    store_status(&mut setup, first_repo, X86, stale).await;

    sqlx::query("UPDATE yocto_projects SET current_snapshot_id = $2 WHERE project_id = $1")
        .bind(layer)
        .bind(head)
        .execute(&mut *setup)
        .await
        .expect("advance layer head past the pinned snapshot");
    let missing_plan = plan(&mut setup, missing_repo, ARM, 1, &advanced, false).await;
    unit(
        &mut setup,
        missing_plan,
        "missing",
        LAYER_NAME,
        &old_recipe,
        &no_appends,
    )
    .await;
    let previous_plan = plan(&mut setup, failed_repo, ARM, 1, &pinned, false).await;
    unit(
        &mut setup,
        previous_plan,
        "pre-failure",
        LAYER_NAME,
        &old_recipe,
        &no_appends,
    )
    .await;
    plan(&mut setup, failed_repo, ARM, 2, &pinned, true).await;

    let deleted_composition = project(&mut setup, "DeletedComposition", "composition").await;
    let deleted_repo = repository(&mut setup, deleted_composition, "machine").await;
    let deleted_plan = plan(&mut setup, deleted_repo, ARM, 1, &pinned, false).await;
    unit(
        &mut setup,
        deleted_plan,
        "deleted",
        LAYER_NAME,
        &old_recipe,
        &no_appends,
    )
    .await;
    soft_delete(&mut setup, deleted_composition).await;

    soft_delete(&mut setup, layer).await;
    let replacement = project(&mut setup, LAYER_NAME, "layer").await;
    let replacement_snapshot = snapshot(
        &mut setup,
        replacement,
        &old_commit,
        SUBDIR,
        &[(RECIPE, "recipe")],
    )
    .await;
    let replacement_repo = repository(&mut setup, composition, "replacement").await;
    let replacement_plan = plan(
        &mut setup,
        replacement_repo,
        ARM,
        1,
        &json!({"layers": [pin(LAYER_NAME, replacement_snapshot, &old_commit, Some(SUBDIR))]}),
        false,
    )
    .await;
    unit(
        &mut setup,
        replacement_plan,
        "recreated",
        LAYER_NAME,
        &old_recipe,
        &no_appends,
    )
    .await;
    setup.commit().await.expect("commit consumer fixtures");

    let package: PackageName = "demo".parse().unwrap();
    let mut read = pool.begin().await.expect("begin consumer read snapshot");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *read)
        .await
        .expect("set repeatable read only");
    let results = views::layer_consumers(&mut read, layer, &package, None, 20)
        .await
        .expect("read consumers of the original layer ID");
    let keys: Vec<_> = results
        .iter()
        .map(|row| (row.repository_id, row.arch.as_str(), row.unit.as_str()))
        .collect();
    assert_eq!(
        keys,
        [
            (first_repo, ARM, FIRST_UNIT),
            (first_repo, ARM, "beta"),
            (first_repo, ARM, "gamma"),
            (first_repo, X86, FIRST_UNIT),
            (second_repo, X86, FIRST_UNIT),
        ],
    );
    for row in &results {
        assert_eq!(row.project_id, composition);
        assert_eq!(row.project.as_str(), "Composition");
        assert_eq!(row.pn, "demo");
        assert_eq!(row.snapshot_id, old);
        assert_eq!(row.commit.as_str(), old_commit);
    }
    assert_eq!(results[0].repository.as_str(), "machine");
    assert_eq!((results[0].plan_id, results[0].generation), (arm_plan, 1));
    assert_eq!(results[0].matches, [ConsumerMatch::Recipe]);
    assert_eq!(results[1].matches, [ConsumerMatch::Append { position: 0 }]);
    assert_eq!(
        results[2].matches,
        [
            ConsumerMatch::Recipe,
            ConsumerMatch::Append { position: 1 },
            ConsumerMatch::Append { position: 2 }
        ],
    );
    assert_eq!((results[3].plan_id, results[3].generation), (x86_plan, 2));
    assert_eq!(results[4].repository.as_str(), "other-machine");
    assert_eq!(results[4].plan_id, second_plan);
    assert_eq!(
        results[0].status,
        Some(PackageStatus {
            code: PackageCode::Succeeded,
            details: Some("current check".into())
        }),
    );
    for row in &results[1..] {
        assert_eq!(
            row.status,
            None,
            "unexpected status for {}",
            row.unit.as_str()
        );
    }

    let mut cursor = None;
    let mut paged = Vec::new();
    for _ in &results {
        let page = views::layer_consumers(&mut read, layer, &package, cursor.as_ref(), 1)
            .await
            .expect("read the next tuple page");
        assert_eq!(page.len(), 1);
        cursor = page.last().map(LayerConsumer::cursor);
        paged.extend(page);
    }
    assert_eq!(
        paged, results,
        "pages must cover the same ordered rows without duplicates"
    );
    assert!(
        views::layer_consumers(&mut read, layer, &package, cursor.as_ref(), 1)
            .await
            .expect("read after the final tuple")
            .is_empty()
    );
    let unrelated: PackageName = "unrelated".parse().unwrap();
    assert!(
        views::layer_consumers(&mut read, layer, &unrelated, None, 20)
            .await
            .expect("read consumers for a different package")
            .is_empty()
    );

    let root = views::layer_consumers(&mut read, other, &package, None, 20)
        .await
        .expect("read the same paths from a root projection");
    let root_matches: Vec<_> = root
        .iter()
        .map(|row| (row.unit.as_str(), row.matches.as_slice()))
        .collect();
    assert_eq!(
        root_matches,
        [
            ("beta", &[ConsumerMatch::Recipe][..]),
            ("collision", &[ConsumerMatch::Recipe][..]),
            ("foreign", &[ConsumerMatch::Recipe][..]),
            ("gamma", &[ConsumerMatch::Append { position: 0 }][..]),
        ]
    );
    let recreated = views::layer_consumers(&mut read, replacement, &package, None, 20)
        .await
        .expect("read consumers of the recreated layer ID");
    assert_eq!(recreated.len(), 1);
    assert_eq!(recreated[0].snapshot_id, replacement_snapshot);
    assert_eq!(recreated[0].plan_id, replacement_plan);
    assert_eq!(recreated[0].unit.as_str(), "recreated");
    read.commit().await.expect("finish consumer read snapshot");
    fixture.close().await;
}

#[tokio::test]
async fn bundled_core_consumers_use_the_report_name_and_snapshot_owner() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut setup = setup(pool).await;
    let composition = project(&mut setup, "Composition", "composition").await;
    let repo = repository(&mut setup, composition, "machine").await;
    let core_name = "Sources:Core";
    let core = project(&mut setup, core_name, "layer").await;
    let alias = project(&mut setup, "obsr:oe-core", "layer").await;
    let commit = "a".repeat(40);
    let recipe = format!("meta/{RECIPE}");
    let append = format!("meta/{APPEND}");
    let core_snapshot = snapshot(
        &mut setup,
        core,
        &commit,
        "meta",
        &[(RECIPE, "recipe"), (APPEND, "append")],
    )
    .await;
    let mut plan_ids = Vec::new();
    for (arch, name_override, report_name) in [
        (ARM, Some(core_name), core_name),
        (X86, None, "obsr:oe-core"),
    ] {
        let inputs = json!({
            "layers": [],
            "core_project": name_override,
            "core_snapshot": {
                "project": core_name,
                "snapshot_id": core_snapshot,
                "commit": commit,
                "subdir": "meta"
            }
        });
        let id = plan(&mut setup, repo, arch, 1, &inputs, false).await;
        unit(
            &mut setup,
            id,
            "core-recipe",
            report_name,
            &recipe,
            &json!([]),
        )
        .await;
        unit(
            &mut setup,
            id,
            "with-append",
            OTHER_NAME,
            RECIPE,
            &json!([{"layer": report_name, "path": append}]),
        )
        .await;
        plan_ids.push(id);
    }
    setup.commit().await.expect("commit bundled core fixtures");

    let package = "demo".parse().expect("valid fixture package name");
    let mut read = pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .expect("begin read-only snapshot");
    let rows = views::layer_consumers(&mut read, core, &package, None, 10)
        .await
        .expect("read consumers of bundled core");
    let matches: Vec<_> = rows
        .iter()
        .map(|row| (row.plan_id, row.unit.as_str(), row.matches.as_slice()))
        .collect();
    assert_eq!(
        matches,
        [
            (plan_ids[0], "core-recipe", &[ConsumerMatch::Recipe][..]),
            (
                plan_ids[0],
                "with-append",
                &[ConsumerMatch::Append { position: 0 }][..]
            ),
            (plan_ids[1], "core-recipe", &[ConsumerMatch::Recipe][..]),
            (
                plan_ids[1],
                "with-append",
                &[ConsumerMatch::Append { position: 0 }][..]
            ),
        ]
    );
    for row in &rows {
        assert_eq!(row.snapshot_id, core_snapshot);
        assert_eq!(row.commit.as_str(), commit);
    }
    assert!(
        views::layer_consumers(&mut read, alias, &package, None, 10)
            .await
            .expect("query unrelated project sharing the report name")
            .is_empty()
    );
    read.commit().await.expect("finish read-only snapshot");
    fixture.close().await;
}

async fn setup(pool: &PgPool) -> PgTransaction<'_> {
    let mut tx = pool.begin().await.expect("begin consumer fixture setup");
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url) VALUES
         ('src', 'source', 'https://src.invalid', 'https://src.invalid'),
         ('repo', 'repo', 'https://repo.invalid', 'https://repo.invalid')",
    )
    .execute(&mut *tx)
    .await
    .expect("create source and repository shards");
    tx
}

async fn project(conn: &mut PgConnection, name: &str, role: &str) -> i64 {
    sqlx::query_scalar(
        "WITH project AS (
           INSERT INTO projects (name, src_shard_id, repo_shard_id)
           VALUES ($1, (SELECT id FROM storage_shards WHERE kind = 'src'),
                       (SELECT id FROM storage_shards WHERE kind = 'repo')) RETURNING id
         )
         INSERT INTO yocto_projects (project_id, role) SELECT id, $2 FROM project
         RETURNING project_id",
    )
    .bind(name)
    .bind(role)
    .fetch_one(conn)
    .await
    .expect("create Yocto fixture project")
}

async fn soft_delete(conn: &mut PgConnection, project: i64) {
    sqlx::query("UPDATE projects SET deleted_at = now() WHERE id = $1")
        .bind(project)
        .execute(conn)
        .await
        .expect("soft-delete the fixture project");
}

async fn snapshot(
    conn: &mut PgConnection,
    project: i64,
    commit: &str,
    subdir: &str,
    entries: &[(&str, &str)],
) -> i64 {
    let id = sqlx::query_scalar(
        "INSERT INTO yocto_layer_snapshots (project_id, commit_sha, subdir, manifest_sha256)
         VALUES ($1, $2, $3, repeat('a', 64)) RETURNING id",
    )
    .bind(project)
    .bind(commit)
    .bind(subdir)
    .fetch_one(&mut *conn)
    .await
    .expect("create fixture layer snapshot");
    for (path, kind) in entries {
        sqlx::query(
            "INSERT INTO yocto_layer_entries (snapshot_id, path, package_name, kind)
             VALUES ($1, $2, 'demo', $3)",
        )
        .bind(id)
        .bind(*path)
        .bind(*kind)
        .execute(&mut *conn)
        .await
        .expect("project fixture entry relative to the layer root");
    }
    id
}

fn pin(project: &str, snapshot: i64, commit: &str, subdir: Option<&str>) -> Value {
    json!({"project": project, "snapshot_id": snapshot, "commit": commit, "subdir": subdir, "mount": project})
}

async fn repository(conn: &mut PgConnection, project: i64, name: &str) -> i64 {
    sqlx::query_scalar(
        "WITH repository AS (
             INSERT INTO repositories (project_id, name) VALUES ($1, $2) RETURNING id
         ), architectures AS (
             INSERT INTO repository_architectures (repository_id, arch, position)
             SELECT repository.id, target.arch, target.position FROM repository
             CROSS JOIN (VALUES ('aarch64', 0), ('x86_64', 1)) AS target(arch, position)
         )
         SELECT id FROM repository",
    )
    .bind(project)
    .bind(name)
    .fetch_one(conn)
    .await
    .expect("create fixture repository with both architectures")
}

async fn plan(
    conn: &mut PgConnection,
    repo: i64,
    arch: &str,
    generation: i64,
    inputs: &Value,
    failed: bool,
) -> i64 {
    sqlx::query(
        "INSERT INTO yocto_targets (repository_id, arch, requested_generation) VALUES ($1, $2, $3)
         ON CONFLICT (repository_id, arch) DO UPDATE SET requested_generation = EXCLUDED.requested_generation",
    )
    .bind(repo)
    .bind(arch)
    .bind(generation)
    .execute(&mut *conn)
    .await
    .expect("register requested fixture plan generation");
    sqlx::query_scalar(
        "WITH context AS (
             INSERT INTO yocto_contexts (repository_id, arch, digest, inputs)
             VALUES ($1, $2, lpad($3::bigint::text, 64, '0'), $5) RETURNING id
         ), task AS (
             INSERT INTO yocto_tasks (kind, context_id, repository_id, arch, state,
                                      max_attempts, attempt, generation, settled_at)
             SELECT 'plan', context.id, $1, $2, CASE WHEN $4 THEN 'failed' ELSE 'succeeded' END,
                    1, 1, $3, 0 FROM context RETURNING id, context_id
         ), plan AS (
             INSERT INTO yocto_plans (context_id, repository_id, arch, epoch, generation,
                                      settled_at, task_id, blob_sha256, failure)
             SELECT context_id, $1, $2, 1, $3, 0, id,
                    CASE WHEN NOT $4 THEN repeat('f', 64) END,
                    CASE WHEN $4 THEN '{\"message\":\"fixture planner failure\"}'::jsonb END
             FROM task RETURNING id
         )
         UPDATE yocto_targets SET current_plan_id = plan.id FROM plan
         WHERE repository_id = $1 AND arch = $2 RETURNING plan.id",
    )
    .bind(repo)
    .bind(arch)
    .bind(generation)
    .bind(failed)
    .bind(inputs)
    .fetch_one(conn)
    .await
    .expect("install the fixture current plan")
}

async fn unit(
    conn: &mut PgConnection,
    plan: i64,
    unit: &str,
    layer: &str,
    recipe: &str,
    appends: &Value,
) {
    sqlx::query(
        "INSERT INTO yocto_plan_units (plan_id, unit, pn, layer, recipe_path, appends, signature)
         VALUES ($1, $2, 'demo', $3, $4, $5, repeat('d', 64))",
    )
    .bind(plan)
    .bind(unit)
    .bind(layer)
    .bind(recipe)
    .bind(appends)
    .execute(conn)
    .await
    .expect("index the fixture plan unit");
}

async fn store_status(conn: &mut PgConnection, repo: i64, arch: &str, checked_plan: i64) {
    sqlx::query(
        "INSERT INTO prpa_state (repository_id, arch, epoch, state, dirty, packstatus, packstatus_digest, lastcheck)
         VALUES ($1, $2, 1, 'finished', false, $3, decode(repeat('a', 64), 'hex'), $4)",
    )
    .bind(repo)
    .bind(arch)
    .bind(json!({"format": 1, "packages": {
        (FIRST_UNIT): {"code": "succeeded", "details": "current check"},
    }}))
    .bind(json!({"yocto_plan_id": checked_plan}))
    .execute(conn)
    .await
    .expect("store a fixture scheduler status snapshot");
}
