#![cfg(feature = "testing")]

use std::{slice, time::Duration};

use obsr_db::source::meta::{FlagSpec, MetaError};
use obsr_db::testing::TestDb;
use obsr_db::yocto::check_rules::{self, CheckRulesError};
use obsr_model::types::{FlagKind, FlagState, PackageName};
use sqlx::{PgPool, PgTransaction};
use tokio::time::timeout;

#[tokio::test]
async fn first_write_serializes_strong_comparison_and_replacement_is_transactional() {
    let db = setup().await;
    let pool = db.db().pool();
    let (project, _) = composition(pool, "Composition", "machine").await;
    let package = "demo".parse().unwrap();
    let first = [rule(FlagState::Disable, None, None)];
    let second = [rule(FlagState::Enable, None, None)];
    let mut reader = pool.begin().await.unwrap();
    let mut initial = pool.begin().await.unwrap();
    let initial_pid = backend_pid(&mut initial).await;
    let locked = check_rules::lock_package(&mut initial, project, &package)
        .await
        .unwrap();
    assert!(locked.rules().is_empty());
    locked.replace(&first).await.unwrap();
    set_project_rule(&mut initial, project, FlagState::Disable).await;

    let mut competing = pool.begin().await.unwrap();
    let competing_pid = backend_pid(&mut competing).await;
    let replacement = tokio::spawn({
        let (package, first, second) = (package.clone(), first.clone(), second.clone());
        async move {
            let locked = check_rules::lock_package(&mut competing, project, &package)
                .await
                .unwrap();
            assert_eq!(locked.rules(), first);
            locked.replace(&second).await.unwrap();
            set_project_rule(&mut competing, project, FlagState::Enable).await;
            let own = check_rules::snapshot(&mut competing, project, slice::from_ref(&package))
                .await
                .unwrap();
            assert_eq!(own.project, second);
            assert_eq!(own.packages[&package], second);
            competing.rollback().await.unwrap();
        }
    });

    timeout(Duration::from_secs(5), async {
        while !sqlx::query_scalar::<_, bool>("SELECT $1 = ANY(pg_blocking_pids($2))")
            .bind(initial_pid)
            .bind(competing_pid)
            .fetch_one(pool)
            .await
            .unwrap()
        {}
    })
    .await
    .expect("the second writer must wait on the first writer even with no committed rules");

    let before = check_rules::snapshot(&mut reader, project, slice::from_ref(&package))
        .await
        .unwrap();
    assert!(before.project.is_empty());
    assert!(before.packages.is_empty());
    initial.commit().await.unwrap();
    replacement.await.unwrap();
    let after = check_rules::snapshot(&mut reader, project, slice::from_ref(&package))
        .await
        .unwrap();
    assert_eq!(after.project, first);
    assert_eq!(after.packages[&package], first);
    reader.commit().await.unwrap();
    db.close().await;
}

#[tokio::test]
async fn invalid_replacements_leave_the_caller_transaction_and_existing_rules_intact() {
    let db = setup().await;
    let pool = db.db().pool();
    let (project, _) = composition(pool, "Composition", "machine").await;
    composition(pool, "OtherComposition", "other").await;
    let layer = create_project(pool, "Layer", Some("layer")).await;
    let ordinary = create_project(pool, "Ordinary", None).await;
    let package = "demo".parse().unwrap();
    let mut tx = pool.begin().await.unwrap();
    let original = [
        rule(FlagState::Enable, Some("machine"), Some("x86_64")),
        rule(FlagState::Disable, None, None),
        rule(FlagState::Enable, None, Some("aarch64")),
        rule(FlagState::Disable, Some("machine"), None),
    ];
    replace(&mut tx, project, &package, &original)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    for owner in [layer, ordinary] {
        assert!(matches!(
            check_rules::lock_package(&mut tx, owner, &package).await,
            Err(CheckRulesError::NotComposition),
        ));
        assert!(matches!(
            check_rules::snapshot(&mut tx, owner, slice::from_ref(&package)).await,
            Err(CheckRulesError::NotComposition),
        ));
    }
    let first = rule(FlagState::Enable, None, None);
    for state in [FlagState::Enable, FlagState::Disable] {
        let duplicate = [first.clone(), rule(state, None, None)];
        assert!(matches!(
            replace(&mut tx, project, &package, &duplicate).await,
            Err(CheckRulesError::Metadata(MetaError::DuplicateFlag)),
        ));
    }
    let bad_repo = [first.clone(), rule(FlagState::Enable, Some("other"), None)];
    assert!(matches!(
        replace(&mut tx, project, &package, &bad_repo).await,
        Err(CheckRulesError::Metadata(MetaError::UnknownRepository(repo))) if repo.as_str() == "other"
    ));
    let bad_arch = [
        first.clone(),
        rule(FlagState::Enable, None, Some("unknown-arch")),
    ];
    assert!(matches!(
        replace(&mut tx, project, &package, &bad_arch).await,
        Err(CheckRulesError::Metadata(MetaError::UnknownArch(arch))) if arch.as_str() == "unknown-arch"
    ));
    let other_flag = FlagSpec {
        kind: FlagKind::Build,
        ..first
    };
    assert!(matches!(
        replace(&mut tx, project, &package, &[other_flag]).await,
        Err(CheckRulesError::InvalidKind),
    ));
    // The caller catches all the failures above and still commits unrelated work.
    set_project_rule(&mut tx, project, FlagState::Enable).await;
    tx.commit().await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    let snapshot = check_rules::snapshot(&mut tx, project, slice::from_ref(&package))
        .await
        .unwrap();
    assert_eq!(snapshot.project, [rule(FlagState::Enable, None, None)]);
    assert_eq!(snapshot.packages[&package], original);
    tx.commit().await.unwrap();
    db.close().await;
}

#[tokio::test]
async fn explicit_rules_are_isolated_and_unmatched_rules_can_be_retained_or_deleted() {
    let db = setup().await;
    let pool = db.db().pool();
    let (left, left_repo) = composition(pool, "Left", "machine").await;
    let (right, _) = composition(pool, "Right", "machine").await;
    let package = "demo".parse().unwrap();
    let missing: PackageName = "missing".parse().unwrap();
    let left_rules = [
        rule(FlagState::Enable, Some("machine"), None),
        rule(FlagState::Disable, None, Some("aarch64")),
    ];
    let right_rules = [rule(FlagState::Enable, None, None)];
    let mut tx = pool.begin().await.unwrap();
    replace(&mut tx, left, &package, &left_rules).await.unwrap();
    replace(&mut tx, right, &package, &right_rules)
        .await
        .unwrap();
    assert!(matches!(
        replace(&mut tx, left, &missing, &right_rules).await,
        Err(CheckRulesError::UnmatchedPackage(name)) if name == missing
    ));
    tx.commit().await.unwrap();

    // A different provider in one flavor makes the mapping ambiguous. The
    // previous plan remains retained but is no longer the current plan.
    install_plan(
        pool,
        left_repo,
        2,
        &[
            ("demo", "recipes/demo.bb"),
            ("demo:native", "recipes/different.bb"),
        ],
    )
    .await;
    let mut tx = pool.begin().await.unwrap();
    let ambiguous = check_rules::snapshot(&mut tx, left, slice::from_ref(&package))
        .await
        .unwrap();
    assert!(ambiguous.packages.is_empty());
    assert_eq!(ambiguous.unmatched[&package], left_rules);
    assert!(matches!(
        replace(&mut tx, left, &package, &right_rules).await,
        Err(CheckRulesError::UnmatchedPackage(name)) if name == package
    ));
    tx.rollback().await.unwrap();

    // Once all variants leave the closure, list the override even if it
    // wasn't requested by the caller, and permit deletion without additions.
    install_plan(pool, left_repo, 3, &[]).await;
    let mut tx = pool.begin().await.unwrap();
    let unrequested = check_rules::snapshot(&mut tx, left, &[]).await.unwrap();
    assert!(unrequested.unmatched.is_empty());
    let unmatched = check_rules::snapshot_with_unmatched(&mut tx, left, &[])
        .await
        .unwrap();
    assert_eq!(unmatched.unmatched[&package], left_rules);
    let locked = check_rules::lock_package(&mut tx, left, &package)
        .await
        .unwrap();
    assert_eq!(locked.rules(), left_rules);
    locked.replace(&left_rules[1..]).await.unwrap();
    let retained = check_rules::snapshot_with_unmatched(&mut tx, left, &[])
        .await
        .unwrap();
    assert_eq!(retained.unmatched[&package], left_rules[1..]);
    replace(&mut tx, left, &package, &[]).await.unwrap();
    let cleared = check_rules::snapshot_with_unmatched(&mut tx, left, &[])
        .await
        .unwrap();
    assert!(cleared.unmatched.is_empty());
    let isolated = check_rules::snapshot(&mut tx, right, slice::from_ref(&package))
        .await
        .unwrap();
    assert_eq!(isolated.packages[&package], right_rules);
    assert!(isolated.unmatched.is_empty());
    let unrequested = check_rules::snapshot(&mut tx, right, &[]).await.unwrap();
    assert!(unrequested.packages.is_empty());
    assert!(unrequested.unmatched.is_empty());
    tx.commit().await.unwrap();

    // The role has a restrictive FK. Remove it first so we can exercise the
    // separate cascade from the project row with explicit rules still present.
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("DELETE FROM yocto_projects WHERE project_id = $1")
        .bind(right)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("DELETE FROM projects WHERE id = $1")
        .bind(right)
        .execute(&mut *tx)
        .await
        .unwrap();
    let rules: i64 =
        sqlx::query_scalar("SELECT count(*) FROM yocto_package_check_rules WHERE project_id = $1")
            .bind(right)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(rules, 0);
    tx.commit().await.unwrap();
    db.close().await;
}

async fn replace(
    tx: &mut PgTransaction<'_>,
    project: i64,
    package: &PackageName,
    rules: &[FlagSpec],
) -> Result<(), CheckRulesError> {
    check_rules::lock_package(tx, project, package)
        .await?
        .replace(rules)
        .await
}

fn rule(state: FlagState, repository: Option<&str>, arch: Option<&str>) -> FlagSpec {
    FlagSpec {
        kind: FlagKind::Check,
        state,
        repository: repository.map(|name| name.parse().expect("repository name syntax")),
        arch: arch.map(|name| name.parse().expect("architecture name syntax")),
    }
}

async fn backend_pid(tx: &mut PgTransaction<'_>) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **tx)
        .await
        .expect("read fixture transaction backend PID")
}

async fn set_project_rule(tx: &mut PgTransaction<'_>, project: i64, state: FlagState) {
    sqlx::query(
        "INSERT INTO flags (project_id, kind, state, position) VALUES ($1, 'check', $2, 0)
         ON CONFLICT ON CONSTRAINT flags_scope_key DO UPDATE SET state = excluded.state",
    )
    .bind(project)
    .bind(state.as_str())
    .execute(&mut **tx)
    .await
    .expect("set the project check rule");
}

async fn setup() -> TestDb {
    let db = TestDb::start().await;
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url) VALUES
         ('src', 'source', 'https://src.invalid', 'https://src.invalid'),
         ('repo', 'repo', 'https://repo.invalid', 'https://repo.invalid')",
    )
    .execute(db.db().pool())
    .await
    .expect("seed fixture shards");
    db
}

async fn create_project(pool: &PgPool, name: &str, role: Option<&str>) -> i64 {
    let project = sqlx::query_scalar(
        "INSERT INTO projects (name, src_shard_id, repo_shard_id)
         VALUES ($1, (SELECT id FROM storage_shards WHERE kind = 'src'),
                 (SELECT id FROM storage_shards WHERE kind = 'repo')) RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("create fixture project");
    if let Some(role) = role {
        sqlx::query("INSERT INTO yocto_projects (project_id, role) VALUES ($1, $2)")
            .bind(project)
            .bind(role)
            .execute(pool)
            .await
            .expect("assign fixture project role");
    }
    project
}

async fn composition(pool: &PgPool, name: &str, repository: &str) -> (i64, i64) {
    let project = create_project(pool, name, Some("composition")).await;
    let repo = sqlx::query_scalar(
        "INSERT INTO repositories (project_id, name) VALUES ($1, $2) RETURNING id",
    )
    .bind(project)
    .bind(repository)
    .fetch_one(pool)
    .await
    .expect("create composition repository");
    sqlx::query(
        "INSERT INTO repository_architectures (repository_id, arch, position)
         VALUES ($1, 'x86_64', 0), ($1, 'aarch64', 1)",
    )
    .bind(repo)
    .execute(pool)
    .await
    .expect("configure composition repository architectures");
    install_plan(
        pool,
        repo,
        1,
        &[
            ("demo:native", "recipes/demo.bb"),
            ("demo:lib32", "recipes/demo.bb"),
        ],
    )
    .await;
    (project, repo)
}

async fn install_plan(pool: &PgPool, repo: i64, generation: i64, units: &[(&str, &str)]) {
    let mut tx = pool.begin().await.expect("begin plan installation");
    sqlx::query(
        "INSERT INTO yocto_targets (repository_id, arch, requested_generation)
         VALUES ($1, 'x86_64', $2)
         ON CONFLICT (repository_id, arch)
         DO UPDATE SET requested_generation = excluded.requested_generation",
    )
    .bind(repo)
    .bind(generation)
    .execute(&mut *tx)
    .await
    .expect("set the target plan generation");
    let plan: i64 = sqlx::query_scalar(
        "WITH context AS (
             INSERT INTO yocto_contexts (repository_id, arch, digest, inputs)
             VALUES ($1, 'x86_64', lpad($2::bigint::text, 64, '0'), '{}')
             RETURNING id, repository_id, arch
         ), task AS (
             INSERT INTO yocto_tasks
                 (kind, context_id, repository_id, arch, state, max_attempts, attempt, generation, settled_at)
             SELECT 'plan', id, repository_id, arch, 'succeeded', 1, 1, $2, 0 FROM context
             RETURNING context_id, repository_id, arch, id, generation
         )
         INSERT INTO yocto_plans
             (context_id, repository_id, arch, epoch, generation, settled_at, task_id, blob_sha256)
         SELECT context_id, repository_id, arch, 1, generation, 0, id, repeat('a', 64) FROM task
         RETURNING id",
    )
    .bind(repo)
    .bind(generation)
    .fetch_one(&mut *tx)
    .await
    .expect("insert the fixture plan and its source context");
    for (unit, recipe) in units {
        sqlx::query(
            "INSERT INTO yocto_plan_units (plan_id, unit, pn, layer, recipe_path, appends, signature)
             VALUES ($1, $2, 'provider', 'Layer', $3, '[]', repeat('b', 64))",
        )
        .bind(plan)
        .bind(unit)
        .bind(recipe)
        .execute(&mut *tx)
        .await
        .expect("insert a planned unit");
    }
    sqlx::query("UPDATE yocto_targets SET current_plan_id = $2 WHERE repository_id = $1 AND arch = 'x86_64'")
        .bind(repo)
        .bind(plan)
        .execute(&mut *tx)
        .await
        .expect("publish the current plan");
    tx.commit().await.expect("commit the current plan");
}
