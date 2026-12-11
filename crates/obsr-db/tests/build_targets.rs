#![cfg(feature = "testing")]

use obsr_db::build::{Target, describe_target, resolve_target};
use obsr_db::testing::TestDb;
use obsr_model::types::Prpa;
use sqlx::PgPool;

#[tokio::test]
async fn describes_only_currently_configured_targets() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let project_id = seed_project(pool).await;
    let prpa: Prpa = "Build/standard/x86_64".parse().expect("valid target names");
    let mut conn = pool
        .acquire()
        .await
        .expect("acquire target lookup connection");
    let target = resolve_target(&mut conn, &prpa)
        .await
        .expect("resolve target by name")
        .expect("configured target");
    let info = describe_target(&mut conn, &target)
        .await
        .expect("look up target")
        .expect("configured target description");
    assert_eq!(info.prpa, prpa);
    assert!(info.project_id > 0);
    assert_eq!(info.project_id, project_id);

    let missing = Target {
        repository_id: i64::MAX,
        arch: target.arch.clone(),
    };
    assert!(
        describe_target(&mut conn, &missing)
            .await
            .expect("look up missing repository")
            .is_none()
    );
    drop(conn);

    let mut tx = pool
        .begin()
        .await
        .expect("begin target architecture removal");
    sqlx::query("DELETE FROM repository_architectures WHERE repository_id = $1 AND arch = $2")
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .execute(&mut *tx)
        .await
        .expect("remove target architecture while retaining the other configured architecture");
    assert!(
        describe_target(&mut tx, &target)
            .await
            .expect("look up target after architecture removal")
            .is_none()
    );
    tx.rollback().await.expect("restore target architecture");

    let mut conn = pool
        .acquire()
        .await
        .expect("acquire project archive connection");
    sqlx::query("UPDATE projects SET deleted_at = now() WHERE id = $1")
        .bind(project_id)
        .execute(&mut *conn)
        .await
        .expect("archive project without removing repository configuration");
    assert!(
        describe_target(&mut conn, &target)
            .await
            .expect("look up target after project deletion")
            .is_none()
    );
    drop(conn);
    db.close().await;
}

async fn seed_project(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "WITH s AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'main', 'https://src.example', 'https://src.example'),
                    ('repo', 'main', 'https://repo.example', 'https://repo.example')
             RETURNING id, kind
         ), p AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Build', src.id, repo.id FROM s src CROSS JOIN s repo
             WHERE src.kind = 'src' AND repo.kind = 'repo'
             RETURNING id
         ), r AS (
             INSERT INTO repositories (project_id, name)
             SELECT p.id, names.name FROM p CROSS JOIN (VALUES ('other'), ('standard')) names(name)
             ORDER BY names.name
             RETURNING id, name
         ), a AS (
             INSERT INTO repository_architectures (repository_id, arch, position)
             SELECT r.id, arches.arch, arches.position
             FROM r CROSS JOIN (VALUES ('x86_64', 0), ('aarch64', 1)) arches(arch, position)
             WHERE r.name = 'standard'
         ) SELECT id FROM p",
    )
    .fetch_one(pool)
    .await
    .expect("seed project and target architectures")
}
