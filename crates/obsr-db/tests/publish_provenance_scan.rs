#![cfg(feature = "testing")]

use obsr_db::publish::{
    PgPublishedRepos, PublishInputs, PublishedRepoRepository, SnapshotPublication,
};
use obsr_db::search::projection::{PgSearchProjection, PublishedVersion};
use obsr_db::testing::TestDb;
use obsr_model::types::Sha256;
use sqlx::PgPool;

struct Repository {
    id: i64,
    project_id: i64,
    shard_id: i64,
}

async fn repository(pool: &PgPool, project: &str, shard: &str) -> Repository {
    let (id, project_id, shard_id) = sqlx::query_as(
        "WITH project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT $1, s.id, r.id FROM storage_shards s, storage_shards r
             WHERE s.kind = 'src' AND s.name = 'sources' AND r.kind = 'repo' AND r.name = $2
             RETURNING id, repo_shard_id
         ), repository AS (
             INSERT INTO repositories (project_id, name) SELECT id, 'standard' FROM project
             RETURNING id, project_id
         )
         SELECT repository.id, repository.project_id, project.repo_shard_id FROM repository, project",
    )
    .bind(project)
    .bind(shard)
    .fetch_one(pool)
    .await
    .expect("create a project and repository without configured architectures");
    Repository {
        id,
        project_id,
        shard_id,
    }
}

#[tokio::test]
async fn pages_live_served_snapshots_and_rejects_a_switched_capture() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url)
         VALUES ('src', 'sources', 'http://src.test', 'https://src.test'),
                ('repo', 'first', 'http://first.test', 'https://first.test'),
                ('repo', 'second', 'http://second.test', 'https://second.test')",
    )
    .execute(pool)
    .await
    .expect("register source and repository shards");
    let failed = repository(pool, "Failed", "first").await;
    let unserved = repository(pool, "Unserved", "first").await;
    let archived = repository(pool, "Archived", "first").await;
    let zero_arch = repository(pool, "ZeroArch", "second").await;

    let mut tx = pool.begin().await.expect("begin publication setup");
    let inputs = PublishInputs::from([("x86_64".parse().expect("valid architecture"), 7)]);
    let policy: Sha256 = "a".repeat(64).parse().expect("valid policy digest");
    let empty_inputs = PublishInputs::new();
    let publish = PgPublishedRepos;
    let generation = publish
        .begin(&mut tx, failed.id)
        .await
        .expect("start publishing first snapshot");
    publish
        .switch_snapshot_with_policy(
            &mut tx,
            failed.id,
            generation,
            SnapshotPublication {
                snapshot: "retained",
                inputs: &inputs,
                served_empty: false,
            },
            &policy,
        )
        .await
        .expect("serve first snapshot with its original inputs and digest");
    let generation = publish
        .begin(&mut tx, failed.id)
        .await
        .expect("start publishing a replacement");
    let failed_generation = publish
        .mark_failed(&mut tx, failed.id, generation, "replacement failed")
        .await
        .expect("fail without clearing the served snapshot");

    publish
        .begin(&mut tx, unserved.id)
        .await
        .expect("create a publication row without a pointer");
    for (repo, snapshot) in [(&archived, "archived"), (&zero_arch, "empty")] {
        let generation = publish
            .begin(&mut tx, repo.id)
            .await
            .expect("start an empty publication");
        publish
            .switch_snapshot(&mut tx, repo.id, generation, snapshot, &empty_inputs, true)
            .await
            .expect("serve an empty snapshot");
    }
    sqlx::query("UPDATE projects SET deleted_at = now() WHERE id = $1")
        .bind(archived.project_id)
        .execute(&mut *tx)
        .await
        .expect("archive a project while its publication row still has a pointer");
    let publishing_generation = publish
        .begin(&mut tx, zero_arch.id)
        .await
        .expect("start another publication while the empty snapshot stays served");
    tx.commit().await.expect("commit publication setup");

    let mut conn = pool.acquire().await.expect("acquire scan connection");
    let page = publish
        .serving_snapshots(&mut conn, 0, 1)
        .await
        .expect("read first snapshot page");
    let [retained] = page.as_slice() else {
        panic!("expected a single snapshot on the first page, got {page:?}");
    };
    assert_eq!(
        retained.version(),
        PublishedVersion {
            repository_id: failed.id,
            generation: failed_generation,
            snapshot: "retained",
        },
        "failure must retain the snapshot but advance the captured row generation"
    );
    assert_eq!(retained.repo_shard_id, failed.shard_id);
    assert_eq!(retained.inputs, inputs);
    assert!(!retained.served_empty);
    assert_eq!(retained.policy_digest.as_ref(), Some(&policy));

    let next = publish
        .serving_snapshots(&mut conn, retained.repository_id, 1)
        .await
        .expect("read next snapshot page");
    let [empty] = next.as_slice() else {
        panic!(
            "expected a single snapshot after skipping unserved and archived rows, got {next:?}"
        );
    };
    assert_eq!(
        empty.version(),
        PublishedVersion {
            repository_id: zero_arch.id,
            generation: publishing_generation,
            snapshot: "empty",
        },
        "an in-progress publication must not hide the empty zero-architecture snapshot"
    );
    assert_eq!(empty.repo_shard_id, zero_arch.shard_id);
    assert!(empty.inputs.is_empty());
    assert!(empty.served_empty);
    assert_eq!(empty.policy_digest, None);
    assert!(
        publish
            .serving_snapshots(&mut conn, empty.repository_id, 1)
            .await
            .expect("read past the last snapshot")
            .is_empty()
    );

    assert!(
        PgSearchProjection
            .published_target(&mut conn, retained.version())
            .await
            .expect("recheck the failed repository before switching its pointer")
            .is_some()
    );
    let mut tx = pool.begin().await.expect("begin replacement transaction");
    let generation = publish
        .begin(&mut tx, failed.id)
        .await
        .expect("retry publishing the replacement");
    publish
        .switch_snapshot(
            &mut tx,
            failed.id,
            generation,
            "replacement",
            &empty_inputs,
            true,
        )
        .await
        .expect("switch the repository to its replacement snapshot");
    tx.commit().await.expect("commit replacement pointer");

    assert!(
        PgSearchProjection
            .published_target(&mut conn, retained.version())
            .await
            .expect("recheck the scanned version after a committed switch")
            .is_none()
    );
    let refreshed = publish
        .serving_snapshots(&mut conn, 0, 1)
        .await
        .expect("rescan the switched repository");
    assert_eq!(refreshed[0].snapshot, "replacement");
    assert!(
        PgSearchProjection
            .published_target(&mut conn, refreshed[0].version())
            .await
            .expect("recheck the replacement version")
            .is_some()
    );
}
