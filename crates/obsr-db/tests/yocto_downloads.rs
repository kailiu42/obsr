#![cfg(feature = "testing")]

use obsr_db::{
    testing::TestDb,
    yocto::{
        downloads::{self, DownloadError, VerifiedDownload},
        tasks::TaskLease,
    },
};
use obsr_model::egress::EgressOrigin;

#[tokio::test]
async fn audit_and_fetch_completion_share_the_lease_and_domain_fence() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let (task_id, domain): (i64, i64) = sqlx::query_as(
        "WITH domain AS (
             INSERT INTO yocto_domains (name) VALUES ('downloads') RETURNING id
         ), source AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.test', 'https://src.test') RETURNING id
         ), results AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('repo', 'results', 'https://repo.test', 'https://repo.test') RETURNING id
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Download', source.id, results.id FROM source, results RETURNING id
         ), composition AS (
             INSERT INTO yocto_projects (project_id, role, domain_id)
             SELECT project.id, 'composition', domain.id FROM project, domain
         ), repository AS (
             INSERT INTO repositories (project_id, name)
             SELECT id, 'standard' FROM project RETURNING id
         ), target AS (
             INSERT INTO yocto_targets (repository_id, arch)
             SELECT id, 'x86_64' FROM repository RETURNING repository_id, arch
         ), context AS (
             INSERT INTO yocto_contexts (repository_id, arch, digest, inputs)
             SELECT repository_id, arch, repeat('a', 64), '{}' FROM target
             RETURNING id, repository_id, arch
         )
         INSERT INTO yocto_tasks (kind, context_id, repository_id, arch, state, max_attempts,
                                  attempt, lease_id, lease_expires_at)
         SELECT 'fetch', id, repository_id, arch, 'running', 3, 2, 91, now() + interval '10 minutes'
         FROM context RETURNING id, (SELECT id FROM domain)",
    )
    .fetch_one(pool)
    .await
    .expect("leased task");
    let lease = TaskLease {
        task_id,
        attempt: 2,
        lease_id: 91,
    };
    let filename = "uninative/v1/x86_64.tar.xz".parse().expect("relative path");
    let digest = "a".repeat(64).parse().expect("digest");
    let origin = EgressOrigin::new("cdn.example.test".to_owned(), 443).expect("HTTPS origin");
    let download = VerifiedDownload {
        filename: &filename,
        sha256: &digest,
        size: 1024,
        origin: &origin,
        private: true,
    };

    let mut tx = pool.begin().await.expect("begin audit");
    assert!(matches!(
        downloads::complete_fetch(
            &mut tx,
            TaskLease {
                attempt: 1,
                ..lease
            },
            domain,
            &[download]
        )
        .await,
        Err(DownloadError::Task(_)),
    ));
    assert!(matches!(
        downloads::complete_fetch(&mut tx, lease, domain + 1, &[download]).await,
        Err(DownloadError::Scope),
    ));
    assert!(matches!(
        downloads::complete_fetch(&mut tx, lease, domain, &[download, download]).await,
        Err(DownloadError::Database(_)),
    ));
    tx.commit().await.expect("rejected batches leave no audit");
    let before: (String, i64) = sqlx::query_as(
        "SELECT state, (SELECT count(*) FROM yocto_downloads WHERE task_id = t.id)
         FROM yocto_tasks t WHERE id = $1",
    )
    .bind(task_id)
    .fetch_one(pool)
    .await
    .expect("read unchanged task");
    assert_eq!(before, ("running".to_owned(), 0));

    let mut tx = pool.begin().await.expect("begin valid audit");
    downloads::complete_fetch(&mut tx, lease, domain, &[download])
        .await
        .expect("complete current fetch");
    tx.commit().await.expect("commit fetch");
    let audit: (String, String, i32, bool, i64) = sqlx::query_as(
        "SELECT t.state, d.source_host, d.source_port, d.private, d.size
         FROM yocto_tasks t JOIN yocto_downloads d ON d.task_id = t.id
         WHERE t.id = $1 AND d.domain_id = $2",
    )
    .bind(task_id)
    .bind(domain)
    .fetch_one(pool)
    .await
    .expect("audit committed with the task");
    assert_eq!(
        audit,
        (
            "succeeded".into(),
            "cdn.example.test".into(),
            443,
            true,
            1024
        )
    );
    db.close().await;
}
