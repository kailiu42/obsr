#![cfg(feature = "testing")]

use std::collections::BTreeMap;

use obsr_db::{
    testing::TestDb,
    yocto::{
        downloads::{
            self, DownloadError, MAX_FAILURE_MESSAGE_BYTES, MAX_FAILURE_PN_BYTES,
            MAX_FETCH_FAILURES, VerifiedDownload,
        },
        tasks::TaskLease,
    },
};
use obsr_model::egress::EgressOrigin;
use serde_json::{Value, json};
use sqlx::PgPool;
use time::OffsetDateTime;

async fn leased_fetch(pool: &PgPool) -> (TaskLease, i64, OffsetDateTime) {
    let (task_id, domain, expires_at) = sqlx::query_as(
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
         FROM context RETURNING id, (SELECT id FROM domain), lease_expires_at",
    )
    .fetch_one(pool)
    .await
    .expect("leased task");
    (
        TaskLease {
            task_id,
            attempt: 2,
            lease_id: 91,
        },
        domain,
        expires_at,
    )
}

#[tokio::test]
async fn audit_and_fetch_completion_share_the_lease_and_domain_fence() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let (lease, domain, _) = leased_fetch(pool).await;
    let task_id = lease.task_id;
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
    let failures = BTreeMap::new();

    let mut tx = pool.begin().await.expect("begin audit");
    assert!(matches!(
        downloads::complete_fetch(
            &mut tx,
            TaskLease {
                attempt: 1,
                ..lease
            },
            domain,
            &[download],
            &failures,
        )
        .await,
        Err(DownloadError::Task(_)),
    ));
    assert!(matches!(
        downloads::complete_fetch(&mut tx, lease, domain + 1, &[download], &failures).await,
        Err(DownloadError::Scope),
    ));
    assert!(matches!(
        downloads::complete_fetch(&mut tx, lease, domain, &[download, download], &failures).await,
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
    downloads::complete_fetch(&mut tx, lease, domain, &[download], &failures)
        .await
        .expect("complete current fetch");
    tx.commit().await.expect("commit fetch");
    let audit: (String, Value, String, i32, bool, i64) = sqlx::query_as(
        "SELECT t.state, t.output, d.source_host, d.source_port, d.private, d.size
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
            json!({ "downloads": 1 }),
            "cdn.example.test".into(),
            443,
            true,
            1024
        )
    );
    db.close().await;
}

#[tokio::test]
async fn invalid_failures_leave_the_lease_usable_for_a_partial_fetch() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let (lease, domain, expires_at) = leased_fetch(pool).await;
    let filename = "verified.tar.xz".parse().expect("relative path");
    let digest = "a".repeat(64).parse().expect("digest");
    let origin = EgressOrigin::new("cdn.example.test".to_owned(), 443).expect("HTTPS origin");
    let download = VerifiedDownload {
        filename: &filename,
        sha256: &digest,
        size: 1024,
        origin: &origin,
        private: false,
    };

    let invalid = [
        (
            "too many failures",
            (0..=MAX_FETCH_FAILURES)
                .map(|i| (format!("recipe-{i}"), "not found".into()))
                .collect(),
        ),
        (
            "empty recipe name",
            BTreeMap::from([(String::new(), "not found".into())]),
        ),
        (
            "recipe name one byte over limit",
            BTreeMap::from([(
                format!("é{}", "p".repeat(MAX_FAILURE_PN_BYTES - 1)),
                "not found".into(),
            )]),
        ),
        (
            "message one byte over limit",
            BTreeMap::from([(
                "recipe".into(),
                format!("{}!", "é".repeat(MAX_FAILURE_MESSAGE_BYTES / 2)),
            )]),
        ),
        (
            "NUL in recipe name",
            BTreeMap::from([("recipe\0".into(), "not found".into())]),
        ),
        (
            "NUL in message",
            BTreeMap::from([("recipe".into(), "not\0found".into())]),
        ),
    ];
    let mut tx = pool.begin().await.expect("begin invalid completions");
    for (case, failures) in &invalid {
        assert!(
            matches!(
                downloads::complete_fetch(&mut tx, lease, domain, &[download], failures).await,
                Err(DownloadError::InvalidFailure)
            ),
            "{case}"
        );
    }
    tx.commit().await.expect("commit after invalid completions");

    let unchanged: (
        String,
        i32,
        Option<i64>,
        Option<OffsetDateTime>,
        Option<Value>,
        i64,
    ) = sqlx::query_as(
        "SELECT state, attempt, lease_id, lease_expires_at, output,
                    (SELECT count(*) FROM yocto_downloads WHERE task_id = t.id)
             FROM yocto_tasks t WHERE id = $1",
    )
    .bind(lease.task_id)
    .fetch_one(pool)
    .await
    .expect("read task after invalid completions");
    assert_eq!(
        unchanged,
        (
            "running".into(),
            lease.attempt,
            Some(lease.lease_id),
            Some(expires_at),
            None,
            0,
        )
    );

    let failures = BTreeMap::from([
        (
            format!("é{}", "p".repeat(MAX_FAILURE_PN_BYTES - 2)),
            "é".repeat(MAX_FAILURE_MESSAGE_BYTES / 2),
        ),
        ("another-recipe".into(), "not found".into()),
    ]);
    let mut tx = pool.begin().await.expect("begin partial completion");
    downloads::complete_fetch(&mut tx, lease, domain, &[download], &failures)
        .await
        .expect("complete with the same lease");
    tx.commit().await.expect("commit partial completion");

    let completed: (String, Value, i64) = sqlx::query_as(
        "SELECT state, output, (SELECT count(*) FROM yocto_downloads WHERE task_id = t.id)
         FROM yocto_tasks t WHERE id = $1",
    )
    .bind(lease.task_id)
    .fetch_one(pool)
    .await
    .expect("read task and audit after partial completion");
    assert_eq!(
        completed,
        (
            "succeeded".into(),
            json!({ "downloads": 1, "failures": failures }),
            1,
        )
    );
    db.close().await;
}
