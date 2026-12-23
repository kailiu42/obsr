#![cfg(feature = "testing")]

use std::error::Error;
use std::time::Duration;

use obsr_db::source::scm::issues::{
    ScmSyncIssue, ScmSyncIssueCode, ScmSyncIssueError, list_sync_issues, replace_sync_issues,
};
use obsr_db::source::scm::queue::{PgScmQueue, ScmError};
use obsr_db::source::scm::{remove_source, set_source};
use obsr_db::testing::TestDb;

#[tokio::test]
async fn scm_sync_issues_follow_the_claim_and_registration() -> Result<(), Box<dyn Error>> {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let project: i64 = sqlx::query_scalar(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.test', 'https://src.test'),
                    ('repo', 'results', 'https://repo.test', 'https://repo.test')
             RETURNING id, kind
         )
         INSERT INTO projects (name, src_shard_id, repo_shard_id)
         SELECT 'Test', s.id, r.id FROM shards s, shards r WHERE s.kind = 'src' AND r.kind = 'repo'
         RETURNING id",
    )
    .fetch_one(pool)
    .await?;
    let url = "https://git.test/sources#main".parse()?;
    let mut tx = pool.begin().await?;
    let source = set_source(&mut tx, project, None, &url).await?;
    tx.commit().await?;

    let queue = PgScmQueue::new(db.db());
    let mut conn = pool.acquire().await?;
    let lease = Duration::from_secs(60);
    let claim = queue.claim(1, lease, "runner").await?.remove(0);
    let bad_name = ScmSyncIssue::new("a/b", ScmSyncIssueCode::InvalidName)?;
    let invalid_link = ScmSyncIssue::new("z", ScmSyncIssueCode::InvalidLink)?;
    let invalid_meta = ScmSyncIssue::new("z", ScmSyncIssueCode::InvalidMeta)?;
    let expected = [bad_name.clone(), invalid_link.clone(), invalid_meta.clone()];

    let mut tx = pool.begin().await?;
    replace_sync_issues(
        &mut tx,
        &claim,
        &[
            invalid_meta,
            invalid_link,
            bad_name.clone(),
            bad_name.clone(),
        ],
    )
    .await?;
    assert!(list_sync_issues(&mut conn, source).await?.is_empty());
    tx.commit().await?;
    assert_eq!(list_sync_issues(&mut conn, source).await?, expected);
    let detail: String =
        sqlx::query_scalar("SELECT detail FROM scm_sync_issues WHERE source_id = $1 AND code = $2")
            .bind(source)
            .bind(bad_name.code().as_str())
            .fetch_one(&mut *conn)
            .await?;
    assert_eq!(detail, "invalid package name");
    assert!(!detail.contains(bad_name.package_name()));

    let mut tx = pool.begin().await?;
    let only_bad_name = std::slice::from_ref(&bad_name);
    replace_sync_issues(&mut tx, &claim, only_bad_name).await?;
    assert_eq!(list_sync_issues(&mut tx, source).await?, only_bad_name);
    tx.rollback().await?;
    assert_eq!(list_sync_issues(&mut conn, source).await?, expected);

    let mut tx = pool.begin().await?;
    replace_sync_issues(&mut tx, &claim, &[]).await?;
    tx.commit().await?;
    assert!(list_sync_issues(&mut conn, source).await?.is_empty());

    let mut tx = pool.begin().await?;
    replace_sync_issues(&mut tx, &claim, only_bad_name).await?;
    tx.commit().await?;
    let mut tx = pool.begin().await?;
    assert_eq!(set_source(&mut tx, project, None, &url).await?, source);
    tx.commit().await?;
    assert_eq!(list_sync_issues(&mut conn, source).await?, only_bad_name);

    let mut tx = pool.begin().await?;
    let new_url = "https://git.test/sources#next".parse()?;
    assert_eq!(set_source(&mut tx, project, None, &new_url).await?, source);
    tx.commit().await?;
    assert!(list_sync_issues(&mut conn, source).await?.is_empty());

    let next = queue.claim(1, lease, "runner").await?.remove(0);
    let mut tx = pool.begin().await?;
    replace_sync_issues(&mut tx, &next, only_bad_name).await?;
    tx.commit().await?;
    let mut tx = pool.begin().await?;
    assert!(matches!(
        replace_sync_issues(&mut tx, &claim, &[]).await,
        Err(ScmSyncIssueError::Claim(ScmError::LeaseLost(_)))
    ));
    tx.rollback().await?;
    assert_eq!(list_sync_issues(&mut conn, source).await?, only_bad_name);

    for (name, code, detail, constraint) in [
        (
            "",
            "invalid_name",
            "detail",
            "scm_sync_issues_package_name_check",
        ),
        (
            "\u{85}",
            "invalid_name",
            "detail",
            "scm_sync_issues_package_name_check",
        ),
        (
            &"é".repeat(128),
            "invalid_name",
            "detail",
            "scm_sync_issues_package_name_check",
        ),
        ("a", "unknown", "detail", "scm_sync_issues_code_check"),
        (
            "a",
            "invalid_name",
            &"x".repeat(257),
            "scm_sync_issues_detail_check",
        ),
    ] {
        let error = sqlx::query(
            "INSERT INTO scm_sync_issues (source_id, package_name, code, detail) VALUES ($1, $2, $3, $4)",
        )
        .bind(source)
        .bind(name)
        .bind(code)
        .bind(detail)
        .execute(&mut *conn)
        .await
        .expect_err("database should reject invalid diagnostics");
        assert_eq!(
            error.as_database_error().and_then(|db| db.constraint()),
            Some(constraint)
        );
    }

    let mut tx = pool.begin().await?;
    assert!(remove_source(&mut tx, project, None).await?);
    tx.commit().await?;
    assert!(list_sync_issues(&mut conn, source).await?.is_empty());
    drop(conn);
    db.close().await;
    Ok(())
}

#[test]
fn diagnostic_name_limits_are_byte_based_and_reject_controls() {
    let code = ScmSyncIssueCode::InvalidName;
    let max_bytes = format!("{}a", "é".repeat(127));
    assert!(ScmSyncIssue::new(max_bytes, code).is_ok());
    for invalid in ["", "a\nb", "\u{85}", "\0", &"é".repeat(128)] {
        assert!(matches!(
            ScmSyncIssue::new(invalid, code),
            Err(ScmSyncIssueError::InvalidName)
        ));
    }
}
