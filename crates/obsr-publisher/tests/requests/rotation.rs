use std::fs;
use std::time::Duration;

use anyhow::{Context, Result};
use obsr_db::build::binaries::{BinaryRepository as _, PgBinaries};
use obsr_db::publish::PublishState;
use obsr_db::tasks::{NewTask, PgTaskQueue, TaskFailure, TaskHandler as _};
use obsr_model::types::Sha256;
use obsr_publisher::testing::covered;
use obsr_storage_client::sign::testing::TestSigner;
use serde_json::json;

use crate::common::{self, FIRST, Fixture, X86, verify_metadata, verify_rpm};

async fn checkpoint(f: &Fixture) -> Result<Sha256> {
    let (check, digest) = common::publication_checkpoint(f, ["spec", "rpm", "rpm-md"]).await?;
    sqlx::query("UPDATE prpa_state SET lastcheck = lastcheck || $2 WHERE repository_id = $1")
        .bind(f.id)
        .bind(&check)
        .execute(f.db().pool())
        .await?;
    Ok(digest)
}

#[tokio::test]
async fn rpm_key_rotation_retries_without_switching_until_the_package_is_resigned() -> Result<()> {
    let mut f = Fixture::start().await?;
    let generation_a = f.import_signed(X86, 1).await?;
    let policy_a = checkpoint(&f).await?;
    f.publisher.publish(f.id, None).await?;
    let served_a = f.status().await?;
    let current_a = f.current()?;
    let tree_a = current_a.join("tree");
    let rpm_a = fs::read(tree_a.join("noarch").join(FIRST))?;
    verify_rpm(&rpm_a, f.signer.public_key())?;
    verify_metadata(&tree_a)?;
    assert_eq!(served_a.policy_digest.as_ref(), Some(&policy_a));

    // A new database key and scheduler policy, but no new package result.
    f.replace_signer(TestSigner::with_seed_and_key_id(1_600_000_001, 2).await?)
        .await?;
    let policy_b = checkpoint(&f).await?;
    let target = f.target(X86)?;
    let mut conn = f.db().pool().acquire().await?;
    assert_eq!(
        PgBinaries.full_generation(&mut conn, &target).await?,
        generation_a
    );
    drop(conn);
    assert_ne!(policy_a, policy_b);

    let fence = Some(served_a.generation);
    let queue = PgTaskQueue::new(f.db());
    let queue_name = f.queue();
    let lease = Duration::from_secs(120);
    let id = queue
        .enqueue(&NewTask::new(
            &queue_name,
            "publish",
            &json!({"repository_id": f.id, "fence": fence}),
        ))
        .await?;
    let claim = queue
        .claim(&queue_name, 1, lease, "rotation")
        .await?
        .pop()
        .context("key rotation demand")?;
    let failure = f
        .publisher
        .handle(&claim)
        .await
        .expect_err("A-signed RPM must not publish under key B");
    assert!(
        matches!(&failure, TaskFailure::Retry(reason) if reason.contains("invalid RPM signature") && reason.contains(FIRST)),
        "rotation failed for the wrong reason: {failure:?}"
    );
    queue.fail(&claim, &failure).await?;
    assert!(!covered(&f.publisher, f.id, fence).await?);
    let failed = f.status().await?;
    assert_eq!(failed.state, PublishState::Failed);
    assert_eq!(failed.current_snapshot, served_a.current_snapshot);
    assert_eq!(failed.policy_digest, served_a.policy_digest);
    assert_eq!(failed.inputs, served_a.inputs);
    assert_eq!(f.current()?, current_a);
    assert_eq!(fs::read(tree_a.join("noarch").join(FIRST))?, rpm_a);

    // Import the same RPM version re-signed with B, then make the pending retry due.
    let generation_b = f.import_signed(X86, 1).await?;
    assert_eq!(checkpoint(&f).await?, policy_b);
    sqlx::query("UPDATE tasks SET run_at = now() WHERE id = $1 AND state = 'pending'")
        .bind(id)
        .execute(f.db().pool())
        .await?;
    let retry = queue
        .claim(&queue_name, 1, lease, "rotation")
        .await?
        .pop()
        .context("failed publication must remain queued for retry")?;
    assert_eq!(retry.id, id);
    f.publisher.handle(&retry).await?;
    assert!(covered(&f.publisher, f.id, fence).await?);
    queue.complete(&retry).await?;

    let served_b = f.status().await?;
    assert_eq!(served_b.policy_digest.as_ref(), Some(&policy_b));
    assert_eq!(served_b.inputs[&target.arch], generation_b);
    let current_b = f.current()?;
    assert_ne!(current_b, current_a);
    let tree_b = current_b.join("tree");
    let rpm_b = fs::read(tree_b.join("noarch").join(FIRST))?;
    assert_ne!(
        rpm_a, rpm_b,
        "rotation must replace the published RPM signature"
    );
    assert_eq!(rpm_b, fs::read(f.build(X86).join(FIRST))?);
    let published_key = fs::read_to_string(tree_b.join("repodata/repomd.xml.key"))?;
    verify_rpm(&rpm_b, &published_key)?;
    verify_metadata(&tree_b)?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn versioned_rpm_publication_rejects_unsigned_packages() -> Result<()> {
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    checkpoint(&f).await?;
    let error = f
        .publisher
        .publish(f.id, None)
        .await
        .expect_err("a valid digest must not substitute for an RPM signature");
    let reason = error.to_string();
    assert!(
        reason.contains("RPM") && reason.contains("signature") && reason.contains(FIRST),
        "unsigned publication failed for the wrong reason: {error:#}"
    );
    let failed = f.status().await?;
    assert_eq!(failed.state, PublishState::Failed);
    assert!(failed.current_snapshot.is_none());
    assert!(!f.root().join("current").is_symlink());
    assert!(!covered(&f.publisher, f.id, None).await?);
    f.close().await;
    Ok(())
}
