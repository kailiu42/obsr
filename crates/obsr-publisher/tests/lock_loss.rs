pub mod common;

use std::time::SystemTime;

use anyhow::{Context, Result};
use obsr_db::advisory::{self, SessionLock};
use obsr_db::publish::PublishError;
use obsr_db::testing::terminate_advisory_lock_holder;
use obsr_publisher::Publisher;
use obsr_publisher::testing::{self, Snapshot, Staged};

use common::{Fixture, X86, verify_metadata};

async fn stage(f: &Fixture) -> Result<(SessionLock, Snapshot<Staged>)> {
    let session = advisory::session_lock(f.db(), "publish", &f.id.to_string()).await?;
    let g = testing::begin(&f.publisher, f.id, None)
        .await?
        .context("uncovered input")?;
    Ok((session, testing::stage(&f.area, f.db(), f.id, g).await?))
}

async fn lose_lock(f: &Fixture) -> Result<()> {
    terminate_advisory_lock_holder(&f.pg, "publish", &f.id.to_string())
        .await?
        .context("publisher must hold the dedicated session")?;
    Ok(())
}

async fn collect(f: &Fixture, g: i64) -> Result<()> {
    let entry = f
        .snapshots()
        .await?
        .into_iter()
        .find(|s| s.name.generation() == g)
        .context("superseded directory")?;
    let path = f.root().join(entry.directory_name());
    let later = testing::tick(&f.publisher, f.id, SystemTime::now()).await?;
    assert!(path.try_exists()?);
    testing::collect_one(&f.publisher, f.id, later, entry).await?;
    assert!(!path.try_exists()?);
    Ok(())
}

#[tokio::test]
async fn stale_switch_is_fenced_and_a_collected_staging_directory_cannot_be_recreated() -> Result<()>
{
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    let (_session, staged) = stage(&f).await?;
    let sealed = staged
        .meta(&f.tool)
        .await?
        .sign(&f.signer.client())
        .await?
        .seal()
        .await?;
    let old = sealed.name().generation();
    assert!(f.publisher.publish(f.id, None).await.is_err());
    assert_eq!(f.status().await?.generation, old);
    lose_lock(&f).await?;
    f.publisher.publish(f.id, None).await?;
    let winner = f.status().await?;
    let error = sealed
        .switch(f.db())
        .await
        .err()
        .context("stale Switch must fail")?;
    assert!(matches!(
        error.downcast_ref::<PublishError>(),
        Some(PublishError::StaleGeneration)
    ));
    assert_eq!(f.status().await?, winner);
    collect(&f, old).await?;

    f.import(X86, 2).await?;
    let (_session, staged) = stage(&f).await?;
    let old = staged.name().generation();
    lose_lock(&f).await?;
    f.publisher.publish(f.id, None).await?;
    let winner = f.status().await?;
    collect(&f, old).await?;
    assert!(staged.meta(&f.tool).await.is_err());
    assert!(
        f.snapshots()
            .await?
            .iter()
            .all(|s| s.name.generation() != old)
    );
    assert_eq!(f.status().await?, winner);
    verify_metadata(&f.current()?.join("tree"))?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn delayed_flip_rereads_pg_after_the_old_target_has_been_collected() -> Result<()> {
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    let (_session, staged) = stage(&f).await?;
    let g = staged.name().generation();
    let _stalled = staged
        .meta(&f.tool)
        .await?
        .sign(&f.signer.client())
        .await?
        .seal()
        .await?
        .switch(f.db())
        .await?;
    lose_lock(&f).await?;
    let replacement = f.with_tool(&f.tool);
    f.import(X86, 2).await?;
    replacement.publish(f.id, None).await?;
    let winner = f.current()?;
    collect(&f, g).await?;
    testing::recover(&f.publisher, f.id).await?;
    assert_eq!(f.current()?, winner);
    verify_metadata(&winner.join("tree"))?;
    f.close().await;
    Ok(())
}
