pub mod common;

use std::fs;
use std::time::Duration;

use anyhow::{Context, Result};
use obsr_db::publish::PublishState;
use obsr_db::tasks::{PgTaskQueue, TaskHandler as _};
use obsr_publisher::{Publisher, testing};

use common::{Fixture, X86};

#[tokio::test]
async fn task_and_startup_repair_both_unlink_current_without_reviving_old_demand() -> Result<()> {
    let f = Fixture::start().await?;
    let tasks = PgTaskQueue::new(f.db());
    let mut fence = None;
    for enqueue in [true, false] {
        f.import(X86, if enqueue { 1 } else { 2 }).await?;
        f.publisher.publish(f.id, fence).await?;
        let before = f.status().await?;
        let snapshot = f.current()?;
        let withdrawn = f.unpublish(enqueue).await?;
        assert_eq!(f.current()?, snapshot, "Unpublish only changes PG");
        if enqueue {
            let claim = tasks
                .claim(&f.queue(), 1, Duration::from_secs(60), "publisher-test")
                .await?
                .pop()
                .context("reconcile task")?;
            assert_eq!(claim.item.kind, "reconcile");
            f.publisher.handle(&claim).await?;
            tasks.complete(&claim).await?;
        } else {
            testing::sweep(&f.publisher).await?;
            assert!(
                tasks
                    .claim(&f.queue(), 1, Duration::from_secs(60), "publisher-test")
                    .await?
                    .is_empty()
            );
        }
        let current = f.root().join("current");
        assert_eq!(
            fs::symlink_metadata(&current)
                .expect_err("current removed")
                .kind(),
            std::io::ErrorKind::NotFound
        );
        assert!(snapshot.is_dir(), "the grace period protects old readers");
        for request in [None, Some(before.generation)] {
            f.publisher.publish(f.id, request).await?;
            let row = f.status().await?;
            assert_eq!(row.generation, withdrawn);
            assert_eq!(row.state, PublishState::Unpublished);
            assert!(row.current_snapshot.is_none());
            assert!(!current.is_symlink());
        }
        fence = Some(withdrawn);
    }
    f.close().await;
    Ok(())
}
