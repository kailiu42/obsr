//! Delayed outbox delivery must not revive a withdrawn repository.

pub mod common;

use std::time::Duration;

use anyhow::{Context, Result};
use common::{Fixture, X86};
use obsr_db::events::{self, EventConsumer, NewEvent};
use obsr_db::publish::{PgPublishedRepos, PublishState, PublishedRepoRepository};
use obsr_db::tasks::{PgTaskQueue, TaskHandler};
use obsr_model::events::{EventPayload, RepoFinishedV1, RepoFinishedV2};
use obsr_publisher::Publisher;
use obsr_publisher::testing::consume;

async fn emit<E: EventPayload>(f: &Fixture, event: E) -> Result<()> {
    let mut tx = f.db().pool().begin().await?;
    events::append(
        &mut tx,
        &NewEvent {
            kind: E::TYPE,
            version: E::VERSION.try_into()?,
            payload: &serde_json::to_value(event)?,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[tokio::test]
async fn delayed_events_cannot_republish_after_withdrawal() -> Result<()> {
    let f = Fixture::start().await?;
    let consumer = EventConsumer::register(
        f.db().pool(),
        "delayed",
        Some(&[RepoFinishedV2::TYPE.into()]),
    )
    .await?;
    let queue = PgTaskQueue::new(f.db());
    let id = f.id.try_into()?;
    f.import(X86, 1).await?;
    emit(&f, RepoFinishedV1::new(f.prpa(X86)?)).await?;
    emit(&f, RepoFinishedV2::new(f.prpa(X86)?, id, None)).await?;
    f.publisher.publish(f.id, None).await?;
    let old = f.status().await?.generation.try_into()?;
    emit(&f, RepoFinishedV2::new(f.prpa(X86)?, id, Some(old))).await?;
    let withdrawn = f.unpublish(false).await?;
    // The same project and repository names on a different repository ID
    // represent a deleted incarnation. Never route this event by name alone.
    emit(
        &f,
        RepoFinishedV2::new(
            f.prpa(X86)?,
            (f.id + 1).try_into()?,
            Some(withdrawn.try_into()?),
        ),
    )
    .await?;
    let other = Publisher::new(
        f.db().clone(),
        f.area.clone(),
        f.signer.client(),
        f.tool.clone(),
        f.shard_id + 1,
    );
    let unrelated =
        EventConsumer::register(f.db().pool(), "other", Some(&[RepoFinishedV2::TYPE.into()]))
            .await?;
    common::deliver(&other, &unrelated, 4).await?;
    let lease = Duration::from_secs(120);
    assert!(
        queue
            .claim(&format!("publish:{}", f.shard_id + 1), 10, lease, "other")
            .await?
            .is_empty()
    );
    common::deliver(&f.publisher, &consumer, 4).await?;
    assert_eq!(consume(&f.publisher, &consumer).await?, 0);
    assert!(
        queue
            .claim(&f.queue(), 10, lease, "delayed")
            .await?
            .is_empty()
    );
    obsr_publisher::testing::sweep(&f.publisher).await?;
    assert!(!f.root().join("current").is_symlink());
    let row = f.status().await?;
    assert_eq!(row.generation, withdrawn);
    assert_eq!(row.state, PublishState::Unpublished);
    assert!(row.current_snapshot.is_none());
    let input = f.import(X86, 2).await?;
    let fresh = RepoFinishedV2::new(f.prpa(X86)?, id, Some(withdrawn.try_into()?));
    let mut earlier = f.db().pool().begin().await?;
    sqlx::query("SELECT pg_current_xact_id()")
        .execute(&mut *earlier)
        .await?;
    emit(&f, fresh.clone()).await?;
    emit(&f, fresh).await?;
    assert_eq!(consume(&f.publisher, &consumer).await?, 0);
    earlier.commit().await?;
    common::deliver(&f.publisher, &consumer, 2).await?;
    let claims = queue.claim(&f.queue(), 10, lease, "fresh").await?;
    assert_eq!(claims.len(), 2);
    for claim in claims {
        f.publisher.handle(&claim).await?;
        queue.complete(&claim).await?;
        let row = f.status().await?;
        assert_eq!(row.state, PublishState::Published);
        assert_eq!(row.generation, withdrawn + 2);
        assert_eq!(row.inputs[f.prpa(X86)?.arch()], input);
    }
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn queued_request_rechecks_the_fence_after_waiting_for_another_withdrawal() -> Result<()> {
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    f.publisher.publish(f.id, None).await?;
    let first = f.unpublish(false).await?;
    let consumer =
        EventConsumer::register(f.db().pool(), "race", Some(&[RepoFinishedV2::TYPE.into()]))
            .await?;
    let event = RepoFinishedV2::new(f.prpa(X86)?, f.id.try_into()?, Some(first.try_into()?));
    emit(&f, event.clone()).await?;
    common::deliver(&f.publisher, &consumer, 1).await?;
    let queue = PgTaskQueue::new(f.db());
    let claim = queue
        .claim(&f.queue(), 1, Duration::from_secs(120), "race")
        .await?
        .pop()
        .context("queued before withdrawal")?;
    emit(&f, event).await?;
    let mut tx = f.db().pool().begin().await?;
    obsr_db::advisory::xact_lock(&mut tx, "publish-request", &f.id.to_string()).await?;
    let g = PgPublishedRepos.begin(&mut tx, f.id).await?;
    let second = PgPublishedRepos.unpublish(&mut tx, f.id, g).await?;
    let release = async move {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
                AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))",
        )
        .fetch_one(&mut *tx)
        .await?
        {
            tokio::task::yield_now().await;
        }
        tx.commit().await?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::try_join!(
            async {
                f.publisher
                    .handle(&claim)
                    .await
                    .map_err(anyhow::Error::from)
            },
            release
        )
    })
    .await
    .context("Begin must wait for Unpublish")??;
    queue.complete(&claim).await?;
    common::deliver(&f.publisher, &consumer, 1).await?;
    assert!(
        queue
            .claim(&f.queue(), 1, Duration::from_secs(120), "late")
            .await?
            .is_empty()
    );
    assert_eq!(f.status().await?.generation, second);
    assert!(!f.root().join("current").is_symlink());
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn recreated_repository_ignores_old_identity_and_unknown_versions_do_not_stall_delivery()
-> Result<()> {
    let f = Fixture::start().await?;
    let consumer = EventConsumer::register(
        f.db().pool(),
        "recreated",
        Some(&[RepoFinishedV2::TYPE.into()]),
    )
    .await?;
    let target = f.prpa(X86)?;
    emit(
        &f,
        RepoFinishedV2::new(target.clone(), f.id.try_into()?, None),
    )
    .await?;
    let mut tx = f.db().pool().begin().await?;
    let project_id: i64 =
        sqlx::query_scalar("DELETE FROM repositories WHERE id=$1 RETURNING project_id")
            .bind(f.id)
            .fetch_one(&mut *tx)
            .await?;
    let id: i64 =
        sqlx::query_scalar("INSERT INTO repositories(project_id,name) VALUES ($1,$2) RETURNING id")
            .bind(project_id)
            .bind(target.repository().as_str())
            .fetch_one(&mut *tx)
            .await?;
    sqlx::query(
        "INSERT INTO repository_architectures(repository_id,arch,position) VALUES ($1,$2,0)",
    )
    .bind(id)
    .bind(X86)
    .execute(&mut *tx)
    .await?;
    events::append(
        &mut tx,
        &NewEvent {
            kind: RepoFinishedV2::TYPE,
            version: 3,
            payload: &serde_json::json!({}),
        },
    )
    .await?;
    tx.commit().await?;
    common::deliver(&f.publisher, &consumer, 2).await?;
    let queue = PgTaskQueue::new(f.db());
    let lease = Duration::from_secs(120);
    assert!(queue.claim(&f.queue(), 1, lease, "gone").await?.is_empty());
    let mut tx = f.db().pool().begin().await?;
    assert!(PgPublishedRepos.get(&mut tx, id).await?.is_none());
    let generation = PgPublishedRepos.begin(&mut tx, id).await?;
    tx.commit().await?;
    emit(&f, RepoFinishedV1::new(target)).await?;
    common::deliver(&f.publisher, &consumer, 1).await?;
    let task = queue
        .claim(&f.queue(), 1, lease, "legacy")
        .await?
        .pop()
        .context("V1 delivery")?;
    assert_eq!(
        task.item.payload,
        serde_json::json!({"repository_id":id, "fence":generation})
    );
    f.close().await;
    Ok(())
}
