//! Delayed outbox delivery must not revive a withdrawn repository.

pub mod common;

use std::time::Duration;

use anyhow::Result;
use common::{Fixture, X86};
use obsr_db::events::{self, EventConsumer, NewEvent};
use obsr_db::publish::PublishState;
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
    let claims = queue.claim(&f.queue(), 10, lease, "delayed").await?;
    assert_eq!(claims.len(), 3);
    for claim in claims {
        f.publisher.handle(&claim).await?;
        queue.complete(&claim).await?;
        let row = f.status().await?;
        assert_eq!(row.generation, withdrawn);
        assert_eq!(row.state, PublishState::Unpublished);
        assert!(row.current_snapshot.is_none());
    }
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
