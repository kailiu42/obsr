//! Routes versioned search jobs to the processes that own their volumes.

use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::time::Duration;

use anyhow::{Context, Result};
use obsr_db::events::EventConsumer;
use obsr_db::lease::Claim;
use obsr_db::pool::Db;
use obsr_db::search::backfill::{BackfillRequest, QUEUE};
use obsr_db::search::projection::{PgSearchProjection, PublishedVersion, SourceVersion};
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::tasks::{
    self, NewTask, PgTaskQueue, Task, TaskFailure, TaskHandler, TaskRunner, TaskRunnerOptions,
};
use obsr_db::wakeup::{PgWakeupBus, Subscription, Topic, Wakeup, WakeupBus};
use obsr_model::events::{EventPayload, SourceChange, SourceChangedV1};
use obsr_publisher::Publisher;
use obsr_source::srcstore::SrcstoreState;
use obsr_storage_client::ShardId;
use serde::Deserialize;
use serde_json::Value;
use sqlx::PgConnection;
use tokio::time;
use tokio_util::sync::CancellationToken;

const CONSUMER: &str = "search-source-v1";
const POLL: Duration = Duration::from_secs(5);
const BATCH: NonZeroU32 = NonZeroU32::new(64).expect("positive batch size");

pub(super) enum Volume {
    Source(ShardId, SrcstoreState),
    Published(Publisher),
}

impl Volume {
    fn queue(&self) -> String {
        match self {
            Self::Source(shard, _) => source_queue(shard.0),
            Self::Published(publisher) => published_queue(publisher.shard_id()),
        }
    }
}

pub(super) async fn run(db: &Db, volume: Volume, shutdown: &CancellationToken) {
    let bus = loop {
        let result = tokio::select! {
            biased;
            () = shutdown.cancelled() => return,
            result = PgWakeupBus::connect(db) => result,
        };
        match result {
            Ok(bus) => break bus,
            Err(error) => tracing::warn!(%error, "connect search task wakeups"),
        }
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = time::sleep(POLL) => {},
        }
    };
    let owner = super::instance_name()
        .await
        .unwrap_or_else(|_| String::from("search"));
    let queue = PgTaskQueue::new(db);
    let local = runner(queue.clone(), &owner, volume.queue());
    let router = runner(queue.clone(), &owner, QUEUE.to_owned());
    let source = matches!(&volume, Volume::Source(..));

    tokio::join!(
        local.run(&bus, volume, shutdown.clone()),
        // Any live storage role can route either request without opening a volume.
        router.run(&bus, Dispatcher(db.clone(), queue), shutdown.clone()),
        async {
            if source {
                run_source_events(db, &bus, shutdown).await;
            }
        },
    );
}

fn runner(queue: PgTaskQueue, owner: &str, name: String) -> TaskRunner {
    let mut options = TaskRunnerOptions::new(name, owner);
    options.poll_interval = POLL;
    TaskRunner::new(queue, options).expect("valid search task runner options")
}

fn source_queue(shard: i64) -> String {
    format!("search.source.v1:{shard}")
}

fn published_queue(shard: i64) -> String {
    format!("search.published.v1:{shard}")
}

struct Dispatcher(Db, PgTaskQueue);

impl TaskHandler for Dispatcher {
    async fn handle(&self, claim: &Claim<Task>) -> Result<(), TaskFailure> {
        let request = decode(&claim.item)?;
        self.forward(&request, &claim.item.payload)
            .await
            .map_err(retry)
    }
}

impl Dispatcher {
    async fn forward(&self, request: &BackfillRequest, payload: &Value) -> Result<()> {
        let (queue, key) = match request {
            BackfillRequest::Source {
                package_id,
                revision_id,
            } => {
                let Some(shard) = source_shard(&self.0, *package_id, *revision_id).await? else {
                    return Ok(());
                };
                (source_queue(shard), source_key(*package_id, *revision_id))
            }
            BackfillRequest::Published {
                repository_id,
                generation,
                snapshot,
            } => {
                let mut conn = self.0.pool().acquire().await?;
                let Some(target) = PgSearchProjection
                    .published_target(
                        &mut conn,
                        PublishedVersion {
                            repository_id: *repository_id,
                            generation: *generation,
                            snapshot,
                        },
                    )
                    .await?
                    .filter(|target| !target.complete)
                else {
                    return Ok(());
                };
                (
                    published_queue(target.repo_shard_id),
                    format!("published:{repository_id}:{generation}:{snapshot}"),
                )
            }
            _ => anyhow::bail!("unsupported search backfill request"),
        };
        // The global claim is acknowledged only after the destination task commits.
        // If we lose the claim between the two operations, replay is harmless.
        self.1.enqueue(&request_task(&queue, &key, payload)).await?;
        Ok(())
    }
}

impl TaskHandler for Volume {
    async fn handle(&self, claim: &Claim<Task>) -> Result<(), TaskFailure> {
        match (self, decode(&claim.item)?) {
            (
                Self::Source(_, state),
                BackfillRequest::Source {
                    package_id,
                    revision_id,
                },
            ) => state
                .project_search(SourceVersion {
                    package_id,
                    revision_id,
                })
                .await
                .map_err(retry),
            (
                Self::Published(publisher),
                BackfillRequest::Published {
                    repository_id,
                    generation,
                    snapshot,
                },
            ) => publisher
                .backfill_search(repository_id, generation, &snapshot)
                .await
                .map_err(retry),
            _ => Err(TaskFailure::Permanent(
                "search request does not match volume kind".into(),
            )),
        }
    }
}

fn decode(task: &Task) -> Result<BackfillRequest, TaskFailure> {
    if task.kind != QUEUE {
        return Err(TaskFailure::Permanent(
            "unsupported search task kind".into(),
        ));
    }
    BackfillRequest::deserialize(&task.payload)
        .map_err(|_| TaskFailure::Permanent("invalid search backfill request".into()))
}

fn retry(error: impl std::fmt::Display) -> TaskFailure {
    TaskFailure::Retry(error.to_string())
}

async fn source_shard(db: &Db, package_id: i64, revision_id: i64) -> Result<Option<i64>> {
    Ok(PgSearchProjection
        .source_target(&mut *db.pool().acquire().await?, package_id)
        .await?
        .and_then(|target| {
            target
                .head
                .filter(|head| !head.complete && head.revision_id == revision_id)
                .map(|_| target.src_shard_id)
        }))
}

fn source_key(package_id: i64, revision_id: i64) -> String {
    format!("source:{package_id}:{revision_id}")
}

fn request_task<'a>(queue: &'a str, key: &'a str, payload: &'a Value) -> NewTask<'a> {
    let mut task = NewTask::new(queue, QUEUE, payload);
    task.unique_key = Some(key);
    task
}

async fn run_source_events(db: &Db, bus: &PgWakeupBus, shutdown: &CancellationToken) {
    let consume = async {
        let mut events = loop {
            match bus.subscribe(&[Topic::Events]).await {
                Ok(events) => break events,
                Err(error) => tracing::warn!(%error, "subscribe to source search events"),
            }
            time::sleep(POLL).await;
        };
        let kinds = [SourceChangedV1::TYPE.to_owned()];
        let consumer = loop {
            match EventConsumer::register(db.pool(), CONSUMER, Some(&kinds)).await {
                Ok(consumer) => break consumer,
                Err(error) => tracing::warn!(%error, "register source search outbox"),
            }
            time::sleep(POLL).await;
        };
        loop {
            match source_batch(&consumer).await {
                Ok(n) if n == BATCH.get() as usize => continue,
                Ok(_) => tokio::select! {
                    () = time::sleep(POLL) => {},
                    _ = async {
                        while let Some(event) = events.recv().await {
                            if matches!(event, Wakeup::Resync)
                                || matches!(event, Wakeup::Hint { hint, .. } if hint == SourceChangedV1::TYPE)
                            {
                                return;
                            }
                        }
                        std::future::pending::<()>().await;
                    } => {},
                },
                Err(error) => {
                    tracing::warn!(%error, "could not advance source search outbox");
                    time::sleep(POLL).await;
                }
            }
        }
    };
    tokio::select! {
        biased;
        () = shutdown.cancelled() => {},
        () = consume => {},
    }
}

async fn source_batch(consumer: &EventConsumer) -> Result<usize> {
    let mut batch = consumer.begin(BATCH).await?;
    let (events, conn) = batch.parts();
    let mut work = BTreeSet::new();
    for event in events {
        if u16::try_from(event.version) != Ok(SourceChangedV1::VERSION) {
            tracing::warn!(
                event_id = event.id,
                version = event.version,
                "unknown source event version"
            );
            continue;
        }
        let Ok(change) = SourceChangedV1::deserialize(&event.payload) else {
            // A malformed payload must not stall unrelated packages at this cursor.
            tracing::error!(event_id = event.id, "invalid source change event");
            continue;
        };
        if let Some((shard, version)) = event_version(conn, &change).await? {
            work.insert((shard, version.package_id, version.revision_id));
        }
    }
    let count = events.len();
    // Consistent key order also applies if a replica replays a rolled back batch.
    for (shard, package_id, revision_id) in work {
        let payload = serde_json::to_value(BackfillRequest::Source {
            package_id,
            revision_id,
        })?;
        tasks::enqueue(
            conn,
            &request_task(
                &source_queue(shard),
                &source_key(package_id, revision_id),
                &payload,
            ),
        )
        .await
        .context("enqueue source search projection")?;
    }
    batch.commit().await?;
    Ok(count)
}

async fn event_version(
    conn: &mut PgConnection,
    change: &SourceChangedV1,
) -> Result<Option<(i64, SourceVersion)>> {
    let (SourceChange::Commit, Some(rev), Some(srcmd5)) =
        (change.change, change.rev, &change.srcmd5)
    else {
        return Ok(None);
    };
    let Some(project) = PgProjects.get_by_name(conn, &change.project).await? else {
        return Ok(None);
    };
    let Some(package) = PgPackages
        .get_by_name(conn, project.id, &change.package)
        .await?
    else {
        return Ok(None);
    };
    let Some(target) = PgSearchProjection.source_target(conn, package.id).await? else {
        return Ok(None);
    };
    Ok(target
        .head
        .filter(|head| !head.complete && head.rev == rev && head.srcmd5 == *srcmd5)
        .map(|head| {
            (
                target.src_shard_id,
                SourceVersion {
                    package_id: package.id,
                    revision_id: head.revision_id,
                },
            )
        }))
}

#[cfg(test)]
#[path = "search_backfill.rs"]
mod tests;
