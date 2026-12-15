//! Durable requests, per-repository fencing and maintenance for one repo shard.

use std::num::NonZeroU32;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use obsr_config::components::PublisherSettings;
use obsr_db::advisory;
use obsr_db::build;
use obsr_db::events::{Event, EventConsumer};
use obsr_db::lease::Claim;
use obsr_db::pool::Db;
use obsr_db::publish::{
    PgPublishedRepos, PublishError, PublishInputs, PublishState, PublishedRepo,
    PublishedRepoRepository,
};
use obsr_db::search::projection::{PgSearchProjection, PublishedVersion};
use obsr_db::storage::{PgStorageShards, ShardKind, StorageShardRepository};
use obsr_db::tasks::{
    self, NewTask, PgTaskQueue, Task, TaskFailure, TaskHandler, TaskRunner, TaskRunnerOptions,
};
use obsr_db::wakeup::{PgSubscription, PgWakeupBus, Subscription, Topic, WakeupBus};
use obsr_filestore::PublishArea;
use obsr_model::events::{EventPayload, RepoFinishedV1, RepoFinishedV2};
use obsr_model::types::Prpa;
use obsr_storage_client::sign::{DEFAULT_SIGNER_TOKEN_PATH, SignClient};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use tokio::time::{self, MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::round::Demand;
use crate::{reconcile, round};

const SCAN_INTERVAL: Duration = Duration::from_secs(300);
const BATCH: NonZeroU32 = NonZeroU32::new(64).expect("positive event batch");

#[derive(Serialize, Deserialize)]
struct Request {
    repository_id: i64,
    // Absent for reconcile, null when no publication row existed.
    fence: Option<i64>,
    // A legacy search gap can require a normal publish even when inputs did not advance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    republish_snapshot: Option<String>,
}

fn dropped(reason: &'static str) -> Option<Request> {
    metrics::counter!("obsr_publisher_requests_dropped_total", "reason" => reason).increment(1);
    None
}

impl Request {
    async fn enqueue(
        &self,
        conn: &mut PgConnection,
        shard_id: i64,
        scan_key: Option<&str>,
    ) -> Result<()> {
        let queue = format!("publish:{shard_id}");
        let payload = serde_json::to_value(self)?;
        let mut task = NewTask::new(&queue, "publish", &payload);
        task.max_attempts = i32::MAX;
        task.unique_key = scan_key;
        tasks::enqueue(conn, &task).await?;
        Ok(())
    }
}

/// Publisher bound to a single repostore volume and its database shard.
#[derive(Clone, Debug)]
pub struct Publisher {
    pub(crate) db: Db,
    pub(crate) area: PublishArea,
    pub(crate) signer: SignClient,
    pub(crate) createrepo: PathBuf,
    pub(crate) shard_id: i64,
}

/// A publisher with its wakeup subscription, durable consumer and task runner initialized.
#[derive(Debug)]
pub struct PreparedPublisher {
    publisher: Publisher,
    bus: PgWakeupBus,
    events: PgSubscription,
    consumer: EventConsumer,
    runner: TaskRunner,
}

impl Publisher {
    /// Returns the stable database ID of the bound repository shard.
    #[must_use]
    pub const fn shard_id(&self) -> i64 {
        self.shard_id
    }

    /// Constructs a publisher for an already resolved shard.
    #[must_use]
    pub fn new(
        db: Db,
        area: PublishArea,
        signer: SignClient,
        createrepo: PathBuf,
        shard_id: i64,
    ) -> Self {
        Self {
            db,
            area,
            signer,
            createrepo,
            shard_id,
        }
    }

    /// Resolves the volume marker against the registered repository shards.
    ///
    /// # Errors
    /// Returns an error for an uninitialized or unknown volume, database failure or invalid endpoint.
    pub async fn open(db: Db, settings: &PublisherSettings) -> Result<Self> {
        let data_dir = settings.data_dir.clone();
        let area = tokio::task::spawn_blocking(move || PublishArea::open(&data_dir)).await??;
        let shard_id = PgStorageShards
            .list(&mut *db.pool().acquire().await?)
            .await?
            .into_iter()
            .find(|s| s.kind == ShardKind::Repo && s.name == area.shard_name())
            .context("publisher volume has no registered repository shard")?
            .id;
        let signer = SignClient::new(
            settings.signer_endpoint.as_str(),
            DEFAULT_SIGNER_TOKEN_PATH.into(),
        )?;
        Ok(Self::new(
            db,
            area,
            signer,
            settings.createrepo_c.clone(),
            shard_id,
        ))
    }

    /// Initializes the publisher without processing events or tasks.
    ///
    /// Call [`PreparedPublisher::run`] to start processing after initialization succeeds.
    ///
    /// # Errors
    /// Returns an error if the wakeup listener, durable consumer or task runner cannot be initialized.
    pub async fn prepare(self, concurrency: NonZeroU32) -> Result<PreparedPublisher> {
        let bus = PgWakeupBus::connect(&self.db).await?;
        let events = bus.subscribe(&[Topic::Events]).await?;
        let consumer = EventConsumer::register(
            self.db.pool(),
            &format!("publisher-{}", self.shard_id),
            Some(&[RepoFinishedV2::TYPE.to_owned()]),
        )
        .await?;
        let mut options = TaskRunnerOptions::new(
            format!("publish:{}", self.shard_id),
            Uuid::new_v4().to_string(),
        );
        options.concurrency = concurrency;
        options.lease = Duration::from_secs(120);
        options.poll_interval = Duration::from_secs(5);
        let runner = TaskRunner::new(PgTaskQueue::new(&self.db), options)?;
        Ok(PreparedPublisher {
            publisher: self,
            bus,
            events,
            consumer,
            runner,
        })
    }

    /// Initializes and runs the publisher, returning early if shutdown interrupts initialization.
    ///
    /// Once initialized, shutdown follows the drain behavior of [`PreparedPublisher::run`].
    ///
    /// # Errors
    /// Returns an error if [`Self::prepare`] fails before shutdown.
    pub async fn run(
        self,
        concurrency: NonZeroU32,
        drain: Duration,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let prepared = tokio::select! {
            biased;
            () = shutdown.cancelled() => return Ok(()),
            result = self.prepare(concurrency) => result?,
        };
        prepared.run(drain, shutdown).await;
        Ok(())
    }

    pub(crate) async fn consume(&self, consumer: &EventConsumer) -> Result<usize> {
        let mut batch = consumer.begin(BATCH).await?;
        let (events, conn) = batch.parts();
        for event in events {
            if let Some(request) = self.resolve(conn, event).await? {
                request.enqueue(conn, self.shard_id, None).await?;
            }
        }
        let count = events.len();
        batch.commit().await?;
        Ok(count)
    }

    async fn resolve(&self, conn: &mut PgConnection, event: &Event) -> Result<Option<Request>> {
        // Never substitute the generation at consumption: the outbox may lag an unpublish.
        let (prpa, expected, fence) = match u16::try_from(event.version)? {
            RepoFinishedV2::VERSION => {
                let e = RepoFinishedV2::deserialize(&event.payload)?;
                (
                    Prpa::new(e.project, e.repository, e.arch),
                    Some(e.repository_id.get()),
                    e.publication_generation.map(|g| g.get()),
                )
            }
            RepoFinishedV1::VERSION => {
                let e = RepoFinishedV1::deserialize(&event.payload)?;
                (Prpa::new(e.project, e.repository, e.arch), None, None)
            }
            version => {
                tracing::warn!(
                    version,
                    event_id = event.id,
                    "unsupported repo.finished version"
                );
                return Ok(dropped("unknown_version"));
            }
        };
        let Some(target) = build::resolve_target(conn, &prpa).await? else {
            return Ok(dropped("repository_gone"));
        };
        if expected.is_some_and(|id| id != target.repository_id) {
            return Ok(dropped("repository_gone"));
        }
        let repository_id = target.repository_id;
        if PgSearchProjection.repo_shard(conn, repository_id).await? != Some(self.shard_id) {
            return Ok(None);
        }
        let row = PgPublishedRepos.get(conn, repository_id).await?;
        if row
            .as_ref()
            .is_some_and(|r| r.state == PublishState::Unpublished && Some(r.generation) > fence)
        {
            return Ok(dropped("withdrawn"));
        }
        let fence = if expected.is_some() {
            fence
        } else {
            row.map(|r| r.generation)
        };
        Ok(Some(Request {
            repository_id,
            fence,
            republish_snapshot: None,
        }))
    }

    async fn pending(
        &self,
        conn: &mut PgConnection,
        id: i64,
        fence: Option<i64>,
    ) -> Result<Demand> {
        let row = PgPublishedRepos.get(conn, id).await?;
        if row
            .as_ref()
            .is_some_and(|r| r.state == PublishState::Unpublished && Some(r.generation) > fence)
        {
            return Ok(Demand::Covered);
        }
        self.needed(conn, id, row.as_ref()).await
    }

    async fn needed(
        &self,
        conn: &mut PgConnection,
        id: i64,
        row: Option<&PublishedRepo>,
    ) -> Result<Demand> {
        let serving = row
            .is_some_and(|r| r.current_snapshot.is_some() && r.state != PublishState::Unpublished);
        let empty = PublishInputs::new();
        let inputs = row.map_or(&empty, |r| &r.inputs);
        let policy_digest = row.and_then(|r| r.policy_digest.as_ref());
        round::needed(conn, id, self.shard_id, inputs, policy_digest, serving).await
    }

    #[cfg(feature = "testing")]
    pub(crate) async fn begin(&self, id: i64, fence: Option<i64>) -> Result<Option<i64>> {
        self.begin_publish(id, fence, None).await
    }

    async fn begin_publish(
        &self,
        id: i64,
        fence: Option<i64>,
        republish: Option<PublishedVersion<'_>>,
    ) -> Result<Option<i64>> {
        let mut tx = self
            .db
            .pool()
            .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await?;
        // Keep the ordering lock only through Begin, never across a signing RPC.
        advisory::xact_lock(&mut tx, crate::PUBLISH_REQUEST, &id.to_string()).await?;
        let demand = if let Some(version) = republish {
            if self.search_pending(&mut tx, version).await? {
                Demand::Publish
            } else {
                Demand::Covered
            }
        } else {
            self.pending(&mut tx, id, fence).await?
        };
        let generation = match demand {
            Demand::Publish => Some(PgPublishedRepos.begin(&mut tx, id).await?),
            Demand::Covered => None,
            Demand::Deferred(format) => bail!("no repository metadata generator for {format:?}"),
        };
        tx.commit().await?;
        Ok(generation)
    }

    pub(crate) async fn covered(&self, id: i64, fence: Option<i64>) -> Result<bool> {
        let mut tx = self
            .db
            .pool()
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
        let covered = self.pending(&mut tx, id, fence).await? == Demand::Covered;
        tx.commit().await?;
        Ok(covered)
    }

    /// Processes one durable request. Success means the queue may acknowledge it.
    ///
    /// # Errors
    /// Returns an error on contention, failed publication or a still-uncovered input.
    pub async fn publish(&self, id: i64, fence: Option<i64>) -> Result<()> {
        self.publish_inner(id, fence, None).await
    }

    async fn publish_inner(
        &self,
        id: i64,
        fence: Option<i64>,
        republish_snapshot: Option<&str>,
    ) -> Result<()> {
        let republish = if let Some(snapshot) = republish_snapshot {
            let version = PublishedVersion {
                repository_id: id,
                generation: fence
                    .context("search republish request lacks a publication generation")?,
                snapshot,
            };
            if !self
                .search_pending(&mut *self.db.pool().acquire().await?, version)
                .await?
            {
                return Ok(());
            }
            Some(version)
        } else {
            None
        };
        let _session = advisory::try_session_lock(&self.db, "publish", &id.to_string())
            .await?
            .context("publisher busy")?;
        reconcile::recover(&self.area, &self.db, id).await?;
        let Some(generation) = self.begin_publish(id, fence, republish).await? else {
            return Ok(());
        };
        if let Err(error) = round::build(
            &self.area,
            &self.db,
            &self.signer,
            id,
            generation,
            &self.createrepo,
        )
        .await
        {
            if !matches!(
                error.downcast_ref::<PublishError>(),
                Some(PublishError::StaleGeneration)
            ) {
                let mut tx = self.db.pool().begin().await?;
                advisory::xact_lock(&mut tx, crate::PUBLISH_REQUEST, &id.to_string()).await?;
                match PgPublishedRepos
                    .mark_failed(&mut tx, id, generation, &error.to_string())
                    .await
                {
                    Ok(_) => tx.commit().await?,
                    Err(PublishError::StaleGeneration) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            return Err(error);
        }
        reconcile::recover(&self.area, &self.db, id).await?;
        ensure!(
            self.covered(id, fence).await?,
            "repository advanced during publication"
        );
        Ok(())
    }

    pub(crate) async fn request_search_republish(
        &self,
        version: PublishedVersion<'_>,
    ) -> Result<bool> {
        let id = version.repository_id;
        let mut tx = self.db.pool().begin().await?;
        advisory::xact_lock(&mut tx, crate::PUBLISH_REQUEST, &id.to_string()).await?;
        let pending = self.search_pending(&mut tx, version).await?;
        if pending {
            Request {
                repository_id: id,
                fence: Some(version.generation),
                republish_snapshot: Some(version.snapshot.to_owned()),
            }
            .enqueue(
                &mut tx,
                self.shard_id,
                Some(&format!(
                    "republish-search:{id}:{}:{}",
                    version.generation, version.snapshot
                )),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(pending)
    }

    pub(crate) async fn sweep(&self) -> Result<()> {
        let area = self.area.clone();
        for id in tokio::task::spawn_blocking(move || area.repositories()).await?? {
            if let Err(error) = self.maintain(id).await {
                tracing::warn!(repository_id=id, %error, "publication maintenance failed");
            }
        }
        Ok(())
    }

    async fn maintain(&self, id: i64) -> Result<()> {
        reconcile::recover(&self.area, &self.db, id).await?;
        let mut tx = self.db.pool().begin().await?;
        // The scan must enqueue against the same fence used to decide demand.
        advisory::xact_lock(&mut tx, crate::PUBLISH_REQUEST, &id.to_string()).await?;
        if let Some(row) = PgPublishedRepos.get(&mut tx, id).await?
            && row.state != PublishState::Unpublished
            && self.needed(&mut tx, id, Some(&row)).await? != Demand::Covered
        {
            // Limit recovery work during a prolonged outage. Unlike scan hints,
            // outbox requests carry distinct production fences and never coalesce.
            let key = format!("scan:{id}");
            Request {
                repository_id: id,
                fence: Some(row.generation),
                republish_snapshot: None,
            }
            .enqueue(&mut tx, self.shard_id, Some(&key))
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

impl PreparedPublisher {
    /// Runs the outbox, bounded task runner and independent link recovery loop.
    ///
    /// On shutdown, allow `drain` for in-flight rounds before returning them for retry.
    pub async fn run(self, drain: Duration, shutdown: CancellationToken) {
        let Self {
            publisher,
            bus,
            mut events,
            consumer,
            runner,
        } = self;
        let maintenance = async {
            let mut scan = time::interval(SCAN_INTERVAL);
            scan.set_missed_tick_behavior(MissedTickBehavior::Skip);
            loop {
                scan.tick().await;
                if let Err(error) = publisher.sweep().await {
                    tracing::error!(%error, "cannot scan publication volume");
                }
            }
        };
        let outbox = async {
            loop {
                match publisher.consume(&consumer).await {
                    Ok(n) if n == BATCH.get() as usize => continue,
                    Ok(_) => tokio::select! {
                        Some(_) = events.recv() => {},
                        () = time::sleep(Duration::from_secs(2)) => {},
                    },
                    Err(error) => {
                        tracing::error!(%error, "could not advance publisher outbox");
                        time::sleep(Duration::from_secs(2)).await;
                    }
                }
            }
        };
        let abort = CancellationToken::new();
        let handler = Interruptible {
            publisher: publisher.clone(),
            abort: abort.clone(),
        };
        // Stop background work immediately, but keep polling the same runner
        // through claim, renewal and settlement, even after interrupting handlers.
        let jobs = runner.run(&bus, handler, shutdown.clone());
        tokio::pin!(jobs);
        tokio::select! {
            biased;
            () = shutdown.cancelled() => {},
            () = &mut jobs => return,
            () = maintenance => {},
            () = outbox => {},
        }
        if time::timeout(drain, &mut jobs).await.is_err() {
            abort.cancel();
            jobs.await;
        }
    }
}

struct Interruptible {
    publisher: Publisher,
    abort: CancellationToken,
}

impl TaskHandler for Interruptible {
    async fn handle(&self, claim: &Claim<Task>) -> Result<(), TaskFailure> {
        tokio::select! {
            biased;
            result = self.publisher.handle(claim) => result,
            () = self.abort.cancelled() => Err(TaskFailure::Retry("publisher shutting down".into())),
        }
    }
}

impl TaskHandler for Publisher {
    async fn handle(&self, claim: &Claim<Task>) -> Result<(), TaskFailure> {
        let request = Request::deserialize(&claim.item.payload)
            .map_err(|e| TaskFailure::Permanent(e.to_string()))?;
        let id = request.repository_id;
        match claim.item.kind.as_str() {
            "reconcile" => reconcile::recover(&self.area, &self.db, id).await,
            "publish" => {
                self.publish_inner(id, request.fence, request.republish_snapshot.as_deref())
                    .await
            }
            _ => return Err(TaskFailure::Permanent("unknown publisher task".into())),
        }
        .map_err(|error| {
            tracing::warn!(repository_id=id, %error, "retrying publication task");
            TaskFailure::Retry(error.to_string())
        })
    }
}
