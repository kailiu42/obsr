//! Coordinates all-target settlement. Owning shards perform all filesystem I/O.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::{Context, Result};
use axum::Router;
use axum::extract::{FromRef, Path, State};
use axum::http::StatusCode;
use axum::routing::post;
use obsr_db::build::transfers::{
    Lease, PgTransfers, PreparedTree, Receipt, Transfer, TransferError, TransferViewUpdate,
};
use obsr_db::build::{Target, describe_target};
use obsr_db::pool::Db;
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_model::types::{TransferKind, TransferState};
use obsr_source::srcstore::release::{RevalidationError, revalidate};
use obsr_storage_client::routes::TRANSFER_EXECUTE_PATH;
use obsr_storage_client::server::auth::{CallerAuthenticator, ServiceCaller};
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::transfer::{
    PreparedView, ReleaseTreeRequest, TRANSFER_LEASE_SECONDS, TransferAttempt,
};
use obsr_storage_client::{ClientError, ShardId, StorageClient};
use tokio::time::{self, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

const RECOVERY_BATCH: i64 = 128;
const RECOVERY_INTERVAL: Duration = Duration::from_secs(15);
const PEER_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const RENEW_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub(super) struct Coordinator {
    db: Db,
    shard: ShardId,
    auth: CallerAuthenticator,
    storage: StorageClient,
}

struct Destinations {
    coordinator: ShardId,
    repository_shards: BTreeSet<i64>,
    source_shards: BTreeMap<i64, i64>,
}

impl FromRef<Coordinator> for CallerAuthenticator {
    fn from_ref(state: &Coordinator) -> Self {
        state.auth.clone()
    }
}

impl Coordinator {
    pub(super) fn new(
        db: Db,
        shard: ShardId,
        auth: CallerAuthenticator,
        storage: StorageClient,
    ) -> Self {
        Self {
            db,
            shard,
            auth,
            storage,
        }
    }

    pub(super) fn router(&self) -> Router {
        Router::new()
            .route(TRANSFER_EXECUTE_PATH, post(execute))
            .with_state(self.clone())
    }

    pub(super) async fn recover(&self, shutdown: &CancellationToken) {
        let mut ticks = time::interval(RECOVERY_INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => return,
                _ = ticks.tick() => {}
            }
            let Ok(ids) = PgTransfers
                .recover(self.db.pool(), RECOVERY_BATCH)
                .await
                .inspect_err(|error| {
                    tracing::warn!(%error, "could not discover expired artifact transfers");
                })
            else {
                continue;
            };
            for id in ids {
                let result = tokio::select! {
                    biased;
                    () = shutdown.cancelled() => return,
                    result = self.execute(id) => result,
                };
                if let Err(error) = result
                    && !matches!(
                        error.downcast_ref::<TransferError>(),
                        Some(TransferError::Fenced)
                    )
                    && !error.is::<Misdirected>()
                {
                    tracing::warn!(transfer_id = id, %error, "could not recover artifact transfer");
                }
            }
        }
    }

    async fn destinations(&self, transfer: &Transfer) -> Result<Destinations> {
        let mut conn = self.db.pool().acquire().await?;
        let mut repository_shards = BTreeSet::new();
        let mut source_shards = BTreeMap::new();
        let mut coordinator = None;
        for target in &transfer.plan.targets {
            let target = Target {
                repository_id: target.repository_id,
                arch: target.arch.clone(),
            };
            let target = describe_target(&mut conn, &target)
                .await?
                .ok_or(TransferError::Conflict)?;
            let project = PgProjects
                .get_by_name(&mut conn, target.prpa.project())
                .await?
                .filter(|project| project.id == target.project_id)
                .ok_or(TransferError::Conflict)?;
            coordinator.get_or_insert(ShardId(project.repo_shard_id));
            repository_shards.insert(project.repo_shard_id);
            if transfer.plan.kind == TransferKind::Release {
                source_shards.insert(project.id, project.src_shard_id);
            }
        }
        Ok(Destinations {
            coordinator: coordinator.ok_or(TransferError::InvalidInput)?,
            repository_shards,
            source_shards,
        })
    }

    async fn execute(&self, id: i64) -> Result<()> {
        let pool = self.db.pool();
        let transfer = PgTransfers.get(pool, id).await?;
        if transfer.state == TransferState::Aborted {
            return Err(TransferError::Conflict.into());
        }
        let destinations = match self.destinations(&transfer).await {
            Ok(destinations) => destinations,
            Err(error)
                if transfer.state != TransferState::Committed
                    && matches!(
                        error.downcast_ref::<TransferError>(),
                        Some(TransferError::Conflict)
                    ) =>
            {
                let lease = PgTransfers
                    .claim(pool, id, &self.owner(), TRANSFER_LEASE_SECONDS)
                    .await?;
                PgTransfers.abort(pool, &lease).await?;
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        if self.shard != destinations.coordinator {
            return Err(Misdirected.into());
        }
        if transfer.state == TransferState::Committed {
            return self.finalize(&destinations, id, transfer.attempt).await;
        }
        let lease = PgTransfers
            .claim(pool, id, &self.owner(), TRANSFER_LEASE_SECONDS)
            .await?;
        let result = tokio::select! {
            result = time::timeout(PEER_TIMEOUT, self.prepare_and_commit(&lease, &destinations)) => {
                result.context("artifact transfer ran out of time")?
            }
            result = self.renew(&lease) => return result,
        };
        if let Err(error) = result {
            if rejects_plan(&error) {
                PgTransfers.abort(pool, &lease).await?;
            }
            return Err(error);
        }
        self.finalize(&destinations, id, lease.attempt).await
    }

    fn owner(&self) -> String {
        format!("repostore:{}", self.shard.0)
    }

    async fn renew(&self, lease: &Lease) -> Result<()> {
        let mut ticks = time::interval_at(time::Instant::now() + RENEW_INTERVAL, RENEW_INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            ticks.tick().await;
            PgTransfers
                .renew(self.db.pool(), lease, TRANSFER_LEASE_SECONDS)
                .await?;
        }
    }

    async fn prepare_and_commit(&self, lease: &Lease, destinations: &Destinations) -> Result<()> {
        let mut receipts = Vec::<Receipt>::new();
        let mut views = Vec::<TransferViewUpdate>::new();
        let mut trees = Vec::<PreparedTree>::with_capacity(destinations.source_shards.len());
        let attempt = TransferAttempt {
            transfer_id: lease.id,
            attempt: lease.attempt,
            owner: lease.owner.clone(),
        };
        for (&project_id, &shard) in &destinations.source_shards {
            let value = self
                .storage
                .prepare_release_tree(
                    ShardId(shard),
                    &ReleaseTreeRequest {
                        attempt: attempt.clone(),
                        target_project_id: project_id,
                    },
                )
                .await?;
            trees.push(serde_json::from_value(value).context("decode prepared release tree")?);
        }
        for &shard in &destinations.repository_shards {
            let value = self
                .storage
                .prepare_transfer_views(ShardId(shard), &attempt)
                .await?;
            receipts.extend(
                serde_json::from_value::<Vec<Receipt>>(value["receipts"].clone())
                    .context("decode prepared binary receipts")?,
            );
            let prepared: Vec<PreparedView> = serde_json::from_value(value["views"].clone())
                .context("decode prepared stable views")?;
            views.extend(prepared.into_iter().map(|view| TransferViewUpdate {
                target: Target {
                    repository_id: view.repository_id,
                    arch: view.arch,
                },
                expected: Some(view.expected),
                manifest: view.manifest,
            }));
        }
        let pool = self.db.pool();
        PgTransfers.verify(pool, lease, &receipts, &trees).await?;
        let mut read_only_destination = false;
        let committed = PgTransfers
            .commit_checked_with_views(pool, lease, &views, async |tx, transfer, facts| {
                match transfer.plan.kind {
                    TransferKind::Aggregate => {
                        obsr_scheduler::check_aggregate_conditions(tx, transfer, facts).await
                    }
                    TransferKind::Release => match revalidate(tx, transfer, facts).await {
                        Ok(()) => Ok(()),
                        Err(RevalidationError::Transfer(error)) => Err(error),
                        Err(RevalidationError::ReadOnlyDestination) => {
                            // Abort inside the transaction; preserve the reason for the response.
                            read_only_destination = true;
                            Err(TransferError::Conflict)
                        }
                    },
                }
            })
            .await;
        if read_only_destination && matches!(committed, Err(TransferError::Conflict)) {
            return Err(RevalidationError::ReadOnlyDestination.into());
        }
        committed?;
        Ok(())
    }

    async fn finalize(&self, destinations: &Destinations, id: i64, attempt: i64) -> Result<()> {
        for &shard in &destinations.repository_shards {
            time::timeout(
                PEER_TIMEOUT,
                self.storage.finalize_transfer(ShardId(shard), id, attempt),
            )
            .await
            .context("artifact transfer view recovery ran out of time")??;
        }
        Ok(())
    }
}

fn rejects_plan(error: &anyhow::Error) -> bool {
    if read_only_destination(error)
        || matches!(
            error.downcast_ref::<TransferError>(),
            Some(TransferError::Conflict | TransferError::InvalidInput)
        )
    {
        return true;
    }
    let Some(ClientError::Http(peer)) = error.downcast_ref::<ClientError>() else {
        return false;
    };
    peer.body().is_some_and(|body| {
        matches!(
            (peer.status(), body.error.as_str()),
            (StatusCode::CONFLICT, "transfer_conflict")
                | (StatusCode::UNPROCESSABLE_ENTITY, "invalid_transfer")
        )
    })
}

fn read_only_destination(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<RevalidationError>(),
        Some(RevalidationError::ReadOnlyDestination)
    )
}

#[derive(Debug)]
struct Misdirected;

impl std::fmt::Display for Misdirected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("not the transfer's coordinator shard")
    }
}

impl std::error::Error for Misdirected {}

async fn execute(
    State(state): State<Coordinator>,
    _caller: ServiceCaller,
    Path(id): Path<i64>,
) -> Result<StatusCode, ApiError> {
    state
        .execute(id)
        .await
        .map(|()| StatusCode::NO_CONTENT)
        .map_err(|error| {
            let (status, code, message) = if error.is::<Misdirected>() {
                (
                    StatusCode::MISDIRECTED_REQUEST,
                    "wrong_shard",
                    "not the transfer's coordinator shard",
                )
            } else if read_only_destination(&error) {
                (
                    StatusCode::CONFLICT,
                    "release_stale",
                    "a release destination is now read-only",
                )
            } else if let Some(error) = error.downcast_ref::<TransferError>() {
                match error {
                    TransferError::InvalidInput => (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "invalid_transfer",
                        "invalid transfer manifest",
                    ),
                    TransferError::Conflict => (
                        StatusCode::CONFLICT,
                        "transfer_conflict",
                        "transfer precondition changed",
                    ),
                    TransferError::Fenced | TransferError::WriterBusy => (
                        StatusCode::CONFLICT,
                        "transfer_busy",
                        "transfer is in progress",
                    ),
                    TransferError::Database(sqlx::Error::RowNotFound) => (
                        StatusCode::NOT_FOUND,
                        "unknown_transfer",
                        "transfer does not exist",
                    ),
                    _ => (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "transfer_failed",
                        "artifact transfer failed",
                    ),
                }
            } else if let Some(ClientError::Http(peer)) = error.downcast_ref::<ClientError>()
                && matches!(
                    peer.status(),
                    StatusCode::CONFLICT | StatusCode::UNPROCESSABLE_ENTITY
                )
            {
                (
                    StatusCode::CONFLICT,
                    "transfer_conflict",
                    "transfer target rejected the prepared attempt",
                )
            } else {
                (
                    StatusCode::BAD_GATEWAY,
                    "transfer_unavailable",
                    "could not reach the transfer target",
                )
            };
            if status.is_server_error() {
                tracing::warn!(transfer_id = id, %error, "artifact transfer failed");
            }
            ApiError::new(status, code, message)
        })
}
