//! Live lease fencing and the runner's storage transport.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use obsr_db::egress::{self, EgressEntry};
use obsr_db::lease::Claim;
use obsr_db::pool::Db;
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::source::revisions::{PgSources, RevisionSelector, SourceRepository};
use obsr_db::source::scm::{
    self,
    queue::{self, PgScmQueue, ScmClaim, ScmError},
};
use obsr_db::source::services::{self, AttemptIdentity, CheckedAttempt, RunSelector, RunState};
use obsr_db::storage::{PgStorageShards, ShardKind as DbShardKind, StorageShardRepository};
use obsr_db::tasks::{PgTaskQueue, Task, TaskError};
use obsr_db::yocto::projects as yocto_projects;
use obsr_model::scm::CommitSha;
use obsr_model::service::ServiceRunId;
use obsr_model::types::{Attempt, FileName, ProjectName};
use obsr_model::yocto::YoctoRole;
use obsr_storage_client::v1::services::{
    ServiceAttempt, ServiceFinishOutcome, ServiceFinishRequest, ServiceManifest, ServiceOutputFile,
};
use obsr_storage_client::{
    CatalogError, CatalogFuture, ClientError, ProjectPlacement, RunnerClient, ServiceToken,
    ShardCatalog, ShardEndpoint, ShardId, ShardKind, ShardRouter,
};
use reqwest::Response;
use serde_json::Value;
use tokio::fs::File;
use tokio_util::io::ReaderStream;

const LEASE: Duration = Duration::from_secs(30);

/// Shared queue and source storage access for the authenticated runner.
#[derive(Clone)]
pub(crate) struct Storage(Arc<Inner>);

struct Inner {
    db: Db,
    queue: PgTaskQueue,
    owner: String,
    client: RunnerClient,
}

impl Storage {
    pub(crate) fn new(db: Db, owner: String, token: PathBuf) -> Result<Self> {
        let router = ShardRouter::new(Arc::new(PgCatalog(db.clone())));
        let client = RunnerClient::new(router, ServiceToken::new(token))
            .map_err(|_| anyhow!("initialize source service storage client"))?;
        Ok(Self(Arc::new(Inner {
            queue: PgTaskQueue::new(&db),
            db,
            owner,
            client,
        })))
    }

    pub(crate) async fn claim(&self) -> Result<Option<Claim<Task>>> {
        let mut claims = self
            .0
            .queue
            .claim(services::QUEUE, 1, LEASE, &self.0.owner)
            .await
            .map_err(|_| anyhow!("claim source service task"))?;
        Ok(claims.pop())
    }

    pub(crate) async fn renew(&self, claim: &Claim<Task>) -> Result<()> {
        self.0
            .queue
            .renew(claim, LEASE)
            .await
            .map_err(|error| match error {
                TaskError::LeaseLost(lost) => anyhow::Error::new(lost),
                _ => anyhow!("renew source service task lease"),
            })?;
        Ok(())
    }

    pub(crate) async fn open(&self, claim: &Claim<Task>) -> Result<Run> {
        let attempt = service_attempt(claim)?;
        let (checked, frozen) = {
            let mut conn = self
                .0
                .db
                .pool()
                .acquire()
                .await
                .map_err(|_| anyhow!("acquire source service database connection"))?;
            let checked = services::check_attempt(&mut conn, self.identity(attempt))
                .await
                .map_err(attempt_error)?;
            let frozen = services::get(&mut conn, RunSelector::Id(attempt.run_id))
                .await
                .map_err(|_| anyhow!("read frozen source service run"))?
                .context("frozen source service run is missing")?;
            // Srcstore enqueues in the transaction that creates this numbered
            // revision. Both timestamps come from PostgreSQL. Observe age at
            // dequeue (including retries), not an estimate of unseen backlog.
            let revision = tokio::time::timeout(
                Duration::from_secs(1),
                PgSources.get_revision(
                    &mut conn,
                    checked.package_id,
                    RevisionSelector::Number(checked.rev),
                ),
            )
            .await;
            if let Ok(Ok(Some(revision))) = revision {
                let age = claim.lease_expires_at - LEASE - revision.time;
                metrics::histogram!("obsr_service_queue_age_at_claim_seconds")
                    .record(age.as_seconds_f64().max(0.0));
            }
            (checked, frozen)
        };
        ensure!(
            frozen.task_id == Some(attempt.task_id)
                && frozen.state == RunState::Running
                && frozen.package_id == checked.package_id
                && frozen.revision_id == checked.revision_id
                && frozen.plan_digest == checked.plan_digest,
            "frozen source service run no longer matches the claim"
        );
        let shard = ShardId(checked.src_shard_id);
        let manifest = self
            .0
            .client
            .manifest(shard, attempt)
            .await
            .map_err(storage_error)
            .context("get source service manifest")?;
        validate_manifest_identity(&checked, &manifest)?;
        // The database hashes the plan together with the frozen project versions.
        // Comparing the canonical stored digest and the exact stored plan checks
        // both independently of the shard's manifest and its echoed digest.
        ensure!(
            manifest.plan == frozen.plan,
            "source service manifest does not match the frozen plan"
        );
        Ok(Run {
            manifest,
            storage: self.clone(),
            shard,
            attempt,
        })
    }

    pub(crate) fn scm_queue(&self) -> PgScmQueue {
        PgScmQueue::new(&self.0.db)
    }

    pub(crate) async fn egress_origins(&self) -> Result<Vec<EgressEntry>, LayerSourceError> {
        let mut conn = self
            .0
            .db
            .pool()
            .acquire()
            .await
            .map_err(|_| LayerSourceError::Unavailable)?;
        egress::list(&mut conn)
            .await
            .map_err(|_| LayerSourceError::Unavailable)
    }

    pub(crate) async fn claim_scm(
        &self,
        queue: &PgScmQueue,
        slots: u32,
    ) -> Result<Vec<ScmClaim>, ScmError> {
        queue.claim(slots, LEASE, &self.0.owner).await
    }

    pub(crate) async fn renew_scm(
        &self,
        queue: &PgScmQueue,
        claim: &ScmClaim,
    ) -> Result<(), ScmError> {
        queue.renew(claim, LEASE).await?;
        Ok(())
    }

    pub(crate) async fn scm_source(&self, claim: &ScmClaim) -> Result<ScmSource, LayerSourceError> {
        use LayerSourceError::{LeaseLost, Unavailable};

        let mut conn = self.0.db.pool().acquire().await.map_err(|_| Unavailable)?;
        let active = queue::find_claim(&mut conn, claim.id, claim.attempt, &self.0.owner)
            .await
            .map_err(LayerSourceError::from_scm)?;
        if active.claim.item != claim.item {
            return Err(LeaseLost);
        }
        let project = claim.item.project_id;
        let package = claim.item.package_id;
        let source = scm::find_source(&mut conn, project, package)
            .await
            .map_err(LayerSourceError::from_scm)?
            .filter(|source| source.id == claim.id && source.url == claim.item.url)
            .ok_or(LeaseLost)?;
        let mode = if let Some(package) = package {
            let projectscmsync = if scm::find_source(&mut conn, project, None)
                .await
                .map_err(LayerSourceError::from_scm)?
                .is_some()
            {
                PgPackages
                    .load_meta(&mut conn, package)
                    .await
                    .map_err(|_| Unavailable)?
                    .fields
                    .url
            } else {
                None
            };
            ScmMode::Package { projectscmsync }
        } else if yocto_projects::by_project(&mut conn, project)
            .await
            .map_err(|_| Unavailable)?
            .is_some_and(|row| matches!(row.role, YoctoRole::Layer | YoctoRole::Bitbake))
        {
            ScmMode::Layer
        } else {
            ScmMode::Project
        };
        Ok(ScmSource {
            shard: ShardId(active.src_shard_id),
            current: source.current_commit,
            mode,
        })
    }

    pub(crate) async fn finish_unchanged(
        &self,
        claim: &ScmClaim,
        commit: &CommitSha,
    ) -> Result<(), LayerSourceError> {
        use LayerSourceError::Unavailable;

        let mut tx = self.0.db.pool().begin().await.map_err(|_| Unavailable)?;
        PgProjects
            .lock(&mut tx, claim.item.project_id)
            .await
            .map_err(|_| Unavailable)?;
        queue::finish(&mut tx, claim, commit)
            .await
            .map_err(LayerSourceError::from_scm)?;
        tx.commit().await.map_err(|_| Unavailable)
    }

    pub(crate) fn runner(&self) -> &RunnerClient {
        &self.0.client
    }

    fn identity(&self, attempt: ServiceAttempt) -> AttemptIdentity<'_> {
        AttemptIdentity {
            run_id: attempt.run_id,
            task_id: attempt.task_id,
            attempt: obsr_db::lease::Attempt::new(attempt.attempt.get().cast_signed()),
            owner: &self.0.owner,
        }
    }
}

pub(crate) struct ScmSource {
    pub(crate) shard: ShardId,
    pub(crate) current: Option<CommitSha>,
    pub(crate) mode: ScmMode,
}

pub(crate) enum ScmMode {
    Layer,
    Project,
    Package { projectscmsync: Option<String> },
}

pub(crate) enum LayerSourceError {
    LeaseLost,
    Rejected,
    Unavailable,
}

impl LayerSourceError {
    fn from_scm(error: ScmError) -> Self {
        match error {
            ScmError::LeaseLost(_) => Self::LeaseLost,
            ScmError::CommitMismatch => Self::Rejected,
            _ => Self::Unavailable,
        }
    }
}

/// Validated manifest and the exact route authorized for a claimed attempt.
pub(crate) struct Run {
    pub manifest: ServiceManifest,
    storage: Storage,
    shard: ShardId,
    attempt: ServiceAttempt,
}

impl Run {
    pub(crate) async fn archive(&self) -> Result<Response> {
        let checked = {
            let mut conn = self
                .storage
                .0
                .db
                .pool()
                .acquire()
                .await
                .map_err(|_| anyhow!("acquire source service database connection"))?;
            services::check_attempt(&mut conn, self.storage.identity(self.attempt))
                .await
                .map_err(attempt_error)?
        };
        ensure!(
            self.shard == ShardId(checked.src_shard_id),
            "source service attempt changed storage shard"
        );
        validate_manifest_identity(&checked, &self.manifest)?;
        self.storage
            .0
            .client
            .archive(self.shard, self.attempt, &self.manifest.input)
            .await
            .map_err(storage_error)
            .context("open source service input archive")
    }

    pub(crate) async fn upload(
        &self,
        step: usize,
        name: &FileName,
        file: File,
    ) -> Result<ServiceOutputFile> {
        self.storage
            .0
            .client
            .upload(
                self.shard,
                self.attempt,
                &self.manifest.input,
                step,
                name,
                ReaderStream::new(file),
            )
            .await
            .map_err(storage_error)
            .context("stage source service output")
    }

    pub(crate) async fn finish(&self, outcome: ServiceFinishOutcome) -> Result<()> {
        let request = ServiceFinishRequest {
            project: self.manifest.project.clone(),
            package: self.manifest.package.clone(),
            input: self.manifest.input.clone(),
            outcome,
        };
        let client = &self.storage.0.client;
        let send = || {
            tokio::time::timeout(
                Duration::from_secs(4),
                client.finish(self.shard, self.attempt, &request),
            )
        };
        let result = match send().await {
            // A connection failure before sending is not ambiguous. A request
            // that lost its response can already have committed; replay it once
            // without a lease pre-check, since that commit settled the lease.
            Ok(Err(ClientError::Transport(error)))
                if !error.is_connect() && !error.is_builder() =>
            {
                send().await
            }
            Err(_) => send().await,
            result => result,
        };
        result
            .context("source service settlement timed out")?
            .map_err(storage_error)
            .context("settle source service attempt with storage")
    }
}

fn service_attempt(claim: &Claim<Task>) -> Result<ServiceAttempt> {
    ensure!(
        claim.item.queue == services::QUEUE && claim.item.kind == services::QUEUE,
        "unexpected source service task queue or kind"
    );
    let number = claim.attempt.number();
    ensure!(
        claim.id > 0 && number > 0,
        "invalid source service task identity"
    );
    Ok(ServiceAttempt {
        run_id: payload_run_id(&claim.item.payload)?,
        task_id: claim.id,
        attempt: Attempt::new(number.cast_unsigned()),
    })
}

fn payload_run_id(payload: &Value) -> Result<ServiceRunId> {
    payload
        .as_object()
        .filter(|fields| fields.len() == 1)
        .and_then(|fields| fields.get("run_id"))
        .and_then(Value::as_i64)
        .and_then(|id| ServiceRunId::new(id).ok())
        .context("invalid source service task payload")
}

fn validate_manifest_identity(checked: &CheckedAttempt, manifest: &ServiceManifest) -> Result<()> {
    ensure!(
        manifest.project == checked.project
            && manifest.package == checked.package
            && manifest.rev == checked.rev
            && manifest.input.srcmd5 == checked.srcmd5
            && manifest.input.mark == checked.mark
            && manifest.input.plan_digest == checked.plan_digest,
        "source service manifest does not match the claimed input"
    );
    Ok(())
}

fn attempt_error(error: services::ServiceError) -> anyhow::Error {
    match error {
        services::ServiceError::LeaseLost => anyhow::Error::new(error),
        _ => anyhow!("validate source service task lease"),
    }
}

fn storage_error(error: ClientError) -> anyhow::Error {
    // Keep only protocol-level details; shard responses and transport sources
    // can contain addresses, submitted metadata, or credentials.
    match error {
        ClientError::Http(error) => anyhow!("source storage returned HTTP {}", error.status()),
        ClientError::Transport(_) => anyhow!("source storage transport failed"),
        ClientError::ServiceToken(_) => anyhow!("source storage credential unavailable or invalid"),
        ClientError::Routing(_) | ClientError::Route(_) | ClientError::Misdirected => {
            anyhow!("source storage routing failed")
        }
        ClientError::Metadata(_) | ClientError::MetadataTooLarge => {
            anyhow!("source storage returned invalid metadata")
        }
        _ => anyhow!("source storage request failed"),
    }
}

struct PgCatalog(Db);

impl ShardCatalog for PgCatalog {
    fn endpoints(&self) -> CatalogFuture<'_, Vec<ShardEndpoint>> {
        Box::pin(async {
            let mut conn = self.0.pool().acquire().await.map_err(CatalogError::new)?;
            PgStorageShards
                .list(&mut conn)
                .await
                .map_err(CatalogError::new)?
                .into_iter()
                .map(|row| {
                    Ok(ShardEndpoint {
                        id: ShardId(row.id),
                        kind: match row.kind {
                            DbShardKind::Src => ShardKind::Source,
                            DbShardKind::Repo => ShardKind::Repository,
                        },
                        name: row.name,
                        internal_url: row.internal_url.parse().map_err(CatalogError::new)?,
                        external_url: row.external_url.parse().map_err(CatalogError::new)?,
                    })
                })
                .collect()
        })
    }

    fn placement<'a>(
        &'a self,
        project: &'a ProjectName,
    ) -> CatalogFuture<'a, Option<ProjectPlacement>> {
        Box::pin(async move {
            let mut conn = self.0.pool().acquire().await.map_err(CatalogError::new)?;
            Ok(PgProjects
                .get_by_name(&mut conn, project)
                .await
                .map_err(CatalogError::new)?
                .map(|project| ProjectPlacement {
                    src: ShardId(project.src_shard_id),
                    repo: ShardId(project.repo_shard_id),
                }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::payload_run_id;
    use serde_json::json;

    #[test]
    fn payload_cannot_claim_a_run_with_an_alternate_shape() -> anyhow::Result<()> {
        assert_eq!(payload_run_id(&json!({"run_id": 42}))?.get(), 42);
        for payload in [
            json!([42]),
            json!({}),
            json!({"run_id": "42"}),
            json!({"run_id": 42.0}),
            json!({"run_id": 0}),
            json!({"run_id": -42}),
            json!({"run_id": u64::MAX}),
            json!({"run_id": 42, "shard": 3}),
        ] {
            assert!(payload_run_id(&payload).is_err(), "accepted {payload}");
        }
        Ok(())
    }
}
