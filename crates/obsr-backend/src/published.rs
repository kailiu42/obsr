use std::future::Future;

use obsr_db::advisory;
use obsr_db::build::{Target, resolve_target};
use obsr_db::publish::{
    PgPublishWithdrawals, PgPublishedRepos, PublishError, PublishState,
    PublishWithdrawalRepository, PublishedRepo, PublishedRepoRepository,
};
use obsr_db::source::meta::RepositorySpec;
use obsr_db::source::projects::{PgProjects, Project, ProjectRepository};
use obsr_db::tasks::{self, NewTask};
use obsr_model::types::{Arch, FileName, MultibuildName, ProjectName, Prp, Prpa, RepoName};
use reqwest::{StatusCode, header};
use serde_json::json;
use sqlx::{PgConnection, PgTransaction};

use crate::{Backend, BackendError, ByteRange, Download};

const PUBLISH_REQUEST: &str = "publish-request";

/// A child of a published repository directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedListEntry {
    /// Basename relative to the requested directory.
    pub name: String,
    /// Whether this entry can itself be listed.
    pub directory: bool,
    /// Length in bytes, or zero for directories.
    pub size: u64,
}

/// The outcome of a conditional published file request.
#[derive(Debug)]
pub enum PublishedDownload {
    /// A complete or ranged representation.
    File(Download),
    /// The caller's validator matched. No body was transferred.
    NotModified {
        /// The current quoted validator, for the downstream HTTP response.
        etag: String,
    },
}

/// Access to published snapshots after the caller has authorized the project.
pub trait PublishedRepos: Send + Sync {
    /// Returns the latest operation, or `None` if publishing has never begun
    /// or the latest publication succeeded without any binaries.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown repository or a failed database read.
    fn status(
        &self,
        prp: &Prp,
    ) -> impl Future<Output = Result<Option<PublishedRepo>, BackendError>> + Send;

    /// Lists configured repositories that still have a serving snapshot, in metadata order.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown project or a failed database read.
    fn list_repositories(
        &self,
        project: &ProjectName,
    ) -> impl Future<Output = Result<Vec<RepoName>, BackendError>> + Send;

    /// Lists one directory. An empty path selects the repository root.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory is absent or storage fails.
    fn list(
        &self,
        prp: &Prp,
        path: &[FileName],
    ) -> impl Future<Output = Result<Vec<PublishedListEntry>, BackendError>> + Send;

    /// Opens a published file with optional byte range and `If-None-Match` validators.
    ///
    /// # Errors
    ///
    /// Returns an error for missing files, unsatisfiable ranges or storage failures.
    fn open(
        &self,
        prp: &Prp,
        path: &[FileName],
        range: Option<ByteRange>,
        if_none_match: Option<&str>,
    ) -> impl Future<Output = Result<PublishedDownload, BackendError>> + Send;

    /// Withdraws earlier publication requests and queues removal of the shard's pointer.
    ///
    /// # Errors
    ///
    /// Returns an error if the repository is unknown or the transaction cannot commit.
    fn unpublish(&self, prp: &Prp) -> impl Future<Output = Result<(), BackendError>> + Send;

    /// Withdraws exact package names on one or all configured architectures
    /// until their binary index advances. An empty list selects the entire
    /// architecture; no filters delegates to [`Self::unpublish`].
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown repository or architecture, or a failed transaction.
    fn unpublish_selected(
        &self,
        prp: &Prp,
        arch: Option<&Arch>,
        packages: &[MultibuildName],
    ) -> impl Future<Output = Result<(), BackendError>> + Send;
}

impl PublishedRepos for Backend {
    async fn status(&self, prp: &Prp) -> Result<Option<PublishedRepo>, BackendError> {
        let mut tx = self
            .db
            .pool()
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await
            .map_err(PublishError::from)?;
        let project = project(&mut tx, prp.project()).await?;
        let (id, _) = repository(&mut tx, project.id, prp).await?;
        let row = PgPublishedRepos.get(&mut tx, id).await?;
        tx.commit().await.map_err(PublishError::from)?;
        Ok(row.filter(|repo| repo.state != PublishState::Published || !repo.served_empty))
    }

    async fn list_repositories(&self, name: &ProjectName) -> Result<Vec<RepoName>, BackendError> {
        let mut tx = self
            .db
            .pool()
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await
            .map_err(PublishError::from)?;
        let project = project(&mut tx, name).await?;
        let metadata = PgProjects.load_meta(&mut tx, project.id).await?;
        let mut repositories = Vec::new();
        for repo in metadata.children.repositories {
            let Some(id) = resolve(&mut tx, name, &repo).await? else {
                continue;
            };
            if PgPublishedRepos
                .get(&mut tx, id)
                .await?
                .is_some_and(|row| row.current_snapshot.is_some())
            {
                repositories.push(repo.name);
            }
        }
        tx.commit().await.map_err(PublishError::from)?;
        Ok(repositories)
    }

    async fn list(
        &self,
        prp: &Prp,
        path: &[FileName],
    ) -> Result<Vec<PublishedListEntry>, BackendError> {
        let entries = self
            .storage
            .list_published(prp, path)
            .await
            .map_err(BackendError::storage)?;
        Ok(entries
            .into_iter()
            .map(|entry| PublishedListEntry {
                name: entry.name,
                directory: entry.directory,
                size: entry.size,
            })
            .collect())
    }

    async fn open(
        &self,
        prp: &Prp,
        path: &[FileName],
        range: Option<ByteRange>,
        if_none_match: Option<&str>,
    ) -> Result<PublishedDownload, BackendError> {
        let response = self
            .storage
            .get_published(prp, path, range.map(ByteRange::into_storage), if_none_match)
            .await
            .map_err(BackendError::storage)?;
        if response.status() == StatusCode::NOT_MODIFIED {
            let etag = response
                .headers()
                .get(header::ETAG)
                .and_then(|value| value.to_str().ok())
                .ok_or_else(|| BackendError::invalid_header(header::ETAG))?;
            return Ok(PublishedDownload::NotModified {
                etag: etag.to_owned(),
            });
        }
        Download::from_response(response).map(PublishedDownload::File)
    }

    async fn unpublish(&self, prp: &Prp) -> Result<(), BackendError> {
        let (mut tx, project, id, _) = self.lock_publication(prp).await?;
        // A completion can be in the outbox even before the first round or
        // between withdrawals. Advance the fence through legal transitions;
        // the intermediate Publishing state is never externally visible.
        let generation = match PgPublishedRepos.get(&mut tx, id).await? {
            Some(row) if row.state != PublishState::Unpublished => row.generation,
            _ => PgPublishedRepos.begin(&mut tx, id).await?,
        };
        PgPublishedRepos.unpublish(&mut tx, id, generation).await?;
        enqueue(
            &mut tx,
            &project,
            "reconcile",
            json!({ "repository_id": id }),
        )
        .await?;
        tx.commit().await.map_err(PublishError::from)?;
        Ok(())
    }

    async fn unpublish_selected(
        &self,
        prp: &Prp,
        arch: Option<&Arch>,
        packages: &[MultibuildName],
    ) -> Result<(), BackendError> {
        if arch.is_none() && packages.is_empty() {
            return self.unpublish(prp).await;
        }
        let (mut tx, project, id, mut arches) = self.lock_publication(prp).await?;
        if let Some(selected) = arch {
            arches.retain(|a| a == selected);
            if arches.is_empty() {
                return Err(BackendError::not_found());
            }
        }
        let packages = (!packages.is_empty()).then_some(packages);
        for arch in arches {
            let target = Target {
                repository_id: id,
                arch,
            };
            PgPublishWithdrawals
                .withdraw(&mut tx, &target, packages)
                .await?;
        }
        if let Some(row) = PgPublishedRepos.get(&mut tx, id).await?
            && row.state != PublishState::Unpublished
            && row.current_snapshot.is_some()
        {
            enqueue(
                &mut tx,
                &project,
                "publish",
                json!({ "repository_id": id, "fence": row.generation }),
            )
            .await?;
        }
        tx.commit().await.map_err(PublishError::from)?;
        Ok(())
    }
}

impl Backend {
    async fn lock_publication(
        &self,
        prp: &Prp,
    ) -> Result<(PgTransaction<'static>, Project, i64, Vec<Arch>), BackendError> {
        let (project_id, id) = {
            let mut conn = self.db.pool().acquire().await.map_err(PublishError::from)?;
            let owner = project(&mut conn, prp.project()).await?;
            (owner.id, repository(&mut conn, owner.id, prp).await?.0)
        };
        let mut tx = self
            .db
            .pool()
            .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await
            .map_err(PublishError::from)?;
        advisory::xact_lock(&mut tx, PUBLISH_REQUEST, &id.to_string())
            .await
            .map_err(PublishError::from)?;
        // Reject a replacement that acquired the same name while we waited.
        let project = PgProjects.lock(&mut tx, project_id).await?;
        let (current, arches) = repository(&mut tx, project_id, prp).await?;
        if current != id {
            return Err(BackendError::not_found());
        }
        Ok((tx, project, id, arches))
    }
}

async fn enqueue(
    tx: &mut PgTransaction<'_>,
    project: &Project,
    kind: &str,
    payload: serde_json::Value,
) -> Result<(), BackendError> {
    let queue = format!("publish:{}", project.repo_shard_id);
    let mut task = NewTask::new(&queue, kind, &payload);
    task.max_attempts = i32::MAX;
    tasks::enqueue(tx, &task).await?;
    Ok(())
}

async fn project(conn: &mut PgConnection, name: &ProjectName) -> Result<Project, BackendError> {
    PgProjects
        .get_by_name(conn, name)
        .await?
        .ok_or_else(BackendError::not_found)
}

async fn repository(
    conn: &mut PgConnection,
    project_id: i64,
    prp: &Prp,
) -> Result<(i64, Vec<Arch>), BackendError> {
    let metadata = PgProjects.load_meta(conn, project_id).await?;
    let repo = metadata
        .children
        .repositories
        .into_iter()
        .find(|repo| &repo.name == prp.repository())
        .ok_or_else(BackendError::not_found)?;
    resolve(conn, prp.project(), &repo)
        .await?
        .map(|id| (id, repo.architectures))
        .ok_or_else(BackendError::not_found)
}

// All configured architectures resolve to the same repository identity.
async fn resolve(
    conn: &mut PgConnection,
    project: &ProjectName,
    repo: &RepositorySpec,
) -> Result<Option<i64>, BackendError> {
    let Some(arch) = repo.architectures.first() else {
        return Ok(None);
    };
    let target = Prpa::new(project.clone(), repo.name.clone(), arch.clone());
    let id = resolve_target(conn, &target)
        .await?
        .ok_or_else(BackendError::not_found)?
        .repository_id;
    Ok(Some(id))
}
