//! Durable build jobs, scheduler state, worker registrations, and result indexes.

pub mod aggregate;
mod badhost;
pub mod binaries;
pub mod diagnostic_queue;
pub mod diagnostics;
pub mod history;
pub mod jobs;
pub mod meta;
pub mod policies;
pub mod profiles;
pub mod provenance;
pub mod prpa_state;
pub mod reservations;
pub mod scc;
pub mod scheduling;
pub mod sizing_pools;
pub mod success_meta;
pub mod telemetry;
pub mod transfers;
pub mod workers;

use obsr_model::types::{Arch, Prpa};
use sqlx::{PgConnection, PgTransaction};

use crate::advisory;
use crate::leader::{self, FenceError};
use crate::pool::Db;

const REPOSITORY_WRITER: &str = "repository-writer";

fn repository_writer_name(repository_id: i64, arch: &Arch) -> String {
    format!("{repository_id}/{arch}")
}

/// Serializes writers of ordinary package results for this target until transaction end.
///
/// # Errors
///
/// Returns a database error if the lock cannot be acquired.
pub async fn lock_repository_writer(
    tx: &mut PgTransaction<'_>,
    target: &Target,
) -> Result<(), BuildError> {
    let name = repository_writer_name(target.repository_id, &target.arch);
    advisory::xact_lock(tx, REPOSITORY_WRITER, &name).await?;
    Ok(())
}

pub(crate) async fn try_lock_repository_writer(
    tx: &mut PgTransaction<'_>,
    repository_id: i64,
    arch: &Arch,
) -> Result<bool, sqlx::Error> {
    let name = repository_writer_name(repository_id, arch);
    advisory::try_xact_lock(tx, REPOSITORY_WRITER, &name).await
}

/// Tries the repository writer lock on a dedicated session for journal replay.
///
/// # Errors
///
/// Returns a database error if the lock cannot be checked.
pub async fn try_fence_repository_writer(
    db: &Db,
    target: &Target,
) -> Result<Option<advisory::SessionLock>, BuildError> {
    let name = repository_writer_name(target.repository_id, &target.arch);
    Ok(advisory::try_session_lock(db, REPOSITORY_WRITER, &name).await?)
}

/// The durable repository and architecture of a build target.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    /// Repository ID, stable across in-place project metadata updates.
    pub repository_id: i64,
    /// Target architecture.
    pub arch: Arch,
}

/// The owning project and OBS names of a currently configured build target.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TargetInfo {
    /// ID of the project that owns the repository.
    pub project_id: i64,
    /// Current project, repository, and architecture names.
    pub prpa: Prpa,
}

/// Identifies the scheduler leadership generation for an architecture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerEpoch {
    /// Architecture owned by this leader.
    pub arch: Arch,
    /// Epoch obtained from the leader elector.
    pub epoch: i64,
}

impl SchedulerEpoch {
    /// The election name used by both scheduler replicas and fenced writers.
    #[must_use]
    pub fn election_name(arch: &Arch) -> String {
        format!("scheduler:{arch}")
    }

    pub(super) async fn fence_arch(
        &self,
        tx: &mut PgTransaction<'_>,
        arch: &Arch,
    ) -> Result<(), BuildError> {
        if &self.arch != arch {
            return Err(BuildError::Fenced);
        }
        self.fence(tx).await
    }

    /// Fence scheduler writes such as `repo.finished` in this transaction.
    /// The caller must restrict subsequent writes to this epoch's architecture.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::Fenced`] for stale leadership, or a database error.
    pub async fn fence(&self, tx: &mut PgTransaction<'_>) -> Result<(), BuildError> {
        leader::fence(tx, &Self::election_name(&self.arch), self.epoch)
            .await
            .map_err(BuildError::from)
    }
}

/// Global dispatcher leadership generation for recovering expired builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReaperEpoch {
    /// Epoch obtained from the leader elector.
    pub epoch: i64,
}

impl ReaperEpoch {
    /// Election shared by all dispatcher replicas.
    pub const ELECTION_NAME: &'static str = "dispatcher:reaper";

    async fn fence(&self, tx: &mut PgTransaction<'_>) -> Result<(), BuildError> {
        leader::fence(tx, Self::ELECTION_NAME, self.epoch)
            .await
            .map_err(BuildError::from)
    }
}

impl From<FenceError> for BuildError {
    fn from(error: FenceError) -> Self {
        match error {
            FenceError::Fenced => Self::Fenced,
            FenceError::Database(error) => Self::Database(error),
        }
    }
}

/// Failure to read or change durable build state.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BuildError {
    /// PostgreSQL could not perform the operation.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    /// The leader epoch or worker lease no longer authorizes the operation.
    #[error("build write fenced")]
    Fenced,
    /// The requested state transition is not allowed.
    #[error("invalid build state transition")]
    InvalidTransition,
    /// The operation conflicts with existing build state.
    #[error("conflicting build state")]
    Conflict,
    /// A supplied value is outside the supported domain.
    #[error("invalid build input")]
    InvalidInput,
    /// A required signing result was missing or inconsistent with the submission.
    #[error("invalid signed outputs: {0}")]
    InvalidSignedOutputs(&'static str),
    /// A stored or supplied JSON document could not be encoded or decoded.
    #[error(transparent)]
    Encoding(#[from] serde_json::Error),
    /// A stored domain identifier did not satisfy the wire model.
    #[error(transparent)]
    Name(#[from] obsr_model::types::NameError),
}

/// Resolves a currently configured repository and architecture by OBS names.
///
/// # Errors
///
/// Returns a database error if the lookup fails.
pub async fn resolve_target(
    connection: &mut PgConnection,
    prpa: &Prpa,
) -> Result<Option<Target>, BuildError> {
    let id = sqlx::query_scalar!(
        "SELECT r.id FROM projects p JOIN repositories r ON r.project_id = p.id
         JOIN repository_architectures ra ON ra.repository_id = r.id
         WHERE p.name = $1 AND p.deleted_at IS NULL AND r.name = $2 AND ra.arch = $3",
        prpa.project().as_str(),
        prpa.repository().as_str(),
        prpa.arch().as_str(),
    )
    .fetch_optional(connection)
    .await?;
    Ok(id.map(|repository_id| Target {
        repository_id,
        arch: prpa.arch().clone(),
    }))
}

/// Pins the active named target and shard assignment for a guarded repository write.
///
/// # Errors
///
/// Returns a database error if the target identity cannot be checked or locked.
pub async fn lock_local_target(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    prpa: &Prpa,
    shard_id: i64,
) -> Result<bool, BuildError> {
    let current = sqlx::query_scalar!(
        "SELECT r.id FROM projects p JOIN repositories r ON r.project_id = p.id
         JOIN repository_architectures ra ON ra.repository_id = r.id
         WHERE r.id = $1 AND ra.arch = $2 AND p.name = $3 AND r.name = $4
           AND p.repo_shard_id = $5 AND p.deleted_at IS NULL
         FOR SHARE OF p, r, ra",
        target.repository_id,
        prpa.arch().as_str(),
        prpa.project().as_str(),
        prpa.repository().as_str(),
        shard_id,
    )
    .fetch_optional(&mut **tx)
    .await?;
    Ok(current.is_some())
}

/// Looks up the current project and OBS names for a durable build target.
///
/// Returns `None` if the repository no longer exists, the architecture is not
/// configured for it, or the owning project is deleted.
///
/// # Errors
///
/// Returns [`BuildError::Database`] if the lookup fails or [`BuildError::Name`]
/// if a stored project or repository name is invalid.
pub async fn describe_target(
    connection: &mut PgConnection,
    target: &Target,
) -> Result<Option<TargetInfo>, BuildError> {
    let row = sqlx::query!(
        "SELECT p.id AS project_id, p.name AS project_name, r.name AS repository_name
         FROM repositories r
         JOIN projects p ON p.id = r.project_id AND p.deleted_at IS NULL
         JOIN repository_architectures ra ON ra.repository_id = r.id AND ra.arch = $2
         WHERE r.id = $1",
        target.repository_id,
        target.arch.as_str(),
    )
    .fetch_optional(connection)
    .await?;
    row.map(|row| {
        Ok(TargetInfo {
            project_id: row.project_id,
            prpa: Prpa::new(
                row.project_name.try_into()?,
                row.repository_name.try_into()?,
                target.arch.clone(),
            ),
        })
    })
    .transpose()
}
