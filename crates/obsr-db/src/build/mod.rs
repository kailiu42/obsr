//! Durable build jobs, scheduler state, worker registrations, and result indexes.

pub mod binaries;
pub mod history;
pub mod jobs;
pub mod meta;
pub mod prpa_state;
pub mod workers;

use obsr_model::types::{Arch, Prpa};
use sqlx::{PgConnection, PgTransaction};

use crate::leader::{self, FenceError};

/// The durable repository and architecture of a build target.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    /// Repository ID, stable across in-place project metadata updates.
    pub repository_id: i64,
    /// Target architecture.
    pub arch: Arch,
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

    pub(super) async fn fence(
        &self,
        tx: &mut PgTransaction<'_>,
        arch: &Arch,
    ) -> Result<(), BuildError> {
        if &self.arch != arch {
            return Err(BuildError::Fenced);
        }
        leader::fence(tx, &Self::election_name(arch), self.epoch)
            .await
            .map_err(|error| match error {
                FenceError::Fenced => BuildError::Fenced,
                FenceError::Database(error) => BuildError::Database(error),
            })
    }
}

/// Failure to read or change durable build state.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BuildError {
    /// PostgreSQL could not perform the operation.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    /// The scheduler epoch or worker lease no longer authorizes the operation.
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
