use obsr_db::build::BuildError;
use obsr_db::build::workers::{component_registrations, is_component_version};
use obsr_db::redis::{RedisOp, best_effort};
use obsr_model::types::Arch;
use time::OffsetDateTime;

use crate::{Backend, BackendError};

/// Worker reachability as observed through dispatcher session heartbeats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerComponentStatus {
    /// The current registration has a recent heartbeat.
    Online,
    /// The cache is reachable but has no recent heartbeat for this registration.
    Offline,
    /// The registration predates component reporting, or the cache is unavailable.
    Unknown,
}

/// A workspace dependency reported by a worker.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct WorkerComponentCrate {
    /// Cargo package name.
    pub name: String,
    /// Cargo package version.
    pub version: String,
}

/// Registered worker information for the Components view, not scheduling state.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct WorkerComponent {
    /// Registered instance ID.
    pub worker_id: String,
    /// Native host architecture.
    pub host_arch: Arch,
    /// Advertised build slots.
    pub slots: u32,
    /// Most recently registered valid worker version.
    pub version: Option<String>,
    /// Twelve lowercase commit digits, when the worker reported them.
    pub git_commit: Option<String>,
    /// Internal workspace dependencies.
    pub crates: Vec<WorkerComponentCrate>,
    /// Last valid session heartbeat, in UTC.
    pub last_seen_at: Option<OffsetDateTime>,
    /// Availability for display; unrelated to eligibility for job assignment.
    pub status: WorkerComponentStatus,
}

impl Backend {
    /// Reads Worker Components data, ordered by registered instance ID.
    ///
    /// PostgreSQL supplies the registered workers and fences off cache entries
    /// from previous sessions. Valkey unavailability leaves the registrations
    /// visible, with reachability unknown.
    ///
    /// # Errors
    ///
    /// Returns an error if the PostgreSQL worker registry cannot be read.
    pub async fn worker_components(&self) -> Result<Vec<WorkerComponent>, BackendError> {
        let workers = {
            let mut connection = self.db.pool().acquire().await.map_err(BuildError::from)?;
            component_registrations(&mut connection).await?
        };
        let snapshots = if let Some(redis) = &self.redis {
            let ids: Vec<_> = workers.iter().map(|row| row.worker_id.as_str()).collect();
            best_effort(
                RedisOp::WorkerBuildSnapshots,
                redis.worker_build_snapshots(&ids).await,
            )
        } else {
            None
        };
        let cache_available = snapshots.is_some();
        let mut snapshots = snapshots.unwrap_or_default().into_iter();
        Ok(workers
            .into_iter()
            .map(|row| {
                let snapshot = snapshots
                    .next()
                    .flatten()
                    .filter(|snapshot| Some(snapshot.generation) == row.generation);
                let status = match &snapshot {
                    Some(snapshot) if snapshot.online => WorkerComponentStatus::Online,
                    _ if cache_available && row.generation.is_some() => {
                        WorkerComponentStatus::Offline
                    }
                    _ => WorkerComponentStatus::Unknown,
                };
                let last_seen_at = snapshot.as_ref().and_then(|value| value.last_seen_at);
                let (git_commit, crates) = snapshot.and_then(|value| value.metadata).map_or_else(
                    || (None, Vec::new()),
                    |metadata| {
                        (
                            Some(metadata.git_commit),
                            metadata
                                .crates
                                .into_iter()
                                .map(|item| WorkerComponentCrate {
                                    name: item.name,
                                    version: item.version,
                                })
                                .collect(),
                        )
                    },
                );
                WorkerComponent {
                    worker_id: row.worker_id,
                    host_arch: row.host_arch,
                    slots: row.slots,
                    version: is_component_version(&row.worker_version)
                        .then_some(row.worker_version),
                    git_commit,
                    crates,
                    last_seen_at,
                    status,
                }
            })
            .collect())
    }
}
