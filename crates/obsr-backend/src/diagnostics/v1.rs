//! Version 1 of the internal operator diagnostics contract.

use serde::Serialize;
use thiserror::Error;
use time::OffsetDateTime;

use crate::{Backend, BuildInfoService};

mod dispatcher;
mod failures;
mod health;
mod metrics;
mod scheduler;
pub use dispatcher::{
    DispatcherFilter, DispatcherJob, DispatcherJobState, DispatcherQueue, DispatcherWorker,
    WorkerReachability,
};
pub use failures::{ExitStage, FailureKind, FailureLogState, FailureMarker, Failures};
pub use health::{
    DaemonHealth, DaemonRole, HeartbeatGroup, MAX_STORAGE_PAGE, ProbeCounts, ProbeState, RoleProbe,
    SchedulerQueueAge, ShardHealth, StorageFilter, StorageKind, StoragePressure, StorageVolume,
    VolumeCapacity,
};
pub use metrics::{
    MetricComponent, MetricObservation, MetricUnit, MetricWindow, PrometheusMetrics,
};
pub use scheduler::{BuildInfoObservation, Explain, JobReference, SchedulerQueue};

/// Freshness of a constituent read model. Missing evidence is not a zero or an offline state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceState {
    /// Usable evidence from the indicated observation.
    Fresh,
    /// Evidence was observed but has expired or no longer describes the requested version.
    Stale,
    /// The source was not configured, could not be read, or had no matching evidence.
    Unavailable,
}

/// Provenance for a single read model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Source {
    /// Stable source name, never an address.
    pub name: &'static str,
    /// Timestamp furnished by the read model, if known.
    #[serde(with = "time::serde::rfc3339::option")]
    pub observed_at: Option<OffsetDateTime>,
    /// Whether the observation can be used.
    pub state: SourceState,
}

impl Source {
    fn new(name: &'static str, observed_at: Option<OffsetDateTime>, state: SourceState) -> Self {
        Self {
            name,
            observed_at,
            state,
        }
    }
}

/// An operator read with per-source provenance and an optional exclusive page boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Snapshot<T, C = ()> {
    /// Time the facade assembled the response.
    #[serde(with = "time::serde::rfc3339")]
    pub as_of: OffsetDateTime,
    /// Sources used or missing in this observation.
    pub sources: Vec<Source>,
    /// Filtered evidence.
    pub data: T,
    /// At least one constituent source was stale or unavailable.
    pub partial: bool,
    /// Internal page boundary. The API must bind and sign its public cursor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<C>,
    /// Caller-provided correlation ID.
    pub trace_id: String,
}

/// Safe failure classes for an API to map without exposing source errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum DiagnosticError {
    /// A filter, limit, or cursor was invalid.
    #[error("invalid diagnostic query")]
    InvalidInput,
    /// The specified target or attempt does not exist.
    #[error("diagnostic target not found")]
    NotFound,
    /// A required source was unavailable or returned invalid data.
    #[error("diagnostic source unavailable")]
    Unavailable,
}

/// Per-request access to diagnostic read models. This does not perform authorization.
#[derive(Debug, Clone, Copy)]
pub struct Diagnostics<'a> {
    backend: &'a Backend,
    buildinfo: Option<&'a BuildInfoService>,
    metrics: Option<&'a PrometheusMetrics>,
    trace_id: &'a str,
}

impl<'a> Diagnostics<'a> {
    /// Borrows configured sources and a trusted request correlation ID.
    #[must_use]
    pub fn new(
        backend: &'a Backend,
        buildinfo: Option<&'a BuildInfoService>,
        trace_id: &'a str,
    ) -> Self {
        Self {
            backend,
            buildinfo,
            metrics: None,
            trace_id,
        }
    }

    /// Enables historical metrics from a preconfigured monitoring service.
    #[must_use]
    pub fn with_metrics(mut self, metrics: &'a PrometheusMetrics) -> Self {
        self.metrics = Some(metrics);
        self
    }

    fn snapshot<T, C>(
        &self,
        data: T,
        sources: Vec<Source>,
        next_cursor: Option<C>,
    ) -> Snapshot<T, C> {
        let partial = sources
            .iter()
            .any(|source| source.state != SourceState::Fresh);
        Snapshot {
            as_of: OffsetDateTime::now_utc(),
            sources,
            data,
            partial,
            next_cursor,
            trace_id: self.trace_id.to_owned(),
        }
    }
}
