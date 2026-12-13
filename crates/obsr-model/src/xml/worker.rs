//! Worker and daemon snapshots returned by the status API.

use serde::{Deserialize, Serialize};

use super::Masked;
use crate::types::{Arch, MultibuildName, ProjectName, RepoName};

/// Status of OBS workers, scheduler queues, and daemons.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "workerstatus")]
pub struct WorkerStatus {
    /// Number of idle and building workers; omitted in daemon-only responses.
    #[serde(rename = "@clients", skip_serializing_if = "Option::is_none")]
    pub clients: Option<u64>,
    /// Workers available for another job.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub idle: Vec<IdleWorker>,
    /// Workers currently running a job.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub building: Vec<BuildingWorker>,
    /// Workers that have reported they are down.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub down: Vec<UnavailableWorker>,
    /// Workers the backend considers dead.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dead: Vec<UnavailableWorker>,
    /// Workers temporarily unavailable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub away: Vec<UnavailableWorker>,
    /// Waiting job counts by target architecture.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub waiting: Vec<WorkerJobCount>,
    /// Blocked job counts by target architecture.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<WorkerJobCount>,
    /// Scheduler build averages by target architecture.
    #[serde(rename = "buildavg", default, skip_serializing_if = "Vec::is_empty")]
    pub build_averages: Vec<WorkerBuildAverage>,
    /// Daemons grouped by partition; an unpartitioned deployment uses one unnamed entry.
    #[serde(rename = "partition", default, skip_serializing_if = "Vec::is_empty")]
    pub partitions: Vec<WorkerPartition>,
}

/// Worker that is ready to take a job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdleWorker {
    /// Upstream internal worker endpoint. Leave unset in OBSR responses.
    #[serde(rename = "@uri", skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// Identifier of the idle worker.
    #[serde(rename = "@workerid")]
    pub worker_id: String,
    /// Architecture of the worker host.
    #[serde(rename = "@hostarch")]
    pub host_arch: Arch,
}

/// Worker that is running a job for a package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildingWorker {
    /// Upstream internal worker endpoint. Leave unset in OBSR responses.
    #[serde(rename = "@uri", skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// Identifier of the worker building the package.
    #[serde(rename = "@workerid")]
    pub worker_id: String,
    /// Architecture of the worker host.
    #[serde(rename = "@hostarch")]
    pub host_arch: Arch,
    /// Project of the job.
    #[serde(rename = "@project")]
    pub project: Masked<ProjectName>,
    /// Repository of the job.
    #[serde(rename = "@repository")]
    pub repository: Masked<RepoName>,
    /// Package or multibuild flavor of the job.
    #[serde(rename = "@package")]
    pub package: Masked<MultibuildName>,
    /// Target architecture of the job, which may differ from the host.
    #[serde(rename = "@arch")]
    pub arch: Arch,
    /// Unix time at which the worker started the job.
    #[serde(rename = "@starttime")]
    pub start_time: u64,
    /// Whether OBS reports the job as hidden; omitted on the wire when false.
    #[serde(
        rename = "@hidden",
        default,
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub hidden: bool,
}

impl BuildingWorker {
    /// Marks the job hidden and masks its project, repository, and package.
    pub fn hide(&mut self) {
        self.hidden = true;
        self.project = Masked::Hidden;
        self.repository = Masked::Hidden;
        self.package = Masked::Hidden;
    }
}

/// Worker reported as down, dead, or away.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnavailableWorker {
    /// Identifier of the unavailable worker.
    #[serde(rename = "@workerid")]
    pub worker_id: String,
    /// Architecture of the worker host.
    #[serde(rename = "@hostarch")]
    pub host_arch: Arch,
}

/// Number of waiting or blocked jobs for one target architecture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerJobCount {
    /// Target architecture.
    #[serde(rename = "@arch")]
    pub arch: Arch,
    /// Number of jobs.
    #[serde(rename = "@jobs")]
    pub jobs: u64,
}

/// Average build time reported by a scheduler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerBuildAverage {
    /// Target architecture.
    #[serde(rename = "@arch")]
    pub arch: Arch,
    /// Decimal seconds, retained as text to avoid changing the reported precision.
    #[serde(rename = "@buildavg")]
    pub value: String,
}

/// Daemon statuses belonging to one backend partition.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerPartition {
    /// Upstream partition name. Leave unset in OBSR's single partition.
    #[serde(rename = "@name", skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Daemon statuses in server order.
    #[serde(rename = "daemon", default, skip_serializing_if = "Vec::is_empty")]
    pub daemons: Vec<WorkerDaemon>,
}

/// State of a scheduler or another OBS daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerDaemon {
    /// Daemon type, such as `scheduler` or `publisher`.
    #[serde(rename = "@type")]
    pub kind: String,
    /// Target architecture, set for scheduler daemons.
    #[serde(rename = "@arch", skip_serializing_if = "Option::is_none")]
    pub arch: Option<Arch>,
    /// Daemon state, such as `running`, `booting`, or `dead`.
    #[serde(rename = "@state")]
    pub state: String,
    /// Unix time at which the daemon started, when known.
    #[serde(rename = "@starttime", skip_serializing_if = "Option::is_none")]
    pub start_time: Option<u64>,
    /// Scheduler queues, if available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue: Option<WorkerQueue>,
}

/// Reported scheduler queues by priority.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerQueue {
    /// High priority queue depth.
    #[serde(rename = "@high", skip_serializing_if = "Option::is_none")]
    pub high: Option<u64>,
    /// Medium priority queue depth.
    #[serde(rename = "@med", skip_serializing_if = "Option::is_none")]
    pub medium: Option<u64>,
    /// Low priority queue depth.
    #[serde(rename = "@low", skip_serializing_if = "Option::is_none")]
    pub low: Option<u64>,
    /// Depth of the next-round queue.
    #[serde(rename = "@next", skip_serializing_if = "Option::is_none")]
    pub next: Option<u64>,
}
