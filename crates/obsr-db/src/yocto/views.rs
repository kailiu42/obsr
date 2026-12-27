//! Read-only views of Yocto planning, execution, and adopted results.
//!
//! Each query observes one database snapshot. To compose reads (including
//! authorization, plan selection, and unit pages) against the same snapshot,
//! pass a connection in a `REPEATABLE READ READ ONLY` transaction. Resolve and
//! authorize the requested project and referenced sources before exposing data.

mod consumers;
mod history;
mod units;
mod waves;

pub use consumers::{ConsumerCursor, ConsumerMatch, LayerConsumer, layer_consumers};
pub use history::{
    HistoryCursor, HistoryProvenance, HistorySource, HistorySources, UnitAttemptHistory,
    UnitAttemptStatus, UnitHistoryRow, unit_attempt_history, unit_history,
};
pub use units::{RootGroup, UnitDetail, UnitFilter, UnitRow, root_groups, unit, units};
pub use waves::{
    JobUnitFilter, JobUnitRow, PlanWave, WaveAdoptionCounts, WaveCursor, WaveFilter, WaveJobFilter,
    WaveJobRow, WaveJobs, WaveRetention, job_units, plan_waves, wave_jobs,
};

use std::collections::BTreeMap;
use std::fmt;

use futures_util::{StreamExt as _, TryStreamExt as _};
use obsr_model::{
    scm::CommitSha,
    types::{Arch, PackageCode, ProjectName, RepoName, RepoStateCode, Sha256},
    yocto::{LayerPath, YoctoRelease, YoctoSchemaVersion},
};
use serde::{
    Deserialize, Deserializer,
    de::{DeserializeOwned, Visitor, value::StringDeserializer},
};
use serde_json::Value;
use sqlx::{PgConnection, Row, postgres::PgRow};
use time::OffsetDateTime;

use super::planning::TaskState;
use crate::build::Target;

/// Maximum number of rows returned by a paged view.
pub const MAX_PAGE: u32 = 1000;

/// Failure to read the planning projection.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ViewError {
    /// A page limit was outside the supported range.
    #[error("Yocto planning view limit must be between 1 and {MAX_PAGE}")]
    InvalidInput,
    /// A stored value did not conform to the planning contract.
    #[error("invalid stored Yocto planning value")]
    InvalidStoredValue(#[from] serde_json::Error),
    /// PostgreSQL could not serve the query.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

fn check_limit(limit: u32) -> Result<i64, ViewError> {
    if (1..=MAX_PAGE).contains(&limit) {
        Ok(i64::from(limit))
    } else {
        Err(ViewError::InvalidInput)
    }
}

fn decode_json<T: DeserializeOwned>(row: &PgRow, field: &str) -> Result<T, ViewError> {
    Ok(serde_json::from_str(row.try_get(field)?)?)
}

fn decode_optional_json<T: DeserializeOwned>(
    row: &PgRow,
    field: &str,
) -> Result<Option<T>, ViewError> {
    Ok(row
        .try_get::<Option<&str>, _>(field)?
        .map(serde_json::from_str)
        .transpose()?)
}

fn decode_text<T: DeserializeOwned>(value: String) -> Result<T, ViewError> {
    Ok(T::deserialize(
        StringDeserializer::<serde_json::Error>::new(value),
    )?)
}

/// State of a live, configured composition target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetStatus {
    /// Durable repository and architecture identity.
    pub target: Target,
    /// Repository name in the current project metadata.
    pub repository: RepoName,
    /// Most recently requested generation; zero before the first request.
    pub requested_generation: i64,
    /// Installed plan, including a failed plan, if one has been installed.
    pub installed: Option<PlanSummary>,
    /// Pending or running resolve task.
    pub active_resolve: Option<ActiveTask>,
    /// Pending or running plan task.
    pub active_plan: Option<ActivePlanTask>,
    /// Last scheduler observation of the target, independent of plan selection.
    pub prpa: Option<PrpaSummary>,
}

/// Identifies an installed plan in a target listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanSummary {
    /// Plan ID suitable for a subsequent lookup.
    pub id: i64,
    /// Request generation that produced this plan.
    pub generation: i64,
    /// Time the plan row was installed.
    pub created_at: OffsetDateTime,
    /// Whether the plan records a failure instead of an artifact.
    pub failed: bool,
}

/// An active task in the planner queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveTask {
    /// Task ID.
    pub task_id: i64,
    /// Queue state (pending or running).
    pub state: TaskState,
    /// Time the task was enqueued.
    pub created_at: OffsetDateTime,
}

/// An active plan task and the generation it serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivePlanTask {
    /// Planner queue task.
    pub task: ActiveTask,
    /// Request generation captured by the task.
    pub generation: i64,
}

/// Last persisted repository/architecture observation by the scheduler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrpaSummary {
    /// Repository state reported by the scheduler.
    pub state: RepoStateCode,
    /// Optional explanation of the state.
    pub details: Option<String>,
    /// Whether another scheduling pass is needed.
    pub dirty: bool,
    /// Time the scheduler recorded the observation.
    pub checked_at: OffsetDateTime,
    /// Plan ID in the scheduler checkpoint, if present.
    pub plan_id: Option<i64>,
}

/// Lists live composition targets ordered by repository name and metadata arch order.
///
/// Passing both a repository and an architecture selects at most one target.
///
/// # Errors
///
/// Returns an error if the query fails or a stored name, task state or
/// checkpoint plan ID cannot be decoded.
pub async fn targets(
    conn: &mut PgConnection,
    project_id: i64,
    repository: Option<&RepoName>,
    arch: Option<&Arch>,
) -> Result<Vec<TargetStatus>, ViewError> {
    sqlx::query(include_str!("views/targets.sql"))
        .bind(project_id)
        .bind(repository.map(RepoName::as_str))
        .bind(arch.map(Arch::as_str))
        .fetch(conn)
        .map(|row| read_target(&row?))
        .try_collect()
        .await
}

fn read_target(row: &PgRow) -> Result<TargetStatus, ViewError> {
    let installed = if let Some(id) = row.try_get("plan_id")? {
        Some(PlanSummary {
            id,
            generation: row.try_get("plan_generation")?,
            created_at: row.try_get("plan_created_at")?,
            failed: row.try_get("plan_failed")?,
        })
    } else {
        None
    };
    let active_resolve = if let Some(task_id) = row.try_get("resolve_id")? {
        Some(ActiveTask {
            task_id,
            state: decode_text(row.try_get("resolve_state")?)?,
            created_at: row.try_get("resolve_created_at")?,
        })
    } else {
        None
    };
    let active_plan = if let Some(task_id) = row.try_get("planning_id")? {
        Some(ActivePlanTask {
            task: ActiveTask {
                task_id,
                state: decode_text(row.try_get("planning_state")?)?,
                created_at: row.try_get("planning_created_at")?,
            },
            generation: row.try_get("planning_generation")?,
        })
    } else {
        None
    };
    let prpa = if let Some(state) = row.try_get::<Option<String>, _>("prpa_state")? {
        Some(PrpaSummary {
            state: RepoStateCode::from(state),
            details: row.try_get("details")?,
            dirty: row.try_get("dirty")?,
            checked_at: row.try_get("checked_at")?,
            plan_id: decode_optional_json(row, "checked_plan_id")?,
        })
    } else {
        None
    };
    Ok(TargetStatus {
        target: Target {
            repository_id: row.try_get("repository_id")?,
            arch: decode_text(row.try_get("arch")?)?,
        },
        repository: decode_text(row.try_get("repository")?)?,
        requested_generation: row.try_get("requested_generation")?,
        installed,
        active_resolve,
        active_plan,
        prpa,
    })
}

/// Which plan to read at the specified target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanRef {
    /// The plan currently installed at the target.
    Current,
    /// A specific plan of this target, whether current or historical.
    Id(i64),
}

/// Stored plan and fixed inputs used to produce it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanView {
    /// Plan ID.
    pub id: i64,
    /// Originating planner task ID.
    pub task_id: i64,
    /// Request generation.
    pub generation: i64,
    /// Settlement sequence captured by the plan, not a wall-clock timestamp.
    pub settled_at: i64,
    /// Time the plan row was installed.
    pub created_at: OffsetDateTime,
    /// Whether this is the currently installed plan.
    pub is_current: bool,
    /// Digest of the plan artifact on success.
    pub blob_sha256: Option<Sha256>,
    /// Stored failure payload on failure.
    pub failure: Option<Value>,
    /// Stored planner statistics, including attribution digests when present.
    pub stats: Value,
    /// Fixed inputs with local configuration text omitted.
    pub context: PlanContext,
    /// Internal cachestore domain. Do not expose this through public APIs.
    pub domain_id: i64,
    /// Status counts only if the current scheduler checkpoint refers to this current plan.
    pub status_counts: Option<BTreeMap<PackageCode, u64>>,
}

/// Redacted view of the scheduling inputs that identify a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanContext {
    /// Immutable context row ID.
    pub id: i64,
    /// Full input digest, including the omitted configuration.
    pub digest: Sha256,
    /// Scheduling input schema version.
    pub schema_version: YoctoSchemaVersion,
    /// Yocto release series.
    pub release: YoctoRelease,
    /// Pinned executor OCI manifest digest.
    pub executor_image: String,
    /// Tool snapshot used for BitBake.
    pub bitbake: ContextSource,
    /// Optional project name override for bundled oe-core.
    pub core_project: Option<ProjectName>,
    /// Snapshot identity for the bundled oe-core source.
    pub core_snapshot: ContextSource,
    /// Extra layer snapshots, in configured order.
    pub layers: Vec<ContextLayer>,
    /// BitBake machine.
    pub machine: String,
    /// BitBake distro.
    pub distro: String,
    /// Requested BitBake targets in configured order.
    pub targets: Vec<String>,
    /// Fixed `AUTOREV` commits keyed by BitBake recipe name (`PN`).
    pub revisions: BTreeMap<String, CommitSha>,
    /// Immutable composition configuration revision.
    pub config_rev: i64,
}

/// Source snapshot of a tool or bundled core repository.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextSource {
    /// Project recorded in the context.
    pub project: ProjectName,
    /// Immutable snapshot ID.
    pub snapshot_id: i64,
    /// Git commit of the snapshot.
    pub commit: CommitSha,
    /// Source directory relative to the repository root, if set.
    pub subdir: Option<LayerPath>,
}

/// An additional layer snapshot staged by the executor.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextLayer {
    /// Project recorded in the context.
    pub project: ProjectName,
    /// Immutable snapshot ID.
    pub snapshot_id: i64,
    /// Git commit of the snapshot.
    pub commit: CommitSha,
    /// Layer directory relative to the repository root, if set.
    pub subdir: Option<LayerPath>,
    /// Layer mount token used by the executor.
    pub mount: String,
}

// Mirror obsr_yocto::context::ContextInputs without introducing the reverse
// dependency. The version type rejects unsupported schemas.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredContext {
    schema_version: YoctoSchemaVersion,
    domain_id: i64,
    release: YoctoRelease,
    executor_image: String,
    bitbake: ContextSource,
    core_project: Option<ProjectName>,
    core_snapshot: ContextSource,
    layers: Vec<ContextLayer>,
    machine: String,
    distro: String,
    #[serde(rename = "local_conf", deserialize_with = "discard_local_conf")]
    _local_conf: (),
    targets: Vec<String>,
    revisions: BTreeMap<String, CommitSha>,
    config_rev: i64,
}

// Require the producer's string field but do not retain its sensitive contents.
fn discard_local_conf<'de, D: Deserializer<'de>>(deserializer: D) -> Result<(), D::Error> {
    struct DiscardString;

    impl Visitor<'_> for DiscardString {
        type Value = ();

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a configuration string")
        }

        fn visit_str<E>(self, _: &str) -> Result<(), E> {
            Ok(())
        }
    }

    deserializer.deserialize_str(DiscardString)
}

/// Reads one plan at the target. Returns `None` if there is no matching plan
/// (including after retention has removed it or if the ID belongs to another target).
///
/// # Errors
///
/// Returns an error if the query fails or a stored value cannot be decoded.
pub async fn plan(
    conn: &mut PgConnection,
    target: &Target,
    selection: PlanRef,
) -> Result<Option<PlanView>, ViewError> {
    let id = match selection {
        PlanRef::Current => None,
        PlanRef::Id(id) => Some(id),
    };
    let row = sqlx::query(include_str!("views/plan.sql"))
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(id)
        .fetch_optional(conn)
        .await?;
    row.as_ref().map(read_plan).transpose()
}

fn read_plan(row: &PgRow) -> Result<PlanView, ViewError> {
    let inputs: StoredContext = decode_json(row, "inputs")?;
    Ok(PlanView {
        id: row.try_get("id")?,
        task_id: row.try_get("task_id")?,
        generation: row.try_get("generation")?,
        settled_at: row.try_get("settled_at")?,
        created_at: row.try_get("created_at")?,
        is_current: row.try_get("is_current")?,
        blob_sha256: row
            .try_get::<Option<String>, _>("blob_sha256")?
            .map(decode_text)
            .transpose()?,
        failure: row.try_get("failure")?,
        stats: row.try_get("stats")?,
        domain_id: inputs.domain_id,
        context: PlanContext {
            id: row.try_get("context_id")?,
            digest: decode_text(row.try_get("digest")?)?,
            schema_version: inputs.schema_version,
            release: inputs.release,
            executor_image: inputs.executor_image,
            bitbake: inputs.bitbake,
            core_project: inputs.core_project,
            core_snapshot: inputs.core_snapshot,
            layers: inputs.layers,
            machine: inputs.machine,
            distro: inputs.distro,
            targets: inputs.targets,
            revisions: inputs.revisions,
            config_rev: inputs.config_rev,
        },
        status_counts: decode_optional_json(row, "status_counts")?,
    })
}
