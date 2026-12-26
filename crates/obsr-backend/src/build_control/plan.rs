use std::collections::BTreeMap;

use obsr_db::build::jobs::{BuildJobState, control_jobs};
use obsr_db::build::meta::{BuildMetaRepository, PgBuildMeta};
use obsr_db::build::success_meta::{PgSuccessMeta, SuccessMetaRepository};
use obsr_db::build::{BuildError, Target};
use obsr_db::publish::{PgPublishedRepos, PublishedRepoRepository};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_model::types::{
    Arch, Attempt, JobId, MultibuildName, PackageCode, ProjectName, Prp, Prpa,
    PublicationGeneration, SysrqKey,
};
use obsr_storage_client::v1::ResultVersion;
use serde::{Serialize, Serializer};
use sqlx::PgConnection;

use super::{
    BuildControlQuery, composition_jobs, composition_selection, dedup_packages, is_composition,
    job_packages, result_selection, targets,
};
use crate::{Backend, BackendError, BackendErrorKind};

const MAX_ITEMS: usize = 5_000;

/// Build command to bind to a preview. UI rebuild uses the same `Rebuild` action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildControlAction {
    /// Clear last-build metadata and request rescheduling.
    Rebuild,
    /// Remove selected on-disk results and their metadata.
    Wipe,
    /// Cancel the selected jobs.
    Abort,
    /// Replace the selected live jobs.
    Restart,
    /// Notify the selected building attempts.
    Sysrq(#[serde(serialize_with = "serialize_key")] SysrqKey),
    /// Withdraw the selected publication.
    Unpublish,
}

fn serialize_key<S: Serializer>(key: &SysrqKey, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(key.as_str())
}

impl BuildControlAction {
    pub(super) fn job_states(self) -> &'static [&'static str] {
        match self {
            Self::Abort => &["scheduled", "dispatched", "building"],
            Self::Restart => &["dispatched", "building"],
            Self::Sysrq(_) => &["building"],
            Self::Rebuild | Self::Wipe | Self::Unpublish => &[],
        }
    }
}

/// Server-created plan for one authorized command. The JSON encoding is the confirmation input:
/// targets and items are sorted, and duplicate selectors never duplicate an item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct BuildControlPlan {
    action: BuildControlAction,
    project: ProjectName,
    project_id: i64,
    code: Option<PackageCode>,
    lastbuild: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    composition: bool,
    targets: Vec<PlannedTarget>,
}

impl BuildControlPlan {
    /// Action bound to this plan.
    #[must_use]
    pub fn action(&self) -> BuildControlAction {
        self.action
    }

    /// Project incarnation bound to this plan.
    #[must_use]
    pub fn project_id(&self) -> i64 {
        self.project_id
    }

    /// Concrete scopes and versions, in report order.
    #[must_use]
    pub fn targets(&self) -> &[PlannedTarget] {
        &self.targets
    }

    pub(super) fn selection(&self) -> BuildControlQuery {
        let mut query = BuildControlQuery::new(self.project.clone());
        query.code.clone_from(&self.code);
        query.lastbuild = self.lastbuild;
        query
    }

    pub(super) fn is_composition(&self) -> bool {
        self.composition
    }
}

/// A repository or build target, identified by both display names and durable identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
#[non_exhaustive]
pub enum PlannedTarget {
    /// Build target with individual package or job impacts.
    Build {
        /// Project, repository and architecture.
        prpa: Prpa,
        /// Durable repository identity.
        repository_id: i64,
        /// Package impacts ordered by package name.
        items: Vec<PlannedItem>,
    },
    /// One publication withdrawal.
    Publication {
        /// Project and repository.
        prp: Prp,
        /// Durable repository identity.
        repository_id: i64,
        /// Exact observed architecture set.
        arches: Vec<Arch>,
        /// Selected package names; empty withdraws all packages on these architectures.
        packages: Vec<MultibuildName>,
        /// Whether to stop serving the repository, rather than withdraw from its index.
        whole_repository: bool,
        /// Version of the publication row; `None` requires its absence.
        generation: Option<PublicationGeneration>,
    },
}

/// One item the preview authorizes within a build target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum PlannedItem {
    /// A package result and the metadata it refers to.
    Result {
        /// Package or multibuild flavor.
        package: MultibuildName,
        /// Observed status, using last build history first if requested.
        code: PackageCode,
        /// Last imported result, if present.
        last: Option<ResultVersion>,
        /// Last successful result (bound only for `Wipe`).
        success: Option<ResultVersion>,
    },
    /// One package job.
    Job {
        /// Package or multibuild flavor.
        package: MultibuildName,
        /// Durable identity; never retargets a newer job of the same package.
        job_id: JobId,
        /// Attempt number; SysRq is bound to this specific attempt.
        attempt: Attempt,
        /// State observed in the preview.
        state: PlannedJobState,
    },
}

impl PlannedItem {
    /// Package or multibuild flavor.
    #[must_use]
    pub fn package(&self) -> &MultibuildName {
        match self {
            Self::Result { package, .. } | Self::Job { package, .. } => package,
        }
    }
}

/// The actionable subset of the build job state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedJobState {
    /// Queued for dispatch.
    Scheduled,
    /// Assigned to a worker.
    Dispatched,
    /// Running on a worker.
    Building,
}

impl PlannedJobState {
    fn from_db(state: BuildJobState) -> Result<Self, BuildError> {
        match state {
            BuildJobState::Scheduled => Ok(Self::Scheduled),
            BuildJobState::Dispatched => Ok(Self::Dispatched),
            BuildJobState::Building => Ok(Self::Building),
            _ => Err(BuildError::InvalidInput),
        }
    }
}

/// Result of executing a confirmed plan.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ControlExecution {
    /// The project is no longer the same live incarnation; nothing was applied.
    Stale,
    /// One report per planned target, in plan order.
    Completed(Vec<ControlReport>),
}

/// Outcomes for one target, in the same order as its planned items.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ControlReport {
    /// Outcomes for each build item, or one outcome for a publication withdrawal.
    pub items: Vec<ItemOutcome>,
}

/// Outcome of a single planned item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ItemOutcome {
    /// The conditional change was committed.
    Applied,
    /// The asynchronous action was accepted for its bound job or attempt.
    Accepted,
    /// The item no longer matched; it was not changed.
    Stale,
    /// The action could not complete. Other targets can still be processed.
    Failed(BackendErrorKind),
}

pub(super) async fn preview(
    backend: &Backend,
    action: BuildControlAction,
    query: &BuildControlQuery,
) -> Result<BuildControlPlan, BackendError> {
    if action == BuildControlAction::Unpublish && query.code.is_some() {
        return Err(BackendError::build_control_filter());
    }
    let mut tx = backend
        .db
        .pool()
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .map_err(BuildError::from)?;
    let project_id = PgProjects
        .get_by_name(&mut tx, &query.project)
        .await?
        .ok_or_else(BackendError::not_found)?
        .id;
    let composition = matches!(
        action,
        BuildControlAction::Rebuild | BuildControlAction::Abort
    ) && is_composition(&mut tx, project_id).await?;
    let mut resolved = targets(&mut tx, query).await?;
    resolved.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
    resolved.dedup_by(|(left, _), (right, _)| left == right);
    let targets = if action == BuildControlAction::Unpublish {
        publications(&mut tx, query, resolved).await?
    } else {
        let mut targets = Vec::new();
        let mut remaining = MAX_ITEMS;
        for (prpa, target) in resolved {
            let items = if composition {
                composition_items(&mut tx, &target, query, action, remaining).await?
            } else {
                match action {
                    BuildControlAction::Rebuild | BuildControlAction::Wipe => {
                        results(&mut tx, &prpa, &target, query, action, remaining).await?
                    }
                    _ => jobs(&mut tx, &prpa, &target, query, action, remaining).await?,
                }
            };
            remaining = check_limit(remaining, items.len())?;
            if !items.is_empty() {
                targets.push(PlannedTarget::Build {
                    prpa,
                    repository_id: target.repository_id,
                    items,
                });
            }
        }
        targets
    };
    tx.commit().await.map_err(BuildError::from)?;
    Ok(BuildControlPlan {
        action,
        project: query.project.clone(),
        project_id,
        code: query.code.clone(),
        lastbuild: !composition && query.code.is_some() && query.lastbuild,
        composition,
        targets,
    })
}

fn check_limit(remaining: usize, selected: usize) -> Result<usize, BackendError> {
    remaining
        .checked_sub(selected)
        .ok_or_else(BackendError::build_control_too_large)
}

async fn composition_items(
    conn: &mut PgConnection,
    target: &Target,
    query: &BuildControlQuery,
    action: BuildControlAction,
    remaining: usize,
) -> Result<Vec<PlannedItem>, BackendError> {
    let units = composition_selection(conn, target, query).await?;
    if action == BuildControlAction::Rebuild {
        check_limit(remaining, units.len())?;
        return Ok(units
            .into_iter()
            .map(|(package, status)| PlannedItem::Result {
                package,
                code: status.code,
                last: None,
                success: None,
            })
            .collect());
    }
    let selected = composition_jobs(conn, target, &units).await?;
    check_limit(remaining, selected.len())?;
    selected
        .into_iter()
        .map(|(package, job)| {
            Ok(PlannedItem::Job {
                package,
                job_id: job.job.id,
                attempt: job.job.attempt,
                state: PlannedJobState::from_db(job.state)?,
            })
        })
        .collect()
}

async fn results(
    conn: &mut PgConnection,
    prpa: &Prpa,
    target: &Target,
    query: &BuildControlQuery,
    action: BuildControlAction,
    remaining: usize,
) -> Result<Vec<PlannedItem>, BackendError> {
    let (mut packages, codes) = result_selection(conn, prpa, target, query).await?;
    if let Some(code) = &query.code {
        packages.retain(|name| codes.get(name) == code);
    }
    check_limit(remaining, packages.len())?;
    if packages.is_empty() {
        return Ok(Vec::new());
    }
    let mut last = PgBuildMeta.get_many(conn, target, &packages).await?;
    let mut success = if action == BuildControlAction::Wipe {
        PgSuccessMeta.get_many(conn, target, &packages).await?
    } else {
        BTreeMap::new()
    };
    Ok(packages
        .into_iter()
        .map(|package| PlannedItem::Result {
            code: codes.get(&package).clone(),
            last: last.remove(&package).map(|row| ResultVersion {
                job_id: row.metadata.job_id,
                attempt: row.metadata.job_attempt,
            }),
            success: success.remove(&package).map(|row| ResultVersion {
                job_id: row.metadata.job_id,
                attempt: row.metadata.job_attempt,
            }),
            package,
        })
        .collect())
}

async fn jobs(
    conn: &mut PgConnection,
    prpa: &Prpa,
    target: &Target,
    query: &BuildControlQuery,
    action: BuildControlAction,
    remaining: usize,
) -> Result<Vec<PlannedItem>, BackendError> {
    let packages = if query.code.is_some() || !query.packages.is_empty() {
        let packages = job_packages(conn, prpa, target, query).await?;
        if packages.is_empty() {
            return Ok(Vec::new());
        }
        Some(packages)
    } else {
        None
    };
    let limit = i64::try_from(remaining + 1).map_err(|_| BuildError::InvalidInput)?;
    let selected = control_jobs(
        conn,
        target,
        packages.as_deref(),
        action.job_states(),
        limit,
    )
    .await?;
    check_limit(remaining, selected.len())?;
    selected
        .into_iter()
        .map(|job| {
            Ok(PlannedItem::Job {
                package: job.package_name,
                job_id: job.job.id,
                attempt: job.job.attempt,
                state: PlannedJobState::from_db(job.state)?,
            })
        })
        .collect()
}

async fn publications(
    conn: &mut PgConnection,
    query: &BuildControlQuery,
    resolved: Vec<(Prpa, Target)>,
) -> Result<Vec<PlannedTarget>, BackendError> {
    let packages = dedup_packages(&query.packages);
    let mut targets = Vec::new();
    let mut remaining = MAX_ITEMS;
    for group in resolved.chunk_by(|(left, _), (right, _)| left.prp() == right.prp()) {
        let Some((prpa, target)) = group.first() else {
            continue;
        };
        remaining = check_limit(remaining, group.len().saturating_mul(packages.len().max(1)))?;
        let generation = PgPublishedRepos
            .get(conn, target.repository_id)
            .await?
            .map(|row| PublicationGeneration::try_from(row.generation))
            .transpose()
            .map_err(|_| BuildError::InvalidInput)?;
        targets.push(PlannedTarget::Publication {
            prp: prpa.prp().clone(),
            repository_id: target.repository_id,
            arches: group.iter().map(|(prpa, _)| prpa.arch().clone()).collect(),
            packages: packages.clone(),
            whole_repository: query.arch.is_none() && packages.is_empty(),
            generation,
        });
    }
    Ok(targets)
}
