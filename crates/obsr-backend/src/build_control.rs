mod execute;
mod plan;

pub use plan::{
    BuildControlAction, BuildControlPlan, ControlExecution, ControlReport, ItemOutcome,
    PlannedItem, PlannedJobState, PlannedTarget,
};

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

use obsr_db::build::jobs::{
    BuildJobRepository, BuildJobState, ControlJob, PgBuildJobs, notify_sysrq, yocto_control_jobs,
};
use obsr_db::build::meta::{BuildMetaRepository, PgBuildMeta};
use obsr_db::build::prpa_state::{
    PackStatusSnapshot, PackageStatus, PgPrpaState, PrpaStateRepository,
};
use obsr_db::build::{BuildError, Target};
use obsr_db::events::{self, NewEvent};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::yocto::{projects, results};
use obsr_model::events::{
    AbortMode, EventPayload, RepoAbortJob, RepoAbortV1, RepoAbortV2, RepoAbortV3, RepoAbortV4,
    RepoRebuildV1, RepoWipeV1,
};
use obsr_model::types::{Arch, MultibuildName, PackageCode, ProjectName, Prpa, RepoName, SysrqKey};
use obsr_model::yocto::YoctoRole;
use sqlx::PgConnection;

use crate::build_results::last_outcomes;
use crate::{Backend, BackendError, build_targets};

/// Selects the targets and packages affected by an authorized build command.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BuildControlQuery {
    /// Project to operate on.
    pub project: ProjectName,
    /// Limit the command to this repository.
    pub repository: Option<RepoName>,
    /// Limit the command to this architecture.
    pub arch: Option<Arch>,
    /// Limit the command to these packages or flavors; empty selects all packages.
    pub packages: Vec<MultibuildName>,
    /// Limit the command to packages with this code, using the scheduler snapshot by default.
    pub code: Option<PackageCode>,
    /// Prefer the last build outcome when filtering by code, falling back to the scheduler snapshot.
    /// Has no effect without `code`.
    pub lastbuild: bool,
}

impl BuildControlQuery {
    /// Selects the whole project without narrowing by architecture or package.
    #[must_use]
    pub fn new(project: ProjectName) -> Self {
        Self {
            project,
            repository: None,
            arch: None,
            packages: Vec::new(),
            code: None,
            lastbuild: false,
        }
    }
}

/// Changes build controls after the caller has authorized the selected scope.
pub trait BuildControl: Send + Sync {
    /// Resolves concrete targets and versions in one read-only database snapshot.
    ///
    /// Compare the serialized preview again at confirmation; a different plan (or a missing
    /// previously previewed object) is a precondition failure. Neither preview performs writes.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid selection, a read failure, or more than 5000 items.
    fn preview(
        &self,
        action: BuildControlAction,
        query: &BuildControlQuery,
    ) -> impl Future<Output = Result<BuildControlPlan, BackendError>> + Send;

    /// Applies only a freshly confirmed plan, checking its item versions at execution.
    ///
    /// `Accepted` does not mean a job was cancelled, restarted, or notified. The recipient
    /// still checks the bound job or attempt. A replacement restart job is scheduled normally.
    /// Repostore checks wipe result versions under its writer lock. Wipe's code filter is
    /// rechecked before the shard request; a code-only snapshot change can still occur in
    /// transit, but cannot cause a newer result or an unlisted package to be wiped.
    ///
    /// Deploy the updated scheduler and all repostore writers before enabling confirmed
    /// commands. An older scheduler skips bound cancellation events, and an older shard
    /// does not support guarded wipe; neither path falls back to unbound execution.
    ///
    /// # Errors
    ///
    /// Returns an error on a global database failure. Action failures are reported per target.
    fn execute(
        &self,
        plan: &BuildControlPlan,
    ) -> impl Future<Output = Result<ControlExecution, BackendError>> + Send;

    /// Requests a scheduler rebuild. On ordinary targets this also clears selected
    /// last-build metadata atomically. Composition units rebuild without using their sstate.
    ///
    /// # Errors
    ///
    /// Returns an error if target resolution, metadata removal, or event append fails.
    fn rebuild(
        &self,
        query: &BuildControlQuery,
    ) -> impl Future<Output = Result<(), BackendError>> + Send;

    /// Removes selected results from repository storage without cancelling jobs.
    ///
    /// # Errors
    ///
    /// Returns an error if a lookup, storage request, or event append fails.
    /// Earlier targets may already have been wiped and notified.
    fn wipe(
        &self,
        query: &BuildControlQuery,
    ) -> impl Future<Output = Result<(), BackendError>> + Send;

    /// Requests scheduler-owned cancellation using the Kill mode.
    ///
    /// # Errors
    ///
    /// Returns an error if target resolution or event append fails.
    fn abort(
        &self,
        query: &BuildControlQuery,
    ) -> impl Future<Output = Result<(), BackendError>> + Send;

    /// Requests cancellation of the attempts currently building one exact package or flavor.
    ///
    /// A composition job is eligible only if it was assigned that unit alone. All matching
    /// attempts are queued atomically, and no match is a successful no-op. The scheduler
    /// rechecks each attempt before cancelling it.
    ///
    /// # Errors
    ///
    /// Returns an error unless exactly one package or flavor is selected without `code` or
    /// `lastbuild`, or if target resolution, job lookup, or event append fails.
    fn abort_running(
        &self,
        query: &BuildControlQuery,
    ) -> impl Future<Output = Result<(), BackendError>> + Send;

    /// Requests replacement of dispatched or building jobs through the scheduler.
    ///
    /// Normal scheduling creates any replacement with a new job ID. Older schedulers
    /// skip these requests during a rolling upgrade.
    ///
    /// # Errors
    ///
    /// Returns an error if target resolution or event append fails.
    fn restart(
        &self,
        query: &BuildControlQuery,
    ) -> impl Future<Output = Result<(), BackendError>> + Send;

    /// Sends a best-effort SysRq hint to each selected building attempt.
    ///
    /// No running job or listening worker is required, and delivery is not guaranteed.
    ///
    /// # Errors
    ///
    /// Returns an error if target resolution, job lookup, or queuing the hints fails.
    fn sysrq(
        &self,
        query: &BuildControlQuery,
        key: SysrqKey,
    ) -> impl Future<Output = Result<(), BackendError>> + Send;
}

impl BuildControl for Backend {
    async fn preview(
        &self,
        action: BuildControlAction,
        query: &BuildControlQuery,
    ) -> Result<BuildControlPlan, BackendError> {
        plan::preview(self, action, query).await
    }

    async fn execute(&self, plan: &BuildControlPlan) -> Result<ControlExecution, BackendError> {
        execute::execute(self, plan).await
    }

    async fn rebuild(&self, query: &BuildControlQuery) -> Result<(), BackendError> {
        // Let DELETE recheck a metadata row after a concurrent import commits.
        let mut tx = self
            .db
            .pool()
            .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await
            .map_err(BuildError::from)?;
        let targets = targets(&mut tx, query).await?;
        let composition = !targets.is_empty() && project_is_composition(&mut tx, query).await?;
        for (prpa, target) in targets {
            if composition {
                let units = composition_selection(&mut tx, &target, query).await?;
                if !units.is_empty() {
                    if query.packages.is_empty() && query.code.is_none() {
                        append_composition_rebuild(&mut tx, &prpa, &target, None, None).await?;
                    } else {
                        for unit in units.into_keys() {
                            append_composition_rebuild(
                                &mut tx,
                                &prpa,
                                &target,
                                Some(unit),
                                query.code.clone(),
                            )
                            .await?;
                        }
                    }
                }
                continue;
            }
            let packages = result_packages(&mut tx, &prpa, &target, query).await?;
            PgBuildMeta.delete_many(&mut tx, &target, &packages).await?;
            for package in event_packages(query, &packages) {
                let mut event = RepoRebuildV1::new(prpa.project().clone());
                event.repository = Some(prpa.repository().clone());
                event.arch = Some(prpa.arch().clone());
                event.package = package.cloned();
                // The scheduler would reapply this filter against current packstatus.
                if !query.lastbuild {
                    event.code = query.code.clone();
                }
                append(&mut tx, &event).await?;
            }
        }
        tx.commit().await.map_err(BuildError::from)?;
        Ok(())
    }

    async fn wipe(&self, query: &BuildControlQuery) -> Result<(), BackendError> {
        let mut tx = self
            .db
            .pool()
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await
            .map_err(BuildError::from)?;
        let mut selected = Vec::new();
        for (prpa, target) in targets(&mut tx, query).await? {
            let packages = result_packages(&mut tx, &prpa, &target, query).await?;
            if query.code.is_none() || !packages.is_empty() {
                selected.push((prpa, packages));
            }
        }
        tx.commit().await.map_err(BuildError::from)?;

        for (prpa, packages) in selected {
            self.storage
                .wipe(&prpa, &packages)
                .await
                .map_err(BackendError::storage)?;
            // Announce each completed target even if a later shard fails.
            let mut tx = self.db.pool().begin().await.map_err(BuildError::from)?;
            for package in event_packages(query, &packages) {
                let mut event = RepoWipeV1::new(prpa.project().clone());
                event.repository = Some(prpa.repository().clone());
                event.arch = Some(prpa.arch().clone());
                event.package = package.cloned();
                append(&mut tx, &event).await?;
            }
            tx.commit().await.map_err(BuildError::from)?;
        }
        Ok(())
    }

    async fn abort(&self, query: &BuildControlQuery) -> Result<(), BackendError> {
        let mut tx = self
            .db
            .pool()
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
            .await
            .map_err(BuildError::from)?;
        let targets = targets(&mut tx, query).await?;
        let composition = !targets.is_empty() && project_is_composition(&mut tx, query).await?;
        for (prpa, target) in targets {
            if composition {
                let units = composition_selection(&mut tx, &target, query).await?;
                let jobs = composition_jobs(&mut tx, &target, &units)
                    .await?
                    .into_iter()
                    .map(|(package, job)| RepoAbortJob {
                        package,
                        job_id: job.job.id,
                    })
                    .collect::<Vec<_>>();
                append_bound_abort(&mut tx, &prpa, &target, AbortMode::Kill, &jobs).await?;
                continue;
            }
            let packages = job_packages(&mut tx, &prpa, &target, query).await?;
            for package in event_packages(query, &packages) {
                let mut event = RepoAbortV1::new(prpa.project().clone());
                event.repository = Some(prpa.repository().clone());
                event.arch = Some(prpa.arch().clone());
                event.package = package.cloned();
                append(&mut tx, &event).await?;
            }
        }
        tx.commit().await.map_err(BuildError::from)?;
        Ok(())
    }

    async fn abort_running(&self, query: &BuildControlQuery) -> Result<(), BackendError> {
        let ([package], None, false) = (query.packages.as_slice(), &query.code, query.lastbuild)
        else {
            return Err(BackendError::build_control_running_scope());
        };
        let mut tx = self
            .db
            .pool()
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
            .await
            .map_err(BuildError::from)?;
        let targets = targets(&mut tx, query).await?;
        let composition = !targets.is_empty() && project_is_composition(&mut tx, query).await?;
        for (prpa, target) in targets {
            if composition {
                if composition_selection(&mut tx, &target, query)
                    .await?
                    .is_empty()
                {
                    continue;
                }
                for job in yocto_control_jobs(&mut tx, &target, Some(package), i64::MAX).await? {
                    if job.state != BuildJobState::Building {
                        continue;
                    }
                    let units = results::job_units(&mut tx, job.job.id).await?;
                    if let [member] = units.as_slice()
                        && &member.unit == package
                    {
                        let event = RepoAbortV4::new(
                            prpa.clone(),
                            target.repository_id,
                            package.clone(),
                            job.job.id,
                            job.job.attempt,
                        );
                        append(&mut tx, &event).await?;
                    }
                }
                continue;
            }
            for job in PgBuildJobs.building_jobs(&mut tx, &target).await? {
                if &job.package_name == package {
                    let event = RepoAbortV4::new(
                        prpa.clone(),
                        target.repository_id,
                        job.package_name,
                        job.job.id,
                        job.job.attempt,
                    );
                    append(&mut tx, &event).await?;
                }
            }
        }
        tx.commit().await.map_err(BuildError::from)?;
        Ok(())
    }

    async fn restart(&self, query: &BuildControlQuery) -> Result<(), BackendError> {
        let mut tx = self
            .db
            .pool()
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
            .await
            .map_err(BuildError::from)?;
        for (prpa, target) in targets(&mut tx, query).await? {
            let packages = job_packages(&mut tx, &prpa, &target, query).await?;
            for package in event_packages(query, &packages) {
                let mut event = RepoAbortV2::new(prpa.project().clone(), AbortMode::Restart);
                event.repository = Some(prpa.repository().clone());
                event.arch = Some(prpa.arch().clone());
                event.package = package.cloned();
                append(&mut tx, &event).await?;
            }
        }
        tx.commit().await.map_err(BuildError::from)?;
        Ok(())
    }

    async fn sysrq(&self, query: &BuildControlQuery, key: SysrqKey) -> Result<(), BackendError> {
        let mut tx = self
            .db
            .pool()
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
            .await
            .map_err(BuildError::from)?;
        let whole_target = query.code.is_none() && query.packages.is_empty();
        for (prpa, target) in targets(&mut tx, query).await? {
            let packages = job_packages(&mut tx, &prpa, &target, query).await?;
            if !whole_target && packages.is_empty() {
                continue;
            }
            for job in PgBuildJobs.building_jobs(&mut tx, &target).await? {
                if whole_target || packages.binary_search(&job.package_name).is_ok() {
                    notify_sysrq(&mut tx, job.job, key).await?;
                }
            }
        }
        tx.commit().await.map_err(BuildError::from)?;
        Ok(())
    }
}

async fn targets(
    conn: &mut PgConnection,
    query: &BuildControlQuery,
) -> Result<Vec<(Prpa, Target)>, BackendError> {
    build_targets::targets(
        conn,
        &query.project,
        query.repository.as_ref(),
        query.arch.as_ref(),
    )
    .await
}

fn dedup_packages(packages: &[MultibuildName]) -> Vec<MultibuildName> {
    packages
        .iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .cloned()
        .collect()
}

async fn project_is_composition(
    conn: &mut PgConnection,
    query: &BuildControlQuery,
) -> Result<bool, BackendError> {
    let project = PgProjects
        .get_by_name(conn, &query.project)
        .await?
        .ok_or_else(BackendError::not_found)?;
    is_composition(conn, project.id).await
}

async fn is_composition(conn: &mut PgConnection, project_id: i64) -> Result<bool, BackendError> {
    let role = projects::by_project(conn, project_id)
        .await
        .map_err(|error| match error {
            projects::YoctoProjectError::Database(error) => BuildError::Database(error),
            error => BuildError::Database(sqlx::Error::Decode(Box::new(error))),
        })?;
    Ok(role.is_some_and(|project| project.role == YoctoRole::Composition))
}

async fn composition_selection(
    conn: &mut PgConnection,
    target: &Target,
    query: &BuildControlQuery,
) -> Result<BTreeMap<MultibuildName, PackageStatus>, BuildError> {
    // Composition packstatus is the scheduler's projection of the installed
    // plan, not a list of locally owned source packages or past build outcomes.
    let Some(snapshot) = result_snapshot(conn, target).await? else {
        return Ok(BTreeMap::new());
    };
    let mut units = snapshot.packages;
    let packages: BTreeSet<_> = query.packages.iter().collect();
    units.retain(|unit, status| {
        (packages.is_empty() || packages.contains(unit))
            && query.code.as_ref().is_none_or(|code| code == &status.code)
    });
    Ok(units)
}

async fn composition_jobs(
    conn: &mut PgConnection,
    target: &Target,
    units: &BTreeMap<MultibuildName, PackageStatus>,
) -> Result<Vec<(MultibuildName, ControlJob<String>)>, BuildError> {
    if units.is_empty() {
        return Ok(Vec::new());
    }
    let mut selected = Vec::new();
    for job in yocto_control_jobs(conn, target, None, i64::MAX).await? {
        // A batch is cancelled once even when the query matches several of its units.
        // Bind the event to one selected member; the internal job name is not a package.
        let member = results::job_units(conn, job.job.id)
            .await?
            .into_iter()
            .find(|member| units.contains_key(&member.unit));
        if let Some(member) = member {
            selected.push((member.unit, job));
        }
    }
    selected
        .sort_unstable_by(|(left, a), (right, b)| left.cmp(right).then(a.job.id.cmp(&b.job.id)));
    Ok(selected)
}

async fn append_composition_rebuild(
    conn: &mut PgConnection,
    prpa: &Prpa,
    target: &Target,
    unit: Option<MultibuildName>,
    code: Option<PackageCode>,
) -> Result<(), BuildError> {
    let mut event = RepoRebuildV1::new(prpa.project().clone());
    event.repository = Some(prpa.repository().clone());
    event.arch = Some(prpa.arch().clone());
    event.repository_id = Some(target.repository_id);
    event.package = unit;
    event.code = code;
    append(conn, &event).await
}

async fn append_bound_abort(
    conn: &mut PgConnection,
    prpa: &Prpa,
    target: &Target,
    mode: AbortMode,
    jobs: &[RepoAbortJob],
) -> Result<(), BuildError> {
    // Keep each event bounded independently of the preview selection limit.
    for chunk in jobs.chunks(256) {
        let event = RepoAbortV3::new(prpa.clone(), target.repository_id, mode, chunk.to_vec());
        append(conn, &event).await?;
    }
    Ok(())
}

// Returns sorted, unique package names for events and SysRq membership checks.
async fn job_packages(
    conn: &mut PgConnection,
    prpa: &Prpa,
    target: &Target,
    query: &BuildControlQuery,
) -> Result<Vec<MultibuildName>, BuildError> {
    if query.code.is_some() {
        result_packages(conn, prpa, target, query).await
    } else {
        Ok(dedup_packages(&query.packages))
    }
}

async fn result_packages(
    conn: &mut PgConnection,
    prpa: &Prpa,
    target: &Target,
    query: &BuildControlQuery,
) -> Result<Vec<MultibuildName>, BuildError> {
    if query.code.is_none() && !query.packages.is_empty() {
        return Ok(dedup_packages(&query.packages));
    }
    let (mut candidates, codes) = result_selection(conn, prpa, target, query).await?;
    if let Some(code) = &query.code {
        candidates.retain(|name| codes.get(name) == code);
    }
    Ok(candidates)
}

struct ResultCodes {
    snapshot: Option<PackStatusSnapshot>,
    outcomes: Option<BTreeMap<MultibuildName, PackageCode>>,
}

impl ResultCodes {
    fn get(&self, name: &MultibuildName) -> &PackageCode {
        self.outcomes
            .as_ref()
            .and_then(|outcomes| outcomes.get(name))
            .or_else(|| {
                self.snapshot
                    .as_ref()
                    .and_then(|snapshot| snapshot.packages.get(name))
                    .map(|status| &status.code)
            })
            .unwrap_or(&PackageCode::Unknown)
    }
}

async fn result_snapshot(
    conn: &mut PgConnection,
    target: &Target,
) -> Result<Option<PackStatusSnapshot>, BuildError> {
    Ok(PgPrpaState
        .load(conn, target)
        .await?
        .map(|state| state.content.packstatus))
}

async fn result_selection(
    conn: &mut PgConnection,
    prpa: &Prpa,
    target: &Target,
    query: &BuildControlQuery,
) -> Result<(Vec<MultibuildName>, ResultCodes), BuildError> {
    let snapshot = result_snapshot(conn, target).await?;
    let candidates = if query.packages.is_empty() {
        let mut packages = BTreeSet::new();
        if let Some(snapshot) = &snapshot {
            packages.extend(snapshot.packages.keys().cloned());
        }
        if matches!(query.code, None | Some(PackageCode::Unknown)) {
            // Results can already be imported, or still exist for an obsolete
            // package, before the next scheduling snapshot.
            packages.extend(
                PgBuildMeta
                    .list(conn, target)
                    .await?
                    .into_iter()
                    .map(|meta| meta.package_name),
            );
        }
        packages.into_iter().collect()
    } else {
        dedup_packages(&query.packages)
    };
    let outcomes = result_outcomes(conn, prpa, &candidates, query).await?;
    Ok((candidates, ResultCodes { snapshot, outcomes }))
}

async fn result_outcomes<'a>(
    conn: &mut PgConnection,
    prpa: &Prpa,
    packages: impl IntoIterator<Item = &'a MultibuildName>,
    query: &BuildControlQuery,
) -> Result<Option<BTreeMap<MultibuildName, PackageCode>>, BuildError> {
    if query.code.is_some() && query.lastbuild {
        Ok(Some(last_outcomes(conn, prpa, packages).await?))
    } else {
        Ok(None)
    }
}

fn event_packages<'packages>(
    query: &BuildControlQuery,
    packages: &'packages [MultibuildName],
) -> impl Iterator<Item = Option<&'packages MultibuildName>> + use<'packages> {
    let whole_target = query.code.is_none() && query.packages.is_empty();
    let selected = if whole_target { &[] } else { packages };
    whole_target
        .then_some(None)
        .into_iter()
        .chain(selected.iter().map(Some))
}

async fn append<T: EventPayload>(conn: &mut PgConnection, payload: &T) -> Result<(), BuildError> {
    let payload = serde_json::to_value(payload)?;
    events::append(
        conn,
        &NewEvent {
            kind: T::TYPE,
            version: i16::try_from(T::VERSION).map_err(|_| BuildError::InvalidInput)?,
            payload: &payload,
        },
    )
    .await?;
    Ok(())
}
