use obsr_db::build::jobs::{BuildJobState, lock_control_job, notify_sysrq, yocto_control_jobs};
use obsr_db::build::meta::delete_if;
use obsr_db::build::{BuildError, Target, lock_repository_writer, resolve_target};
use obsr_db::source::projects::{PgProjects, ProjectError, ProjectRepository};
use obsr_model::events::{AbortMode, RepoAbortJob, RepoRebuildV1, RepoWipeV1};
use obsr_model::types::Prpa;
use obsr_storage_client::v1::{GuardedWipePackage, GuardedWipeRequest};
use sqlx::{PgConnection, PgTransaction};

use super::plan::{
    BuildControlAction, BuildControlPlan, ControlExecution, ControlReport, ItemOutcome,
    PlannedItem, PlannedTarget,
};
use super::{
    BuildControlQuery, ResultCodes, append, append_bound_abort, append_composition_rebuild,
    composition_selection, is_composition, result_outcomes, result_snapshot,
};
use crate::{Backend, BackendError, BackendErrorKind};

pub(super) async fn execute(
    backend: &Backend,
    plan: &BuildControlPlan,
) -> Result<ControlExecution, BackendError> {
    let selection = plan.selection();
    let pool = backend.db.pool();
    {
        let mut conn = pool.acquire().await.map_err(BuildError::from)?;
        let project = PgProjects
            .get_by_name(&mut conn, &selection.project)
            .await?;
        if !project.is_some_and(|row| row.id == plan.project_id()) {
            return Ok(ControlExecution::Stale);
        }
    }

    let mut reports = Vec::with_capacity(plan.targets().len());
    for target in plan.targets() {
        let report = match target {
            PlannedTarget::Build {
                prpa,
                repository_id,
                items,
            } => {
                let target = Target {
                    repository_id: *repository_id,
                    arch: prpa.arch().clone(),
                };
                match execute_build_target(backend, plan, &selection, prpa, &target, items).await {
                    Ok(outcomes) => outcomes,
                    Err(error) => failed(prpa, items.len(), &error),
                }
            }
            PlannedTarget::Publication {
                prp,
                repository_id,
                arches,
                packages,
                whole_repository,
                generation,
            } => match backend
                .unpublish_guarded(
                    prp,
                    plan.project_id(),
                    *repository_id,
                    arches,
                    packages,
                    *whole_repository,
                    *generation,
                )
                .await
            {
                Ok(true) => vec![ItemOutcome::Applied],
                Ok(false) => vec![ItemOutcome::Stale],
                Err(error) => failed(prp, 1, &error),
            },
        };
        reports.push(ControlReport { items: report });
    }
    Ok(ControlExecution::Completed(reports))
}

fn failed(target: impl std::fmt::Display, count: usize, error: &BackendError) -> Vec<ItemOutcome> {
    tracing::warn!(%target, %error, "confirmed build control failed");
    vec![ItemOutcome::Failed(error.kind()); count]
}

async fn execute_build_target(
    backend: &Backend,
    plan: &BuildControlPlan,
    selection: &BuildControlQuery,
    prpa: &Prpa,
    target: &Target,
    items: &[PlannedItem],
) -> Result<Vec<ItemOutcome>, BackendError> {
    let mut tx = backend
        .db
        .pool()
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await
        .map_err(BuildError::from)?;
    match execute_build(&mut tx, plan, selection, prpa, target, items).await {
        Ok(Pending::Commit(outcomes)) => {
            tx.commit().await.map_err(BuildError::from)?;
            Ok(outcomes)
        }
        Ok(Pending::Wipe(packages, outcomes)) => {
            // Repostore takes its own writer lock. Release this transaction before the shard request.
            tx.rollback().await.map_err(BuildError::from)?;
            Ok(wipe(backend, prpa, target, packages, items, outcomes).await)
        }
        Ok(Pending::Rollback(outcomes)) => {
            rollback_and_warn(tx, prpa).await;
            Ok(outcomes)
        }
        Err(error) => {
            rollback_and_warn(tx, prpa).await;
            Err(error)
        }
    }
}

async fn rollback_and_warn(tx: PgTransaction<'_>, prpa: &Prpa) {
    if let Err(error) = tx.rollback().await {
        tracing::warn!(target = %prpa, %error, "confirmed build control rollback failed");
    }
}

enum Pending {
    Rollback(Vec<ItemOutcome>),
    Commit(Vec<ItemOutcome>),
    Wipe(Vec<GuardedWipePackage>, Vec<ItemOutcome>),
}

async fn execute_build(
    tx: &mut PgTransaction<'_>,
    plan: &BuildControlPlan,
    selection: &BuildControlQuery,
    prpa: &Prpa,
    target: &Target,
    items: &[PlannedItem],
) -> Result<Pending, BackendError> {
    let action = plan.action();
    if action == BuildControlAction::Rebuild && !plan.is_composition() {
        lock_repository_writer(tx, target).await?;
    }
    // Project meta changes serialize on this row; hold it through the guarded DB write.
    match PgProjects.lock(tx, plan.project_id()).await {
        Ok(project) if &project.name == prpa.project() => {}
        Ok(_) | Err(ProjectError::NotFound) => {
            return Ok(Pending::Rollback(vec![ItemOutcome::Stale; items.len()]));
        }
        Err(error) => return Err(error.into()),
    }
    if resolve_target(tx, prpa).await?.as_ref() != Some(target) {
        return Ok(Pending::Rollback(vec![ItemOutcome::Stale; items.len()]));
    }
    if matches!(
        action,
        BuildControlAction::Rebuild | BuildControlAction::Abort
    ) {
        if plan.is_composition() != is_composition(tx, plan.project_id()).await? {
            return Ok(Pending::Rollback(vec![ItemOutcome::Stale; items.len()]));
        }
        if plan.is_composition() {
            return execute_composition(tx, selection, prpa, target, items).await;
        }
    }
    let codes = if selection.code.is_some()
        || matches!(
            action,
            BuildControlAction::Rebuild | BuildControlAction::Wipe
        ) {
        Some(current_codes(tx, prpa, target, selection, items).await?)
    } else {
        None
    };

    let mut outcomes = vec![ItemOutcome::Stale; items.len()];
    let mut wipe = Vec::new();
    let mut cancel = Vec::new();
    for (item, outcome) in items.iter().zip(&mut outcomes) {
        match item {
            PlannedItem::Result {
                package,
                code,
                last,
                success,
            } if codes
                .as_ref()
                .is_some_and(|codes| codes.get(package) == code) =>
            {
                if action == BuildControlAction::Wipe {
                    wipe.push(GuardedWipePackage {
                        name: package.clone(),
                        last: *last,
                        success: *success,
                    });
                } else if delete_if(tx, target, package, last.map(|v| (v.job_id, v.attempt)))
                    .await?
                {
                    let mut event = RepoRebuildV1::new(prpa.project().clone());
                    event.repository = Some(prpa.repository().clone());
                    event.arch = Some(prpa.arch().clone());
                    event.repository_id = Some(target.repository_id);
                    event.package = Some(package.clone());
                    append(tx, &event).await?;
                    *outcome = ItemOutcome::Applied;
                }
            }
            PlannedItem::Job {
                package,
                job_id,
                attempt,
                ..
            } => {
                if let Some(code) = &selection.code
                    && !codes
                        .as_ref()
                        .is_some_and(|codes| codes.get(package) == code)
                {
                    continue;
                }
                let Some(current) = lock_control_job(tx, target, package, *job_id).await? else {
                    continue;
                };
                match (action, current.state) {
                    (BuildControlAction::Sysrq(key), BuildJobState::Building)
                        if current.job.attempt == *attempt =>
                    {
                        notify_sysrq(tx, current.job, key).await?;
                    }
                    (
                        BuildControlAction::Abort,
                        BuildJobState::Scheduled
                        | BuildJobState::Dispatched
                        | BuildJobState::Building,
                    )
                    | (
                        BuildControlAction::Restart,
                        BuildJobState::Dispatched | BuildJobState::Building,
                    ) => cancel.push(RepoAbortJob {
                        package: package.clone(),
                        job_id: *job_id,
                    }),
                    _ => continue,
                }
                *outcome = ItemOutcome::Accepted;
            }
            PlannedItem::Result { .. } => {}
        }
    }
    let mode = if action == BuildControlAction::Restart {
        AbortMode::Restart
    } else {
        AbortMode::Kill
    };
    append_bound_abort(tx, prpa, target, mode, &cancel).await?;
    if wipe.is_empty() {
        Ok(Pending::Commit(outcomes))
    } else {
        Ok(Pending::Wipe(wipe, outcomes))
    }
}

async fn execute_composition(
    tx: &mut PgTransaction<'_>,
    selection: &BuildControlQuery,
    prpa: &Prpa,
    target: &Target,
    items: &[PlannedItem],
) -> Result<Pending, BackendError> {
    let units = composition_selection(tx, target, selection).await?;
    let mut outcomes = vec![ItemOutcome::Stale; items.len()];
    let mut cancel = Vec::new();
    for (item, outcome) in items.iter().zip(&mut outcomes) {
        let unit = item.package();
        let Some(status) = units.get(unit) else {
            continue;
        };
        match item {
            PlannedItem::Result { code, .. } if code == &status.code => {
                append_composition_rebuild(
                    tx,
                    prpa,
                    target,
                    Some(unit.clone()),
                    selection.code.clone(),
                )
                .await?;
            }
            PlannedItem::Job { job_id, .. } => {
                let live = yocto_control_jobs(tx, target, Some(unit), i64::MAX).await?;
                if !live.iter().any(|current| current.job.id == *job_id) {
                    continue;
                }
                cancel.push(RepoAbortJob {
                    package: unit.clone(),
                    job_id: *job_id,
                });
            }
            PlannedItem::Result { .. } => continue,
        }
        *outcome = ItemOutcome::Accepted;
    }
    append_bound_abort(tx, prpa, target, AbortMode::Kill, &cancel).await?;
    Ok(Pending::Commit(outcomes))
}

async fn current_codes(
    conn: &mut PgConnection,
    prpa: &Prpa,
    target: &Target,
    selection: &BuildControlQuery,
    items: &[PlannedItem],
) -> Result<ResultCodes, BuildError> {
    let snapshot = result_snapshot(conn, target).await?;
    let outcomes = result_outcomes(
        conn,
        prpa,
        items.iter().map(PlannedItem::package),
        selection,
    )
    .await?;
    Ok(ResultCodes { snapshot, outcomes })
}

async fn wipe(
    backend: &Backend,
    prpa: &Prpa,
    target: &Target,
    packages: Vec<GuardedWipePackage>,
    items: &[PlannedItem],
    mut outcomes: Vec<ItemOutcome>,
) -> Vec<ItemOutcome> {
    // Code is the scheduler snapshot observed by the backend; a subsequent code-only change
    // does not change the result versions checked atomically by repostore.
    let request = GuardedWipeRequest {
        repository_id: target.repository_id,
        packages,
    };
    let response = match backend.storage.wipe_guarded(prpa, &request).await {
        Ok(response) => response,
        Err(error) => {
            let error = BackendError::storage(error);
            let kind = match error.kind() {
                // An older shard does not have the guarded route. Never fall back to `_wipe`.
                BackendErrorKind::NotFound => BackendErrorKind::Unavailable,
                kind => kind,
            };
            tracing::warn!(target = %prpa, %error, "confirmed wipe failed");
            for (item, outcome) in items.iter().zip(&mut outcomes) {
                if request
                    .packages
                    .binary_search_by(|entry| entry.name.cmp(item.package()))
                    .is_ok()
                {
                    *outcome = ItemOutcome::Failed(kind);
                }
            }
            return outcomes;
        }
    };
    if response.applied.is_empty() {
        return outcomes;
    }
    let mut applied = response.applied;
    applied.sort_unstable();
    let announce = async {
        let mut tx = backend.db.pool().begin().await.map_err(BuildError::from)?;
        for (item, outcome) in items.iter().zip(&mut outcomes) {
            let package = item.package();
            if applied.binary_search(package).is_ok() {
                *outcome = ItemOutcome::Applied;
                let mut event = RepoWipeV1::new(prpa.project().clone());
                event.repository = Some(prpa.repository().clone());
                event.arch = Some(prpa.arch().clone());
                event.repository_id = Some(target.repository_id);
                event.package = Some(package.clone());
                append(&mut tx, &event).await?;
            }
        }
        tx.commit().await.map_err(BuildError::from)
    };
    if let Err(error) = announce.await {
        let error = BackendError::from(error);
        tracing::warn!(target = %prpa, %error, "wipe applied but scheduler notification failed");
        for (item, outcome) in items.iter().zip(&mut outcomes) {
            if applied.binary_search(item.package()).is_ok() {
                *outcome = ItemOutcome::Failed(error.kind());
            }
        }
    }
    outcomes
}
