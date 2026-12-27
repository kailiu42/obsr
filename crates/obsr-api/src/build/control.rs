use axum::http::StatusCode;
use futures_util::future::BoxFuture;
use obsr_backend::{
    BackendError, BackendErrorKind, BuildControl, BuildControlAction, BuildControlPlan,
    BuildControlQuery, ControlExecution, ItemOutcome, PlannedTarget, PublishedRepos,
};
use obsr_model::types::{Arch, MultibuildName, Prp, SysrqKey};

use crate::{app::AppState, build::BuildReadError, error::ApiError};

/// Object-safe subset of the backend for authorized build and publication commands.
pub trait BuildCommands: Send + Sync {
    /// Resolves the selection to a version-bound plan without applying it.
    fn preview<'a>(
        &'a self,
        action: BuildControlAction,
        query: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<BuildControlPlan, BackendError>>;

    /// Executes only the planned items whose versions still match.
    fn execute<'a>(
        &'a self,
        plan: &'a BuildControlPlan,
    ) -> BoxFuture<'a, Result<ControlExecution, BackendError>>;

    /// Clears build metadata and queues a scheduler recheck for the selection.
    fn rebuild<'a>(
        &'a self,
        query: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<(), BackendError>>;

    /// Queues scheduler-owned cancellation for the selection.
    fn abort<'a>(&'a self, query: &'a BuildControlQuery)
    -> BoxFuture<'a, Result<(), BackendError>>;

    /// Cancels only the currently building attempts for one exact package or flavor.
    fn abort_running<'a>(
        &'a self,
        query: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<(), BackendError>>;

    /// Removes the selected results without cancelling ongoing jobs.
    fn wipe<'a>(&'a self, query: &'a BuildControlQuery) -> BoxFuture<'a, Result<(), BackendError>>;

    /// Discards running builds so the scheduler can dispatch replacements.
    fn restart<'a>(
        &'a self,
        query: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<(), BackendError>>;

    /// Sends a best-effort key to selected running builds.
    fn sysrq<'a>(
        &'a self,
        query: &'a BuildControlQuery,
        key: SysrqKey,
    ) -> BoxFuture<'a, Result<(), BackendError>>;

    /// Withdraws publication for the selected architectures and packages.
    fn unpublish<'a>(
        &'a self,
        prp: &'a Prp,
        arch: Option<&'a Arch>,
        packages: &'a [MultibuildName],
    ) -> BoxFuture<'a, Result<(), BackendError>>;
}

impl<T: BuildControl + PublishedRepos> BuildCommands for T {
    fn preview<'a>(
        &'a self,
        action: BuildControlAction,
        query: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<BuildControlPlan, BackendError>> {
        Box::pin(BuildControl::preview(self, action, query))
    }

    fn execute<'a>(
        &'a self,
        plan: &'a BuildControlPlan,
    ) -> BoxFuture<'a, Result<ControlExecution, BackendError>> {
        Box::pin(BuildControl::execute(self, plan))
    }

    fn rebuild<'a>(
        &'a self,
        query: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(BuildControl::rebuild(self, query))
    }

    fn abort<'a>(
        &'a self,
        query: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(BuildControl::abort(self, query))
    }

    fn abort_running<'a>(
        &'a self,
        query: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(BuildControl::abort_running(self, query))
    }

    fn wipe<'a>(&'a self, query: &'a BuildControlQuery) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(BuildControl::wipe(self, query))
    }

    fn restart<'a>(
        &'a self,
        query: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(BuildControl::restart(self, query))
    }

    fn sysrq<'a>(
        &'a self,
        query: &'a BuildControlQuery,
        key: SysrqKey,
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(BuildControl::sysrq(self, query, key))
    }

    fn unpublish<'a>(
        &'a self,
        prp: &'a Prp,
        arch: Option<&'a Arch>,
        packages: &'a [MultibuildName],
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(PublishedRepos::unpublish_selected(
            self, prp, arch, packages,
        ))
    }
}

pub(crate) fn commands(state: &AppState) -> Result<&dyn BuildCommands, ApiError> {
    state
        .build_control
        .as_deref()
        .ok_or_else(|| BuildReadError::Kind(BackendErrorKind::Unavailable).into())
}

/// Server-resolved plans for one authorized request. Legacy callers do not use these plans.
pub(crate) struct ControlPreview {
    project_id: i64,
    plans: Vec<BuildControlPlan>,
    remaining: usize,
}

impl ControlPreview {
    pub(crate) fn new(project_id: i64) -> Self {
        Self {
            project_id,
            plans: Vec::new(),
            remaining: 5_000,
        }
    }

    pub(crate) fn project_id(&self) -> i64 {
        self.project_id
    }

    pub(crate) fn plans(&self) -> &[BuildControlPlan] {
        &self.plans
    }

    pub(crate) async fn add(
        &mut self,
        commands: &dyn BuildCommands,
        action: BuildControlAction,
        query: &BuildControlQuery,
    ) -> Result<(), ApiError> {
        let plan = commands
            .preview(action, query)
            .await
            .map_err(|error| match error.kind() {
                BackendErrorKind::InvalidInput => crate::source::invalid("build selection"),
                BackendErrorKind::PayloadTooLarge => ApiError::body_too_large(),
                _ => error.into(),
            })?;
        // Do not bind a replacement project that took the same name after authorization.
        if plan.project_id() != self.project_id {
            return Err(stale());
        }
        for target in plan.targets() {
            let count = match target {
                PlannedTarget::Build { items, .. } => items.len(),
                PlannedTarget::Publication {
                    arches, packages, ..
                } => arches.len().saturating_mul(packages.len().max(1)),
                _ => return Err(ApiError::internal("unsupported build target")),
            };
            self.remaining = self
                .remaining
                .checked_sub(count)
                .ok_or_else(ApiError::body_too_large)?;
        }
        if !plan.targets().is_empty() {
            self.plans.push(plan);
        }
        Ok(())
    }

    pub(crate) async fn execute(
        &self,
        commands: &dyn BuildCommands,
    ) -> Result<Vec<Vec<ItemOutcome>>, ApiError> {
        let mut outcomes = Vec::new();
        for plan in &self.plans {
            let fallback = match commands.execute(plan).await {
                Ok(ControlExecution::Completed(reports)) => {
                    outcomes.extend(reports.into_iter().map(|report| report.items));
                    continue;
                }
                Ok(ControlExecution::Stale) if outcomes.is_empty() => return Err(stale()),
                Ok(ControlExecution::Stale) => ItemOutcome::Stale,
                Ok(_) => ItemOutcome::Failed(BackendErrorKind::Internal),
                Err(error) => {
                    tracing::warn!(%error, "confirmed build command failed");
                    ItemOutcome::Failed(error.kind())
                }
            };
            outcomes.extend(plan.targets().iter().map(|target| {
                let count = match target {
                    PlannedTarget::Build { items, .. } => items.len(),
                    _ => 1,
                };
                vec![fallback; count]
            }));
        }
        Ok(outcomes)
    }
}

fn stale() -> ApiError {
    ApiError::new(
        StatusCode::PRECONDITION_FAILED,
        "confirmation_stale",
        "The authorized build project changed",
    )
}
