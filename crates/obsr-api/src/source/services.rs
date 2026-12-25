//! Authorization, validation, and public errors shared by source service entry points.

use std::{sync::Arc, time::Duration};

use axum::http::StatusCode;
use obsr_backend::source::{
    CommitAccess, CommitCandidate, CommitOptions, ServiceAccess, SourceErrorKind, SourceFuture,
    SourceServiceError, collaboration::ReadObservation,
};
use obsr_db::source::{
    revisions::{PgSources, RevisionSelector, SourceRepository},
    scm::{ScmState, find_managing_source, issues::list_sync_issues},
    services::{self, RunSelector},
};
use obsr_model::{
    scm::ScmUrl,
    service::{ServiceMark, ServiceParameterError, ServicePlanError, ServiceRunId},
    types::{PackageName, ProjectName, Rev},
    xml::{
        revision::Revision,
        services::{ProjectServices, Services, ServicesError},
    },
};

use crate::{
    app::AppState,
    auth::Principal,
    authz::{Authorized, Denial, LockMode, ModifyPackage, PackageScope, Subject},
    error::ApiError,
    routes::files::special,
};

use super::scm;

/// Checks source visibility at each hop discovered by storage.
pub(crate) struct Access<'a> {
    state: &'a AppState,
    subject: Subject,
    target: Option<&'a ModifyPackage>,
}

impl<'a> Access<'a> {
    pub(crate) fn new(state: &'a AppState, subject: &Subject) -> Self {
        Self {
            state,
            subject: subject.uncached(),
            target: None,
        }
    }

    pub(crate) fn for_commit(
        state: &'a AppState,
        subject: &Subject,
        target: &'a ModifyPackage,
    ) -> Self {
        Self {
            target: Some(target),
            ..Self::new(state, subject)
        }
    }

    /// Authorize exactly the observed incarnation and return its protection.
    pub(crate) async fn observed_protection(
        &self,
        observation: &ReadObservation,
    ) -> Result<(bool, bool), SourceServiceError> {
        let Some(project_id) = observation.project_id else {
            // The backend fingerprints negative lookups before returning a result.
            return Ok((false, false));
        };
        if let (Some(package), Some(package_id)) = (&observation.package, observation.package_id) {
            let scope = self
                .state
                .authz
                .package(&self.subject, &observation.project, package)
                .await
                .map_err(|denial| match denial {
                    Denial::UnknownPackage { .. } => stale_candidate(),
                    _ => observation_error(denial),
                })?;
            if scope.id() != package_id || scope.project().id() != project_id {
                return Err(stale_candidate());
            }
            scope.source_access().map_err(dependency_error)?;
            return Ok((scope.project().hidden(), scope.source_protected()));
        }
        let scope = self
            .state
            .authz
            .project(&self.subject, &observation.project)
            .await
            .map_err(observation_error)?;
        if scope.id() != project_id {
            return Err(stale_candidate());
        }
        if observation.package.is_some() {
            // A missing package asserts no package capabilities.
            return Ok((false, false));
        }
        scope.source_access().map_err(dependency_error)?;
        Ok((scope.hidden(), scope.source_protected()))
    }
}

impl ServiceAccess for Access<'_> {
    fn check<'a>(
        &'a self,
        project: &'a ProjectName,
        package: Option<&'a PackageName>,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            let result = match package {
                Some(package) => read_package(self.state, &self.subject, project, package)
                    .await
                    .map(|_| ()),
                None => read_project(self.state, &self.subject, project).await,
            };
            result.map_err(dependency_error)
        })
    }

    fn check_observed<'a>(&'a self, observation: &'a ReadObservation) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            self.observed_protection(observation)
                .await
                .map(|_| ())
                .map_err(|error| {
                    if error.kind == SourceErrorKind::NotFound {
                        dependency_error(Denial::SourceAccess)
                    } else {
                        error
                    }
                })
        })
    }

    fn commit_policy(&self) -> Option<&dyn CommitAccess> {
        self.target.map(|_| self as &dyn CommitAccess)
    }
}

impl CommitAccess for Access<'_> {
    fn check_dependency<'a>(&'a self, observation: &'a ReadObservation) -> SourceFuture<'a, ()> {
        self.check_observed(observation)
    }

    fn validate_candidate<'a>(
        &'a self,
        candidate: &'a CommitCandidate<'_>,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            let target = self
                .target
                .expect("commit policy is bound to a write target");
            if candidate.package_id() != target.id {
                return Err(stale_candidate());
            }
            let scope = self
                .state
                .authz
                .package(&self.subject, candidate.project(), candidate.package())
                .await
                .map_err(|denial| match denial {
                    Denial::Unavailable => dependency_error(denial),
                    _ => stale_candidate(),
                })?;
            if scope.id() != target.id || scope.project().id() != target.project_id {
                return Err(stale_candidate());
            }
            let _authorized = scope
                .modify(LockMode::Enforce)
                .map_err(|_| stale_candidate())?;
            let mut conn = self.state.pool.acquire().await?;
            scm::ensure_writable_in(&mut conn, target.project_id, Some(target.id)).await?;
            drop(conn);
            special::validate_candidate(self.state, &self.subject, target, candidate).await
        })
    }
}

pub(crate) fn stale_candidate() -> SourceServiceError {
    SourceServiceError::new(
        SourceErrorKind::Conflict,
        "stale_revision",
        "Source revision or authorization target changed",
    )
}

pub(crate) fn dependency_error(denial: Denial) -> SourceServiceError {
    // Do not confirm the existence, name, or location of hidden dependencies.
    match denial {
        Denial::Unavailable => SourceServiceError::new(
            SourceErrorKind::Internal,
            "internal_error",
            "Could not check inherited source access",
        ),
        _ => SourceServiceError::new(
            SourceErrorKind::Forbidden,
            "source_access_no_permission",
            "No permission to access inherited sources",
        ),
    }
}

fn observation_error(denial: Denial) -> SourceServiceError {
    if matches!(denial, Denial::UnknownProject(_)) {
        return SourceServiceError::new(
            SourceErrorKind::NotFound,
            "unknown_project",
            "Source project not found",
        );
    }
    dependency_error(denial)
}

pub(crate) async fn read_package<'a>(
    state: &AppState,
    subject: &'a Subject,
    project: &ProjectName,
    package: &PackageName,
) -> Result<PackageScope<'a>, Denial> {
    let scope = state.authz.package(subject, project, package).await?;
    scope.source_access()?;
    Ok(scope)
}

pub(crate) async fn read_project(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
) -> Result<(), Denial> {
    let scope = state.authz.project(subject, project).await?;
    scope.source_access()
}

pub(crate) fn validate_package(bytes: &[u8]) -> Result<(), ApiError> {
    Services::parse(bytes).map(|_| ()).map_err(definition_error)
}

pub(crate) async fn validate_project(
    state: &AppState,
    subject: &Subject,
    bytes: &[u8],
) -> Result<(), ApiError> {
    let definition = ProjectServices::parse(bytes).map_err(definition_error)?;
    let access = Access::new(state, subject);
    // A definition does not run anything. Authorize its explicit references now;
    // each use separately authorizes the actual (potentially changed) inherited chain.
    for link in definition.links() {
        access.check(&link.project, None).await?;
    }
    Ok(())
}

fn definition_error(error: ServicesError) -> ApiError {
    let (code, summary) = match error {
        ServicesError::Plan(ServicePlanError::Step {
            source: ServiceParameterError::UnsupportedProgram,
            ..
        }) => ("unsupported", "Unsupported source service program".into()),
        _ => ("validation_failed", error.to_string()),
    };
    ApiError::new(StatusCode::BAD_REQUEST, code, summary)
}

pub(crate) async fn project_services(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    package: &PackageName,
) -> Result<String, ApiError> {
    if package.as_str() == "_project" {
        read_project(state, subject, project).await?;
    } else {
        read_package(state, subject, project, package).await?;
    }
    state
        .sources
        .get_project_services(project, package, &Access::new(state, subject))
        .await
        .map_err(error)
}

/// Run the package services after the caller authorizes modification under the metadata lock.
pub(crate) async fn run(
    state: &AppState,
    subject: &Subject,
    authorized: &Authorized<ModifyPackage>,
    options: CommitOptions<'_>,
) -> Result<(), ApiError> {
    let target = authorized.target();
    scm::ensure_writable(state, target.project_id, Some(target.id)).await?;
    state
        .sources
        .run_service(
            &target.project,
            &target.package,
            options,
            &Access::new(state, subject),
        )
        .await
        .map_err(error)
}

/// Observe the implicit XML merge precondition before waiting on any other writer.
pub(crate) async fn observe_merge(
    state: &AppState,
    authorized: &Authorized<ModifyPackage>,
) -> Result<(Rev, Option<ServiceMark>), ApiError> {
    let id = authorized.target().id;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let Some(head) = PgSources
        .get_revision(&mut conn, id, RevisionSelector::Latest)
        .await
        .map_err(ApiError::internal)?
    else {
        return Ok((Rev::new(0), None));
    };
    // A run is immutable in identity and is inserted with its revision. A
    // later HEAD cannot affect the mark selected by this package/revision pair.
    let run = services::get(&mut conn, RunSelector::Revision(id, head.rev))
        .await
        .map_err(ApiError::internal)?;
    Ok((head.rev, run.map(|run| run.mark)))
}

/// Merge the authorized package's service output while the caller holds the metadata lock.
pub(crate) async fn merge(
    state: &AppState,
    subject: &Subject,
    authorized: &Authorized<ModifyPackage>,
    options: CommitOptions<'_>,
    expected_mark: Option<&ServiceMark>,
) -> Result<Revision, ApiError> {
    let target = authorized.target();
    scm::ensure_writable(state, target.project_id, Some(target.id)).await?;
    state
        .sources
        .merge_service(
            &target.project,
            &target.package,
            options,
            expected_mark,
            &Access::new(state, subject),
        )
        .await
        .map_err(error)
}

/// Which operation the bounded read is observing. Never serialize the SCM URL.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum ObservedOperation {
    Idle,
    Service(ServiceRunId),
    Scm(i64, Arc<ScmUrl>),
}

impl ObservedOperation {
    pub(crate) fn key(&self) -> (&'static str, Option<i64>) {
        match self {
            Self::Idle => ("idle", None),
            Self::Service(id) => ("service", Some(id.get())),
            Self::Scm(id, _) => ("scm", Some(*id)),
        }
    }
}

#[derive(Clone)]
pub(crate) struct ServiceObservation {
    pub(crate) package_id: i64,
    pub(crate) revision: Option<Rev>,
    pub(crate) operation: ObservedOperation,
    pub(crate) state: Option<services::RunState>,
}

/// Observe the current committed source service state without registering a
/// waiter, taking a write lock, or carrying a connection across polls. XML
/// waitservice also observes the SCM operation when SCM manages the package.
pub(crate) async fn observe_status(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    package: &PackageName,
    include_scm: bool,
    pinned: Option<&ServiceObservation>,
) -> Result<ServiceObservation, ApiError> {
    use services::RunState;

    let scope = read_package(state, subject, project, package).await?;
    let package_id = scope.id();
    if pinned.is_some_and(|observed| observed.package_id != package_id) {
        return Err(ApiError::missing());
    }
    let mut tx = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .map_err(ApiError::internal)?;
    let pinned_operation = pinned.map(|observed| &observed.operation);
    let source = if include_scm && !matches!(pinned_operation, Some(ObservedOperation::Service(_)))
    {
        find_managing_source(&mut tx, scope.project().id(), Some(package_id))
            .await
            .map_err(ApiError::internal)?
    } else {
        None
    };
    let observation = if let Some(source) = source {
        let operation = match pinned_operation {
            None => ObservedOperation::Scm(source.id, Arc::new(source.url)),
            Some(ObservedOperation::Scm(id, url)) if *id == source.id && **url == source.url => {
                ObservedOperation::Scm(*id, Arc::clone(url))
            }
            Some(_) => {
                tx.commit().await.map_err(ApiError::internal)?;
                return Ok(ServiceObservation {
                    package_id,
                    revision: None,
                    operation: ObservedOperation::Idle,
                    state: None,
                });
            }
        };
        let run_state = match (source.stale, source.state) {
            (true, ScmState::Pending) => RunState::Pending,
            (true, ScmState::Running) => RunState::Running,
            _ => {
                let failed = source.last_error.is_some()
                    || list_sync_issues(&mut tx, source.id)
                        .await
                        .map_err(ApiError::internal)?
                        .iter()
                        .any(|issue| issue.package_name() == package.as_str());
                if failed {
                    RunState::Failed
                } else {
                    RunState::Succeeded
                }
            }
        };
        ServiceObservation {
            package_id,
            revision: None,
            operation,
            state: Some(run_state),
        }
    } else if matches!(pinned_operation, Some(ObservedOperation::Scm(..))) {
        ServiceObservation {
            package_id,
            revision: None,
            operation: ObservedOperation::Idle,
            state: None,
        }
    } else {
        let (revision, selector) = if let Some(ObservedOperation::Service(id)) = pinned_operation {
            (
                pinned.and_then(|head| head.revision),
                Some(RunSelector::Id(*id)),
            )
        } else {
            let rev = PgSources
                .get_revision(&mut tx, package_id, RevisionSelector::Latest)
                .await
                .map_err(ApiError::internal)?
                .map(|head| head.rev);
            (rev, rev.map(|rev| RunSelector::Revision(package_id, rev)))
        };
        let run = match selector {
            Some(selector) => services::get(&mut tx, selector)
                .await
                .map_err(ApiError::internal)?
                .filter(|run| run.package_id == package_id),
            None => None,
        };
        ServiceObservation {
            package_id,
            revision,
            operation: run.as_ref().map_or(ObservedOperation::Idle, |run| {
                ObservedOperation::Service(run.id)
            }),
            state: run.map(|run| run.state),
        }
    };
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(observation)
}

/// Wait for one mark without holding a DB connection or metadata lock.
pub(crate) async fn wait(
    state: &AppState,
    actor: &Principal,
    project: &ProjectName,
    package: &PackageName,
) -> Result<(), ApiError> {
    let subject = state.authz.subject_uncached(actor).await?;
    let scope = read_package(state, &subject, project, package).await?;
    let id = scope.id();
    let project_id = scope.project().id();
    let mut registration = None;
    let result = loop {
        let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
        let Some(source) = find_managing_source(&mut conn, project_id, Some(id))
            .await
            .map_err(ApiError::internal)?
        else {
            drop(conn);
            break if registration.is_none() {
                state.sources.wait_service(project, package).await
            } else {
                Ok(())
            };
        };
        if registration
            .as_ref()
            .is_some_and(|(id, url)| source.id != *id || &source.url != url)
        {
            break Ok(());
        }
        if source.stale && matches!(source.state, ScmState::Pending | ScmState::Running) {
            // The SCM queue has no mark-specific notification. Do not retain a
            // connection while waiting, or switch to a new registration.
            drop(conn);
            registration.get_or_insert((source.id, source.url));
            tokio::time::sleep(Duration::from_secs(1)).await;
            let subject = state.authz.subject_uncached(actor).await?;
            if read_package(state, &subject, project, package).await?.id() != id {
                return Err(ApiError::missing());
            }
            continue;
        }
        let detail = if let Some(diagnostic) = source.last_error {
            Some(diagnostic.detail)
        } else {
            list_sync_issues(&mut conn, source.id)
                .await
                .map_err(ApiError::internal)?
                .into_iter()
                .find(|issue| issue.package_name() == package.as_str())
                .map(|issue| issue.detail().to_owned())
        };
        break detail.map_or(Ok(()), |detail| {
            Err(SourceServiceError::new(
                SourceErrorKind::BadRequest,
                "source_service_failed",
                detail,
            ))
        });
    };
    let subject = state.authz.subject_uncached(actor).await?;
    if read_package(state, &subject, project, package).await?.id() != id {
        return Err(ApiError::missing());
    }
    result.map_err(error)
}

pub(crate) fn error(error: SourceServiceError) -> ApiError {
    match error.kind {
        SourceErrorKind::Conflict => ApiError::new(StatusCode::CONFLICT, error.code, error.summary),
        SourceErrorKind::NotFound if error.code == "no_source_service" => ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "no source service defined!",
        ),
        SourceErrorKind::BadRequest if error.code == "invalid_service_plan" => ApiError::new(
            StatusCode::BAD_REQUEST,
            "validation_failed",
            "Invalid source service definition",
        ),
        SourceErrorKind::BadRequest
            if matches!(
                error.code.as_str(),
                "source_service_failed" | "source_service_running"
            ) =>
        {
            ApiError::from(error).with_backend_origin()
        }
        _ => error.into(),
    }
}

/// Map durable runner outcome codes to fixed text; never reflect an unknown code.
pub(crate) fn failure_message(code: Option<&str>) -> &'static str {
    match code {
        Some("infrastructure") => "source service infrastructure failed",
        Some("invalid_input") => "invalid source service input",
        Some("policy") => "source service policy rejected the run",
        Some("verification") => "source service verification failed",
        Some("limit") => "source service resource limit exceeded",
        Some("lease_expired") => "source service lease expired",
        _ => "source service failed",
    }
}
