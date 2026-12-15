//! Authorization, validation, and public errors shared by source service entry points.

use axum::http::StatusCode;
use obsr_backend::source::{
    CommitOptions, ServiceAccess, SourceErrorKind, SourceFuture, SourceServiceError,
};
use obsr_db::source::{
    revisions::{PgSources, RevisionSelector, SourceRepository},
    services::{self, RunSelector},
};
use obsr_model::{
    service::{ServiceMark, ServiceParameterError, ServicePlanError},
    types::{PackageName, ProjectName, Rev},
    xml::{
        revision::Revision,
        services::{ProjectServices, Services, ServicesError},
    },
};

use crate::{
    app::AppState,
    auth::Principal,
    authz::{Authorized, Denial, ModifyPackage, PackageScope, Subject},
    error::ApiError,
};

/// Checks source visibility at each hop discovered by storage.
pub(crate) struct Access<'a> {
    state: &'a AppState,
    subject: &'a Subject,
}

impl<'a> Access<'a> {
    pub(crate) fn new(state: &'a AppState, subject: &'a Subject) -> Self {
        Self { state, subject }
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
                Some(package) => read_package(self.state, self.subject, project, package)
                    .await
                    .map(|_| ()),
                None => read_project(self.state, self.subject, project).await,
            };
            // Do not confirm the existence, name, or location of hidden dependencies.
            result.map_err(|denial| match denial {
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
            })
        })
    }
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
    if !scope.can_read_uploaded_sources()? {
        return Err(Denial::SourceAccess);
    }
    Ok(())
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

/// Wait for one mark without holding a DB connection or metadata lock.
pub(crate) async fn wait(
    state: &AppState,
    actor: &Principal,
    project: &ProjectName,
    package: &PackageName,
) -> Result<(), ApiError> {
    let subject = state.authz.subject_uncached(actor).await?;
    let id = read_package(state, &subject, project, package).await?.id();
    let result = state.sources.wait_service(project, package).await;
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
