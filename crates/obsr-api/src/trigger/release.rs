//! Admission and transaction-local authorization for manual package releases.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Display,
};

use axum::http::StatusCode;
use obsr_backend::source::{
    ServiceAccess, SourceErrorKind, SourceFuture, SourceServiceError,
    collaboration::SourcePackage,
    release::{ReleaseAccess, ReleaseBuild, ReleaseDestination, ReleaseOptions, ReleasePreview},
};
use obsr_db::{
    auth::trigger_tokens::{TriggerTarget, TriggerToken},
    source::{
        attributes::{PgAttributes, Scope},
        packages::{PackageRepository, PgPackages},
        projects::{PgProjects, ProjectError, ProjectRepository},
    },
};
use obsr_model::{
    types::{Login, PackageName, ProjectName, Prp, RepoName},
    yocto::YoctoRole,
};
use sqlx::{PgConnection, PgTransaction};

use crate::{
    app::AppState,
    authz::{Denial, LockMode, Subject},
    error::ApiError,
    source::{scm, services},
};

use super::admission::{admission_denial, target_missing, unknown_package};

pub(super) struct Prepared {
    pub(super) options: ReleaseOptions,
    preview: ReleasePreview,
    routes: ReleaseRoutes,
}

type ReleaseRoutes = BTreeMap<RepoName, Vec<Prp>>;

impl Prepared {
    pub(super) async fn new(
        state: &AppState,
        token: &TriggerToken,
        options: ReleaseOptions,
    ) -> Result<Self, ApiError> {
        let (owner, ids, routes) = {
            let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
            let owner = Subject::for_owner(&mut conn, token.owner_id)
                .await
                .map_err(admission_denial)?;
            let ids = authorize_source(&mut conn, &owner, &options.source)
                .await
                .map_err(|error| {
                    if matches!(error.kind, SourceErrorKind::NotFound) && token.binding.is_none() {
                        unknown_package()
                    } else {
                        api_error(error)
                    }
                })?;
            if token
                .binding
                .is_some_and(|binding| binding != TriggerTarget::Package(ids.1))
            {
                return Err(target_missing());
            }
            let routes = selected_routes(&mut conn, ids.0, &options)
                .await
                .map_err(api_error)?;
            (owner, ids, routes)
        };
        let preview = state
            .sources
            .preview_release(
                &options,
                owner.login().ok_or_else(super::invalid)?,
                &services::Access::new(state, &owner),
            )
            .await
            .map_err(api_error)?;
        if ids != (preview.source_project_id, preview.source_package_id) {
            return Err(api_error(stale()));
        }
        Ok(Self {
            options,
            preview,
            routes,
        })
    }

    pub(super) async fn admit(
        &self,
        tx: &mut PgTransaction<'_>,
        owner: &Subject,
    ) -> Result<(), ApiError> {
        self.check_routes(tx).await.map_err(api_error)?;
        authorize(tx, owner, &self.preview).await.map_err(api_error)
    }

    async fn check_routes(&self, conn: &mut PgConnection) -> Result<(), SourceServiceError> {
        if selected_routes(conn, self.preview.source_project_id, &self.options).await?
            != self.routes
        {
            return Err(stale());
        }
        Ok(())
    }

    pub(super) async fn run(&self, state: &AppState, owner: &Subject) -> Result<(), ApiError> {
        let access = Access {
            discovery: services::Access::new(state, owner),
            owner_id: owner.user_id().ok_or_else(super::invalid)?,
            prepared: self,
        };
        state
            .sources
            .release(
                &self.options,
                owner.login().ok_or_else(super::invalid)?,
                &access,
            )
            .await
            .map_err(|error| {
                // Discovery can fail before the callback if inputs or configured targets
                // disappeared since admission. Do not pick another input or destination.
                if matches!(
                    error.kind,
                    SourceErrorKind::BadRequest | SourceErrorKind::NotFound
                ) {
                    api_error(stale())
                } else {
                    api_error(error)
                }
            })?;
        Ok(())
    }
}

struct Access<'a> {
    discovery: services::Access<'a>,
    owner_id: i64,
    prepared: &'a Prepared,
}

impl ServiceAccess for Access<'_> {
    fn check<'a>(
        &'a self,
        project: &'a ProjectName,
        package: Option<&'a PackageName>,
    ) -> SourceFuture<'a, ()> {
        self.discovery.check(project, package)
    }
}

impl ReleaseAccess for Access<'_> {
    fn check_release<'a>(
        &'a self,
        tx: &'a mut PgTransaction<'_>,
        actor: &'a Login,
        preview: &'a ReleasePreview,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            if !same_preview(&self.prepared.preview, preview) {
                return Err(stale());
            }
            self.prepared.check_routes(tx).await?;
            let owner = Subject::for_owner(tx, self.owner_id)
                .await
                .map_err(policy_error)?;
            if owner.login() != Some(actor) {
                return Err(policy_error(Denial::InactiveUser));
            }
            authorize(tx, &owner, preview).await.map_err(|error| {
                // Admission already established that the destinations were writable.
                if error.kind == SourceErrorKind::Forbidden && error.code == "scmsync_read_only" {
                    stale()
                } else {
                    error
                }
            })
        })
    }
}

async fn selected_routes(
    conn: &mut PgConnection,
    project_id: i64,
    options: &ReleaseOptions,
) -> Result<ReleaseRoutes, SourceServiceError> {
    // The backend preview lists inputs and destinations separately. Keep
    // their association, or swapping two edges can leave both lists unchanged.
    let mut routes = PgProjects
        .load_meta(conn, project_id)
        .await
        .map_err(|error| match error {
            ProjectError::NotFound => stale(),
            error => internal(error),
        })?
        .children
        .release_targets;
    routes.retain(|repository, destinations| {
        if options
            .repository
            .as_ref()
            .is_some_and(|selected| selected != repository)
        {
            return false;
        }
        destinations.retain(|target| {
            options
                .target_project
                .as_ref()
                .is_none_or(|project| project == target.project())
                && options
                    .target_repository
                    .as_ref()
                    .is_none_or(|repository| repository == target.repository())
        });
        destinations.sort_unstable();
        !destinations.is_empty()
    });
    Ok(routes)
}

async fn authorize_source(
    conn: &mut PgConnection,
    owner: &Subject,
    source: &SourcePackage,
) -> Result<(i64, i64), SourceServiceError> {
    let project = owner
        .project_snapshot(conn, &source.project)
        .await
        .map_err(policy_error)?;
    let project_id = project.id();
    let package = PgPackages
        .get_by_name(conn, project_id, &source.package)
        .await
        .map_err(internal)?
        .ok_or_else(|| {
            SourceServiceError::new(
                SourceErrorKind::NotFound,
                "unknown_package",
                "Package not found",
            )
        })?;
    let scope = project
        .package_in(conn, package)
        .await
        .map_err(policy_error)?;
    scope.source_access().map_err(policy_error)?;
    let authorized = scope.modify(LockMode::Enforce).map_err(policy_error)?;
    if scm::project_role(conn, project_id).await? == Some(YoctoRole::Layer) {
        return Err(SourceServiceError::new(
            SourceErrorKind::Unsupported,
            "unsupported",
            "Unsupported: releasing a Layer package",
        ));
    }
    Ok((project_id, authorized.target().id))
}

async fn authorize(
    tx: &mut PgTransaction<'_>,
    owner: &Subject,
    preview: &ReleasePreview,
) -> Result<(), SourceServiceError> {
    if authorize_source(tx, owner, &preview.source).await?
        != (preview.source_project_id, preview.source_package_id)
    {
        return Err(stale());
    }
    for dependency in &preview.read {
        if let Some(package) = &dependency.package {
            if (&dependency.project, package) != (&preview.source.project, &preview.source.package)
                && owner
                    .readable_package(tx, &dependency.project, package)
                    .await
                    .map_err(|_| internal("inherited source policy unavailable"))?
                    .is_none()
            {
                return Err(policy_error(Denial::SourceAccess));
            }
        } else {
            let project = owner
                .project_snapshot(tx, &dependency.project)
                .await
                .map_err(|denial| match denial {
                    Denial::UnknownProject(_) => policy_error(Denial::SourceAccess),
                    denial => policy_error(denial),
                })?;
            project.source_access().map_err(policy_error)?;
        }
    }

    let mut packages = BTreeSet::new();
    for target in &preview.targets {
        if packages.insert((&target.package.project, &target.package.package)) {
            authorize_destination(tx, owner, target, &preview.source.project).await?;
        }
    }
    Ok(())
}

async fn authorize_destination(
    tx: &mut PgTransaction<'_>,
    owner: &Subject,
    target: &ReleaseDestination,
    source: &ProjectName,
) -> Result<(), SourceServiceError> {
    let project = owner
        .project_snapshot(tx, &target.package.project)
        .await
        .map_err(|denial| match denial {
            Denial::UnknownProject(_) => policy_error(Denial::Forbidden),
            denial => policy_error(denial),
        })?;
    if project.id() != target.project_id {
        return Err(stale());
    }
    let package = PgPackages
        .get_by_name(tx, target.project_id, &target.package.package)
        .await
        .map_err(internal)?;
    if package.as_ref().map(|package| package.id) != target.package_id {
        return Err(stale());
    }
    if let Some(package) = package {
        let _project = project.modify(LockMode::Enforce).map_err(policy_error)?;
        let _package = project
            .package_in(tx, package)
            .await
            .map_err(policy_error)?
            .modify(LockMode::Enforce)
            .map_err(policy_error)?;
    } else {
        project.check_create_package().map_err(policy_error)?;
    }

    scm::ensure_writable_in(tx, target.project_id, target.package_id).await?;
    check_limit(tx, target.project_id, None, source).await?;
    if let Some(id) = target.package_id {
        check_limit(tx, target.project_id, Some(id), source).await?;
    }
    Ok(())
}

async fn check_limit(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    package_id: Option<i64>,
    source: &ProjectName,
) -> Result<(), SourceServiceError> {
    let attributes = PgAttributes
        .list(
            tx,
            &Scope {
                project_id,
                package_id,
                binary: None,
            },
        )
        .await
        .map_err(internal)?;
    if attributes.attributes.iter().any(|attr| {
        attr.namespace == "OBS"
            && attr.name == "LimitReleaseSourceProject"
            && !attr.values.iter().any(|value| value == source.as_str())
    }) {
        return Err(SourceServiceError::new(
            SourceErrorKind::Forbidden,
            "release_source_project_not_allowed",
            "The destination does not allow releases from this source project",
        ));
    }
    Ok(())
}

fn same_preview(expected: &ReleasePreview, live: &ReleasePreview) -> bool {
    expected.source == live.source
        && expected.source_project_id == live.source_project_id
        && expected.source_package_id == live.source_package_id
        && expected.source_revision_id == live.source_revision_id
        && expected.source_rev == live.source_rev
        && expected.raw_srcmd5 == live.raw_srcmd5
        && expected.effective_srcmd5 == live.effective_srcmd5
        && expected.read == live.read
        && expected.source_chain == live.source_chain
        && expected
            .inputs
            .iter()
            .map(input_key)
            .eq(live.inputs.iter().map(input_key))
        && expected
            .targets
            .iter()
            .map(target_key)
            .eq(live.targets.iter().map(target_key))
}

fn input_key(input: &ReleaseBuild) -> impl PartialEq + '_ {
    (
        &input.target,
        &input.producer,
        input.repository_id,
        input.generation,
    )
}

fn target_key(target: &ReleaseDestination) -> impl PartialEq + '_ {
    (
        &target.package,
        target.project_id,
        target.package_id,
        target.head_id,
        target.head,
        &target.target,
        &target.producer,
        target.repository_id,
        target.generation,
        &target.policy_digest,
    )
}

fn stale() -> SourceServiceError {
    SourceServiceError::new(
        SourceErrorKind::Conflict,
        "release_stale",
        "Release conditions changed",
    )
}

fn policy_error(denial: Denial) -> SourceServiceError {
    let (kind, code) = match denial {
        Denial::Unavailable => return internal(denial),
        Denial::InactiveUser => (SourceErrorKind::Forbidden, "invalid_token"),
        Denial::UnknownProject(_) | Denial::UnknownPackage { .. } => {
            (SourceErrorKind::NotFound, "not_found")
        }
        Denial::Locked => (SourceErrorKind::Forbidden, "locked"),
        Denial::SourceAccess => (SourceErrorKind::Forbidden, "source_access_no_permission"),
        _ => (SourceErrorKind::Forbidden, "permission_denied"),
    };
    let summary = match code {
        "not_found" => "Not found".into(),
        "invalid_token" => "Invalid token".into(),
        _ => denial.to_string(),
    };
    SourceServiceError::new(kind, code, summary)
}

fn internal(error: impl Display) -> SourceServiceError {
    tracing::error!(%error, "could not authorize release");
    SourceServiceError::new(
        SourceErrorKind::Internal,
        "internal_error",
        "Could not authorize release",
    )
}

fn api_error(error: SourceServiceError) -> ApiError {
    if matches!(error.kind, SourceErrorKind::Conflict) {
        return ApiError::new(StatusCode::CONFLICT, error.code, error.summary);
    }
    error.into()
}
