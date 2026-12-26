use axum::http::StatusCode;
use obsr_backend::{
    BuildControlQuery,
    source::{CommitOptions, collaboration::SourcePackage, release::ReleaseOptions},
};
use obsr_db::{
    auth::trigger_tokens::{
        MessageDigest, PgTriggerTokens, TriggerError, TriggerRequest, TriggerResult, TriggerTarget,
        TriggerToken, TriggerTokenRepository,
    },
    source::{
        meta::RepositorySpec,
        packages::{Package, PackageRepository, PgPackages},
        projects::{PgProjects, Project, ProjectRepository},
    },
};
use obsr_model::types::{
    MultibuildName, PackageName, ProjectName, TriggerInvocationId, TriggerOperation,
};
use sqlx::PgTransaction;

use crate::{
    app::AppState,
    authz::{Authorized, Denial, LockMode, ModifyPackage, Subject},
    build::access::source_package,
    error::ApiError,
    routes::build::rebuild_selection,
    source::{
        meta::write_lock,
        scm::{self, ensure_writable_in, queue_sync},
        services, unsupported,
    },
    ui::events,
};

use super::{Selection, bad_request, binding, invalid, project_binding, release, storage};

enum Selected {
    Rebuild {
        query: BuildControlQuery,
        source: Option<PackageName>,
    },
    Runservice {
        project: ProjectName,
        package: PackageName,
    },
    Release(Box<release::Prepared>),
    Scmsync {
        project: ProjectName,
        package: Option<PackageName>,
    },
}

impl Selected {
    fn target(&self) -> (&ProjectName, Option<&PackageName>) {
        match self {
            Self::Rebuild { query, source } => (&query.project, source.as_ref()),
            Self::Runservice { project, package } => (project, Some(package)),
            Self::Release(prepared) => {
                let source = &prepared.options.source;
                (&source.project, Some(&source.package))
            }
            Self::Scmsync { project, package } => (project, package.as_ref()),
        }
    }
}

enum Dispatch {
    Rebuild {
        project_id: i64,
        query: BuildControlQuery,
    },
    Runservice {
        owner: Subject,
        package: Authorized<ModifyPackage>,
    },
    Release {
        owner: Subject,
        prepared: Box<release::Prepared>,
    },
}

enum Admission {
    Dispatch(Dispatch),
    Scmsync {
        project_id: i64,
        package_id: Option<i64>,
    },
}

impl Dispatch {
    async fn run(&self, state: &AppState) -> Result<(), ApiError> {
        match self {
            Self::Rebuild { project_id, query } => {
                rebuild_selection(state, *project_id, query).await
            }
            Self::Runservice { owner, package } => {
                services::run(
                    state,
                    owner,
                    package,
                    CommitOptions {
                        user: owner.login().ok_or_else(invalid)?,
                        comment: None,
                        request_id: None,
                        expected_rev: None,
                        deferred: Default::default(),
                    },
                )
                .await
            }
            Self::Release { owner, prepared } => prepared.run(state, owner).await,
        }
    }
}

/// Authorizes and records an operation with the token owner's current privileges before dispatch.
pub(crate) async fn invoke(
    state: &AppState,
    token: TriggerToken,
    digest: Option<MessageDigest>,
    selection: Selection,
) -> Result<(), ApiError> {
    let selection = select(state, &token, selection).await?;
    // Metadata writers take the same lock. Take it before opening the admission
    // transaction and keep it across the name-based backend dispatch.
    let metadata = write_lock(state, selection.target().0).await?;
    let mut tx = state.pool.begin().await.map_err(database)?;
    let Some((id, dispatch)) = admit(&mut tx, &token, digest, selection).await? else {
        // SCM synchronization is queued and settled atomically with admission.
        return tx.commit().await.map_err(database);
    };

    // Once commit starts, client cancellation must not interrupt dispatch or settlement.
    let state = state.clone();
    tokio::spawn(async move {
        tx.commit().await.map_err(database)?;
        let result = dispatch.run(&state).await;
        drop(metadata);

        let outcome = if result.is_ok() {
            TriggerResult::Succeeded
        } else {
            TriggerResult::Failed
        };
        if finish(&state, id, outcome).await.is_err() {
            // The operation outcome is final even if recording it fails.
            tracing::error!(
                invocation_id = id.get(),
                "could not settle trigger invocation"
            );
        }
        if result.is_ok()
            && let Dispatch::Rebuild { query, .. } = dispatch
        {
            events::results_changed(&state, query.project.as_str()).await;
        }
        result
    })
    .await
    .map_err(|_| storage(TriggerError::Storage))?
}

/// Resolve the actual target and check admission policy without recording a token use.
pub(crate) async fn preview(
    state: &AppState,
    token: &TriggerToken,
    selection: Selection,
) -> Result<(ProjectName, Option<PackageName>), ApiError> {
    let selection = select(state, token, selection).await?;
    let (project, package) = selection.target();
    let target = (project.clone(), package.cloned());
    let _metadata = write_lock(state, project).await?;
    let mut tx = state.pool.begin().await.map_err(database)?;
    let (project, package, _) = resolve_target(&mut tx, token, &selection).await?;
    authorize(&mut tx, token, selection, project, package).await?;
    tx.rollback().await.map_err(database)?;
    Ok(target)
}

async fn select(
    state: &AppState,
    token: &TriggerToken,
    selection: Selection,
) -> Result<Selected, ApiError> {
    if token.operation != TriggerOperation::Release && selection.has_release_selectors() {
        return Err(bad_request());
    }
    let package_binding = || match token.binding {
        Some(TriggerTarget::Package(id)) => Ok(Some(id)),
        Some(TriggerTarget::Project(_)) => Err(bad_request()),
        None => Ok(None),
    };
    match token.operation {
        TriggerOperation::Rebuild => select_rebuild(state, package_binding()?, selection).await,
        TriggerOperation::Runservice => {
            select_runservice(state, package_binding()?, selection).await
        }
        TriggerOperation::Release => {
            select_release(state, token, package_binding()?, selection).await
        }
        TriggerOperation::Scmsync => select_scmsync(state, token.binding, selection).await,
    }
}

async fn select_rebuild(
    state: &AppState,
    binding_id: Option<i64>,
    selection: Selection,
) -> Result<Selected, ApiError> {
    let mut project = selector(selection.project)?;
    let mut package: Option<MultibuildName> = selector(selection.package)?;
    let mut source = package
        .as_ref()
        .map(source_package)
        .transpose()
        .map_err(|_| bad_request())?;

    if let Some(id) = binding_id {
        let (bound_project, bound_source) =
            bound_target(state, id, project.as_ref(), source.as_ref()).await?;
        if package.is_none() {
            package = Some(
                bound_source
                    .as_str()
                    .parse()
                    .map_err(|_| storage(TriggerError::Storage))?,
            );
        }
        project = Some(bound_project);
        source = Some(bound_source);
    }

    let mut query = BuildControlQuery::new(project.ok_or_else(bad_request)?);
    query.packages.extend(package);
    query.repository = selector(selection.repository)?;
    query.arch = selector(selection.arch)?;
    Ok(Selected::Rebuild { query, source })
}

async fn select_runservice(
    state: &AppState,
    binding_id: Option<i64>,
    selection: Selection,
) -> Result<Selected, ApiError> {
    if selection.repository.is_some() || selection.arch.is_some() {
        return Err(bad_request());
    }
    let project = selector(selection.project)?;
    let package = selector(selection.package)?;
    let (project, package) = match binding_id {
        Some(id) => bound_target(state, id, project.as_ref(), package.as_ref()).await?,
        None => (
            project.ok_or_else(|| missing_parameter("project"))?,
            package.ok_or_else(|| missing_parameter("package"))?,
        ),
    };
    Ok(Selected::Runservice { project, package })
}

async fn select_scmsync(
    state: &AppState,
    binding: Option<TriggerTarget>,
    selection: Selection,
) -> Result<Selected, ApiError> {
    if selection.repository.is_some() || selection.arch.is_some() {
        return Err(bad_request());
    }
    let project = selector(selection.project)?;
    let package = selector(selection.package)?;
    let (project, package) = match binding {
        Some(TriggerTarget::Project(id)) => {
            if package.is_some() {
                return Err(bad_request());
            }
            let mut conn = state.pool.acquire().await.map_err(database)?;
            let bound = project_binding(&mut conn, id)
                .await?
                .ok_or_else(target_missing)?;
            if project.is_some_and(|project| project != bound) {
                return Err(invalid());
            }
            (bound, None)
        }
        Some(TriggerTarget::Package(id)) => {
            let (project, package) =
                bound_target(state, id, project.as_ref(), package.as_ref()).await?;
            (project, Some(package))
        }
        None => (
            project.ok_or_else(|| missing_parameter("project"))?,
            package,
        ),
    };
    Ok(Selected::Scmsync { project, package })
}

async fn select_release(
    state: &AppState,
    token: &TriggerToken,
    package_binding: Option<i64>,
    selection: Selection,
) -> Result<Selected, ApiError> {
    if selection.setrelease.is_some() {
        return Err(unsupported("setrelease"));
    }
    let repository = selector(selection.repository)?;
    let target_project = selector(selection.targetproject)?;
    let target_repository = selector(selection.targetrepository)?;
    if target_project.is_some() || target_repository.is_some() {
        for (supplied, name) in [
            (repository.is_some(), "repository"),
            (target_project.is_some(), "targetproject"),
            (target_repository.is_some(), "targetrepository"),
        ] {
            if !supplied {
                return Err(missing_parameter(name));
            }
        }
    }
    let project = selector(selection.project)?;
    let (package, flavor) = if let Some(value) = selection.package {
        // An explicit trailing colon selects only the unflavored build.
        let unflavored = value.strip_suffix(':');
        if unflavored.is_some_and(|base| base.contains(':')) {
            return Err(bad_request());
        }
        let name: MultibuildName = unflavored
            .unwrap_or(&value)
            .parse()
            .map_err(|_| bad_request())?;
        let package = source_package(&name).map_err(|_| bad_request())?;
        let flavor = if unflavored.is_some() {
            Some(String::new())
        } else if name.as_str() == package.as_str() {
            None
        } else {
            name.as_str()
                .split_once(':')
                .map(|(_, flavor)| flavor.to_owned())
        };
        (Some(package), flavor)
    } else {
        (None, None)
    };
    let (project, package) = match package_binding {
        Some(id) => bound_target(state, id, project.as_ref(), package.as_ref()).await?,
        None => (
            project.ok_or_else(|| missing_parameter("project"))?,
            package.ok_or_else(|| missing_parameter("package"))?,
        ),
    };
    let options = ReleaseOptions {
        source: SourcePackage { project, package },
        repository,
        target_project,
        target_repository,
        arch: selector(selection.arch)?,
        flavor,
        rev: selector(selection.rev)?,
        setrelease: None,
    };
    let prepared = release::Prepared::new(state, token, options).await?;
    Ok(Selected::Release(Box::new(prepared)))
}

async fn bound_target(
    state: &AppState,
    id: i64,
    project: Option<&ProjectName>,
    package: Option<&PackageName>,
) -> Result<(ProjectName, PackageName), ApiError> {
    // Discover names without keeping a main-pool connection while waiting for the metadata lock.
    let mut conn = state.pool.acquire().await.map_err(database)?;
    let (bound_project, bound_package) =
        binding(&mut conn, id).await?.ok_or_else(target_missing)?;
    if project.is_some_and(|name| *name != bound_project)
        || package.is_some_and(|name| *name != bound_package)
    {
        return Err(invalid());
    }
    Ok((bound_project, bound_package))
}

async fn admit(
    tx: &mut PgTransaction<'_>,
    token: &TriggerToken,
    digest: Option<MessageDigest>,
    selection: Selected,
) -> Result<Option<(TriggerInvocationId, Dispatch)>, ApiError> {
    let (project, package, target) = resolve_target(tx, token, &selection).await?;
    let id = PgTriggerTokens
        .start(
            tx,
            TriggerRequest {
                token_id: token.id,
                owner_id: token.owner_id,
                version: token.version,
                operation: token.operation,
                target,
                message_digest: digest,
            },
        )
        .await
        .map_err(storage)?;
    // `start` locked the owner, token and target. A denial below rolls back
    // both the invocation and the update to the token's last-use timestamp.
    match authorize(tx, token, selection, project, package).await? {
        Admission::Dispatch(dispatch) => Ok(Some((id, dispatch))),
        Admission::Scmsync {
            project_id,
            package_id,
        } => {
            queue_sync(tx, project_id, package_id).await?;
            PgTriggerTokens
                .finish(tx, id, TriggerResult::Succeeded)
                .await
                .map_err(storage)?;
            Ok(None)
        }
    }
}

fn missing_target(token: &TriggerToken, selection: &Selected) -> fn() -> ApiError {
    if token.binding.is_none()
        && matches!(
            selection,
            Selected::Runservice { .. } | Selected::Release(_)
        )
    {
        unknown_package
    } else {
        target_missing
    }
}

async fn resolve_target(
    tx: &mut PgTransaction<'_>,
    token: &TriggerToken,
    selection: &Selected,
) -> Result<(Project, Option<Package>, TriggerTarget), ApiError> {
    let missing = missing_target(token, selection);
    let (project_name, package_name) = selection.target();
    let project = PgProjects
        .get_by_name(tx, project_name)
        .await
        .map_err(|_| storage(TriggerError::Storage))?
        .ok_or_else(missing)?;
    let project_id = project.id;
    let package = if let Some(source) = package_name {
        Some(
            PgPackages
                .get_by_name(tx, project_id, source)
                .await
                .map_err(|_| storage(TriggerError::Storage))?
                .ok_or_else(missing)?,
        )
    } else {
        None
    };
    let package_id = package.as_ref().map(|row| row.id);
    // A deleted binding cannot resolve to the new incarnation of the same name.
    let target = package_id.map_or(TriggerTarget::Project(project_id), TriggerTarget::Package);
    if token.binding.is_some_and(|binding| binding != target) {
        return Err(target_missing());
    }
    Ok((project, package, target))
}

async fn authorize(
    tx: &mut PgTransaction<'_>,
    token: &TriggerToken,
    selection: Selected,
    project: Project,
    package: Option<Package>,
) -> Result<Admission, ApiError> {
    let missing = missing_target(token, &selection);
    let owner = Subject::for_owner(tx, token.owner_id)
        .await
        .map_err(admission_denial)?;
    let project_denial = |denial| match denial {
        Denial::UnknownProject(_) => missing(),
        denial => admission_denial(denial),
    };
    let dispatch = match selection {
        Selected::Rebuild { query, .. } => {
            let (scope, repositories) = owner
                .project_in(tx, project)
                .await
                .map_err(project_denial)?;
            let project_id = if let Some(package) = package {
                authorize_package(tx, scope, package)
                    .await?
                    .target()
                    .project_id
            } else {
                scope
                    .modify(LockMode::Enforce)
                    .map_err(admission_denial)?
                    .target()
                    .id
            };
            validate_repositories(&query, &repositories)?;
            Dispatch::Rebuild { project_id, query }
        }
        Selected::Runservice { .. } => {
            let (scope, _) = owner
                .project_in(tx, project)
                .await
                .map_err(project_denial)?;
            let package = authorize_package(tx, scope, package.ok_or_else(missing)?).await?;
            let target = package.target();
            ensure_writable_in(tx, target.project_id, Some(target.id)).await?;
            Dispatch::Runservice { owner, package }
        }
        Selected::Release(prepared) => {
            prepared.admit(tx, &owner).await?;
            Dispatch::Release { owner, prepared }
        }
        Selected::Scmsync { .. } => {
            let (scope, _) = owner
                .project_in(tx, project)
                .await
                .map_err(project_denial)?;
            let (project_id, package_id) = if let Some(package) = package {
                let package = scope
                    .package_in(tx, package)
                    .await
                    .map_err(admission_denial)?;
                let authorized = scm::authorize_package(&package).map_err(admission_denial)?;
                let target = authorized.target();
                (target.project_id, Some(target.id))
            } else {
                let project = scope.modify(LockMode::Enforce).map_err(admission_denial)?;
                (project.target().id, None)
            };
            return Ok(Admission::Scmsync {
                project_id,
                package_id,
            });
        }
    };
    Ok(Admission::Dispatch(dispatch))
}

async fn authorize_package(
    tx: &mut PgTransaction<'_>,
    scope: crate::authz::ProjectScope<'_>,
    package: obsr_db::source::packages::Package,
) -> Result<Authorized<ModifyPackage>, ApiError> {
    scope
        .package_in(tx, package)
        .await
        .map_err(admission_denial)?
        .modify(LockMode::Enforce)
        .map_err(admission_denial)
}

fn validate_repositories(
    query: &BuildControlQuery,
    repositories: &[RepositorySpec],
) -> Result<(), ApiError> {
    let repositories = if let Some(repository) = &query.repository {
        let found = repositories
            .iter()
            .find(|entry| &entry.name == repository)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "unknown_repository",
                    format!("unknown repository '{repository}'"),
                )
            })?;
        std::slice::from_ref(found)
    } else {
        repositories
    };
    match &query.arch {
        Some(arch)
            if !repositories
                .iter()
                .any(|repo| repo.architectures.contains(arch)) =>
        {
            Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "unknown_arch",
                format!("architecture '{arch}' is not configured for this selection"),
            ))
        }
        None if repositories
            .iter()
            .all(|repo| repo.architectures.is_empty()) =>
        {
            Err(target_missing())
        }
        _ => Ok(()),
    }
}

async fn finish(
    state: &AppState,
    id: TriggerInvocationId,
    result: TriggerResult,
) -> Result<(), TriggerError> {
    let mut tx = state.pool.begin().await?;
    PgTriggerTokens.finish(&mut tx, id, result).await?;
    tx.commit().await?;
    Ok(())
}

fn selector<T: TryFrom<String>>(value: Option<String>) -> Result<Option<T>, ApiError> {
    value
        .map(|s| T::try_from(s).map_err(|_| bad_request()))
        .transpose()
}

pub(super) fn admission_denial(denial: Denial) -> ApiError {
    match denial {
        Denial::InactiveUser => invalid(),
        Denial::UnknownProject(_) | Denial::UnknownPackage { .. } => target_missing(),
        denial => denial.into(),
    }
}

pub(super) fn target_missing() -> ApiError {
    storage(TriggerError::Target)
}

pub(super) fn unknown_package() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "unknown_package",
        "Package not found",
    )
}

fn missing_parameter(name: &str) -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "missing_parameter",
        format!("Missing parameter: {name}"),
    )
}

fn database(_: sqlx::Error) -> ApiError {
    storage(TriggerError::Storage)
}
