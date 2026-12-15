use axum::http::StatusCode;
use obsr_backend::BuildControlQuery;
use obsr_db::{
    auth::trigger_tokens::{
        MessageDigest, PgTriggerTokens, TriggerError, TriggerRequest, TriggerResult, TriggerTarget,
        TriggerToken, TriggerTokenRepository,
    },
    source::{
        meta::RepositorySpec,
        packages::{PackageRepository, PgPackages},
        projects::{PgProjects, ProjectRepository},
    },
};
use obsr_model::types::{MultibuildName, PackageName, TriggerInvocationId};
use sqlx::PgTransaction;

use crate::{
    app::AppState,
    authz::{Denial, LockMode, Subject},
    build::access::source_package,
    error::ApiError,
    routes::build::rebuild_selection,
    source::meta::write_lock,
    ui::events,
};

use super::{Selection, bad_request, binding, invalid, storage};

struct Rebuild {
    query: BuildControlQuery,
    source: Option<PackageName>,
}

/// Authorizes a rebuild with the token owner's current privileges and dispatches it once admitted.
pub(crate) async fn rebuild(
    state: &AppState,
    token: TriggerToken,
    digest: Option<MessageDigest>,
    selection: Selection,
) -> Result<(), ApiError> {
    let rebuild = resolve_selection(state, token.package_id, selection).await?;
    // Metadata writers take the same lock. Take it before opening the admission
    // transaction and keep it across the name-based backend dispatch.
    let metadata = write_lock(state, &rebuild.query.project).await?;
    let mut tx = state.pool.begin().await.map_err(database)?;
    let (id, project_id) = admit(&mut tx, &token, digest, &rebuild).await?;

    // Once commit starts, client cancellation must not interrupt dispatch or settlement.
    let state = state.clone();
    tokio::spawn(async move {
        tx.commit().await.map_err(database)?;
        let dispatch = rebuild_selection(&state, project_id, &rebuild.query).await;
        drop(metadata);

        let outcome = if dispatch.is_ok() {
            TriggerResult::Succeeded
        } else {
            TriggerResult::Failed
        };
        if finish(&state, id, outcome).await.is_err() {
            // The build outcome is final even if recording it fails.
            tracing::error!(
                invocation_id = id.get(),
                "could not settle trigger invocation"
            );
        }
        if dispatch.is_ok() {
            events::results_changed(&state, rebuild.query.project.as_str()).await;
        }
        dispatch
    })
    .await
    .map_err(|_| storage(TriggerError::Storage))?
}

async fn resolve_selection(
    state: &AppState,
    binding_id: Option<i64>,
    selection: Selection,
) -> Result<Rebuild, ApiError> {
    let mut project = selector(selection.project)?;
    let mut package: Option<MultibuildName> = selector(selection.package)?;
    let mut source = package
        .as_ref()
        .map(source_package)
        .transpose()
        .map_err(|_| bad_request())?;

    if let Some(id) = binding_id {
        // Discover the canonical name without keeping a main-pool connection
        // while waiting for the metadata lock.
        let (bound_project, bound_source) = {
            let mut conn = state.pool.acquire().await.map_err(database)?;
            binding(&mut conn, id).await?.ok_or_else(target_missing)?
        };
        if project.as_ref().is_some_and(|name| *name != bound_project)
            || source.as_ref().is_some_and(|name| *name != bound_source)
        {
            return Err(invalid());
        }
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
    Ok(Rebuild { query, source })
}

async fn admit(
    tx: &mut PgTransaction<'_>,
    token: &TriggerToken,
    digest: Option<MessageDigest>,
    rebuild: &Rebuild,
) -> Result<(TriggerInvocationId, i64), ApiError> {
    let project = PgProjects
        .get_by_name(tx, &rebuild.query.project)
        .await
        .map_err(|_| storage(TriggerError::Storage))?
        .ok_or_else(target_missing)?;
    let project_id = project.id;
    let package = if let Some(source) = &rebuild.source {
        Some(
            PgPackages
                .get_by_name(tx, project_id, source)
                .await
                .map_err(|_| storage(TriggerError::Storage))?
                .ok_or_else(target_missing)?,
        )
    } else {
        None
    };
    let package_id = package.as_ref().map(|row| row.id);
    // A deleted binding cannot resolve to the new incarnation of the same name.
    if token.package_id.is_some() && token.package_id != package_id {
        return Err(target_missing());
    }

    let id = PgTriggerTokens
        .start(
            tx,
            TriggerRequest {
                token_id: token.id,
                owner_id: token.owner_id,
                version: token.version,
                operation: token.operation,
                target: package_id
                    .map_or(TriggerTarget::Project(project_id), TriggerTarget::Package),
                message_digest: digest,
            },
        )
        .await
        .map_err(storage)?;
    // `start` locked the owner, token and target. A denial below rolls back
    // both the invocation and the update to the token's last-use timestamp.
    let owner = Subject::for_owner(tx, token.owner_id)
        .await
        .map_err(admission_denial)?;
    let (scope, repositories) = owner
        .project_in(tx, project)
        .await
        .map_err(admission_denial)?;
    let authorized_project = if let Some(package) = package {
        scope
            .package_in(tx, package)
            .await
            .map_err(admission_denial)?
            .modify(LockMode::Enforce)
            .map_err(admission_denial)?
            .target()
            .project_id
    } else {
        scope
            .modify(LockMode::Enforce)
            .map_err(admission_denial)?
            .target()
            .id
    };
    validate_repositories(&rebuild.query, &repositories)?;
    Ok((id, authorized_project))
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

fn admission_denial(denial: Denial) -> ApiError {
    match denial {
        Denial::InactiveUser => invalid(),
        Denial::UnknownProject(_) | Denial::UnknownPackage { .. } => target_missing(),
        denial => denial.into(),
    }
}

fn target_missing() -> ApiError {
    storage(TriggerError::Target)
}

fn database(_: sqlx::Error) -> ApiError {
    storage(TriggerError::Storage)
}
