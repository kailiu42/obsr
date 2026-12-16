//! Durable release and authorization conditions, rechecked with PostgreSQL only.

use std::collections::BTreeSet;

use obsr_db::auth::groups::{GroupRepository, PgGroups};
use obsr_db::auth::users::{PgUsers, UserRepository};
use obsr_db::build::transfers::{Transfer, TransferError};
use obsr_db::build::{Target, describe_target};
use obsr_db::source::attributes::{PgAttributes, Scope};
use obsr_db::source::packages::{PackageError, PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectError, ProjectRepository};
use obsr_model::types::{Login, ProjectName, Sha256, TransferKind};
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::ServiceTarget;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgTransaction;

use super::super::{
    collaboration,
    snapshot::{FrozenSource, Guards},
};
use super::{ReleaseSourcePreview, conflict, database_error};

#[derive(Debug, Serialize, Deserialize)]
struct ReleaseFacts {
    source: FrozenSource,
    policy_inputs: FrozenSource,
    targets: Vec<ServiceTarget>,
    policy_digest: Sha256,
}

/// Freezes the PostgreSQL facts on which caller-side release authorization depends.
///
/// Use the same repeatable-read transaction for authorizing the actor and reading
/// project/package authorization, target locks and explicit release attributes.
/// `targets` must enumerate each selected destination's base source package by name,
/// even if not created yet. No caller policy or external credentials are serialized.
///
/// # Errors
/// Returns a conflict for stale source preview or inactive actor and propagates lookup failures.
pub async fn freeze(
    tx: &mut PgTransaction<'_>,
    source: ReleaseSourcePreview,
    actor: &Login,
    targets: Vec<ServiceTarget>,
) -> Result<Value, ApiError> {
    if !source.source.is_current(tx).await? {
        return Err(conflict());
    }
    let mut scopes = Vec::new();
    let mut names = BTreeSet::new();
    for scope in source.read.iter().chain(&targets) {
        for parent in scope.project.parents() {
            if names.insert(parent) {
                scopes.push(ServiceTarget {
                    project: ProjectName::try_from(parent).map_err(database_error)?,
                    package: None,
                });
            }
        }
    }
    scopes.extend(source.read);
    scopes.extend(targets.iter().cloned());
    let mut authorization = Guards::default();
    authorization.observe_authorization(tx, &scopes).await?;
    let policy_digest = policy_digest(tx, actor, &targets).await?;
    serde_json::to_value(ReleaseFacts {
        source: source.source,
        policy_inputs: authorization.freeze()?,
        targets,
        policy_digest,
    })
    .map_err(database_error)
}

/// Revalidates durable release facts under settlement locks without storage or network calls.
///
/// This function is suitable for [`obsr_db::build::transfers::PgTransfers::commit_checked`].
/// Its only I/O is through the already-open settlement transaction.
///
/// # Errors
/// Rejects changed metadata, actor roles, target release attributes, or source-chain inputs.
pub async fn revalidate(
    tx: &mut PgTransaction<'_>,
    transfer: &Transfer,
    caller_facts: &Value,
) -> Result<(), TransferError> {
    if transfer.plan.kind != TransferKind::Release {
        return Err(TransferError::InvalidInput);
    }
    let facts = ReleaseFacts::deserialize(caller_facts)?;
    lock_dependencies(tx, transfer, &facts).await?;
    let policy = policy_digest(tx, &transfer.plan.actor, &facts.targets)
        .await
        .map_err(condition_error)?;
    if policy != facts.policy_digest
        || !facts.source.is_current(tx).await.map_err(condition_error)?
        || !facts
            .policy_inputs
            .is_current(tx)
            .await
            .map_err(condition_error)?
    {
        return Err(TransferError::Conflict);
    }
    Ok(())
}

async fn policy_digest(
    tx: &mut PgTransaction<'_>,
    actor: &Login,
    targets: &[ServiceTarget],
) -> Result<Sha256, ApiError> {
    let user = PgUsers
        .get_by_login(tx, actor)
        .await
        .map_err(database_error)?
        .filter(|user| user.suspended_at.is_none())
        .ok_or_else(conflict)?;
    let roles = PgUsers
        .global_roles(tx, user.id)
        .await
        .map_err(database_error)?;
    let groups = PgGroups
        .groups_of(tx, user.id)
        .await
        .map_err(database_error)?;
    let mut limits = Vec::with_capacity(targets.len());
    for target in targets {
        let project = PgProjects
            .get_by_name(tx, &target.project)
            .await
            .map_err(database_error)?
            .ok_or_else(conflict)?;
        limits.push(release_limit(tx, project.id, None).await?);
        if let Some(name) = &target.package
            && let Some(package) = PgPackages
                .get_by_name(tx, project.id, name)
                .await
                .map_err(database_error)?
        {
            limits.push(release_limit(tx, project.id, Some(package.id)).await?);
        }
    }
    Ok(collaboration::hash(format_args!(
        "{actor:?}{id:?}{roles:?}{groups:?}{limits:?}",
        id = user.id
    )))
}

async fn release_limit(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    package_id: Option<i64>,
) -> Result<Option<Vec<String>>, ApiError> {
    let attrs = PgAttributes
        .list(
            tx,
            &Scope {
                project_id,
                package_id,
                binary: None,
            },
        )
        .await
        .map_err(database_error)?;
    Ok(attrs
        .attributes
        .into_iter()
        .find(|attr| attr.namespace == "OBS" && attr.name == "LimitReleaseSourceProject")
        .map(|attr| attr.values))
}

async fn lock_dependencies(
    tx: &mut PgTransaction<'_>,
    transfer: &Transfer,
    facts: &ReleaseFacts,
) -> Result<(), TransferError> {
    let targets: BTreeSet<_> = transfer
        .plan
        .targets
        .iter()
        .map(|target| (target.repository_id, &target.arch))
        .chain(
            transfer
                .plan
                .inputs
                .iter()
                .map(|input| (input.repository_id, &input.arch)),
        )
        .collect();
    let mut locked_names = BTreeSet::new();
    for (repository_id, arch) in targets {
        let target = Target {
            repository_id,
            arch: arch.clone(),
        };
        let info = describe_target(tx, &target)
            .await?
            .ok_or(TransferError::Conflict)?;
        let project = info.prpa.into_parts().0;
        locked_names.extend(project.parents().map(str::to_owned));
        locked_names.insert(project.into());
    }
    let projects: BTreeSet<_> = facts
        .source
        .projects
        .iter()
        .chain(&facts.policy_inputs.projects)
        .collect();
    let mut additional = BTreeSet::new();
    for name in projects {
        if !locked_names.contains(name.as_str()) {
            // The DB transfer already took shared name locks for its inputs,
            // destinations and ancestors. Don't upgrade those shared locks.
            obsr_db::advisory::xact_lock(tx, "source-project-name", name.as_str())
                .await
                .map_err(lock_error)?;
            if let Some(project) = PgProjects
                .get_by_name(tx, name)
                .await
                .map_err(project_error)?
            {
                additional.insert(project.id);
            }
        }
    }
    for project in additional {
        PgProjects.lock(tx, project).await.map_err(project_error)?;
    }
    let package_scopes: BTreeSet<_> = facts
        .source
        .packages()
        .chain(facts.policy_inputs.packages())
        .collect();
    let locked_packages: BTreeSet<_> = transfer
        .plan
        .inputs
        .iter()
        .map(|input| input.package_id)
        .chain(
            transfer
                .plan
                .targets
                .iter()
                .filter_map(|target| target.package_id),
        )
        .collect();
    let mut packages = BTreeSet::new();
    for (project, name) in package_scopes {
        if let Some(package) = PgPackages
            .get_by_name(tx, *project, name)
            .await
            .map_err(package_error)?
            && !locked_packages.contains(&package.id)
        {
            packages.insert(package.id);
        }
    }
    for package in packages {
        PgPackages.lock(tx, package).await.map_err(package_error)?;
    }
    Ok(())
}

fn project_error(error: ProjectError) -> TransferError {
    match error {
        ProjectError::Database(error) => lock_error(error),
        ProjectError::NotFound => TransferError::Conflict,
        error => condition_error(database_error(error)),
    }
}

fn package_error(error: PackageError) -> TransferError {
    match error {
        PackageError::Database(error) => lock_error(error),
        PackageError::NotFound => TransferError::Conflict,
        error => error.into(),
    }
}

fn lock_error(error: sqlx::Error) -> TransferError {
    if error
        .as_database_error()
        .and_then(|error| error.code())
        .as_deref()
        == Some("40P01")
    {
        TransferError::WriterBusy
    } else {
        error.into()
    }
}

fn condition_error(error: ApiError) -> TransferError {
    let (status, body) = error.into_parts();
    if status.is_server_error() {
        tracing::error!(code = %body.error, summary = %body.message, "release conditions unavailable");
        return TransferError::Database(sqlx::Error::Protocol(body.message));
    }
    TransferError::Conflict
}
