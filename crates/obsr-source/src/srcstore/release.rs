//! Resolves release inputs and stages verified, self-contained destination source trees.

mod conditions;
#[cfg(test)]
mod tests;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use obsr_db::build::Target;
use obsr_db::build::transfers::{
    Lease, PgTransfers, PreparedFile, PreparedTree, Transfer, TransferError,
};
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::source::revisions::{
    PgSources, RevisionSelector, SourceRepository, SourceRevision, TreeEntry,
};
use obsr_model::types::{
    MultibuildName, PackageName, ProjectKind, ProjectName, Rev, Sha256, SrcMd5, TransferKind,
    TransferState,
};
use obsr_storage_client::server::auth::ServiceCaller;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::transfer::{ReleaseTreeRequest, TRANSFER_LEASE_SECONDS};
use obsr_storage_client::v1::{LinkHop, ServiceTarget};
use serde::{Deserialize, Serialize};

use super::{
    SrcstoreState, multibuild, routes,
    snapshot::{self, FrozenSource, Guards, Selection, Snapshot, View},
};

pub use conditions::{RevalidationError, freeze, revalidate};

/// Resolved commit, source dependencies, and build producers for a manual release.
#[derive(Debug, Serialize, Deserialize)]
pub struct ReleaseSourcePreview {
    /// Owning project's stable ID.
    pub project_id: i64,
    /// Base package incarnation.
    pub package_id: i64,
    /// Latest committed revision identity.
    pub revision_id: i64,
    /// Latest committed revision number.
    pub rev: Rev,
    /// Exact unexpanded source key recorded by the revision.
    pub raw_srcmd5: SrcMd5,
    /// Exact effective build input, after resolving links and services.
    pub effective_srcmd5: SrcMd5,
    /// Digest of the self-contained output's real files.
    pub content_srcmd5: SrcMd5,
    /// Digest binding the release selector to these exact source inputs.
    pub selection: Sha256,
    /// Package-link hops, in traversal order.
    pub hops: Vec<LinkHop>,
    /// Projects and packages that contributed to source lookup, for read authorization.
    pub read: Vec<ServiceTarget>,
    /// Producers configured by the effective source tree, including the base when enabled.
    pub producers: Vec<MultibuildName>,
    source: FrozenSource,
}

/// Trusted storage handler for source discovery before transfer admission.
///
/// # Errors
/// Rejects missing, uncommitted, or unexpandable source inputs.
pub(super) async fn preview_release_source(
    _caller: ServiceCaller,
    State(state): State<SrcstoreState>,
    path: routes::PackagePath,
) -> Result<Json<ReleaseSourcePreview>, ApiError> {
    let Path((project, package)) = path.map_err(routes::invalid_path)?;
    preview(&state, &project, &package).await.map(Json)
}

/// Discovers committed source and its resolved dependencies on the owning shard.
///
/// # Errors
/// Rejects wrong shard placement and missing, uncommitted, or unexpandable sources.
pub async fn preview(
    state: &SrcstoreState,
    project: &ProjectName,
    package: &PackageName,
) -> Result<ReleaseSourcePreview, ApiError> {
    state.check_project(project).await?;
    let (snapshot, guards, revision) = read(state, project, package).await?;
    let producers = multibuild::producers(state, &snapshot).await?;
    let content_srcmd5 = crate::manifest::tree_digest(&snapshot.entries);
    let selection = super::collaboration::hash(format_args!(
        "release-v1\n{}\n{}\n",
        snapshot.srcmd5, snapshot.xsrcmd5
    ));
    let read = guards.access.clone();
    let source = guards.freeze()?;
    Ok(ReleaseSourcePreview {
        project_id: snapshot.project_id,
        package_id: snapshot.package_id,
        revision_id: revision.id,
        rev: revision.rev,
        raw_srcmd5: snapshot.srcmd5,
        effective_srcmd5: snapshot.xsrcmd5,
        content_srcmd5,
        selection,
        hops: snapshot.hops,
        read,
        producers,
        source,
    })
}

/// Attests a complete tree on the destination source shard for the active release lease.
///
/// # Errors
/// Rejects a stale lease, changed source or destination, and missing or corrupt bytes.
pub(super) async fn prepare_release_tree(
    _caller: ServiceCaller,
    State(state): State<SrcstoreState>,
    Json(request): Json<ReleaseTreeRequest>,
) -> Result<Json<PreparedTree>, ApiError> {
    stage(&state, request).await.map(Json)
}

async fn stage(
    state: &SrcstoreState,
    request: ReleaseTreeRequest,
) -> Result<PreparedTree, ApiError> {
    let lease = Lease {
        id: request.attempt.transfer_id,
        attempt: request.attempt.attempt,
        owner: request.attempt.owner,
    };
    let pool = state.db().pool();
    PgTransfers
        .renew(pool, &lease, TRANSFER_LEASE_SECONDS)
        .await
        .map_err(transfer_error)?;
    let transfer = PgTransfers
        .get(pool, lease.id)
        .await
        .map_err(transfer_error)?;
    if transfer.plan.kind != TransferKind::Release {
        return Err(invalid_transfer("transfer is not a release"));
    }
    if !matches!(
        transfer.state,
        TransferState::Preparing | TransferState::Verified
    ) || transfer.attempt != lease.attempt
    {
        return Err(fenced());
    }
    let location = destination(state, &transfer, request.target_project_id).await?;
    let (snapshot, guards, revision) =
        read(state, &location.source_project, &location.source_package)
            .await
            .map_err(staged_source_error)?;
    if snapshot.package_id != transfer.plan.source_package_id
        || revision.id != transfer.plan.source_revision_id
    {
        return Err(conflict());
    }
    snapshot
        .stage_entries(state, &location.target_package, &snapshot.entries)
        .await?;
    let mut conn = pool.acquire().await.map_err(database_error)?;
    if !guards.is_current(&mut conn).await? {
        return Err(conflict());
    }
    drop(conn);
    PgTransfers
        .renew(pool, &lease, TRANSFER_LEASE_SECONDS)
        .await
        .map_err(transfer_error)?;
    let files = snapshot
        .entries
        .into_iter()
        .filter_map(|entry| match entry {
            TreeEntry::File {
                name,
                md5,
                sha256,
                size,
            } => Some(PreparedFile {
                name,
                md5,
                sha256,
                size,
            }),
            _ => None,
        })
        .collect::<Vec<_>>();
    let target_srcmd5 = PreparedTree::content_digest(&files).map_err(transfer_error)?;
    Ok(PreparedTree {
        transfer_id: lease.id,
        attempt: lease.attempt,
        target_project_id: request.target_project_id,
        target_package: location.target_package,
        expected_package_id: location.expected_package_id,
        expected_head_id: location.expected_head_id,
        source_package_id: revision.package_id,
        source_revision_id: revision.id,
        raw_srcmd5: snapshot.srcmd5,
        effective_srcmd5: snapshot.xsrcmd5,
        target_srcmd5,
        files,
    })
}

async fn read(
    state: &SrcstoreState,
    project: &ProjectName,
    package: &PackageName,
) -> Result<(Snapshot, Guards, SourceRevision), ApiError> {
    let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
    let owner = PgProjects
        .get_by_name(&mut conn, project)
        .await
        .map_err(database_error)?
        .ok_or_else(|| not_found("unknown_project", "release source project does not exist"))?;
    if PgProjects
        .load_meta(&mut conn, owner.id)
        .await
        .map_err(database_error)?
        .fields
        .kind
        != ProjectKind::Standard
    {
        return Err(invalid(
            "manual release is supported only for ordinary projects",
        ));
    }
    let package_row = PgPackages
        .get_by_name(&mut conn, owner.id, package)
        .await
        .map_err(database_error)?
        .ok_or_else(|| not_found("unknown_package", "release requires a local source package"))?;
    let revision = PgSources
        .get_revision(&mut conn, package_row.id, RevisionSelector::Latest)
        .await
        .map_err(database_error)?
        .ok_or_else(|| {
            not_found(
                "unknown_revision",
                "release source has no committed revision",
            )
        })?;
    if PgSources
        .get_upload(&mut conn, package_row.id)
        .await
        .map_err(database_error)?
        .is_some()
    {
        return Err(conflict());
    }
    drop(conn);
    let lookup = snapshot::read(
        state,
        project,
        package,
        Selection::Upload,
        View::Expanded,
        None,
    )
    .await?;
    let snapshot = lookup.snapshot.ok_or_else(conflict)?;
    if snapshot.package_id != package_row.id
        || snapshot.is_upload
        || snapshot.rev != Some(revision.rev)
        || snapshot.srcmd5 != revision.srcmd5
    {
        return Err(conflict());
    }
    if snapshot
        .entries
        .iter()
        .any(|entry| matches!(entry.name(), "_link" | "_linkerror"))
    {
        return Err(invalid(
            "the effective release source is not self-contained",
        ));
    }
    Ok((snapshot, lookup.guards, revision))
}

struct Destination {
    source_project: ProjectName,
    source_package: PackageName,
    target_package: PackageName,
    expected_package_id: Option<i64>,
    expected_head_id: Option<i64>,
}

async fn destination(
    state: &SrcstoreState,
    transfer: &Transfer,
    project_id: i64,
) -> Result<Destination, ApiError> {
    let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
    let mut expected = None;
    for target in &transfer.plan.targets {
        let target = (
            Target {
                repository_id: target.repository_id,
                arch: target.arch.clone(),
            },
            (target.package_id, target.head_id),
        );
        let info = obsr_db::build::describe_target(&mut conn, &target.0)
            .await
            .map_err(database_error)?
            .ok_or_else(conflict)?;
        if info.project_id != project_id {
            continue;
        }
        if expected.is_some_and(|previous| previous != target.1) {
            return Err(conflict());
        }
        if expected.is_none() {
            let project = PgProjects
                .get_by_name(&mut conn, info.prpa.project())
                .await
                .map_err(database_error)?;
            let owner = state.require_owner(project)?;
            if owner.id != project_id {
                return Err(conflict());
            }
        }
        expected = Some(target.1);
    }
    let (expected_package_id, expected_head_id) =
        expected.ok_or_else(|| invalid_transfer("project is not a release destination"))?;
    let input = transfer
        .plan
        .inputs
        .first()
        .ok_or_else(|| invalid_transfer("release has no source input"))?;
    let input_target = Target {
        repository_id: input.repository_id,
        arch: input.arch.clone(),
    };
    let source = obsr_db::build::describe_target(&mut conn, &input_target)
        .await
        .map_err(database_error)?
        .ok_or_else(conflict)?;
    let producer = input.producer.as_str();
    let base = producer.split_once(':').map_or(producer, |(base, _)| base);
    let source_package = PackageName::try_from(base).map_err(database_error)?;
    let owner = PgPackages
        .get_by_name(&mut conn, source.project_id, &source_package)
        .await
        .map_err(database_error)?
        .filter(|package| package.id == transfer.plan.source_package_id)
        .ok_or_else(conflict)?;
    let meta = PgPackages
        .load_meta(&mut conn, owner.id)
        .await
        .map_err(database_error)?;
    let target_package = match meta.fields.releasename {
        Some(name) => PackageName::try_from(name)
            .map_err(|_| invalid_transfer("release name is not a base package name"))?,
        None => owner.name,
    };
    let current_package = PgPackages
        .get_by_name(&mut conn, project_id, &target_package)
        .await
        .map_err(database_error)?
        .map(|package| package.id);
    if current_package != expected_package_id {
        return Err(conflict());
    }
    if let Some(package_id) = current_package {
        let head = PgSources
            .get_revision(&mut conn, package_id, RevisionSelector::Latest)
            .await
            .map_err(database_error)?
            .map(|head| head.id);
        let upload = PgSources
            .get_upload(&mut conn, package_id)
            .await
            .map_err(database_error)?;
        if head != expected_head_id || upload.is_some() {
            return Err(conflict());
        }
    }
    Ok(Destination {
        source_project: source.prpa.into_parts().0,
        source_package,
        target_package,
        expected_package_id,
        expected_head_id,
    })
}

fn not_found(code: &'static str, message: &'static str) -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, code, message)
}

fn invalid(message: &'static str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_release", message)
}

fn conflict() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "transfer_conflict",
        "release conditions changed",
    )
}

fn invalid_transfer(message: &'static str) -> ApiError {
    ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid_transfer",
        message,
    )
}

fn fenced() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "transfer_fenced",
        "release transfer lease was lost",
    )
}

fn staged_source_error(error: ApiError) -> ApiError {
    let (status, body) = error.into_parts();
    match status {
        StatusCode::NOT_FOUND | StatusCode::CONFLICT | StatusCode::UNPROCESSABLE_ENTITY => {
            conflict()
        }
        StatusCode::BAD_REQUEST => invalid_transfer("release source can no longer be prepared"),
        _ => ApiError::new(status, body.error, body.message),
    }
}

fn transfer_error(error: TransferError) -> ApiError {
    match error {
        TransferError::Conflict => conflict(),
        TransferError::Fenced => fenced(),
        TransferError::InvalidInput => invalid_transfer("invalid release transfer or attestation"),
        error => database_error(error),
    }
}

fn database_error(error: impl std::fmt::Display) -> ApiError {
    tracing::error!(%error, "could not prepare release source");
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "release_source_error",
        "could not prepare release source",
    )
}
