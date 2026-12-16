//! Typed facade for ordinary package releases through the artifact transfer coordinator.

mod plan;
mod proof;

use std::collections::BTreeSet;

use obsr_db::build::Target;
use obsr_db::build::binaries::{BinaryRepository, PgBinaries};
use obsr_db::build::transfers::{CommittedTarget, PgTransfers, TransferError, TransferPlan};
use obsr_db::pool::Db;
use obsr_model::types::{
    Arch, Login, MultibuildName, Producer, ProjectName, Prpa, RepoName, Rev, RevSpec, Sha256,
    SrcMd5, TransferState,
};
use obsr_source::srcstore::release::{self as srcstore, ReleaseSourcePreview};
use obsr_storage_client::StorageClient;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::{LinkHop, ServiceTarget};
use reqwest::StatusCode;
use sqlx::PgTransaction;

use super::{
    ServiceAccess, SourceErrorKind, SourceFuture, SourceServiceError, collaboration::SourcePackage,
    metadata, services,
};

/// Package-level manual release, with optional narrowing selectors.
#[derive(Debug, Clone)]
pub struct ReleaseOptions {
    /// Local base source package.
    pub source: SourcePackage,
    /// Limit the source to one configured repository.
    pub repository: Option<RepoName>,
    /// Limit destinations to this configured project.
    pub target_project: Option<ProjectName>,
    /// Limit destinations to this configured repository name.
    pub target_repository: Option<RepoName>,
    /// Limit the release to this configured build architecture.
    pub arch: Option<Arch>,
    /// Limit to one flavor; `Some("")` selects only the unflavored producer.
    pub flavor: Option<String>,
    /// Require this committed HEAD revision, by number or source checksum.
    pub rev: Option<RevSpec>,
    /// Explicit release counter override; any supplied value is unsupported.
    pub setrelease: Option<String>,
}

/// Conditions and actual objects a caller must authorize before registering a release.
#[derive(Debug, Clone)]
pub struct ReleasePreview {
    /// Local base source package.
    pub source: SourcePackage,
    /// Project and package IDs of the source incarnation.
    pub source_project_id: i64,
    /// ID of the owning base package.
    pub source_package_id: i64,
    /// Latest source revision identity.
    pub source_revision_id: i64,
    /// Latest source revision number.
    pub source_rev: Rev,
    /// Unexpanded source revision checksum.
    pub raw_srcmd5: SrcMd5,
    /// Expanded source used by the artifacts.
    pub effective_srcmd5: SrcMd5,
    /// Project and package lookup dependencies that require read access.
    pub read: Vec<ServiceTarget>,
    /// Resolved link hops, in traversal order.
    pub source_chain: Vec<LinkHop>,
    /// Successful builds selected from the source repositories.
    pub inputs: Vec<ReleaseBuild>,
    /// All repositories, architectures, and producers selected for writing.
    pub targets: Vec<ReleaseDestination>,
}

/// An exact successful build selected by the preflight.
#[derive(Debug, Clone)]
pub struct ReleaseBuild {
    /// Source repository coordinates.
    pub target: Prpa,
    /// Full producer, including any requested flavor.
    pub producer: MultibuildName,
    /// Source repository incarnation.
    pub repository_id: i64,
    /// Result index generation selected for transfer.
    pub generation: i64,
}

/// One actual repository result and the conditions of its source write.
#[derive(Debug, Clone)]
pub struct ReleaseDestination {
    /// Destination package name after applying `releasename`.
    pub package: SourcePackage,
    /// Destination project ID.
    pub project_id: i64,
    /// Destination live package ID, if any.
    pub package_id: Option<i64>,
    /// Destination revision ID, if any.
    pub head_id: Option<i64>,
    /// Destination revision number, if any.
    pub head: Option<Rev>,
    /// Destination repository and architecture.
    pub target: Prpa,
    /// Full producer name, keeping the selected flavor.
    pub producer: MultibuildName,
    /// Destination repository incarnation.
    pub repository_id: i64,
    /// Expected target index generation.
    pub generation: i64,
    /// Required repository signing policy fingerprint, when applicable.
    pub policy_digest: Option<Sha256>,
}

/// Caller policy for a manual release. Storage receives no application credentials.
pub trait ReleaseAccess: ServiceAccess {
    /// Authorizes the actor and every object in this complete preview, including locks
    /// and `OBS:LimitReleaseSourceProject` on destination scopes. Release never
    /// changes source protection to make the copy succeed.
    ///
    /// Use only the supplied PostgreSQL transaction for policy reads. Do not use
    /// an authorization cache or perform network I/O. The same facts are frozen
    /// and compared by the coordinator before settling the registered operation.
    fn check_release<'a>(
        &'a self,
        tx: &'a mut PgTransaction<'_>,
        actor: &'a Login,
        preview: &'a ReleasePreview,
    ) -> SourceFuture<'a, ()>;
}

/// A release whose destination revisions, binaries, and publish intent have been committed.
#[derive(Debug, Clone)]
pub struct ReleaseResult {
    /// Durable operation identity for the committed release.
    pub transfer_id: i64,
    /// Committed results for every selected repository, architecture and producer.
    pub targets: Vec<CommittedTarget>,
}

pub(super) async fn preview(
    db: &Db,
    storage: &StorageClient,
    request: &ReleaseOptions,
    actor: &Login,
    access: &dyn ServiceAccess,
) -> Result<ReleasePreview, SourceServiceError> {
    let source = discover(db, storage, request, access).await?;
    let (mut tx, draft) = draft(db, storage, request, actor, &source).await?;
    srcstore::freeze(&mut tx, source, actor, draft.authorization_targets())
        .await
        .map_err(source_error)?;
    tx.commit().await?;
    Ok(draft.preview)
}

pub(super) async fn apply(
    db: &Db,
    storage: &StorageClient,
    request: &ReleaseOptions,
    actor: &Login,
    access: &dyn ReleaseAccess,
) -> Result<ReleaseResult, SourceServiceError> {
    let source = discover(db, storage, request, access).await?;
    let (mut tx, draft) = draft(db, storage, request, actor, &source).await?;
    let caller_facts = srcstore::freeze(&mut tx, source, actor, draft.authorization_targets())
        .await
        .map_err(source_error)?;
    access.check_release(&mut tx, actor, &draft.preview).await?;
    tx.commit().await?;
    if let Some(result) = committed_retry(db, &draft.plan, &draft.preview).await? {
        return Ok(result);
    }
    let expected_results = draft.plan.targets.len();
    let transfer = PgTransfers
        .register(db.pool(), draft.plan, draft.database, caller_facts)
        .await
        .map_err(transfer_error)?;
    if transfer.state != TransferState::Committed {
        storage.execute_transfer(draft.shard, transfer.id).await?;
    }
    let targets = PgTransfers
        .results(db.pool(), transfer.id)
        .await
        .map_err(transfer_error)?;
    if targets.len() != expected_results {
        return Err(stale());
    }
    Ok(ReleaseResult {
        transfer_id: transfer.id,
        targets,
    })
}

async fn draft<'a>(
    db: &'a Db,
    storage: &StorageClient,
    request: &ReleaseOptions,
    actor: &Login,
    source: &ReleaseSourcePreview,
) -> Result<(PgTransaction<'a>, plan::Draft), SourceServiceError> {
    let mut tx = preflight(db).await?;
    let mut views = proof::Views::default();
    let draft = plan::build(&mut tx, request, actor, source, &mut views).await?;
    if !views.needs_storage() {
        return Ok((tx, draft));
    }
    // A previously transferred result is attested by its repository view.
    // Resolve that view outside SQL transactions, then re-read all inputs in
    // the final authorization snapshot. A newly required view means a race.
    tx.commit().await?;
    let mut views = views.resolve(storage).await?;
    let mut tx = preflight(db).await?;
    let draft = plan::build(&mut tx, request, actor, source, &mut views).await?;
    Ok((tx, draft))
}

async fn committed_retry(
    db: &Db,
    plan: &TransferPlan,
    preview: &ReleasePreview,
) -> Result<Option<ReleaseResult>, SourceServiceError> {
    let previous = PgTransfers
        .released(db.pool(), plan.source_package_id)
        .await
        .map_err(transfer_error)?;
    let same_targets = |previous: &TransferPlan| {
        plan.targets
            .iter()
            .zip(&previous.targets)
            .all(|(new, old)| {
                (new.repository_id, &new.arch, &new.producer, &new.inputs)
                    == (old.repository_id, &old.arch, &old.producer, &old.inputs)
            })
            && plan.targets.len() == previous.targets.len()
    };
    for operation in previous {
        if operation.plan.source_revision_id != plan.source_revision_id
            || operation.plan.inputs != plan.inputs
            || !same_targets(&operation.plan)
        {
            continue;
        }
        let targets = PgTransfers
            .results(db.pool(), operation.id)
            .await
            .map_err(transfer_error)?;
        let same_revision = targets.len() == plan.targets.len()
            && targets.iter().zip(&plan.targets).all(|(old, live)| {
                live.generation >= old.generation
                    && live.package_id == Some(old.package_id)
                    && live.head_id == Some(old.revision_id)
                    && live.policy_digest.as_ref()
                        == old
                            .receipt
                            .signature
                            .as_ref()
                            .map(|signature| &signature.policy_digest)
            });
        if same_revision && outputs_live(db, preview, &targets).await? {
            return Ok(Some(ReleaseResult {
                transfer_id: operation.id,
                targets,
            }));
        }
    }
    Ok(None)
}

async fn outputs_live(
    db: &Db,
    preview: &ReleasePreview,
    targets: &[CommittedTarget],
) -> Result<bool, SourceServiceError> {
    let mut tx = preflight(db).await?;
    let (package, head, _) =
        plan::destination_head(&mut tx, preview.source_project_id, &preview.source.package).await?;
    if (package, head)
        != (
            Some(preview.source_package_id),
            Some(preview.source_revision_id),
        )
    {
        return Ok(false);
    }
    let mut checked = BTreeSet::new();
    for (selected, previous) in preview.targets.iter().zip(targets) {
        if checked.insert(selected.project_id) {
            let (package, head, _) =
                plan::destination_head(&mut tx, selected.project_id, &selected.package.package)
                    .await?;
            if (package, head) != (Some(previous.package_id), Some(previous.revision_id)) {
                return Ok(false);
            }
        }
        let target = Target {
            repository_id: selected.repository_id,
            arch: selected.target.arch().clone(),
        };
        if PgBinaries
            .full_generation(&mut tx, &target)
            .await
            .map_err(SourceServiceError::internal)?
            != selected.generation
        {
            return Ok(false);
        }
        let live = PgBinaries
            .list_package(
                &mut tx,
                &target,
                &Producer::Package(selected.producer.clone()),
            )
            .await
            .map_err(SourceServiceError::internal)?;
        if !live
            .iter()
            .map(|binary| (binary.id, &binary.file.filename, &binary.file.sha256))
            .eq(previous
                .files
                .iter()
                .map(|binary| (binary.binary_id, &binary.filename, &binary.sha256)))
        {
            return Ok(false);
        }
    }
    tx.commit().await?;
    Ok(true)
}

async fn discover(
    db: &Db,
    storage: &StorageClient,
    request: &ReleaseOptions,
    access: &dyn ServiceAccess,
) -> Result<ReleaseSourcePreview, SourceServiceError> {
    if request.setrelease.is_some() {
        return Err(SourceServiceError::unsupported("setrelease"));
    }
    let source = &request.source;
    access.check(&source.project, None).await?;
    {
        let mut conn = db.pool().acquire().await?;
        let project = metadata::project(&mut conn, &source.project).await?;
        metadata::package(&mut conn, project.id, &source.package).await?;
    }
    access.check(&source.project, Some(&source.package)).await?;
    let value = storage
        .preview_release_source(&source.project, &source.package)
        .await?;
    let source: ReleaseSourcePreview =
        serde_json::from_value(value).map_err(SourceServiceError::internal)?;
    services::authorize(&source.read, access).await?;
    if let Some(selector) = &request.rev
        && !matches_revision(selector, source.rev, &source.raw_srcmd5)
    {
        return Err(SourceServiceError::unknown_revision());
    }
    Ok(source)
}

fn matches_revision(selector: &RevSpec, rev: Rev, raw: &SrcMd5) -> bool {
    let selector = selector.as_str();
    selector == "latest" || selector == raw.as_str() || selector.parse::<u64>() == Ok(rev.get())
}

fn auth_targets(targets: &[ReleaseDestination]) -> Vec<ServiceTarget> {
    let mut seen = BTreeSet::new();
    targets
        .iter()
        .filter_map(|target| {
            let package = &target.package;
            seen.insert((&package.project, &package.package))
                .then(|| ServiceTarget {
                    project: package.project.clone(),
                    package: Some(package.package.clone()),
                })
        })
        .collect()
}

async fn preflight(db: &Db) -> Result<PgTransaction<'_>, SourceServiceError> {
    let mut tx = db.pool().begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

fn source_error(error: ApiError) -> SourceServiceError {
    let (status, body) = error.into_parts();
    let kind = match status {
        StatusCode::CONFLICT => SourceErrorKind::Conflict,
        StatusCode::NOT_FOUND => SourceErrorKind::NotFound,
        StatusCode::BAD_REQUEST => SourceErrorKind::BadRequest,
        StatusCode::FORBIDDEN => SourceErrorKind::Forbidden,
        _ => return SourceServiceError::internal(body.message),
    };
    SourceServiceError::new(kind, body.error, body.message)
}

fn transfer_error(error: TransferError) -> SourceServiceError {
    match error {
        TransferError::Conflict | TransferError::Fenced | TransferError::WriterBusy => stale(),
        error => SourceServiceError::internal(error),
    }
}

fn stale() -> SourceServiceError {
    SourceServiceError::new(
        SourceErrorKind::Conflict,
        "release_stale",
        "release conditions changed",
    )
}

fn invalid(code: &'static str, message: &'static str) -> SourceServiceError {
    SourceServiceError::new(SourceErrorKind::BadRequest, code, message)
}

fn no_target() -> SourceServiceError {
    SourceServiceError::new(
        SourceErrorKind::NotFound,
        "no_release_target_found",
        "no configured release target matches the selection",
    )
}
