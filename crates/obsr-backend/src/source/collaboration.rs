//! Source collaboration facade; all authorization decisions belong to the caller.

use obsr_db::pool::Db;
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::storage::{PgStorageShards, ShardKind, StorageShardRepository};
use obsr_model::types::{LinkRev, PackageName, ProjectName, Rev, RevSpec, SrcMd5};
use obsr_model::xml::revision::Revision;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::collaboration::{
    self as wire, DiffRequest, DiffResponse, GuardedMutation, Mutation, MutationResult,
    RenderedMetadata, SourceMutation,
};
use obsr_storage_client::{ShardId, StorageClient};

use super::{
    CommitOptions, MetaRenderer, ServiceAccess, SourceErrorKind, SourceFuture, SourceServiceError,
    services,
};

/// Names of a base source package, not of a build flavor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcePackage {
    pub project: ProjectName,
    pub package: PackageName,
}

impl From<SourcePackage> for wire::SourcePackage {
    fn from(value: SourcePackage) -> Self {
        Self {
            project: value.project,
            package: value.package,
        }
    }
}

impl From<wire::SourcePackage> for SourcePackage {
    fn from(value: wire::SourcePackage) -> Self {
        Self {
            project: value.project,
            package: value.package,
        }
    }
}

// Keep the facade independent from storage serialization. The field-level conversion
// is explicit about any names or types that differ at the protocol boundary.
macro_rules! options {
    ($(#[$doc:meta])* $name:ident { $($converted:ident : $from:ty),+ ; $($field:ident : $ty:ty),* $(,)? }) => {
        $(#[$doc])*
        #[derive(Debug, Clone)]
        pub struct $name {
            $(pub $converted: $from,)+
            $(pub $field: $ty,)*
        }

        impl From<$name> for wire::$name {
            fn from(value: $name) -> Self {
                let $name { $($converted,)+ $($field,)* } = value;
                Self { $($converted: $converted.into(),)+ $($field,)* }
            }
        }
    };
}

options! {
    /// Target-side copy options. The source can be a project-link package.
    CopyOptions {
        target: SourcePackage, source: SourcePackage; orev: Option<RevSpec>,
        olinkrev: Option<LinkRev>, expand: bool, keeplink: bool,
    }
}

options! {
    /// Source-side branch options; omitted targets follow OBS home-branch naming.
    BranchOptions {
        source: SourcePackage; target_project: Option<ProjectName>, target_package: Option<PackageName>,
        rev: Option<RevSpec>, linkrev: Option<LinkRev>, ignoredevel: bool, force: bool,
        noaccess: bool, missingok: bool, newinstance: bool, add_repositories: bool,
    }
}

options! {
    /// Diff selectors. Repeated file names are allowed, and a zero limit only disables truncation.
    DiffOptions {
        new: SourcePackage; old_project: Option<ProjectName>, old_package: Option<PackageName>,
        rev: Option<RevSpec>, orev: Option<RevSpec>, linkrev: Option<LinkRev>, olinkrev: Option<String>,
        link_diff: bool, expand: bool, meta: bool, missingok: bool, files: Vec<String>,
        unified: bool, xml: bool, file_limit: Option<usize>, tar_limit: Option<usize>,
        with_issues: bool, only_issues: bool,
    }
}

/// The actual objects and conditions to authorize before a source mutation can write.
#[derive(Debug, Clone)]
pub struct MutationPreview {
    pub source: SourcePackage,
    pub source_project_id: Option<i64>,
    pub source_package_id: Option<i64>,
    pub target: SourcePackage,
    pub project_id: Option<i64>,
    pub package_id: Option<i64>,
    pub head: Option<Rev>,
    pub upload: Option<SrcMd5>,
    pub update_project_meta: bool,
    pub new_project_noaccess: bool,
}

/// The caller checks the actual source and write conditions rather than only the request names.
pub trait CollaborationAccess: ServiceAccess {
    /// Authorizes creation or modification with the observed project/package identities and head.
    ///
    /// Check write permissions, locks, and whether the resulting target would weaken the
    /// source's protection. A virtual package does not count as an existing write target.
    fn check_target<'a>(&'a self, target: &'a MutationPreview) -> SourceFuture<'a, ()>;
}

/// The actual source and target together with the committed source revision.
#[derive(Debug, Clone)]
pub struct BranchResult {
    pub source: SourcePackage,
    pub target: SourcePackage,
    pub revision: Revision,
}

/// The OBS response body and its media type, ready for the HTTP adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceDiff {
    pub content_type: &'static str,
    pub body: String,
}

pub(super) async fn mutate(
    db: &Db,
    storage: &StorageClient,
    operation: Mutation,
    options: CommitOptions<'_>,
    renderer: &dyn MetaRenderer,
    access: &dyn CollaborationAccess,
) -> Result<BranchResult, SourceServiceError> {
    options.deferred.check()?;
    let request = SourceMutation {
        operation,
        user: options.user.clone(),
        comment: options.comment.map(str::to_owned),
        request_id: options.request_id,
        expected_rev: options.expected_rev,
    };
    let source = match &request.operation {
        Mutation::Copy(opts) => &opts.source,
        Mutation::Branch(opts) => &opts.source,
    };
    // Check the requested project before using its route or discovering private objects.
    // The real package and link chain are checked separately once they are known.
    access.check(&source.project, None).await?;
    check_local_package(db, &source.project, &source.package, access).await?;
    let shard = shard(db, &source.project, false).await?;
    let preview = storage
        .preview_source_mutation(shard, &request)
        .await
        .map_err(command_error)?;
    services::authorize(&preview.read, access).await?;
    access
        .check_target(&MutationPreview {
            source: preview.source.clone().into(),
            source_project_id: preview.source_project_id,
            source_package_id: preview.source_package_id,
            target: preview.target.clone().into(),
            project_id: preview.project_id,
            package_id: preview.package_id,
            head: preview.head,
            upload: preview.upload.clone(),
            update_project_meta: preview.update_project_meta,
            new_project_noaccess: preview.project_id.is_none()
                && matches!(&request.operation, Mutation::Branch(options) if options.noaccess),
        })
        .await?;
    let metadata =
        obsr_source::srcstore::collaboration::metadata_plan(db.pool(), &request, &preview)
            .await
            .map_err(in_process_error)?;
    let xml = RenderedMetadata {
        fingerprint: metadata.fingerprint,
        project: metadata
            .project
            .as_ref()
            .map(|spec| renderer.project(&preview.target.project, spec))
            .transpose()?,
        package: metadata
            .package
            .as_ref()
            .map(|spec| renderer.package(&preview.target.project, &preview.target.package, spec))
            .transpose()?,
    };
    let shard = ShardId(preview.target_shard);
    let mut phase = GuardedMutation {
        request,
        preview: preview.fingerprint.clone(),
        apply: None,
    };
    let prepared = storage
        .prepare_source_mutation(shard, &phase)
        .await
        .map_err(command_error)?;
    for dependency in &prepared.read {
        if dependency.project == preview.target.project
            && (dependency.package.is_none()
                || dependency.package.as_ref() == Some(&preview.target.package))
        {
            // The explicit target gate covers writes to these resources.
            continue;
        }
        access
            .check(&dependency.project, dependency.package.as_ref())
            .await?;
    }
    phase.apply = Some((prepared.fingerprint, xml));
    let MutationResult {
        source,
        target,
        rev,
        srcmd5,
        vrev,
        version,
        time,
    } = storage
        .apply_source_mutation(shard, &phase)
        .await
        .map_err(command_error)?;
    let SourceMutation {
        user,
        comment,
        request_id,
        ..
    } = phase.request;
    Ok(BranchResult {
        source: source.into(),
        target: target.into(),
        revision: Revision {
            rev,
            srcmd5,
            vrev,
            version,
            time: u64::try_from(time).map_err(SourceServiceError::internal)?,
            user,
            comment,
            request_id,
        },
    })
}

pub(super) async fn diff(
    db: &Db,
    storage: &StorageClient,
    options: DiffOptions,
    access: &dyn ServiceAccess,
) -> Result<SourceDiff, SourceServiceError> {
    access.check(&options.new.project, None).await?;
    check_local_package(db, &options.new.project, &options.new.package, access).await?;
    if let Some(project) = &options.old_project
        && *project != options.new.project
    {
        access.check(project, None).await?;
    }
    if options.old_project.is_some() || options.old_package.is_some() {
        check_local_package(
            db,
            options.old_project.as_ref().unwrap_or(&options.new.project),
            options.old_package.as_ref().unwrap_or(&options.new.package),
            access,
        )
        .await?;
    }
    let new_shard = shard(
        db,
        &options.new.project,
        options.missingok || options.rev.as_ref().is_some_and(|rev| rev.as_str() == "0"),
    )
    .await?;
    let content_type = if options.xml && !options.unified {
        "text/xml"
    } else {
        "text/plain"
    };
    let mut request = DiffRequest {
        options: options.into(),
        approved: None,
    };
    let DiffResponse::Preview(preview) = storage
        .diff_sources(new_shard, &request)
        .await
        .map_err(command_error)?
    else {
        return Err(SourceServiceError::internal(
            "source diff returned bytes before authorization",
        ));
    };
    services::authorize(&preview.read, access).await?;
    request.approved = Some(preview.fingerprint);
    let DiffResponse::Rendered { body } = storage
        .diff_sources(new_shard, &request)
        .await
        .map_err(command_error)?
    else {
        return Err(SourceServiceError::internal(
            "source diff did not return its authorized result",
        ));
    };
    Ok(SourceDiff { content_type, body })
}

async fn check_local_package(
    db: &Db,
    source_project: &ProjectName,
    source_package: &PackageName,
    access: &dyn ServiceAccess,
) -> Result<(), SourceServiceError> {
    let mut conn = db.pool().acquire().await?;
    let exists = if let Some(project) = PgProjects.get_by_name(&mut conn, source_project).await? {
        PgPackages
            .get_by_name(&mut conn, project.id, source_package)
            .await?
            .is_some()
    } else {
        false
    };
    drop(conn);
    if exists {
        access.check(source_project, Some(source_package)).await?;
    }
    Ok(())
}

async fn shard(
    db: &Db,
    name: &obsr_model::types::ProjectName,
    allow_missing: bool,
) -> Result<ShardId, SourceServiceError> {
    let mut conn = db.pool().acquire().await?;
    if let Some(project) = PgProjects.get_by_name(&mut conn, name).await? {
        return Ok(ShardId(project.src_shard_id));
    }
    if allow_missing {
        let id = PgStorageShards
            .resolve(&mut conn, ShardKind::Src, name)
            .await
            .map_err(SourceServiceError::internal)?;
        return Ok(ShardId(id));
    }
    Err(SourceServiceError::unknown_project(name))
}

fn command_error(error: obsr_storage_client::ClientError) -> SourceServiceError {
    let mut error = services::command_error(error);
    if matches!(
        error.code.as_str(),
        "link_error" | "source_service_unavailable" | "bad_link"
    ) {
        // Source resolution can report a failure before returning all authorization targets.
        error.summary = "source expansion is unavailable".to_owned();
    }
    error
}

fn in_process_error(error: ApiError) -> SourceServiceError {
    let (status, _) = error.into_parts();
    if status.as_u16() == 500 {
        return SourceServiceError::internal("cannot reconstruct collaboration metadata");
    }
    SourceServiceError::new(
        SourceErrorKind::Conflict,
        "stale_revision",
        "source collaboration inputs changed",
    )
}
