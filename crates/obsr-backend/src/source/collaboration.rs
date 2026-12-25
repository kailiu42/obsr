//! Source collaboration facade; all authorization decisions belong to the caller.

use obsr_db::pool::Db;
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectMetaSpec, ProjectRepository};
use obsr_db::storage::{PgStorageShards, ShardKind, StorageShardRepository};
use obsr_model::types::{
    LinkRev, MultibuildName, PackageName, ProjectName, Rev, RevSpec, Sha256, SrcMd5,
};
use obsr_model::xml::revision::Revision;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::collaboration::{
    self as wire, AggregateCandidate, DiffRequest, DiffResponse, GuardedMutation, Mutation,
    MutationResult, RenderedMetadata, SourceMutation,
};
use obsr_storage_client::{ClientError, ShardId, StorageClient};

use super::{
    CommitControlInfo, CommitOptions, CommitRepositoryMap, MetaRenderer, ServiceAccess,
    SourceErrorKind, SourceFuture, SourceServiceError,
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

/// A lookup made during collaboration, scoped to the observed resource incarnation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadObservation {
    pub project: ProjectName,
    pub package: Option<PackageName>,
    pub project_id: Option<i64>,
    pub package_id: Option<i64>,
    pub shard: Option<i64>,
    pub selections: Vec<ReadSelection>,
    /// Fingerprint of the metadata and permissions observed during selection.
    pub metadata: Sha256,
}

/// A source or metadata selection and its resolved version, if present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadSelection {
    pub selector: String,
    pub rev: Option<Rev>,
    pub srcmd5: Option<SrcMd5>,
    pub upload: Option<SrcMd5>,
}

impl From<wire::ReadObservation> for ReadObservation {
    fn from(input: wire::ReadObservation) -> Self {
        Self {
            project: input.project,
            package: input.package,
            project_id: input.project_id,
            package_id: input.package_id,
            shard: input.shard,
            selections: input
                .selections
                .into_iter()
                .map(|input| ReadSelection {
                    selector: input.selector,
                    rev: input.rev,
                    srcmd5: input.srcmd5,
                    upload: input.upload,
                })
                .collect(),
            metadata: input.metadata,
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

/// Source-side branch options; omitted targets follow OBS home-branch naming.
#[derive(Debug, Clone)]
pub struct BranchOptions {
    pub source: SourcePackage,
    pub target_project: Option<ProjectName>,
    pub target_package: Option<PackageName>,
    pub rev: Option<RevSpec>,
    pub linkrev: Option<LinkRev>,
    pub ignoredevel: bool,
    pub force: bool,
    pub noaccess: bool,
    pub missingok: bool,
    pub newinstance: bool,
    pub add_repositories: bool,
}

impl From<BranchOptions> for wire::BranchOptions {
    fn from(options: BranchOptions) -> Self {
        Self {
            source: options.source.into(),
            target_project: options.target_project,
            target_package: options.target_package,
            rev: options.rev,
            linkrev: options.linkrev,
            ignoredevel: options.ignoredevel,
            force: options.force,
            noaccess: options.noaccess,
            protect_new_project: false,
            missingok: options.missingok,
            newinstance: options.newinstance,
            add_repositories: options.add_repositories,
        }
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

/// The effective aggregate and destination configuration of one prepared copy or branch.
#[derive(Debug)]
pub struct CollaborationCandidate<'a> {
    preview: &'a MutationPreview,
    project_meta: &'a ProjectMetaSpec,
    aggregate: &'a AggregateCandidate,
    observations: Vec<ReadObservation>,
}

impl CollaborationCandidate<'_> {
    /// Returns the actual write target (not a virtual package inherited by project link).
    pub fn target(&self) -> &SourcePackage {
        &self.preview.target
    }

    /// Returns the target project incarnation, or `None` if it will be created.
    pub fn project_id(&self) -> Option<i64> {
        self.preview.project_id
    }

    /// Returns the target package incarnation, or `None` if it will be created.
    pub fn package_id(&self) -> Option<i64> {
        self.preview.package_id
    }

    /// Returns the resulting metadata, including repositories to be added by the mutation.
    pub fn project_meta(&self) -> &ProjectMetaSpec {
        self.project_meta
    }

    /// Returns the immutable manifest identity, or `None` if the effective tree has no manifest.
    pub fn aggregate(&self) -> Option<CommitControlInfo<'_>> {
        match self.aggregate {
            AggregateCandidate::Absent => None,
            AggregateCandidate::Present { blob, .. } => Some(CommitControlInfo {
                sha256: &blob.sha256,
                size: blob.size,
            }),
        }
    }

    /// Borrows the verified manifest bytes selected at preparation, without re-resolving names.
    ///
    /// # Errors
    /// Returns not found if this candidate has no manifest with the supplied digest.
    pub fn read_aggregate(&self, sha256: &Sha256) -> Result<&[u8], SourceServiceError> {
        if let AggregateCandidate::Present { blob, bytes, .. } = self.aggregate
            && &blob.sha256 == sha256
        {
            return Ok(bytes);
        }
        Err(SourceServiceError::new(
            SourceErrorKind::NotFound,
            "candidate_blob_not_found",
            "aggregate digest is not part of this collaboration candidate",
        ))
    }

    /// Returns the selected binary input names, preserving flavors and resolving default projects.
    pub fn inputs(&self) -> impl Iterator<Item = (&ProjectName, &MultibuildName)> {
        let inputs = match self.aggregate {
            AggregateCandidate::Absent => &[][..],
            AggregateCandidate::Present { inputs, .. } => inputs,
        };
        inputs.iter().map(|input| (&input.project, &input.package))
    }

    /// Returns mapped repositories and named endpoint presence under the final configuration.
    pub fn repositories(&self) -> impl Iterator<Item = CommitRepositoryMap<'_>> {
        let repositories = match self.aggregate {
            AggregateCandidate::Absent => &[][..],
            AggregateCandidate::Present { repositories, .. } => repositories,
        };
        repositories.iter().map(CommitRepositoryMap::from)
    }

    /// Returns the stable project/package identities, versions, and misses observed in preparation.
    pub fn observations(&self) -> impl Iterator<Item = &ReadObservation> {
        self.observations.iter()
    }
}

/// The caller checks the actual source and write conditions rather than only the request names.
pub trait CollaborationAccess: ServiceAccess {
    /// Instance policy for newly created branch projects, independent of client `noaccess`.
    fn protect_new_branch_project(&self) -> bool {
        false
    }

    /// Authorizes creation or modification with the observed project/package identities and head.
    ///
    /// Check write permissions, locks, and whether the resulting target would weaken the
    /// source's protection. A virtual package does not count as an existing write target.
    fn check_target<'a>(&'a self, target: &'a MutationPreview) -> SourceFuture<'a, ()>;

    /// Authorizes the effective aggregate (including its absence) before atomic apply.
    ///
    /// Use the observed identities, the exact manifest, and the final repository configuration
    /// for binary-read policy. Do not re-expand the source or create the target to inspect it.
    fn check_candidate<'a>(
        &'a self,
        candidate: &'a CollaborationCandidate<'_>,
    ) -> SourceFuture<'a, ()>;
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
    mut operation: Mutation,
    options: CommitOptions<'_>,
    renderer: &dyn MetaRenderer,
    access: &dyn CollaborationAccess,
) -> Result<BranchResult, SourceServiceError> {
    options.deferred.check()?;
    if let Mutation::Branch(branch) = &mut operation {
        branch.protect_new_project = access.protect_new_branch_project();
    }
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
    let source_shard = shard(db, &source.project, false).await?;
    let discovery = storage
        .preview_source_mutation(source_shard, &request)
        .await
        .map_err(SourceServiceError::from)?;
    let wire::Observed { read, outcome } = discovery.preview;
    let preview = match outcome {
        Ok(preview) => {
            authorize(&read, access, None).await?;
            preview
        }
        Err(failure) => {
            // Keep the first observations for comparison instead of authorizing a replacement.
            authorize(&read, access, None).await?;
            if let Some(target) = &discovery.failed_target {
                access
                    .check_target(&MutationPreview {
                        source: target.source.clone().into(),
                        source_project_id: target.source_project_id,
                        source_package_id: target.source_package_id,
                        target: target.target.clone().into(),
                        project_id: target.project_id,
                        package_id: target.package_id,
                        head: target.head,
                        upload: target.upload.clone(),
                        update_project_meta: target.update_project_meta,
                        new_project_noaccess: target.new_project_noaccess,
                    })
                    .await?;
            }
            let current = storage
                .preview_source_mutation(source_shard, &request)
                .await
                .map_err(SourceServiceError::from)?;
            if current.preview.read != read
                || current.failed_target != discovery.failed_target
                || !matches!(current.preview.outcome, Err(current) if current == failure)
            {
                return Err(stale());
            }
            return Err(SourceServiceError::from(ClientError::from(failure)));
        }
    };
    let target = MutationPreview {
        source: preview.source.clone().into(),
        source_project_id: preview.source_project_id,
        source_package_id: preview.source_package_id,
        target: preview.target.clone().into(),
        project_id: preview.project_id,
        package_id: preview.package_id,
        head: preview.head,
        upload: preview.upload.clone(),
        update_project_meta: preview.update_project_meta,
        new_project_noaccess: preview.new_project_noaccess,
    };
    access.check_target(&target).await?;
    let metadata =
        obsr_source::srcstore::collaboration::metadata_plan(db.pool(), &request, &preview)
            .await
            .map_err(in_process_error)?;
    let project_meta_digest = metadata.project_meta_digest();
    let xml = RenderedMetadata {
        project: metadata
            .project_update()
            .map(|spec| renderer.project(&preview.target.project, spec))
            .transpose()?,
        package: metadata
            .package
            .as_ref()
            .map(|spec| renderer.package(&preview.target.project, &preview.target.package, spec))
            .transpose()?,
        fingerprint: metadata.fingerprint,
    };
    let shard = ShardId(preview.target_shard);
    let mut phase = GuardedMutation {
        request,
        preview: preview.fingerprint.clone(),
        apply: None,
    };
    let wire::Observed { read, outcome } = storage
        .prepare_source_mutation(shard, &phase)
        .await
        .map_err(SourceServiceError::from)?;
    let target_drift = read.iter().any(|input| {
        input.project == preview.target.project
            && (input.project_id != preview.project_id
                || (input.package.as_ref() == Some(&preview.target.package)
                    && input.package_id != preview.package_id))
    });
    // Only the exact identities checked by the target gate can reuse it.
    if target_drift {
        return Err(stale());
    }
    authorize(&read, access, Some(&preview)).await?;
    let approved = match outcome {
        Ok(approved) => approved,
        Err(failure) => {
            if !read.is_empty() {
                let current = storage
                    .prepare_source_mutation(shard, &phase)
                    .await
                    .map_err(SourceServiceError::from)?;
                if current.read != read
                    || !matches!(current.outcome, Err(current) if current == failure)
                {
                    return Err(stale());
                }
            }
            return Err(SourceServiceError::from(ClientError::from(failure)));
        }
    };
    if approved.project_meta != project_meta_digest || !approved.candidate.verified() {
        return Err(stale());
    }
    access
        .check_candidate(&CollaborationCandidate {
            preview: &target,
            project_meta: &metadata.final_project,
            aggregate: &approved.candidate,
            observations: read.into_iter().map(ReadObservation::from).collect(),
        })
        .await?;
    phase.apply = Some((approved.fingerprint, xml));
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
        .map_err(SourceServiceError::from)?;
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

#[derive(Clone, Copy)]
pub(super) enum DiffMode {
    Persist,
    Pure,
}

impl DiffMode {
    async fn run(
        self,
        storage: &StorageClient,
        shard: ShardId,
        request: &DiffRequest,
    ) -> Result<DiffResponse, ClientError> {
        match self {
            Self::Persist => storage.diff_sources(shard, request).await,
            Self::Pure => storage.diff_sources_pure(shard, request).await,
        }
    }
}

pub(super) async fn diff(
    db: &Db,
    storage: &StorageClient,
    options: DiffOptions,
    access: &dyn ServiceAccess,
    mode: DiffMode,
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
    let DiffResponse::Preview(preview) = mode.run(storage, new_shard, &request).await? else {
        return Err(SourceServiceError::internal(
            "source diff returned bytes before authorization",
        ));
    };
    authorize(&preview.read, access, None).await?;
    request.approved = Some(preview.fingerprint);
    let DiffResponse::Rendered { body } = mode.run(storage, new_shard, &request).await? else {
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

async fn authorize(
    read: &[wire::ReadObservation],
    access: &dyn ServiceAccess,
    covered: Option<&wire::MutationPreview>,
) -> Result<(), SourceServiceError> {
    for input in read {
        if covered.is_some_and(|preview| {
            input.project == preview.target.project
                && input
                    .package
                    .as_ref()
                    .is_none_or(|package| package == &preview.target.package)
        }) {
            continue;
        }
        access.check_observed(&input.clone().into()).await?;
    }
    Ok(())
}

fn stale() -> SourceServiceError {
    SourceServiceError::new(
        SourceErrorKind::Conflict,
        "stale_revision",
        "source collaboration inputs changed",
    )
}

fn in_process_error(error: ApiError) -> SourceServiceError {
    let (status, _) = error.into_parts();
    if status.as_u16() == 500 {
        return SourceServiceError::internal("cannot reconstruct collaboration metadata");
    }
    stale()
}
