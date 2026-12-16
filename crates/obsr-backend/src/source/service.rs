use std::path::PathBuf;

use bytes::Bytes;
use obsr_db::pool::Db;
use obsr_db::source::Visibility;
use obsr_db::source::packages::{Package, PackageMetaSpec};
use obsr_db::source::prjconf::{NewProjectConfig, ProjectConfigRevision};
use obsr_db::source::project_services::{NewProjectService, ProjectServiceRevision};
use obsr_db::source::projects::{Project, ProjectMetaSpec};
use obsr_db::source::services::RunState;
use obsr_model::service::ServiceMark;
use obsr_model::types::{FileName, Login, PackageName, ProjectName, Rev};
use obsr_model::xml::directory::{DirectoryEntry, DirectoryItem};
use obsr_model::xml::revision::Revision;
use obsr_model::xml::{Directory, RevisionList, services as service_xml};
use obsr_storage_client::StorageClient;
use obsr_storage_client::v1::collaboration::Mutation;
use obsr_storage_client::v1::{
    CommitEntry as WireEntry, CommitFiles, CommitPreview, CommitTarget as WireTarget,
    PackageCommitRequest as CommitRequest, PackageCommitResponse as CommitResponse,
};

use super::{
    BlobInfo, BlobRead, ByteRange, CommitOptions, CommitTarget, DeleteOptions, FileDownload,
    FileListCommit, FileUpload, MetaRenderer, MetaUpdate, ReadOptions, ServiceAccess,
    SourceErrorKind, SourceFuture, SourceService, SourceServiceError, SourceStream, UploadFile,
    UploadTarget, build_error, collaboration, deletion, listing, metadata, release, services,
};
use crate::backend::service_storage_client;

/// Reads repository state from PostgreSQL and routes blob, commit and expansion operations.
#[derive(Debug, Clone)]
pub struct BackendSourceService {
    db: Db,
    storage: StorageClient,
    service_wakeups: services::WaitBus,
}

impl BackendSourceService {
    /// Combines the application database with an already configured storage client.
    #[must_use]
    pub fn new(db: Db, storage: StorageClient) -> Self {
        Self {
            db,
            storage,
            service_wakeups: services::WaitBus::default(),
        }
    }

    /// Uses the application database as the shard catalog and reads credentials from `token_path`.
    ///
    /// The token is not opened until a storage request is made.
    ///
    /// # Errors
    ///
    /// Returns an internal error if the storage HTTP client cannot be initialized.
    pub fn connect(db: Db, token_path: impl Into<PathBuf>) -> Result<Self, SourceServiceError> {
        let client =
            service_storage_client(&db, token_path.into()).map_err(SourceServiceError::internal)?;
        Ok(Self::new(db, client))
    }

    async fn commit(
        &self,
        project: &ProjectName,
        package: &PackageName,
        request: CommitRequest,
        access: Option<&dyn ServiceAccess>,
    ) -> Result<Directory, SourceServiceError> {
        let response = match access {
            Some(access) if request.target == WireTarget::Revision => {
                match self
                    .storage
                    .preview_commit(project, package, &request)
                    .await
                    .map_err(services::command_error)?
                {
                    CommitPreview::Ready {
                        authorization,
                        fingerprint,
                    } => {
                        services::authorize(&authorization, access).await?;
                        self.storage
                            .commit_authorized(project, package, &request, &fingerprint)
                            .await
                            .map_err(services::command_error)?
                    }
                    CommitPreview::Missing { entries } => CommitResponse::Missing { entries },
                }
            }
            _ => self
                .storage
                .commit_package(project, package, &request)
                .await
                .map_err(services::command_error)?,
        };
        match response {
            CommitResponse::Committed { revision, srcmd5 } => {
                listing::committed_listing(
                    &self.db,
                    &self.storage,
                    project,
                    package,
                    revision,
                    &srcmd5,
                )
                .await
            }
            CommitResponse::Missing { entries } => Ok(Directory {
                name: Some(package.to_string()),
                error: Some("missing".to_owned()),
                items: entries
                    .into_iter()
                    .map(|entry| {
                        DirectoryItem::Entry(DirectoryEntry {
                            name: Some(entry.name.into()),
                            md5: Some(entry.md5),
                            hash: entry.hash,
                            ..DirectoryEntry::default()
                        })
                    })
                    .collect(),
                ..Directory::default()
            }),
            CommitResponse::UploadDeleted => Err(SourceServiceError::internal(
                "storage cleared an upload in response to a commit",
            )),
        }
    }

    async fn upload_with_access(
        &self,
        project: &ProjectName,
        package: &PackageName,
        request: UploadFile<'_>,
        body: SourceStream,
        access: Option<&dyn ServiceAccess>,
    ) -> Result<FileUpload, SourceServiceError> {
        request.commit.deferred.check()?;
        writable_file(request.name)?;
        {
            let mut conn = self.db.pool().acquire().await?;
            let project = metadata::project(&mut conn, project).await?;
            metadata::package(&mut conn, project.id, package).await?;
        }
        let info = self
            .storage
            .put_source_blob(project, package, request.name, body, request.digest)
            .await?;
        let blob = BlobInfo {
            md5: info.md5,
            sha256: info.sha256,
            size: info.size,
        };
        let target = match request.target {
            UploadTarget::Repository => {
                return Ok(FileUpload {
                    blob,
                    directory: None,
                });
            }
            UploadTarget::Upload => CommitTarget::Upload,
            UploadTarget::Commit => CommitTarget::Revision,
        };
        let files = CommitFiles::Delta {
            put: vec![WireEntry {
                name: request.name.clone(),
                md5: blob.md5.clone(),
                hash: None,
            }],
            delete: Vec::new(),
        };
        let directory = self
            .commit(
                project,
                package,
                commit_request(files, target, request.commit),
                access,
            )
            .await?;
        Ok(FileUpload {
            blob,
            directory: Some(directory),
        })
    }

    async fn delete_with_access(
        &self,
        project: &ProjectName,
        package: &PackageName,
        name: &FileName,
        target: CommitTarget,
        options: CommitOptions<'_>,
        access: Option<&dyn ServiceAccess>,
    ) -> Result<Directory, SourceServiceError> {
        options.deferred.check()?;
        writable_file(name)?;
        let files = CommitFiles::Delta {
            put: Vec::new(),
            delete: vec![name.clone()],
        };
        self.commit(
            project,
            package,
            commit_request(files, target, options),
            access,
        )
        .await
    }

    async fn filelist_with_access(
        &self,
        project: &ProjectName,
        package: &PackageName,
        request: FileListCommit<'_>,
        access: Option<&dyn ServiceAccess>,
    ) -> Result<Directory, SourceServiceError> {
        request.commit.deferred.check()?;
        let files = CommitFiles::Full(
            request
                .entries
                .into_iter()
                .map(|entry| WireEntry {
                    name: entry.name,
                    md5: entry.md5,
                    hash: entry.hash,
                })
                .collect(),
        );
        let mut commit = commit_request(files, request.target, request.commit);
        commit.validate = request.validate;
        self.commit(project, package, commit, access).await
    }

    async fn commit_upload_with_access(
        &self,
        project: &ProjectName,
        package: &PackageName,
        options: CommitOptions<'_>,
        access: Option<&dyn ServiceAccess>,
    ) -> Result<Directory, SourceServiceError> {
        options.deferred.check()?;
        self.commit(
            project,
            package,
            commit_request(CommitFiles::Upload, CommitTarget::Revision, options),
            access,
        )
        .await
    }
}

impl SourceService for BackendSourceService {
    fn preview_release<'a>(
        &'a self,
        request: &'a release::ReleaseOptions,
        actor: &'a Login,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, release::ReleasePreview> {
        Box::pin(release::preview(
            &self.db,
            &self.storage,
            request,
            actor,
            access,
        ))
    }

    fn release<'a>(
        &'a self,
        request: &'a release::ReleaseOptions,
        actor: &'a Login,
        access: &'a dyn release::ReleaseAccess,
    ) -> SourceFuture<'a, release::ReleaseResult> {
        Box::pin(release::apply(
            &self.db,
            &self.storage,
            request,
            actor,
            access,
        ))
    }

    fn copy_sources<'a>(
        &'a self,
        request: collaboration::CopyOptions,
        options: CommitOptions<'a>,
        renderer: &'a dyn MetaRenderer,
        access: &'a dyn collaboration::CollaborationAccess,
    ) -> SourceFuture<'a, Revision> {
        Box::pin(async move {
            collaboration::mutate(
                &self.db,
                &self.storage,
                Mutation::Copy(request.into()),
                options,
                renderer,
                access,
            )
            .await
            .map(|result| result.revision)
        })
    }

    fn branch_sources<'a>(
        &'a self,
        request: collaboration::BranchOptions,
        options: CommitOptions<'a>,
        renderer: &'a dyn MetaRenderer,
        access: &'a dyn collaboration::CollaborationAccess,
    ) -> SourceFuture<'a, collaboration::BranchResult> {
        Box::pin(collaboration::mutate(
            &self.db,
            &self.storage,
            Mutation::Branch(request.into()),
            options,
            renderer,
            access,
        ))
    }

    fn diff_sources<'a>(
        &'a self,
        request: collaboration::DiffOptions,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, collaboration::SourceDiff> {
        Box::pin(collaboration::diff(
            &self.db,
            &self.storage,
            request,
            access,
        ))
    }

    fn list_projects(&self, visibility: Visibility) -> SourceFuture<'_, Vec<Project>> {
        Box::pin(metadata::list_projects(&self.db, visibility))
    }

    fn create_project<'a>(
        &'a self,
        project: &'a ProjectName,
        update: MetaUpdate<'a, ProjectMetaSpec>,
    ) -> SourceFuture<'a, Project> {
        Box::pin(metadata::create_project(&self.db, project, update))
    }

    fn project_meta<'a>(&'a self, project: &'a ProjectName) -> SourceFuture<'a, ProjectMetaSpec> {
        Box::pin(metadata::project_meta(&self.db, project))
    }

    fn put_project_meta<'a>(
        &'a self,
        project: &'a ProjectName,
        update: MetaUpdate<'a, ProjectMetaSpec>,
    ) -> SourceFuture<'a, ()> {
        Box::pin(metadata::put_project_meta(&self.db, project, update))
    }

    fn project_config<'a>(
        &'a self,
        project: &'a ProjectName,
        rev: Option<Rev>,
    ) -> SourceFuture<'a, Option<ProjectConfigRevision>> {
        Box::pin(metadata::project_config(&self.db, project, rev))
    }

    fn put_project_config<'a>(
        &'a self,
        project: &'a ProjectName,
        config: NewProjectConfig<'a>,
    ) -> SourceFuture<'a, ProjectConfigRevision> {
        Box::pin(metadata::put_project_config(&self.db, project, config))
    }

    fn project_service_definition<'a>(
        &'a self,
        project: &'a ProjectName,
        rev: Option<Rev>,
    ) -> SourceFuture<'a, Option<ProjectServiceRevision>> {
        Box::pin(services::project_definition(&self.db, project, rev))
    }

    fn put_project_service_definition<'a>(
        &'a self,
        project: &'a ProjectName,
        definition: NewProjectService<'a>,
    ) -> SourceFuture<'a, ProjectServiceRevision> {
        Box::pin(services::put_project_definition(
            &self.db, project, definition,
        ))
    }

    fn delete_project<'a>(&'a self, project: &'a ProjectName) -> SourceFuture<'a, ()> {
        Box::pin(metadata::delete_project(&self.db, project))
    }

    fn delete_project_if_empty<'a>(
        &'a self,
        project_id: i64,
        project: &'a ProjectName,
    ) -> SourceFuture<'a, ()> {
        Box::pin(metadata::delete_project_if_empty(
            &self.db, project_id, project,
        ))
    }

    fn delete_project_checked<'a>(
        &'a self,
        project: &'a ProjectName,
        options: DeleteOptions<'a>,
        renderer: &'a dyn MetaRenderer,
    ) -> SourceFuture<'a, ()> {
        Box::pin(deletion::delete_project(
            &self.db, project, options, renderer,
        ))
    }

    fn undelete_project<'a>(&'a self, project: &'a ProjectName) -> SourceFuture<'a, ()> {
        Box::pin(metadata::undelete_project(&self.db, project))
    }

    fn list_packages<'a>(
        &'a self,
        project: &'a ProjectName,
        visibility: Visibility,
    ) -> SourceFuture<'a, Vec<Package>> {
        Box::pin(metadata::list_packages(&self.db, project, visibility))
    }

    fn create_package<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        update: MetaUpdate<'a, PackageMetaSpec>,
    ) -> SourceFuture<'a, Package> {
        Box::pin(metadata::create_package(&self.db, project, package, update))
    }

    fn package_meta<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
    ) -> SourceFuture<'a, PackageMetaSpec> {
        Box::pin(metadata::package_meta(&self.db, project, package))
    }

    fn put_package_meta<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        update: MetaUpdate<'a, PackageMetaSpec>,
    ) -> SourceFuture<'a, ()> {
        Box::pin(metadata::put_package_meta(
            &self.db, project, package, update,
        ))
    }

    fn delete_package<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
    ) -> SourceFuture<'a, ()> {
        Box::pin(metadata::delete_package(&self.db, project, package))
    }

    fn delete_package_checked<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        options: DeleteOptions<'a>,
        renderer: &'a dyn MetaRenderer,
    ) -> SourceFuture<'a, ()> {
        Box::pin(deletion::delete_package(
            &self.db, project, package, options, renderer,
        ))
    }

    fn undelete_package<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
    ) -> SourceFuture<'a, ()> {
        Box::pin(metadata::undelete_package(&self.db, project, package))
    }

    fn list_files<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        options: &'a ReadOptions,
    ) -> SourceFuture<'a, Directory> {
        Box::pin(listing::list_files(
            &self.db,
            &self.storage,
            project,
            package,
            options,
        ))
    }

    fn get_project_services<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, String> {
        Box::pin(async move {
            let preview = services::discover(&self.storage, project, package, access).await?;
            // The authorization names are reusable. Do not return a plan from
            // an old incarnation if a dependency was replaced before the checks.
            if !preview.authorization.is_empty()
                && self
                    .storage
                    .discover_services(project, package)
                    .await
                    .map_err(services::command_error)?
                    .fingerprint
                    != preview.fingerprint
            {
                return Err(services::conflict());
            }
            service_xml::to_xml(&preview.project_plan).map_err(SourceServiceError::internal)
        })
    }

    fn run_service<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        mut options: CommitOptions<'a>,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            options.deferred.check()?;
            if package.as_str() == listing::PROJECT_PACKAGE {
                return Err(services::no_service());
            }
            let preview = services::discover(&self.storage, project, package, access).await?;
            let head = preview.head.unwrap_or_else(|| Rev::new(0));
            if options
                .expected_rev
                .is_some_and(|expected| expected != head)
            {
                return Err(services::conflict());
            }
            options.expected_rev = Some(head);
            let files = CommitFiles::RerunServices {
                plan: preview.fingerprint,
            };
            let request = commit_request(files, CommitTarget::Revision, options);
            match self
                .storage
                .commit_package(project, package, &request)
                .await
                .map_err(services::command_error)?
            {
                CommitResponse::Committed {
                    revision: Some(_), ..
                } => Ok(()),
                _ => Err(SourceServiceError::internal(
                    "unexpected runservice response",
                )),
            }
        })
    }

    fn wait_service<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
    ) -> SourceFuture<'a, ()> {
        Box::pin(services::wait(
            &self.db,
            &self.service_wakeups,
            project,
            package,
        ))
    }

    fn merge_service<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        mut options: CommitOptions<'a>,
        expected_mark: Option<&'a ServiceMark>,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, Revision> {
        Box::pin(async move {
            options.deferred.check()?;
            let run = services::head_run(&self.db, project, package).await?;
            if expected_mark.is_some_and(|mark| Some(mark) != run.as_ref().map(|run| &run.mark)) {
                return Err(services::conflict());
            }
            let run = run.ok_or_else(|| {
                SourceServiceError::new(
                    SourceErrorKind::BadRequest,
                    "no_source_service",
                    "package has no service result",
                )
            })?;
            if options
                .expected_rev
                .is_some_and(|expected| expected != run.rev)
            {
                return Err(services::conflict());
            }
            let preview = services::discover(&self.storage, project, package, access).await?;
            if preview.package_id != Some(run.package_id) || preview.head != Some(run.rev) {
                return Err(services::conflict());
            }
            match run.state {
                RunState::Succeeded => {}
                RunState::Failed => return Err(services::failure(run.error.as_deref())),
                RunState::Pending | RunState::Running => return Err(services::in_progress()),
            }
            let put =
                services::merge_files(&self.db, &self.storage, project, package, &run).await?;
            options.expected_rev = Some(run.rev);
            let files = CommitFiles::MergeServices {
                put,
                mark: run.mark,
                package_id: run.package_id,
                plan: preview.fingerprint,
            };
            let request = commit_request(files, CommitTarget::Revision, options);
            let CommitResponse::Committed {
                revision: Some(revision),
                srcmd5,
            } = self
                .storage
                .commit_package(project, package, &request)
                .await
                .map_err(services::command_error)?
            else {
                return Err(SourceServiceError::internal(
                    "unexpected mergeservice response",
                ));
            };
            listing::committed_revision(&self.db, run.package_id, revision, &srcmd5).await
        })
    }

    fn build_source_error<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
    ) -> SourceFuture<'a, Option<String>> {
        Box::pin(build_error::build_source_error(
            &self.db,
            &self.storage,
            project,
            package,
        ))
    }

    fn history<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
    ) -> SourceFuture<'a, RevisionList> {
        Box::pin(listing::history(&self.db, project, package))
    }

    fn open_file<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        name: &'a FileName,
        options: &'a ReadOptions,
        range: Option<ByteRange>,
    ) -> SourceFuture<'a, FileDownload> {
        Box::pin(listing::open_file(
            &self.db,
            &self.storage,
            project,
            package,
            name,
            options,
            range,
        ))
    }

    fn read_blob<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        request: BlobRead<'a>,
    ) -> SourceFuture<'a, Option<Bytes>> {
        Box::pin(listing::read_blob(&self.storage, project, package, request))
    }

    fn upload_file<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        request: UploadFile<'a>,
        body: SourceStream,
    ) -> SourceFuture<'a, FileUpload> {
        Box::pin(self.upload_with_access(project, package, request, body, None))
    }

    fn upload_file_authorized<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        request: UploadFile<'a>,
        body: SourceStream,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, FileUpload> {
        Box::pin(self.upload_with_access(project, package, request, body, Some(access)))
    }

    fn delete_file<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        name: &'a FileName,
        target: CommitTarget,
        options: CommitOptions<'a>,
    ) -> SourceFuture<'a, Directory> {
        Box::pin(self.delete_with_access(project, package, name, target, options, None))
    }

    fn delete_file_authorized<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        name: &'a FileName,
        target: CommitTarget,
        options: CommitOptions<'a>,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, Directory> {
        Box::pin(self.delete_with_access(project, package, name, target, options, Some(access)))
    }

    fn commit_filelist<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        request: FileListCommit<'a>,
    ) -> SourceFuture<'a, Directory> {
        Box::pin(self.filelist_with_access(project, package, request, None))
    }

    fn commit_filelist_authorized<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        request: FileListCommit<'a>,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, Directory> {
        Box::pin(self.filelist_with_access(project, package, request, Some(access)))
    }

    fn commit_upload<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        options: CommitOptions<'a>,
    ) -> SourceFuture<'a, Directory> {
        Box::pin(self.commit_upload_with_access(project, package, options, None))
    }

    fn commit_upload_authorized<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        options: CommitOptions<'a>,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, Directory> {
        Box::pin(self.commit_upload_with_access(project, package, options, Some(access)))
    }

    fn delete_upload<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        options: CommitOptions<'a>,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            options.deferred.check()?;
            let request =
                commit_request(CommitFiles::DeleteUpload, CommitTarget::Revision, options);
            match self
                .storage
                .commit_package(project, package, &request)
                .await?
            {
                CommitResponse::UploadDeleted => Ok(()),
                _ => Err(SourceServiceError::internal(
                    "unexpected deleteuploadrev response",
                )),
            }
        })
    }
}

fn commit_request(
    files: CommitFiles,
    target: CommitTarget,
    options: CommitOptions<'_>,
) -> CommitRequest {
    CommitRequest {
        files,
        target: match target {
            CommitTarget::Revision => WireTarget::Revision,
            CommitTarget::Upload => WireTarget::Upload,
        },
        validate: false,
        user: options.user.clone(),
        comment: options.comment.map(str::to_owned),
        request_id: options.request_id,
        expected_rev: options.expected_rev,
    }
}

fn writable_file(name: &FileName) -> Result<(), SourceServiceError> {
    if name.as_str().starts_with("_service:") {
        return Err(SourceServiceError::new(
            SourceErrorKind::Forbidden,
            "file_read_only",
            format!("file '{name}' is read-only"),
        ));
    }
    Ok(())
}
