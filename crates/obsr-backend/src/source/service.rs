use std::path::PathBuf;

use bytes::Bytes;
use obsr_db::pool::Db;
use obsr_db::source::Visibility;
use obsr_db::source::packages::{Package, PackageMetaSpec};
use obsr_db::source::prjconf::{NewProjectConfig, ProjectConfigRevision};
use obsr_db::source::projects::{Project, ProjectMetaSpec};
use obsr_model::types::{FileName, PackageName, ProjectName, Rev};
use obsr_model::xml::directory::{DirectoryEntry, DirectoryItem};
use obsr_model::xml::{Directory, RevisionList};
use obsr_storage_client::StorageClient;
use obsr_storage_client::v1::{
    CommitEntry as WireEntry, CommitFiles, CommitTarget as WireTarget,
    PackageCommitRequest as CommitRequest, PackageCommitResponse as CommitResponse,
};

use super::{
    BlobInfo, BlobRead, ByteRange, CommitOptions, CommitTarget, DeleteOptions, FileDownload,
    FileListCommit, FileUpload, MetaRenderer, MetaUpdate, ReadOptions, SourceErrorKind,
    SourceFuture, SourceService, SourceServiceError, SourceStream, UploadFile, UploadTarget,
    build_error, deletion, listing, metadata,
};
use crate::backend::service_storage_client;

/// Reads repository state from PostgreSQL and routes blob, commit and expansion operations.
#[derive(Debug, Clone)]
pub struct BackendSourceService {
    db: Db,
    storage: StorageClient,
}

impl BackendSourceService {
    /// Combines the application database with an already configured storage client.
    #[must_use]
    pub fn new(db: Db, storage: StorageClient) -> Self {
        Self { db, storage }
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
    ) -> Result<Directory, SourceServiceError> {
        match self
            .storage
            .commit_package(project, package, &request)
            .await?
        {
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
}

impl SourceService for BackendSourceService {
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

    fn delete_project<'a>(&'a self, project: &'a ProjectName) -> SourceFuture<'a, ()> {
        Box::pin(metadata::delete_project(&self.db, project))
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
        Box::pin(async move {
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
                )
                .await?;
            Ok(FileUpload {
                blob,
                directory: Some(directory),
            })
        })
    }

    fn delete_file<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        name: &'a FileName,
        target: CommitTarget,
        options: CommitOptions<'a>,
    ) -> SourceFuture<'a, Directory> {
        Box::pin(async move {
            options.deferred.check()?;
            writable_file(name)?;
            let files = CommitFiles::Delta {
                put: Vec::new(),
                delete: vec![name.clone()],
            };
            self.commit(project, package, commit_request(files, target, options))
                .await
        })
    }

    fn commit_filelist<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        request: FileListCommit<'a>,
    ) -> SourceFuture<'a, Directory> {
        Box::pin(async move {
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
            self.commit(project, package, commit).await
        })
    }

    fn commit_upload<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        options: CommitOptions<'a>,
    ) -> SourceFuture<'a, Directory> {
        Box::pin(async move {
            options.deferred.check()?;
            self.commit(
                project,
                package,
                commit_request(CommitFiles::Upload, CommitTarget::Revision, options),
            )
            .await
        })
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
