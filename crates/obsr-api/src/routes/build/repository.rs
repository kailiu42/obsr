use std::io;

use axum::{
    Extension,
    extract::{Path, Query, Request, State, rejection::PathRejection},
    http::StatusCode,
    response::Response,
};
use futures_util::TryStreamExt;
use obsr_backend::{RepositoryUploadOptions, RepositoryVersion};
use obsr_db::{
    build::resolve_target,
    source::projects::{PgProjects, ProjectError, ProjectRepository},
};
use obsr_model::types::{FileName, Prpa};
use serde::Deserialize;

use super::{BuildFile, FilePath, binaries::with_visible_project};
use crate::{
    app::AppState,
    authz::{Denial, LockMode, ProjectScope, Subject},
    build::{target, uploads},
    error::ApiError,
    routes::files::binary_flag,
    source::{backend_ok, invalid},
};

#[derive(Deserialize)]
struct UploadQuery {
    #[serde(default, deserialize_with = "binary_flag")]
    wipe: Option<bool>,
    #[serde(default, deserialize_with = "binary_flag")]
    ignoreolder: Option<bool>,
}

pub(crate) fn upload_options(uri: &axum::http::Uri) -> Result<RepositoryUploadOptions, ApiError> {
    let Query(query) = Query::<UploadQuery>::try_from_uri(uri).map_err(|_| invalid("query"))?;
    let mut options = RepositoryUploadOptions::new();
    options.wipe = query.wipe.unwrap_or_default();
    options.ignore_older = query.ignoreolder.unwrap_or_default();
    Ok(options)
}

impl BuildFile {
    // OBS resolves the package and checks download policy before the write
    // permission, even for package paths that cannot ultimately be written.
    pub(super) async fn authorize(
        &self,
        state: &AppState,
        subject: &Subject,
        check: impl FnOnce(&ProjectScope<'_>) -> Result<(), ApiError>,
    ) -> Result<i64, ApiError> {
        with_visible_project(
            state,
            subject,
            &self.target,
            self.package.as_ref(),
            |scope| {
                scope
                    .download_binaries(Some(self.target.repository()), Some(self.target.arch()))?;
                check(scope)?;
                Ok(scope.id())
            },
        )
        .await
    }

    async fn authorize_put(&self, state: &AppState, subject: &Subject) -> Result<i64, ApiError> {
        let id = self
            .authorize(state, subject, |_| {
                subject.require_admin().map_err(|denial| match denial {
                    Denial::AdminRequired => ApiError::new(
                        StatusCode::FORBIDDEN,
                        "upload_binary_no_permission",
                        "No permission to upload binaries.",
                    ),
                    other => other.into(),
                })
            })
            .await?;
        if let Some(package) = &self.package {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "400",
                format!(
                    "unknown request: PUT:/build/{}/{package}/{}",
                    self.target, self.file
                ),
            ));
        }
        Ok(id)
    }

    async fn authorize_delete(&self, state: &AppState, subject: &Subject) -> Result<i64, ApiError> {
        let id = self
            .authorize(state, subject, |scope| {
                scope
                    .modify(LockMode::Enforce)
                    .map(|_| ())
                    .map_err(|denial| match denial {
                        Denial::Forbidden | Denial::Locked => ApiError::new(
                            StatusCode::FORBIDDEN,
                            "delete_binary_no_permission",
                            format!(
                                "No permission to delete binaries from project {}",
                                self.target.project()
                            ),
                        ),
                        other => other.into(),
                    })
            })
            .await?;
        if self.package.is_some() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_operation",
                "Delete operation of build results is not allowed",
            ));
        }
        Ok(id)
    }
}

/// An authorized direct upload and the current IDs of its owning objects.
pub(crate) struct DirectUpload {
    pub(crate) target: Prpa,
    pub(crate) file: FileName,
    pub(crate) project_id: i64,
    pub(crate) repository_id: i64,
}

pub(crate) async fn authorize_direct_upload(
    state: &AppState,
    subject: &Subject,
    target: Prpa,
    package: &str,
    file: FileName,
    delete: bool,
) -> Result<DirectUpload, ApiError> {
    let file = BuildFile {
        target,
        package: super::build_package(package)?,
        file,
    };
    let project_id = if delete {
        file.authorize_delete(state, subject).await?
    } else {
        file.authorize_put(state, subject).await?
    };
    check_target(state, project_id, &file.target).await?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let resolved = resolve_target(&mut conn, &file.target)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(ApiError::missing)?;
    Ok(DirectUpload {
        target: file.target,
        file: file.file,
        project_id,
        repository_id: resolved.repository_id,
    })
}

/// Read only the validator, not the filenames of potentially source-protected uploads.
pub(crate) async fn upload_version(
    state: &AppState,
    subject: &Subject,
    target: &Prpa,
) -> Result<RepositoryVersion, ApiError> {
    let id = with_visible_project(state, subject, target, None, |scope| {
        scope.download_binaries(Some(target.repository()), Some(target.arch()))?;
        Ok(scope.id())
    })
    .await?;
    check_target(state, id, target).await?;
    Ok(uploads(state)?.snapshot(target).await?.version)
}

/// Verify that the visible project configures this repository and architecture.
pub(crate) async fn check_target(state: &AppState, id: i64, target: &Prpa) -> Result<(), ApiError> {
    let project = target.project();
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let meta = PgProjects
        .load_meta(&mut conn, id)
        .await
        .map_err(|error| match error {
            ProjectError::NotFound => Denial::UnknownProject(project.clone()).into(),
            other => ApiError::internal(other),
        })?;
    target::check(&meta, target).map_err(|missing| missing.backend(target))
}

pub(super) async fn put(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<FilePath>, PathRejection>,
    request: Request,
) -> Result<Response, ApiError> {
    let file = BuildFile::parse(path)?;
    let id = file.authorize_put(&state, &subject).await?;
    let options = upload_options(request.uri())?;
    check_target(&state, id, &file.target).await?;
    let body = request
        .into_body()
        .into_data_stream()
        .map_err(io::Error::other);
    uploads(&state)?
        .put(&file.target, &file.file, Box::pin(body), options)
        .await?;
    // build/file_controller.rb:23 forwards uploads.
    Ok(backend_ok())
}

pub(super) async fn delete(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<FilePath>, PathRejection>,
) -> Result<Response, ApiError> {
    let file = BuildFile::parse(path)?;
    let id = file.authorize_delete(&state, &subject).await?;
    check_target(&state, id, &file.target).await?;
    uploads(&state)?.delete(&file.target, &file.file).await?;
    // build/file_controller.rb:35 forwards deletion.
    Ok(backend_ok())
}
