use std::io;

use axum::{
    Extension,
    extract::{Path, Query, Request, State, rejection::PathRejection},
    http::StatusCode,
    response::Response,
};
use futures_util::TryStreamExt;
use obsr_backend::RepositoryUploadOptions;
use obsr_db::source::projects::{PgProjects, ProjectError, ProjectRepository};
use serde::Deserialize;

use super::{BuildFile, FilePath};
use crate::{
    app::AppState,
    authz::{Denial, LockMode, ProjectScope, Subject},
    build::{access::source_package, uploads},
    error::ApiError,
    routes::files::binary_flag,
    source::{invalid, ok},
};

#[derive(Deserialize)]
struct UploadQuery {
    #[serde(default, deserialize_with = "binary_flag")]
    wipe: Option<bool>,
    #[serde(default, deserialize_with = "binary_flag")]
    ignoreolder: Option<bool>,
}

impl BuildFile {
    // OBS resolves the package and checks download policy before the write
    // permission, even for package paths that cannot ultimately be written.
    async fn authorize(
        &self,
        state: &AppState,
        subject: &Subject,
        check: impl FnOnce(&ProjectScope<'_>) -> Result<(), ApiError>,
    ) -> Result<i64, ApiError> {
        let project;
        let package;
        let scope = if let Some(name) = &self.package {
            let source = source_package(name)?;
            package = state
                .authz
                .package(subject, self.target.project(), &source)
                .await?;
            package.project()
        } else {
            project = state.authz.project(subject, self.target.project()).await?;
            &project
        };
        scope.download_binaries(Some(self.target.repository()), Some(self.target.arch()))?;
        check(scope)?;
        Ok(scope.id())
    }

    async fn preflight(&self, state: &AppState, id: i64) -> Result<(), ApiError> {
        let project = self.target.project();
        let repo = self.target.repository();
        let arch = self.target.arch();
        let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
        let meta = PgProjects
            .load_meta(&mut conn, id)
            .await
            .map_err(|error| match error {
                ProjectError::NotFound => Denial::UnknownProject(project.clone()).into(),
                other => ApiError::internal(other),
            })?;
        let Some(repository) = meta.children.repositories.iter().find(|r| &r.name == repo) else {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                format!("project '{project}' has no repository '{repo}'"),
            ));
        };
        if !repository.architectures.contains(arch) {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                format!("repository '{project}/{repo}' has no architecture '{arch}'"),
            ));
        }
        Ok(())
    }
}

pub(super) async fn put(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<FilePath>, PathRejection>,
    request: Request,
) -> Result<Response, ApiError> {
    let file = BuildFile::parse(path)?;
    let id = file
        .authorize(&state, &subject, |_| {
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
    if let Some(package) = file.package {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "400",
            format!(
                "unknown request: PUT:/build/{}/{package}/{}",
                file.target, file.file
            ),
        ));
    }
    let Query(query) =
        Query::<UploadQuery>::try_from_uri(request.uri()).map_err(|_| invalid("query"))?;
    let mut options = RepositoryUploadOptions::new();
    options.wipe = query.wipe.unwrap_or_default();
    options.ignore_older = query.ignoreolder.unwrap_or_default();
    file.preflight(&state, id).await?;
    let body = request
        .into_body()
        .into_data_stream()
        .map_err(io::Error::other);
    uploads(&state)?
        .put(&file.target, &file.file, Box::pin(body), options)
        .await?;
    Ok(ok())
}

pub(super) async fn delete(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<FilePath>, PathRejection>,
) -> Result<Response, ApiError> {
    let file = BuildFile::parse(path)?;
    let id = file
        .authorize(&state, &subject, |scope| {
            scope
                .modify(LockMode::Enforce)
                .map(|_| ())
                .map_err(|denial| match denial {
                    Denial::Forbidden | Denial::Locked => ApiError::new(
                        StatusCode::FORBIDDEN,
                        "delete_binary_no_permission",
                        format!(
                            "No permission to delete binaries from project {}",
                            file.target.project()
                        ),
                    ),
                    other => other.into(),
                })
        })
        .await?;
    if file.package.is_some() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_operation",
            "Delete operation of build results is not allowed",
        ));
    }
    file.preflight(&state, id).await?;
    uploads(&state)?.delete(&file.target, &file.file).await?;
    Ok(ok())
}
