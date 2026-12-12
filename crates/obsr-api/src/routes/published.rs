use std::borrow::Cow;

use axum::{
    Extension, Router,
    extract::{Path, RawQuery, State, rejection::PathRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use obsr_backend::{BackendErrorKind, PublishedDownload};
use obsr_db::source::Visibility;
use obsr_model::types::{FileName, ProjectName, Prp, RepoName};
use serde::Deserialize;

use super::{
    build::{
        binaries::{byte_range, package_content_type, stream_download},
        query::{Query, unsupported},
    },
    projects::{directory, entry},
};
use crate::{
    app::AppState,
    authz::{Denial, Subject},
    build::{BuildReadError, PublishedReads},
    error::ApiError,
    source::{self, invalid},
};

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/published", get(projects))
        .route("/published/{project}", get(repositories))
        .route("/published/{project}/{repository}", get(repository))
        .route("/published/{project}/{repository}/{*path}", get(descendant))
}

fn check_query(raw: Option<&str>) -> Result<(), ApiError> {
    let query = Query::parse(raw, &["view"], &[], &[])?;
    if query.one("view").is_some() {
        return Err(unsupported("view"));
    }
    Ok(())
}

async fn authorize(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
) -> Result<(), ApiError> {
    let scope = state
        .authz
        .project(subject, project)
        .await
        .map_err(|denial| match denial {
            Denial::UnknownProject(_) => ApiError::missing(),
            other => other.into(),
        })?;
    scope.download_binaries(None, None).map_err(|denial| {
        if denial == Denial::BinaryDownload {
            ApiError::new(
                StatusCode::FORBIDDEN,
                "download_binary_no_permission",
                format!("No permission for binaries from project {project}"),
            )
        } else {
            denial.into()
        }
    })
}

fn reads(state: &AppState) -> Result<&dyn PublishedReads, ApiError> {
    state
        .published
        .as_deref()
        .ok_or_else(|| BuildReadError::Kind(BackendErrorKind::Unavailable).into())
}

async fn projects(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    check_query(raw.as_deref())?;
    let projects = source::projects(&state, &subject, Visibility::Live).await?;
    directory(
        projects
            .into_iter()
            .map(|row| entry(row.name.into(), None))
            .collect(),
        false,
    )
}

async fn repositories(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<ProjectName>, PathRejection>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    let Path(project) = path.map_err(|_| invalid("project"))?;
    authorize(&state, &subject, &project).await?;
    check_query(raw.as_deref())?;
    let repositories = reads(&state)?.list_repositories(&project).await?;
    directory(
        repositories
            .into_iter()
            .map(|repo| entry(repo.into(), None))
            .collect(),
        false,
    )
}

async fn repository(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<(ProjectName, RepoName)>, PathRejection>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    let Path((project, repository)) = path.map_err(|_| invalid("path"))?;
    authorize(&state, &subject, &project).await?;
    check_query(raw.as_deref())?;
    list(reads(&state)?, &Prp::new(project, repository), &[]).await
}

#[derive(Deserialize)]
struct Descendant {
    project: ProjectName,
    repository: RepoName,
    path: String,
}

async fn descendant(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<Descendant>, PathRejection>,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let Path(path) = path.map_err(|_| invalid("path"))?;
    authorize(&state, &subject, &path.project).await?;
    check_query(raw.as_deref())?;
    let target = Prp::new(path.project, path.repository);
    let names: Vec<FileName> = path
        .path
        .split('/')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .map_err(|_| invalid("path"))?;
    let backend = reads(&state)?;
    let validator = if_none_match(&headers);
    match backend
        .open(&target, &names, byte_range(&headers), validator.as_deref())
        .await
    {
        Ok(PublishedDownload::File(download)) => {
            let content_type = if path.path.ends_with(".xml") {
                "text/xml"
            } else {
                package_content_type(&path.path)
            };
            stream_download(download, content_type)
        }
        Ok(PublishedDownload::NotModified { etag }) => Ok((
            StatusCode::NOT_MODIFIED,
            [(
                header::ETAG,
                HeaderValue::try_from(etag).map_err(ApiError::internal)?,
            )],
        )
            .into_response()),
        // The facade reports "not a file" as NotFound. Try the directory form
        // only in that case, without hiding storage failures or range errors.
        Err(error) if error.kind() == BackendErrorKind::NotFound => {
            list(backend, &target, &names).await
        }
        Err(error) => Err(error.into()),
    }
}

async fn list(
    backend: &dyn PublishedReads,
    target: &Prp,
    path: &[FileName],
) -> Result<Response, ApiError> {
    let children = backend.list(target, path).await.map_err(|error| {
        if error.kind() == BackendErrorKind::NotFound {
            ApiError::new(StatusCode::NOT_FOUND, "not_found", "no such file")
        } else {
            error.into()
        }
    })?;
    directory(
        children
            .into_iter()
            .map(|child| entry(child.name, None))
            .collect(),
        false,
    )
}

fn if_none_match(headers: &HeaderMap) -> Option<Cow<'_, str>> {
    let mut values = headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok());
    let first = values.next()?;
    let Some(second) = values.next() else {
        return Some(Cow::Borrowed(first));
    };
    let mut combined = format!("{first}, {second}");
    for value in values {
        combined.push_str(", ");
        combined.push_str(value);
    }
    Some(Cow::Owned(combined))
}
