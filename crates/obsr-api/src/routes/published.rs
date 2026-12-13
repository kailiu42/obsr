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
use obsr_model::{
    types::{FileName, ProjectName, Prp, PublishCode, RepoName},
    xml::{PublishedPath, PublishedRepoStatus},
};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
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
    xml,
};

// BSHTTP::urlencode's non-CGI mode leaves the path separators and colons intact.
const PUBLISHED_PATH_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'<')
    .add(b'>')
    .add(b';')
    .add(b'"')
    .add(b'#')
    .add(b'?')
    .add(b'&')
    .add(b'+')
    .add(b'=')
    .add(b'%')
    .add(b'[');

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
    let query = Query::parse(raw.as_deref(), &["view", "medium"], &[], &[])?;
    match query.one("view") {
        Some("publishedpath") => {
            if query.one("medium").is_some() {
                return Err(unsupported("medium"));
            }
            let settings = state.authz.settings().await?;
            xml::backend_response(&published_path(
                project,
                repository,
                settings.download_url.as_deref(),
            ))
        }
        Some("status") => {
            let target = Prp::new(project, repository);
            let status = match reads(&state)?.status(&target).await {
                Ok(status) => status,
                Err(error) if error.kind() == BackendErrorKind::NotFound => PublishedRepoStatus {
                    code: PublishCode::Unknown,
                    details: None,
                    start_time: None,
                    end_time: None,
                    build_id: None,
                },
                Err(error) => return Err(error.into()),
            };
            xml::backend_response(&status)
        }
        Some(_) => Err(unsupported("view")),
        None if query.one("medium").is_some() => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "400",
            "unknown parameter 'medium'",
        )),
        None => list(reads(&state)?, &Prp::new(project, repository), &[]).await,
    }
}

fn published_path(
    project: ProjectName,
    repository: RepoName,
    download_url: Option<&str>,
) -> PublishedPath {
    let project_name = project.as_str();
    let repo_name = repository.as_str();
    let mut path = String::with_capacity(
        project_name.len() + repo_name.len() + 1 + project_name.matches(':').count(),
    );
    for part in project_name.split_inclusive(':') {
        path.push_str(part);
        if part.ends_with(':') {
            path.push('/');
        }
    }
    path.push('/');
    path.push_str(repo_name);

    let url = download_url.filter(|base| !base.is_empty()).map(|base| {
        format!(
            "{base}/{}",
            utf8_percent_encode(&path, PUBLISHED_PATH_ENCODE_SET)
        )
    });
    PublishedPath {
        project,
        repository,
        medium: None,
        path: Some(path),
        url,
    }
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
            ApiError::backend(StatusCode::NOT_FOUND, "no such file")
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_path_encoding_matches_backend_urlencode() {
        let input = "\0\x1f <>;\"#?&+=%[\x7fé/:-._~]!";
        let encoded = utf8_percent_encode(input, PUBLISHED_PATH_ENCODE_SET);
        assert_eq!(
            encoded.to_string(),
            "%00%1F%20%3C%3E%3B%22%23%3F%26%2B%3D%25%5B%7F%C3%A9/:-._~]!"
        );
    }
}
