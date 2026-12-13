use std::collections::HashSet;

use axum::{
    Extension,
    extract::{Path, RawQuery, State, rejection::PathRejection},
    http::header,
    response::{IntoResponse, Response},
};
use obsr_model::types::{ProjectName, Prp, RepoName};

use super::query::Query;
use crate::{app::AppState, authz::Subject, build, error::ApiError, source::invalid};

pub(super) async fn get(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<(ProjectName, RepoName)>, PathRejection>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    let Path((project, repository)) = path.map_err(|_| invalid("path"))?;
    state.authz.project(&subject, &project).await?;

    let query = Query::parse(raw.as_deref(), &[], &["path"], &[])?;
    let path: Vec<Prp> = query
        .many("path")
        .iter()
        .map(|value| value.parse().map_err(|_| invalid("path")))
        .collect::<Result<_, _>>()?;
    let mut seen = HashSet::new();
    for target in &path {
        let target_project = target.project();
        if target_project != &project && seen.insert(target_project) {
            state.authz.project(&subject, target_project).await?;
        }
    }

    let path = (!path.is_empty()).then_some(path.as_slice());
    response(&state, &project, &repository, path).await
}

pub(super) async fn response(
    state: &AppState,
    project: &ProjectName,
    repository: &RepoName,
    path: Option<&[Prp]>,
) -> Result<Response, ApiError> {
    let config = build::reads(state)?
        .build_config(project, repository, path)
        .await?;
    Ok(([(header::CONTENT_TYPE, "text/plain")], config).into_response())
}
