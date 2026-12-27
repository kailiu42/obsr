use axum::{
    Extension,
    extract::{Path, RawQuery, State, rejection::PathRejection},
    http::StatusCode,
    response::Response,
};
use obsr_backend::ResultQuery;
use obsr_db::{
    source::Visibility,
    yocto::views::{self, UnitFilter},
};
use obsr_model::{
    types::{Arch, ProjectName, Prpa, RepoName, RepoStateCode},
    xml::{
        directory::{Directory, DirectoryItem},
        result::{BuildRepoStatus, ResultEntry},
    },
};

use super::query::{Query, unsupported};
use crate::{
    app::AppState,
    auth::Principal,
    authz::Subject,
    build,
    error::ApiError,
    routes::projects::{directory, entry},
    source::{self, invalid},
    xml::backend_response,
};

fn entries<T: Into<String>>(names: impl Iterator<Item = T>) -> Vec<DirectoryItem> {
    names.map(|name| entry(name.into(), None)).collect()
}

pub(super) async fn projects(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    Query::parse(raw.as_deref(), &[], &[], &[])?;
    let projects = source::projects(&state, &subject, Visibility::Live).await?;
    directory(
        entries(projects.into_iter().map(|project| project.name)),
        false,
    )
}

pub(super) async fn repositories(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<ProjectName>, PathRejection>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    let Path(project) = path.map_err(|_| invalid("project"))?;
    state.authz.project(&subject, &project).await?;
    Query::parse(raw.as_deref(), &[], &[], &[])?;
    let meta = state.sources.project_meta(&project).await?;
    backend_response(&Directory {
        items: entries(meta.children.repositories.into_iter().map(|repo| repo.name)),
        ..Directory::default()
    })
}

pub(super) async fn architectures(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<(ProjectName, RepoName)>, PathRejection>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    let Path((project, repository)) = path.map_err(|_| invalid("path"))?;
    state.authz.project(&subject, &project).await?;
    Query::parse(raw.as_deref(), &[], &[], &[])?;
    let meta = state.sources.project_meta(&project).await?;
    let repo = meta
        .children
        .repositories
        .into_iter()
        .find(|r| r.name == repository)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                format!("unknown repository '{repository}'"),
            )
        })?;
    backend_response(&Directory {
        items: entries(repo.architectures.into_iter()),
        ..Directory::default()
    })
}

pub(super) async fn packages(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<(ProjectName, RepoName, Arch)>, PathRejection>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    let Path((project, repository, arch)) = path.map_err(|_| invalid("path"))?;
    // The wildcard also matches percent-encoded spellings of the static route.
    if arch.as_str() == "_buildconfig" {
        return super::buildconfig::get(
            State(state),
            Extension(subject),
            Ok(Path((project, repository))),
            RawQuery(raw),
        )
        .await;
    }
    state.authz.project(&subject, &project).await?;
    let params = Query::parse(raw.as_deref(), &["view"], &[], &[])?;
    if let Some(view) = params.one("view") {
        if view != "status" {
            return Err(unsupported("view"));
        }
        if let Some((tx, mut targets)) = build::yocto::result_targets(
            &state,
            &principal,
            &project,
            std::slice::from_ref(&repository),
            std::slice::from_ref(&arch),
        )
        .await?
        {
            let target = targets.pop().ok_or_else(ApiError::missing)?;
            let plan = target.installed.map(|plan| plan.id);
            let checkpoint = target
                .prpa
                .filter(|state| plan.is_some() && state.plan_id == plan);
            tx.commit().await.map_err(ApiError::internal)?;
            let (code, dirty, details) =
                checkpoint.map_or((RepoStateCode::Unknown, None, None), |state| {
                    let dirty = state.dirty || state.state == RepoStateCode::Scheduling;
                    (state.state, dirty.then_some(true), state.details)
                });
            return backend_response(&BuildRepoStatus {
                code,
                dirty,
                details,
                build_id: None,
            });
        }
        let target = Prpa::new(project, repository, arch);
        return backend_response(&build::reads(&state)?.repository_status(&target).await?);
    }
    let target = Prpa::new(project, repository, arch);
    if let Some(composition) = build::yocto::select(&state, &principal, &target, None).await? {
        let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
        let mut filter = UnitFilter {
            status: None,
            root: None,
            after: None,
            limit: views::MAX_PAGE,
        };
        let mut items = Vec::new();
        loop {
            let page = views::units(&mut conn, composition.plan.id, &filter)
                .await
                .map_err(ApiError::internal)?
                .ok_or_else(ApiError::missing)?;
            let done = page.len() < filter.limit as usize;
            filter.after = page.last().map(|row| row.unit.clone());
            items.extend(entries(page.into_iter().map(|row| row.unit)));
            if done {
                return backend_response(&Directory {
                    items,
                    ..Directory::default()
                });
            }
        }
    }
    let (project, repository, arch) = target.into_parts();
    let mut query = ResultQuery::new(project);
    query.repository = Some(repository);
    query.arch = Some(arch);
    let snapshot = build::reads(&state)?.status(&query).await?;
    let target = snapshot
        .results
        .into_iter()
        .next()
        .ok_or_else(ApiError::missing)?;
    backend_response(&Directory {
        items: entries(target.entries.into_iter().filter_map(|entry| match entry {
            ResultEntry::Status(status) => status.package,
            _ => None,
        })),
        ..Directory::default()
    })
}
