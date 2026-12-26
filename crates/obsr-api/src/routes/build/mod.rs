pub(crate) mod binaries;
mod buildconfig;
mod buildinfo;
pub(crate) mod command;
mod history;
mod listing;
mod log;
pub(crate) mod query;
pub(crate) mod repository;
mod results;

use axum::{
    Router,
    extract::{DefaultBodyLimit, Path, rejection::PathRejection},
    routing::{get, post, put},
};
use obsr_model::types::{Arch, FileName, MultibuildName, ProjectName, Prpa, RepoName};
use serde::Deserialize;

use crate::{app::AppState, error::ApiError, routes::files::file_name, source::invalid};

pub(crate) use command::rebuild_selection;
pub(crate) use repository::check_target;

const FILE: &str = "/build/{project}/{repository}/{arch}/{package}/{file}";
const BUILDINFO: &str = "/build/{project}/{repository}/{arch}/{package}/_buildinfo";

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/build", get(listing::projects))
        .route(
            "/build/{project}",
            get(listing::repositories).post(command::post),
        )
        .route("/build/{project}/_result", get(results::get))
        .route("/build/{project}/_jobhistory", get(history::project_jobs))
        .route("/build/{project}/{repository}", get(listing::architectures))
        .route(
            "/build/{project}/{repository}/_buildconfig",
            get(buildconfig::get),
        )
        .route(
            "/build/{project}/{repository}/{arch}",
            get(listing::packages),
        )
        .route(
            "/build/{project}/{repository}/{arch}/_jobhistory",
            get(history::jobs),
        )
        .route(
            "/build/{project}/{repository}/{arch}/{package}",
            get(binaries::list),
        )
        .route(
            "/build/{project}/{repository}/{arch}/{package}/_log",
            get(log::get),
        )
        .route(
            "/build/{project}/{repository}/{arch}/{package}/_history",
            get(history::package),
        )
        .route(BUILDINFO, get(buildinfo::get))
        .route(FILE, get(binaries::download).delete(repository::delete))
}

pub(crate) fn uploads() -> Router<AppState> {
    Router::new().route(FILE, put(repository::put)).route(
        BUILDINFO,
        post(buildinfo::post).layer(DefaultBodyLimit::max(
            obsr_backend::MAX_BUILDINFO_UPLOAD_BYTES,
        )),
    )
}

#[derive(Deserialize)]
struct FilePath {
    project: ProjectName,
    repository: RepoName,
    arch: Arch,
    package: String,
    file: String,
}

struct BuildFile {
    target: Prpa,
    // `_repository` addresses the repository itself, not a built package.
    package: Option<MultibuildName>,
    file: FileName,
}

fn build_package(name: &str) -> Result<Option<MultibuildName>, ApiError> {
    match name {
        "_repository" => Ok(None),
        name => name.parse().map(Some).map_err(|_| invalid("package")),
    }
}

impl BuildFile {
    fn parse(path: Result<Path<FilePath>, PathRejection>) -> Result<Self, ApiError> {
        let Path(path) = path.map_err(|_| invalid("path"))?;
        let package = build_package(&path.package)?;
        Ok(Self {
            target: Prpa::new(path.project, path.repository, path.arch),
            package,
            file: file_name(path.file)?,
        })
    }
}
