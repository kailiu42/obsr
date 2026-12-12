mod repository;

use axum::{
    Router,
    extract::{Path, rejection::PathRejection},
    routing::{delete, put},
};
use obsr_model::types::{Arch, FileName, MultibuildName, ProjectName, Prpa, RepoName};
use serde::Deserialize;

use crate::{app::AppState, error::ApiError, routes::files::file_name, source::invalid};

const FILE: &str = "/build/{project}/{repository}/{arch}/{package}/{file}";

pub(crate) fn router() -> Router<AppState> {
    Router::new().route(FILE, delete(repository::delete))
}

pub(crate) fn uploads() -> Router<AppState> {
    Router::new().route(FILE, put(repository::put))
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

impl BuildFile {
    fn parse(path: Result<Path<FilePath>, PathRejection>) -> Result<Self, ApiError> {
        let Path(path) = path.map_err(|_| invalid("path"))?;
        let package = match path.package.as_str() {
            "_repository" => None,
            name => Some(name.parse().map_err(|_| invalid("package"))?),
        };
        Ok(Self {
            target: Prpa::new(path.project, path.repository, path.arch),
            package,
            file: file_name(path.file)?,
        })
    }
}
