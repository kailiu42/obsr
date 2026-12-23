//! Operation tokens authorize a single action, never an API login.

mod admission;
mod credentials;
mod release;

use axum::http::StatusCode;
use obsr_db::{
    auth::trigger_tokens::{TriggerError, TriggerTarget, TriggerToken},
    source::{
        packages::{PackageError, PackageRepository, PgPackages},
        projects::{PgProjects, ProjectError, ProjectRepository},
    },
};
use obsr_model::types::{PackageName, ProjectName};
use serde::Deserialize;
use sqlx::{Connection, PgConnection};

use crate::error::ApiError;

pub(crate) use admission::invoke;
pub(crate) use credentials::{Keys, authenticate};

pub(crate) fn package_binding(token: &TriggerToken) -> Result<Option<i64>, ApiError> {
    match token.binding {
        Some(TriggerTarget::Package(id)) => Ok(Some(id)),
        Some(TriggerTarget::Project(_)) => Err(bad_request()),
        None => Ok(None),
    }
}

/// The repository exposes immutable names by ID through its lock operations.
/// Release the package's parent SHARE lock before looking up the project:
/// two concurrent lookups must not both try to upgrade that lock. These
/// names are only hints; admission checks the live target ID again.
pub(crate) async fn binding(
    conn: &mut PgConnection,
    package_id: i64,
) -> Result<Option<(ProjectName, PackageName)>, ApiError> {
    let mut tx = conn.begin().await.map_err(ApiError::internal)?;
    let package = PgPackages.lock(&mut tx, package_id).await;
    tx.rollback().await.map_err(ApiError::internal)?;
    let package = match package {
        Ok(package) => package,
        Err(PackageError::NotFound) => return Ok(None),
        Err(error) => return Err(ApiError::internal(error)),
    };
    let mut tx = conn.begin().await.map_err(ApiError::internal)?;
    let project = PgProjects.lock(&mut tx, package.project_id).await;
    tx.rollback().await.map_err(ApiError::internal)?;
    match project {
        Ok(project) => Ok(Some((project.name, package.name))),
        Err(ProjectError::NotFound) => Ok(None),
        Err(error) => Err(ApiError::internal(error)),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Selection {
    pub id: Option<i64>,
    pub project: Option<String>,
    pub package: Option<String>,
    #[serde(alias = "filter_source_repository")]
    pub repository: Option<String>,
    #[serde(alias = "architecture")]
    pub arch: Option<String>,
    pub targetproject: Option<String>,
    pub targetrepository: Option<String>,
    pub rev: Option<String>,
    pub setrelease: Option<String>,
}

impl Selection {
    pub(crate) fn has_selectors(&self) -> bool {
        self.project.is_some()
            || self.package.is_some()
            || self.repository.is_some()
            || self.arch.is_some()
            || self.has_release_selectors()
    }

    fn has_release_selectors(&self) -> bool {
        self.targetproject.is_some()
            || self.targetrepository.is_some()
            || self.rev.is_some()
            || self.setrelease.is_some()
    }
}

pub(crate) fn invalid() -> ApiError {
    ApiError::new(StatusCode::FORBIDDEN, "invalid_token", "Invalid token")
}

pub(crate) fn bad_request() -> ApiError {
    crate::source::invalid("token request")
}

pub(crate) fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "tokens_unavailable",
        "Operation tokens unavailable",
    )
}

pub(crate) fn storage(error: TriggerError) -> ApiError {
    match error {
        TriggerError::Invalid => invalid(),
        TriggerError::Disabled => ApiError::new(
            StatusCode::FORBIDDEN,
            "not_enabled_token",
            "Token is disabled",
        ),
        TriggerError::Target => ApiError::missing(),
        TriggerError::Duplicate => ApiError::new(
            StatusCode::CONFLICT,
            "duplicate_trigger",
            "Duplicate signed trigger",
        ),
        TriggerError::Conflict => {
            ApiError::new(StatusCode::CONFLICT, "token_conflict", "Token changed")
        }
        TriggerError::Storage => ApiError::internal(error),
    }
}
