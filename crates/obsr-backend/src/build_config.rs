//! Read-only access to the composed OBS build configuration.

use std::future::Future;

use obsr_db::build::BuildError;
use obsr_model::types::{ProjectName, Prp, RepoName};
use obsr_source::buildconfig;

use crate::{Backend, BackendError};

/// Reads build configurations after the caller has authorized the target project.
pub trait BuildConfigs: Send + Sync {
    /// Returns the build configuration for a project and repository.
    ///
    /// An explicit path overrides repository path expansion. Its entries are
    /// ordered nearest first. A missing repository still uses its project config.
    ///
    /// # Errors
    ///
    /// Returns not found if the requested project or a project needed for path
    /// expansion is missing, or an internal error if the configuration cannot be read.
    fn build_config(
        &self,
        project: &ProjectName,
        repository: &RepoName,
        path: Option<&[Prp]>,
    ) -> impl Future<Output = Result<String, BackendError>> + Send;
}

impl BuildConfigs for Backend {
    async fn build_config(
        &self,
        project: &ProjectName,
        repository: &RepoName,
        path: Option<&[Prp]>,
    ) -> Result<String, BackendError> {
        let mut tx = self
            .db
            .pool()
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await
            .map_err(BuildError::from)?;
        let config = buildconfig::build_config(&mut tx, project, repository, path).await?;
        tx.commit().await.map_err(BuildError::from)?;
        config.ok_or_else(BackendError::not_found)
    }
}
