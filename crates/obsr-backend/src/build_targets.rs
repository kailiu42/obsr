use obsr_db::build::{Target, resolve_target};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_model::types::{Arch, ProjectName, Prpa, RepoName};
use sqlx::PgConnection;

use crate::BackendError;

/// Expands the selected scope using the project's configured repositories and architectures.
pub(crate) async fn targets(
    conn: &mut PgConnection,
    project: &ProjectName,
    repository: Option<&RepoName>,
    arch: Option<&Arch>,
) -> Result<Vec<(Prpa, Target)>, BackendError> {
    if let (Some(repository), Some(arch)) = (repository, arch) {
        let prpa = Prpa::new(project.clone(), repository.clone(), arch.clone());
        let target = resolve_target(conn, &prpa)
            .await?
            .ok_or_else(BackendError::not_found)?;
        return Ok(vec![(prpa, target)]);
    }

    let project_row = PgProjects
        .get_by_name(conn, project)
        .await?
        .ok_or_else(BackendError::not_found)?;
    let metadata = PgProjects.load_meta(conn, project_row.id).await?;
    let mut targets = Vec::new();
    for repo in metadata.children.repositories {
        if repository.is_some_and(|repository| repository != &repo.name) {
            continue;
        }
        for repo_arch in repo.architectures {
            if arch.is_some_and(|arch| arch != &repo_arch) {
                continue;
            }
            let prpa = Prpa::new(project.clone(), repo.name.clone(), repo_arch);
            let target = resolve_target(conn, &prpa)
                .await?
                .ok_or_else(BackendError::not_found)?;
            targets.push((prpa, target));
        }
    }
    if targets.is_empty() && (repository.is_some() || arch.is_some()) {
        return Err(BackendError::not_found());
    }
    Ok(targets)
}
