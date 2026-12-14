//! Resolves project configuration layers and renders the OBS build configuration.

use std::collections::{HashMap, hash_map::Entry};

use obsr_buildrecipe::prjconf::{
    BuildConfigContext, ConfigLayer, SearchPath, concat_configs_for_arches,
};
use obsr_db::config::{ConfigError, ConfigurationRepository, PgConfiguration};
use obsr_db::sign::{PgSigningKeys, SigningKeyError, SigningKeyRepository};
use obsr_db::source::meta::{RepositoryPathKind, RepositorySpec};
use obsr_db::source::prjconf::{PgProjectConfigs, ProjectConfigError, ProjectConfigRepository};
use obsr_db::source::projects::{PgProjects, Project, ProjectError, ProjectRepository};
use obsr_model::types::{ProjectName, Prp, RepoName};
use sqlx::{PgConnection, PgTransaction};

/// Failure to assemble a build configuration.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BuildConfigError {
    /// The project at the tail of the implicit path no longer exists.
    #[error("project '{0}' does not exist")]
    MissingProject(ProjectName),
    /// Project identity or metadata could not be read.
    #[error("project lookup failed")]
    Project(#[from] ProjectError),
    /// A project's configuration revision could not be read.
    #[error("project configuration lookup failed")]
    ProjectConfig(#[from] ProjectConfigError),
    /// The signing-key owner could not be resolved.
    #[error("signing key lookup failed")]
    SigningKey(#[from] SigningKeyError),
    /// The instance name could not be read.
    #[error("instance configuration lookup failed")]
    Instance(#[from] ConfigError),
}

/// Renders the build configuration in a caller-owned repeatable-read, read-only transaction.
///
/// An explicit path is used verbatim, nearest layer first. Without one, only
/// the last dependency path entry of each repository is expanded. An unknown
/// repository has no further dependencies but still uses its project config.
/// Returns `None` if the requested project is not live.
///
/// # Errors
///
/// Returns an error on a failed metadata lookup, or if expansion reaches a
/// dependency whose project is not live.
pub async fn build_config(
    tx: &mut PgTransaction<'_>,
    project: &ProjectName,
    repository: &RepoName,
    path: Option<&[Prp]>,
) -> Result<Option<String>, BuildConfigError> {
    let Some(project_row) = PgProjects.get_by_name(tx, project).await? else {
        return Ok(None);
    };

    let repositories = PgProjects
        .load_meta(tx, project_row.id)
        .await?
        .children
        .repositories;
    let implicit_path;
    let path = if let Some(path) = path {
        path
    } else {
        implicit_path = expand_path(tx, &project_row, repository, &repositories).await?;
        &implicit_path
    };
    let mut configs = HashMap::new();
    for prp in path {
        let name = prp.project();
        if let Entry::Vacant(entry) = configs.entry(name) {
            let id = project_id(tx, &project_row, name).await?;
            let config = match id {
                Some(id) => PgProjectConfigs.get(tx, id, None).await?,
                None => None,
            };
            // Keep the path entry even when there is no configuration: its
            // identity still matters to the renderer's distribution macros.
            entry.insert(config.map_or_else(String::new, |revision| revision.content));
        }
    }
    let layers: Vec<_> = path
        .iter()
        .map(|prp| ConfigLayer {
            project: prp.project().as_str(),
            repository: prp.repository().as_str(),
            config: &configs[prp.project()],
        })
        .collect();
    let instance = PgConfiguration.get(tx).await?;
    let vendor = vendor_project(tx, &project_row).await?;
    let context = BuildConfigContext {
        project: project.as_str(),
        repository: repository.as_str(),
        instance_name: &instance.name,
        vendor_project: vendor.as_ref().unwrap_or(project).as_str(),
        download_url: None,
    };
    let arches = repositories
        .iter()
        .find(|repo| &repo.name == repository)
        .into_iter()
        .flat_map(|repo| &repo.architectures)
        .map(|arch| arch.as_str().as_bytes());
    Ok(Some(concat_configs_for_arches(&context, &layers, arches)))
}

async fn expand_path(
    conn: &mut PgConnection,
    project: &Project,
    repository: &RepoName,
    repositories: &[RepositorySpec],
) -> Result<Vec<Prp>, BuildConfigError> {
    let mut search = SearchPath::new(Prp::new(project.name.clone(), repository.clone()));
    while let Some(prp) = search.next_tail() {
        let name = prp.project();
        let other;
        let repos = if name == &project.name {
            repositories
        } else {
            let id = project_id(conn, project, name)
                .await?
                .ok_or_else(|| BuildConfigError::MissingProject(name.clone()))?;
            other = PgProjects.load_meta(conn, id).await?.children.repositories;
            &other
        };
        if let Some(repo) = repos.iter().find(|repo| &repo.name == prp.repository()) {
            search.expand(
                repo.paths
                    .iter()
                    .filter(|path| path.kind == RepositoryPathKind::Path)
                    .map(|path| path.target.clone()),
            );
        }
    }
    Ok(search.into_path())
}

async fn project_id(
    conn: &mut PgConnection,
    project: &Project,
    name: &ProjectName,
) -> Result<Option<i64>, ProjectError> {
    if name == &project.name {
        Ok(Some(project.id))
    } else {
        Ok(PgProjects.get_by_name(conn, name).await?.map(|row| row.id))
    }
}

async fn vendor_project(
    conn: &mut PgConnection,
    project: &Project,
) -> Result<Option<ProjectName>, BuildConfigError> {
    let key = PgSigningKeys.resolve(conn, &project.name).await?;
    let Some(owner_id) = key
        .and_then(|key| key.project_id)
        .filter(|&id| id != project.id)
    else {
        return Ok(None);
    };
    for parent in project.name.parents() {
        let parent = parent.parse().map_err(ProjectError::from)?;
        if PgProjects
            .get_by_name(conn, &parent)
            .await?
            .is_some_and(|row| row.id == owner_id)
        {
            return Ok(Some(parent));
        }
    }
    Ok(None)
}
