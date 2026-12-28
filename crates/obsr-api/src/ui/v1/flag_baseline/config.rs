use std::collections::{BTreeMap, BTreeSet};

use obsr_backend::source::{SourceErrorKind, SourceServiceError};
use obsr_buildrecipe::prjconf::{
    RepositoryFormat, SearchPath, effective_format, merged_config, read_obsr_config,
};
use obsr_db::source::{
    meta::{RepositoryPathKind, RepositorySpec},
    prjconf::ProjectConfigRevision,
    projects::ProjectMetaSpec,
};
use obsr_model::types::{Arch, KNOWN_ARCHS, ProjectName, Prp, RepoName};
use serde::{Serialize, Serializer};

use crate::{
    app::AppState,
    authz::{Denial, Subject},
    error::ApiError,
};

#[derive(Clone, Copy)]
pub(super) enum ConfigDebuginfo {
    Unavailable,
    Unset,
    Set(bool),
}

/// Request-local view of the configuration inputs for one visible project.
pub(super) struct Configs<'a> {
    state: &'a AppState,
    subject: &'a Subject,
    project: &'a ProjectName,
    meta: &'a ProjectMetaSpec,
    dependencies: BTreeMap<ProjectName, Option<Vec<RepositorySpec>>>,
    repositories: BTreeMap<RepoName, Option<RepositoryInputs<'a>>>,
    configs: ProjectConfigs,
}

impl<'a> Configs<'a> {
    pub(super) fn new(
        state: &'a AppState,
        subject: &'a Subject,
        project: &'a ProjectName,
        meta: &'a ProjectMetaSpec,
    ) -> Self {
        Self {
            state,
            subject,
            project,
            meta,
            dependencies: BTreeMap::new(),
            repositories: BTreeMap::new(),
            configs: ProjectConfigs::default(),
        }
    }

    pub(super) async fn resolve(
        &mut self,
        repo: &RepoName,
        arch: &Arch,
    ) -> Result<ConfigDebuginfo, ApiError> {
        if !self.repositories.contains_key(repo) {
            let inputs = self.repository_inputs(repo).await?;
            self.repositories.insert(repo.clone(), inputs);
        }
        let Some(Some(inputs)) = self.repositories.get_mut(repo) else {
            return Ok(ConfigDebuginfo::Unavailable);
        };
        if !inputs.eligible_arches.contains(arch) {
            return Ok(ConfigDebuginfo::Unavailable);
        }
        if inputs.results.is_none() {
            let results = self
                .configs
                .merge(self.state, self.project, &inputs.path)
                .await?
                .and_then(|text| parse_architectures(&text, inputs.architectures))
                .unwrap_or_default();
            inputs.results = Some(results);
        }
        Ok(inputs
            .results
            .as_ref()
            .and_then(|results| results.get(arch).copied())
            .unwrap_or(ConfigDebuginfo::Unavailable))
    }

    pub(super) fn revisions(&self) -> impl Serialize + '_ {
        Revisions(&self.configs.0)
    }

    async fn repository_inputs(
        &mut self,
        name: &RepoName,
    ) -> Result<Option<RepositoryInputs<'a>>, ApiError> {
        let meta = self.meta;
        let Some(root) = find_repository(&meta.children.repositories, name) else {
            return Ok(None);
        };
        if root
            .paths
            .iter()
            .any(|entry| entry.kind == RepositoryPathKind::HostSystem)
        {
            return Ok(None);
        }

        let mut search = SearchPath::new(Prp::new(self.project.clone(), name.clone()));
        while let Some(tail) = search.next_tail() {
            let Some(repo) = self.repository(&tail).await? else {
                return Ok(None);
            };
            search.expand(
                repo.paths
                    .iter()
                    .filter(|entry| entry.kind == RepositoryPathKind::Path)
                    .map(|entry| entry.target.clone()),
            );
        }
        let path = search.into_path();

        // Even siblings whose paths weren't followed must be scheduling
        // targets on this architecture or the scheduler can't use the path.
        let mut eligible_arches: BTreeSet<_> = root.architectures.iter().collect();
        for key in path.iter().skip(1) {
            let Some(repo) = self.repository(key).await? else {
                return Ok(None);
            };
            eligible_arches.retain(|arch| repo.architectures.contains(arch));
            if eligible_arches.is_empty() {
                return Ok(None);
            }
        }
        Ok(Some(RepositoryInputs {
            path,
            architectures: &root.architectures,
            eligible_arches,
            results: None,
        }))
    }

    async fn repository(&mut self, key: &Prp) -> Result<Option<&RepositorySpec>, ApiError> {
        let project = key.project();
        let repos = if project == self.project {
            Some(self.meta.children.repositories.as_slice())
        } else {
            if !self.dependencies.contains_key(project) {
                let repos = self.dependency_repositories(project).await?;
                self.dependencies.insert(project.clone(), repos);
            }
            self.dependencies.get(project).and_then(Option::as_deref)
        };
        Ok(repos.and_then(|repos| find_repository(repos, key.repository())))
    }

    async fn dependency_repositories(
        &self,
        project: &ProjectName,
    ) -> Result<Option<Vec<RepositorySpec>>, ApiError> {
        match self.state.authz.project(self.subject, project).await {
            Ok(_) => {}
            Err(Denial::UnknownProject(_)) => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        match self.state.sources.project_meta(project).await {
            Ok(meta) => Ok(Some(meta.children.repositories)),
            Err(error) if inaccessible(&error) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
}

struct RepositoryInputs<'a> {
    path: Vec<Prp>,
    architectures: &'a [Arch],
    eligible_arches: BTreeSet<&'a Arch>,
    results: Option<BTreeMap<&'a Arch, ConfigDebuginfo>>,
}

fn find_repository<'a>(repos: &'a [RepositorySpec], name: &RepoName) -> Option<&'a RepositorySpec> {
    repos.iter().find(|repo| &repo.name == name)
}

#[derive(Default)]
struct ProjectConfigs(BTreeMap<ProjectName, ConfigInput>);

enum ConfigInput {
    Unavailable,
    Absent,
    Revision {
        revision: ProjectConfigRevision,
        participated: bool,
    },
}

impl ProjectConfigs {
    async fn merge(
        &mut self,
        state: &AppState,
        project: &ProjectName,
        path: &[Prp],
    ) -> Result<Option<String>, ApiError> {
        // The path has been authorized and validated before any config read.
        for key in path {
            let project = key.project();
            if !self.0.contains_key(project) {
                let input = match state.sources.project_config(project, None).await {
                    Ok(Some(revision)) => ConfigInput::Revision {
                        revision,
                        participated: false,
                    },
                    Ok(None) => ConfigInput::Absent,
                    Err(error) if inaccessible(&error) => ConfigInput::Unavailable,
                    Err(error) => return Err(error.into()),
                };
                self.0.insert(project.clone(), input);
            }
            if matches!(self.0.get(project), Some(ConfigInput::Unavailable)) {
                return Ok(None);
            }
        }
        for key in path {
            if let Some(ConfigInput::Revision { participated, .. }) = self.0.get_mut(key.project())
            {
                *participated = true;
            }
        }
        let layers = path.iter().rev().filter_map(|key| {
            let ConfigInput::Revision { revision, .. } = self.0.get(key.project())? else {
                return None;
            };
            // A deletion is a revision input but is not a scheduler config layer.
            (!revision.content.is_empty()).then_some((
                key.project().as_str(),
                key.repository().as_str(),
                revision.content.as_str(),
            ))
        });
        Ok(merged_config(project.as_str(), layers))
    }
}

struct Revisions<'a>(&'a BTreeMap<ProjectName, ConfigInput>);

impl Serialize for Revisions<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(self.0.iter().filter_map(|(project, input)| match input {
            ConfigInput::Revision {
                revision,
                participated: true,
            } => Some((project, (revision.project_id, revision.rev, &revision.md5))),
            _ => None,
        }))
    }
}

fn inaccessible(error: &SourceServiceError) -> bool {
    matches!(
        error.kind,
        SourceErrorKind::NotFound | SourceErrorKind::Forbidden
    )
}

fn parse_architectures<'a>(
    text: &str,
    architectures: &'a [Arch],
) -> Option<BTreeMap<&'a Arch, ConfigDebuginfo>> {
    let mut results = BTreeMap::new();
    let mut expected_format = None;
    // The scheduler validates the selected config for every declared arch,
    // even ones that would select an unavailable path themselves.
    for arch in architectures {
        let (flag, format) = parse_arch(text, arch)?;
        if expected_format.is_some_and(|expected| expected != format) {
            return None;
        }
        expected_format = Some(format);
        results.insert(arch, flag);
    }
    Some(results)
}

fn parse_arch(text: &str, arch: &Arch) -> Option<(ConfigDebuginfo, RepositoryFormat)> {
    let config = read_obsr_config(arch.as_str().as_bytes(), text.as_bytes());
    if config.parse_error.is_some()
        || config.hostarch.as_ref().is_some_and(|host| {
            !KNOWN_ARCHS
                .iter()
                .any(|arch| arch.as_bytes() == host.as_slice())
        })
        || config.recipe_type.as_slice() == b"UNDEFINED"
    {
        return None;
    }
    let format = effective_format(&config).ok()?;
    let flag = config
        .buildflag(b"debuginfo")
        .map_or(ConfigDebuginfo::Unset, |flag| {
            ConfigDebuginfo::Set(flag.is_truthy())
        });
    Some((flag, format))
}
