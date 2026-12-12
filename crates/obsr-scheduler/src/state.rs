//! Architecture-local scheduling inputs and dependency indexes.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use obsr_db::build::Target;
use obsr_db::build::prpa_state::{PgPrpaState, PrpaStateRepository, PrpaStateUpdate};
use obsr_db::build::scheduling::{SchedulingTarget, list_scheduling_targets};
use obsr_db::source::meta::RepositoryPathKind;
use obsr_model::types::{Arch, PackageName, ProjectName, RepoName};
use sqlx::PgConnection;

type RepositoryIds = BTreeSet<i64>;
type LinkTarget = (ProjectName, PackageName);

#[derive(Debug, PartialEq, Eq)]
struct LinkTargets {
    packages: Vec<LinkTarget>,
    projects: Vec<ProjectName>,
}

#[derive(Debug, Default)]
struct ProjectLinks {
    inherited: RepositoryIds,
    packages: BTreeMap<PackageName, RepositoryIds>,
}

#[derive(Debug, Default)]
pub(crate) struct ArchState {
    pub(crate) targets: BTreeMap<i64, SchedulingTarget>,
    pub(crate) states: BTreeMap<i64, PrpaStateUpdate>,
    projects: BTreeMap<ProjectName, BTreeMap<RepoName, i64>>,
    reverse_path: BTreeMap<i64, RepositoryIds>,
    reverse_project_path: BTreeMap<ProjectName, RepositoryIds>,
    reverse_links: BTreeMap<ProjectName, ProjectLinks>,
    links_by_repository: BTreeMap<i64, LinkTargets>,
}

pub(crate) async fn load_targets(
    conn: &mut PgConnection,
    arch: &Arch,
) -> Result<BTreeMap<i64, SchedulingTarget>> {
    Ok(list_scheduling_targets(conn, arch)
        .await?
        .into_iter()
        .map(|target| (target.target.repository_id, target))
        .collect())
}

impl ArchState {
    pub(crate) async fn reload(&mut self, conn: &mut PgConnection, arch: &Arch) -> Result<()> {
        let targets = load_targets(conn, arch).await?;

        for (&id, target) in &targets {
            if !self.targets.contains_key(&id)
                && let Some(persisted) = PgPrpaState.load(conn, &target.target).await?
            {
                self.states.insert(id, persisted.content);
            }
        }
        for &id in self.targets.keys() {
            if !targets.contains_key(&id) {
                self.states.remove(&id);
            }
        }
        self.links_by_repository
            .retain(|id, _| targets.contains_key(id));

        self.projects.clear();
        self.reverse_path.clear();
        self.reverse_project_path.clear();
        self.reverse_links.clear();
        for (&id, target) in &targets {
            self.projects
                .entry(target.project.clone())
                .or_default()
                .insert(target.repository.clone(), id);
            for path in target
                .paths
                .iter()
                .filter(|path| path.kind == RepositoryPathKind::Path)
            {
                self.reverse_path
                    .entry(path.repository_id)
                    .or_default()
                    .insert(id);
                self.reverse_project_path
                    .entry(path.target.project().clone())
                    .or_default()
                    .insert(id);
            }
        }
        for (&id, links) in &self.links_by_repository {
            insert_links(&mut self.reverse_links, id, links);
        }
        self.targets = targets;
        Ok(())
    }

    pub(crate) fn repositories(
        &self,
        project: &ProjectName,
        repository: Option<&RepoName>,
    ) -> impl Iterator<Item = i64> + '_ {
        let repos = self.projects.get(project);
        let (specific, project_wide) = match repository {
            Some(repository) => (repos.and_then(|repos| repos.get(repository)), None),
            None => (None, repos),
        };
        specific
            .into_iter()
            .chain(project_wide.into_iter().flat_map(BTreeMap::values))
            .copied()
    }

    pub(crate) fn project_affected(&self, project: &ProjectName) -> RepositoryIds {
        let mut roots: RepositoryIds = self.repositories(project, None).collect();
        if let Some(direct) = self.reverse_project_path.get(project) {
            roots.extend(direct);
        }
        if let Some(links) = self.reverse_links.get(project) {
            roots.extend(&links.inherited);
            roots.extend(links.packages.values().flatten());
        }
        self.extend_dependents(&mut roots);
        roots
    }

    pub(crate) fn path_dependents(&self, id: i64) -> RepositoryIds {
        let mut affected = RepositoryIds::from([id]);
        self.extend_dependents(&mut affected);
        affected.remove(&id);
        affected
    }

    fn extend_dependents(&self, affected: &mut RepositoryIds) {
        let mut pending: Vec<_> = affected.iter().copied().collect();
        while let Some(id) = pending.pop() {
            for &dependent in self.reverse_path.get(&id).into_iter().flatten() {
                if affected.insert(dependent) {
                    pending.push(dependent);
                }
            }
        }
    }

    pub(crate) fn dependency_order(&self) -> Vec<i64> {
        dependency_order(self.targets.keys().copied(), |id| {
            self.targets[&id]
                .paths
                .iter()
                .filter(|path| {
                    path.kind == RepositoryPathKind::Path
                        && self.targets.contains_key(&path.repository_id)
                })
                .map(|path| path.repository_id)
                .rev()
        })
    }

    pub(crate) fn link_dependents<'lookup>(
        &'lookup self,
        project: &ProjectName,
        package: &'lookup PackageName,
    ) -> impl Iterator<Item = i64> + 'lookup {
        self.reverse_links
            .get(project)
            .into_iter()
            .flat_map(move |links| {
                let explicit = links.packages.get(package).into_iter().flatten();
                links
                    .inherited
                    .iter()
                    .chain(explicit.filter(move |id| !links.inherited.contains(*id)))
            })
            .copied()
    }

    pub(crate) fn replace_links(
        &mut self,
        id: i64,
        mut packages: Vec<LinkTarget>,
        mut projects: Vec<ProjectName>,
    ) {
        packages.sort_unstable();
        packages.dedup();
        projects.sort_unstable();
        projects.dedup();
        let links = LinkTargets { packages, projects };
        if self.links_by_repository.get(&id) == Some(&links) {
            return;
        }
        if let Some(previous) = self.links_by_repository.remove(&id) {
            for (project, package) in previous.packages {
                remove_link(&mut self.reverse_links, id, &project, Some(&package));
            }
            for project in previous.projects {
                remove_link(&mut self.reverse_links, id, &project, None);
            }
        }
        if !links.packages.is_empty() || !links.projects.is_empty() {
            insert_links(&mut self.reverse_links, id, &links);
            self.links_by_repository.insert(id, links);
        }
    }

    pub(crate) fn durable_targets(&self, ids: &RepositoryIds) -> Vec<Target> {
        ids.iter()
            .filter_map(|id| self.targets.get(id).map(|target| target.target.clone()))
            .collect()
    }
}

fn insert_links(reverse: &mut BTreeMap<ProjectName, ProjectLinks>, id: i64, targets: &LinkTargets) {
    for project in &targets.projects {
        reverse
            .entry(project.clone())
            .or_default()
            .inherited
            .insert(id);
    }
    for (project, package) in &targets.packages {
        reverse
            .entry(project.clone())
            .or_default()
            .packages
            .entry(package.clone())
            .or_default()
            .insert(id);
    }
}

fn remove_link(
    reverse: &mut BTreeMap<ProjectName, ProjectLinks>,
    id: i64,
    project: &ProjectName,
    package: Option<&PackageName>,
) {
    let Some(links) = reverse.get_mut(project) else {
        return;
    };
    if let Some(package) = package {
        if let Some(ids) = links.packages.get_mut(package) {
            ids.remove(&id);
            if ids.is_empty() {
                links.packages.remove(package);
            }
        }
    } else {
        links.inherited.remove(&id);
    }
    if links.inherited.is_empty() && links.packages.is_empty() {
        reverse.remove(project);
    }
}

fn dependency_order<I>(
    roots: impl Iterator<Item = i64>,
    mut reverse_deps: impl FnMut(i64) -> I,
) -> Vec<i64>
where
    I: Iterator<Item = i64>,
{
    let mut seen = RepositoryIds::new();
    let mut ordered = Vec::with_capacity(roots.size_hint().0);
    let mut stack = Vec::new();
    for root in roots {
        stack.push((root, false));
        while let Some((id, emit)) = stack.pop() {
            if emit {
                ordered.push(id);
            } else if seen.insert(id) {
                // Mark on entry so back-edges cannot expand a cycle indefinitely.
                stack.push((id, true));
                stack.extend(reverse_deps(id).map(|dependency| (dependency, false)));
            }
        }
    }
    ordered
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use obsr_model::types::{PackageName, ProjectName};

    use super::{ArchState, dependency_order};

    #[test]
    fn sweep_visits_shared_dependencies_before_dependents_and_breaks_cycles() {
        let paths = BTreeMap::from([(1, vec![3, 2]), (2, vec![4]), (3, vec![4]), (4, vec![2])]);
        let order = dependency_order(paths.keys().copied(), |id| paths[&id].iter().copied().rev());
        assert_eq!(order, [2, 4, 3, 1]);
    }

    #[test]
    fn a_rechecked_repository_no_longer_listens_to_removed_links() {
        let mut state = ArchState::default();
        let project: ProjectName = "Project".parse().expect("valid project name");
        let original: PackageName = "original".parse().expect("valid original package name");
        let replacement: PackageName = "replacement"
            .parse()
            .expect("valid replacement package name");
        state.replace_links(1, vec![(project.clone(), original.clone())], Vec::new());
        state.replace_links(2, vec![(project.clone(), original.clone())], Vec::new());
        state.replace_links(1, vec![(project.clone(), replacement.clone())], Vec::new());

        assert_eq!(
            state
                .link_dependents(&project, &original)
                .collect::<Vec<_>>(),
            [2]
        );
        assert_eq!(
            state
                .link_dependents(&project, &replacement)
                .collect::<Vec<_>>(),
            [1]
        );
        state.replace_links(2, Vec::new(), Vec::new());
        assert_eq!(state.link_dependents(&project, &original).next(), None);
    }

    #[test]
    fn a_new_inherited_package_notifies_project_links_without_a_prior_package_entry() {
        let mut state = ArchState::default();
        let project: ProjectName = "Project".parse().expect("valid project");
        let existing: PackageName = "existing".parse().expect("valid package");
        let added: PackageName = "added".parse().expect("valid package");
        state.replace_links(
            1,
            vec![(project.clone(), existing.clone())],
            vec![project.clone()],
        );
        assert_eq!(
            state.link_dependents(&project, &added).collect::<Vec<_>>(),
            [1]
        );
        assert_eq!(
            state
                .link_dependents(&project, &existing)
                .collect::<Vec<_>>(),
            [1]
        );
        state.replace_links(1, vec![(project.clone(), existing.clone())], Vec::new());
        assert_eq!(state.link_dependents(&project, &added).next(), None);
        assert_eq!(state.link_dependents(&project, &existing).next(), Some(1));
    }
}
