//! Architecture-local scheduling inputs and dependency indexes.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result};
use obsr_db::build::Target;
use obsr_db::build::prpa_state::{
    PackStatusSnapshot, PgPrpaState, PrpaStateRepository, PrpaStateUpdate,
};
use obsr_db::build::scheduling::{SchedulingTarget, list_scheduling_targets};
use obsr_db::source::meta::RepositoryPathKind;
use obsr_model::types::{
    Arch, MultibuildName, PackageCode, PackageName, ProjectName, RepoName, RepoStateCode,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;

type RepositoryIds = BTreeSet<i64>;
type LinkTarget = (ProjectName, PackageName);

const SCC_OPERATOR_EVENTS: &str = "scc_operator_events";

// A durable local sequence preserves outbox order: its event IDs can
// interleave across transactions and need not increase in delivery order.
#[derive(Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct OperatorEvent {
    sequence: u64,
    id: i64,
}

pub(crate) fn scc_operator_event<'a>(
    checkpoint: &Value,
    members: impl IntoIterator<Item = &'a MultibuildName>,
) -> Option<i64> {
    let events = checkpoint.get(SCC_OPERATOR_EVENTS)?;
    let target = events.get("target").and_then(operator_position);
    let packages = events.get("packages");
    target
        .into_iter()
        .chain(
            members
                .into_iter()
                .filter_map(|member| packages?.get(member.as_str()).and_then(operator_position)),
        )
        .max()
        .map(|event| event.id)
}

fn operator_position(value: &Value) -> Option<OperatorEvent> {
    OperatorEvent::deserialize(value).ok()
}

pub(crate) fn record_scc_operator_event(
    checkpoint: &mut Option<Value>,
    package: Option<&MultibuildName>,
    event_id: i64,
) -> Result<bool> {
    let events = checkpoint
        .get_or_insert_with(|| json!({}))
        .as_object_mut()
        .context("invalid scheduler lastcheck")?
        .entry(SCC_OPERATOR_EVENTS)
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .context("invalid SCC operator checkpoint")?;
    let sequence = events.get("sequence").and_then(Value::as_u64).unwrap_or(0) + 1;
    let event = OperatorEvent {
        sequence,
        id: event_id,
    };
    if let Some(package) = package {
        let packages = events
            .entry("packages")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .context("invalid SCC package operator checkpoint")?;
        if packages
            .get(package.as_str())
            .and_then(operator_position)
            .is_some_and(|previous| previous.id == event_id)
        {
            return Ok(false);
        }
        packages.insert(package.to_string(), json!(event));
    } else {
        events.insert("target".into(), json!(event));
        events.remove("packages");
    }
    events.insert("sequence".into(), json!(sequence));
    Ok(true)
}

pub(crate) fn empty_dirty_state() -> PrpaStateUpdate {
    PrpaStateUpdate {
        state: RepoStateCode::Building,
        details: None,
        dirty: true,
        packstatus: PackStatusSnapshot {
            format: 1,
            packages: BTreeMap::new(),
        },
        lastcheck: None,
    }
}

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
    states: BTreeMap<i64, PrpaStateUpdate>,
    unfinished: BTreeMap<i64, u64>,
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
                self.set_state(id, persisted.content);
            }
        }
        self.states.retain(|id, _| targets.contains_key(id));
        self.unfinished.retain(|id, _| targets.contains_key(id));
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

    pub(crate) fn state(&self, id: i64) -> Option<&PrpaStateUpdate> {
        self.states.get(&id)
    }

    pub(crate) fn states(&self) -> &BTreeMap<i64, PrpaStateUpdate> {
        &self.states
    }

    pub(crate) fn set_state(&mut self, id: i64, state: PrpaStateUpdate) {
        self.unfinished.insert(id, unfinished(&state));
        self.states.insert(id, state);
    }

    pub(crate) fn update_state<T>(
        &mut self,
        id: i64,
        update: impl FnOnce(&mut PrpaStateUpdate) -> T,
    ) -> Option<T> {
        let state = self.states.get_mut(&id)?;
        let result = update(state);
        self.unfinished.insert(id, unfinished(state));
        Some(result)
    }

    pub(crate) fn notready(&self) -> u64 {
        self.unfinished.values().sum()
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

    pub(crate) fn aggregate_affected<'a>(
        &'a self,
        project: &'a ProjectName,
    ) -> impl Iterator<Item = i64> + 'a {
        self.states.iter().filter_map(move |(&id, state)| {
            let projects = state
                .lastcheck
                .as_ref()?
                .get("aggregate_projects")?
                .as_array()?;
            projects
                .iter()
                .any(|value| value.as_str() == Some(project.as_str()))
                .then_some(id)
        })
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

fn unfinished(state: &PrpaStateUpdate) -> u64 {
    state
        .packstatus
        .packages
        .values()
        .filter(|status| matches!(status.code, PackageCode::Scheduled | PackageCode::Blocked))
        .count() as u64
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

    use anyhow::Result;
    use obsr_db::build::Target;
    use obsr_db::build::prpa_state::{
        PackStatusSnapshot, PackageStatus, PgPrpaState, PrpaStateRepository, PrpaStateUpdate,
    };
    use obsr_db::testing::TestDb;
    use obsr_model::types::{MultibuildName, PackageCode, PackageName, ProjectName, RepoStateCode};

    use super::{ArchState, dependency_order};
    use crate::runtime::fixtures::Fixture;

    #[tokio::test]
    async fn unfinished_counts_follow_restored_replaced_updated_and_deleted_states() -> Result<()> {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let mut tx = test.db().pool().begin().await?;
        let other = Target {
            repository_id: sqlx::query_scalar(
                "WITH repo AS (
                     INSERT INTO repositories (project_id, name)
                     SELECT project_id, 'other' FROM repositories WHERE id = $1 RETURNING id
                 )
                 INSERT INTO repository_architectures (repository_id, arch, position)
                 SELECT id, $2, 0 FROM repo RETURNING repository_id",
            )
            .bind(fixture.target.repository_id)
            .bind(fixture.target.arch.as_str())
            .fetch_one(&mut *tx)
            .await?,
            arch: fixture.target.arch.clone(),
        };
        let empty = PrpaStateUpdate {
            state: RepoStateCode::Building,
            details: None,
            dirty: false,
            packstatus: PackStatusSnapshot {
                format: 1,
                packages: BTreeMap::new(),
            },
            lastcheck: None,
        };
        let mut snapshot = empty.clone();
        for (package, code) in [
            ("pending", PackageCode::Scheduled),
            ("blocked", PackageCode::Blocked),
            ("failed", PackageCode::Failed),
        ] {
            snapshot.packstatus.packages.insert(
                package.parse()?,
                PackageStatus {
                    code,
                    details: None,
                },
            );
        }
        PgPrpaState
            .store_if_changed(&mut tx, &fixture.epoch, &other, &snapshot)
            .await?;
        tx.commit().await?;

        let assert_notready = |state: &ArchState, expected| {
            let recomputed = state
                .states()
                .values()
                .flat_map(|snapshot| snapshot.packstatus.packages.values())
                .filter(|status| {
                    matches!(status.code, PackageCode::Scheduled | PackageCode::Blocked)
                })
                .count() as u64;
            assert_eq!(state.notready(), recomputed);
            assert_eq!(state.notready(), expected);
        };

        let mut state = ArchState::default();
        let mut conn = test.db().pool().acquire().await?;
        state.reload(&mut conn, &other.arch).await?;
        assert_notready(&state, 2);

        let id = fixture.target.repository_id;
        state.set_state(id, snapshot.clone());
        assert_notready(&state, 4);
        state.set_state(id, empty);
        assert_notready(&state, 2);
        state.set_state(id, snapshot);
        assert_notready(&state, 4);

        let pending: MultibuildName = "pending".parse()?;
        state.update_state(id, |snapshot| {
            snapshot.packstatus.packages.remove(&pending);
        });
        assert_notready(&state, 3);

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(other.repository_id)
            .execute(&mut *conn)
            .await?;
        state.reload(&mut conn, &other.arch).await?;
        assert_notready(&state, 1);

        drop(conn);
        drop(fixture);
        test.close().await;
        Ok(())
    }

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
