//! Read-only branch selection and normalized destination metadata.

use std::collections::{HashMap, HashSet};
use std::fmt::{self, Write as _};

use axum::http::StatusCode;
use obsr_db::source::attributes::{PgAttributes, Scope};
use obsr_db::source::meta::{
    FlagSpec, PersonSpec, RepositoryPathKind, RepositoryPathSpec, RepositorySpec,
};
use obsr_db::source::packages::{
    Package, PackageFields, PackageMetaSpec, PackageRepository, PgPackages,
};
use obsr_db::source::projects::{
    PgProjects, Project, ProjectFields, ProjectMetaSpec, ProjectRepository,
};
use obsr_model::types::{
    FlagKind, FlagState, LocalRole, Login, PackageName, ProjectKind, ProjectName, Prp, Sha256,
};
use obsr_model::xml::attribute::Attribute;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::collaboration::{BranchOptions, ReadObservation, SourcePackage};
use sha2::{Digest, Sha256 as Hasher};
use sqlx::PgTransaction;

use super::routes::lower_hex;
use super::state::database_error;

const MAX_DEPTH: usize = 64;

/// A project name and the live metadata observed during branch selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedProject {
    /// The live or absent name that was looked up.
    pub name: ProjectName,
    /// Identity and shard placement, absent when the project does not exist.
    pub row: Option<Project>,
    /// Full normalized metadata, including ordered links and permissions.
    pub meta: Option<ProjectMetaSpec>,
    /// Explicit `OBS:UpdateProject` instance when consulted and present.
    pub update_project: Option<Attribute>,
}

/// A package name and the live metadata observed in that exact project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedPackage {
    /// The exact local name, even when absent or supplied by a project link.
    pub name: SourcePackage,
    /// The live incarnation, absent when no local package exists.
    pub row: Option<Package>,
    /// Full normalized package metadata and permissions.
    pub meta: Option<PackageMetaSpec>,
}

/// The branch identities, metadata changes, and inputs that must remain stable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchPlan {
    /// Logical package referenced by the branch's `_link`.
    pub source: SourcePackage,
    /// Actual package backing `source`, including through project links.
    pub real_source: Option<SourcePackage>,
    /// Development sources to overlay without changing the logical link target.
    pub copy_source: Option<SourcePackage>,
    /// Exact destination: a project-link package is not a local destination.
    pub target: SourcePackage,
    /// Whether the branch link allows the source package to be missing.
    pub missingok: bool,
    /// Fully normalized destination project metadata, or no project metadata change.
    pub project_meta: Option<ProjectMetaSpec>,
    /// Metadata for a newly created package, or no package metadata change.
    pub package_meta: Option<PackageMetaSpec>,
    /// Project observations in first-read order, including negative lookups.
    pub projects: Vec<ObservedProject>,
    /// Package observations in first-read order, including negative lookups.
    pub packages: Vec<ObservedPackage>,
}

impl BranchPlan {
    pub(super) fn creates_protected_project(&self) -> bool {
        self.projects
            .iter()
            .any(|project| project.name == self.target.project && project.row.is_none())
            && self.project_meta.as_ref().is_some_and(|meta| {
                meta.children
                    .flags
                    .iter()
                    .any(|flag| flag.kind == FlagKind::Access && flag.state == FlagState::Disable)
            })
    }

    /// Fingerprints the selection and metadata for agreement within one server build.
    #[must_use]
    pub fn digest(&self) -> Sha256 {
        struct Writer(Hasher);

        impl fmt::Write for Writer {
            fn write_str(&mut self, value: &str) -> fmt::Result {
                self.0.update(value.as_bytes());
                Ok(())
            }
        }

        let mut writer = Writer(Hasher::new());
        write!(writer, "branch-metadata-v1:{self:?}").expect("writing to a hash cannot fail");
        lower_hex(&writer.0.finalize())
            .try_into()
            .expect("SHA-256 hex is a valid fingerprint")
    }
}

/// Selects a branch and computes metadata without changing any rows.
///
/// Use a consistent read snapshot for preview. Apply must lock the observed
/// names and rows before reselecting in its write transaction and comparing
/// the result. Authorize the observed destination before rejecting existing
/// targets for `force` or `noaccess`.
///
/// # Errors
///
/// Fails for missing source metadata, invalid selectors, unsupported project
/// kinds, incompatible destination options, graph cycles, or storage errors.
pub async fn select(
    tx: &mut PgTransaction<'_>,
    options: &BranchOptions,
    login: &Login,
) -> Result<BranchPlan, ApiError> {
    let mut catalog = Catalog::new(tx);
    let mut plan = select_inner(&mut catalog, options, login).await?;
    plan.projects = catalog.projects;
    plan.packages = catalog.packages;
    Ok(plan)
}

/// Keeps the read path and any derived target when branch selection fails.
#[derive(Default)]
pub(super) struct Discovery {
    pub(super) source: Option<SourcePackage>,
    pub(super) target: Option<SourcePackage>,
}

pub(super) async fn select_observed(
    tx: &mut PgTransaction<'_>,
    options: &BranchOptions,
    login: &Login,
    read: &mut Vec<ReadObservation>,
    discovery: &mut Discovery,
) -> Result<BranchPlan, ApiError> {
    let mut catalog = Catalog::new(tx);
    let outcome = select_inner(&mut catalog, options, login).await;
    catalog.read_observations(read);
    *discovery = catalog.discovery;
    outcome.map(|mut plan| {
        plan.projects = catalog.projects;
        plan.packages = catalog.packages;
        plan
    })
}

async fn select_inner(
    catalog: &mut Catalog<'_, '_>,
    options: &BranchOptions,
    login: &Login,
) -> Result<BranchPlan, ApiError> {
    check_package_name(options.source.package.as_str())?;
    let requested = catalog.project(&options.source.project).await?;
    catalog.require_standard(requested)?;
    let selected = catalog.source(requested, options).await?;
    let package_meta = selected
        .metadata
        .and_then(|index| catalog.packages[index].meta.as_ref());

    let target = target_name(options, login, &selected, package_meta)?;
    catalog.discovery.source = Some(selected.real.map_or_else(
        || selected.logical.clone(),
        |index| catalog.packages[index].name.clone(),
    ));
    catalog.discovery.target = Some(target.clone());
    catalog.target_boundary = Some((catalog.projects.len(), catalog.packages.len()));
    let target_project = catalog.project(&target.project).await?;
    let target_exists = catalog.projects[target_project].row.is_some();
    if target_exists {
        catalog.require_standard(target_project)?;
    }
    let target_package = catalog
        .local_package(target_project, &target.package)
        .await?;
    let package_exists = catalog.packages[target_package].row.is_some();
    if target == selected.logical
        || selected
            .real
            .is_some_and(|index| target == catalog.packages[index].name)
    {
        return Err(bad_request(
            "invalid_branch_target",
            "cannot branch a package onto itself",
        ));
    }

    let source_project = match selected.real {
        Some(index) => catalog.project_ids[&catalog.packages[index].name.project],
        None => catalog.project_ids[&selected.logical.project],
    };
    let source_meta = catalog.require_standard(source_project)?;
    let existing = catalog.projects[target_project].meta.as_ref();
    let added = if !target_exists || options.add_repositories {
        let source = &catalog.projects[source_project];
        inherited_repositories(
            &source.name,
            &target.project,
            &source_meta.children.repositories,
            existing.map_or(&[], |meta| meta.children.repositories.as_slice()),
        )
    } else {
        Vec::new()
    };
    let project_meta = match existing {
        Some(_) if added.is_empty() => None,
        Some(existing) => {
            let mut meta = existing.clone();
            meta.children.repositories.extend(added);
            Some(meta)
        }
        None => {
            let url = catalog.projects[requested]
                .meta
                .as_ref()
                .and_then(|meta| meta.fields.url.clone());
            let mut meta = new_project_meta(options, login, url);
            meta.children.repositories = added;
            Some(meta)
        }
    };

    let copy_source = selected.copy.and_then(|index| {
        let package = &catalog.packages[index].name;
        (options.rev.is_none() && package.project != target.project).then(|| package.clone())
    });
    let package_meta = (!package_exists).then(|| {
        new_package_meta(
            selected
                .metadata
                .and_then(|index| catalog.packages[index].meta.as_ref()),
        )
    });
    Ok(BranchPlan {
        source: selected.logical,
        real_source: selected
            .real
            .map(|index| catalog.packages[index].name.clone()),
        copy_source,
        target,
        missingok: selected.missingok,
        project_meta,
        package_meta,
        projects: Vec::new(),
        packages: Vec::new(),
    })
}

struct SelectedSource {
    logical: SourcePackage,
    real: Option<usize>,
    metadata: Option<usize>,
    copy: Option<usize>,
    missingok: bool,
    use_release_name: bool,
}

struct Catalog<'tx, 'db> {
    tx: &'tx mut PgTransaction<'db>,
    projects: Vec<ObservedProject>,
    packages: Vec<ObservedPackage>,
    project_ids: HashMap<ProjectName, usize>,
    package_ids: Vec<HashMap<PackageName, usize>>,
    read_updates: HashSet<usize>,
    discovery: Discovery,
    target_boundary: Option<(usize, usize)>,
}

impl<'tx, 'db> Catalog<'tx, 'db> {
    fn new(tx: &'tx mut PgTransaction<'db>) -> Self {
        Self {
            tx,
            projects: Vec::new(),
            packages: Vec::new(),
            project_ids: HashMap::new(),
            package_ids: Vec::new(),
            read_updates: HashSet::new(),
            discovery: Discovery::default(),
            target_boundary: None,
        }
    }

    fn read_observations(&self, read: &mut Vec<ReadObservation>) {
        use super::collaboration::hash;

        // The target is authorized separately. Retain it here only if it was also
        // consulted as part of source selection.
        let (projects, packages) = self
            .target_boundary
            .unwrap_or((self.projects.len(), self.packages.len()));
        read.extend(
            self.projects[..projects]
                .iter()
                .map(|project| ReadObservation {
                    project: project.name.clone(),
                    package: None,
                    project_id: project.row.as_ref().map(|row| row.id),
                    package_id: None,
                    shard: project.row.as_ref().map(|row| row.src_shard_id),
                    selections: Vec::new(),
                    metadata: hash(format_args!("{project:?}")),
                }),
        );
        read.extend(self.packages[..packages].iter().map(|package| {
            let project = &self.projects[self.project_ids[&package.name.project]];
            ReadObservation {
                project: package.name.project.clone(),
                package: Some(package.name.package.clone()),
                project_id: project.row.as_ref().map(|row| row.id),
                package_id: package.row.as_ref().map(|row| row.id),
                shard: project.row.as_ref().map(|row| row.src_shard_id),
                selections: Vec::new(),
                metadata: hash(format_args!("{project:?}{package:?}")),
            }
        }));
    }

    async fn project(&mut self, name: &ProjectName) -> Result<usize, ApiError> {
        if let Some(&index) = self.project_ids.get(name) {
            return Ok(index);
        }
        let row = PgProjects
            .get_by_name(self.tx, name)
            .await
            .map_err(database_error)?;
        let index = self.projects.len();
        self.project_ids.insert(name.clone(), index);
        self.package_ids.push(HashMap::new());
        self.projects.push(ObservedProject {
            name: name.clone(),
            row,
            meta: None,
            update_project: None,
        });
        if let Some(id) = self.projects[index].row.as_ref().map(|row| row.id) {
            self.projects[index].meta = Some(
                PgProjects
                    .load_meta(self.tx, id)
                    .await
                    .map_err(database_error)?,
            );
        }
        Ok(index)
    }

    async fn local_package(
        &mut self,
        project: usize,
        name: &PackageName,
    ) -> Result<usize, ApiError> {
        if let Some(&index) = self.package_ids[project].get(name) {
            return Ok(index);
        }
        let row = match &self.projects[project].row {
            Some(project) => PgPackages
                .get_by_name(self.tx, project.id, name)
                .await
                .map_err(database_error)?,
            None => None,
        };
        let index = self.packages.len();
        self.package_ids[project].insert(name.clone(), index);
        self.packages.push(ObservedPackage {
            name: SourcePackage {
                project: self.projects[project].name.clone(),
                package: name.clone(),
            },
            row,
            meta: None,
        });
        if let Some(id) = self.packages[index].row.as_ref().map(|row| row.id) {
            self.packages[index].meta = Some(
                PgPackages
                    .load_meta(self.tx, id)
                    .await
                    .map_err(database_error)?,
            );
        }
        Ok(index)
    }

    fn require_standard(&self, project: usize) -> Result<&ProjectMetaSpec, ApiError> {
        let observed = &self.projects[project];
        let meta = observed.meta.as_ref().ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "unknown_project",
                "branch source project not found",
            )
        })?;
        if meta.fields.kind != ProjectKind::Standard {
            return Err(bad_request(
                "unsupported",
                "branching maintenance projects is not supported",
            ));
        }
        Ok(meta)
    }

    async fn update_project(&mut self, project: usize) -> Result<Option<usize>, ApiError> {
        let Some(row) = self.projects[project].row.as_ref() else {
            return Ok(None);
        };
        if self.read_updates.insert(project) {
            let attributes = PgAttributes
                .list(
                    self.tx,
                    &Scope {
                        project_id: row.id,
                        package_id: None,
                        binary: None,
                    },
                )
                .await
                .map_err(database_error)?;
            self.projects[project].update_project =
                attributes.attributes.into_iter().find(|attribute| {
                    attribute.namespace == "OBS" && attribute.name == "UpdateProject"
                });
        }
        let Some(value) = self.projects[project]
            .update_project
            .as_ref()
            .and_then(|attribute| attribute.values.first())
            .filter(|value| !value.is_empty())
        else {
            return Ok(None);
        };
        let name: ProjectName = value.parse().map_err(|_| {
            bad_request(
                "invalid_update_project",
                "OBS:UpdateProject has an invalid project name",
            )
        })?;
        let updated = self.project(&name).await?;
        self.require_standard(updated)?;
        Ok((updated != project).then_some(updated))
    }

    async fn find(
        &mut self,
        root: usize,
        name: &PackageName,
        updates: UpdateLookup,
    ) -> Result<Option<usize>, ApiError> {
        struct Cursor {
            project: usize,
            next_link: usize,
        }

        let mut visited = HashSet::new();
        let mut path = Vec::<Cursor>::new();
        let mut project = root;
        loop {
            if path.iter().any(|parent| parent.project == project) || path.len() == MAX_DEPTH {
                return Err(bad_request(
                    "project_link_cycle",
                    "project links contain a cycle or exceed the lookup depth",
                ));
            }
            if !visited.contains(&project) {
                if matches!(updates, UpdateLookup::Follow)
                    && let Some(update) = self.update_project(project).await?
                {
                    let package = self.local_package(update, name).await?;
                    if self.packages[package].row.is_some() {
                        return Ok(Some(package));
                    }
                }
                let package = self.local_package(project, name).await?;
                if self.packages[package].row.is_some() {
                    return Ok(Some(package));
                }
                visited.insert(project);
                path.push(Cursor {
                    project,
                    next_link: 0,
                });
            }

            loop {
                let Some(cursor) = path.last_mut() else {
                    return Ok(None);
                };
                let link = self.projects[cursor.project]
                    .meta
                    .as_ref()
                    .and_then(|meta| meta.links.get(cursor.next_link));
                if let Some(link) = link {
                    cursor.next_link += 1;
                    let name = link.project.clone();
                    project = self.project(&name).await?;
                    break;
                }
                path.pop();
            }
        }
    }

    async fn development_package(&mut self, start: usize) -> Result<Option<usize>, ApiError> {
        let mut current = start;
        let mut visited = HashSet::new();
        loop {
            let package = &self.packages[current];
            let project = self.project_ids[&package.name.project];
            let next = package
                .meta
                .as_ref()
                .and_then(|meta| meta.fields.devel_package.as_ref())
                .map(|devel| (&devel.project, &devel.package))
                .or_else(|| {
                    let devel = self.projects[project]
                        .meta
                        .as_ref()?
                        .fields
                        .devel_project
                        .as_ref()?;
                    Some((devel, &package.name.package))
                });
            let Some((project, package)) = next else {
                return Ok((current != start).then_some(current));
            };
            if visited.len() == MAX_DEPTH || !visited.insert(current) {
                return Err(bad_request(
                    "devel_cycle",
                    "development links contain a cycle or exceed the lookup depth",
                ));
            }
            let (project, package) = (project.clone(), package.clone());
            let project = self.project(&project).await?;
            current = self.local_package(project, &package).await?;
            if self.packages[current].row.is_none() {
                return Ok(None);
            }
        }
    }

    async fn source(
        &mut self,
        requested: usize,
        options: &BranchOptions,
    ) -> Result<SelectedSource, ApiError> {
        let name = &options.source.package;
        let updates = if options.ignoredevel || options.missingok {
            UpdateLookup::Skip
        } else {
            UpdateLookup::Follow
        };
        let base = self.find(requested, name, updates).await?;
        match (options.missingok, base) {
            (true, Some(_)) => {
                return Err(bad_request(
                    "not_missing",
                    format!(
                        "Branch call with missingok parameter but branched source ({}/{}) exists.",
                        options.source.project, name
                    ),
                ));
            }
            (false, None) => {
                return Err(ApiError::new(
                    StatusCode::NOT_FOUND,
                    "unknown_package",
                    "branch source package not found",
                ));
            }
            _ => {}
        }
        let mut selected = SelectedSource {
            logical: base.map_or_else(
                || options.source.clone(),
                |index| self.packages[index].name.clone(),
            ),
            real: base,
            metadata: base,
            copy: None,
            missingok: options.missingok,
            use_release_name: !options.newinstance,
        };
        if !options.ignoredevel {
            let project = self.project_ids[&selected.logical.project];
            if let Some(update) = self.update_project(project).await? {
                self.select_update(update, name, &mut selected).await?;
            }
            if selected.copy.is_none()
                && let Some(index) = selected.metadata
                && let Some(devel) = self.development_package(index).await?
            {
                if options.newinstance {
                    selected.copy = Some(devel);
                } else {
                    selected.logical = self.packages[devel].name.clone();
                    selected.real = Some(devel);
                    selected.metadata = Some(devel);
                    selected.use_release_name = false;
                }
            }
        }
        if options.newinstance {
            selected.logical = options.source.clone();
            selected.real = self.find(requested, name, UpdateLookup::Skip).await?;
        }
        Ok(selected)
    }

    async fn select_update(
        &mut self,
        update: usize,
        name: &PackageName,
        selected: &mut SelectedSource,
    ) -> Result<(), ApiError> {
        selected.use_release_name = false;
        selected
            .logical
            .project
            .clone_from(&self.projects[update].name);
        let local = self.local_package(update, name).await?;
        if self.packages[local].row.is_some() {
            selected.real = Some(local);
            selected.metadata = Some(local);
        } else if let Some(inherited) = self.find(update, name, UpdateLookup::Skip).await? {
            selected.real = Some(inherited);
            selected.metadata = Some(inherited);
            // An update project can redirect an inherited package to its own
            // development project, rather than to the inherited project's.
            let devel_project = self.projects[update]
                .meta
                .as_ref()
                .and_then(|meta| meta.fields.devel_project.clone());
            if let Some(project) = devel_project {
                let project = self.project(&project).await?;
                if let Some(devel) = self.find(project, name, UpdateLookup::Skip).await? {
                    selected.logical = self.packages[devel].name.clone();
                    selected.real = Some(devel);
                    selected.metadata = Some(devel);
                }
            }
        } else {
            selected.real = None;
            selected.missingok = true;
            selected.copy = match selected.metadata.take() {
                Some(index) => self.development_package(index).await?,
                None => None,
            };
        }
        Ok(())
    }
}

enum UpdateLookup {
    Skip,
    Follow,
}

fn target_name(
    options: &BranchOptions,
    login: &Login,
    selected: &SelectedSource,
    source_meta: Option<&PackageMetaSpec>,
) -> Result<SourcePackage, ApiError> {
    let project = match &options.target_project {
        Some(project) => project.clone(),
        None => format!("home:{login}:branches:{}", selected.logical.project)
            .try_into()
            .map_err(|_| {
                bad_request(
                    "invalid_project_name",
                    "invalid default branch project name",
                )
            })?,
    };
    let package = match &options.target_package {
        Some(name) => {
            check_package_name(name.as_str())?;
            name.clone()
        }
        None => {
            let release_name = source_meta
                .filter(|_| selected.use_release_name)
                .and_then(|meta| meta.fields.releasename.as_deref());
            match release_name {
                Some(name) => {
                    let name = name.replace(':', "_");
                    check_package_name(&name)?;
                    name.try_into().map_err(|_| {
                        bad_request("invalid_package_name", "invalid branch package name")
                    })?
                }
                None => selected.logical.package.clone(),
            }
        }
    };
    Ok(SourcePackage { project, package })
}

fn new_project_meta(
    options: &BranchOptions,
    login: &Login,
    url: Option<String>,
) -> ProjectMetaSpec {
    let name = &options.source.package;
    let mut meta = ProjectMetaSpec {
        fields: ProjectFields {
            title: format!("Branch project for package {name}"),
            description: format!(
                "This project was created for package {name} via attribute OBS:Maintained"
            ),
            url,
            ..ProjectFields::default()
        },
        ..ProjectMetaSpec::default()
    };
    meta.children.people.push(PersonSpec {
        login: login.clone(),
        role: LocalRole::Maintainer,
    });
    if options.noaccess || options.protect_new_project {
        meta.children.flags.push(FlagSpec {
            kind: FlagKind::Access,
            state: FlagState::Disable,
            repository: None,
            arch: None,
        });
    }
    meta
}

fn new_package_meta(source: Option<&PackageMetaSpec>) -> PackageMetaSpec {
    source.map_or_else(PackageMetaSpec::default, |source| {
        let fields = &source.fields;
        PackageMetaSpec {
            fields: PackageFields {
                title: fields.title.clone(),
                description: fields.description.clone(),
                url: fields.url.clone(),
                bcntsynctag: fields.bcntsynctag.clone(),
                ..PackageFields::default()
            },
            ..PackageMetaSpec::default()
        }
    })
}

fn inherited_repositories(
    source_project: &ProjectName,
    target_project: &ProjectName,
    source: &[RepositorySpec],
    existing: &[RepositorySpec],
) -> Vec<RepositorySpec> {
    let existing: HashSet<_> = existing.iter().map(|repo| &repo.name).collect();
    source
        .iter()
        .filter(|repo| !existing.contains(&repo.name))
        .map(|repo| {
            // Standard paths between sibling repositories follow the branch;
            // external dependencies are reached via the source repository.
            let mut paths: Vec<_> = repo
                .paths
                .iter()
                .filter(|path| {
                    path.kind == RepositoryPathKind::Path && path.target.project() == source_project
                })
                .map(|path| RepositoryPathSpec {
                    kind: RepositoryPathKind::Path,
                    target: Prp::new(target_project.clone(), path.target.repository().clone()),
                })
                .collect();
            paths.push(RepositoryPathSpec {
                kind: RepositoryPathKind::Path,
                target: Prp::new(source_project.clone(), repo.name.clone()),
            });
            if repo
                .paths
                .iter()
                .any(|path| path.kind == RepositoryPathKind::HostSystem)
            {
                paths.push(RepositoryPathSpec {
                    kind: RepositoryPathKind::HostSystem,
                    target: Prp::new(source_project.clone(), repo.name.clone()),
                });
            }
            RepositorySpec {
                name: repo.name.clone(),
                rebuild: None,
                block: None,
                linked_build: None,
                architectures: repo.architectures.clone(),
                paths,
            }
        })
        .collect()
}

fn check_package_name(name: &str) -> Result<(), ApiError> {
    if name == "_project" {
        return Err(bad_request(
            "invalid_package_name",
            "_project is not a source package",
        ));
    }
    Ok(())
}

fn bad_request(code: &'static str, message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, code, message)
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;
    use axum::response::IntoResponse;
    use obsr_db::source::meta::ProjectMetaChildren;
    use obsr_db::source::meta_revisions::MetaOwner;
    use obsr_db::source::packages::DevelopmentPackage;
    use obsr_db::source::projects::ProjectLinkSpec;
    use obsr_model::types::{BlockMode, LinkedBuildMode, RebuildMode};
    use obsr_model::xml::attribute::{Attributes, Definition, Namespace};
    use obsr_storage_client::v1::ErrorBody;

    use super::*;
    use crate::commitinfo_pg::Fixture;

    #[tokio::test]
    async fn update_and_development_change_the_source_unless_ignored_or_newinstance() {
        let fixture = Fixture::start().await;
        let base = fixture.project("Base", None).await;
        let linked = fixture.project("Linked", None).await;
        let update = fixture.project("Update", None).await;
        let devel = fixture.project("Develop", None).await;
        let target = fixture.project("Destination", None).await;
        let empty_update = fixture.project("EmptyUpdate", None).await;
        let login: Login = "alice".parse().expect("login");
        let absent = BranchOptions {
            missingok: true,
            ..options("Linked", "absent")
        };
        let mut options = options("Linked", "pkg");
        let rename = address("Destination", "manual");
        let base_pkg = fixture.package(&base, &options.source.package).await;
        let update_pkg = fixture.package(&update, &options.source.package).await;
        let devel_pkg = fixture
            .package(&devel, &address("Develop", "renamed").package)
            .await;
        fixture.package(&devel, &rename.package).await;
        let mut tx = fixture
            .state
            .db()
            .pool()
            .begin()
            .await
            .expect("branch fixture transaction");

        project_link(&mut tx, &linked, &base).await;
        project_link(&mut tx, &target, &devel).await;
        PgPackages
            .replace_meta(
                &mut tx,
                base_pkg.id,
                &PackageMetaSpec {
                    fields: PackageFields {
                        releasename: Some("released:pkg".into()),
                        ..PackageFields::default()
                    },
                    ..PackageMetaSpec::default()
                },
            )
            .await
            .expect("set release name on base package");
        PgPackages
            .replace_meta(
                &mut tx,
                update_pkg.id,
                &PackageMetaSpec {
                    fields: PackageFields {
                        devel_package: Some(DevelopmentPackage {
                            project: devel.name.clone(),
                            package: devel_pkg.name.clone(),
                        }),
                        ..PackageFields::default()
                    },
                    ..PackageMetaSpec::default()
                },
            )
            .await
            .expect("set development package on update target");
        PgPackages
            .replace_meta(
                &mut tx,
                devel_pkg.id,
                &PackageMetaSpec {
                    fields: PackageFields {
                        title: "Development metadata".into(),
                        bcntsynctag: Some("development-tag".into()),
                        ..PackageFields::default()
                    },
                    ..PackageMetaSpec::default()
                },
            )
            .await
            .expect("set development package metadata");
        PgAttributes
            .put_namespace(
                &mut tx,
                &Namespace {
                    name: "OBS".into(),
                    modifiable_by: vec![],
                },
            )
            .await
            .expect("create the OBS namespace");
        PgAttributes
            .put_definition(
                &mut tx,
                &Definition {
                    namespace: "OBS".into(),
                    name: "UpdateProject".into(),
                    description: None,
                    defaults: None,
                    allowed: None,
                    count: None,
                    issue_list: false,
                    modifiable_by: vec![],
                },
            )
            .await
            .expect("register OBS:UpdateProject");
        update_attribute(&mut tx, base.id, &update.name, &login).await;
        tx.commit().await.expect("publish branch fixture metadata");

        let mut tx = fixture
            .state
            .db()
            .pool()
            .begin()
            .await
            .expect("branch preview transaction");
        let normal = select(&mut tx, &options, &login)
            .await
            .expect("follow update then devel");
        assert_eq!(normal.source, address("Develop", "renamed"));
        assert_eq!(
            normal.target,
            address("home:alice:branches:Develop", "renamed")
        );
        assert_eq!(
            normal
                .package_meta
                .as_ref()
                .expect("new package")
                .fields
                .title,
            "Development metadata",
        );
        assert!(
            normal
                .projects
                .iter()
                .any(|project| { project.name == base.name && project.update_project.is_some() })
        );
        let linked_pkg = normal
            .packages
            .iter()
            .find(|item| item.name == options.source)
            .expect("observed the virtual package name");
        assert!(linked_pkg.row.is_none(), "the linked package is not local");

        options.ignoredevel = true;
        options.noaccess = true;
        let ignored = select(&mut tx, &options, &login)
            .await
            .expect("ignore update and devel");
        assert_eq!(ignored.source, address("Base", "pkg"));
        assert_eq!(
            ignored.target,
            address("home:alice:branches:Base", "released_pkg")
        );
        let project_meta = ignored.project_meta.expect("new hidden project");
        assert_eq!(
            project_meta.children.people,
            [PersonSpec {
                login: login.clone(),
                role: LocalRole::Maintainer
            }],
        );
        assert!(
            project_meta
                .children
                .flags
                .iter()
                .any(|flag| { flag.kind == FlagKind::Access && flag.state == FlagState::Disable })
        );

        options.ignoredevel = false;
        options.noaccess = false;
        options.newinstance = true;
        let instance = select(&mut tx, &options, &login)
            .await
            .expect("branch new instance");
        assert_eq!(instance.source, address("Linked", "pkg"));
        assert_eq!(instance.real_source, Some(address("Base", "pkg")));
        assert_eq!(instance.copy_source, Some(address("Develop", "renamed")));
        assert_eq!(
            instance.target,
            address("home:alice:branches:Linked", "pkg")
        );

        options.newinstance = false;
        options.target_project = Some(target.name.clone());
        options.target_package = Some(rename.package.clone());
        let plan = select(&mut tx, &options, &login)
            .await
            .expect("target is only virtual");
        assert_eq!(plan.target, rename);
        assert!(plan.package_meta.is_some() && plan.project_meta.is_none());
        options.noaccess = true;
        let existing = select(&mut tx, &options, &login)
            .await
            .expect("inspect existing project");
        assert!(
            existing.project_meta.is_none(),
            "noaccess never changes an existing project's flags"
        );
        options.noaccess = false;
        options.missingok = true;
        error_code(
            select(&mut tx, &options, &login).await,
            StatusCode::BAD_REQUEST,
            "not_missing",
        )
        .await;
        options.missingok = false;
        PgPackages
            .create(&mut tx, target.id, &rename.package)
            .await
            .expect("create exact target");
        let after_create = select(&mut tx, &options, &login)
            .await
            .expect("inspect existing package");
        assert!(
            after_create.package_meta.is_none(),
            "branching preserves existing package metadata"
        );
        assert_ne!(
            after_create.digest(),
            plan.digest(),
            "a formerly absent package invalidates preview"
        );

        let branch = select(&mut tx, &absent, &login)
            .await
            .expect("branch a missing package");
        assert!(branch.real_source.is_none() && branch.missingok);
        assert_eq!(branch.package_meta, Some(PackageMetaSpec::default()));

        update_attribute(&mut tx, base.id, &empty_update.name, &login).await;
        let redirected = select(&mut tx, &options, &login)
            .await
            .expect("empty update allows a new link target");
        assert_eq!(redirected.source, address("EmptyUpdate", "pkg"));
        assert!(redirected.real_source.is_none() && redirected.missingok);
        assert_ne!(
            redirected.digest(),
            after_create.digest(),
            "retargeting OBS:UpdateProject invalidates preview"
        );
        tx.rollback().await.expect("discard test target package");
        fixture.close().await;
    }

    #[tokio::test]
    async fn repository_inheritance_uses_real_owner_without_overwriting_destination() {
        let fixture = Fixture::start().await;
        let real = fixture.project("Real", None).await;
        let linked = fixture.project("Alias", None).await;
        let target = fixture.project("Destination", None).await;
        let mut options = options("Alias", "pkg");
        let login = "alice".parse().expect("login");
        fixture.package(&real, &options.source.package).await;

        let mut tx = fixture
            .state
            .db()
            .pool()
            .begin()
            .await
            .expect("repository setup");
        project_link(&mut tx, &linked, &real).await;
        let standard = repository("standard");
        let mut debug = repository("debug");
        debug.paths = vec![
            path(RepositoryPathKind::Path, &real.name, &standard),
            path(RepositoryPathKind::HostSystem, &real.name, &standard),
        ];
        let mut retained = repository("standard");
        retained.architectures = vec!["aarch64".parse().expect("architecture")];
        repo_meta(&mut tx, real.id, vec![standard.clone(), debug.clone()]).await;
        repo_meta(&mut tx, target.id, vec![retained.clone()]).await;
        tx.commit().await.expect("publish repository fixture");

        let mut tx = fixture
            .state
            .db()
            .pool()
            .begin()
            .await
            .expect("preview branches");
        let new_project = select(&mut tx, &options, &login)
            .await
            .expect("branch into new project");
        let repos = new_project
            .project_meta
            .expect("new project metadata")
            .children
            .repositories;
        assert_eq!(
            repos[0].paths,
            [path(RepositoryPathKind::Path, &real.name, &standard)]
        );
        assert_eq!(repos[0].architectures, standard.architectures);
        assert_eq!(
            (repos[0].rebuild, repos[0].block, repos[0].linked_build),
            (None, None, None)
        );

        options.target_project = Some(target.name.clone());
        let untouched = select(&mut tx, &options, &login)
            .await
            .expect("existing project");
        assert!(
            untouched.project_meta.is_none(),
            "inheritance is opt-in for existing projects"
        );
        options.add_repositories = true;
        let amended = select(&mut tx, &options, &login)
            .await
            .expect("inherit missing repositories");
        let repos = amended
            .project_meta
            .expect("amended metadata")
            .children
            .repositories;
        assert_eq!(repos[0], retained, "preserve existing repository settings");
        assert_eq!(repos[1].name, debug.name);
        assert_eq!(
            repos[1].paths,
            [
                path(RepositoryPathKind::Path, &target.name, &standard),
                path(RepositoryPathKind::Path, &real.name, &debug),
                path(RepositoryPathKind::HostSystem, &real.name, &debug),
            ],
        );
        tx.rollback().await.expect("finish repository preview");
        fixture.close().await;
    }

    async fn error_code(result: Result<BranchPlan, ApiError>, status: StatusCode, code: &str) {
        let response = result
            .expect_err("branch must reject incompatible options")
            .into_response();
        assert_eq!(response.status(), status);
        let body = to_bytes(response.into_body(), 4096)
            .await
            .expect("read error");
        let body: ErrorBody = serde_json::from_slice(&body).expect("decode error");
        assert_eq!(body.error, code);
    }

    async fn project_link(tx: &mut PgTransaction<'_>, owner: &Project, source: &Project) {
        PgProjects
            .replace_meta(
                tx,
                owner.id,
                &ProjectMetaSpec {
                    links: vec![ProjectLinkSpec {
                        project: source.name.clone(),
                        vrevmode: Default::default(),
                    }],
                    ..ProjectMetaSpec::default()
                },
            )
            .await
            .expect("configure project link");
    }

    async fn update_attribute(
        tx: &mut PgTransaction<'_>,
        owner: i64,
        update: &ProjectName,
        login: &Login,
    ) {
        PgAttributes
            .replace(
                tx,
                MetaOwner::Project(owner),
                &Attributes {
                    attributes: vec![Attribute {
                        namespace: "OBS".into(),
                        name: "UpdateProject".into(),
                        binary: None,
                        values: vec![update.to_string()],
                        issues: vec![],
                    }],
                },
                login,
            )
            .await
            .expect("point base project at its updates");
    }

    async fn repo_meta(tx: &mut PgTransaction<'_>, owner: i64, repositories: Vec<RepositorySpec>) {
        PgProjects
            .replace_meta(
                tx,
                owner,
                &ProjectMetaSpec {
                    children: ProjectMetaChildren {
                        repositories,
                        ..ProjectMetaChildren::default()
                    },
                    ..ProjectMetaSpec::default()
                },
            )
            .await
            .expect("store repository metadata");
    }

    fn repository(name: &str) -> RepositorySpec {
        RepositorySpec {
            name: name.parse().expect("repository name"),
            rebuild: Some(RebuildMode::Local),
            block: Some(BlockMode::Never),
            linked_build: Some(LinkedBuildMode::All),
            architectures: vec!["x86_64".parse().expect("architecture")],
            paths: vec![],
        }
    }

    fn path(
        kind: RepositoryPathKind,
        project: &ProjectName,
        repo: &RepositorySpec,
    ) -> RepositoryPathSpec {
        RepositoryPathSpec {
            kind,
            target: Prp::new(project.clone(), repo.name.clone()),
        }
    }

    fn address(project: &str, package: &str) -> SourcePackage {
        SourcePackage {
            project: project.parse().expect("project name"),
            package: package.parse().expect("package name"),
        }
    }

    fn options(project: &str, package: &str) -> BranchOptions {
        BranchOptions {
            source: address(project, package),
            target_project: None,
            target_package: None,
            rev: None,
            linkrev: None,
            ignoredevel: false,
            force: false,
            noaccess: false,
            protect_new_project: false,
            missingok: false,
            newinstance: false,
            add_repositories: false,
        }
    }
}
