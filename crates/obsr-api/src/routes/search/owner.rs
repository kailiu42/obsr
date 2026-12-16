use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    str::FromStr,
};

use axum::{http::StatusCode, response::Response};
use obsr_db::{
    auth::{
        groups::{GroupRepository, PgGroups},
        users::{PgUsers, UserRepository},
    },
    search::owner::{
        Development, MAX_OWNER_PAGE_SIZE, OwnerContainer, OwnerFact, OwnerOptions, OwnerPrincipal,
        OwnerTarget, PageRequest, PgOwners,
    },
    source::{
        Visibility,
        attributes::{AttributeError, PgAttributes},
        packages::{PackageError, PackageRepository, PgPackages},
        projects::{PgProjects, ProjectError, ProjectRepository, ProjectViewer},
    },
};
use obsr_model::types::{GroupTitle, LocalRole, Login, PackageName, ProjectName};
use serde::{Serialize, Serializer};
use sqlx::{Connection, PgConnection};

use super::params::Params;
use crate::{app::AppState, authz::Denial, error::ApiError, source::invalid, xml};

const ROOT_ATTRIBUTE: &str = "OBS:OwnerRootProject";
const DEFAULT_ROLES: &[LocalRole] = &[LocalRole::Maintainer, LocalRole::Bugowner];

/// Finds owners or unowned packages using only viewer-scoped ownership facts.
pub(super) async fn search(
    state: &AppState,
    viewer: ProjectViewer,
    missing: bool,
    params: &Params,
) -> Result<Response, ApiError> {
    let selector = Selector::parse(missing, params)?;
    let project = present(params, "project")
        .map(ProjectName::from_str)
        .transpose()
        .map_err(|_| invalid("project"))?;
    let options = Options::parse(params)?;
    let attribute = params.get("attribute").unwrap_or(ROOT_ATTRIBUTE);
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    selector.check_principal(&mut conn).await?;
    let mut catalog = Catalog::load(
        &mut conn,
        viewer,
        attribute,
        params.get("attribute").is_some(),
    )
    .await?;
    let roots = catalog.roots(project.as_ref(), attribute)?;

    let rows = match selector {
        Selector::Missing => {
            missing_owners(&mut conn, viewer, &mut catalog, &roots, &options).await?
        }
        Selector::Binary(binary) => {
            binary_owners(&mut conn, viewer, &mut catalog, &roots, &options, binary).await?
        }
        Selector::User(ref login) => {
            principal_owners(
                &mut conn,
                viewer,
                &mut catalog,
                &roots,
                &options,
                OwnerTarget::User(login),
            )
            .await?
        }
        Selector::Group(ref group) => {
            principal_owners(
                &mut conn,
                viewer,
                &mut catalog,
                &roots,
                &options,
                OwnerTarget::Group(group),
            )
            .await?
        }
        Selector::Package(ref package) => {
            container_owners(
                &mut conn,
                viewer,
                &mut catalog,
                &roots,
                &options,
                project.as_ref(),
                Some(package),
            )
            .await?
        }
        Selector::Project => {
            container_owners(
                &mut conn,
                viewer,
                &mut catalog,
                &roots,
                &options,
                project.as_ref(),
                None,
            )
            .await?
        }
    };
    drop(conn);
    let rows = options.page(&rows, matches!(selector, Selector::Binary(_)));
    xml::response(&Collection {
        owners: if missing { &[] } else { rows },
        missing: if missing { rows } else { &[] },
    })
}

enum Selector<'a> {
    Missing,
    Binary(&'a str),
    User(Login),
    Group(GroupTitle),
    Package(PackageName),
    Project,
}

impl<'a> Selector<'a> {
    fn parse(missing: bool, params: &'a Params) -> Result<Self, ApiError> {
        if missing {
            return Ok(Self::Missing);
        }
        if let Some(binary) = present(params, "binary") {
            return if binary.contains('\0') {
                Err(invalid("binary"))
            } else {
                Ok(Self::Binary(binary))
            };
        }
        if let Some(user) = present(params, "user") {
            return user.parse().map(Self::User).map_err(|_| invalid("user"));
        }
        if let Some(group) = present(params, "group") {
            return group.parse().map(Self::Group).map_err(|_| invalid("group"));
        }
        if let Some(package) = present(params, "package") {
            return package
                .parse()
                .map(Self::Package)
                .map_err(|_| invalid("package"));
        }
        if present(params, "project").is_some() {
            return Ok(Self::Project);
        }
        Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "no_binary",
            "The search needs at least a 'binary', 'package' or 'user' parameter",
        ))
    }

    async fn check_principal(&self, conn: &mut PgConnection) -> Result<(), ApiError> {
        let absent = match self {
            Self::User(login) => PgUsers
                .get_by_login(conn, login)
                .await
                .map_err(ApiError::internal)?
                .is_none()
                .then(|| format!("Couldn't find User '{login}'")),
            Self::Group(group) => PgGroups
                .get_by_title(conn, group)
                .await
                .map_err(ApiError::internal)?
                .is_none()
                .then(|| format!("Couldn't find Group '{group}'")),
            _ => None,
        };
        match absent {
            Some(message) => Err(ApiError::new(StatusCode::NOT_FOUND, "not_found", message)),
            None => Ok(()),
        }
    }
}

fn present<'a>(params: &'a Params, key: &str) -> Option<&'a str> {
    params.get(key).filter(|value| !value.trim().is_empty())
}

struct Options {
    offset: usize,
    limit: Limit,
    roles: Option<Vec<LocalRole>>,
    development: Option<Development>,
}

#[derive(Clone, Copy)]
enum Limit {
    Default,
    All,
    Deepest,
    Count(usize),
}

impl Options {
    fn parse(params: &Params) -> Result<Self, ApiError> {
        let limit = match params.number::<i64>("limit")? {
            Some(n) if n < -1 => {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_limit",
                    format!("The limit ({n}) must be either a positive number, 0 or -1."),
                ));
            }
            Some(0) => Limit::All,
            Some(-1) => Limit::Deepest,
            Some(n) => Limit::Count(usize::try_from(n).map_err(|_| invalid("limit"))?),
            None => Limit::Default,
        };
        let roles = params
            .get("filter")
            .map(|value| {
                value
                    .split_terminator(',')
                    .map(|role| match role {
                        "maintainer" => Ok(LocalRole::Maintainer),
                        "bugowner" => Ok(LocalRole::Bugowner),
                        "reviewer" => Ok(LocalRole::Reviewer),
                        "downloader" => Ok(LocalRole::Downloader),
                        "reader" => Ok(LocalRole::Reader),
                        _ => Err(ApiError::new(
                            StatusCode::NOT_FOUND,
                            "not_found",
                            format!("Couldn't find Role '{role}'"),
                        )),
                    })
                    .collect()
            })
            .transpose()?;
        Ok(Self {
            offset: params.number("offset")?.unwrap_or_default(),
            limit,
            roles,
            development: params.get("devel").map(|value| match value {
                "0" | "false" => Development::Ignore,
                _ => Development::Follow,
            }),
        })
    }

    fn roles(&self, marker: Marker) -> &[LocalRole] {
        self.roles.as_deref().unwrap_or(if marker.bugowner_only {
            &[LocalRole::Bugowner]
        } else {
            DEFAULT_ROLES
        })
    }

    fn development(&self, marker: Marker) -> Development {
        self.development.unwrap_or(if marker.disable_devel {
            Development::Ignore
        } else {
            Development::Follow
        })
    }

    fn page<'a>(&self, rows: &'a [Owner], binary: bool) -> &'a [Owner] {
        let start = self.offset.min(rows.len());
        let count = match self.limit {
            Limit::Count(count) if !binary => count,
            _ => return &rows[start..],
        };
        &rows[start..start.saturating_add(count).min(rows.len())]
    }

    fn binary_limit(&self) -> Option<usize> {
        match self.limit {
            Limit::Default => Some(1),
            Limit::Count(count) => Some(count),
            Limit::All | Limit::Deepest => None,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Marker {
    bugowner_only: bool,
    disable_devel: bool,
}

struct Catalog {
    visible: BTreeMap<ProjectName, i64>,
    markers: BTreeMap<ProjectName, Marker>,
    links: HashMap<ProjectName, Vec<ProjectName>>,
}

impl Catalog {
    async fn load(
        conn: &mut PgConnection,
        viewer: ProjectViewer,
        attribute: &str,
        explicit: bool,
    ) -> Result<Self, ApiError> {
        let (namespace, name) = attribute
            .split_once(':')
            .filter(|(ns, name)| {
                !ns.is_empty()
                    && !name.is_empty()
                    && !name.contains(':')
                    && !attribute.contains('\0')
            })
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_attribute",
                    format!("Attribute '{attribute}' must be in the $NAMESPACE:$NAME style"),
                )
            })?;
        let mut tx = conn.begin().await.map_err(ApiError::internal)?;
        let instances = PgAttributes
            .by_type(&mut tx, namespace, name)
            .await
            .map_err(ApiError::internal)?;
        if explicit && instances.is_empty() {
            let exists = match PgAttributes.definitions(&mut tx, namespace).await {
                Ok(definitions) => definitions.iter().any(|definition| definition.name == name),
                Err(AttributeError::NotFound) => false,
                Err(error) => return Err(ApiError::internal(error)),
            };
            if !exists {
                return Err(ApiError::new(
                    StatusCode::NOT_FOUND,
                    "unknown_attribute_type",
                    format!("Attribute Type {attribute} does not exist"),
                ));
            }
        }
        let project_marks: HashMap<_, _> = instances
            .into_iter()
            .filter(|item| item.scope.package_id.is_none() && item.scope.binary.is_none())
            .map(|item| {
                let mut marker = Marker::default();
                for value in item.attribute.values {
                    match value.as_str() {
                        "BugownerOnly" => marker.bugowner_only = true,
                        "DisableDevel" => marker.disable_devel = true,
                        _ => {}
                    }
                }
                (item.scope.project_id, marker)
            })
            .collect();
        let projects = PgProjects
            .list_visible(&mut tx, viewer)
            .await
            .map_err(ApiError::internal)?;
        tx.commit().await.map_err(ApiError::internal)?;
        let mut markers = BTreeMap::new();
        let visible = projects
            .into_iter()
            .map(|project| {
                if let Some(&marker) = project_marks.get(&project.id) {
                    markers.insert(project.name.clone(), marker);
                }
                (project.name, project.id)
            })
            .collect();
        Ok(Self {
            visible,
            markers,
            links: HashMap::new(),
        })
    }

    fn roots(
        &self,
        exact: Option<&ProjectName>,
        attribute: &str,
    ) -> Result<Vec<ProjectName>, ApiError> {
        if let Some(project) = exact {
            return if self.visible.contains_key(project) {
                Ok(vec![project.clone()])
            } else {
                Err(Denial::UnknownProject(project.clone()).into())
            };
        }
        if self.markers.is_empty() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "attribute_not_set",
                format!("The attribute {attribute} is not set to define default projects."),
            ));
        }
        Ok(self.markers.keys().cloned().collect())
    }

    fn marker(&self, project: &ProjectName) -> Marker {
        self.markers.get(project).copied().unwrap_or_default()
    }

    async fn expand(
        &mut self,
        conn: &mut PgConnection,
        root: &ProjectName,
    ) -> Result<Vec<ProjectName>, ApiError> {
        let mut projects = Vec::new();
        let mut seen = HashSet::new();
        let mut pending = vec![root.clone()];
        while let Some(name) = pending.pop() {
            let Some(&id) = self.visible.get(&name) else {
                continue;
            };
            if !seen.insert(name.clone()) {
                continue;
            }
            let linked = match self.links.entry(name.clone()) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(match PgProjects.load_meta(conn, id).await {
                        Ok(meta) => meta.links.into_iter().map(|link| link.project).collect(),
                        Err(ProjectError::NotFound) => Vec::new(),
                        Err(error) => return Err(ApiError::internal(error)),
                    })
                }
            };
            pending.extend(linked.iter().rev().cloned());
            projects.push(name);
        }
        Ok(projects)
    }

    async fn find_package(
        &mut self,
        conn: &mut PgConnection,
        root: &ProjectName,
        package: &PackageName,
    ) -> Result<Option<ProjectName>, ApiError> {
        if self.has_package(conn, root, package).await? {
            return Ok(Some(root.clone()));
        }
        for project in self.expand(conn, root).await?.into_iter().skip(1) {
            if self.has_package(conn, &project, package).await? {
                return Ok(Some(project));
            }
        }
        Ok(None)
    }

    async fn has_package(
        &self,
        conn: &mut PgConnection,
        project: &ProjectName,
        package: &PackageName,
    ) -> Result<bool, ApiError> {
        Ok(PgPackages
            .get_by_name(conn, self.visible[project], package)
            .await
            .map_err(ApiError::internal)?
            .is_some())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Scope {
    project: ProjectName,
    package: Option<PackageName>,
}

impl From<OwnerContainer> for Scope {
    fn from(container: OwnerContainer) -> Self {
        Self {
            project: container.project,
            package: container.package,
        }
    }
}

struct AssignmentFact {
    scope: Scope,
    depth: i32,
    assignment: Assignment,
}

fn split_fact(fact: OwnerFact) -> (Scope, AssignmentFact) {
    (
        fact.origin.into(),
        AssignmentFact {
            scope: fact.scope.into(),
            depth: fact.development_depth,
            assignment: Assignment {
                role: fact.role,
                party: match fact.principal {
                    OwnerPrincipal::User(name) => Party::Person(name),
                    OwnerPrincipal::Group(name) => Party::Group(name),
                },
            },
        },
    )
}

#[derive(Default)]
struct FactPages {
    offset: u32,
}

impl FactPages {
    fn request(&self) -> Result<PageRequest, ApiError> {
        PageRequest::new(MAX_OWNER_PAGE_SIZE, self.offset).map_err(ApiError::internal)
    }

    fn advance(&mut self, limited: bool) -> Result<bool, ApiError> {
        if limited {
            self.offset = self
                .offset
                .checked_add(MAX_OWNER_PAGE_SIZE)
                .ok_or_else(|| ApiError::internal("owner fact offset exceeds storage range"))?;
        }
        Ok(limited)
    }
}

async fn visit_owners(
    conn: &mut PgConnection,
    viewer: ProjectViewer,
    target: OwnerTarget<'_>,
    roles: &[LocalRole],
    development: Development,
    mut visit: impl FnMut(OwnerFact),
) -> Result<(), ApiError> {
    let mut pages = FactPages::default();
    loop {
        let page = PgOwners
            .owners(
                conn,
                viewer,
                target,
                OwnerOptions {
                    roles,
                    development,
                    page: pages.request()?,
                },
            )
            .await
            .map_err(ApiError::internal)?;
        page.items.into_iter().for_each(&mut visit);
        if !pages.advance(page.limited)? {
            return Ok(());
        }
    }
}

type Assignees = BTreeSet<Assignment>;

async fn container_owners(
    conn: &mut PgConnection,
    viewer: ProjectViewer,
    catalog: &mut Catalog,
    roots: &[ProjectName],
    options: &Options,
    explicit_project: Option<&ProjectName>,
    package: Option<&PackageName>,
) -> Result<Vec<Owner>, ApiError> {
    let mut scopes = BTreeMap::<Scope, Assignees>::new();
    for root in roots {
        let selected;
        let (project, target) = if let Some(package) = package {
            selected = catalog.find_package(conn, root, package).await?;
            let Some(project) = selected.as_ref() else {
                if explicit_project.is_some() {
                    return Err(Denial::UnknownPackage {
                        project: root.clone(),
                        package: package.clone(),
                    }
                    .into());
                }
                continue;
            };
            (
                project,
                OwnerTarget::Package {
                    project: Some(project),
                    name: package,
                },
            )
        } else {
            (root, OwnerTarget::Project(root))
        };
        // The upstream container search resolves a development target only
        // when a package name is looked up through the marked roots.
        let development = if explicit_project.is_none() {
            options.development(catalog.marker(root))
        } else {
            Development::Ignore
        };
        let roles = options.roles(catalog.marker(project));
        let mut deepest = 0;
        let mut selected = BTreeMap::<Scope, Assignees>::new();
        visit_owners(conn, viewer, target, roles, development, |fact| {
            let (_, fact) = split_fact(fact);
            if fact.depth > deepest {
                deepest = fact.depth;
                selected.clear();
            }
            if fact.depth == deepest {
                selected
                    .entry(fact.scope)
                    .or_default()
                    .insert(fact.assignment);
            }
        })
        .await?;
        for (scope, assignees) in selected {
            scopes.entry(scope).or_default().extend(assignees);
        }
    }
    let mut rows: Vec<_> = scopes
        .into_iter()
        .map(|(scope, assignees)| Owner::new("", scope, assignees))
        .collect();
    // A container lookup lists the package first, then the project and its parents.
    rows.sort_by(|a, b| {
        b.package
            .is_some()
            .cmp(&a.package.is_some())
            .then_with(|| b.project.as_str().len().cmp(&a.project.as_str().len()))
            .then_with(|| a.project.cmp(&b.project))
            .then_with(|| a.package.cmp(&b.package))
    });
    Ok(rows)
}

async fn principal_owners(
    conn: &mut PgConnection,
    viewer: ProjectViewer,
    catalog: &mut Catalog,
    roots: &[ProjectName],
    options: &Options,
    target: OwnerTarget<'_>,
) -> Result<Vec<Owner>, ApiError> {
    let mut facts =
        BTreeMap::<ProjectName, BTreeMap<Option<PackageName>, BTreeSet<LocalRole>>>::new();
    visit_owners(
        conn,
        viewer,
        target,
        options.roles.as_deref().unwrap_or(DEFAULT_ROLES),
        Development::Ignore,
        |fact| {
            facts
                .entry(fact.scope.project)
                .or_default()
                .entry(fact.scope.package)
                .or_default()
                .insert(fact.role);
        },
    )
    .await?;
    let mut rows = Vec::new();
    for root in roots {
        let roles = options.roles(catalog.marker(root));
        for project in catalog.expand(conn, root).await? {
            if let Some(packages) = facts.get(&project) {
                rows.extend(
                    packages
                        .iter()
                        .filter(|(_, assigned)| roles.iter().any(|role| assigned.contains(role)))
                        .map(|(package, _)| {
                            Owner::new(
                                root.as_str(),
                                Scope {
                                    project: project.clone(),
                                    package: package.clone(),
                                },
                                Assignees::new(),
                            )
                        }),
                );
            }
        }
    }
    Ok(rows)
}

async fn missing_owners(
    conn: &mut PgConnection,
    viewer: ProjectViewer,
    catalog: &mut Catalog,
    roots: &[ProjectName],
    options: &Options,
) -> Result<Vec<Owner>, ApiError> {
    let mut rows = Vec::new();
    for root in roots {
        let projects = catalog.expand(conn, root).await?;
        let roles = options.roles(catalog.marker(root));
        let mut candidates = BTreeMap::new();
        let mut maintained = HashSet::new();
        for project in &projects {
            let mut missing = BTreeSet::new();
            let mut pages = FactPages::default();
            loop {
                let page = PgOwners
                    .missing_owners(conn, viewer, Some(project), roles, pages.request()?)
                    .await
                    .map_err(ApiError::internal)?;
                missing.extend(page.items.into_iter().filter_map(|item| item.package));
                if !pages.advance(page.limited)? {
                    break;
                }
            }
            if projects.len() > 1 {
                for package in PgPackages
                    .list(conn, catalog.visible[project], Visibility::Live)
                    .await
                    .map_err(ApiError::internal)?
                {
                    if !missing.contains(&package.name) {
                        maintained.insert(package.name);
                    }
                }
            }
            for package in missing
                .into_iter()
                .filter(|package| !package.as_str().starts_with("_product:"))
            {
                candidates.entry(package).or_insert(project);
            }
        }
        rows.extend(
            candidates
                .into_iter()
                .filter(|(package, _)| !maintained.contains(package))
                .map(|(package, project)| {
                    Owner::new(
                        root.as_str(),
                        Scope {
                            project: project.clone(),
                            package: Some(package),
                        },
                        Assignees::new(),
                    )
                }),
        );
    }
    Ok(rows)
}

async fn binary_owners(
    conn: &mut PgConnection,
    viewer: ProjectViewer,
    catalog: &mut Catalog,
    roots: &[ProjectName],
    options: &Options,
    binary: &str,
) -> Result<Vec<Owner>, ApiError> {
    let mut rows = Vec::new();
    let deepest_only = matches!(options.limit, Limit::Deepest);
    let limit = options.binary_limit();
    for root in roots {
        let marker = catalog.marker(root);
        let development = options.development(marker);
        let roles = options.roles(marker);
        let mut checked = HashSet::new();
        let mut emitted = HashSet::new();
        let mut deepest = None;
        'publication: for project in catalog.expand(conn, root).await? {
            let mut producers = BTreeMap::<Scope, Vec<AssignmentFact>>::new();
            // Fetch all roles so a publication with a non-requested role
            // can still seed linked-project fallback or a bare result.
            visit_owners(
                conn,
                viewer,
                OwnerTarget::Binary {
                    project: Some(&project),
                    name: binary,
                },
                &[],
                development,
                |fact| {
                    let (origin, fact) = split_fact(fact);
                    producers.entry(origin).or_default().push(fact);
                },
            )
            .await?;
            for (origin, facts) in producers {
                let Some(package) = origin.package.as_ref() else {
                    continue;
                };
                if is_patchinfo(package) || !checked.insert(origin.clone()) {
                    continue;
                }
                let mut owner = binary_scope(conn, catalog, &origin, roles, facts).await?;
                if owner.is_none() {
                    for project in catalog
                        .expand(conn, &origin.project)
                        .await?
                        .into_iter()
                        .skip(1)
                    {
                        let candidate = Scope {
                            project,
                            package: Some(package.clone()),
                        };
                        if !checked.insert(candidate.clone()) {
                            continue;
                        }
                        let mut facts = Vec::new();
                        let target = OwnerTarget::Package {
                            project: Some(&candidate.project),
                            name: package,
                        };
                        visit_owners(conn, viewer, target, roles, development, |fact| {
                            facts.push(split_fact(fact).1)
                        })
                        .await?;
                        if let Some(fallback) =
                            binary_scope(conn, catalog, &candidate, roles, facts).await?
                        {
                            owner = Some(fallback);
                            if !deepest_only {
                                break;
                            }
                        }
                    }
                }
                if let Some((scope, assignees)) = owner {
                    if deepest_only {
                        deepest = Some(Owner::new(root.as_str(), scope, assignees));
                    } else if emitted.insert(scope.clone()) {
                        rows.push(Owner::new(root.as_str(), scope, assignees));
                        if limit == Some(emitted.len()) {
                            break 'publication;
                        }
                    }
                }
            }
        }
        rows.extend(deepest);
    }
    Ok(rows)
}

fn is_patchinfo(package: &PackageName) -> bool {
    package.as_str() == "_patchinfo" || package.as_str().starts_with("_patchinfo:")
}

async fn binary_scope(
    conn: &mut PgConnection,
    catalog: &Catalog,
    origin: &Scope,
    roles: &[LocalRole],
    facts: Vec<AssignmentFact>,
) -> Result<Option<(Scope, Assignees)>, ApiError> {
    if roles.is_empty() {
        // Empty filters ask for producers rather than assignments. Only
        // return a producer established by a readable publication fact.
        let scope = facts
            .iter()
            .filter(|fact| fact.scope.package.is_some())
            .max_by_key(|fact| fact.depth)
            .map_or(origin, |fact| &fact.scope);
        return Ok(Some((scope.clone(), Assignees::new())));
    }
    let depth = facts
        .iter()
        .map(|fact| fact.depth)
        .max()
        .unwrap_or_default();
    if depth == 0 {
        return Ok(select_binary_scope(
            std::slice::from_ref(origin),
            roles,
            facts,
        ));
    }
    // Parent-project assignments in the fact stream do not identify the
    // immediate development project. Check the actual hop before accepting one.
    let mut path = vec![origin.clone()];
    for _ in 0..depth {
        let Some(previous) = path.last() else { break };
        let Some((id, package)) = catalog
            .visible
            .get(&previous.project)
            .zip(previous.package.as_ref())
        else {
            break;
        };
        let Some(package) = PgPackages
            .get_by_name(conn, *id, package)
            .await
            .map_err(ApiError::internal)?
        else {
            break;
        };
        let target = match PgPackages.load_meta(conn, package.id).await {
            Ok(meta) => meta.fields.devel_package,
            Err(PackageError::NotFound) => None,
            Err(error) => return Err(ApiError::internal(error)),
        };
        let Some(target) = target else { break };
        path.push(Scope {
            project: target.project,
            package: Some(target.package),
        });
    }
    Ok(select_binary_scope(&path, roles, facts))
}

fn select_binary_scope(
    path: &[Scope],
    roles: &[LocalRole],
    facts: impl IntoIterator<Item = AssignmentFact>,
) -> Option<(Scope, Assignees)> {
    let mut best = None;
    let mut owner: Option<(Scope, Assignees)> = None;
    for fact in facts {
        let Some(candidate) = usize::try_from(fact.depth)
            .ok()
            .and_then(|depth| path.get(depth))
        else {
            continue;
        };
        if !roles.contains(&fact.assignment.role)
            || candidate.project != fact.scope.project
            || (fact.scope.package.is_some() && candidate.package != fact.scope.package)
        {
            continue;
        }
        let rank = (fact.depth, fact.scope.package.is_some());
        if best.is_none_or(|previous| rank > previous) {
            best = Some(rank);
            owner = Some((fact.scope, BTreeSet::from([fact.assignment])));
        } else if best == Some(rank)
            && let Some((_, assignees)) = owner.as_mut()
        {
            assignees.insert(fact.assignment);
        }
    }
    owner
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Assignment {
    role: LocalRole,
    party: Party,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Party {
    Person(Login),
    Group(GroupTitle),
}

impl Serialize for Assignment {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "lowercase")]
        enum Entry<'a> {
            Person {
                #[serde(rename = "@name")]
                name: &'a Login,
                #[serde(rename = "@role")]
                role: LocalRole,
            },
            Group {
                #[serde(rename = "@name")]
                name: &'a GroupTitle,
                #[serde(rename = "@role")]
                role: LocalRole,
            },
        }
        let wire = match &self.party {
            Party::Person(name) => Entry::Person {
                name,
                role: self.role,
            },
            Party::Group(name) => Entry::Group {
                name,
                role: self.role,
            },
        };
        wire.serialize(serializer)
    }
}

#[derive(Serialize)]
struct Owner {
    #[serde(rename = "@rootproject")]
    rootproject: String,
    #[serde(rename = "@project")]
    project: ProjectName,
    #[serde(rename = "@package", skip_serializing_if = "Option::is_none")]
    package: Option<PackageName>,
    #[serde(rename = "$value", skip_serializing_if = "BTreeSet::is_empty")]
    assignees: Assignees,
}

impl Owner {
    fn new(root: &str, scope: Scope, assignees: Assignees) -> Self {
        Self {
            rootproject: root.to_owned(),
            project: scope.project,
            package: scope.package,
            assignees,
        }
    }
}

#[derive(Serialize)]
#[serde(rename = "collection")]
struct Collection<'a> {
    #[serde(rename = "owner")]
    owners: &'a [Owner],
    #[serde(rename = "missing_owner")]
    missing: &'a [Owner],
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_fallback_uses_actual_development_project_not_its_parent() {
        let origin = Scope {
            project: "Origin".parse().unwrap(),
            package: Some("example".parse().unwrap()),
        };
        let devel = Scope {
            project: "Parent:Devel".parse().unwrap(),
            package: Some("development".parse().unwrap()),
        };
        let fact = |scope, depth, user: &str| AssignmentFact {
            scope,
            depth,
            assignment: Assignment {
                role: LocalRole::Maintainer,
                party: Party::Person(user.parse().unwrap()),
            },
        };
        let ancestor = fact(
            Scope {
                project: "Parent".parse().unwrap(),
                package: None,
            },
            1,
            "ancestor",
        );
        let local = fact(origin.clone(), 0, "local");
        let (scope, _) = select_binary_scope(
            &[origin.clone(), devel.clone()],
            DEFAULT_ROLES,
            [ancestor, local],
        )
        .unwrap();
        assert_eq!(scope, origin);

        let devel_project = Scope {
            project: devel.project.clone(),
            package: None,
        };
        let (scope, assignees) = select_binary_scope(
            &[origin, devel],
            DEFAULT_ROLES,
            [
                fact(devel_project.clone(), 1, "first"),
                fact(devel_project.clone(), 1, "second"),
                fact(devel_project.clone(), 1, "first"),
            ],
        )
        .unwrap();
        assert_eq!(scope, devel_project);
        assert_eq!(assignees.len(), 2);
    }
}
