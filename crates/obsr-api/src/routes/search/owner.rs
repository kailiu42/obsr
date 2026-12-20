mod budget;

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
        BinaryOwnerRead, Development, MAX_OWNER_PAGE_SIZE, OwnerContainer, OwnerFact, OwnerOptions,
        OwnerPackage, OwnerPage, OwnerPrincipal, OwnerTarget, PageRequest, PgOwners,
    },
    source::{
        attributes::{AttributeError, PgAttributes},
        packages::{PackageError, PackageRepository, PgPackages},
        projects::{PageLimit, PgProjects, ProjectError, ProjectRepository, ProjectViewer},
    },
};
use obsr_model::types::{GroupTitle, LocalRole, Login, PackageName, ProjectName};
use serde::{Serialize, Serializer};
use sqlx::{Connection, PgConnection};

use self::budget::OwnerBudget;
use super::params::Params;
use crate::{
    app::AppState,
    authz::{Denial, PackageRead, Subject},
    error::ApiError,
    source::{invalid, project_viewer},
    xml,
};

const ROOT_ATTRIBUTE: &str = "OBS:OwnerRootProject";
const DEFAULT_ROLES: &[LocalRole] = &[LocalRole::Maintainer, LocalRole::Bugowner];

/// Finds owners or unowned packages using only viewer-scoped ownership facts.
pub(super) async fn search(
    state: &AppState,
    subject: &Subject,
    missing: bool,
    params: &Params,
) -> Result<Response, ApiError> {
    let viewer = project_viewer(subject);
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
        OwnerBudget::new(state.owner_search),
    )
    .await?;
    let roots = catalog.roots(project.as_ref(), attribute)?;

    let rows = match selector {
        Selector::Missing => {
            missing_owners(&mut conn, viewer, &mut catalog, &roots, &options).await?
        }
        Selector::Binary(binary) => {
            binary_owners(&mut conn, subject, &mut catalog, &roots, &options, binary).await?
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
    let rows = match selector {
        Selector::User(_) | Selector::Group(_) => &rows,
        _ => options.page(&rows, matches!(selector, Selector::Binary(_))),
    };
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
    budget: OwnerBudget,
}

impl Catalog {
    async fn load(
        conn: &mut PgConnection,
        viewer: ProjectViewer,
        attribute: &str,
        explicit: bool,
        budget: OwnerBudget,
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
            budget,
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
            self.budget.charge_project()?;
            let linked = match self.links.entry(name.clone()) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(match PgProjects.load_meta(conn, id).await {
                        Ok(meta) => meta
                            .links
                            .into_iter()
                            .map(|link| link.project)
                            .filter(|project| self.visible.contains_key(project))
                            .collect(),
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
        &mut self,
        conn: &mut PgConnection,
        project: &ProjectName,
        package: &PackageName,
    ) -> Result<bool, ApiError> {
        self.budget.charge_lookup()?;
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

impl From<OwnerPackage> for Scope {
    fn from(package: OwnerPackage) -> Self {
        Self {
            project: package.project,
            package: Some(package.package),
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
            assignment: Assignment::new(fact.role, fact.principal),
        },
    )
}

#[derive(Default)]
struct FactPages {
    offset: u32,
}

impl FactPages {
    fn request(&self, budget: &OwnerBudget) -> Result<PageRequest, ApiError> {
        // Ask for one excess fact so an exact fit can still succeed.
        let limit = budget
            .fact_rows_left()
            .saturating_add(1)
            .min(MAX_OWNER_PAGE_SIZE);
        PageRequest::new(limit, self.offset).map_err(ApiError::internal)
    }

    fn accept<T>(
        &mut self,
        budget: &mut OwnerBudget,
        page: &OwnerPage<T>,
    ) -> Result<bool, ApiError> {
        budget.charge_facts(page.items.len())?;
        if page.limited {
            // A continuing page can only be as large as MAX_OWNER_PAGE_SIZE:
            // any smaller request asks for more rows than the remaining budget.
            self.offset = self
                .offset
                .checked_add(MAX_OWNER_PAGE_SIZE)
                .ok_or_else(|| ApiError::internal("owner fact offset exceeds storage range"))?;
        }
        Ok(page.limited)
    }
}

async fn visit_owners(
    conn: &mut PgConnection,
    viewer: ProjectViewer,
    target: OwnerTarget<'_>,
    roles: &[LocalRole],
    development: Development,
    budget: &mut OwnerBudget,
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
                    page: pages.request(budget)?,
                },
            )
            .await
            .map_err(ApiError::internal)?;
        let more = pages.accept(budget, &page)?;
        page.items.into_iter().for_each(&mut visit);
        if !more {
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
        visit_owners(
            conn,
            viewer,
            target,
            roles,
            development,
            &mut catalog.budget,
            |fact| {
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
            },
        )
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

struct PrincipalPage {
    offset: usize,
    remaining: Option<usize>,
}

impl PrincipalPage {
    fn extend<T, U>(
        &mut self,
        rows: &mut Vec<U>,
        mut matches: impl Iterator<Item = T>,
        build: impl FnMut(T) -> U,
    ) {
        self.offset -= matches.by_ref().take(self.offset).count();
        let start = rows.len();
        rows.extend(
            matches
                .take(self.remaining.unwrap_or(usize::MAX))
                .map(build),
        );
        if let Some(remaining) = &mut self.remaining {
            *remaining -= rows.len() - start;
        }
    }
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
        &mut catalog.budget,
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
    let mut page = PrincipalPage {
        offset: options.offset,
        remaining: match options.limit {
            Limit::Count(count) => Some(count),
            Limit::Default | Limit::All | Limit::Deepest => None,
        },
    };
    // An unbounded page keeps every match after the offset. The work budgets
    // bound fan-out by max_fact_rows * max_projects, not by response bytes.
    let mut rows = Vec::new();
    for root in roots {
        // Even when the page is full, expanding later roots must enforce the budget.
        let projects = catalog.expand(conn, root).await?;
        if page.remaining == Some(0) {
            continue;
        }
        let roles = options.roles(catalog.marker(root));
        for project in projects {
            if let Some(packages) = facts.get(&project) {
                let matches = packages
                    .iter()
                    .filter(|(_, assigned)| roles.iter().any(|role| assigned.contains(role)));
                page.extend(&mut rows, matches, |(package, _)| {
                    Owner::new(
                        root.as_str(),
                        Scope {
                            project: project.clone(),
                            package: package.clone(),
                        },
                        Assignees::new(),
                    )
                });
                if page.remaining == Some(0) {
                    break;
                }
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
                    .missing_owners(
                        conn,
                        viewer,
                        Some(project),
                        roles,
                        pages.request(&catalog.budget)?,
                    )
                    .await
                    .map_err(ApiError::internal)?;
                let more = pages.accept(&mut catalog.budget, &page)?;
                missing.extend(page.items.into_iter().filter_map(|item| item.package));
                if !more {
                    break;
                }
            }
            if projects.len() > 1 {
                let mut after = None;
                loop {
                    let limit = catalog
                        .budget
                        .fact_rows_left()
                        .clamp(1, u32::from(PageLimit::MAX));
                    let limit = PageLimit::new(limit as u16).expect("clamped to a valid page size");
                    let page = PgPackages
                        .list_live_names_page(conn, catalog.visible[project], after.as_ref(), limit)
                        .await
                        .map_err(ApiError::internal)?;
                    catalog
                        .budget
                        .charge_facts(page.items.len() + usize::from(page.next_after.is_some()))?;
                    maintained.extend(
                        page.items
                            .into_iter()
                            .filter(|name| !missing.contains(name)),
                    );
                    let Some(cursor) = page.next_after else { break };
                    after = Some(cursor);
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
    subject: &Subject,
    catalog: &mut Catalog,
    roots: &[ProjectName],
    options: &Options,
    binary: &str,
) -> Result<Vec<Owner>, ApiError> {
    let viewer = project_viewer(subject);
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
            let mut candidate_pages = FactPages::default();
            loop {
                let mut read = PgOwners
                    .read_binary_candidates(
                        conn,
                        viewer,
                        binary,
                        Some(&project),
                        development,
                        candidate_pages.request(&catalog.budget)?,
                    )
                    .await
                    .map_err(ApiError::internal)?;
                let more = candidate_pages.accept(&mut catalog.budget, read.candidates())?;
                let facts = binary_role_pages(&mut read, roles, &mut catalog.budget).await?;
                let page = read.finish().await.map_err(ApiError::internal)?;
                for candidate in page.items {
                    let producer = candidate.producer;
                    if is_patchinfo(&producer.package) || !checked.insert(producer.package_id) {
                        continue;
                    }
                    let owner = if roles.is_empty() {
                        Some((
                            candidate.development.unwrap_or(producer).into(),
                            Assignees::new(),
                        ))
                    } else {
                        let owner = candidate
                            .development
                            .as_ref()
                            .and_then(|package| published_scope(package, &facts))
                            .or_else(|| published_scope(&producer, &facts));
                        if owner.is_some() {
                            owner
                        } else {
                            linked_owner(
                                conn,
                                subject,
                                catalog,
                                &mut checked,
                                &producer,
                                BinaryPolicy {
                                    roles,
                                    development,
                                    deepest_only,
                                },
                            )
                            .await?
                        }
                    };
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
                if !more {
                    break;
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

type BinaryFacts = HashMap<i64, BTreeMap<Scope, Assignees>>;

async fn binary_role_pages(
    read: &mut BinaryOwnerRead<'_>,
    roles: &[LocalRole],
    budget: &mut OwnerBudget,
) -> Result<BinaryFacts, ApiError> {
    let mut facts = BinaryFacts::new();
    if roles.is_empty() || read.candidates().items.is_empty() {
        return Ok(facts);
    }
    let mut pages = FactPages::default();
    loop {
        let page = read
            .roles(roles, pages.request(budget)?)
            .await
            .map_err(ApiError::internal)?;
        let more = pages.accept(budget, &page)?;
        for fact in page.items {
            facts
                .entry(fact.package_id)
                .or_default()
                .entry(fact.scope.into())
                .or_default()
                .insert(Assignment::new(fact.role, fact.principal));
        }
        if !more {
            return Ok(facts);
        }
    }
}

fn immediate_scope(
    project: &ProjectName,
    package: &PackageName,
    scopes: &BTreeMap<Scope, Assignees>,
) -> Option<(Scope, Assignees)> {
    scopes
        .iter()
        .filter(|(scope, _)| {
            &scope.project == project && scope.package.as_ref().is_none_or(|name| name == package)
        })
        .max_by_key(|(scope, _)| scope.package.is_some())
        .map(|(scope, assignees)| (scope.clone(), assignees.clone()))
}

fn published_scope(package: &OwnerPackage, facts: &BinaryFacts) -> Option<(Scope, Assignees)> {
    immediate_scope(
        &package.project,
        &package.package,
        facts.get(&package.package_id)?,
    )
}

#[derive(Clone, Copy)]
struct BinaryPolicy<'a> {
    roles: &'a [LocalRole],
    development: Development,
    deepest_only: bool,
}

async fn linked_owner(
    conn: &mut PgConnection,
    subject: &Subject,
    catalog: &mut Catalog,
    checked: &mut HashSet<i64>,
    producer: &OwnerPackage,
    policy: BinaryPolicy<'_>,
) -> Result<Option<(Scope, Assignees)>, ApiError> {
    let mut owner = None;
    for project in catalog
        .expand(conn, &producer.project)
        .await?
        .into_iter()
        .skip(1)
    {
        let package = &producer.package;
        catalog.budget.charge_lookup()?;
        let Some(id) = subject.readable_package(conn, &project, package).await? else {
            continue;
        };
        if !checked.insert(id) {
            continue;
        }
        let terminal = if policy.development == Development::Follow {
            linked_development(conn, subject, catalog, &project, package, id).await?
        } else {
            None
        };
        let mut found = None;
        if let Some((project, package, id)) = terminal {
            found = linked_scope(
                conn,
                subject,
                (&project, &package, id),
                policy.roles,
                &mut catalog.budget,
            )
            .await?;
        }
        if found.is_none() {
            found = linked_scope(
                conn,
                subject,
                (&project, package, id),
                policy.roles,
                &mut catalog.budget,
            )
            .await?;
        }
        if found.is_some() {
            owner = found;
            if !policy.deepest_only {
                break;
            }
        }
    }
    Ok(owner)
}

async fn linked_scope(
    conn: &mut PgConnection,
    subject: &Subject,
    package: (&ProjectName, &PackageName, i64),
    roles: &[LocalRole],
    budget: &mut OwnerBudget,
) -> Result<Option<(Scope, Assignees)>, ApiError> {
    let (project, name, id) = package;
    let mut scopes = BTreeMap::<Scope, Assignees>::new();
    visit_owners(
        conn,
        project_viewer(subject),
        OwnerTarget::Package {
            project: Some(project),
            name,
        },
        roles,
        Development::Ignore,
        budget,
        |fact| {
            let (_, fact) = split_fact(fact);
            scopes
                .entry(fact.scope)
                .or_default()
                .insert(fact.assignment);
        },
    )
    .await?;
    let owner = immediate_scope(project, name, &scopes);
    if owner.is_some() {
        budget.charge_lookup()?;
        if subject.readable_package(conn, project, name).await? != Some(id) {
            return Ok(None);
        }
    }
    Ok(owner)
}

async fn linked_development(
    conn: &mut PgConnection,
    subject: &Subject,
    catalog: &mut Catalog,
    project: &ProjectName,
    package: &PackageName,
    id: i64,
) -> Result<Option<(ProjectName, PackageName, i64)>, ApiError> {
    // Match the publication path: an invisible explicit target acts like no
    // edge. Unlike OBS's visibility check, source-read denial stops the walk.
    const MAX_HOPS: usize = 64;
    let mut seen = HashSet::from([id]);
    let (mut project, mut package, mut id) = (project.clone(), package.clone(), id);
    for depth in 0..=MAX_HOPS {
        catalog.budget.charge_lookup()?;
        let explicit = match PgPackages.load_meta(conn, id).await {
            Ok(meta) => meta.fields.devel_package,
            Err(PackageError::NotFound) => return Ok(None),
            Err(error) => return Err(ApiError::internal(error)),
        };
        let next = if let Some(target) = explicit {
            catalog.budget.charge_lookup()?;
            match subject
                .package_read(conn, &target.project, &target.package)
                .await?
            {
                PackageRead::Readable(id) => Some((target.project, Some(target.package), id)),
                PackageRead::Denied => break,
                PackageRead::Hidden | PackageRead::Absent => None,
            }
        } else {
            None
        };
        let (next_project, next_package, next_id) = match next {
            Some(next) => next,
            None => {
                let Some(&project_id) = catalog.visible.get(&project) else {
                    return Ok(None);
                };
                catalog.budget.charge_lookup()?;
                let target = match PgProjects.load_meta(conn, project_id).await {
                    Ok(meta) => meta.fields.devel_project,
                    Err(ProjectError::NotFound) => return Ok(None),
                    Err(error) => return Err(ApiError::internal(error)),
                };
                let Some(target) = target else {
                    break;
                };
                catalog.budget.charge_lookup()?;
                match subject.package_read(conn, &target, &package).await? {
                    PackageRead::Readable(id) => (target, None, id),
                    PackageRead::Absent => return Ok(None),
                    PackageRead::Hidden | PackageRead::Denied => break,
                }
            }
        };
        if depth == MAX_HOPS || !seen.insert(next_id) {
            return Ok(None);
        }
        (project, id) = (next_project, next_id);
        if let Some(name) = next_package {
            package = name;
        }
    }
    Ok((seen.len() > 1).then_some((project, package, id)))
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Assignment {
    role: LocalRole,
    party: Party,
}

impl Assignment {
    fn new(role: LocalRole, principal: OwnerPrincipal) -> Self {
        let party = match principal {
            OwnerPrincipal::User(name) => Party::Person(name),
            OwnerPrincipal::Group(name) => Party::Group(name),
        };
        Self { role, party }
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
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
    fn principal_page_only_builds_matches_in_the_window() {
        for (offset, remaining, expected) in [
            (1, Some(2), &[(0, 1), (1, 0)][..]),
            (2, Some(1), &[(1, 0)][..]),
            (4, Some(1), &[][..]),
            (usize::MAX, Some(usize::MAX), &[][..]),
            (3, None, &[(1, 1)][..]),
        ] {
            let mut page = PrincipalPage { offset, remaining };
            let mut rows = Vec::new();
            let mut builds = 0;
            for root in 0..2 {
                page.extend(&mut rows, 0..2, |package| {
                    builds += 1;
                    (root, package)
                });
            }
            assert_eq!(rows, expected, "offset={offset}, limit={remaining:?}");
            assert_eq!(
                builds,
                expected.len(),
                "offset={offset}, limit={remaining:?}"
            );
        }
    }

    #[test]
    fn binary_does_not_use_ownership_from_a_namespace_ancestor() {
        let project = "Parent:Devel".parse().unwrap();
        let package = "development".parse().unwrap();
        let assignments = |user: &str| {
            Assignees::from([Assignment::new(
                LocalRole::Maintainer,
                OwnerPrincipal::User(user.parse().unwrap()),
            )])
        };
        let ancestor = Scope {
            project: "Parent".parse().unwrap(),
            package: None,
        };
        let mut scopes = BTreeMap::from([(ancestor, assignments("ancestor"))]);
        assert!(immediate_scope(&project, &package, &scopes).is_none());
        let devel_project = Scope {
            project,
            package: None,
        };
        scopes.insert(devel_project.clone(), assignments("local"));
        let (scope, _) = immediate_scope(&devel_project.project, &package, &scopes).unwrap();
        assert_eq!(scope, devel_project);
    }
}
