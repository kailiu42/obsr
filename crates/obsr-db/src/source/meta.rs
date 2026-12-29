//! Normalized repository, flag, and role metadata for projects and packages.

use std::collections::{BTreeMap, HashMap, HashSet, hash_map::Entry};
use std::num::TryFromIntError;

use futures_util::TryStreamExt as _;
use obsr_model::types::{
    Arch, BlockMode, FlagKind, FlagState, GroupTitle, LinkedBuildMode, LocalRole, Login, NameError,
    ProjectName, Prp, RebuildMode, RepoName,
};
use sqlx::{PgConnection, PgTransaction};

use super::release_targets;
use crate::error::constraint;

/// A project's metadata children other than project links.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProjectMetaChildren {
    /// Build repositories defined by this project.
    pub repositories: Vec<RepositorySpec>,
    /// Manual release destinations in declaration order per source repository.
    pub release_targets: BTreeMap<RepoName, Vec<Prp>>,
    /// Ordered flag rules.
    pub flags: Vec<FlagSpec>,
    /// User role assignments.
    pub people: Vec<PersonSpec>,
    /// Group role assignments.
    pub groups: Vec<GroupSpec>,
}

impl ProjectMetaChildren {
    pub(super) fn repository_targets(&self) -> impl Iterator<Item = &Prp> {
        self.repositories
            .iter()
            .flat_map(|repo| repo.paths.iter().map(|path| &path.target))
            .chain(self.release_targets.values().flatten())
    }
}

/// A package's metadata children.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageMetaChildren {
    /// Ordered flag rules.
    pub flags: Vec<FlagSpec>,
    /// User role assignments.
    pub people: Vec<PersonSpec>,
    /// Group role assignments.
    pub groups: Vec<GroupSpec>,
}

/// Build settings and children of a named repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositorySpec {
    /// Case-sensitive name within the owning project.
    pub name: RepoName,
    /// How far source changes propagate rebuilds.
    pub rebuild: Option<RebuildMode>,
    /// Which unfinished dependencies block builds.
    pub block: Option<BlockMode>,
    /// Which linked packages are built.
    pub linked_build: Option<LinkedBuildMode>,
    /// Repository references in declaration order within each kind.
    pub paths: Vec<RepositoryPathSpec>,
    /// Build architectures in declaration order.
    pub architectures: Vec<Arch>,
}

/// A path or host-system entry in a build repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryPathSpec {
    /// How the target repository is used.
    pub kind: RepositoryPathKind,
    /// The target project and repository.
    pub target: Prp,
}

/// How a repository uses another repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepositoryPathKind {
    /// Dependency search path.
    Path,
    /// Host repository for cross builds.
    HostSystem,
}

impl RepositoryPathKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::HostSystem => "hostsystem",
        }
    }

    pub(crate) fn from_wire(wire: String) -> Result<Self, MetaError> {
        match wire.as_str() {
            "path" => Ok(Self::Path),
            "hostsystem" => Ok(Self::HostSystem),
            _ => Err(MetaError::InvalidPathKind(wire)),
        }
    }
}

/// One rule for a project or package flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlagSpec {
    /// The behavior governed by this rule.
    pub kind: FlagKind,
    /// Whether the behavior is enabled or disabled.
    pub state: FlagState,
    /// Restriction to a named repository of the owning project.
    pub repository: Option<RepoName>,
    /// Restriction to a named architecture.
    pub arch: Option<Arch>,
}

/// A local role granted to a user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonSpec {
    /// The exact login of the user.
    pub login: Login,
    /// The granted local role.
    pub role: LocalRole,
}

/// A local role granted to a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupSpec {
    /// The group title; lookup is case-insensitive and reads use the stored spelling.
    pub title: GroupTitle,
    /// The granted local role.
    pub role: LocalRole,
}

/// Failure to read or replace project or package metadata children.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MetaError {
    /// No user has the specified login.
    #[error("unknown user {0}")]
    UnknownUser(Login),
    /// No group matches the specified title.
    #[error("unknown group {0}")]
    UnknownGroup(GroupTitle),
    /// A repository named by a path, release target, or flag could not be resolved.
    #[error("unknown repository {0}")]
    UnknownRepository(RepoName),
    /// The named architecture is not registered.
    #[error("unknown architecture {0}")]
    UnknownArch(Arch),
    /// The replacement declares the same repository twice.
    #[error("repository {0} is declared more than once")]
    RepositoryExists(RepoName),
    /// A retained reference prevents an omitted repository from being removed.
    #[error("an omitted repository is still in use")]
    RepositoryInUse,
    /// A target occurs more than once for the same repository and path kind.
    #[error("duplicate repository path")]
    DuplicatePath,
    /// The same manual release destination occurs more than once for a repository.
    #[error("duplicate repository release target")]
    DuplicateReleaseTarget,
    /// An architecture occurs more than once in a repository.
    #[error("duplicate repository architecture")]
    DuplicateArch,
    /// A flag kind and scope occurs more than once.
    #[error("duplicate flag scope")]
    DuplicateFlag,
    /// The same local role is granted to the same principal more than once.
    #[error("duplicate role assignment")]
    DuplicateRoleAssignment,
    /// An ordered collection does not fit in database positions.
    #[error("too many metadata entries")]
    TooManyEntries(#[from] TryFromIntError),
    /// A stored name is invalid.
    #[error("invalid metadata name")]
    InvalidName(#[from] NameError),
    /// A stored setting is invalid.
    #[error("invalid metadata setting")]
    InvalidSetting(#[from] serde_json::Error),
    /// A stored path kind is invalid.
    #[error("invalid repository path kind {0}")]
    InvalidPathKind(String),
    /// A database operation failed.
    #[error("metadata database operation failed")]
    Database(#[from] sqlx::Error),
}

pub(crate) async fn replace_project_children(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    children: &ProjectMetaChildren,
    external_targets: &HashMap<&Prp, i64>,
) -> Result<(), MetaError> {
    replace_repositories(tx, project_id, children, external_targets).await?;
    replace_assignments(
        tx,
        project_id,
        None,
        &children.flags,
        &children.people,
        &children.groups,
    )
    .await
}

pub(crate) async fn replace_package_children(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    package_id: i64,
    children: &PackageMetaChildren,
) -> Result<(), MetaError> {
    replace_assignments(
        tx,
        project_id,
        Some(package_id),
        &children.flags,
        &children.people,
        &children.groups,
    )
    .await
}

pub(super) async fn lock_external_targets<'a>(
    tx: &mut PgTransaction<'_>,
    project_name: &str,
    targets: impl Iterator<Item = &'a Prp>,
) -> Result<HashMap<&'a Prp, i64>, MetaError> {
    let mut ids = HashMap::new();
    for target in targets {
        if target.project().as_str() == project_name {
            continue;
        }
        let Entry::Vacant(entry) = ids.entry(target) else {
            continue;
        };
        let id = sqlx::query_scalar!(
            "SELECT repo.id FROM repositories repo JOIN projects project ON project.id = repo.project_id
                 WHERE project.name = $1 AND project.deleted_at IS NULL AND repo.name = $2
                 FOR KEY SHARE OF project",
            target.project().as_str(),
            target.repository().as_str(),
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(|| MetaError::UnknownRepository(target.repository().clone()))?;
        entry.insert(id);
    }
    Ok(ids)
}

async fn replace_repositories(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    children: &ProjectMetaChildren,
    external_targets: &HashMap<&Prp, i64>,
) -> Result<(), MetaError> {
    let repositories = &children.repositories;
    let mut seen = HashSet::with_capacity(repositories.len());
    for repository in repositories {
        if !seen.insert(&repository.name) {
            return Err(MetaError::RepositoryExists(repository.name.clone()));
        }
    }
    for source in children.release_targets.keys() {
        if !seen.contains(source) {
            return Err(MetaError::UnknownRepository(source.clone()));
        }
    }

    let mut retained_ids = Vec::with_capacity(repositories.len());
    for repository in repositories {
        let id = sqlx::query_scalar!(
            "INSERT INTO repositories (project_id, name, rebuild, block, linkedbuild)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT ON CONSTRAINT repositories_project_name_key
             DO UPDATE SET rebuild = EXCLUDED.rebuild, block = EXCLUDED.block,
                           linkedbuild = EXCLUDED.linkedbuild
             RETURNING id",
            project_id,
            repository.name.as_str(),
            repository.rebuild.map(RebuildMode::as_str),
            repository.block.map(BlockMode::as_str),
            repository.linked_build.map(LinkedBuildMode::as_str),
        )
        .fetch_one(&mut **tx)
        .await?;
        retained_ids.push(id);
    }

    // Drop old outgoing references first so only references outside this replacement can
    // prevent an omitted repository from being removed.
    sqlx::query!(
        "DELETE FROM repository_paths path USING repositories repo
         WHERE path.repository_id = repo.id AND repo.project_id = $1",
        project_id,
    )
    .execute(&mut **tx)
    .await?;
    release_targets::delete_outgoing(tx, project_id).await?;
    sqlx::query!(
        "DELETE FROM repositories WHERE project_id = $1 AND NOT (id = ANY($2))",
        project_id,
        &retained_ids,
    )
    .execute(&mut **tx)
    .await
    .map_err(|error| match constraint(&error) {
        Some("repository_paths_target_fk" | "repository_release_targets_target_fk") => {
            MetaError::RepositoryInUse
        }
        _ => error.into(),
    })?;
    for (repository, id) in repositories.iter().zip(retained_ids) {
        for kind in [RepositoryPathKind::Path, RepositoryPathKind::HostSystem] {
            for (position, path) in repository
                .paths
                .iter()
                .filter(|path| path.kind == kind)
                .enumerate()
            {
                let position = i32::try_from(position)?;
                let target_id =
                    resolve_repository_target(tx, project_id, &path.target, external_targets)
                        .await?;
                insert_path(tx, id, position, path, target_id).await?;
            }
        }
        if let Some(targets) = children.release_targets.get(&repository.name) {
            for (position, target) in targets.iter().enumerate() {
                let position = i32::try_from(position)?;
                let target_id =
                    resolve_repository_target(tx, project_id, target, external_targets).await?;
                release_targets::insert(tx, id, position, target_id, target).await?;
            }
        }
        replace_architectures(tx, id, &repository.architectures).await?;
    }
    Ok(())
}

async fn replace_architectures(
    tx: &mut PgTransaction<'_>,
    repository_id: i64,
    architectures: &[Arch],
) -> Result<(), MetaError> {
    let mut seen = HashSet::with_capacity(architectures.len());
    let mut names = Vec::with_capacity(architectures.len());
    for name in architectures.iter().map(Arch::as_str) {
        if !seen.insert(name) {
            return Err(MetaError::DuplicateArch);
        }
        names.push(name);
    }
    // Preserve retained parent rows: a cascade should only invalidate baselines
    // for architectures actually removed. Positions are checked at statement end,
    // allowing a retained architecture to take a removed or reordered one's position.
    let unknown: Option<String> = sqlx::query_scalar(
        "WITH desired AS MATERIALIZED (
             SELECT arch, (position - 1)::integer AS position
             FROM unnest($2::text[]) WITH ORDINALITY AS input(arch, position)
         ), unknown AS MATERIALIZED (
             SELECT d.arch FROM desired d
             WHERE NOT EXISTS (SELECT FROM architectures a WHERE a.name = d.arch)
             ORDER BY d.position LIMIT 1
         ), removed AS (
             DELETE FROM repository_architectures
             WHERE repository_id = $1 AND NOT (arch = ANY($2))
               AND NOT EXISTS (SELECT FROM unknown)
         ), saved AS (
             INSERT INTO repository_architectures (repository_id, arch, position)
             SELECT $1, arch, position FROM desired WHERE NOT EXISTS (SELECT FROM unknown)
             ON CONFLICT (repository_id, arch) DO UPDATE SET position = EXCLUDED.position
             WHERE repository_architectures.position <> EXCLUDED.position
         )
         SELECT arch FROM unknown",
    )
    .bind(repository_id)
    .bind(&names)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(name) = unknown {
        return Err(MetaError::UnknownArch(name.parse()?));
    }
    Ok(())
}

async fn resolve_repository_target(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    target: &Prp,
    external_targets: &HashMap<&Prp, i64>,
) -> Result<i64, MetaError> {
    if let Some(&id) = external_targets.get(target) {
        return Ok(id);
    }
    // A local repository can have been created by this replacement.
    sqlx::query_scalar!(
        "SELECT id FROM repositories WHERE project_id = $1 AND name = $2",
        project_id,
        target.repository().as_str(),
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| MetaError::UnknownRepository(target.repository().clone()))
}

async fn insert_path(
    tx: &mut PgTransaction<'_>,
    repository_id: i64,
    position: i32,
    path: &RepositoryPathSpec,
    target_id: i64,
) -> Result<(), MetaError> {
    sqlx::query!(
        "INSERT INTO repository_paths (repository_id, kind, position, target_repository_id)
         VALUES ($1, $2, $3, $4)",
        repository_id,
        path.kind.as_str(),
        position,
        target_id,
    )
    .execute(&mut **tx)
    .await
    .map_err(|error| match constraint(&error) {
        Some("repository_paths_target_fk") => {
            MetaError::UnknownRepository(path.target.repository().clone())
        }
        Some("repository_paths_target_key") => MetaError::DuplicatePath,
        _ => error.into(),
    })?;
    Ok(())
}

async fn replace_assignments(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    package_id: Option<i64>,
    flags: &[FlagSpec],
    people: &[PersonSpec],
    groups: &[GroupSpec],
) -> Result<(), MetaError> {
    sqlx::query!(
        "DELETE FROM flags WHERE project_id = $1 AND package_id IS NOT DISTINCT FROM $2",
        project_id,
        package_id,
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query!(
        "DELETE FROM role_assignments
         WHERE project_id = $1 AND package_id IS NOT DISTINCT FROM $2",
        project_id,
        package_id,
    )
    .execute(&mut **tx)
    .await?;
    for (position, flag) in flags.iter().enumerate() {
        insert_flag(tx, project_id, package_id, i32::try_from(position)?, flag).await?;
    }
    for person in people {
        let inserted = sqlx::query!(
            "INSERT INTO role_assignments (project_id, package_id, role, user_id)
             SELECT $1, $2, $3, id FROM users WHERE login = $4",
            project_id,
            package_id,
            person.role.as_str(),
            person.login.as_str(),
        )
        .execute(&mut **tx)
        .await
        .map_err(|error| match constraint(&error) {
            Some("role_assignments_user_fk") => MetaError::UnknownUser(person.login.clone()),
            Some("role_assignments_principal_key") => MetaError::DuplicateRoleAssignment,
            _ => error.into(),
        })?;
        if inserted.rows_affected() == 0 {
            return Err(MetaError::UnknownUser(person.login.clone()));
        }
    }
    for group in groups {
        let inserted = sqlx::query!(
            "INSERT INTO role_assignments (project_id, package_id, role, group_id)
             SELECT $1, $2, $3, id FROM groups WHERE title = $4",
            project_id,
            package_id,
            group.role.as_str(),
            group.title.as_str(),
        )
        .execute(&mut **tx)
        .await
        .map_err(|error| match constraint(&error) {
            Some("role_assignments_group_fk") => MetaError::UnknownGroup(group.title.clone()),
            Some("role_assignments_principal_key") => MetaError::DuplicateRoleAssignment,
            _ => error.into(),
        })?;
        if inserted.rows_affected() == 0 {
            return Err(MetaError::UnknownGroup(group.title.clone()));
        }
    }
    Ok(())
}

async fn insert_flag(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    package_id: Option<i64>,
    position: i32,
    flag: &FlagSpec,
) -> Result<(), MetaError> {
    let inserted = sqlx::query!(
        "INSERT INTO flags (project_id, package_id, kind, state, repository, arch, position)
         SELECT $1, $2, $3, $4, $5, $6, $7
         WHERE $5::text IS NULL OR EXISTS (
             SELECT 1 FROM repositories WHERE project_id = $1 AND name = $5
         )",
        project_id,
        package_id,
        flag.kind.as_str(),
        flag.state.as_str(),
        flag.repository.as_ref().map(RepoName::as_str),
        flag.arch.as_ref().map(Arch::as_str),
        position,
    )
    .execute(&mut **tx)
    .await
    .map_err(|error| match constraint(&error) {
        Some("flags_scope_key") => MetaError::DuplicateFlag,
        Some("flags_arch_fk") => match &flag.arch {
            Some(arch) => MetaError::UnknownArch(arch.clone()),
            None => error.into(),
        },
        _ => error.into(),
    })?;
    if inserted.rows_affected() == 0
        && let Some(repository) = &flag.repository
    {
        return Err(MetaError::UnknownRepository(repository.clone()));
    }
    Ok(())
}

pub(crate) async fn load_project_children(
    conn: &mut PgConnection,
    project_id: i64,
) -> Result<ProjectMetaChildren, MetaError> {
    let repositories = load_repositories(conn, project_id).await?;
    let release_targets = release_targets::load_project(conn, project_id).await?;
    let PackageMetaChildren {
        flags,
        people,
        groups,
    } = load_assignments(conn, project_id, None).await?;
    Ok(ProjectMetaChildren {
        repositories,
        release_targets,
        flags,
        people,
        groups,
    })
}

pub(crate) async fn load_package_children(
    conn: &mut PgConnection,
    project_id: i64,
    package_id: i64,
) -> Result<PackageMetaChildren, MetaError> {
    load_assignments(conn, project_id, Some(package_id)).await
}

async fn load_repositories(
    conn: &mut PgConnection,
    project_id: i64,
) -> Result<Vec<RepositorySpec>, MetaError> {
    let rows = sqlx::query!(
        r#"SELECT repo.name, repo.rebuild, repo.block, repo.linkedbuild,
                  ARRAY(SELECT arch FROM repository_architectures
                        WHERE repository_id = repo.id ORDER BY position) AS "architectures!",
                  paths.kinds AS "path_kinds!", paths.projects AS "path_projects!",
                  paths.repositories AS "path_repositories!"
           FROM repositories repo
           CROSS JOIN LATERAL (
               SELECT coalesce(array_agg(path.kind ORDER BY path.kind DESC, path.position), '{}') AS kinds,
                      coalesce(array_agg(project.name ORDER BY path.kind DESC, path.position), '{}') AS projects,
                      coalesce(array_agg(target.name ORDER BY path.kind DESC, path.position), '{}') AS repositories
               FROM repository_paths path
               JOIN repositories target ON target.id = path.target_repository_id
               JOIN projects project ON project.id = target.project_id
               WHERE path.repository_id = repo.id
           ) paths
           WHERE repo.project_id = $1 ORDER BY repo.name DESC"#,
        project_id,
    )
    .fetch_all(conn)
    .await?;

    rows.into_iter()
        .map(|row| {
            let paths = row
                .path_kinds
                .into_iter()
                .zip(row.path_projects)
                .zip(row.path_repositories)
                .map(|((kind, project), repository)| {
                    Ok(RepositoryPathSpec {
                        kind: RepositoryPathKind::from_wire(kind)?,
                        target: Prp::new(
                            ProjectName::try_from(project)?,
                            RepoName::try_from(repository)?,
                        ),
                    })
                })
                .collect::<Result<_, MetaError>>()?;
            Ok(RepositorySpec {
                name: row.name.try_into()?,
                rebuild: row
                    .rebuild
                    .map(|value| serde_json::from_value(value.into()))
                    .transpose()?,
                block: row
                    .block
                    .map(|value| serde_json::from_value(value.into()))
                    .transpose()?,
                linked_build: row
                    .linkedbuild
                    .map(|value| serde_json::from_value(value.into()))
                    .transpose()?,
                paths,
                architectures: row
                    .architectures
                    .into_iter()
                    .map(Arch::try_from)
                    .collect::<Result<_, _>>()?,
            })
        })
        .collect()
}

async fn load_assignments(
    conn: &mut PgConnection,
    project_id: i64,
    package_id: Option<i64>,
) -> Result<PackageMetaChildren, MetaError> {
    let flags = sqlx::query!(
        "SELECT kind, state, repository, arch FROM flags
         WHERE project_id = $1 AND package_id IS NOT DISTINCT FROM $2 ORDER BY position",
        project_id,
        package_id,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|row| decode_flag(row.kind, row.state, row.repository, row.arch))
    .collect::<Result<_, MetaError>>()?;

    let people = sqlx::query!(
        "SELECT assignment.role, account.login
         FROM role_assignments assignment JOIN users account ON account.id = assignment.user_id
         WHERE assignment.project_id = $1 AND assignment.package_id IS NOT DISTINCT FROM $2
         ORDER BY assignment.role, account.login",
        project_id,
        package_id,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|row| decode_person(row.login, row.role))
    .collect::<Result<_, MetaError>>()?;

    let groups = sqlx::query!(
        r#"SELECT assignment.role, "group".title
           FROM role_assignments assignment JOIN groups "group" ON "group".id = assignment.group_id
           WHERE assignment.project_id = $1 AND assignment.package_id IS NOT DISTINCT FROM $2
           ORDER BY assignment.role, "group".title"#,
        project_id,
        package_id,
    )
    .fetch_all(conn)
    .await?
    .into_iter()
    .map(|row| decode_group(row.title, row.role))
    .collect::<Result<_, MetaError>>()?;

    Ok(PackageMetaChildren {
        flags,
        people,
        groups,
    })
}

pub(super) async fn load_package_children_batch(
    conn: &mut PgConnection,
    project_id: i64,
    ids: &[i64],
) -> Result<HashMap<i64, PackageMetaChildren>, MetaError> {
    let mut children: HashMap<i64, PackageMetaChildren> = HashMap::new();
    {
        let mut rows = sqlx::query!(
            r#"SELECT package_id AS "package_id!", kind, state, repository, arch FROM flags
               WHERE project_id = $1 AND package_id = ANY($2) ORDER BY package_id, position"#,
            project_id,
            ids,
        )
        .fetch(&mut *conn);
        while let Some(row) = rows.try_next().await? {
            children
                .entry(row.package_id)
                .or_default()
                .flags
                .push(decode_flag(row.kind, row.state, row.repository, row.arch)?);
        }
    }
    {
        let mut rows = sqlx::query!(
            r#"SELECT assignment.package_id AS "package_id!", assignment.role, account.login
               FROM role_assignments assignment JOIN users account ON account.id = assignment.user_id
               WHERE assignment.project_id = $1 AND assignment.package_id = ANY($2)
               ORDER BY assignment.package_id, assignment.role, account.login"#,
            project_id,
            ids,
        )
        .fetch(&mut *conn);
        while let Some(row) = rows.try_next().await? {
            children
                .entry(row.package_id)
                .or_default()
                .people
                .push(decode_person(row.login, row.role)?);
        }
    }
    let mut rows = sqlx::query!(
        r#"SELECT assignment.package_id AS "package_id!", assignment.role, "group".title
           FROM role_assignments assignment JOIN groups "group" ON "group".id = assignment.group_id
           WHERE assignment.project_id = $1 AND assignment.package_id = ANY($2)
           ORDER BY assignment.package_id, assignment.role, "group".title"#,
        project_id,
        ids,
    )
    .fetch(conn);
    while let Some(row) = rows.try_next().await? {
        children
            .entry(row.package_id)
            .or_default()
            .groups
            .push(decode_group(row.title, row.role)?);
    }
    Ok(children)
}

fn decode_person(login: String, role: String) -> Result<PersonSpec, MetaError> {
    Ok(PersonSpec {
        login: login.try_into()?,
        role: serde_json::from_value(role.into())?,
    })
}

fn decode_group(title: String, role: String) -> Result<GroupSpec, MetaError> {
    Ok(GroupSpec {
        title: title.try_into()?,
        role: serde_json::from_value(role.into())?,
    })
}

pub(crate) fn decode_flag(
    kind: String,
    state: String,
    repository: Option<String>,
    arch: Option<String>,
) -> Result<FlagSpec, MetaError> {
    Ok(FlagSpec {
        kind: serde_json::from_value(kind.into())?,
        state: serde_json::from_value(state.into())?,
        repository: repository.map(RepoName::try_from).transpose()?,
        arch: arch.map(Arch::try_from).transpose()?,
    })
}
