//! Visibility-scoped owner and missing-owner facts, independent of XPath search.

mod binary;

pub use binary::{BinaryOwnerCandidate, BinaryOwnerRead, BinaryOwnerRoleFact, OwnerPackage};

use obsr_model::types::{GroupTitle, LocalRole, Login, NameError, PackageName, ProjectName};
use sqlx::PgConnection;

use super::read_snapshot;
use super::visibility::{VISIBLE, viewer_params};
use crate::source::projects::ProjectViewer;

/// The maximum number of facts returned in an owner page.
pub const MAX_OWNER_PAGE_SIZE: u32 = 1_000;

/// An exact root selector for owner facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OwnerTarget<'a> {
    /// A project and the visible ancestors which may supply its owners.
    Project(&'a ProjectName),
    /// Live packages matching this name.
    Package {
        /// Search one exact project, or all visible projects if absent.
        project: Option<&'a ProjectName>,
        /// Exact source package name.
        name: &'a PackageName,
    },
    /// Producers of binaries in current publication snapshots.
    Binary {
        /// Exact publication project; absent searches all visible publications.
        project: Option<&'a ProjectName>,
        /// Exact published binary name, not a filename.
        name: &'a str,
    },
    /// Containers directly assigned to this active user.
    User(&'a Login),
    /// Containers directly assigned to this group with active membership.
    Group(&'a GroupTitle),
}

/// Whether an ownership lookup considers the package's development chain.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Development {
    /// Only consider the original container and its project scopes.
    #[default]
    Ignore,
    /// Follow development links only to live, visible, source-readable packages.
    Follow,
}

/// Offset and maximum size for an owner lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageRequest {
    limit: u32,
    offset: u32,
}

impl PageRequest {
    /// Bounds the page to `1..=MAX_OWNER_PAGE_SIZE` facts.
    ///
    /// # Errors
    ///
    /// Returns [`OwnerError::InvalidPage`] if the limit is outside the supported range.
    pub fn new(limit: u32, offset: u32) -> Result<Self, OwnerError> {
        if !(1..=MAX_OWNER_PAGE_SIZE).contains(&limit) {
            return Err(OwnerError::InvalidPage);
        }
        Ok(Self { limit, offset })
    }
}

impl Default for PageRequest {
    fn default() -> Self {
        Self {
            limit: MAX_OWNER_PAGE_SIZE,
            offset: 0,
        }
    }
}

/// Filters owner facts without changing visibility or owner scope.
#[derive(Debug, Clone, Copy)]
pub struct OwnerOptions<'a> {
    /// Roles to consider. An empty filter includes all local roles.
    pub roles: &'a [LocalRole],
    /// Whether to look for development ownership in addition to the original scope.
    pub development: Development,
    /// Fact pagination.
    pub page: PageRequest,
}

impl Default for OwnerOptions<'_> {
    fn default() -> Self {
        Self {
            roles: &[LocalRole::Maintainer, LocalRole::Bugowner],
            development: Development::default(),
            page: PageRequest::default(),
        }
    }
}

/// A live visible project or source package.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OwnerContainer {
    /// Owning project name.
    pub project: ProjectName,
    /// Source package name; absent for a project.
    pub package: Option<PackageName>,
}

/// The principal to which a local owner role is assigned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerPrincipal {
    /// An active local user.
    User(Login),
    /// A group with at least one active user.
    Group(GroupTitle),
}

/// A matched container and a positive owner assignment on an eligible scope.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OwnerFact {
    /// The original project or source package selected by the lookup.
    pub origin: OwnerContainer,
    /// The publication project, for binary lookups only.
    pub publication_project: Option<ProjectName>,
    /// The project or package on which the role was actually assigned.
    pub scope: OwnerContainer,
    /// Number of development edges from the original package to the candidate.
    pub development_depth: i32,
    /// Assigned local role.
    pub role: LocalRole,
    /// User or group receiving the role.
    pub principal: OwnerPrincipal,
}

/// A stable page of visible owner facts.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OwnerPage<T> {
    /// Facts in deterministic order.
    pub items: Vec<T>,
    /// Whether more facts follow this page.
    pub limited: bool,
}

/// An ownership query failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OwnerError {
    /// Page limit is outside the supported range.
    #[error("invalid owner page limit")]
    InvalidPage,
    /// A stored name did not satisfy the model's constraints.
    #[error(transparent)]
    Name(#[from] NameError),
    /// The database violated an ownership role or assignment invariant.
    #[error("invalid stored owner assignment")]
    InvalidAssignment,
    /// PostgreSQL could not complete the lookup.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// PostgreSQL owner facts repository.
#[derive(Debug, Default, Clone, Copy)]
pub struct PgOwners;

impl PgOwners {
    /// Lists active owner assignments on the selected visible scopes.
    ///
    /// Package and binary lookup returns direct and project-level assignments
    /// independently, including visible ancestor projects. No role or development
    /// precedence is imposed. Binary lookup never uses unpublished artifacts
    /// or resolves ownership through an unreadable producer.
    ///
    /// # Errors
    ///
    /// Returns database and stored-data errors.
    pub async fn owners(
        &self,
        conn: &mut PgConnection,
        viewer: ProjectViewer,
        target: OwnerTarget<'_>,
        options: OwnerOptions<'_>,
    ) -> Result<OwnerPage<OwnerFact>, OwnerError> {
        let (admin, uid) = viewer_params(viewer);
        let Selection {
            seed,
            project,
            name,
            principal,
        } = selection(target);
        let sql =
            format!("{VISIBLE}{ACTIVE_ASSIGNMENTS}, seeds AS ({seed}){OWNER_SCOPES}{OWNER_ROWS}");
        let mut tx = read_snapshot(conn).await?;
        let rows = sqlx::query_as::<_, OwnerRow>(sqlx::AssertSqlSafe(sql))
            .bind(admin)
            .bind(uid)
            .bind(role_names(options.roles))
            .bind(project)
            .bind(name)
            .bind(options.development == Development::Follow)
            .bind(principal)
            .bind(i64::from(options.page.limit) + 1)
            .bind(i64::from(options.page.offset))
            .fetch_all(&mut *tx)
            .await?;
        tx.commit().await?;
        finish_page(rows, options.page, OwnerFact::try_from)
    }

    /// Lists live visible packages with no active assignment for the given roles
    /// on the package itself or on its immediate project.
    ///
    /// Development links and namespace ancestors do not by themselves maintain a
    /// package for this report. An empty role filter includes all local roles.
    ///
    /// # Errors
    ///
    /// Returns database and stored-data errors.
    pub async fn missing_owners(
        &self,
        conn: &mut PgConnection,
        viewer: ProjectViewer,
        project: Option<&ProjectName>,
        roles: &[LocalRole],
        page: PageRequest,
    ) -> Result<OwnerPage<OwnerContainer>, OwnerError> {
        let (admin, uid) = viewer_params(viewer);
        let sql = format!("{VISIBLE}{ACTIVE_ASSIGNMENTS}{MISSING_ROWS}");
        let mut tx = read_snapshot(conn).await?;
        let rows: Vec<(String, String)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(admin)
            .bind(uid)
            .bind(role_names(roles))
            .bind(project.map(ProjectName::as_str))
            .bind(i64::from(page.limit) + 1)
            .bind(i64::from(page.offset))
            .fetch_all(&mut *tx)
            .await?;
        tx.commit().await?;
        finish_page(rows, page, |(project, package)| {
            container(project, Some(package))
        })
    }
}

fn role_names(roles: &[LocalRole]) -> Vec<&'static str> {
    roles.iter().map(|role| role.as_str()).collect()
}

fn finish_page<T, R>(
    mut rows: Vec<R>,
    page: PageRequest,
    convert: impl Fn(R) -> Result<T, OwnerError>,
) -> Result<OwnerPage<T>, OwnerError> {
    let limit = page.limit as usize;
    let limited = rows.len() > limit;
    rows.truncate(limit);
    Ok(OwnerPage {
        items: rows.into_iter().map(convert).collect::<Result<_, _>>()?,
        limited,
    })
}

fn container(project: String, package: Option<String>) -> Result<OwnerContainer, OwnerError> {
    Ok(OwnerContainer {
        project: project.try_into()?,
        package: package.map(PackageName::try_from).transpose()?,
    })
}

#[derive(sqlx::FromRow)]
struct OwnerRow {
    origin_project: String,
    origin_package: Option<String>,
    publication_project: Option<String>,
    scope_project: String,
    scope_package: Option<String>,
    development_depth: i32,
    role: String,
    login: Option<String>,
    title: Option<String>,
}

impl TryFrom<OwnerRow> for OwnerFact {
    type Error = OwnerError;

    fn try_from(row: OwnerRow) -> Result<Self, Self::Error> {
        let (role, principal) = assignment(&row.role, row.login, row.title)?;
        Ok(Self {
            origin: container(row.origin_project, row.origin_package)?,
            publication_project: row
                .publication_project
                .map(ProjectName::try_from)
                .transpose()?,
            scope: container(row.scope_project, row.scope_package)?,
            development_depth: row.development_depth,
            role,
            principal,
        })
    }
}

fn assignment(
    role: &str,
    login: Option<String>,
    title: Option<String>,
) -> Result<(LocalRole, OwnerPrincipal), OwnerError> {
    let role = match role {
        "maintainer" => LocalRole::Maintainer,
        "bugowner" => LocalRole::Bugowner,
        "reviewer" => LocalRole::Reviewer,
        "downloader" => LocalRole::Downloader,
        "reader" => LocalRole::Reader,
        _ => return Err(OwnerError::InvalidAssignment),
    };
    let principal = match (login, title) {
        (Some(login), None) => OwnerPrincipal::User(login.try_into()?),
        (None, Some(title)) => OwnerPrincipal::Group(title.try_into()?),
        _ => return Err(OwnerError::InvalidAssignment),
    };
    Ok((role, principal))
}

struct Selection<'a> {
    seed: &'static str,
    project: Option<&'a str>,
    name: Option<&'a str>,
    principal: Option<&'static str>,
}

fn selection(target: OwnerTarget<'_>) -> Selection<'_> {
    match target {
        OwnerTarget::Project(project) => Selection {
            seed: PROJECT_SEED,
            project: Some(project.as_str()),
            name: None,
            principal: None,
        },
        OwnerTarget::Package { project, name } => Selection {
            seed: PACKAGE_SEED,
            project: project.map(ProjectName::as_str),
            name: Some(name.as_str()),
            principal: None,
        },
        OwnerTarget::Binary { project, name } => Selection {
            seed: BINARY_SEED,
            project: project.map(ProjectName::as_str),
            name: Some(name),
            principal: None,
        },
        OwnerTarget::User(login) => Selection {
            seed: PRINCIPAL_SEED,
            project: None,
            name: Some(login.as_str()),
            principal: Some("user"),
        },
        OwnerTarget::Group(title) => Selection {
            seed: PRINCIPAL_SEED,
            project: None,
            name: Some(title.as_str()),
            principal: Some("group"),
        },
    }
}

const ACTIVE_ASSIGNMENTS: &str = ",
active_assignments AS NOT MATERIALIZED (
    SELECT r.project_id, r.package_id, r.role, u.login, g.title
      FROM role_assignments r
      LEFT JOIN users u ON u.id = r.user_id AND u.suspended_at IS NULL
      LEFT JOIN groups g ON g.id = r.group_id
     WHERE (cardinality($3::text[]) = 0 OR r.role = ANY ($3))
       AND (u.id IS NOT NULL OR EXISTS (
            SELECT 1 FROM group_members m JOIN users member ON member.id = m.user_id
             WHERE m.group_id = g.id AND member.suspended_at IS NULL
       ))
)";

const PROJECT_SEED: &str = "SELECT p.id AS project_id, NULL::bigint AS package_id,
                                  NULL::bigint AS publication_project_id
                             FROM visible_projects p WHERE p.name = $4";

const PACKAGE_SEED: &str = "SELECT p.id AS project_id, k.id AS package_id,
                                  NULL::bigint AS publication_project_id
                             FROM visible_projects p JOIN visible_packages k ON k.project_id = p.id
                            WHERE ($4::text IS NULL OR p.name = $4) AND k.name = $5";

const BINARY_SEED: &str = "SELECT DISTINCT k.project_id, k.id AS package_id,
                                          p.id AS publication_project_id
                             FROM current_published_search_entries e
                             JOIN visible_repositories r ON r.id = e.repository_id
                             JOIN visible_projects p ON p.id = r.project_id
                             JOIN visible_packages k ON k.id = e.package_id AND k.readable
                            WHERE e.kind = 'binary' AND e.name = $5
                              AND ($4::text IS NULL OR p.name = $4)
                              AND (e.path_repository_id IS NULL OR EXISTS (
                                  SELECT 1 FROM visible_repositories path WHERE path.id = e.path_repository_id
                              ))";

const PRINCIPAL_SEED: &str = "SELECT DISTINCT a.project_id, a.package_id,
                                            NULL::bigint AS publication_project_id
                               FROM active_assignments a
                               JOIN visible_projects p ON p.id = a.project_id
                              WHERE $4::text IS NULL
                                AND (($7 = 'user' AND a.login = $5) OR ($7 = 'group' AND a.title = $5))
                                AND (a.package_id IS NULL OR EXISTS (
                                    SELECT 1 FROM visible_packages k WHERE k.id = a.package_id
                                ))";

const OWNER_SCOPES: &str = ",
walk AS (
    WITH RECURSIVE candidates AS (
        SELECT s.project_id AS origin_project_id, s.package_id AS origin_package_id,
               s.publication_project_id, s.project_id, s.package_id, 0 AS development_depth,
               ARRAY[s.package_id] AS seen
          FROM seeds s
        UNION ALL
        SELECT c.origin_project_id, c.origin_package_id, c.publication_project_id,
               target.project_id, target.id, c.development_depth + 1, c.seen || target.id
          FROM candidates c
          JOIN visible_packages source ON source.id = c.package_id
          JOIN visible_packages target ON target.id = source.devel_package_id AND target.readable
         WHERE $6::boolean AND $7::text IS NULL AND NOT target.id = ANY (c.seen)
    )
    SELECT origin_project_id, origin_package_id, publication_project_id,
           project_id, package_id, development_depth FROM candidates
),
scopes AS (
    SELECT * FROM walk
    UNION ALL
    SELECT w.origin_project_id, w.origin_package_id, w.publication_project_id,
           ancestor.id, NULL, w.development_depth
      FROM walk w JOIN visible_projects p ON p.id = w.project_id
      JOIN visible_projects ancestor ON ancestor.id = p.id OR starts_with(p.name, ancestor.name || ':')
     WHERE $7 IS NULL AND (w.package_id IS NOT NULL OR ancestor.id <> p.id)
)";

const OWNER_ROWS: &str = "
SELECT origin.name AS origin_project, origin_package.name AS origin_package,
       publication.name AS publication_project, scope.name AS scope_project,
       scope_package.name AS scope_package, s.development_depth, a.role, a.login, a.title
  FROM scopes s
  JOIN active_assignments a ON a.project_id = s.project_id AND a.package_id IS NOT DISTINCT FROM s.package_id
  JOIN visible_projects origin ON origin.id = s.origin_project_id
  LEFT JOIN visible_packages origin_package ON origin_package.id = s.origin_package_id
  LEFT JOIN visible_projects publication ON publication.id = s.publication_project_id
  JOIN visible_projects scope ON scope.id = s.project_id
  LEFT JOIN visible_packages scope_package ON scope_package.id = s.package_id
 WHERE ($7 IS NULL OR ($7 = 'user' AND a.login = $5::text) OR ($7 = 'group' AND a.title = $5))
 ORDER BY origin.name, origin_package.name, publication.name, s.development_depth,
          scope_package.name NULLS LAST, length(scope.name) DESC, scope.name,
          a.role, a.login, a.title
 LIMIT $8 OFFSET $9";

const MISSING_ROWS: &str = "
SELECT p.name, k.name
  FROM visible_packages k JOIN visible_projects p ON p.id = k.project_id
 WHERE ($4::text IS NULL OR p.name = $4)
   AND NOT EXISTS (
       SELECT 1 FROM active_assignments a
        WHERE a.project_id = p.id AND (a.package_id IS NULL OR a.package_id = k.id)
   )
 ORDER BY p.name, k.name
 LIMIT $5 OFFSET $6";

#[cfg(test)]
mod tests {
    use super::{OwnerError, assignment};

    #[test]
    fn owner_assignment_rejects_unknown_role() {
        assert!(matches!(
            assignment("unknown", Some("alice".into()), None),
            Err(OwnerError::InvalidAssignment)
        ));
    }

    #[test]
    fn owner_assignment_requires_exactly_one_principal() {
        assert!(matches!(
            assignment("maintainer", None, None),
            Err(OwnerError::InvalidAssignment)
        ));
        assert!(matches!(
            assignment("maintainer", Some("alice".into()), Some("owners".into())),
            Err(OwnerError::InvalidAssignment)
        ));
    }
}
