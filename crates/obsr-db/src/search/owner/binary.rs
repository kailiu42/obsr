use std::collections::BTreeMap;

use obsr_model::types::{LocalRole, PackageName, ProjectName};
use sqlx::{PgConnection, PgTransaction};

use super::{
    ACTIVE_ASSIGNMENTS, BINARY_SEED, Development, OwnerContainer, OwnerError, OwnerPage,
    OwnerPrincipal, PageRequest, PgOwners, ProjectViewer, VISIBLE, assignment, container,
    finish_page, read_snapshot, role_names, viewer_params,
};

/// The stable identity and names of a live, visible, source-readable package.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OwnerPackage {
    /// Immutable database identity, not reused when the package is recreated.
    pub package_id: i64,
    /// Project containing the package.
    pub project: ProjectName,
    /// Source package name.
    pub package: PackageName,
}

/// A current publication and its actual producer, independent of owner assignments.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BinaryOwnerCandidate {
    /// Project in which the artifact is published; may differ from the producer's project.
    pub publication_project: ProjectName,
    /// Source package identified by the publication entry's stable producer ID.
    pub producer: OwnerPackage,
    /// Terminal development package, if following the entire visible chain succeeded.
    pub development: Option<OwnerPackage>,
}

/// An active role on a page package or one of its visible project scopes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BinaryOwnerRoleFact {
    /// ID of the producer or terminal development package this assignment applies to.
    pub package_id: i64,
    /// Container on which the role was assigned.
    pub scope: OwnerContainer,
    /// Assigned local role.
    pub role: LocalRole,
    /// User or group receiving the role.
    pub principal: OwnerPrincipal,
}

/// One binary candidate page with role reads pinned to the same database snapshot.
#[derive(Debug)]
pub struct BinaryOwnerRead<'conn> {
    tx: PgTransaction<'conn>,
    viewer: ProjectViewer,
    candidates: OwnerPage<BinaryOwnerCandidate>,
}

impl PgOwners {
    /// Lists live, source-readable producers of the exact binary in current publications.
    ///
    /// An absent publication project searches all visible publications. Candidates
    /// are deduplicated by publication project and producer ID, then ordered by
    /// publication project name, producer project name, package name and ID.
    /// Missing assignments do not affect inclusion.
    ///
    /// # Errors
    ///
    /// Returns database and stored-name errors.
    pub async fn binary_candidates(
        &self,
        conn: &mut PgConnection,
        viewer: ProjectViewer,
        name: &str,
        publication_project: Option<&ProjectName>,
        development: Development,
        page: PageRequest,
    ) -> Result<OwnerPage<BinaryOwnerCandidate>, OwnerError> {
        self.read_binary_candidates(conn, viewer, name, publication_project, development, page)
            .await?
            .finish()
            .await
    }

    /// Opens a read-only snapshot for a binary candidate page and its optional role pages.
    ///
    /// Use this instead of a separate ownership query when assignments must
    /// describe the same publication and development state as the candidates.
    ///
    /// # Errors
    ///
    /// Returns database and stored-name errors.
    pub async fn read_binary_candidates<'conn>(
        &self,
        conn: &'conn mut PgConnection,
        viewer: ProjectViewer,
        name: &str,
        publication_project: Option<&ProjectName>,
        development: Development,
        page: PageRequest,
    ) -> Result<BinaryOwnerRead<'conn>, OwnerError> {
        let (admin, uid) = viewer_params(viewer);
        let sql = format!("{VISIBLE}, seeds AS ({BINARY_SEED}){CANDIDATES}");
        let mut tx = read_snapshot(conn).await?;
        let rows: Vec<(String, i64, String, String)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(admin)
            .bind(uid)
            // Keep the project and name at $4 and $5 for the shared binary seed.
            .bind(i64::from(page.limit) + 1)
            .bind(publication_project.map(ProjectName::as_str))
            .bind(name)
            .bind(i64::from(page.offset))
            .fetch_all(&mut *tx)
            .await?;
        let mut candidates = finish_page(rows, page, |(publication, id, project, package)| {
            Ok(BinaryOwnerCandidate {
                publication_project: publication.try_into()?,
                producer: owner_package(id, project, package)?,
                development: None,
            })
        })?;
        if development == Development::Follow && !candidates.items.is_empty() {
            let ids: Vec<_> = candidates
                .items
                .iter()
                .map(|candidate| candidate.producer.package_id)
                .collect();
            let sql = format!("{VISIBLE}{TERMINAL_DEVELOPMENT}");
            let terminals: Vec<(i64, i64, String, String)> =
                sqlx::query_as(sqlx::AssertSqlSafe(sql))
                    .bind(admin)
                    .bind(uid)
                    .bind(&ids)
                    .bind(MAX_DEVELOPMENT_HOPS)
                    .fetch_all(&mut *tx)
                    .await?;
            let terminals: BTreeMap<_, _> = terminals
                .into_iter()
                .map(|(origin, id, project, package)| {
                    Ok((origin, owner_package(id, project, package)?))
                })
                .collect::<Result<_, OwnerError>>()?;
            for candidate in &mut candidates.items {
                candidate.development = terminals.get(&candidate.producer.package_id).cloned();
            }
        }
        Ok(BinaryOwnerRead {
            tx,
            viewer,
            candidates,
        })
    }
}

impl BinaryOwnerRead<'_> {
    /// Borrows the candidate page for this snapshot.
    pub fn candidates(&self) -> &OwnerPage<BinaryOwnerCandidate> {
        &self.candidates
    }

    /// Lists positive role facts for only this page's producers and development terminals.
    ///
    /// Includes package assignments and assignments on visible project scopes,
    /// with no precedence imposed. An empty role filter includes all local roles.
    /// Role pagination is independent: a package absent from a truncated role
    /// page may have assignments on later pages.
    ///
    /// # Errors
    ///
    /// Returns database and stored-data errors.
    pub async fn roles(
        &mut self,
        roles: &[LocalRole],
        page: PageRequest,
    ) -> Result<OwnerPage<BinaryOwnerRoleFact>, OwnerError> {
        if self.candidates.items.is_empty() {
            return Ok(OwnerPage {
                items: Vec::new(),
                limited: false,
            });
        }
        let ids: Vec<_> = self
            .candidates
            .items
            .iter()
            .flat_map(|candidate| {
                std::iter::once(&candidate.producer).chain(candidate.development.as_ref())
            })
            .map(|package| package.package_id)
            .collect();
        let (admin, uid) = viewer_params(self.viewer);
        let sql = format!("{VISIBLE}{ACTIVE_ASSIGNMENTS}{ROLES}");
        let rows: Vec<RoleRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(admin)
            .bind(uid)
            .bind(role_names(roles))
            .bind(&ids)
            .bind(i64::from(page.limit) + 1)
            .bind(i64::from(page.offset))
            .fetch_all(&mut *self.tx)
            .await?;
        finish_page(rows, page, |row| {
            let (role, principal) = assignment(&row.role, row.login, row.title)?;
            Ok(BinaryOwnerRoleFact {
                package_id: row.package_id,
                scope: container(row.project, row.package)?,
                role,
                principal,
            })
        })
    }

    /// Closes the read-only snapshot and returns the candidate page.
    ///
    /// # Errors
    ///
    /// Returns a database error if the transaction could not be closed successfully.
    pub async fn finish(self) -> Result<OwnerPage<BinaryOwnerCandidate>, OwnerError> {
        self.tx.commit().await?;
        Ok(self.candidates)
    }
}

fn owner_package(id: i64, project: String, package: String) -> Result<OwnerPackage, OwnerError> {
    Ok(OwnerPackage {
        package_id: id,
        project: project.try_into()?,
        package: package.try_into()?,
    })
}

#[derive(sqlx::FromRow)]
struct RoleRow {
    package_id: i64,
    project: String,
    package: Option<String>,
    role: String,
    login: Option<String>,
    title: Option<String>,
}

const CANDIDATES: &str = "
SELECT publication.name, k.id, producer.name, k.name
  FROM seeds s
  JOIN projects publication ON publication.id = s.publication_project_id
  JOIN projects producer ON producer.id = s.project_id
  JOIN packages k ON k.id = s.package_id
 ORDER BY publication.name, producer.name, k.name, k.id
 LIMIT $3 OFFSET $6";

// Same budget as source branch development resolution. A package at the limit
// qualifies only if it has no further configured edge.
const MAX_DEVELOPMENT_HOPS: i32 = 64;

const TERMINAL_DEVELOPMENT: &str = ",
walk AS (
    WITH RECURSIVE hops AS (
        SELECT DISTINCT id AS origin_id, id, 0 AS depth, ARRAY[id] AS seen
          FROM unnest($3::bigint[]) origins(id)
        UNION ALL
        SELECT h.origin_id, target.id, h.depth + 1, h.seen || target.id
          FROM hops h
          JOIN visible_packages source ON source.id = h.id
          JOIN visible_projects p ON p.id = source.project_id
          JOIN visible_packages target ON target.readable AND target.id = COALESCE(
              source.devel_package_id,
              (SELECT k.id FROM visible_packages k
                WHERE k.project_id = p.devel_project_id AND k.name = source.name)
          )
         WHERE h.depth < $4 AND NOT target.id = ANY (h.seen)
    )
    SELECT origin_id, id FROM hops WHERE depth > 0
)
SELECT w.origin_id, k.id, p.name, k.name
  FROM walk w
  JOIN visible_packages k ON k.id = w.id
  JOIN visible_projects p ON p.id = k.project_id
 WHERE k.devel_package_id IS NULL AND p.devel_project_id IS NULL";

const ROLES: &str = ",
selected AS (
    SELECT k.id, k.project_id, k.name AS package, p.name AS project
      FROM visible_packages k JOIN visible_projects p ON p.id = k.project_id
     WHERE k.id = ANY ($4::bigint[]) AND k.readable
),
scopes AS (
    SELECT s.id AS package_id, s.project_id, s.id AS scope_package_id, s.project, s.package
      FROM selected s
    UNION ALL
    SELECT s.id, p.id, NULL, p.name, NULL
      FROM selected s JOIN visible_projects p
        ON p.id = s.project_id OR starts_with(s.project, p.name || ':')
)
SELECT s.package_id, s.project, s.package, a.role, a.login, a.title
  FROM scopes s
  JOIN active_assignments a
    ON a.project_id = s.project_id AND a.package_id IS NOT DISTINCT FROM s.scope_package_id
 ORDER BY s.package_id, s.package NULLS LAST, length(s.project) DESC, s.project,
          a.role, a.login, a.title
 LIMIT $5 OFFSET $6";
