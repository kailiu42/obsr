//! Project identity, fixed shard placement, metadata, and soft deletion.

use std::collections::HashMap;
use std::future::Future;

use obsr_model::scm::ScmUrl;
use obsr_model::types::{Login, NameError, ProjectKind, ProjectName};
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::Visibility;
use super::meta::{self, MetaError, ProjectMetaChildren};
use super::references::{self, DetachedReferrers, ProjectReferrers};
use super::scm::{self, queue::ScmError};
use crate::advisory;
use crate::error::{constraint, sqlstate};
use crate::storage::{ShardError, resolve_project_shards};

pub(crate) const PROJECT_NAME_LOCK: &str = "source-project-name";

/// A project record. IDs distinguish different incarnations of a reused name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    /// Stable row identity.
    pub id: i64,
    /// Case-sensitive project name.
    pub name: ProjectName,
    /// Source storage selected at creation.
    pub src_shard_id: i64,
    /// Repository storage selected at creation.
    pub repo_shard_id: i64,
    /// Deletion time, if this incarnation is archived.
    pub deleted_at: Option<OffsetDateTime>,
}

/// Authorization context for listing live projects.
///
/// The caller's authorization layer must select the viewer and reject suspended
/// users first. Staff and moderators are represented as ordinary users.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectViewer {
    /// A viewer without an authenticated identity.
    Anonymous,
    /// An authenticated viewer without global administrator privileges.
    User {
        /// The authenticated user's database ID.
        user_id: i64,
    },
    /// A viewer authorized as a global administrator by the caller.
    Admin,
}

/// Number of items requested per page, from 1 through 500.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageLimit(u16);

impl PageLimit {
    /// Largest accepted page size.
    pub const MAX: u16 = 500;

    /// Rejects zero and oversized requests rather than silently clamping them.
    #[must_use]
    pub fn new(limit: u16) -> Option<Self> {
        (1..=Self::MAX).contains(&limit).then_some(Self(limit))
    }

    pub(crate) fn get(self) -> u16 {
        self.0
    }
}

/// Filters applied before taking a page of visible projects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProjectListQuery<'a> {
    /// Case-insensitive literal substring of name or title. Empty matches all.
    pub search: Option<&'a str>,
    /// Exclude names matching this PostgreSQL ARE. Blank or `None` lists all
    /// visible names, as for the Web UI's `all=true`.
    pub exclude_pattern: Option<&'a str>,
    /// Exclusive bytewise lower bound, even if that project no longer exists.
    pub after: Option<&'a ProjectName>,
    /// Maximum number of results.
    pub limit: PageLimit,
}

/// Display fields of a visible project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectSummary {
    /// Live project name.
    pub name: ProjectName,
    /// Display title, possibly empty.
    pub title: String,
}

struct ProjectSummaryRow {
    name: String,
    title: String,
}

/// A page in bytewise name order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectPage {
    /// Matching live projects.
    pub items: Vec<ProjectSummary>,
    /// Last returned name if another match exists, otherwise `None`.
    pub next_after: Option<ProjectName>,
}

struct ProjectRow {
    id: i64,
    name: String,
    src_shard_id: i64,
    repo_shard_id: i64,
    deleted_at: Option<OffsetDateTime>,
}

impl TryFrom<ProjectRow> for Project {
    type Error = NameError;

    fn try_from(row: ProjectRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            name: row.name.try_into()?,
            src_shard_id: row.src_shard_id,
            repo_shard_id: row.repo_shard_id,
            deleted_at: row.deleted_at,
        })
    }
}

/// The fields stored on the project row itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectFields {
    /// Maintenance classification.
    pub kind: ProjectKind,
    /// Display title.
    pub title: String,
    /// Display description.
    pub description: String,
    /// Optional project homepage.
    pub url: Option<String>,
    /// Name of the development project.
    pub devel_project: Option<ProjectName>,
}

impl Default for ProjectFields {
    fn default() -> Self {
        Self {
            kind: ProjectKind::Standard,
            title: String::new(),
            description: String::new(),
            url: None,
            devel_project: None,
        }
    }
}

/// Controls which revision components are inherited through a project link.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum LinkRevisionMode {
    /// Apply normal OBS behavior.
    #[default]
    Standard,
    /// Remove inherited revision extensions.
    Unextend,
    /// Extend the inherited revision.
    Extend,
}

impl LinkRevisionMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Unextend => "unextend",
            Self::Extend => "extend",
        }
    }
}

/// A link to a project by its live name at write time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectLinkSpec {
    /// The target project.
    pub project: ProjectName,
    /// Inherited revision behavior.
    pub vrevmode: LinkRevisionMode,
}

/// Replaceable project metadata; link order is significant.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ProjectMetaSpec {
    /// Fields on the project row.
    pub fields: ProjectFields,
    /// Links, in declaration order.
    pub links: Vec<ProjectLinkSpec>,
    /// Repositories, manual release targets, flags, and local role assignments.
    pub children: ProjectMetaChildren,
    /// Direct project-wide Git source; package registrations are independent.
    pub scmsync: Option<ScmUrl>,
}

/// Errors from project storage.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProjectError {
    /// PostgreSQL rejected the configured exclusion expression.
    #[error("invalid project exclusion pattern: {message}")]
    InvalidExcludePattern {
        /// PostgreSQL's regular expression diagnostic.
        message: String,
    },
    /// PostgreSQL text cannot represent a NUL byte.
    #[error("project search contains a NUL byte")]
    InvalidSearch,
    /// A live project already uses the name.
    #[error("project name already exists")]
    ProjectExists,
    /// The requested live or deleted record was not found.
    #[error("project not found")]
    NotFound,
    /// The project has at least one live local package.
    #[error("project is not empty")]
    NotEmpty,
    /// The deletion operation requires a fresh snapshot after locking.
    #[error(
        "project deletion checks and reference detachment require a read committed transaction"
    )]
    RequiresReadCommitted,
    /// The referenced project does not exist.
    #[error("unknown project {0}")]
    UnknownProject(ProjectName),
    /// A link to the same project occurs more than once.
    #[error("duplicate project link")]
    DuplicateLink,
    /// A name or shard update was rejected.
    #[error("project name and shards are immutable")]
    Immutable,
    /// A project was assigned a shard of the wrong kind.
    #[error("project shard does not match its storage kind")]
    ShardKindMismatch,
    /// A row contained a value violating the domain contract.
    #[error("invalid stored project metadata")]
    InvalidMetadata,
    /// A row contained an invalid name.
    #[error(transparent)]
    Name(#[from] NameError),
    /// Shard selection failed.
    #[error(transparent)]
    Shard(#[from] ShardError),
    /// Replacing or reading the normalized metadata failed.
    #[error(transparent)]
    Meta(#[from] MetaError),
    /// Replacing the project-wide source failed.
    #[error(transparent)]
    Scm(ScmError),
    /// Other database errors.
    #[error(transparent)]
    Database(sqlx::Error),
}

impl From<sqlx::Error> for ProjectError {
    fn from(error: sqlx::Error) -> Self {
        match constraint(&error) {
            Some("projects_live_name_key") => Self::ProjectExists,
            Some("project_links_target_key") => Self::DuplicateLink,
            Some("projects_immutable") => Self::Immutable,
            Some("projects_src_shard_fk" | "projects_repo_shard_fk") => Self::ShardKindMismatch,
            _ => Self::Database(error),
        }
    }
}

impl From<ScmError> for ProjectError {
    fn from(error: ScmError) -> Self {
        match error {
            ScmError::Database(error) => Self::Database(error),
            ScmError::NotFound => Self::NotFound,
            other => Self::Scm(other),
        }
    }
}

fn listing_error(error: sqlx::Error) -> ProjectError {
    if sqlstate(&error).as_deref() == Some("2201B")
        && let sqlx::Error::Database(db) = &error
    {
        return ProjectError::InvalidExcludePattern {
            message: db.message().to_owned(),
        };
    }
    error.into()
}

/// Checks a project name filter using PostgreSQL ARE syntax, without translating
/// MySQL `RLIKE` (ICU) patterns. For instance, `\b` denotes backspace rather
/// than a word boundary, and ICU named groups are unsupported.
///
/// # Errors
///
/// Returns [`ProjectError::InvalidExcludePattern`] for a malformed expression,
/// or a database error if the validation query fails.
pub async fn validate_exclude_pattern(
    conn: &mut PgConnection,
    pattern: &str,
) -> Result<(), ProjectError> {
    // A generic plan may never evaluate the filter on an empty result set.
    sqlx::query_scalar!(r#"SELECT '' COLLATE "C" ~ $1"#, pattern)
        .fetch_one(conn)
        .await
        .map_err(listing_error)?;
    Ok(())
}

/// Builds the home project name without looking up or creating a project.
///
/// # Errors
///
/// Returns a name error if this login cannot form a valid project name.
pub fn home_project_name(login: &Login) -> Result<ProjectName, NameError> {
    format!("home:{login}").try_into()
}

/// Project storage in a caller-owned transaction.
///
/// Roll back the transaction if a write fails. Use a repeatable-read transaction
/// when metadata loaded in multiple statements must reflect a single snapshot.
pub trait ProjectRepository: Sync {
    /// Creates a live project and fixes both shard assignments.
    fn create(
        &self,
        tx: &mut PgTransaction<'_>,
        name: &ProjectName,
    ) -> impl Future<Output = Result<Project, ProjectError>> + Send;

    /// Looks up the current live incarnation by name.
    fn get_by_name(
        &self,
        conn: &mut PgConnection,
        name: &ProjectName,
    ) -> impl Future<Output = Result<Option<Project>, ProjectError>> + Send;

    /// Lists projects in bytewise name order, breaking ties by ID.
    fn list(
        &self,
        conn: &mut PgConnection,
        visibility: Visibility,
    ) -> impl Future<Output = Result<Vec<Project>, ProjectError>> + Send;

    /// Lists live projects visible to the viewer in bytewise name and ID order.
    ///
    /// Any project-level `access` disable hides the project, even if scoped to
    /// a repository or architecture. Admins and holders of any role on that
    /// project (directly or through a group) can see it. Neither package scope
    /// nor parent projects affect visibility.
    ///
    /// This follows upstream OBS `RelationshipsFinder#disabled_projects_query`
    /// and `Relationship.forbidden_project_ids`, except that a hidden project
    /// with no role assignments remains hidden from non-admins.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails or a stored row is invalid.
    fn list_visible(
        &self,
        conn: &mut PgConnection,
        viewer: ProjectViewer,
    ) -> impl Future<Output = Result<Vec<Project>, ProjectError>> + Send;

    /// Lists summaries with the same visibility predicate as [`Self::list_visible`].
    /// Keep both predicates in sync. Live names are unique, so a recreated name
    /// at the cursor does not reappear even though its ID has changed.
    ///
    /// # Errors
    ///
    /// Rejects NUL in search and invalid exclusion expressions, and propagates
    /// database and stored name errors.
    fn list_visible_page(
        &self,
        conn: &mut PgConnection,
        viewer: ProjectViewer,
        query: &ProjectListQuery<'_>,
    ) -> impl Future<Output = Result<ProjectPage, ProjectError>> + Send;

    /// Locks a live project for changes until the caller ends the transaction.
    fn lock(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
    ) -> impl Future<Output = Result<Project, ProjectError>> + Send;

    /// Replaces project metadata atomically with the caller's transaction.
    ///
    /// Supplying a project SCM URL requires a READ COMMITTED transaction.
    /// Omitting the URL removes the project-wide registration.
    ///
    /// When updating `_meta`, also append its XML snapshot with
    /// [`super::meta_revisions::MetaRevisionRepository::commit`] in the same transaction.
    fn replace_meta(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
        spec: &ProjectMetaSpec,
    ) -> impl Future<Output = Result<(), ProjectError>> + Send;

    /// Loads metadata for a live project.
    fn load_meta(
        &self,
        conn: &mut PgConnection,
        id: i64,
    ) -> impl Future<Output = Result<ProjectMetaSpec, ProjectError>> + Send;

    /// Locks a live project and lists the references relevant to deletion policy.
    ///
    /// Waits for concurrent restores of referring projects and packages and
    /// target packages before reading live references. Keep the locks through
    /// the deletion decision, detach and archive by using the same transaction.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectError::RequiresReadCommitted`] outside READ COMMITTED,
    /// [`ProjectError::NotFound`] if the project is not live, or a query error.
    /// Concurrent deletes can deadlock; retry the whole transaction on SQLSTATE `40P01`.
    fn deletion_referrers(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
    ) -> impl Future<Output = Result<ProjectReferrers, ProjectError>> + Send;

    /// Locks a live project and rewrites external references before archiving it.
    ///
    /// Does not apply deletion policy. References within the project are retained.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectError::RequiresReadCommitted`] outside READ COMMITTED,
    /// [`ProjectError::NotFound`] if the project is not live, or a write error.
    /// Concurrent deletes can deadlock; retry the whole transaction on SQLSTATE `40P01`.
    fn detach_referrers(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
    ) -> impl Future<Output = Result<DetachedReferrers, ProjectError>> + Send;

    /// Archives a project and its currently live packages, preserving history.
    ///
    /// Does not check or detach external references.
    fn soft_delete(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
    ) -> impl Future<Output = Result<(), ProjectError>> + Send;

    /// Archives only the project identified by `id` if it has no live local packages.
    ///
    /// Holds the project lock against package creation and restoration until the
    /// caller ends the transaction. Archived and inherited packages do not count.
    /// Does not check or detach external references.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectError::RequiresReadCommitted`] outside READ COMMITTED,
    /// [`ProjectError::NotFound`] if the project is not live, or
    /// [`ProjectError::NotEmpty`] without modifying rows if a live local package
    /// exists. Propagates query and write errors.
    fn soft_delete_if_empty(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
    ) -> impl Future<Output = Result<(), ProjectError>> + Send;

    /// Restores a project and just the packages archived by its deletion.
    fn undelete(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
    ) -> impl Future<Output = Result<(), ProjectError>> + Send;
}

/// Stateless PostgreSQL project repository.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgProjects;

impl ProjectRepository for PgProjects {
    async fn create(
        &self,
        tx: &mut PgTransaction<'_>,
        name: &ProjectName,
    ) -> Result<Project, ProjectError> {
        // Source readers also lock missing names: a new ancestor can change
        // inherited signing and authorization without changing a descendant row.
        advisory::xact_lock(tx, PROJECT_NAME_LOCK, name.as_str()).await?;
        let (src_shard_id, repo_shard_id) = resolve_project_shards(tx, name).await?;
        let id = sqlx::query_scalar!(
            "INSERT INTO projects (name, src_shard_id, repo_shard_id)
             VALUES ($1, $2, $3) RETURNING id",
            name.as_str(),
            src_shard_id,
            repo_shard_id,
        )
        .fetch_one(&mut **tx)
        .await?;
        Ok(Project {
            id,
            name: name.clone(),
            src_shard_id,
            repo_shard_id,
            deleted_at: None,
        })
    }

    async fn get_by_name(
        &self,
        conn: &mut PgConnection,
        name: &ProjectName,
    ) -> Result<Option<Project>, ProjectError> {
        sqlx::query_as!(
            ProjectRow,
            "SELECT id, name, src_shard_id, repo_shard_id, deleted_at
             FROM projects WHERE name = $1 AND deleted_at IS NULL",
            name.as_str(),
        )
        .fetch_optional(conn)
        .await?
        .map(Project::try_from)
        .transpose()
        .map_err(ProjectError::from)
    }

    async fn list(
        &self,
        conn: &mut PgConnection,
        visibility: Visibility,
    ) -> Result<Vec<Project>, ProjectError> {
        sqlx::query_as!(
            ProjectRow,
            "SELECT id, name, src_shard_id, repo_shard_id, deleted_at FROM projects
             WHERE $1 OR deleted_at IS NULL ORDER BY name, id",
            visibility == Visibility::IncludeDeleted,
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(|row| Ok(row.try_into()?))
        .collect()
    }

    async fn list_visible(
        &self,
        conn: &mut PgConnection,
        viewer: ProjectViewer,
    ) -> Result<Vec<Project>, ProjectError> {
        let user_id = match viewer {
            ProjectViewer::Anonymous => None,
            ProjectViewer::User { user_id } => Some(user_id),
            ProjectViewer::Admin => return self.list(conn, Visibility::Live).await,
        };

        sqlx::query_as!(
            ProjectRow,
            "SELECT p.id, p.name, p.src_shard_id, p.repo_shard_id, p.deleted_at
             FROM projects p
             WHERE p.deleted_at IS NULL
               AND NOT EXISTS (
                   SELECT 1 FROM flags f
                   WHERE f.project_id = p.id AND f.package_id IS NULL
                     AND f.kind = 'access' AND f.state = 'disable'
                     AND NOT EXISTS (
                         SELECT 1 FROM role_assignments ra
                         WHERE ra.project_id = f.project_id AND ra.package_id IS NULL
                           AND ra.user_id = $1
                     )
                     AND NOT EXISTS (
                         SELECT 1 FROM role_assignments ra
                         JOIN group_members gm ON gm.group_id = ra.group_id
                         WHERE ra.project_id = f.project_id AND ra.package_id IS NULL
                           AND gm.user_id = $1
                     )
               )
             ORDER BY p.name, p.id",
            user_id,
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(|row| Ok(row.try_into()?))
        .collect()
    }

    async fn list_visible_page(
        &self,
        conn: &mut PgConnection,
        viewer: ProjectViewer,
        query: &ProjectListQuery<'_>,
    ) -> Result<ProjectPage, ProjectError> {
        let search = query.search.filter(|s| !s.is_empty());
        if search.is_some_and(|s| s.contains('\0')) {
            return Err(ProjectError::InvalidSearch);
        }
        let exclude = query.exclude_pattern.filter(|s| !s.trim().is_empty());
        if let Some(pattern) = exclude {
            validate_exclude_pattern(conn, pattern).await?;
        }
        let user_id = match viewer {
            ProjectViewer::User { user_id } => Some(user_id),
            ProjectViewer::Anonymous | ProjectViewer::Admin => None,
        };
        let limit = query.limit.0;
        let mut rows = sqlx::query_as!(
            ProjectSummaryRow,
            r#"SELECT p.name, p.title FROM projects p
               WHERE p.deleted_at IS NULL
                 AND p.name > COALESCE($1, '')
                 AND ($2::text IS NULL
                      OR strpos(lower(p.name), lower($2 COLLATE "C")) > 0
                      OR strpos(lower(p.title COLLATE "und-x-icu"), lower($2 COLLATE "und-x-icu")) > 0)
                 AND ($3::text IS NULL OR p.name !~ $3)
                 AND ($4 OR NOT EXISTS (
                     SELECT 1 FROM flags f
                     WHERE f.project_id = p.id AND f.package_id IS NULL
                       AND f.kind = 'access' AND f.state = 'disable'
                       AND NOT EXISTS (
                           SELECT 1 FROM role_assignments ra
                           WHERE ra.project_id = f.project_id AND ra.package_id IS NULL
                             AND ra.user_id = $5
                       )
                       AND NOT EXISTS (
                           SELECT 1 FROM role_assignments ra
                           JOIN group_members gm ON gm.group_id = ra.group_id
                           WHERE ra.project_id = f.project_id AND ra.package_id IS NULL
                             AND gm.user_id = $5
                       )
                 ))
               ORDER BY p.name, p.id LIMIT $6"#,
            query.after.map(ProjectName::as_str),
            search,
            exclude,
            viewer == ProjectViewer::Admin,
            user_id,
            i64::from(limit) + 1,
        )
        .fetch_all(conn)
        .await
        .map_err(listing_error)?;

        let has_more = rows.len() > usize::from(limit);
        rows.truncate(usize::from(limit));
        let items = rows
            .into_iter()
            .map(|row| {
                Ok(ProjectSummary {
                    name: row.name.try_into()?,
                    title: row.title,
                })
            })
            .collect::<Result<Vec<_>, NameError>>()?;
        let next_after = if has_more {
            items.last().map(|item| item.name.clone())
        } else {
            None
        };
        Ok(ProjectPage { items, next_after })
    }

    async fn lock(&self, tx: &mut PgTransaction<'_>, id: i64) -> Result<Project, ProjectError> {
        Ok(sqlx::query_as!(
            ProjectRow,
            "SELECT id, name, src_shard_id, repo_shard_id, deleted_at
             FROM projects WHERE id = $1 AND deleted_at IS NULL FOR NO KEY UPDATE",
            id,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ProjectError::NotFound)?
        .try_into()?)
    }

    async fn replace_meta(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
        spec: &ProjectMetaSpec,
    ) -> Result<(), ProjectError> {
        // Lock reference targets before the owner so detach can lock the owner
        // while a competing replacement waits to resolve a target.
        let devel_id = match &spec.fields.devel_project {
            Some(name) => Some(lock_live_project_id(tx, name).await?),
            None => None,
        };
        let mut links = Vec::with_capacity(spec.links.len());
        for (position, link) in spec.links.iter().enumerate() {
            let position = i32::try_from(position).map_err(|_| ProjectError::InvalidMetadata)?;
            let target_id = lock_live_project_id(tx, &link.project).await?;
            links.push((position, target_id, link.vrevmode.as_str()));
        }
        let mut targets = spec.children.repository_targets().peekable();
        let external_targets = if targets.peek().is_some() {
            let name = sqlx::query_scalar!(
                "SELECT name FROM projects WHERE id = $1 AND deleted_at IS NULL",
                id,
            )
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(ProjectError::NotFound)?;
            meta::lock_external_targets(tx, &name, targets).await?
        } else {
            HashMap::new()
        };
        self.lock(tx, id).await?;
        if let Some(url) = &spec.scmsync {
            scm::set_source(tx, id, None, url).await?;
        } else {
            scm::remove_source(tx, id, None).await?;
        }
        meta::replace_project_children(tx, id, &spec.children, &external_targets).await?;
        sqlx::query!("DELETE FROM project_links WHERE project_id = $1", id)
            .execute(&mut **tx)
            .await?;
        for (position, target_id, vrevmode) in links {
            sqlx::query!(
                "INSERT INTO project_links (project_id, position, linked_project_id, vrevmode)
                 VALUES ($1, $2, $3, $4)",
                id,
                position,
                target_id,
                vrevmode,
            )
            .execute(&mut **tx)
            .await?;
        }
        let fields = &spec.fields;
        sqlx::query!(
            "UPDATE projects SET kind = $2, title = $3, description = $4, url = $5,
                                 devel_project_id = $6, updated_at = now() WHERE id = $1",
            id,
            fields.kind.as_str(),
            fields.title,
            fields.description,
            fields.url.as_deref(),
            devel_id,
        )
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    async fn load_meta(
        &self,
        conn: &mut PgConnection,
        id: i64,
    ) -> Result<ProjectMetaSpec, ProjectError> {
        let row = sqlx::query!(
            r#"SELECT p.kind, p.title, p.description, p.url, d.name AS "devel_project?",
                      s.url AS "scmsync?"
               FROM projects p
               LEFT JOIN projects d ON p.devel_project_id = d.id
               LEFT JOIN scm_sources s ON s.project_id = p.id AND s.package_id IS NULL
               WHERE p.id = $1 AND p.deleted_at IS NULL"#,
            id,
        )
        .fetch_optional(&mut *conn)
        .await?
        .ok_or(ProjectError::NotFound)?;
        let fields = ProjectFields {
            kind: match row.kind.as_str() {
                "standard" => ProjectKind::Standard,
                "maintenance" => ProjectKind::Maintenance,
                "maintenance_incident" => ProjectKind::MaintenanceIncident,
                "maintenance_release" => ProjectKind::MaintenanceRelease,
                _ => return Err(ProjectError::InvalidMetadata),
            },
            title: row.title,
            description: row.description,
            url: row.url,
            devel_project: row.devel_project.map(ProjectName::try_from).transpose()?,
        };
        let scmsync = row
            .scmsync
            .as_deref()
            .map(ScmUrl::parse)
            .transpose()
            .map_err(|_| ProjectError::InvalidMetadata)?;
        let links = sqlx::query!(
            "SELECT p.name, l.vrevmode FROM project_links l
             JOIN projects p ON p.id = l.linked_project_id
             WHERE l.project_id = $1 ORDER BY l.position",
            id,
        )
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .map(|row| {
            Ok(ProjectLinkSpec {
                project: row.name.try_into()?,
                vrevmode: match row.vrevmode.as_str() {
                    "standard" => LinkRevisionMode::Standard,
                    "unextend" => LinkRevisionMode::Unextend,
                    "extend" => LinkRevisionMode::Extend,
                    _ => return Err(ProjectError::InvalidMetadata),
                },
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
        let children = meta::load_project_children(conn, id).await?;
        Ok(ProjectMetaSpec {
            fields,
            links,
            children,
            scmsync,
        })
    }

    async fn deletion_referrers(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
    ) -> Result<ProjectReferrers, ProjectError> {
        references::deletion_referrers(tx, id).await
    }

    async fn detach_referrers(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
    ) -> Result<DetachedReferrers, ProjectError> {
        references::detach_referrers(self, tx, id).await
    }

    async fn soft_delete(&self, tx: &mut PgTransaction<'_>, id: i64) -> Result<(), ProjectError> {
        references::lock_project_target(tx, id).await?;
        archive_locked_project(tx, id).await?;
        sqlx::query!(
            "UPDATE packages SET deleted_at = now(), updated_at = now(), deleted_with_project = true
             WHERE project_id = $1 AND deleted_at IS NULL",
            id,
        )
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    async fn soft_delete_if_empty(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
    ) -> Result<(), ProjectError> {
        if !references::read_committed(tx).await? {
            return Err(ProjectError::RequiresReadCommitted);
        }
        references::lock_project_target(tx, id).await?;
        // A new statement sees package writes that committed while we waited for the lock.
        let has_live_packages = sqlx::query_scalar!(
            r#"SELECT EXISTS (
                   SELECT 1 FROM packages WHERE project_id = $1 AND deleted_at IS NULL
               ) AS "has_live_packages!""#,
            id
        )
        .fetch_one(&mut **tx)
        .await?;
        if has_live_packages {
            return Err(ProjectError::NotEmpty);
        }
        archive_locked_project(tx, id).await
    }

    async fn undelete(&self, tx: &mut PgTransaction<'_>, id: i64) -> Result<(), ProjectError> {
        let deleted_at = sqlx::query_scalar!(
            r#"SELECT deleted_at AS "deleted_at!" FROM projects
               WHERE id = $1 AND deleted_at IS NOT NULL FOR NO KEY UPDATE"#,
            id,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ProjectError::NotFound)?;
        sqlx::query!(
            "UPDATE projects SET deleted_at = NULL, updated_at = now() WHERE id = $1",
            id
        )
        .execute(&mut **tx)
        .await?;
        sqlx::query!(
            "UPDATE packages SET deleted_at = NULL, updated_at = now(), deleted_with_project = false
             WHERE project_id = $1 AND deleted_at = $2 AND deleted_with_project",
            id,
            deleted_at,
        )
        .execute(&mut **tx)
        .await?;
        Ok(())
    }
}

async fn archive_locked_project(tx: &mut PgTransaction<'_>, id: i64) -> Result<(), ProjectError> {
    sqlx::query!(
        "UPDATE projects SET deleted_at = now(), updated_at = now() WHERE id = $1",
        id
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn lock_live_project_id(
    tx: &mut PgTransaction<'_>,
    name: &ProjectName,
) -> Result<i64, ProjectError> {
    sqlx::query_scalar!(
        "SELECT id FROM projects WHERE name = $1 AND deleted_at IS NULL FOR KEY SHARE",
        name.as_str()
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| ProjectError::UnknownProject(name.clone()))
}

#[cfg(test)]
mod tests {
    use super::PageLimit;

    #[test]
    fn page_limit_rejects_out_of_range_sizes() {
        assert_eq!(PageLimit::new(0), None);
        assert_eq!(PageLimit::new(1), Some(PageLimit(1)));
        assert_eq!(PageLimit::new(500), Some(PageLimit(500)));
        assert_eq!(PageLimit::new(501), None);
    }
}
