//! Project `_service` definitions and their independent revision history.

use std::fmt;
use std::future::Future;
use std::num::TryFromIntError;

use obsr_model::types::{Login, NameError, Rev, Sha256};
use obsr_model::xml::ProjectServices;
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

/// Definition bytes and author for a project `_service` commit.
#[derive(Clone, Copy)]
pub struct NewProjectService<'a> {
    /// Original XML bytes; `None` records a deletion.
    pub content: Option<&'a [u8]>,
    /// Author's login, retained independently of the local users table.
    pub user_login: &'a Login,
}

impl fmt::Debug for NewProjectService<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewProjectService")
            .field("content_bytes", &self.content.map(<[u8]>::len))
            .field("user_login", &self.user_login)
            .finish()
    }
}

/// One version in a project's `_service` history.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProjectServiceRevision {
    /// Project owning this definition.
    pub project_id: i64,
    /// Revision number within the project.
    pub rev: Rev,
    /// Original XML bytes, or `None` for a deletion revision.
    pub content: Option<Vec<u8>>,
    /// SHA-256 of the original bytes, absent on deletion.
    pub sha256: Option<Sha256>,
    /// Database transaction time at whole-second precision.
    pub time: OffsetDateTime,
    /// Author's login as recorded in history.
    pub user_login: Login,
}

impl fmt::Debug for ProjectServiceRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProjectServiceRevision")
            .field("project_id", &self.project_id)
            .field("rev", &self.rev)
            .field("content_bytes", &self.content.as_ref().map(Vec::len))
            .field("sha256", &self.sha256)
            .field("time", &self.time)
            .field("user_login", &self.user_login)
            .finish()
    }
}

/// Failure to read or append a project service revision.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProjectServiceError {
    /// The original bytes do not describe a bounded service plan.
    #[error("invalid project service definition")]
    InvalidDefinition,
    /// The project does not exist or was deleted.
    #[error("live project not found")]
    NotFound,
    /// The project has used its last representable revision number.
    #[error("project service revision numbers exhausted")]
    RevisionExhausted,
    /// The revision number is outside the range supported by storage.
    #[error("project service revision number out of range")]
    NumberOutOfRange(#[from] TryFromIntError),
    /// Stored audit data does not match the model type.
    #[error("invalid stored project service value")]
    InvalidStoredValue(#[from] NameError),
    /// A PostgreSQL operation failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Stores project service definitions without creating a package or queuing a run.
pub trait ProjectServiceRepository: Send + Sync {
    /// Locks the live project and appends a revision within the caller's transaction.
    ///
    /// # Errors
    ///
    /// Returns an error if the project is missing or deleted, its revision numbers
    /// are exhausted, or PostgreSQL rejects the write.
    fn commit(
        &self,
        tx: &mut PgTransaction<'_>,
        project_id: i64,
        definition: NewProjectService<'_>,
    ) -> impl Future<Output = Result<ProjectServiceRevision, ProjectServiceError>> + Send;

    /// Reads an exact revision or, with no revision specified, the latest one.
    ///
    /// Deletion revisions remain visible, but a deleted project has no visible history.
    ///
    /// # Errors
    ///
    /// Returns an error for an out-of-range revision, invalid stored data, or a query failure.
    fn get(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
        rev: Option<Rev>,
    ) -> impl Future<Output = Result<Option<ProjectServiceRevision>, ProjectServiceError>> + Send;

    /// Reads the live project's history, including deletions, in ascending revision order.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid stored data or a query failure.
    fn history(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
    ) -> impl Future<Output = Result<Vec<ProjectServiceRevision>, ProjectServiceError>> + Send;
}

/// PostgreSQL repository for project `_service` definitions.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgProjectServices;

impl ProjectServiceRepository for PgProjectServices {
    async fn commit(
        &self,
        tx: &mut PgTransaction<'_>,
        project_id: i64,
        definition: NewProjectService<'_>,
    ) -> Result<ProjectServiceRevision, ProjectServiceError> {
        if let Some(bytes) = definition.content {
            ProjectServices::parse(bytes).map_err(|_| ProjectServiceError::InvalidDefinition)?;
        }
        sqlx::query_scalar!(
            "SELECT id FROM projects WHERE id = $1 AND deleted_at IS NULL FOR NO KEY UPDATE",
            project_id,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ProjectServiceError::NotFound)?;

        let head = sqlx::query_scalar!(
            "SELECT rev FROM project_service_revisions WHERE project_id = $1 ORDER BY rev DESC LIMIT 1",
            project_id,
        )
        .fetch_optional(&mut **tx)
        .await?
        .unwrap_or(0);
        let rev = head
            .checked_add(1)
            .ok_or(ProjectServiceError::RevisionExhausted)?;

        sqlx::query_as!(
            ProjectServiceRow,
            "INSERT INTO project_service_revisions (project_id, rev, content, user_login)
             VALUES ($1, $2, $3, $4)
             RETURNING project_id, rev, content, sha256, time, user_login",
            project_id,
            rev,
            definition.content,
            definition.user_login.as_str(),
        )
        .fetch_one(&mut **tx)
        .await?
        .try_into()
    }

    async fn get(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
        rev: Option<Rev>,
    ) -> Result<Option<ProjectServiceRevision>, ProjectServiceError> {
        sqlx::query_as!(
            ProjectServiceRow,
            "SELECT s.project_id, s.rev, s.content, s.sha256, s.time, s.user_login
             FROM project_service_revisions s
             JOIN projects p ON p.id = s.project_id AND p.deleted_at IS NULL
             WHERE s.project_id = $1 AND ($2::bigint IS NULL OR s.rev = $2)
             ORDER BY s.rev DESC LIMIT 1",
            project_id,
            rev.map(|rev| i64::try_from(rev.get())).transpose()?,
        )
        .fetch_optional(conn)
        .await?
        .map(ProjectServiceRevision::try_from)
        .transpose()
    }

    async fn history(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
    ) -> Result<Vec<ProjectServiceRevision>, ProjectServiceError> {
        sqlx::query_as!(
            ProjectServiceRow,
            "SELECT s.project_id, s.rev, s.content, s.sha256, s.time, s.user_login
             FROM project_service_revisions s
             JOIN projects p ON p.id = s.project_id AND p.deleted_at IS NULL
             WHERE s.project_id = $1 ORDER BY s.rev",
            project_id,
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(ProjectServiceRevision::try_from)
        .collect()
    }
}

struct ProjectServiceRow {
    project_id: i64,
    rev: i64,
    content: Option<Vec<u8>>,
    sha256: Option<String>,
    time: OffsetDateTime,
    user_login: String,
}

impl TryFrom<ProjectServiceRow> for ProjectServiceRevision {
    type Error = ProjectServiceError;

    fn try_from(row: ProjectServiceRow) -> Result<Self, Self::Error> {
        Ok(Self {
            project_id: row.project_id,
            rev: Rev::new(u64::try_from(row.rev)?),
            content: row.content,
            sha256: row.sha256.map(Sha256::try_from).transpose()?,
            time: row.time,
            user_login: Login::try_from(row.user_login)?,
        })
    }
}
