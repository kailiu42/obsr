//! Yocto role installation and trust-domain assignment for live projects.

use obsr_model::events::{EventPayload, ProjectChange, ProjectChangedV1};
use obsr_model::types::ProjectName;
use obsr_model::yocto::YoctoRole;
use sqlx::{PgConnection, PgTransaction};

use super::domains::DomainError;
use crate::events::{self, NewEvent};
use crate::source::scm::{find_source, queue::ScmError};

/// The Yocto settings for a live OBS project.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct YoctoProject {
    /// OBS project ID.
    pub project_id: i64,
    /// Immutable Yocto project role.
    pub role: YoctoRole,
    /// Assigned trust domain, if any.
    pub domain_id: Option<i64>,
    /// Currently active layer or BitBake snapshot, if any.
    pub current_snapshot_id: Option<i64>,
}

/// Failure to read or change Yocto project settings.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum YoctoProjectError {
    /// The OBS project is missing or deleted.
    #[error("live project not found")]
    NotFound,
    /// The OBS project has no Yocto role.
    #[error("project has no Yocto role")]
    NoRole,
    /// An installed role cannot be replaced.
    #[error("project already has a different Yocto role")]
    RoleConflict,
    /// A project with live packages cannot adopt a Yocto role.
    #[error("cannot install a Yocto role on a project with live packages")]
    LivePackages,
    /// The existing SCM registration has options unsupported by layer sync.
    #[error("project SCM URL is incompatible with the requested Yocto role")]
    InvalidSource,
    /// The transaction isolation does not allow fresh reads after locking.
    #[error("Yocto writes require a read committed transaction")]
    RequiresReadCommitted,
    /// Stored project data is invalid.
    #[error("invalid stored Yocto project value")]
    InvalidStoredValue,
    /// A trust-domain lookup failed.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// The existing SCM registration could not be read.
    #[error(transparent)]
    Scm(#[from] ScmError),
    /// The project change event could not be encoded.
    #[error(transparent)]
    Event(#[from] serde_json::Error),
    /// A database operation failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

#[derive(sqlx::FromRow)]
struct ProjectRow {
    project_id: i64,
    role: String,
    domain_id: Option<i64>,
    current_snapshot_id: Option<i64>,
}

impl TryFrom<ProjectRow> for YoctoProject {
    type Error = YoctoProjectError;

    fn try_from(row: ProjectRow) -> Result<Self, Self::Error> {
        Ok(Self {
            project_id: row.project_id,
            role: row
                .role
                .parse()
                .map_err(|_| YoctoProjectError::InvalidStoredValue)?,
            domain_id: row.domain_id,
            current_snapshot_id: row.current_snapshot_id,
        })
    }
}

/// Installs a role on a live project that has no live packages.
///
/// A first installation also appends a project metadata change event in `tx`.
/// Repeating an already installed role is idempotent, including after a sync.
///
/// # Errors
///
/// Requires READ COMMITTED. Rejects deleted projects, role changes, and first
/// installation on a project that already has live packages or an
/// incompatible SCM source.
pub async fn install_role(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    role: YoctoRole,
) -> Result<YoctoProject, YoctoProjectError> {
    require_read_committed(tx).await?;
    let project_name = lock_live(tx, project_id).await?;
    if let Some(project) = by_project(tx, project_id).await? {
        return if project.role == role {
            Ok(project)
        } else {
            Err(YoctoProjectError::RoleConflict)
        };
    }
    if matches!(role, YoctoRole::Layer | YoctoRole::Bitbake)
        && find_source(tx, project_id, None)
            .await?
            .is_some_and(|source| source.url.for_layer().is_err())
    {
        return Err(YoctoProjectError::InvalidSource);
    }

    let project = sqlx::query_as::<_, ProjectRow>(
        "INSERT INTO yocto_projects (project_id, role)
         SELECT $1, $2 WHERE NOT EXISTS (
             SELECT 1 FROM packages WHERE project_id = $1 AND deleted_at IS NULL
         )
         RETURNING project_id, role, domain_id, current_snapshot_id",
    )
    .bind(project_id)
    .bind(role.as_str())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(YoctoProjectError::LivePackages)?;
    let project = project.try_into()?;
    append_metadata_change(tx, project_name).await?;
    Ok(project)
}

/// Reads the Yocto settings of a live project, if installed.
///
/// # Errors
///
/// Returns an error on database failure or invalid stored data.
pub async fn by_project(
    conn: &mut PgConnection,
    project_id: i64,
) -> Result<Option<YoctoProject>, YoctoProjectError> {
    sqlx::query_as::<_, ProjectRow>(
        "SELECT y.project_id, y.role, y.domain_id, y.current_snapshot_id FROM yocto_projects y
         JOIN projects p ON p.id = y.project_id AND p.deleted_at IS NULL
         WHERE y.project_id = $1",
    )
    .bind(project_id)
    .fetch_optional(conn)
    .await?
    .map(YoctoProject::try_from)
    .transpose()
}

/// Assigns or clears the trust domain of a live Yocto project.
///
/// A changed assignment also appends a project metadata change event in `tx`.
///
/// # Errors
///
/// Requires READ COMMITTED and a live project with an installed role. A
/// non-null domain must exist.
pub async fn set_domain(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    domain_id: Option<i64>,
) -> Result<YoctoProject, YoctoProjectError> {
    require_read_committed(tx).await?;
    let project_name = lock_live(tx, project_id).await?;
    let changed = sqlx::query_as::<_, ProjectRow>(
        "UPDATE yocto_projects SET domain_id = $2
         WHERE project_id = $1 AND domain_id IS DISTINCT FROM $2
         RETURNING project_id, role, domain_id, current_snapshot_id",
    )
    .bind(project_id)
    .bind(domain_id)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(project) = changed {
        let project = project.try_into()?;
        append_metadata_change(tx, project_name).await?;
        Ok(project)
    } else {
        by_project(tx, project_id)
            .await?
            .ok_or(YoctoProjectError::NoRole)
    }
}

async fn append_metadata_change(
    tx: &mut PgTransaction<'_>,
    project: ProjectName,
) -> Result<(), YoctoProjectError> {
    let payload = serde_json::to_value(ProjectChangedV1::new(project, ProjectChange::Meta))?;
    events::append(
        tx,
        &NewEvent {
            kind: ProjectChangedV1::TYPE,
            version: i16::try_from(ProjectChangedV1::VERSION)
                .map_err(|_| YoctoProjectError::InvalidStoredValue)?,
            payload: &payload,
        },
    )
    .await?;
    Ok(())
}

/// Checks a live composition's domain visibility of a live layer or BitBake project.
///
/// Both projects need domains. The producer must be in the same domain or an
/// ancestor of the composition's domain.
///
/// # Errors
///
/// Returns an error on database failure or an invalid domain graph.
pub async fn can_consume(
    conn: &mut PgConnection,
    composition_id: i64,
    source_project_id: i64,
) -> Result<bool, YoctoProjectError> {
    // Read assignments and ancestry in one statement: pairing old assignments
    // with a newer graph could authorize a combination that never existed.
    let (visible, cycle) = sqlx::query_as::<_, (bool, bool)>(
        "WITH RECURSIVE lineage(id, parent_id, producer_domain) AS (
             SELECT domain.id, domain.parent_id, producer.domain_id
             FROM yocto_projects consumer
             JOIN projects c ON c.id = consumer.project_id AND c.deleted_at IS NULL
             JOIN yocto_domains domain ON domain.id = consumer.domain_id
             JOIN yocto_projects producer ON producer.project_id = $2
             JOIN projects p ON p.id = producer.project_id AND p.deleted_at IS NULL
             WHERE consumer.project_id = $1 AND consumer.role = 'composition'
               AND producer.role IN ('layer', 'bitbake') AND producer.domain_id IS NOT NULL
             UNION ALL
             SELECT parent.id, parent.parent_id, lineage.producer_domain
             FROM yocto_domains parent JOIN lineage ON parent.id = lineage.parent_id
         ) CYCLE id SET is_cycle USING path
         SELECT COALESCE(bool_or(id = producer_domain), false), COALESCE(bool_or(is_cycle), false)
         FROM lineage",
    )
    .bind(composition_id)
    .bind(source_project_id)
    .fetch_one(conn)
    .await?;
    if cycle {
        return Err(DomainError::Cycle.into());
    }
    Ok(visible)
}

pub(super) async fn require_read_committed(
    conn: &mut PgConnection,
) -> Result<(), YoctoProjectError> {
    let read_committed: bool =
        sqlx::query_scalar("SELECT current_setting('transaction_isolation') = 'read committed'")
            .fetch_one(conn)
            .await?;
    if !read_committed {
        return Err(YoctoProjectError::RequiresReadCommitted);
    }
    Ok(())
}

pub(super) async fn lock_live(
    conn: &mut PgConnection,
    project_id: i64,
) -> Result<ProjectName, YoctoProjectError> {
    // Also conflicts with the parent locks taken by package and source writers.
    let name: String = sqlx::query_scalar(
        "SELECT name FROM projects WHERE id = $1 AND deleted_at IS NULL FOR NO KEY UPDATE",
    )
    .bind(project_id)
    .fetch_optional(conn)
    .await?
    .ok_or(YoctoProjectError::NotFound)?;
    name.try_into()
        .map_err(|_| YoctoProjectError::InvalidStoredValue)
}
