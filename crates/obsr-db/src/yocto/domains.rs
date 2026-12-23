//! Yocto domain identities, quotas, and ancestry.

use futures_util::TryStreamExt as _;
use sqlx::{PgConnection, PgTransaction};

/// A registered Yocto domain.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
#[non_exhaustive]
pub struct YoctoDomain {
    /// Stable domain ID.
    pub id: i64,
    /// Unique domain name.
    pub name: String,
    /// Immediate parent, if explicitly assigned.
    pub parent_id: Option<i64>,
    /// Explicit storage quota in bytes, if configured.
    pub quota_bytes: Option<i64>,
}

/// A domain with its immediate parent name and direct project counts.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
#[non_exhaustive]
pub struct DomainSummary {
    /// Registered domain.
    #[sqlx(flatten)]
    pub domain: YoctoDomain,
    /// Immediate parent's name, if assigned.
    pub parent_name: Option<String>,
    /// Number of active projects assigned directly to this domain.
    pub active_project_count: i64,
    /// Number of archived projects assigned directly to this domain.
    pub archived_project_count: i64,
}

/// Failure to read or change a Yocto domain.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DomainError {
    /// The specified domain does not exist.
    #[error("yocto domain not found")]
    NotFound,
    /// The requested name is already registered.
    #[error("yocto domain name already exists")]
    NameExists,
    /// An explicit quota must be positive.
    #[error("yocto domain quota must be positive")]
    InvalidQuota,
    /// A foreign key still references the domain.
    #[error("yocto domain is in use")]
    InUse,
    /// An attempted edit would create a cycle, or an existing cycle was encountered.
    #[error("yocto domain ancestry contains a cycle")]
    Cycle,
    /// A parent edit requires fresh snapshots at READ COMMITTED.
    #[error("yocto domain parent changes require read committed")]
    RequiresReadCommitted,
    /// PostgreSQL rejected the change or could not read the data.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Registers a root domain without assigning a default quota.
///
/// # Errors
///
/// Returns [`DomainError::NameExists`] for a duplicate name, [`DomainError::InvalidQuota`]
/// for a nonpositive quota, or a database error for another failed write.
pub async fn create_domain(
    conn: &mut PgConnection,
    name: &str,
    quota_bytes: Option<i64>,
) -> Result<YoctoDomain, DomainError> {
    sqlx::query_as(
        "INSERT INTO yocto_domains (name, quota_bytes) VALUES ($1, $2)
         RETURNING id, name, parent_id, quota_bytes",
    )
    .bind(name)
    .bind(quota_bytes)
    .fetch_one(conn)
    .await
    .map_err(domain_write_error)
}

/// Looks up an explicitly registered domain by its unique name.
///
/// # Errors
///
/// Returns a database error if the lookup fails.
pub async fn domain_by_name(
    conn: &mut PgConnection,
    name: &str,
) -> Result<Option<YoctoDomain>, DomainError> {
    Ok(
        sqlx::query_as(
            "SELECT id, name, parent_id, quota_bytes FROM yocto_domains WHERE name = $1",
        )
        .bind(name)
        .fetch_optional(conn)
        .await?,
    )
}

/// Lists all domains in name order, with parent names and direct project counts.
///
/// # Errors
///
/// Returns a database error if the read fails.
pub async fn list(conn: &mut PgConnection) -> Result<Vec<DomainSummary>, DomainError> {
    Ok(sqlx::query_as(
        "SELECT d.id, d.name, d.parent_id, d.quota_bytes, parent.name AS parent_name,
                coalesce(counts.active, 0) AS active_project_count,
                coalesce(counts.archived, 0) AS archived_project_count
         FROM yocto_domains d
         LEFT JOIN yocto_domains parent ON parent.id = d.parent_id
         LEFT JOIN (
             SELECT y.domain_id,
                    count(*) FILTER (WHERE p.deleted_at IS NULL) AS active,
                    count(*) FILTER (WHERE p.deleted_at IS NOT NULL) AS archived
             FROM yocto_projects y JOIN projects p ON p.id = y.project_id
             WHERE y.domain_id IS NOT NULL
             GROUP BY y.domain_id
         ) counts ON counts.domain_id = d.id
         ORDER BY d.name",
    )
    .fetch_all(conn)
    .await?)
}

/// Sets the explicit storage quota, or clears it when given `None`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidQuota`] for a nonpositive quota,
/// [`DomainError::NotFound`] for an unknown domain, or a database error for a failed write.
pub async fn set_quota(
    conn: &mut PgConnection,
    domain_id: i64,
    quota_bytes: Option<i64>,
) -> Result<(), DomainError> {
    let result = sqlx::query("UPDATE yocto_domains SET quota_bytes = $2 WHERE id = $1")
        .bind(domain_id)
        .bind(quota_bytes)
        .execute(conn)
        .await
        .map_err(domain_write_error)?;
    if result.rows_affected() == 0 {
        return Err(DomainError::NotFound);
    }
    Ok(())
}

/// Deletes a domain and its SCM credential grants.
///
/// # Errors
///
/// Returns [`DomainError::InUse`] if a child domain, active or archived project,
/// or another foreign key prevents deletion, [`DomainError::NotFound`] for an
/// unknown domain, or a database error for another failed write.
pub async fn delete(conn: &mut PgConnection, domain_id: i64) -> Result<(), DomainError> {
    let result = sqlx::query("DELETE FROM yocto_domains WHERE id = $1")
        .bind(domain_id)
        .execute(conn)
        .await
        .map_err(|error| {
            if error
                .as_database_error()
                .is_some_and(|db| db.is_foreign_key_violation())
            {
                DomainError::InUse
            } else {
                DomainError::Database(error)
            }
        })?;
    if result.rows_affected() == 0 {
        return Err(DomainError::NotFound);
    }
    Ok(())
}

fn domain_write_error(error: sqlx::Error) -> DomainError {
    match error.as_database_error().and_then(|db| db.constraint()) {
        Some("yocto_domains_name_key") => DomainError::NameExists,
        Some("yocto_domains_quota_ck") => DomainError::InvalidQuota,
        _ => DomainError::Database(error),
    }
}

/// Assigns or clears the immediate parent under a transaction-wide graph lock.
///
/// # Errors
///
/// Returns an error for a missing domain or parent, a cycle, a transaction
/// isolation level other than READ COMMITTED, or a failed write. A rejected
/// write aborts the PostgreSQL transaction.
pub async fn set_parent(
    tx: &mut PgTransaction<'_>,
    domain_id: i64,
    parent_id: Option<i64>,
) -> Result<(), DomainError> {
    let result = sqlx::query("UPDATE yocto_domains SET parent_id = $2 WHERE id = $1")
        .bind(domain_id)
        .bind(parent_id)
        .execute(&mut **tx)
        .await
        .map_err(parent_error)?;
    if result.rows_affected() == 0 {
        return Err(DomainError::NotFound);
    }
    Ok(())
}

fn parent_error(error: sqlx::Error) -> DomainError {
    if let sqlx::Error::Database(db) = &error {
        match db.constraint() {
            Some("yocto_domains_acyclic" | "yocto_domains_no_self_parent_ck") => {
                return DomainError::Cycle;
            }
            Some("yocto_domains_parent_fk") => return DomainError::NotFound,
            Some("yocto_domains_read_committed") => return DomainError::RequiresReadCommitted,
            _ => {}
        }
    }
    DomainError::Database(error)
}

/// Lists only the requested domain's ancestors, nearest first.
///
/// # Errors
///
/// Returns an error for a missing domain, a cycle in stored ancestry, or a failed read.
pub async fn ancestors(
    conn: &mut PgConnection,
    domain_id: i64,
) -> Result<Vec<YoctoDomain>, DomainError> {
    let mut rows = sqlx::query_as::<_, (i64, String, Option<i64>, Option<i64>, bool)>(
        "WITH RECURSIVE lineage(id, name, parent_id, quota_bytes, depth) AS (
             SELECT id, name, parent_id, quota_bytes, 0 FROM yocto_domains WHERE id = $1
             UNION ALL
             SELECT d.id, d.name, d.parent_id, d.quota_bytes, l.depth + 1
             FROM yocto_domains d JOIN lineage l ON d.id = l.parent_id
         ) CYCLE id SET is_cycle USING path
         SELECT id, name, parent_id, quota_bytes, is_cycle FROM lineage ORDER BY depth",
    )
    .bind(domain_id)
    .fetch(conn);
    rows.try_next().await?.ok_or(DomainError::NotFound)?;
    let mut domains = Vec::new();
    while let Some((id, name, parent_id, quota_bytes, is_cycle)) = rows.try_next().await? {
        if is_cycle {
            return Err(DomainError::Cycle);
        }
        domains.push(YoctoDomain {
            id,
            name,
            parent_id,
            quota_bytes,
        });
    }
    Ok(domains)
}
