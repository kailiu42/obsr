//! Durable project and package resource policies and their capability registry.

use obsr_model::types::{EffectivePolicy, MultibuildName, ResourcePolicy};
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::{BuildError, jobs::producer_base_name};

/// One policy override and its audit metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPolicy {
    /// Unmerged values set at this scope.
    pub policy: ResourcePolicy,
    /// User who last wrote the override.
    pub updated_by: i64,
    /// Time the override was last written.
    pub updated_at: OffsetDateTime,
}

#[derive(sqlx::FromRow)]
struct PolicyRow {
    package_id: Option<i64>,
    isolation_policy: Option<String>,
    worker_pool: Option<String>,
    capabilities: Vec<String>,
    max_jobs: Option<i32>,
    cap_cpu: Option<i64>,
    cap_memory: Option<i64>,
    cap_disk: Option<i64>,
    updated_by: i64,
    updated_at: OffsetDateTime,
}

impl TryFrom<PolicyRow> for StoredPolicy {
    type Error = BuildError;

    fn try_from(row: PolicyRow) -> Result<Self, BuildError> {
        Ok(Self {
            policy: ResourcePolicy {
                isolation_policy: row
                    .isolation_policy
                    .as_deref()
                    .map(str::parse)
                    .transpose()
                    .map_err(|_| BuildError::InvalidInput)?,
                worker_pool: row.worker_pool,
                capabilities: row.capabilities.into_iter().collect(),
                max_jobs: optional_int(row.max_jobs)?,
                cap_cpu: optional_int(row.cap_cpu)?,
                cap_memory: optional_int(row.cap_memory)?,
                cap_disk: optional_int(row.cap_disk)?,
            },
            updated_by: row.updated_by,
            updated_at: row.updated_at,
        })
    }
}

fn optional_int<T, U: TryFrom<T>>(value: Option<T>) -> Result<Option<U>, BuildError> {
    value
        .map(U::try_from)
        .transpose()
        .map_err(|_| BuildError::InvalidInput)
}

async fn lock_scope(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    package_id: Option<i64>,
) -> Result<(), BuildError> {
    // The project serializes permission decisions even when policy rows are
    // absent, including a package decision concurrent with a project edit.
    // Source mutations use the same project -> package order.
    sqlx::query_scalar::<_, i64>(
        "SELECT id FROM projects WHERE id = $1 AND deleted_at IS NULL FOR NO KEY UPDATE",
    )
    .bind(project_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(BuildError::InvalidInput)?;
    if let Some(package_id) = package_id {
        sqlx::query_scalar::<_, i64>(
            "SELECT id FROM packages WHERE id = $1 AND project_id = $2
             AND deleted_at IS NULL FOR NO KEY UPDATE",
        )
        .bind(package_id)
        .bind(project_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(BuildError::InvalidInput)?;
    }
    Ok(())
}

/// Locks a live scope and reads its policy overrides for a permission decision.
///
/// Returns the project override and, for a package scope, the package override.
/// Any subsequent authorized write or delete must use the same transaction.
///
/// # Errors
///
/// Returns an error for a missing or deleted scope, or a database failure.
pub async fn read_locked(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    package_id: Option<i64>,
) -> Result<(Option<StoredPolicy>, Option<StoredPolicy>), BuildError> {
    lock_scope(tx, project_id, package_id).await?;
    read(tx, project_id, package_id).await
}

/// Reads the project and package policy overrides, in that order, without row locks.
///
/// If `package_id` is `None`, the package override is `None`. This does not
/// validate that either scope exists or is live, or that the package belongs to
/// the project. Resolve the IDs and call this function within the same
/// `REPEATABLE READ` snapshot. Use [`read_locked`] for permission decisions
/// before writing.
///
/// # Errors
///
/// Returns an error if the query or policy decoding fails.
pub async fn read(
    conn: &mut PgConnection,
    project_id: i64,
    package_id: Option<i64>,
) -> Result<(Option<StoredPolicy>, Option<StoredPolicy>), BuildError> {
    let rows = sqlx::query_as::<_, PolicyRow>(
        "SELECT package_id, isolation_policy, worker_pool, capabilities, max_jobs,
                cap_cpu, cap_memory, cap_disk, updated_by, updated_at
         FROM resource_policies
         WHERE project_id = $1 AND (package_id IS NULL OR package_id = $2)",
    )
    .bind(project_id)
    .bind(package_id)
    .fetch_all(conn)
    .await?;
    let mut project = None;
    let mut package = None;
    for row in rows {
        let slot = if row.package_id.is_some() {
            &mut package
        } else {
            &mut project
        };
        *slot = Some(row.try_into()?);
    }
    Ok((project, package))
}

/// Replaces a policy override, requiring all selected capabilities to be registered.
///
/// # Errors
///
/// Returns an error for an invalid scope, capability, bound, or database failure.
pub async fn write(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    package_id: Option<i64>,
    policy: &ResourcePolicy,
    updated_by: i64,
) -> Result<(), BuildError> {
    let max_jobs = optional_int::<_, i32>(policy.max_jobs)?;
    let cap_cpu = optional_int::<_, i64>(policy.cap_cpu)?;
    let cap_memory = optional_int::<_, i64>(policy.cap_memory)?;
    let cap_disk = optional_int::<_, i64>(policy.cap_disk)?;
    let capabilities: Vec<_> = policy.capabilities.iter().map(String::as_str).collect();
    lock_scope(tx, project_id, package_id).await?;
    if !capabilities.is_empty() {
        let registered = sqlx::query_scalar::<_, String>(
            "SELECT name FROM resource_capabilities WHERE name = ANY($1::text[])
             ORDER BY name FOR KEY SHARE",
        )
        .bind(&capabilities)
        .fetch_all(&mut **tx)
        .await?;
        if registered.len() != capabilities.len() {
            return Err(BuildError::InvalidInput);
        }
    }
    sqlx::query(
        "INSERT INTO resource_policies (project_id, package_id, isolation_policy, worker_pool,
             capabilities, max_jobs, cap_cpu, cap_memory, cap_disk, updated_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT (project_id, package_id) DO UPDATE SET
             isolation_policy = EXCLUDED.isolation_policy, worker_pool = EXCLUDED.worker_pool,
             capabilities = EXCLUDED.capabilities, max_jobs = EXCLUDED.max_jobs,
             cap_cpu = EXCLUDED.cap_cpu, cap_memory = EXCLUDED.cap_memory,
             cap_disk = EXCLUDED.cap_disk, updated_by = EXCLUDED.updated_by,
             updated_at = statement_timestamp()",
    )
    .bind(project_id)
    .bind(package_id)
    .bind(policy.isolation_policy.map(|value| value.as_str()))
    .bind(&policy.worker_pool)
    .bind(&capabilities)
    .bind(max_jobs)
    .bind(cap_cpu)
    .bind(cap_memory)
    .bind(cap_disk)
    .bind(updated_by)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Removes an override without changing its parent or child overrides.
///
/// # Errors
///
/// Returns an error for a missing or deleted scope, or a database failure.
pub async fn delete(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    package_id: Option<i64>,
) -> Result<bool, BuildError> {
    lock_scope(tx, project_id, package_id).await?;
    let removed = sqlx::query(
        "DELETE FROM resource_policies WHERE project_id = $1 AND package_id IS NOT DISTINCT FROM $2",
    )
    .bind(project_id)
    .bind(package_id)
    .execute(&mut **tx)
    .await?;
    Ok(removed.rows_affected() != 0)
}

#[derive(sqlx::FromRow)]
struct IndexedPolicy {
    ord: i64,
    #[sqlx(flatten)]
    row: PolicyRow,
}

/// Reads and merges policy overrides in input order from one unlocked snapshot.
///
/// Package overrides come from the destination project's live source package.
/// Jobs for deleted packages retain the applicable project override.
///
/// # Errors
///
/// Returns an error if the query or policy decoding fails.
pub async fn load_effective_batch(
    conn: &mut PgConnection,
    keys: &[(i64, &MultibuildName)],
) -> Result<Vec<EffectivePolicy>, BuildError> {
    load_effective_scopes(conn, keys.iter().map(|&(repo, name)| (repo, Some(name)))).await
}

/// `None` selects project policy only, even if a synthetic job name matches a package.
pub(super) async fn load_effective_scopes<'a>(
    conn: &mut PgConnection,
    keys: impl ExactSizeIterator<Item = (i64, Option<&'a MultibuildName>)>,
) -> Result<Vec<EffectivePolicy>, BuildError> {
    let len = keys.len();
    if len == 0 {
        return Ok(Vec::new());
    }
    let (repositories, packages): (Vec<_>, Vec<_>) = keys
        .map(|(repository, name)| (repository, name.map(producer_base_name)))
        .unzip();
    let rows = sqlx::query_as::<_, IndexedPolicy>(
        "SELECT k.ord, policy.package_id, policy.isolation_policy, policy.worker_pool,
                policy.capabilities, policy.max_jobs, policy.cap_cpu, policy.cap_memory,
                policy.cap_disk, policy.updated_by, policy.updated_at
         FROM unnest($1::bigint[], $2::text[]) WITH ORDINALITY k(repository_id, name, ord)
         JOIN repositories r ON r.id = k.repository_id
         JOIN projects p ON p.id = r.project_id AND p.deleted_at IS NULL
         LEFT JOIN packages pkg ON pkg.project_id = p.id AND pkg.name = k.name
             AND pkg.deleted_at IS NULL
         JOIN resource_policies policy ON policy.project_id = p.id
             AND (policy.package_id IS NULL OR policy.package_id = pkg.id)
         ORDER BY k.ord",
    )
    .bind(&repositories)
    .bind(&packages)
    .fetch_all(conn)
    .await?;
    let mut rows = rows.into_iter().peekable();
    let mut policies = Vec::with_capacity(len);
    for ord in 1..=i64::try_from(len).map_err(|_| BuildError::InvalidInput)? {
        let mut project = None;
        let mut package = None;
        while let Some(row) = rows.next_if(|row| row.ord == ord) {
            let slot = if row.row.package_id.is_some() {
                &mut package
            } else {
                &mut project
            };
            *slot = Some(StoredPolicy::try_from(row.row)?.policy);
        }
        policies.push(EffectivePolicy::merge(project.as_ref(), package.as_ref()));
    }
    Ok(policies)
}

/// Lists registered capability labels in key order.
///
/// # Errors
///
/// Returns a database error if the registry cannot be read.
pub async fn list_capabilities(conn: &mut PgConnection) -> Result<Vec<String>, BuildError> {
    Ok(
        sqlx::query_scalar("SELECT name FROM resource_capabilities ORDER BY name")
            .fetch_all(conn)
            .await?,
    )
}

/// Registers a capability label if it does not already exist.
///
/// # Errors
///
/// Returns a database error if the label is invalid or the insert fails.
pub async fn register_capability(
    tx: &mut PgTransaction<'_>,
    name: &str,
) -> Result<bool, BuildError> {
    let inserted = sqlx::query(
        "INSERT INTO resource_capabilities (name) VALUES ($1) ON CONFLICT (name) DO NOTHING",
    )
    .bind(name)
    .execute(&mut **tx)
    .await?;
    Ok(inserted.rows_affected() != 0)
}

/// Unregisters a capability only if no policy refers to it.
///
/// # Errors
///
/// Returns [`BuildError::Conflict`] if any scope still uses this capability, or
/// a database error if it cannot be removed.
pub async fn unregister_capability(
    tx: &mut PgTransaction<'_>,
    name: &str,
) -> Result<bool, BuildError> {
    let registered = sqlx::query_scalar::<_, String>(
        "SELECT name FROM resource_capabilities WHERE name = $1 FOR UPDATE",
    )
    .bind(name)
    .fetch_optional(&mut **tx)
    .await?;
    if registered.is_none() {
        return Ok(false);
    }
    // A separate statement sees policy writes that committed while we waited
    // for their capability key-share lock.
    let used = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM resource_policies WHERE capabilities @> ARRAY[$1::text])",
    )
    .bind(name)
    .fetch_one(&mut **tx)
    .await?;
    if used {
        return Err(BuildError::Conflict);
    }
    sqlx::query("DELETE FROM resource_capabilities WHERE name = $1")
        .bind(name)
        .execute(&mut **tx)
        .await?;
    Ok(true)
}
