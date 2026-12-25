//! Audit of verified fetch artifacts, without persisting source credentials.

use obsr_model::{egress::EgressOrigin, types::Sha256, yocto::LayerPath};
use sqlx::{Acquire, PgTransaction};

use super::tasks::{self, Completion, TaskError, TaskKind, TaskLease};

/// An artifact verified by the trusted fetch supervisor.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedDownload<'a> {
    /// Path of the verified file in the download mirror.
    pub filename: &'a LayerPath,
    /// Digest verified against the file's bytes.
    pub sha256: &'a Sha256,
    /// Verified size in bytes.
    pub size: i64,
    /// Source origin observed by the proxy; never a raw runner URI.
    pub origin: &'a EgressOrigin,
    /// Whether the proxy used private-source credentials.
    pub private: bool,
}

/// A fetch result could not be recorded.
#[derive(Debug, thiserror::Error)]
pub enum DownloadError {
    /// The attempt does not own a live fetch lease.
    #[error(transparent)]
    Task(#[from] TaskError),
    /// The task kind or current composition domain differs from the authorized fetch.
    #[error("fetch task does not belong to the authorized domain")]
    Scope,
    /// PostgreSQL rejected the audit or the enclosing savepoint.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Atomically records the download audit and completes a live fetch.
///
/// `authorized_domain` must be the domain granted by the supervisor at launch,
/// not a value supplied by the runner. The current assignment is checked under
/// the project row lock. Only the trusted HTTPS origin, not the request path,
/// userinfo, query, or fragment, is written to the audit.
///
/// # Errors
///
/// Rejects non-fetch tasks, stale leases, domain changes and invalid or
/// duplicate audit entries.
pub async fn complete_fetch(
    tx: &mut PgTransaction<'_>,
    lease: TaskLease,
    authorized_domain: i64,
    downloads: &[VerifiedDownload<'_>],
) -> Result<(), DownloadError> {
    let mut savepoint = tx.begin().await?;
    let task = tasks::lock_lease(&mut savepoint, lease).await?;
    if task.kind != TaskKind::Fetch {
        return Err(DownloadError::Scope);
    }
    let domain = sqlx::query_scalar::<_, i64>(
        "SELECT y.domain_id FROM repositories r
         JOIN projects p ON p.id = r.project_id AND p.deleted_at IS NULL
         JOIN yocto_projects y ON y.project_id = p.id
         WHERE r.id = $1 AND y.role = 'composition' AND y.domain_id IS NOT NULL
         FOR SHARE OF p, y",
    )
    .bind(task.target.repository_id)
    .fetch_optional(&mut *savepoint)
    .await?;
    if domain != Some(authorized_domain) {
        return Err(DownloadError::Scope);
    }

    let filenames: Vec<_> = downloads
        .iter()
        .map(|item| item.filename.as_str())
        .collect();
    let hashes: Vec<_> = downloads.iter().map(|item| item.sha256.as_str()).collect();
    let sizes: Vec<_> = downloads.iter().map(|item| item.size).collect();
    let hosts: Vec<_> = downloads.iter().map(|item| item.origin.host()).collect();
    let ports: Vec<_> = downloads
        .iter()
        .map(|item| i32::from(item.origin.port()))
        .collect();
    let flags: Vec<_> = downloads.iter().map(|item| item.private).collect();
    sqlx::query(
        "INSERT INTO yocto_downloads
             (task_id, domain_id, filename, sha256, size, source_host, source_port, private)
         SELECT $1, $2, d.* FROM unnest(
             $3::text[], $4::text[], $5::bigint[], $6::text[], $7::integer[], $8::boolean[]
         ) AS d",
    )
    .bind(lease.task_id)
    .bind(authorized_domain)
    .bind(filenames)
    .bind(hashes)
    .bind(sizes)
    .bind(hosts)
    .bind(ports)
    .bind(flags)
    .execute(&mut *savepoint)
    .await?;
    let output = serde_json::json!({ "downloads": downloads.len() });
    tasks::complete(&mut savepoint, lease, Completion::Succeeded(&output)).await?;
    savepoint.commit().await?;
    Ok(())
}
