//! Audit of verified fetch artifacts, without persisting source credentials.

use std::collections::BTreeMap;

use obsr_model::{egress::EgressOrigin, types::Sha256, yocto::LayerPath};
use sqlx::{Acquire, PgTransaction};

use super::tasks::{self, Completion, TaskError, TaskKind, TaskLease};

/// Maximum number of per-recipe failures recorded for one fetch.
pub const MAX_FETCH_FAILURES: usize = 4096;
/// Maximum UTF-8 byte length of a BitBake recipe name (`PN`) in a failure.
pub const MAX_FAILURE_PN_BYTES: usize = 255;
/// Maximum UTF-8 byte length of a per-recipe failure message.
pub const MAX_FAILURE_MESSAGE_BYTES: usize = 1024;

/// An artifact verified by the trusted fetch supervisor.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedDownload<'a> {
    /// Cache object path of the verified download, including the versioned SCM
    /// prefix when applicable; not the filename in BitBake's local `DL_DIR`.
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
    /// The per-recipe failures exceed the bounds or contain invalid text.
    #[error("invalid per-recipe fetch failures")]
    InvalidFailure,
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
/// The caller must redact credentials and other sensitive content from
/// `failures`, which maps BitBake recipe names (`PN`) to diagnostic messages.
/// Nonempty failures are recorded in the output without failing the fetch task.
/// Missing files are left to native BitBake at build time (RFC-0005 §7.5 #15).
///
/// # Errors
///
/// Rejects non-fetch tasks, stale leases, domain changes and invalid or
/// duplicate audit entries. Returns [`DownloadError::InvalidFailure`] for too
/// many failures, empty recipe names, overlong fields, or NUL in either field.
pub async fn complete_fetch(
    tx: &mut PgTransaction<'_>,
    lease: TaskLease,
    authorized_domain: i64,
    downloads: &[VerifiedDownload<'_>],
    failures: &BTreeMap<String, String>,
) -> Result<(), DownloadError> {
    if failures.len() > MAX_FETCH_FAILURES
        || failures.iter().any(|(pn, message)| {
            pn.is_empty()
                || pn.len() > MAX_FAILURE_PN_BYTES
                || message.len() > MAX_FAILURE_MESSAGE_BYTES
                || pn.contains('\0')
                || message.contains('\0')
        })
    {
        return Err(DownloadError::InvalidFailure);
    }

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
    let output = if failures.is_empty() {
        serde_json::json!({ "downloads": downloads.len() })
    } else {
        serde_json::json!({ "downloads": downloads.len(), "failures": failures })
    };
    tasks::complete(&mut savepoint, lease, Completion::Succeeded(&output)).await?;
    savepoint.commit().await?;
    Ok(())
}
