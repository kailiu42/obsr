//! Registered Git sources and durable synchronization.

pub mod credentials;
pub mod issues;
pub mod projection;
pub mod queue;

use obsr_model::scm::{CommitSha, ScmUrl};
use sqlx::{PgConnection, PgTransaction, Row};
use time::OffsetDateTime;

use crate::transitions::StateMachine;

use self::queue::{ScmError, wake};

/// The durable synchronization state of a registered Git source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScmState {
    /// Queued for an initial check, a requested check, or a retry.
    Pending,
    /// Leased to a worker.
    Running,
    /// Last check succeeded; eligible for periodic checks under the source's polling policy.
    Idle,
    /// Last check failed without another immediate retry.
    Failed,
}

impl StateMachine for ScmState {
    const MACHINE: &'static str = "scm_sources";
    const STATES: &'static [Self] = &[Self::Pending, Self::Running, Self::Idle, Self::Failed];
    const INITIAL: &'static [Self] = &[Self::Pending];
    const TRANSITIONS: &'static [(Self, Self)] = &[
        (Self::Pending, Self::Running),
        (Self::Running, Self::Pending),
        (Self::Running, Self::Idle),
        (Self::Running, Self::Failed),
        (Self::Idle, Self::Pending),
        (Self::Failed, Self::Pending),
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Idle => "idle",
            Self::Failed => "failed",
        }
    }
}

/// The Git source that manages a project or package.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ManagedSource {
    /// Identity of this registration.
    pub id: i64,
    /// The project that owns the source.
    pub project_id: i64,
    /// The directly managed package, or `None` for a project-wide source.
    pub package_id: Option<i64>,
    /// Validated Git URL, including the optional ref and subdirectory.
    pub url: ScmUrl,
    /// Last successfully applied commit for this configuration.
    pub current_commit: Option<CommitSha>,
    /// Current synchronization state.
    pub state: ScmState,
    /// The current check or a follow-up must bring the published source up to date.
    pub stale: bool,
    /// Database time of the most recent successful or failed check.
    pub checked_at: Option<OffsetDateTime>,
    /// Database time when the current commit was first applied.
    pub synced_at: Option<OffsetDateTime>,
    /// Fixed, credential-free diagnostic from the last unsuccessful check.
    pub last_error: Option<ScmDiagnostic>,
}

/// A sanitized diagnostic suitable for showing in source status.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScmDiagnostic {
    /// Stable failure classification.
    pub code: String,
    /// Bounded explanatory text without fetcher output or repository credentials.
    pub detail: String,
}

/// Registers a source and schedules a check, revoking any lease on a changed URL.
///
/// Use the caller's transaction so the registration and its wakeup commit
/// together. Registering the same URL is a no-op.
///
/// # Errors
///
/// Returns an error if the transaction is not read committed, the scope is not
/// live, or PostgreSQL cannot write the registration.
pub async fn set_source(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    package_id: Option<i64>,
    url: &ScmUrl,
) -> Result<i64, ScmError> {
    if !super::references::read_committed(tx).await? {
        return Err(ScmError::RequiresReadCommitted);
    }
    lock_scope(tx, project_id, package_id).await?;
    let layer_managed: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM yocto_projects WHERE project_id = $1 AND role IN ('layer', 'bitbake')
         )",
    )
    .bind(project_id)
    .fetch_one(&mut **tx)
    .await?;
    if layer_managed {
        if package_id.is_some() {
            return Err(ScmError::ProjectSourceRequired);
        }
        url.for_layer().map_err(|_| ScmError::InvalidLayerUrl)?;
    }
    let git_ref = url.git_ref().map(|value| value.as_str());
    let fixed_ref = git_ref.is_some_and(|value| value.parse::<CommitSha>().is_ok());
    let id = sqlx::query_scalar(
        "WITH configured AS (
             INSERT INTO scm_sources (project_id, package_id, url, repository_url, git_ref, fixed_ref)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (project_id, package_id) DO UPDATE
             SET url = EXCLUDED.url, repository_url = EXCLUDED.repository_url,
                 git_ref = EXCLUDED.git_ref, fixed_ref = EXCLUDED.fixed_ref, credential_name = NULL,
                 state = 'pending', stale = true, rerun = false, failures = 0,
                 run_at = clock_timestamp(), lease_owner = NULL, lease_expires_at = NULL,
                 current_commit = NULL, checked_at = NULL, synced_at = NULL,
                 last_error_code = NULL, last_error_detail = NULL
             WHERE scm_sources.url <> EXCLUDED.url
             RETURNING id
         ), cleared AS (
             DELETE FROM scm_sync_issues i USING configured c WHERE i.source_id = c.id
         )
         SELECT id FROM configured",
    )
    .bind(project_id)
    .bind(package_id)
    .bind(url.as_str())
    .bind(url.repository_url())
    .bind(git_ref)
    .bind(fixed_ref)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(id) = id {
        wake(tx).await?;
        return Ok(id);
    }

    Ok(sqlx::query_scalar(
        "SELECT id FROM scm_sources WHERE project_id = $1 AND package_id IS NOT DISTINCT FROM $2",
    )
    .bind(project_id)
    .bind(package_id)
    .fetch_one(&mut **tx)
    .await?)
}

/// Removes the exact registration, revoking any lease, without removing an inherited source.
///
/// Call inside the caller's transaction. Returns whether a row was removed.
///
/// # Errors
///
/// Returns an error if the scope is not live or PostgreSQL cannot remove the registration.
pub async fn remove_source(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    package_id: Option<i64>,
) -> Result<bool, ScmError> {
    lock_scope(tx, project_id, package_id).await?;
    let result = sqlx::query(
        "DELETE FROM scm_sources WHERE project_id = $1 AND package_id IS NOT DISTINCT FROM $2",
    )
    .bind(project_id)
    .bind(package_id)
    .execute(&mut **tx)
    .await?;
    Ok(result.rows_affected() != 0)
}

/// Requests a check of the exact registration; running work records one follow-up check.
///
/// Call inside the caller's transaction. A request for already pending work coalesces.
///
/// # Errors
///
/// Returns an error if the scope or registration is missing or the request cannot be recorded.
pub async fn request_sync(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    package_id: Option<i64>,
) -> Result<(), ScmError> {
    request(tx, project_id, package_id, false).await?;
    Ok(())
}

/// Marks the exact registration stale and requests a check, coalescing like [`request_sync`].
///
/// Returns whether the request changed the source from fresh to stale. This does not append
/// a `source.changed` event; the caller can append one in the same transaction if needed.
///
/// # Errors
///
/// Returns an error if the scope or registration is missing or the request cannot be recorded.
pub async fn request_update(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    package_id: Option<i64>,
) -> Result<bool, ScmError> {
    request(tx, project_id, package_id, true).await
}

async fn request(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    package_id: Option<i64>,
    mark_stale: bool,
) -> Result<bool, ScmError> {
    lock_scope(tx, project_id, package_id).await?;
    let row = sqlx::query(
        "SELECT id, state, stale, rerun FROM scm_sources
         WHERE project_id = $1 AND package_id IS NOT DISTINCT FROM $2 FOR NO KEY UPDATE",
    )
    .bind(project_id)
    .bind(package_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(ScmError::NotFound)?;
    let id: i64 = row.try_get("id")?;
    let was_stale: bool = row.try_get("stale")?;
    let updated = mark_stale && !was_stale;
    let state = parse_state(row.try_get("state")?)?;
    match state {
        ScmState::Pending | ScmState::Running => {
            let running = state == ScmState::Running;
            if updated || (running && !row.try_get::<bool, _>("rerun")?) {
                sqlx::query("UPDATE scm_sources SET rerun = $2, stale = $3 WHERE id = $1")
                    .bind(id)
                    .bind(running)
                    .bind(was_stale || mark_stale)
                    .execute(&mut **tx)
                    .await?;
            }
        }
        ScmState::Idle | ScmState::Failed => {
            sqlx::query(
                "UPDATE scm_sources SET state = 'pending', failures = 0,
                     run_at = clock_timestamp(), stale = $2 WHERE id = $1",
            )
            .bind(id)
            .bind(was_stale || mark_stale)
            .execute(&mut **tx)
            .await?;
            wake(tx).await?;
        }
    }
    Ok(updated)
}

/// Finds the live scope's direct source, falling back to its project when no package source exists.
///
/// A caller that uses this to authorize a write must already hold the scope locks.
///
/// # Errors
///
/// Returns an error if the stored data is invalid or PostgreSQL cannot read it.
pub async fn find_managing_source(
    conn: &mut PgConnection,
    project_id: i64,
    package_id: Option<i64>,
) -> Result<Option<ManagedSource>, ScmError> {
    find_source_in_scope(conn, project_id, package_id, true).await
}

/// Finds the exact live registration without inheriting a project source.
///
/// # Errors
///
/// Returns an error if the stored data is invalid or PostgreSQL cannot read it.
pub async fn find_source(
    conn: &mut PgConnection,
    project_id: i64,
    package_id: Option<i64>,
) -> Result<Option<ManagedSource>, ScmError> {
    find_source_in_scope(conn, project_id, package_id, false).await
}

async fn find_source_in_scope(
    conn: &mut PgConnection,
    project_id: i64,
    package_id: Option<i64>,
    inherit: bool,
) -> Result<Option<ManagedSource>, ScmError> {
    sqlx::query(
        "SELECT s.id, s.project_id, s.package_id, s.url, s.current_commit, s.state, s.stale,
                s.checked_at, s.synced_at, s.last_error_code, s.last_error_detail
         FROM scm_sources s JOIN projects p ON p.id = s.project_id
         WHERE s.project_id = $1 AND p.deleted_at IS NULL
           AND (s.package_id IS NOT DISTINCT FROM $2 OR ($3 AND s.package_id IS NULL))
           AND ($2::bigint IS NULL OR EXISTS (
               SELECT 1 FROM packages k
               WHERE k.id = $2 AND k.project_id = $1 AND k.deleted_at IS NULL
           ))
         ORDER BY s.package_id NULLS LAST LIMIT 1",
    )
    .bind(project_id)
    .bind(package_id)
    .bind(inherit)
    .fetch_optional(conn)
    .await?
    .map(|row| {
        let commit: Option<&str> = row.try_get("current_commit")?;
        let last_error = match (
            row.try_get("last_error_code")?,
            row.try_get("last_error_detail")?,
        ) {
            (Some(code), Some(detail)) => Some(ScmDiagnostic { code, detail }),
            (None, None) => None,
            _ => return Err(ScmError::InvalidSource),
        };
        Ok(ManagedSource {
            id: row.try_get("id")?,
            project_id: row.try_get("project_id")?,
            package_id: row.try_get("package_id")?,
            url: parse_url(row.try_get("url")?)?,
            current_commit: commit
                .map(str::parse)
                .transpose()
                .map_err(|_| ScmError::InvalidSource)?,
            state: parse_state(row.try_get("state")?)?,
            stale: row.try_get("stale")?,
            checked_at: row.try_get("checked_at")?,
            synced_at: row.try_get("synced_at")?,
            last_error,
        })
    })
    .transpose()
}

async fn lock_scope(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    package_id: Option<i64>,
) -> Result<(), ScmError> {
    // Project-wide changes must exclude package writers holding FOR SHARE on
    // the parent. Package-local changes use the same lock order as revisions.
    let query = if package_id.is_some() {
        "SELECT id FROM projects WHERE id = $1 AND deleted_at IS NULL FOR SHARE"
    } else {
        "SELECT id FROM projects WHERE id = $1 AND deleted_at IS NULL FOR NO KEY UPDATE"
    };
    sqlx::query_scalar::<_, i64>(query)
        .bind(project_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ScmError::NotFound)?;

    if let Some(package_id) = package_id {
        sqlx::query_scalar::<_, i64>(
            "SELECT id FROM packages
             WHERE id = $1 AND project_id = $2 AND deleted_at IS NULL FOR NO KEY UPDATE",
        )
        .bind(package_id)
        .bind(project_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ScmError::NotFound)?;
    }
    Ok(())
}

fn parse_url(value: &str) -> Result<ScmUrl, ScmError> {
    ScmUrl::parse(value).map_err(|_| ScmError::InvalidSource)
}

fn parse_state(value: &str) -> Result<ScmState, ScmError> {
    ScmState::from_db_str(value).ok_or(ScmError::InvalidSource)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{ScmState, StateMachine};

    proptest! {
        #[test]
        fn state_sequences_require_a_claim_between_queued_and_settled(
            actions in prop::collection::vec(0usize..4, 1..80),
        ) {
            let mut state = ScmState::Pending;
            for action in actions {
                let next = ScmState::STATES[action];
                let allowed = ScmState::allows(state, next);
                let requires_claim = match state {
                    ScmState::Pending => next != ScmState::Running,
                    ScmState::Running => next == ScmState::Running,
                    ScmState::Idle | ScmState::Failed => next != ScmState::Pending,
                };
                prop_assert_eq!(allowed, !requires_claim);
                if allowed {
                    state = next;
                }
            }
        }
    }
}
