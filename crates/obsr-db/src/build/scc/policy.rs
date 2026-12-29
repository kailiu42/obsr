//! Project-scoped SCC policy and transactional policy changes.

use std::collections::BTreeSet;

use obsr_model::events::{EventPayload, SccPolicyChangedV1};
use obsr_model::scc::{EffectivePolicy, PolicyOptions, PolicyRevision};
use obsr_model::types::{Login, ProjectName};
use sqlx::types::Json;
use sqlx::{PgExecutor, PgTransaction};

use super::SccError;
use crate::events::{self, NewEvent};

/// The persisted explicit values, their effective values, and CAS revision.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PolicyRecord {
    /// Current revision, or zero if the project has never changed policy.
    pub revision: PolicyRevision,
    /// Revision of the last effective change; explicit-only changes do not advance it.
    pub effective_revision: PolicyRevision,
    /// Exactly the values explicitly set for the project.
    pub explicit: PolicyOptions,
    /// Policy obtained by resolving the defaults.
    pub effective: EffectivePolicy,
}

/// Reads the SCC policy of a live project by stable project ID.
///
/// # Errors
///
/// Returns an error if the project does not exist or the policy cannot be read.
pub async fn get_policy<'e>(
    executor: impl PgExecutor<'e>,
    project_id: i64,
) -> Result<PolicyRecord, SccError> {
    let (revision, effective_revision, Json(explicit)) =
        sqlx::query_as::<_, (i64, i64, Json<PolicyOptions>)>(
            "SELECT COALESCE(s.revision, 0), COALESCE(s.effective_revision, 0),
                COALESCE(s.options, '{}'::jsonb)
         FROM projects p LEFT JOIN scc_project_policy s ON s.project_id = p.id
         WHERE p.id = $1 AND p.deleted_at IS NULL",
        )
        .bind(project_id)
        .fetch_optional(executor)
        .await?
        .ok_or(SccError::InvalidInput)?;
    Ok(PolicyRecord {
        revision: PolicyRevision(revision),
        effective_revision: PolicyRevision(effective_revision),
        effective: explicit.effective(),
        explicit,
    })
}

/// Holds the policy stable while a caller checks the revision and starts a run.
pub(crate) async fn lock_policy(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
) -> Result<PolicyRecord, SccError> {
    require_read_committed(tx).await?;
    sqlx::query_scalar::<_, i64>(
        "SELECT id FROM projects WHERE id = $1 AND deleted_at IS NULL FOR SHARE",
    )
    .bind(project_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(SccError::InvalidInput)?;
    get_policy(&mut **tx, project_id).await
}

/// Replaces all explicit settings, after checking the current revision.
///
/// Changes to explicit settings are audited. Only a change to the effective
/// values produces an outbox event. Policy, audit, and outbox are transactional.
///
/// # Errors
///
/// Requires READ COMMITTED, a live project, a matching revision, and a
/// configuration whose selectors refer to configured targets in the project.
pub async fn write_policy(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    expected: PolicyRevision,
    explicit: PolicyOptions,
    actor: &Login,
) -> Result<PolicyRecord, SccError> {
    // Lock the project, not a potentially absent policy row. Waiting writers
    // need a fresh statement snapshot to see the winner's insert or update.
    require_read_committed(tx).await?;
    let project: String = sqlx::query_scalar(
        "SELECT name FROM projects WHERE id = $1 AND deleted_at IS NULL FOR NO KEY UPDATE",
    )
    .bind(project_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(SccError::InvalidInput)?;
    let current = get_policy(&mut **tx, project_id).await?;
    if current.revision != expected {
        return Err(SccError::Conflict);
    }
    if current.explicit == explicit {
        return Ok(current);
    }
    let project: ProjectName = project.parse().map_err(|_| SccError::InvalidInput)?;
    explicit
        .validate(&project)
        .map_err(|_| SccError::InvalidInput)?;
    validate_targets(tx, project_id, &explicit).await?;
    let effective = explicit.effective();
    let revision = PolicyRevision(expected.0.checked_add(1).ok_or(SccError::InvalidInput)?);

    let before = serde_json::to_value(current.explicit)?;
    let after = serde_json::to_value(&explicit)?;
    let event = (current.effective != effective)
        .then(|| serde_json::to_value(SccPolicyChangedV1::new(project_id, project, revision)))
        .transpose()?;
    let effective_revision = if event.is_some() {
        revision
    } else {
        current.effective_revision
    };
    let version = i16::try_from(SccPolicyChangedV1::VERSION).map_err(|_| SccError::InvalidInput)?;
    sqlx::query(
        "INSERT INTO scc_project_policy (project_id, revision, effective_revision, options)
         VALUES ($1, $2, $3, $4) ON CONFLICT (project_id) DO UPDATE
         SET revision = EXCLUDED.revision, effective_revision = EXCLUDED.effective_revision,
             options = EXCLUDED.options",
    )
    .bind(project_id)
    .bind(revision.0)
    .bind(effective_revision.0)
    .bind(&after)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO scc_project_policy_audit (project_id, revision, actor, before_options, after_options)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(project_id)
    .bind(revision.0)
    .bind(actor.as_str())
    .bind(&before)
    .bind(&after)
    .execute(&mut **tx)
    .await?;
    if let Some(payload) = event {
        events::append(
            tx,
            &NewEvent {
                kind: SccPolicyChangedV1::TYPE,
                version,
                payload: &payload,
            },
        )
        .await?;
    }
    Ok(PolicyRecord {
        revision,
        effective_revision,
        explicit,
        effective,
    })
}

/// Clears explicit values while retaining the revision history.
///
/// # Errors
///
/// Has the same project, revision, and transaction requirements as [`write_policy`].
pub async fn reset_policy(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    expected: PolicyRevision,
    actor: &Login,
) -> Result<PolicyRecord, SccError> {
    write_policy(tx, project_id, expected, PolicyOptions::default(), actor).await
}

async fn require_read_committed(tx: &mut PgTransaction<'_>) -> Result<(), SccError> {
    let read_committed: bool =
        sqlx::query_scalar("SELECT current_setting('transaction_isolation') = 'read committed'")
            .fetch_one(&mut **tx)
            .await?;
    if !read_committed {
        return Err(SccError::InvalidInput);
    }
    Ok(())
}

async fn validate_targets(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    options: &PolicyOptions,
) -> Result<(), SccError> {
    let targets: BTreeSet<_> = options.targets().collect();
    if targets.is_empty() {
        return Ok(());
    }
    let (repositories, arches): (Vec<_>, Vec<_>) = targets
        .iter()
        .map(|target| (target.repository().as_str(), target.arch().as_str()))
        .unzip();
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (
             SELECT 1 FROM unnest($2::text[], $3::text[]) AS selected(repository, arch)
             JOIN repositories r ON r.project_id = $1 AND r.name = selected.repository
             JOIN repository_architectures a ON a.repository_id = r.id AND a.arch = selected.arch
             ORDER BY r.id, a.arch FOR SHARE OF r, a
         ) AS valid",
    )
    .bind(project_id)
    .bind(repositories)
    .bind(arches)
    .fetch_one(&mut **tx)
    .await?;
    if usize::try_from(count) != Ok(targets.len()) {
        return Err(SccError::InvalidInput);
    }
    Ok(())
}
