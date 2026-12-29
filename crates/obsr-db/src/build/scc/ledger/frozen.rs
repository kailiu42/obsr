use obsr_model::scc::{Generation, PolicyRevision, RunState};
use serde_json::Value;
use sqlx::PgConnection;

use super::{Run, SccError, Target};
use crate::transitions::StateMachine;

/// The current terminal decision blocking a member, independent of run retention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenMember {
    /// Concrete multibuild member.
    pub member: String,
    /// Generation in which the member was frozen.
    pub generation: Generation,
    /// Run that froze the member; its historical row may already be gone.
    pub source_run_id: i64,
    /// One-based wave at the terminal decision.
    pub wave: i16,
    /// `held`, `discarded`, `graph_changed` or `failed`.
    pub state: RunState,
    /// Optional diagnostic from the terminal decision.
    pub diagnostic: Option<Value>,
}

#[derive(sqlx::FromRow)]
struct FrozenRow {
    member: String,
    generation: i64,
    source_run_id: i64,
    wave: i16,
    state: String,
    diagnostic: Option<Value>,
}

/// Recovers effective freezes for an active target, ordered by member.
///
/// For scheduler recovery, read this and [`super::active_runs`] (and any
/// dependent reads) in one repeatable-read snapshot. A freeze never returns a
/// candidate view, and a changed effective policy hides old freezes even before
/// [`super::invalidate_policy`] releases their references.
///
/// # Errors
///
/// Returns a database or persisted data error.
pub async fn frozen_members(
    connection: &mut PgConnection,
    target: &Target,
) -> Result<Vec<FrozenMember>, SccError> {
    sqlx::query_as::<_, FrozenRow>(
        "SELECT f.member, f.generation, f.source_run_id, f.wave, f.state, f.diagnostic
         FROM scc_frozen_member f
         JOIN scc_generation g ON g.id = f.generation
         JOIN repository_architectures a ON (a.repository_id, a.arch) = (f.repository_id, f.arch)
         JOIN repositories r ON r.id = f.repository_id
         JOIN projects p ON p.id = r.project_id
         LEFT JOIN scc_project_policy s ON s.project_id = p.id
         WHERE f.repository_id = $1 AND f.arch = $2 AND p.deleted_at IS NULL
           AND g.effective_policy_revision = COALESCE(s.effective_revision, 0)
         ORDER BY f.member",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_all(connection)
    .await?
    .into_iter()
    .map(|row| {
        Ok(FrozenMember {
            member: row.member,
            generation: Generation(row.generation),
            source_run_id: row.source_run_id,
            wave: row.wave,
            state: RunState::from_db_str(&row.state).ok_or(SccError::InvalidInput)?,
            diagnostic: row.diagnostic,
        })
    })
    .collect()
}

pub(super) async fn record(
    connection: &mut PgConnection,
    run: &Run,
    state: RunState,
    diagnostic: &Value,
) -> Result<(), SccError> {
    sqlx::query(
        "INSERT INTO scc_frozen_member
             (repository_id, arch, member, generation, source_run_id, wave, state, diagnostic)
         SELECT repository_id, arch, member, generation, run_id, $2, $3, $4
         FROM scc_member WHERE run_id = $1
         ON CONFLICT (repository_id, arch, member) DO UPDATE SET
             generation = EXCLUDED.generation, source_run_id = EXCLUDED.source_run_id,
             wave = EXCLUDED.wave, state = EXCLUDED.state, diagnostic = EXCLUDED.diagnostic",
    )
    .bind(run.version.id)
    .bind(run.wave)
    .bind(state.as_str())
    .bind(diagnostic)
    .execute(connection)
    .await?;
    Ok(())
}

pub(super) async fn reject_reconcile(
    connection: &mut PgConnection,
    target: &Target,
    generation: Generation,
    members: &[&str],
) -> Result<(), SccError> {
    // The caller has already checked that the replacement generation's policy
    // is current. Old-policy freezes must not constrain its topology.
    let frozen: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT FROM scc_frozen_member f
             JOIN scc_generation frozen_policy ON frozen_policy.id = f.generation
             JOIN scc_generation run_policy
               ON run_policy.id = $3
              AND run_policy.effective_policy_revision = frozen_policy.effective_policy_revision
             WHERE f.repository_id = $1 AND f.arch = $2 AND f.member = ANY($4)
         )",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(generation.0)
    .bind(members)
    .fetch_one(connection)
    .await?;
    if frozen {
        return Err(SccError::Conflict);
    }
    Ok(())
}

pub(super) async fn thaw_generation(
    connection: &mut PgConnection,
    target: &Target,
    generation: Generation,
) -> Result<(), SccError> {
    // The UPDATE shares the DELETE's snapshot. Subtract the new membership
    // explicitly to see whether each held run still backs another freeze.
    sqlx::query(
        "WITH new_members AS MATERIALIZED (
             SELECT member FROM scc_member
             WHERE repository_id = $1 AND arch = $2 AND generation = $3
         ), thawed AS (
             DELETE FROM scc_frozen_member f USING new_members m
             WHERE f.repository_id = $1 AND f.arch = $2 AND f.member = m.member
             RETURNING f.source_run_id, f.state
         )
         UPDATE scc_run r SET base_view = NULL, candidate_view = NULL, revision = r.revision + 1
         WHERE r.id IN (SELECT source_run_id FROM thawed WHERE state = 'held')
           AND (r.base_view IS NOT NULL OR r.candidate_view IS NOT NULL)
           AND NOT EXISTS (
               SELECT FROM scc_frozen_member f
               WHERE f.source_run_id = r.id AND f.state = 'held'
                 AND NOT EXISTS (SELECT FROM new_members m WHERE m.member = f.member)
           )",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(generation.0)
    .execute(connection)
    .await?;
    Ok(())
}

pub(super) async fn invalidate(
    connection: &mut PgConnection,
    target: &Target,
    effective_revision: PolicyRevision,
) -> Result<u64, SccError> {
    let superseded: i64 = sqlx::query_scalar(
        "WITH thawed AS (
             DELETE FROM scc_frozen_member f USING scc_generation g
             WHERE f.repository_id = $1 AND f.arch = $2
               AND f.generation = g.id AND g.effective_policy_revision <> $3
         ), updated AS (
             UPDATE scc_run r
             SET state = CASE WHEN r.state = 'running' THEN 'superseded' ELSE r.state END,
                 revision = r.revision + 1, finished_at = COALESCE(r.finished_at, now()),
                 base_view = NULL, candidate_view = NULL
             FROM scc_generation g
             WHERE r.repository_id = $1 AND r.arch = $2
               AND r.generation = g.id AND g.effective_policy_revision <> $3
               AND (r.state = 'running' OR (r.state = 'held'
                    AND (r.base_view IS NOT NULL OR r.candidate_view IS NOT NULL)))
             RETURNING r.state
         )
         SELECT count(*) FROM updated WHERE state = 'superseded'",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(effective_revision.0)
    .fetch_one(connection)
    .await?;
    u64::try_from(superseded).map_err(|_| SccError::InvalidInput)
}
