//! Dispatch accounting and success confirmation, independent of plan retention.

use obsr_model::yocto::YoctoJobMode;
use sqlx::PgConnection;

use super::PlanError;
use crate::build::Target;

/// Context and rebuild boundary for a dispatch budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DispatchCycle {
    /// Immutable context for which history was requested.
    pub context_id: i64,
    /// Latest rebuild generation activated by an installed plan, or zero before any.
    pub rebuild_generation: i64,
}

/// Wave counts and fallback recorded for a dispatch cycle.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DispatchRounds {
    /// Number of dispatched precise waves, regardless of job count.
    pub precise_waves: i64,
    /// Number of dispatched batch waves.
    pub batch_rounds: i64,
    /// Whether batch dispatch followed precise dispatch in this cycle.
    pub fell_back: bool,
}

/// Target history relevant to choosing a dispatch strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DispatchHistory {
    /// Context and active rebuild generation.
    pub cycle: DispatchCycle,
    /// Dispatch counters, absent when pre-upgrade retention left the baseline unknown.
    pub rounds: Option<DispatchRounds>,
    /// Waves observed in this cycle. These are lower bounds when the total is unknown.
    pub observed_rounds: DispatchRounds,
    /// Originating context of the most recently confirmed success at this target.
    pub last_success_context_id: Option<i64>,
}

#[derive(sqlx::FromRow)]
struct HistoryRow {
    installed_context_id: Option<i64>,
    dispatch_rebuild_generation: i64,
    dispatch_precise_waves: i64,
    dispatch_batch_rounds: i64,
    dispatch_fell_back: bool,
    dispatch_history_complete: bool,
    last_success_context_id: Option<i64>,
}

/// Reads the current dispatch cycle and latest success for this target.
///
/// A different or not-yet-installed context has a fresh budget. A rebuild
/// request does not activate its generation until a plan covers the request.
///
/// # Errors
///
/// Returns a database error if the history cannot be read.
pub async fn dispatch_history(
    conn: &mut PgConnection,
    target: &Target,
    context_id: i64,
) -> Result<DispatchHistory, PlanError> {
    let row: Option<HistoryRow> = sqlx::query_as(
        "SELECT p.context_id AS installed_context_id, t.dispatch_rebuild_generation,
                t.dispatch_precise_waves, t.dispatch_batch_rounds, t.dispatch_fell_back,
                t.dispatch_history_complete, t.last_success_context_id
         FROM yocto_targets t
         LEFT JOIN yocto_plans p ON p.id = t.current_plan_id
         WHERE t.repository_id = $1 AND t.arch = $2",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_optional(conn)
    .await?;
    let (observed_rounds, history_complete) = row
        .as_ref()
        .filter(|row| row.installed_context_id == Some(context_id))
        .map_or((DispatchRounds::default(), true), |row| {
            (
                DispatchRounds {
                    precise_waves: row.dispatch_precise_waves,
                    batch_rounds: row.dispatch_batch_rounds,
                    fell_back: row.dispatch_fell_back,
                },
                row.dispatch_history_complete,
            )
        });
    Ok(DispatchHistory {
        cycle: DispatchCycle {
            context_id,
            rebuild_generation: row
                .as_ref()
                .map_or(0, |row| row.dispatch_rebuild_generation),
        },
        rounds: history_complete.then_some(observed_rounds),
        observed_rounds,
        last_success_context_id: row.and_then(|row| row.last_success_context_id),
    })
}

/// Installs a plan and resets the budget on a context or covered rebuild change.
pub(super) async fn install_plan(
    conn: &mut PgConnection,
    target: &Target,
    plan_id: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH boundary AS (
             SELECT t.repository_id, t.arch,
                    fresh.context_id IS DISTINCT FROM prev.context_id AS context_changed,
                    t.rebuild_generation > t.dispatch_rebuild_generation
                        AND fresh.generation >= t.rebuild_generation AS rebuild_covered
             FROM yocto_targets t
             JOIN yocto_plans fresh ON fresh.id = $3
             LEFT JOIN yocto_plans prev ON prev.id = t.current_plan_id
             WHERE t.repository_id = $1 AND t.arch = $2
         ), activation AS (
             SELECT repository_id, arch, rebuild_covered, context_changed OR rebuild_covered AS reset_budget
             FROM boundary
         )
         UPDATE yocto_targets t
         SET current_plan_id = $3,
             dispatch_rebuild_generation = CASE WHEN a.rebuild_covered THEN t.rebuild_generation
                                                ELSE t.dispatch_rebuild_generation END,
             dispatch_precise_waves = CASE WHEN a.reset_budget THEN 0 ELSE t.dispatch_precise_waves END,
             dispatch_batch_rounds = CASE WHEN a.reset_budget THEN 0 ELSE t.dispatch_batch_rounds END,
             dispatch_fell_back = NOT a.reset_budget AND t.dispatch_fell_back,
             dispatch_history_complete = a.reset_budget OR t.dispatch_history_complete
         FROM activation a
         WHERE t.repository_id = a.repository_id AND t.arch = a.arch",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(plan_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Charges the installed cycle once for an enqueued wave, under the target lock.
pub(in crate::yocto) async fn record_dispatch(
    conn: &mut PgConnection,
    target: &Target,
    context_id: i64,
    mode: YoctoJobMode,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE yocto_targets t
         SET dispatch_precise_waves = t.dispatch_precise_waves + $4::boolean::integer,
             dispatch_batch_rounds = t.dispatch_batch_rounds + (NOT $4)::integer,
             dispatch_fell_back = t.dispatch_fell_back OR (NOT $4 AND t.dispatch_precise_waves > 0)
         FROM yocto_plans p
         WHERE t.repository_id = $1 AND t.arch = $2
           AND p.id = t.current_plan_id AND p.context_id = $3",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(context_id)
    .bind(mode == YoctoJobMode::Precise)
    .execute(conn)
    .await?;
    Ok(())
}

/// Records a confirmation using the originating plan, under the target lock.
pub(in crate::yocto) async fn record_success(
    conn: &mut PgConnection,
    target: &Target,
    source_plan_id: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE yocto_targets t
         SET last_success_context_id = p.context_id
         FROM yocto_plans p
         WHERE t.repository_id = $1 AND t.arch = $2
           AND p.id = $3 AND p.repository_id = t.repository_id AND p.arch = t.arch",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(source_plan_id)
    .execute(conn)
    .await?;
    Ok(())
}
