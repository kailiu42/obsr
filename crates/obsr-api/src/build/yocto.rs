//! Composition build targets and public projections of dispatched waves.

use obsr_db::{
    build::{Target, jobs::JobAttempt},
    transitions::StateMachine as _,
    yocto::{
        results,
        views::{
            self, PlanRef, PlanView, PlanWave, WaveJobFilter, WaveJobRow, WaveJobs, WaveRetention,
        },
    },
};
use obsr_model::{
    types::{MultibuildName, Prpa},
    yocto::{YoctoJobMode, YoctoModeReason},
};
use serde::Serialize;
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::{
    app::AppState,
    auth::Principal,
    authz::Subject,
    error::ApiError,
    source::yocto_plan::{self, BuildAccess},
};

pub(crate) use yocto_plan::{
    build_history as history, build_latest_success as latest_success,
    build_log_selection as log_selection, build_result_targets as result_targets,
};

pub(crate) struct Selection {
    pub(crate) project_id: i64,
    pub(crate) target: Target,
    pub(crate) plan: PlanView,
}

pub(crate) struct LatestSuccess {
    pub(crate) result: Option<Success>,
}

pub(crate) struct Success {
    pub(crate) job: JobAttempt,
    pub(crate) finished_at: OffsetDateTime,
}

pub(crate) struct LogSelection {
    pub(crate) archived: Option<JobAttempt>,
    pub(crate) pending: Option<JobAttempt>,
}

pub(crate) async fn pending_log(
    conn: &mut PgConnection,
    selection: &Selection,
    unit: &MultibuildName,
) -> Result<Option<JobAttempt>, ApiError> {
    use obsr_db::build::jobs::BuildJobState;

    let mut filter = WaveJobFilter {
        after: None,
        limit: views::MAX_PAGE,
    };
    while let WaveJobs::Dispatched { jobs, .. } = views::wave_jobs(
        conn,
        selection.project_id,
        &selection.target,
        PlanRef::Id(selection.plan.id),
        &filter,
    )
    .await
    .map_err(ApiError::internal)?
    {
        for row in &jobs {
            if row.cancel_mode.is_none()
                && row.settlement.is_none()
                && (row.active_lease.is_some()
                    || matches!(row.state, BuildJobState::Signing | BuildJobState::Finished))
                && results::job_units(conn, row.job.id)
                    .await
                    .map_err(ApiError::internal)?
                    .iter()
                    .any(|member| &member.unit == unit)
            {
                return Ok(Some(row.job));
            }
        }
        if jobs.len() < filter.limit as usize {
            break;
        }
        filter.after = jobs.last().map(|row| row.job.id);
    }
    Ok(None)
}

pub(crate) async fn snapshot(
    state: &AppState,
    principal: &Principal,
    prpa: &Prpa,
    plan: Option<i64>,
) -> Result<(PgTransaction<'static>, Subject, Selection), ApiError> {
    yocto_plan::build_snapshot(state, principal, prpa, plan, None, BuildAccess::Read)
        .await?
        .ok_or_else(ApiError::missing)
}

pub(crate) async fn select(
    state: &AppState,
    principal: &Principal,
    prpa: &Prpa,
    name: Option<&MultibuildName>,
) -> Result<Option<Selection>, ApiError> {
    let Some((tx, _, selected)) =
        yocto_plan::build_snapshot(state, principal, prpa, None, name, BuildAccess::Read).await?
    else {
        return Ok(None);
    };
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(Some(selected))
}

#[derive(Serialize, ToSchema)]
#[schema(as = YoctoPlanWave)]
pub(crate) struct Wave {
    plan_id: i64,
    generation: i64,
    retention: Retention,
    dispatched_jobs: Option<u64>,
    retained_jobs: u64,
    settled_jobs: u64,
    total_units: u64,
    settled_units: u64,
    jobs: Vec<WaveJob>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = YoctoWaveRetention)]
enum Retention {
    Complete,
    PartiallyPruned,
    AllJobsPruned,
    Unknown,
}

impl From<WaveRetention> for Retention {
    fn from(retention: WaveRetention) -> Self {
        match retention {
            WaveRetention::Complete => Self::Complete,
            WaveRetention::PartiallyPruned => Self::PartiallyPruned,
            WaveRetention::AllJobsPruned => Self::AllJobsPruned,
            _ => Self::Unknown,
        }
    }
}

#[derive(Serialize, ToSchema)]
#[schema(as = YoctoWaveJob)]
pub(crate) struct WaveJob {
    job_id: i64,
    attempt: u32,
    state: String,
    #[schema(value_type = String)]
    mode: YoctoJobMode,
    #[schema(value_type = Option<String>)]
    mode_reason: Option<YoctoModeReason>,
}

impl From<&WaveJobRow> for WaveJob {
    fn from(row: &WaveJobRow) -> Self {
        Self {
            job_id: row.job.id.get(),
            attempt: row.job.attempt.get(),
            state: row.state.as_str().to_owned(),
            mode: row.mode,
            mode_reason: row.mode_reason,
        }
    }
}

impl Wave {
    pub(crate) async fn load(
        conn: &mut PgConnection,
        selected: &Selection,
        wave: PlanWave,
    ) -> Result<Self, ApiError> {
        let mut filter = WaveJobFilter {
            after: None,
            limit: views::MAX_PAGE,
        };
        let mut jobs = Vec::new();
        let all_settled = wave.settled_jobs == wave.retained_jobs;
        let mut settled_units = if all_settled { wave.assigned_units } else { 0 };
        loop {
            let WaveJobs::Dispatched { jobs: rows, .. } = views::wave_jobs(
                conn,
                selected.project_id,
                &selected.target,
                PlanRef::Id(wave.cursor.plan_id),
                &filter,
            )
            .await
            .map_err(ApiError::internal)?
            else {
                return Err(ApiError::missing());
            };
            filter.after = rows.last().map(|row| row.job.id);
            let done = rows.len() < filter.limit as usize;
            for row in &rows {
                if !all_settled && row.settlement.is_some() {
                    settled_units += results::job_units(conn, row.job.id)
                        .await
                        .map_err(ApiError::internal)?
                        .len() as u64;
                }
                jobs.push(WaveJob::from(row));
            }
            if done {
                break;
            }
        }
        Ok(Self {
            plan_id: wave.cursor.plan_id,
            generation: wave.cursor.generation,
            retention: wave.retention.into(),
            dispatched_jobs: wave.dispatched_jobs,
            retained_jobs: wave.retained_jobs,
            settled_jobs: wave.settled_jobs,
            total_units: wave.assigned_units,
            settled_units,
            jobs,
        })
    }
}
