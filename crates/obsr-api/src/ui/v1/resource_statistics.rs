//! Historical resource sizing statistics for worker pools.

use axum::{
    Extension, Json,
    extract::{Query, State},
    http::Uri,
};
use obsr_db::build::telemetry::{self, PoolStats};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{resource_pools::ResourceRatios, resources::Charge};
use crate::{
    app::AppState,
    auth::Principal,
    error::ApiError,
    source::invalid,
    ui::{UiError, problem::Problem},
};

const RESOURCE_STATISTICS: &str = "/ui-api/v1/resource-statistics";
const DEFAULT_DAYS: u32 = 14;
const MAX_DAYS: u32 = 30;
const THRESHOLDS: RolloutThresholds = RolloutThresholds {
    min_samples: 500,
    min_span_seconds: 604_800,
    min_memory_coverage: 0.99,
    max_memory_ratio_median: 1.6,
    min_replay_makespan_reduction: 0.15,
    max_first_attempt_oom_rate: 0.01,
    rollback_first_attempt_oom_rate: 0.03,
};

pub(in crate::ui) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(get_resource_statistics))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct StatisticsQuery {
    /// Number of trailing 24-hour days to include.
    #[param(default = 14, minimum = 1, maximum = 30)]
    days: Option<u32>,
}

#[derive(Serialize, ToSchema)]
struct ResourceStatistics {
    window: StatisticsWindow,
    thresholds: RolloutThresholds,
    /// Pools with attributed attempts in the window, sorted by pool name.
    pools: Vec<PoolStatistics>,
}

#[derive(Serialize, ToSchema)]
struct StatisticsWindow {
    /// Inclusive start, in Unix seconds.
    start: i64,
    /// Exclusive end, in Unix seconds.
    end: i64,
}

/// Advisory rollout thresholds for each pool and mode, not for pooled modes.
#[derive(Serialize, ToSchema)]
struct RolloutThresholds {
    min_samples: u64,
    min_span_seconds: i64,
    min_memory_coverage: f64,
    max_memory_ratio_median: f64,
    min_replay_makespan_reduction: f64,
    max_first_attempt_oom_rate: f64,
    /// Rollback threshold for first attempts observed in enforce mode.
    rollback_first_attempt_oom_rate: f64,
}

#[derive(Serialize, ToSchema)]
struct PoolStatistics {
    pool: String,
    /// Dispatch mode of the latest completed attempt, not the current pool configuration.
    /// An attempt dispatched before a mode switch can finish after the switch.
    /// Exact timestamp ties select the lexicographically greatest mode name.
    latest_observed_mode: &'static str,
    /// Observed modes, sorted by mode name.
    modes: Vec<ModeStatistics>,
}

#[derive(Serialize, ToSchema)]
struct ModeStatistics {
    /// Sizing mode captured at dispatch: `off`, `shadow` or `enforce`.
    mode: &'static str,
    samples: u64,
    /// First completion in this group, in Unix seconds.
    first_finished_at: i64,
    /// Last completion in this group, in Unix seconds.
    last_finished_at: i64,
    /// Whole seconds elapsed between the first and last completion.
    span_seconds: i64,
    /// Null if no recommendation can be conclusively compared with measured memory.
    #[schema(required)]
    memory_coverage: Option<MemoryCoverage>,
    /// Median recommended memory divided by the nonzero working-set peak of comparable samples.
    #[schema(required)]
    memory_ratio_median: Option<f64>,
    /// Null if the group has no first attempts.
    #[schema(required)]
    first_attempts: Option<FirstAttempts>,
    /// Null if the group has no attempts with both a shadow and an actual grant.
    #[schema(required)]
    shadow: Option<ShadowStatistics>,
    /// Always null: the statistics endpoint does not perform replay.
    #[schema(required)]
    replay_makespan_reduction: Option<f64>,
}

#[derive(Serialize, ToSchema)]
struct MemoryCoverage {
    covered: u64,
    known: u64,
    /// Covered divided by known, not by all samples.
    rate: f64,
}

#[derive(Serialize, ToSchema)]
struct FirstAttempts {
    total: u64,
    oom_strong: u64,
    oom_weak: u64,
    /// Strong plus weak memory exhaustion divided by all first attempts.
    oom_rate: f64,
}

#[derive(Serialize, ToSchema)]
struct ShadowStatistics {
    samples: u64,
    recommended: Charge,
    actual: Charge,
    /// Summed recommended charges divided by summed actual charges, per resource.
    ratio: ResourceRatios,
}

impl From<&PoolStats> for ModeStatistics {
    fn from(row: &PoolStats) -> Self {
        Self {
            mode: row.mode.as_str(),
            samples: row.samples,
            first_finished_at: row.first_finished_at.unix_timestamp(),
            last_finished_at: row.last_finished_at.unix_timestamp(),
            span_seconds: (row.last_finished_at - row.first_finished_at).whole_seconds(),
            memory_coverage: row.memory_coverage.map(|coverage| MemoryCoverage {
                covered: coverage.covered,
                known: coverage.known,
                rate: coverage.covered as f64 / coverage.known as f64,
            }),
            memory_ratio_median: row.memory_ratio_median,
            first_attempts: row.first_attempts.map(|attempts| FirstAttempts {
                total: attempts.total,
                oom_strong: attempts.oom_strong,
                oom_weak: attempts.oom_weak,
                oom_rate: (attempts.oom_strong + attempts.oom_weak) as f64 / attempts.total as f64,
            }),
            shadow: row.shadow.map(|shadow| ShadowStatistics {
                samples: shadow.samples,
                recommended: shadow.recommended.into(),
                actual: shadow.actual.into(),
                ratio: ResourceRatios::between(shadow.recommended, shadow.actual),
            }),
            replay_makespan_reduction: None,
        }
    }
}

/// Summarize historical resource sizing telemetry by pool and rollout mode.
///
/// The two first-attempt OOM thresholds apply to enforce mode. The remaining
/// thresholds apply to shadow mode and do not trigger a mode change.
/// Failed KVM builds lack guest memory statistics, which can bias observed
/// memory coverage upward. Compare `known` with `samples` before using the rate.
#[utoipa::path(
    get, path = RESOURCE_STATISTICS, operation_id = "getResourceStatistics",
    params(StatisticsQuery),
    security(("sessionCookie" = [])),
    responses(
        (status = 200, body = ResourceStatistics),
        (status = 400, description = "Invalid days query parameter", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, description = "Session required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Administrator required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 500, description = "Unable to load pool statistics", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn get_resource_statistics(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    uri: Uri,
) -> Result<Json<ResourceStatistics>, UiError> {
    state
        .authz
        .subject_uncached(&principal)
        .await?
        .require_admin()?;
    let Query(query) = Query::<StatisticsQuery>::try_from_uri(&uri).map_err(|_| invalid("days"))?;
    let days = query.days.unwrap_or(DEFAULT_DAYS);
    if !(1..=MAX_DAYS).contains(&days) {
        return Err(invalid("days must be between 1 and 30").into());
    }

    // Query the same whole-second window that the response exposes.
    let end = OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp())
        .expect("rounding a valid UTC time down to whole seconds preserves its range");
    let start = end - Duration::days(i64::from(days));
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let rows = telemetry::pool_stats(&mut conn, start..end)
        .await
        .map_err(ApiError::internal)?;
    drop(conn);

    Ok(Json(ResourceStatistics {
        window: StatisticsWindow {
            start: start.unix_timestamp(),
            end: end.unix_timestamp(),
        },
        thresholds: THRESHOLDS,
        pools: group_pools(rows),
    }))
}

fn group_pools(mut rows: Vec<PoolStats>) -> Vec<PoolStatistics> {
    rows.sort_unstable_by(|a, b| (&a.pool, a.mode.as_str()).cmp(&(&b.pool, b.mode.as_str())));
    let mut rows = rows.into_iter().peekable();
    let mut pools = Vec::new();
    while let Some(first) = rows.next() {
        let mut latest = (first.last_finished_at, first.mode.as_str());
        let mut modes = vec![ModeStatistics::from(&first)];
        while let Some(row) = rows.next_if(|row| row.pool == first.pool) {
            latest = latest.max((row.last_finished_at, row.mode.as_str()));
            modes.push(ModeStatistics::from(&row));
        }
        pools.push(PoolStatistics {
            pool: first.pool,
            latest_observed_mode: latest.1,
            modes,
        });
    }
    pools
}
