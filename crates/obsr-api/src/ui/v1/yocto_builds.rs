//! Authoritative target snapshots with disposable worker progress.

use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    response::{Response, sse::Event},
};
use futures_util::{
    StreamExt as _,
    stream::{self, FuturesUnordered},
};
use obsr_backend::{Backend, YoctoProgressSnapshot};
use obsr_db::{
    build::jobs::JobLease,
    transitions::StateMachine as _,
    yocto::views::{self, JobUnitFilter, PlanRef, WaveJobFilter, WaveJobRow, WaveJobs},
};
use obsr_model::types::{Arch, JobId, MultibuildName, ProjectName, Prpa, RepoName};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use time::OffsetDateTime;
use tokio::time::{Instant, timeout_at};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    build::yocto::{self, Selection},
    error::ApiError,
    source::invalid,
    ui::{UiError, problem::Problem, sse::Client},
};

const BUILD: &str = "/ui-api/v1/projects/{project}/yocto/builds/{repo}/{arch}";
const EVENTS: &str = "/ui-api/v1/projects/{project}/yocto/builds/{repo}/{arch}/events";
const CACHE_READS: usize = 16;
const CACHE_DEADLINE: Duration = Duration::from_secs(1);

pub(in crate::ui) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_build))
        .routes(routes!(build_events))
}

#[derive(Deserialize)]
struct BuildQuery {
    plan: Option<i64>,
}

impl BuildQuery {
    fn plan(self) -> Result<Option<i64>, ApiError> {
        if self.plan.is_some_and(|id| id <= 0) {
            return Err(invalid("plan"));
        }
        Ok(self.plan)
    }
}

#[derive(PartialEq, Serialize, ToSchema)]
struct YoctoBuildSnapshot {
    plan_id: i64,
    generation: i64,
    dispatched: bool,
    jobs: Vec<YoctoBuildJob>,
    /// Null if no valid samples reported at least one cache query.
    cache: Option<YoctoBuildCache>,
}

#[derive(PartialEq, Serialize, ToSchema)]
struct YoctoBuildJob {
    job_id: i64,
    attempt: u32,
    state: &'static str,
    cancel_requested: bool,
    /// Best-effort and only present for a live, uncancelled assignment.
    progress: Option<YoctoBuildProgress>,
}

#[derive(PartialEq, Serialize, ToSchema)]
struct YoctoBuildProgress {
    #[schema(value_type = String)]
    unit: MultibuildName,
    sequence: u64,
    completed: u64,
    total: u64,
}

#[derive(PartialEq, Serialize, ToSchema)]
struct YoctoBuildCache {
    hits: u128,
    queries: u128,
    /// Hits divided by queries, not an average of per-job ratios.
    ratio: f64,
}

#[utoipa::path(
    get, path = BUILD, operation_id = "getYoctoBuild",
    security((), ("sessionCookie" = [])),
    params(
        ("project" = String, Path), ("repo" = String, Path), ("arch" = String, Path),
        ("plan" = Option<i64>, Query, minimum = 1, description = "Plan ID; omit for the installed plan")
    ),
    responses(
        (status = 200, description = "Target jobs, live progress and aggregate sstate counters", body = YoctoBuildSnapshot),
        (status = 403, description = "A source or reference is not readable", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Target or plan not visible", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn get_build(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, repo, arch)): Path<(ProjectName, RepoName, Arch)>,
    Query(query): Query<BuildQuery>,
) -> Result<Json<YoctoBuildSnapshot>, UiError> {
    Ok(Json(
        read(
            &state,
            &principal,
            &Prpa::new(project, repo, arch),
            query.plan()?,
            &mut HashMap::new(),
        )
        .await?,
    ))
}

/// Subscribe to lossy `snapshot` events containing a YoctoBuildSnapshot.
///
/// Each event fully replaces the previous snapshot. Reconnect for a fresh
/// snapshot; the stream does not retain or replay individual progress reports.
#[utoipa::path(
    get, path = EVENTS, operation_id = "yoctoBuildEvents",
    security((), ("sessionCookie" = [])),
    params(
        ("project" = String, Path), ("repo" = String, Path), ("arch" = String, Path),
        ("plan" = Option<i64>, Query, minimum = 1, description = "Plan ID; omit to follow the installed plan")
    ),
    responses(
        (status = 200, description = "Lossy snapshot events with YoctoBuildSnapshot JSON data", body = String, content_type = "text/event-stream"),
        (status = 403, description = "A source or reference is not readable", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Target or plan not visible", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn build_events(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(client): Extension<Client>,
    Path((project, repo, arch)): Path<(ProjectName, RepoName, Arch)>,
    Query(query): Query<BuildQuery>,
) -> Result<Response, UiError> {
    let target = Prpa::new(project, repo, arch);
    let plan = query.plan()?;
    let (tx, _, _) = yocto::snapshot(&state, &principal, &target, plan).await?;
    tx.commit().await.map_err(ApiError::internal)?;
    let permit = state.sse.acquire(client.clone())?;
    let feed = Feed {
        state,
        principal,
        client,
        target,
        plan,
        latest: HashMap::new(),
        snapshot: None,
    };
    Ok(permit.response(stream::unfold(feed, Feed::next)))
}

struct Feed {
    state: AppState,
    principal: Principal,
    client: Client,
    target: Prpa,
    plan: Option<i64>,
    latest: HashMap<JobLease, YoctoProgressSnapshot>,
    snapshot: Option<YoctoBuildSnapshot>,
}

impl Feed {
    async fn next(mut self) -> Option<(Event, Self)> {
        loop {
            if self.snapshot.is_some() {
                tokio::time::sleep(self.state.sse.options().poll_interval).await;
            }
            // The shared permit verifies the session when emitting; check it
            // here too so a revoked client cannot retain an idle subscription.
            if !self.client.active().await.ok()? {
                return None;
            }
            let snapshot = read(
                &self.state,
                &self.principal,
                &self.target,
                self.plan,
                &mut self.latest,
            )
            .await
            .ok()?;
            if self.snapshot.as_ref() != Some(&snapshot) {
                let event = Event::default()
                    .event("snapshot")
                    .json_data(&snapshot)
                    .ok()?;
                self.snapshot = Some(snapshot);
                return Some((event, self));
            }
        }
    }
}

async fn read(
    state: &AppState,
    principal: &Principal,
    target: &Prpa,
    plan: Option<i64>,
    latest: &mut HashMap<JobLease, YoctoProgressSnapshot>,
) -> Result<YoctoBuildSnapshot, ApiError> {
    let (mut tx, _, selection) = yocto::snapshot(state, principal, target, plan).await?;
    let (dispatched, jobs) = wave_jobs(&mut tx, &selection).await?;
    tx.commit().await.map_err(ApiError::internal)?;

    let Some(backend) = state.worker_components.as_deref() else {
        return Ok(project(&selection, dispatched, jobs, |_| None));
    };
    let samples = read_samples(backend, &jobs).await;
    if samples.is_empty() {
        retain_live(latest, &jobs);
        return Ok(project(&selection, dispatched, jobs, |_| None));
    }

    // A new PG snapshot after the Redis reads fences concurrent settlement,
    // cancellation, lease expiry/retry, plan swaps and permission changes.
    let observed_plan = selection.plan.id;
    let (mut tx, _, selection) = yocto::snapshot(state, principal, target, plan).await?;
    let (dispatched, jobs) = wave_jobs(&mut tx, &selection).await?;
    if observed_plan != selection.plan.id {
        latest.clear();
        tx.commit().await.map_err(ApiError::internal)?;
        return Ok(project(&selection, dispatched, jobs, |_| None));
    }
    retain_live(latest, &jobs);
    let mut accepted = HashSet::new();
    for (lease, sample) in samples {
        if active_lease(&jobs, lease.job.id) != Some(lease) {
            continue;
        }
        let previous = latest.get(&lease);
        if !previous.is_some_and(|old| sample.sequence <= old.sequence) {
            // Membership is immutable for a retained job in this plan.
            if !previous.is_some_and(|old| sample.unit == old.unit)
                && !owns_unit(&mut tx, &selection, lease, &sample.unit).await?
            {
                continue;
            }
            latest.insert(lease, sample);
        }
        accepted.insert(lease);
    }
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(project(&selection, dispatched, jobs, |lease| {
        if accepted.contains(&lease) {
            latest.get(&lease)
        } else {
            None
        }
    }))
}

fn active_lease(jobs: &[WaveJobRow], id: JobId) -> Option<JobLease> {
    jobs.binary_search_by_key(&id, |row| row.job.id)
        .ok()
        .and_then(|index| jobs[index].active_lease)
}

fn retain_live(latest: &mut HashMap<JobLease, YoctoProgressSnapshot>, jobs: &[WaveJobRow]) {
    latest.retain(|lease, _| active_lease(jobs, lease.job.id) == Some(*lease));
}

async fn read_samples(
    backend: &Backend,
    jobs: &[WaveJobRow],
) -> Vec<(JobLease, YoctoProgressSnapshot)> {
    let mut leases = jobs.iter().filter_map(|job| job.active_lease);
    let mut reads: FuturesUnordered<_> = leases
        .by_ref()
        .take(CACHE_READS)
        .map(|lease| read_sample(backend, lease))
        .collect();
    let deadline = Instant::now() + CACHE_DEADLINE;
    let mut samples = Vec::new();
    while let Ok(Some((lease, sample))) = timeout_at(deadline, reads.next()).await {
        if let Some(sample) = sample {
            samples.push((lease, sample));
        }
        if let Some(next) = leases.next() {
            reads.push(read_sample(backend, next));
        }
    }
    samples
}

async fn read_sample(
    backend: &Backend,
    lease: JobLease,
) -> (JobLease, Option<YoctoProgressSnapshot>) {
    (lease, backend.yocto_progress(lease).await)
}

async fn wave_jobs(
    conn: &mut PgConnection,
    selection: &Selection,
) -> Result<(bool, Vec<WaveJobRow>), ApiError> {
    let mut jobs = Vec::new();
    let mut page = WaveJobFilter {
        after: None,
        limit: views::MAX_PAGE,
    };
    loop {
        match views::wave_jobs(
            conn,
            selection.project_id,
            &selection.target,
            PlanRef::Id(selection.plan.id),
            &page,
        )
        .await
        .map_err(ApiError::internal)?
        {
            WaveJobs::Dispatched { jobs: batch, .. } => {
                let full = batch.len() == page.limit as usize;
                page.after = batch.last().map(|job| job.job.id);
                jobs.extend(batch);
                if !full {
                    return Ok((true, jobs));
                }
            }
            WaveJobs::NotDispatched { .. } => return Ok((false, jobs)),
            _ => return Err(ApiError::missing()),
        }
    }
}

async fn owns_unit(
    conn: &mut PgConnection,
    selection: &Selection,
    lease: JobLease,
    unit: &MultibuildName,
) -> Result<bool, ApiError> {
    let mut page = JobUnitFilter {
        after: None,
        limit: views::MAX_PAGE,
    };
    loop {
        let Some(batch) = views::job_units(
            conn,
            selection.project_id,
            &selection.target,
            PlanRef::Id(selection.plan.id),
            lease.job.id,
            &page,
        )
        .await
        .map_err(ApiError::internal)?
        else {
            return Ok(false);
        };
        if batch.iter().any(|entry| &entry.unit == unit) {
            return Ok(true);
        }
        if batch.len() < page.limit as usize {
            return Ok(false);
        }
        page.after = batch.into_iter().last().map(|entry| entry.unit);
    }
}

fn project<'a>(
    selection: &Selection,
    dispatched: bool,
    jobs: Vec<WaveJobRow>,
    sample: impl Fn(JobLease) -> Option<&'a YoctoProgressSnapshot>,
) -> YoctoBuildSnapshot {
    let now = OffsetDateTime::now_utc()
        .unix_timestamp_nanos()
        .div_euclid(1_000_000);
    let (mut hits, mut queries) = (0_u128, 0_u128);
    let jobs = jobs
        .into_iter()
        .map(|job| {
            let sample = job
                .active_lease
                .and_then(&sample)
                .filter(|sample| i128::from(sample.expires_at_ms) > now);
            if let Some(cache) = sample.and_then(|sample| sample.sstate) {
                hits += u128::from(cache.hits);
                queries += u128::from(cache.queries);
            }
            YoctoBuildJob {
                job_id: job.job.id.get(),
                attempt: job.job.attempt.get(),
                state: job.state.as_str(),
                cancel_requested: job.cancel_mode.is_some(),
                progress: sample.map(|sample| YoctoBuildProgress {
                    unit: sample.unit.clone(),
                    sequence: sample.sequence,
                    completed: sample.completed,
                    total: sample.total,
                }),
            }
        })
        .collect();
    YoctoBuildSnapshot {
        plan_id: selection.plan.id,
        generation: selection.plan.generation,
        dispatched,
        jobs,
        cache: (queries != 0).then(|| YoctoBuildCache {
            hits,
            queries,
            ratio: hits as f64 / queries as f64,
        }),
    }
}
