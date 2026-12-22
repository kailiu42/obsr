//! Package build grants, observations, and learned resource profiles.

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use obsr_db::build::{
    Target, describe_target,
    jobs::{BuildJobRepository, JobAttempt, PgBuildJobs},
    profiles, resolve_target,
    telemetry::{self, TelemetryRow},
};
use obsr_model::types::{
    Arch, BuildOutcome, FailureClass, GrantRecord, MultibuildName, ProjectName, Prpa, RepoName,
    ResourceGrant, ResourceProfile, ResourceTelemetry, ResourceVector, SizingDecision,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgConnection;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    authz::Denial,
    build::access,
    error::ApiError,
    source::invalid,
    ui::{UiError, problem::Problem},
};

const RESOURCES: &str =
    "/ui-api/v1/projects/{project}/packages/{package}/repositories/{repository}/{arch}/resources";
const PROFILE: &str = "/ui-api/v1/projects/{project}/packages/{package}/repositories/{repository}/{arch}/resources/profile";
const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 100;

pub(in crate::ui) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_resources))
        .routes(routes!(reset_profile))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Path)]
struct ResourcePath {
    #[param(value_type = String)]
    project: ProjectName,
    #[param(value_type = String)]
    package: MultibuildName,
    #[param(value_type = String)]
    repository: RepoName,
    #[param(value_type = String)]
    arch: Arch,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct ResourceQuery {
    /// Maximum number of completed attempts (newest first).
    #[param(default = 50, minimum = 1, maximum = 100)]
    limit: Option<u32>,
}

#[derive(Serialize, ToSchema)]
struct BuildResources {
    #[schema(required)]
    profile: Option<ProfileSummary>,
    /// Currently dispatched or building attempt, if any.
    #[schema(required)]
    current: Option<CurrentAttempt>,
    /// Completed attempts with retained telemetry, newest first.
    builds: Vec<CompletedAttempt>,
}

#[derive(Serialize, ToSchema)]
struct ProfileSummary {
    model_version: i32,
    sample_count: usize,
    #[schema(required)]
    serial_ms: Option<f64>,
    #[schema(required)]
    parallel_ms: Option<f64>,
    #[schema(required)]
    mem_base: Option<f64>,
    #[schema(required)]
    mem_per_job: Option<f64>,
    #[schema(required)]
    disk_bound: Option<f64>,
    #[schema(required)]
    mem_floor: Option<u64>,
    #[schema(required)]
    race_cap: Option<u32>,
    #[schema(required)]
    confidence: Option<f64>,
}

impl From<ResourceProfile> for ProfileSummary {
    fn from(profile: ResourceProfile) -> Self {
        Self {
            model_version: profile.model_version,
            sample_count: profile.samples.len(),
            serial_ms: profile.serial_ms,
            parallel_ms: profile.parallel_ms,
            mem_base: profile.mem_base,
            mem_per_job: profile.mem_per_job,
            disk_bound: profile.disk_bound,
            mem_floor: profile.mem_floor,
            race_cap: profile.race_cap,
            confidence: profile.confidence,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub(super) struct Charge {
    cpu_millis: u64,
    memory_bytes: u64,
    disk_bytes: u64,
}

impl From<ResourceVector> for Charge {
    fn from(vector: ResourceVector) -> Self {
        Self {
            cpu_millis: vector.cpu_millis,
            memory_bytes: vector.memory_bytes,
            disk_bytes: vector.disk_bytes,
        }
    }
}

#[derive(Serialize, ToSchema)]
struct Grant {
    charged: Charge,
    jobs: u32,
    cpu_limit_millis: u64,
}

impl From<ResourceGrant> for Grant {
    fn from(grant: ResourceGrant) -> Self {
        Self {
            charged: grant.charged.into(),
            jobs: grant.jobs,
            cpu_limit_millis: grant.cpu_limit_millis,
        }
    }
}

#[derive(Serialize, ToSchema)]
struct AttemptResources {
    job_id: i64,
    attempt: u32,
    /// Omitted for non-administrators.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    worker_id: Option<Option<String>>,
    #[schema(required)]
    grant: Option<Grant>,
    #[schema(required)]
    shadow_grant: Option<Grant>,
    /// Public explanations from the dispatcher, without cross-tenant identifiers.
    #[schema(required)]
    reasons: Option<Vec<String>>,
    /// Dispatcher input snapshot; omitted for non-administrators.
    #[serde(skip_serializing_if = "Option::is_none")]
    inputs: Option<Value>,
}

impl AttemptResources {
    fn new(
        job: JobAttempt,
        worker_id: Option<Option<String>>,
        grant: Option<ResourceGrant>,
        shadow_grant: Option<ResourceGrant>,
        decision: Option<SizingDecision>,
    ) -> Self {
        let (reasons, inputs) = match decision {
            // RFC 0004 §8 requires the trusted sizing writer to emit only public
            // reason text. Its unrestricted input snapshot is never part of that text.
            Some(decision) => (Some(decision.reasons), decision.inputs),
            None => (None, Value::Null),
        };
        Self {
            job_id: job.id.get(),
            attempt: job.attempt.get(),
            grant: grant.map(Grant::from),
            shadow_grant: shadow_grant.map(Grant::from),
            reasons,
            inputs: worker_id.is_some().then_some(inputs),
            worker_id,
        }
    }
}

#[derive(Serialize, ToSchema)]
struct CurrentAttempt {
    #[serde(flatten)]
    resources: AttemptResources,
}

#[derive(Serialize, ToSchema)]
struct CompletedAttempt {
    #[serde(flatten)]
    resources: AttemptResources,
    /// Unix time in seconds when the submission was accepted.
    finished_at: i64,
    #[schema(value_type = String)]
    outcome: BuildOutcome,
    #[schema(required, value_type = Option<String>)]
    failure_class: Option<FailureClass>,
    /// Log excerpt; omitted without build log access.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    evidence: Option<Option<String>>,
    #[schema(required)]
    main_wall_ms: Option<u64>,
    #[schema(required)]
    main_cpu_ms: Option<u64>,
    #[schema(required)]
    setup_ms: Option<u64>,
    #[schema(required)]
    post_ms: Option<u64>,
    #[schema(required)]
    working_set_peak: Option<u64>,
    #[schema(required)]
    memory_peak: Option<u64>,
    #[schema(required)]
    disk_peak: Option<u64>,
    #[schema(required)]
    oom_kills: Option<u64>,
    #[schema(required)]
    quality: Option<i16>,
}

impl CompletedAttempt {
    fn new(row: TelemetryRow, admin: bool, can_read_logs: bool) -> Self {
        let ResourceTelemetry {
            failure_class,
            evidence,
            main_wall_ms,
            main_cpu_ms,
            setup_ms,
            post_ms,
            working_set_peak,
            memory_peak,
            disk_peak,
            oom_kills,
            quality,
            ..
        } = row.observations;
        Self {
            resources: AttemptResources::new(
                row.job,
                admin.then_some(Some(row.worker_id)),
                row.grant,
                row.shadow_grant,
                row.decision,
            ),
            finished_at: row.finished_at.unix_timestamp(),
            outcome: row.outcome,
            failure_class,
            evidence: can_read_logs.then_some(evidence),
            main_wall_ms,
            main_cpu_ms,
            setup_ms,
            post_ms,
            working_set_peak,
            memory_peak,
            disk_peak,
            oom_kills,
            quality,
        }
    }
}

/// Read sizing parameters, the active assignment, and recent attempt telemetry.
#[utoipa::path(
    get, path = RESOURCES, operation_id = "getBuildResources",
    params(ResourcePath, ResourceQuery),
    security((), ("sessionCookie" = [])),
    responses(
        (status = 200, body = BuildResources),
        (status = 400, description = "Invalid path or limit", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, description = "Session required when anonymous reads are disabled", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Unknown project, package or build target", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn get_resources(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(path): Path<ResourcePath>,
    Query(query): Query<ResourceQuery>,
) -> Result<Json<BuildResources>, UiError> {
    let subject = state.authz.subject(&principal).await?;
    let source = access::source_package(&path.package)?;
    let package_scope = state
        .authz
        .package(&subject, &path.project, &source)
        .await?;
    let project_id = package_scope.project().id();
    let limit = query.limit.unwrap_or(DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(invalid("limit must be between 1 and 100").into());
    }
    let prpa = Prpa::new(path.project, path.repository, path.arch);
    let can_read_logs = match access::log(&state, &subject, &prpa, &source).await {
        Ok(()) => true,
        Err(Denial::SourceAccess | Denial::BinaryDownload) => false,
        Err(denial) => return Err(denial.into()),
    };
    let admin = subject.is_admin();
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let target = find_target(&mut conn, &prpa, project_id).await?;
    let profile = profiles::load_batch(
        &mut conn,
        &target.arch,
        &[(target.repository_id, &path.package)],
    )
    .await
    .map_err(ApiError::internal)?
    .pop()
    .flatten()
    .map(ProfileSummary::from);
    let current = current_attempt(&mut conn, &prpa, &target, &path.package, admin).await?;
    let rows = telemetry::package_history(&mut conn, &target, &path.package, limit)
        .await
        .map_err(ApiError::internal)?;
    drop(conn);
    let builds = rows
        .into_iter()
        .map(|row| CompletedAttempt::new(row, admin, can_read_logs))
        .collect();
    Ok(Json(BuildResources {
        profile,
        current,
        builds,
    }))
}

async fn current_attempt(
    conn: &mut PgConnection,
    prpa: &Prpa,
    target: &Target,
    package: &MultibuildName,
    admin: bool,
) -> Result<Option<CurrentAttempt>, ApiError> {
    let Some(job) = PgBuildJobs
        .active_for_package(conn, target, package)
        .await
        .map_err(ApiError::internal)?
    else {
        return Ok(None);
    };
    let worker = if admin {
        Some(
            PgBuildJobs
                .active_jobs(conn)
                .await
                .map_err(ApiError::internal)?
                .into_iter()
                .find(|row| row.job == job && row.prpa == *prpa && row.package_name == *package)
                .map(|row| row.worker_id),
        )
    } else {
        None
    };
    let record = PgBuildJobs
        .resource_grant(conn, job)
        .await
        .map_err(ApiError::internal)?;
    let (grant, shadow, decision) = match record {
        Some(GrantRecord {
            actual,
            shadow,
            decision,
            ..
        }) => (Some(actual), shadow, decision),
        None => (None, None, None),
    };
    Ok(Some(CurrentAttempt {
        resources: AttemptResources::new(job, worker, grant, shadow, decision),
    }))
}

/// Reset the learned package profile without deleting its attempt history.
#[utoipa::path(
    delete, path = PROFILE, operation_id = "resetBuildResourceProfile",
    params(ResourcePath, ("X-CSRF-Token" = String, Header)),
    security(("sessionCookie" = [])),
    responses(
        (status = 204, description = "Profile reset"),
        (status = 400, description = "Invalid path", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, description = "Session required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Administrator or CSRF validation required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Unknown project, package or build target", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn reset_profile(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(path): Path<ResourcePath>,
) -> Result<StatusCode, UiError> {
    let subject = state.authz.subject_uncached(&principal).await?;
    subject.require_admin()?;
    let source = access::source_package(&path.package)?;
    let scope = state
        .authz
        .package(&subject, &path.project, &source)
        .await?;
    let prpa = Prpa::new(path.project, path.repository, path.arch);
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    let target = find_target(&mut tx, &prpa, scope.project().id()).await?;
    profiles::reset(&mut tx, &target, &path.package)
        .await
        .map_err(ApiError::internal)?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn find_target(
    conn: &mut PgConnection,
    prpa: &Prpa,
    project_id: i64,
) -> Result<Target, ApiError> {
    if let Some(target) = resolve_target(conn, prpa)
        .await
        .map_err(ApiError::internal)?
        && describe_target(conn, &target)
            .await
            .map_err(ApiError::internal)?
            .is_some_and(|info| info.project_id == project_id)
    {
        return Ok(target);
    }
    Err(ApiError::new(
        StatusCode::NOT_FOUND,
        "not_found",
        "Unknown build target",
    ))
}
