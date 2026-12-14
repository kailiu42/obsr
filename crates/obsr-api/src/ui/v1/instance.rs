//! Browser instance configuration and worker status.

use std::collections::HashMap;

use axum::{
    Extension, Json,
    extract::{FromRequest, Request, State},
    http::StatusCode,
};
use obsr_db::config::Configuration as StoredConfiguration;
use obsr_model::{
    types::{Arch, MultibuildName, ProjectName, RepoName},
    xml::{
        Configuration, Masked, WorkerStatus,
        configuration::{OnOff, Registration, Schedulers, Setting},
        worker::{BuildingWorker, WorkerJobCount, WorkerQueue},
    },
};
use serde::{Deserialize, Deserializer, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    error::ApiError,
    routes::{instance, worker},
    ui::{UiError, problem::Problem},
};

const CONFIGURATION: &str = "/ui-api/v1/configuration";
const WORKER_STATUS: &str = "/ui-api/v1/workerstatus";

pub(in crate::ui) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_configuration, put_configuration))
        .routes(routes!(get_worker_status))
}

#[derive(Debug, Serialize, ToSchema)]
struct InstanceConfiguration {
    title: String,
    description: String,
    name: String,
    download_on_demand: bool,
    enforce_project_keys: bool,
    anonymous: bool,
    default_access_disabled: bool,
    allow_user_to_create_home_project: bool,
    disallow_group_creation: bool,
    /// Always `deny`; account registration is managed by the identity provider.
    #[schema(value_type = String)]
    registration: Registration,
    /// Always `off`; password changes are managed by the identity provider.
    #[schema(value_type = String)]
    change_password: OnOff,
    obs_url: Option<String>,
    api_url: Option<String>,
    hide_private_options: bool,
    gravatar: bool,
    download_url: Option<String>,
    ymp_url: Option<String>,
    bugzilla_url: Option<String>,
    http_proxy: Option<String>,
    no_proxy: Option<String>,
    cleanup_after_days: Option<i32>,
    theme: Option<String>,
    cleanup_empty_projects: bool,
    disable_publish_for_branches: bool,
    admin_email: Option<String>,
    unlisted_projects_filter: Option<String>,
    unlisted_projects_filter_description: Option<String>,
    tos_url: Option<String>,
    code_of_conduct: Option<String>,
    default_tracker: Option<String>,
    /// Architectures enabled for scheduling.
    #[schema(value_type = Vec<String>)]
    schedulers: Vec<Arch>,
}

impl InstanceConfiguration {
    fn from_stored(config: StoredConfiguration, schedulers: Schedulers) -> Self {
        Self {
            title: config.title,
            description: config.description,
            name: config.name,
            download_on_demand: config.download_on_demand,
            enforce_project_keys: config.enforce_project_keys,
            anonymous: config.anonymous,
            default_access_disabled: config.default_access_disabled,
            allow_user_to_create_home_project: config.allow_user_to_create_home_project,
            disallow_group_creation: config.disallow_group_creation,
            registration: instance::REGISTRATION,
            change_password: instance::CHANGE_PASSWORD,
            obs_url: config.obs_url,
            api_url: config.api_url,
            hide_private_options: config.hide_private_options,
            gravatar: config.gravatar,
            download_url: config.download_url,
            ymp_url: config.ymp_url,
            bugzilla_url: config.bugzilla_url,
            http_proxy: config.http_proxy,
            no_proxy: config.no_proxy,
            cleanup_after_days: config.cleanup_after_days,
            theme: config.theme,
            cleanup_empty_projects: config.cleanup_empty_projects,
            disable_publish_for_branches: config.disable_publish_for_branches,
            admin_email: config.admin_email,
            unlisted_projects_filter: config.unlisted_projects_filter,
            unlisted_projects_filter_description: config.unlisted_projects_filter_description,
            tos_url: config.tos_url,
            code_of_conduct: config.code_of_conduct,
            default_tracker: config.default_tracker,
            schedulers: schedulers.arches,
        }
    }
}

/// Change only the settings supplied in this request.
#[derive(Debug, Deserialize, ToSchema)]
struct ConfigurationEdit {
    title: Option<String>,
    description: Option<String>,
    name: Option<String>,
    download_on_demand: Option<bool>,
    enforce_project_keys: Option<bool>,
    anonymous: Option<bool>,
    default_access_disabled: Option<bool>,
    allow_user_to_create_home_project: Option<bool>,
    disallow_group_creation: Option<bool>,
    obs_url: Option<String>,
    api_url: Option<String>,
    hide_private_options: Option<bool>,
    gravatar: Option<bool>,
    download_url: Option<String>,
    ymp_url: Option<String>,
    bugzilla_url: Option<String>,
    http_proxy: Option<String>,
    no_proxy: Option<String>,
    /// Set to null to disable age-based cleanup.
    #[serde(default, deserialize_with = "cleanup_days")]
    #[schema(value_type = Option<i32>)]
    cleanup_after_days: Option<Option<i32>>,
    theme: Option<String>,
    cleanup_empty_projects: Option<bool>,
    disable_publish_for_branches: Option<bool>,
    admin_email: Option<String>,
    unlisted_projects_filter: Option<String>,
    unlisted_projects_filter_description: Option<String>,
    tos_url: Option<String>,
    code_of_conduct: Option<String>,
    default_tracker: Option<String>,
    /// Replace the enabled architecture list when supplied. An empty list disables all schedulers.
    #[schema(value_type = Option<Vec<String>>)]
    schedulers: Option<Vec<Arch>>,
}

fn cleanup_days<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<i32>>, D::Error> {
    Option::deserialize(deserializer).map(Some)
}

impl From<ConfigurationEdit> for Configuration {
    fn from(edit: ConfigurationEdit) -> Self {
        use Setting::*;
        let mut settings = Vec::new();
        settings.extend(edit.title.map(Title));
        settings.extend(edit.description.map(Description));
        settings.extend(edit.name.map(Name));
        settings.extend(
            edit.download_on_demand
                .map(instance::on_off)
                .map(DownloadOnDemand),
        );
        settings.extend(
            edit.enforce_project_keys
                .map(instance::on_off)
                .map(EnforceProjectKeys),
        );
        settings.extend(edit.anonymous.map(instance::on_off).map(Anonymous));
        settings.extend(
            edit.default_access_disabled
                .map(instance::on_off)
                .map(DefaultAccessDisabled),
        );
        settings.extend(
            edit.allow_user_to_create_home_project
                .map(instance::on_off)
                .map(AllowUserToCreateHomeProject),
        );
        settings.extend(
            edit.disallow_group_creation
                .map(instance::on_off)
                .map(DisallowGroupCreation),
        );
        settings.extend(edit.obs_url.map(ObsUrl));
        settings.extend(edit.api_url.map(ApiUrl));
        settings.extend(
            edit.hide_private_options
                .map(instance::on_off)
                .map(HidePrivateOptions),
        );
        settings.extend(edit.gravatar.map(instance::on_off).map(Gravatar));
        settings.extend(edit.download_url.map(DownloadUrl));
        settings.extend(edit.ymp_url.map(YmpUrl));
        settings.extend(edit.bugzilla_url.map(BugzillaUrl));
        settings.extend(edit.http_proxy.map(HttpProxy));
        settings.extend(edit.no_proxy.map(NoProxy));
        settings.extend(
            edit.cleanup_after_days.map(|days| {
                CleanupAfterDays(days.map_or_else(String::new, |days| days.to_string()))
            }),
        );
        settings.extend(edit.theme.map(Theme));
        settings.extend(
            edit.cleanup_empty_projects
                .map(instance::on_off)
                .map(CleanupEmptyProjects),
        );
        settings.extend(
            edit.disable_publish_for_branches
                .map(instance::on_off)
                .map(DisablePublishForBranches),
        );
        settings.extend(edit.admin_email.map(AdminEmail));
        settings.extend(edit.unlisted_projects_filter.map(UnlistedProjectsFilter));
        settings.extend(
            edit.unlisted_projects_filter_description
                .map(UnlistedProjectsFilterDescription),
        );
        settings.extend(edit.tos_url.map(TosUrl));
        settings.extend(edit.code_of_conduct.map(CodeOfConduct));
        settings.extend(edit.default_tracker.map(DefaultTracker));
        settings.extend(
            edit.schedulers
                .map(|arches| Schedulers(self::Schedulers { arches })),
        );
        Self { settings }
    }
}

/// Read the instance configuration.
#[utoipa::path(
    get, path = CONFIGURATION, operation_id = "getConfiguration",
    security(("sessionCookie" = [])),
    responses((status = 200, body = InstanceConfiguration))
)]
async fn get_configuration(
    State(state): State<AppState>,
) -> Result<Json<InstanceConfiguration>, UiError> {
    let (config, schedulers) = instance::read_configuration(&state).await?;
    Ok(Json(InstanceConfiguration::from_stored(config, schedulers)))
}

/// Update instance settings as an administrator. Registration and password policy are ignored.
#[utoipa::path(
    put, path = CONFIGURATION, operation_id = "putConfiguration",
    security(("sessionCookie" = [])),
    params(("X-CSRF-Token" = String, Header)),
    request_body = ConfigurationEdit,
    responses(
        (status = 204, description = "Configuration updated"),
        (status = 400, description = "Invalid configuration", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Administrator or CSRF validation required", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn put_configuration(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    request: Request,
) -> Result<StatusCode, UiError> {
    state.authz.subject(&principal).await?.require_admin()?;
    let Json(edit) = Json::<ConfigurationEdit>::from_request(request, &state)
        .await
        .map_err(|error| {
            if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
                ApiError::body_too_large()
            } else {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "Invalid configuration JSON body",
                )
            }
        })?;
    instance::write_configuration(&state, edit.into()).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize, ToSchema)]
struct WorkerOverview {
    workers: WorkerCounts,
    /// Number of active assignments, including masked assignments and those on offline workers.
    building_job_count: usize,
    building_jobs: Vec<WorkerJob>,
    waiting: Vec<ArchitectureJobCount>,
    blocked: Vec<ArchitectureJobCount>,
    schedulers: Vec<SchedulerStatus>,
}

#[derive(Debug, Default, Serialize, ToSchema)]
struct WorkerCounts {
    online: usize,
    building: usize,
    /// A worker with spare slots can count as both building and available.
    available: usize,
    down: usize,
    dead: usize,
    away: usize,
}

#[derive(Default)]
struct WorkerPresence {
    building: bool,
    available: bool,
    down: bool,
    dead: bool,
    away: bool,
}

fn worker_counts(snapshot: &WorkerStatus) -> WorkerCounts {
    let mut workers: HashMap<&str, WorkerPresence> = HashMap::new();
    for job in &snapshot.building {
        workers.entry(&job.worker_id).or_default().building = true;
    }
    for worker in &snapshot.idle {
        workers.entry(&worker.worker_id).or_default().available = true;
    }
    for worker in &snapshot.down {
        workers.entry(&worker.worker_id).or_default().down = true;
    }
    for worker in &snapshot.dead {
        workers.entry(&worker.worker_id).or_default().dead = true;
    }
    for worker in &snapshot.away {
        workers.entry(&worker.worker_id).or_default().away = true;
    }
    let mut counts = WorkerCounts::default();
    for worker in workers.into_values() {
        counts.down += usize::from(worker.down);
        counts.dead += usize::from(worker.dead);
        counts.away += usize::from(worker.away);
        if !(worker.down || worker.dead || worker.away) {
            counts.online += 1;
            counts.building += usize::from(worker.building);
            counts.available += usize::from(worker.available);
        }
    }
    counts
}

#[derive(Debug, Serialize, ToSchema)]
struct WorkerJob {
    worker_id: String,
    #[schema(value_type = String)]
    host_arch: Arch,
    #[schema(value_type = String)]
    arch: Arch,
    /// Unix timestamp in seconds.
    start_time: u64,
    /// Null when the assignment is not visible to the caller.
    #[schema(required)]
    target: Option<WorkerJobTarget>,
}

#[derive(Debug, Serialize, ToSchema)]
struct WorkerJobTarget {
    #[schema(value_type = String)]
    project: ProjectName,
    #[schema(value_type = String)]
    repository: RepoName,
    #[schema(value_type = String)]
    package: MultibuildName,
}

impl From<BuildingWorker> for WorkerJob {
    fn from(job: BuildingWorker) -> Self {
        let target = match (job.project, job.repository, job.package) {
            (Masked::Value(project), Masked::Value(repository), Masked::Value(package))
                if !job.hidden =>
            {
                Some(WorkerJobTarget {
                    project,
                    repository,
                    package,
                })
            }
            _ => None,
        };
        Self {
            worker_id: job.worker_id,
            host_arch: job.host_arch,
            arch: job.arch,
            start_time: job.start_time,
            target,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
struct ArchitectureJobCount {
    #[schema(value_type = String)]
    arch: Arch,
    jobs: u64,
}

impl From<WorkerJobCount> for ArchitectureJobCount {
    fn from(count: WorkerJobCount) -> Self {
        Self {
            arch: count.arch,
            jobs: count.jobs,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
struct SchedulerStatus {
    partition: Option<String>,
    #[schema(value_type = String)]
    arch: Arch,
    state: String,
    /// Unix timestamp in seconds, when known.
    start_time: Option<u64>,
    queue: Option<SchedulerQueue>,
}

#[derive(Debug, Serialize, ToSchema)]
struct SchedulerQueue {
    high: Option<u64>,
    medium: Option<u64>,
    low: Option<u64>,
    next: Option<u64>,
}

impl From<WorkerQueue> for SchedulerQueue {
    fn from(queue: WorkerQueue) -> Self {
        Self {
            high: queue.high,
            medium: queue.medium,
            low: queue.low,
            next: queue.next,
        }
    }
}

impl From<WorkerStatus> for WorkerOverview {
    fn from(snapshot: WorkerStatus) -> Self {
        Self {
            workers: worker_counts(&snapshot),
            building_job_count: snapshot.building.len(),
            building_jobs: snapshot.building.into_iter().map(WorkerJob::from).collect(),
            waiting: snapshot
                .waiting
                .into_iter()
                .map(ArchitectureJobCount::from)
                .collect(),
            blocked: snapshot
                .blocked
                .into_iter()
                .map(ArchitectureJobCount::from)
                .collect(),
            schedulers: snapshot
                .partitions
                .into_iter()
                .flat_map(|partition| {
                    partition.daemons.into_iter().filter_map(move |daemon| {
                        if daemon.kind != "scheduler" {
                            return None;
                        }
                        Some(SchedulerStatus {
                            arch: daemon.arch?,
                            partition: partition.name.clone(),
                            state: daemon.state,
                            start_time: daemon.start_time,
                            queue: daemon.queue.map(SchedulerQueue::from),
                        })
                    })
                })
                .collect(),
        }
    }
}

/// Read a worker and scheduler snapshot with inaccessible assignments masked.
#[utoipa::path(
    get, path = WORKER_STATUS, operation_id = "getWorkerStatus",
    security(("sessionCookie" = [])),
    responses(
        (status = 200, body = WorkerOverview),
        (status = 503, description = "Worker status unavailable", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn get_worker_status(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<WorkerOverview>, UiError> {
    let subject = state.authz.subject(&principal).await?;
    let snapshot = worker::visible_snapshot(&state, &subject).await?;
    Ok(Json(snapshot.into()))
}
