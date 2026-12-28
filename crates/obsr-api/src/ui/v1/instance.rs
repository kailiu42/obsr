//! Browser instance configuration and worker status.

use std::collections::HashMap;

use axum::{
    Extension, Json,
    extract::{FromRequest, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use obsr_db::config::Configuration as StoredConfiguration;
use obsr_model::{
    types::{Arch, MultibuildName, ProjectName, RepoName},
    xml::{
        Masked, WorkerStatus,
        configuration::{OnOff, Registration},
        worker::{BuildingWorker, WorkerJobCount, WorkerQueue},
    },
};
use serde::{Deserialize, Deserializer, Serialize};
use utoipa::{
    PartialSchema, ToSchema,
    openapi::{RefOr, Schema},
};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    architecture_readiness::{self, ArchitectureReadiness},
    auth::Principal,
    authz::Subject,
    error::ApiError,
    mcp::{
        PureRead,
        conditional::{self, Condition},
    },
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
    #[schema(schema_with = deployed_schedulers_schema)]
    schedulers: Vec<Arch>,
}

fn deployed_schedulers_schema() -> RefOr<Schema> {
    // Utoipa's array derive applies read_only to items, not the property.
    utoipa::openapi::OneOfBuilder::new()
        .item(Vec::<String>::schema())
        .read_only(true)
        .description(Some(
            "Scheduler architectures derived from deployment configuration and live status.",
        ))
        .into()
}

impl InstanceConfiguration {
    fn from_stored(config: StoredConfiguration, schedulers: Vec<Arch>) -> Self {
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
            schedulers,
        }
    }
}

/// Omitted fields stay unchanged. Null clears nullable text and cleanup_after_days.
#[derive(Debug, Deserialize, ToSchema)]
struct ConfigurationEdit {
    #[serde(default, deserialize_with = "super::optional_text")]
    title: Option<String>,
    #[serde(default, deserialize_with = "super::optional_text")]
    description: Option<String>,
    #[serde(default, deserialize_with = "super::optional_text")]
    name: Option<String>,
    download_on_demand: Option<bool>,
    enforce_project_keys: Option<bool>,
    anonymous: Option<bool>,
    default_access_disabled: Option<bool>,
    allow_user_to_create_home_project: Option<bool>,
    disallow_group_creation: Option<bool>,
    #[serde(default, deserialize_with = "nullable_text")]
    #[schema(value_type = Option<String>)]
    obs_url: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable_text")]
    #[schema(value_type = Option<String>)]
    api_url: Option<Option<String>>,
    hide_private_options: Option<bool>,
    gravatar: Option<bool>,
    #[serde(default, deserialize_with = "nullable_text")]
    #[schema(value_type = Option<String>)]
    download_url: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable_text")]
    #[schema(value_type = Option<String>)]
    ymp_url: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable_text")]
    #[schema(value_type = Option<String>)]
    bugzilla_url: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable_text")]
    #[schema(value_type = Option<String>)]
    http_proxy: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable_text")]
    #[schema(value_type = Option<String>)]
    no_proxy: Option<Option<String>>,
    /// Set to null to disable age-based cleanup.
    #[serde(default, deserialize_with = "cleanup_days")]
    #[schema(value_type = Option<i32>)]
    cleanup_after_days: Option<Option<i32>>,
    #[serde(default, deserialize_with = "nullable_text")]
    #[schema(value_type = Option<String>)]
    theme: Option<Option<String>>,
    cleanup_empty_projects: Option<bool>,
    disable_publish_for_branches: Option<bool>,
    #[serde(default, deserialize_with = "nullable_text")]
    #[schema(value_type = Option<String>)]
    admin_email: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable_text")]
    #[schema(value_type = Option<String>)]
    unlisted_projects_filter: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable_text")]
    #[schema(value_type = Option<String>)]
    unlisted_projects_filter_description: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable_text")]
    #[schema(value_type = Option<String>)]
    tos_url: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable_text")]
    #[schema(value_type = Option<String>)]
    code_of_conduct: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable_text")]
    #[schema(value_type = Option<String>)]
    default_tracker: Option<Option<String>>,
    /// Legacy input. Ignored; scheduler architectures are read-only.
    #[deprecated]
    #[serde(rename = "schedulers")]
    #[schema(value_type = Option<Vec<String>>)]
    _schedulers: Option<serde::de::IgnoredAny>,
}

fn nullable_text<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error> {
    super::optional_text(deserializer).map(Some)
}

fn cleanup_days<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<i32>>, D::Error> {
    Option::deserialize(deserializer).map(Some)
}

impl ConfigurationEdit {
    fn apply(self, config: &mut StoredConfiguration) {
        macro_rules! set_supplied {
            ($($field:ident),+ $(,)?) => {
                $(if let Some(value) = self.$field {
                    config.$field = value;
                })+
            };
        }
        set_supplied!(
            title,
            description,
            name,
            download_on_demand,
            enforce_project_keys,
            anonymous,
            default_access_disabled,
            allow_user_to_create_home_project,
            disallow_group_creation,
            obs_url,
            api_url,
            hide_private_options,
            gravatar,
            download_url,
            ymp_url,
            bugzilla_url,
            http_proxy,
            no_proxy,
            cleanup_after_days,
            theme,
            cleanup_empty_projects,
            disable_publish_for_branches,
            admin_email,
            unlisted_projects_filter,
            unlisted_projects_filter_description,
            tos_url,
            code_of_conduct,
            default_tracker,
        );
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
    pure: Option<Extension<PureRead>>,
    subject: Option<Extension<Subject>>,
) -> Result<Response, UiError> {
    let (config, schedulers) =
        instance::read_configuration(&state, pure.is_some(), subject).await?;
    let tag = pure
        .map(|_| instance::configuration_etag(config.clone(), schedulers.clone()))
        .transpose()?;
    let response = Json(InstanceConfiguration::from_stored(config, schedulers)).into_response();
    if let Some(tag) = tag {
        Ok(conditional::with_tag(response, &tag)?)
    } else {
        Ok(response)
    }
}

/// Update instance settings as an administrator. Read-only settings are ignored.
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
    condition: Condition,
    request: Request,
) -> Result<Response, UiError> {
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
    let tag = instance::write_configuration(&state, &condition, |config| {
        edit.apply(config);
        Ok(())
    })
    .await?;
    Ok(instance::configuration_receipt(
        StatusCode::NO_CONTENT,
        tag.as_deref(),
    )?)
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
    /// Architecture readiness, or null if the inventory could not be established.
    architecture_readiness: Option<Vec<ArchitectureReadiness>>,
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
pub(super) struct WorkerPresence {
    building: bool,
    available: bool,
    down: bool,
    dead: bool,
    away: bool,
}

impl WorkerPresence {
    pub(super) fn is_online(&self) -> bool {
        (self.building || self.available) && !(self.down || self.dead || self.away)
    }
}

pub(super) fn worker_presence(snapshot: &WorkerStatus) -> HashMap<&str, WorkerPresence> {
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
    workers
}

fn worker_counts(snapshot: &WorkerStatus) -> WorkerCounts {
    let mut counts = WorkerCounts::default();
    for worker in worker_presence(snapshot).into_values() {
        counts.down += usize::from(worker.down);
        counts.dead += usize::from(worker.dead);
        counts.away += usize::from(worker.away);
        if worker.is_online() {
            counts.online += 1;
            counts.building += usize::from(worker.building);
            counts.available += usize::from(worker.available);
        }
    }
    counts
}

#[cfg(test)]
mod presence_tests {
    use super::WorkerPresence;

    #[test]
    fn offline_status_overrides_idle_or_building() {
        for (available, building) in [(false, true), (true, true), (true, false)] {
            for (down, dead, away) in [
                (false, false, false),
                (true, false, false),
                (false, true, false),
                (false, false, true),
            ] {
                let presence = WorkerPresence {
                    building,
                    available,
                    down,
                    dead,
                    away,
                };
                assert_eq!(presence.is_online(), !(down || dead || away));
            }
        }
        assert!(!WorkerPresence::default().is_online());
    }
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

impl WorkerOverview {
    fn new(
        snapshot: WorkerStatus,
        architecture_readiness: Option<Vec<ArchitectureReadiness>>,
    ) -> Self {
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
            architecture_readiness,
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
    let deadline = architecture_readiness::status_deadline();
    let (snapshot, (inventory, components)) =
        tokio::try_join!(worker::visible_snapshot(&state, &subject), async {
            Ok::<_, ApiError>(tokio::join!(
                architecture_readiness::inventory(&state, deadline),
                architecture_readiness::worker_components(&state, deadline),
            ))
        },)?;
    let readiness = inventory.summarize(
        &state.scheduler_arches,
        components.as_deref(),
        Some(&snapshot),
    );
    Ok(Json(WorkerOverview::new(snapshot, readiness)))
}
