//! Redacted source service status, commands, and package invalidations.

use axum::{
    Extension, Json,
    body::{Body, to_bytes},
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response, sse::Event},
};
use futures_util::stream;
use obsr_backend::source::{CommitOptions, ReadOptions};
use obsr_db::{
    source::{
        revisions::{PgSources, RevisionSelector, SourceRepository},
        services::{self, RunSelector, RunState, ServiceRun},
    },
    wakeup::{PgSubscription, Subscription, Wakeup},
};
use obsr_model::{
    events::{EventPayload, SourceChangedV1, SourceServiceChangedV1},
    service::{MAX_SERVICE_BYTES, ServiceMark, ServiceRunId, ServiceSelection},
    types::{PackageName, ProjectName, Rev},
    xml::services::Services,
};
use serde::{Deserialize, Serialize};
use tokio::time::{Instant, sleep_until};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    authz::{LockMode, Subject},
    error::ApiError,
    source::{meta::write_lock, scm, services as access},
    ui::{UiError, problem::Problem, sse::Client},
};

const STATUS: &str = "/ui-api/v1/projects/{project}/packages/{package}/services";
const RUNS: &str = "/ui-api/v1/projects/{project}/packages/{package}/services/runs";
const MERGE: &str = "/ui-api/v1/projects/{project}/packages/{package}/services/merge";
const EVENTS: &str = "/ui-api/v1/projects/{project}/packages/{package}/services/events";

pub(crate) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(status))
        .routes(routes!(run))
        .routes(routes!(merge))
        .routes(routes!(events))
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct SourceServiceStatus<'a> {
    /// Current committed revision number, not an upload revision.
    #[schema(required)]
    revision: Option<u64>,
    #[schema(required)]
    run_id: Option<i64>,
    #[schema(required, pattern = "^[0-9a-f]{32}$")]
    mark: Option<&'a str>,
    state: SourceServiceState,
    steps: Vec<SourceServiceStep<'a>>,
    #[schema(required)]
    error: Option<&'static str>,
    can_run: bool,
    can_merge: bool,
}

#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
enum SourceServiceState {
    Idle,
    Queued,
    Running,
    Succeeded,
    Failed,
}

impl From<RunState> for SourceServiceState {
    fn from(state: RunState) -> Self {
        match state {
            RunState::Pending => Self::Queued,
            RunState::Running => Self::Running,
            RunState::Succeeded => Self::Succeeded,
            RunState::Failed => Self::Failed,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
struct SourceServiceStep<'a> {
    name: &'a str,
    /// The declared OBS mode, or null for the default mode.
    #[schema(required)]
    mode: Option<&'static str>,
}

struct Head {
    rev: Option<Rev>,
    run: Option<ServiceRun>,
    upload_pending: bool,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Capabilities {
    can_run: bool,
    can_merge: bool,
}

enum ProjectPlan {
    Unavailable,
    Inactive,
    Active,
}

impl Head {
    async fn read(state: &AppState, package_id: i64, writable: bool) -> Result<Self, ApiError> {
        let mut tx = state
            .pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await
            .map_err(ApiError::internal)?;
        let rev = PgSources
            .get_revision(&mut tx, package_id, RevisionSelector::Latest)
            .await
            .map_err(ApiError::internal)?
            .map(|head| head.rev);
        let run = match rev {
            Some(rev) => services::get(&mut tx, RunSelector::Revision(package_id, rev))
                .await
                .map_err(ApiError::internal)?,
            None => None,
        };
        let upload_pending = writable
            && PgSources
                .get_upload(&mut tx, package_id)
                .await
                .map_err(ApiError::internal)?
                .is_some();
        tx.commit().await.map_err(ApiError::internal)?;
        Ok(Self {
            rev,
            run,
            upload_pending,
        })
    }

    async fn capabilities(
        &self,
        state: &AppState,
        subject: &Subject,
        project: &ProjectName,
        package: &PackageName,
        writable: bool,
    ) -> Result<Capabilities, ApiError> {
        if !writable || self.upload_pending {
            return Ok(Capabilities::default());
        }
        let can_run = match read_project_plan(state, subject, project, package).await {
            ProjectPlan::Unavailable => return Ok(Capabilities::default()),
            ProjectPlan::Active => true,
            ProjectPlan::Inactive => match &self.run {
                None => false,
                Some(run) if run.state == RunState::Succeeded || run.projects.is_empty() => true,
                // A pending or failed run may have inherited all its steps from a
                // project definition that is no longer active. Check only the
                // package definition at the committed revision.
                Some(run) => has_package_server_steps(state, project, package, run.rev).await?,
            },
        };
        Ok(Capabilities {
            can_run,
            can_merge: self
                .run
                .as_ref()
                .is_some_and(|run| run.state == RunState::Succeeded),
        })
    }

    fn status(&self, capabilities: Capabilities) -> SourceServiceStatus<'_> {
        let run = self.run.as_ref();
        let state = run.map(|run| run.state);
        SourceServiceStatus {
            revision: self.rev.map(Rev::get),
            run_id: run.map(|run| run.id.get()),
            mark: run.map(|run| run.mark.as_str()),
            state: state.map_or(SourceServiceState::Idle, Into::into),
            steps: run.map_or_else(Vec::new, |run| {
                run.plan
                    .steps()
                    .iter()
                    .map(|step| SourceServiceStep {
                        name: step.name.as_str(),
                        mode: step.mode.as_attribute(),
                    })
                    .collect()
            }),
            error: run
                .filter(|run| run.state == RunState::Failed)
                .map(|run| access::failure_message(run.error.as_deref())),
            can_run: capabilities.can_run,
            can_merge: capabilities.can_merge,
        }
    }

    fn version(&self, capabilities: Capabilities) -> Version {
        Version {
            rev: self.rev,
            run: self.run.as_ref().map(|run| (run.id, run.state)),
            capabilities,
        }
    }
}

/// Read the source service state of the authorized, committed package HEAD.
#[utoipa::path(
    get, path = STATUS, operation_id = "getSourceServices",
    params(("project" = String, Path), ("package" = String, Path)),
    security((), ("sessionCookie" = [])),
    responses((status = 200, body = SourceServiceStatus<'_>))
)]
async fn status(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package)): Path<(ProjectName, PackageName)>,
) -> Result<Response, UiError> {
    let subject = state.authz.subject_uncached(&principal).await?;
    let scope = access::read_package(&state, &subject, &project, &package).await?;
    let writable = scope.modify(LockMode::Enforce).is_ok()
        && !scm::is_managed(&state, scope.project().id(), Some(scope.id())).await?;
    let head = Head::read(&state, scope.id(), writable).await?;
    let capabilities = head
        .capabilities(&state, &subject, &project, &package, writable)
        .await?;
    Ok(Json(head.status(capabilities)).into_response())
}

async fn has_package_server_steps(
    state: &AppState,
    project: &ProjectName,
    package: &PackageName,
    rev: Rev,
) -> Result<bool, ApiError> {
    let file = "_service".parse().map_err(ApiError::internal)?;
    let options = ReadOptions {
        rev: Some(rev.to_string().parse().map_err(ApiError::internal)?),
        ..ReadOptions::default()
    };
    let file = match state
        .sources
        .open_file(project, package, &file, &options, None)
        .await
    {
        Ok(file) => file,
        Err(error) if error.code == "unknown_file" => return Ok(false),
        Err(error) => return Err(access::error(error)),
    };
    let bytes = to_bytes(Body::from_stream(file.body), MAX_SERVICE_BYTES)
        .await
        .map_err(ApiError::internal)?;
    Ok(has_server_steps(&bytes).unwrap_or(false))
}

fn has_server_steps(bytes: &[u8]) -> Result<bool, obsr_model::xml::ServicesError> {
    let definition = Services::parse(bytes)?;
    Ok(definition
        .plan()
        .selected(ServiceSelection::Server)
        .next()
        .is_some())
}

async fn read_project_plan(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    package: &PackageName,
) -> ProjectPlan {
    // A project definition can enable a run even if HEAD has no frozen plan.
    // Even with a frozen result, current inheritance must authorize actions.
    let Ok(xml) = access::project_services(state, subject, project, package).await else {
        return ProjectPlan::Unavailable;
    };
    match has_server_steps(xml.as_bytes()) {
        Ok(true) => ProjectPlan::Active,
        Ok(false) => ProjectPlan::Inactive,
        Err(_) => ProjectPlan::Unavailable,
    }
}

/// Accept a run request. Fetch the status again to observe the committed HEAD.
#[utoipa::path(
    post, path = RUNS, operation_id = "runSourceServices",
    params(
        ("project" = String, Path), ("package" = String, Path), ("X-CSRF-Token" = String, Header)
    ),
    security(("sessionCookie" = [])),
    responses(
        (status = 202, description = "Run accepted; no run ID is returned"),
        (status = 403, description = "Service execution is forbidden or SCM-managed", body = Problem<'_>,
            content_type = "application/problem+json"),
        (status = 409, description = "Source revision or service inputs changed", body = Problem<'_>,
            content_type = "application/problem+json")
    )
)]
async fn run(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package)): Path<(ProjectName, PackageName)>,
) -> Result<StatusCode, UiError> {
    let metadata = write_lock(&state, &project).await?;
    let subject = state.authz.subject_uncached(&principal).await?;
    let scope = access::read_package(&state, &subject, &project, &package).await?;
    let authorized = scope.modify(LockMode::Enforce)?;
    access::run(&state, &subject, &authorized, command(&principal, None)?).await?;
    drop(metadata);
    Ok(StatusCode::ACCEPTED)
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct SourceServiceMerge {
    expected_rev: u64,
    #[schema(value_type = String, pattern = "^[0-9a-f]{32}$")]
    expected_mark: ServiceMark,
}

#[derive(Debug, Serialize, ToSchema)]
struct SourceServiceMerged {
    revision: u64,
}

/// Commit the service result only if the observed revision and mark are still current.
#[utoipa::path(
    post, path = MERGE, operation_id = "mergeSourceServices",
    params(
        ("project" = String, Path), ("package" = String, Path), ("X-CSRF-Token" = String, Header)
    ),
    security(("sessionCookie" = [])),
    request_body = SourceServiceMerge,
    responses(
        (status = 200, body = SourceServiceMerged),
        (status = 403, description = "Service merge is forbidden or SCM-managed", body = Problem<'_>,
            content_type = "application/problem+json"),
        (status = 409, description = "The source revision or mark changed, or an XML upload is pending",
            body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn merge(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package)): Path<(ProjectName, PackageName)>,
    Json(input): Json<SourceServiceMerge>,
) -> Result<Json<SourceServiceMerged>, UiError> {
    let metadata = write_lock(&state, &project).await?;
    let subject = state.authz.subject_uncached(&principal).await?;
    let scope = access::read_package(&state, &subject, &project, &package).await?;
    let authorized = scope.modify(LockMode::Enforce)?;
    let revision = access::merge(
        &state,
        &subject,
        &authorized,
        command(&principal, Some(Rev::new(input.expected_rev)))?,
        Some(&input.expected_mark),
    )
    .await?;
    drop(metadata);
    Ok(Json(SourceServiceMerged {
        revision: revision.rev.get(),
    }))
}

fn command(
    principal: &Principal,
    expected_rev: Option<Rev>,
) -> Result<CommitOptions<'_>, ApiError> {
    let Principal::User { login, .. } = principal else {
        return Err(ApiError::authentication_required());
    };
    Ok(CommitOptions {
        user: login,
        comment: None,
        request_id: None,
        expected_rev,
        deferred: Default::default(),
    })
}

/// Empty data for both `reset` and `invalidate`. Refetch this package's service status.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct SourceServiceEvent {}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Version {
    rev: Option<Rev>,
    run: Option<(ServiceRunId, RunState)>,
    capabilities: Capabilities,
}

struct Feed {
    state: AppState,
    principal: Principal,
    client: Client,
    project: ProjectName,
    package: PackageName,
    package_id: i64,
    version: Option<Version>,
    wakeups: Option<PgSubscription>,
}

impl Feed {
    async fn wait(&mut self) -> bool {
        let interval = self.state.sse.options().poll_interval;
        let next = Instant::now() + interval;
        let Some(wakeups) = &mut self.wakeups else {
            sleep_until(next).await;
            return false;
        };
        // The notification identifies an event kind, not a package. Limit
        // reconciliations even when unrelated packages are busy, and never
        // send a frame based on a hint alone.
        let mut deadline = next + interval;
        let mut reset = false;
        loop {
            tokio::select! {
                biased;
                () = sleep_until(deadline) => return reset,
                wakeup = wakeups.recv() => match wakeup {
                    Some(Wakeup::Resync) => {
                        reset = true;
                        deadline = next;
                    }
                    Some(Wakeup::Hint { hint, .. })
                        if matches!(hint.as_str(), SourceChangedV1::TYPE | SourceServiceChangedV1::TYPE) =>
                    {
                        deadline = next;
                    }
                    Some(Wakeup::Hint { .. }) => {}
                    None => {
                        self.wakeups = None;
                        sleep_until(next).await;
                        return true;
                    }
                },
            }
        }
    }

    async fn next(mut self) -> Option<(Event, Self)> {
        if self.version.is_none()
            && let Some(wakeups) = &self.state.source_service_wakeups
        {
            self.wakeups = wakeups.subscribe().await;
        }
        loop {
            let reset = self.version.is_none() || self.wait().await;
            let subject = self
                .state
                .authz
                .subject_uncached(&self.principal)
                .await
                .ok()?;
            let scope = access::read_package(&self.state, &subject, &self.project, &self.package)
                .await
                .ok()?;
            if scope.id() != self.package_id {
                return None;
            }
            let writable = scope.modify(LockMode::Enforce).is_ok()
                && !scm::is_managed(&self.state, scope.project().id(), Some(scope.id()))
                    .await
                    .ok()?;
            let head = Head::read(&self.state, self.package_id, writable)
                .await
                .ok()?;
            let capabilities = head
                .capabilities(
                    &self.state,
                    &subject,
                    &self.project,
                    &self.package,
                    writable,
                )
                .await
                .ok()?;
            let current = head.version(capabilities);
            let changed = self.version.replace(current) != Some(current);
            let event = if reset {
                "reset"
            } else if changed {
                "invalidate"
            } else {
                // Permit checks the session before sending frames; also check
                // it when nothing changes so an idle stream observes logout.
                if !self.client.active().await.ok()? {
                    return None;
                }
                continue;
            };
            // Close instead of delivering a frame if the source became
            // protected or the package was replaced while reconciling.
            let subject = self
                .state
                .authz
                .subject_uncached(&self.principal)
                .await
                .ok()?;
            if access::read_package(&self.state, &subject, &self.project, &self.package)
                .await
                .ok()?
                .id()
                != self.package_id
            {
                return None;
            }
            return Some((
                Event::default()
                    .event(event)
                    .json_data(SourceServiceEvent {})
                    .expect("empty source service event is serializable"),
                self,
            ));
        }
    }
}

/// Subscribe to package-local `reset` and `invalidate` events. Reconnects always reset.
#[utoipa::path(
    get, path = EVENTS, operation_id = "sourceServiceEvents",
    params(("project" = String, Path), ("package" = String, Path)),
    security((), ("sessionCookie" = [])),
    responses((status = 200, description = "SourceServiceEvent data in reset and invalidate frames",
        body = String, content_type = "text/event-stream"))
)]
async fn events(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(client): Extension<Client>,
    Path((project, package)): Path<(ProjectName, PackageName)>,
) -> Result<Response, UiError> {
    let subject = state.authz.subject_uncached(&principal).await?;
    let package_id = access::read_package(&state, &subject, &project, &package)
        .await?
        .id();
    let permit = state.sse.acquire(client.clone())?;
    Ok(permit.response(stream::unfold(
        Feed {
            state,
            principal,
            client,
            project,
            package,
            package_id,
            version: None,
            wakeups: None,
        },
        Feed::next,
    )))
}
