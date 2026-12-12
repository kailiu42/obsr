//! Project build results and resumable target and package changes.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response, sse::Event},
};
use futures_util::stream;
use obsr_backend::ResultQuery;
use obsr_model::types::{Arch, MultibuildName, ProjectName, RepoName};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    build,
    error::ApiError,
    source::invalid,
    ui::{
        UiError,
        sse::{
            Client,
            delta::{PackageCode, ResultMatrix, ResultSummary, Snapshot, Update},
            hub::Subscription,
        },
    },
};

pub(crate) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(results))
        .routes(routes!(events))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
enum ResultView {
    Matrix,
    Summary,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct Filters {
    #[param(value_type = Option<String>)]
    repository: Option<RepoName>,
    #[param(value_type = Option<String>)]
    arch: Option<Arch>,
    #[param(value_type = Option<String>)]
    package: Option<MultibuildName>,
    code: Option<PackageCode>,
    /// Show the last build with a log instead of the current status.
    #[param(value_type = Option<bool>)]
    lastbuild: Option<String>,
    /// Defaults to matrix.
    #[param(inline)]
    view: Option<ResultView>,
}

impl Filters {
    fn query(self, project: ProjectName) -> Result<ResultQuery, ApiError> {
        let mut query = ResultQuery::new(project);
        query.repository = self.repository;
        query.arch = self.arch;
        if let Some(package) = self.package {
            query.packages.push(package);
        }
        if let Some(code) = self.code {
            query.codes.push(code.into());
        }
        query.lastbuild = match self.lastbuild.as_deref() {
            None | Some("false" | "0") => false,
            Some("true" | "1") => true,
            _ => return Err(invalid("lastbuild")),
        };
        Ok(query)
    }
}

#[derive(Serialize, ToSchema)]
#[serde(untagged)]
enum ProjectResults {
    Matrix(ResultMatrix),
    Summary(ResultSummary),
}

fn not_modified(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .any(|tag| tag == "*" || tag.strip_prefix("W/").unwrap_or(tag) == etag)
}

async fn authorize(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
) -> Result<(), ApiError> {
    let subject = state.authz.subject(principal).await?;
    build::access::results(state, &subject, project).await?;
    Ok(())
}

/// Read project build results.
#[utoipa::path(get, path = "/ui-api/v1/projects/{project}/results", operation_id = "getProjectResults",
    params(("project" = String, Path), Filters, ("If-None-Match" = Option<String>, Header)),
    responses(
        (status = 200, description = "Build matrix or per-target summary", body = ProjectResults, headers(("ETag" = String))),
        (status = 304, description = "Results have not changed", headers(("ETag" = String)))
    ),
    security((), ("sessionCookie" = []))
)]
async fn results(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<String>,
    Query(filters): Query<Filters>,
    headers: HeaderMap,
) -> Result<Response, UiError> {
    let project = ProjectName::try_from(project).map_err(|_| ApiError::missing())?;
    authorize(&state, &principal, &project).await?;
    let summary = matches!(filters.view, Some(ResultView::Summary));
    let query = filters.query(project)?;
    let list = build::reads(&state)?.status(&query).await?;
    tokio::task::spawn_blocking(move || {
        let snapshot = Snapshot::new(list);
        let etag = if summary {
            format!("\"summary-{}\"", snapshot.cursor())
        } else {
            format!("\"{}\"", snapshot.cursor())
        };
        let validators = [(header::ETAG, etag.as_str())];
        if not_modified(&headers, &etag) {
            return (StatusCode::NOT_MODIFIED, validators).into_response();
        }
        let body = if summary {
            ProjectResults::Summary(snapshot.summary())
        } else {
            ProjectResults::Matrix(snapshot.matrix)
        };
        (validators, Json(body)).into_response()
    })
    .await
    .map_err(|error| ApiError::internal(error).into())
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct EventFilters {
    #[param(value_type = Option<String>)]
    package: Option<MultibuildName>,
    /// Cursor from a previous matrix. Last-Event-ID takes precedence on reconnect.
    since: Option<String>,
}

struct Feed {
    state: AppState,
    principal: Principal,
    project: ProjectName,
    package: Option<String>,
    subscription: Subscription,
    cursor: String,
    pending: std::vec::IntoIter<Event>,
}

impl Feed {
    fn catch_up(&mut self, current: Arc<Snapshot>) {
        let package = self.package.as_deref();
        if !current.matches(&self.cursor, package) {
            let previous = self
                .state
                .hub
                .retained(self.project.as_str(), &self.cursor, package);
            let update = Update::new(Arc::clone(&current), previous.as_deref());
            self.pending = update.events(package);
        }
        self.cursor = current.cursor().to_owned();
    }

    async fn next(mut self) -> Option<(Event, Self)> {
        loop {
            if let Some(event) = self.pending.next() {
                authorize(&self.state, &self.principal, &self.project)
                    .await
                    .ok()?;
                return Some((event, self));
            }
            let update = self.subscription.update().await?;
            if update.previous.as_deref() == Some(self.cursor.as_str()) {
                self.pending = update.events(self.package.as_deref());
                self.cursor = update.current.cursor().to_owned();
            } else {
                // If a slow reader missed intermediate versions, recompute one
                // complete diff from its last cursor, or reset after eviction.
                self.catch_up(Arc::clone(&update.current));
            }
        }
    }
}

/// Subscribe to result, target and reset events.
///
/// Without a known cursor, reset requests a fresh matrix. Only the last event
/// in a batch advances the cursor, so reconnecting can replay a partial batch.
#[utoipa::path(get, path = "/ui-api/v1/projects/{project}/results/events", operation_id = "projectResultEvents",
    params(("project" = String, Path), EventFilters, ("Last-Event-ID" = Option<String>, Header)),
    responses((status = 200, description = "ResultEvent, TargetEvent or ResetEvent", body = String, content_type = "text/event-stream")),
    security((), ("sessionCookie" = []))
)]
async fn events(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(client): Extension<Client>,
    Path(project): Path<String>,
    Query(filters): Query<EventFilters>,
    headers: HeaderMap,
) -> Result<Response, UiError> {
    let project = ProjectName::try_from(project).map_err(|_| ApiError::missing())?;
    authorize(&state, &principal, &project).await?;
    let package = filters.package.map(String::from);
    let since = headers
        .get("last-event-id")
        .and_then(|value| value.to_str().ok())
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .or(filters.since);
    let permit = state.sse.acquire(client)?;
    let subscription = state
        .hub
        .subscribe_from(
            &state,
            project.as_str(),
            since.as_deref(),
            package.as_deref(),
        )
        .await?;
    let current = subscription.current();
    let mut feed = Feed {
        state,
        principal,
        project,
        package,
        subscription,
        cursor: since.unwrap_or_default(),
        pending: Vec::new().into_iter(),
    };
    feed.catch_up(current);
    Ok(permit.response(stream::unfold(feed, Feed::next)))
}
