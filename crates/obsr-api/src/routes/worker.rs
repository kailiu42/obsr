use std::collections::HashMap;

use axum::{
    Extension, Router,
    extract::State,
    http::Uri,
    response::Response,
    routing::{get, post},
};
use obsr_backend::BackendErrorKind;
use obsr_model::xml::WorkerStatus;
use url::form_urlencoded;

use crate::{
    app::AppState,
    authz::{Denial, Subject},
    build::BuildReadError,
    error::ApiError,
    source, xml,
};

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/worker", post(command))
        .route("/worker/_status", get(status))
        .route("/build/_workerstatus", get(status))
        .route("/status/workerstatus", get(status))
}

async fn command(uri: Uri) -> ApiError {
    let cmd = uri.query().and_then(|query| {
        form_urlencoded::parse(query.as_bytes())
            .filter_map(|(key, value)| (key == "cmd").then_some(value))
            .last()
    });
    match cmd.as_deref() {
        Some("checkconstraints") => source::unsupported("checkconstraints"),
        _ => ApiError::missing(),
    }
}

async fn status(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
) -> Result<Response, ApiError> {
    xml::response(&visible_snapshot(&state, &subject).await?)
}

/// Like upstream `worker_status.rb`, mask inaccessible assignments without
/// dropping busy workers from the inventory.
pub(crate) async fn visible_snapshot(
    state: &AppState,
    subject: &Subject,
) -> Result<WorkerStatus, ApiError> {
    let mut snapshot = state
        .workers
        .as_deref()
        .ok_or(BuildReadError::Kind(BackendErrorKind::Unavailable))?
        .worker_status()
        .await?;
    // Resolve each distinct project once. Denials other than invisibility
    // must not turn a failed policy lookup into a successful partial response.
    let mut visible = HashMap::new();
    for project in snapshot
        .building
        .iter()
        .filter_map(|job| job.project.value())
    {
        if !visible.contains_key(project) {
            let allowed = match state.authz.project(subject, project).await {
                Ok(_) => true,
                Err(Denial::UnknownProject(_)) => false,
                Err(error) => return Err(error.into()),
            };
            visible.insert(project.clone(), allowed);
        }
    }
    for job in &mut snapshot.building {
        job.uri = None;
        if job.project.value().is_some_and(|project| !visible[project]) {
            job.hide();
        }
    }
    for worker in &mut snapshot.idle {
        worker.uri = None;
    }
    Ok(snapshot)
}
