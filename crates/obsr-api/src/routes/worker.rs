use std::collections::HashMap;

use axum::{Extension, Router, extract::State, response::Response, routing::get};
use obsr_backend::BackendErrorKind;
use obsr_model::xml::worker::WorkerPartition;

use crate::{
    app::AppState,
    authz::{Denial, Subject},
    build::BuildReadError,
    error::ApiError,
    xml,
};

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/worker/_status", get(status))
        .route("/build/_workerstatus", get(status))
        .route("/status/workerstatus", get(status))
}

async fn status(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
) -> Result<Response, ApiError> {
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
            let allowed = match state.authz.project(&subject, project).await {
                Ok(_) => true,
                Err(Denial::UnknownProject(_)) => false,
                Err(error) => return Err(error.into()),
            };
            visible.insert(project.clone(), allowed);
        }
    }
    snapshot.building.retain_mut(|job| {
        job.uri = None;
        job.project.value().is_none_or(|project| visible[project])
    });
    for worker in &mut snapshot.idle {
        worker.uri = None;
    }
    snapshot.partitions = vec![WorkerPartition::default()];
    xml::response(&snapshot)
}
