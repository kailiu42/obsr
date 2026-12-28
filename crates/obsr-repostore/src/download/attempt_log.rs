use axum::Router;
use axum::extract::{Path, State, rejection::PathRejection};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response, Result};
use axum::routing::get;
use obsr_db::build::{Target, jobs::JobAttempt};
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{ObjectReader, StoreError, Volume};
use obsr_model::types::{Arch, Attempt, JobId, MultibuildName, ProjectName, Prpa, RepoName};
use obsr_storage_client::routes::ATTEMPT_LOG_PATH;
use obsr_storage_client::server::{auth::ServiceCaller, response::ApiError};
use obsr_storage_client::v1::{ByteRange, ContentRange};

use crate::importer::{attempt_logs, yocto::log_marker_matches};
use crate::state::RepostoreHandle;

use super::{
    internal_error, invalid_path, local_target, not_found, read_view, serve_unindexed, store_error,
};

type AttemptRoute = std::result::Result<
    Path<(ProjectName, RepoName, Arch, MultibuildName, JobId, Attempt)>,
    PathRejection,
>;

pub(super) fn routes() -> Router<RepostoreHandle> {
    Router::new().route(ATTEMPT_LOG_PATH, get(log).head(log))
}

async fn log(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: AttemptRoute,
    method: Method,
    mut headers: HeaderMap,
) -> Result<Response> {
    let Path((project, repository, arch, package, id, attempt)) = path.map_err(invalid_path)?;
    if id.get() <= 0 || i32::try_from(attempt.get()).is_err() {
        return Err(not_found().into());
    }
    let range_end = if method == Method::HEAD {
        headers.clear();
        None
    } else {
        let end = range_end(&headers)?;
        // This endpoint never changes a range into a full or conditional response.
        headers.remove(header::IF_NONE_MATCH);
        headers.remove(header::IF_RANGE);
        Some(end)
    };
    let job = JobAttempt { id, attempt };
    let target = local_target(&state, &Prpa::new(project, repository, arch)).await?;
    let reader = {
        let _guard = read_view(&state, &target).await?;
        match attempt_logs::open(&state.volume, &target, &package, job)
            .await
            .map_err(store_error)?
        {
            Some(reader) => reader,
            None => open_yocto(&state.volume, &target, &package, job)
                .await?
                .ok_or_else(not_found)?,
        }
    };
    if range_end.is_some_and(|end| end >= reader.len()) {
        let range = ContentRange::Unsatisfied {
            complete_length: reader.len(),
        };
        return Ok((
            [(header::CONTENT_RANGE, range.to_string())],
            ApiError::new(
                StatusCode::RANGE_NOT_SATISFIABLE,
                "range_not_satisfiable",
                "requested byte range is not satisfiable",
            ),
        )
            .into_response());
    }
    serve_unindexed(reader, &method, &headers).await
}

fn range_end(headers: &HeaderMap) -> Result<u64, ApiError> {
    let invalid = || {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_range",
            "expected one closed byte range",
        )
    };
    let values = headers.get_all(header::RANGE);
    let mut values = values.iter();
    let value = values.next().ok_or_else(invalid)?;
    if values.next().is_some() {
        return Err(invalid());
    }
    let ByteRange::Inclusive { start, end } = value
        .to_str()
        .ok()
        .and_then(|value| value.parse().ok())
        .ok_or_else(invalid)?
    else {
        return Err(invalid());
    };
    if (end - start).checked_add(1).is_none() {
        return Err(invalid());
    }
    Ok(end)
}

async fn open_yocto(
    volume: &Volume,
    target: &Target,
    unit: &MultibuildName,
    job: JobAttempt,
) -> Result<Option<ObjectReader>, ApiError> {
    let id = target.repository_id;
    let arch = &target.arch;
    for succeeded in [false, true] {
        let path = if succeeded {
            RepoLayout::success_log(id, arch, unit)
        } else {
            RepoLayout::package_logfile(id, arch, unit)
        }
        .map_err(store_error)?;
        let reader = match volume.open_object(&path).await {
            Ok(reader) => reader,
            Err(StoreError::NotFound) => continue,
            Err(error) => return Err(store_error(error)),
        };
        if log_marker_matches(volume, target, unit, succeeded, job, &reader)
            .await
            .map_err(internal_error)?
        {
            return Ok(Some(reader));
        }
    }
    Ok(None)
}
