//! Browser projection of the viewer-scoped OBS ID searches.

use axum::{
    Extension, Json,
    extract::{Query, State, rejection::QueryRejection},
};
use obsr_db::search::query::PgSearch;
use obsr_model::search::{Comparison, Field, Page, Predicate, Resource};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    error::ApiError,
    source::{invalid, project_viewer},
    ui::{SEARCH_PATH, UiError, problem::Problem},
};

const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 100;
const MAX_OFFSET: u64 = 9_007_199_254_740_991;
const MAX_QUERY_BYTES: usize = 256;

pub(crate) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(search))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
enum SearchKind {
    Project,
    Package,
}

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
struct SearchQuery {
    #[param(inline)]
    kind: SearchKind,
    /// Case-insensitive literal name substring. After trimming, 1–256 UTF-8 bytes and no NUL.
    q: String,
    #[param(minimum = 1, maximum = 100, default = 50)]
    limit: Option<u32>,
    #[param(minimum = 0, maximum = 9_007_199_254_740_991_i64, default = 0)]
    offset: Option<u64>,
}

#[derive(Serialize, ToSchema)]
struct SearchItem {
    name: String,
    /// Owning project for a package; null for a project result.
    #[schema(required)]
    project: Option<String>,
}

#[derive(Serialize, ToSchema)]
struct SearchResult {
    items: Vec<SearchItem>,
    /// Number of visible matches before pagination.
    total: i64,
}

/// Find visible projects or packages by name.
///
/// Projects are ordered by name; packages by project name, then package name.
#[utoipa::path(
    get, path = SEARCH_PATH, operation_id = "searchByName",
    params(SearchQuery),
    security((), ("sessionCookie" = [])),
    responses(
        (status = 200, description = "Page of visible name matches", body = SearchResult),
        (status = 400, description = "Invalid search query", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, description = "Session required when anonymous reads are disabled", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn search(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    query: Result<Query<SearchQuery>, QueryRejection>,
) -> Result<Json<SearchResult>, UiError> {
    let Query(SearchQuery {
        kind,
        q,
        limit,
        offset,
    }) = query.map_err(|_| invalid("search query"))?;
    let trimmed = q.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_QUERY_BYTES || trimmed.contains('\0') {
        return Err(invalid("q").into());
    }
    let limit = limit.unwrap_or(DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(invalid("limit").into());
    }
    let offset = offset.unwrap_or_default();
    if offset > MAX_OFFSET {
        return Err(invalid("offset").into());
    }

    let resource = match kind {
        SearchKind::Project => Resource::Project,
        SearchKind::Package => Resource::Package,
    };
    let predicate = Predicate::Compare {
        field: Field::Name,
        comparison: Comparison::Contains,
        value: if trimmed.len() == q.len() {
            q
        } else {
            trimmed.to_owned()
        },
    };
    let subject = state.authz.subject(&principal).await?;
    let page = PgSearch::search(
        &mut *state.pool.acquire().await.map_err(ApiError::internal)?,
        project_viewer(&subject),
        resource,
        &predicate,
        Page {
            limit: Some(limit),
            offset,
            full_limit: None,
        },
    )
    .await
    .map_err(ApiError::internal)?;
    Ok(Json(SearchResult {
        items: page
            .rows
            .into_iter()
            .map(|row| SearchItem {
                name: row.name,
                project: row.project,
            })
            .collect(),
        total: page.matches,
    }))
}
