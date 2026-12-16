//! OBS collection search over the viewer-scoped data repositories.

mod owner;
mod params;
mod render;
mod xpath;

use axum::{
    Extension, Router,
    extract::{Request, State},
    http::StatusCode,
    response::Response,
    routing::get,
};
use obsr_db::search::query::{PgSearch, SearchError};
use obsr_model::search::{Page, Resource};

use crate::{
    app::AppState,
    authz::Subject,
    error::ApiError,
    source::{invalid, project_viewer},
};
use params::Params;

const FULL_LIMIT: u32 = 10_000;
const PUBLISHED_LIMIT: u32 = 1_000;

#[derive(Clone, Copy)]
enum Search {
    Full(Resource),
    Id(Resource),
    Owners,
    MissingOwners,
}

const ROUTES: &[(&str, Search)] = &[
    ("/search/project", Search::Full(Resource::Project)),
    ("/search/project/id", Search::Id(Resource::Project)),
    ("/search/project_id", Search::Id(Resource::Project)),
    ("/search/package", Search::Full(Resource::Package)),
    ("/search/package/id", Search::Id(Resource::Package)),
    ("/search/package_id", Search::Id(Resource::Package)),
    ("/search/repository/id", Search::Id(Resource::Repository)),
    ("/search/person", Search::Full(Resource::Person)),
    ("/search/issue", Search::Full(Resource::Issue)),
    ("/search/channel", Search::Full(Resource::Channel)),
    (
        "/search/channel/binary",
        Search::Full(Resource::ChannelBinary),
    ),
    (
        "/search/channel/binary/id",
        Search::Id(Resource::ChannelBinary),
    ),
    (
        "/search/released/binary",
        Search::Full(Resource::ReleasedBinary),
    ),
    (
        "/search/released/binary/id",
        Search::Id(Resource::ReleasedBinary),
    ),
    (
        "/search/published/binary/id",
        Search::Id(Resource::PublishedBinary),
    ),
    (
        "/search/published/repoinfo/id",
        Search::Id(Resource::PublishedRepoInfo),
    ),
    (
        "/search/published/pattern/id",
        Search::Id(Resource::PublishedPattern),
    ),
    ("/search/owner", Search::Owners),
    ("/search/missing_owner", Search::MissingOwners),
];

pub(super) fn router() -> Router<AppState> {
    ROUTES
        .iter()
        .fold(Router::new(), |router, &(path, search)| {
            let handler = move |State(state): State<AppState>,
                                Extension(subject): Extension<Subject>,
                                request: Request| async move {
                search.run(&state, &subject, request).await
            };
            router.route(path, get(handler).post(handler))
        })
}

impl Search {
    async fn run(
        self,
        state: &AppState,
        subject: &Subject,
        request: Request,
    ) -> Result<Response, ApiError> {
        let params = Params::read(request, state).await?;
        let resource = match self {
            Self::Full(resource) | Self::Id(resource) => resource,
            Self::Owners | Self::MissingOwners => {
                return owner::search(state, subject, matches!(self, Self::MissingOwners), &params)
                    .await;
            }
        };
        let complete = matches!(self, Self::Full(_));
        let predicate = params.get("match").unwrap_or_default();
        if predicate.len() > params::MAX_MATCH_BYTES {
            return Err(illegal_xpath());
        }
        let predicate = if predicate.trim().is_empty() {
            if complete {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "empty_match",
                    "No predicate found in match argument",
                ));
            }
            "*"
        } else {
            predicate
        };
        let predicate = xpath::parse(resource, predicate).map_err(|_| illegal_xpath())?;
        let requested_limit = params.number::<u32>("limit")?;
        let offset = params.number::<u64>("offset")?.unwrap_or_default();
        if offset > i64::MAX as u64 {
            return Err(invalid("offset"));
        }
        let published = matches!(
            resource,
            Resource::PublishedBinary | Resource::PublishedRepoInfo | Resource::PublishedPattern
        );
        let zero_rows = !published && requested_limit == Some(0);
        let limit = match requested_limit {
            Some(0) => FULL_LIMIT,
            Some(limit) => limit.min(FULL_LIMIT),
            None if published => PUBLISHED_LIMIT,
            None => FULL_LIMIT,
        };
        let page = Page {
            limit: Some(limit),
            // A zero-sized page still needs the authorized count, but no row query.
            offset: if zero_rows { i64::MAX as u64 } else { offset },
            // The DB also uses this option to select full projection. OBS applies
            // the cap to min(matches, requested_limit), before applying offset.
            full_limit: complete.then_some(match requested_limit {
                Some(limit) if limit <= FULL_LIMIT => u32::MAX,
                _ => FULL_LIMIT,
            }),
        };
        let page = {
            let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
            PgSearch::search(
                &mut conn,
                project_viewer(subject),
                resource,
                &predicate,
                page,
            )
            .await
            .map_err(search_error)?
        };
        render::collection(resource, complete, page)
    }
}

fn illegal_xpath() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "illegal_xpath_error",
        "Invalid or unsupported XPath search predicate",
    )
}

fn search_error(error: SearchError) -> ApiError {
    match error {
        SearchError::InvalidPredicate => illegal_xpath(),
        SearchError::InvalidPage => invalid("limit or offset"),
        SearchError::TooManyResults { .. } => ApiError::new(
            StatusCode::FORBIDDEN,
            "search_results_exceed_configured_limit",
            "The search exceeds the full result limit. Use the ID endpoint, request a smaller page, or narrow match.",
        ),
        SearchError::Database(error) => ApiError::internal(error),
    }
}
