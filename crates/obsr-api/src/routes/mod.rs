mod attributes;
pub(crate) mod build;
mod build_isolation;
pub(crate) mod files;
mod group;
pub(crate) mod instance;
pub(crate) mod keys;
mod person;
pub(crate) mod projects;
mod published;
pub(crate) mod scc_policy;
mod search;
pub(crate) mod tokens;
pub(crate) mod trigger;
pub(crate) mod worker;
mod yocto;

pub(crate) use instance::architecture_catalog;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::{get, post};

use crate::app::AppState;
use crate::cmd;
use crate::error::ApiError;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .merge(attributes::router())
        .merge(instance::router())
        .merge(tokens::router())
        .merge(projects::router())
        .merge(keys::router())
        .merge(files::router())
        .merge(build::router())
        .merge(build_isolation::router())
        .merge(published::router())
        .merge(scc_policy::router())
        .merge(search::router())
        .merge(worker::router())
        .merge(yocto::router())
        .merge(crate::source::meta::router())
        .route(cmd::PERSON, post(person::command))
        .route(
            "/person/{login}",
            get(person::show).put(person::update).post(person::command),
        )
        .route("/person/{login}/group", get(group::for_person))
        .route(cmd::GROUP, get(group::list))
        .route(
            "/group/{title}",
            get(group::show)
                .put(group::command)
                .delete(group::command)
                .post(group::command),
        )
}

pub(crate) async fn method_not_allowed() -> ApiError {
    ApiError::new(
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        "Method not allowed",
    )
}
