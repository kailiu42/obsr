//! Browser API contract, generated from the same routes that serve UI requests.

use utoipa::{
    OpenApi as _,
    openapi::{
        Content, OpenApi, Ref, RefOr, Required, ResponseBuilder,
        security::{ApiKey, ApiKeyValue, SecurityScheme},
    },
};

use super::{
    cookie,
    problem::Problem,
    sse::delta::{ResetEvent, ResultEvent, TargetEvent},
    v1::logs::{LogChunk, LogEnd, LogRestart, LogStatus},
    v1::services::SourceServiceEvent,
};

// Event data is carried inside text/event-stream, not as a JSON response body.
#[derive(utoipa::OpenApi)]
#[openapi(
    info(
        title = "OBSR UI API",
        version = "1.0.0",
        description = "Browser sessions, site administration, workers, projects, sources and build artifacts."
    ),
    components(schemas(
        Problem<'_>,
        ResultEvent<'_>,
        TargetEvent,
        ResetEvent<'_>,
        LogChunk<'_>,
        LogRestart,
        LogStatus,
        LogEnd,
        SourceServiceEvent
    ))
)]
struct UiApi;

/// Generate the v1 UI contract without starting the server or loading its configuration.
pub fn ui_openapi() -> OpenApi {
    let mut api = UiApi::openapi().merge_from(
        super::documented()
            .merge(super::v1::commit::uploads())
            .into_openapi(),
    );
    let components = api.components.get_or_insert_default();
    components.add_security_scheme(
        "sessionCookie",
        SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new(cookie::SESSION))),
    );
    components.responses.insert(
        "Problem".into(),
        ResponseBuilder::new()
            .description("The request could not be completed")
            .content(
                "application/problem+json",
                Content::new(Some(Ref::from_schema_name("Problem"))),
            )
            .into(),
    );
    // Middleware can reject any operation, including redirects and SSE handshakes.
    for path in api.paths.paths.values_mut() {
        for operation in [
            &mut path.get,
            &mut path.post,
            &mut path.put,
            &mut path.delete,
        ]
        .into_iter()
        .flatten()
        {
            // With no JSON schema, utoipa cannot infer that the upload body is required.
            if let Some(RefOr::T(body)) = &mut operation.request_body
                && body.content.contains_key("application/octet-stream")
            {
                body.required = Some(Required::True);
            }
            operation
                .responses
                .responses
                .entry("default".into())
                .or_insert_with(|| Ref::from_response_name("Problem").into());
        }
    }
    api
}
