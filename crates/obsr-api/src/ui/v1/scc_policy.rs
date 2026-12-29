//! Browser endpoints for project build cycle policy.

use std::collections::BTreeSet;

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
    response::Response,
};
use obsr_model::types::ProjectName;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    routes::scc_policy::{self as service, PolicyEdit},
    ui::{UiError, problem::Problem},
};

const PROJECT_POLICY: &str = "/ui-api/v1/projects/{project}/scc-policy";

pub(in crate::ui) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(get_project_scc_policy, put_project_scc_policy))
}

#[derive(ToSchema)]
#[expect(dead_code, reason = "schema for the shared SCC policy response")]
#[schema(examples(json!({
    "revision": 4,
    "effective_revision": 4,
    "explicit": {},
    "effective": {
        "mode": "legacy",
        "max_waves": 2,
        "on_limit": "held",
        "equivalence": "meta",
        "scope": "internal",
        "internal_edges": [],
        "downstream_edges": [],
        "required_local_producers": []
    }
})))]
struct SccPolicyDocument {
    /// Explicit policy revision. Zero means the project has never changed policy.
    #[schema(minimum = 0)]
    revision: i64,
    /// Revision of the last change to effective values.
    #[schema(minimum = 0)]
    effective_revision: i64,
    /// Stored overrides only; unset keys are omitted.
    explicit: SccPolicyOptions,
    /// All policy values with defaults filled in.
    effective: EffectiveSccPolicy,
}

/// Explicit overrides. Omitted or null fields use defaults, but an empty list is an explicit override.
#[derive(ToSchema)]
#[serde(deny_unknown_fields)]
#[expect(dead_code, reason = "schema for obsr_model::scc::PolicyOptions")]
struct SccPolicyOptions {
    mode: Option<SccPolicyMode>,
    /// Wave budget, including the initial wave.
    #[schema(minimum = 1, maximum = 16)]
    max_waves: Option<u8>,
    on_limit: Option<SccOnLimit>,
    equivalence: Option<SccEquivalence>,
    scope: Option<SccScope>,
    /// Interface equivalence allowlist within the component.
    internal_edges: Option<Vec<SccPolicyEdge>>,
    /// Interface equivalence allowlist for downstream consumers; requires internal-and-downstream scope.
    downstream_edges: Option<Vec<SccPolicyEdge>>,
    /// Local outputs that must replace bootstrap inputs.
    required_local_producers: Option<Vec<SccPolicySeed>>,
}

#[derive(ToSchema)]
#[expect(dead_code, reason = "schema for obsr_model::scc::EffectivePolicy")]
struct EffectiveSccPolicy {
    mode: SccPolicyMode,
    /// Wave budget, including the initial wave.
    #[schema(minimum = 1, maximum = 16)]
    max_waves: u8,
    on_limit: SccOnLimit,
    equivalence: SccEquivalence,
    scope: SccScope,
    /// Configured internal allowlist; inert under legacy mode or meta equivalence.
    internal_edges: BTreeSet<SccPolicyEdge>,
    /// Configured downstream allowlist; also gated by scope.
    downstream_edges: BTreeSet<SccPolicyEdge>,
    /// Local outputs that must replace bootstrap inputs.
    required_local_producers: BTreeSet<SccPolicySeed>,
}

/// An exact producer output and consumer in a single build target.
#[derive(ToSchema)]
#[serde(deny_unknown_fields)]
#[expect(dead_code, reason = "schema for obsr_model::scc::PolicyEdge")]
struct SccPolicyEdge {
    /// Configured target in this project, as project/repository/architecture.
    #[schema(pattern = "^[^/]+/[^/]+/[^/]+$", example = "Demo/standard/x86_64")]
    target: String,
    /// Exact producing package or multibuild member.
    producer: String,
    /// Exact RPM header output name, without version or release.
    #[schema(pattern = "^[A-Za-z0-9._+-]+$")]
    binary: String,
    /// Exact consuming package or multibuild member.
    consumer: String,
}

/// A local producer that must replace a bootstrap input in a build target.
#[derive(ToSchema)]
#[serde(deny_unknown_fields)]
#[expect(dead_code, reason = "schema for obsr_model::scc::PolicySelector")]
struct SccPolicySeed {
    /// Configured target in this project, as project/repository/architecture.
    #[schema(pattern = "^[^/]+/[^/]+/[^/]+$", example = "Demo/standard/x86_64")]
    target: String,
    /// Exact package or multibuild member that must supply local output.
    producer: String,
}

/// Scheduler behavior for cyclic feedback.
#[derive(ToSchema)]
#[serde(rename_all = "kebab-case")]
#[expect(dead_code, reason = "schema for obsr_model::scc::PolicyMode")]
enum SccPolicyMode {
    Legacy,
    Observe,
    Bounded,
}

/// Candidate disposition when the wave budget is exhausted.
#[derive(ToSchema)]
#[serde(rename_all = "kebab-case")]
#[expect(dead_code, reason = "schema for obsr_model::scc::OnLimit")]
enum SccOnLimit {
    Held,
    Discard,
}

/// Evidence used to compare consumed inputs.
#[derive(ToSchema)]
#[serde(rename_all = "kebab-case")]
#[expect(dead_code, reason = "schema for obsr_model::scc::Equivalence")]
enum SccEquivalence {
    Meta,
    RpmInterfaceV1,
}

/// Where interface equivalence may be used.
#[derive(ToSchema)]
#[serde(rename_all = "kebab-case")]
#[expect(dead_code, reason = "schema for obsr_model::scc::Scope")]
enum SccScope {
    Internal,
    InternalAndDownstream,
}

/// Read the build cycle policy for a visible project.
///
/// Anonymous reads are allowed only when enabled by the instance.
#[utoipa::path(
    get, path = PROJECT_POLICY, operation_id = "getProjectSccPolicy",
    security((), ("sessionCookie" = [])),
    params(("project" = String, Path)),
    responses(
        (status = 200, body = SccPolicyDocument, headers(
            ("ETag" = String, description = "Strong validator for this project's policy revision"),
            ("Cache-Control" = String, description = "private, no-store")
        )),
        (status = 400, description = "`invalid_request`: Invalid project path", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, description = "`authentication_required` or `session_expired`: A valid session is required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "`inactive_user`: The account is not active", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "`unknown_project`: Project is absent or not visible", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 503, description = "`identity_provider_unavailable`: The session could not be refreshed", body = Problem<'_>, content_type = "application/problem+json", headers(("Retry-After" = String)))
    )
)]
async fn get_project_scc_policy(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
) -> Result<Response, UiError> {
    Ok(service::read(&state, &principal, &project).await?)
}

/// Replace all explicit build cycle settings for a project.
///
/// Send `{}` to reset to defaults. All writes, including reset and identical replacements,
/// require the current strong ETag and a same-origin request with a valid session CSRF token.
#[utoipa::path(
    put, path = PROJECT_POLICY, operation_id = "putProjectSccPolicy",
    security(("sessionCookie" = [])),
    params(
        ("project" = String, Path),
        ("If-Match" = String, Header, description = "One exact strong ETag from the current project policy; wildcards, weak tags, and lists are not accepted"),
        ("X-CSRF-Token" = String, Header, description = "CSRF token for the active browser session")
    ),
    request_body(
        content = SccPolicyOptions,
        examples(
            ("configured" = (summary = "Enforce a wave limit with explicit edge and seed selectors", value = json!({
                "mode": "bounded",
                "max_waves": 3,
                "on_limit": "held",
                "equivalence": "rpm-interface-v1",
                "scope": "internal-and-downstream",
                "internal_edges": [{
                    "target": "Demo/standard/x86_64",
                    "producer": "libdemo",
                    "binary": "libdemo-devel",
                    "consumer": "demo-tools"
                }],
                "downstream_edges": [{
                    "target": "Demo/standard/x86_64",
                    "producer": "libdemo",
                    "binary": "libdemo-devel",
                    "consumer": "demo-app"
                }],
                "required_local_producers": [{
                    "target": "Demo/standard/x86_64",
                    "producer": "libdemo"
                }]
            }))),
            ("reset" = (summary = "Clear all overrides and use defaults", value = json!({})))
        )
    ),
    responses(
        (status = 200, body = SccPolicyDocument, headers(
            ("ETag" = String, description = "Strong validator for the resulting project policy revision"),
            ("Cache-Control" = String, description = "private, no-store")
        )),
        (status = 400, description = "`invalid_scc_policy`: Invalid body, selector or policy combination; `invalid_request`: Invalid project path", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, description = "`authentication_required` or `session_expired`: A valid session is required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "`csrf_failed`: Browser origin or token check failed; `update_project_not_authorized`: Modification denied or project locked; `inactive_user`: The account is not active", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "`unknown_project`: Project is absent or not visible", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 409, description = "`scc_capability_unavailable`: The instance cannot activate the requested mode or equivalence", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 412, description = "`scc_policy_conflict`: If-Match does not match the current validator; read the policy again before retrying", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 413, description = "`request_too_large`: The policy body exceeds the request size limit", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 428, description = "`precondition_required`: If-Match was not supplied", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 503, description = "`service_unavailable` or `identity_provider_unavailable`: The project write lock or session refresh is unavailable", body = Problem<'_>, content_type = "application/problem+json", headers(("Retry-After" = String)))
    )
)]
async fn put_project_scc_policy(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    headers: HeaderMap,
    body: Result<Json<PolicyEdit>, JsonRejection>,
) -> Result<Response, UiError> {
    Ok(service::replace(&state, &principal, &project, &headers, body).await?)
}
