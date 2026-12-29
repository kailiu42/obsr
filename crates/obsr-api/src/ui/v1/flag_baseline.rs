//! Project flag inheritance before any package rules are applied.

mod config;

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::PathRejection},
};
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use obsr_db::source::meta::FlagSpec;
use obsr_model::types::{Arch, FlagKind, FlagState, ProjectKind, ProjectName, RepoName};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use self::config::{ConfigDebuginfo, Configs};
use crate::{
    app::AppState,
    auth::Principal,
    error::ApiError,
    source::invalid,
    ui::{UiError, problem::Problem},
};

pub(in crate::ui) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(get_project_flag_baseline))
}

#[derive(Serialize, ToSchema)]
struct ProjectFlagBaseline {
    /// Opaque refresh token for this projection. Not an ETag for package writes.
    version: String,
    /// All declared targets, in project repository and architecture order.
    targets: Vec<ProjectFlagTarget>,
}

#[derive(Serialize, ToSchema)]
struct ProjectFlagTarget {
    #[schema(value_type = String)]
    repository: RepoName,
    #[schema(value_type = String)]
    arch: Arch,
    build: InheritedFlag,
    publish: InheritedFlag,
    useforbuild: InheritedFlag,
    debuginfo: InheritedFlag,
    /// A matched project rule or the enabled default.
    check: InheritedFlag,
}

#[derive(Serialize, ToSchema)]
struct InheritedFlag {
    /// Null only when the flag cannot be resolved.
    #[schema(required = true)]
    state: Option<BaselineState>,
    source: BaselineSource,
    /// Matched project rule's repository, or null when unrestricted or not a project rule.
    #[schema(value_type = Option<String>, required = true)]
    repository: Option<RepoName>,
    /// Matched project rule's architecture, or null when unrestricted or not a project rule.
    #[schema(value_type = Option<String>, required = true)]
    arch: Option<Arch>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
enum BaselineSource {
    Project,
    Config,
    Default,
    Unavailable,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
enum BaselineState {
    Enable,
    Disable,
}

impl BaselineState {
    fn from_enabled(enabled: bool) -> Self {
        if enabled { Self::Enable } else { Self::Disable }
    }
}

impl InheritedFlag {
    fn project(rule: &FlagSpec) -> Self {
        Self {
            state: Some(BaselineState::from_enabled(rule.state == FlagState::Enable)),
            source: BaselineSource::Project,
            repository: rule.repository.clone(),
            arch: rule.arch.clone(),
        }
    }

    fn unscoped(source: BaselineSource, enabled: Option<bool>) -> Self {
        Self {
            state: enabled.map(BaselineState::from_enabled),
            source,
            repository: None,
            arch: None,
        }
    }

    fn default(enabled: bool) -> Self {
        Self::unscoped(BaselineSource::Default, Some(enabled))
    }
}

#[utoipa::path(
    get,
    path = "/ui-api/v1/projects/{project}/flag-baseline",
    operation_id = "getProjectFlagBaseline",
    summary = "Read project flag inheritance before package rules",
    params(("project" = String, Path)),
    security((), ("sessionCookie" = [])),
    responses(
        (status = 200, description = "Project flag baseline", body = ProjectFlagBaseline),
        (status = 400, body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, body = Problem<'_>, content_type = "application/problem+json"),
    ),
)]
async fn get_project_flag_baseline(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<ProjectName>, PathRejection>,
) -> Result<Json<ProjectFlagBaseline>, UiError> {
    let Path(project) = path.map_err(|_| invalid("resource path"))?;
    let subject = state.authz.subject(&principal).await?;
    state.authz.project(&subject, &project).await?;
    let meta = state.sources.project_meta(&project).await?;

    let rules = &meta.children.flags;
    let build_default = meta.fields.kind != ProjectKind::MaintenanceRelease
        || rules.iter().any(|rule| rule.kind == FlagKind::Build);
    let mut configs = Configs::new(&state, &subject, &project, &meta);
    let mut targets = Vec::new();
    for repo in &meta.children.repositories {
        for arch in &repo.architectures {
            let project_flag = |kind| winning_rule(rules, kind, &repo.name, arch);
            let inherited = |kind, default| {
                project_flag(kind)
                    .map_or_else(|| InheritedFlag::default(default), InheritedFlag::project)
            };
            let debuginfo = if let Some(rule) = project_flag(FlagKind::Debuginfo) {
                InheritedFlag::project(rule)
            } else {
                match configs.resolve(&repo.name, arch).await? {
                    ConfigDebuginfo::Set(value) => {
                        InheritedFlag::unscoped(BaselineSource::Config, Some(value))
                    }
                    ConfigDebuginfo::Unset => InheritedFlag::default(false),
                    ConfigDebuginfo::Unavailable => {
                        InheritedFlag::unscoped(BaselineSource::Unavailable, None)
                    }
                }
            };
            targets.push(ProjectFlagTarget {
                repository: repo.name.clone(),
                arch: arch.clone(),
                build: inherited(FlagKind::Build, build_default),
                publish: inherited(FlagKind::Publish, true),
                useforbuild: inherited(FlagKind::UseForBuild, true),
                debuginfo,
                check: inherited(FlagKind::Check, true),
            });
        }
    }
    let input = serde_json::to_vec(&(&targets, configs.revisions())).map_err(ApiError::internal)?;
    let version = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(input));
    Ok(Json(ProjectFlagBaseline { version, targets }))
}

// Match scheduler core::flags: repository outranks architecture and disable
// wins at equal scope. Rules with the same score and matching scope agree.
fn winning_rule<'a>(
    rules: &'a [FlagSpec],
    kind: FlagKind,
    repository: &RepoName,
    arch: &Arch,
) -> Option<&'a FlagSpec> {
    rules
        .iter()
        .filter(|rule| {
            rule.kind == kind
                && rule
                    .repository
                    .as_ref()
                    .is_none_or(|scope| scope == repository)
                && rule.arch.as_ref().is_none_or(|scope| scope == arch)
        })
        .max_by_key(|rule| {
            4 * u8::from(rule.repository.is_some())
                + 2 * u8::from(rule.arch.is_some())
                + u8::from(rule.state == FlagState::Disable)
        })
}
