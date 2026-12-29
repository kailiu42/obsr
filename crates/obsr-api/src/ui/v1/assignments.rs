//! Conditional views over local role bindings and ordered build flags.

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
};
use obsr_backend::source::render_package_meta;
use obsr_db::{
    auth::{groups::PgGroups, users::PgUsers},
    source::meta::{FlagSpec, GroupSpec, PersonSpec},
};
use obsr_model::types::{
    Arch, FlagKind, FlagState, GroupTitle, LocalRole, Login, PackageName, ProjectName, RepoName,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use super::meta::required_if_match;
use crate::{
    app::AppState,
    auth::Principal,
    error::ApiError,
    source::{
        invalid,
        meta::{self, ConditionalEdit, render},
    },
    ui::{UiError, problem::Problem},
};

pub(crate) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_project_roles, put_project_roles))
        .routes(routes!(get_package_roles, put_package_roles))
        .routes(routes!(get_project_role_principals))
        .routes(routes!(get_package_role_principals))
        .routes(routes!(get_project_flags, put_project_flags))
        .routes(routes!(get_package_flags, put_package_flags))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
enum PrincipalKind {
    User,
    Group,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct PrincipalQuery {
    #[param(inline)]
    kind: PrincipalKind,
    /// Literal ASCII case-insensitive prefix; must be non-empty after trimming.
    #[param(min_length = 1)]
    q: String,
    #[param(minimum = 1, maximum = 20, default = 10)]
    limit: Option<u8>,
}

#[derive(Serialize, ToSchema)]
struct RolePrincipals {
    items: Vec<String>,
}

#[utoipa::path(
    get,
    path = "/ui-api/v1/projects/{project}/roles/principals",
    operation_id = "getProjectRolePrincipals",
    params(("project" = String, Path), PrincipalQuery),
    security(("sessionCookie" = [])),
    responses(
        (status = 200, body = RolePrincipals),
        (status = 400, body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, body = Problem<'_>, content_type = "application/problem+json"),
    ),
)]
async fn get_project_role_principals(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<Owner>, PathRejection>,
    query: Result<Query<PrincipalQuery>, QueryRejection>,
) -> Result<Json<RolePrincipals>, UiError> {
    role_principals(&state, &principal, path, query).await
}

#[utoipa::path(
    get,
    path = "/ui-api/v1/projects/{project}/packages/{package}/roles/principals",
    operation_id = "getPackageRolePrincipals",
    params(("project" = String, Path), ("package" = String, Path), PrincipalQuery),
    security(("sessionCookie" = [])),
    responses(
        (status = 200, body = RolePrincipals),
        (status = 400, body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, body = Problem<'_>, content_type = "application/problem+json"),
    ),
)]
async fn get_package_role_principals(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<Owner>, PathRejection>,
    query: Result<Query<PrincipalQuery>, QueryRejection>,
) -> Result<Json<RolePrincipals>, UiError> {
    role_principals(&state, &principal, path, query).await
}

async fn role_principals(
    state: &AppState,
    principal: &Principal,
    path: Result<Path<Owner>, PathRejection>,
    query: Result<Query<PrincipalQuery>, QueryRejection>,
) -> Result<Json<RolePrincipals>, UiError> {
    if matches!(principal, Principal::Anonymous) {
        return Err(ApiError::authentication_required().into());
    }
    let Path(owner) = path.map_err(|_| invalid("resource path"))?;
    let actor = state.authz.subject(principal).await?;
    if let Some(package) = &owner.package {
        let scope = state.authz.package(&actor, &owner.project, package).await?;
        let _ = meta::authorize_package_update(&scope)?;
    } else {
        let scope = state.authz.project(&actor, &owner.project).await?;
        let _ = meta::authorize_project_update(&scope)?;
    }

    let Query(query) = query.map_err(|_| invalid("role principal search query"))?;
    let prefix = query.q.trim();
    if prefix.is_empty() || prefix.contains('\0') {
        return Err(invalid("q").into());
    }
    let limit = query.limit.unwrap_or(10);
    if !(1..=20).contains(&limit) {
        return Err(invalid("limit").into());
    }

    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let items = match query.kind {
        PrincipalKind::User => PgUsers
            .search_logins(&mut conn, prefix, limit)
            .await
            .map_err(ApiError::internal)?
            .into_iter()
            .map(String::from)
            .collect(),
        PrincipalKind::Group => PgGroups
            .search_titles(&mut conn, prefix, limit)
            .await
            .map_err(ApiError::internal)?
            .into_iter()
            .map(String::from)
            .collect(),
    };
    Ok(Json(RolePrincipals { items }))
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
enum EditableRole {
    Maintainer,
    Bugowner,
    Reader,
    Downloader,
}

impl EditableRole {
    fn from_local(role: LocalRole) -> Option<Self> {
        match role {
            LocalRole::Maintainer => Some(Self::Maintainer),
            LocalRole::Bugowner => Some(Self::Bugowner),
            LocalRole::Reader => Some(Self::Reader),
            LocalRole::Downloader => Some(Self::Downloader),
            LocalRole::Reviewer => None,
        }
    }
}

impl From<EditableRole> for LocalRole {
    fn from(role: EditableRole) -> Self {
        match role {
            EditableRole::Maintainer => Self::Maintainer,
            EditableRole::Bugowner => Self::Bugowner,
            EditableRole::Reader => Self::Reader,
            EditableRole::Downloader => Self::Downloader,
        }
    }
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct UserBinding {
    #[schema(value_type = String)]
    login: Login,
    role: EditableRole,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct GroupBinding {
    #[schema(value_type = String)]
    title: GroupTitle,
    role: EditableRole,
}

/// Direct bindings only. Replacing these lists does not change group membership.
#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct RoleBindings {
    users: Vec<UserBinding>,
    groups: Vec<GroupBinding>,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
enum BuildFlag {
    Build,
    Publish,
    UseForBuild,
    Debuginfo,
    Check,
}

impl BuildFlag {
    fn from_kind(kind: FlagKind) -> Option<Self> {
        match kind {
            FlagKind::Build => Some(Self::Build),
            FlagKind::Publish => Some(Self::Publish),
            FlagKind::UseForBuild => Some(Self::UseForBuild),
            FlagKind::Debuginfo => Some(Self::Debuginfo),
            FlagKind::Check => Some(Self::Check),
            _ => None,
        }
    }
}

impl From<BuildFlag> for FlagKind {
    fn from(kind: BuildFlag) -> Self {
        match kind {
            BuildFlag::Build => Self::Build,
            BuildFlag::Publish => Self::Publish,
            BuildFlag::UseForBuild => Self::UseForBuild,
            BuildFlag::Debuginfo => Self::Debuginfo,
            BuildFlag::Check => Self::Check,
        }
    }
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
enum RuleState {
    Enable,
    Disable,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct BuildRule {
    kind: BuildFlag,
    state: RuleState,
    #[schema(value_type = Option<String>)]
    repository: Option<RepoName>,
    #[schema(value_type = Option<String>)]
    arch: Option<Arch>,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct BuildRules {
    /// Rules in evaluation order within each kind. Omit a rule to restore inheritance.
    flags: Vec<BuildRule>,
}

struct Fields<'a> {
    users: &'a mut Vec<PersonSpec>,
    groups: &'a mut Vec<GroupSpec>,
    flags: &'a mut Vec<FlagSpec>,
}

trait Section: Serialize + Sized {
    const EXPOSE_CONFLICT_ETAG: bool = false;

    fn extract(users: Vec<PersonSpec>, groups: Vec<GroupSpec>, flags: Vec<FlagSpec>) -> Self;
    fn replace(self, fields: Fields<'_>);

    fn conflict_response(error: ApiError) -> ApiError {
        if Self::EXPOSE_CONFLICT_ETAG {
            error.expose_current_validator()
        } else {
            error
        }
    }
}

impl Section for RoleBindings {
    fn extract(mut users: Vec<PersonSpec>, mut groups: Vec<GroupSpec>, _: Vec<FlagSpec>) -> Self {
        // Match canonical XML, including for PUT responses built before a DB reload.
        users
            .sort_unstable_by(|a, b| (a.role.as_str(), &a.login).cmp(&(b.role.as_str(), &b.login)));
        groups
            .sort_unstable_by(|a, b| (a.role.as_str(), &a.title).cmp(&(b.role.as_str(), &b.title)));
        Self {
            users: users
                .into_iter()
                .filter_map(|p| {
                    Some(UserBinding {
                        login: p.login,
                        role: EditableRole::from_local(p.role)?,
                    })
                })
                .collect(),
            groups: groups
                .into_iter()
                .filter_map(|g| {
                    Some(GroupBinding {
                        title: g.title,
                        role: EditableRole::from_local(g.role)?,
                    })
                })
                .collect(),
        }
    }

    fn replace(self, fields: Fields<'_>) {
        fields
            .users
            .retain(|p| EditableRole::from_local(p.role).is_none());
        fields
            .groups
            .retain(|g| EditableRole::from_local(g.role).is_none());
        fields
            .users
            .extend(self.users.into_iter().map(|p| PersonSpec {
                login: p.login,
                role: p.role.into(),
            }));
        fields
            .groups
            .extend(self.groups.into_iter().map(|g| GroupSpec {
                title: g.title,
                role: g.role.into(),
            }));
    }
}

impl BuildRules {
    pub(super) fn from_flags(mut flags: Vec<FlagSpec>) -> Self {
        // Editable FlagKind variants follow XML order. Within a kind, rule order is semantic.
        flags.sort_by_key(|flag| flag.kind);
        Self {
            flags: flags
                .into_iter()
                .filter_map(|f| {
                    Some(BuildRule {
                        kind: BuildFlag::from_kind(f.kind)?,
                        state: match f.state {
                            FlagState::Enable => RuleState::Enable,
                            FlagState::Disable => RuleState::Disable,
                        },
                        repository: f.repository,
                        arch: f.arch,
                    })
                })
                .collect(),
        }
    }

    pub(super) fn replace_flags(self, flags: &mut Vec<FlagSpec>) {
        flags.retain(|f| BuildFlag::from_kind(f.kind).is_none());
        flags.extend(self.flags.into_iter().map(|f| FlagSpec {
            kind: f.kind.into(),
            state: match f.state {
                RuleState::Enable => FlagState::Enable,
                RuleState::Disable => FlagState::Disable,
            },
            repository: f.repository,
            arch: f.arch,
        }));
    }
}

impl Section for BuildRules {
    const EXPOSE_CONFLICT_ETAG: bool = true;

    fn extract(_: Vec<PersonSpec>, _: Vec<GroupSpec>, flags: Vec<FlagSpec>) -> Self {
        Self::from_flags(flags)
    }

    fn replace(self, fields: Fields<'_>) {
        self.replace_flags(fields.flags);
    }
}

pub(super) fn flags_schema_v2(headers: &HeaderMap) -> bool {
    let versions = headers.get_all("x-obsr-flags-schema");
    let mut versions = versions.iter();
    versions.next().is_some_and(|value| value == "2") && versions.next().is_none()
}

#[derive(Deserialize)]
struct Owner {
    project: ProjectName,
    package: Option<PackageName>,
}

impl Owner {
    async fn section<T: Section>(
        &self,
        state: &AppState,
        principal: &Principal,
        update: Option<(ConditionalEdit<'_>, bool, T)>,
    ) -> Result<Response, UiError> {
        let project = &self.project;
        let (xml, section) = if let Some(package) = &self.package {
            let (spec, xml) = if let Some((edit, schema_v2, replacement)) = update {
                meta::edit_package_spec(
                    state,
                    principal,
                    project,
                    package,
                    edit,
                    schema_v2,
                    |spec| {
                        let c = &mut spec.children;
                        replacement.replace(Fields {
                            users: &mut c.people,
                            groups: &mut c.groups,
                            flags: &mut c.flags,
                        });
                    },
                )
                .await
                .map_err(T::conflict_response)?
            } else {
                let subject = state.authz.subject(principal).await?;
                state.authz.package(&subject, project, package).await?;
                let spec = state.sources.package_meta(project, package).await?;
                let xml = render_package_meta(project, package, &spec)?;
                (spec, xml)
            };
            let c = spec.children;
            (xml, T::extract(c.people, c.groups, c.flags))
        } else {
            let (spec, xml) = if let Some((edit, schema_v2, replacement)) = update {
                meta::edit_project_spec(state, principal, project, edit, schema_v2, |spec| {
                    let c = &mut spec.children;
                    replacement.replace(Fields {
                        users: &mut c.people,
                        groups: &mut c.groups,
                        flags: &mut c.flags,
                    });
                })
                .await
                .map_err(T::conflict_response)?
            } else {
                let subject = state.authz.subject(principal).await?;
                state.authz.project(&subject, project).await?;
                let spec = state.sources.project_meta(project).await?;
                let xml = render::project(project, &spec)?;
                (spec, xml)
            };
            let c = spec.children;
            (xml, T::extract(c.people, c.groups, c.flags))
        };
        Ok(([(header::ETAG, meta::etag(&xml))], Json(section)).into_response())
    }
}

// Each projection has the same conditional request and response contract.
macro_rules! section_routes {
    (@schema_v2 $headers:ident) => { true };
    (@schema_v2 $headers:ident, $schema_header:literal) => { flags_schema_v2(&$headers) };
    ($path:literal, $section:ident, $read:ident, $read_id:literal, $write:ident, $write_id:literal,
        $($param:literal),+ $(; $schema_header:literal, $conflict:literal, $validator:literal)?) => {
        #[utoipa::path(get, path = $path, operation_id = $read_id,
            params($(($param = String, Path)),+), security((), ("sessionCookie" = [])),
            responses((status = 200, body = $section, headers(("ETag" = String)))))]
        async fn $read(State(state): State<AppState>, Extension(principal): Extension<Principal>, Path(owner): Path<Owner>) -> Result<Response, UiError> {
            owner.section::<$section>(&state, &principal, None).await
        }

        #[utoipa::path(put, path = $path, operation_id = $write_id,
            params($(($param = String, Path),)+ ("If-Match" = String, Header), ("X-CSRF-Token" = String, Header)
                $(, ($schema_header = Option<String>, Header, description = "Send 2 to intentionally remove all check rules"))?),
            security(("sessionCookie" = [])), request_body = $section,
            responses((status = 200, body = $section, headers(("ETag" = String))),
                $((status = 409, description = $conflict, body = Problem<'_>, content_type = "application/problem+json"),)?
                (status = 412, description = "Stale or weak ETag", body = Problem<'_>, content_type = "application/problem+json" $(, headers(($validator = String)))?),
                (status = 428, description = "Missing If-Match", body = Problem<'_>, content_type = "application/problem+json")))]
        async fn $write(State(state): State<AppState>, Extension(principal): Extension<Principal>, Path(owner): Path<Owner>, headers: HeaderMap, Json(body): Json<$section>) -> Result<Response, UiError> {
            let edit = ConditionalEdit { expected: required_if_match(&headers)?, comment: None };
            let schema_v2 = section_routes!(@schema_v2 headers $(, $schema_header)?);
            owner.section(&state, &principal, Some((edit, schema_v2, body))).await
        }
    };
}

section_routes!(
    "/ui-api/v1/projects/{project}/roles",
    RoleBindings,
    get_project_roles,
    "getProjectRoles",
    put_project_roles,
    "putProjectRoles",
    "project"
);
section_routes!(
    "/ui-api/v1/projects/{project}/flags",
    BuildRules,
    get_project_flags,
    "getProjectFlags",
    put_project_flags,
    "putProjectFlags",
    "project";
    "X-OBSR-Flags-Schema", "Flags schema is outdated or changes to check rules are disabled", "ETag"
);
section_routes!(
    "/ui-api/v1/projects/{project}/packages/{package}/roles",
    RoleBindings,
    get_package_roles,
    "getPackageRoles",
    put_package_roles,
    "putPackageRoles",
    "project",
    "package"
);
section_routes!(
    "/ui-api/v1/projects/{project}/packages/{package}/flags",
    BuildRules,
    get_package_flags,
    "getPackageFlags",
    put_package_flags,
    "putPackageFlags",
    "project",
    "package";
    "X-OBSR-Flags-Schema", "Flags schema is outdated or changes to check rules are disabled", "ETag"
);
