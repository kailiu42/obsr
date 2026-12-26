//! Conditional resource policy replacement and administration of capability labels.

use std::collections::{BTreeMap, BTreeSet};

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use obsr_db::{
    advisory,
    auth::users::{PgUsers, UserRepository},
    build::{
        BuildError,
        policies::{self, StoredPolicy},
        workers::{PgWorkers, WorkerRepository},
    },
    source::{
        packages::{PackageError, PackageRepository, PgPackages},
        projects::{PgProjects, ProjectError, ProjectRepository},
    },
};
use obsr_model::types::{
    EffectivePolicy, IsolationPolicy, PackageName, ProjectName, ResourcePolicy,
};
use serde::Serialize;
use sqlx::{PgConnection, PgTransaction};
use time::format_description::well_known::Rfc3339;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    authz::{
        Denial, LockMode, Subject,
        resource_policy::{Editor, ISOLATION_VALUES, Scope},
    },
    error::ApiError,
    mcp::{
        PureRead,
        conditional::{self, Condition},
    },
    source::meta,
    ui::{UiError, problem::Problem},
};

use super::meta::required_if_match;

const PROJECT_POLICY: &str = "/ui-api/v1/projects/{project}/resource-policy";
const PACKAGE_POLICY: &str = "/ui-api/v1/projects/{project}/packages/{package}/resource-policy";
const OPTIONS: &str = "/ui-api/v1/resource-options";
const CAPABILITY: &str = "/ui-api/v1/resource-capabilities/{name}";

pub(in crate::ui) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(
            get_project_resource_policy,
            put_project_resource_policy
        ))
        .routes(routes!(
            get_package_resource_policy,
            put_package_resource_policy
        ))
        .routes(routes!(get_resource_options))
        .routes(routes!(put_resource_capability, delete_resource_capability))
}

#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
enum ResourceIsolation {
    Any,
    Vm,
    Kvm,
}

impl From<IsolationPolicy> for ResourceIsolation {
    fn from(value: IsolationPolicy) -> Self {
        match value {
            IsolationPolicy::Any => Self::Any,
            IsolationPolicy::Vm => Self::Vm,
            IsolationPolicy::Kvm => Self::Kvm,
        }
    }
}

#[derive(ToSchema)]
#[expect(dead_code, reason = "schema for obsr_model::types::ResourcePolicy")]
struct ResourcePolicyFields {
    isolation_policy: Option<ResourceIsolation>,
    worker_pool: Option<String>,
    #[schema(required = false)]
    capabilities: Vec<String>,
    #[schema(minimum = 1, maximum = 2147483647)]
    max_jobs: Option<u32>,
    #[schema(minimum = 1)]
    cap_cpu: Option<u64>,
    #[schema(minimum = 1)]
    cap_memory: Option<u64>,
    #[schema(minimum = 1)]
    cap_disk: Option<u64>,
}

#[derive(ToSchema)]
#[expect(dead_code, reason = "schema for obsr_model::types::EffectivePolicy")]
struct EffectiveResourcePolicy {
    isolation_policy: ResourceIsolation,
    #[schema(required)]
    worker_pool: Option<String>,
    capabilities: Vec<String>,
    #[schema(required)]
    max_jobs: Option<u32>,
    #[schema(required)]
    cap_cpu: Option<u64>,
    #[schema(required)]
    cap_memory: Option<u64>,
    #[schema(required)]
    cap_disk: Option<u64>,
}

#[derive(Serialize, ToSchema)]
struct ResourcePolicyDocument {
    /// The stored override at this scope, or null if it has never been set.
    #[schema(value_type = Option<ResourcePolicyFields>, required)]
    policy: Option<ResourcePolicy>,
    /// The project's stored override on a package route; null on a project route.
    #[schema(value_type = Option<ResourcePolicyFields>, required)]
    project_policy: Option<ResourcePolicy>,
    #[schema(value_type = EffectiveResourcePolicy)]
    effective: EffectivePolicy,
    #[schema(required)]
    updated_by: Option<String>,
    #[schema(format = DateTime, required)]
    updated_at: Option<String>,
    permissions: ResourcePolicyPermissions,
}

#[derive(Serialize, ToSchema)]
struct ResourcePolicyPermissions {
    edit: bool,
    admin_fields: bool,
    /// Isolation overrides the caller may set; null restores inheritance.
    allowed_isolation: Vec<Option<ResourceIsolation>>,
}

#[derive(Serialize, ToSchema)]
struct ResourceOptions {
    capabilities: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    worker_pools: Option<BTreeSet<String>>,
}

/// Read resource restrictions and edit permissions for a visible project.
#[utoipa::path(
    get, path = PROJECT_POLICY, operation_id = "getProjectResourcePolicy",
    security((), ("sessionCookie" = [])),
    params(("project" = String, Path)),
    responses(
        (status = 200, body = ResourcePolicyDocument, headers(("ETag" = String))),
        (status = 404, description = "Project is absent or not visible", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn get_project_resource_policy(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
) -> Result<Response, UiError> {
    Ok(get_policy(&state, &principal, &project, None).await?)
}

/// Replace project resource restrictions. Omit all overrides to clear the policy.
#[utoipa::path(
    put, path = PROJECT_POLICY, operation_id = "putProjectResourcePolicy",
    security(("sessionCookie" = [])),
    params(
        ("project" = String, Path),
        ("If-Match" = String, Header, description = "The strong ETag from the last read"),
        ("X-CSRF-Token" = String, Header)
    ),
    request_body = ResourcePolicyFields,
    responses(
        (status = 200, body = ResourcePolicyDocument, headers(("ETag" = String))),
        (status = 400, description = "Invalid policy value", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Edit, lock or field permission denied", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Project is absent or not visible", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 412, description = "Stale ETag", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 428, description = "Missing If-Match", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn put_project_resource_policy(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    headers: HeaderMap,
    Json(new): Json<ResourcePolicy>,
) -> Result<Response, UiError> {
    Ok(put_policy(&state, &principal, &project, None, &headers, &new).await?)
}

/// Read a package's resource restrictions and the project policy it inherits.
#[utoipa::path(
    get, path = PACKAGE_POLICY, operation_id = "getPackageResourcePolicy",
    security((), ("sessionCookie" = [])),
    params(("project" = String, Path), ("package" = String, Path)),
    responses(
        (status = 200, body = ResourcePolicyDocument, headers(("ETag" = String))),
        (status = 404, description = "Package is absent or not visible", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn get_package_resource_policy(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package)): Path<(ProjectName, PackageName)>,
) -> Result<Response, UiError> {
    Ok(get_policy(&state, &principal, &project, Some(&package)).await?)
}

/// Replace package resource restrictions. Omit all overrides to clear the policy.
///
/// Deleting and recreating a package under the same name discards its override.
/// Set restrictions that must survive recreation at project scope.
#[utoipa::path(
    put, path = PACKAGE_POLICY, operation_id = "putPackageResourcePolicy",
    security(("sessionCookie" = [])),
    params(
        ("project" = String, Path), ("package" = String, Path),
        ("If-Match" = String, Header, description = "The strong ETag from the last read"),
        ("X-CSRF-Token" = String, Header)
    ),
    request_body = ResourcePolicyFields,
    responses(
        (status = 200, body = ResourcePolicyDocument, headers(("ETag" = String))),
        (status = 400, description = "Invalid policy value", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Edit, lock or field permission denied", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Package is absent or not visible", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 412, description = "Stale ETag", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 428, description = "Missing If-Match", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn put_package_resource_policy(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package)): Path<(ProjectName, PackageName)>,
    headers: HeaderMap,
    Json(new): Json<ResourcePolicy>,
) -> Result<Response, UiError> {
    Ok(put_policy(&state, &principal, &project, Some(&package), &headers, &new).await?)
}

#[derive(Clone, Copy)]
struct Target {
    project: i64,
    package: Option<i64>,
}

impl Target {
    async fn resolve(
        state: &AppState,
        subject: &Subject,
        project: &ProjectName,
        package: Option<&PackageName>,
    ) -> Result<Self, ApiError> {
        if let Some(package) = package {
            let scope = state.authz.package(subject, project, package).await?;
            let _authorized = scope.modify(LockMode::Enforce)?;
            Ok(Self {
                project: scope.project().id(),
                package: Some(scope.id()),
            })
        } else {
            let scope = state.authz.project(subject, project).await?;
            let _authorized = scope.modify(LockMode::Enforce)?;
            Ok(Self {
                project: scope.id(),
                package: None,
            })
        }
    }

    async fn read_locked(self, tx: &mut PgTransaction<'_>) -> Result<Snapshot, ApiError> {
        let (project, package) = policies::read_locked(tx, self.project, self.package)
            .await
            .map_err(ApiError::internal)?;
        Ok(Snapshot {
            target: self,
            project,
            package,
        })
    }
}

struct Snapshot {
    target: Target,
    project: Option<StoredPolicy>,
    package: Option<StoredPolicy>,
}

impl Snapshot {
    fn local(&self) -> Option<&StoredPolicy> {
        if self.target.package.is_some() {
            self.package.as_ref()
        } else {
            self.project.as_ref()
        }
    }

    fn scope(&self) -> Scope {
        if self.target.package.is_some() {
            Scope::Package {
                project: stored_policy(self.project.as_ref()).and_then(|p| p.isolation_policy),
            }
        } else {
            Scope::Project
        }
    }

    fn version(&self) -> Result<String, ApiError> {
        fn version(row: Option<&StoredPolicy>) -> Option<(&ResourcePolicy, i64, i128)> {
            row.map(|r| (&r.policy, r.updated_by, r.updated_at.unix_timestamp_nanos()))
        }
        // Include stable scope IDs so an old token cannot name a recreated target,
        // even when neither of its policy rows has ever been set.
        serde_json::to_string(&(
            "resource-policy",
            self.target.project,
            self.target.package,
            version(self.project.as_ref()),
            version(self.package.as_ref()),
        ))
        .map_err(ApiError::internal)
    }

    async fn document(
        self,
        conn: &mut PgConnection,
        editor: Option<Editor>,
    ) -> Result<ResourcePolicyDocument, ApiError> {
        let local = self.local();
        let (updated_by, updated_at) = if let Some(row) = local {
            let user = PgUsers
                .get_by_id(conn, row.updated_by)
                .await
                .map_err(ApiError::internal)?
                .ok_or_else(|| ApiError::internal("resource policy references a missing user"))?;
            (
                Some(user.login.into()),
                Some(
                    row.updated_at
                        .format(&Rfc3339)
                        .map_err(ApiError::internal)?,
                ),
            )
        } else {
            (None, None)
        };
        let scope = self.scope();
        let current = local.and_then(|r| r.policy.isolation_policy);
        let permissions = ResourcePolicyPermissions {
            edit: editor.is_some(),
            admin_fields: matches!(editor, Some(Editor::Admin)),
            allowed_isolation: editor.map_or_else(Vec::new, |editor| {
                ISOLATION_VALUES
                    .into_iter()
                    .filter(|&candidate| scope.may_set_isolation(editor, current, candidate))
                    .map(|candidate| candidate.map(Into::into))
                    .collect()
            }),
        };
        let project = self.project.map(|row| row.policy);
        let package = self.package.map(|row| row.policy);
        let effective = EffectivePolicy::merge(project.as_ref(), package.as_ref());
        let (policy, project_policy) = if self.target.package.is_some() {
            (package, project)
        } else {
            (project, None)
        };
        Ok(ResourcePolicyDocument {
            policy,
            project_policy,
            effective,
            updated_by,
            updated_at,
            permissions,
        })
    }

    async fn respond(
        self,
        mut tx: PgTransaction<'_>,
        version: &str,
        editor: Option<Editor>,
    ) -> Result<Response, ApiError> {
        let document = self.document(&mut tx, editor).await?;
        tx.commit().await.map_err(ApiError::internal)?;
        Ok(([(header::ETAG, meta::etag(version))], Json(document)).into_response())
    }
}

fn stored_policy(row: Option<&StoredPolicy>) -> Option<&ResourcePolicy> {
    row.map(|r| &r.policy)
}

fn editor(subject: &Subject) -> Editor {
    if subject.is_admin() {
        Editor::Admin
    } else {
        Editor::Maintainer
    }
}

async fn get_policy(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    package: Option<&PackageName>,
) -> Result<Response, ApiError> {
    // Visibility, edit permissions and policy must come from the same snapshot.
    let mut tx = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .map_err(ApiError::internal)?;
    let subject = match principal {
        Principal::Anonymous => Subject::public(),
        Principal::User { user_id, .. } => Subject::for_owner(&mut tx, *user_id).await?,
    };
    let scope = subject.project_snapshot(&mut tx, project).await?;
    let project_id = scope.id();
    let (package_id, decision) = if let Some(package) = package {
        let row = PgPackages
            .get_by_name(&mut tx, project_id, package)
            .await
            .map_err(ApiError::internal)?
            .ok_or_else(|| Denial::UnknownPackage {
                project: project.clone(),
                package: package.clone(),
            })?;
        let scope = scope.package_in(&mut tx, row).await?;
        (Some(scope.id()), scope.modify(LockMode::Enforce).map(drop))
    } else {
        (None, scope.modify(LockMode::Enforce).map(drop))
    };
    let (project, package) = policies::read(&mut tx, project_id, package_id)
        .await
        .map_err(ApiError::internal)?;
    let snapshot = Snapshot {
        target: Target {
            project: project_id,
            package: package_id,
        },
        project,
        package,
    };
    let version = snapshot.version()?;
    let editor = decision.ok().map(|()| editor(&subject));
    snapshot.respond(tx, &version, editor).await
}

async fn put_policy(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    package: Option<&PackageName>,
    headers: &HeaderMap,
    new: &ResourcePolicy,
) -> Result<Response, ApiError> {
    let subject = state.authz.subject_uncached(principal).await?;
    let target = Target::resolve(state, &subject, project, package).await?;
    let expected = required_if_match(headers)?;
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    let locked_project =
        PgProjects
            .lock(&mut tx, target.project)
            .await
            .map_err(|error| match error {
                ProjectError::NotFound => Denial::UnknownProject(project.clone()).into(),
                error => ApiError::internal(error),
            })?;
    // Load the account again as well as the project/package facts after waiting
    // on the project row. No permission established by preflight is reused.
    let subject = if let Some(id) = subject.user_id() {
        Subject::for_owner(&mut tx, id).await?
    } else {
        subject
    };
    let (scope, _) = subject.project_in(&mut tx, locked_project).await?;
    let decision = if let Some((package, id)) = package.zip(target.package) {
        let locked = PgPackages
            .lock(&mut tx, id)
            .await
            .map_err(|error| match error {
                PackageError::NotFound => Denial::UnknownPackage {
                    project: project.clone(),
                    package: package.clone(),
                }
                .into(),
                error => ApiError::internal(error),
            })?;
        scope
            .package_in(&mut tx, locked)
            .await?
            .modify(LockMode::Enforce)
            .map(drop)
    } else {
        scope.modify(LockMode::Enforce).map(drop)
    };
    decision?;
    let editor = editor(&subject);
    let mut snapshot = target.read_locked(&mut tx).await?;
    let mut version = snapshot.version()?;
    meta::check_match(expected, &version)?;
    let empty = ResourcePolicy::default();
    let old = stored_policy(snapshot.local()).unwrap_or(&empty);
    let denied = snapshot.scope().denied_fields(editor, old, new);
    if !denied.is_empty() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "resource_policy_forbidden",
            format!("Not allowed to change: {}", denied.join(", ")),
        ));
    }
    if old != new {
        validate_policy(&mut tx, old, new).await?;
        let user_id = subject
            .user_id()
            .ok_or_else(ApiError::authentication_required)?;
        policies::write(&mut tx, target.project, target.package, new, user_id)
            .await
            .map_err(|error| match error {
                BuildError::InvalidInput => invalid_policy("Select only registered capabilities"),
                error => ApiError::internal(error),
            })?;
        snapshot = target.read_locked(&mut tx).await?;
        version = snapshot.version()?;
    }
    snapshot.respond(tx, &version, Some(editor)).await
}

async fn validate_policy(
    conn: &mut PgConnection,
    old: &ResourcePolicy,
    policy: &ResourcePolicy,
) -> Result<(), ApiError> {
    if policy
        .max_jobs
        .is_some_and(|n| i32::try_from(n).is_err() || n == 0)
    {
        return Err(invalid_policy("max_jobs must be between 1 and 2147483647"));
    }
    for (name, value) in [
        ("cap_cpu", policy.cap_cpu),
        ("cap_memory", policy.cap_memory),
        ("cap_disk", policy.cap_disk),
    ] {
        if value.is_some_and(|n| i64::try_from(n).is_err() || n == 0) {
            return Err(invalid_policy(format!(
                "{name} must be between 1 and 9223372036854775807"
            )));
        }
    }
    if policy.capabilities.iter().any(|label| !valid_label(label)) {
        return Err(invalid_policy(
            "Capability labels must be nonempty and cannot contain NUL",
        ));
    }
    if let Some(pool) = policy.worker_pool.as_deref()
        && policy.worker_pool != old.worker_pool
        && (!valid_label(pool)
            || !PgWorkers
                .list(conn)
                .await
                .map_err(ApiError::internal)?
                .iter()
                .any(|worker| worker.hello.pool == pool))
    {
        return Err(invalid_policy("Select an existing worker_pool"));
    }
    // The write itself checks the capabilities against the registry under key-share locks.
    Ok(())
}

fn valid_label(label: &str) -> bool {
    !label.trim().is_empty() && !label.contains('\0')
}

fn invalid_policy(message: impl Into<std::borrow::Cow<'static, str>>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_resource_policy", message)
}

/// List capability labels and, for administrators only, the registered worker pools.
#[utoipa::path(
    get, path = OPTIONS, operation_id = "getResourceOptions",
    security(("sessionCookie" = [])),
    responses(
        (status = 200, body = ResourceOptions),
        (status = 401, description = "Authentication required", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn get_resource_options(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    pure: Option<Extension<PureRead>>,
) -> Result<Response, UiError> {
    let subject = state.authz.subject_uncached(&principal).await?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let capabilities = policies::list_capabilities(&mut conn)
        .await
        .map_err(ApiError::internal)?;
    let worker_pools = if subject.is_admin() {
        Some(
            PgWorkers
                .list(&mut conn)
                .await
                .map_err(ApiError::internal)?
                .into_iter()
                .map(|worker| worker.hello.pool)
                .collect(),
        )
    } else {
        None
    };
    let options = ResourceOptions {
        capabilities,
        worker_pools,
    };
    if pure.is_some() {
        #[derive(Serialize)]
        struct VersionedOptions<'a> {
            #[serde(flatten)]
            options: &'a ResourceOptions,
            capability_versions: BTreeMap<&'a str, String>,
        }
        let capability_versions = options
            .capabilities
            .iter()
            .map(|name| Ok((name.as_str(), conditional::etag(name)?)))
            .collect::<Result<_, ApiError>>()?;
        Ok(Json(VersionedOptions {
            options: &options,
            capability_versions,
        })
        .into_response())
    } else {
        Ok(Json(options).into_response())
    }
}

/// Register a capability label. Re-registering an existing label has no effect.
#[utoipa::path(
    put, path = CAPABILITY, operation_id = "putResourceCapability",
    security(("sessionCookie" = [])),
    params(("name" = String, Path), ("X-CSRF-Token" = String, Header)),
    responses(
        (status = 204, description = "Capability is registered"),
        (status = 400, description = "Invalid capability label", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Administrator required", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn put_resource_capability(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(name): Path<String>,
    condition: Condition,
) -> Result<StatusCode, UiError> {
    let mut tx = capability_transaction(&state, &principal, &name, &condition).await?;
    policies::register_capability(&mut tx, &name)
        .await
        .map_err(|error| match error {
            BuildError::InvalidInput => invalid_policy("Invalid capability label"),
            // PostgreSQL rejects labels too large for the registry's primary-key index.
            BuildError::Database(sqlx::Error::Database(ref error))
                if error.code().as_deref() == Some("54000") =>
            {
                invalid_policy("Capability label is too long")
            }
            error => ApiError::internal(error),
        })?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Unregister a capability label unless it is referenced by a stored policy.
#[utoipa::path(
    delete, path = CAPABILITY, operation_id = "deleteResourceCapability",
    security(("sessionCookie" = [])),
    params(("name" = String, Path), ("X-CSRF-Token" = String, Header)),
    responses(
        (status = 204, description = "Capability is not registered"),
        (status = 400, description = "Invalid capability label", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Administrator required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 409, description = "A resource policy still references the capability", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn delete_resource_capability(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(name): Path<String>,
    condition: Condition,
) -> Result<StatusCode, UiError> {
    let mut tx = capability_transaction(&state, &principal, &name, &condition).await?;
    policies::unregister_capability(&mut tx, &name)
        .await
        .map_err(|error| match error {
            BuildError::Conflict => ApiError::new(
                StatusCode::CONFLICT,
                "capability_in_use",
                "A resource policy still references this capability",
            ),
            error => ApiError::internal(error),
        })?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn capability_transaction(
    state: &AppState,
    principal: &Principal,
    name: &str,
    condition: &Condition,
) -> Result<PgTransaction<'static>, ApiError> {
    state
        .authz
        .subject_uncached(principal)
        .await?
        .require_admin()?;
    if !valid_label(name) {
        return Err(invalid_policy(
            "Capability labels must be nonempty and cannot contain NUL",
        ));
    }
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    advisory::xact_lock(&mut tx, "resource-capability", name)
        .await
        .map_err(ApiError::internal)?;
    if condition.expected().is_some() {
        let registered = policies::list_capabilities(&mut tx)
            .await
            .map_err(ApiError::internal)?
            .iter()
            .any(|label| label == name);
        condition.check_value(registered.then_some(name))?;
    }
    Ok(tx)
}
