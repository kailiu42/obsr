use axum::{
    Extension, Router,
    body::Bytes,
    extract::{
        FromRequest, Path, Query, Request, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use obsr_backend::source::{
    DeleteMode, DeleteOptions, MetaRenderer, SourceErrorKind, SourceServiceError,
    render_package_meta,
};
use obsr_db::source::{
    Visibility, packages::PackageMetaSpec, prjconf::NewProjectConfig, projects::ProjectMetaSpec,
};
use obsr_model::{
    types::{PackageName, ProjectName, Rev},
    xml::{
        Directory,
        directory::{DirectoryEntry, DirectoryItem},
    },
};
use serde::Deserialize;

use super::{
    files::{self, PackageWriteCommand, PackageWriteInput},
    keys::KeyCommand,
};
use crate::{
    app::AppState,
    auth::Principal,
    authz::{Authorized, Denial, LockMode, ModifyPackage, ModifyProject, Subject},
    error::ApiError,
    source::{
        self, api_ok, backend_ok, invalid,
        meta::{self, LockAction},
        scm, services, unsupported, xml,
    },
    ui::events::results_changed,
};

pub(crate) mod collaboration;
pub(crate) use collaboration::pure_diff;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/source", get(list_projects))
        .route(
            "/source/{project}",
            get(list_packages)
                .delete(delete_project)
                .post(project_command),
        )
        .route("/source/{project}/_config", get(get_config).put(put_config))
        .route(
            "/source/{project}/{package}",
            post(package_command).delete(delete_package),
        )
}

#[derive(Deserialize)]
struct ProjectListQuery {
    deleted: Option<String>,
}

#[derive(Deserialize)]
struct PackageListQuery {
    deleted: Option<String>,
    expand: Option<String>,
    view: Option<String>,
}

async fn list_projects(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    query: Result<Query<ProjectListQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let query = query_params(query)?;
    let deleted = flag(query.deleted.as_deref(), "deleted")?;
    let visibility = if deleted.is_some() {
        Visibility::IncludeDeleted
    } else {
        Visibility::Live
    };
    let projects = source::projects(&state, &subject, visibility).await?;
    let names = projects
        .into_iter()
        .map(|row| (row.name, row.deleted_at.is_some()));
    let items = visible_names(names, deleted == Some(true))
        .map(|name| entry(name.into(), None))
        .collect();
    directory(items, false)
}

async fn list_packages(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<ProjectName>, PathRejection>,
    query: Result<Query<PackageListQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let project = project_name(path)?;
    let query = query_params(query)?;
    let deleted = flag(query.deleted.as_deref(), "deleted")?;
    let expand = flag(query.expand.as_deref(), "expand")? == Some(true);
    if let Some(view) = query.view.as_deref() {
        state.authz.project(&subject, &project).await?;
        return Err(match view {
            "verboseproductlist" | "productlist" | "issues" | "info" | "versions" => {
                unsupported(view)
            }
            _ => ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_parameter",
                format!("'{view}' is not a valid 'view' parameter value."),
            ),
        });
    }
    let archived = deleted == Some(true);
    let visibility = if archived {
        Visibility::IncludeDeleted
    } else {
        Visibility::Live
    };
    let packages = source::packages(&state, &subject, &project, visibility, expand).await?;
    let names = packages
        .into_iter()
        .map(|row| (row.name, row.deleted_at.is_some()));
    let items = visible_names(names, archived)
        .map(|name| {
            entry(
                name.into(),
                (expand && deleted.is_none()).then(|| project.clone()),
            )
        })
        .collect();
    directory(items, deleted.is_none())
}

fn visible_names<N: Eq>(
    rows: impl Iterator<Item = (N, bool)>,
    archived: bool,
) -> impl Iterator<Item = N> {
    let mut rows = rows.peekable();
    std::iter::from_fn(move || {
        while let Some((name, deleted)) = rows.next() {
            if !archived {
                if !deleted {
                    return Some(name);
                }
                continue;
            }
            // Listings are ordered by name. A live incarnation takes precedence
            // over every archived incarnation of the same name.
            let mut all_deleted = deleted;
            while let Some((_, deleted)) = rows.next_if(|(next, _)| *next == name) {
                all_deleted &= deleted;
            }
            if all_deleted {
                return Some(name);
            }
        }
        None
    })
}

pub(crate) fn entry(name: String, originproject: Option<ProjectName>) -> DirectoryItem {
    DirectoryItem::Entry(DirectoryEntry {
        name: Some(name),
        originproject,
        ..DirectoryEntry::default()
    })
}

pub(crate) fn directory(items: Vec<DirectoryItem>, counted: bool) -> Result<Response, ApiError> {
    let count = counted
        .then(|| u32::try_from(items.len()))
        .transpose()
        .map_err(ApiError::internal)?;
    xml(&Directory {
        items,
        count,
        ..Directory::default()
    })
}

#[derive(Deserialize)]
struct ConfigRead {
    rev: Option<String>,
}

#[derive(Deserialize)]
struct ConfigWrite {
    comment: Option<String>,
}

async fn get_config(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<ProjectName>, PathRejection>,
    query: Result<Query<ConfigRead>, QueryRejection>,
    pure: Option<Extension<crate::mcp::PureRead>>,
) -> Result<Response, ApiError> {
    let project = project_name(path)?;
    let query = query_params(query)?;
    let content = read_config(&state, &subject, &project, query.rev.as_deref()).await?;
    let tag = pure
        .map(|_| HeaderValue::from_str(&meta::etag(&content)))
        .transpose()
        .map_err(ApiError::internal)?;
    let mut response = ([(header::CONTENT_TYPE, "text/plain")], content).into_response();
    if let Some(tag) = tag {
        response.headers_mut().insert(header::ETAG, tag);
    }
    Ok(response)
}

pub(crate) async fn read_config(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    rev: Option<&str>,
) -> Result<String, ApiError> {
    state
        .authz
        .project(subject, project)
        .await
        .map_err(config_visibility)?;
    let revision = match rev {
        None | Some("latest" | "build") => None,
        Some(value) if value.bytes().all(|byte| byte.is_ascii_digit()) => Some(Rev::new(
            value
                .parse()
                .map_err(|_| invalid("Invalid config revision"))?,
        )),
        Some(_) => return Err(invalid("Invalid config revision")),
    };
    config_content(state, project, revision).await
}

async fn config_content(
    state: &AppState,
    project: &ProjectName,
    revision: Option<Rev>,
) -> Result<String, ApiError> {
    Ok(state
        .sources
        .project_config(project, revision)
        .await
        .map_err(config_error)?
        .map(|revision| revision.content)
        .unwrap_or_default())
}

async fn put_config(
    State(state): State<AppState>,
    Extension(actor): Extension<Principal>,
    path: Result<Path<ProjectName>, PathRejection>,
    query: Result<Query<ConfigWrite>, QueryRejection>,
    request: Request,
) -> Result<Response, ApiError> {
    let project = project_name(path)?;
    let query = query_params(query)?;
    let body = read_body(&state, request).await?;
    write_config(
        &state,
        &actor,
        &project,
        &body,
        query.comment.as_deref(),
        None,
    )
    .await?;
    // source_project_config_controller.rb:38 forwards the config write receipt.
    Ok(backend_ok())
}

pub(crate) async fn write_config(
    state: &AppState,
    actor: &Principal,
    project: &ProjectName,
    body: &[u8],
    comment: Option<&str>,
    if_match: Option<&HeaderValue>,
) -> Result<(), ApiError> {
    let Principal::User { login, .. } = actor else {
        return Err(Denial::Forbidden.into());
    };
    // XML writers take the same lock: they cannot race a conditional UI edit
    // between its comparison and the source service's commit.
    let tx = meta::write_lock(state, project).await?;
    let subject = state.authz.subject_uncached(actor).await?;
    let scope = state
        .authz
        .project(&subject, project)
        .await
        .map_err(config_visibility)?;
    let authorized = scope.modify(LockMode::Enforce).map_err(|denial| {
        meta::operation_denial(
            denial,
            "update_project_not_authorized",
            "No permission to update this project's configuration",
        )
    })?;
    let project = &authorized.target().name;
    if let Some(expected) = if_match {
        meta::check_match(expected, &config_content(state, project, None).await?)?;
    }
    let content = str::from_utf8(body)
        .ok()
        .filter(|content| !content.contains('\0'))
        .ok_or_else(|| invalid("Invalid project configuration text"))?;
    state
        .sources
        .put_project_config(
            project,
            NewProjectConfig {
                content,
                user_login: login,
                comment,
                request_id: None,
            },
        )
        .await
        .map_err(config_error)?;
    tx.commit().await.map_err(ApiError::internal)?;
    results_changed(state, project.as_str()).await;
    Ok(())
}

fn config_visibility(denial: Denial) -> ApiError {
    if matches!(denial, Denial::UnknownProject(_)) {
        ApiError::missing()
    } else {
        denial.into()
    }
}

fn config_error(error: SourceServiceError) -> ApiError {
    if error.kind == SourceErrorKind::NotFound {
        ApiError::missing()
    } else {
        error.into()
    }
}

async fn delete_project(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<ProjectName>, PathRejection>,
) -> Result<Response, ApiError> {
    let project = project_name(path)?;
    let authorized = authorize_delete_project(&state, &subject, &project).await?;
    state
        .sources
        .delete_project(&authorized.target().name)
        .await?;
    state.authz.invalidate().await;
    // source_project_controller.rb:117 renders project deletion locally.
    Ok(api_ok())
}

async fn delete_package(
    State(state): State<AppState>,
    Extension(actor): Extension<Principal>,
    path: Result<Path<(ProjectName, PackageName)>, PathRejection>,
) -> Result<Response, ApiError> {
    let (project, package) = package_names(path)?;
    remove_package(&state, &actor, &project, &package).await
}

async fn remove_package(
    state: &AppState,
    actor: &Principal,
    project: &ProjectName,
    package: &PackageName,
) -> Result<Response, ApiError> {
    let mut tx = meta::write_lock(state, project).await?;
    let subject = state.authz.subject_uncached(actor).await?;
    let authorized = authorize_delete_package(state, &subject, project, package).await?;
    let target = authorized.target();
    scm::ensure_writable_in(&mut tx, target.project_id, Some(target.id)).await?;
    state
        .sources
        .delete_package(&target.project, &target.package)
        .await?;
    state.authz.invalidate().await;
    tx.commit().await.map_err(ApiError::internal)?;
    // source_package_controller.rb:64 also defines the receipt for our deletepac alias.
    Ok(api_ok())
}

pub(crate) async fn authorize_delete_project(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
) -> Result<Authorized<ModifyProject>, ApiError> {
    let scope = state.authz.project(subject, project).await?;
    scope.modify(LockMode::Enforce).map_err(|denial| {
        meta::operation_denial(
            denial,
            "delete_project_no_permission",
            "No permission to delete this project",
        )
    })
}

/// The synthetic package that holds project metadata is never deletable.
pub(crate) fn package_deletable(package: &PackageName) -> bool {
    package.as_str() != "_project"
}

pub(crate) async fn authorize_delete_package(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    package: &PackageName,
) -> Result<Authorized<ModifyPackage>, ApiError> {
    const CODE: &str = "delete_package_no_permission";
    if !package_deletable(package) {
        state.authz.project(subject, project).await?;
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            CODE,
            "_project package can not be deleted.",
        ));
    }
    let scope = state.authz.package(subject, project, package).await?;
    scope.modify(LockMode::Enforce).map_err(|denial| {
        let remap = matches!(denial, Denial::Locked | Denial::Forbidden);
        let error = ApiError::from(denial);
        if remap {
            ApiError::new(
                StatusCode::FORBIDDEN,
                CODE,
                format!("no permission to delete package {package} in project {project}"),
            )
        } else {
            error
        }
    })
}

/// Archive a project or package after refreshing authorization under its metadata write lock.
pub(crate) async fn delete_checked(
    state: &AppState,
    actor: &Principal,
    project: &ProjectName,
    package: Option<&PackageName>,
    mode: DeleteMode,
    comment: Option<&str>,
) -> Result<(), ApiError> {
    let Principal::User { login, .. } = actor else {
        return Err(Denial::Forbidden.into());
    };
    let mut tx = meta::write_lock(state, project).await?;
    let subject = state.authz.subject_uncached(actor).await?;
    let options = DeleteOptions {
        mode,
        user: login,
        comment,
    };
    if let Some(package) = package {
        let authorized = authorize_delete_package(state, &subject, project, package).await?;
        let target = authorized.target();
        scm::ensure_writable_in(&mut tx, target.project_id, Some(target.id)).await?;
        state
            .sources
            .delete_package_checked(&target.project, &target.package, options, &MetadataRenderer)
            .await?;
    } else {
        let authorized = authorize_delete_project(state, &subject, project).await?;
        state
            .sources
            .delete_project_checked(&authorized.target().name, options, &MetadataRenderer)
            .await?;
    }
    // Rotate the policy cache before letting another writer through the lock.
    state.authz.invalidate().await;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(())
}

pub(crate) struct MetadataRenderer;

impl MetaRenderer for MetadataRenderer {
    fn project(
        &self,
        name: &ProjectName,
        spec: &ProjectMetaSpec,
    ) -> Result<String, SourceServiceError> {
        meta::render::project(name, spec).map_err(metadata_render_error)
    }

    fn package(
        &self,
        project: &ProjectName,
        name: &PackageName,
        spec: &PackageMetaSpec,
    ) -> Result<String, SourceServiceError> {
        render_package_meta(project, name, spec)
    }
}

fn metadata_render_error(error: ApiError) -> SourceServiceError {
    SourceServiceError::new(
        SourceErrorKind::Internal,
        error.code(),
        "Could not render source metadata",
    )
}

#[derive(Deserialize)]
struct CommandQuery {
    cmd: Option<String>,
    days: Option<String>,
    package: Option<String>,
    comment: Option<String>,
    time: Option<String>,
}

async fn project_command(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    Extension(actor): Extension<Principal>,
    path: Result<Path<ProjectName>, PathRejection>,
    query: Result<Query<CommandQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let project = project_name(path)?;
    let query = query_params(query)?;
    let command = required(query.cmd.as_deref(), "cmd")?;
    match command {
        "undelete" => restore_project(&state, &subject, &project, &query).await,
        "deleteifempty" => {
            let authorized = authorize_delete_project(&state, &subject, &project).await?;
            let target = authorized.target();
            state
                .sources
                .delete_project_if_empty(target.id, &target.name)
                .await?;
            state.authz.invalidate().await;
            Ok(api_ok())
        }
        "deletepac" => {
            let package = required(query.package.as_deref(), "package")?
                .parse()
                .map_err(|_| invalid("Invalid package name"))?;
            remove_package(&state, &actor, &project, &package).await
        }
        "lock" => command_lock(&state, &actor, &project, None, &query, LockAction::Lock).await,
        "unlock" => command_lock(&state, &actor, &project, None, &query, LockAction::Unlock).await,
        "createkey" => KeyCommand::Create.execute(&state, &subject, &project).await,
        "extendkey" => {
            KeyCommand::Extend(query.days.as_deref())
                .execute(&state, &subject, &project)
                .await
        }
        "showlinked"
        | "remove_flag"
        | "set_flag"
        | "createpatchinfo"
        | "copy"
        | "createmaintenanceincident"
        | "release"
        | "addchannels"
        | "modifychannels"
        | "move"
        | "freezelink" => Err(unsupported(command)),
        _ => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "illegal_request",
            "invalid_command",
        )),
    }
}

async fn restore_project(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    query: &CommandQuery,
) -> Result<Response, ApiError> {
    let authorized = match state.authz.create_project(subject, project).await {
        Ok(target) => target,
        Err(denial) => {
            return Ok(denial.operation_response(
                "cmd_execution_no_permission",
                "No permission to restore this project",
            ));
        }
    };
    if query.time.is_some() {
        return Err(unsupported("time"));
    }
    let name = &authorized.target().name;
    match state.authz.project(subject, name).await {
        Ok(_) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "project_exists",
                "The project already exists",
            ));
        }
        Err(Denial::UnknownProject(_)) => {}
        Err(denial) => return Err(denial.into()),
    }
    if let Err(error) = state.sources.undelete_project(name).await {
        if error.code == "project_exists" {
            // A live incarnation may conflict with a restore without being visible.
            state.authz.project(subject, name).await?;
        }
        return Err(error.into());
    }
    state.authz.invalidate().await;
    // source_project_command_controller.rb:127 renders undelete locally.
    Ok(api_ok())
}

async fn package_command(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    Extension(actor): Extension<Principal>,
    path: Result<Path<(ProjectName, PackageName)>, PathRejection>,
    query: Result<Query<CommandQuery>, QueryRejection>,
    request: Request,
) -> Result<Response, ApiError> {
    let (project, package) = package_names(path)?;
    let query = query_params(query)?;
    let command = query.cmd.as_deref().ok_or_else(ApiError::missing)?;
    let file_command = match command {
        "commit" => Some(PackageWriteCommand::Commit),
        "commitfilelist" => Some(PackageWriteCommand::CommitFileList),
        "deleteuploadrev" => Some(PackageWriteCommand::DeleteUploadRev),
        "runservice" => Some(PackageWriteCommand::RunService),
        "mergeservice" => {
            let subject = state.authz.subject_uncached(&actor).await?;
            let before = authorize_package_update(&state, &subject, &project, &package).await?;
            let target = before.target();
            scm::ensure_writable(&state, target.project_id, Some(target.id)).await?;
            let (expected_rev, expected_mark) = services::observe_merge(&state, &before).await?;
            Some(PackageWriteCommand::MergeService {
                package_id: before.target().id,
                expected_rev,
                expected_mark,
            })
        }
        _ => None,
    };
    if let Some(command) = file_command {
        let service_write = matches!(
            command,
            PackageWriteCommand::RunService | PackageWriteCommand::MergeService { .. }
        );
        // Discarding an upload does not run the commit policy callback.
        // Keep SCM registration stable between authorization and the discard.
        let mut lock = if service_write || matches!(command, PackageWriteCommand::DeleteUploadRev) {
            Some(meta::write_lock(&state, &project).await?)
        } else {
            None
        };
        let subject = state.authz.subject_uncached(&actor).await?;
        let authorized = authorize_package_update(&state, &subject, &project, &package).await?;
        if !service_write {
            let target = authorized.target();
            if let Some(tx) = &mut lock {
                scm::ensure_writable_in(tx, target.project_id, Some(target.id)).await?;
            } else {
                scm::ensure_writable(&state, target.project_id, Some(target.id)).await?;
            }
        }
        let (uri, body) = if matches!(command, PackageWriteCommand::CommitFileList) {
            let uri = request.uri().clone();
            (uri, read_body(&state, request).await?)
        } else {
            (request.into_parts().0.uri, Bytes::new())
        };
        let response = files::package_command(
            &state,
            &actor,
            &subject,
            &authorized,
            command,
            PackageWriteInput {
                uri: &uri,
                body: &body,
                expected_rev: None,
            },
        )
        .await?;
        if let Some(lock) = lock {
            lock.commit().await.map_err(ApiError::internal)?;
        }
        return Ok(response);
    }
    match command {
        "undelete" => restore_package(&state, &actor, &project, &package, &query).await,
        "deletepac" => remove_package(&state, &actor, &project, &package).await,
        "lock" => {
            command_lock(
                &state,
                &actor,
                &project,
                Some(&package),
                &query,
                LockAction::Lock,
            )
            .await
        }
        "unlock" => {
            command_lock(
                &state,
                &actor,
                &project,
                Some(&package),
                &query,
                LockAction::Unlock,
            )
            .await
        }
        "getprojectservices" => {
            let definition =
                services::project_services(&state, &subject, &project, &package).await?;
            Ok((
                [(header::CONTENT_TYPE, crate::xml::BACKEND_XML_CONTENT_TYPE)],
                definition,
            )
                .into_response())
        }
        "waitservice" => {
            services::wait(&state, &actor, &project, &package).await?;
            Ok(backend_ok())
        }
        "copy" => collaboration::copy(&state, &actor, project, package, request.uri(), None).await,
        "branch" => {
            collaboration::branch(&state, &actor, project, package, request.uri(), None).await
        }
        "diff" | "linkdiff" => {
            collaboration::diff(
                &state,
                &actor,
                project,
                package,
                request.uri(),
                command == "linkdiff",
            )
            .await
        }
        "updatepatchinfo"
        | "importchannel"
        | "addchannels"
        | "addcontainers"
        | "enablechannel"
        | "showlinked"
        | "collectbuildenv"
        | "instantiate"
        | "createSpecFileTemplate"
        | "rebuild"
        | "servicediff"
        | "release"
        | "linktobranch"
        | "fork"
        | "set_flag"
        | "remove_flag" => Err(unsupported(command)),
        _ => Err(ApiError::missing()),
    }
}

async fn authorize_package_update(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    package: &PackageName,
) -> Result<Authorized<ModifyPackage>, ApiError> {
    let scope = state.authz.package(subject, project, package).await?;
    scope.modify(LockMode::Enforce).map_err(|denial| {
        meta::operation_denial(
            denial,
            "update_package_not_authorized",
            "No permission to update this package",
        )
    })
}

async fn restore_package(
    state: &AppState,
    actor: &Principal,
    project: &ProjectName,
    package: &PackageName,
    query: &CommandQuery,
) -> Result<Response, ApiError> {
    let mut tx = meta::write_lock(state, project).await?;
    let subject = state.authz.subject_uncached(actor).await?;
    let scope = state.authz.project(&subject, project).await?;
    let authorized = match scope.create_package(package) {
        Ok(target) => target,
        Err(denial) => {
            return Ok(denial.operation_response(
                "create_package_not_authorized",
                "No permission to restore this package",
            ));
        }
    };
    let target = authorized.target();
    scm::ensure_writable_in(&mut tx, target.project_id, None).await?;
    if query.time.is_some() {
        return Err(unsupported("time"));
    }
    match state
        .authz
        .package(&subject, &target.project, &target.package)
        .await
    {
        Ok(_) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "package_exists",
                "The package already exists",
            ));
        }
        Err(Denial::UnknownPackage { .. }) => {}
        Err(denial) => return Err(denial.into()),
    }
    state
        .sources
        .undelete_package(&target.project, &target.package)
        .await?;
    state.authz.invalidate().await;
    tx.commit().await.map_err(ApiError::internal)?;
    // source_package_command_controller.rb:160 renders undelete locally.
    Ok(api_ok())
}

async fn command_lock(
    state: &AppState,
    actor: &Principal,
    project: &ProjectName,
    package: Option<&PackageName>,
    query: &CommandQuery,
    action: LockAction,
) -> Result<Response, ApiError> {
    let comment = query.comment.as_deref();
    let comment = match action {
        LockAction::Lock => comment,
        LockAction::Unlock => Some(required(comment, "comment")?),
    };
    meta::set_lock(state, actor, project, package, action, comment).await
}

pub(super) fn project_name(
    path: Result<Path<ProjectName>, PathRejection>,
) -> Result<ProjectName, ApiError> {
    path.map(|Path(project)| project)
        .map_err(|_| invalid("Invalid project name"))
}

fn package_names(
    path: Result<Path<(ProjectName, PackageName)>, PathRejection>,
) -> Result<(ProjectName, PackageName), ApiError> {
    path.map(|Path(names)| names)
        .map_err(|_| invalid("Invalid project or package name"))
}

pub(super) fn query_params<T>(query: Result<Query<T>, QueryRejection>) -> Result<T, ApiError> {
    query
        .map(|Query(query)| query)
        .map_err(|_| invalid("Invalid query parameters"))
}

fn flag(value: Option<&str>, name: &str) -> Result<Option<bool>, ApiError> {
    match value {
        None => Ok(None),
        Some("0") => Ok(Some(false)),
        Some("1") => Ok(Some(true)),
        Some(_) => Err(invalid(&format!("{name} must be 0 or 1"))),
    }
}

fn required<'a>(value: Option<&'a str>, name: &str) -> Result<&'a str, ApiError> {
    value
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "missing_parameter",
                format!("Missing parameter: {name}"),
            )
        })
}

async fn read_body(state: &AppState, request: Request) -> Result<Bytes, ApiError> {
    Bytes::from_request(request, state).await.map_err(|error| {
        if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiError::body_too_large()
        } else {
            invalid("Could not read request body")
        }
    })
}

#[cfg(test)]
mod tests {
    use super::visible_names;

    #[test]
    fn archived_listing_collapses_incarnations_and_omits_recreated_names() {
        let rows = [
            ("archived", true),
            ("archived", true),
            ("live", false),
            ("recreated", true),
            ("recreated", false),
            ("recreated", true),
        ];
        assert_eq!(
            visible_names(rows.into_iter(), true).collect::<Vec<_>>(),
            ["archived"]
        );
        assert_eq!(
            visible_names(rows.into_iter(), false).collect::<Vec<_>>(),
            ["live", "recreated"]
        );
    }
}
