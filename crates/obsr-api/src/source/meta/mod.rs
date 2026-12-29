//! Project and package metadata, including atomic authorization of metadata changes.

pub(crate) mod render;
mod schema;
mod spec;
#[cfg(test)]
mod tests;

use std::{borrow::Cow, collections::HashMap};

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{
        FromRequest, Path, Query, Request, State,
        rejection::{ExtensionRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::get,
};
use obsr_backend::source::{MetaUpdate, SourceErrorKind, SourceServiceError, render_package_meta};
use obsr_db::{
    advisory,
    source::{
        meta::{FlagSpec, PersonSpec, ProjectMetaChildren, RepositoryPathKind, RepositorySpec},
        packages::PackageMetaSpec,
        projects::ProjectMetaSpec,
    },
};
use obsr_model::{
    scm::{CredentialScope, ScmError, ScmUrl},
    types::{FileName, FlagKind, FlagState, LocalRole, Login, PackageName, ProjectName, RevSpec},
    xml::{PackageMeta, ProjectMeta, package::PackageChild, project::ProjectChild},
    yocto::YoctoRole,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgTransaction};

use crate::{
    app::AppState,
    auth::Principal,
    authz::{
        Authorized, Denial, LockMode, ModifyPackage, ModifyProject, PackageScope, ProjectScope,
        Subject,
        protection::{self, ExistingPackage},
    },
    error::{ApiError, XML_CONTENT_TYPE},
    mcp::conditional::Condition,
    routes::files::{byte_range, download_response, read_options},
    signing,
    source::{api_ok, invalid, scm, unsupported},
    ui::events::results_changed,
};

use self::schema::{Schema, parse_xml};

const PROJECT_META: &str = "/source/{project}/_meta";
const PACKAGE_META: &str = "/source/{project}/{package}/_meta";
const PROJECT_PACKAGE: &str = "_project";

#[derive(Deserialize)]
struct WriteQuery {
    comment: Option<String>,
}

/// Controls whether a metadata write may create or replace its target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Precondition<'a> {
    /// XML clients may create or replace in a single operation.
    Unconditional,
    /// Replace only the representation with the supplied strong ETag.
    IfMatch(&'a HeaderValue),
    /// Create a new resource without replacing a live target.
    CreateOnly,
}

/// A metadata document with its write precondition and optional revision comment.
pub(crate) struct Edit<'a> {
    pub(crate) body: &'a [u8],
    pub(crate) comment: Option<&'a str>,
    pub(crate) precondition: Precondition<'a>,
}

/// The revision and optional history comment for a structured replacement.
pub(crate) struct ConditionalEdit<'a> {
    pub(crate) expected: &'a HeaderValue,
    pub(crate) comment: Option<&'a str>,
}

struct SpecEdit<'a, T> {
    spec: T,
    comment: Option<&'a str>,
    precondition: Precondition<'a>,
    scmsync: ScmsyncEdit<'a>,
    schema_v2: bool,
}

enum ScmsyncEdit<'a> {
    Preserve,
    Replace(Option<&'a str>),
}

impl<'a> ConditionalEdit<'a> {
    fn with_spec<T>(self, spec: T, schema_v2: bool) -> SpecEdit<'a, T> {
        SpecEdit {
            spec,
            comment: self.comment,
            precondition: Precondition::IfMatch(self.expected),
            scmsync: ScmsyncEdit::Preserve,
            schema_v2,
        }
    }
}

pub(crate) fn etag(content: &str) -> String {
    use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
    let digest = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(content.as_bytes()));
    format!("\"{digest}\"")
}

/// Compare the supplied strong ETag with the rendered document's current tag.
pub(crate) fn check_match(expected: &HeaderValue, content: &str) -> Result<(), ApiError> {
    let current = etag(content);
    if expected.as_bytes() != current.as_bytes() {
        return Err(ApiError::new(
            StatusCode::PRECONDITION_FAILED,
            "precondition_failed",
            "Content has changed; reload before saving",
        )
        .with_current_validator(HeaderValue::try_from(current).map_err(ApiError::internal)?));
    }
    Ok(())
}

#[derive(Deserialize)]
struct HistoryQuery {
    meta: Option<String>,
    deleted: Option<String>,
    view: Option<String>,
}

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(PROJECT_META, get(get_project).put(put_project))
        .route(PACKAGE_META, get(get_package).put(put_package))
}

async fn get_project(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    subject: Result<Extension<Subject>, ExtensionRejection>,
) -> Result<Response, ApiError> {
    let Path(project) = path.map_err(|_| invalid("project"))?;
    let project = project
        .parse::<ProjectName>()
        .map_err(|_| invalid("project"))?;
    let Extension(subject) = subject.map_err(ApiError::internal)?;
    current_meta_response(read_project_meta(&state, &subject, &project).await?)
}

pub(crate) async fn read_project_meta(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
) -> Result<String, ApiError> {
    state.authz.project(subject, project).await?;
    let spec = state.sources.project_meta(project).await?;
    render::project(project, &spec)
}

async fn get_package(
    State(state): State<AppState>,
    path: Result<Path<(String, String)>, PathRejection>,
    subject: Result<Extension<Subject>, ExtensionRejection>,
    query: Result<Query<HistoryQuery>, QueryRejection>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let (project, package) = package_path(path)?;
    let Extension(subject) = subject.map_err(ApiError::internal)?;
    let pseudo_package = package.as_str() == PROJECT_PACKAGE;
    if pseudo_package {
        state.authz.project(&subject, &project).await?;
    } else {
        // Unlike package files, metadata only requires package visibility.
        state.authz.package(&subject, &project, &package).await?;
    }
    let Query(query) = query.map_err(|_| invalid("query"))?;
    let mut options = read_options(&uri)?;
    if query.deleted.is_some() {
        return Err(unsupported("deleted"));
    }
    if query.view.is_some() {
        return Err(unsupported("view"));
    }
    options.meta = pseudo_package || query.meta.is_some() || options.rev.is_some();
    if options.meta {
        let file = "_meta".parse::<FileName>().map_err(ApiError::internal)?;
        let download = state
            .sources
            .open_file(&project, &package, &file, &options, byte_range(&headers))
            .await
            .map_err(|error| meta_read_error(error, options.rev.as_ref()))?;
        let mut response = download_response(download)?;
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(crate::xml::BACKEND_XML_CONTENT_TYPE),
        );
        return Ok(response);
    }
    current_meta_response(read_package_meta(&state, &project, &package).await?)
}

fn current_meta_response(content: String) -> Result<Response, ApiError> {
    let tag = HeaderValue::from_str(&etag(&content)).map_err(ApiError::internal)?;
    let mut response = xml_response(content);
    response.headers_mut().insert(header::ETAG, tag);
    Ok(response)
}

fn meta_read_error(error: SourceServiceError, rev: Option<&RevSpec>) -> ApiError {
    if error.kind != SourceErrorKind::NotFound {
        return error.into();
    }
    if error.code == "unknown_revision"
        && let Some(rev) = rev.map(RevSpec::as_str)
        // BSRevision treats 32 hex digits as a checksum, even if all are decimal.
        && rev.len() != 32
        && rev.bytes().all(|byte| byte.is_ascii_digit())
    {
        return ApiError::backend(
            StatusCode::NOT_FOUND,
            format!("revision '{rev}' does not exist"),
        );
    }
    ApiError::backend(StatusCode::NOT_FOUND, error.summary)
}

/// Render current metadata after checking package visibility, not source access.
pub(crate) async fn read_package_meta(
    state: &AppState,
    project: &ProjectName,
    package: &PackageName,
) -> Result<String, ApiError> {
    let spec = state.sources.package_meta(project, package).await?;
    Ok(render_package_meta(project, package, &spec)?)
}

async fn put_project(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    principal: Result<Extension<Principal>, ExtensionRejection>,
    query: Result<Query<WriteQuery>, QueryRejection>,
    mut request: Request,
) -> Result<Response, ApiError> {
    let Path(project) = path.map_err(|_| invalid("project"))?;
    let project = project
        .parse::<ProjectName>()
        .map_err(|_| invalid("project"))?;
    let Extension(principal) = principal.map_err(ApiError::internal)?;
    let Query(query) = query.map_err(|_| invalid("query"))?;
    let expected = request.headers_mut().remove(header::IF_MATCH);
    let body = request_body(request, &state).await?;
    write_project_meta(
        &state,
        &principal,
        &project,
        Edit {
            body: &body,
            comment: query.comment.as_deref(),
            precondition: expected
                .as_ref()
                .map_or(Precondition::Unconditional, Precondition::IfMatch),
        },
    )
    .await
    .map_err(ApiError::expose_current_validator)?;
    // source_project_meta_controller.rb:86 renders the write receipt locally.
    Ok(api_ok())
}

pub(crate) async fn write_project_meta(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    edit: Edit<'_>,
) -> Result<String, ApiError> {
    let login = login(principal)?;
    let meta: ProjectMeta = parse_xml(edit.body, Schema::Project)?;
    check_name(meta.name.as_ref(), project, Schema::Project)?;
    let explicit_access = meta
        .children
        .iter()
        .any(|child| matches!(child, ProjectChild::Access(_)));
    let (spec, scm_url) = spec::project(meta)?;
    let edit = SpecEdit {
        spec,
        comment: edit.comment,
        precondition: edit.precondition,
        scmsync: ScmsyncEdit::Replace(scm_url.as_deref()),
        schema_v2: true,
    };
    let (_, xml) =
        write_project_spec(state, principal, login, project, edit, explicit_access).await?;
    Ok(xml)
}

async fn write_project_spec(
    state: &AppState,
    principal: &Principal,
    login: &Login,
    project: &ProjectName,
    edit: SpecEdit<'_, ProjectMetaSpec>,
    explicit_access: bool,
) -> Result<(ProjectMetaSpec, String), ApiError> {
    let SpecEdit {
        mut spec,
        comment,
        precondition,
        scmsync,
        schema_v2,
    } = edit;

    let mut tx = write_lock(state, project).await?;
    let actor = state.authz.subject_uncached(principal).await?;
    let (mut previous, role) = match state.authz.project(&actor, project).await {
        Ok(_) if precondition == Precondition::CreateOnly => return Err(project_exists()),
        Ok(scope) => {
            let previous = project_update_spec(state, &scope).await?;
            if let Precondition::IfMatch(expected) = precondition {
                check_match(expected, &render::project(project, &previous)?)?;
            }
            (
                Some(previous),
                scm::project_role(&mut tx, scope.id()).await?,
            )
        }
        Err(Denial::UnknownProject(_)) if !matches!(precondition, Precondition::IfMatch(_)) => {
            let _authorized = state
                .authz
                .create_project(&actor, project)
                .await
                .map_err(create_project_denial)?;
            (None, None)
        }
        Err(denial) => return Err(denial.into()),
    };
    check_flag_write(
        state.check_writes,
        schema_v2,
        previous.as_ref().map(|meta| meta.children.flags.as_slice()),
        &spec.children.flags,
    )?;
    validate_layer_repository(role, &spec.children.repositories)?;
    let previous_url = previous.as_mut().and_then(|meta| meta.scmsync.take());
    spec.scmsync = match scmsync {
        ScmsyncEdit::Preserve => previous_url,
        ScmsyncEdit::Replace(url) => {
            if url.is_some() {
                require_project_scmsync(role)?;
            }
            updated_scm_url(previous_url, url, role)?
        }
    };
    let settings = state.authz.settings().await?;
    if previous.is_none() {
        if settings.default_access_disabled && !explicit_access {
            spec.children
                .flags
                .push(unscoped(FlagKind::Access, FlagState::Disable));
        }
        if !spec
            .children
            .people
            .iter()
            .any(|person| &person.login == login && person.role == LocalRole::Maintainer)
        {
            spec.children.people.push(PersonSpec {
                login: login.clone(),
                role: LocalRole::Maintainer,
            });
        }
    }
    protection::check_project_meta(
        &actor,
        previous.as_ref().map(|meta| meta.children.flags.as_slice()),
        &spec.children.flags,
        &settings,
    )?;
    spec::validate_project(state, &actor, project, &mut spec).await?;
    signing::require_key_admin(state, settings.enforce_project_keys, project).await?;
    let xml = render::project(project, &spec)?;
    let update = metadata_update(&spec, &xml, login, comment);
    if previous.is_some() {
        state.sources.put_project_meta(project, update).await?;
    } else if let Err(error) = state.sources.create_project(project, update).await {
        if error.code != "project_exists" {
            return Err(error.into());
        }
        if precondition == Precondition::CreateOnly {
            // A writer outside the advisory lock may have won the race. Only
            // report a conflict if the now-existing project is visible.
            match state.authz.project(&actor, project).await {
                Ok(_) => return Err(project_exists()),
                Err(Denial::UnknownProject(_)) => {}
                Err(denial) => return Err(denial.into()),
            }
        }
        return Err(create_project_denial(Denial::Forbidden));
    }
    finish_write(state, project, tx).await?;
    if settings.enforce_project_keys {
        ensure_project_key_locked(state, project)
            .await
            .inspect_err(|error| {
                tracing::warn!(
                    %project,
                    code = error.code(),
                    "project metadata committed but signing key enforcement failed"
                );
            })?;
    }
    Ok((spec, xml))
}

async fn ensure_project_key_locked(
    state: &AppState,
    project: &ProjectName,
) -> Result<(), ApiError> {
    let _lock = key_write_lock(state, project).await?;
    signing::ensure_project_key(
        state,
        state.authz.settings().await?.enforce_project_keys,
        project,
    )
    .await
}

async fn project_update_spec(
    state: &AppState,
    scope: &ProjectScope<'_>,
) -> Result<ProjectMetaSpec, ApiError> {
    let authorized = authorize_project_update(scope)?;
    Ok(state
        .sources
        .project_meta(&authorized.target().name)
        .await?)
}

pub(crate) fn authorize_project_update(
    scope: &ProjectScope<'_>,
) -> Result<Authorized<ModifyProject>, ApiError> {
    scope.modify(LockMode::Enforce).map_err(|denial| {
        operation_denial(
            denial,
            "change_project_no_permission",
            "No permission to change project",
        )
    })
}

fn validate_layer_repository(
    role: Option<YoctoRole>,
    repositories: &[RepositorySpec],
) -> Result<(), ApiError> {
    if role == Some(YoctoRole::Layer)
        && !matches!(repositories, [repo] if repo.name.as_str() == "layer" && repo.architectures.is_empty())
    {
        return Err(validation_failed(
            "A Layer project must have one repository named layer without architectures",
        ));
    }
    Ok(())
}

fn require_project_scmsync(role: Option<YoctoRole>) -> Result<(), ApiError> {
    if role == Some(YoctoRole::Composition) {
        return Err(unsupported("scmsync"));
    }
    Ok(())
}

fn updated_scm_url(
    previous: Option<ScmUrl>,
    raw: Option<&str>,
    role: Option<YoctoRole>,
) -> Result<Option<ScmUrl>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if previous.as_ref().is_some_and(|url| url.as_str() == raw) {
        return Ok(previous);
    }
    let invalid_layer_url =
        |_| validation_failed("Invalid scmsync URL; only the subdir option is supported");
    let layer = matches!(role, Some(YoctoRole::Layer | YoctoRole::Bitbake));
    let url = ScmUrl::parse(raw).map_err(|error| {
        if layer {
            invalid_layer_url(error)
        } else if matches!(error, ScmError::KeepMeta) {
            validation_failed("Invalid scmsync URL; the keepmeta option is not supported")
        } else {
            validation_failed("Invalid scmsync URL")
        }
    })?;
    if layer {
        url.for_layer().map_err(invalid_layer_url)?;
    }
    // Preserve the stored spelling for canonical aliases so the database
    // neither replaces the registration nor resets its synchronization state.
    Ok(Some(
        previous
            .filter(|old| same_scm_address(old, &url))
            .unwrap_or(url),
    ))
}

fn same_scm_address(left: &ScmUrl, right: &ScmUrl) -> bool {
    left.repository_url() == right.repository_url()
        && left.git_ref() == right.git_ref()
        && left.options() == right.options()
        // An alias must not change whether credentials are usable.
        && CredentialScope::new(left.host(), left.port(), "/")
            .is_ok_and(|scope| scope.allows(left) == scope.allows(right))
}

/// Whether a package may configure or synchronize a direct source.
#[derive(Debug)]
pub(crate) enum PackageScmsync {
    /// Package SCM can be managed independently.
    Writable,
    /// The project owns source synchronization for its packages.
    Inherited,
    /// The project role does not support source synchronization.
    Unsupported,
}

impl PackageScmsync {
    fn require_writable(&self) -> Result<(), ApiError> {
        match self {
            Self::Writable => Ok(()),
            Self::Inherited => Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "scmsync_read_only",
                "SCM-managed sources are read-only",
            )),
            Self::Unsupported => Err(unsupported("scmsync")),
        }
    }
}

/// Resolve direct package SCM permissions without falling back to an inherited registration.
pub(crate) async fn package_scmsync(
    conn: &mut PgConnection,
    project_id: i64,
    role: Option<YoctoRole>,
) -> Result<PackageScmsync, ApiError> {
    Ok(match role {
        Some(YoctoRole::Composition) => PackageScmsync::Unsupported,
        Some(YoctoRole::Layer | YoctoRole::Bitbake) => PackageScmsync::Inherited,
        None => {
            if obsr_db::source::scm::find_source(conn, project_id, None)
                .await
                .map_err(ApiError::internal)?
                .is_some()
            {
                PackageScmsync::Inherited
            } else {
                PackageScmsync::Writable
            }
        }
    })
}

/// Update just the SCM registration through the ordinary atomic metadata write.
pub(crate) async fn write_project_scmsync(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    raw_url: Option<&str>,
    condition: &Condition,
) -> Result<(), ApiError> {
    let login = login(principal)?;
    let mut tx = write_lock(state, project).await?;
    let actor = state.authz.subject_uncached(principal).await?;
    let scope = state.authz.project(&actor, project).await?;
    let authorized = authorize_project_update(&scope)?;
    let role = scm::project_role(&mut tx, authorized.target().id).await?;
    require_project_scmsync(role)?;
    let mut spec = state.sources.project_meta(project).await?;
    validate_layer_repository(role, &spec.children.repositories)?;
    condition.check_value(spec.scmsync.as_ref().map(ScmUrl::as_str))?;
    spec.scmsync = updated_scm_url(spec.scmsync.take(), raw_url, role)?;
    let xml = render::project(project, &spec)?;
    state
        .sources
        .put_project_meta(project, metadata_update(&spec, &xml, login, None))
        .await?;
    finish_write(state, project, tx).await
}

/// Update the exact package SCM registration without changing other package metadata.
pub(crate) async fn write_package_scmsync(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    package: &PackageName,
    raw_url: Option<&str>,
    condition: &Condition,
) -> Result<(), ApiError> {
    let login = login(principal)?;
    let mut tx = write_lock(state, project).await?;
    let actor = state.authz.subject_uncached(principal).await?;
    let scope = state.authz.package(&actor, project, package).await?;
    let authorized = scm::authorize_package(&scope).map_err(package_meta_denial)?;
    let target = authorized.target();
    let project_id = target.project_id;
    let mut spec = state
        .sources
        .package_meta(&target.project, &target.package)
        .await?;
    let role = scm::project_role(&mut tx, project_id).await?;
    package_scmsync(&mut tx, project_id, role)
        .await?
        .require_writable()?;
    condition.check_value(spec.scmsync.as_ref().map(ScmUrl::as_str))?;
    spec.scmsync = updated_scm_url(spec.scmsync.take(), raw_url, role)?;
    let xml = render_package_meta(project, package, &spec)?;
    state
        .sources
        .put_package_meta(project, package, metadata_update(&spec, &xml, login, None))
        .await?;
    finish_write(state, project, tx).await
}

/// Commit the initial Layer repository for a caller holding the project write lock.
pub(crate) async fn bootstrap_layer_repository(
    state: &AppState,
    authorized: &Authorized<ModifyProject>,
    spec: &ProjectMetaSpec,
    login: &Login,
) -> Result<(), ApiError> {
    let project = &authorized.target().name;
    let xml = render::project(project, spec)?;
    state
        .sources
        .put_project_meta(project, metadata_update(spec, &xml, login, None))
        .await?;
    Ok(())
}

/// Amend a matching project metadata snapshot and return the committed spec and XML.
pub(crate) async fn edit_project_spec(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    edit: ConditionalEdit<'_>,
    schema_v2: bool,
    amend: impl FnOnce(&mut ProjectMetaSpec),
) -> Result<(ProjectMetaSpec, String), ApiError> {
    let login = login(principal)?;
    let actor = state.authz.subject(principal).await?;
    let scope = state.authz.project(&actor, project).await?;
    let mut spec = project_update_spec(state, &scope).await?;
    check_match(edit.expected, &render::project(project, &spec)?)?;
    amend(&mut spec);
    write_project_spec(
        state,
        principal,
        login,
        project,
        edit.with_spec(spec, schema_v2),
        false,
    )
    .await
}

/// Replace the repository list without altering unrelated project or repository settings.
pub(crate) async fn replace_project_repositories(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    expected: &HeaderValue,
    repositories: Vec<RepositorySpec>,
) -> Result<(), ApiError> {
    edit_project_spec(
        state,
        principal,
        project,
        ConditionalEdit {
            expected,
            comment: None,
        },
        true,
        |spec| amend_repositories(&mut spec.children, repositories),
    )
    .await?;
    Ok(())
}

fn amend_repositories(children: &mut ProjectMetaChildren, mut repositories: Vec<RepositorySpec>) {
    let mut previous: HashMap<_, _> = std::mem::take(&mut children.repositories)
        .into_iter()
        .map(|repo| {
            (
                repo.name,
                (repo.rebuild, repo.block, repo.linked_build, repo.paths),
            )
        })
        .collect();
    for repo in &mut repositories {
        if let Some((rebuild, block, linked_build, paths)) = previous.remove(&repo.name) {
            repo.rebuild = rebuild;
            repo.block = block;
            repo.linked_build = linked_build;
            repo.paths.extend(
                paths
                    .into_iter()
                    .filter(|path| path.kind != RepositoryPathKind::Path),
            );
        }
    }
    for removed in previous.keys() {
        children.release_targets.remove(removed);
    }
    children.repositories = repositories;
}

async fn put_package(
    State(state): State<AppState>,
    path: Result<Path<(String, String)>, PathRejection>,
    principal: Result<Extension<Principal>, ExtensionRejection>,
    query: Result<Query<WriteQuery>, QueryRejection>,
    mut request: Request,
) -> Result<Response, ApiError> {
    let (project, package) = package_path(path)?;
    let Extension(principal) = principal.map_err(ApiError::internal)?;
    let Query(query) = query.map_err(|_| invalid("query"))?;
    let expected = request.headers_mut().remove(header::IF_MATCH);
    let body = request_body(request, &state).await?;
    write_package_meta(
        &state,
        &principal,
        &project,
        &package,
        Edit {
            body: &body,
            comment: query.comment.as_deref(),
            precondition: expected
                .as_ref()
                .map_or(Precondition::Unconditional, Precondition::IfMatch),
        },
    )
    .await
    .map_err(ApiError::expose_current_validator)?;
    // source_package_meta_controller.rb:62 renders the write receipt locally.
    Ok(api_ok())
}

pub(crate) async fn write_package_meta(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    package: &PackageName,
    edit: Edit<'_>,
) -> Result<String, ApiError> {
    let login = login(principal)?;
    let meta: PackageMeta = parse_xml(edit.body, Schema::Package)?;
    check_name(meta.project.as_ref(), project, Schema::Project)?;
    check_name(meta.name.as_ref(), package, Schema::Package)?;
    let explicit_visibility = meta.children.iter().any(|child| {
        matches!(
            child,
            PackageChild::SourceAccess(_) | PackageChild::Access(_)
        )
    });
    let (spec, scm_url) = spec::package(project, package, meta)?;
    let edit = SpecEdit {
        spec: (spec, explicit_visibility),
        comment: edit.comment,
        precondition: edit.precondition,
        scmsync: ScmsyncEdit::Replace(scm_url.as_deref()),
        schema_v2: true,
    };
    let (_, xml) = write_package_spec(state, principal, login, project, package, edit).await?;
    Ok(xml)
}

async fn write_package_spec(
    state: &AppState,
    principal: &Principal,
    login: &Login,
    project: &ProjectName,
    package: &PackageName,
    edit: SpecEdit<'_, (PackageMetaSpec, bool)>,
) -> Result<(PackageMetaSpec, String), ApiError> {
    let SpecEdit {
        spec: (mut spec, explicit_visibility),
        comment,
        precondition,
        scmsync,
        schema_v2,
    } = edit;
    let mut tx = write_lock(state, project).await?;
    let actor = state.authz.subject_uncached(principal).await?;
    let (mut previous, project_id, project_write) =
        match state.authz.package(&actor, project, package).await {
            Ok(_) if precondition == Precondition::CreateOnly => return Err(package_exists()),
            Ok(scope) => {
                let previous = package_update_spec(state, &scope).await?;
                if let Precondition::IfMatch(expected) = precondition {
                    check_match(expected, &render_package_meta(project, package, &previous)?)?;
                }
                (
                    Some(previous),
                    scope.project().id(),
                    scope.project().modify(LockMode::Enforce),
                )
            }
            Err(Denial::UnknownPackage { .. })
                if !matches!(precondition, Precondition::IfMatch(_)) =>
            {
                let scope = state.authz.project(&actor, project).await?;
                let authorized = scope.create_package(package).map_err(package_meta_denial)?;
                let project_id = authorized.target().project_id;
                scm::ensure_writable_in(&mut tx, project_id, None).await?;
                (None, project_id, scope.modify(LockMode::Enforce))
            }
            Err(denial) => return Err(denial.into()),
        };
    check_flag_write(
        state.check_writes,
        schema_v2,
        previous.as_ref().map(|meta| meta.children.flags.as_slice()),
        &spec.children.flags,
    )?;
    let role = scm::project_role(&mut tx, project_id).await?;
    if role == Some(YoctoRole::Layer)
        && (explicit_visibility
            || spec
                .children
                .flags
                .iter()
                .any(|flag| matches!(flag.kind, FlagKind::Access | FlagKind::SourceAccess)))
    {
        return Err(validation_failed(
            "Access and sourceaccess flags must be set on the Layer project",
        ));
    }
    let project_spec = if previous.is_some() {
        Some(state.sources.project_meta(project).await?)
    } else {
        None
    };
    let current = previous
        .as_ref()
        .zip(project_spec.as_ref())
        .map(|(package, project)| ExistingPackage {
            flags: &package.children.flags,
            project_flags: &project.children.flags,
        });
    protection::check_package_meta(&actor, current, &spec.children.flags)
        .map_err(package_meta_denial)?;
    let previous_url = previous.as_mut().and_then(|meta| meta.scmsync.take());
    spec.scmsync = match scmsync {
        ScmsyncEdit::Preserve => previous_url,
        ScmsyncEdit::Replace(None) if previous_url.is_none() => None,
        ScmsyncEdit::Replace(Some(raw))
            if previous_url.as_ref().is_some_and(|stored| {
                raw == stored.as_str()
                    || ScmUrl::parse(raw).is_ok_and(|proposed| same_scm_address(stored, &proposed))
            }) =>
        {
            previous_url
        }
        ScmsyncEdit::Replace(url) => {
            let policy = package_scmsync(&mut tx, project_id, role).await?;
            if url.is_none() && !matches!(policy, PackageScmsync::Writable) {
                // Existing packages may amend metadata without altering SCM
                // registrations owned by the project.
                previous_url
            } else {
                let _project = project_write.map_err(package_meta_denial)?;
                policy.require_writable()?;
                updated_scm_url(previous_url, url, role)?
            }
        }
    };
    spec::validate_package(state, &actor, project, package, &mut spec).await?;
    let xml = render_package_meta(project, package, &spec)?;
    let update = metadata_update(&spec, &xml, login, comment);
    if previous.is_some() {
        state
            .sources
            .put_package_meta(project, package, update)
            .await?;
    } else {
        state
            .sources
            .create_package(project, package, update)
            .await
            .map_err(|error| {
                if precondition == Precondition::CreateOnly && error.code == "package_exists" {
                    package_exists()
                } else {
                    error.into()
                }
            })?;
    }
    finish_write(state, project, tx).await?;
    Ok((spec, xml))
}

async fn package_update_spec(
    state: &AppState,
    scope: &PackageScope<'_>,
) -> Result<PackageMetaSpec, ApiError> {
    let authorized = authorize_package_update(scope)?;
    let target = authorized.target();
    Ok(state
        .sources
        .package_meta(&target.project, &target.package)
        .await?)
}

pub(crate) fn authorize_package_update(
    scope: &PackageScope<'_>,
) -> Result<Authorized<ModifyPackage>, ApiError> {
    scope.modify(LockMode::Enforce).map_err(package_meta_denial)
}

/// Amend a matching package metadata snapshot and return the committed spec and XML.
pub(crate) async fn edit_package_spec(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    package: &PackageName,
    edit: ConditionalEdit<'_>,
    schema_v2: bool,
    amend: impl FnOnce(&mut PackageMetaSpec),
) -> Result<(PackageMetaSpec, String), ApiError> {
    let login = login(principal)?;
    let actor = state.authz.subject(principal).await?;
    let scope = state.authz.package(&actor, project, package).await?;
    let mut spec = package_update_spec(state, &scope).await?;
    check_match(
        edit.expected,
        &render_package_meta(project, package, &spec)?,
    )?;
    amend(&mut spec);
    write_package_spec(
        state,
        principal,
        login,
        project,
        package,
        edit.with_spec((spec, false), schema_v2),
    )
    .await
}

/// The metadata flag change requested by a project or package source command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LockAction {
    Lock,
    Unlock,
}

/// Applies a lock command under the same advisory lock used by metadata replacements.
pub(crate) async fn set_lock(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    package: Option<&PackageName>,
    action: LockAction,
    comment: Option<&str>,
) -> Result<Response, ApiError> {
    let login = login(principal)?;
    let tx = write_lock(state, project).await?;
    let actor = state.authz.subject_uncached(principal).await?;
    let mode = match action {
        LockAction::Lock => LockMode::Enforce,
        LockAction::Unlock => LockMode::Ignore,
    };
    if let Some(package) = package {
        let scope = state.authz.package(&actor, project, package).await?;
        let authorized = scope.modify(mode).map_err(|denial| {
            operation_denial(
                denial,
                "update_package_not_authorized",
                "You are not authorized to update this package",
            )
        })?;
        let target = authorized.target();
        let mut spec = state
            .sources
            .package_meta(&target.project, &target.package)
            .await?;
        change_lock(&mut spec.children.flags, action)?;
        let xml = render_package_meta(&target.project, &target.package, &spec)?;
        state
            .sources
            .put_package_meta(
                &target.project,
                &target.package,
                metadata_update(&spec, &xml, login, comment),
            )
            .await?;
    } else {
        let scope = state.authz.project(&actor, project).await?;
        let authorized = scope.modify(mode).map_err(|denial| {
            operation_denial(
                denial,
                "cmd_execution_no_permission",
                "No permission to execute command",
            )
        })?;
        let project = &authorized.target().name;
        let mut spec = state.sources.project_meta(project).await?;
        change_lock(&mut spec.children.flags, action)?;
        let xml = render::project(project, &spec)?;
        state
            .sources
            .put_project_meta(project, metadata_update(&spec, &xml, login, comment))
            .await?;
    }
    finish_write(state, project, tx).await?;
    // source_project_command_controller.rb:48,58 and source_package_command_controller.rb:70.
    Ok(api_ok())
}

fn check_flag_write(
    check_writes: bool,
    schema_v2: bool,
    previous: Option<&[FlagSpec]>,
    proposed: &[FlagSpec],
) -> Result<(), ApiError> {
    if check_writes && schema_v2 {
        return Ok(());
    }
    let previous = previous
        .unwrap_or_default()
        .iter()
        .filter(|flag| flag.kind == FlagKind::Check);
    let proposed = proposed.iter().filter(|flag| flag.kind == FlagKind::Check);
    if !schema_v2 && proposed.clone().next().is_none() && previous.clone().next().is_some() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "flag_schema_outdated",
            "Refresh before saving build flags to avoid removing check rules",
        ));
    }
    if !check_writes && !previous.eq(proposed) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "check_writes_disabled",
            "Changes to check rules are disabled",
        ));
    }
    Ok(())
}

fn change_lock(flags: &mut Vec<FlagSpec>, action: LockAction) -> Result<(), ApiError> {
    match action {
        LockAction::Lock => {
            flags.retain(|flag| {
                flag.kind != FlagKind::Lock || flag.repository.is_some() || flag.arch.is_some()
            });
            flags.push(unscoped(FlagKind::Lock, FlagState::Enable));
        }
        LockAction::Unlock => {
            let had_lock = flags.iter().any(is_lock);
            if !had_lock {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "not_locked",
                    "The target is not locked",
                ));
            }
            flags.retain(|flag| !is_lock(flag));
        }
    }
    Ok(())
}

fn is_lock(flag: &FlagSpec) -> bool {
    flag.kind == FlagKind::Lock && flag.state == FlagState::Enable
}

fn unscoped(kind: FlagKind, state: FlagState) -> FlagSpec {
    FlagSpec {
        kind,
        state,
        repository: None,
        arch: None,
    }
}

fn login(principal: &Principal) -> Result<&Login, ApiError> {
    match principal {
        Principal::User { login, .. } => Ok(login),
        Principal::Anonymous => Err(Denial::Forbidden.into()),
    }
}

fn metadata_update<'a, T>(
    spec: &'a T,
    xml: &'a str,
    login: &'a Login,
    comment: Option<&'a str>,
) -> MetaUpdate<'a, T> {
    MetaUpdate {
        spec,
        xml: xml.as_bytes(),
        user: login,
        comment,
        request_id: None,
    }
}

pub(crate) async fn write_lock(
    state: &AppState,
    project: &ProjectName,
) -> Result<PgTransaction<'static>, ApiError> {
    let mut tx = state.meta_locks.begin().await.map_err(lock_error)?;
    lock_project(&mut tx, project).await?;
    Ok(tx)
}

/// Stabilize the effective signing key, which may be owned by an ancestor.
pub(crate) async fn key_write_lock(
    state: &AppState,
    project: &ProjectName,
) -> Result<PgTransaction<'static>, ApiError> {
    let mut ancestors: Vec<_> = project.parents().collect();
    let Some(root) = ancestors.pop() else {
        return write_lock(state, project).await;
    };
    // Root first so overlapping project chains always acquire locks in the same order.
    let root = root.parse().map_err(ApiError::internal)?;
    let mut tx = write_lock(state, &root).await?;
    for ancestor in ancestors.into_iter().rev() {
        let ancestor = ancestor.parse().map_err(ApiError::internal)?;
        lock_project(&mut tx, &ancestor).await?;
    }
    lock_project(&mut tx, project).await?;
    Ok(tx)
}

pub(crate) async fn lock_project(
    tx: &mut PgTransaction<'_>,
    project: &ProjectName,
) -> Result<(), ApiError> {
    advisory::xact_lock(tx, "source-meta", project.as_str())
        .await
        .map_err(lock_error)
}

fn lock_error(error: sqlx::Error) -> ApiError {
    match &error {
        sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed | sqlx::Error::Io(_) => {}
        // PostgreSQL cancels the advisory lock wait at statement_timeout.
        sqlx::Error::Database(db) if db.code().as_deref() == Some("57014") => {}
        _ => return ApiError::internal(error),
    }
    tracing::warn!(%error, "meta write lock unavailable");
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "service_unavailable",
        "Metadata write lock unavailable",
    )
    .header(header::RETRY_AFTER, HeaderValue::from_static("5"))
}

async fn finish_write(
    state: &AppState,
    project: &ProjectName,
    tx: PgTransaction<'_>,
) -> Result<(), ApiError> {
    // The facade already committed the change. Publish the new generation before
    // releasing the advisory lock so the next writer cannot inherit old facts.
    state.authz.invalidate().await;
    tx.commit().await.map_err(ApiError::internal)?;
    results_changed(state, project.as_str()).await;
    Ok(())
}

fn xml_response(xml: String) -> Response {
    ([(header::CONTENT_TYPE, XML_CONTENT_TYPE)], xml).into_response()
}

fn package_path(
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<(ProjectName, PackageName), ApiError> {
    let Path((project, package)) = path.map_err(|_| invalid("project/package"))?;
    Ok((
        ProjectName::try_from(project).map_err(|_| invalid("project"))?,
        PackageName::try_from(package).map_err(|_| invalid("package"))?,
    ))
}

async fn request_body(request: Request, state: &AppState) -> Result<Bytes, ApiError> {
    Bytes::from_request(request, state).await.map_err(|error| {
        if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiError::body_too_large()
        } else {
            validation_failed("Could not read metadata body")
        }
    })
}

fn check_name<T: Eq>(name: Option<&T>, expected: &T, resource: Schema) -> Result<(), ApiError> {
    if name.is_some_and(|name| name != expected) {
        let (code, summary) = match resource {
            Schema::Project => (
                "project_name_mismatch",
                "project name in xml data does not match resource path component",
            ),
            Schema::Package => (
                "package_name_mismatch",
                "package name in xml data does not match resource path component",
            ),
        };
        return Err(ApiError::new(StatusCode::BAD_REQUEST, code, summary));
    }
    Ok(())
}

fn validation_failed(summary: impl Into<Cow<'static, str>>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "validation_failed", summary)
}

fn project_exists() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "project_exists",
        "The project already exists",
    )
}

fn package_exists() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "package_exists",
        "The package already exists",
    )
}

fn create_project_denial(denial: Denial) -> ApiError {
    operation_denial(
        denial,
        "create_project_no_permission",
        "No permission to create project",
    )
}

fn package_meta_denial(denial: Denial) -> ApiError {
    // OBS compares a String with a Symbol for general write denials, so they
    // fall back to the project update denial.
    operation_denial(
        denial,
        "update_project_not_authorized",
        "You are not authorized to update this project",
    )
}

pub(crate) fn operation_denial(
    denial: Denial,
    code: &'static str,
    summary: &'static str,
) -> ApiError {
    let remap = matches!(denial, Denial::Locked | Denial::Forbidden);
    let error = ApiError::from(denial);
    if remap {
        ApiError::new(StatusCode::FORBIDDEN, code, summary)
    } else {
        error
    }
}
