//! Browser views of visible projects, packages and checked-in sources.

use axum::{
    Extension, Json,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::StatusCode,
};
use obsr_backend::source::{ReadOptions, SourceServiceError};
use obsr_db::source::{
    meta::{RepositoryPathKind, RepositorySpec},
    packages::{PackageRepository, PackageSummaryQuery, PgPackages},
    projects::{PageLimit, PgProjects, ProjectError, ProjectListQuery, ProjectRepository as _},
    revisions::{PgSources, RevisionSelector, SourceRepository, SourceRevision},
};
use obsr_model::{
    types::{Arch, PackageName, ProjectName},
    xml::directory::{DirectoryEntry, DirectoryItem, DirectoryRevision, DirectorySource, LinkInfo},
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    authz::{LockMode, Subject},
    error::ApiError,
    mcp::PureRead,
    routes::{
        files::{SourceRead, read_directory, read_error},
        projects::package_deletable,
    },
    source::{self, invalid, layers, meta, scm, services::Access},
    ui::UiError,
};

pub(crate) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(projects))
        .routes(routes!(project))
        .routes(routes!(packages))
        .routes(routes!(package))
        .routes(routes!(files))
        .routes(routes!(revisions))
}

#[derive(Deserialize, IntoParams)]
struct ProjectQuery {
    /// Case-insensitive literal substring of the project name or title.
    q: Option<String>,
    /// Include unlisted projects without changing access permissions.
    all: Option<bool>,
    /// The previous page's next_cursor.
    #[param(value_type = Option<String>)]
    cursor: Option<ProjectName>,
    #[param(minimum = 1, maximum = 500, default = 50)]
    limit: Option<u16>,
}

#[derive(Serialize, ToSchema)]
struct SourceSummary {
    name: String,
    title: String,
}

#[derive(Serialize, ToSchema)]
struct ProjectPage {
    items: Vec<SourceSummary>,
    #[schema(required)]
    next_cursor: Option<String>,
}

/// List visible projects in name order.
#[utoipa::path(
    get, path = "/ui-api/v1/projects", operation_id = "listProjects",
    params(ProjectQuery),
    security((), ("sessionCookie" = [])),
    responses((status = 200, body = ProjectPage))
)]
async fn projects(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Query(query): Query<ProjectQuery>,
) -> Result<Json<ProjectPage>, UiError> {
    let limit = PageLimit::new(query.limit.unwrap_or(50)).ok_or_else(|| invalid("limit"))?;
    let subject = state.authz.subject(&principal).await?;
    let settings = if query.all.unwrap_or_default() {
        None
    } else {
        Some(state.authz.settings().await?)
    };
    let filters = ProjectListQuery {
        search: query.q.as_deref(),
        exclude_pattern: settings
            .as_ref()
            .and_then(|s| s.unlisted_projects_filter.as_deref()),
        after: query.cursor.as_ref(),
        limit,
    };
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let page = PgProjects
        .list_visible_page(&mut conn, source::project_viewer(&subject), &filters)
        .await
        .map_err(|error| match error {
            ProjectError::InvalidSearch => invalid("q"),
            _ => ApiError::internal(error),
        })?;
    Ok(Json(ProjectPage {
        items: page
            .items
            .into_iter()
            .map(|row| SourceSummary {
                name: row.name.into(),
                title: row.title,
            })
            .collect(),
        next_cursor: page.next_after.map(Into::into),
    }))
}

#[derive(Serialize, ToSchema)]
pub(super) struct ProjectDetail {
    name: String,
    title: String,
    description: String,
    #[schema(required)]
    url: Option<String>,
    locked: bool,
    /// Strong If-Match value for edits based on this repository list.
    #[schema(required = false)]
    meta_etag: String,
    repositories: Vec<ProjectRepository>,
    permissions: ProjectPermissions,
}

#[derive(Serialize, ToSchema)]
struct ProjectPermissions {
    edit_meta: bool,
    edit_prjconf: bool,
    #[schema(required = false)]
    create_package: bool,
    #[schema(required = false)]
    create_subproject: bool,
    #[schema(required = false)]
    rebuild: bool,
    /// Passes the permission and lock checks; dependencies can still block deletion.
    #[schema(required = false)]
    delete: bool,
}

#[derive(Serialize, ToSchema)]
struct ProjectRepository {
    name: String,
    #[schema(value_type = Vec<String>)]
    archs: Vec<Arch>,
    paths: Vec<RepositoryPath>,
}

#[derive(Serialize, ToSchema)]
struct RepositoryPath {
    project: String,
    repository: String,
}

impl From<RepositorySpec> for ProjectRepository {
    fn from(repo: RepositorySpec) -> Self {
        Self {
            name: repo.name.into(),
            archs: repo.architectures,
            paths: repo
                .paths
                .into_iter()
                .filter(|path| path.kind == RepositoryPathKind::Path)
                .map(|path| {
                    let (project, repository) = path.target.into_parts();
                    RepositoryPath {
                        project: project.into(),
                        repository: repository.into(),
                    }
                })
                .collect(),
        }
    }
}

/// Show a project's metadata, build repositories and available edits.
#[utoipa::path(
    get, path = "/ui-api/v1/projects/{project}", operation_id = "getProject",
    params(("project" = String, Path)),
    security((), ("sessionCookie" = [])),
    responses((status = 200, body = ProjectDetail))
)]
pub(super) async fn project(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
) -> Result<Json<ProjectDetail>, UiError> {
    let subject = state.authz.subject(&principal).await?;
    let scope = state.authz.project(&subject, &project).await?;
    let editable = scope.modify(LockMode::Enforce).is_ok();
    let create_package =
        scope.check_create_package().is_ok() && !scm::is_managed(&state, scope.id(), None).await?;
    let meta = state.sources.project_meta(&project).await?;
    Ok(Json(ProjectDetail {
        meta_etag: meta::etag(&meta::render::project(&project, &meta)?),
        name: project.into(),
        title: meta.fields.title,
        description: meta.fields.description,
        url: meta.fields.url,
        locked: scope.locked(),
        repositories: meta
            .children
            .repositories
            .into_iter()
            .map(Into::into)
            .collect(),
        permissions: ProjectPermissions {
            edit_meta: editable,
            edit_prjconf: editable,
            create_package,
            create_subproject: scope.can_create_subproject(),
            rebuild: editable,
            delete: editable,
        },
    }))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct PackageQuery {
    /// Case-insensitive literal substring of the package name or title. Blank means no filter.
    q: Option<String>,
    /// Maximum number of packages to return in a page.
    #[param(minimum = 1, maximum = 500, default = 50)]
    limit: Option<u16>,
    /// Number of matching packages to skip.
    #[param(minimum = 0, default = 0)]
    offset: Option<i64>,
}

#[derive(Serialize, ToSchema)]
struct PackageList {
    items: Vec<SourceSummary>,
    /// Number of matching live packages before pagination. Omitted without pagination.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = i64, required = false)]
    total: Option<i64>,
    /// Number of live packages before filtering or pagination. Omitted without pagination.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = i64, required = false)]
    project_total: Option<i64>,
}

/// List live packages in a visible project.
///
/// Providing q, limit or offset enables pagination. Without them, returns all live packages.
#[utoipa::path(
    get, path = "/ui-api/v1/projects/{project}/packages", operation_id = "listPackages",
    params(("project" = String, Path), PackageQuery),
    security((), ("sessionCookie" = [])),
    responses((status = 200, body = PackageList))
)]
async fn packages(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    query: Result<Query<PackageQuery>, QueryRejection>,
) -> Result<Json<PackageList>, UiError> {
    let subject = state.authz.subject(&principal).await?;
    let scope = state.authz.project(&subject, &project).await?;
    let Query(PackageQuery { q, limit, offset }) =
        query.map_err(|_| invalid("package list query"))?;
    let page = if q.is_some() || limit.is_some() || offset.is_some() {
        let limit = PageLimit::new(limit.unwrap_or(50)).ok_or_else(|| invalid("limit"))?;
        let offset = offset.unwrap_or(0);
        if offset < 0 {
            return Err(invalid("offset").into());
        }
        let q = q.as_deref();
        if q.is_some_and(|q| q.contains('\0')) {
            return Err(invalid("q").into());
        }
        Some(PackageSummaryQuery { q, limit, offset })
    } else {
        None
    };

    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let (rows, total, project_total) = if let Some(query) = page {
        let page = PgPackages
            .list_summaries_page(&mut conn, scope.id(), query)
            .await
            .map_err(ApiError::internal)?;
        (page.items, Some(page.total), Some(page.project_total))
    } else {
        let rows = PgPackages
            .list_summaries(&mut conn, scope.id())
            .await
            .map_err(ApiError::internal)?;
        (rows, None, None)
    };
    Ok(Json(PackageList {
        items: rows
            .into_iter()
            .map(|row| SourceSummary {
                name: row.name.into(),
                title: row.title,
            })
            .collect(),
        total,
        project_total,
    }))
}

#[derive(Serialize, ToSchema)]
pub(super) struct PackageDetail {
    name: String,
    title: String,
    description: String,
    #[schema(required)]
    url: Option<String>,
    #[schema(required)]
    current: Option<Revision>,
    #[schema(required)]
    linkinfo: Option<SourceLink>,
    permissions: PackagePermissions,
}

#[derive(Serialize, ToSchema)]
struct PackagePermissions {
    edit_meta: bool,
    source_access: bool,
    #[schema(required = false)]
    edit_sources: bool,
    /// Allows rebuild, abort, restart and wipe operations; does not indicate build state.
    #[schema(required = false)]
    rebuild: bool,
    /// Passes the permission and lock checks; dependencies can still block deletion.
    #[schema(required = false)]
    delete: bool,
}

#[derive(Serialize, ToSchema)]
pub(super) struct Revision {
    rev: u64,
    #[schema(required)]
    vrev: Option<String>,
    srcmd5: String,
    #[schema(required)]
    version: Option<String>,
    /// Commit time in Unix seconds.
    time: i64,
    user: String,
    #[schema(required)]
    comment: Option<String>,
}

impl From<SourceRevision> for Revision {
    fn from(row: SourceRevision) -> Self {
        Self {
            rev: row.rev.get(),
            vrev: row.vrev.map(Into::into),
            srcmd5: row.srcmd5.into(),
            version: row.version,
            time: row.time.unix_timestamp(),
            user: row.user_login.into(),
            comment: row.comment,
        }
    }
}

#[derive(Serialize, ToSchema)]
struct SourceLink {
    project: Option<String>,
    package: Option<String>,
    rev: Option<String>,
    #[schema(value_type = Option<String>)]
    srcmd5: Option<DirectorySource>,
    baserev: Option<String>,
    missingok: Option<bool>,
    xsrcmd5: Option<String>,
    lsrcmd5: Option<String>,
    error: Option<String>,
}

impl From<LinkInfo> for SourceLink {
    fn from(info: LinkInfo) -> Self {
        Self {
            project: info.project.map(Into::into),
            package: info.package.map(Into::into),
            rev: info.rev.map(Into::into),
            srcmd5: info.srcmd5,
            baserev: info.baserev.map(Into::into),
            missingok: info.missingok,
            xsrcmd5: info.xsrcmd5.map(Into::into),
            lsrcmd5: info.lsrcmd5.map(Into::into),
            error: info.error,
        }
    }
}

/// Show package metadata and, if readable, the latest committed revision.
#[utoipa::path(
    get, path = "/ui-api/v1/projects/{project}/packages/{package}", operation_id = "getPackage",
    params(("project" = String, Path), ("package" = String, Path)),
    security((), ("sessionCookie" = [])),
    responses((status = 200, body = PackageDetail))
)]
pub(super) async fn package(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package)): Path<(ProjectName, PackageName)>,
    pure: Option<Extension<PureRead>>,
) -> Result<Json<PackageDetail>, UiError> {
    let subject = state.authz.subject(&principal).await?;
    let scope = state.authz.package(&subject, &project, &package).await?;
    let meta = state.sources.package_meta(&project, &package).await?;
    let layer = layers::is_layer(&state, scope.project().id()).await?;
    let source_access = if layer {
        scope.project().source_access().is_ok()
    } else {
        scope.source_access().is_ok()
    };
    let editable = scope.modify(LockMode::Enforce).is_ok();
    let writable =
        editable && !scm::is_managed(&state, scope.project().id(), Some(scope.id())).await?;
    let (current, linkinfo) = if source_access && !layer {
        current_source(
            &state,
            &subject,
            &project,
            &package,
            scope.id(),
            pure.is_some(),
        )
        .await?
    } else {
        (None, None)
    };
    let delete = writable && package_deletable(&package);
    Ok(Json(PackageDetail {
        name: package.into(),
        title: meta.fields.title,
        description: meta.fields.description,
        url: meta.fields.url,
        current,
        linkinfo,
        permissions: PackagePermissions {
            edit_meta: editable,
            source_access,
            edit_sources: writable && source_access,
            rebuild: editable || scope.project().modify(LockMode::Enforce).is_ok(),
            delete,
        },
    }))
}

async fn current_source(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    package: &PackageName,
    package_id: i64,
    pure: bool,
) -> Result<(Option<Revision>, Option<SourceLink>), ApiError> {
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let Some(head) = PgSources
        .get_revision(&mut conn, package_id, RevisionSelector::Latest)
        .await
        .map_err(SourceServiceError::from)?
    else {
        return Ok((None, None));
    };
    // An ordinary package needs no srcstore round trip for a metadata view.
    let linked = PgSources
        .get_tree(&mut conn, package_id, &head.srcmd5)
        .await
        .map_err(SourceServiceError::from)?
        .is_some_and(|tree| tree.iter().any(|entry| entry.name() == "_link"));
    drop(conn);
    if !linked {
        return Ok((Some(head.into()), None));
    }
    // Pin the link to this commit even if there is a staged upload or a new head.
    let rev = head.rev.to_string();
    let directory = if pure {
        let options = ReadOptions {
            rev: Some(rev.try_into().map_err(ApiError::internal)?),
            ..ReadOptions::default()
        };
        state
            .sources
            .list_files_pure(project, package, &options, &Access::new(state, subject))
            .await
            .map(|result| result.directory)
            .map_err(read_error)
    } else {
        let selection = SourceRead {
            rev: Some(rev),
            options: ReadOptions::default(),
        };
        read_directory(state, subject, project, package, selection, read_error).await
    };
    let linkinfo = match directory {
        Ok(directory) => directory.items.into_iter().find_map(|item| match item {
            DirectoryItem::LinkInfo(mut info) => {
                if pure && let Some(error) = &mut info.error {
                    info.xsrcmd5 = None;
                    "Could not expand source link".clone_into(error);
                }
                Some(info.into())
            }
            _ => None,
        }),
        // A protected link target must not hide the referring package's own metadata.
        Err(error)
            if matches!(
                error.status(),
                StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
            ) =>
        {
            None
        }
        Err(error) => return Err(error),
    };
    Ok((Some(head.into()), linkinfo))
}

#[derive(Deserialize, IntoParams)]
pub(super) struct FileQuery {
    /// A revision number, digest or named source tree; for a layer, a Git commit or latest.
    rev: Option<String>,
    /// Resolve source links.
    expand: Option<bool>,
}

impl FileQuery {
    pub(super) fn selection(self) -> SourceRead {
        SourceRead {
            rev: self.rev,
            options: ReadOptions {
                expand: self.expand.unwrap_or_default(),
                ..ReadOptions::default()
            },
        }
    }
}

#[derive(Serialize, ToSchema)]
struct SourceFiles {
    #[schema(value_type = Option<String>, required)]
    rev: Option<DirectoryRevision>,
    #[schema(required)]
    vrev: Option<String>,
    #[schema(value_type = String)]
    srcmd5: DirectorySource,
    #[serde(skip_serializing_if = "Option::is_none")]
    linkinfo: Option<SourceLink>,
    files: Vec<SourceFile>,
}

#[derive(Serialize, ToSchema)]
pub(super) struct SourceFile {
    name: String,
    md5: String,
    size: u64,
    /// Modification time in Unix seconds.
    mtime: u64,
}

impl TryFrom<DirectoryEntry> for SourceFile {
    type Error = ApiError;

    fn try_from(entry: DirectoryEntry) -> Result<Self, Self::Error> {
        let (Some(name), Some(md5), Some(size), Some(mtime)) =
            (entry.name, entry.md5, entry.size, entry.mtime)
        else {
            return Err(ApiError::internal("incomplete source file entry"));
        };
        Ok(Self {
            name,
            md5: md5.into(),
            size,
            mtime,
        })
    }
}

/// List files in the selected source tree.
#[utoipa::path(
    get, path = "/ui-api/v1/projects/{project}/packages/{package}/files", operation_id = "listFiles",
    params(("project" = String, Path), ("package" = String, Path), FileQuery),
    security((), ("sessionCookie" = [])),
    responses((status = 200, body = SourceFiles))
)]
async fn files(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package)): Path<(ProjectName, PackageName)>,
    Query(query): Query<FileQuery>,
) -> Result<Json<SourceFiles>, UiError> {
    let subject = state.authz.subject(&principal).await?;
    state
        .authz
        .package(&subject, &project, &package)
        .await?
        .source_access()?;
    let directory = read_directory(
        &state,
        &subject,
        &project,
        &package,
        query.selection(),
        read_error,
    )
    .await?;
    let mut files = Vec::with_capacity(directory.items.len());
    let mut linkinfo = None;
    for item in directory.items {
        match item {
            DirectoryItem::Entry(entry) => files.push(entry.try_into()?),
            DirectoryItem::LinkInfo(info) => linkinfo = Some(info.into()),
            _ => {}
        }
    }
    Ok(Json(SourceFiles {
        rev: directory.rev,
        vrev: directory.vrev.map(Into::into),
        srcmd5: directory
            .srcmd5
            .ok_or_else(|| ApiError::internal("source listing without identity"))?,
        linkinfo,
        files,
    }))
}

#[derive(Deserialize, IntoParams)]
struct RevisionQuery {
    /// Return only revisions strictly older than this revision number.
    before: Option<u64>,
    #[param(minimum = 1, maximum = 500, default = 50)]
    limit: Option<usize>,
}

#[derive(Serialize, ToSchema)]
struct RevisionPage {
    items: Vec<Revision>,
    #[schema(required)]
    next_before: Option<u64>,
}

/// List committed source revisions, newest first.
#[utoipa::path(
    get, path = "/ui-api/v1/projects/{project}/packages/{package}/revisions", operation_id = "listRevisions",
    params(("project" = String, Path), ("package" = String, Path), RevisionQuery),
    security((), ("sessionCookie" = [])),
    responses((status = 200, body = RevisionPage))
)]
async fn revisions(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package)): Path<(ProjectName, PackageName)>,
    Query(query): Query<RevisionQuery>,
) -> Result<Json<RevisionPage>, UiError> {
    let limit = match query.limit.unwrap_or(50) {
        size @ 1..=500 => size,
        _ => return Err(invalid("limit").into()),
    };
    let subject = state.authz.subject(&principal).await?;
    let scope = state.authz.package(&subject, &project, &package).await?;
    scope.source_access()?;
    if layers::is_layer(&state, scope.project().id()).await? {
        scope.project().source_access()?;
        return Ok(Json(RevisionPage {
            items: Vec::new(),
            next_before: None,
        }));
    }
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let rows = PgSources
        .history(&mut conn, scope.id())
        .await
        .map_err(SourceServiceError::from)?;
    drop(conn);
    let end = query.before.map_or(rows.len(), |before| {
        rows.partition_point(|row| row.rev.get() < before)
    });
    let start = end.saturating_sub(limit);
    let next_before = (start > 0).then(|| rows[start].rev.get());
    let items = rows
        .into_iter()
        .take(end)
        .skip(start)
        .rev()
        .map(Into::into)
        .collect();
    Ok(Json(RevisionPage { items, next_before }))
}
