//! Package and flavor build artifacts for browser clients.

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, header},
    response::Response,
};
use obsr_model::types::{Arch, FileName, MultibuildName, ProjectName, Prpa, RepoName};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    build::{self, access},
    error::ApiError,
    routes::build::{
        binaries::{byte_range, package_content_type, stream_download},
        check_target,
    },
    source::invalid,
    ui::{UiError, problem::Problem},
};

pub(in crate::ui) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list))
        .routes(routes!(download))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Path)]
struct BinaryPath {
    #[param(value_type = String)]
    project: ProjectName,
    /// Source package or `package:flavor` (not `_repository`).
    #[param(value_type = String)]
    package: MultibuildName,
    #[param(value_type = String)]
    repository: RepoName,
    #[param(value_type = String)]
    arch: Arch,
}

enum Access {
    List,
    Download,
}

impl BinaryPath {
    async fn authorize(
        self,
        state: &AppState,
        principal: &Principal,
        access: Access,
    ) -> Result<(Prpa, MultibuildName, bool), ApiError> {
        let target = Prpa::new(self.project, self.repository, self.arch);
        let subject = state.authz.subject(principal).await?;
        let source = access::source_package(&self.package)?;
        let scope = state
            .authz
            .package(&subject, target.project(), &source)
            .await?;
        if matches!(access, Access::Download) {
            scope
                .project()
                .download_binaries(Some(target.repository()), Some(target.arch()))?;
        }
        check_target(state, scope.project().id(), &target).await?;
        Ok((target, self.package, access::package_source_access(&scope)?))
    }
}

#[derive(Debug, Serialize, ToSchema)]
struct BuildBinary {
    #[schema(value_type = String)]
    filename: FileName,
    /// Size in bytes.
    size: u64,
    /// Modification time in Unix seconds.
    mtime: u64,
}

fn is_artifact(name: &FileName) -> bool {
    // Build control files have separate semantics and aren't downloadable artifacts here.
    !matches!(
        name.as_str(),
        "_buildconfig"
            | "_buildenv"
            | "_buildinfo"
            | "_history"
            | "_jobhistory"
            | "_log"
            | "_repository"
            | "_result"
            | "_statistics"
    )
}

/// List the artifacts of a visible package or build flavor for a configured target.
#[utoipa::path(
    get, operation_id = "listBuildBinaries",
    path = "/ui-api/v1/projects/{project}/packages/{package}/repositories/{repository}/{arch}/binaries",
    params(BinaryPath),
    security((), ("sessionCookie" = [])),
    responses(
        (status = 200, body = [BuildBinary]),
        (status = 404, description = "Package or build target not found",
            body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn list(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(path): Path<BinaryPath>,
) -> Result<Json<Vec<BuildBinary>>, UiError> {
    let (target, package, source_access) = path.authorize(&state, &principal, Access::List).await?;
    let binaries = build::reads(&state)?
        .list_binaries(&target, &package)
        .await?;
    let visible = access::package_filter(source_access, &binaries);
    Ok(Json(
        binaries
            .into_iter()
            .map(|entry| entry.file)
            .filter(|file| is_artifact(&file.filename) && visible(file.filename.as_str()))
            .map(|file| BuildBinary {
                filename: file.filename,
                size: file.size,
                mtime: file.mtime.unix_timestamp().max(0) as u64,
            })
            .collect(),
    ))
}

/// Stream a single package artifact without buffering it in the API.
#[utoipa::path(
    get, operation_id = "downloadBuildBinary",
    path = "/ui-api/v1/projects/{project}/packages/{package}/repositories/{repository}/{arch}/binaries/{filename}",
    params(
        ("project" = String, Path), ("package" = String, Path),
        ("repository" = String, Path), ("arch" = String, Path),
        ("filename" = String, Path, description = "A single artifact filename"),
        ("Range" = Option<String>, Header, description = "A single byte range"),
        ("If-Range" = Option<String>, Header, description = "Conditional ranges are served as full downloads")
    ),
    security((), ("sessionCookie" = [])),
    responses(
        (status = 200, description = "Complete binary",
            content(("application/octet-stream",), ("application/x-rpm",), ("application/x-debian-package",)),
            headers(("Accept-Ranges" = String), ("Content-Length" = u64), ("ETag" = String), ("Last-Modified" = String))),
        (status = 206, description = "Partial binary",
            content(("application/octet-stream",), ("application/x-rpm",), ("application/x-debian-package",)),
            headers(("Accept-Ranges" = String), ("Content-Length" = u64), ("Content-Range" = String),
                ("ETag" = String), ("Last-Modified" = String))),
        (status = 400, description = "Invalid artifact path",
            body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Binary downloading is forbidden for this target",
            body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Binary, package or build target not found",
            body = Problem<'_>, content_type = "application/problem+json"),
        (status = 416, description = "Unsatisfiable range",
            body = Problem<'_>, content_type = "application/problem+json", headers(("Content-Range" = String)))
    )
)]
async fn download(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package, repository, arch, name)): Path<(
        ProjectName,
        MultibuildName,
        RepoName,
        Arch,
        FileName,
    )>,
    headers: HeaderMap,
) -> Result<Response, UiError> {
    if !is_artifact(&name) {
        return Err(invalid("filename").into());
    }
    let (target, package, source_access) = BinaryPath {
        project,
        package,
        repository,
        arch,
    }
    .authorize(&state, &principal, Access::Download)
    .await?;
    if !access::package_file_visible(&state, &target, &package, name.as_str(), source_access)
        .await?
    {
        return Err(ApiError::missing().into());
    }
    let download = build::reads(&state)?
        .open_binary(&target, &package, &name, byte_range(&headers))
        .await?;
    let mut response = stream_download(download, package_content_type(name.as_str()))?;
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox"),
    );
    Ok(response)
}
