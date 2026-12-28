//! Bounded, read-only comparisons of committed package sources.

use axum::{
    Extension, Json,
    extract::{Path, RawQuery, State},
    http::StatusCode,
};
use obsr_backend::source::collaboration::{DiffOptions, SourcePackage};
use obsr_model::types::{PackageName, ProjectName, RevSpec};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    error::ApiError,
    routes::projects::collaboration::read_diff,
    source::{invalid, layers},
    ui::{UiError, problem::Problem},
};

pub(crate) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(diff))
        .routes(routes!(linkdiff))
}

#[derive(Serialize, ToSchema)]
struct PackageDiff {
    old: DiffRevision,
    new: DiffRevision,
    files: Vec<DiffFile>,
}

#[derive(Deserialize, Serialize, ToSchema)]
struct DiffRevision {
    #[serde(rename(deserialize = "@project"))]
    project: String,
    #[serde(rename(deserialize = "@package"))]
    package: String,
    /// Resolved revision number or source digest for an expanded link side.
    #[serde(rename(deserialize = "@rev"))]
    rev: String,
    #[serde(rename(deserialize = "@srcmd5"))]
    srcmd5: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum DiffState {
    Added,
    Deleted,
    Changed,
    Renamed,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct DiffFile {
    state: DiffState,
    #[schema(required)]
    old_name: Option<String>,
    #[schema(required)]
    new_name: Option<String>,
    /// Unified diff text, or null if the comparison has no diff body for this entry.
    #[schema(required)]
    diff: Option<String>,
    binary: bool,
    #[schema(required)]
    lines: Option<u64>,
    #[schema(required)]
    shown: Option<u64>,
    truncated: bool,
}

/// Compare a committed revision with an earlier or explicitly selected revision of the same package.
#[utoipa::path(
    get, path = "/ui-api/v1/projects/{project}/packages/{package}/diff", operation_id = "getPackageDiff",
    params(
        ("project" = String, Path), ("package" = String, Path),
        ("rev" = i64, Query, minimum = 1, description = "Committed target revision"),
        ("orev" = Option<i64>, Query, minimum = 0,
            description = "Baseline revision; defaults to the previous revision. Zero selects the empty tree."),
    ),
    security((), ("sessionCookie" = [])),
    responses(
        (status = 200, body = PackageDiff),
        (status = 400, description = "Invalid query parameter", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Source access denied", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Package or revision not found", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 409, description = "Source inputs changed during comparison", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 413, description = "Source diff exceeds its budget", body = Problem<'_>, content_type = "application/problem+json"),
    )
)]
async fn diff(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package)): Path<(ProjectName, PackageName)>,
    RawQuery(query): RawQuery,
) -> Result<Json<PackageDiff>, UiError> {
    compare(
        &state,
        &principal,
        SourcePackage { project, package },
        query.as_deref(),
        false,
    )
    .await
}

/// Compare a committed package link against the source it links to.
#[utoipa::path(
    get, path = "/ui-api/v1/projects/{project}/packages/{package}/linkdiff", operation_id = "getPackageLinkDiff",
    params(
        ("project" = String, Path), ("package" = String, Path),
        ("rev" = i64, Query, minimum = 1, description = "Committed link revision"),
    ),
    security((), ("sessionCookie" = [])),
    responses(
        (status = 200, body = PackageDiff),
        (status = 400, description = "Invalid query parameter or revision is not a link", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Source access denied", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Package, link source or revision not found", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 409, description = "Source inputs changed during comparison", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 413, description = "Source diff exceeds its budget", body = Problem<'_>, content_type = "application/problem+json"),
    )
)]
async fn linkdiff(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package)): Path<(ProjectName, PackageName)>,
    RawQuery(query): RawQuery,
) -> Result<Json<PackageDiff>, UiError> {
    compare(
        &state,
        &principal,
        SourcePackage { project, package },
        query.as_deref(),
        true,
    )
    .await
}

async fn compare(
    state: &AppState,
    principal: &Principal,
    target: SourcePackage,
    query: Option<&str>,
    link_diff: bool,
) -> Result<Json<PackageDiff>, UiError> {
    let (rev, orev) = revisions(query.unwrap_or_default(), link_diff)?;
    let subject = state.authz.subject_uncached(principal).await?;
    let scope = state
        .authz
        .package(&subject, &target.project, &target.package)
        .await?;
    scope.source_access()?;
    let name = target.package.as_str();
    let base_name = name.split_once(':').map_or(name, |(base, _)| base);
    if matches!(
        base_name,
        "_project" | "_pattern" | "_product" | "_patchinfo"
    ) || layers::is_layer(state, scope.project().id()).await?
    {
        return Err(ApiError::missing().into());
    }

    let rendered = read_diff(
        state,
        &subject,
        DiffOptions {
            new: target,
            old_project: None,
            old_package: None,
            rev: Some(rev),
            orev,
            linkrev: None,
            olinkrev: None,
            link_diff,
            expand: false,
            meta: false,
            missingok: false,
            files: Vec::new(),
            unified: false,
            xml: true,
            file_limit: Some(200),
            tar_limit: Some(16_000),
            with_issues: false,
            only_issues: false,
        },
    )
    .await
    .map_err(diff_error)?;
    let SourceDiffBody::SourceDiff(diff) = quick_xml::de::from_str(&rendered.body)
        .map_err(|_| ApiError::internal("invalid source diff document"))?;
    Ok(Json(PackageDiff {
        old: diff.old,
        new: diff.new,
        files: diff.files.items.into_iter().map(DiffFile::from).collect(),
    }))
}

fn revisions(query: &str, link_diff: bool) -> Result<(RevSpec, Option<RevSpec>), ApiError> {
    let mut rev = None;
    let mut orev = None;
    for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
        let (slot, parameter, minimum) = match name.as_ref() {
            "rev" if rev.is_none() => (&mut rev, "rev", 1),
            "orev" if !link_diff && orev.is_none() => (&mut orev, "orev", 0),
            "rev" => return Err(invalid("rev")),
            "orev" => return Err(invalid("orev")),
            _ => return Err(invalid("query")),
        };
        let number = value
            .parse::<i64>()
            .ok()
            .filter(|n| *n >= minimum && value.bytes().all(|byte| byte.is_ascii_digit()))
            .ok_or_else(|| invalid(parameter))?;
        // Canonical decimal selectors cannot be interpreted as digests or named trees.
        *slot = Some(number.to_string().try_into().map_err(ApiError::internal)?);
    }
    Ok((rev.ok_or_else(|| invalid("rev"))?, orev))
}

fn diff_error(error: ApiError) -> ApiError {
    let status = error.status();
    let (code, summary) = match (status, error.code()) {
        (StatusCode::BAD_REQUEST, "not_link") => ("not_link", "Revision is not a package link"),
        (StatusCode::NOT_FOUND, "unknown_revision" | "revision_not_found") => {
            ("revision_not_found", "Source revision not found")
        }
        (StatusCode::NOT_FOUND, "unknown_project") => {
            ("unknown_project", "Source project not found")
        }
        (StatusCode::NOT_FOUND, "unknown_package") => {
            ("unknown_package", "Source package not found")
        }
        (StatusCode::NOT_FOUND, _) => return ApiError::missing(),
        (StatusCode::FORBIDDEN, _) => (
            "source_access_no_permission",
            "No permission to access source",
        ),
        (StatusCode::CONFLICT, _) => ("stale_revision", "Source inputs changed during comparison"),
        (StatusCode::PAYLOAD_TOO_LARGE, "diff_limit") => {
            ("diff_limit", "Source diff exceeds its budget")
        }
        (StatusCode::PAYLOAD_TOO_LARGE, _) => ("diff_too_large", "Source diff exceeds its budget"),
        (StatusCode::BAD_REQUEST, _) => (
            "invalid_source_diff",
            "Could not compare the selected sources",
        ),
        (StatusCode::SERVICE_UNAVAILABLE, _) => {
            ("source_unavailable", "Source service unavailable")
        }
        _ => return ApiError::internal("source diff failed"),
    };
    ApiError::new(status, code, summary)
}

#[derive(Deserialize)]
enum SourceDiffBody {
    #[serde(rename = "sourcediff")]
    SourceDiff(XmlDiff),
}

#[derive(Deserialize)]
struct XmlDiff {
    old: DiffRevision,
    new: DiffRevision,
    files: XmlFiles,
}

#[derive(Deserialize)]
struct XmlFiles {
    #[serde(rename = "file", default)]
    items: Vec<XmlFile>,
}

#[derive(Deserialize)]
struct XmlFile {
    #[serde(rename = "@state")]
    state: DiffState,
    old: Option<XmlFileName>,
    new: Option<XmlFileName>,
    diff: Option<XmlFileDiff>,
}

#[derive(Deserialize)]
struct XmlFileName {
    #[serde(rename = "@name")]
    name: String,
}

#[derive(Deserialize)]
struct XmlFileDiff {
    #[serde(rename = "@binary", default)]
    binary: bool,
    #[serde(rename = "@lines")]
    lines: u64,
    #[serde(rename = "@shown")]
    shown: Option<u64>,
    #[serde(rename = "$text", default)]
    text: String,
}

impl From<XmlFile> for DiffFile {
    fn from(file: XmlFile) -> Self {
        let mut out = Self {
            state: file.state,
            old_name: file.old.map(|side| side.name),
            new_name: file.new.map(|side| side.name),
            diff: None,
            binary: false,
            lines: None,
            shown: None,
            truncated: false,
        };
        if let Some(diff) = file.diff {
            let shown = diff.shown.unwrap_or(diff.lines);
            out.diff = Some(diff.text);
            out.binary = diff.binary;
            out.lines = Some(diff.lines);
            out.shown = Some(shown);
            out.truncated = shown < diff.lines;
        }
        out
    }
}
