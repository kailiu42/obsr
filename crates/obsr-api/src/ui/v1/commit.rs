//! Stream source files and create revisions from uploaded blobs.

use std::collections::{BTreeMap, btree_map::Entry};

use axum::{
    Extension, Json,
    extract::{Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use obsr_backend::source::{
    CommitEntry, CommitOptions, CommitTarget, FileListCommit, ReadOptions, SourceServiceError,
    UploadFile, UploadTarget,
};
use obsr_db::source::revisions::{PgSources, RevisionSelector, SourceRepository, TreeEntry};
use obsr_model::{
    types::{FileName, Login, Md5, PackageName, ProjectName, Rev},
    xml::directory::{DirectoryItem, DirectoryRevision},
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    authz::{Authorized, LockMode, ModifyPackage, Subject},
    error::ApiError,
    routes::files::{
        authorize_stored_link, byte_range, check_upload_name, download_response, file_name,
        open_source_file, read_error, upload_stream, validate_stored_service,
    },
    source::{meta::write_lock, services},
    ui::{UiError, problem::Problem},
};

use super::sources::{FileQuery, Revision, SourceFile};

const FILE: &str = "/ui-api/v1/projects/{project}/packages/{package}/files/{file}";
const BLOB: &str = "/ui-api/v1/projects/{project}/packages/{package}/blobs/{file}";
const COMMITS: &str = "/ui-api/v1/projects/{project}/packages/{package}/commits";
const MAX_CHANGES: usize = 1_000;

pub(crate) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_source_file))
        .routes(routes!(commit_sources))
}

pub(crate) fn uploads() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(upload_source_blob))
}

/// Stream a source file from the selected revision.
#[utoipa::path(
    get, path = FILE, operation_id = "getSourceFile",
    params(
        ("project" = String, Path), ("package" = String, Path), ("file" = String, Path),
        FileQuery, ("Range" = Option<String>, Header, description = "A single byte range")
    ),
    security((), ("sessionCookie" = [])),
    responses(
        (status = 200, content_type = "application/octet-stream", headers(("ETag" = String))),
        (status = 206, content_type = "application/octet-stream",
            headers(("ETag" = String), ("Content-Range" = String))),
        (status = 416, description = "Unsatisfiable range", body = Problem<'_>,
            content_type = "application/problem+json", headers(("Content-Range" = String)))
    )
)]
async fn get_source_file(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package, file)): Path<(ProjectName, PackageName, String)>,
    Query(query): Query<FileQuery>,
    headers: HeaderMap,
) -> Result<Response, UiError> {
    let subject = state.authz.subject(&principal).await?;
    state
        .authz
        .package(&subject, &project, &package)
        .await?
        .source_access()?;
    let name = file_name(file)?;
    let options = ReadOptions {
        rev: query.rev,
        expand: query.expand.unwrap_or_default(),
        ..ReadOptions::default()
    };
    let download = open_source_file(
        &state,
        &subject,
        (&project, &package, &name),
        options,
        byte_range(&headers),
        read_error,
    )
    .await?;
    let mut response = download_response(download)?;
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

#[derive(Debug, Serialize, ToSchema)]
struct SourceBlob {
    md5: String,
    sha256: String,
    size: u64,
}

/// Upload a source blob without changing the checked-in files.
#[utoipa::path(
    put, path = BLOB, operation_id = "uploadSourceBlob",
    params(
        ("project" = String, Path), ("package" = String, Path), ("file" = String, Path),
        ("X-CSRF-Token" = String, Header)
    ),
    security(("sessionCookie" = [])),
    request_body(content_type = "application/octet-stream"),
    responses(
        (status = 200, body = SourceBlob),
        (status = 413, description = "Source blob exceeds the size limit", body = Problem<'_>,
            content_type = "application/problem+json")
    )
)]
async fn upload_source_blob(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package, file)): Path<(ProjectName, PackageName, String)>,
    request: Request,
) -> Result<Json<SourceBlob>, UiError> {
    let user = login(&principal)?;
    let subject = state.authz.subject(&principal).await?;
    let authorized = authorize_write(&state, &subject, &project, &package).await?;
    let target = authorized.target();
    let name = file_name(file)?;
    check_upload_name(&name)?;
    let stream = upload_stream(&state, &subject, target, &name, request).await?;
    let upload = UploadFile {
        name: &name,
        target: UploadTarget::Repository,
        digest: None,
        commit: CommitOptions {
            user,
            comment: None,
            request_id: None,
            expected_rev: None,
            deferred: Default::default(),
        },
    };
    let result = state
        .sources
        .upload_file_authorized(
            &target.project,
            &target.package,
            upload,
            stream,
            &services::Access::new(&state, &subject),
        )
        .await?;
    Ok(Json(SourceBlob {
        md5: result.blob.md5.into(),
        sha256: result.blob.sha256.into(),
        size: result.blob.size,
    }))
}

#[derive(Debug, Deserialize, ToSchema)]
struct SourceUpsert {
    #[schema(value_type = String)]
    name: FileName,
    #[schema(value_type = String, pattern = "^[0-9a-f]{32}$")]
    md5: Md5,
}

#[derive(Debug, Deserialize, ToSchema)]
struct SourceCommit {
    /// The checked-in base revision, or zero for an empty history.
    base_rev: u64,
    comment: Option<String>,
    /// Files to add or update; upsert and delete may contain at most 1,000 entries in total.
    upsert: Vec<SourceUpsert>,
    #[schema(value_type = Vec<String>)]
    delete: Vec<FileName>,
}

#[derive(Serialize, ToSchema)]
struct CommittedSources {
    revision: Revision,
    files: Vec<SourceFile>,
}

/// Apply edits to the checked-in source tree and create a revision.
#[utoipa::path(
    post, path = COMMITS, operation_id = "commitSources",
    params(
        ("project" = String, Path), ("package" = String, Path), ("X-CSRF-Token" = String, Header)
    ),
    security(("sessionCookie" = [])),
    request_body = SourceCommit,
    responses(
        (status = 200, body = CommittedSources),
        (status = 400, description = "Invalid edits or missing file content", body = Problem<'_>,
            content_type = "application/problem+json"),
        (status = 409, description = "stale_revision: reload the checked-in files. upload_pending: commit or discard the pending XML upload before retrying; reloading alone will not resolve it.", body = Problem<'_>,
            content_type = "application/problem+json")
    )
)]
async fn commit_sources(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package)): Path<(ProjectName, PackageName)>,
    Json(edit): Json<SourceCommit>,
) -> Result<Json<CommittedSources>, UiError> {
    let user = login(&principal)?;
    // Keep the authorized incarnation stable through the name-based commit.
    let metadata = write_lock(&state, &project).await?;
    let subject = state.authz.subject_uncached(&principal).await?;
    let authorized = authorize_write(&state, &subject, &project, &package).await?;
    let target = authorized.target();
    let SourceCommit {
        base_rev,
        comment,
        upsert,
        delete,
    } = edit;
    let base_rev = Rev::new(base_rev);
    let edits = checked_edits(upsert, delete)?;
    let upserts_link = edits.get("_link").is_some_and(Option::is_some);
    let upserts_service = edits.get("_service").is_some_and(Option::is_some);
    let base = base_tree(&state, target.id, base_rev).await?;
    let entries = apply_edits(base, edits)?;
    if upserts_link
        && let Some(link) = entries.iter().find(|entry| entry.name.as_str() == "_link")
        && !authorize_stored_link(&state, &subject, target, &link.name, &link.md5).await?
    {
        // Do not submit a link whose content could show up after authorization.
        return Err(missing_content([link.name.as_str()]).into());
    }
    if upserts_service
        && let Some(service) = entries
            .iter()
            .find(|entry| entry.name.as_str() == "_service")
        && !validate_stored_service(&state, target, &service.name, &service.md5).await?
    {
        return Err(missing_content([service.name.as_str()]).into());
    }
    let request = FileListCommit {
        entries,
        validate: false,
        target: CommitTarget::Revision,
        commit: CommitOptions {
            user,
            comment: comment.as_deref(),
            request_id: None,
            expected_rev: Some(base_rev),
            deferred: Default::default(),
        },
    };
    let directory = state
        .sources
        .commit_filelist_authorized(
            &target.project,
            &target.package,
            request,
            &services::Access::new(&state, &subject),
        )
        .await
        .map_err(|error| match error.code.as_str() {
            "stale_revision" => stale_revision(),
            "upload_pending" => ApiError::new(
                StatusCode::CONFLICT,
                "upload_pending",
                "Commit or discard the pending XML upload before retrying.",
            ),
            _ => services::error(error),
        })?;
    if directory.error.as_deref() == Some("missing") {
        return Err(
            missing_content(directory.items.iter().filter_map(|item| match item {
                DirectoryItem::Entry(entry) => entry.name.as_deref(),
                _ => None,
            }))
            .into(),
        );
    }
    let Some(DirectoryRevision::Revision(rev)) = directory.rev else {
        return Err(ApiError::internal("source commit did not return a revision").into());
    };
    let number = rev
        .as_str()
        .parse()
        .map(Rev::new)
        .map_err(ApiError::internal)?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let revision = PgSources
        .get_revision(&mut conn, target.id, RevisionSelector::Number(number))
        .await
        .map_err(SourceServiceError::from)?
        .ok_or_else(|| ApiError::internal("committed source revision disappeared"))?;
    drop(conn);
    drop(metadata);
    let files = directory
        .items
        .into_iter()
        .filter_map(|item| match item {
            DirectoryItem::Entry(entry) => Some(SourceFile::try_from(entry)),
            _ => None,
        })
        .collect::<Result<_, _>>()?;
    Ok(Json(CommittedSources {
        revision: revision.into(),
        files,
    }))
}

fn login(principal: &Principal) -> Result<&Login, ApiError> {
    match principal {
        Principal::User { login, .. } => Ok(login),
        Principal::Anonymous => Err(ApiError::authentication_required()),
    }
}

async fn authorize_write(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    package: &PackageName,
) -> Result<Authorized<ModifyPackage>, ApiError> {
    let scope = state.authz.package(subject, project, package).await?;
    scope.source_access()?;
    Ok(scope.modify(LockMode::Enforce)?)
}

fn checked_edits(
    upsert: Vec<SourceUpsert>,
    delete: Vec<FileName>,
) -> Result<BTreeMap<FileName, Option<Md5>>, ApiError> {
    let count = upsert.len() + delete.len();
    if count == 0 {
        return Err(empty_commit());
    }
    if count > MAX_CHANGES {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "too_many_files",
            format!("A commit can change at most {MAX_CHANGES} files"),
        ));
    }
    let mut edits = BTreeMap::new();
    for (name, md5) in upsert
        .into_iter()
        .map(|file| (file.name, Some(file.md5)))
        .chain(delete.into_iter().map(|name| (name, None)))
    {
        check_upload_name(&name)?;
        if name.as_str().starts_with("_service:") {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "file_read_only",
                format!("file '{name}' is read-only"),
            ));
        }
        match edits.entry(name) {
            Entry::Vacant(entry) => {
                entry.insert(md5);
            }
            Entry::Occupied(entry) => {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "duplicate_file",
                    format!("duplicate file: {}", entry.key()),
                ));
            }
        }
    }
    Ok(edits)
}

async fn base_tree(
    state: &AppState,
    package_id: i64,
    base_rev: Rev,
) -> Result<Vec<TreeEntry>, ApiError> {
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let head = PgSources
        .get_revision(&mut conn, package_id, RevisionSelector::Latest)
        .await
        .map_err(SourceServiceError::from)?;
    // Read the raw committed tree, never the staging tree or the linked files.
    let Some(head) = head else {
        return if base_rev.get() == 0 {
            Ok(Vec::new())
        } else {
            Err(stale_revision())
        };
    };
    if head.rev != base_rev {
        return Err(stale_revision());
    }
    PgSources
        .get_tree(&mut conn, package_id, &head.srcmd5)
        .await
        .map_err(SourceServiceError::from)?
        .ok_or_else(|| ApiError::internal("committed source tree disappeared"))
}

fn apply_edits(
    base: Vec<TreeEntry>,
    mut edits: BTreeMap<FileName, Option<Md5>>,
) -> Result<Vec<CommitEntry>, ApiError> {
    let mut files = Vec::with_capacity(base.len() + edits.len());
    let mut changed = false;
    for entry in base {
        let TreeEntry::File { name, md5, .. } = entry else {
            continue;
        };
        let md5 = match edits.remove(&name) {
            Some(Some(new)) => {
                changed |= new != md5;
                new
            }
            Some(None) => {
                changed = true;
                continue;
            }
            None => md5,
        };
        files.push(CommitEntry {
            name,
            md5,
            hash: None,
        });
    }
    for (name, md5) in edits {
        let Some(md5) = md5 else {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "unknown_file",
                format!("file '{name}' does not exist"),
            ));
        };
        changed = true;
        files.push(CommitEntry {
            name,
            md5,
            hash: None,
        });
    }
    if !changed {
        return Err(empty_commit());
    }
    Ok(files)
}

fn empty_commit() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "empty_commit", "No source changes")
}

fn stale_revision() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "stale_revision",
        "The checked-in revision has changed. Reload the source files before committing.",
    )
}

fn missing_content<'a>(names: impl IntoIterator<Item = &'a str>) -> ApiError {
    let names: Vec<_> = names.into_iter().collect();
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "missing_file_content",
        format!("Missing file content: {}", names.join(", ")),
    )
}
