//! Read-only access to the current sealed snapshot, never its private manifest.

use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, header};
use axum::response::{Html, IntoResponse, Response, Result};
use axum::routing::get;
use axum::{Json, Router};
use obsr_db::build::resolve_target;
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_filestore::{PublishedEntry, PublishedListEntry, StoreError, VolumePath};
use obsr_model::types::{FlagKind, FlagState, ProjectName, Prp, Prpa, RepoName};
use obsr_storage_client::routes::{PUBLISHED_PATH, PUBLISHED_ROOT};
use obsr_storage_client::server::auth::ServiceCaller;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;

use crate::download::{internal_error, invalid_path, misdirected, not_found, serve_unindexed};
use crate::state::{RepostoreHandle, RepostoreState};

pub(super) fn routes() -> Router<RepostoreHandle> {
    Router::new()
        .route(PUBLISHED_ROOT, get(internal))
        .route(&format!("{PUBLISHED_ROOT}/"), get(internal))
        .route(PUBLISHED_PATH, get(internal))
        .route("/repositories/{*path}", get(public))
}

#[derive(Deserialize)]
struct InternalPath {
    project: ProjectName,
    repo: RepoName,
    #[serde(default)]
    path: String,
}

enum Audience<'a> {
    Service,
    Public(&'a str),
}

async fn internal(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: Result<Path<InternalPath>, PathRejection>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response> {
    let Path(InternalPath {
        project,
        repo,
        path,
    }) = path.map_err(invalid_path)?;
    serve(
        &state,
        Audience::Service,
        Prp::new(project, repo),
        &path,
        &method,
        &headers,
    )
    .await
}

async fn public(
    State(state): State<RepostoreHandle>,
    path: Result<Path<String>, PathRejection>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response> {
    let Path(path) = path.map_err(|_| not_found())?;
    let (prp, tail) = public_path(&path).ok_or_else(not_found)?;
    serve(
        &state,
        Audience::Public(&path),
        prp,
        tail,
        &method,
        &headers,
    )
    .await
}

// OBS spells project boundaries as `:/` (home:/name:/subproject).
fn public_path(mut path: &str) -> Option<(Prp, &str)> {
    let mut project = String::new();
    loop {
        let (part, rest) = path.split_once('/')?;
        project.push_str(part);
        path = rest;
        if !part.ends_with(':') {
            break;
        }
    }
    let (repo, tail) = path.split_once('/').unwrap_or((path, ""));
    let prp = Prp::new(project.try_into().ok()?, repo.parse().ok()?);
    Some((prp, tail))
}

async fn repository_id(
    state: &RepostoreState,
    audience: &Audience<'_>,
    prp: Prp,
) -> Result<i64, ApiError> {
    // A project name can be reused. Check visibility, placement and identity
    // against one incarnation and release the connection before volume I/O.
    let mut tx = state
        .db
        .pool()
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .map_err(internal_error)?;
    let (project, repo) = prp.into_parts();
    let owner = PgProjects
        .get_by_name(&mut tx, &project)
        .await
        .map_err(internal_error)?
        .ok_or_else(not_found)?;
    if owner.repo_shard_id != state.shard.id.0 {
        return Err(match audience {
            Audience::Service => misdirected(),
            Audience::Public(_) => not_found(),
        });
    }
    let meta = PgProjects
        .load_meta(&mut tx, owner.id)
        .await
        .map_err(internal_error)?;
    if matches!(audience, Audience::Public(_))
        && meta
            .children
            .flags
            .iter()
            .any(|flag| flag.kind == FlagKind::Access && flag.state == FlagState::Disable)
    {
        return Err(not_found());
    }
    // Any configured architecture resolves to the same repository id.
    let arch = meta
        .children
        .repositories
        .into_iter()
        .find(|candidate| candidate.name == repo)
        .and_then(|repository| repository.architectures.into_iter().next())
        .ok_or_else(not_found)?;
    let target = resolve_target(&mut tx, &Prpa::new(project, repo, arch))
        .await
        .map_err(internal_error)?
        .ok_or_else(not_found)?;
    tx.commit().await.map_err(internal_error)?;
    Ok(target.repository_id)
}

fn tree_path(tail: &str) -> Result<Option<VolumePath>, ApiError> {
    if tail.is_empty() {
        return Ok(None);
    }
    let path = tail.strip_suffix('/').unwrap_or(tail);
    if path.contains('\\') || path.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(not_found());
    }
    path.parse().map(Some).map_err(|_| not_found())
}

async fn serve(
    state: &RepostoreState,
    audience: Audience<'_>,
    prp: Prp,
    tail: &str,
    method: &Method,
    headers: &HeaderMap,
) -> Result<Response> {
    let path = tree_path(tail)?;
    let id = repository_id(state, &audience, prp).await?;
    let entry = state
        .volume
        .open_published(id, path.as_ref())
        .await
        .map_err(|error| match error {
            StoreError::NotFound
            | StoreError::InvalidPath
            | StoreError::UnexpectedEntry
            | StoreError::CrossDevice => not_found(),
            other => internal_error(other),
        })?;
    match entry {
        PublishedEntry::Directory(entries) => Ok(match audience {
            Audience::Service => Json(
                entries
                    .into_iter()
                    .map(|entry| v1::PublishedListEntry {
                        name: entry.name,
                        directory: entry.directory,
                        size: entry.size,
                    })
                    .collect::<Vec<_>>(),
            )
            .into_response(),
            Audience::Public(path) => index(path, &entries).into_response(),
        }),
        PublishedEntry::File(reader) => {
            if tail.ends_with('/') {
                return Err(not_found().into());
            }
            let mut response = serve_unindexed(reader, method, headers).await?;
            if tail.starts_with("repodata/repomd.xml") {
                response
                    .headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            }
            Ok(response)
        }
    }
}

fn index(path: &str, entries: &[PublishedListEntry]) -> Html<String> {
    const NAME: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    const PATH: &AsciiSet = &NAME.remove(b'/').remove(b':');

    // Resolve relative links as directory children even without a trailing slash.
    let mut html = String::from(
        "<!doctype html><meta charset=\"utf-8\"><title>Repository</title><base href=\"/repositories/",
    );
    html.extend(utf8_percent_encode(path.trim_end_matches('/'), PATH));
    html.push_str("/\"><ul>\n");
    for entry in entries {
        html.push_str("<li><a href=\"");
        html.extend(utf8_percent_encode(&entry.name, NAME));
        let suffix = if entry.directory { "/" } else { "" };
        html.push_str(suffix);
        html.push_str("\">");
        for ch in entry.name.chars() {
            match ch {
                '&' => html.push_str("&amp;"),
                '<' => html.push_str("&lt;"),
                '>' => html.push_str("&gt;"),
                '"' => html.push_str("&quot;"),
                '\'' => html.push_str("&#39;"),
                _ => html.push(ch),
            }
        }
        html.push_str(suffix);
        html.push_str("</a></li>\n");
    }
    html.push_str("</ul>\n");
    Html(html)
}

#[cfg(test)]
mod tests {
    use proptest::{collection, prop_assert, prop_assert_eq, proptest, sample};

    use super::*;

    proptest! {
        #[test]
        fn nested_projects_keep_repo_and_path_boundaries(
            parts in collection::vec("[a-z][a-z0-9+_-]{0,12}", 1..8),
        ) {
            let path = format!("{}/standard/x86_64/a:b.rpm", parts.join(":/"));
            let (prp, tail) = public_path(&path).expect("valid download path");
            prop_assert_eq!(prp.project().as_str(), parts.join(":"));
            prop_assert_eq!(prp.repository().as_str(), "standard");
            prop_assert_eq!(tail, "x86_64/a:b.rpm");
        }

        #[test]
        fn rejects_unsafe_components_at_any_depth(
            prefix in "([a-z]+/){0,6}",
            bad in sample::select(vec![".", "..", "", "a\0b", "..\\outside", "a\nb"]),
        ) {
            let path = format!("{prefix}{bad}/manifest.json");
            prop_assert!(tree_path(&path).is_err());
        }
    }
}
