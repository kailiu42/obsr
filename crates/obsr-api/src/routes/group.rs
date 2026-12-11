use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{Method, StatusCode, Uri};
use axum::response::Response;
use obsr_db::auth::groups::{Group as StoredGroup, GroupRepository, PgGroups};
use obsr_model::types::{GroupTitle, Login};
use obsr_model::xml::directory::{DirectoryEntry, DirectoryItem};
use obsr_model::xml::group::GroupMembers;
use obsr_model::xml::person::UserRef;
use obsr_model::xml::{Directory, Group};
use serde::Deserialize;
use sqlx::PgConnection;

use super::person;
use crate::app::AppState;
use crate::error::ApiError;
use crate::{cmd, xml};

#[derive(Deserialize)]
pub(super) struct ListQuery {
    login: Option<String>,
    prefix: Option<String>,
}

pub(super) async fn list(
    State(state): State<AppState>,
    query: Result<Query<ListQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let Query(ListQuery { login, prefix }) = query.map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_parameter",
            "Invalid group filters",
        )
    })?;
    let login = login
        .map(Login::try_from)
        .transpose()
        .map_err(|_| ApiError::missing())?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let groups = if let Some(login) = login {
        let mut groups = groups_for(&mut conn, &login).await?;
        if let Some(prefix) = prefix.filter(|prefix| !prefix.is_empty()) {
            // Keep the same literal, ASCII-insensitive semantics as GroupRepository::list.
            groups.retain(|group| {
                group
                    .title
                    .as_str()
                    .as_bytes()
                    .get(..prefix.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
            });
        }
        groups
    } else {
        PgGroups
            .list(&mut conn, prefix.as_deref())
            .await
            .map_err(ApiError::internal)?
    };
    drop(conn);
    directory(groups)
}

pub(super) async fn for_person(
    State(state): State<AppState>,
    login: Result<Path<Login>, PathRejection>,
) -> Result<Response, ApiError> {
    let Path(login) = login.map_err(|_| ApiError::missing())?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let groups = groups_for(&mut conn, &login).await?;
    drop(conn);
    directory(groups)
}

async fn groups_for(conn: &mut PgConnection, login: &Login) -> Result<Vec<StoredGroup>, ApiError> {
    let user = person::find_user(conn, login).await?;
    PgGroups
        .groups_of(conn, user.id)
        .await
        .map_err(ApiError::internal)
}

fn directory(groups: Vec<StoredGroup>) -> Result<Response, ApiError> {
    let count = u32::try_from(groups.len()).map_err(ApiError::internal)?;
    xml::response(&Directory {
        count: Some(count),
        items: groups
            .into_iter()
            .map(|group| {
                DirectoryItem::Entry(DirectoryEntry {
                    name: Some(group.title.into()),
                    ..DirectoryEntry::default()
                })
            })
            .collect(),
        ..Directory::default()
    })
}

pub(super) async fn show(
    State(state): State<AppState>,
    title: Result<Path<GroupTitle>, PathRejection>,
) -> Result<Response, ApiError> {
    let Path(title) = title.map_err(|_| ApiError::missing())?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let group = PgGroups
        .get_by_title(&mut conn, &title)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(ApiError::missing)?;
    let members = PgGroups
        .members_of(&mut conn, group.id)
        .await
        .map_err(ApiError::internal)?;
    drop(conn);
    xml::response(&Group {
        title: group.title,
        email: group.email,
        maintainers: Vec::new(),
        members: GroupMembers {
            persons: members
                .into_iter()
                .map(|user| UserRef { login: user.login })
                .collect(),
        },
    })
}

pub(super) async fn command(method: Method, uri: Uri) -> ApiError {
    cmd::rejection(&method, &uri).unwrap_or_else(ApiError::missing)
}
