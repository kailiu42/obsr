use std::{
    collections::{HashMap, hash_map::Entry},
    str,
};

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{
        FromRequest, Path, Query, Request, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::{HeaderValue, StatusCode, header::CACHE_CONTROL},
    response::Response,
    routing::{get, put},
};
use obsr_db::{
    auth::trigger_tokens::{
        NewTriggerToken, PgTriggerTokens, TokenChange, TokenState, TriggerTarget,
        TriggerTokenRepository,
    },
    source::packages::{PackageRepository, PgPackages},
};
use obsr_model::{
    types::{Login, PackageName, ProjectName, TriggerOperation, TriggerTokenId},
    xml::{
        ApiStatus,
        status::{StatusData, StatusItem},
    },
};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgTransaction};
use time::{OffsetDateTime, UtcOffset};

use super::person;
use crate::{
    app::AppState,
    authz::{Denial, Subject},
    error::ApiError,
    trigger, xml,
};

const MASK: &str = "********";

/// Registers the owner-scoped token management routes.
pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/person/{login}/token", get(list).post(create))
        .route("/person/{login}/token/{id}", put(edit).delete(revoke))
}

#[derive(Serialize)]
#[serde(rename = "directory")]
struct TokenDirectory<'a> {
    #[serde(rename = "@count")]
    count: usize,
    #[serde(rename = "entry", skip_serializing_if = "Vec::is_empty")]
    entries: Vec<TokenEntry<'a>>,
}

#[derive(Serialize)]
struct TokenEntry<'a> {
    #[serde(rename = "@id")]
    id: TriggerTokenId,
    #[serde(rename = "@string")]
    masked: &'static str,
    #[serde(rename = "@kind")]
    operation: TriggerOperation,
    #[serde(rename = "@description")]
    description: String,
    #[serde(rename = "@enabled")]
    enabled: bool,
    #[serde(rename = "@triggered_at")]
    triggered_at: String,
    #[serde(rename = "@project", skip_serializing_if = "Option::is_none")]
    project: Option<&'a ProjectName>,
    #[serde(rename = "@package", skip_serializing_if = "Option::is_none")]
    package: Option<&'a PackageName>,
}

async fn list(
    State(state): State<AppState>,
    Extension(actor): Extension<Subject>,
    path: Result<Path<Login>, PathRejection>,
) -> Result<Response, ApiError> {
    let Path(login) = path.map_err(|_| ApiError::missing())?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let owner_id = owner(&mut conn, &actor, &login).await?;
    let tokens = PgTriggerTokens
        .list(&mut conn, owner_id)
        .await
        .map_err(trigger::storage)?;
    let mut package_bindings = HashMap::new();
    let mut project_bindings = HashMap::new();
    for token in &tokens {
        match token.binding {
            Some(TriggerTarget::Package(id)) => {
                if let Entry::Vacant(entry) = package_bindings.entry(id) {
                    entry.insert(trigger::binding(&mut conn, id).await?);
                }
            }
            Some(TriggerTarget::Project(id)) => {
                if let Entry::Vacant(entry) = project_bindings.entry(id) {
                    entry.insert(trigger::project_binding(&mut conn, id).await?);
                }
            }
            None => {}
        }
    }
    drop(conn);

    // Keep rows manageable after deletion or loss of visibility, without
    // exposing the old scope or mistaking a replacement entity for the binding.
    for (&id, binding) in &mut package_bindings {
        if let Some((project, package)) = binding {
            match state.authz.package(&actor, project, package).await {
                Ok(scope) if scope.id() == id => {}
                Ok(_) | Err(Denial::UnknownProject(_) | Denial::UnknownPackage { .. }) => {
                    *binding = None;
                }
                Err(denial) => return Err(denial.into()),
            }
        }
    }
    for (&id, binding) in &mut project_bindings {
        if let Some(project) = binding {
            match state.authz.project(&actor, project).await {
                Ok(scope) if scope.id() == id => {}
                Ok(_) | Err(Denial::UnknownProject(_)) => *binding = None,
                Err(denial) => return Err(denial.into()),
            }
        }
    }
    let entries = tokens
        .into_iter()
        .map(|token| {
            let (project, package) = match token.binding {
                Some(TriggerTarget::Package(id)) => package_bindings
                    .get(&id)
                    .and_then(Option::as_ref)
                    .map_or((None, None), |(project, package)| {
                        (Some(project), Some(package))
                    }),
                Some(TriggerTarget::Project(id)) => {
                    (project_bindings.get(&id).and_then(Option::as_ref), None)
                }
                None => (None, None),
            };
            TokenEntry {
                id: token.id,
                masked: MASK,
                operation: token.operation,
                description: token.description,
                enabled: token.state == TokenState::Enabled,
                triggered_at: token.triggered_at.map_or_else(String::new, timestamp),
                project,
                package,
            }
        })
        .collect::<Vec<_>>();
    xml::response(&TokenDirectory {
        count: entries.len(),
        entries,
    })
}

fn timestamp(at: OffsetDateTime) -> String {
    let at = at.to_offset(UtcOffset::UTC);
    let (hour, minute, second) = at.time().as_hms();
    let date = at.date();
    format!("{date} {hour:02}:{minute:02}:{second:02} UTC")
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateQuery {
    cmd: Option<String>,
    operation: Option<TriggerOperation>,
    project: Option<ProjectName>,
    package: Option<PackageName>,
    #[serde(default)]
    description: String,
}

async fn create(
    State(state): State<AppState>,
    Extension(actor): Extension<Subject>,
    path: Result<Path<Login>, PathRejection>,
    query: Result<Query<CreateQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let Path(login) = path.map_err(|_| ApiError::missing())?;
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    let query = query
        .map(|Query(query)| query)
        .map_err(|_| trigger::bad_request());
    let (secret, id) = create_in(&state, &mut tx, &actor, &login, query).await?;
    tx.commit()
        .await
        .map_err(|err| trigger::storage(err.into()))?;

    let mut response = success(Some((secret, id)))?;
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

pub(crate) async fn create_in(
    state: &AppState,
    tx: &mut PgTransaction<'_>,
    actor: &Subject,
    login: &Login,
    query: Result<CreateQuery, ApiError>,
) -> Result<(String, TriggerTokenId), ApiError> {
    let owner_id = owner(tx, actor, login).await?;
    let keys = state
        .trigger_keys
        .as_ref()
        .ok_or_else(trigger::unavailable)?;
    let query = query?;
    let (operation, binding) = create_target(tx, actor, &query).await?;
    let id = PgTriggerTokens
        .reserve_id(tx)
        .await
        .map_err(trigger::storage)?;
    let (secret, digest, seal) = keys.issue(id, owner_id, operation, binding)?;
    PgTriggerTokens
        .create(
            tx,
            &NewTriggerToken {
                id,
                owner_id,
                operation,
                binding,
                description: &query.description,
                digest,
                seal,
            },
        )
        .await
        .map_err(trigger::storage)?;
    Ok((secret, id))
}

pub(crate) async fn preview_create(
    state: &AppState,
    conn: &mut PgConnection,
    actor: &Subject,
    login: &Login,
    query: &CreateQuery,
) -> Result<TriggerOperation, ApiError> {
    owner(conn, actor, login).await?;
    state
        .trigger_keys
        .as_ref()
        .ok_or_else(trigger::unavailable)?;
    let (operation, _) = create_target(conn, actor, query).await?;
    Ok(operation)
}

async fn create_target(
    conn: &mut PgConnection,
    actor: &Subject,
    query: &CreateQuery,
) -> Result<(TriggerOperation, Option<TriggerTarget>), ApiError> {
    if query.cmd.as_deref().is_some_and(|cmd| cmd != "create") {
        return Err(trigger::bad_request());
    }
    check_description(&query.description)?;
    let operation = query.operation.unwrap_or(TriggerOperation::Runservice);
    let binding = match (operation, &query.project, &query.package) {
        (TriggerOperation::Scmsync, Some(project), None) => Some(TriggerTarget::Project(
            actor.project_snapshot(conn, project).await?.id(),
        )),
        (_, Some(project), Some(package)) => {
            let scope = actor.project_snapshot(conn, project).await?;
            let package = PgPackages
                .get_by_name(conn, scope.id(), package)
                .await
                .map_err(|_| Denial::Unavailable)?
                .ok_or_else(|| Denial::UnknownPackage {
                    project: project.clone(),
                    package: package.clone(),
                })?;
            Some(TriggerTarget::Package(
                scope.package_in(conn, package).await?.id(),
            ))
        }
        (_, None, None) => None,
        _ => return Err(trigger::bad_request()),
    };
    Ok((operation, binding))
}

#[derive(Serialize, Deserialize)]
#[serde(rename = "token")]
struct EditToken {
    #[serde(rename = "@enabled", skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    #[serde(rename = "@description", skip_serializing_if = "Option::is_none")]
    description: Option<String>,
}

async fn edit(
    State(state): State<AppState>,
    Extension(actor): Extension<Subject>,
    path: Result<Path<(Login, TriggerTokenId)>, PathRejection>,
    request: Request,
) -> Result<Response, ApiError> {
    let Path((login, id)) = path.map_err(|_| ApiError::missing())?;
    let body = Bytes::from_request(request, &state).await.map_err(|err| {
        if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiError::body_too_large()
        } else {
            trigger::bad_request()
        }
    })?;
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    let owner_id = owner(&mut tx, &actor, &login).await?;
    let keys = state
        .trigger_keys
        .as_ref()
        .ok_or_else(trigger::unavailable)?;
    let text = str::from_utf8(&body).map_err(|_| trigger::bad_request())?;
    let edit: EditToken =
        obsr_model::xml::from_str_strict(text).map_err(|_| trigger::bad_request())?;
    if edit.enabled.is_none() && edit.description.is_none() {
        return Err(trigger::bad_request());
    }
    if let Some(description) = edit.description.as_deref() {
        check_description(description)?;
    }

    let sealed = PgTriggerTokens
        .sealed(&mut tx, id)
        .await
        .map_err(trigger::storage)?
        .filter(|record| record.token.owner_id == owner_id)
        .ok_or_else(trigger::invalid)?;
    let seal = keys.reseal(&sealed)?;
    // The version check prevents overwriting any edit or revocation since the seal was read.
    PgTriggerTokens
        .reseal(&mut tx, owner_id, id, sealed.token.version, &seal)
        .await
        .map_err(trigger::storage)?;
    if let Some(enabled) = edit.enabled {
        let change = if enabled {
            TokenChange::Enable
        } else {
            TokenChange::Disable
        };
        PgTriggerTokens
            .update(&mut tx, owner_id, id, change)
            .await
            .map_err(trigger::storage)?;
    }
    if let Some(description) = edit.description.as_deref() {
        PgTriggerTokens
            .update(&mut tx, owner_id, id, TokenChange::Describe(description))
            .await
            .map_err(trigger::storage)?;
    }
    tx.commit()
        .await
        .map_err(|err| trigger::storage(err.into()))?;
    success(None)
}

async fn revoke(
    State(state): State<AppState>,
    Extension(actor): Extension<Subject>,
    path: Result<Path<(Login, TriggerTokenId)>, PathRejection>,
) -> Result<Response, ApiError> {
    let Path((login, id)) = path.map_err(|_| ApiError::missing())?;
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    let owner_id = owner(&mut tx, &actor, &login).await?;
    PgTriggerTokens
        .update(&mut tx, owner_id, id, TokenChange::Revoke)
        .await
        .map_err(trigger::storage)?;
    tx.commit()
        .await
        .map_err(|err| trigger::storage(err.into()))?;
    success(None)
}

async fn owner(conn: &mut PgConnection, actor: &Subject, login: &Login) -> Result<i64, ApiError> {
    let user = person::find_user(conn, login).await?;
    if !person::can_edit(actor, &user) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "change_userinfo_no_permission",
            "No permission to manage this user's tokens",
        ));
    }
    Ok(user.id)
}

fn check_description(description: &str) -> Result<(), ApiError> {
    if description.contains('\0') {
        return Err(trigger::bad_request());
    }
    Ok(())
}

fn success(created: Option<(String, TriggerTokenId)>) -> Result<Response, ApiError> {
    let mut items = Vec::with_capacity(if created.is_some() { 3 } else { 1 });
    items.push(StatusItem::Summary("Ok".into()));
    if let Some((token, id)) = created {
        items.extend([
            StatusItem::Data(StatusData {
                name: "token".into(),
                value: token,
            }),
            StatusItem::Data(StatusData {
                name: "id".into(),
                value: id.to_string(),
            }),
        ]);
    }
    xml::response(&ApiStatus {
        code: "ok".into(),
        origin: None,
        items,
    })
}
