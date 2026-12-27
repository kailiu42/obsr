//! Planning shared by browser and OBS XML clients.

mod read;

pub(crate) use read::*;

use axum::http::StatusCode;
use obsr_db::{
    events::{self, NewEvent},
    source::projects::{PgProjects, ProjectError, ProjectRepository},
    yocto::{plans, projects, views},
};
use obsr_model::{
    events::{EventPayload, YoctoPlanRequestedV1},
    types::{Arch, ProjectName, RepoName},
    yocto::YoctoRole,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    app::AppState,
    auth::Principal,
    authz::{Denial, LockMode},
    error::ApiError,
    source::{invalid, yocto},
};

#[derive(Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = YoctoPlanScope)]
pub(crate) struct PlanScope {
    #[schema(value_type = Option<String>)]
    pub(crate) repository: Option<RepoName>,
    #[schema(value_type = Option<String>)]
    pub(crate) arch: Option<Arch>,
}

#[derive(Serialize, ToSchema)]
#[schema(as = YoctoRequestedPlan)]
pub(crate) struct RequestedPlan {
    pub(crate) repository: String,
    pub(crate) arch: String,
    pub(crate) generation: i64,
}

pub(crate) async fn request(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    selection: &PlanScope,
) -> Result<Vec<RequestedPlan>, ApiError> {
    let mut tx = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await
        .map_err(ApiError::internal)?;
    sqlx::query("SET LOCAL lock_timeout = '5s'")
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
    let actor = yocto::write_actor(&mut tx, principal).await?;
    let scope = actor.project_snapshot(&mut tx, project).await?;
    let id = scope.modify(LockMode::Enforce)?.target().id;
    let locked = PgProjects
        .lock(&mut tx, id)
        .await
        .map_err(|error| match error {
            ProjectError::NotFound => Denial::UnknownProject(project.clone()).into(),
            error => ApiError::internal(error),
        })?;
    let actor = yocto::write_actor(&mut tx, principal).await?;
    let (scope, repositories) = actor.project_in(&mut tx, locked).await?;
    let id = scope.modify(LockMode::Enforce)?.target().id;
    require_role(&mut tx, id, YoctoRole::Composition).await?;

    let mut targets = views::targets(
        &mut tx,
        id,
        selection.repository.as_ref(),
        selection.arch.as_ref(),
    )
    .await
    .map_err(ApiError::internal)?;
    if targets.is_empty() {
        let bad_repo = selection
            .repository
            .as_ref()
            .is_some_and(|repository| !repositories.iter().any(|spec| &spec.name == repository));
        return Err(invalid(if bad_repo {
            "repository"
        } else if selection.arch.is_some() {
            "arch"
        } else {
            "target"
        }));
    }
    // All fan-out requests acquire target locks in the same order.
    targets.sort_unstable_by(|a, b| {
        (a.target.repository_id, &a.target.arch).cmp(&(b.target.repository_id, &b.target.arch))
    });
    let mut requested = Vec::with_capacity(targets.len());
    for row in targets {
        let generation = plans::request(&mut tx, &row.target)
            .await
            .map_err(ApiError::internal)?;
        requested.push(RequestedPlan {
            repository: row.repository.to_string(),
            arch: row.target.arch.to_string(),
            generation,
        });
    }

    let mut event = YoctoPlanRequestedV1::new(project.clone());
    event.repository.clone_from(&selection.repository);
    event.arch.clone_from(&selection.arch);
    let payload = serde_json::to_value(event).map_err(ApiError::internal)?;
    events::append(
        &mut tx,
        &NewEvent {
            kind: YoctoPlanRequestedV1::TYPE,
            version: i16::try_from(YoctoPlanRequestedV1::VERSION).map_err(ApiError::internal)?,
            payload: &payload,
        },
    )
    .await
    .map_err(ApiError::internal)?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(requested)
}

async fn require_role(
    conn: &mut sqlx::PgConnection,
    id: i64,
    role: YoctoRole,
) -> Result<(), ApiError> {
    if projects::by_project(conn, id)
        .await
        .map_err(yocto::project_error)?
        .is_some_and(|settings| settings.role == role)
    {
        return Ok(());
    }
    let summary = if role == YoctoRole::Composition {
        "Expected a Yocto composition project"
    } else {
        "Expected a Yocto layer project"
    };
    Err(ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_yocto_role",
        summary,
    ))
}
