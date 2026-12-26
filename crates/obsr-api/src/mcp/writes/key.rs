use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use obsr_model::types::ProjectName;
use serde_json::json;

use super::{Dispatch, Gate, Identity, WriteCall, confirm, invalid};
use crate::{
    ProjectKeys,
    authz::LockMode,
    error::ApiError,
    routes::keys::{self, KeyCommand, ProjectKeyEdit},
    signing,
    source::meta::key_write_lock,
};

pub(super) async fn execute(
    state: &Dispatch,
    identity: &Identity,
    call: &WriteCall<'_>,
) -> Result<Response, ApiError> {
    let project: ProjectName = call.param("project")?.parse().map_err(|_| invalid())?;
    let app = &state.app;
    let _lock = key_write_lock(app, &project).await?;
    let subject = app.authz.subject_uncached(&identity.principal).await?;
    let scope = app.authz.project(&subject, &project).await?;
    match call.op.action {
        "delete_pubkey" | "delete_project_key" => {
            let authorized = scope.delete_signing_key()?;
            let target = authorized.target();
            let keys = administrable(keys::service(app)?)?;
            keys::check_retirement(app, keys, &target.name).await?;
            if let Some(preview) = confirm_key(
                state,
                identity,
                call,
                keys,
                &target.name,
                target.id,
                Effect::Delete,
            )
            .await?
            {
                return Ok(preview);
            }
            keys::retire_key_locked(keys, &target.name).await?;
        }
        "create_key" | "extend_key" | "change_project_key" => {
            let authorized = scope.modify(LockMode::Enforce)?;
            let target = authorized.target();
            let keys = administrable(keys::service(app)?)?;
            let command = match call.op.action {
                "create_key" => KeyCommand::Create,
                "extend_key" => {
                    KeyCommand::Extend(call.params.get("days").map(String::as_str)).parse()?
                }
                "change_project_key" => serde_json::from_str::<ProjectKeyEdit>(
                    call.body.as_deref().ok_or_else(invalid)?,
                )
                .map_err(|_| invalid())?
                .into(),
                _ => return Err(invalid()),
            }
            .validate()?;
            let effect = match command {
                KeyCommand::Create => Effect::Create,
                KeyCommand::Extend(_) => Effect::Extend,
            };
            if call.op.gate == Gate::Confirm
                && let Some(preview) =
                    confirm_key(state, identity, call, keys, &target.name, target.id, effect)
                        .await?
            {
                return Ok(preview);
            }
            command.apply_locked(keys, &authorized).await?;
        }
        _ => return Err(invalid()),
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

fn administrable(keys: &dyn ProjectKeys) -> Result<&dyn ProjectKeys, ApiError> {
    keys.administrable()
        .then_some(keys)
        .ok_or_else(signing::unavailable)
}

enum Effect {
    Create,
    Extend,
    Delete,
}

async fn confirm_key(
    state: &Dispatch,
    identity: &Identity,
    call: &WriteCall<'_>,
    service: &dyn ProjectKeys,
    project: &ProjectName,
    project_id: i64,
    effect: Effect,
) -> Result<Option<Response>, ApiError> {
    // The same project-chain lock is held from this lookup through confirmation and mutation.
    let mut key = keys::effective_key(service, project).await?;
    let (fingerprint, expires_at, source_project) = match key.as_mut() {
        Some(key) => {
            key.info.fingerprint.make_ascii_lowercase();
            (
                Some(key.info.fingerprint.as_str()),
                key.info.expires,
                key.owner.project(),
            )
        }
        None => (None, None, None),
    };
    let own = source_project == Some(project);
    let effect = match effect {
        Effect::Create if own => "Replace the project's own signing key",
        Effect::Create => "Generate a project-owned signing key",
        Effect::Extend => "Extend the expiration of the project's own signing key",
        Effect::Delete if own => "Retire the project's own signing key",
        Effect::Delete => "No project-owned signing key to retire; inherited keys are unaffected",
    };
    let version = json!({
        "project_id": project_id,
        "fingerprint": fingerprint,
        "expires_at": expires_at,
        "source_project": source_project,
    });
    confirm(
        state,
        identity,
        call,
        &json!([{"project":project}]),
        &version,
        effect,
        None,
    )
    .await
}
