use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};

use super::{Dispatch, Identity, WriteCall, conditional, confirm};
use crate::{error::ApiError, ui::CredentialDeletion};

pub(super) async fn delete_credential(
    state: &Dispatch,
    identity: &Identity,
    call: &WriteCall<'_>,
) -> Result<Response, ApiError> {
    let name = call.param("name")?;
    let mut deletion = CredentialDeletion::begin(&state.app, &identity.principal, name).await?;
    let preview = deletion.preview().await?;
    let (count, version) = match &preview {
        Some(entry) => (
            entry.project_grants.len() + entry.domain_grants.len(),
            json!({"etag": conditional::etag(&(
                entry.credential.id, &entry.project_grants, &entry.domain_grants,
            ))?}),
        ),
        None if call.confirmation_id.is_some() => (0, Value::Null),
        None => return Err(ApiError::missing()),
    };
    let targets = json!([{"name": name, "grant_count": count}]);
    if let Some(response) = confirm(
        state,
        identity,
        call,
        &targets,
        &version,
        "Delete SCM credential metadata and revoke its grants for future syncs",
        None,
    )
    .await?
    {
        return Ok(response);
    }
    let entry = preview.ok_or_else(ApiError::missing)?;
    deletion.delete(entry.credential.id).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
