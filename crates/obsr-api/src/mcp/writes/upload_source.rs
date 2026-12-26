//! Source-specific authorization and publication for the persistent upload protocol.

use axum::{
    Json,
    body::Body,
    extract::Request,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use obsr_backend::UploadStream;
use obsr_model::types::FileName;
use serde_json::json;
use uuid::Uuid;

use super::super::{Dispatch, Identity, WriteCall, invalid, source};
use crate::{
    auth::Principal,
    authz::{Authorized, ModifyPackage, Subject},
    error::ApiError,
    routes::files::{authorize_source_edit, check_upload_name, file_name, store_authorized_blob},
    source::scm,
};

pub(super) struct SourceUpload {
    pub(super) target: Authorized<ModifyPackage>,
    pub(super) file: FileName,
}

pub(super) async fn authorize(
    state: &Dispatch,
    subject: &Subject,
    call: &WriteCall<'_>,
) -> Result<SourceUpload, ApiError> {
    let project = call.param("project")?.parse().map_err(|_| invalid())?;
    let package = call.param("package")?.parse().map_err(|_| invalid())?;
    let target = authorize_source_edit(&state.app, subject, &project, &package).await?;
    let package = target.target();
    scm::ensure_writable(&state.app, package.project_id, Some(package.id)).await?;
    let file = file_name(call.param("file")?.to_owned())?;
    check_upload_name(&file)?;
    if file.as_str().starts_with("_service:") {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "file_read_only",
            format!("file '{file}' is read-only"),
        ));
    }
    if call.op.action == "put_file" {
        source::revision(call.condition()?)?;
    }
    Ok(SourceUpload { target, file })
}

/// The caller holds the project metadata lock while ingesting and committing.
pub(super) async fn apply(
    state: &Dispatch,
    identity: &Identity,
    subject: &Subject,
    call: &WriteCall<'_>,
    target: &SourceUpload,
    body: UploadStream,
    trace: Uuid,
) -> Result<Response, ApiError> {
    let Principal::User { login, .. } = &identity.principal else {
        return Err(ApiError::authentication_required());
    };
    let blob = store_authorized_blob(
        &state.app,
        subject,
        target.target.target(),
        &target.file,
        login,
        Request::new(Body::from_stream(body)),
    )
    .await?;
    if call.op.action == "put_file" {
        source::finish_file(state, identity, call, blob.md5.as_str(), trace).await
    } else {
        Ok(Json(json!({
            "md5": blob.md5,
            "sha256": blob.sha256,
            "size": blob.size,
        }))
        .into_response())
    }
}
