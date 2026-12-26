use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use obsr_backend::source::{
    DeleteMode, DeleteOptions, MetaVersion, PackageArchiveCondition, ProjectArchiveCondition,
    SourceServiceError,
};
use obsr_model::types::{PackageName, ProjectName};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    Dispatch, Identity, WriteCall, conditional::with_tag, confirm, invalid, missing_target,
};
use crate::{
    auth::Principal,
    authz::Denial,
    error::ApiError,
    routes::projects::{MetadataRenderer, authorize_delete_package, authorize_delete_project},
    source::{meta, scm},
};

pub(super) async fn execute(
    state: &Dispatch,
    identity: &Identity,
    call: WriteCall<'_>,
    _: Uuid,
) -> Result<Response, ApiError> {
    let project: ProjectName = call.param("project")?.parse().map_err(|_| invalid())?;
    let app = &state.app;
    let mut lock = meta::write_lock(app, &project).await?;
    let subject = app.authz.subject_uncached(&identity.principal).await?;
    let Principal::User { login, .. } = &identity.principal else {
        return Err(Denial::Forbidden.into());
    };
    let mode = match call.params.get("force").map(String::as_str) {
        Some("true") => DeleteMode::Force,
        Some("false") | None => DeleteMode::Normal,
        _ => return Err(invalid()),
    };
    let options = DeleteOptions {
        mode,
        user: login,
        comment: call.params.get("comment").map(String::as_str),
    };
    let renderer = &MetadataRenderer;
    let result = if call.op.action == "delete_package" {
        let package: PackageName = call.param("package")?.parse().map_err(|_| invalid())?;
        let authorized = match authorize_delete_package(app, &subject, &project, &package).await {
            Ok(authorized) => authorized,
            Err(error) => return Err(missing_target(state, identity, &call, error).await),
        };
        let target = authorized.target();
        scm::ensure_writable_in(&mut lock, target.project_id, Some(target.id)).await?;
        let preview = match app
            .sources
            .preview_package_archive(&project, &package, renderer)
            .await
        {
            Ok(preview) => preview,
            Err(error) => return Err(missing_target(state, identity, &call, error.into()).await),
        };
        if preview.id != target.id || preview.project_id != target.project_id {
            return Ok(stale());
        }
        let version = json!({"etag":tag(preview.meta), "project_id":preview.project_id, "package_id":preview.id});
        if let Some(reply) = check_and_confirm(
            state,
            identity,
            &call,
            &json!([{"project":project,"package":package}]),
            &version,
            "Archive the package and detach applicable references",
        )
        .await?
        {
            return Ok(reply);
        }
        let condition = PackageArchiveCondition {
            project_id: preview.project_id,
            id: preview.id,
            meta: preview.meta,
        };
        app.sources
            .delete_package_if_unchanged(&project, &package, &condition, options, renderer)
            .await
    } else {
        let authorized = match authorize_delete_project(app, &subject, &project).await {
            Ok(authorized) => authorized,
            Err(error) => return Err(missing_target(state, identity, &call, error).await),
        };
        let preview = match app
            .sources
            .preview_project_archive(&project, renderer)
            .await
        {
            Ok(preview) => preview,
            Err(error) => return Err(missing_target(state, identity, &call, error.into()).await),
        };
        if preview.id != authorized.target().id {
            return Ok(stale());
        }
        let empty = call.op.action == "delete_empty_project";
        if empty && !preview.packages.is_empty() && call.confirmation_id.is_none() {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "project_not_empty",
                "Project has live packages",
            ));
        }
        let version = json!({"etag":tag(preview.meta), "project_id":preview.id, "impact":BASE64_URL_SAFE_NO_PAD.encode(preview.impact.as_bytes())});
        let targets = json!([{"project":project,"package_count":preview.packages.len()}]);
        if let Some(reply) = check_and_confirm(
            state,
            identity,
            &call,
            &targets,
            &version,
            "Archive the project and its local packages",
        )
        .await?
        {
            return Ok(reply);
        }
        let condition = ProjectArchiveCondition {
            id: preview.id,
            meta: preview.meta,
            impact: preview.impact,
        };
        if empty {
            app.sources
                .delete_empty_project_if_unchanged(&project, &condition, renderer)
                .await
        } else {
            app.sources
                .delete_project_if_unchanged(&project, &condition, options, renderer)
                .await
        }
    };
    match result {
        Ok(()) => {
            app.authz.invalidate().await;
            lock.commit().await.map_err(ApiError::internal)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        Err(SourceServiceError { code, .. })
            if matches!(
                code.as_str(),
                "archive_target_changed" | "project_not_empty"
            ) =>
        {
            Ok(stale())
        }
        Err(error) => Err(error.into()),
    }
}

async fn check_and_confirm(
    state: &Dispatch,
    identity: &Identity,
    call: &WriteCall<'_>,
    targets: &Value,
    version: &Value,
    effect: &'static str,
) -> Result<Option<Response>, ApiError> {
    let current = version["etag"].as_str().ok_or_else(invalid)?;
    // On a confirmation retry the prior tag is part of the digest; a changed
    // tag must produce a new preview instead of executing against the old one.
    if call.confirmation_id.is_none() && call.condition()? != current {
        return with_tag(
            (
                StatusCode::PRECONDITION_FAILED,
                Json(json!({"code":"precondition_failed"})),
            )
                .into_response(),
            current,
        )
        .map(Some);
    }
    let result = confirm(
        state,
        identity,
        call,
        targets,
        version,
        effect,
        Some(current),
    )
    .await?;
    match result {
        Some(reply) if reply.status() == StatusCode::PRECONDITION_FAILED => {
            with_tag(reply, current).map(Some)
        }
        None if call.condition()? != current => with_tag(stale(), current).map(Some),
        result => Ok(result),
    }
}

fn stale() -> Response {
    (
        StatusCode::PRECONDITION_FAILED,
        Json(json!({"code":"confirmation_stale"})),
    )
        .into_response()
}

fn tag(version: MetaVersion) -> String {
    format!("\"{}\"", BASE64_URL_SAFE_NO_PAD.encode(version.as_bytes()))
}
