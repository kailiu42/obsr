use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use obsr_backend::source::CommitOptions;
use obsr_db::source::revisions::{PgSources, RevisionSelector, SourceRepository};
use obsr_model::{
    service::ServiceMark,
    types::{FileName, Md5, PackageName, ProjectName, Rev},
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::{Dispatch, Identity, WriteCall, conditional::with_tag, invalid};
use crate::{
    app::AppState,
    auth::Principal,
    authz::{Authorized, Denial, LockMode, ModifyPackage, Subject},
    error::ApiError,
    routes::{
        files::{self, PackageWriteCommand, PackageWriteInput},
        projects::collaboration::{self, DestinationCondition, DestinationVersion},
    },
    source::{meta::write_lock, scm, services},
    ui::{CheckedEdit, SourceUpsert, commit_checked},
};

pub(super) async fn execute(
    state: &Dispatch,
    identity: &Identity,
    call: WriteCall<'_>,
    _trace_id: Uuid,
) -> Result<Response, ApiError> {
    let (project, package) = names(&call)?;
    if matches!(call.op.action, "branch" | "copy") {
        return collaborate(&state.app, identity, &call, project, package).await;
    }

    let mut metadata = write_lock(&state.app, &project).await?;
    let subject = state
        .app
        .authz
        .subject_uncached(&identity.principal)
        .await?;
    let authorized = authorize(&state.app, &subject, &project, &package).await?;
    let target = authorized.target();
    scm::ensure_writable_in(&mut metadata, target.project_id, Some(target.id)).await?;
    let result = match call.op.action {
        "commit_sources" => {
            let base_rev = revision(call.condition()?)?;
            let changes: CommitChanges = json_body(&call)?;
            if changes
                .base_rev
                .is_some_and(|body_rev| body_rev != base_rev.get())
            {
                return Err(invalid());
            }
            let commit = commit_checked(
                &state.app,
                &identity.principal,
                &subject,
                &authorized,
                CheckedEdit {
                    base_rev,
                    comment: changes.comment,
                    upsert: changes.upsert,
                    delete: changes.delete,
                },
            )
            .await;
            match commit {
                Ok(commit) => {
                    let rev = commit.revision();
                    with_revision(commit.into_response(&state.app, target.id).await?, rev)
                }
                Err(error) => Err(error),
            }
        }
        "delete_file" => {
            let edit = file_edit(&call, None)?;
            commit_checked(&state.app, &identity.principal, &subject, &authorized, edit)
                .await
                .and_then(|commit| compact_revision(commit.revision()))
        }
        "run_source_services" | "merge_source_services" => {
            service_command(
                &state.app,
                &identity.principal,
                &subject,
                &authorized,
                &call,
            )
            .await
        }
        _ => {
            xml_command(
                &state.app,
                &identity.principal,
                &subject,
                &authorized,
                &call,
            )
            .await
        }
    };
    let result = revision_response(&state.app, target.id, result).await;
    drop(metadata);
    result
}

/// Finish a direct put_file after ingest, while the uploader holds the project metadata lock.
pub(super) async fn finish_file(
    state: &Dispatch,
    identity: &Identity,
    call: &WriteCall<'_>,
    md5: &str,
    _trace_id: Uuid,
) -> Result<Response, ApiError> {
    let (project, package) = names(call)?;
    let subject = state
        .app
        .authz
        .subject_uncached(&identity.principal)
        .await?;
    let authorized = authorize(&state.app, &subject, &project, &package).await?;
    let edit = file_edit(call, Some(md5.parse::<Md5>().map_err(ApiError::internal)?))?;
    let result = commit_checked(&state.app, &identity.principal, &subject, &authorized, edit)
        .await
        .and_then(|commit| compact_revision(commit.revision()));
    revision_response(&state.app, authorized.target().id, result).await
}

fn names(call: &WriteCall<'_>) -> Result<(ProjectName, PackageName), ApiError> {
    Ok((
        call.param("project")?.parse().map_err(|_| invalid())?,
        call.param("package")?.parse().map_err(|_| invalid())?,
    ))
}

async fn authorize(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    package: &PackageName,
) -> Result<Authorized<ModifyPackage>, ApiError> {
    let scope = services::read_package(state, subject, project, package).await?;
    Ok(scope.modify(LockMode::Enforce)?)
}

fn file_edit(call: &WriteCall<'_>, md5: Option<Md5>) -> Result<CheckedEdit, ApiError> {
    Ok(CheckedEdit::file(
        revision(call.condition()?)?,
        call.params.get("comment").cloned(),
        files::file_name(call.param("file")?.to_owned())?,
        md5,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitChanges {
    base_rev: Option<u64>,
    comment: Option<String>,
    upsert: Vec<SourceUpsert>,
    delete: Vec<FileName>,
}

fn json_body<T: serde::de::DeserializeOwned>(call: &WriteCall<'_>) -> Result<T, ApiError> {
    serde_json::from_str(call.body.as_deref().ok_or_else(invalid)?).map_err(|_| invalid())
}

fn service_mark(value: &str) -> Result<ServiceMark, ApiError> {
    value.parse::<Md5>().map(ServiceMark).map_err(|_| invalid())
}

async fn xml_command(
    state: &AppState,
    principal: &Principal,
    subject: &Subject,
    authorized: &Authorized<ModifyPackage>,
    call: &WriteCall<'_>,
) -> Result<Response, ApiError> {
    let expected = call.if_match.as_deref().map(revision).transpose()?;
    let command = match call.op.action {
        "commit" => PackageWriteCommand::Commit,
        "commit_file_list" => PackageWriteCommand::CommitFileList,
        "delete_upload_revision" => PackageWriteCommand::DeleteUploadRev,
        "run" => PackageWriteCommand::RunService,
        "merge" => {
            let (observed, expected_mark) = services::observe_merge(state, authorized).await?;
            if expected.is_some_and(|rev| rev != observed) {
                return stale_response(Some(observed));
            }
            PackageWriteCommand::MergeService {
                package_id: authorized.target().id,
                expected_rev: observed,
                expected_mark: call
                    .params
                    .get("expected_mark")
                    .map(|value| service_mark(value))
                    .transpose()?
                    .or(expected_mark),
            }
        }
        _ => return Err(invalid()),
    };
    let response = files::package_command(
        state,
        principal,
        subject,
        authorized,
        command,
        PackageWriteInput {
            uri: &call.uri()?,
            body: call.body.as_deref().unwrap_or_default().as_bytes(),
            expected_rev: expected,
        },
    )
    .await?;
    if call.op.action == "run" {
        return Ok(StatusCode::ACCEPTED.into_response());
    }
    Ok(response)
}

async fn service_command(
    state: &AppState,
    principal: &Principal,
    subject: &Subject,
    authorized: &Authorized<ModifyPackage>,
    call: &WriteCall<'_>,
) -> Result<Response, ApiError> {
    let Principal::User { login, .. } = principal else {
        return Err(ApiError::authentication_required());
    };
    let expected_rev = call.if_match.as_deref().map(revision).transpose()?;
    let options = CommitOptions {
        user: login,
        comment: call.params.get("comment").map(String::as_str),
        request_id: None,
        expected_rev,
        deferred: Default::default(),
    };
    if call.op.action == "merge_source_services" {
        let mark = service_mark(call.param("expected_mark")?)?;
        let revision = services::merge(state, subject, authorized, options, Some(&mark)).await?;
        return compact_revision(revision.rev);
    }
    services::run(state, subject, authorized, options).await?;
    Ok(StatusCode::ACCEPTED.into_response())
}

async fn collaborate(
    state: &AppState,
    identity: &Identity,
    call: &WriteCall<'_>,
    project: ProjectName,
    package: PackageName,
) -> Result<Response, ApiError> {
    let condition = DestinationCondition::new(destination_version(call.condition()?)?);
    let uri = call.uri()?;
    let result = if call.op.action == "branch" {
        collaboration::branch(
            state,
            &identity.principal,
            project,
            package,
            &uri,
            Some(&condition),
        )
        .await
    } else {
        collaboration::copy(
            state,
            &identity.principal,
            project,
            package,
            &uri,
            Some(&condition),
        )
        .await
    };
    match result {
        Err(error) if is_stale(&error) => {
            let Some(target) = condition.into_target() else {
                return stale_response(None);
            };
            let subject = state.authz.subject_uncached(&identity.principal).await?;
            let target =
                services::read_package(state, &subject, &target.project, &target.package).await;
            let current = match target {
                Ok(scope) => head_revision(state, scope.id()).await?,
                Err(Denial::Unavailable) => return Err(Denial::Unavailable.into()),
                Err(_) => None,
            };
            stale_response(current)
        }
        result => result,
    }
}

pub(super) fn revision(value: &str) -> Result<Rev, ApiError> {
    let digits = value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(value);
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    digits.parse().map(Rev::new).map_err(|_| invalid())
}

fn destination_version(value: &str) -> Result<DestinationVersion, ApiError> {
    if value == "\"0\"" {
        Ok(DestinationVersion::Absent)
    } else {
        revision(value).map(DestinationVersion::Revision)
    }
}

async fn head_revision(state: &AppState, package_id: i64) -> Result<Option<Rev>, ApiError> {
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    Ok(PgSources
        .get_revision(&mut conn, package_id, RevisionSelector::Latest)
        .await
        .map_err(ApiError::internal)?
        .map(|revision| revision.rev))
}

fn compact_revision(rev: Rev) -> Result<Response, ApiError> {
    with_revision(Json(json!({"revision": rev.get()})).into_response(), rev)
}

fn with_revision(mut response: Response, rev: Rev) -> Result<Response, ApiError> {
    let etag = HeaderValue::from_str(&format!("\"{}\"", rev.get())).map_err(ApiError::internal)?;
    response.headers_mut().insert(header::ETAG, etag);
    Ok(response)
}

async fn revision_response(
    state: &AppState,
    package_id: i64,
    result: Result<Response, ApiError>,
) -> Result<Response, ApiError> {
    match result {
        Err(error) if is_stale(&error) => stale_response(head_revision(state, package_id).await?),
        result => result,
    }
}

fn is_stale(error: &ApiError) -> bool {
    matches!(error.code(), "stale_revision" | "source_service_stale")
}

fn stale_response(current: Option<Rev>) -> Result<Response, ApiError> {
    let tag = format!("\"{}\"", current.map_or(0, Rev::get));
    with_tag(
        (
            StatusCode::PRECONDITION_FAILED,
            Json(json!({"code":"stale_revision","current_revision":tag})),
        )
            .into_response(),
        &tag,
    )
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;

    use super::*;

    #[test]
    fn only_the_quoted_zero_selects_an_absent_collaboration_destination() {
        assert!(matches!(
            destination_version("\"0\"").unwrap(),
            DestinationVersion::Absent
        ));
        assert!(matches!(
            destination_version("0").unwrap(),
            DestinationVersion::Revision(rev) if rev.get() == 0
        ));
        assert_eq!(revision("\"0\"").unwrap().get(), 0);
        assert_eq!(revision("\"42\"").unwrap().get(), 42);
        assert!(revision("W/\"42\"").is_err());
        assert!(revision("+42").is_err());
        assert!(revision("\"42").is_err());
    }

    #[tokio::test]
    async fn stale_response_contains_the_current_revision_or_zero() {
        for (revision, expected) in [(Some(Rev::new(7)), "\"7\""), (None, "\"0\"")] {
            let response = stale_response(revision).expect("revision validator");
            assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);
            assert_eq!(response.headers()[header::ETAG], expected);
            let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                body,
                json!({"code":"stale_revision", "current_revision":expected})
            );
        }
    }
}
