use axum::response::Response;
use obsr_backend::source::SourceServiceError;
use obsr_db::source::{
    meta_revisions::{MetaOwner, MetaRevisionRepository, PgMetaRevisions},
    packages::{PackageRepository, PgPackages},
    projects::{PgProjects, ProjectRepository},
    revisions::{PgSources, RevisionSelector, SourceRepository},
};
use obsr_model::types::{Login, PackageName, ProjectName, Rev, VRev};
use obsr_model::xml::{
    Directory, RevisionList,
    directory::{DirectoryRevision, DirectorySource},
    revision::Revision,
};
use serde::Serialize;
use sqlx::PgConnection;

use crate::{app::AppState, authz::Denial, error::ApiError, source::xml};

use super::PROJECT_PACKAGE;

pub(super) const EMPTY_SRCMD5: &str = "d41d8cd98f00b204e9800998ecf8427e";

/// A write reply accepts the named backend revisions `upload` and `repository`,
/// neither of which carries the audit fields of a numbered revision.
#[derive(Serialize)]
#[serde(rename = "revision")]
struct WriteRevision<'a> {
    #[serde(rename = "@rev")]
    rev: &'a str,
    #[serde(rename = "@vrev", skip_serializing_if = "Option::is_none")]
    vrev: Option<&'a VRev>,
    srcmd5: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    time: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<&'a Login>,
    #[serde(skip_serializing_if = "Option::is_none")]
    comment: Option<&'a str>,
    #[serde(rename = "requestid", skip_serializing_if = "Option::is_none")]
    request_id: Option<u64>,
}

fn named_revision(rev: &str, srcmd5: &str) -> Result<Response, ApiError> {
    xml(&WriteRevision {
        rev,
        vrev: None,
        srcmd5,
        version: None,
        time: None,
        user: None,
        comment: None,
        request_id: None,
    })
}

pub(super) fn repository() -> Result<Response, ApiError> {
    named_revision("repository", EMPTY_SRCMD5)
}

pub(super) async fn write_response(
    state: &AppState,
    package_id: i64,
    directory: &Directory,
) -> Result<Response, ApiError> {
    let Some(DirectoryRevision::Revision(rev)) = &directory.rev else {
        return Err(ApiError::internal("source write did not return a revision"));
    };
    let rev = rev.as_str();
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    if matches!(directory.srcmd5, Some(DirectorySource::Upload)) {
        let digest = PgSources
            .get_upload(&mut conn, package_id)
            .await
            .map_err(SourceServiceError::from)?
            .ok_or_else(|| ApiError::internal("source upload was cleared before reply"))?;
        return named_revision(rev, digest.as_str());
    }
    let number = rev.parse().map(Rev::new).map_err(ApiError::internal)?;
    let revision = PgSources
        .get_revision(&mut conn, package_id, RevisionSelector::Number(number))
        .await
        .map_err(SourceServiceError::from)?
        .ok_or_else(|| ApiError::internal("committed source revision disappeared"))?;
    xml(&WriteRevision {
        rev,
        vrev: revision.vrev.as_ref(),
        srcmd5: revision.srcmd5.as_str(),
        version: revision.version.as_deref(),
        time: Some(unix_time(revision.time.unix_timestamp())?),
        user: Some(&revision.user_login),
        comment: revision.comment.as_deref(),
        request_id: revision.request_id,
    })
}

async fn project_id(conn: &mut PgConnection, project: &ProjectName) -> Result<i64, ApiError> {
    let project = PgProjects
        .get_by_name(conn, project)
        .await
        .map_err(SourceServiceError::from)?
        .ok_or_else(|| Denial::UnknownProject(project.clone()))?;
    Ok(project.id)
}

async fn package_in_project(
    conn: &mut PgConnection,
    project_id: i64,
    package: &PackageName,
) -> Result<i64, ApiError> {
    let package = PgPackages
        .get_by_name(conn, project_id, package)
        .await
        .map_err(SourceServiceError::from)?
        .ok_or_else(|| Denial::UnknownPackage(package.clone()))?;
    Ok(package.id)
}

pub(super) async fn meta_history(
    state: &AppState,
    project: &ProjectName,
    package: &PackageName,
) -> Result<RevisionList, ApiError> {
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let project_id = project_id(&mut conn, project).await?;
    let owner = if package.as_str() == PROJECT_PACKAGE {
        MetaOwner::Project(project_id)
    } else {
        MetaOwner::Package(package_in_project(&mut conn, project_id, package).await?)
    };
    let rows = PgMetaRevisions
        .history(&mut conn, owner)
        .await
        .map_err(SourceServiceError::from)?;
    let revisions = rows
        .into_iter()
        .map(|row| {
            Ok(Revision {
                rev: row.rev,
                vrev: None,
                srcmd5: row.srcmd5,
                version: None,
                time: unix_time(row.time.unix_timestamp())?,
                user: row.user_login,
                comment: row.comment,
                request_id: row.request_id,
            })
        })
        .collect::<Result<_, ApiError>>()?;
    Ok(RevisionList { revisions })
}

fn unix_time(timestamp: i64) -> Result<u64, ApiError> {
    u64::try_from(timestamp).map_err(ApiError::internal)
}
