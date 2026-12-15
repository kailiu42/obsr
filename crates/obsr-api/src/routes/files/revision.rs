use axum::response::Response;
use obsr_backend::source::SourceServiceError;
use obsr_db::source::{
    meta_revisions::{MetaOwner, MetaRevisionRepository, PgMetaRevisions},
    packages::{PackageRepository, PgPackages},
    projects::{PgProjects, ProjectRepository},
    revisions::{PgSources, RevisionSelector, SourceRepository, SourceRevision},
};
use obsr_model::types::{Login, PackageName, ProjectName, Rev, VRev};
use obsr_model::xml::{
    Directory, RevisionList,
    directory::{DirectoryRevision, DirectorySource},
    revision::Revision,
};
use serde::{Serialize, Serializer};
use sqlx::PgConnection;

use crate::{app::AppState, authz::Denial, error::ApiError, xml};

use super::PROJECT_PACKAGE;

pub(super) const EMPTY_SRCMD5: &str = "d41d8cd98f00b204e9800998ecf8427e";

/// Backend revision XML, either numbered or named (`upload` / `repository`).
#[derive(Serialize)]
#[serde(rename = "revision")]
struct WireRevision<'a, R> {
    #[serde(rename = "@rev")]
    rev: R,
    #[serde(rename = "@vrev", skip_serializing_if = "Option::is_none")]
    vrev: Option<&'a str>,
    srcmd5: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    time: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<&'a Login>,
    #[serde(skip_serializing_if = "Option::is_none")]
    comment: Option<&'a str>,
    // The outer option controls whether to emit the element; the inner one
    // distinguishes an undefined request ID from a numeric value.
    #[serde(rename = "requestid", skip_serializing_if = "Option::is_none")]
    request_id: Option<Option<u64>>,
}

impl<'a> WireRevision<'a, &'a str> {
    fn named(rev: &'a str, srcmd5: &'a str) -> Self {
        Self {
            rev,
            vrev: None,
            srcmd5,
            version: None,
            time: None,
            user: None,
            comment: None,
            request_id: None,
        }
    }
}

impl<'a> WireRevision<'a, Rev> {
    fn commit(revision: &'a SourceRevision) -> Result<Self, ApiError> {
        Ok(Self {
            rev: revision.rev,
            vrev: Some(revision.vrev.as_ref().map_or("", VRev::as_str)),
            srcmd5: revision.srcmd5.as_str(),
            version: Some(revision.version.as_deref().unwrap_or_default()),
            time: Some(unix_time(revision.time.unix_timestamp())?),
            user: Some(&revision.user_login),
            comment: Some(revision.comment.as_deref().unwrap_or_default()),
            request_id: Some(revision.request_id),
        })
    }

    fn history(revision: &'a Revision) -> Self {
        let comment = revision.comment.as_deref().unwrap_or_default();
        Self {
            rev: revision.rev,
            vrev: Some(revision.vrev.as_ref().map_or("", VRev::as_str)),
            srcmd5: revision.srcmd5.as_str(),
            version: Some(revision.version.as_deref().unwrap_or_default()),
            time: Some(revision.time),
            user: Some(&revision.user),
            // The backend drops trailing empty fields when reading its log,
            // but retains the empty comment before a populated request ID.
            comment: (!comment.is_empty() || revision.request_id.is_some()).then_some(comment),
            request_id: revision.request_id.map(Some),
        }
    }
}

#[derive(Serialize)]
#[serde(rename = "revisionlist")]
struct WireRevisionList<'a> {
    #[serde(rename = "revision", serialize_with = "serialize_history")]
    revisions: &'a [Revision],
}

fn serialize_history<S: Serializer>(
    revisions: &[Revision],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(revisions.iter().map(WireRevision::history))
}

/// Render the selected revisions with the backend's history field conventions.
pub(super) fn history_response(list: &RevisionList) -> Result<Response, ApiError> {
    let wire = WireRevisionList {
        revisions: &list.revisions,
    };
    if wire.revisions.is_empty() {
        xml::backend_list_response(&wire, true)
    } else {
        xml::backend_response_with(&wire, expand_empty_text_fields)
    }
}

fn expand_empty_text_fields(body: String) -> String {
    // OBS writes paired tags for empty text, but a self-closing tag for an
    // undefined request ID. quick-xml self-closes both. Serialized field
    // values are escaped, so only markup can match these empty elements.
    let mut edits = body.match_indices("/>").filter_map(|(at, _)| {
        let before = &body[..at];
        if before.ends_with("<version") {
            Some((at, "></version>"))
        } else if before.ends_with("<comment") {
            Some((at, "></comment>"))
        } else {
            None
        }
    });
    let Some(first) = edits.next() else {
        return body;
    };
    let mut expanded = String::with_capacity(body.len() + first.1.len() - 2);
    let mut start = 0;
    for (at, end_tag) in std::iter::once(first).chain(edits) {
        expanded.push_str(&body[start..at]);
        expanded.push_str(end_tag);
        start = at + 2;
    }
    expanded.push_str(&body[start..]);
    expanded
}

fn named_revision(rev: &str, srcmd5: &str) -> Result<Response, ApiError> {
    xml::backend_response(&WireRevision::named(rev, srcmd5))
}

pub(super) fn merge_response(revision: &Revision) -> Result<Response, ApiError> {
    let mut wire = WireRevision::history(revision);
    // Merge is a write receipt, so it includes even an empty comment or request ID.
    wire.comment = Some(revision.comment.as_deref().unwrap_or_default());
    wire.request_id = Some(revision.request_id);
    xml::backend_response_with(&wire, expand_empty_text_fields)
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
    xml::backend_response_with(&WireRevision::commit(&revision)?, expand_empty_text_fields)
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
    project: &ProjectName,
    package: &PackageName,
) -> Result<i64, ApiError> {
    let package = PgPackages
        .get_by_name(conn, project_id, package)
        .await
        .map_err(SourceServiceError::from)?
        .ok_or_else(|| Denial::UnknownPackage {
            project: project.clone(),
            package: package.clone(),
        })?;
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
        MetaOwner::Package(package_in_project(&mut conn, project_id, project, package).await?)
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

#[cfg(test)]
mod tests {
    use axum::{body::to_bytes, http::header::CONTENT_TYPE};

    use super::*;

    #[tokio::test]
    async fn empty_history_expands_the_root() {
        let response = history_response(&RevisionList::default()).expect("empty history reply");
        assert_eq!(response.headers()[CONTENT_TYPE], "text/xml");
        let body = to_bytes(response.into_body(), 4096)
            .await
            .expect("empty history XML");
        assert_eq!(body.as_ref(), b"<revisionlist>\n</revisionlist>\n");
    }

    #[tokio::test]
    async fn history_retains_empty_middle_fields_but_omits_empty_trailing_fields() {
        let first = Revision {
            rev: Rev::new(1),
            vrev: None,
            srcmd5: EMPTY_SRCMD5.parse().expect("MD5 digest"),
            version: None,
            time: 42,
            user: "alice".parse().expect("login"),
            comment: Some(String::new()),
            request_id: None,
        };
        let second = Revision {
            rev: Rev::new(2),
            comment: None,
            request_id: Some(13),
            ..first.clone()
        };
        let third = Revision {
            rev: Rev::new(3),
            vrev: Some(VRev::from("3")),
            version: Some("1.2".into()),
            comment: Some("keep <version/> as text".into()),
            ..first.clone()
        };
        let response = history_response(&RevisionList {
            revisions: vec![first, second, third],
        })
        .expect("nonempty history reply");
        assert_eq!(response.headers()[CONTENT_TYPE], "text/xml");
        let body = to_bytes(response.into_body(), 4096)
            .await
            .expect("history XML");
        assert_eq!(
            body.as_ref(),
            br#"<revisionlist>
  <revision rev="1" vrev="">
    <srcmd5>d41d8cd98f00b204e9800998ecf8427e</srcmd5>
    <version></version>
    <time>42</time>
    <user>alice</user>
  </revision>
  <revision rev="2" vrev="">
    <srcmd5>d41d8cd98f00b204e9800998ecf8427e</srcmd5>
    <version></version>
    <time>42</time>
    <user>alice</user>
    <comment></comment>
    <requestid>13</requestid>
  </revision>
  <revision rev="3" vrev="3">
    <srcmd5>d41d8cd98f00b204e9800998ecf8427e</srcmd5>
    <version>1.2</version>
    <time>42</time>
    <user>alice</user>
    <comment>keep &lt;version/&gt; as text</comment>
  </revision>
</revisionlist>
"#,
        );
    }

    #[tokio::test]
    async fn numbered_reply_distinguishes_empty_text_from_an_undefined_request() {
        let revision = WireRevision {
            rev: Rev::new(1),
            vrev: Some(""),
            srcmd5: EMPTY_SRCMD5,
            version: Some(""),
            time: Some(42),
            user: Some(&"alice".parse().expect("login")),
            comment: Some(""),
            request_id: Some(None),
        };
        let response = xml::backend_response_with(&revision, expand_empty_text_fields)
            .expect("numbered revision reply");
        assert_eq!(response.headers()[CONTENT_TYPE], "text/xml");
        let body = to_bytes(response.into_body(), 4096)
            .await
            .expect("numbered revision XML");
        assert_eq!(
            body.as_ref(),
            br#"<revision rev="1" vrev="">
  <srcmd5>d41d8cd98f00b204e9800998ecf8427e</srcmd5>
  <version></version>
  <time>42</time>
  <user>alice</user>
  <comment></comment>
  <requestid/>
</revision>
"#,
        );
    }

    #[tokio::test]
    async fn named_reply_has_no_numbered_revision_fields() {
        let response = repository().expect("repository revision reply");
        assert_eq!(response.headers()[CONTENT_TYPE], "text/xml");
        let body = to_bytes(response.into_body(), 4096)
            .await
            .expect("named revision XML");
        assert_eq!(
            body.as_ref(),
            br#"<revision rev="repository">
  <srcmd5>d41d8cd98f00b204e9800998ecf8427e</srcmd5>
</revision>
"#,
        );
    }
}
