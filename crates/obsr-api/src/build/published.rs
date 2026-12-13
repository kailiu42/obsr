use futures_util::future::BoxFuture;
use obsr_backend::{ByteRange, PublishedDownload, PublishedListEntry, PublishedRepos};
use obsr_db::publish::PublishState;
use obsr_model::{
    types::{FileName, ProjectName, Prp, PublishCode, RepoName},
    xml::PublishedRepoStatus,
};
use time::OffsetDateTime;

use super::BuildReadError;

/// Object-safe access to published repositories after HTTP authorization.
pub trait PublishedReads: Send + Sync {
    /// Read the latest publication status for a repository.
    ///
    /// # Errors
    ///
    /// Returns an error if the repository does not exist or the backend read fails.
    fn status<'a>(
        &'a self,
        prp: &'a Prp,
    ) -> BoxFuture<'a, Result<PublishedRepoStatus, BuildReadError>>;

    /// List the repositories with a serving publication.
    fn list_repositories<'a>(
        &'a self,
        project: &'a ProjectName,
    ) -> BoxFuture<'a, Result<Vec<RepoName>, BuildReadError>>;

    /// List the children of a directory. An empty path selects the repository root.
    fn list<'a>(
        &'a self,
        prp: &'a Prp,
        path: &'a [FileName],
    ) -> BoxFuture<'a, Result<Vec<PublishedListEntry>, BuildReadError>>;

    /// Open a published file or return the matching conditional response.
    fn open<'a>(
        &'a self,
        prp: &'a Prp,
        path: &'a [FileName],
        range: Option<ByteRange>,
        if_none_match: Option<&'a str>,
    ) -> BoxFuture<'a, Result<PublishedDownload, BuildReadError>>;
}

impl<T: PublishedRepos> PublishedReads for T {
    fn status<'a>(
        &'a self,
        prp: &'a Prp,
    ) -> BoxFuture<'a, Result<PublishedRepoStatus, BuildReadError>> {
        Box::pin(async move {
            Ok(match PublishedRepos::status(self, prp).await? {
                Some(row) => publication_status(
                    Some(row.state),
                    row.last_error,
                    row.published_at,
                    Some(row.generation),
                ),
                None => publication_status(None, None, None, None),
            })
        })
    }

    fn list_repositories<'a>(
        &'a self,
        project: &'a ProjectName,
    ) -> BoxFuture<'a, Result<Vec<RepoName>, BuildReadError>> {
        Box::pin(async move { Ok(PublishedRepos::list_repositories(self, project).await?) })
    }

    fn list<'a>(
        &'a self,
        prp: &'a Prp,
        path: &'a [FileName],
    ) -> BoxFuture<'a, Result<Vec<PublishedListEntry>, BuildReadError>> {
        Box::pin(async move { Ok(PublishedRepos::list(self, prp, path).await?) })
    }

    fn open<'a>(
        &'a self,
        prp: &'a Prp,
        path: &'a [FileName],
        range: Option<ByteRange>,
        if_none_match: Option<&'a str>,
    ) -> BoxFuture<'a, Result<PublishedDownload, BuildReadError>> {
        Box::pin(
            async move { Ok(PublishedRepos::open(self, prp, path, range, if_none_match).await?) },
        )
    }
}

fn publication_status(
    state: Option<PublishState>,
    last_error: Option<String>,
    published_at: Option<OffsetDateTime>,
    generation: Option<i64>,
) -> PublishedRepoStatus {
    let (code, details, end_time) = match state {
        Some(PublishState::Publishing) => (PublishCode::Building, None, None),
        Some(PublishState::Published) => (
            PublishCode::Succeeded,
            None,
            published_at.and_then(|stamp| u64::try_from(stamp.unix_timestamp()).ok()),
        ),
        Some(PublishState::Failed) => (PublishCode::Failed, last_error, None),
        Some(PublishState::Unpublished) | None => (PublishCode::Unknown, None, None),
    };
    let build_id = generation
        .filter(|_| code != PublishCode::Unknown)
        .map(|generation| generation.to_string());
    PublishedRepoStatus {
        code,
        details,
        start_time: None,
        end_time,
        build_id,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_status_only_reports_fields_for_the_latest_operation() {
        let failure = "metadata generation failed";
        let published_at = OffsetDateTime::from_unix_timestamp(1_741_880_785)
            .expect("valid publication timestamp");
        for (state, code, details, end_time, build_id) in [
            (
                Some(PublishState::Publishing),
                PublishCode::Building,
                None,
                None,
                Some("42"),
            ),
            (
                Some(PublishState::Published),
                PublishCode::Succeeded,
                None,
                Some(1_741_880_785),
                Some("42"),
            ),
            (
                Some(PublishState::Failed),
                PublishCode::Failed,
                Some(failure),
                None,
                Some("42"),
            ),
            (
                Some(PublishState::Unpublished),
                PublishCode::Unknown,
                None,
                None,
                None,
            ),
            (None, PublishCode::Unknown, None, None, None),
        ] {
            let status = publication_status(
                state,
                state.map(|_| failure.to_owned()),
                state.and(Some(published_at)),
                state.and(Some(42)),
            );
            assert_eq!(
                status,
                PublishedRepoStatus {
                    code,
                    details: details.map(str::to_owned),
                    start_time: None,
                    end_time,
                    build_id: build_id.map(str::to_owned),
                },
                "{state:?}"
            );
        }
    }
}
