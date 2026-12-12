use futures_util::future::BoxFuture;
use obsr_backend::{ByteRange, PublishedDownload, PublishedListEntry, PublishedRepos};
use obsr_model::types::{FileName, ProjectName, Prp, RepoName};

use super::BuildReadError;

/// Object-safe access to published repositories after HTTP authorization.
pub trait PublishedReads: Send + Sync {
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
