use std::collections::BTreeMap;

use bytes::Bytes;
use futures_util::future::BoxFuture;
use obsr_api::build::{BuildReadError, PublishedReads};
use obsr_backend::{BackendErrorKind, ByteRange, PublishedDownload, PublishedListEntry};
use obsr_model::{
    types::{FileName, ProjectName, Prp, RepoName},
    xml::PublishedRepoStatus,
};

use super::build_reads::TestFile;

#[derive(Debug, Default)]
pub struct FakePublished {
    files: BTreeMap<Prp, BTreeMap<Vec<FileName>, TestFile>>,
    statuses: BTreeMap<Prp, PublishedRepoStatus>,
}

impl FakePublished {
    pub fn set_status(&mut self, repository: Prp, status: PublishedRepoStatus) {
        self.statuses.insert(repository, status);
    }

    pub fn add_file(&mut self, repository: Prp, path: &[&str], data: &'static [u8]) {
        let path = path
            .iter()
            .map(|name| name.parse().expect("valid published file fixture"))
            .collect();
        self.files
            .entry(repository)
            .or_default()
            .insert(path, TestFile(Bytes::from_static(data)));
    }
}

impl PublishedReads for FakePublished {
    fn status<'a>(
        &'a self,
        prp: &'a Prp,
    ) -> BoxFuture<'a, Result<PublishedRepoStatus, BuildReadError>> {
        Box::pin(async move { self.statuses.get(prp).cloned().ok_or_else(not_found) })
    }

    fn list_repositories<'a>(
        &'a self,
        project: &'a ProjectName,
    ) -> BoxFuture<'a, Result<Vec<RepoName>, BuildReadError>> {
        Box::pin(async move {
            Ok(self
                .files
                .keys()
                .filter(|target| target.project() == project)
                .map(|target| target.repository().clone())
                .collect())
        })
    }

    fn list<'a>(
        &'a self,
        prp: &'a Prp,
        path: &'a [FileName],
    ) -> BoxFuture<'a, Result<Vec<PublishedListEntry>, BuildReadError>> {
        Box::pin(async move {
            let files = self.files.get(prp).ok_or(not_found())?;
            let mut children = BTreeMap::new();
            for (name, data) in files {
                if let Some((child, tail)) =
                    name.strip_prefix(path).and_then(|tail| tail.split_first())
                {
                    children.entry(child).or_insert_with(|| PublishedListEntry {
                        name: child.as_str().into(),
                        directory: !tail.is_empty(),
                        size: if tail.is_empty() {
                            data.0.len() as u64
                        } else {
                            0
                        },
                    });
                }
            }
            if children.is_empty() {
                return Err(not_found());
            }
            Ok(children.into_values().collect())
        })
    }

    fn open<'a>(
        &'a self,
        prp: &'a Prp,
        path: &'a [FileName],
        range: Option<ByteRange>,
        if_none_match: Option<&'a str>,
    ) -> BoxFuture<'a, Result<PublishedDownload, BuildReadError>> {
        Box::pin(async move {
            let file = self
                .files
                .get(prp)
                .and_then(|files| files.get(path))
                .ok_or_else(not_found)?;
            if if_none_match.is_some_and(|condition| {
                condition.trim() == "*"
                    || condition.split(',').any(|tag| {
                        let tag = tag.trim();
                        tag.strip_prefix("W/").unwrap_or(tag) == TestFile::ETAG
                    })
            }) {
                return Ok(PublishedDownload::NotModified {
                    etag: TestFile::ETAG.into(),
                });
            }
            file.clone().open(range).map(PublishedDownload::File)
        })
    }
}

fn not_found() -> BuildReadError {
    BuildReadError::Kind(BackendErrorKind::NotFound)
}
