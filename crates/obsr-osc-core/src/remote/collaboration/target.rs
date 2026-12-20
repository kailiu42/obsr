use std::io;

use obsr_model::xml::Directory;
use obsr_model::xml::directory::{DirectoryRevision, DirectorySource};

use super::descriptors::PackageRef;
use crate::api::ApiError;
use crate::remote::Remote;
use crate::remote::commit::entries;
use crate::remote::source::FilesQuery;

impl Remote<'_> {
    pub(super) async fn unstaged_target(
        &self,
        target: PackageRef<'_>,
    ) -> Result<Directory, ApiError> {
        let head = self.target_directory(target, "latest").await?;
        let upload = self.target_directory(target, "upload").await?;
        // Without a staged tree, rev=upload resolves to HEAD. Both OBS and
        // OBSR mark a real upload tree even if its files happen to match HEAD.
        if upload.srcmd5 == Some(DirectorySource::Upload)
            || matches!(&upload.rev, Some(DirectoryRevision::Revision(rev)) if rev.as_str() == "upload")
        {
            return Err(conflict(format!(
                "{target} has a staged upload; commit or discard it separately before retrying"
            )));
        }
        if !same_revision(&head, &upload) {
            return Err(conflict(format!(
                "{target} changed or has a staged upload; inspect the target before retrying"
            )));
        }
        Ok(head)
    }

    async fn target_directory(
        &self,
        target: PackageRef<'_>,
        revision: &str,
    ) -> Result<Directory, ApiError> {
        self.descriptor_directory(
            target,
            FilesQuery {
                revision: Some(revision),
                ..FilesQuery::default()
            },
        )
        .await
    }
}

pub(super) fn same_revision(left: &Directory, right: &Directory) -> bool {
    left.rev == right.rev
        && left.srcmd5 == right.srcmd5
        && (left.srcmd5.is_some()
            || entries(left)
                .map(|entry| (&entry.name, &entry.md5))
                .eq(entries(right).map(|entry| (&entry.name, &entry.md5))))
}

fn conflict(message: String) -> ApiError {
    io::Error::other(message).into()
}
