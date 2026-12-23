//! Constructs a Git-compatible layer upload from in-memory files.

use std::collections::BTreeMap;

use obsr_model::types::{ProjectName, Sha256};
use obsr_storage_client::v1::layers::{
    LAYER_MANIFEST_VERSION, LayerEntry, LayerEntryKind, LayerManifest, LayerUpload, TreePath,
};
use sha2::{Digest as _, Sha256 as Hasher};

use super::git::{GitOid, ObjectFormat, tree_oid};
use crate::srcstore::routes::lower_hex;
use crate::testing::{TestLayerCommit, TestLayerFile};

pub(crate) struct LayerFixture<'a> {
    pub(crate) upload: LayerUpload,
    blobs: BTreeMap<Sha256, Blob<'a>>,
}

struct Blob<'a> {
    content: &'a [u8],
    oid: GitOid,
}

impl<'a> LayerFixture<'a> {
    pub(crate) fn new(
        project: &ProjectName,
        files: &[TestLayerFile<'a>],
        commit: TestLayerCommit<'_>,
    ) -> Self {
        let format = ObjectFormat::Sha1;
        let mut blobs = BTreeMap::new();
        let mut entries = Vec::with_capacity(files.len());
        for file in files {
            let path = TreePath::parse(file.path).unwrap_or_else(|error| {
                panic!(
                    "invalid fixture layer {project} path {:?}: {error}",
                    file.path
                )
            });
            let sha256 = Sha256::try_from(lower_hex(&Hasher::digest(file.content)))
                .expect("hex SHA-256 is a valid digest");
            blobs.entry(sha256.clone()).or_insert_with(|| Blob {
                content: file.content,
                oid: format.hash(b"blob", file.content),
            });
            let size = file.content.len() as u64;
            let kind = if file.executable {
                LayerEntryKind::Exec { sha256, size }
            } else {
                LayerEntryKind::File { sha256, size }
            };
            entries.push(LayerEntry { path, kind });
        }
        entries.sort_unstable_by(|left, right| left.path.cmp(&right.path));
        let manifest = LayerManifest {
            version: LAYER_MANIFEST_VERSION,
            entries,
        };
        manifest
            .validate()
            .unwrap_or_else(|error| panic!("invalid fixture layer {project} manifest: {error}"));
        let tree = tree_oid(format, &manifest, |digest| {
            blobs.get(digest).map(|blob| blob.oid)
        })
        .expect("hash fixture layer tree");
        let tree = lower_hex(tree.as_bytes());

        let author = commit.author;
        assert!(
            author
                .strip_suffix('>')
                .and_then(|value| value.split_once(" <"))
                .is_some_and(|(name, email)| [name, email].into_iter().all(|part| {
                    !part.trim().is_empty() && !part.contains(['<', '>', '\r', '\n', '\0'])
                })),
            "fixture layer {project} author must be a Git identity (Name <email>)"
        );
        assert!(
            !commit.message.contains('\0'),
            "fixture layer {project} message contains NUL"
        );
        let seconds = commit.authored_at.unix_timestamp();
        let message = commit.message;
        let commit = format!(
            "tree {tree}\nauthor {author} {seconds} +0000\ncommitter {author} {seconds} +0000\n\n{message}"
        )
        .into_bytes();
        let commit_sha = lower_hex(format.hash(b"commit", &commit).as_bytes());

        Self {
            upload: LayerUpload {
                commit_sha,
                commit,
                manifest,
            },
            blobs,
        }
    }

    pub(crate) fn blob(&self, digest: &Sha256) -> &'a [u8] {
        self.blobs
            .get(digest)
            .unwrap_or_else(|| {
                panic!("srcstore requested {digest}, absent from the fixture manifest")
            })
            .content
    }
}
