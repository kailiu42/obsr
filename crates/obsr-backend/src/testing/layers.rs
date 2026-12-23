use obsr_model::scm::CommitSha;
use obsr_model::types::ProjectName;
use obsr_source::testing as source;
use time::OffsetDateTime;

use super::TestSourceStore;

/// A regular or executable file in a test Git tree.
#[derive(Debug, Clone, Copy)]
pub struct TestLayerFile<'a> {
    /// Path relative to the repository root, including any configured SCM subdirectory.
    pub path: &'a str,
    /// Raw file contents.
    pub content: &'a [u8],
    /// Whether Git records this file as executable.
    pub executable: bool,
}

/// Git commit metadata for a test layer publication.
#[derive(Debug, Clone, Copy)]
pub struct TestLayerCommit<'a> {
    /// Git author identity in `Name <email>` form.
    pub author: &'a str,
    /// Author timestamp, recorded in UTC with second precision.
    pub authored_at: OffsetDateTime,
    /// Full commit message.
    pub message: &'a str,
}

/// The real snapshot made current by a test layer publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestLayerSnapshot {
    /// Persisted snapshot ID.
    pub id: i64,
    /// Generated Git commit ID.
    pub commit: CommitSha,
}

impl TestSourceStore {
    /// Publishes a Git snapshot through the real source-store runner protocol.
    ///
    /// The project must be live on this fixture's shard with a Layer or BitBake
    /// role and a project-level SCM registration. Use a branch ref: a fixed
    /// commit ref must match the generated commit ID.
    ///
    /// Supply the complete tree on every call, not a diff. Paths are relative
    /// to the repository root; include the configured SCM subdirectory prefix,
    /// if any. Input order does not affect the generated commit. Repeating an
    /// identical tree and commit metadata returns the existing snapshot. Only
    /// content missing from the store is uploaded, once per digest.
    ///
    /// # Panics
    ///
    /// Panics for invalid inputs, missing or incompatible project or SCM
    /// configuration, or if the database or source store rejects publication.
    pub async fn publish_layer(
        &self,
        project: &ProjectName,
        files: &[TestLayerFile<'_>],
        commit: TestLayerCommit<'_>,
    ) -> TestLayerSnapshot {
        let files: Vec<_> = files
            .iter()
            .map(|file| source::TestLayerFile {
                path: file.path,
                content: file.content,
                executable: file.executable,
            })
            .collect();
        let snapshot = self
            .inner
            .publish_layer(
                project,
                &files,
                source::TestLayerCommit {
                    author: commit.author,
                    authored_at: commit.authored_at,
                    message: commit.message,
                },
            )
            .await;
        TestLayerSnapshot {
            id: snapshot.id,
            commit: snapshot.commit,
        }
    }
}
