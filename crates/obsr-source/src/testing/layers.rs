//! Layer snapshot publication through the fixture's runner protocol.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use futures_util::stream;
use obsr_db::advisory;
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::source::scm::queue::{PgScmQueue, ScmClaim};
use obsr_db::source::scm::{self, ScmState};
use obsr_model::scm::CommitSha;
use obsr_model::types::ProjectName;
use obsr_storage_client::{RunnerClient, ServiceToken, ShardId, ShardRouter};
use sqlx::Connection as _;
use time::OffsetDateTime;

use super::{RUNNER_OWNER, RUNNER_TOKEN_FILE, TestSrcstore};
use crate::placement::PgShardCatalog;
use crate::srcstore::LayerFixture;

const LEASE: Duration = Duration::from_secs(180);

/// A regular file in a fixture's complete Git tree.
#[derive(Debug, Clone, Copy)]
pub struct TestLayerFile<'a> {
    /// Path relative to the repository root, including any selected subdirectory.
    pub path: &'a str,
    /// The raw file contents.
    pub content: &'a [u8],
    /// Whether the Git tree entry has executable mode.
    pub executable: bool,
}

/// Metadata for a deterministic fixture root commit.
#[derive(Debug, Clone, Copy)]
pub struct TestLayerCommit<'a> {
    /// Git identity (`Name <email>`) used for both author and committer.
    pub author: &'a str,
    /// Author and committer time, recorded at second precision in UTC.
    pub authored_at: OffsetDateTime,
    /// Exact commit message bytes, without any implicit trailing newline.
    pub message: &'a str,
}

/// The snapshot published by the layer fixture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestLayerSnapshot {
    /// The ID assigned by srcstore.
    pub id: i64,
    /// The generated Git commit SHA-1.
    pub commit: CommitSha,
}

impl TestSrcstore {
    /// Publishes a complete repository tree through the loopback runner protocol.
    ///
    /// The project must already have a layer or BitBake role, a project-level SCM
    /// source, and this fixture's source shard. Supply all files, in any order,
    /// relative to the repository root, even when the source selects a subdirectory.
    /// Use a branch or other symbolic ref unless the source is pinned to the
    /// exact generated commit. Repeated commits reuse the snapshot ID, and blobs
    /// already present on the shard are not uploaded again.
    ///
    /// # Panics
    ///
    /// Panics on invalid fixture data, a missing or unrunnable source, or a
    /// database, transport, or srcstore failure. Do not run an independent SCM
    /// consumer on the fixture database.
    pub async fn publish_layer(
        &self,
        project: &ProjectName,
        files: &[TestLayerFile<'_>],
        commit: TestLayerCommit<'_>,
    ) -> TestLayerSnapshot {
        let fixture = LayerFixture::new(project, files, commit);
        let router = ShardRouter::new(Arc::new(PgShardCatalog::new(self.db.clone())));
        let token = ServiceToken::new(self.temp.path().join(RUNNER_TOKEN_FILE));
        let client = RunnerClient::new(router, token).expect("create layer fixture runner client");
        let claim = self.claim_layer(project).await;

        let shard = ShardId(self.shard_id());
        let attempt = claim.attempt.number();
        let missing = client
            .negotiate_layer(shard, claim.id, attempt, &fixture.upload)
            .await
            .unwrap_or_else(|error| panic!("negotiate fixture layer {project}: {error}"));
        for digest in missing.missing {
            let bytes = Bytes::copy_from_slice(fixture.blob(&digest));
            client
                .upload_layer_blob(
                    shard,
                    claim.id,
                    attempt,
                    &digest,
                    stream::iter([Ok::<_, Infallible>(bytes)]),
                )
                .await
                .unwrap_or_else(|error| {
                    panic!("upload fixture layer {project} blob {digest}: {error}")
                });
        }
        let finished = client
            .finish_layer(shard, claim.id, attempt, &fixture.upload)
            .await
            .unwrap_or_else(|error| panic!("finish fixture layer {project}: {error}"));

        TestLayerSnapshot {
            id: finished.snapshot_id,
            commit: fixture
                .upload
                .commit_sha
                .parse()
                .expect("hex SHA-1 is a valid commit ID"),
        }
    }

    async fn claim_layer(&self, project: &ProjectName) -> ScmClaim {
        // Coordinate fixture claims across this database without reserving a
        // pool slot that the queue needs to claim the requested source.
        let mut connection = self
            .db
            .connect_direct()
            .await
            .expect("connect layer fixture guard");
        let mut guard = connection.begin().await.expect("begin layer fixture guard");
        advisory::xact_lock(&mut guard, "test-srcstore", "publish-layer")
            .await
            .expect("serialize fixture layer claims");
        let mut tx = self
            .db
            .pool()
            .begin()
            .await
            .expect("begin fixture layer sync request");
        let project_id = PgProjects
            .get_by_name(&mut tx, project)
            .await
            .expect("find fixture layer project")
            .unwrap_or_else(|| panic!("fixture layer project {project} is not registered"))
            .id;
        let source = scm::find_source(&mut tx, project_id, None)
            .await
            .expect("find fixture layer SCM source")
            .unwrap_or_else(|| panic!("fixture layer project {project} has no project SCM source"));
        assert_ne!(
            source.state,
            ScmState::Running,
            "fixture layer source for {project} is running"
        );
        scm::request_sync(&mut tx, project_id, None)
            .await
            .expect("request fixture layer sync");
        tx.commit()
            .await
            .expect("commit fixture layer sync request");

        // The queue skips locked rows. Hide competing pending rows in ID order
        // and release the locks before starting the HTTP upload.
        sqlx::query(
            "SELECT id FROM scm_sources WHERE state = 'pending' AND id <> $1
             ORDER BY id FOR NO KEY UPDATE",
        )
        .bind(source.id)
        .execute(&mut *guard)
        .await
        .expect("lock competing pending SCM sources");
        let claims = PgScmQueue::new(&self.db)
            .claim(1, LEASE, RUNNER_OWNER)
            .await;
        guard
            .rollback()
            .await
            .expect("release competing SCM row locks");
        let claim = claims
            .expect("claim fixture layer sync")
            .pop()
            .unwrap_or_else(|| panic!("fixture layer source for {project} is not ready"));
        assert_eq!(
            claim.id, source.id,
            "claimed wrong fixture layer source for {project}"
        );
        claim
    }
}
