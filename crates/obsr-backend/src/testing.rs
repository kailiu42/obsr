//! Loopback service fixtures for crates that exercise this facade in tests.
//!
//! Enabled by the `testing` feature. Callers do not need to depend on the
//! storage or scheduler service crates.

use std::path::PathBuf;

use obsr_db::pool::Db;
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository,
};
use obsr_source::testing::TestSrcstore;

mod buildinfo;
mod layers;
mod release;
mod repo_shard;

pub use buildinfo::{BuildInfoCall, TestBuildInfoServer};
pub use layers::{TestLayerCommit, TestLayerFile, TestLayerSnapshot};
pub use release::{ReleasePause, ReleaseScenario, ReleaseTarget, TestRelease, TestReleaseError};
pub use repo_shard::TestRepoShard;

const TEST_REPO_SHARD_NAME: &str = "test-repo";

/// Runs a real srcstore on a loopback port against the test's PostgreSQL database.
///
/// Connect a facade with
/// [`BackendSourceService::connect`](crate::source::BackendSourceService::connect)
/// using [`token_path`](Self::token_path). The server stops when the fixture is
/// dropped.
#[derive(Debug)]
pub struct TestSourceStore {
    inner: TestSrcstore,
    repo_shard: i64,
}

impl TestSourceStore {
    /// Registers the default source shard and starts its srcstore.
    ///
    /// Project creation also needs a default repository shard. If none is
    /// registered yet, this registers an unreachable placeholder as the
    /// default; source operations never contact it. Use [`TestRepoShard`] to
    /// serve build logs and binaries from that shard.
    ///
    /// # Panics
    ///
    /// Panics if the port, database, or filesystem cannot provision the fixture.
    pub async fn start(db: &Db) -> Self {
        let inner = TestSrcstore::start(db).await;
        let repo_shard = ensure_default_repo_shard(db).await;
        Self { inner, repo_shard }
    }

    /// Returns the token file path to pass to the storage client.
    pub fn token_path(&self) -> PathBuf {
        self.inner.token_path()
    }

    /// Returns the ID of the default source shard served by this fixture.
    pub fn shard_id(&self) -> i64 {
        self.inner.shard_id()
    }

    /// Returns the ID of the default repository shard new projects use.
    pub fn repo_shard_id(&self) -> i64 {
        self.repo_shard
    }
}

async fn ensure_default_repo_shard(db: &Db) -> i64 {
    let mut tx = db
        .pool()
        .begin()
        .await
        .expect("begin repository shard setup");
    let existing = PgStorageShards
        .list(&mut tx)
        .await
        .expect("list storage shards")
        .into_iter()
        .find(|shard| shard.kind == ShardKind::Repo && shard.is_default);
    let id = match existing {
        Some(shard) => shard.id,
        None => {
            PgStorageShards
                .register_shard(
                    &mut tx,
                    NewStorageShard {
                        kind: ShardKind::Repo,
                        name: TEST_REPO_SHARD_NAME,
                        internal_url: "http://repo.invalid",
                        external_url: "http://repo.invalid",
                        default: ShardDefault::Promote,
                    },
                )
                .await
                .expect("register placeholder repository shard")
                .id
        }
    };
    tx.commit().await.expect("commit repository shard setup");
    id
}
