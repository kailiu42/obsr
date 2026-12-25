//! Loopback source storage for tests that exercise the internal HTTP protocol.

mod layers;
mod write_audit;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::extract::{MatchedPath, Request};
use axum::http::Method;
use axum::middleware::{self, Next};
use obsr_db::pool::Db;
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository,
};
use obsr_filestore::{Volume, VolumeIdentity, VolumeOptions};
use obsr_proto::capability::CapabilityKeyring;
use obsr_storage_client::server::auth::{
    AuthError, CallerAuthenticator, RunnerTokenVerifier, RunnerVerification, ServiceTokenVerifier,
    Verification,
};
use obsr_storage_client::{ShardCatalog, ShardId};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::placement::PgShardCatalog;
use crate::srcstore::{SrcstoreState, router};

pub use layers::{TestLayerCommit, TestLayerFile, TestLayerSnapshot};
pub use write_audit::{WriteAudit, WriteAuditWindow};

const SERVICE_TOKEN: &str = "source-loopback-fixture";
const RUNNER_TOKEN: &str = "source-loopback-fixture-runner";
const TOKEN_FILE: &str = "token";
const RUNNER_TOKEN_FILE: &str = "runner-token";
const RUNNER_OWNER: &str = "system:serviceaccount:test:obsr-service-runner";

/// Runs a real srcstore on a loopback port against the test's PostgreSQL database.
#[derive(Debug)]
pub struct TestSrcstore {
    db: Db,
    server: JoinHandle<()>,
    requests: Arc<Mutex<Vec<(Method, MatchedPath)>>>,
    temp: TempDir,
    volume_path: PathBuf,
    shard: i64,
}

impl TestSrcstore {
    /// Registers and starts the default source shard with an isolated temporary volume.
    ///
    /// # Panics
    ///
    /// Panics if the port, database, or filesystem cannot provision the test fixture.
    pub async fn start(db: &Db) -> Self {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind test source server to loopback");
        let endpoint_url = format!(
            "http://{}",
            listener.local_addr().expect("loopback address")
        );
        let mut tx = db
            .pool()
            .begin()
            .await
            .expect("begin source shard registration");
        let shard = PgStorageShards
            .register_shard(
                &mut tx,
                NewStorageShard {
                    kind: ShardKind::Src,
                    name: "test-source",
                    internal_url: &endpoint_url,
                    external_url: &endpoint_url,
                    default: ShardDefault::Promote,
                },
            )
            .await
            .expect("register default test source shard");
        tx.commit().await.expect("commit source shard registration");

        let temp = tempfile::tempdir().expect("create test source fixture directory");
        let volume_path = temp.path().join("volume");
        std::fs::create_dir(&volume_path).expect("create test source volume directory");
        std::fs::write(temp.path().join(TOKEN_FILE), SERVICE_TOKEN).expect("write fixture token");
        std::fs::write(temp.path().join(RUNNER_TOKEN_FILE), RUNNER_TOKEN)
            .expect("write fixture runner token");
        let volume = Volume::open(
            &volume_path,
            VolumeIdentity::new("src", shard.id),
            VolumeOptions::default(),
        )
        .await
        .expect("open test source volume");
        let endpoint = PgShardCatalog::new(db.clone())
            .endpoints()
            .await
            .expect("discover test source shard")
            .into_iter()
            .find(|endpoint| endpoint.id == ShardId(shard.id))
            .expect("source endpoint is in the shard catalog");
        let keyring = CapabilityKeyring::from_pem_entries(std::iter::empty::<(&str, &str)>())
            .expect("empty keyring for service and runner requests");
        let auth = CallerAuthenticator::new(keyring, FixtureToken).with_runner(FixtureRunnerToken);
        let state = SrcstoreState::new(volume, &endpoint, db.clone(), auth)
            .expect("initialize test source shard");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        let app = router(state).layer(middleware::from_fn(
            move |path: MatchedPath, request: Request, next: Next| {
                log.lock()
                    .expect("request log")
                    .push((request.method().clone(), path));
                next.run(request)
            },
        ));
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve source fixture");
        });
        Self {
            db: db.clone(),
            server,
            requests,
            temp,
            volume_path,
            shard: shard.id,
        }
    }

    /// Returns the methods and route templates observed since the last reset.
    pub fn requests(&self) -> Vec<(Method, MatchedPath)> {
        self.requests.lock().expect("request log").clone()
    }

    /// Discards requests made during fixture setup or earlier operations.
    pub fn clear_requests(&self) {
        self.requests.lock().expect("request log").clear();
    }

    /// Returns the persisted source shard ID.
    pub fn shard_id(&self) -> i64 {
        self.shard
    }

    /// Returns the root of the source volume.
    pub fn volume_path(&self) -> &Path {
        &self.volume_path
    }

    /// Returns the projected service token path for a storage client.
    pub fn token_path(&self) -> PathBuf {
        self.temp.path().join(TOKEN_FILE)
    }
}

impl Drop for TestSrcstore {
    fn drop(&mut self) {
        self.server.abort();
    }
}

struct FixtureToken;

impl ServiceTokenVerifier for FixtureToken {
    fn verify<'a>(&'a self, bearer: &'a str) -> Verification<'a> {
        Box::pin(async move {
            if bearer == SERVICE_TOKEN {
                Ok(())
            } else {
                Err(AuthError::InvalidToken)
            }
        })
    }
}

struct FixtureRunnerToken;

impl RunnerTokenVerifier for FixtureRunnerToken {
    fn verify_runner<'a>(&'a self, bearer: &'a str) -> RunnerVerification<'a> {
        Box::pin(async move {
            match bearer {
                RUNNER_TOKEN => Ok(Arc::from(RUNNER_OWNER)),
                SERVICE_TOKEN => Err(AuthError::Forbidden),
                _ => Err(AuthError::InvalidToken),
            }
        })
    }
}
