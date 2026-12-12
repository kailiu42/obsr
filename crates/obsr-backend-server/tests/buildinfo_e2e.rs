//! Exercises the production scheduler RPC and Kubernetes authentication on a standby.

use std::future::pending;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use obsr_config::components::BuildInfoAuthConfig;
use obsr_db::pool::Db;
use obsr_db::source::meta::{ProjectMetaChildren, RepositorySpec};
use obsr_db::source::projects::{PgProjects, ProjectMetaSpec, ProjectRepository as _};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository as _,
};
use obsr_db::testing::TestDb;
use obsr_model::xml::{self, BuildInfo};
use obsr_scheduler::Scheduler;
use obsr_source::placement::PgShardCatalog;
use obsr_storage_client::buildinfo::{
    MAX_REQUEST_BYTES,
    proto::{
        GetBuildInfoRequest, build_info_service_client::BuildInfoServiceClient,
        get_build_info_request::Subject,
    },
};
use obsr_storage_client::{ServiceToken, ShardRouter, StorageClient};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::{fs, time};
use tonic::metadata::{Ascii, MetadataValue};
use tonic::transport::Endpoint;
use tonic::{Code, Request};

#[path = "signing_e2e/fixture/token_review.rs"]
mod token_review;

use token_review::{ADMIN_ACCOUNT, Server, TokenReview};

const AUDIENCE: &str = "obsr-buildinfo";
const PROJECT: &str = "Test:BuildInfo";
const REPO: &str = "standard";
const ARCH: &str = "x86_64";
const SPEC: &[u8] = b"Name: test\nVersion: 1\nRelease: 1\nSummary: Test\nLicense: MIT\n";
const DEADLINE: Duration = Duration::from_secs(20);

#[tokio::test]
async fn standby_rpc_authenticates_callers_and_limits_messages() -> Result<()> {
    let db = TestDb::start().await;
    seed(db.db()).await?;
    let dir = tempfile::tempdir()?;
    let review = TokenReview::start(dir.path(), AUDIENCE).await?;
    let router = ShardRouter::new(Arc::new(PgShardCatalog::new(db.db().clone())));
    let storage = StorageClient::new(router, ServiceToken::default())?;
    let scheduler = Scheduler::new(
        db.db().clone(),
        storage,
        ARCH.parse()?,
        dir.path().join("solv"),
        "scheduler-standby".into(),
    );

    // A configured listener must fail startup without a readable reviewer token.
    let missing = dir.path().join("missing-reviewer-token");
    let max_concurrency = NonZeroU32::MIN;
    let startup = time::timeout(
        DEADLINE,
        scheduler.buildinfo_server(max_concurrency).prepare(
            TcpListener::bind(("127.0.0.1", 0)).await?,
            auth(&review, &missing)?,
            pending(),
        ),
    )
    .await?;
    assert!(startup.is_err(), "started without a reviewer credential");

    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let endpoint = format!("http://{}", listener.local_addr()?);
    let service = scheduler.buildinfo_server(max_concurrency);
    let config = auth(&review, &review.review_token)?;
    let server = Server::spawn(|shutdown| async move {
        service
            .prepare(listener, config, shutdown.cancelled_owned())
            .await?
            .await
    });
    let mut client = BuildInfoServiceClient::new(
        Endpoint::from_shared(endpoint)?
            .timeout(DEADLINE)
            .connect_lazy(),
    );
    let allowed = bearer(&review.admin_token).await?;
    let denied = bearer(&review.signing_token).await?;
    let error = client
        .get_build_info(upload(&denied, SPEC.to_vec()))
        .await
        .expect_err("an authenticated account outside the allowlist must not see buildinfo");
    assert_eq!(error.code(), Code::PermissionDenied, "{error}");

    // No project config is seeded: this known target error is part of a
    // successful RPC response and needs no repostore or scheduler leader.
    let response = client
        .get_build_info(upload(&allowed, SPEC.to_vec()))
        .await?
        .into_inner();
    let info: BuildInfo = xml::from_str(&response.buildinfo_xml)?;
    assert_eq!(
        info.project.as_ref().map(|name| name.as_str()),
        Some(PROJECT)
    );
    let expected = format!("no config ({PROJECT})");
    assert_eq!(info.error.as_deref(), Some(expected.as_str()));

    // Protobuf adds fields around the upload, so this exceeds the wire limit.
    let error = client
        .get_build_info(upload(&allowed, vec![0; MAX_REQUEST_BYTES]))
        .await
        .expect_err("the server must reject an oversized protobuf message before decoding it");
    assert_eq!(error.code(), Code::OutOfRange, "{error}");

    drop(client);
    server.stop().await?;
    review.server.stop().await?;
    db.close().await;
    Ok(())
}

async fn seed(db: &Db) -> Result<()> {
    let mut tx = db.pool().begin().await?;
    for (kind, internal_url, external_url) in [
        (
            ShardKind::Src,
            "http://src.internal.test",
            "https://src.external.test",
        ),
        (
            ShardKind::Repo,
            "http://repo.internal.test",
            "https://repo.external.test",
        ),
    ] {
        PgStorageShards
            .register_shard(
                &mut tx,
                NewStorageShard {
                    kind,
                    name: "main",
                    internal_url,
                    external_url,
                    default: ShardDefault::Promote,
                },
            )
            .await?;
    }
    let project = PgProjects.create(&mut tx, &PROJECT.parse()?).await?;
    PgProjects
        .replace_meta(
            &mut tx,
            project.id,
            &ProjectMetaSpec {
                children: ProjectMetaChildren {
                    repositories: vec![RepositorySpec {
                        name: REPO.parse()?,
                        rebuild: None,
                        block: None,
                        linked_build: None,
                        paths: vec![],
                        architectures: vec![ARCH.parse()?],
                    }],
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await?;
    tx.commit().await?;
    Ok(())
}

fn auth(review: &TokenReview, token_file: &Path) -> Result<BuildInfoAuthConfig> {
    Ok(serde_json::from_value(json!({
        "audience": AUDIENCE,
        "allowed_service_accounts": [ADMIN_ACCOUNT],
        "token_review": {
            "api_server": review.endpoint,
            "ca_file": review.ca_file,
            "token_file": token_file
        }
    }))?)
}

async fn bearer(token_file: &Path) -> Result<MetadataValue<Ascii>> {
    let token = fs::read_to_string(token_file).await?;
    Ok(format!("Bearer {}", token.trim()).parse()?)
}

fn upload(authorization: &MetadataValue<Ascii>, recipe: Vec<u8>) -> Request<GetBuildInfoRequest> {
    let mut request = Request::new(GetBuildInfoRequest {
        project: PROJECT.into(),
        repository: REPO.into(),
        arch: ARCH.into(),
        subject: Some(Subject::RepositoryFlavor(String::new())),
        upload: Some(recipe),
        ..Default::default()
    });
    request
        .metadata_mut()
        .insert("authorization", authorization.clone());
    request
}
