use std::collections::BTreeMap;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use axum::body::to_bytes;
use axum::extract::Request;
use axum::middleware::{self, Next};
use axum::response::IntoResponse as _;
use obsr_db::build::Target;
use obsr_db::build::binaries::{BinaryRepository as _, PgBinaries};
use obsr_db::build::transfers::{
    InputFile, PgTransfers, Receipt, TargetSelection, TransferInput, TransferPlan, TransferTarget,
};
use obsr_db::source::revisions::{PgSources, RevisionSelector, SourceRepository as _};
use obsr_model::types::{Producer, TransferKind, TransferState};
use obsr_source::srcstore::{self, release};
use obsr_storage_client::ClientError;
use obsr_storage_client::routes::TRANSFER_PREPARE_VIEWS_PATH;
use obsr_storage_client::sign::{
    openpgp::verify_binary_detached,
    rpm::{RpmHeaders, header_signature},
};
use obsr_storage_client::v1::{MAX_PACKAGE_JSON_BYTES, ServiceTarget};

use super::*;
use crate::RPMS;
use crate::coordinator::Coordinator;
use crate::fixture_server::Server;
use crate::release_source::{self, SPEC};
use crate::storage_fixture::{bind_shard, open_source, peer_storage, serve_http};

const RELEASED: &str = "Test:Released";
const RELEASE_REPOS: [&str; 2] = ["standard", "updates"];
#[tokio::test]
async fn transfers_real_source_bytes_and_signed_rpm_to_two_release_targets_once() -> Result<()> {
    let fixture = Fixture::start().await?;
    let db = fixture.db.db();
    let mut tx = db.pool().begin().await?;
    let (source_listener, from_endpoint) =
        bind_shard(&mut tx, DbShardKind::Src, "main", ShardDefault::Keep).await?;
    let (repo_listener, repo_endpoint) =
        bind_shard(&mut tx, DbShardKind::Repo, "main", ShardDefault::Keep).await?;
    let destination = PgProjects.create(&mut tx, &RELEASED.parse()?).await?;
    let source = PgProjects
        .get_by_name(&mut tx, &PROJECT.parse()?)
        .await?
        .context("build project")?;
    let repo = |name: &str| -> Result<RepositorySpec> {
        Ok(RepositorySpec {
            name: name.parse()?,
            rebuild: None,
            block: None,
            linked_build: None,
            paths: vec![],
            architectures: vec![ARCH.parse()?],
        })
    };
    PgProjects
        .replace_meta(
            &mut tx,
            destination.id,
            &ProjectMetaSpec {
                children: ProjectMetaChildren {
                    repositories: RELEASE_REPOS.into_iter().map(repo).collect::<Result<_>>()?,
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await?;
    let release_prps = RELEASE_REPOS
        .into_iter()
        .map(|repository| {
            Ok(obsr_model::types::Prp::new(
                destination.name.clone(),
                repository.parse()?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    PgProjects
        .replace_meta(
            &mut tx,
            source.id,
            &ProjectMetaSpec {
                children: ProjectMetaChildren {
                    repositories: vec![repo(REPO)?],
                    release_targets: BTreeMap::from([(REPO.parse()?, release_prps)]),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await?;
    let actor = release_source::add_actor(&mut tx).await?;
    tx.commit().await?;

    let auth = authenticator(REPO_TOKEN)?;
    let token = fixture.dir.path().join("peer.token");
    let storage = peer_storage(db, &token, REPO_TOKEN)?;
    let state = open_source(
        &fixture.dir.path().join("source"),
        &from_endpoint,
        db,
        auth.clone(),
        storage.clone(),
    )
    .await?;
    let source_router = srcstore::router(state.clone());
    let input_package = PACKAGE.parse()?;
    let (revision, file) = release_source::seed(
        &source_router,
        &fixture.store,
        &fixture.build,
        &source.name,
        &actor,
        REPO_TOKEN,
    )
    .await?;
    let signer = fixture.signer("release-key", [0x41; 32]).await?;
    let key = signer.admin.create_key(RELEASED, None).await?;

    let preview = release::preview(&state, &source.name, &input_package)
        .await
        .map_err(|error| anyhow::anyhow!("discover release source: {error:?}"))?;
    let mut tx = db.pool().begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await?;
    let producer = Producer::Package(fixture.build.package.clone());
    let input = PgBinaries
        .list_package(&mut tx, &fixture.build.target, &producer)
        .await?
        .into_iter()
        .find(|binary| binary.file.filename.as_str() == RPMS[0].0)
        .context("real imported RPM")?;
    let mut targets = Vec::new();
    for name in RELEASE_REPOS {
        let prpa = Prpa::new(destination.name.clone(), name.parse()?, ARCH.parse()?);
        let target = resolve_target(&mut tx, &prpa)
            .await?
            .context("manual repository")?;
        targets.push(TransferTarget {
            repository_id: target.repository_id,
            arch: target.arch,
            producer: fixture.build.package.clone(),
            package_id: None,
            head_id: None,
            generation: 0,
            inputs: vec![0],
            policy_digest: None,
        });
    }
    let mut plan = TransferPlan {
        kind: TransferKind::Release,
        source_package_id: fixture.build.package_id,
        source_revision_id: revision.id,
        actor: actor.clone(),
        inputs: vec![TransferInput {
            package_id: fixture.build.package_id,
            revision_id: revision.id,
            repository_id: fixture.build.target.repository_id,
            arch: fixture.build.target.arch.clone(),
            producer: fixture.build.package.clone(),
            generation: PgBinaries
                .full_generation(&mut tx, &fixture.build.target)
                .await?,
            selection: input.file.sha256.clone(),
            files: vec![InputFile {
                binary_id: input.id,
                filename: input.file.filename.clone(),
                sha256: input.file.sha256,
            }],
        }],
        targets,
    };
    let conditions = PgTransfers
        .freeze(&mut tx, &plan, TargetSelection::All)
        .await?;
    for target in &mut plan.targets {
        target.policy_digest = conditions.policy_digest(target).cloned();
        assert!(
            target.policy_digest.is_some(),
            "release requires target signature"
        );
    }
    let settings = vec![ServiceTarget {
        project: destination.name.clone(),
        package: Some(input_package.clone()),
    }];
    let facts = release::freeze(&mut tx, preview, &actor, settings)
        .await
        .map_err(|error| anyhow::anyhow!("freeze release facts: {error:?}"))?;
    tx.commit().await?;
    let rejected = PgTransfers
        .register(db.pool(), plan.clone(), conditions.clone(), facts.clone())
        .await?;

    let coordinator = Coordinator::new(db.clone(), repo_endpoint.id, auth, storage.clone());
    let reject_second_receipt = Arc::new(AtomicBool::new(true));
    let repo_router = fixture
        .store
        .router()
        .merge(
            fixture
                .store
                .transfer_router(storage.clone(), signer.client.clone())
                .route_layer(middleware::from_fn(move |request: Request, next: Next| {
                    let reject_second_receipt = reject_second_receipt.clone();
                    async move {
                        let is_prepare = request.uri().path() == TRANSFER_PREPARE_VIEWS_PATH;
                        let response = next.run(request).await;
                        if is_prepare
                            && response.status().is_success()
                            && reject_second_receipt.swap(false, Ordering::AcqRel)
                        {
                            let decoded = to_bytes(response.into_body(), MAX_PACKAGE_JSON_BYTES)
                                .await
                                .expect("bounded target receipts");
                            let mut prepared: serde_json::Value =
                                serde_json::from_slice(&decoded).expect("prepared transfer");
                            let mut receipts: Vec<Receipt> =
                                serde_json::from_value(prepared["receipts"].take())
                                    .expect("actual target receipts");
                            assert_eq!(
                                receipts.len(),
                                2,
                                "stage both targets before injecting a failure"
                            );
                            receipts[1].files[0].binary_id = -1;
                            prepared["receipts"] =
                                serde_json::to_value(receipts).expect("encode modified receipts");
                            axum::Json(prepared).into_response()
                        } else {
                            response
                        }
                    }
                })),
        )
        .merge(coordinator.router());
    let source_server = serve_http(source_listener, source_router);
    let repo_server = Server::spawn(move |stop| async move {
        tokio::try_join!(
            async {
                axum::serve(repo_listener, repo_router)
                    .with_graceful_shutdown(stop.clone().cancelled_owned())
                    .await?;
                Ok::<(), anyhow::Error>(())
            },
            async {
                // Keep the fixture focused on direct execution and committed replay.
                stop.cancelled().await;
                coordinator.recover(&stop).await;
                Ok(())
            },
        )?;
        Ok(())
    });
    let result = time::timeout(
        DEADLINE,
        storage.execute_transfer(repo_endpoint.id, rejected.id),
    )
    .await
    .context("failed release response")?;
    assert!(
        matches!(result, Err(ClientError::Http(error)) if error.status() == axum::http::StatusCode::UNPROCESSABLE_ENTITY)
    );
    assert_eq!(
        PgTransfers.get(db.pool(), rejected.id).await?.state,
        TransferState::Aborted
    );
    let mut conn = db.pool().acquire().await?;
    assert!(
        PgPackages
            .get_by_name(&mut conn, destination.id, &input_package)
            .await?
            .is_none()
    );
    for target in &plan.targets {
        let target = Target {
            repository_id: target.repository_id,
            arch: target.arch.clone(),
        };
        assert_eq!(PgBinaries.full_generation(&mut conn, &target).await?, 0);
        assert!(
            PgBinaries
                .list_package(&mut conn, &target, &producer)
                .await?
                .is_empty()
        );
    }
    drop(conn);

    let transfer = PgTransfers
        .register(db.pool(), plan, conditions, facts)
        .await?;
    time::timeout(
        DEADLINE,
        storage.execute_transfer(repo_endpoint.id, transfer.id),
    )
    .await
    .context("first release response")??;
    let committed = PgTransfers.results(db.pool(), transfer.id).await?;
    assert_eq!(committed.len(), 2);
    assert_eq!(committed[0].revision_id, committed[1].revision_id);
    time::timeout(
        DEADLINE,
        storage.execute_transfer(repo_endpoint.id, transfer.id),
    )
    .await
    .context("committed release replay")??;
    let mut conn = db.pool().acquire().await?;
    let head = PgSources
        .get_revision(&mut conn, committed[0].package_id, RevisionSelector::Latest)
        .await?
        .context("destination source revision")?;
    assert_eq!(head.rev.get(), 1, "replay must not add a revision");
    assert_eq!(head.id, committed[0].revision_id);
    assert_eq!(head.srcmd5, revision.srcmd5);
    drop(conn);
    let bytes = storage
        .get_source_blob(
            &destination.name,
            &input_package,
            &file.md5,
            &file.name,
            None,
        )
        .await?
        .bytes()
        .await?;
    assert_eq!(bytes.as_ref(), SPEC);
    for repository in RELEASE_REPOS {
        let prpa = Prpa::new(destination.name.clone(), repository.parse()?, ARCH.parse()?);
        let bytes = storage
            .get_binary(&prpa, &fixture.build.package, &RPMS[0].0.parse()?, None)
            .await?
            .bytes()
            .await?;
        assert_ne!(bytes.as_ref(), RPMS[0].1, "release did not sign the RPM");
        let rpm = RpmHeaders::read(&mut bytes.as_ref(), bytes.len() as u64)?;
        let signature = header_signature(&rpm.metadata).context("downloaded RPM signature")?;
        verify_binary_detached(
            &mut rpm.header.as_slice(),
            &signature,
            &key.public_key,
            &key.fingerprint,
        )?;
    }
    source_server.stop().await?;
    repo_server.stop().await?;
    signer.stop().await?;
    fixture.close().await
}
