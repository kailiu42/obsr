use std::sync::Arc;

use anyhow::{Context as _, Result};
use obsr_db::build::aggregate::{AggregateInput, AggregateSelector, PgAggregateInputs};
use obsr_db::build::transfers::{
    InputFile, PgTransfers, Receipt, Selection, TargetSelection, TransferInput, TransferPlan,
    TransferTarget,
};
use obsr_db::source::revisions::{NewRevision, PgSources, SourceRepository, TreeEntry};
use obsr_model::types::{Producer, Rev, TransferKind};
use obsr_storage_client::sign::SignClient;
use obsr_storage_client::v1::transfer::{TRANSFER_LEASE_SECONDS, TransferAttempt, TransferView};
use obsr_storage_client::{
    CatalogFuture, ProjectPlacement, ServiceToken, ShardCatalog, ShardRouter, StorageClient,
};
use serde_json::Value;
use sqlx::PgTransaction;

use super::*;

// This shard has no peers; an accidental HTTP round trip to itself must fail.
struct NoPeers;

impl ShardCatalog for NoPeers {
    fn endpoints(&self) -> CatalogFuture<'_, Vec<ShardEndpoint>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn placement<'a>(
        &'a self,
        _project: &'a obsr_model::types::ProjectName,
    ) -> CatalogFuture<'a, Option<ProjectPlacement>> {
        Box::pin(async { Ok(None) })
    }
}

async fn create_revision(tx: &mut PgTransaction<'_>, package_id: i64, name: &str) -> Result<i64> {
    let key = SRC.parse()?;
    let digest = file(name, b"fixture");
    PgSources
        .put_tree(
            tx,
            package_id,
            &key,
            &[TreeEntry::File {
                name: name.parse()?,
                md5: digest.md5,
                sha256: digest.sha256,
                size: digest.size,
            }],
        )
        .await?;
    Ok(PgSources
        .insert_revision(
            tx,
            package_id,
            NewRevision {
                rev: Rev::new(1),
                vrev: None,
                srcmd5: &key,
                version: None,
                user_login: &"builder".parse()?,
                comment: None,
                request_id: None,
            },
            None,
        )
        .await?
        .id)
}

#[tokio::test]
async fn transfer_rejects_same_size_wrong_bytes_and_replays_without_finalize() -> Result<()> {
    let fixture = Fixture::start().await?;
    let db = fixture.db();
    let store = &fixture.store.state;
    let target = &fixture.target;
    let leader = LeaderElector::new(db)
        .acquire(
            &SchedulerEpoch::election_name(&target.arch),
            "register-aggregate",
        )
        .await?
        .context("scheduler leader")?;
    let mut tx = db.pool().begin().await?;
    let project = PgProjects
        .get_by_name(&mut tx, &PROJECT.parse()?)
        .await?
        .context("project")?;
    let aggregate = "aggregate".parse()?;
    let aggregate_package = PgPackages.create(&mut tx, project.id, &aggregate).await?;
    let head = create_revision(&mut tx, aggregate_package.id, "_aggregate").await?;
    let build_head = create_revision(&mut tx, fixture.package_id, "pkg.spec").await?;
    PgAggregateInputs
        .replace(
            &mut tx,
            &SchedulerEpoch {
                arch: target.arch.clone(),
                epoch: leader.epoch(),
            },
            head,
            target,
            &[AggregateInput {
                source: target.clone(),
                selector: AggregateSelector::Package(fixture.package.clone()),
                binaries: Vec::new(),
                options: Default::default(),
            }],
        )
        .await?;
    tx.commit().await?;
    drop(leader);

    let build = fixture
        .schedule_job_from_revision(
            &format!("{SRC}  {PACKAGE}\n"),
            false,
            "<buildinfo/>",
            Some(&"1".parse()?),
        )
        .await?;
    let files = fixture.stage_rpm(build, RPM_1).await;
    assert_eq!(
        settlement(fixture.commit(build, BuildOutcome::Succeeded, files).await).await,
        CommitResponse::Accepted
    );
    assert!(importer::import_package(store).await?);

    let producer: MultibuildName = "aggregate".parse()?;
    let binary_name = "payload.rpm".parse()?;
    let mut tx = db
        .pool()
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let generation = PgBinaries.full_generation(&mut tx, target).await?;
    let input = PgBinaries
        .find_file(
            &mut tx,
            target,
            &Producer::Package(fixture.package.clone()),
            &binary_name,
        )
        .await?
        .context("successful build binary")?;
    let plan = TransferPlan {
        kind: TransferKind::Aggregate,
        source_package_id: aggregate_package.id,
        source_revision_id: head,
        actor: "builder".parse()?,
        inputs: vec![TransferInput {
            package_id: fixture.package_id,
            revision_id: build_head,
            repository_id: target.repository_id,
            arch: target.arch.clone(),
            producer: fixture.package.clone(),
            generation,
            files: vec![InputFile {
                binary_id: input.id,
                filename: binary_name,
                sha256: input.file.sha256.clone(),
            }],
            selection: input.file.sha256,
        }],
        targets: vec![TransferTarget {
            repository_id: target.repository_id,
            arch: target.arch.clone(),
            producer: producer.clone(),
            package_id: Some(aggregate_package.id),
            head_id: Some(head),
            generation,
            inputs: vec![0],
            policy_digest: None,
        }],
    };
    let conditions = PgTransfers
        .freeze(&mut tx, &plan, TargetSelection::All)
        .await?;
    tx.commit().await?;
    let transfer = PgTransfers
        .register(db.pool(), plan, conditions, Value::Null)
        .await?;
    let lease = PgTransfers
        .claim(
            db.pool(),
            transfer.id,
            "coordinator",
            TRANSFER_LEASE_SECONDS,
        )
        .await?;
    let request = serde_json::to_vec(&TransferAttempt {
        transfer_id: transfer.id,
        attempt: lease.attempt,
        owner: lease.owner.clone(),
    })?;
    let storage = StorageClient::new(ShardRouter::new(Arc::new(NoPeers)), ServiceToken::default())?;
    let signer = SignClient::new("http://127.0.0.1:1", fixture.dir.path().join("sign-token"))?;
    let app = fixture
        .app
        .clone()
        .merge(fixture.store.transfer_router(storage, signer));
    let prepare = || {
        send(
            &app,
            Method::POST,
            obsr_storage_client::routes::TRANSFER_PREPARE_PATH,
            SERVICE,
            &[("content-type", "application/json")],
            request.clone(),
        )
    };
    let source = RepoLayout::package(target.repository_id, &target.arch, &fixture.package)?
        .join("payload.rpm")?;
    let mut wrong = RPM_1.to_vec();
    wrong[0] ^= 1;
    crate::importer::journal::write(&store.volume, &source, &wrong).await?;
    assert_eq!(prepare().await.status(), StatusCode::CONFLICT);
    crate::importer::journal::write(&store.volume, &source, RPM_1).await?;

    let first = prepare().await;
    assert_eq!(first.status(), StatusCode::OK);
    let receipts: Vec<Receipt> = serde_json::from_slice(&to_bytes(first.into_body(), 4096).await?)?;
    assert!(matches!(
        receipts[0].full.as_slice(),
        [Selection::Output { filename, .. }] if filename.as_str() == "payload.rpm"
    ));
    let replay = prepare().await;
    assert_eq!(replay.status(), StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Vec<Receipt>>(&to_bytes(replay.into_body(), 4096).await?)?,
        receipts
    );
    let download = format!("{REPO_URL}/{producer}/payload.rpm");
    assert_eq!(
        fixture.download(&download).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    PgTransfers
        .verify(db.pool(), &lease, &receipts, &[])
        .await?;
    let result = PgTransfers
        .commit_checked(db.pool(), &lease, async |_, _, _| Ok(()))
        .await?;
    let marker_path = format!("{REPO_URL}/{producer}/_transfer");
    let destination =
        RepoLayout::package(target.repository_id, &target.arch, &producer)?.join("payload.rpm")?;
    assert!(
        !fixture.dir.path().join(destination.as_str()).exists(),
        "PG commit must not publish volume bytes"
    );

    // Simulate a coordinator that never sends finalize after COMMIT.
    importer::recovery::repair_unsettled(store).await;
    assert!(!store.is_unsettled(target));
    assert_eq!(
        tokio::fs::read(fixture.dir.path().join(destination.as_str())).await?,
        RPM_1
    );
    let downloaded = fixture.download(&download).await;
    assert_eq!(downloaded.status(), StatusCode::OK);
    assert_eq!(to_bytes(downloaded.into_body(), RPM_1.len()).await?, RPM_1);
    let marker = send(&app, Method::GET, &marker_path, SERVICE, &[], Body::empty()).await;
    let found: Option<TransferView> =
        serde_json::from_slice(&to_bytes(marker.into_body(), 4096).await?)?;
    assert_eq!(
        found,
        Some(TransferView {
            transfer_id: transfer.id,
            attempt: lease.attempt,
            generation: result[0].generation,
        })
    );
    Ok(())
}
