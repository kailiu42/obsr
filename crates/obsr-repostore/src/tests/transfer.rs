use std::sync::Arc;

use anyhow::{Context as _, Result};
use obsr_db::build::aggregate::{AggregateInput, AggregateSelector, PgAggregateInputs};
use obsr_db::build::scc::{roots, views};
use obsr_db::build::transfers::{
    InputFile, Lease, PgTransfers, Receipt, Selection, TargetSelection, TransferInput,
    TransferPlan, TransferTarget, TransferViewUpdate,
};
use obsr_db::leader::Leadership;
use obsr_db::source::revisions::{NewRevision, PgSources, SourceRepository, TreeEntry};
use obsr_filestore::StoreError;
use obsr_model::types::{Producer, Rev, TransferKind};
use obsr_storage_client::routes::{TRANSFER_PREPARE_PATH, TRANSFER_PREPARE_VIEWS_PATH};
use obsr_storage_client::sign::SignClient;
use obsr_storage_client::v1::transfer::{
    PreparedView, TRANSFER_LEASE_SECONDS, TransferAttempt, TransferView,
};
use obsr_storage_client::{
    CatalogFuture, ProjectPlacement, ServiceToken, ShardCatalog, ShardRouter, StorageClient,
};
use serde::Deserialize;
use serde_json::Value;
use sqlx::PgTransaction;

use crate::importer::candidate::{Manifest, store_view};
use crate::transfer::Journal;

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

async fn build_source(fixture: &Fixture) -> Result<i64> {
    let mut tx = fixture.db().pool().begin().await?;
    let revision = create_revision(&mut tx, fixture.package_id, "pkg.spec").await?;
    tx.commit().await?;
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
    assert!(importer::import_package(&fixture.store.state).await?);
    Ok(revision)
}

async fn aggregate_leadership(fixture: &Fixture) -> Result<Leadership> {
    LeaderElector::new(fixture.db())
        .acquire(
            &SchedulerEpoch::election_name(&fixture.target.arch),
            "register-aggregate",
        )
        .await?
        .context("scheduler leader")
}

async fn register_aggregate(
    fixture: &Fixture,
    leader: &Leadership,
    name: &str,
    build_head: i64,
) -> Result<Lease> {
    let db = fixture.db();
    let target = &fixture.target;
    let mut tx = db.pool().begin().await?;
    let project = PgProjects
        .get_by_name(&mut tx, &PROJECT.parse()?)
        .await?
        .context("project")?;
    let aggregate = name.parse()?;
    let aggregate_package = PgPackages.create(&mut tx, project.id, &aggregate).await?;
    let head = create_revision(&mut tx, aggregate_package.id, "_aggregate").await?;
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
            producer: name.parse()?,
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
    Ok(PgTransfers
        .claim(
            db.pool(),
            transfer.id,
            "coordinator",
            TRANSFER_LEASE_SECONDS,
        )
        .await?)
}

fn prepare_request(lease: &Lease) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&TransferAttempt {
        transfer_id: lease.id,
        attempt: lease.attempt,
        owner: lease.owner.clone(),
    })?)
}

fn transfer_app(fixture: &Fixture) -> Result<Router> {
    let storage = StorageClient::new(ShardRouter::new(Arc::new(NoPeers)), ServiceToken::default())?;
    let signer = SignClient::new("http://127.0.0.1:1", fixture.dir.path().join("sign-token"))?;
    Ok(fixture
        .app
        .clone()
        .merge(fixture.store.transfer_router(storage, signer)))
}

#[tokio::test]
async fn transfer_rejects_same_size_wrong_bytes_and_replays_without_finalize() -> Result<()> {
    let fixture = Fixture::start().await?;
    let db = fixture.db();
    let store = &fixture.store.state;
    let target = &fixture.target;
    let producer: MultibuildName = "aggregate".parse()?;
    let build_head = build_source(&fixture).await?;
    let leader = aggregate_leadership(&fixture).await?;
    let lease = register_aggregate(&fixture, &leader, producer.as_str(), build_head).await?;
    drop(leader);
    let request = prepare_request(&lease)?;
    let app = transfer_app(&fixture)?;
    let prepare = || {
        send(
            &app,
            Method::POST,
            TRANSFER_PREPARE_PATH,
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
            transfer_id: lease.id,
            attempt: lease.attempt,
            generation: result[0].generation,
        })
    );
    Ok(())
}

async fn assert_prepare_blocks_collection(db: &Db) -> Result<()> {
    let mut scan = roots::begin_scan(db.pool())
        .await?
        .context("no concurrent collector on this database")?;
    let page_size = NonZeroU32::new(16).unwrap();
    while !scan.next_page(page_size).await?.is_empty() {}
    assert!(
        scan.admit(NonZeroU32::MIN).await?.is_none(),
        "an unsettled transfer must exclude collection"
    );
    Ok(())
}

#[derive(Deserialize)]
struct VersionedPrepare {
    receipts: Vec<Receipt>,
    views: Vec<PreparedView>,
}

#[tokio::test]
async fn restart_reclaims_transfer_preparation_abandoned_before_copy() -> Result<()> {
    let fixture = Fixture::start().await?;
    let db = fixture.db();
    let store = &fixture.store.state;
    let target = &fixture.target;
    let base = store_view(&store.volume, &Manifest::default()).await?;
    let mut tx = db.pool().begin().await?;
    let base = views::create_view(&mut tx, target, views::ViewKind::Ordinary, None, &base).await?;
    views::publish_ordinary_with_writer(&mut tx, target, None, base).await?;
    tx.commit().await?;
    let build_head = build_source(&fixture).await?;
    let leader = aggregate_leadership(&fixture).await?;
    let abandoned = register_aggregate(&fixture, &leader, "abandoned", build_head).await?;
    let live = register_aggregate(&fixture, &leader, "aggregate", build_head).await?;
    drop(leader);

    let contents = b"unreferenced immutable bytes left by an interrupted writer";
    let orphan = format!("scc/objects/{}", hex::encode(Sha256::digest(contents))).parse()?;
    importer::journal::write(&store.volume, &orphan, contents).await?;
    let stage = RepoLayout::repository_staging()?.join("100")?;
    Journal::new(target, abandoned.id, abandoned.attempt)?
        .register_prepare(store, &stage)
        .await?;
    assert_prepare_blocks_collection(db).await?;

    let app = transfer_app(&fixture)?;
    let response = send(
        &app,
        Method::POST,
        TRANSFER_PREPARE_VIEWS_PATH,
        SERVICE,
        &[("content-type", "application/json")],
        prepare_request(&live)?,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let VersionedPrepare { receipts, views } =
        serde_json::from_slice(&to_bytes(response.into_body(), 4096).await?)?;
    let [view]: [_; 1] = views.try_into().expect("one prepared stable view");

    // The process stopped after registration of the private stage, before copying or arming it.
    importer::recovery::clear_staging(store).await?;
    importer::recover(store).await?;
    crate::scc::recover_prepares(store).await?;
    assert!(!store.volume.tree_exists(&stage).await?);
    assert_prepare_blocks_collection(db).await?;

    PgTransfers.verify(db.pool(), &live, &receipts, &[]).await?;
    PgTransfers
        .commit_checked_with_views(
            db.pool(),
            &live,
            &[TransferViewUpdate {
                target: target.clone(),
                expected: Some(view.expected),
                manifest: view.manifest,
            }],
            async |_, _, _| Ok(()),
        )
        .await?;
    importer::recover(store).await?;

    // The abandoned lease is still live. Only startup recovery could have
    // retired its pin; the other transfer retired its pin when replayed.
    timeout(Duration::from_secs(3), async {
        let mut retry = tokio::time::interval(Duration::from_millis(10));
        loop {
            retry.tick().await;
            if crate::scc::gc::sweep(store).await? != 0 {
                return Ok::<_, anyhow::Error>(());
            }
        }
    })
    .await
    .context("collector never reclaimed the abandoned transfer's orphan")??;
    assert!(matches!(
        store.volume.open_object(&orphan).await,
        Err(StoreError::NotFound)
    ));
    let downloaded = fixture
        .download(&format!("{REPO_URL}/aggregate/payload.rpm"))
        .await;
    assert_eq!(downloaded.status(), StatusCode::OK);
    assert_eq!(to_bytes(downloaded.into_body(), RPM_1.len()).await?, RPM_1);
    Ok(())
}
