use std::{net::Ipv4Addr, sync::Arc};

use obsr_db::build::scc::{
    ledger::{self, Component, Dispatch, Dispatched, Guard, Start, Started},
    policy, roots,
};
use obsr_model::scc::{PolicyMode, PolicyOptions, PolicyRevision};
use obsr_model::types::{Producer, ProjectName};
use obsr_storage_client::{
    CatalogFuture, ClientError, PreparedInputs, ProjectPlacement, ServiceToken, ShardCatalog,
    ShardRouter, StorageClient,
    scc::{InputSelection, LegacyInput},
};
use tokio::{net::TcpListener, task::JoinHandle};

use super::super::*;

struct FixtureShards {
    endpoints: Vec<ShardEndpoint>,
    consumer: ShardId,
}

impl ShardCatalog for FixtureShards {
    fn endpoints(&self) -> CatalogFuture<'_, Vec<ShardEndpoint>> {
        Box::pin(async { Ok(self.endpoints.clone()) })
    }

    fn placement<'a>(
        &'a self,
        project: &'a ProjectName,
    ) -> CatalogFuture<'a, Option<ProjectPlacement>> {
        Box::pin(async {
            Ok(
                (project.as_str() == REMOTE_PROJECT).then_some(ProjectPlacement {
                    src: self.consumer,
                    repo: self.consumer,
                }),
            )
        })
    }
}

struct SourceServer(JoinHandle<std::io::Result<()>>);

impl Drop for SourceServer {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[tokio::test]
async fn freezes_exact_legacy_bytes_on_source_shard_and_rejects_missing_refs() -> anyhow::Result<()>
{
    let source = Fixture::start().await?;
    source.commit_rpm(RPM_1, FIRST_LOG).await?;
    assert!(importer::import_package(&source.store.state).await?);
    let source_shard = source.store.state.shard.id;
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let origin = format!("http://{}", socket.local_addr()?);
    let consumer_socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let consumer_origin = format!("http://{}", consumer_socket.local_addr()?);
    let mut conn = source.db().pool().acquire().await?;
    let remote = PgProjects
        .get_by_name(&mut conn, &REMOTE_PROJECT.parse()?)
        .await?
        .context("remote consumer project")?;
    drop(conn);
    let consumer_endpoint = ShardEndpoint {
        kind: ShardKind::Repository,
        id: ShardId(remote.repo_shard_id),
        name: "remote".into(),
        internal_url: consumer_origin.parse()?,
        external_url: consumer_origin.parse()?,
    };
    let token = source.workspace.path().join("freeze-token");
    std::fs::write(&token, SERVICE)?;
    let client = StorageClient::new(
        ShardRouter::new(Arc::new(FixtureShards {
            endpoints: vec![
                ShardEndpoint {
                    kind: ShardKind::Repository,
                    id: source_shard,
                    name: "main".into(),
                    internal_url: origin.parse()?,
                    external_url: origin.parse()?,
                },
                consumer_endpoint.clone(),
            ],
            consumer: consumer_endpoint.id,
        })),
        ServiceToken::new(token),
    )?;
    assert!(source.store.state.scc_storage.set(client.clone()).is_ok());
    let router = source.app.clone();
    let _server = SourceServer(tokio::spawn(
        async move { axum::serve(socket, router).await },
    ));

    let consumer_dir = tempfile::tempdir_in(source.workspace.path())?;
    let consumer = Repostore::open(
        Volume::open(
            consumer_dir.path(),
            VolumeIdentity::new("repo", "remote"),
            VolumeOptions::default(),
        )
        .await?,
        &consumer_endpoint,
        source.db().clone(),
        source.store.state.auth.clone(),
        VolumeSettings {
            root: consumer_dir.path().to_owned(),
            max_object_bytes: MAX_OBJECT_BYTES,
            pesign: Default::default(),
            plan_cache: None,
            evidence: None,
        },
    )
    .await?;
    assert!(consumer.state.scc_storage.set(client.clone()).is_ok());
    let consumer_router = consumer.router();
    let _consumer_server = SourceServer(tokio::spawn(async move {
        axum::serve(consumer_socket, consumer_router).await
    }));

    let old = file("payload.rpm", RPM_1);
    let selection = LegacyInput {
        name: RPM_NAME.into(),
        prpa: Prpa::new(PROJECT.parse()?, REPO.parse()?, ARCH.parse()?),
        producer: Producer::from(source.package.clone()),
        filename: old.name.parse()?,
        sha256: old.sha256,
        size: old.size,
        shard: source_shard,
    };
    let consumer_prpa: Prpa = format!("{REMOTE_PROJECT}/{REPO}/{ARCH}").parse()?;
    client.check_scc_readiness(consumer_endpoint.id).await?;
    let prepared = client
        .prepare_scc_selections(&consumer_prpa, &[InputSelection::Legacy(selection.clone())])
        .await?;
    let manifest = client
        .scc_inputs(prepared.shard(), prepared.reference())
        .await?;
    let [fixed] = manifest.as_slice() else {
        anyhow::bail!("expected a single frozen dependency");
    };
    let original_manifest = prepared.reference().clone();
    let pin = roots::PreparePinId(prepared.pin_id());
    let lease = dispatch_consumer(&source, remote.id, prepared).await?;
    let mut tx = source.db().pool().begin().await?;
    assert!(!roots::release_prepare(&mut tx, pin).await?);
    tx.rollback().await?;
    assert!(selection.matches(fixed));
    assert_eq!(fixed.shard, source_shard.0);
    let object = fixed.artifact.key.parse()?;
    assert!(matches!(
        consumer.state.volume.open_object(&object).await,
        Err(obsr_filestore::StoreError::NotFound)
    ));

    source.commit_rpm(RPM_2, SECOND_LOG).await?;
    assert!(importer::import_package(&source.store.state).await?);
    let current = file("payload.rpm", RPM_2);
    for invalid in [
        selection.clone(),
        LegacyInput {
            filename: FULL_NAME.parse()?,
            sha256: current.sha256.clone(),
            size: current.size,
            ..selection.clone()
        },
        LegacyInput {
            producer: Producer::Volatile,
            sha256: current.sha256.clone(),
            size: current.size,
            ..selection.clone()
        },
        LegacyInput {
            sha256: current.sha256,
            size: current.size + 1,
            ..selection
        },
    ] {
        assert!(matches!(
            client.freeze_scc_input(&invalid).await,
            Err(ClientError::Http(error)) if error.status() == StatusCode::NOT_FOUND
        ));
    }
    let url = obsr_storage_client::routes::worker_binary_url(
        &origin.parse()?,
        &fixed.prpa,
        &fixed.producer,
        &fixed.filename,
    )?;
    let worker_token = capability(lease, 0, 0);
    let response = send(
        &source.app,
        Method::GET,
        url.path(),
        worker_token.as_str(),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(response.into_body(), RPM_1.len()).await?.as_ref(),
        RPM_1
    );

    let reused = consumer.prepare_scc_inputs(&manifest).await?;
    assert_eq!(reused.reference(), &original_manifest);
    if let Some(mut scan) = roots::begin_scan(source.db().pool()).await? {
        while !scan.next_page(NonZeroU32::MIN).await?.is_empty() {}
        assert!(scan.admit(NonZeroU32::MIN).await?.is_none());
    }

    source.store.state.volume.remove_file(&object).await?;
    let result = consumer.prepare_scc_inputs(&manifest).await;
    assert!(matches!(
        result,
        Err(error) if matches!(
            error.downcast_ref::<ClientError>(),
            Some(ClientError::Http(error)) if error.status() == StatusCode::NOT_FOUND
        )
    ));
    Ok(())
}

async fn dispatch_consumer(
    f: &Fixture,
    project_id: i64,
    prepared: PreparedInputs,
) -> anyhow::Result<JobLease> {
    let prpa = Prpa::new(REMOTE_PROJECT.parse()?, REPO.parse()?, ARCH.parse()?);
    let arch = prpa.arch().clone();
    let election = LeaderElector::new(f.db())
        .acquire(&SchedulerEpoch::election_name(&arch), "freeze-consumer")
        .await?
        .context("scheduler leadership")?;
    let epoch = SchedulerEpoch {
        arch,
        epoch: election.epoch(),
    };
    let mut tx = f.db().pool().begin().await?;
    let target = resolve_target(&mut tx, &prpa)
        .await?
        .context("consumer target")?;
    let producer = PgPackages
        .create(&mut tx, project_id, &PACKAGE.parse()?)
        .await?;
    let policy = policy::write_policy(
        &mut tx,
        project_id,
        PolicyRevision(0),
        PolicyOptions {
            mode: Some(PolicyMode::Bounded),
            ..PolicyOptions::default()
        },
        &"freeze-test".parse()?,
    )
    .await?;
    let components = [Component {
        key: "consumer",
        graph_hash: "consumer-graph",
        members: std::slice::from_ref(&f.package),
        candidate: None,
    }];
    let Started::New(_, runs) = ledger::start(
        &mut tx,
        &epoch,
        &target,
        Start {
            events: &["bootstrap"],
            policy_revision: policy.revision,
            stable: None,
            replaces: &[],
            components: &components,
        },
    )
    .await?
    else {
        anyhow::bail!("expected a new consumer generation");
    };
    let meta = format!("{SRC}  {PACKAGE}\n");
    let Dispatched::New(job, _) = ledger::dispatch(
        &mut tx,
        &epoch,
        Guard {
            run: runs[0],
            stable: None,
        },
        Dispatch {
            job: NewBuildJob {
                target: &target,
                package_name: &f.package,
                job_name: f.package.as_str(),
                srcmd5: &SRC.parse()?,
                verifymd5: Some(&VERIFY.parse()?),
                rev: None,
                versrel: "1-1",
                recipe_type: None,
                recipe_max_jobs: None,
                bcnt: 1,
                reason: None,
                buildinfo: "<buildinfo/>",
                meta: &meta,
                meta_md5: &meta_md5(&meta),
                sign: false,
                dispatch_score: 0.0,
            },
            producer_id: producer.id,
            actual: prepared.reference(),
            input_view: None,
        },
    )
    .await?
    else {
        anyhow::bail!("expected a new consumer job");
    };
    assert!(roots::release_prepare(&mut tx, roots::PreparePinId(prepared.pin_id())).await?);
    tx.commit().await?;
    prepared.release().await?;
    let lease = f.claim().await?;
    assert_eq!(lease.job.id, job);
    Ok(lease)
}
