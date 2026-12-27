use axum::body::Body;
use axum::http::{Request, header};
use obsr_db::source::projects::ProjectRepository as _;
use obsr_model::types::{ProjectName, Prpa, Sha256};
use obsr_model::yocto::LayerPath;
use obsr_proto::dataplane::REPR_DIGEST;
use obsr_storage_client::v1::{
    ByteRange, ContentRange, LogSelect, YoctoDownloadKey, repr_digest_header,
};
use obsr_storage_client::{
    CatalogFuture, ClientError, HttpError, ProjectPlacement, ShardCatalog, ShardEndpoint, ShardId,
    ShardKind, ShardRouter, StorageClient,
};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tower::ServiceExt as _;

use super::super::{
    ARCH, PROJECT, PgProjects, ProjectMetaChildren, ProjectMetaSpec, REPO, RepositorySpec,
    resolve_target,
};
use super::{
    A, ARTIFACT, Arc, Attempt, B, BuildOutcome, Composition, Duration, Fixture, JobLease, Method,
    SERVICE, ServiceToken, StatusCode, YoctoUnitResult, YoctoUnitStatus, bytes, file, importer,
    planned, send, success,
};

const OTHER_PROJECT: &str = "Test:YoctoOther";
const NATIVE: &str = "foo:native";
const NATIVE_ARTIFACT: &str = "deploy/native.bin";

struct LocalShard(ShardEndpoint);

impl ShardCatalog for LocalShard {
    fn endpoints(&self) -> CatalogFuture<'_, Vec<ShardEndpoint>> {
        Box::pin(async { Ok(vec![self.0.clone()]) })
    }

    fn placement<'a>(
        &'a self,
        project: &'a ProjectName,
    ) -> CatalogFuture<'a, Option<ProjectPlacement>> {
        Box::pin(async move {
            Ok(
                matches!(project.as_str(), PROJECT | OTHER_PROJECT).then_some(ProjectPlacement {
                    src: ShardId(0),
                    repo: self.0.id,
                }),
            )
        })
    }
}

struct Downloads {
    client: StorageClient,
    task: JoinHandle<std::io::Result<()>>,
}

impl Downloads {
    async fn start(repo: &Fixture) -> anyhow::Result<Self> {
        let socket = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let origin = format!("http://{}", socket.local_addr()?);
        let shard = &repo.store.state.shard;
        let catalog = LocalShard(ShardEndpoint {
            kind: ShardKind::Repository,
            id: shard.id,
            name: shard.name.clone(),
            internal_url: origin.parse()?,
            external_url: origin.parse()?,
        });
        let token = repo.workspace.path().join("download-token");
        std::fs::write(&token, SERVICE)?;
        let client = StorageClient::new(
            ShardRouter::new(Arc::new(catalog)),
            ServiceToken::new(token),
        )?;
        let router = repo.app.clone();
        let task = tokio::spawn(async move { axum::serve(socket, router).await });
        Ok(Self { client, task })
    }
}

impl Drop for Downloads {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn key(project: &str, unit: &str, lease: JobLease) -> anyhow::Result<YoctoDownloadKey> {
    Ok(YoctoDownloadKey {
        prpa: Prpa::new(project.parse()?, REPO.parse()?, ARCH.parse()?),
        unit: unit.parse()?,
        job: lease.job.id,
        attempt: lease.job.attempt,
    })
}

fn route(key: &YoctoDownloadKey, resource: &str) -> String {
    let prpa = &key.prpa;
    format!(
        "/v1/yocto/{}/{}/{}/{}/{}/{}/{resource}",
        prpa.project(),
        prpa.repository(),
        prpa.arch(),
        key.unit,
        key.job,
        key.attempt,
    )
}

fn sha(body: &[u8]) -> Sha256 {
    file(ARTIFACT, body).sha256
}

fn http_error(error: ClientError, expected: StatusCode) -> HttpError {
    let ClientError::Http(error) = error else {
        panic!("expected HTTP {expected}, got {error}");
    };
    assert_eq!(error.status(), expected);
    error
}

async fn assert_artifact(
    client: &StorageClient,
    key: &YoctoDownloadKey,
    path: &LayerPath,
    expected: &[u8],
) -> anyhow::Result<()> {
    let digest = sha(expected);
    let response = client.get_yocto_artifact(key, path, &digest, None).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.bytes().await?, expected);
    Ok(())
}

async fn assert_log(
    client: &StorageClient,
    key: &YoctoDownloadKey,
    select: LogSelect,
    expected: &[u8],
) -> anyhow::Result<()> {
    let response = client.get_yocto_log(key, select, None).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.bytes().await?, expected);
    Ok(())
}

async fn use_other_composition(fixture: &mut Composition) -> anyhow::Result<()> {
    let prpa = Prpa::new(OTHER_PROJECT.parse()?, REPO.parse()?, ARCH.parse()?);
    let mut tx = fixture.repo.db().pool().begin().await?;
    let project = PgProjects.create(&mut tx, prpa.project()).await?;
    PgProjects
        .replace_meta(
            &mut tx,
            project.id,
            &ProjectMetaSpec {
                children: ProjectMetaChildren {
                    repositories: vec![RepositorySpec {
                        name: prpa.repository().clone(),
                        rebuild: None,
                        block: None,
                        linked_build: None,
                        paths: vec![],
                        architectures: vec![prpa.arch().clone()],
                    }],
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await?;
    let target = resolve_target(&mut tx, &prpa)
        .await?
        .expect("second target");
    tx.commit().await?;
    fixture.repo.target = target;
    fixture.context = Composition::context_for(&fixture.repo).await?;
    Ok(())
}

#[tokio::test]
async fn downloads_bind_the_target_full_unit_attempt_and_artifact() -> anyhow::Result<()> {
    let mut fixture = Composition::start().await?;
    let mut native = planned(NATIVE, A, &[]);
    native.pn = "foo-native".into();
    let plan = fixture
        .install(vec![
            planned("foo", A, &[]),
            native,
            planned("failed", A, &[]),
        ])
        .await?;
    let lease = fixture
        .schedule(plan, &["foo".parse()?, NATIVE.parse()?, "failed".parse()?])
        .await?;
    let meta = br#"{"version":1,"logs":[{"unit":"foo","offset":0,"size":3},
        {"unit":"foo:native","offset":3,"size":6},{"unit":"failed","offset":9,"size":3}]}"#;
    let request = fixture
        .stage(
            lease,
            BuildOutcome::Failed,
            vec![
                success("foo", A),
                success(NATIVE, A),
                YoctoUnitResult {
                    unit: "failed".parse()?,
                    status: YoctoUnitStatus::Failed {
                        actual_signature: Some(A.parse()?),
                        details: None,
                    },
                },
            ],
            &[("foo", ARTIFACT), (NATIVE, NATIVE_ARTIFACT)],
            &[
                (ARTIFACT, b"main output"),
                (NATIVE_ARTIFACT, b"native output"),
                ("logfile", b"foonativebad"),
                ("meta", meta),
            ],
        )
        .await;
    fixture.commit_and_import(lease, &request).await?;
    use_other_composition(&mut fixture).await?;
    let other = fixture.publish_foo(A, A, b"main output", b"alt").await?;
    let downloads = Downloads::start(&fixture.repo).await?;
    let client = &downloads.client;
    let path = ARTIFACT.parse()?;
    let native_path = NATIVE_ARTIFACT.parse()?;
    let foo = key(PROJECT, "foo", lease)?;
    let native = key(PROJECT, NATIVE, lease)?;
    let failed = key(PROJECT, "failed", lease)?;
    let alternate = key(OTHER_PROJECT, "foo", other)?;
    assert_artifact(client, &foo, &path, b"main output").await?;
    assert_artifact(client, &native, &native_path, b"native output").await?;
    assert_artifact(client, &alternate, &path, b"main output").await?;
    for (selected, log) in [
        (&foo, b"foo".as_slice()),
        (&native, b"native".as_slice()),
        (&alternate, b"alt".as_slice()),
    ] {
        assert_log(client, selected, LogSelect::Last, log).await?;
        assert_log(client, selected, LogSelect::LastSucceeded, log).await?;
    }
    assert_log(client, &failed, LogSelect::Last, b"bad").await?;
    http_error(
        client
            .head_yocto_log(&failed, LogSelect::LastSucceeded)
            .await
            .expect_err("a failed unit has no successful log"),
        StatusCode::NOT_FOUND,
    );

    let mut wrong_attempt = key(PROJECT, "foo", lease)?;
    wrong_attempt.attempt = Attempt::new(lease.job.attempt.get() + 1);
    for mismatched in [
        key(OTHER_PROJECT, "foo", lease)?,
        key(PROJECT, "foo", other)?,
        wrong_attempt,
    ] {
        http_error(
            client
                .get_yocto_artifact(&mismatched, &path, &sha(b"main output"), None)
                .await
                .expect_err("artifact attempt does not belong to the selected target"),
            StatusCode::NOT_FOUND,
        );
        for select in [LogSelect::Last, LogSelect::LastSucceeded] {
            http_error(
                client
                    .head_yocto_log(&mismatched, select)
                    .await
                    .expect_err("log attempt does not belong to the selected target"),
                StatusCode::NOT_FOUND,
            );
        }
    }
    for (selected, path, digest) in [
        (&foo, &native_path, sha(b"native output")),
        (&native, &path, sha(b"main output")),
        (&failed, &path, sha(b"main output")),
        (&foo, &path, sha(b"wrong digest")),
    ] {
        http_error(
            client
                .head_yocto_artifact(selected, path, &digest)
                .await
                .expect_err("artifact receipt does not match"),
            StatusCode::NOT_FOUND,
        );
    }
    drop(downloads);
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn downloads_serve_ranges_without_the_plan_cache_or_uploaded_files() -> anyhow::Result<()> {
    let mut fixture = Composition::start().await?;
    let lease = fixture.finish_foo().await?;
    assert!(fixture.import().await?);
    assert!(!fixture.seal(lease)?.try_exists()?);
    // Simulate reopening the service without a plan cache after an import.
    fixture.graphs.clear();
    fixture.repo.app = axum::Router::new();
    Arc::get_mut(&mut fixture.repo.store.state.0)
        .expect("fixture owns repository state")
        .plan_cache = None;
    fixture.repo.app = fixture.repo.store.router();
    let downloads = Downloads::start(&fixture.repo).await?;
    let client = &downloads.client;
    let selected = key(PROJECT, "foo", lease)?;
    let path = ARTIFACT.parse()?;
    let artifact = b"foo build";
    let digest = sha(artifact);
    let repr_digest = repr_digest_header(&digest);
    let etag = format!("\"{digest}\"");

    let get = client
        .get_yocto_artifact(&selected, &path, &digest, None)
        .await?;
    assert_eq!(get.status(), StatusCode::OK);
    assert_eq!(get.headers()[REPR_DIGEST], repr_digest.as_str());
    assert_eq!(sha(&get.bytes().await?), digest);
    let head = client
        .head_yocto_artifact(&selected, &path, &digest)
        .await?;
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(head.headers()[header::CONTENT_LENGTH], "9");
    assert_eq!(head.headers()[header::ETAG], etag.as_str());
    assert_eq!(head.headers()[REPR_DIGEST], repr_digest.as_str());
    assert!(head.bytes().await?.is_empty());
    let partial = client
        .get_yocto_artifact(
            &selected,
            &path,
            &digest,
            Some(ByteRange::Inclusive { start: 2, end: 5 }),
        )
        .await?;
    assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(partial.headers()[header::CONTENT_RANGE], "bytes 2-5/9");
    assert_eq!(partial.headers()[header::CONTENT_LENGTH], "4");
    assert_eq!(partial.headers()[header::ETAG], etag.as_str());
    assert_eq!(partial.bytes().await?, &artifact[2..=5]);
    let error = http_error(
        client
            .get_yocto_artifact(&selected, &path, &digest, Some(ByteRange::From(9)))
            .await
            .expect_err("a range starting at EOF has no bytes"),
        StatusCode::RANGE_NOT_SATISFIABLE,
    );
    assert_eq!(
        error.content_range(),
        Some(ContentRange::Unsatisfied { complete_length: 9 })
    );

    let select = LogSelect::LastSucceeded;
    let log = client.get_yocto_log(&selected, select, None).await?;
    assert_eq!(log.status(), StatusCode::OK);
    let log_etag = log.headers()[header::ETAG].clone();
    assert_eq!(sha(&log.bytes().await?), sha(b"ok!"));
    let head = client.head_yocto_log(&selected, select).await?;
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(head.headers()[header::CONTENT_LENGTH], "3");
    assert_eq!(head.headers()[header::ETAG], log_etag);
    assert!(head.bytes().await?.is_empty());
    let partial = client
        .get_yocto_log(&selected, select, Some(ByteRange::Suffix(2)))
        .await?;
    assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(partial.headers()[header::CONTENT_RANGE], "bytes 1-2/3");
    assert_eq!(partial.bytes().await?, b"k!".as_slice());
    let error = http_error(
        client
            .get_yocto_log(&selected, select, Some(ByteRange::From(3)))
            .await
            .expect_err("a range starting at EOF has no bytes"),
        StatusCode::RANGE_NOT_SATISFIABLE,
    );
    assert_eq!(
        error.content_range(),
        Some(ContentRange::Unsatisfied { complete_length: 3 })
    );

    for resource in [
        format!("artifact?path=deploy%2Ffoo.bin&sha256={digest}"),
        "log?select=succeeded".to_owned(),
    ] {
        for method in [Method::GET, Method::HEAD] {
            let request = Request::builder()
                .method(method)
                .uri(route(&selected, &resource))
                .body(Body::empty())?;
            let response = fixture.repo.app.clone().oneshot(request).await?;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
    }

    // The DB receipts and the other log selector still exist; neither can
    // substitute for the exact requested archive file.
    let [success_log, _] = fixture.foo_archived_logs()?;
    std::fs::remove_file(success_log)?;
    http_error(
        client
            .get_yocto_log(&selected, select, None)
            .await
            .expect_err("deleted successful log must not fall back to last"),
        StatusCode::NOT_FOUND,
    );
    assert_log(client, &selected, LogSelect::Last, b"ok!").await?;
    let view = fixture.package("foo")?;
    std::fs::remove_file(
        view.join(":yocto-log=last")
            .join(format!("{}.{}", lease.job.id, lease.job.attempt)),
    )?;
    http_error(
        client
            .get_yocto_log(&selected, LogSelect::Last, None)
            .await
            .expect_err("a logfile without proof must not be served"),
        StatusCode::NOT_FOUND,
    );
    std::fs::remove_file(view.join(ARTIFACT))?;
    http_error(
        client
            .get_yocto_artifact(&selected, &path, &digest, None)
            .await
            .expect_err("a receipt cannot replace a missing artifact"),
        StatusCode::NOT_FOUND,
    );
    drop(downloads);
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn open_downloads_keep_their_attempt_after_a_new_publication() -> anyhow::Result<()> {
    let mut fixture = Composition::start().await?;
    let first = fixture.publish_foo(A, A, b"old output", b"old").await?;
    let failure = fixture.fail_foo(A).await?;
    let downloads = Downloads::start(&fixture.repo).await?;
    let client = &downloads.client;
    let old = key(PROJECT, "foo", first)?;
    let failed = key(PROJECT, "foo", failure)?;
    let path = ARTIFACT.parse()?;
    assert_artifact(client, &old, &path, b"old output").await?;
    assert_log(client, &old, LogSelect::LastSucceeded, b"old").await?;
    assert_log(client, &failed, LogSelect::Last, b"bad").await?;
    for (key, select) in [(&old, LogSelect::Last), (&failed, LogSelect::LastSucceeded)] {
        http_error(
            client
                .get_yocto_log(key, select, None)
                .await
                .expect_err("these log slots belong to distinct attempts"),
            StatusCode::NOT_FOUND,
        );
    }

    // Drive each real handler to its response without polling its body. A
    // network client could let the server drain a tiny body into a TCP buffer.
    let mut opened = Vec::new();
    let old_digest = sha(b"old output");
    for (key, resource, range, expected) in [
        (
            &old,
            format!("artifact?path=deploy%2Ffoo.bin&sha256={old_digest}"),
            "bytes=1-4",
            b"ld o".as_slice(),
        ),
        (
            &old,
            "log?select=succeeded".to_owned(),
            "bytes=1-",
            b"ld".as_slice(),
        ),
        (
            &failed,
            "log?select=last".to_owned(),
            "bytes=1-",
            b"ad".as_slice(),
        ),
    ] {
        let response = send(
            &fixture.repo.app,
            Method::GET,
            &route(key, &resource),
            SERVICE,
            &[("range", range)],
            Body::empty(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        opened.push((response, expected));
    }

    let second = tokio::time::timeout(
        Duration::from_secs(5),
        fixture.publish_foo(B, B, b"new output", b"new"),
    )
    .await??;
    for (response, expected) in opened {
        assert_eq!(bytes(response).await, expected);
    }
    let newest = key(PROJECT, "foo", second)?;
    assert_artifact(client, &newest, &path, b"new output").await?;
    assert_log(client, &newest, LogSelect::Last, b"new").await?;
    assert_log(client, &newest, LogSelect::LastSucceeded, b"new").await?;
    http_error(
        client
            .get_yocto_artifact(&old, &path, &old_digest, None)
            .await
            .expect_err("a new request cannot open a superseded artifact"),
        StatusCode::NOT_FOUND,
    );
    for (key, select) in [(&old, LogSelect::LastSucceeded), (&failed, LogSelect::Last)] {
        http_error(
            client
                .get_yocto_log(key, select, None)
                .await
                .expect_err("a new request cannot open a superseded log"),
            StatusCode::NOT_FOUND,
        );
    }
    drop(downloads);
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn retained_outputs_become_downloadable_only_after_promotion() -> anyhow::Result<()> {
    let (mut fixture, lease) = Composition::start_with_retained_foo().await?;
    let downloads = Downloads::start(&fixture.repo).await?;
    let client = &downloads.client;
    let selected = key(PROJECT, "foo", lease)?;
    let path = ARTIFACT.parse()?;
    let digest = sha(b"unconfirmed");
    assert_log(client, &selected, LogSelect::Last, b"new").await?;
    http_error(
        client
            .get_yocto_artifact(&selected, &path, &digest, None)
            .await
            .expect_err("retained artifact is not yet adopted"),
        StatusCode::NOT_FOUND,
    );
    http_error(
        client
            .get_yocto_log(&selected, LogSelect::LastSucceeded, None)
            .await
            .expect_err("retained attempt does not own the successful log yet"),
        StatusCode::NOT_FOUND,
    );

    fixture.install_foo(B).await?;
    importer::gc(&fixture.repo.store.state).await?;
    assert_artifact(client, &selected, &path, b"unconfirmed").await?;
    assert_log(client, &selected, LogSelect::Last, b"new").await?;
    assert_log(client, &selected, LogSelect::LastSucceeded, b"new").await?;
    assert!(!fixture.seal(lease)?.try_exists()?);
    fixture.assert_foo_unretained(lease)?;
    let failed = fixture.fail_foo(B).await?;
    assert_log(
        client,
        &key(PROJECT, "foo", failed)?,
        LogSelect::Last,
        b"bad",
    )
    .await?;
    assert_artifact(client, &selected, &path, b"unconfirmed").await?;
    assert_log(client, &selected, LogSelect::LastSucceeded, b"new").await?;
    drop(downloads);
    fixture.repo.close().await;
    Ok(())
}

pub(super) async fn assert_foo_downloads(
    fixture: &Composition,
    lease: JobLease,
    artifact: &[u8],
    log: &[u8],
) -> anyhow::Result<()> {
    let downloads = Downloads::start(&fixture.repo).await?;
    let key = key(PROJECT, "foo", lease)?;
    let client = &downloads.client;
    assert_artifact(client, &key, &ARTIFACT.parse()?, artifact).await?;
    assert_log(client, &key, LogSelect::Last, log).await?;
    assert_log(client, &key, LogSelect::LastSucceeded, log).await
}
