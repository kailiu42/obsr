use std::path::Path;

use axum::body::Body;
use axum::http::{Request, header};
use obsr_db::build::ReaperEpoch;
use obsr_db::build::jobs::{BuildJobRepository as _, PgBuildJobQueue, PgBuildJobs};
use obsr_db::source::projects::ProjectRepository as _;
use obsr_db::testing::expire_build_job_lease;
use obsr_db::yocto::plans;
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
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tower::ServiceExt as _;

use super::super::{
    ARCH, JobAttempt, LeaderElector, PROJECT, PgProjects, ProjectMetaChildren, ProjectMetaSpec,
    REPO, RepositorySpec, attempt_logs, capability, resolve_target,
};
use super::{
    A, ARTIFACT, Arc, Attempt, B, BuildOutcome, Composition, Duration, FOO_META, Fixture, JobLease,
    Method, SERVICE, ServiceToken, StatusCode, YoctoUnitResult, YoctoUnitStatus, bytes, file,
    importer, planned, send, success,
};

const OTHER_PROJECT: &str = "Test:YoctoOther";
const OTHER_ARCH: &str = "aarch64";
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

fn unit_route(key: &YoctoDownloadKey) -> String {
    let prpa = &key.prpa;
    format!(
        "/v1/yocto/{}/{}/{}/{}",
        prpa.project(),
        prpa.repository(),
        prpa.arch(),
        key.unit,
    )
}

fn route(key: &YoctoDownloadKey, resource: &str) -> String {
    format!("{}/{}/{}/{resource}", unit_route(key), key.job, key.attempt,)
}

fn historical_log_route(key: &YoctoDownloadKey) -> String {
    attempt_logs::route(
        key.prpa.project().as_str(),
        key.prpa.repository().as_str(),
        key.prpa.arch().as_str(),
        key.unit.as_str(),
        JobAttempt {
            id: key.job,
            attempt: key.attempt,
        },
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

async fn assert_no_success(client: &StorageClient, target: &YoctoDownloadKey, reason: &str) {
    http_error(
        client
            .get_yocto_success(&target.prpa, &target.unit)
            .await
            .expect_err(reason),
        StatusCode::NOT_FOUND,
    );
}

async fn assert_marker_required(
    client: &StorageClient,
    key: &YoctoDownloadKey,
    marker: &Path,
    lease: JobLease,
) -> anyhow::Result<()> {
    let saved = marker.with_extension("saved");
    // The promotion proof is a hard link to the public marker. Replace the
    // directory entry, not its contents, to break only the selected proof.
    std::fs::rename(marker, &saved)?;
    assert_no_success(client, key, "missing marker cannot prove success").await;
    std::fs::write(marker, b"malformed marker")?;
    assert_no_success(client, key, "malformed marker cannot prove success").await;
    std::fs::write(
        marker,
        format!(
            "{}/{}/{}",
            lease.job.id,
            lease.job.attempt.get() + 1,
            lease.lease_id,
        ),
    )?;
    assert_no_success(client, key, "marker for another attempt must not match").await;
    std::fs::rename(saved, marker)?;
    assert_eq!(client.get_yocto_success(&key.prpa, &key.unit).await?, *key);
    Ok(())
}

async fn prune_producer(fixture: &Composition, lease: JobLease) -> anyhow::Result<()> {
    let mut tx = fixture.repo.db().pool().begin().await?;
    let job_id = lease.job.id.get();
    let plan_id: i64 =
        sqlx::query_scalar("SELECT plan_id FROM yocto_unit_history WHERE job_id = $1")
            .bind(job_id)
            .fetch_one(&mut *tx)
            .await?;
    plans::prune(&mut tx, fixture.repo.target.repository_id, Some(1)).await?;
    PgBuildJobs
        .purge_terminal(&mut tx, OffsetDateTime::now_utc() + time::Duration::days(1))
        .await?;
    let producer_retained: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM build_jobs WHERE id = $1)
             OR EXISTS (SELECT FROM yocto_plans WHERE id = $2)",
    )
    .bind(job_id)
    .bind(plan_id)
    .fetch_one(&mut *tx)
    .await?;
    assert!(!producer_retained, "the producer and its plan were pruned");
    tx.commit().await?;
    Ok(())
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
    let other_arch = OTHER_ARCH.parse()?;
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
                        architectures: vec![prpa.arch().clone(), other_arch],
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
    sqlx::query("INSERT INTO yocto_targets (repository_id, arch) VALUES ($1, $2)")
        .bind(fixture.repo.target.repository_id)
        .bind(OTHER_ARCH)
        .execute(fixture.repo.db().pool())
        .await?;
    Ok(())
}

#[tokio::test]
async fn downloads_bind_the_target_full_unit_attempt_and_artifact() -> anyhow::Result<()> {
    let mut fixture = Composition::start().await?;
    let mut native = planned(NATIVE, A, &[]);
    native.pn = "foo-native".into();
    let plan = fixture
        .install(vec![planned("foo", A, &[]), planned("failed", A, &[])])
        .await?;
    let lease = fixture
        .schedule(plan, &["foo".parse()?, "failed".parse()?])
        .await?;
    let meta = br#"{"version":1,"logs":[{"unit":"foo","offset":0,"size":3},
        {"unit":"failed","offset":3,"size":3}]}"#;
    let request = fixture
        .stage(
            lease,
            BuildOutcome::Failed,
            vec![
                success("foo", A),
                YoctoUnitResult {
                    unit: "failed".parse()?,
                    status: YoctoUnitStatus::Failed {
                        actual_signature: Some(A.parse()?),
                        details: None,
                    },
                },
            ],
            &[("foo", ARTIFACT)],
            &[
                (ARTIFACT, b"main output"),
                ("logfile", b"foobad"),
                ("meta", meta),
            ],
        )
        .await;
    fixture.commit_and_import(lease, &request).await?;
    let plan = fixture
        .install(vec![
            planned("foo", A, &[]),
            native,
            planned("failed", A, &[]),
        ])
        .await?;
    let native_lease = fixture.schedule(plan, &[NATIVE.parse()?]).await?;
    let meta = br#"{"version":1,"logs":[{"unit":"foo:native","offset":0,"size":6}]}"#;
    let request = fixture
        .stage(
            native_lease,
            BuildOutcome::Succeeded,
            vec![success(NATIVE, A)],
            &[(NATIVE, NATIVE_ARTIFACT)],
            &[
                (NATIVE_ARTIFACT, b"native output"),
                ("logfile", b"native"),
                ("meta", meta),
            ],
        )
        .await;
    fixture.commit_and_import(native_lease, &request).await?;
    use_other_composition(&mut fixture).await?;
    let other = fixture.publish_foo(A, A, b"main output", b"alt").await?;
    let downloads = Downloads::start(&fixture.repo).await?;
    let client = &downloads.client;
    let path = ARTIFACT.parse()?;
    let native_path = NATIVE_ARTIFACT.parse()?;
    let foo = key(PROJECT, "foo", lease)?;
    let native = key(PROJECT, NATIVE, native_lease)?;
    let failed = key(PROJECT, "failed", lease)?;
    let alternate = key(OTHER_PROJECT, "foo", other)?;
    for selected in [&foo, &native, &alternate] {
        assert_eq!(
            client
                .get_yocto_success(&selected.prpa, &selected.unit)
                .await?,
            *selected,
        );
    }
    assert_no_success(client, &failed, "failed unit has no public success").await;
    assert_no_success(
        client,
        &key(OTHER_PROJECT, NATIVE, native_lease)?,
        "neither another composition's variant nor the local base unit can substitute",
    )
    .await;
    let other_arch = YoctoDownloadKey {
        prpa: Prpa::new(OTHER_PROJECT.parse()?, REPO.parse()?, OTHER_ARCH.parse()?),
        ..alternate.clone()
    };
    assert_no_success(
        client,
        &other_arch,
        "same repository on another architecture",
    )
    .await;
    attempt_logs::assert_absent(&fixture.repo, &historical_log_route(&other_arch)).await;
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
        attempt_logs::assert_log(&fixture.repo, &historical_log_route(selected), log).await;
    }
    assert_log(client, &failed, LogSelect::Last, b"bad").await?;
    // Foo and failed share the same job attempt but have different archived bytes.
    attempt_logs::assert_log(&fixture.repo, &historical_log_route(&failed), b"bad").await;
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
        key(PROJECT, NATIVE, lease)?,
        key(PROJECT, "foo", native_lease)?,
        wrong_attempt,
    ] {
        attempt_logs::assert_absent(&fixture.repo, &historical_log_route(&mismatched)).await;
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
    // A service lookup returns only the identity, without relying on a plan cache.
    let success_route = format!("{}/success", unit_route(&selected));
    let request = Request::builder()
        .uri(success_route.as_str())
        .body(Body::empty())?;
    let app = &fixture.repo.app;
    let response = app.clone().oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let worker = capability(lease, 0, 0);
    for (token, expected) in [
        ("incorrect-service-token", StatusCode::UNAUTHORIZED),
        (worker.as_str(), StatusCode::FORBIDDEN),
    ] {
        let response = send(app, Method::GET, &success_route, token, &[], Body::empty()).await;
        assert_eq!(response.status(), expected);
    }
    let response = send(
        app,
        Method::GET,
        &success_route,
        SERVICE,
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes(response).await)?,
        json!({"job_id": lease.job.id.get(), "attempt": lease.job.attempt.get()}),
    );
    let view = fixture.package("foo")?;
    assert_marker_required(client, &selected, &view.join(".job"), lease).await?;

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
    let downloads = Downloads::start(&fixture.repo).await?;
    let client = &downloads.client;
    let first_key = key(PROJECT, "foo", first)?;
    let old = client
        .get_yocto_success(&first_key.prpa, &first_key.unit)
        .await?;
    assert_eq!(old, first_key);

    let failure = fixture.fail_foo(A).await?;
    let failed = key(PROJECT, "foo", failure)?;
    assert_eq!(client.get_yocto_success(&old.prpa, &old.unit).await?, old);

    // The newer failed result frees the producer's plan for real retention.
    prune_producer(&fixture, first).await?;
    assert_eq!(client.get_yocto_success(&old.prpa, &old.unit).await?, old);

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

    // Publish the same signature again, using the normal retry flow to give
    // the new success a different attempt number as well as a different job ID.
    let plan = fixture.install_foo(A).await?;
    let stale = fixture
        .schedule(plan, std::slice::from_ref(&old.unit))
        .await?;
    assert!(expire_build_job_lease(fixture.repo.db().pool(), stale.job.id).await?);
    let reaper = LeaderElector::new(fixture.repo.db())
        .acquire(ReaperEpoch::ELECTION_NAME, "yocto-test")
        .await?
        .expect("own reaper leadership");
    let recovered = PgBuildJobQueue::new(fixture.repo.db())
        .reap(
            &ReaperEpoch {
                epoch: reaper.epoch(),
            },
            &[stale],
        )
        .await?;
    assert_eq!(recovered.len(), 1);
    let second = fixture.dispatch(stale.job.id).await?;
    assert_ne!(old.attempt, second.job.attempt);
    drop(reaper);
    let request = fixture
        .stage(
            second,
            BuildOutcome::Succeeded,
            vec![success("foo", A)],
            &[("foo", ARTIFACT)],
            &[
                (ARTIFACT, b"new output"),
                ("logfile", b"new"),
                ("meta", FOO_META),
            ],
        )
        .await;
    tokio::time::timeout(
        Duration::from_secs(5),
        fixture.commit_and_import(second, &request),
    )
    .await??;
    for (response, expected) in opened {
        assert_eq!(bytes(response).await, expected);
    }
    let newest = client.get_yocto_success(&old.prpa, &old.unit).await?;
    assert_eq!(newest, key(PROJECT, "foo", second)?);
    assert_artifact(client, &newest, &path, b"new output").await?;
    assert_log(client, &newest, LogSelect::Last, b"new").await?;
    assert_log(client, &newest, LogSelect::LastSucceeded, b"new").await?;
    for range in [None, Some(ByteRange::From(1))] {
        http_error(
            client
                .get_yocto_artifact(&old, &path, &old_digest, range)
                .await
                .expect_err("a new request cannot open a superseded artifact"),
            StatusCode::NOT_FOUND,
        );
    }
    http_error(
        client
            .head_yocto_artifact(&old, &path, &old_digest)
            .await
            .expect_err("HEAD cannot open a superseded artifact"),
        StatusCode::NOT_FOUND,
    );
    for (key, select) in [(&old, LogSelect::LastSucceeded), (&failed, LogSelect::Last)] {
        for range in [None, Some(ByteRange::From(1))] {
            http_error(
                client
                    .get_yocto_log(key, select, range)
                    .await
                    .expect_err("a new request cannot open a superseded log"),
                StatusCode::NOT_FOUND,
            );
        }
        http_error(
            client
                .head_yocto_log(key, select)
                .await
                .expect_err("HEAD cannot open a superseded log"),
            StatusCode::NOT_FOUND,
        );
    }
    drop(downloads);
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn retained_outputs_become_downloadable_only_after_promotion() -> anyhow::Result<()> {
    let mut fixture = Composition::start().await?;
    let downloads = Downloads::start(&fixture.repo).await?;
    let client = &downloads.client;
    let first = fixture.publish_foo(A, B, b"unconfirmed", b"new").await?;
    let selected = key(PROJECT, "foo", first)?;
    assert_eq!(
        std::fs::read(fixture.retained_foo(first)?.join(ARTIFACT))?,
        b"unconfirmed",
    );
    assert_no_success(
        client,
        &selected,
        "a private finished result is not a public success",
    )
    .await;
    // Add an ordinary publication before retaining another attempt so the
    // promotion must replace an existing public success.
    let confirmed = fixture.publish_foo(A, A, b"confirmed", b"old").await?;
    let lease = fixture.publish_foo(A, B, b"unconfirmed", b"new").await?;
    let selected = key(PROJECT, "foo", lease)?;
    let confirmed = key(PROJECT, "foo", confirmed)?;
    assert_eq!(
        client
            .get_yocto_success(&selected.prpa, &selected.unit)
            .await?,
        confirmed,
    );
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
    assert_eq!(
        client
            .get_yocto_success(&selected.prpa, &selected.unit)
            .await?,
        confirmed,
    );
    importer::gc(&fixture.repo.store.state).await?;
    assert_eq!(
        client
            .get_yocto_success(&selected.prpa, &selected.unit)
            .await?,
        selected,
    );
    assert_artifact(client, &selected, &path, b"unconfirmed").await?;
    assert_log(client, &selected, LogSelect::Last, b"new").await?;
    assert_log(client, &selected, LogSelect::LastSucceeded, b"new").await?;
    assert!(!fixture.seal(lease)?.try_exists()?);
    fixture.assert_foo_unretained(lease)?;
    let failed = fixture.fail_foo(B).await?;
    prune_producer(&fixture, lease).await?;
    assert_eq!(
        client
            .get_yocto_success(&selected.prpa, &selected.unit)
            .await?,
        selected,
    );
    let view = fixture.package("foo")?;
    assert_marker_required(client, &selected, &view.join(":yocto=promoted"), lease).await?;
    assert_marker_required(client, &selected, &view.join(".job"), lease).await?;
    assert_log(
        client,
        &key(PROJECT, "foo", failed)?,
        LogSelect::Last,
        b"bad",
    )
    .await?;
    assert_artifact(client, &selected, &path, b"unconfirmed").await?;
    assert_log(client, &selected, LogSelect::LastSucceeded, b"new").await?;

    let replacement = fixture.publish_foo(B, B, b"replacement", b"yes").await?;
    assert_eq!(
        client
            .get_yocto_success(&selected.prpa, &selected.unit)
            .await?,
        key(PROJECT, "foo", replacement)?,
    );
    http_error(
        client
            .get_yocto_log(&selected, LogSelect::LastSucceeded, None)
            .await
            .expect_err("a replaced promotion no longer owns the success view"),
        StatusCode::NOT_FOUND,
    );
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
