use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::{TryStreamExt as _, stream};
use obsr_model::types::{
    Attempt, BuildOutcome, FileName, JobId, LeaseId, Md5, PackageName, ProjectName, Prpa, Sha256,
};
use obsr_storage_client::v1::{
    ByteRange, CommitFile, CommitRequest, CommitResponse, ContentRange, OBSR_FULL_GENERATION,
};
use obsr_storage_client::{
    BlobInfo, CatalogFuture, ClientError, ProjectPlacement, ServiceToken, ShardCatalog,
    ShardEndpoint, ShardId, ShardKind, ShardRouter, StorageClient,
};
use reqwest::{Response, StatusCode};
use serde_json::json;
use tempfile::TempDir;
use tokio::net::TcpSocket;
use url::Url;
use wiremock::matchers::{body_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const MD5: &str = "5d41402abc4b2a76b9719d911017c592";
const SHA256: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
const PUT_PATH: &str = "/v1/src/home:alice/pkg/file";
const READ_PATH: &str = "/v1/src/home:alice/pkg/5d41402abc4b2a76b9719d911017c592/file";

#[tokio::test]
async fn commit_can_return_all_mismatches_beyond_the_normal_metadata_limit() {
    let repo = MockServer::start().await;
    let mut shard = endpoint(100, &repo.uri());
    shard.kind = ShardKind::Repository;
    let fixture = Fixture::new([vec![shard]]);
    let names: Vec<_> = (0..256)
        .map(|index| format!("logs/{:0>48}.log", index))
        .collect();
    let files: Vec<_> = names
        .iter()
        .map(|name| CommitFile {
            name: name.clone(),
            size: 5,
            md5: MD5.parse().expect("md5"),
            sha256: SHA256.parse().expect("sha256"),
        })
        .collect();
    let submitted = CommitRequest {
        lease_id: LeaseId::new(91),
        outcome: BuildOutcome::Failed,
        files,
    };
    Mock::given(method("POST"))
        .and(path("/v1/jobs/45/2/commit"))
        .and(header("authorization", "Bearer first-token"))
        .and(body_json(json!({
            "lease_id": 91,
            "outcome": "failed",
            "files": names.iter().map(|name| json!({
                "name": name, "size": 5, "md5": MD5, "sha256": SHA256
            })).collect::<Vec<_>>()
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "mismatch",
            "mismatched": names
        })))
        .expect(1)
        .mount(&repo)
        .await;
    let response = fixture
        .client
        .commit_result(ShardId(100), JobId::new(45), Attempt::new(2), &submitted)
        .await
        .expect("commit response");
    assert_eq!(response, CommitResponse::Mismatch { mismatched: names });
}

#[tokio::test]
async fn conditional_solver_read_uses_repository_placement_and_returns_not_modified() {
    let source = MockServer::start().await;
    let repository = MockServer::start().await;
    let mut shard = endpoint(100, &repository.uri());
    shard.kind = ShardKind::Repository;
    let fixture = Fixture::new([vec![endpoint(1, &source.uri()), shard]]);
    let target: Prpa = "home:alice/standard/x86_64".parse().expect("build target");
    Mock::given(method("GET"))
        .and(path("/v1/repo/home:alice/standard/x86_64/_full.solv"))
        .and(header("authorization", "Bearer first-token"))
        .and(header("if-none-match", "\"17\""))
        .respond_with(ResponseTemplate::new(304).insert_header(OBSR_FULL_GENERATION, "17"))
        .expect(1)
        .mount(&repository)
        .await;
    let response = fixture
        .client
        .get_full_solv(&target, Some(17))
        .await
        .expect("conditional repository read");
    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(response.headers()[OBSR_FULL_GENERATION], "17");
}

struct Catalog {
    snapshots: Mutex<VecDeque<Vec<ShardEndpoint>>>,
    source: AtomicI64,
    endpoint_reads: AtomicUsize,
    placement_reads: AtomicUsize,
}

impl ShardCatalog for Catalog {
    fn endpoints(&self) -> CatalogFuture<'_, Vec<ShardEndpoint>> {
        Box::pin(async {
            self.endpoint_reads.fetch_add(1, Ordering::SeqCst);
            let mut snapshots = self.snapshots.lock().expect("catalog snapshots");
            let endpoints = if snapshots.len() == 1 {
                snapshots[0].clone()
            } else {
                snapshots.pop_front().expect("scripted endpoint snapshot")
            };
            Ok(endpoints)
        })
    }

    fn placement<'a>(&'a self, _: &'a ProjectName) -> CatalogFuture<'a, Option<ProjectPlacement>> {
        Box::pin(async {
            self.placement_reads.fetch_add(1, Ordering::SeqCst);
            let src = ShardId(self.source.load(Ordering::SeqCst));
            Ok(Some(ProjectPlacement {
                src,
                repo: ShardId(100),
            }))
        })
    }
}

fn endpoint(id: i64, uri: &str) -> ShardEndpoint {
    let url = Url::parse(uri).expect("endpoint URL");
    ShardEndpoint {
        id: ShardId(id),
        kind: ShardKind::Source,
        name: format!("src-{id}"),
        internal_url: url.clone(),
        external_url: url,
    }
}

struct Fixture {
    dir: TempDir,
    catalog: Arc<Catalog>,
    client: StorageClient,
    project: ProjectName,
    package: PackageName,
    md5: Md5,
    name: FileName,
}

impl Fixture {
    fn new(snapshots: impl Into<VecDeque<Vec<ShardEndpoint>>>) -> Self {
        let dir = tempfile::tempdir().expect("projected token directory");
        let token_path = dir.path().join("token");
        std::fs::write(&token_path, "first-token\n").expect("write projected token");
        let catalog = Arc::new(Catalog {
            snapshots: Mutex::new(snapshots.into()),
            source: AtomicI64::new(1),
            endpoint_reads: AtomicUsize::new(0),
            placement_reads: AtomicUsize::new(0),
        });
        let client = StorageClient::new(
            ShardRouter::new(catalog.clone()),
            ServiceToken::new(token_path),
        )
        .expect("storage client");
        Self {
            dir,
            catalog,
            client,
            project: "home:alice".parse().expect("project"),
            package: "pkg".parse().expect("package"),
            md5: MD5.parse().expect("MD5"),
            name: "file".parse().expect("filename"),
        }
    }

    async fn put(&self, digest: Option<&Sha256>) -> Result<BlobInfo, ClientError> {
        let body = stream::iter([
            Ok::<_, io::Error>(Bytes::from_static(b"he")),
            Ok(Bytes::from_static(b"llo")),
        ]);
        self.client
            .put_source_blob(&self.project, &self.package, &self.name, body, digest)
            .await
    }

    async fn get(&self, range: Option<ByteRange>) -> Result<Response, ClientError> {
        self.client
            .get_source_blob(&self.project, &self.package, &self.md5, &self.name, range)
            .await
    }

    async fn head(&self) -> Result<Response, ClientError> {
        self.client
            .head_source_blob(&self.project, &self.package, &self.md5, &self.name)
            .await
    }

    fn rotate_token(&self, new_value: &str) {
        let temp = self.dir.path().join("next");
        std::fs::write(&temp, new_value).expect("write replacement token");
        std::fs::rename(temp, self.dir.path().join("token")).expect("atomically replace token");
    }
}

fn unlistening_socket() -> (TcpSocket, String) {
    // Keep the address assigned but never listen; no other test can accidentally claim the port.
    let socket = TcpSocket::new_v4().expect("TCP socket");
    socket
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind TCP");
    let uri = format!("http://{}", socket.local_addr().expect("socket address"));
    (socket, uri)
}

#[tokio::test]
async fn streams_put_and_range_get_and_reopens_token_projection() {
    let server = MockServer::start().await;
    let fixture = Fixture::new([vec![endpoint(1, &server.uri())]]);
    Mock::given(method("PUT"))
        .and(path(PUT_PATH))
        .and(header("authorization", "Bearer first-token"))
        .and(header(
            "repr-digest",
            "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:",
        ))
        .and(|request: &wiremock::Request| request.body.as_slice() == b"hello")
        .respond_with(
            ResponseTemplate::new(201)
                .set_body_json(json!({ "md5": MD5, "sha256": SHA256, "size": 5 })),
        )
        .expect(1)
        .mount(&server)
        .await;
    let digest: Sha256 = SHA256.parse().expect("digest");
    let uploaded = fixture.put(Some(&digest)).await.expect("upload");
    assert_eq!(uploaded.md5, fixture.md5);
    assert_eq!(uploaded.sha256, digest);
    assert_eq!(uploaded.size, 5);

    fixture.rotate_token("rotated-token\n");
    Mock::given(method("GET"))
        .and(path(READ_PATH))
        .and(header("authorization", "Bearer rotated-token"))
        .and(header("range", "bytes=1-3"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("content-range", "bytes 1-3/5")
                .set_body_bytes(b"ell"),
        )
        .expect(1)
        .mount(&server)
        .await;
    let downloaded = fixture
        .get(Some(ByteRange::Inclusive { start: 1, end: 3 }))
        .await
        .expect("get range");
    assert_eq!(downloaded.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(downloaded.headers()["content-range"], "bytes 1-3/5");
    let body = downloaded
        .bytes_stream()
        .try_fold(Vec::new(), |mut body, chunk| async move {
            body.extend_from_slice(&chunk);
            Ok(body)
        })
        .await
        .expect("stream downloaded bytes");
    assert_eq!(body.as_slice(), b"ell");
}

#[tokio::test]
async fn malformed_token_rotation_fails_closed_before_contacting_endpoint() {
    let server = MockServer::start().await;
    let fixture = Fixture::new([vec![endpoint(1, &server.uri())]]);
    fixture.rotate_token("first-token\r\nAuthorization: Bearer injected-token");
    let error = fixture.head().await.expect_err("invalid replacement token");
    assert!(matches!(error, ClientError::ServiceToken(_)));
    assert!(!format!("{error:?}").contains("first-token"));
    assert!(
        server
            .received_requests()
            .await
            .expect("recorded requests")
            .is_empty()
    );
}

#[tokio::test]
async fn get_and_head_refresh_stale_endpoint_and_retry_connection_once() {
    let server = MockServer::start().await;
    let (_socket, stale) = unlistening_socket();
    for request_method in ["GET", "HEAD"] {
        let fixture = Fixture::new([vec![endpoint(1, &stale)], vec![endpoint(1, &server.uri())]]);
        Mock::given(method(request_method))
            .and(path(READ_PATH))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let response = if request_method == "GET" {
            fixture.get(None).await
        } else {
            fixture.head().await
        };
        assert_eq!(
            response.expect("read after endpoint refresh").status(),
            StatusCode::OK
        );
        assert_eq!(fixture.catalog.endpoint_reads.load(Ordering::SeqCst), 2);
        assert_eq!(fixture.catalog.placement_reads.load(Ordering::SeqCst), 1);
    }

    let fixture = Fixture::new([vec![endpoint(1, &stale)]]);
    assert!(matches!(
        fixture.get(None).await,
        Err(ClientError::Transport(_))
    ));
    assert_eq!(fixture.catalog.endpoint_reads.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn put_does_not_refresh_or_retry_a_connection_failure() {
    let server = MockServer::start().await;
    let (_socket, stale) = unlistening_socket();
    let fixture = Fixture::new([vec![endpoint(1, &stale)], vec![endpoint(1, &server.uri())]]);
    assert!(matches!(
        fixture.put(None).await,
        Err(ClientError::Transport(_))
    ));
    assert_eq!(fixture.catalog.endpoint_reads.load(Ordering::SeqCst), 1);
    assert!(
        server
            .received_requests()
            .await
            .expect("recorded requests")
            .is_empty()
    );
}

#[tokio::test]
async fn misdirected_put_is_not_replayed_and_next_operation_reresolves_placement() {
    let old_shard = MockServer::start().await;
    let new_shard = MockServer::start().await;
    let fixture = Fixture::new([vec![
        endpoint(1, &old_shard.uri()),
        endpoint(2, &new_shard.uri()),
    ]]);
    Mock::given(method("PUT"))
        .and(path(PUT_PATH))
        .respond_with(ResponseTemplate::new(421))
        .expect(1)
        .mount(&old_shard)
        .await;
    assert!(matches!(
        fixture.put(None).await,
        Err(ClientError::Misdirected)
    ));
    assert!(
        new_shard
            .received_requests()
            .await
            .expect("recorded requests")
            .is_empty()
    );

    fixture.catalog.source.store(2, Ordering::SeqCst);
    Mock::given(method("PUT"))
        .and(path(PUT_PATH))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "md5": MD5, "sha256": SHA256, "size": 5 })),
        )
        .expect(1)
        .mount(&new_shard)
        .await;
    assert_eq!(
        fixture
            .put(None)
            .await
            .expect("caller explicitly resubmits")
            .size,
        5
    );
    assert_eq!(fixture.catalog.placement_reads.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn reads_and_writes_do_not_follow_redirects() {
    let server = MockServer::start().await;
    let destination = MockServer::start().await;
    let fixture = Fixture::new([vec![endpoint(1, &server.uri())]]);
    for route in [PUT_PATH, READ_PATH] {
        Mock::given(path(route))
            .respond_with(ResponseTemplate::new(307).insert_header("location", destination.uri()))
            .expect(1)
            .mount(&server)
            .await;
    }
    for error in [
        fixture.put(None).await.expect_err("PUT redirect"),
        fixture.get(None).await.expect_err("GET redirect"),
    ] {
        let ClientError::Http(error) = error else {
            panic!("expected redirect status, got {error:?}");
        };
        assert_eq!(error.status(), StatusCode::TEMPORARY_REDIRECT);
    }
    assert!(
        destination
            .received_requests()
            .await
            .expect("recorded requests")
            .is_empty()
    );
}

#[tokio::test]
async fn range_error_exposes_current_length_without_logging_the_error_body() {
    let server = MockServer::start().await;
    let fixture = Fixture::new([vec![endpoint(1, &server.uri())]]);
    Mock::given(method("GET"))
        .and(path(READ_PATH))
        .respond_with(
            ResponseTemplate::new(416)
                .insert_header("content-range", "bytes */5")
                .set_body_json(
                    json!({ "error": "range_not_satisfiable", "message": "Bearer first-token" }),
                ),
        )
        .expect(1)
        .mount(&server)
        .await;
    let error = fixture
        .get(Some(ByteRange::From(5)))
        .await
        .expect_err("range does not exist");
    assert!(!format!("{error:?}").contains("first-token"));
    let ClientError::Http(error) = error else {
        panic!("expected range error, got {error:?}");
    };
    assert_eq!(error.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        error.content_range(),
        Some(ContentRange::Unsatisfied { complete_length: 5 })
    );
    assert_eq!(
        error.body().expect("JSON error").error,
        "range_not_satisfiable"
    );
}

#[tokio::test]
async fn shard_info_checks_the_reported_shard_identity() {
    let server = MockServer::start().await;
    let fixture = Fixture::new([vec![endpoint(1, &server.uri())]]);
    Mock::given(method("GET"))
        .and(path("/v1/shard"))
        .and(header("authorization", "Bearer first-token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "kind": "src", "name": "src-2", "id": 2 })),
        )
        .expect(1)
        .mount(&server)
        .await;
    assert!(matches!(
        fixture
            .client
            .shard_info(ShardKind::Source, ShardId(1))
            .await,
        Err(ClientError::ShardIdentityMismatch)
    ));
    assert_eq!(fixture.catalog.placement_reads.load(Ordering::SeqCst), 0);
}
