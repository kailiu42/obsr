use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::{TryStreamExt as _, stream};
use obsr_model::service::ServiceRunId;
use obsr_model::types::{
    Attempt, BuildOutcome, FileName, JobId, LeaseId, Md5, MultibuildName, PackageName, ProjectName,
    Prp, Prpa, Rev, Sha256, SrcMd5, VRev,
};
use obsr_storage_client::v1::collaboration::{DiffOptions, DiffRequest, SourcePackage};
use obsr_storage_client::v1::layers::{LayerRejection, LayerUpload, TreePath};
use obsr_storage_client::v1::services::{
    ServiceAttempt, ServiceFinishOutcome, ServiceFinishRequest, ServiceOutputFile,
};
use obsr_storage_client::v1::transfer::{ReleaseTreeRequest, TransferAttempt, TransferView};
use obsr_storage_client::v1::{
    BuildMetaKind, ByteRange, CommitEntry, CommitFile, CommitFiles, CommitRequest, CommitResponse,
    CommitTarget, ContentRange, ExpandRequest, ExpandResponse, ExpandedBlobRequest, ExpansionEntry,
    GuardedWipeRequest, LinkHop, MAX_WIPE_PACKAGES, OBSR_FULL_GENERATION, PackageCommitRequest,
    PackageCommitResponse, PureExpandRequest, RepositoryChange, RepositoryUploadOptions,
    RepositoryVersion, SourceTreeMtimes,
};
use obsr_storage_client::{
    BlobInfo, CatalogFuture, ClientError, LayerUploadError, ProjectPlacement, RunnerClient,
    ServiceToken, ShardCatalog, ShardEndpoint, ShardId, ShardKind, ShardRouter, StorageClient,
};
use reqwest::{Response, StatusCode};
use serde_json::json;
use tempfile::TempDir;
use tokio::net::TcpSocket;
use url::Url;
use wiremock::matchers::{body_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const MD5: &str = "5d41402abc4b2a76b9719d911017c592";
const SHA256: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
const PUT_PATH: &str = "/v1/src/home:alice/pkg/file";
const READ_PATH: &str = "/v1/src/home:alice/pkg/5d41402abc4b2a76b9719d911017c592/file";
const COMMIT_PATH: &str = "/v1/package/home:alice/pkg/commit";
const EXPAND_PATH: &str = "/v1/package/home:alice/pkg/expand";
const TREE_MTIMES_PATH: &str =
    "/v1/package/home:alice/pkg/trees/5d41402abc4b2a76b9719d911017c592/mtimes";
const BUILD_META_PATH: &str = "/v1/repo/home:alice/standard/x86_64/_meta/pkg:flavor";
const ATTEMPT_LOG_PATH: &str = "/v1/repo/home:alice/standard/x86_64/pkg:flavor/_log/45/2";
const WIPE_PATH: &str = "/v1/repo/home:alice/standard/x86_64/_wipe";
const REPOSITORY_UPLOADS_PATH: &str = "/v1/repo/home:alice/standard/x86_64/_repository-uploads";
const REPOSITORY_TEST_ETAG: &str =
    "\"81fa95d6b8b5756ae87dc4e8fd82f771906d378cbee673bc61c18bb33e33dfb1\"";

#[tokio::test]
async fn scheduler_scc_rejects_old_readiness_and_does_not_replay_fenced_publication() {
    use obsr_model::scc::Generation;
    use obsr_storage_client::scc::{Guard, RunVersion, SchedulerEpoch};

    let server = MockServer::start().await;
    let fixture = Fixture::new([vec![repository_endpoint(&server.uri())]]);
    Mock::given(method("GET"))
        .and(path("/v1/scc/readiness"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    assert!(matches!(
        fixture.client.check_scc_readiness(ShardId(100)).await,
        Err(ClientError::SccUnsupported)
    ));

    Mock::given(method("POST"))
        .and(path("/v1/scc/promote"))
        .and(header("authorization", "Bearer first-token"))
        .and(body_json(json!({
            "prpa": "home:alice/standard/x86_64",
            "epoch": {"arch": "x86_64", "epoch": 9},
            "operation": {
                "guard": {"run": {"id": 51, "generation": 4, "revision": 3}, "stable": null},
                "repositories": {"51": 0}, "source_heads": {}, "configs": {}
            }
        })))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "error": "scc_fenced",
            "message": "scheduler leadership was fenced"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let prpa: Prpa = "home:alice/standard/x86_64".parse().expect("target");
    let epoch = SchedulerEpoch {
        arch: prpa.arch().clone(),
        epoch: 9,
    };
    let guard = Guard {
        run: RunVersion {
            id: 51,
            generation: Generation(4),
            revision: 3,
        },
        stable: None,
    };
    let promotion = obsr_storage_client::scc::Promotion {
        guard,
        repositories: [(51, 0)].into(),
        source_heads: Default::default(),
        configs: Default::default(),
    };
    let result = fixture.client.promote_scc(&prpa, &epoch, &promotion).await;
    assert!(matches!(
        result,
        Err(ClientError::Http(error)) if error.status() == StatusCode::CONFLICT
            && error.body().is_some_and(|body| body.error == "scc_fenced")
    ));
}

#[tokio::test]
async fn layer_runner_distinguishes_missing_blobs_from_a_fenced_attempt() {
    const RUN_PATH: &str = "/storage/v1/runner/layers/91/2";
    let server = MockServer::start().await;
    let shard = ShardId(12);
    let fixture = Fixture::new([vec![endpoint(
        shard.0,
        &format!("{}/storage/", server.uri()),
    )]]);
    let runner = RunnerClient::new(
        ShardRouter::new(fixture.catalog.clone()),
        ServiceToken::new(fixture.dir.path().join("token")),
    )
    .expect("runner client");
    let payload = json!({
        "commit_sha": "3caa672120d36ddfc3251c77c722248c82477fdc",
        "commit": "AP4K",
        "manifest": {
            "version": 1,
            "entries": [{"path": "a", "kind": "file", "sha256": SHA256, "size": 5}]
        }
    });
    let upload: LayerUpload = serde_json::from_value(payload.clone()).expect("layer upload");
    let missing = json!({"missing": [SHA256]});
    Mock::given(method("POST"))
        .and(path(format!("{RUN_PATH}/negotiate")))
        .and(header("authorization", "Bearer first-token"))
        .and(body_json(&payload))
        .respond_with(ResponseTemplate::new(200).set_body_json(&missing))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{RUN_PATH}/finish")))
        .and(body_json(&payload))
        .respond_with(ResponseTemplate::new(409).set_body_json(&missing))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("{RUN_PATH}/blobs/{SHA256}")))
        .and(header("content-type", "application/octet-stream"))
        .and(|request: &wiremock::Request| request.body.as_slice() == b"hello")
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "error": "lease_lost",
            "message": "layer upload lease was lost"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let negotiated = runner
        .negotiate_layer(shard, 91, 2, &upload)
        .await
        .expect("missing list from negotiation");
    assert_eq!(
        negotiated.missing,
        [SHA256.parse::<Sha256>().expect("digest")]
    );
    let error = runner
        .finish_layer(shard, 91, 2, &upload)
        .await
        .expect_err("blob must be uploaded");
    assert!(matches!(error, LayerUploadError::Missing(missing) if missing == negotiated));
    let stream = stream::iter([Ok::<_, io::Error>(Bytes::from_static(b"hello"))]);
    let error = runner
        .upload_layer_blob(shard, 91, 2, &negotiated.missing[0], stream)
        .await
        .expect_err("lease was lost");
    assert!(matches!(
        error,
        LayerUploadError::Rejected(LayerRejection::LeaseLost)
    ));
}

#[tokio::test]
async fn layer_reads_keep_snapshot_scope_range_and_literal_path() {
    let server = MockServer::start().await;
    let fixture = Fixture::new([vec![endpoint(1, &server.uri())]]);
    let file = TreePath::parse(r"conf/a+b\file").expect("literal Unix path");
    let digest = SHA256.parse().expect("digest");
    Mock::given(method("GET"))
        .and(path(format!("/v1/layers/home:alice/42/blobs/{SHA256}")))
        .and(header("range", "bytes=2-"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("content-range", "bytes 2-4/5")
                .set_body_bytes(b"llo"),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("HEAD"))
        .and(path("/v1/layers/home:alice/42/file"))
        .and(query_param("path", file.as_str()))
        .and(header("range", "bytes=2-"))
        .respond_with(ResponseTemplate::new(206).insert_header("content-range", "bytes 2-4/5"))
        .expect(1)
        .mount(&server)
        .await;

    let range = Some(ByteRange::From(2));
    let bytes = fixture
        .client
        .get_layer_blob(&fixture.project, 42, &digest, range)
        .await
        .expect("partial blob")
        .bytes()
        .await
        .expect("read body");
    assert_eq!(bytes, b"llo".as_slice());
    let response = fixture
        .client
        .head_layer_file(&fixture.project, 42, &file, range)
        .await
        .expect("partial file headers");
    assert_eq!(response.headers()["content-range"], "bytes 2-4/5");
}

#[tokio::test]
async fn transfer_uses_selected_shards_and_preserves_attempt_identity() {
    let source = MockServer::start().await;
    let repository = MockServer::start().await;
    let fixture = Fixture::new([vec![
        endpoint(1, &source.uri()),
        repository_endpoint(&repository.uri()),
    ]]);
    let attempt = TransferAttempt {
        transfer_id: 21,
        attempt: 3,
        owner: "repostore:100".into(),
    };
    let lease = json!({"transfer_id": 21, "attempt": 3, "owner": "repostore:100"});
    let tree = json!({"effective_srcmd5": MD5});
    let repo = ShardId(100);
    Mock::given(method("POST"))
        .and(path("/v1/transfers/release-tree"))
        .and(body_json(
            json!({"attempt": lease, "target_project_id": 10}),
        ))
        .and(header("authorization", "Bearer first-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&tree))
        .expect(1)
        .mount(&source)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/transfers/inputs/55"))
        .and(body_json(lease))
        .and(header("authorization", "Bearer first-token"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"an artifact"))
        .expect(1)
        .mount(&repository)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v1/repo/home:alice/standard/x86_64/pkg:flavor/_transfer",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "transfer_id": 21, "attempt": 3, "generation": 9
        })))
        .expect(1)
        .mount(&repository)
        .await;
    assert_eq!(
        fixture
            .client
            .prepare_release_tree(
                ShardId(1),
                &ReleaseTreeRequest {
                    attempt: attempt.clone(),
                    target_project_id: 10,
                }
            )
            .await
            .expect("prepare source tree"),
        tree,
    );
    assert_eq!(
        fixture
            .client
            .transfer_input(repo, &attempt, 55)
            .await
            .expect("stream selected input")
            .bytes()
            .await
            .expect("read input"),
        b"an artifact".as_slice(),
    );
    let target = "home:alice/standard/x86_64".parse().expect("target");
    let producer = "pkg:flavor".parse().expect("producer");
    assert_eq!(
        fixture
            .client
            .transfer_view(repo, &target, &producer)
            .await
            .expect("read view"),
        Some(TransferView {
            transfer_id: 21,
            attempt: 3,
            generation: 9
        }),
    );
}

#[tokio::test]
async fn a_misdirected_transfer_execution_is_not_replayed() {
    let stale = MockServer::start().await;
    let current = MockServer::start().await;
    let fixture = Fixture::new([
        vec![repository_endpoint(&stale.uri())],
        vec![repository_endpoint(&current.uri())],
    ]);
    let route = "/v1/transfers/21/execute";
    for (shard, status) in [(&stale, 421), (&current, 204)] {
        Mock::given(method("POST"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(status))
            .expect(1)
            .mount(shard)
            .await;
    }
    assert!(matches!(
        fixture.client.execute_transfer(ShardId(100), 21).await,
        Err(ClientError::Misdirected),
    ));
    assert!(
        current
            .received_requests()
            .await
            .expect("request history")
            .is_empty()
    );
    fixture
        .client
        .execute_transfer(ShardId(100), 21)
        .await
        .expect("explicit retry");
}

#[tokio::test]
async fn runner_transfers_keep_the_frozen_input_and_use_storage_output_receipts() {
    const RUN_PATH: &str = "/storage/v1/runner/services/82/91/2";
    const LINKED: &str = "d41d8cd98f00b204e9800998ecf8427e";
    let server = MockServer::start().await;
    let shard = ShardId(12);
    let fixture = Fixture::new([vec![endpoint(
        shard.0,
        &format!("{}/storage/", server.uri()),
    )]]);
    fixture.rotate_token("runner-token\n");
    let runner = RunnerClient::new(
        ShardRouter::new(fixture.catalog.clone()),
        ServiceToken::new(fixture.dir.path().join("token")),
    )
    .expect("runner client");
    let attempt = ServiceAttempt {
        run_id: ServiceRunId::new(82).expect("run ID"),
        task_id: 91,
        attempt: Attempt::new(2),
    };
    let input = json!({ "srcmd5": MD5, "mark": MD5, "plan_digest": SHA256, "lsrcmd5": LINKED });
    let stored = json!({ "step": 0, "name": "file", "size": 5, "md5": MD5, "sha256": SHA256 });

    Mock::given(method("GET"))
        .and(path(format!("{RUN_PATH}/manifest")))
        .and(header("authorization", "Bearer runner-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "project": "home:alice", "package": "pkg", "rev": 3, "input": input,
            "plan": [{
                "name": "recompress",
                "params": [{ "name": "compression", "value": "gz" },
                           { "name": "file", "value": "file" }]
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{RUN_PATH}/archive")))
        .and(header("authorization", "Bearer runner-token"))
        .and(query_param("srcmd5", MD5))
        .and(query_param("mark", MD5))
        .and(query_param("plan_digest", SHA256))
        .and(query_param("lsrcmd5", LINKED))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"070701"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("{RUN_PATH}/files/0/file")))
        .and(header("authorization", "Bearer runner-token"))
        .and(header("content-type", "application/octet-stream"))
        .and(query_param("srcmd5", MD5))
        .and(query_param("mark", MD5))
        .and(query_param("plan_digest", SHA256))
        .and(query_param("lsrcmd5", LINKED))
        .and(|request: &wiremock::Request| request.body.as_slice() == b"hello")
        .respond_with(ResponseTemplate::new(201).set_body_json(&stored))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{RUN_PATH}/finish")))
        .and(header("authorization", "Bearer runner-token"))
        .and(body_json(json!({
            "project": "home:alice",
            "package": "pkg",
            "input": input,
            "outcome": { "status": "succeeded", "files": [stored] }
        })))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let manifest = runner.manifest(shard, attempt).await.expect("manifest");
    assert_eq!(manifest.rev, Rev::new(3));
    let archive = runner
        .archive(shard, attempt, &manifest.input)
        .await
        .expect("archive response");
    assert_eq!(
        archive.bytes().await.expect("archive body").as_ref(),
        b"070701"
    );
    let receipt = runner
        .upload(
            shard,
            attempt,
            &manifest.input,
            0,
            &fixture.name,
            stream::iter([Ok::<_, io::Error>(Bytes::from_static(b"hello"))]),
        )
        .await
        .expect("output receipt");
    assert_eq!(
        receipt,
        serde_json::from_value::<ServiceOutputFile>(stored).expect("stored file metadata")
    );
    runner
        .finish(
            shard,
            attempt,
            &ServiceFinishRequest {
                project: manifest.project,
                package: manifest.package,
                input: manifest.input,
                outcome: ServiceFinishOutcome::Succeeded {
                    files: vec![receipt],
                },
            },
        )
        .await
        .expect("finish succeeds");
}

#[tokio::test]
async fn commit_can_return_unlisted_staged_files_beyond_the_normal_metadata_limit() {
    let repo = MockServer::start().await;
    let mut shard = endpoint(100, &repo.uri());
    shard.kind = ShardKind::Repository;
    let fixture = Fixture::new([vec![shard]]);
    let names: Vec<_> = (0..256)
        .map(|index| format!("logs/{:0>48}.log", index))
        .collect();
    let submitted = CommitRequest {
        lease_id: LeaseId::new(91),
        outcome: BuildOutcome::Failed,
        files: vec![CommitFile {
            name: "logfile".into(),
            size: 5,
            md5: MD5.parse().expect("md5"),
            sha256: SHA256.parse().expect("sha256"),
        }],
        telemetry: None,
        resolution: None,
        yocto_output: None,
    };
    Mock::given(method("POST"))
        .and(path("/v1/jobs/45/2/commit"))
        .and(header("authorization", "Bearer first-token"))
        .and(body_json(json!({
            "lease_id": 91,
            "outcome": "failed",
            "files": [{"name": "logfile", "size": 5, "md5": MD5, "sha256": SHA256}]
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
async fn direct_repository_uploads_list_and_conditionally_mutate_with_strong_etags() {
    let repo = MockServer::start().await;
    let fixture = Fixture::new([vec![repository_endpoint(&repo.uri())]]);
    let target = "home:alice/standard/x86_64".parse().expect("target");
    let file = "app.rpm".parse().expect("filename");
    let file_path = format!("{REPOSITORY_UPLOADS_PATH}/app.rpm");
    let current = REPOSITORY_TEST_ETAG.parse().expect("ETag");
    Mock::given(method("GET"))
        .and(path(REPOSITORY_UPLOADS_PATH))
        .and(header("authorization", "Bearer first-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "version": REPOSITORY_TEST_ETAG,
            "files": [{"name": "app.rpm", "sha256": SHA256, "size": 5}],
        })))
        .expect(1)
        .mount(&repo)
        .await;
    Mock::given(method("PUT"))
        .and(path(file_path.as_str()))
        .and(header("if-match", "\"0\""))
        .and(header("content-type", "application/octet-stream"))
        .and(query_param("ignoreolder", "1"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", REPOSITORY_TEST_ETAG)
                .set_body_json(json!({"generation": 1, "changed": true})),
        )
        .expect(1)
        .mount(&repo)
        .await;
    Mock::given(method("DELETE"))
        .and(path(file_path.as_str()))
        .and(header("if-match", REPOSITORY_TEST_ETAG))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", "\"0\"")
                .set_body_json(json!({"generation": 2, "changed": true})),
        )
        .expect(1)
        .mount(&repo)
        .await;
    Mock::given(method("DELETE"))
        .and(path(file_path.as_str()))
        .and(header("if-match", "\"0\""))
        .respond_with(
            ResponseTemplate::new(412)
                .insert_header("etag", REPOSITORY_TEST_ETAG)
                .set_body_json(json!({"error": "precondition_failed", "message": "stale"})),
        )
        .expect(1)
        .mount(&repo)
        .await;

    let snapshot = fixture
        .client
        .get_repository_uploads(&target)
        .await
        .expect("snapshot");
    assert_eq!(snapshot.version, current);
    assert!(matches!(
        &snapshot.files[..],
        [upload] if upload.name == file && upload.sha256.as_str() == SHA256 && upload.size == 5
    ));
    let body = stream::iter([Ok::<_, io::Error>(Bytes::from_static(b"hello"))]);
    let (change, version) = fixture
        .client
        .put_repository_binary_if(
            &target,
            &file,
            body,
            RepositoryUploadOptions {
                wipe: false,
                ignore_older: true,
            },
            RepositoryVersion::EMPTY,
        )
        .await
        .expect("conditional upload");
    assert_eq!(
        change,
        RepositoryChange {
            generation: 1,
            changed: true,
        }
    );
    assert_eq!(version, current);

    let Err(ClientError::Http(error)) = fixture
        .client
        .delete_repository_binary_if(&target, &file, RepositoryVersion::EMPTY)
        .await
    else {
        panic!("stale delete must return an HTTP error");
    };
    assert_eq!(error.status(), StatusCode::PRECONDITION_FAILED);
    assert_eq!(error.etag(), Some(current));
    assert_eq!(
        error.body().expect("JSON envelope").error,
        "precondition_failed"
    );
    let (change, version) = fixture
        .client
        .delete_repository_binary_if(&target, &file, current)
        .await
        .expect("conditional delete");
    assert_eq!(
        change,
        RepositoryChange {
            generation: 2,
            changed: true,
        }
    );
    assert_eq!(version, RepositoryVersion::EMPTY);
}

#[tokio::test]
async fn conditional_repository_success_requires_one_valid_etag() {
    let repo = MockServer::start().await;
    let fixture = Fixture::new([vec![repository_endpoint(&repo.uri())]]);
    let target = "home:alice/standard/x86_64".parse().expect("target");
    for (name, values) in [
        ("missing.rpm", &[][..]),
        ("weak.rpm", &["W/\"0\""][..]),
        ("duplicate.rpm", &["\"0\"", "\"0\""][..]),
        ("list.rpm", &["\"0\", \"0\""][..]),
    ] {
        let mut response =
            ResponseTemplate::new(200).set_body_json(json!({"generation": 1, "changed": true}));
        for value in values {
            response = response.append_header("etag", *value);
        }
        Mock::given(method("DELETE"))
            .and(path(format!("{REPOSITORY_UPLOADS_PATH}/{name}")))
            .and(header("if-match", "\"0\""))
            .respond_with(response)
            .expect(1)
            .mount(&repo)
            .await;
        let file = name.parse().expect("filename");
        assert!(
            matches!(
                fixture
                    .client
                    .delete_repository_binary_if(&target, &file, RepositoryVersion::EMPTY)
                    .await,
                Err(ClientError::InvalidRepositoryVersion)
            ),
            "{name}"
        );
    }
}

#[tokio::test]
async fn legacy_repository_mutations_allow_missing_etags_and_preserve_valid_ones() {
    let repo = MockServer::start().await;
    let fixture = Fixture::new([vec![repository_endpoint(&repo.uri())]]);
    let target = "home:alice/standard/x86_64".parse().expect("target");
    let file = "app.rpm".parse().expect("filename");
    let path_to_upload = "/v1/repo/home:alice/standard/x86_64/_repository/app.rpm";
    Mock::given(method("PUT"))
        .and(path(path_to_upload))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "generation": 1,
            "changed": true,
        })))
        .expect(1)
        .mount(&repo)
        .await;
    Mock::given(method("DELETE"))
        .and(path(path_to_upload))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", "\"0\"")
                .set_body_json(json!({"generation": 2, "changed": true})),
        )
        .expect(1)
        .mount(&repo)
        .await;
    let body = stream::iter([Ok::<_, io::Error>(Bytes::from_static(b"hello"))]);
    let (change, etag) = fixture
        .client
        .put_repository_binary_with_version(
            &target,
            &file,
            body,
            RepositoryUploadOptions::default(),
        )
        .await
        .expect("legacy upload without ETag");
    assert_eq!(change.generation, 1);
    assert_eq!(etag, None);
    let (change, etag) = fixture
        .client
        .delete_repository_binary_with_version(&target, &file)
        .await
        .expect("legacy delete with ETag");
    assert_eq!(change.generation, 2);
    assert_eq!(etag, Some(RepositoryVersion::EMPTY));
}

#[tokio::test]
async fn published_reads_preserve_the_route_prefix_and_distinguish_directories_from_files() {
    let repo = MockServer::start().await;
    let fixture = Fixture::new([vec![repository_endpoint(&format!("{}/store/", repo.uri()))]]);
    let prp: Prp = "home:alice/standard".parse().expect("published repository");
    let file = [
        "repodata".parse().expect("directory"),
        "repomd.xml".parse().expect("file"),
    ];
    let root = "/store/v1/published/home:alice/standard";
    Mock::given(method("GET"))
        .and(path(root))
        .and(header("authorization", "Bearer first-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"name": "repodata", "directory": true, "size": 0}
        ])))
        .mount(&repo)
        .await;
    let entries = fixture
        .client
        .list_published(&prp, &[])
        .await
        .expect("root");
    assert!(matches!(&entries[..], [entry] if entry.name == "repodata" && entry.directory));
    assert!(matches!(
        fixture.client.get_published(&prp, &[], None, None).await,
        Err(ClientError::PublishedPathKind)
    ));

    let url = format!("{root}/repodata/repomd.xml");
    Mock::given(method("HEAD"))
        .and(path(url.as_str()))
        .and(header("range", "bytes=2-"))
        .and(header("if-none-match", "\"previous\""))
        .respond_with(ResponseTemplate::new(206).insert_header("content-range", "bytes 2-5/6"))
        .mount(&repo)
        .await;
    let response = fixture
        .client
        .head_published(&prp, &file, Some(ByteRange::From(2)), Some("\"previous\""))
        .await
        .expect("published HEAD");
    assert_eq!(response.headers()["content-range"], "bytes 2-5/6");
    Mock::given(method("GET"))
        .and(path(url))
        .respond_with(ResponseTemplate::new(200).set_body_string("<xml/>"))
        .mount(&repo)
        .await;
    assert!(matches!(
        fixture.client.list_published(&prp, &file).await,
        Err(ClientError::PublishedPathKind)
    ));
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

#[tokio::test]
async fn attempt_log_uses_repository_placement_with_exact_range() {
    let source = MockServer::start().await;
    let repository = MockServer::start().await;
    let fixture = Fixture::new([vec![
        endpoint(1, &source.uri()),
        repository_endpoint(&format!("{}/storage/", repository.uri())),
    ]]);
    let target = "home:alice/standard/x86_64".parse().expect("build target");
    let package = "pkg:flavor".parse().expect("multibuild package");
    let job = JobId::new(45);
    let attempt = Attempt::new(2);
    Mock::given(method("HEAD"))
        .and(path(format!("/storage{ATTEMPT_LOG_PATH}")))
        .and(header("authorization", "Bearer first-token"))
        .and(|request: &wiremock::Request| !request.headers.contains_key("range"))
        .respond_with(ResponseTemplate::new(200).insert_header("content-length", "5"))
        .expect(1)
        .mount(&repository)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/storage{ATTEMPT_LOG_PATH}")))
        .and(header("authorization", "Bearer first-token"))
        .and(header("range", "bytes=1-2"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("content-range", "bytes 1-2/5")
                .set_body_bytes(b"el".to_vec()),
        )
        .expect(1)
        .mount(&repository)
        .await;

    let metadata = fixture
        .client
        .head_attempt_log(&target, &package, job, attempt)
        .await
        .expect("read exact attempt metadata");
    assert_eq!(metadata.headers()["content-length"], "5");
    let log = fixture
        .client
        .get_attempt_log(&target, &package, job, attempt, 1, 2)
        .await
        .expect("open exact attempt range");
    assert_eq!(log.bytes().await.expect("read selected bytes"), b"el"[..]);
}

#[tokio::test]
async fn attempt_log_rejects_ignored_or_inexact_partial_responses() {
    let repository = MockServer::start().await;
    let fixture = Fixture::new([vec![repository_endpoint(&repository.uri())]]);
    let target = "home:alice/standard/x86_64".parse().expect("build target");
    let package = "pkg:flavor".parse().expect("multibuild package");
    let job = JobId::new(45);
    let attempt = Attempt::new(2);
    for (status, content_range, body) in [
        (200, None, b"hello".as_slice()),
        (206, None, b"el"),
        (206, Some("bytes 1-1/2"), b"e"),
        (206, Some("bytes 2-3/5"), b"ll"),
        (206, Some("bytes 1-2/5"), b"e"),
    ] {
        let mut response = ResponseTemplate::new(status).set_body_bytes(body.to_vec());
        if let Some(value) = content_range {
            response = response.insert_header("content-range", value);
        }
        Mock::given(method("GET"))
            .and(path(ATTEMPT_LOG_PATH))
            .and(header("range", "bytes=1-2"))
            .respond_with(response)
            .mount(&repository)
            .await;
        let error = fixture
            .client
            .get_attempt_log(&target, &package, job, attempt, 1, 2)
            .await
            .expect_err("reject a response that does not provide the exact range");
        if status == 200 {
            assert!(
                matches!(error, ClientError::Http(ref http) if http.status() == StatusCode::OK),
                "{error:?}"
            );
        } else {
            assert!(matches!(error, ClientError::InvalidAttemptLogResponse));
        }
        repository.reset().await;
    }
}

#[tokio::test]
async fn attempt_log_rejects_invalid_bounds_before_sending() {
    let repository = MockServer::start().await;
    let fixture = Fixture::new([vec![repository_endpoint(&repository.uri())]]);
    let target = "home:alice/standard/x86_64".parse().expect("build target");
    let package = "pkg:flavor".parse().expect("multibuild package");
    for (start, end) in [(2, 1), (0, u64::MAX)] {
        let error = fixture
            .client
            .get_attempt_log(
                &target,
                &package,
                JobId::new(45),
                Attempt::new(2),
                start,
                end,
            )
            .await
            .expect_err("reject invalid bounds locally");
        assert!(matches!(error, ClientError::InvalidAttemptLogRange));
    }
    assert!(
        repository
            .received_requests()
            .await
            .expect("recorded requests")
            .is_empty()
    );
}

#[tokio::test]
async fn conditional_build_meta_read_sends_kind_and_returns_not_modified() {
    let repository = MockServer::start().await;
    let fixture = Fixture::new([vec![repository_endpoint(&format!(
        "{}/storage/",
        repository.uri()
    ))]]);
    let target: Prpa = "home:alice/standard/x86_64".parse().expect("build target");
    let package: MultibuildName = "pkg:flavor".parse().expect("multibuild package");
    let etag = format!("\"{MD5}\"");
    Mock::given(method("GET"))
        .and(path(format!("/storage{BUILD_META_PATH}")))
        .and(query_param("kind", "success"))
        .and(header("authorization", "Bearer first-token"))
        .and(header("if-none-match", etag.as_str()))
        .respond_with(ResponseTemplate::new(304).insert_header("etag", etag.as_str()))
        .expect(1)
        .mount(&repository)
        .await;

    let response = fixture
        .client
        .get_build_meta(
            &target,
            &package,
            BuildMetaKind::Success,
            Some(&fixture.md5),
        )
        .await
        .expect("conditional build metadata read");
    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(response.headers()["etag"], etag.as_str());
}

#[tokio::test]
async fn misdirected_build_meta_read_invalidates_both_caches_without_replaying() {
    let old_shard = MockServer::start().await;
    let new_shard = MockServer::start().await;
    let fixture = Fixture::new([
        vec![repository_endpoint(&old_shard.uri())],
        vec![repository_endpoint(&new_shard.uri())],
    ]);
    let target: Prpa = "home:alice/standard/x86_64".parse().expect("build target");
    let package: MultibuildName = "pkg:flavor".parse().expect("multibuild package");
    Mock::given(method("GET"))
        .and(path(BUILD_META_PATH))
        .and(query_param("kind", "last"))
        .respond_with(ResponseTemplate::new(421))
        .expect(1)
        .mount(&old_shard)
        .await;
    Mock::given(method("GET"))
        .and(path(BUILD_META_PATH))
        .and(query_param("kind", "last"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!("{MD5}  pkg\n")))
        .expect(1)
        .mount(&new_shard)
        .await;

    assert!(matches!(
        fixture
            .client
            .get_build_meta(&target, &package, BuildMetaKind::Last, None)
            .await,
        Err(ClientError::Misdirected)
    ));
    assert_eq!(fixture.catalog.endpoint_reads.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.catalog.placement_reads.load(Ordering::SeqCst), 1);

    let response = fixture
        .client
        .get_build_meta(&target, &package, BuildMetaKind::Last, None)
        .await
        .expect("explicit build metadata read after route invalidation");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.text().await.expect("metadata body"),
        format!("{MD5}  pkg\n")
    );
    assert_eq!(fixture.catalog.endpoint_reads.load(Ordering::SeqCst), 2);
    assert_eq!(fixture.catalog.placement_reads.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn wipe_posts_package_batches_and_returns_the_last_generation() {
    let repository = MockServer::start().await;
    let fixture = Fixture::new([vec![repository_endpoint(&repository.uri())]]);
    let target: Prpa = "home:alice/standard/x86_64".parse().expect("build target");
    let names: Vec<_> = (0..=MAX_WIPE_PACKAGES)
        .map(|index| format!("pkg:flavor{index}"))
        .collect();
    let packages: Vec<MultibuildName> = names
        .iter()
        .map(|name| name.parse().expect("multibuild package"))
        .collect();

    for (batch, generation) in names.chunks(MAX_WIPE_PACKAGES).zip([17, 18]) {
        Mock::given(method("POST"))
            .and(path(WIPE_PATH))
            .and(header("authorization", "Bearer first-token"))
            .and(header("content-type", "application/json"))
            .and(body_json(json!({ "packages": batch })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "generation": generation
            })))
            .expect(1)
            .mount(&repository)
            .await;
    }

    let response = fixture
        .client
        .wipe(&target, &packages)
        .await
        .expect("both wipe batches");
    assert_eq!(response.generation, 18);
}

#[tokio::test]
async fn guarded_wipe_sends_both_versions_and_returns_only_applied_packages() {
    let repository = MockServer::start().await;
    let fixture = Fixture::new([vec![repository_endpoint(&repository.uri())]]);
    let target: Prpa = "home:alice/standard/x86_64".parse().expect("build target");
    let payload = json!({
        "repository_id": 71,
        "packages": [
            {"name": "pkg:flavor", "last": {"job_id": 57, "attempt": 2}, "success": null},
            {"name": "other", "last": null, "success": {"job_id": 31, "attempt": 1}}
        ]
    });
    Mock::given(method("POST"))
        .and(path("/v1/repo/home:alice/standard/x86_64/_wipe-guarded"))
        .and(header("authorization", "Bearer first-token"))
        .and(header("content-type", "application/json"))
        .and(body_json(&payload))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"applied": ["pkg:flavor"]})))
        .expect(1)
        .mount(&repository)
        .await;
    let request: GuardedWipeRequest = serde_json::from_value(payload).expect("guarded request");
    let response = fixture
        .client
        .wipe_guarded(&target, &request)
        .await
        .expect("guarded wipe");
    assert_eq!(response.applied, [request.packages[0].name.clone()]);
}

#[tokio::test]
async fn empty_wipe_requests_the_current_generation() {
    let repository = MockServer::start().await;
    let fixture = Fixture::new([vec![repository_endpoint(&repository.uri())]]);
    let target: Prpa = "home:alice/standard/x86_64".parse().expect("build target");
    Mock::given(method("POST"))
        .and(path(WIPE_PATH))
        .and(body_json(json!({ "packages": [] })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "generation": 17 })))
        .expect(1)
        .mount(&repository)
        .await;

    let response = fixture.client.wipe(&target, &[]).await.expect("empty wipe");
    assert_eq!(response.generation, 17);
}

#[tokio::test]
async fn misdirected_wipe_is_not_replayed_and_skips_remaining_batches() {
    let old_shard = MockServer::start().await;
    let new_shard = MockServer::start().await;
    let fixture = Fixture::new([
        vec![repository_endpoint(&old_shard.uri())],
        vec![repository_endpoint(&new_shard.uri())],
    ]);
    let target: Prpa = "home:alice/standard/x86_64".parse().expect("build target");
    let package: MultibuildName = "pkg:flavor".parse().expect("multibuild package");
    let packages = vec![package; MAX_WIPE_PACKAGES + 1];
    Mock::given(method("POST"))
        .and(path(WIPE_PATH))
        .respond_with(ResponseTemplate::new(421))
        .expect(1)
        .mount(&old_shard)
        .await;

    assert!(matches!(
        fixture.client.wipe(&target, &packages).await,
        Err(ClientError::Misdirected)
    ));
    assert!(
        new_shard
            .received_requests()
            .await
            .expect("recorded requests")
            .is_empty()
    );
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

fn repository_endpoint(uri: &str) -> ShardEndpoint {
    ShardEndpoint {
        kind: ShardKind::Repository,
        ..endpoint(100, uri)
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

    async fn commit(
        &self,
        request: &PackageCommitRequest,
    ) -> Result<PackageCommitResponse, ClientError> {
        self.client
            .commit_package(&self.project, &self.package, request)
            .await
    }

    async fn expand(&self, request: &ExpandRequest) -> Result<ExpandResponse, ClientError> {
        self.client
            .expand_package(&self.project, &self.package, request)
            .await
    }

    async fn tree_mtimes(&self) -> Result<SourceTreeMtimes, ClientError> {
        let srcmd5 = MD5.parse().expect("source digest");
        self.client
            .source_tree_mtimes(&self.project, &self.package, &srcmd5)
            .await
    }

    fn rotate_token(&self, new_value: &str) {
        let temp = self.dir.path().join("next");
        std::fs::write(&temp, new_value).expect("write replacement token");
        std::fs::rename(temp, self.dir.path().join("token")).expect("atomically replace token");
    }
}

fn commit_request() -> PackageCommitRequest {
    PackageCommitRequest {
        files: CommitFiles::Full(Vec::new()),
        target: CommitTarget::Revision,
        validate: false,
        user: "alice".parse().expect("login"),
        comment: None,
        request_id: None,
        expected_rev: None,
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

    let fixture = Fixture::new([vec![endpoint(1, &stale)], vec![endpoint(1, &server.uri())]]);
    Mock::given(method("GET"))
        .and(path(TREE_MTIMES_PATH))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "mtimes": [11, 10] })))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(
        fixture
            .tree_mtimes()
            .await
            .expect("tree mtimes after endpoint refresh")
            .mtimes,
        [11, 10]
    );
    assert_eq!(fixture.catalog.endpoint_reads.load(Ordering::SeqCst), 2);
    assert_eq!(fixture.catalog.placement_reads.load(Ordering::SeqCst), 1);

    let fixture = Fixture::new([vec![endpoint(1, &stale)]]);
    assert!(matches!(
        fixture.get(None).await,
        Err(ClientError::Transport(_))
    ));
    assert_eq!(fixture.catalog.endpoint_reads.load(Ordering::SeqCst), 2);

    let fixture = Fixture::new([vec![endpoint(1, &stale)]]);
    assert!(matches!(
        fixture.tree_mtimes().await,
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

#[tokio::test]
async fn commit_posts_typed_changes_and_decodes_missing_file_negotiation() {
    let server = MockServer::start().await;
    let fixture = Fixture::new([vec![endpoint(1, &server.uri())]]);
    let request = PackageCommitRequest {
        files: CommitFiles::Delta {
            put: vec![CommitEntry {
                name: fixture.name.clone(),
                md5: fixture.md5.clone(),
                hash: Some(format!("sha256:{SHA256}")),
            }],
            delete: vec!["_link".parse().expect("link filename")],
        },
        validate: true,
        comment: Some("update sources".to_owned()),
        request_id: Some(10),
        expected_rev: Some(Rev::new(3)),
        ..commit_request()
    };
    Mock::given(method("POST"))
        .and(path(COMMIT_PATH))
        .and(header("authorization", "Bearer first-token"))
        .and(header("content-type", "application/json"))
        .and(body_json(json!({
            "files": { "delta": {
                "put": [{ "name": "file", "md5": MD5, "hash": format!("sha256:{SHA256}") }],
                "delete": ["_link"]
            }},
            "target": "revision",
            "validate": true,
            "user": "alice",
            "comment": "update sources",
            "request_id": 10,
            "expected_rev": 3
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "missing",
            "entries": [{ "name": "file", "md5": MD5, "hash": "new" }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    assert_eq!(
        fixture
            .commit(&request)
            .await
            .expect("negotiate missing files"),
        PackageCommitResponse::Missing {
            entries: vec![CommitEntry {
                name: fixture.name,
                md5: fixture.md5,
                hash: Some("new".to_owned()),
            }]
        }
    );
}

#[tokio::test]
async fn expansion_preserves_the_endpoint_prefix_and_returns_link_metadata() {
    const XMD5: &str = "d41d8cd98f00b204e9800998ecf8427e";
    let server = MockServer::start().await;
    let fixture = Fixture::new([vec![endpoint(1, &format!("{}/storage/", server.uri()))]]);
    fixture.rotate_token("rotated-token\n");
    Mock::given(method("POST"))
        .and(path(format!("/storage{EXPAND_PATH}")))
        .and(header("authorization", "Bearer rotated-token"))
        .and(header("content-type", "application/json"))
        .and(body_json(json!({ "srcmd5": MD5, "linkrev": "base" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "xsrcmd5": XMD5,
            "vrev": "3.2",
            "verifymd5": MD5,
            "hops": [{
                "project": "upstream",
                "package": "base",
                "rev": 3,
                "srcmd5": MD5,
                "baserev": MD5,
                "missingok": true
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let srcmd5: SrcMd5 = MD5.parse().expect("source digest");
    assert_eq!(
        fixture
            .expand(&ExpandRequest {
                srcmd5: srcmd5.clone(),
                linkrev: Some("base".to_owned()),
            })
            .await
            .expect("expanded package"),
        ExpandResponse {
            xsrcmd5: XMD5.parse().expect("expanded digest"),
            vrev: Some(VRev::from("3.2")),
            verifymd5: Some(srcmd5.clone()),
            hops: vec![LinkHop {
                project: "upstream".parse().expect("target project"),
                package: "base".parse().expect("target package"),
                package_id: None,
                floating: false,
                rev: Some(Rev::new(3)),
                srcmd5: srcmd5.clone(),
                baserev: Some(srcmd5),
                missingok: true,
            }],
            service: None,
            error: None,
        }
    );
}

#[tokio::test]
async fn pure_expansion_pin_can_open_a_range_and_reports_stale_expansion() {
    const XMD5: &str = "d41d8cd98f00b204e9800998ecf8427e";
    const BLOB_PATH: &str = "/storage/v1/package/home:alice/pkg/expanded-blob";
    let server = MockServer::start().await;
    let fixture = Fixture::new([vec![endpoint(1, &format!("{}/storage/", server.uri()))]]);
    let pin = json!({
        "srcmd5": MD5, "package_id": 12, "xsrcmd5": XMD5,
        "authorization": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "hops": [{ "project": "upstream", "package": "base", "package_id": 42, "tree": MD5 }]
    });
    Mock::given(method("POST"))
        .and(path("/storage/v1/package/home:alice/pkg/expand-pure"))
        .and(header("authorization", "Bearer first-token"))
        .and(body_json(json!({ "srcmd5": MD5, "linkrev": "base" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "expansion": {
                "xsrcmd5": XMD5,
                "hops": [{
                    "project": "upstream", "package": "base", "package_id": 42,
                    "srcmd5": MD5, "missingok": false
                }]
            },
            "entries": [
                { "kind": "link", "md5": MD5 },
                { "kind": "local", "md5": MD5 },
                { "kind": "file", "name": "file", "md5": MD5, "sha256": SHA256, "size": 5 }
            ],
            "read": [],
            "pin": pin
        })))
        .expect(1)
        .mount(&server)
        .await;

    let srcmd5: SrcMd5 = MD5.parse().expect("source digest");
    let expanded = fixture
        .client
        .expand_package_pure(
            &fixture.project,
            &fixture.package,
            &PureExpandRequest {
                srcmd5: srcmd5.clone(),
                linkrev: Some("base".to_owned()),
                pin: None,
            },
        )
        .await
        .expect("pure expansion");
    assert_eq!(expanded.expansion.xsrcmd5.as_str(), XMD5);
    assert_eq!(
        expanded.entries,
        [
            ExpansionEntry::Link {
                md5: srcmd5.clone()
            },
            ExpansionEntry::Local { md5: srcmd5 },
            ExpansionEntry::File {
                name: fixture.name.clone(),
                md5: fixture.md5.clone(),
                sha256: SHA256.parse().expect("file digest"),
                size: 5,
            },
        ]
    );
    fixture.rotate_token("rotated-token\n");
    let request = ExpandedBlobRequest {
        pin: expanded.pin.expect("expansion pin"),
        name: fixture.name,
        md5: fixture.md5,
    };
    let body = json!({ "pin": pin, "name": "file", "md5": MD5 });
    Mock::given(method("POST"))
        .and(path(BLOB_PATH))
        .and(header("authorization", "Bearer rotated-token"))
        .and(header("content-type", "application/json"))
        .and(header("range", "bytes=1-3"))
        .and(body_json(&body))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("content-range", "bytes 1-3/5")
                .set_body_bytes(b"ell"),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(BLOB_PATH))
        .and(header("range", "bytes=4-"))
        .and(body_json(&body))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "error": "expansion_changed",
            "message": "linked package changed"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let downloaded = fixture
        .client
        .get_expanded_blob(
            &fixture.project,
            &fixture.package,
            &request,
            Some(ByteRange::Inclusive { start: 1, end: 3 }),
        )
        .await
        .expect("pinned range");
    assert_eq!(downloaded.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(downloaded.headers()["content-range"], "bytes 1-3/5");
    assert_eq!(
        downloaded.bytes().await.expect("range bytes").as_ref(),
        b"ell"
    );

    let error = fixture
        .client
        .get_expanded_blob(
            &fixture.project,
            &fixture.package,
            &request,
            Some(ByteRange::From(4)),
        )
        .await
        .expect_err("stale expansion");
    let ClientError::Http(error) = error else {
        panic!("expected a conflict, got {error:?}");
    };
    assert_eq!(error.status(), StatusCode::CONFLICT);
    assert_eq!(error.body().expect("JSON error").error, "expansion_changed");
}

#[tokio::test]
async fn pure_diff_does_not_fall_back_on_a_shard_without_the_route() {
    let server = MockServer::start().await;
    let shard = ShardId(7);
    let fixture = Fixture::new([vec![endpoint(
        shard.0,
        &format!("{}/storage/", server.uri()),
    )]]);
    Mock::given(method("POST"))
        .and(path("/storage/v1/source-collaboration/diff-pure"))
        .and(header("authorization", "Bearer first-token"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/storage/v1/source-collaboration/diff"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": "rendered", "body": "persisted diff"
        })))
        .expect(0)
        .mount(&server)
        .await;
    let request = DiffRequest {
        options: DiffOptions {
            new: SourcePackage {
                project: fixture.project,
                package: fixture.package,
            },
            old_project: None,
            old_package: None,
            rev: None,
            orev: None,
            linkrev: None,
            olinkrev: None,
            link_diff: false,
            expand: true,
            meta: false,
            missingok: false,
            files: Vec::new(),
            unified: true,
            xml: false,
            file_limit: None,
            tar_limit: None,
            with_issues: false,
            only_issues: false,
        },
        approved: None,
    };
    let error = fixture
        .client
        .diff_sources_pure(shard, &request)
        .await
        .expect_err("old shard lacks the pure route");
    let ClientError::Http(error) = error else {
        panic!("expected a missing route, got {error:?}");
    };
    assert_eq!(error.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn tree_mtimes_uses_service_authorization_and_decodes_values_in_order() {
    let server = MockServer::start().await;
    let fixture = Fixture::new([vec![endpoint(1, &format!("{}/storage/", server.uri()))]]);
    Mock::given(method("GET"))
        .and(path(format!("/storage{TREE_MTIMES_PATH}")))
        .and(header("authorization", "Bearer first-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "mtimes": [4_294_967_296_u64, 0, 42]
        })))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(
        fixture.tree_mtimes().await.expect("tree mtimes"),
        SourceTreeMtimes {
            mtimes: vec![4_294_967_296, 0, 42],
        }
    );
}

#[tokio::test]
async fn misdirected_tree_mtimes_invalidates_both_caches_without_replaying() {
    let old_shard = MockServer::start().await;
    let new_shard = MockServer::start().await;
    let fixture = Fixture::new([
        vec![endpoint(1, &old_shard.uri())],
        vec![endpoint(2, &new_shard.uri())],
    ]);
    Mock::given(method("GET"))
        .and(path(TREE_MTIMES_PATH))
        .respond_with(ResponseTemplate::new(421))
        .expect(1)
        .mount(&old_shard)
        .await;
    assert!(matches!(
        fixture.tree_mtimes().await,
        Err(ClientError::Misdirected)
    ));
    assert_eq!(fixture.catalog.endpoint_reads.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.catalog.placement_reads.load(Ordering::SeqCst), 1);

    fixture.catalog.source.store(2, Ordering::SeqCst);
    Mock::given(method("GET"))
        .and(path(TREE_MTIMES_PATH))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "mtimes": [42] })))
        .expect(1)
        .mount(&new_shard)
        .await;
    assert_eq!(
        fixture
            .tree_mtimes()
            .await
            .expect("explicit read after placement changes")
            .mtimes,
        [42]
    );
    assert_eq!(fixture.catalog.endpoint_reads.load(Ordering::SeqCst), 2);
    assert_eq!(fixture.catalog.placement_reads.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn commit_does_not_retry_connection_errors() {
    let server = MockServer::start().await;
    let (_socket, stale) = unlistening_socket();
    let fixture = Fixture::new([vec![endpoint(1, &stale)], vec![endpoint(1, &server.uri())]]);
    assert!(matches!(
        fixture.commit(&commit_request()).await,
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
async fn misdirected_commit_invalidates_both_caches_without_replaying() {
    let old_shard = MockServer::start().await;
    let new_shard = MockServer::start().await;
    let fixture = Fixture::new([
        vec![endpoint(1, &old_shard.uri())],
        vec![endpoint(2, &new_shard.uri())],
    ]);
    Mock::given(method("POST"))
        .and(path(COMMIT_PATH))
        .respond_with(ResponseTemplate::new(421))
        .expect(1)
        .mount(&old_shard)
        .await;
    let request = PackageCommitRequest {
        files: CommitFiles::DeleteUpload,
        target: CommitTarget::Upload,
        ..commit_request()
    };
    assert!(matches!(
        fixture.commit(&request).await,
        Err(ClientError::Misdirected)
    ));
    assert_eq!(fixture.catalog.endpoint_reads.load(Ordering::SeqCst), 1);

    fixture.catalog.source.store(2, Ordering::SeqCst);
    Mock::given(method("POST"))
        .and(path(COMMIT_PATH))
        .and(body_json(json!({
            "files": "delete_upload",
            "target": "upload",
            "validate": false,
            "user": "alice"
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "status": "upload_deleted" })),
        )
        .expect(1)
        .mount(&new_shard)
        .await;
    assert_eq!(
        fixture
            .commit(&request)
            .await
            .expect("explicit resubmission"),
        PackageCommitResponse::UploadDeleted
    );
    assert_eq!(fixture.catalog.endpoint_reads.load(Ordering::SeqCst), 2);
    assert_eq!(fixture.catalog.placement_reads.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn package_json_limits_apply_to_requests_and_success_responses() {
    const LIMIT: usize = 4 * 1024 * 1024;
    let server = MockServer::start().await;
    let fixture = Fixture::new([vec![endpoint(1, &server.uri())]]);
    let mut request = PackageCommitRequest {
        comment: Some(String::new()),
        ..commit_request()
    };
    let overhead = serde_json::to_vec(&request).expect("commit JSON").len();
    request.comment = Some("x".repeat(LIMIT + 1 - overhead));
    assert!(matches!(
        fixture.commit(&request).await,
        Err(ClientError::RequestTooLarge)
    ));
    assert!(
        server
            .received_requests()
            .await
            .expect("recorded requests")
            .is_empty()
    );

    request
        .comment
        .as_mut()
        .expect("large comment")
        .truncate(LIMIT - overhead);
    let mut response =
        serde_json::to_vec(&json!({ "status": "committed", "revision": 4, "srcmd5": MD5 }))
            .expect("commit response");
    response.resize(LIMIT, b' ');
    Mock::given(method("POST"))
        .and(path(COMMIT_PATH))
        .and(|request: &wiremock::Request| request.body.len() == LIMIT)
        .respond_with(ResponseTemplate::new(200).set_body_bytes(response))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(
        fixture.commit(&request).await.expect("JSON at the limit"),
        PackageCommitResponse::Committed {
            revision: Some(Rev::new(4)),
            srcmd5: MD5.parse().expect("source digest"),
            link: None,
        }
    );

    let mut response =
        serde_json::to_vec(&json!({ "xsrcmd5": MD5, "hops": [] })).expect("expansion response");
    response.resize(LIMIT + 1, b' ');
    Mock::given(method("POST"))
        .and(path(EXPAND_PATH))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(response))
        .expect(1)
        .mount(&server)
        .await;
    assert!(matches!(
        fixture
            .expand(&ExpandRequest {
                srcmd5: MD5.parse().expect("source digest"),
                linkrev: None,
            })
            .await,
        Err(ClientError::MetadataTooLarge)
    ));

    let mut response = br#"{"mtimes":[42]}"#.to_vec();
    response.resize(LIMIT + 1, b' ');
    Mock::given(method("GET"))
        .and(path(TREE_MTIMES_PATH))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(response))
        .expect(1)
        .mount(&server)
        .await;
    assert!(matches!(
        fixture.tree_mtimes().await,
        Err(ClientError::MetadataTooLarge)
    ));
}

#[tokio::test]
async fn package_error_and_blob_metadata_keep_the_small_json_limit() {
    let server = MockServer::start().await;
    let fixture = Fixture::new([vec![endpoint(1, &server.uri())]]);
    let mut blob_info = serde_json::to_vec(&json!({ "md5": MD5, "sha256": SHA256, "size": 5 }))
        .expect("blob metadata");
    blob_info.resize(8 * 1024 + 1, b' ');
    Mock::given(method("PUT"))
        .and(path(PUT_PATH))
        .respond_with(ResponseTemplate::new(201).set_body_bytes(blob_info))
        .expect(1)
        .mount(&server)
        .await;
    assert!(matches!(
        fixture.put(None).await,
        Err(ClientError::MetadataTooLarge)
    ));

    Mock::given(method("POST"))
        .and(path(COMMIT_PATH))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "error": "stale_revision",
            "message": "x".repeat(8 * 1024)
        })))
        .expect(1)
        .mount(&server)
        .await;
    let error = fixture
        .commit(&commit_request())
        .await
        .expect_err("stale revision");
    let ClientError::Http(error) = error else {
        panic!("expected a conflict, got {error:?}");
    };
    assert_eq!(error.status(), StatusCode::CONFLICT);
    assert!(
        error.body().is_none(),
        "oversized error body must be ignored"
    );
}
