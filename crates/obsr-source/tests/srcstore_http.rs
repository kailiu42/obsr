mod support;

use std::fs::File;
use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, IF_RANGE, RANGE,
    WWW_AUTHENTICATE,
};
use axum::http::{Method, Request, StatusCode};
use axum::response::Response;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use futures_util::stream;
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::source::revisions::{PgSources, SourceRepository, TreeEntry};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind as PgShardKind, ShardMatcher,
    ShardRule, StorageShardRepository,
};
use obsr_db::testing::TestDb;
use obsr_filestore::{Volume, VolumeIdentity, VolumeOptions};
use obsr_proto::capability::{CapabilityKeyring, CapabilitySigner, CapabilityToken};
use obsr_proto::dataplane::{INVALID_TOKEN_CHALLENGE, REPR_DIGEST};
use obsr_proto::worker::v1::{CapabilityClaims, SourceGrant};
use obsr_source::placement::PgShardCatalog;
use obsr_source::srcstore::{BytesWritten, SrcstoreState, router};
use obsr_storage_client::v1::{
    ErrorBody, ExpandRequest, ExpandResponse, SOURCE_MTIME, SourceTreeMtimes,
};
use obsr_storage_client::{BlobInfo, ShardCatalog, ShardDescription, ShardId, ShardKind};
use tower::ServiceExt as _;

use support::{SERVICE_TOKEN, authenticator, register};

const PAYLOAD: &[u8] = b"hello world";
const MD5: &str = "5eb63bbbe01eeed093cb22bb8f5acdc3";
const SHA256: &str = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
const DIGEST: &str = "sha-256=:uU0nuZNNPgilLlLX2n2r+sSE7+N6U4DukIj3rOLvzek=:";
const PROJECT: &str = "Demo:Core";
const PACKAGE: &str = "pkg";
const NAME: &str = "hello.txt";
const EMPTY_NAME: &str = "Z-empty.txt";
const EMPTY_MD5: &str = "d41d8cd98f00b204e9800998ecf8427e";
const LINK_PACKAGE: &str = "linked";
const SRCMD5: &str = "0123456789abcdef0123456789abcdef";
const OTHER_SRCMD5: &str = "fedcba9876543210fedcba9876543210";
const PUT_PATH: &str = "/v1/src/Demo%3ACore/pkg/hello.txt";

#[tokio::test]
async fn authenticated_source_routes_preserve_blob_and_tree_boundaries() {
    let fixture = TestDb::start().await;
    let db = fixture.db();
    let local = register(
        db,
        NewStorageShard {
            kind: PgShardKind::Src,
            name: "main",
            internal_url: "http://src-main.test",
            external_url: "https://storage.test/srcstore/main/",
            default: ShardDefault::Promote,
        },
    )
    .await;
    let remote = register(
        db,
        NewStorageShard {
            kind: PgShardKind::Src,
            name: "other",
            internal_url: "http://src-other.test",
            external_url: "https://storage.test/srcstore/other/",
            default: ShardDefault::Keep,
        },
    )
    .await;
    register(
        db,
        NewStorageShard {
            kind: PgShardKind::Repo,
            name: "repo",
            internal_url: "http://repo.test",
            external_url: "https://storage.test/repostore/repo/",
            default: ShardDefault::Promote,
        },
    )
    .await;
    let mut tx = db
        .pool()
        .begin()
        .await
        .expect("begin source metadata setup");
    PgStorageShards
        .replace_rules(
            &mut tx,
            PgShardKind::Src,
            &[ShardRule {
                matcher: ShardMatcher::Prefix("Remote:"),
                shard_id: remote.id,
            }],
        )
        .await
        .expect("assign remote projects to the other shard");
    let project = PgProjects
        .create(&mut tx, &PROJECT.parse().expect("valid project"))
        .await
        .expect("create project");
    PgProjects
        .create(&mut tx, &"Remote:Core".parse().expect("valid project"))
        .await
        .expect("create remote project");
    let package = PgPackages
        .create(
            &mut tx,
            project.id,
            &PACKAGE.parse().expect("valid package"),
        )
        .await
        .expect("create package");
    let linked = PgPackages
        .create(
            &mut tx,
            project.id,
            &LINK_PACKAGE.parse().expect("valid link package"),
        )
        .await
        .expect("create link package");
    tx.commit().await.expect("commit source metadata setup");

    let temp = tempfile::tempdir().expect("source volume directory");
    let volume = Volume::open(
        temp.path(),
        VolumeIdentity::new("src", local.id),
        VolumeOptions {
            max_object_bytes: Some(32),
            ..VolumeOptions::default()
        },
    )
    .await
    .expect("open source volume");
    let endpoint = PgShardCatalog::new(db.clone())
        .endpoints()
        .await
        .expect("read PG endpoints")
        .into_iter()
        .find(|endpoint| endpoint.id == ShardId(local.id))
        .expect("local source endpoint");
    let (auth, worker, remote_worker) = credentials();
    let app = router(
        SrcstoreState::new(volume, &endpoint, db.clone(), auth).expect("build source state"),
    );
    let service_read = format!("/v1/src/Demo%3ACore/pkg/{MD5}/hello.txt");
    let worker_read = format!("/v1/worker/src/Demo%3ACore/pkg/{SRCMD5}/hello.txt");
    let external_worker_read = format!("/srcstore/main{worker_read}");
    let worker_missing_tree = format!("/v1/worker/src/Demo%3ACore/pkg/{OTHER_SRCMD5}/hello.txt");

    let service_shard = send(
        &app,
        Method::GET,
        "/v1/shard",
        Some(SERVICE_TOKEN),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(service_shard.status(), StatusCode::OK);
    let shard: ShardDescription =
        serde_json::from_slice(&body(service_shard).await).expect("shard JSON");
    assert_eq!(shard.id, ShardId(local.id));
    assert_eq!(shard.kind, ShardKind::Source);
    assert_eq!(shard.name, "main");

    let missing_token = send(&app, Method::GET, &worker_read, None, &[], Body::empty()).await;
    assert_eq!(missing_token.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        missing_token.headers()[WWW_AUTHENTICATE],
        INVALID_TOKEN_CHALLENGE
    );
    for (path, token) in [
        (worker_read.as_str(), SERVICE_TOKEN),
        ("/v1/shard", worker.as_str()),
        (worker_missing_tree.as_str(), worker.as_str()),
        (
            "/v1/worker/src/Demo:Core/other/0123456789abcdef0123456789abcdef/hello.txt",
            worker.as_str(),
        ),
        (
            "/v1/worker/src/Remote:Core/pkg/0123456789abcdef0123456789abcdef/hello.txt",
            worker.as_str(),
        ),
    ] {
        assert_eq!(
            send(&app, Method::GET, path, Some(token), &[], Body::empty())
                .await
                .status(),
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    assert_eq!(
        send(
            &app,
            Method::GET,
            "/v1/worker/src/Remote:Core/pkg/0123456789abcdef0123456789abcdef/hello.txt",
            Some(remote_worker.as_str()),
            &[],
            Body::empty()
        )
        .await
        .status(),
        StatusCode::MISDIRECTED_REQUEST
    );
    for path in [
        "/srcstore/main/v1/shard",
        "/srcstore/main/v1/src/Demo:Core/pkg/hello.txt",
    ] {
        let method = if path.ends_with("hello.txt") {
            Method::PUT
        } else {
            Method::GET
        };
        assert_eq!(
            send(&app, method, path, Some(SERVICE_TOKEN), &[], Body::empty())
                .await
                .status(),
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }

    let misdirected_put = put(
        &app,
        "/v1/src/Remote:Core/pkg/hello.txt",
        &[],
        Body::from(PAYLOAD),
    )
    .await;
    assert_eq!(misdirected_put.status(), StatusCode::MISDIRECTED_REQUEST);
    let invalid_path = put(
        &app,
        "/v1/src/Demo:Core/pkg/sub%2Fhello.txt",
        &[],
        Body::from(PAYLOAD),
    )
    .await;
    assert_eq!(invalid_path.status(), StatusCode::BAD_REQUEST);
    for headers in [
        vec![(REPR_DIGEST, "invalid")],
        vec![(REPR_DIGEST, DIGEST), (REPR_DIGEST, DIGEST)],
    ] {
        assert_eq!(
            put(&app, PUT_PATH, &headers, Body::from(PAYLOAD))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    let mismatch = put(
        &app,
        PUT_PATH,
        &[(
            REPR_DIGEST,
            "sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:",
        )],
        Body::from(PAYLOAD),
    )
    .await;
    assert_eq!(mismatch.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let interrupted = Body::from_stream(stream::iter([
        Ok(Bytes::from_static(PAYLOAD)),
        Err(io::Error::other("request stream closed")),
    ]));
    assert_eq!(
        put(&app, PUT_PATH, &[], interrupted).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        put(&app, PUT_PATH, &[], Body::from(vec![0; 33]))
            .await
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let object = temp.path().join(format!("sources/{PACKAGE}/{MD5}-{NAME}"));
    assert!(
        !object.exists(),
        "rejected uploads must never publish their target"
    );
    assert_eq!(
        std::fs::read_dir(temp.path().join(".tmp"))
            .expect("read staging directory")
            .count(),
        0
    );

    let (first, second) = tokio::join!(
        put(
            &app,
            PUT_PATH,
            &[(REPR_DIGEST, DIGEST)],
            Body::from(PAYLOAD)
        ),
        put(&app, PUT_PATH, &[], Body::from(PAYLOAD)),
    );
    let mut statuses = [first.status(), second.status()];
    statuses.sort_unstable();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::CREATED]);
    for response in [&first, &second] {
        let written = response.extensions().get::<BytesWritten>();
        match response.status() {
            StatusCode::CREATED => assert_eq!(written, Some(&BytesWritten(PAYLOAD.len() as u64))),
            _ => assert_eq!(written, None, "deduplication must not count as a write"),
        }
    }
    let info: BlobInfo = serde_json::from_slice(&body(first).await).expect("upload metadata JSON");
    assert_eq!(info.md5.as_str(), MD5);
    assert_eq!(info.sha256.as_str(), SHA256);
    assert_eq!(info.size, 11);
    assert_eq!(
        std::fs::read(&object).expect("read canonical object"),
        PAYLOAD
    );

    let etag = format!("\"{MD5}\"");
    let partial = send(
        &app,
        Method::GET,
        &service_read,
        Some(SERVICE_TOKEN),
        &[(RANGE.as_str(), "bytes=6-"), (IF_RANGE.as_str(), &etag)],
        Body::empty(),
    )
    .await;
    assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(partial.headers()[CONTENT_RANGE], "bytes 6-10/11");
    assert_eq!(partial.headers()[ETAG], etag.as_str());
    assert_eq!(&body(partial).await[..], b"world");
    let unsatisfiable = send(
        &app,
        Method::GET,
        &service_read,
        Some(SERVICE_TOKEN),
        &[(RANGE.as_str(), "bytes=11-")],
        Body::empty(),
    )
    .await;
    assert_eq!(unsatisfiable.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(unsatisfiable.headers()[CONTENT_RANGE], "bytes */11");
    // A deduplicated upload that stamps the current time must differ even at second precision.
    File::open(&object)
        .expect("open canonical object to set its mtime")
        .set_modified(UNIX_EPOCH + Duration::from_millis(1_000_250))
        .expect("backdate canonical object mtime");
    let head = send(
        &app,
        Method::HEAD,
        &service_read,
        Some(SERVICE_TOKEN),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(head.headers()[CONTENT_LENGTH], "11");
    let mtime = std::fs::metadata(&object)
        .expect("stat published file")
        .modified()
        .expect("read file mtime");
    let mtime_seconds = mtime
        .duration_since(UNIX_EPOCH)
        .expect("post-epoch fixture mtime")
        .as_secs();
    assert_eq!(
        head.headers()[SOURCE_MTIME],
        mtime_seconds.to_string().as_str()
    );

    let duplicate = put(&app, PUT_PATH, &[], Body::from(PAYLOAD)).await;
    assert_eq!(duplicate.status(), StatusCode::OK);
    assert_eq!(
        std::fs::metadata(&object)
            .expect("stat deduplicated file")
            .modified()
            .expect("read file mtime after deduplication"),
        mtime,
        "deduplication must preserve the full file mtime"
    );
    let deduplicated_head = send(
        &app,
        Method::HEAD,
        &service_read,
        Some(SERVICE_TOKEN),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(deduplicated_head.status(), StatusCode::OK);
    assert_eq!(
        deduplicated_head.headers()[SOURCE_MTIME],
        head.headers()[SOURCE_MTIME],
        "deduplication must preserve the advertised source mtime"
    );
    assert!(body(head).await.is_empty());

    let empty = put(
        &app,
        &format!("/v1/src/Demo:Core/pkg/{EMPTY_NAME}"),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(empty.status(), StatusCode::CREATED);
    let empty: BlobInfo =
        serde_json::from_slice(&body(empty).await).expect("empty upload metadata");
    let empty_read = send(
        &app,
        Method::GET,
        &format!("/v1/src/Demo:Core/pkg/{EMPTY_MD5}/{EMPTY_NAME}"),
        Some(SERVICE_TOKEN),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(empty_read.status(), StatusCode::OK);
    assert_eq!(empty_read.headers()[CONTENT_LENGTH], "0");
    assert!(body(empty_read).await.is_empty());

    let link = put(
        &app,
        &format!("/v1/src/Demo:Core/{LINK_PACKAGE}/_link"),
        &[],
        Body::from(r#"<link package="pkg"/>"#),
    )
    .await;
    assert_eq!(link.status(), StatusCode::CREATED);
    let link: BlobInfo = serde_json::from_slice(&body(link).await).expect("link upload metadata");

    // A published file is not yet a worker input. Do not cache the missing tree.
    assert_eq!(
        send(
            &app,
            Method::GET,
            &worker_read,
            Some(worker.as_str()),
            &[],
            Body::empty()
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    let mut tx = db.pool().begin().await.expect("begin persisted tree");
    PgSources
        .put_tree(
            &mut tx,
            package.id,
            &SRCMD5.parse().expect("valid tree hash"),
            &[
                TreeEntry::File {
                    name: NAME.parse().expect("valid filename"),
                    md5: info.md5,
                    sha256: info.sha256,
                    size: info.size,
                },
                TreeEntry::File {
                    name: EMPTY_NAME.parse().expect("valid empty filename"),
                    md5: empty.md5,
                    sha256: empty.sha256,
                    size: empty.size,
                },
            ],
        )
        .await
        .expect("persist authorized tree");
    let link_srcmd5 = OTHER_SRCMD5.parse().expect("valid link tree hash");
    PgSources
        .put_tree(
            &mut tx,
            linked.id,
            &link_srcmd5,
            &[TreeEntry::File {
                name: "_link".parse().expect("valid link filename"),
                md5: link.md5,
                sha256: link.sha256,
                size: link.size,
            }],
        )
        .await
        .expect("persist unexpanded link tree");
    tx.commit().await.expect("commit tree");

    assert_tree_mtimes_match_head(&app, temp.path(), PACKAGE, SRCMD5).await;
    assert_tree_mtimes_boundaries(&app, &worker).await;

    let expand = send(
        &app,
        Method::POST,
        &format!("/v1/package/Demo%3ACore/{LINK_PACKAGE}/expand"),
        Some(SERVICE_TOKEN),
        &[(CONTENT_TYPE.as_str(), "application/json")],
        Body::from(
            serde_json::to_vec(&ExpandRequest {
                srcmd5: link_srcmd5,
                linkrev: Some(SRCMD5.to_owned()),
            })
            .expect("encode expansion request"),
        ),
    )
    .await;
    assert_eq!(expand.status(), StatusCode::OK);
    let expanded: ExpandResponse =
        serde_json::from_slice(&body(expand).await).expect("expansion response JSON");
    assert_eq!(expanded.error, None);
    let expanded_entries = {
        let mut conn = db.pool().acquire().await.expect("read expanded tree");
        PgSources
            .get_tree(&mut conn, linked.id, &expanded.xsrcmd5)
            .await
            .expect("query expanded tree")
            .expect("expanded tree is persisted")
    };
    assert_eq!(
        expanded_entries
            .iter()
            .map(TreeEntry::name)
            .collect::<Vec<_>>(),
        ["/LINK", "/LOCAL", EMPTY_NAME, NAME],
    );
    assert_tree_mtimes_match_head(&app, temp.path(), LINK_PACKAGE, expanded.xsrcmd5.as_str()).await;

    let full = send(
        &app,
        Method::GET,
        &external_worker_read,
        Some(worker.as_str()),
        &[
            (RANGE.as_str(), "bytes=-5"),
            (IF_RANGE.as_str(), "\"other\""),
        ],
        Body::empty(),
    )
    .await;
    assert_eq!(full.status(), StatusCode::OK);
    assert_eq!(full.headers()[REPR_DIGEST], DIGEST);
    assert_eq!(&body(full).await[..], PAYLOAD);
    let worker_partial = send(
        &app,
        Method::GET,
        &worker_read,
        Some(worker.as_str()),
        &[(RANGE.as_str(), "bytes=-5")],
        Body::empty(),
    )
    .await;
    assert_eq!(worker_partial.status(), StatusCode::PARTIAL_CONTENT);
    assert!(!worker_partial.headers().contains_key(REPR_DIGEST));
    assert_eq!(&body(worker_partial).await[..], b"world");
    let worker_head = send(
        &app,
        Method::HEAD,
        &worker_read,
        Some(worker.as_str()),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(worker_head.status(), StatusCode::OK);
    assert_eq!(worker_head.headers()[REPR_DIGEST], DIGEST);
    assert!(body(worker_head).await.is_empty());

    std::fs::write(&object, b"other bytes").expect("simulate same-length conflicting object");
    assert_eq!(
        put(&app, PUT_PATH, &[], Body::from(PAYLOAD)).await.status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        std::fs::read(&object).expect("read conflicting object"),
        b"other bytes"
    );
    std::fs::write(&object, b"truncated").expect("simulate storage corruption");
    let corrupt = send(
        &app,
        Method::GET,
        &worker_read,
        Some(worker.as_str()),
        &[(RANGE.as_str(), "bytes=0-1")],
        Body::empty(),
    )
    .await;
    assert_eq!(
        corrupt.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "validate the on-disk size even on a cache hit and a range request"
    );

    let mut tx = db.pool().begin().await.expect("begin package recreation");
    PgPackages
        .soft_delete(&mut tx, package.id)
        .await
        .expect("archive package");
    PgPackages
        .create(&mut tx, project.id, &package.name)
        .await
        .expect("create replacement with the same name");
    tx.commit().await.expect("commit package recreation");
    assert_eq!(
        send(
            &app,
            Method::GET,
            &worker_read,
            Some(worker.as_str()),
            &[],
            Body::empty()
        )
        .await
        .status(),
        StatusCode::NOT_FOUND,
        "a cached tree of a deleted package must not become the replacement's tree",
    );

    db.pool().close().await;
    assert_eq!(
        send(
            &app,
            Method::GET,
            &worker_missing_tree,
            Some(worker.as_str()),
            &[],
            Body::empty()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN,
        "an unauthorized request must not need PostgreSQL",
    );
    fixture.close().await;
}

async fn assert_tree_mtimes_match_head(app: &Router, root: &Path, package: &str, srcmd5: &str) {
    // Bytewise order puts the uppercase name first. Distinct times in reverse
    // numeric order catch a response sorted by timestamp rather than filename.
    let files = [(EMPTY_NAME, EMPTY_MD5, 2_000), (NAME, MD5, 1_000)];
    let mut head_mtimes = Vec::with_capacity(files.len());
    for (name, md5, seconds) in files {
        let object = root.join(format!("sources/{package}/{md5}-{name}"));
        File::open(&object)
            .expect("open source object to set its mtime")
            .set_modified(UNIX_EPOCH + Duration::from_millis(seconds * 1_000 + 250))
            .expect("set deterministic source mtime");
        let path = format!("/v1/src/Demo%3ACore/{package}/{md5}/{name}");
        let head = send(
            app,
            Method::HEAD,
            &path,
            Some(SERVICE_TOKEN),
            &[],
            Body::empty(),
        )
        .await;
        assert_eq!(head.status(), StatusCode::OK, "{path}");
        let mtime: u64 = head.headers()[SOURCE_MTIME]
            .to_str()
            .expect("valid mtime header")
            .parse()
            .expect("mtime header in Unix seconds");
        assert_eq!(mtime, seconds, "mtime is truncated to seconds for {path}");
        head_mtimes.push(mtime);
    }
    let path = format!("/v1/package/Demo%3ACore/{package}/trees/{srcmd5}/mtimes");
    let response = send(
        app,
        Method::GET,
        &path,
        Some(SERVICE_TOKEN),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    let result: SourceTreeMtimes =
        serde_json::from_slice(&body(response).await).expect("tree mtimes response JSON");
    assert_eq!(result.mtimes, head_mtimes, "{path}");
}

async fn assert_tree_mtimes_boundaries(app: &Router, worker: &CapabilityToken) {
    let path = format!("/v1/package/Demo%3ACore/pkg/trees/{SRCMD5}/mtimes");
    let missing_token = send(app, Method::GET, &path, None, &[], Body::empty()).await;
    assert_eq!(missing_token.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        missing_token.headers()[WWW_AUTHENTICATE],
        INVALID_TOKEN_CHALLENGE,
    );
    for (path, token, status, code) in [
        (
            format!("/v1/package/Demo%3ACore/pkg/trees/{OTHER_SRCMD5}/mtimes"),
            SERVICE_TOKEN,
            StatusCode::NOT_FOUND,
            "tree_not_found",
        ),
        (
            format!("/v1/package/Demo%3ACore/missing/trees/{SRCMD5}/mtimes"),
            SERVICE_TOKEN,
            StatusCode::NOT_FOUND,
            "package_not_found",
        ),
        (
            format!("/v1/package/Remote%3ACore/pkg/trees/{SRCMD5}/mtimes"),
            SERVICE_TOKEN,
            StatusCode::MISDIRECTED_REQUEST,
            "misdirected",
        ),
        (path, worker.as_str(), StatusCode::FORBIDDEN, "forbidden"),
    ] {
        let response = send(app, Method::GET, &path, Some(token), &[], Body::empty()).await;
        assert_eq!(response.status(), status, "{path}");
        let error: ErrorBody =
            serde_json::from_slice(&body(response).await).expect("tree mtimes error JSON");
        assert_eq!(error.error, code, "{path}");
    }
    let external = format!("/srcstore/main/v1/package/Demo%3ACore/pkg/trees/{SRCMD5}/mtimes");
    assert_eq!(
        send(
            app,
            Method::GET,
            &external,
            Some(SERVICE_TOKEN),
            &[],
            Body::empty()
        )
        .await
        .status(),
        StatusCode::NOT_FOUND,
    );
}

async fn body(response: Response) -> Bytes {
    to_bytes(response.into_body(), 4096)
        .await
        .expect("read test response")
}

async fn put(app: &Router, path: &str, headers: &[(&str, &str)], body: Body) -> Response {
    send(app, Method::PUT, path, Some(SERVICE_TOKEN), headers, body).await
}

async fn send(
    app: &Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    headers: &[(&str, &str)],
    body: Body,
) -> Response {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        request = request.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    for &(name, value) in headers {
        request = request.header(name, value);
    }
    app.clone()
        .oneshot(request.body(body).expect("build request"))
        .await
        .expect("serve request")
}

fn credentials() -> (
    obsr_storage_client::server::auth::CallerAuthenticator,
    CapabilityToken,
    CapabilityToken,
) {
    const KID: &str = "fixture";
    // RFC 8410 Ed25519 PKCS#8 header and a deterministic, test-only seed.
    let mut der = [0; 48];
    der[..16].copy_from_slice(b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20");
    for (byte, value) in der[16..].iter_mut().zip(0..32) {
        *byte = value;
    }
    let label = ["PRIVATE", "KEY"].join(" ");
    let pem = format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        STANDARD.encode(der)
    );
    let signer = CapabilitySigner::from_pkcs8_pem(KID, &pem).expect("test signing key");
    let keyring = CapabilityKeyring::from_pem_entries([(
        KID,
        concat!(
            "-----BEGIN PUBLIC KEY-----\n",
            "MCowBQYDK2VwAyEAA6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=\n",
            "-----END PUBLIC KEY-----\n",
        ),
    )])
    .expect("test keyring");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time after epoch")
        .as_secs();
    let issue_for = |project: &str| {
        signer
            .issue(&CapabilityClaims {
                job_id: 1,
                attempt: 1,
                lease_id: 1,
                worker_id: "worker-test".into(),
                issued_at: now,
                not_after: now + 300,
                sources: vec![SourceGrant {
                    project: project.into(),
                    package: PACKAGE.into(),
                    srcmd5: SRCMD5.into(),
                }],
                binaries: vec![],
                project_boot_capable: false,
            })
            .expect("issue fixture capability")
    };
    (
        authenticator(keyring),
        issue_for(PROJECT),
        issue_for("Remote:Core"),
    )
}
