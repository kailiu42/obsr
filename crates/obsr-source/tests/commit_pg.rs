mod support;

use std::io;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use bytes::Bytes;
use futures_util::{future, stream};
use obsr_db::pool::Db;
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::source::revisions::{PgSources, SourceRepository, TreeEntry};
use obsr_db::storage::{NewStorageShard, ShardDefault, ShardKind};
use obsr_db::testing::TestDb;
use obsr_filestore::{Volume, VolumeIdentity, VolumeOptions};
use obsr_model::types::Rev;
use obsr_proto::capability::CapabilityKeyring;
use obsr_source::placement::PgShardCatalog;
use obsr_source::srcstore::{SrcstoreState, router};
use obsr_storage_client::v1::{
    CommitEntry, CommitFiles, CommitTarget, ErrorBody, PackageCommitRequest as CommitRequest,
    PackageCommitResponse as CommitResponse,
};
use obsr_storage_client::{BlobInfo, ShardCatalog, ShardId};
use tower::ServiceExt as _;

const COMMIT: &str = "/v1/package/Demo/pkg/commit";
const BLOB: &str = "/v1/src/Demo/pkg/hello.txt";
const HELLO: &[u8] = b"hello world";

#[tokio::test]
async fn validation_does_not_trust_files_present_only_in_the_upload_tree() {
    let fixture = TestDb::start().await;
    let directory = tempfile::tempdir().expect("source volume root");
    let db = fixture.db();
    let (app, package) = app(db, directory.path()).await;
    let (status, body) = send(&app, "PUT", BLOB, Body::from(HELLO)).await;
    assert_eq!(status, StatusCode::CREATED);
    let blob: BlobInfo = serde_json::from_slice(&body).expect("uploaded blob");
    let mut request = CommitRequest {
        files: CommitFiles::Full(Vec::new()),
        target: CommitTarget::Revision,
        validate: false,
        user: "test".parse().expect("valid login"),
        comment: None,
        request_id: None,
        expected_rev: None,
    };
    assert!(matches!(
        commit(&app, &request).await,
        CommitResponse::Committed { revision: Some(rev), .. } if rev == Rev::new(1)
    ));
    let entry = CommitEntry {
        name: "hello.txt".parse().expect("valid filename"),
        md5: blob.md5,
        hash: None,
    };
    request.files = CommitFiles::Full(vec![entry.clone()]);
    request.target = CommitTarget::Upload;
    let CommitResponse::Committed {
        revision: None,
        srcmd5,
    } = commit(&app, &request).await
    else {
        panic!("stage the file without changing the committed head");
    };

    request.target = CommitTarget::Revision;
    request.validate = true;
    let CommitResponse::Missing { entries } = commit(&app, &request).await else {
        panic!("the staged-only file still needs a SHA");
    };
    assert_eq!(
        entries,
        [CommitEntry {
            hash: Some("missing".to_owned()),
            ..entry
        }]
    );
    {
        let mut conn = db
            .pool()
            .acquire()
            .await
            .expect("checkout PostgreSQL connection");
        let history = PgSources
            .history(&mut conn, package)
            .await
            .expect("read revision history");
        assert_eq!(
            history.len(),
            1,
            "negotiation must not auto-commit the upload"
        );
        assert_eq!(
            PgSources
                .get_upload(&mut conn, package)
                .await
                .expect("read upload pointer"),
            Some(srcmd5)
        );
        let events: i64 =
            sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = 'source.changed'")
                .fetch_one(&mut *conn)
                .await
                .expect("count commit events");
        assert_eq!(events, 1, "negotiation must not emit an event");
    }
    fixture.close().await;
}

#[tokio::test]
async fn commitfilelist_negotiates_and_serializes_revisions_and_outbox() {
    const DELTA_NAMES: [&str; 8] = [
        "delta-0.txt",
        "delta-1.txt",
        "delta-2.txt",
        "delta-3.txt",
        "delta-4.txt",
        "delta-5.txt",
        "delta-6.txt",
        "delta-7.txt",
    ];

    let fixture = TestDb::start().await;
    let directory = tempfile::tempdir().expect("source volume root");
    let (app, package) = app(fixture.db(), directory.path()).await;
    let mut entry = CommitEntry {
        name: "hello.txt".parse().expect("valid filename"),
        md5: "5eb63bbbe01eeed093cb22bb8f5acdc3"
            .parse()
            .expect("sample MD5"),
        hash: None,
    };
    let request = |entry, validate, expected_rev| CommitRequest {
        files: CommitFiles::Full(vec![entry]),
        target: CommitTarget::Revision,
        validate,
        user: "test".parse().expect("valid login"),
        comment: None,
        request_id: None,
        expected_rev,
    };

    let interrupted = Body::from_stream(stream::iter([
        Ok(Bytes::from_static(b"hello")),
        Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "interrupted",
        )),
    ]));
    assert_eq!(
        send(&app, "PUT", BLOB, interrupted).await.0,
        StatusCode::BAD_REQUEST
    );
    let response = commit(&app, &request(entry.clone(), true, None)).await;
    let CommitResponse::Missing { entries } = response else {
        panic!("interrupted bytes must not publish")
    };
    assert_eq!(entries[0].hash.as_deref(), Some("new"));
    assert_eq!(entries[0].md5, entry.md5);

    let (status, body) = send(&app, "PUT", BLOB, Body::from(HELLO)).await;
    assert_eq!(status, StatusCode::CREATED);
    let blob: BlobInfo = serde_json::from_slice(&body).expect("uploaded blob");
    let response = commit(&app, &request(entry.clone(), true, None)).await;
    let CommitResponse::Missing { entries } = response else {
        panic!("newly staged file still needs a SHA")
    };
    assert_eq!(entries[0].hash.as_deref(), Some("missing"));

    entry.hash = Some(format!("sha256:{}", "0".repeat(64)));
    let (status, body) = post(&app, &request(entry.clone(), true, None)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let error: ErrorBody = serde_json::from_slice(&body).expect("digest error response");
    assert_eq!(error.error, "digest_mismatch");
    entry.hash = Some(format!("sha256:{}", blob.sha256));

    let expected = request(entry.clone(), true, Some(Rev::new(0)));
    let (first, second) = tokio::join!(post(&app, &expected), post(&app, &expected));
    let mut statuses = [first.0, second.0];
    statuses.sort_unstable();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);
    let conflict = if first.0 == StatusCode::CONFLICT {
        first.1
    } else {
        second.1
    };
    let error: ErrorBody = serde_json::from_slice(&conflict).expect("stale revision error");
    assert_eq!(error.error, "stale_revision");

    let concurrent = request(entry.clone(), false, None);
    future::join_all((0..4).map(|_| async {
        assert!(matches!(
            commit(&app, &concurrent).await,
            CommitResponse::Committed {
                revision: Some(_),
                ..
            }
        ));
    }))
    .await;

    let mut staging = request(entry, false, None);
    staging.target = CommitTarget::Upload;
    assert!(matches!(
        commit(&app, &staging).await,
        CommitResponse::Committed { revision: None, .. }
    ));
    assert!(
        matches!(commit(&app, &concurrent).await, CommitResponse::Committed { revision: Some(rev), .. } if rev == Rev::new(7))
    );
    staging.files = CommitFiles::Delta {
        put: Vec::new(),
        delete: vec!["hello.txt".parse().expect("valid filename")],
    };
    let staged = commit(&app, &staging).await;
    let CommitResponse::Committed { srcmd5, .. } = staged else {
        panic!("staged delete must produce a tree")
    };
    staging.target = CommitTarget::Revision;
    staging.files = CommitFiles::Upload;
    assert_eq!(
        commit(&app, &staging).await,
        CommitResponse::Committed {
            revision: Some(Rev::new(8)),
            srcmd5
        },
    );
    staging.files = CommitFiles::DeleteUpload;
    assert_eq!(commit(&app, &staging).await, CommitResponse::UploadDeleted);

    let db = fixture.db();
    let (status, body) = send(&app, "PUT", "/v1/src/Demo/pkg/empty.txt", Body::empty()).await;
    assert_eq!(status, StatusCode::CREATED);
    let empty: BlobInfo = serde_json::from_slice(&body).expect("empty blob metadata");
    let mut legacy = db
        .pool()
        .begin()
        .await
        .expect("begin import of conflicting source metadata");
    let entries = [TreeEntry::File {
        name: "legacy.txt".parse().expect("valid alternate filename"),
        md5: empty.md5.clone(),
        sha256: "0"
            .repeat(64)
            .try_into()
            .expect("synthetic existing SHA-256"),
        size: 0,
    }];
    PgSources
        .put_tree(
            &mut legacy,
            package,
            &obsr_source::manifest::tree_digest(&entries),
            &entries,
        )
        .await
        .expect("register conflicting digest for another filename");
    legacy
        .commit()
        .await
        .expect("commit conflicting source metadata");
    let (status, body) = post(
        &app,
        &request(
            CommitEntry {
                name: "empty.txt".parse().expect("valid filename"),
                md5: empty.md5,
                hash: None,
            },
            false,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let error: ErrorBody = serde_json::from_slice(&body).expect("MD5 collision error");
    assert_eq!(error.error, "md5_collision");

    let mut deltas = Vec::with_capacity(DELTA_NAMES.len());
    for name in DELTA_NAMES {
        let path = format!("/v1/src/Demo/pkg/{name}");
        let (status, body) = send(&app, "PUT", &path, Body::from(HELLO)).await;
        assert_eq!(status, StatusCode::CREATED, "upload {name}");
        let blob: BlobInfo = serde_json::from_slice(&body).expect("uploaded delta blob");
        deltas.push(CommitRequest {
            files: CommitFiles::Delta {
                put: vec![CommitEntry {
                    name: name.parse().expect("valid filename"),
                    md5: blob.md5,
                    hash: None,
                }],
                delete: Vec::new(),
            },
            target: CommitTarget::Revision,
            validate: false,
            user: "test".parse().expect("valid login"),
            comment: None,
            request_id: None,
            expected_rev: None,
        });
    }
    future::join_all(deltas.iter().map(|delta| async {
        assert!(matches!(
            commit(&app, delta).await,
            CommitResponse::Committed {
                revision: Some(_),
                ..
            }
        ));
    }))
    .await;

    sqlx::raw_sql(
        "CREATE FUNCTION block_source_event() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'injected outbox failure'; END $$;
         CREATE TRIGGER block_source_event BEFORE INSERT ON events
         FOR EACH ROW WHEN (NEW.kind = 'source.changed') EXECUTE FUNCTION block_source_event();",
    )
    .execute(db.pool())
    .await
    .expect("inject outbox failure");
    assert_eq!(
        post(&app, &concurrent).await.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );

    {
        let mut conn = db
            .pool()
            .acquire()
            .await
            .expect("checkout PostgreSQL connection");
        let history = PgSources
            .history(&mut conn, package)
            .await
            .expect("read revision history");
        let revisions: Vec<_> = history.iter().map(|revision| revision.rev.get()).collect();
        assert_eq!(revisions, (1..=16).collect::<Vec<_>>());
        assert_eq!(
            history[5].comment.as_deref(),
            Some("autocommit update revision")
        );
        let head = history.last().expect("latest source revision");
        let tree = PgSources
            .get_tree(&mut conn, package, &head.srcmd5)
            .await
            .expect("read head source tree")
            .expect("head source tree exists");
        let names: Vec<_> = tree.iter().map(TreeEntry::name).collect();
        assert_eq!(
            names, DELTA_NAMES,
            "all concurrent deltas survive in the head"
        );
        let events: Vec<(i64, String)> = sqlx::query_as(
            "SELECT (payload->>'rev')::bigint, payload->>'srcmd5'
             FROM events WHERE kind = 'source.changed' ORDER BY 1",
        )
        .fetch_all(&mut *conn)
        .await
        .expect("read committed events");
        let expected: Vec<_> = history
            .iter()
            .map(|revision| {
                (
                    i64::try_from(revision.rev.get()).expect("small test revision"),
                    revision.srcmd5.to_string(),
                )
            })
            .collect();
        assert_eq!(
            events, expected,
            "only committed revisions have outbox events"
        );
    }
    fixture.close().await;
}

async fn app(db: &Db, root: &std::path::Path) -> (Router, i64) {
    let shard = |kind| NewStorageShard {
        kind,
        name: "main",
        internal_url: "http://localhost",
        external_url: "http://localhost/worker",
        default: ShardDefault::Promote,
    };
    let src = support::register(db, shard(ShardKind::Src)).await;
    support::register(db, shard(ShardKind::Repo)).await;
    let mut tx = db.pool().begin().await.expect("begin fixture metadata");
    let project = PgProjects
        .create(&mut tx, &"Demo".parse().expect("project name"))
        .await
        .expect("create project");
    let package = PgPackages
        .create(&mut tx, project.id, &"pkg".parse().expect("package name"))
        .await
        .expect("create package");
    tx.commit().await.expect("commit fixture metadata");
    let endpoint = PgShardCatalog::new(db.clone())
        .endpoints()
        .await
        .expect("read registered shards")
        .into_iter()
        .find(|endpoint| endpoint.id == ShardId(src.id))
        .expect("source endpoint");
    let volume = Volume::open(
        root,
        VolumeIdentity::new("src", src.id),
        VolumeOptions::default(),
    )
    .await
    .expect("open test volume");
    let keyring = CapabilityKeyring::from_pem_entries([(
        "fixture",
        concat!(
            "-----BEGIN PUBLIC KEY-----\n",
            "MCowBQYDK2VwAyEAA6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=\n",
            "-----END PUBLIC KEY-----\n",
        ),
    )])
    .expect("fixture public key");
    let state = SrcstoreState::new(
        volume,
        &endpoint,
        db.clone(),
        support::authenticator(keyring),
    )
    .expect("test shard state");
    (router(state), package.id)
}

async fn commit(app: &Router, request: &CommitRequest) -> CommitResponse {
    let (status, body) = post(app, request).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    serde_json::from_slice(&body).expect("commit response")
}

async fn post(app: &Router, request: &CommitRequest) -> (StatusCode, Bytes) {
    send(
        app,
        "POST",
        COMMIT,
        Body::from(serde_json::to_vec(request).expect("commit JSON")),
    )
    .await
}

async fn send(app: &Router, method: &str, path: &str, body: Body) -> (StatusCode, Bytes) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(
                    "authorization",
                    format!("Bearer {}", support::SERVICE_TOKEN),
                )
                .header(
                    "content-type",
                    if method == "POST" {
                        "application/json"
                    } else {
                        "application/octet-stream"
                    },
                )
                .body(body)
                .expect("test request"),
        )
        .await
        .expect("serve test request");
    let status = response.status();
    (
        status,
        to_bytes(response.into_body(), 16 * 1024)
            .await
            .expect("test response"),
    )
}
