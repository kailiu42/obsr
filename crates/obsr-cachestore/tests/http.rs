use std::{
    io,
    net::SocketAddr,
    path::Path,
    pin::pin,
    sync::Arc,
    task::{Context, Waker},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
    response::Response,
    serve::Listener,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use obsr_cachestore::{BbservSessions, CacheStore, router};
use obsr_db::{
    testing::TestDb,
    yocto::{domains, hashequiv},
};
use obsr_filestore::{Volume, VolumeIdentity, VolumeOptions};
use obsr_model::yocto::YoctoPlanOutput;
use obsr_proto::{
    capability::{CapabilityKeyring, CapabilitySigner, CapabilityToken},
    dataplane::REPR_DIGEST,
    worker::v1::{CacheGrant, CapabilityClaims},
};
use obsr_storage_client::{
    ServiceToken,
    cache::{CacheClass, CacheCreation, CacheKey, CacheMetadata},
    routes::{BBSERV_DEADLINE, BBSERV_UPGRADE},
    server::auth::{AuthError, CallerAuthenticator, ServiceTokenVerifier, Verification},
    v1::ErrorBody,
    worker::{BbservService, CacheClient, CacheError, DataPlaneError, PlannerCacheClient},
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncRead, AsyncWrite, AsyncWriteExt as _, BufReader},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;

const PUBLIC_PEM: &str = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAA6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=
-----END PUBLIC KEY-----
";
const KEY: &str = "cache-fixture";
const FETCH: &str = "fetch-supervisor";
const SERVICE: &str = "trusted-control-plane";
const PLANNER: &str = "trusted-planner";
const ARTIFACT_READER: &str = "artifact-reader";
const LIMIT: Duration = Duration::from_secs(5);

struct Service(&'static str, AuthError);

impl ServiceTokenVerifier for Service {
    fn verify<'a>(&'a self, bearer: &'a str) -> Verification<'a> {
        Box::pin(async move {
            if bearer == self.0 {
                Ok(())
            } else {
                Err(self.1)
            }
        })
    }
}

fn token(grants: &[(i64, bool, bool)]) -> CapabilityToken {
    let mut der = [0; 48];
    der[..16].copy_from_slice(b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20");
    der[16..]
        .iter_mut()
        .zip(0..32)
        .for_each(|(dst, src)| *dst = src);
    let label = ["PRIVATE", "KEY"].join(" ");
    let pem = format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        STANDARD.encode(der)
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("wall time")
        .as_secs();
    CapabilitySigner::from_pkcs8_pem(KEY, &pem)
        .expect("test signer")
        .issue(&CapabilityClaims {
            job_id: 1,
            attempt: 1,
            lease_id: 1,
            worker_id: "build-worker".into(),
            issued_at: now - 1,
            not_after: now + 60,
            caches: grants
                .iter()
                .map(|&(domain, read, write)| CacheGrant {
                    domain,
                    read,
                    write,
                })
                .collect(),
            ..Default::default()
        })
        .expect("test capability")
}

async fn store(path: &Path, reserve_free_bytes: u64) -> CacheStore {
    CacheStore::new(
        Volume::open(
            path,
            VolumeIdentity::new("cache", "test"),
            VolumeOptions {
                reserve_free_bytes,
                ..VolumeOptions::default()
            },
        )
        .await
        .expect("open test volume"),
    )
}

fn app(store: CacheStore, pool: PgPool) -> Router {
    app_with_sessions(store, pool, BbservSessions::new(4))
}

fn app_with_sessions(store: CacheStore, pool: PgPool, sessions: BbservSessions) -> Router {
    let keys = CapabilityKeyring::from_pem_entries([(KEY, PUBLIC_PEM)]).expect("test keys");
    router(
        store,
        pool,
        CallerAuthenticator::new(keys, Service(SERVICE, AuthError::Forbidden))
            .with_fetch_service(Service(FETCH, AuthError::Forbidden))
            .with_planner_service(Service(PLANNER, AuthError::InvalidToken)),
        1024 * 1024,
        sessions,
    )
}

fn lazy_pool() -> PgPool {
    PgPoolOptions::new()
        .connect_lazy("postgres://127.0.0.1/cachestore_routes_do_not_access_db")
        .expect("unused cache route pool")
}

#[tokio::test]
async fn artifact_reader_is_limited_to_internal_plan_and_attribution_reads() {
    let temp = tempfile::tempdir().expect("volume");
    let keys = CapabilityKeyring::from_pem_entries([(KEY, PUBLIC_PEM)]).expect("test keys");
    let app = router(
        store(temp.path(), 0).await,
        lazy_pool(),
        CallerAuthenticator::new(keys, Service(SERVICE, AuthError::Forbidden))
            // A Kubernetes TokenReview audience mismatch can be returned as status.error.
            .with_fetch_service(Service(FETCH, AuthError::Unavailable))
            .with_planner_service(Service(PLANNER, AuthError::Unavailable))
            .with_artifact_reader(Service(ARTIFACT_READER, AuthError::InvalidToken)),
        1024 * 1024,
        BbservSessions::new(4),
    );
    let worker = token(&[(2, true, true)]);
    let plan = b"plan body";
    let diff = b"diff archive";
    let plan_sha = hex::encode(Sha256::digest(plan));
    let diff_sha = hex::encode(Sha256::digest(diff));
    let plan_path = format!("/v1/cache-plan/2/plan/{plan_sha}.json.zst");
    let diff_path = format!("/v1/cache-plan/2/attribution/{plan_sha}/diff-{diff_sha}.tar.zst");
    let sstate_path = "/v1/cache/2/sstate/item";
    let fetch_path = "/v1/cache-fetch/2/download/item";
    for (path, credential, body) in [
        (plan_path.as_str(), PLANNER, &plan[..]),
        (diff_path.as_str(), PLANNER, &diff[..]),
        (sstate_path, worker.as_str(), &b"sstate"[..]),
        (fetch_path, FETCH, &b"tar"[..]),
    ] {
        assert_eq!(
            request(&app, Method::PUT, path, credential, body, body)
                .await
                .status(),
            StatusCode::CREATED,
            "{path}"
        );
    }

    for (path, body) in [(&plan_path, &plan[..]), (&diff_path, &diff[..])] {
        let path = path.replacen("/cache-plan/", "/cache-internal/", 1);
        for credential in [ARTIFACT_READER, SERVICE] {
            let response = request(&app, Method::GET, &path, credential, b"", b"").await;
            assert_eq!(response.status(), StatusCode::OK, "{credential} GET {path}");
            assert_eq!(
                to_bytes(response.into_body(), 1024)
                    .await
                    .expect("artifact body"),
                body
            );
            let response = request(&app, Method::HEAD, &path, credential, b"", b"").await;
            assert_eq!(
                response.status(),
                StatusCode::OK,
                "{credential} HEAD {path}"
            );
            assert_eq!(response.headers()[REPR_DIGEST], digest(body));
            assert_eq!(
                response.headers()[header::CONTENT_LENGTH],
                body.len().to_string()
            );
            assert!(
                to_bytes(response.into_body(), 0)
                    .await
                    .expect("HEAD body")
                    .is_empty()
            );
        }
    }

    let download_path = "/v1/cache-internal/2/download/item";
    assert_eq!(
        request(&app, Method::HEAD, download_path, SERVICE, b"", b"")
            .await
            .status(),
        StatusCode::OK
    );
    for (method, path) in [
        (Method::HEAD, download_path),
        (Method::GET, download_path),
        (Method::HEAD, "/v1/cache-internal/2/sstate/item"),
        (Method::GET, "/v1/cache-internal/2/sstate/item"),
        (Method::GET, "/v1/cache-plan/2/sstate/item"),
        (Method::GET, sstate_path),
        (Method::PUT, sstate_path),
        (Method::PUT, plan_path.as_str()),
        (Method::PUT, fetch_path),
    ] {
        assert_eq!(
            request(&app, method.clone(), path, ARTIFACT_READER, b"", b"")
                .await
                .status(),
            StatusCode::FORBIDDEN,
            "{method} {path}"
        );
    }
    for path in ["/v1/bbserv/2/hashequiv", "/v1/planner-bbserv/2/hashequiv"] {
        let upgrade = Request::get(path)
            .header(header::AUTHORIZATION, format!("Bearer {ARTIFACT_READER}"))
            .header(header::CONNECTION, "upgrade")
            .header(header::UPGRADE, BBSERV_UPGRADE)
            .header(BBSERV_DEADLINE, "0")
            .body(Body::empty())
            .expect("hashserv upgrade request");
        assert_eq!(
            app.clone()
                .oneshot(upgrade)
                .await
                .expect("response")
                .status(),
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
}

#[tokio::test]
async fn planner_writes_only_immutable_plan_artifacts() {
    let temp = tempfile::tempdir().expect("volume");
    let app = app(store(temp.path(), 0).await, lazy_pool());
    let acl = token(&[(2, true, true)]);
    let bytes = b"plan body";
    let sha = hex::encode(Sha256::digest(bytes));
    let path = format!("/v1/cache-plan/2/plan/{sha}.json.zst");
    for credential in [SERVICE, acl.as_str()] {
        assert_eq!(
            request(&app, Method::PUT, &path, credential, bytes, bytes)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        request(&app, Method::PUT, &path, PLANNER, b"other", b"other")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(&app, Method::PUT, &path, PLANNER, b"other", bytes)
            .await
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    for (path, body) in [
        (path, &bytes[..]),
        (
            format!("/v1/cache-plan/2/attribution/{sha}/sigdata.tar.zst"),
            &b"archive"[..],
        ),
    ] {
        for expected in [StatusCode::CREATED, StatusCode::NO_CONTENT] {
            assert_eq!(
                request(&app, Method::PUT, &path, PLANNER, body, body)
                    .await
                    .status(),
                expected
            );
        }
        let read_path = path.replacen("/cache-plan/", "/cache-internal/", 1);
        let response = request(&app, Method::GET, &read_path, SERVICE, b"", b"").await;
        assert_eq!(response.status(), StatusCode::OK);
        let response_body = to_bytes(response.into_body(), 1024).await.expect("object");
        assert_eq!(response_body.as_ref(), body);
        assert_eq!(
            request(&app, Method::GET, &path, PLANNER, b"", b"")
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    for class in ["sstate", "download"] {
        let path = format!("/v1/cache-plan/2/{class}/item");
        assert_eq!(
            request(&app, Method::PUT, &path, PLANNER, bytes, bytes)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        request(
            &app,
            Method::GET,
            "/v1/cache-plan/2/download/item",
            PLANNER,
            b"",
            b"",
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    let upgrade = |deadline| {
        Request::get("/v1/planner-bbserv/2/hashequiv")
            .header(header::AUTHORIZATION, format!("Bearer {PLANNER}"))
            .header(header::CONNECTION, "upgrade")
            .header(header::UPGRADE, BBSERV_UPGRADE)
            .header(BBSERV_DEADLINE, deadline)
            .body(Body::empty())
            .expect("hashserv upgrade request")
    };
    assert_eq!(
        app.oneshot(upgrade("0"))
            .await
            .expect("upgrade rejection")
            .status(),
        StatusCode::REQUEST_TIMEOUT
    );
}

#[tokio::test]
async fn planner_inherits_sstate_and_read_only_hash_equivalence() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let mut tx = pool.begin().await.expect("setup transaction");
    let parent = domains::create_domain(&mut tx, "planner-parent", None)
        .await
        .expect("parent")
        .id;
    let child = domains::create_domain(&mut tx, "planner-child", None)
        .await
        .expect("child")
        .id;
    let unrelated = domains::create_domain(&mut tx, "planner-unrelated", None)
        .await
        .expect("unrelated")
        .id;
    let sibling = domains::create_domain(&mut tx, "planner-sibling", None)
        .await
        .expect("sibling")
        .id;
    domains::set_parent(&mut tx, child, Some(parent))
        .await
        .expect("lineage");
    domains::set_parent(&mut tx, sibling, Some(parent))
        .await
        .expect("sibling lineage");
    hashequiv::report_equiv(&mut tx, parent, "oe.hash", "task", "inherited")
        .await
        .expect("seed parent equivalence");
    tx.commit().await.expect("commit setup");

    let temp = tempfile::tempdir().expect("volume");
    let app = app(store(temp.path(), 0).await, pool.clone());
    let cap = token(&[
        (parent, true, true),
        (child, true, true),
        (unrelated, true, true),
    ]);
    for (domain, name, bytes) in [
        (parent, "inherited", &b"parent archive"[..]),
        (parent, "near", &b"shadowed archive"[..]),
        (child, "near", &b"child archive"[..]),
        (unrelated, "unrelated", &b"private archive"[..]),
    ] {
        let path = format!("/v1/cache/{domain}/sstate/{name}");
        assert_eq!(
            request(&app, Method::PUT, &path, cap.as_str(), bytes, bytes)
                .await
                .status(),
            StatusCode::CREATED
        );
    }
    for (domain, name, bytes) in [
        (parent, "inherited", &b"parent download"[..]),
        (parent, "near", &b"shadowed download"[..]),
        (child, "near", &b"child download"[..]),
        (sibling, "sibling", &b"sibling download"[..]),
    ] {
        let path = format!("/v1/cache-fetch/{domain}/download/{name}");
        assert_eq!(
            request(&app, Method::PUT, &path, FETCH, bytes, bytes)
                .await
                .status(),
            StatusCode::CREATED
        );
    }

    let filename = "git2_example.invalid.demo.tar.gz";
    let versions = [
        ("a".repeat(40), &b"first SCM mirror"[..]),
        ("b".repeat(40), &b"second SCM mirror"[..]),
    ]
    .map(|(revision, bytes)| {
        let plan: YoctoPlanOutput = serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "units": [{
                "unit": "demo",
                "pn": "demo",
                "kind": "recipe",
                "layer": "DemoLayer",
                "recipe_path": "recipes/demo.bb",
                "signature": "a".repeat(64),
                "downloads": [{
                    "filename": filename,
                    "source_uri": "git://example.invalid/demo;protocol=https",
                    "revisions": [{"revision": revision, "branch": "main"}],
                }],
            }],
        }))
        .expect("SCM plan");
        let download = plan
            .download_objects()
            .expect("derive SCM objects")
            .into_values()
            .next()
            .expect("SCM object");
        (download, bytes)
    });
    for (download, bytes) in &versions {
        let key = CacheKey::planned_download(parent, download).expect("versioned cache key");
        let path = format!("/v1/cache-fetch/{parent}/download/{}", key.path());
        for (body, status) in [
            (*bytes, StatusCode::CREATED),
            (*bytes, StatusCode::NO_CONTENT),
            (&b"different mirror contents"[..], StatusCode::CONFLICT),
        ] {
            assert_eq!(
                request(&app, Method::PUT, &path, FETCH, body, body)
                    .await
                    .status(),
                status
            );
        }
    }
    for (download, bytes) in &versions {
        let path = format!("/v1/cache/{parent}/download/{}", download.object_path);
        let response = request(&app, Method::GET, &path, cap.as_str(), b"", b"").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[REPR_DIGEST], digest(bytes));
        assert_eq!(
            to_bytes(response.into_body(), bytes.len())
                .await
                .expect("SCM mirror body")
                .as_ref(),
            *bytes
        );
    }
    assert_eq!(
        request(
            &app,
            Method::PUT,
            &format!("/v1/cache-fetch/{parent}/download/{filename}"),
            FETCH,
            b"old",
            b"old",
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(
            &app,
            Method::HEAD,
            &format!("/v1/cache-plan/{child}/download/{filename}"),
            PLANNER,
            b"",
            b"",
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );

    let (listener, ca) = tls().await;
    let origin = format!("https://{}", listener.local_addr().expect("address"));
    let task = tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    let client = PlannerCacheClient::builder(&origin)
        .expect("client")
        .ca_pem(ca.as_bytes())
        .read_timeout(LIMIT)
        .build_planner()
        .expect("planner TLS client");
    let token_path = temp.path().join("planner-token");
    tokio::fs::write(&token_path, PLANNER)
        .await
        .expect("planner credential");
    let credential = ServiceToken::new(token_path);
    let reader_path = temp.path().join("reader-token");
    tokio::fs::write(&reader_path, SERVICE)
        .await
        .expect("internal reader credential");
    let reader = ServiceToken::new(reader_path);
    let scheduler = CacheClient::builder(&origin)
        .expect("client")
        .ca_pem(ca.as_bytes())
        .read_timeout(LIMIT)
        .build()
        .expect("scheduler TLS client");
    let inherited = CacheKey::new(child, CacheClass::Download, "inherited").expect("child key");
    assert_eq!(
        scheduler
            .head_internal(&inherited, &reader)
            .await
            .expect("no exact hit"),
        None,
    );
    let inherited = CacheKey::new(parent, CacheClass::Download, "inherited").expect("parent key");
    let parent_bytes = b"parent download";
    assert_eq!(
        scheduler
            .head_internal(&inherited, &reader)
            .await
            .expect("exact hit"),
        Some(CacheMetadata {
            sha256: hex::encode(Sha256::digest(parent_bytes))
                .try_into()
                .expect("digest"),
            size: parent_bytes.len() as u64,
        }),
    );
    let artifact = b"verified attribution";
    let metadata = CacheMetadata {
        sha256: hex::encode(Sha256::digest(artifact))
            .try_into()
            .expect("digest"),
        size: artifact.len() as u64,
    };
    let source = temp.path().join("sigdata.tar.zst");
    tokio::fs::write(&source, artifact)
        .await
        .expect("staged artifact");
    let attribution = CacheKey::new(
        child,
        CacheClass::Attribution,
        &format!("{}/sigdata.tar.zst", "a".repeat(64)),
    )
    .expect("attribution key");
    assert_eq!(
        client
            .create(&attribution, &metadata, &credential, &source)
            .await
            .expect("upload attribution"),
        CacheCreation::Created
    );
    let mut retrieved = Vec::new();
    assert_eq!(
        client
            .read_internal(&attribution, None, &reader, 64, &mut retrieved)
            .await
            .expect("read attribution without a pinned digest"),
        metadata
    );
    assert_eq!(retrieved, artifact);

    let key = CacheKey::new(child, CacheClass::Sstate, "inherited").expect("sstate key");
    let head = client
        .read_sstate(&key, Method::HEAD, &credential)
        .await
        .expect("inherited HEAD");
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(head.headers()[REPR_DIGEST], digest(b"parent archive"));
    assert!(head.bytes().await.expect("HEAD body").is_empty());
    for (name, bytes) in [
        ("inherited", &b"parent archive"[..]),
        ("near", &b"child archive"[..]),
    ] {
        let key = CacheKey::new(child, CacheClass::Sstate, name).expect("sstate key");
        let got = client
            .read_sstate(&key, Method::GET, &credential)
            .await
            .expect("sstate GET");
        assert_eq!(got.status(), StatusCode::OK);
        assert_eq!(got.bytes().await.expect("sstate body").as_ref(), bytes);
    }
    let key = CacheKey::new(child, CacheClass::Sstate, "unrelated").expect("sstate key");
    assert_eq!(
        client
            .read_sstate(&key, Method::GET, &credential)
            .await
            .expect("unrelated GET")
            .status(),
        StatusCode::NOT_FOUND
    );
    assert!(matches!(
        client.head_download(&key, &credential).await,
        Err(CacheError::Transfer(DataPlaneError::InvalidName))
    ));

    for (name, contents) in [
        ("near", Some(&b"child download"[..])),
        ("inherited", Some(&b"parent download"[..])),
        ("sibling", None),
        ("missing", None),
    ] {
        let key = CacheKey::new(child, CacheClass::Download, name).expect("download key");
        let expected = contents.map(|bytes| CacheMetadata {
            sha256: hex::encode(Sha256::digest(bytes))
                .try_into()
                .expect("digest"),
            size: bytes.len() as u64,
        });
        assert_eq!(
            client
                .head_download(&key, &credential)
                .await
                .expect("download HEAD"),
            expected,
            "download {name}"
        );
    }
    for (download, bytes) in &versions {
        let key = CacheKey::planned_download(child, download).expect("child download key");
        assert_eq!(
            client
                .head_download(&key, &credential)
                .await
                .expect("inherited SCM HEAD"),
            Some(CacheMetadata {
                sha256: hex::encode(Sha256::digest(bytes))
                    .try_into()
                    .expect("digest"),
                size: bytes.len() as u64,
            })
        );
    }

    let mut io = BufReader::new(
        client
            .connect_hashserv(child, SystemTime::now() + LIMIT, &credential)
            .await
            .expect("planner hashserv stream"),
    );
    io.write_all(b"OEHASHEQUIV 1.1\n\n{\"get\":{\"method\":\"oe.hash\",\"taskhash\":\"task\"}}\n")
        .await
        .expect("look up inherited hash");
    let mut reply = String::new();
    timeout(LIMIT, io.read_line(&mut reply))
        .await
        .expect("lookup deadline")
        .expect("lookup reply");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&reply).expect("lookup JSON")["unihash"],
        "inherited"
    );
    io.write_all(
        b"{\"report-equiv\":{\"method\":\"oe.hash\",\"taskhash\":\"new\",\"unihash\":\"wrong\"}}\n",
    )
    .await
    .expect("attempt to report equivalence");
    reply.clear();
    timeout(LIMIT, io.read_line(&mut reply))
        .await
        .expect("denial deadline")
        .expect("denial reply");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&reply).expect("denial JSON")["invoke-error"]["message"],
        "read-only session"
    );
    task.abort();
}

fn digest(bytes: &[u8]) -> String {
    format!("sha-256=:{}:", STANDARD.encode(Sha256::digest(bytes)))
}

async fn request(
    app: &Router,
    method: Method,
    route: &str,
    bearer: &str,
    payload: &'static [u8],
    expected: &'static [u8],
) -> Response {
    let mut request = Request::builder()
        .method(method.clone())
        .uri(route)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    if method == Method::PUT {
        request = request
            .header(header::CONTENT_LENGTH, payload.len())
            .header(header::IF_NONE_MATCH, "*")
            .header("content-digest", digest(expected));
    }
    app.clone()
        .oneshot(request.body(Body::from(payload)).expect("request"))
        .await
        .expect("test response")
}

#[tokio::test]
async fn immutable_worker_writes_and_isolated_reads() {
    let temp = tempfile::tempdir().expect("volume");
    let app = app(store(temp.path(), 0).await, lazy_pool());
    let acl = token(&[(1, true, false), (2, true, true), (3, true, false)]);
    let key = "/v1/cache/2/sstate/dir/item";
    let bytes: &[u8] = b"one immutable entry";
    for (body, expected, status) in [
        (
            &b"wrong"[..],
            &b"right"[..],
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (bytes, bytes, StatusCode::CREATED),
        (bytes, bytes, StatusCode::NO_CONTENT),
        (&b"other"[..], &b"other"[..], StatusCode::CONFLICT),
    ] {
        assert_eq!(
            request(&app, Method::PUT, key, acl.as_str(), body, expected)
                .await
                .status(),
            status
        );
    }
    for class in ["sstate", "download", "plan", "attribution"] {
        let domain = if class == "sstate" { 1 } else { 2 };
        let path = format!("/v1/cache/{domain}/{class}/dir/item");
        assert_eq!(
            request(&app, Method::PUT, &path, acl.as_str(), bytes, bytes)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    for domain in [1, 3, 4] {
        let path = format!("/v1/cache/{domain}/sstate/dir/item");
        let status = if domain == 4 {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::NOT_FOUND
        };
        assert_eq!(
            request(&app, Method::GET, &path, acl.as_str(), b"", b"")
                .await
                .status(),
            status
        );
    }
    for method in [Method::GET, Method::HEAD] {
        let response = request(&app, method.clone(), key, acl.as_str(), b"", b"").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_LENGTH],
            bytes.len().to_string()
        );
        assert_eq!(response.headers()[REPR_DIGEST], digest(bytes));
        let body = to_bytes(response.into_body(), 1024)
            .await
            .expect("read cached bytes");
        assert_eq!(
            body.as_ref(),
            if method == Method::GET { bytes } else { b"" }
        );
    }
    let ancestor = token(&[(2, true, false)]);
    assert_eq!(
        request(&app, Method::GET, key, ancestor.as_str(), b"", b"")
            .await
            .status(),
        StatusCode::OK,
    );
    let no_ancestor = token(&[(3, true, true)]);
    assert_eq!(
        request(&app, Method::GET, key, no_ancestor.as_str(), b"", b"")
            .await
            .status(),
        StatusCode::FORBIDDEN,
    );
}

#[tokio::test]
async fn fetch_and_control_plane_use_separate_credentials() {
    let temp = tempfile::tempdir().expect("volume");
    let store = store(temp.path(), 0).await;
    let plan = CacheKey::new(2, CacheClass::Plan, "plan.json.zst").expect("plan key");
    let mut writer = store.stage().await.expect("stage plan");
    writer
        .write_chunk(b"trusted plan")
        .await
        .expect("write plan");
    store
        .publish(writer, &plan, None)
        .await
        .expect("publish plan");
    let app = app(store.clone(), lazy_pool());
    let acl = token(&[(2, true, true)]);
    for (caller, path, status) in [
        (
            FETCH,
            "/v1/cache-fetch/2/download/a.tar",
            StatusCode::CREATED,
        ),
        (
            FETCH,
            "/v1/cache-fetch/2/download/a.tar.done",
            StatusCode::BAD_REQUEST,
        ),
        (FETCH, "/v1/cache-fetch/2/plan/path", StatusCode::FORBIDDEN),
        (
            SERVICE,
            "/v1/cache-fetch/2/download/b.tar",
            StatusCode::FORBIDDEN,
        ),
        (
            acl.as_str(),
            "/v1/cache-fetch/2/download/c.tar",
            StatusCode::FORBIDDEN,
        ),
    ] {
        assert_eq!(
            request(&app, Method::PUT, path, caller, b"tar", b"tar")
                .await
                .status(),
            status
        );
    }
    for (caller, path, status) in [
        (
            SERVICE,
            "/v1/cache-internal/2/plan/plan.json.zst",
            StatusCode::OK,
        ),
        (
            SERVICE,
            "/v1/cache-internal/2/download/a.tar",
            StatusCode::FORBIDDEN,
        ),
        (
            FETCH,
            "/v1/cache-internal/2/plan/plan.json.zst",
            StatusCode::FORBIDDEN,
        ),
        (acl.as_str(), "/v1/cache/2/download/a.tar", StatusCode::OK),
    ] {
        assert_eq!(
            request(&app, Method::GET, path, caller, b"", b"")
                .await
                .status(),
            status
        );
    }
    let path = "/v1/cache-internal/2/download/a.tar";
    let key = CacheKey::new(2, CacheClass::Download, "a.tar").expect("download key");
    let before = UNIX_EPOCH + Duration::from_secs(1);
    store
        .get_untouched(&key)
        .await
        .expect("download")
        .file
        .into_std()
        .await
        .set_modified(before)
        .expect("age download before probing");
    let response = request(&app, Method::HEAD, path, SERVICE, b"", b"").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_LENGTH], "3");
    assert_eq!(response.headers()[REPR_DIGEST], digest(b"tar"));
    assert!(
        to_bytes(response.into_body(), 0)
            .await
            .expect("HEAD body")
            .is_empty()
    );
    let after = store
        .get_untouched(&key)
        .await
        .expect("download")
        .file
        .metadata()
        .await
        .expect("download stat")
        .modified()
        .expect("mtime");
    assert_eq!(after, before);
    assert_eq!(
        request(&app, Method::HEAD, path, FETCH, b"", b"")
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn space_reserve_rejects_writes_but_allows_reads_after_reopen() {
    let temp = tempfile::tempdir().expect("volume");
    let acl = token(&[(2, true, true)]);
    let key = "/v1/cache/2/sstate/a";
    let first = app(store(temp.path(), 0).await, lazy_pool());
    assert_eq!(
        request(&first, Method::PUT, key, acl.as_str(), b"saved", b"saved")
            .await
            .status(),
        StatusCode::CREATED
    );
    drop(first);
    let full = app(store(temp.path(), u64::MAX).await, lazy_pool());
    assert_eq!(
        request(
            &full,
            Method::PUT,
            "/v1/cache/2/sstate/b",
            acl.as_str(),
            b"x",
            b"x"
        )
        .await
        .status(),
        StatusCode::INSUFFICIENT_STORAGE
    );
    let persisted = request(&full, Method::GET, key, acl.as_str(), b"", b"").await;
    assert_eq!(persisted.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(persisted.into_body(), 16).await.expect("body"),
        "saved"
    );
}

struct Tls {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
}

impl Listener for Tls {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (tcp, addr) = Listener::accept(&mut self.tcp).await;
            if let Ok(Ok(tls)) = timeout(LIMIT, self.acceptor.accept(tcp)).await {
                return (tls, addr);
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}

async fn tls() -> (Tls, String) {
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().expect("generate local CA");
    let ca_cert = ca.self_signed(&ca_key).expect("self-sign local CA");
    let key = KeyPair::generate().expect("generate loopback key");
    let cert = CertificateParams::new(vec!["127.0.0.1".into()])
        .expect("loopback SAN")
        .signed_by(&key, &Issuer::new(ca, ca_key))
        .expect("issue server certificate");
    #[expect(
        deprecated,
        reason = "loopback fixture uses the project's ring provider"
    )]
    let provider = rustls::crypto::ring::default_provider();
    let mut config = rustls::ServerConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .expect("TLS cert and key");
    config.alpn_protocols.push(b"http/1.1".to_vec());
    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    (
        Tls {
            tcp,
            acceptor: TlsAcceptor::from(Arc::new(config)),
        },
        ca_cert.pem(),
    )
}

#[tokio::test]
async fn worker_client_transfers_objects_over_tls() {
    let temp = tempfile::tempdir().expect("volume");
    let app = app(store(temp.path(), 0).await, lazy_pool());
    let (listener, ca) = tls().await;
    let origin = format!("https://{}", listener.local_addr().expect("address"));
    let task = tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    let client = CacheClient::builder(&origin)
        .expect("client")
        .ca_pem(ca.as_bytes())
        .connect_timeout(LIMIT)
        .read_timeout(LIMIT)
        .create_timeout(LIMIT)
        .build()
        .expect("TLS client");
    let path = temp.path().join("upload");
    let bytes = b"client transfer";
    std::fs::write(&path, bytes).expect("fixture");
    let key = CacheKey::new(2, CacheClass::Sstate, "dir/item").expect("valid key");
    let meta = CacheMetadata {
        sha256: hex::encode(Sha256::digest(bytes))
            .try_into()
            .expect("hex digest"),
        size: bytes.len() as u64,
    };
    let acl = token(&[(2, true, true)]);
    assert_eq!(
        client
            .create(&key, &meta, &acl, &path)
            .await
            .expect("create"),
        CacheCreation::Created
    );
    let mut output = Vec::new();
    assert_eq!(
        client
            .read(&key, &meta.sha256, &acl, &mut output)
            .await
            .expect("read"),
        meta
    );
    assert_eq!(output, bytes);
    task.abort();
}

#[tokio::test]
async fn bbserv_upgrade_checks_ancestry_and_never_writes_outside_session_domain() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let mut tx = pool.begin().await.expect("setup transaction");
    let parent = domains::create_domain(&mut tx, "parent", None)
        .await
        .expect("parent")
        .id;
    let child = domains::create_domain(&mut tx, "child", None)
        .await
        .expect("child")
        .id;
    domains::set_parent(&mut tx, child, Some(parent))
        .await
        .expect("lineage");
    tx.commit().await.expect("commit setup");
    let temp = tempfile::tempdir().expect("volume");
    let shutdown = CancellationToken::new();
    let app = app(store(temp.path(), 0).await, pool.clone()).layer(Extension(shutdown.clone()));
    let path = format!("/v1/bbserv/{child}/hashequiv");
    let no_parent = token(&[(child, true, true)]);
    let rejection = app
        .clone()
        .oneshot(
            Request::get(path)
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", no_parent.as_str()),
                )
                .header(header::CONNECTION, "upgrade")
                .header(header::UPGRADE, BBSERV_UPGRADE)
                .body(Body::empty())
                .expect("upgrade without parent grant"),
        )
        .await
        .expect("rejection");
    assert_eq!(rejection.status(), StatusCode::FORBIDDEN);

    let (listener, ca) = tls().await;
    let origin = format!("https://{}", listener.local_addr().expect("address"));
    let task = tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    let client = CacheClient::builder(&origin)
        .expect("client")
        .ca_pem(ca.as_bytes())
        .connect_timeout(LIMIT)
        .read_timeout(LIMIT)
        .build()
        .expect("TLS client");
    for can_write in [false, true] {
        let acl = token(&[(child, true, can_write), (parent, true, false)]);
        let stream = client
            .connect_bbserv(child, BbservService::Hashequiv, &acl)
            .await
            .expect("upgrade with explicit ancestry");
        let mut io = BufReader::new(stream);
        io.write_all(
            b"OEHASHEQUIV 1.1\n\n{\"report\":{\"method\":\"oe.hash\",\"taskhash\":\"task\",\"outhash\":\"out\",\"unihash\":\"equiv\"}}\n"
        ).await.expect("report through upgraded session");
        let mut reply = String::new();
        timeout(LIMIT, io.read_line(&mut reply))
            .await
            .expect("report deadline")
            .expect("report reply");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&reply).expect("reply JSON")["unihash"],
            "equiv"
        );
        let mut db_read = pool.acquire().await.expect("inspect reports");
        assert_eq!(
            hashequiv::get(&mut db_read, child, "oe.hash", "task")
                .await
                .expect("child result"),
            can_write.then(|| "equiv".to_owned())
        );
        assert_eq!(
            hashequiv::get(&mut db_read, parent, "oe.hash", "task")
                .await
                .expect("parent result"),
            None
        );
    }
    let read_only = token(&[(child, true, false), (parent, true, false)]);
    let mut pr = BufReader::new(
        client
            .connect_bbserv(child, BbservService::Prserv, &read_only)
            .await
            .expect("upgrade the PR service"),
    );
    pr.write_all(b"PRSERVICE 1.0\n\n{\"is-readonly\":{}}\n")
        .await
        .expect("query PR service");
    let mut reply = String::new();
    timeout(LIMIT, pr.read_line(&mut reply))
        .await
        .expect("PR response deadline")
        .expect("PR response");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&reply).expect("PR JSON")["readonly"],
        true
    );
    shutdown.cancel();
    assert_eq!(
        timeout(LIMIT, pr.read_line(&mut String::new()))
            .await
            .expect("shutdown closes upgraded streams")
            .expect("read EOF"),
        0
    );
    task.abort();
}

#[tokio::test]
async fn planner_prserv_predicts_from_the_nearest_series_without_allocating() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let mut tx = pool.begin().await.expect("setup transaction");
    let parent = domains::create_domain(&mut tx, "pr-parent", None)
        .await
        .expect("parent")
        .id;
    let child = domains::create_domain(&mut tx, "pr-child", None)
        .await
        .expect("child")
        .id;
    let unrelated = domains::create_domain(&mut tx, "pr-unrelated", None)
        .await
        .expect("unrelated")
        .id;
    domains::set_parent(&mut tx, child, Some(parent))
        .await
        .expect("lineage");
    tx.commit().await.expect("commit setup");

    let temp = tempfile::tempdir().expect("volume");
    let app = app(store(temp.path(), 0).await, pool.clone());
    let (listener, ca) = tls().await;
    let origin = format!("https://{}", listener.local_addr().expect("address"));
    let task = tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    let worker = CacheClient::builder(&origin)
        .expect("worker client")
        .ca_pem(ca.as_bytes())
        .read_timeout(LIMIT)
        .build()
        .expect("worker TLS client");
    let planner = PlannerCacheClient::builder(&origin)
        .expect("planner client")
        .ca_pem(ca.as_bytes())
        .read_timeout(LIMIT)
        .build_planner()
        .expect("planner TLS client");
    let token_path = temp.path().join("planner-token");
    tokio::fs::write(&token_path, PLANNER)
        .await
        .expect("planner credential");
    let credential = ServiceToken::new(token_path);
    let acl = token(&[
        (parent, true, true),
        (child, true, true),
        (unrelated, true, true),
    ]);
    let version = "demo-1.0";
    let unrelated_version = "other-1.0";

    {
        let mut pr = begin_pr(
            worker
                .connect_bbserv(parent, BbservService::Prserv, &acl)
                .await
                .expect("worker parent PR upgrade"),
        )
        .await;
        for (checksum, expected) in [("a", 0), ("b", 1)] {
            assert_eq!(
                bbserv_command(&mut pr, pr_command("get-pr", version, checksum)).await,
                json!({"value": expected})
            );
        }
    }
    {
        let mut pr = begin_pr(
            worker
                .connect_bbserv(unrelated, BbservService::Prserv, &acl)
                .await
                .expect("worker unrelated PR upgrade"),
        )
        .await;
        assert_eq!(
            bbserv_command(&mut pr, pr_command("get-pr", unrelated_version, "a")).await,
            json!({"value": 0})
        );
    }

    let parent_history = [("a".to_owned(), 0), ("b".to_owned(), 1)];
    let mut pr = begin_pr(
        planner
            .connect_prserv(child, SystemTime::now() + LIMIT, &credential)
            .await
            .expect("planner child PR upgrade"),
    )
    .await;
    assert_eq!(
        bbserv_command(&mut pr, json!({"ping": {}})).await,
        json!({"alive": true})
    );
    assert_eq!(stored_pr_values(pool, parent).await, parent_history);
    assert!(stored_pr_values(pool, child).await.is_empty());
    assert_eq!(
        bbserv_command(&mut pr, json!({"is-readonly": {}})).await,
        json!({"readonly": true})
    );
    for (checksum, expected) in [("b", 1), ("a", 2), ("a", 2), ("c", 2), ("b", 1)] {
        assert_eq!(
            bbserv_command(&mut pr, pr_command("get-pr", version, checksum)).await,
            json!({"value": expected}),
            "planner prediction for checksum {checksum}"
        );
    }
    assert_eq!(
        bbserv_command(&mut pr, pr_command("test-pr", unrelated_version, "a")).await,
        json!({"value": null}),
        "the unrelated domain is not visible"
    );

    // The complete parent history still ends at B=1, and predictions have not created a child series.
    assert_eq!(stored_pr_values(pool, parent).await, parent_history);
    assert!(stored_pr_values(pool, child).await.is_empty());

    let mut child_writer = begin_pr(
        worker
            .connect_bbserv(child, BbservService::Prserv, &acl)
            .await
            .expect("worker child PR upgrade"),
    )
    .await;
    assert_eq!(
        bbserv_command(&mut child_writer, json!({"ping": {}})).await,
        json!({"alive": true})
    );
    assert_eq!(stored_pr_values(pool, parent).await, parent_history);
    assert!(stored_pr_values(pool, child).await.is_empty());
    assert_eq!(
        bbserv_command(&mut child_writer, pr_command("get-pr", version, "b")).await,
        json!({"value": 0}),
        "the worker allocates locally, independently of the parent"
    );
    for (checksum, expected) in [("b", 0), ("c", 1)] {
        assert_eq!(
            bbserv_command(&mut pr, pr_command("get-pr", version, checksum)).await,
            json!({"value": expected}),
            "the child series shadows the parent for checksum {checksum}"
        );
    }
    assert_eq!(stored_pr_values(pool, child).await, [("b".to_owned(), 0)]);
    assert_eq!(stored_pr_values(pool, parent).await, parent_history);
    task.abort();
}

#[tokio::test]
async fn planner_prserv_requires_planner_identity_and_one_future_deadline() {
    let temp = tempfile::tempdir().expect("volume");
    let app = app(store(temp.path(), 0).await, lazy_pool());
    let acl = token(&[(2, true, true)]);
    let future = (SystemTime::now() + LIMIT)
        .duration_since(UNIX_EPOCH)
        .expect("wall time")
        .as_millis()
        .to_string();
    for (identity, deadlines, expected) in [
        (None, &[future.as_str()][..], StatusCode::UNAUTHORIZED),
        (Some(SERVICE), &[future.as_str()], StatusCode::FORBIDDEN),
        (
            Some(acl.as_str()),
            &[future.as_str()],
            StatusCode::FORBIDDEN,
        ),
        (Some(PLANNER), &[], StatusCode::BAD_REQUEST),
        (
            Some(PLANNER),
            &[future.as_str(), future.as_str()],
            StatusCode::BAD_REQUEST,
        ),
        (Some(PLANNER), &["0"], StatusCode::REQUEST_TIMEOUT),
    ] {
        let mut request = Request::get("/v1/planner-bbserv/2/prserv")
            .header(header::CONNECTION, "upgrade")
            .header(header::UPGRADE, BBSERV_UPGRADE);
        if let Some(identity) = identity {
            request = request.header(header::AUTHORIZATION, format!("Bearer {identity}"));
        }
        for deadline in deadlines {
            request = request.header(BBSERV_DEADLINE, *deadline);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::empty()).expect("upgrade request"))
            .await
            .expect("upgrade rejection");
        assert_eq!(
            response.status(),
            expected,
            "credential present: {}, deadline headers: {deadlines:?}",
            identity.is_some()
        );
    }
}

#[tokio::test]
async fn planner_bbserv_rejects_cross_protocol_handshakes_and_prserv_expires() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let mut tx = pool.begin().await.expect("setup transaction");
    let domain = domains::create_domain(&mut tx, "planner-pr-protocol", None)
        .await
        .expect("domain")
        .id;
    tx.commit().await.expect("commit setup");
    let temp = tempfile::tempdir().expect("volume");
    let app = app(store(temp.path(), 0).await, pool.clone());
    let (listener, ca) = tls().await;
    let origin = format!("https://{}", listener.local_addr().expect("address"));
    let task = tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    let planner = PlannerCacheClient::builder(&origin)
        .expect("planner client")
        .ca_pem(ca.as_bytes())
        .read_timeout(LIMIT)
        .build_planner()
        .expect("planner TLS client");
    let token_path = temp.path().join("planner-token");
    tokio::fs::write(&token_path, PLANNER)
        .await
        .expect("planner credential");
    let credential = ServiceToken::new(token_path);

    // The incorrect handshakes must close each stream before its session deadline.
    let deadline = SystemTime::now() + Duration::from_secs(30);
    let pr = planner
        .connect_prserv(domain, deadline, &credential)
        .await
        .expect("planner PR upgrade");
    let hash = planner
        .connect_hashserv(domain, deadline, &credential)
        .await
        .expect("planner hash upgrade");
    for (stream, handshake) in [
        (pr, "OEHASHEQUIV 1.1\nneeds-headers: true\n\n"),
        (hash, "PRSERVICE 1.0\nneeds-headers: true\n\n"),
    ] {
        let mut io = BufReader::new(stream);
        io.write_all(handshake.as_bytes())
            .await
            .expect("send mismatched handshake");
        assert_eq!(
            timeout(LIMIT, io.read_line(&mut String::new()))
                .await
                .expect("reject mismatched handshake promptly")
                .expect("read EOF after mismatched handshake"),
            0,
            "unexpected reply to {handshake:?}"
        );
    }

    let mut pr = begin_pr(
        planner
            .connect_prserv(
                domain,
                SystemTime::now() + Duration::from_secs(3),
                &credential,
            )
            .await
            .expect("short-lived planner PR upgrade"),
    )
    .await;
    assert_eq!(
        bbserv_command(&mut pr, json!({"is-readonly": {}})).await,
        json!({"readonly": true}),
        "the session serves commands before its deadline"
    );
    assert_eq!(
        timeout(LIMIT, pr.read_line(&mut String::new()))
            .await
            .expect("deadline closes the upgraded stream")
            .expect("read EOF after deadline"),
        0
    );
    task.abort();
}

async fn begin_pr(
    mut io: impl AsyncRead + AsyncWrite + Unpin,
) -> BufReader<impl AsyncRead + AsyncWrite + Unpin> {
    io.write_all(b"PRSERVICE 1.0\n\n")
        .await
        .expect("PR handshake");
    BufReader::new(io)
}

fn pr_command(command: &str, version: &str, checksum: &str) -> Value {
    json!({(command): {"version": version, "pkgarch": "x86_64", "checksum": checksum}})
}

async fn bbserv_command(
    io: &mut BufReader<impl AsyncRead + AsyncWrite + Unpin>,
    command: Value,
) -> Value {
    let command = format!("{command}\n");
    io.write_all(command.as_bytes())
        .await
        .expect("send BitBake command");
    let mut reply = String::new();
    timeout(LIMIT, io.read_line(&mut reply))
        .await
        .expect("BitBake reply deadline")
        .expect("read BitBake reply");
    serde_json::from_str(&reply).expect("BitBake JSON reply")
}

async fn stored_pr_values(pool: &PgPool, domain: i64) -> Vec<(String, i64)> {
    sqlx::query_as(
        "SELECT checksum, value FROM yocto_pr_values WHERE domain_id = $1 ORDER BY value, checksum",
    )
    .bind(domain)
    .fetch_all(pool)
    .await
    .expect("inspect stored PR values")
}

#[tokio::test]
async fn bbserv_sessions_are_capped_and_drained() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let mut tx = pool.begin().await.expect("setup transaction");
    let domain = domains::create_domain(&mut tx, "session-limit", None)
        .await
        .expect("domain")
        .id;
    tx.commit().await.expect("commit setup");

    let temp = tempfile::tempdir().expect("volume");
    let shutdown = CancellationToken::new();
    let sessions = BbservSessions::new(1);
    let app = app_with_sessions(store(temp.path(), 0).await, pool.clone(), sessions.clone())
        .layer(Extension(shutdown.clone()));
    let tls_app = app.clone();
    let (listener, ca) = tls().await;
    let origin = format!("https://{}", listener.local_addr().expect("address"));
    let task = tokio::spawn(async move { axum::serve(listener, tls_app).await.expect("serve") });
    let client = CacheClient::builder(&origin)
        .expect("client")
        .ca_pem(ca.as_bytes())
        .connect_timeout(LIMIT)
        .read_timeout(LIMIT)
        .build()
        .expect("TLS client");
    let acl = token(&[(domain, true, false)]);
    let mut first = timeout(
        LIMIT,
        client.connect_bbserv(domain, BbservService::Hashequiv, &acl),
    )
    .await
    .expect("first upgrade deadline")
    .expect("first upgrade");

    let rejected = timeout(
        LIMIT,
        app.oneshot(
            Request::get(format!("/v1/bbserv/{domain}/prserv"))
                .header(header::AUTHORIZATION, format!("Bearer {}", acl.as_str()))
                .header(header::CONNECTION, "upgrade")
                .header(header::UPGRADE, BBSERV_UPGRADE)
                .body(Body::empty())
                .expect("upgrade at capacity"),
        ),
    )
    .await
    .expect("rejection deadline")
    .expect("rejection");
    assert_eq!(rejected.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(rejected.headers()[header::RETRY_AFTER], "1");
    let body = to_bytes(rejected.into_body(), 1024).await.expect("body");
    let error: ErrorBody = serde_json::from_slice(&body).expect("error JSON");
    assert_eq!(error.error, "bbserv_sessions_exhausted");

    timeout(LIMIT, first.shutdown())
        .await
        .expect("first session close deadline")
        .expect("close first session");
    drop(first);
    let second = timeout(LIMIT, async {
        loop {
            match client
                .connect_bbserv(domain, BbservService::Prserv, &acl)
                .await
            {
                Ok(stream) => break stream,
                Err(CacheError::Transfer(DataPlaneError::Status {
                    status: StatusCode::SERVICE_UNAVAILABLE,
                    ..
                })) => sleep(Duration::from_millis(10)).await,
                Err(error) => panic!("replacement upgrade failed: {error}"),
            }
        }
    })
    .await
    .expect("capacity becomes available again");
    let mut second = BufReader::new(second);
    let mut reply = String::new();
    timeout(LIMIT, async {
        second
            .write_all(b"PRSERVICE 1.0\n\n{\"is-readonly\":{}}\n")
            .await?;
        second.read_line(&mut reply).await
    })
    .await
    .expect("replacement query deadline")
    .expect("replacement query reply");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&reply).expect("PR JSON")["readonly"],
        true
    );

    let mut drain = pin!(sessions.drain());
    assert!(
        drain
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending(),
        "drain must wait for the upgraded session"
    );

    shutdown.cancel();
    timeout(LIMIT, drain).await.expect("BitBake sessions drain");
    assert_eq!(
        timeout(LIMIT, second.read_line(&mut String::new()))
            .await
            .expect("shutdown closes the replacement session")
            .expect("read EOF"),
        0
    );
    task.abort();
}
