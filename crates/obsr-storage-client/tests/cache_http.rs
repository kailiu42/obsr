#![cfg(feature = "server")]

#[path = "support/tls.rs"]
mod tls;

use std::{
    collections::{HashMap, hash_map::Entry},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{FromRef, Path, Request, State},
    http::{HeaderMap, Method, StatusCode, Version, header},
    response::{IntoResponse, Response},
    routing::{any, get, head, put},
    serve::Listener as _,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hyper_util::rt::TokioIo;
use obsr_proto::{
    capability::{CapabilityKeyring, CapabilitySigner, CapabilityToken},
    dataplane::REPR_DIGEST,
    worker::v1::{CacheGrant, CapabilityClaims},
};
use obsr_storage_client::{
    ServiceToken,
    cache::{CacheClass, CacheCreation, CacheKey, CacheMetadata},
    routes::{
        BBSERV_PATH, BBSERV_UPGRADE, CACHE_FETCH_PATH, CACHE_INTERNAL_PATH, CACHE_OBJECT_PATH,
        CACHE_PLAN_PATH, PLANNER_BBSERV_PATH, PLANNER_PRSERV_PATH,
    },
    server::{
        auth::{
            AuthError, CallerAuthenticator, FetchServiceCaller, PlannerServiceCaller,
            ServiceCaller, ServiceTokenVerifier, Verification, WorkerCaller,
        },
        cache::{CacheCreate, authorize_read, read_response},
        response::ApiError,
    },
    worker::{BbservService, CacheClient, CacheError, DataPlaneError, PlannerCacheClient},
};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    sync::Barrier,
    task::JoinHandle,
    time::timeout,
};

use tls::{Protocol, TlsListener};

const DOMAIN: i64 = 17;
const ANCESTOR: i64 = 3;
const MAX_SIZE: u64 = 1024 * 1024;
const KEY_ID: &str = "cache-fixture";
const FETCH_TOKEN: &str = "fetch-supervisor";
const PLANNER_TOKEN: &str = "cache-planner";
const PLANNER_DEADLINE: Duration = Duration::from_millis(4_102_444_800_123);
const PUBLIC_PEM: &str = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAA6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=
-----END PUBLIC KEY-----
";

struct Service(&'static str);

impl ServiceTokenVerifier for Service {
    fn verify<'a>(&'a self, bearer: &'a str) -> Verification<'a> {
        Box::pin(async move {
            if bearer == self.0 {
                Ok(())
            } else {
                Err(AuthError::Forbidden)
            }
        })
    }
}

type Object = (CacheMetadata, Bytes);

#[derive(Clone)]
struct Store {
    auth: CallerAuthenticator,
    objects: Arc<Mutex<HashMap<CacheKey, Object>>>,
    race: Arc<Barrier>,
    followed_redirects: Arc<AtomicUsize>,
}

impl FromRef<Store> for CallerAuthenticator {
    fn from_ref(state: &Store) -> Self {
        state.auth.clone()
    }
}

async fn read(
    State(store): State<Store>,
    caller: WorkerCaller,
    key: CacheKey,
) -> Result<Response, Response> {
    authorize_read(&caller, &key).map_err(IntoResponse::into_response)?;
    Ok(read_object(&store, &key))
}

async fn internal_read(State(store): State<Store>, _: ServiceCaller, key: CacheKey) -> Response {
    if !matches!(key.class(), CacheClass::Plan | CacheClass::Attribution) {
        return AuthError::Forbidden.into_response();
    }
    read_object(&store, &key)
}

async fn planner_head(
    State(store): State<Store>,
    _: PlannerServiceCaller,
    key: CacheKey,
    headers: HeaderMap,
) -> Response {
    assert_eq!(key.class(), CacheClass::Download);
    head_response(&store, &key, &headers)
}

async fn internal_head(
    State(store): State<Store>,
    _: ServiceCaller,
    key: CacheKey,
    headers: HeaderMap,
) -> Response {
    head_response(&store, &key, &headers)
}

fn head_response(store: &Store, key: &CacheKey, headers: &HeaderMap) -> Response {
    assert_eq!(headers[header::ACCEPT_ENCODING], "identity");
    let mut response = read_object(store, key);
    let headers = response.headers_mut();
    match key.path().as_str() {
        "missing-digest" => {
            headers.remove(REPR_DIGEST);
        }
        "invalid-digest" => {
            headers.insert(
                REPR_DIGEST,
                header::HeaderValue::from_static("sha-256=:AAAA:"),
            );
        }
        "duplicate-digest" => {
            headers.append(REPR_DIGEST, headers[REPR_DIGEST].clone());
        }
        "compressed" => {
            headers.insert(
                header::CONTENT_ENCODING,
                header::HeaderValue::from_static("gzip"),
            );
        }
        _ => {}
    }
    response
}

fn read_object(store: &Store, key: &CacheKey) -> Response {
    if key.path().as_str() == "redirect" {
        return redirect();
    }
    let objects = store.objects.lock().expect("store lock");
    let Some((metadata, bytes)) = objects.get(key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match key.path().as_str() {
        "corrupt" => read_response(metadata, Body::from(vec![0; bytes.len()])),
        "truncated" => {
            let body = Body::from_stream(futures_util::stream::iter([Ok::<_, std::io::Error>(
                bytes.slice(..bytes.len() - 1),
            )]));
            read_response(metadata, body)
        }
        _ => read_response(metadata, Body::from(bytes.clone())),
    }
}

fn redirect() -> Response {
    (
        StatusCode::TEMPORARY_REDIRECT,
        [(header::LOCATION, "/redirect-target")],
    )
        .into_response()
}

async fn worker_create(
    State(store): State<Store>,
    caller: WorkerCaller,
    key: CacheKey,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    let create = CacheCreate::worker(&caller, key, &headers, MAX_SIZE)?;
    store.create(create, body).await
}

async fn fetch_create(
    State(store): State<Store>,
    caller: FetchServiceCaller,
    key: CacheKey,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    let create = CacheCreate::download(&caller, key, &headers, MAX_SIZE)?;
    store.create(create, body).await
}

async fn bbserv(
    caller: WorkerCaller,
    Path((domain, service)): Path<(i64, String)>,
    request: Request,
) -> Result<Response, AuthError> {
    authorize_read(&caller, &key(domain, CacheClass::Sstate, "archive"))?;
    Ok(bbserv_upgrade(domain, service, request))
}

async fn planner_bbserv(
    _: PlannerServiceCaller,
    Path(domain): Path<i64>,
    request: Request,
) -> Response {
    let service = match request.uri().path().rsplit('/').next() {
        Some("hashequiv") => "hashequiv",
        Some("prserv") => "prserv",
        path => panic!("unexpected Planner service: {path:?}"),
    };
    let target = format!("/v1/planner-bbserv/{domain}/{service}");
    let request_target = request.uri().path_and_query().expect("request target");
    assert_eq!(request_target.as_str(), target);
    assert_eq!(
        request.headers()["obsr-bbserv-deadline"],
        PLANNER_DEADLINE.as_millis().to_string().as_str()
    );
    bbserv_upgrade(domain, service, request)
}

fn bbserv_upgrade(
    domain: i64,
    service: impl AsRef<str> + Send + 'static,
    request: Request,
) -> Response {
    assert_eq!(request.method(), Method::GET);
    assert_eq!(request.version(), Version::HTTP_11);
    assert_eq!(request.headers()[header::CONNECTION], "upgrade");
    assert_eq!(request.headers()[header::UPGRADE], BBSERV_UPGRADE);
    let protocol = if domain == ANCESTOR {
        "wrong-protocol"
    } else {
        BBSERV_UPGRADE
    };
    let upgrade = hyper::upgrade::on(request);
    tokio::spawn(async move {
        let mut stream = TokioIo::new(upgrade.await.expect("upgrade"));
        let banner = service.as_ref().as_bytes();
        stream.write_all(banner).await.expect("send banner");
        let mut chunk = [0; 4];
        if stream.read_exact(&mut chunk).await.is_ok() {
            stream.write_all(&chunk).await.expect("echo raw data");
        }
    });
    (
        StatusCode::SWITCHING_PROTOCOLS,
        [(header::CONNECTION, "Upgrade"), (header::UPGRADE, protocol)],
    )
        .into_response()
}

impl Store {
    async fn create(&self, create: CacheCreate, body: Body) -> Result<Response, ApiError> {
        let mut staging = Vec::new();
        let verified = create.verify(body, &mut staging).await?;
        let path = verified.key().path().as_str();
        if path == "redirect" {
            return Ok(redirect());
        }
        if path.starts_with("race-") {
            self.race.wait().await;
        }
        let mut objects = self.objects.lock().expect("store lock");
        let result = match objects.entry(verified.key().clone()) {
            Entry::Vacant(entry) => {
                entry.insert((verified.metadata().clone(), staging.into()));
                CacheCreation::Created
            }
            Entry::Occupied(entry) => verified.resolve_existing(&entry.get().0)?,
        };
        Ok(result.into_response())
    }
}

struct Fixture {
    store: Store,
    origin: String,
    pem: String,
    client: CacheClient,
    raw: reqwest::Client,
    temp: TempDir,
    task: JoinHandle<()>,
}

impl Fixture {
    async fn start(protocol: Protocol) -> Self {
        let keys = CapabilityKeyring::from_pem_entries([(KEY_ID, PUBLIC_PEM)]).expect("keyring");
        let store = Store {
            auth: CallerAuthenticator::new(keys, Service("generic-storage-service"))
                .with_fetch_service(Service(FETCH_TOKEN))
                .with_planner_service(Service(PLANNER_TOKEN)),
            objects: Arc::default(),
            race: Arc::new(Barrier::new(2)),
            followed_redirects: Arc::default(),
        };
        let router = Router::new()
            .route(CACHE_OBJECT_PATH, get(read).put(worker_create))
            .route(CACHE_FETCH_PATH, put(fetch_create))
            .route(CACHE_INTERNAL_PATH, get(internal_read).head(internal_head))
            .route(CACHE_PLAN_PATH, head(planner_head))
            .route(BBSERV_PATH, get(bbserv))
            .route(PLANNER_BBSERV_PATH, get(planner_bbserv))
            .route(PLANNER_PRSERV_PATH, get(planner_bbserv))
            .route(
                "/redirect-target",
                any(|State(state): State<Store>| async move {
                    state.followed_redirects.fetch_add(1, Ordering::SeqCst);
                    StatusCode::NO_CONTENT
                }),
            )
            .with_state(store.clone());
        let (listener, pem) = TlsListener::bind(protocol).await;
        let origin = format!("https://{}", listener.local_addr().expect("listen address"));
        let client = CacheClient::builder(&origin)
            .expect("trusted origin")
            .ca_pem(pem.as_bytes())
            .connect_timeout(Duration::from_secs(2))
            .read_timeout(Duration::from_secs(2))
            .create_timeout(Duration::from_secs(3))
            .build()
            .expect("cache client");
        let raw = reqwest::Client::builder()
            .no_proxy()
            .tls_certs_only(reqwest::Certificate::from_pem_bundle(pem.as_bytes()).expect("CA"))
            .timeout(Duration::from_secs(3))
            .build()
            .expect("raw HTTP client");
        let task = tokio::spawn(async move { axum::serve(listener, router).await.expect("serve") });
        Self {
            store,
            origin,
            pem,
            client,
            raw,
            temp: tempfile::tempdir().expect("temp dir"),
            task,
        }
    }

    fn planner(&self) -> PlannerCacheClient {
        PlannerCacheClient::builder(&self.origin)
            .expect("trusted origin")
            .ca_pem(self.pem.as_bytes())
            .create_timeout(Duration::from_secs(3))
            .build_planner()
            .expect("planner client")
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.temp.path().join(name);
        std::fs::write(&path, bytes).expect("file");
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn capability(grants: &[(i64, bool, bool)], expired: bool) -> CapabilityToken {
    // Deterministic Ed25519 test key, encoded as PKCS#8.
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
    let signer = CapabilitySigner::from_pkcs8_pem(KEY_ID, &pem).expect("signer");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_secs();
    let (issued_at, not_after) = if expired {
        (now - 150, now - 90)
    } else {
        (now - 5, now + 55)
    };
    signer
        .issue(&CapabilityClaims {
            job_id: 42,
            attempt: 1,
            lease_id: 2,
            worker_id: "build-worker".into(),
            issued_at,
            not_after,
            caches: grants
                .iter()
                .map(|&(domain, read, write)| CacheGrant {
                    domain,
                    read,
                    write,
                })
                .collect(),
            ..CapabilityClaims::default()
        })
        .expect("issue capability")
}

fn key(domain: i64, class: CacheClass, path: &str) -> CacheKey {
    CacheKey::new(domain, class, path).expect("key")
}

fn metadata(bytes: &[u8]) -> CacheMetadata {
    use std::fmt::Write as _;

    let mut digest = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(&mut digest, "{byte:02x}").expect("write to String");
    }
    CacheMetadata {
        sha256: digest.try_into().expect("checksum"),
        size: bytes.len() as u64,
    }
}

async fn assert_read(
    fixture: &Fixture,
    key: &CacheKey,
    metadata: &CacheMetadata,
    token: &CapabilityToken,
    bytes: &[u8],
) {
    let mut output = Vec::new();
    let result = fixture
        .client
        .read(key, &metadata.sha256, token, &mut output)
        .await
        .expect("verified read");
    assert_eq!((&result, output.as_slice()), (metadata, bytes));
}

#[tokio::test]
async fn sstate_lookup_by_name_verifies_bytes_without_an_input_manifest() {
    for protocol in Protocol::ALL {
        let fixture = Fixture::start(protocol).await;
        let writer = capability(&[(DOMAIN, false, true)], false);
        let reader = capability(&[(DOMAIN, true, false)], false);
        let other_reader = capability(&[(ANCESTOR, true, false)], false);
        let bytes = b"existing sstate archive";
        let meta = metadata(bytes);
        let src = fixture.file("sstate", bytes);
        let archive = key(DOMAIN, CacheClass::Sstate, "archive");
        let corrupt = key(DOMAIN, CacheClass::Sstate, "corrupt");
        let truncated = key(DOMAIN, CacheClass::Sstate, "truncated");
        for key in [&archive, &corrupt, &truncated] {
            fixture
                .client
                .create(key, &meta, &writer, &src)
                .await
                .expect("an earlier build wrote this archive");
        }
        let mut output = Vec::new();
        let verified = fixture
            .client
            .read_sstate_by_name(&archive, &reader, &mut output)
            .await
            .expect("another build knows the key only");
        assert_eq!((verified, output.as_slice()), (meta, bytes.as_slice()));
        assert!(matches!(
            fixture
                .client
                .read_sstate_by_name(&archive, &other_reader, &mut Vec::new())
                .await,
            Err(CacheError::Transfer(DataPlaneError::Forbidden))
        ));
        assert!(matches!(
            fixture
                .client
                .read_sstate_by_name(&corrupt, &reader, &mut Vec::new())
                .await,
            Err(CacheError::Transfer(DataPlaneError::DigestMismatch))
        ));
        assert!(matches!(
            fixture
                .client
                .read_sstate_by_name(&truncated, &reader, &mut Vec::new())
                .await,
            Err(CacheError::Transfer(
                DataPlaneError::Protocol | DataPlaneError::Transport
            ))
        ));
        let mut pinned = Vec::new();
        assert!(matches!(
            fixture
                .client
                .read(
                    &archive,
                    &metadata(b"other archive").sha256,
                    &reader,
                    &mut pinned
                )
                .await,
            Err(CacheError::Transfer(DataPlaneError::DigestMismatch))
        ));
        assert!(
            pinned.is_empty(),
            "do not write a nonmatching representation"
        );
        assert!(matches!(
            fixture
                .client
                .read_sstate_by_name(
                    &key(DOMAIN, CacheClass::Plan, "archive"),
                    &reader,
                    &mut Vec::new(),
                )
                .await,
            Err(CacheError::Transfer(DataPlaneError::InvalidName))
        ));
    }
}

#[test]
fn paths_and_origin_are_validated_separately() {
    for path in ["", "/absolute", "a//b", "a/../b", "a/./b", "a\\b", "a/\0"] {
        assert!(
            CacheKey::new(DOMAIN, CacheClass::Sstate, path).is_err(),
            "{path:?}"
        );
    }
    for path in [
        "git2/repo",
        "artifact.done",
        "artifact.lock",
        "dir/artifact.tmp",
        "git2_example.invalid.demo.tar.gz",
        "obsr-scm",
        "obsr-scm/abc/git2_example.invalid.demo.tar.gz",
        &format!(
            "obsr-scm/{}/git2_example.invalid.demo.tar.gz",
            "A".repeat(64)
        ),
        &format!("obsr-scm/{}/artifact.done", "a".repeat(64)),
        &format!(
            "obsr-scm/{}/nested/git2_example.invalid.demo.tar.gz",
            "a".repeat(64)
        ),
    ] {
        assert!(
            CacheKey::new(DOMAIN, CacheClass::Download, path).is_err(),
            "{path:?}"
        );
    }
    for origin in [
        "http://cache",
        "https://user@cache",
        "https://cache?path=job",
        "https://cache/path/..",
    ] {
        assert!(matches!(
            CacheClient::builder(origin),
            Err(DataPlaneError::UntrustedUrl)
        ));
    }
}

#[tokio::test]
async fn class_paths_are_isolated_and_writes_need_only_the_exact_write_grant() {
    for protocol in Protocol::ALL {
        let fixture = Fixture::start(protocol).await;
        let writer = capability(&[(DOMAIN, false, true)], false);
        let reader = capability(&[(DOMAIN, true, false), (ANCESTOR, true, false)], false);
        let ancestor_writer = capability(&[(ANCESTOR, false, true)], false);
        let path = "same/%2e%2e/with space?#.bin";
        let sstate = key(DOMAIN, CacheClass::Sstate, path);
        let meta = metadata(b"");
        let src = fixture.file("empty-sstate", b"");
        assert_eq!(
            fixture
                .client
                .create(&sstate, &meta, &writer, &src)
                .await
                .expect("create"),
            CacheCreation::Created,
        );
        assert_eq!(
            fixture
                .client
                .create(&sstate, &meta, &writer, &src)
                .await
                .expect("duplicate"),
            CacheCreation::AlreadyPresent,
        );
        assert!(matches!(
            fixture
                .client
                .read(&sstate, &meta.sha256, &writer, &mut Vec::new())
                .await,
            Err(CacheError::Transfer(DataPlaneError::Forbidden))
        ));
        for insufficient in [&reader, &ancestor_writer] {
            assert!(matches!(
                fixture
                    .client
                    .create(&sstate, &meta, insufficient, &src)
                    .await,
                Err(CacheError::Transfer(DataPlaneError::Forbidden))
            ));
        }
        assert_read(&fixture, &sstate, &meta, &reader, b"").await;
        let content_digest = format!("sha-256=:{}:", STANDARD.encode(Sha256::digest(b"")));
        for (class, data) in [
            (CacheClass::Plan, b"trusted plan".as_slice()),
            (CacheClass::Attribution, b"attribution"),
        ] {
            let reserved = key(DOMAIN, class, path);
            assert!(matches!(
                fixture.client.create(&reserved, &meta, &writer, &src).await,
                Err(CacheError::Transfer(DataPlaneError::Forbidden))
            ));
            let response = fixture
                .raw
                .put(format!(
                    "{}/v1/cache/{DOMAIN}/{}/reserved",
                    fixture.origin,
                    class.as_str()
                ))
                .bearer_auth(writer.as_str())
                .header(header::IF_NONE_MATCH, "*")
                .header(header::CONTENT_LENGTH, "0")
                .header("content-digest", &content_digest)
                .send()
                .await
                .expect("policy response");
            assert_eq!(response.status(), StatusCode::FORBIDDEN);

            let trusted_meta = metadata(data);
            fixture.store.objects.lock().expect("store lock").insert(
                reserved.clone(),
                (trusted_meta.clone(), Bytes::from_static(data)),
            );
            assert_read(&fixture, &reserved, &trusted_meta, &reader, data).await;
        }
        let ancestor_key = key(ANCESTOR, CacheClass::Sstate, path);
        let src = fixture.file("parent", b"parent");
        let meta = metadata(b"parent");
        assert!(matches!(
            fixture
                .client
                .create(&ancestor_key, &meta, &writer, &src)
                .await,
            Err(CacheError::Transfer(DataPlaneError::Forbidden))
        ));
        fixture
            .client
            .create(&ancestor_key, &meta, &ancestor_writer, &src)
            .await
            .expect("ancestor writes its own key");
        assert_read(&fixture, &ancestor_key, &meta, &reader, b"parent").await;
        let local_only = capability(&[(DOMAIN, true, false)], false);
        assert!(matches!(
            fixture
                .client
                .read(&ancestor_key, &meta.sha256, &local_only, &mut Vec::new())
                .await,
            Err(CacheError::Transfer(DataPlaneError::Forbidden))
        ));
    }
}

#[tokio::test]
async fn internal_reads_verify_size_and_bytes_with_service_credentials() {
    let fixture = Fixture::start(Protocol::H2).await;
    let credential = ServiceToken::new(fixture.file("service", b"generic-storage-service\n"));
    let bytes = Bytes::from_static(b"pinned compressed bytes");
    let meta = metadata(&bytes);
    let plan = key(DOMAIN, CacheClass::Plan, "installed.json.zst");
    let corrupt = key(DOMAIN, CacheClass::Plan, "corrupt");
    fixture.store.objects.lock().expect("store lock").extend([
        (plan.clone(), (meta.clone(), bytes.clone())),
        (corrupt.clone(), (meta.clone(), bytes.clone())),
    ]);

    let mut sink = Vec::new();
    assert!(matches!(
        fixture
            .client
            .read_internal(&plan, &meta.sha256, &credential, meta.size - 1, &mut sink)
            .await,
        Err(CacheError::Transfer(DataPlaneError::TooLarge))
    ));
    assert!(matches!(
        fixture
            .client
            .read_internal(
                &plan,
                &metadata(b"other plan").sha256,
                &credential,
                meta.size,
                &mut sink,
            )
            .await,
        Err(CacheError::Transfer(DataPlaneError::DigestMismatch))
    ));
    assert!(sink.is_empty());
    fixture
        .client
        .read_internal(&plan, &meta.sha256, &credential, meta.size, &mut sink)
        .await
        .expect("verified service read");
    assert_eq!(sink.as_slice(), bytes.as_ref());
    assert!(matches!(
        fixture
            .client
            .read_internal(
                &corrupt,
                &meta.sha256,
                &credential,
                meta.size,
                &mut Vec::new()
            )
            .await,
        Err(CacheError::Transfer(DataPlaneError::DigestMismatch))
    ));
}

#[tokio::test]
async fn only_trusted_fetch_credentials_can_ingest_downloads() {
    let fixture = Fixture::start(Protocol::H2).await;
    let worker = capability(&[(DOMAIN, true, true)], false);
    let bytes = b"verified download";
    let src = fixture.file("download", bytes);
    let meta = metadata(bytes);
    let path = "uninative/revision/archive.tar";
    let key = key(DOMAIN, CacheClass::Download, path);
    assert!(matches!(
        fixture.client.create(&key, &meta, &worker, &src).await,
        Err(CacheError::DownloadWriteForbidden)
    ));
    for (namespace, token) in [
        ("cache", worker.as_str()),
        ("cache-fetch", worker.as_str()),
        ("cache-fetch", "generic-storage-service"),
    ] {
        let response = fixture
            .raw
            .put(format!(
                "{}/v1/{namespace}/{DOMAIN}/download/{path}",
                fixture.origin
            ))
            .bearer_auth(token)
            .send()
            .await
            .expect("policy response");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    for path in [
        "archive.done",
        "git2_example.invalid.demo.tar.gz",
        "obsr-scm/abc/git2_example.invalid.demo.tar.gz",
    ] {
        let upload = fixture
            .raw
            .put(format!(
                "{}/v1/cache-fetch/{DOMAIN}/download/{path}",
                fixture.origin
            ))
            .bearer_auth(FETCH_TOKEN)
            .header(header::IF_NONE_MATCH, "*")
            .header(
                "content-digest",
                format!("sha-256=:{}:", STANDARD.encode(Sha256::digest(bytes))),
            )
            .body(bytes.as_slice())
            .send()
            .await
            .expect("upload rejection");
        assert_eq!(upload.status(), StatusCode::BAD_REQUEST, "{path}");
        let lookup = fixture
            .raw
            .head(format!(
                "{}/v1/cache-plan/{DOMAIN}/download/{path}",
                fixture.origin
            ))
            .bearer_auth(PLANNER_TOKEN)
            .send()
            .await
            .expect("HEAD rejection");
        assert_eq!(lookup.status(), StatusCode::BAD_REQUEST, "{path}");
    }
    let token_file = fixture.file("token", b"revoked-token\n");
    let credential = ServiceToken::new(&token_file);
    assert!(matches!(
        fixture
            .client
            .create_download(&key, &meta, &credential, &src)
            .await,
        Err(CacheError::Transfer(DataPlaneError::Forbidden))
    ));
    std::fs::rename(
        fixture.file("projection", FETCH_TOKEN.as_bytes()),
        &token_file,
    )
    .expect("rotate projected token");
    assert_eq!(
        fixture
            .client
            .create_download(&key, &meta, &credential, &src)
            .await
            .expect("fetch ingest"),
        CacheCreation::Created,
    );
    assert_read(&fixture, &key, &meta, &worker, bytes).await;
}

#[tokio::test]
async fn download_head_returns_only_valid_metadata_and_never_follows_redirects() {
    for protocol in Protocol::ALL {
        let fixture = Fixture::start(protocol).await;
        let planner = fixture.planner();
        let credential = ServiceToken::new(fixture.file("planner-token", PLANNER_TOKEN.as_bytes()));
        let service = ServiceToken::new(fixture.file("service", b"generic-storage-service"));
        let bytes = Bytes::from_static(b"download mirror object");
        let meta = metadata(&bytes);
        let archive = key(DOMAIN, CacheClass::Download, "sources/archive.tar");
        let invalid = [
            "missing-digest",
            "invalid-digest",
            "duplicate-digest",
            "compressed",
        ]
        .map(|path| key(DOMAIN, CacheClass::Download, path));
        fixture.store.objects.lock().expect("store lock").extend(
            std::iter::once(&archive)
                .chain(&invalid)
                .map(|key| (key.clone(), (meta.clone(), bytes.clone()))),
        );
        assert_eq!(
            fixture
                .client
                .head_internal(&archive, &service)
                .await
                .expect("download in exact domain"),
            Some(meta.clone()),
        );
        assert_eq!(
            planner
                .head_download(&archive, &credential)
                .await
                .expect("mirrored download"),
            Some(meta),
        );
        assert_eq!(
            planner
                .head_download(
                    &key(ANCESTOR, CacheClass::Download, "sources/archive.tar"),
                    &credential,
                )
                .await
                .expect("absent download"),
            None,
        );
        for key in invalid {
            assert!(
                matches!(
                    planner.head_download(&key, &credential).await,
                    Err(CacheError::Transfer(DataPlaneError::Protocol))
                ),
                "{key:?}"
            );
            assert!(matches!(
                fixture.client.head_internal(&key, &service).await,
                Err(CacheError::Transfer(DataPlaneError::Protocol))
            ));
        }
        assert!(matches!(
            planner
                .head_download(&key(DOMAIN, CacheClass::Download, "redirect"), &credential)
                .await,
            Err(CacheError::Transfer(DataPlaneError::Status {
                status: StatusCode::TEMPORARY_REDIRECT,
                ..
            }))
        ));
        assert!(matches!(
            fixture
                .client
                .head_internal(&key(DOMAIN, CacheClass::Download, "redirect"), &service)
                .await,
            Err(CacheError::Transfer(DataPlaneError::Status {
                status: StatusCode::TEMPORARY_REDIRECT,
                ..
            }))
        ));
        assert_eq!(fixture.store.followed_redirects.load(Ordering::SeqCst), 0);

        let missing_credential = ServiceToken::new(fixture.temp.path().join("missing-token"));
        for class in [
            CacheClass::Sstate,
            CacheClass::Plan,
            CacheClass::Attribution,
        ] {
            assert!(matches!(
                planner
                    .head_download(&key(DOMAIN, class, "archive"), &missing_credential)
                    .await,
                Err(CacheError::Transfer(DataPlaneError::InvalidName))
            ));
        }
    }
}

#[tokio::test]
async fn rotated_capabilities_restart_the_request_and_redirects_are_never_followed() {
    for protocol in Protocol::ALL {
        let fixture = Fixture::start(protocol).await;
        let grants = [(DOMAIN, true, true)];
        let expired = capability(&grants, true);
        let valid = capability(&grants, false);
        let bytes = vec![7; 192 * 1024];
        let meta = metadata(&bytes);
        let src = fixture.file("multi-chunk", &bytes);
        let key_to_read = key(DOMAIN, CacheClass::Sstate, "large");
        let observations = AtomicUsize::new(0);
        let rotation = || match observations.fetch_add(1, Ordering::SeqCst) {
            0 => expired.clone(),
            _ => valid.clone(),
        };
        assert_eq!(
            fixture
                .client
                .create(&key_to_read, &meta, &rotation, &src)
                .await
                .expect("rotated PUT"),
            CacheCreation::Created,
        );
        assert_eq!(observations.swap(0, Ordering::SeqCst), 2);
        let mut out = Vec::new();
        let result = fixture
            .client
            .read(&key_to_read, &meta.sha256, &rotation, &mut out)
            .await
            .expect("rotated GET");
        assert_eq!((result, out), (meta.clone(), bytes));
        assert_eq!(observations.load(Ordering::SeqCst), 2);

        let redirect = key(DOMAIN, CacheClass::Sstate, "redirect");
        let download = key(DOMAIN, CacheClass::Download, "redirect");
        let service = ServiceToken::new(fixture.file("fetch-token", FETCH_TOKEN.as_bytes()));
        for result in [
            fixture
                .client
                .read(&redirect, &meta.sha256, &valid, &mut Vec::new())
                .await
                .map(|_| ()),
            fixture
                .client
                .create(&redirect, &meta, &valid, &src)
                .await
                .map(|_| ()),
            fixture
                .client
                .create_download(&download, &meta, &service, &src)
                .await
                .map(|_| ()),
        ] {
            assert!(
                matches!(
                    result,
                    Err(CacheError::Transfer(DataPlaneError::Status {
                        status: StatusCode::TEMPORARY_REDIRECT,
                        ..
                    }))
                ),
                "{result:?}"
            );
        }
        assert_eq!(fixture.store.followed_redirects.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn atomic_create_races_do_not_overwrite_and_invalid_bodies_never_publish() {
    let fixture = Fixture::start(Protocol::H2).await;
    let both = capability(&[(DOMAIN, true, true)], false);
    let a = b"first!";
    let b = b"second";
    let file_a = fixture.file("first", a);
    let file_b = fixture.file("second", b);
    let meta_a = metadata(a);
    let meta_b = metadata(b);
    let same = key(DOMAIN, CacheClass::Sstate, "race-same");
    let (left, right) = tokio::join!(
        fixture.client.create(&same, &meta_a, &both, &file_a),
        fixture.client.create(&same, &meta_a, &both, &file_a),
    );
    assert!(matches!(
        (left, right),
        (
            Ok(CacheCreation::Created),
            Ok(CacheCreation::AlreadyPresent)
        ) | (
            Ok(CacheCreation::AlreadyPresent),
            Ok(CacheCreation::Created)
        )
    ));
    assert_read(&fixture, &same, &meta_a, &both, a).await;

    let different = key(DOMAIN, CacheClass::Sstate, "race-different");
    let (left, right) = tokio::join!(
        fixture.client.create(&different, &meta_a, &both, &file_a),
        fixture.client.create(&different, &meta_b, &both, &file_b),
    );
    match (left, right) {
        (Ok(CacheCreation::Created), Err(CacheError::Conflict)) => {
            assert_read(&fixture, &different, &meta_a, &both, a).await;
        }
        (Err(CacheError::Conflict), Ok(CacheCreation::Created)) => {
            assert_read(&fixture, &different, &meta_b, &both, b).await;
        }
        pair => panic!("unexpected create outcomes: {pair:?}"),
    }

    let absent = key(DOMAIN, CacheClass::Sstate, "invalid");
    assert!(matches!(
        fixture
            .client
            .create(&absent, &meta_b, &both, &file_a)
            .await,
        Err(CacheError::Transfer(DataPlaneError::DigestMismatch))
    ));
    assert!(matches!(
        fixture
            .client
            .read(&absent, &meta_b.sha256, &both, &mut Vec::new())
            .await,
        Err(CacheError::Transfer(DataPlaneError::NotFound))
    ));
    let corrupt = key(DOMAIN, CacheClass::Sstate, "corrupt");
    fixture
        .client
        .create(&corrupt, &meta_a, &both, &file_a)
        .await
        .expect("stored correct digest");
    assert!(matches!(
        fixture
            .client
            .create(&corrupt, &meta_a, &both, &file_b)
            .await,
        Err(CacheError::Transfer(DataPlaneError::DigestMismatch))
    ));
    assert!(matches!(
        fixture
            .client
            .read(&corrupt, &meta_a.sha256, &both, &mut Vec::new())
            .await,
        Err(CacheError::Transfer(DataPlaneError::DigestMismatch))
    ));
}

#[tokio::test]
async fn malformed_server_keys_and_nonconditional_put_are_rejected() {
    let fixture = Fixture::start(Protocol::Http1).await;
    let token = capability(&[(DOMAIN, true, true)], false);
    for (tail, expected) in [
        ("017/sstate/object", StatusCode::BAD_REQUEST),
        ("17/unknown/object", StatusCode::BAD_REQUEST),
        ("17/plan/dir%2f..%2fobject", StatusCode::BAD_REQUEST),
        ("17/sstate/object", StatusCode::PRECONDITION_REQUIRED),
    ] {
        let response = fixture
            .raw
            .put(format!("{}/v1/cache/{tail}", fixture.origin))
            .bearer_auth(token.as_str())
            .body("test")
            .send()
            .await
            .expect("protocol rejection");
        assert_eq!(response.status(), expected, "{tail}");
    }
    let response = fixture
        .raw
        .get(format!(
            "{}/v1/cache/{DOMAIN}/sstate/object",
            fixture.origin
        ))
        .send()
        .await
        .expect("missing credential rejection");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.version(), Protocol::Http1.version());
    assert!(response.headers().contains_key(header::WWW_AUTHENTICATE));
}

#[tokio::test]
async fn bbserv_uses_tls_http1_upgrade_and_exposes_the_raw_stream() {
    let fixture = Fixture::start(Protocol::H2).await;
    let token = capability(&[(DOMAIN, true, false), (ANCESTOR, true, false)], false);
    let foreign = capability(&[(ANCESTOR, true, true)], false);
    assert!(matches!(
        fixture
            .client
            .connect_bbserv(DOMAIN, BbservService::Hashequiv, &foreign)
            .await,
        Err(CacheError::Transfer(DataPlaneError::Forbidden))
    ));
    assert!(matches!(
        fixture
            .client
            .connect_bbserv(ANCESTOR, BbservService::Hashequiv, &token)
            .await,
        Err(CacheError::Transfer(DataPlaneError::Protocol))
    ));
    for (service, banner) in [
        (BbservService::Hashequiv, b"hashequiv".as_slice()),
        (BbservService::Prserv, b"prserv"),
    ] {
        let stream = fixture
            .client
            .connect_bbserv(DOMAIN, service, &token)
            .await
            .expect("authenticated Upgrade");
        assert_bbserv_round_trip(stream, banner).await;
    }
}

#[tokio::test]
async fn planner_bbserv_upgrades_exact_routes_over_same_origin_https() {
    let fixture = Fixture::start(Protocol::H2).await;
    let planner = fixture.planner();
    let credential = ServiceToken::new(fixture.file("planner-token", PLANNER_TOKEN.as_bytes()));
    let deadline = UNIX_EPOCH + PLANNER_DEADLINE;

    let hashserv = planner
        .connect_hashserv(DOMAIN, deadline, &credential)
        .await
        .expect("authenticated hashequiv Upgrade");
    assert_bbserv_round_trip(hashserv, b"hashequiv").await;

    let prserv = planner
        .connect_prserv(DOMAIN, deadline, &credential)
        .await
        .expect("authenticated prserv Upgrade");
    assert_bbserv_round_trip(prserv, b"prserv").await;
}

#[tokio::test]
async fn planner_prserv_rejects_invalid_domain_http_errors_and_malformed_upgrade() {
    let fixture = Fixture::start(Protocol::H2).await;
    let planner = fixture.planner();
    let credential = ServiceToken::new(fixture.file("planner-token", PLANNER_TOKEN.as_bytes()));
    let foreign = ServiceToken::new(fixture.file("fetch-token", FETCH_TOKEN.as_bytes()));
    let deadline = UNIX_EPOCH + PLANNER_DEADLINE;

    for domain in [0, -1] {
        assert!(matches!(
            planner.connect_prserv(domain, deadline, &credential).await,
            Err(CacheError::Transfer(DataPlaneError::Protocol))
        ));
    }
    assert!(matches!(
        planner.connect_prserv(DOMAIN, deadline, &foreign).await,
        Err(CacheError::Transfer(DataPlaneError::Forbidden))
    ));
    assert!(matches!(
        planner
            .connect_prserv(ANCESTOR, deadline, &credential)
            .await,
        Err(CacheError::Transfer(DataPlaneError::Protocol))
    ));
}

async fn assert_bbserv_round_trip(mut stream: reqwest::Upgraded, banner: &[u8]) {
    timeout(Duration::from_secs(2), async {
        let mut bytes = [0; 9];
        let received = &mut bytes[..banner.len()];
        stream.read_exact(received).await.expect("receive banner");
        assert_eq!(received, banner);
        stream.write_all(b"ping").await.expect("send raw data");
        stream
            .read_exact(&mut bytes[..4])
            .await
            .expect("receive echo");
        assert_eq!(&bytes[..4], b"ping");
    })
    .await
    .expect("raw stream round trip");
}
