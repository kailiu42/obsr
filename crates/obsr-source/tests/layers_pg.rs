mod support;

use std::convert::Infallible;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use axum::response::Response;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::{Stream, TryStreamExt as _, stream};
use obsr_config::components::LayerLimitsConfig;
use obsr_db::lease::Attempt;
use obsr_db::pool::Db;
use obsr_db::source::meta_revisions::{
    MetaOwner, MetaRevisionRepository, NewMetaRevision, PgMetaRevisions,
};
use obsr_db::source::packages::{
    DevelopmentPackage, PackageMetaSpec, PackageRepository, PgPackages,
};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::source::scm::queue::{PgScmQueue, ScmClaim};
use obsr_db::source::scm::{self, ScmState};
use obsr_db::storage::{NewStorageShard, ShardDefault, ShardKind};
use obsr_db::testing::TestDb;
use obsr_db::yocto::{layers, projects};
use obsr_filestore::{MIN_GC_GRACE, Volume, VolumeIdentity, VolumeOptions};
use obsr_model::scm::ScmUrl;
use obsr_model::types::Sha256;
use obsr_model::yocto::{YoctoPackageKind, YoctoRole};
use obsr_proto::capability::{CapabilityKeyring, CapabilitySigner, CapabilityToken};
use obsr_proto::dataplane::INVALID_TOKEN_CHALLENGE;
use obsr_proto::worker::v1::{CapabilityClaims, LayerGrant};
use obsr_source::placement::PgShardCatalog;
use obsr_source::srcstore::{SrcstoreState, router};
use obsr_storage_client::layer_tree::{LayerBlobSource, LayerCache};
use obsr_storage_client::server::auth::{
    AuthError, RunnerTokenVerifier, RunnerVerification, ServiceTokenVerifier, Verification,
};
use obsr_storage_client::v1::ErrorBody;
use obsr_storage_client::v1::layers::{
    LayerEntry, LayerEntryKind, LayerFinish, LayerManifest, LayerMissing, LayerRejection,
    LayerTree, LayerUpload, TreePath,
};
use obsr_storage_client::{ShardCatalog, ShardId};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256 as Hasher};
use sqlx::PgPool;
use tower::ServiceExt as _;

use support::{SERVICE_TOKEN, authenticator, register};

const PROJECT: &str = "LayerTest";
const URL: &str = "https://git.example.invalid/meta.git?subdir=meta#main";
const RUNNER: &str = "system:serviceaccount:test:obsr-service-runner";
const RUNNER_TOKEN: &str = "layer-test-runner";
const OTHER_RUNNER_TOKEN: &str = "layer-test-other-runner";
const PLANNER_TOKEN: &str = "layer-test-planner";
const LEASE: Duration = Duration::from_secs(180);
const LAYOUT: &[u8] = b"BBFILE_COLLECTIONS += 'test'\n";
const FIRST_FILE: &[u8] = b"original recipe\n";
const NEXT_FILE: &[u8] = b"updated recipe\n";

struct RunnerTokens;

impl RunnerTokenVerifier for RunnerTokens {
    fn verify_runner<'a>(&'a self, bearer: &'a str) -> RunnerVerification<'a> {
        Box::pin(async move {
            match bearer {
                RUNNER_TOKEN => Ok(Arc::from(RUNNER)),
                OTHER_RUNNER_TOKEN => {
                    Ok(Arc::from("system:serviceaccount:other:obsr-service-runner"))
                }
                SERVICE_TOKEN => Err(AuthError::Forbidden),
                _ => Err(AuthError::InvalidToken),
            }
        })
    }
}

struct PlannerToken;

impl ServiceTokenVerifier for PlannerToken {
    fn verify<'a>(&'a self, bearer: &'a str) -> Verification<'a> {
        Box::pin(async move {
            if bearer == PLANNER_TOKEN {
                Ok(())
            } else {
                Err(AuthError::InvalidToken)
            }
        })
    }
}

struct Fixture {
    pg: TestDb,
    project: i64,
    root: tempfile::TempDir,
    state: SrcstoreState,
    app: Router,
    worker: CapabilityToken,
}

impl Fixture {
    async fn start() -> Self {
        let pg = TestDb::start().await;
        let shard = register(
            pg.db(),
            shard(ShardKind::Src, "main", ShardDefault::Promote),
        )
        .await;
        register(
            pg.db(),
            self::shard(ShardKind::Repo, "main", ShardDefault::Promote),
        )
        .await;
        let project = create_layer_project(pg.db().pool(), PROJECT, YoctoRole::Layer, URL).await;
        let root = tempfile::tempdir().expect("temporary layer shard");
        let (keys, worker) = worker_credentials(Vec::new(), unix_time() + LEASE.as_secs());
        let shard = ShardId(shard.id);
        let state = open_state(pg.db(), shard, root.path(), keys).await;
        let app = router(state.clone());
        Self {
            pg,
            project,
            root,
            state,
            app,
            worker,
        }
    }

    fn pool(&self) -> &PgPool {
        self.pg.db().pool()
    }

    async fn close(self) {
        self.pg.close().await;
    }

    async fn claim(&self) -> ScmClaim {
        PgScmQueue::new(self.pg.db())
            .claim(1, LEASE, RUNNER)
            .await
            .expect("claim SCM sync")
            .pop()
            .expect("pending SCM source")
    }

    async fn schedule(&self) -> ScmClaim {
        let mut tx = self.pool().begin().await.expect("begin resync");
        scm::request_sync(&mut tx, self.project, None)
            .await
            .expect("schedule layer resync");
        tx.commit().await.expect("publish resync");
        self.claim().await
    }

    async fn live_packages(&self) -> Vec<(String, i64)> {
        sqlx::query_as(
            "SELECT name, id FROM packages WHERE project_id = $1 AND deleted_at IS NULL ORDER BY name",
        )
        .bind(self.project)
        .fetch_all(self.pool())
        .await
        .expect("read live recipe packages")
    }

    async fn database_state(&self) -> Value {
        sqlx::query_scalar(
            "SELECT jsonb_build_object(
               'sources', (SELECT jsonb_agg(s ORDER BY s.id) FROM scm_sources s),
               'projects', (SELECT jsonb_agg(p ORDER BY p.project_id) FROM yocto_projects p),
               'snapshots', (SELECT jsonb_agg(s ORDER BY s.id) FROM yocto_layer_snapshots s),
               'entries', (SELECT jsonb_agg(e ORDER BY e.snapshot_id, e.path) FROM yocto_layer_entries e),
               'packages', (SELECT jsonb_agg(p ORDER BY p.id) FROM packages p),
               'history', (SELECT jsonb_agg(m ORDER BY m.id) FROM meta_revisions m),
               'meta_files', (SELECT jsonb_agg(f ORDER BY f.meta_revision_id, f.name) FROM meta_revision_files f),
               'outbox', (SELECT jsonb_agg(e ORDER BY e.id) FROM events e)
             )",
        )
        .fetch_one(self.pool())
        .await
        .expect("read projection, outbox, metadata history and complete lease state")
    }

    async fn negotiate(&self, claim: &ScmClaim, upload: &LayerUpload) -> Vec<Sha256> {
        json_response::<LayerMissing>(
            post(&self.app, claim, "negotiate", RUNNER_TOKEN, upload).await,
            StatusCode::OK,
        )
        .await
        .missing
    }

    async fn finish(&self, claim: &ScmClaim, upload: &LayerUpload) -> LayerFinish {
        json_response(
            post(&self.app, claim, "finish", RUNNER_TOKEN, upload).await,
            StatusCode::OK,
        )
        .await
    }

    async fn upload(&self, claim: &ScmClaim, bytes: &'static [u8]) {
        let response = put(&self.app, claim, RUNNER_TOKEN, &sha256(bytes), bytes).await;
        let status = response.status();
        assert!(
            status.is_success(),
            "upload {status}: {:?}",
            body(response).await
        );
    }

    fn object(&self, area: &str, digest: &Sha256) -> PathBuf {
        self.root
            .path()
            .join("layers")
            .join(area)
            .join(digest.as_str())
    }

    async fn snapshot(&self, id: i64) -> layers::LayerSnapshot {
        let mut conn = self.pool().acquire().await.expect("snapshot connection");
        layers::by_id(&mut conn, self.project, id)
            .await
            .expect("load snapshot")
            .expect("snapshot exists")
    }
}

async fn create_layer_project(pool: &PgPool, project: &str, role: YoctoRole, url: &str) -> i64 {
    let mut tx = pool.begin().await.expect("begin layer fixture");
    let project = PgProjects
        .create(&mut tx, &project.parse().expect("layer project name"))
        .await
        .expect("create layer project");
    projects::install_role(&mut tx, project.id, role)
        .await
        .expect("install layer role");
    scm::set_source(
        &mut tx,
        project.id,
        None,
        &ScmUrl::parse(url).expect("valid SCM URL"),
    )
    .await
    .expect("register layer source");
    tx.commit().await.expect("publish layer fixture");
    project.id
}

fn shard(kind: ShardKind, name: &'static str, default: ShardDefault) -> NewStorageShard<'static> {
    NewStorageShard {
        kind,
        name,
        internal_url: "http://storage.test",
        external_url: "https://storage.test/worker/",
        default,
    }
}

async fn open_state(
    db: &Db,
    shard: ShardId,
    root: &Path,
    keys: CapabilityKeyring,
) -> SrcstoreState {
    let endpoint = PgShardCatalog::new(db.clone())
        .endpoints()
        .await
        .expect("list shard endpoints")
        .into_iter()
        .find(|endpoint| endpoint.id == shard)
        .expect("test shard endpoint");
    let volume = Volume::open(
        root,
        VolumeIdentity::new("src", shard.0),
        VolumeOptions::default(),
    )
    .await
    .expect("open layer storage volume");
    SrcstoreState::new(
        volume,
        &endpoint,
        db.clone(),
        authenticator(keys)
            .with_runner(RunnerTokens)
            .with_planner_service(PlannerToken),
    )
    .expect("layer storage state")
}

struct GitFixture(tempfile::TempDir);

impl GitFixture {
    fn new(object_format: &str) -> Self {
        let repo = Self(tempfile::tempdir().expect("temporary Git fixture"));
        repo.git(&[
            "init",
            "-q",
            "--template=",
            &format!("--object-format={object_format}"),
        ]);
        repo
    }

    fn git(&self, args: &[&str]) -> Vec<u8> {
        let output = Command::new("git")
            .current_dir(self.0.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .env("GIT_AUTHOR_DATE", "1700000000 +0000")
            .env("GIT_COMMITTER_DATE", "1700000000 +0000")
            .args(args)
            .output()
            .expect("run Git against local fixture");
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }

    fn file(&self, path: &str, bytes: &[u8]) {
        let path = self.0.path().join(path);
        fs::create_dir_all(path.parent().expect("file parent"))
            .expect("create Git fixture directories");
        fs::write(path, bytes).expect("write Git fixture file");
    }

    fn commit(&self, subject: &str, mut entries: Vec<LayerEntry>) -> LayerUpload {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-qm", subject]);
        let commit_sha = String::from_utf8(self.git(&["rev-parse", "HEAD"]))
            .expect("ASCII Git OID")
            .trim()
            .to_owned();
        let commit = self.git(&["cat-file", "commit", &commit_sha]);
        entries.sort_unstable_by(|left, right| left.path.cmp(&right.path));
        LayerUpload {
            commit_sha,
            commit,
            manifest: LayerManifest {
                version: 1,
                entries,
            },
        }
    }
}

fn sha256(bytes: &[u8]) -> Sha256 {
    let mut hex = String::with_capacity(64);
    for byte in Hasher::digest(bytes).iter() {
        write!(hex, "{byte:02x}").expect("format SHA-256 byte");
    }
    Sha256::try_from(hex).expect("SHA-256 content identity")
}

fn tree_path(path: &str) -> TreePath {
    TreePath::parse(path).expect("valid fixture tree path")
}

fn file(path: &str, bytes: &[u8]) -> LayerEntry {
    LayerEntry {
        path: tree_path(path),
        kind: LayerEntryKind::File {
            sha256: sha256(bytes),
            size: bytes.len() as u64,
        },
    }
}

fn link(path: &str, target: &str) -> LayerEntry {
    LayerEntry {
        path: tree_path(path),
        kind: LayerEntryKind::Symlink {
            target: target.to_owned(),
        },
    }
}

fn write_files(repo: &GitFixture, files: &[(&str, &[u8])]) -> Vec<LayerEntry> {
    files
        .iter()
        .map(|(path, bytes)| {
            repo.file(path, bytes);
            file(path, bytes)
        })
        .collect()
}

fn attempt(claim: &ScmClaim, operation: &str) -> String {
    format!(
        "/v1/runner/layers/{}/{}/{operation}",
        claim.id,
        claim.attempt.number()
    )
}

async fn send(app: &Router, request: Request<Body>) -> Response {
    app.clone()
        .oneshot(request)
        .await
        .expect("serve in-process source HTTP")
}

fn request(method: Method, path: &str, token: &str) -> axum::http::request::Builder {
    Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
}

async fn post(
    app: &Router,
    claim: &ScmClaim,
    operation: &str,
    token: &str,
    value: &impl serde::Serialize,
) -> Response {
    send(
        app,
        request(Method::POST, &attempt(claim, operation), token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(value).expect("serialize layer request"),
            ))
            .expect("build layer request"),
    )
    .await
}

async fn put(
    app: &Router,
    claim: &ScmClaim,
    token: &str,
    digest: &Sha256,
    bytes: &'static [u8],
) -> Response {
    send(
        app,
        request(
            Method::PUT,
            &attempt(claim, &format!("blobs/{digest}")),
            token,
        )
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(bytes))
        .expect("build layer blob request"),
    )
    .await
}

async fn get(app: &Router, path: &str) -> Response {
    get_with_token(app, path, SERVICE_TOKEN).await
}

async fn get_with_token(app: &Router, path: &str, token: &str) -> Response {
    send(
        app,
        request(Method::GET, path, token)
            .body(Body::empty())
            .expect("build layer GET request"),
    )
    .await
}

async fn body(response: Response) -> bytes::Bytes {
    to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("read layer HTTP response")
}

async fn json_response<T: DeserializeOwned>(response: Response, expected: StatusCode) -> T {
    let status = response.status();
    let bytes = body(response).await;
    assert_eq!(status, expected, "{}", String::from_utf8_lossy(&bytes));
    serde_json::from_slice(&bytes).expect("layer response JSON")
}

async fn rejected(response: Response, expected: &str) {
    let status = match expected {
        "forbidden" => StatusCode::FORBIDDEN,
        "lease_lost" | "project_locked" => StatusCode::CONFLICT,
        "misdirected" => StatusCode::MISDIRECTED_REQUEST,
        "limit_exceeded" => StatusCode::PAYLOAD_TOO_LARGE,
        _ => StatusCode::UNPROCESSABLE_ENTITY,
    };
    let error: ErrorBody = json_response(response, status).await;
    assert_eq!(error.error, expected, "{status}: {}", error.message);
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time since epoch")
        .as_secs()
}

fn worker_credentials(
    layers: Vec<LayerGrant>,
    not_after: u64,
) -> (CapabilityKeyring, CapabilityToken) {
    const KID: &str = "fixture";
    // RFC 8410 Ed25519 test fixture, shared with srcstore_http.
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
    let signer = CapabilitySigner::from_pkcs8_pem(KID, &pem).expect("fixture signing key");
    let keys = CapabilityKeyring::from_pem_entries([(
        KID,
        concat!(
            "-----BEGIN PUBLIC KEY-----\n",
            "MCowBQYDK2VwAyEAA6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=\n",
            "-----END PUBLIC KEY-----\n",
        ),
    )])
    .expect("fixture keyring");
    let worker = signer
        .issue(&CapabilityClaims {
            job_id: 1,
            attempt: 1,
            lease_id: 1,
            worker_id: "worker-test".into(),
            issued_at: not_after - LEASE.as_secs(),
            not_after,
            layers,
            ..CapabilityClaims::default()
        })
        .expect("issue fixture worker capability");
    (keys, worker)
}

#[tokio::test]
async fn worker_reads_granted_layer_and_bitbake_snapshots() {
    const BITBAKE_PROJECT: &str = "BitBakeTest";
    const BITBAKE_FILE: &[u8] = b"fixture bitbake\n";
    let fixture = Fixture::start().await;
    let repo = GitFixture::new("sha1");
    let files = [
        ("meta/conf/layer.conf", LAYOUT),
        ("meta/recipes/test_1.bb", FIRST_FILE),
    ];
    let layer = repo.commit("layer snapshot", write_files(&repo, &files));
    let claim = fixture.claim().await;
    for (_, bytes) in files {
        fixture.upload(&claim, bytes).await;
    }
    let layer_id = fixture.finish(&claim, &layer).await.snapshot_id;

    let bitbake_project = create_layer_project(
        fixture.pool(),
        BITBAKE_PROJECT,
        YoctoRole::Bitbake,
        "https://git.example.invalid/bitbake.git#main",
    )
    .await;
    let repo = GitFixture::new("sha1");
    let bitbake = repo.commit(
        "bitbake snapshot",
        write_files(&repo, &[("bin/bitbake", BITBAKE_FILE)]),
    );
    let claim = fixture.claim().await;
    assert_eq!(claim.item.project_id, bitbake_project);
    fixture.upload(&claim, BITBAKE_FILE).await;
    let bitbake_id = fixture.finish(&claim, &bitbake).await.snapshot_id;

    let grants = vec![
        LayerGrant {
            project: PROJECT.into(),
            snapshot_id: layer_id,
        },
        LayerGrant {
            project: BITBAKE_PROJECT.into(),
            snapshot_id: bitbake_id,
        },
    ];
    let now = unix_time();
    let (_, worker) = worker_credentials(grants.clone(), now + LEASE.as_secs());
    let (_, expired) = worker_credentials(grants, now - 120);
    let token = worker.as_str();
    let (payload, signature) = token.rsplit_once('.').expect("signed token");
    let replacement = if signature.starts_with('A') { 'B' } else { 'A' };
    let tampered = format!("{payload}.{replacement}{}", &signature[1..]);

    let scratch = tempfile::tempdir().expect("temporary worker layer cache");
    let cache = LayerCache::open(scratch.path())
        .await
        .expect("open worker layer cache");
    let downloads = AtomicUsize::new(0);
    for (project, id, upload, entry, bytes) in [
        (
            PROJECT,
            layer_id,
            &layer,
            "meta/recipes/test_1.bb",
            FIRST_FILE,
        ),
        (
            BITBAKE_PROJECT,
            bitbake_id,
            &bitbake,
            "bin/bitbake",
            BITBAKE_FILE,
        ),
    ] {
        for prefix in ["", "/worker"] {
            let base = format!("{prefix}/v1/layers/{project}/{id}");
            let manifest = assert_layer_reads(&fixture.app, &base, token, bytes).await;
            assert_eq!(manifest, upload.manifest);
            if !prefix.is_empty() {
                let tree = cache
                    .assemble(
                        manifest,
                        &HttpBlobs {
                            app: &fixture.app,
                            snapshot: &base,
                            token,
                            downloads: &downloads,
                        },
                    )
                    .await
                    .expect("assemble a worker-authorized snapshot");
                assert_eq!(
                    fs::read(tree.path().join(entry)).expect("cached file"),
                    bytes
                );
            }
        }
    }
    assert_eq!(downloads.load(Ordering::Relaxed), 3);

    let digest = sha256(FIRST_FILE);
    let outsider = sha256(BITBAKE_FILE);
    for prefix in ["", "/worker"] {
        let base = format!("{prefix}/v1/layers/{PROJECT}/{layer_id}");
        for path in [format!("{base}/manifest"), format!("{base}/blobs/{digest}")] {
            rejected(
                get_with_token(&fixture.app, &path, fixture.worker.as_str()).await,
                "forbidden",
            )
            .await;
            if !prefix.is_empty() {
                rejected(get(&fixture.app, &path).await, "forbidden").await;
            }
            for invalid in [expired.as_str(), tampered.as_str()] {
                let response = get_with_token(&fixture.app, &path, invalid).await;
                assert_eq!(
                    response.headers()[header::WWW_AUTHENTICATE],
                    INVALID_TOKEN_CHALLENGE
                );
                let error: ErrorBody = json_response(response, StatusCode::UNAUTHORIZED).await;
                assert_eq!(error.error, "invalid_token");
            }
        }
        for (project, id) in [(PROJECT, i64::MAX), (BITBAKE_PROJECT, layer_id)] {
            let base = format!("{prefix}/v1/layers/{project}/{id}");
            for suffix in ["manifest".to_owned(), format!("blobs/{digest}")] {
                rejected(
                    get_with_token(&fixture.app, &format!("{base}/{suffix}"), token).await,
                    "forbidden",
                )
                .await;
            }
        }
        let error: ErrorBody = json_response(
            get_with_token(&fixture.app, &format!("{base}/blobs/{outsider}"), token).await,
            StatusCode::NOT_FOUND,
        )
        .await;
        assert_eq!(error.error, "blob_not_found");
    }

    for path in [
        format!("/v1/layers/{PROJECT}/{layer_id}/tree?path="),
        format!("/v1/layers/{PROJECT}/{layer_id}/file?path=recipes/test_1.bb"),
        format!("/v1/layers/{PROJECT}/diff?from={layer_id}&to={layer_id}"),
    ] {
        rejected(
            get_with_token(&fixture.app, &path, token).await,
            "forbidden",
        )
        .await;
        assert_eq!(
            get_with_token(&fixture.app, &format!("/worker{path}"), token)
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
    }
    fixture.close().await;
}

#[tokio::test]
async fn planner_reads_only_internal_layer_manifest_and_blob() {
    let fixture = Fixture::start().await;
    let repo = GitFixture::new("sha1");
    let files = [
        ("meta/conf/layer.conf", LAYOUT),
        ("meta/recipes/test_1.bb", FIRST_FILE),
    ];
    let upload = repo.commit("planner layer snapshot", write_files(&repo, &files));
    let claim = fixture.claim().await;
    for (_, bytes) in files {
        fixture.upload(&claim, bytes).await;
    }
    let id = fixture.finish(&claim, &upload).await.snapshot_id;
    let base = format!("/v1/layers/{PROJECT}/{id}");
    for token in [PLANNER_TOKEN, SERVICE_TOKEN] {
        let manifest = assert_layer_reads(&fixture.app, &base, token, FIRST_FILE).await;
        assert_eq!(manifest, upload.manifest);
    }

    let digest = sha256(FIRST_FILE);
    for (method, path) in [
        (Method::GET, format!("{base}/tree?path=")),
        (Method::GET, format!("{base}/file?path=recipes/test_1.bb")),
        (
            Method::GET,
            format!("/v1/layers/{PROJECT}/diff?from={id}&to={id}"),
        ),
        (Method::PUT, format!("/v1/src/{PROJECT}/test/recipe")),
        (Method::POST, format!("/v1/package/{PROJECT}/test/commit")),
        (Method::GET, "/v1/shard".into()),
        (Method::POST, attempt(&claim, "negotiate")),
        (Method::PUT, attempt(&claim, &format!("blobs/{digest}"))),
        (Method::GET, format!("/worker{base}/manifest")),
        (Method::GET, format!("/worker{base}/blobs/{digest}")),
        (Method::HEAD, format!("/worker{base}/blobs/{digest}")),
    ] {
        let response = send(
            &fixture.app,
            request(method.clone(), &path, PLANNER_TOKEN)
                .body(Body::empty())
                .expect("build planner request"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {path}");
    }
    fixture.close().await;
}

async fn assert_layer_reads(app: &Router, base: &str, token: &str, bytes: &[u8]) -> LayerManifest {
    let manifest = json_response(
        get_with_token(app, &format!("{base}/manifest"), token).await,
        StatusCode::OK,
    )
    .await;
    let blob = format!("{base}/blobs/{}", sha256(bytes));
    let response = get_with_token(app, &blob, token).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(&body(response).await[..], bytes);

    let response = send(
        app,
        request(Method::GET, &blob, token)
            .header(header::RANGE, "bytes=0-3")
            .body(Body::empty())
            .expect("build ranged layer blob request"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        response.headers()[header::CONTENT_RANGE]
            .to_str()
            .expect("content range"),
        format!("bytes 0-3/{}", bytes.len())
    );
    assert_eq!(&body(response).await[..], &bytes[..4]);

    let head = send(
        app,
        request(Method::HEAD, &blob, token)
            .body(Body::empty())
            .expect("build layer blob HEAD request"),
    )
    .await;
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(
        head.headers()[header::CONTENT_LENGTH]
            .to_str()
            .expect("content length"),
        bytes.len().to_string()
    );
    assert!(body(head).await.is_empty());
    manifest
}

#[tokio::test]
async fn upload_projects_history_and_reads_immutable_snapshots() {
    let fixture = Fixture::start().await;
    let repo = GitFixture::new("sha1");
    let mut files: Vec<(&str, &'static [u8])> = vec![
        ("meta/conf/layer.conf", LAYOUT),
        ("meta/r/busybox_1.bb", FIRST_FILE),
        ("meta/r/busybox_2.bb", b"another version\n"),
        ("meta/r/local_%.bbappend", b"append only\n"),
        ("meta/r/linux-yocto%.bbappend", b"without an underscore\n"),
        ("meta/r/gone_.bb", b"delete me\n"),
        ("meta/r/-invalid_1.bb", b"invalid package name\n"),
        ("meta/lib/example.bb", b"template, not a recipe\n"),
        ("meta/classes-global/example.bb", b"class, not a recipe\n"),
        ("outside/hidden.bb", b"outside layer\n"),
    ];
    let mut entries = write_files(&repo, &files);
    symlink("../outside/hidden.bb", repo.0.path().join("meta/link"))
        .expect("create in-repo symlink");
    entries.push(link("meta/link", "../outside/hidden.bb"));
    let first = repo.commit("initial snapshot", entries);
    let claim = fixture.claim().await;
    let mut expected: Vec<_> = files.iter().map(|(_, bytes)| sha256(bytes)).collect();
    let mut missing = fixture.negotiate(&claim, &first).await;
    expected.sort_unstable();
    missing.sort_unstable();
    assert_eq!(missing, expected);
    for (_, bytes) in &files {
        fixture.upload(&claim, bytes).await;
    }
    assert!(fixture.negotiate(&claim, &first).await.is_empty());
    let first_result = fixture.finish(&claim, &first).await;
    assert_eq!(first_result.skipped, [tree_path("meta/r/-invalid_1.bb")]);
    let first_id = first_result.snapshot_id;
    let original = fixture.live_packages().await;
    assert_eq!(
        names(&original),
        ["busybox", "gone", "linux-yocto", "local"]
    );
    let mut conn = fixture
        .pool()
        .acquire()
        .await
        .expect("read first projection");
    let first_entries = layers::entries(&mut conn, fixture.project, first_id)
        .await
        .expect("read immutable first recipe set");
    let projected: Vec<_> = first_entries
        .iter()
        .map(|entry| {
            (
                entry.path.as_str(),
                entry.package_name.as_str(),
                entry.kind,
                entry.version.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        projected,
        [
            (
                "r/busybox_1.bb",
                "busybox",
                YoctoPackageKind::Recipe,
                Some("1")
            ),
            (
                "r/busybox_2.bb",
                "busybox",
                YoctoPackageKind::Recipe,
                Some("2")
            ),
            ("r/gone_.bb", "gone", YoctoPackageKind::Recipe, None),
            (
                "r/linux-yocto%.bbappend",
                "linux-yocto",
                YoctoPackageKind::Append,
                None
            ),
            (
                "r/local_%.bbappend",
                "local",
                YoctoPackageKind::Append,
                Some("%")
            ),
        ]
    );
    let managed = scm::find_source(&mut conn, fixture.project, None)
        .await
        .expect("read settled SCM source")
        .expect("registered source");
    assert_eq!(managed.state, ScmState::Idle);
    assert_eq!(
        managed
            .current_commit
            .expect("settled layer source has a commit")
            .as_str(),
        first.commit_sha
    );
    drop(conn);
    let consumer = create_referrer(&fixture).await;
    let claim = fixture.schedule().await;

    // A rename preserves a blob, while a change of contents needs one new transfer.
    fs::rename(
        repo.0.path().join("meta/r/local_%.bbappend"),
        repo.0.path().join("meta/r/renamed_%.bbappend"),
    )
    .expect("rename append in Git snapshot");
    fs::remove_file(repo.0.path().join("meta/r/gone_.bb"))
        .expect("delete recipe from Git snapshot");
    files.retain(|(path, _)| *path != "meta/r/gone_.bb");
    for (path, bytes) in &mut files {
        match *path {
            "meta/r/busybox_1.bb" => *bytes = NEXT_FILE,
            "meta/r/local_%.bbappend" => *path = "meta/r/renamed_%.bbappend",
            _ => {}
        }
    }
    let mut entries = write_files(&repo, &files);
    entries.push(link("meta/link", "../outside/hidden.bb"));
    let next = repo.commit("rename, delete and change", entries);
    let expected = [sha256(NEXT_FILE)];
    let baseline = fixture.database_state().await;
    assert_eq!(fixture.negotiate(&claim, &next).await, expected);
    let retry: LayerMissing = json_response(
        post(&fixture.app, &claim, "finish", RUNNER_TOKEN, &next).await,
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(retry.missing, expected);
    assert_eq!(
        fixture.database_state().await,
        baseline,
        "missing blobs must leave the lease usable"
    );
    fixture.upload(&claim, NEXT_FILE).await;
    fixture.upload(&claim, NEXT_FILE).await;

    sqlx::raw_sql(
        "CREATE FUNCTION reject_detach_event() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN RAISE EXCEPTION 'fixture rejected detach event'; END
         $$;
         CREATE TRIGGER reject_detach_event BEFORE INSERT ON events
         FOR EACH ROW WHEN (NEW.kind = 'source.changed') EXECUTE FUNCTION reject_detach_event();",
    )
    .execute(fixture.pool())
    .await
    .expect("make detach event insertion fail");
    let failed = post(&fixture.app, &claim, "finish", RUNNER_TOKEN, &next).await;
    assert!(
        failed.status().is_server_error(),
        "outbox failure: {:?}",
        body(failed).await
    );
    assert_eq!(
        fixture.database_state().await,
        baseline,
        "projection, detach and lease must roll back together"
    );
    sqlx::query("DROP TRIGGER reject_detach_event ON events")
        .execute(fixture.pool())
        .await
        .expect("permit detach event insertion");

    let next_id = fixture.finish(&claim, &next).await.snapshot_id;
    assert_ne!(first_id, next_id);
    let advanced = fixture.live_packages().await;
    assert_eq!(names(&advanced), ["busybox", "linux-yocto", "renamed"]);
    assert_eq!(
        original[0], advanced[0],
        "unaffected package keeps its identity"
    );
    assert_detached(&fixture, consumer, next_id).await;
    assert_historical_reads(&fixture, &first, first_id, next_id).await;

    rejected(
        post(&fixture.app, &claim, "finish", RUNNER_TOKEN, &next).await,
        LayerRejection::LeaseLost.code(),
    )
    .await;
    let claim = fixture.schedule().await;
    assert_eq!(
        fixture.finish(&claim, &next).await.snapshot_id,
        next_id,
        "syncing the same commit does not duplicate a snapshot"
    );
    assert_eq!(fixture.live_packages().await, advanced);
    let claim = fixture.schedule().await;
    assert!(fixture.negotiate(&claim, &first).await.is_empty());
    assert_eq!(
        fixture.finish(&claim, &first).await.snapshot_id,
        first_id,
        "rewind reuses the historical snapshot"
    );
    let rewound = fixture.live_packages().await;
    assert_eq!(names(&rewound), names(&original));
    assert_eq!(rewound[0], original[0]);
    assert_ne!(
        rewound[1].1, original[1].1,
        "deleted recipe is projected as a new live package"
    );
    let mut conn = fixture
        .pool()
        .acquire()
        .await
        .expect("read rewind projection");
    assert_eq!(
        layers::entries(&mut conn, fixture.project, first_id)
            .await
            .expect("read historical snapshot entries after rewind"),
        first_entries
    );
    let snapshots: Vec<i64> =
        sqlx::query_scalar("SELECT id FROM yocto_layer_snapshots ORDER BY id")
            .fetch_all(&mut *conn)
            .await
            .expect("read immutable snapshot identities");
    assert_eq!(snapshots, [first_id, next_id]);
    let published: Vec<i64> = sqlx::query_scalar(
        "SELECT (payload->>'snapshot_id')::bigint FROM events WHERE kind = 'layer.synced' ORDER BY id",
    ).fetch_all(&mut *conn).await.expect("read layer sync outbox");
    assert_eq!(published, [first_id, next_id, next_id, first_id]);
    drop(conn);
    assert_detached(&fixture, consumer, next_id).await;
    fixture.close().await;
}

fn names(packages: &[(String, i64)]) -> Vec<&str> {
    packages.iter().map(|(name, _)| name.as_str()).collect()
}

async fn create_referrer(fixture: &Fixture) -> i64 {
    let mut tx = fixture
        .pool()
        .begin()
        .await
        .expect("begin consumer fixture");
    let project = PgProjects
        .create(
            &mut tx,
            &"Consumer".parse().expect("valid referrer project name"),
        )
        .await
        .expect("create referrer project");
    let package = PgPackages
        .create(
            &mut tx,
            project.id,
            &"app".parse().expect("valid referrer package name"),
        )
        .await
        .expect("create referrer package");
    let mut spec = PackageMetaSpec::default();
    spec.fields.title = "Independent consumer".to_owned();
    spec.fields.devel_package = Some(DevelopmentPackage {
        project: PROJECT.parse().expect("valid development project name"),
        package: "gone".parse().expect("valid development package name"),
    });
    PgPackages
        .replace_meta(&mut tx, package.id, &spec)
        .await
        .expect("record development reference");
    PgMetaRevisions.commit(&mut tx, MetaOwner::Package(package.id), NewMetaRevision {
        meta: b"<package name=\"app\" project=\"Consumer\"><title>Independent consumer</title>\
                <devel project=\"LayerTest\" package=\"gone\" /></package>",
        user_login: &"fixture".parse().expect("valid metadata author login"),
        comment: None,
        request_id: None,
    }).await.expect("record prior metadata history");
    tx.commit().await.expect("publish consumer fixture");
    package.id
}

async fn assert_detached(fixture: &Fixture, consumer: i64, snapshot: i64) {
    let mut conn = fixture
        .pool()
        .acquire()
        .await
        .expect("read detached referrer");
    let meta = PgPackages
        .load_meta(&mut conn, consumer)
        .await
        .expect("read live metadata");
    assert_eq!(meta.fields.title, "Independent consumer");
    assert!(meta.fields.devel_package.is_none());
    let history: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT r.rev, r.user_login, convert_from(f.content, 'UTF8')
         FROM meta_revisions r JOIN meta_revision_files f ON f.meta_revision_id = r.id
         WHERE r.package_id = $1 AND f.name = '_meta' ORDER BY r.rev",
    )
    .bind(consumer)
    .fetch_all(&mut *conn)
    .await
    .expect("read referrer's metadata history");
    assert_eq!(history.len(), 2);
    assert_eq!((history[0].0, history[0].1.as_str()), (1, "fixture"));
    assert!(history[0].2.contains("<devel"));
    assert_eq!((history[1].0, history[1].1.as_str()), (2, "_scmsync"));
    assert!(!history[1].2.contains("<devel"));
    assert!(history[1].2.contains("<title>Independent consumer</title>"));
    let events: Vec<(Value, bool)> = sqlx::query_as(
        "SELECT e.payload, EXISTS (
             SELECT 1 FROM events s WHERE s.kind = 'layer.synced'
               AND (s.payload->>'snapshot_id')::bigint = $1 AND s.tx_id = e.tx_id
         ) FROM events e WHERE e.kind = 'source.changed' ORDER BY e.id",
    )
    .bind(snapshot)
    .fetch_all(&mut *conn)
    .await
    .expect("read detach outbox event");
    assert_eq!(
        events,
        [(
            json!({"project": "Consumer", "package": "app", "change": "meta"}),
            true
        )],
        "one referrer meta event is atomic with layer.synced; there is no event per generated recipe"
    );
}

async fn assert_historical_reads(
    fixture: &Fixture,
    old: &LayerUpload,
    first_id: i64,
    next_id: i64,
) {
    let first = format!("/v1/layers/{PROJECT}/{first_id}");
    let next = format!("/v1/layers/{PROJECT}/{next_id}");
    let manifest: LayerManifest = json_response(
        get(&fixture.app, &format!("{first}/manifest")).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        manifest, old.manifest,
        "historical manifest still includes whole repository"
    );
    let root: LayerTree = json_response(
        get(&fixture.app, &format!("{first}/tree?path=")).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        root.entries
            .iter()
            .map(|e| e.path.as_str())
            .collect::<Vec<_>>(),
        ["classes-global", "conf", "lib", "link", "r"]
    );
    let digest = sha256(FIRST_FILE);
    let blob = format!("{first}/blobs/{digest}");
    let response = send(
        &fixture.app,
        request(Method::GET, &blob, SERVICE_TOKEN)
            .header(header::RANGE, "bytes=0-7")
            .body(Body::empty())
            .expect("build ranged layer blob request"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(response.headers()[header::CONTENT_RANGE], "bytes 0-7/16");
    assert_eq!(&body(response).await[..], b"original");
    let head = send(
        &fixture.app,
        request(Method::HEAD, &blob, SERVICE_TOKEN)
            .body(Body::empty())
            .expect("build layer blob HEAD request"),
    )
    .await;
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(head.headers()[header::CONTENT_LENGTH], "16");
    assert!(body(head).await.is_empty());
    let file = get(&fixture.app, &format!("{first}/file?path=r/busybox_1.bb")).await;
    assert_eq!(file.status(), StatusCode::OK);
    assert_eq!(&body(file).await[..], FIRST_FILE);
    let link = get(&fixture.app, &format!("{first}/file?path=link")).await;
    assert_eq!(link.status(), StatusCode::OK);
    assert_eq!(
        &body(link).await[..],
        b"../outside/hidden.bb",
        "file endpoint does not dereference links"
    );
    for (path, status, code) in [
        (
            format!("{next}/blobs/{digest}"),
            StatusCode::NOT_FOUND,
            "blob_not_found",
        ),
        (
            format!("/v1/layers/Consumer/{first_id}/manifest"),
            StatusCode::NOT_FOUND,
            "snapshot_not_found",
        ),
        (
            format!("{first}/file?path=outside/hidden.bb"),
            StatusCode::NOT_FOUND,
            "file_not_found",
        ),
        (
            format!("{first}/file?path=..%2Foutside%2Fhidden.bb"),
            StatusCode::BAD_REQUEST,
            "invalid_query",
        ),
    ] {
        let error: ErrorBody = json_response(get(&fixture.app, &path).await, status).await;
        assert_eq!(error.error, code, "{path}");
    }

    let scratch = tempfile::tempdir().expect("temporary assembled source cache");
    let cache = LayerCache::open(scratch.path())
        .await
        .expect("open assembled source cache");
    let downloads = AtomicUsize::new(0);
    let old_tree = cache
        .assemble(
            manifest,
            &HttpBlobs {
                app: &fixture.app,
                snapshot: &first,
                token: SERVICE_TOKEN,
                downloads: &downloads,
            },
        )
        .await
        .expect("assemble historical snapshot through the HTTP blob endpoint");
    let first_count = downloads.load(Ordering::Relaxed);
    assert_eq!(
        first_count, 10,
        "one transfer per distinct regular blob, no symlink transfer"
    );
    let new_manifest: LayerManifest = json_response(
        get(&fixture.app, &format!("{next}/manifest")).await,
        StatusCode::OK,
    )
    .await;
    let new_tree = cache
        .assemble(
            new_manifest,
            &HttpBlobs {
                app: &fixture.app,
                snapshot: &next,
                token: SERVICE_TOKEN,
                downloads: &downloads,
            },
        )
        .await
        .expect("assemble next snapshot from the same cache");
    assert_eq!(downloads.load(Ordering::Relaxed), first_count + 1);
    let metadata = |path: &Path| {
        let m = fs::metadata(path.join("meta/conf/layer.conf"))
            .expect("read assembled layer configuration metadata");
        (m.ino(), m.mtime(), m.mtime_nsec(), m.len())
    };
    assert_eq!(metadata(old_tree.path()), metadata(new_tree.path()));
    assert_eq!(
        fs::read(old_tree.path().join("meta/r/busybox_1.bb"))
            .expect("read original BusyBox recipe"),
        FIRST_FILE
    );
    assert_eq!(
        fs::read(new_tree.path().join("meta/r/busybox_1.bb")).expect("read updated BusyBox recipe"),
        NEXT_FILE
    );
    assert_eq!(
        fs::read(new_tree.path().join("meta/link")).expect("read through assembled layer symlink"),
        b"outside layer\n"
    );
}

struct HttpBlobs<'a> {
    app: &'a Router,
    snapshot: &'a str,
    token: &'a str,
    downloads: &'a AtomicUsize,
}

impl LayerBlobSource for HttpBlobs<'_> {
    async fn download(
        &self,
        sha256: &Sha256,
    ) -> io::Result<impl Stream<Item = io::Result<bytes::Bytes>> + Send> {
        let response = get_with_token(
            self.app,
            &format!("{}/blobs/{sha256}", self.snapshot),
            self.token,
        )
        .await;
        if response.status() != StatusCode::OK {
            return Err(io::Error::other(format!(
                "layer blob returned {}",
                response.status()
            )));
        }
        self.downloads.fetch_add(1, Ordering::Relaxed);
        Ok(response
            .into_body()
            .into_data_stream()
            .map_err(io::Error::other))
    }
}

#[tokio::test]
async fn malformed_uploads_do_not_change_the_projection_outbox_or_lease() {
    const LFS: &[u8] = b"version https://git-lfs.github.com/spec/v1\n\
        oid sha256:836677a91e89df07d0a0c725d26233d67f4bc00208f6284ca8668ff8cd1a96cf\nsize 20\n";
    let fixture = Fixture::start().await;
    let repo = GitFixture::new("sha1");
    let files = [
        ("meta/conf/layer.conf", LAYOUT),
        ("meta/r/pkg_1.bb", FIRST_FILE),
    ];
    let good = repo.commit("valid base", write_files(&repo, &files));
    let claim = fixture.claim().await;
    for (_, bytes) in files {
        fixture.upload(&claim, bytes).await;
    }
    fixture.finish(&claim, &good).await;

    let claim = fixture.schedule().await;
    let baseline = fixture.database_state().await;
    for bad in [
        "/absolute",
        "meta/../recipe",
        "meta//file",
        "meta/./file",
        "meta/.GiT/config",
        "uns\u{7f}afe",
        "",
    ] {
        let mut upload = serde_json::to_value(&good).expect("layer request JSON");
        upload["manifest"]["entries"][1]["path"] = json!(bad);
        rejected(
            post(&fixture.app, &claim, "negotiate", RUNNER_TOKEN, &upload).await,
            "unsafe_path",
        )
        .await;
        assert_eq!(
            fixture.database_state().await,
            baseline,
            "invalid path {bad:?} changed state"
        );
    }
    let mut bad = good.clone();
    bad.manifest.entries.push(LayerEntry {
        path: tree_path("module"),
        kind: LayerEntryKind::Gitlink,
    });
    let mut duplicate = good.clone();
    duplicate
        .manifest
        .entries
        .push(duplicate.manifest.entries[1].clone());
    let mut collision = good.clone();
    collision
        .manifest
        .entries
        .push(file("meta/r/pkg_1.bb/file", FIRST_FILE));
    let mut symlinks = good.clone();
    symlinks.manifest.entries.splice(
        0..0,
        [
            link("a/b/c/l2", "../../../z"),
            link("a/b/c/link", "l2/../.."),
        ],
    );
    let mut no_marker = good.clone();
    no_marker.manifest.entries.remove(0);
    let mut forged_commit = good.clone();
    forged_commit.commit.push(b'\n');
    let mut forged_tree = good.clone();
    forged_tree.manifest.entries[1] = file("meta/r/different_2.bb", FIRST_FILE);
    let mut wrong_size = good.clone();
    wrong_size.manifest.entries[1] = LayerEntry {
        path: tree_path("meta/r/pkg_1.bb"),
        kind: LayerEntryKind::File {
            sha256: sha256(FIRST_FILE),
            size: FIRST_FILE.len() as u64 - 1,
        },
    };
    let mut oversized_commit = good.clone();
    oversized_commit.commit.resize(1024 * 1024 + 1, b'x');
    let pointer = repo.commit(
        "include an LFS pointer",
        write_files(&repo, &[files[0], files[1], ("outside/pointer.bin", LFS)]),
    );
    fixture.upload(&claim, LFS).await;
    for (case, operation, upload, code) in [
        ("submodule", "negotiate", bad, "submodule"),
        ("duplicate", "negotiate", duplicate, "unsafe_path"),
        ("prefix collision", "negotiate", collision, "unsafe_path"),
        ("indirect escape", "negotiate", symlinks, "unsafe_path"),
        ("missing layout", "negotiate", no_marker, "missing_layout"),
        (
            "forged commit",
            "negotiate",
            forged_commit,
            "invalid_result",
        ),
        ("forged tree", "finish", forged_tree, "invalid_result"),
        ("misstated size", "finish", wrong_size, "invalid_result"),
        (
            "oversized commit",
            "negotiate",
            oversized_commit,
            "limit_exceeded",
        ),
        ("LFS outside the layer", "finish", pointer, "lfs"),
    ] {
        rejected(
            post(&fixture.app, &claim, operation, RUNNER_TOKEN, &upload).await,
            code,
        )
        .await;
        assert_eq!(
            fixture.database_state().await,
            baseline,
            "{case} changed state"
        );
    }
    let mismatch = sha256(NEXT_FILE);
    rejected(
        put(&fixture.app, &claim, RUNNER_TOKEN, &mismatch, FIRST_FILE).await,
        "invalid_result",
    )
    .await;
    assert!(
        !fixture.object("blobs", &mismatch).exists(),
        "wrong digest must not publish"
    );
    assert_eq!(fixture.database_state().await, baseline);

    for (key, bound) in [
        ("max_files", 1),
        ("max_total_bytes", LAYOUT.len()),
        ("max_file_bytes", 1),
    ] {
        let limits: LayerLimitsConfig = serde_json::from_value(json!({(key): bound}))
            .expect("decode negotiation limit fixture");
        let limited = router(fixture.state.clone().with_layer_limits(limits));
        rejected(
            post(&limited, &claim, "negotiate", RUNNER_TOKEN, &good).await,
            "limit_exceeded",
        )
        .await;
        assert_eq!(fixture.database_state().await, baseline);
    }
    let limits = serde_json::from_value(json!({"max_file_bytes": 1}))
        .expect("decode single-byte upload limit fixture");
    let limited = router(fixture.state.clone().with_layer_limits(limits));
    rejected(
        put(&limited, &claim, RUNNER_TOKEN, &mismatch, NEXT_FILE).await,
        "limit_exceeded",
    )
    .await;
    assert!(
        !fixture.object("blobs", &mismatch).exists(),
        "oversize upload must not publish"
    );
    assert_eq!(fixture.database_state().await, baseline);

    sqlx::query(
        "INSERT INTO flags (project_id, kind, state, position) VALUES ($1, 'lock', 'enable', 0)",
    )
    .bind(fixture.project)
    .execute(fixture.pool())
    .await
    .expect("lock the layer project");
    let locked = fixture.database_state().await;
    rejected(
        post(&fixture.app, &claim, "finish", RUNNER_TOKEN, &good).await,
        "project_locked",
    )
    .await;
    assert_eq!(fixture.database_state().await, locked);
    fixture.close().await;
}

#[tokio::test]
async fn all_upload_routes_enforce_runner_scope_lease_and_shard() {
    let fixture = Fixture::start().await;
    let repo = GitFixture::new("sha1");
    let upload = repo.commit(
        "valid result",
        write_files(&repo, &[("meta/conf/layer.conf", LAYOUT)]),
    );
    let claim = fixture.claim().await;
    let baseline = fixture.database_state().await;

    let other = register(
        fixture.pg.db(),
        shard(ShardKind::Src, "other", ShardDefault::Keep),
    )
    .await;
    let root = tempfile::tempdir().expect("second shard volume");
    let keys = CapabilityKeyring::from_pem_entries(std::iter::empty::<(&str, &str)>())
        .expect("build empty capability keyring for second shard");
    let remote = router(open_state(fixture.pg.db(), ShardId(other.id), root.path(), keys).await);
    let mut wrong_attempt = claim.clone();
    wrong_attempt.attempt = Attempt::new(claim.attempt.number() + 1);
    for (app, attempt, token, error) in [
        (&fixture.app, &claim, SERVICE_TOKEN, "forbidden"),
        (&fixture.app, &claim, fixture.worker.as_str(), "forbidden"),
        (&fixture.app, &claim, OTHER_RUNNER_TOKEN, "lease_lost"),
        (&fixture.app, &wrong_attempt, RUNNER_TOKEN, "lease_lost"),
        (&remote, &claim, RUNNER_TOKEN, "misdirected"),
    ] {
        reject_upload_routes(app, attempt, &upload, token, error).await;
        assert_eq!(
            fixture.database_state().await,
            baseline,
            "{error} touched the database"
        );
    }
    // The handler accepts the attempt before consuming this body but must
    // recheck its lease before making the blob visible.
    let pool = fixture.pool().clone();
    let id = claim.id;
    let expiring_body = Body::from_stream(stream::once(async move {
        sqlx::query(
            "UPDATE scm_sources SET lease_expires_at = now() - interval '1 second' WHERE id = $1",
        )
        .bind(id)
        .execute(&pool)
        .await
        .expect("expire the claim while the body is in flight");
        Ok::<_, Infallible>(bytes::Bytes::from_static(LAYOUT))
    }));
    let path = attempt(&claim, &format!("blobs/{}", sha256(LAYOUT)));
    let response = send(
        &fixture.app,
        request(Method::PUT, &path, RUNNER_TOKEN)
            .body(expiring_body)
            .expect("build blob upload request with an expiring lease"),
    )
    .await;
    rejected(response, "lease_lost").await;
    let expired = fixture.database_state().await;
    let mut expected = baseline;
    expected["sources"][0]["lease_expires_at"] = expired["sources"][0]["lease_expires_at"].clone();
    assert_eq!(
        expired, expected,
        "only the fixture's lease expiry is allowed to change"
    );
    reject_upload_routes(&fixture.app, &claim, &upload, RUNNER_TOKEN, "lease_lost").await;
    assert_eq!(fixture.database_state().await, expired);
    assert!(
        !fixture.object("blobs", &sha256(LAYOUT)).exists(),
        "unauthorized PUT must not publish"
    );

    let mut tx = fixture
        .pool()
        .begin()
        .await
        .expect("begin wrong-scope and fixed-ref fixtures");
    let ordinary = PgProjects
        .create(
            &mut tx,
            &"Ordinary".parse().expect("valid ordinary project name"),
        )
        .await
        .expect("create project for package-scoped SCM source");
    let package = PgPackages
        .create(
            &mut tx,
            ordinary.id,
            &"app".parse().expect("valid ordinary package name"),
        )
        .await
        .expect("create package for package-scoped SCM source");
    let package_source = scm::set_source(
        &mut tx,
        ordinary.id,
        Some(package.id),
        &ScmUrl::parse(URL).expect("valid package-scoped SCM URL"),
    )
    .await
    .expect("register a package-scoped SCM source");
    let fixed_url = format!(
        "https://git.example.invalid/meta.git?subdir=meta#{}",
        "1".repeat(40)
    );
    let fixed_source = scm::set_source(
        &mut tx,
        fixture.project,
        None,
        &ScmUrl::parse(&fixed_url).expect("valid fixed-commit SCM URL"),
    )
    .await
    .expect("register a fixed, different commit");
    tx.commit().await.expect("publish new registrations");
    let claims = PgScmQueue::new(fixture.pg.db())
        .claim(2, LEASE, RUNNER)
        .await
        .expect("claim both newly pending registrations");
    let package_claim = claims
        .iter()
        .find(|c| c.id == package_source)
        .expect("package claim");
    let fixed_claim = claims
        .iter()
        .find(|c| c.id == fixed_source)
        .expect("fixed ref claim");
    let baseline = fixture.database_state().await;
    reject_upload_routes(
        &fixture.app,
        package_claim,
        &upload,
        RUNNER_TOKEN,
        "invalid_result",
    )
    .await;
    rejected(
        post(
            &fixture.app,
            fixed_claim,
            "negotiate",
            RUNNER_TOKEN,
            &upload,
        )
        .await,
        "invalid_result",
    )
    .await;
    assert_eq!(fixture.database_state().await, baseline);
    fixture.close().await;
}

async fn reject_upload_routes(
    app: &Router,
    claim: &ScmClaim,
    valid: &LayerUpload,
    token: &str,
    error: &str,
) {
    for operation in ["negotiate", "finish"] {
        rejected(post(app, claim, operation, token, valid).await, error).await;
    }
    rejected(put(app, claim, token, &sha256(LAYOUT), LAYOUT).await, error).await;
}

#[tokio::test]
async fn sha256_git_trees_and_historical_projection_are_verified_and_reused() {
    let fixture = Fixture::start().await;
    let repo = GitFixture::new("sha256");
    let files = [
        ("a.b", b"sorts before the directory".as_slice()),
        ("a/b", b"directory child".as_slice()),
        ("a0", b"sorts after the directory".as_slice()),
        ("meta/conf/layer.conf", LAYOUT),
        ("meta/boot\\x2dunit/run.sh", b"#!/bin/sh\n".as_slice()),
        ("meta/r/pkg_1.bb", FIRST_FILE),
    ];
    let mut entries = write_files(&repo, &files);
    let executable = repo.0.path().join(files[4].0);
    fs::set_permissions(executable, fs::Permissions::from_mode(0o755))
        .expect("mark Git fixture executable");
    entries[4].kind = LayerEntryKind::Exec {
        sha256: sha256(files[4].1),
        size: files[4].1.len() as u64,
    };
    let ordinary = repo.commit("ordinary Git commit", entries);
    // Git's object plumbing supplies the independent ID for non-UTF-8 display metadata.
    let tree_header = ordinary
        .commit
        .split_inclusive(|&byte| byte == b'\n')
        .next()
        .expect("ordinary Git commit has a tree header");
    let claim = fixture.claim().await;
    for (_, bytes) in files {
        fixture.upload(&claim, bytes).await;
    }
    let mut upload = ordinary.clone();
    let mut claim = claim;
    let digest = sha256(
        &ordinary
            .manifest
            .canonical_bytes()
            .expect("encode manifest for legacy snapshot"),
    );
    let mut last_snapshot = None;
    for (seconds, expected) in [
        (i64::MAX, None),
        (-300_000_000_000, None),
        (-210_866_803_201, None),
        (-210_866_803_200, Some(-210_866_803_200)),
    ] {
        let mut raw = tree_header.to_vec();
        raw.extend_from_slice(b"author Al\xff\0ice <alice@example.invalid> ");
        raw.extend_from_slice(seconds.to_string().as_bytes());
        raw.extend_from_slice(
            b" +0000\ncommitter Fixture <fixture@example.invalid> 1700000000 +0000\n\
              \nSubject \xff\0text\n",
        );
        repo.file(".git/raw-fixture", &raw);
        upload.commit_sha = String::from_utf8(repo.git(&[
            "hash-object",
            "-w",
            "-t",
            "commit",
            "--literally",
            ".git/raw-fixture",
        ]))
        .expect("Git prints the raw commit object ID as UTF-8")
        .trim()
        .to_owned();
        upload.commit = raw;
        let validated = fixture.finish(&claim, &upload).await.snapshot_id;
        let snapshot = fixture.snapshot(validated).await;
        assert_eq!(
            snapshot.manifest_sha256, digest,
            "these commits have the same tree"
        );
        assert_eq!(snapshot.commit_sha.as_str(), upload.commit_sha);
        assert_eq!(
            snapshot.commit_author.as_deref(),
            Some("Al\u{fffd}ice <alice@example.invalid>")
        );
        assert_eq!(
            snapshot.commit_subject.as_deref(),
            Some("Subject \u{fffd}text")
        );
        assert_eq!(
            snapshot
                .commit_time
                .map(time::OffsetDateTime::unix_timestamp),
            expected
        );
        claim = fixture.schedule().await;
        last_snapshot = Some(validated);
    }

    // Seed a prior scan using the immutable storage contract, but with the
    // name a previous scanner assigned to the same recipe path.
    let mut tx = fixture
        .pool()
        .begin()
        .await
        .expect("begin legacy projection");
    let legacy_entries = [layers::LayerEntry {
        path: "r/pkg_1.bb".parse().expect("valid legacy recipe path"),
        package_name: "legacy-pkg".parse().expect("valid legacy package name"),
        kind: YoctoPackageKind::Recipe,
        version: Some("1".into()),
    }];
    let commit_sha = ordinary
        .commit_sha
        .parse()
        .expect("valid ordinary Git commit ID for legacy snapshot");
    let legacy = layers::commit(
        &mut tx,
        &claim,
        layers::NewLayerSnapshot {
            commit_sha: &commit_sha,
            manifest_sha256: &digest,
            commit_time: None,
            commit_author: None,
            commit_subject: None,
            entries: &legacy_entries,
        },
    )
    .await
    .expect("store legacy scan of known manifest")
    .snapshot
    .id;
    tx.commit().await.expect("publish legacy snapshot");
    let claim = fixture.schedule().await;
    assert_eq!(
        fixture.finish(&claim, &upload).await.snapshot_id,
        last_snapshot.expect("validated snapshot to restore"),
    );
    assert_eq!(names(&fixture.live_packages().await), ["pkg"]);
    let claim = fixture.schedule().await;
    assert_eq!(fixture.finish(&claim, &ordinary).await.snapshot_id, legacy);
    assert_eq!(names(&fixture.live_packages().await), ["legacy-pkg"]);
    let mut conn = fixture
        .pool()
        .acquire()
        .await
        .expect("read reactivated legacy entries");
    assert_eq!(
        layers::entries(&mut conn, fixture.project, legacy)
            .await
            .expect("load reactivated legacy snapshot entries"),
        legacy_entries
    );
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn sweep_keeps_historical_references_and_young_objects_and_aborts_on_manifest_damage() {
    const ORPHAN: &[u8] = b"unclaimed blob";
    const YOUNG: &[u8] = b"still within grace";
    let fixture = Fixture::start().await;
    let repo = GitFixture::new("sha1");
    let claim = fixture.claim().await;
    let first = repo.commit(
        "historical layer",
        write_files(
            &repo,
            &[
                ("meta/conf/layer.conf", LAYOUT),
                ("meta/r/app.bb", FIRST_FILE),
            ],
        ),
    );
    for bytes in [LAYOUT, FIRST_FILE, ORPHAN, YOUNG] {
        fixture.upload(&claim, bytes).await;
    }
    let first_id = fixture.finish(&claim, &first).await.snapshot_id;
    let first_manifest = fixture.object(
        "manifests",
        &fixture.snapshot(first_id).await.manifest_sha256,
    );
    let claim = fixture.schedule().await;
    let next = repo.commit(
        "new layer",
        write_files(
            &repo,
            &[
                ("meta/conf/layer.conf", LAYOUT),
                ("meta/r/app.bb", NEXT_FILE),
            ],
        ),
    );
    fixture.upload(&claim, NEXT_FILE).await;
    let orphan_blob = fixture.object("blobs", &sha256(ORPHAN));
    let young_blob = fixture.object("blobs", &sha256(YOUNG));

    // During real-time publication, the grace period must cover objects that
    // the sweep may have enumerated before the snapshot committed.
    let (next_result, concurrent) = tokio::join!(
        fixture.finish(&claim, &next),
        fixture.state.sweep_layers(MIN_GC_GRACE, SystemTime::now()),
    );
    assert_eq!(concurrent.expect("sweep during publication").removed, 0);
    let next_manifest = fixture.object(
        "manifests",
        &fixture
            .snapshot(next_result.snapshot_id)
            .await
            .manifest_sha256,
    );
    let old_blob = fixture.object("blobs", &sha256(FIRST_FILE));
    let new_blob = fixture.object("blobs", &sha256(NEXT_FILE));
    // Simulate an abandoned manifest without another visible database snapshot.
    let orphan_manifest = fixture.object("manifests", &sha256(b"orphan manifest"));
    fs::write(&orphan_manifest, b"orphan manifest").expect("stage unreachable manifest");
    let unrelated = fixture.root.path().join("sources/legacy-source");
    fs::create_dir_all(
        unrelated
            .parent()
            .expect("legacy source has a parent directory"),
    )
    .expect("create legacy source directory outside layers");
    fs::write(&unrelated, b"legacy").expect("seed legacy source outside layers");
    // Advance GC's clock rather than sleep or rely on file timestamp resolution.
    let aged_as_of = SystemTime::now() + 2 * MIN_GC_GRACE;
    fs::File::open(&young_blob)
        .expect("open orphan blob to adjust its age")
        .set_modified(aged_as_of)
        .expect("make one orphan young at sweep time");
    for damaged in [None, Some(b"damaged manifest".as_slice())] {
        let original = fs::read(&first_manifest).expect("save historical manifest");
        match damaged {
            None => {
                fs::remove_file(&first_manifest).expect("simulate a missing historical manifest")
            }
            Some(content) => {
                fs::write(&first_manifest, content).expect("simulate corrupt historical manifest")
            }
        }
        assert!(
            fixture
                .state
                .sweep_layers(MIN_GC_GRACE, aged_as_of)
                .await
                .is_err()
        );
        for path in [
            &orphan_blob,
            &orphan_manifest,
            &old_blob,
            &next_manifest,
            &new_blob,
            &young_blob,
            &unrelated,
        ] {
            assert!(
                path.exists(),
                "aborted sweep must not delete {}",
                path.display()
            );
        }
        fs::write(&first_manifest, original).expect("restore historical manifest");
    }
    let stats = fixture
        .state
        .sweep_layers(MIN_GC_GRACE, aged_as_of)
        .await
        .expect("sweep intact layer storage");
    assert_eq!(
        stats.removed, 2,
        "only aged unreachable objects are collected"
    );
    assert!(!orphan_blob.exists());
    assert!(!orphan_manifest.exists());
    for path in [
        &first_manifest,
        &next_manifest,
        &old_blob,
        &new_blob,
        &young_blob,
        &unrelated,
    ] {
        assert!(
            path.exists(),
            "live, young or non-layer object disappeared: {}",
            path.display()
        );
    }

    let claim = fixture.schedule().await;
    let next = repo.commit(
        "reference previously collected orphan",
        write_files(
            &repo,
            &[("meta/conf/layer.conf", LAYOUT), ("meta/r/app.bb", ORPHAN)],
        ),
    );
    let retry: LayerMissing = json_response(
        post(&fixture.app, &claim, "finish", RUNNER_TOKEN, &next).await,
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(retry.missing, [sha256(ORPHAN)]);
    fixture.upload(&claim, ORPHAN).await;
    let final_id = fixture.finish(&claim, &next).await.snapshot_id;
    let response = get(
        &fixture.app,
        &format!("/v1/layers/{PROJECT}/{final_id}/file?path=r/app.bb"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(&body(response).await[..], ORPHAN);
    fixture.close().await;
}
