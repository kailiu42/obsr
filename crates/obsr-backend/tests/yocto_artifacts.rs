use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
    serve::Listener,
};
use bytes::Bytes;
use obsr_backend::yocto::{YoctoArtifactError, YoctoArtifacts};
use obsr_config::components::ApiYoctoConfig;
use obsr_model::{types::Sha256, yocto::YoctoPackageKind};
use obsr_storage_client::{
    ServiceToken,
    routes::CACHE_INTERNAL_PATH,
    v1::{encode_repr_digest, repr_digest_sha256},
    worker::CacheClient,
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256 as Hasher};
use tar::{Builder, EntryType, Header};
use tempfile::TempDir;
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream},
    sync::Notify,
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

const DOMAIN: i64 = 17;
const OTHER_DOMAIN: i64 = 23;
const LIMIT: Duration = Duration::from_secs(5);
const TOKEN: &str = "fixture-artifact-reader";
const PLAN_LIMIT: usize = 256 * 1024;

#[tokio::test]
async fn projects_plan_kinds_and_sorted_edges_over_https() {
    let bytes = plan();
    let digest = sha256(&bytes);
    let fixture = Fixture::start([(plan_path(&digest), Reply::object(bytes))]).await;
    let graph = fixture
        .artifacts(&fixture.config())
        .plan_graph(DOMAIN, &digest)
        .await
        .expect("read valid plan");

    for (name, kind) in [
        ("alpha", YoctoPackageKind::Recipe),
        ("image", YoctoPackageKind::Image),
        ("sdk", YoctoPackageKind::Sdk),
    ] {
        assert_eq!(graph.unit(name).expect("known unit").kind, kind);
    }
    assert_eq!(
        graph.dependencies("sdk").collect::<Vec<_>>(),
        ["alpha", "zeta"]
    );
    assert_eq!(
        graph.reverse_dependencies("alpha").collect::<Vec<_>>(),
        ["image", "sdk"]
    );
    assert_eq!(graph.dependencies("image").collect::<Vec<_>>(), ["alpha"]);
    assert_eq!(
        graph.reverse_dependencies("zeta").collect::<Vec<_>>(),
        ["sdk"]
    );
    assert!(graph.dependencies("isolated").next().is_none());
    assert!(graph.reverse_dependencies("isolated").next().is_none());
    assert!(graph.unit("unknown").is_none());
}

#[tokio::test]
async fn maps_missing_and_unavailable_and_does_not_cache_errors() {
    let missing = sha256(b"missing");
    let unavailable = sha256(b"busy");
    let busy = Reply::status(StatusCode::SERVICE_UNAVAILABLE);
    let fixture = Fixture::start([(plan_path(&unavailable), busy.clone())]).await;
    let config = fixture.config();
    let artifacts = fixture.artifacts(&config);
    assert!(matches!(
        artifacts.plan_graph(DOMAIN, &missing).await,
        Err(YoctoArtifactError::Missing)
    ));
    assert!(matches!(
        artifacts.sigdiffs(DOMAIN, &unavailable, &missing).await,
        Err(YoctoArtifactError::Missing)
    ));
    for _ in 0..2 {
        assert!(matches!(
            artifacts.plan_graph(DOMAIN, &unavailable).await,
            Err(YoctoArtifactError::Unavailable)
        ));
    }
    assert_eq!(busy.requests(), 2);

    // Reserve a port without listening on it so no other test can race the refusal.
    let socket = TcpSocket::new_v4().expect("loopback socket");
    socket.bind(([127, 0, 0, 1], 0).into()).expect("bind");
    let origin = format!("https://{}", socket.local_addr().expect("address"));
    let client = cache_client(&origin, &fixture.ca);
    let refused = YoctoArtifacts::with_client(client, fixture.credential.clone(), &config);
    assert!(matches!(
        refused.plan_graph(DOMAIN, &unavailable).await,
        Err(YoctoArtifactError::Unavailable)
    ));
}

#[tokio::test]
async fn rejects_unverified_and_invalid_plans() {
    let good = plan();
    let expected = sha256(&good);
    let mut trailing = good.clone();
    trailing.extend_from_slice(b"trailing bytes");
    let duplicate_unit = unit("demo", "recipe", &[]);
    let duplicate = document(&[duplicate_unit.clone(), duplicate_unit]);
    let dangling = document(&[unit("demo", "recipe", &["missing"])]);
    let cyclic = document(&[
        unit("demo", "recipe", &["helper"]),
        unit("helper", "recipe", &["demo"]),
    ]);
    // Whitespace pushes valid JSON over the output budget while ruzstd's
    // 128 KiB compression window still fits within it.
    let mut large = serde_json::to_vec(&json!({"schema_version": 1, "units": []}))
        .expect("serialize empty plan");
    large.resize(PLAN_LIMIT + 1, b' ');
    let mut routes = vec![(
        plan_path(&expected),
        Reply::object(document(&[unit("other", "recipe", &[])])),
    )];
    let mut cases = vec![("wrong representation digest", expected)];
    for (label, bytes) in [
        ("trailing zstd bytes", trailing),
        ("invalid JSON", compressed(b"{")),
        ("duplicate unit", duplicate),
        ("dangling edge", dangling),
        ("cyclic edges", cyclic),
        ("decompressed size limit", compressed(&large)),
    ] {
        let digest = sha256(&bytes);
        routes.push((plan_path(&digest), Reply::object(bytes)));
        cases.push((label, digest));
    }
    let fixture = Fixture::start(routes).await;
    let mut config = fixture.config();
    config.plan_max_bytes = PLAN_LIMIT;
    let artifacts = fixture.artifacts(&config);
    for (label, digest) in cases {
        assert!(
            matches!(
                artifacts.plan_graph(DOMAIN, &digest).await,
                Err(YoctoArtifactError::Invalid)
            ),
            "{label}"
        );
    }
}

#[tokio::test]
async fn rejects_oversized_compressed_representation_before_reading_body() {
    let bytes = plan();
    let digest = sha256(&bytes);
    let reply = Reply {
        // When a length is advertised separately, the fixture never sends a
        // body. The client must reject from the headers rather than time out.
        advertised_size: Some((PLAN_LIMIT + 1024 * 1024 + 1) as u64),
        ..Reply::object(bytes)
    };
    let fixture = Fixture::start([(plan_path(&digest), reply)]).await;
    let mut config = fixture.config();
    config.plan_max_bytes = PLAN_LIMIT;
    let result = fixture.artifacts(&config).plan_graph(DOMAIN, &digest).await;
    assert!(matches!(result, Err(YoctoArtifactError::Invalid)));
}

#[tokio::test]
async fn reads_diff_tasks_and_preserves_bounded_raw_bytes() {
    let plan = sha256(b"installed plan");
    let bytes = compressed(&difftar(&[
        ("alpha/do_build.diff", b"\xffabcde"),
        ("alpha/do_compile.diff", b"four"),
        ("alpha/do_install.diff", b"x"),
        ("zeta:flavor/do_build.diff", b"last"),
    ]));
    let diff = sha256(&bytes);
    let fixture = Fixture::start([(diff_path(&plan, &diff), Reply::object(bytes))]).await;
    let mut config = fixture.config();
    config.sigdiff_max_bytes = 4;
    let diffs = fixture
        .artifacts(&config)
        .sigdiffs(DOMAIN, &plan, &diff)
        .await
        .expect("read valid diffs");

    assert_eq!(
        diffs.tasks("alpha").collect::<Vec<_>>(),
        ["do_build", "do_compile", "do_install"]
    );
    assert_eq!(diffs.tasks("zeta:flavor").collect::<Vec<_>>(), ["do_build"]);
    assert!(diffs.tasks("unknown").next().is_none());
    assert!(diffs.get("alpha", "do_patch").is_none());
    for (task, bytes, size, truncated) in [
        ("do_build", b"\xffabc".as_slice(), 6, true),
        ("do_compile", b"four".as_slice(), 4, false),
        ("do_install", b"x".as_slice(), 1, false),
    ] {
        let diff = diffs.get("alpha", task).expect("known diff");
        assert_eq!(&diff.bytes[..], bytes);
        assert_eq!(diff.size, size);
        assert_eq!(diff.truncated(), truncated);
    }
    assert_eq!(
        &diffs
            .get("zeta:flavor", "do_build")
            .expect("flavored diff")
            .bytes[..],
        b"last"
    );
}

#[tokio::test]
async fn rejects_invalid_and_over_limit_diff_archives() {
    let plan = sha256(b"installed plan");
    let cases = [
        (
            "malformed relative path",
            difftar(&[("../do_build.diff", b"x")]),
        ),
        ("linked entry", linked_difftar()),
        (
            "entry count limit",
            difftar(&[("demo/do_build.diff", b"x"), ("demo/do_install.diff", b"x")]),
        ),
        (
            "file size limit",
            difftar(&[("demo/do_build.diff", b"12345")]),
        ),
    ];
    let mut routes = Vec::new();
    let mut digests = Vec::new();
    for (label, tar) in cases {
        let bytes = compressed(&tar);
        let digest = sha256(&bytes);
        routes.push((diff_path(&plan, &digest), Reply::object(bytes)));
        digests.push((label, digest));
    }
    let fixture = Fixture::start(routes).await;
    let mut config = fixture.config();
    config.diff_max_entries = 1;
    config.diff_file_max_bytes = 4;
    config.sigdiff_max_bytes = 2;
    let artifacts = fixture.artifacts(&config);
    for (label, digest) in digests {
        assert!(
            matches!(
                artifacts.sigdiffs(DOMAIN, &plan, &digest).await,
                Err(YoctoArtifactError::Invalid)
            ),
            "{label}"
        );
    }
}

#[tokio::test]
async fn caches_both_artifacts_by_digest_and_coalesces_in_flight_reads() {
    let plan_bytes = plan();
    let plan = sha256(&plan_bytes);
    let diff_bytes = compressed(&difftar(&[("alpha/do_build.diff", b"x")]));
    let diff = sha256(&diff_bytes);
    let plan_reply = Reply::object(plan_bytes).gated();
    let diff_reply = Reply::object(diff_bytes).gated();
    let fixture = Fixture::start([
        (plan_path(&plan), plan_reply.clone()),
        (diff_path(&plan, &diff), diff_reply.clone()),
    ])
    .await;
    let artifacts = fixture.artifacts(&fixture.config());

    let (first, second, ()) = tokio::join!(
        biased;
        artifacts.plan_graph(DOMAIN, &plan),
        artifacts.plan_graph(DOMAIN, &plan),
        plan_reply.release_when_requested(),
    );
    assert!(first.expect("first plan read").unit("image").is_some());
    assert!(
        second
            .expect("concurrent plan read")
            .unit("image")
            .is_some()
    );
    assert!(
        artifacts
            .plan_graph(OTHER_DOMAIN, &plan)
            .await
            .expect("reuse plan content by digest")
            .unit("image")
            .is_some()
    );
    assert_eq!(plan_reply.requests(), 1);

    let (first, second, ()) = tokio::join!(
        biased;
        artifacts.sigdiffs(DOMAIN, &plan, &diff),
        artifacts.sigdiffs(DOMAIN, &plan, &diff),
        diff_reply.release_when_requested(),
    );
    assert!(
        first
            .expect("first diff read")
            .get("alpha", "do_build")
            .is_some()
    );
    assert!(
        second
            .expect("concurrent diff read")
            .get("alpha", "do_build")
            .is_some()
    );
    assert!(
        artifacts
            .sigdiffs(OTHER_DOMAIN, &sha256(b"other plan"), &diff)
            .await
            .expect("reuse diff content by digest")
            .get("alpha", "do_build")
            .is_some()
    );
    assert_eq!(diff_reply.requests(), 1);
}

#[tokio::test]
async fn zero_budget_and_objects_over_budget_are_not_cached() {
    let plan_bytes = plan();
    let plan = sha256(&plan_bytes);
    let diff_bytes = compressed(&difftar(&[("alpha/do_build.diff", b"x")]));
    let diff = sha256(&diff_bytes);
    let plan_reply = Reply::object(plan_bytes);
    let diff_reply = Reply::object(diff_bytes);
    let fixture = Fixture::start([
        (plan_path(&plan), plan_reply.clone()),
        (diff_path(&plan, &diff), diff_reply.clone()),
    ])
    .await;
    for capacity in [0, 2] {
        let mut config = fixture.config();
        config.artifact_cache_bytes = capacity;
        let artifacts = fixture.artifacts(&config);
        let plan_reads_before = plan_reply.requests();
        let diff_reads_before = diff_reply.requests();
        for _ in 0..2 {
            assert!(
                artifacts
                    .plan_graph(DOMAIN, &plan)
                    .await
                    .expect("uncached plan")
                    .unit("image")
                    .is_some()
            );
            assert!(
                artifacts
                    .sigdiffs(DOMAIN, &plan, &diff)
                    .await
                    .expect("uncached diff")
                    .get("alpha", "do_build")
                    .is_some()
            );
        }
        assert_eq!(
            plan_reply.requests() - plan_reads_before,
            2,
            "budget {capacity}"
        );
        assert_eq!(
            diff_reply.requests() - diff_reads_before,
            2,
            "budget {capacity}"
        );
    }
}

fn unit(name: &str, kind: &str, dependencies: &[&str]) -> Value {
    json!({
        "unit": name,
        "pn": name,
        "kind": kind,
        "layer": "DemoLayer",
        "recipe_path": format!("recipes/{name}.bb"),
        "signature": "a".repeat(64),
        "dependencies": dependencies
    })
}

fn document(units: &[Value]) -> Vec<u8> {
    compressed(
        &serde_json::to_vec(&json!({"schema_version": 1, "units": units}))
            .expect("serialize plan fixture"),
    )
}

fn plan() -> Vec<u8> {
    document(&[
        unit("sdk", "sdk", &["zeta", "alpha"]),
        unit("zeta", "recipe", &[]),
        unit("alpha", "recipe", &[]),
        unit("image", "image", &["alpha"]),
        unit("isolated", "recipe", &[]),
    ])
}

fn compressed(bytes: &[u8]) -> Vec<u8> {
    compress_to_vec(bytes, CompressionLevel::Fastest)
}

fn sha256(bytes: &[u8]) -> Sha256 {
    repr_digest_sha256(&encode_repr_digest(&Hasher::digest(bytes).into()))
        .expect("SHA-256 fixture digest")
}

fn plan_path(plan: &Sha256) -> String {
    format!("/v1/cache-internal/{DOMAIN}/plan/{plan}.json.zst")
}

fn diff_path(plan: &Sha256, diff: &Sha256) -> String {
    format!("/v1/cache-internal/{DOMAIN}/attribution/{plan}/diff-{diff}.tar.zst")
}

fn difftar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = Builder::new(Vec::new());
    for &(path, bytes) in entries {
        let mut header = Header::new_ustar();
        if path.starts_with("../") {
            // tar's path setter refuses this deliberately malformed header.
            header.as_mut_bytes()[..path.len()].copy_from_slice(path.as_bytes());
        } else {
            header.set_path(path).expect("fixture path");
        }
        header.set_entry_type(EntryType::Regular);
        header.set_mode(0o600);
        header.set_size(bytes.len() as u64);
        header.set_cksum();
        tar.append(&header, bytes).expect("write fixture file");
    }
    tar.into_inner().expect("finish tar fixture")
}

fn linked_difftar() -> Vec<u8> {
    let mut tar = Builder::new(Vec::new());
    let mut header = Header::new_ustar();
    header.set_path("demo/do_build.diff").expect("fixture path");
    header.set_entry_type(EntryType::Symlink);
    header.set_link_name("another.diff").expect("fixture link");
    header.set_size(0);
    header.set_cksum();
    tar.append(&header, b"".as_slice())
        .expect("write fixture link");
    tar.into_inner().expect("finish tar fixture")
}

#[derive(Default)]
struct Gate {
    requested: Notify,
    release: Notify,
}

#[derive(Clone)]
struct Reply {
    status: StatusCode,
    bytes: Bytes,
    advertised_size: Option<u64>,
    gate: Option<Arc<Gate>>,
    requests: Arc<AtomicUsize>,
}

impl Reply {
    fn status(status: StatusCode) -> Self {
        Self {
            status,
            bytes: Bytes::new(),
            advertised_size: None,
            gate: None,
            requests: Arc::default(),
        }
    }

    fn object(bytes: Vec<u8>) -> Self {
        Self {
            bytes: Bytes::from(bytes),
            ..Self::status(StatusCode::OK)
        }
    }

    fn gated(mut self) -> Self {
        self.gate = Some(Arc::default());
        self
    }

    async fn release_when_requested(&self) {
        let gate = self.gate.as_ref().expect("gated response");
        timeout(LIMIT, gate.requested.notified())
            .await
            .expect("client requested fixture");
        gate.release.notify_one();
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::Relaxed)
    }
}

async fn read_object(
    State(objects): State<Arc<HashMap<String, Reply>>>,
    request: Request,
) -> Response {
    let headers = request.headers();
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        != Some(TOKEN)
        || !headers
            .get(header::ACCEPT_ENCODING)
            .is_some_and(|value| value == "identity")
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(reply) = objects.get(request.uri().path()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let previous = reply.requests.fetch_add(1, Ordering::Relaxed);
    if let Some(gate) = &reply.gate
        && previous == 0
    {
        gate.requested.notify_one();
        gate.release.notified().await;
    }
    if reply.status != StatusCode::OK {
        return reply.status.into_response();
    }

    let (size, body) = match reply.advertised_size {
        Some(size) => (
            size,
            Body::from_stream(futures_util::stream::pending::<Result<Bytes, io::Error>>()),
        ),
        None => (reply.bytes.len() as u64, Body::from(reply.bytes.clone())),
    };
    Response::builder()
        .header(header::CONTENT_LENGTH, size)
        .header(
            "repr-digest",
            encode_repr_digest(&Hasher::digest(&reply.bytes).into()),
        )
        .body(body)
        .expect("HTTP fixture response")
}

struct Fixture {
    origin: String,
    ca: String,
    credential: ServiceToken,
    server: JoinHandle<()>,
    _files: TempDir,
}

impl Fixture {
    async fn start(routes: impl IntoIterator<Item = (String, Reply)>) -> Self {
        let files = tempfile::tempdir().expect("fixture directory");
        let token_path = files.path().join("reader-token");
        tokio::fs::write(&token_path, TOKEN)
            .await
            .expect("fixture token");
        let (listener, ca) = tls().await;
        let origin = format!("https://{}", listener.local_addr().expect("address"));
        let router = Router::new()
            .route(CACHE_INTERNAL_PATH, get(read_object))
            .with_state(Arc::new(routes.into_iter().collect()));
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.expect("serve fixture");
        });
        Self {
            origin,
            ca,
            credential: ServiceToken::new(token_path),
            server,
            _files: files,
        }
    }

    fn config(&self) -> ApiYoctoConfig {
        serde_json::from_value(json!({"cache": {"endpoint": self.origin}}))
            .expect("fixture configuration")
    }

    fn artifacts(&self, config: &ApiYoctoConfig) -> YoctoArtifacts {
        YoctoArtifacts::with_client(
            cache_client(&self.origin, &self.ca),
            self.credential.clone(),
            config,
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn cache_client(origin: &str, ca: &str) -> CacheClient {
    CacheClient::builder(origin)
        .expect("fixture HTTPS origin")
        .ca_pem(ca.as_bytes())
        .connect_timeout(LIMIT)
        .read_timeout(LIMIT)
        .build()
        .expect("fixture TLS client")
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
    let ca_key = KeyPair::generate().expect("fixture CA key");
    let ca_cert = ca.self_signed(&ca_key).expect("fixture CA certificate");
    let key = KeyPair::generate().expect("fixture server key");
    let cert = CertificateParams::new(vec!["127.0.0.1".into()])
        .expect("fixture loopback SAN")
        .signed_by(&key, &Issuer::new(ca, ca_key))
        .expect("fixture server certificate");
    #[expect(
        deprecated,
        reason = "loopback fixture uses the project's ring provider"
    )]
    let provider = rustls::crypto::ring::default_provider();
    let mut config = rustls::ServerConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .expect("fixture TLS versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .expect("fixture TLS certificate and key");
    config.alpn_protocols.push(b"http/1.1".to_vec());
    (
        Tls {
            tcp: TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind fixture"),
            acceptor: TlsAcceptor::from(Arc::new(config)),
        },
        ca_cert.pem(),
    )
}
