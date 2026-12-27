use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::{SocketAddr, UdpSocket},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context as _, Result};
use axum::{
    Json, Router,
    body::{Bytes, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
    serve::Listener,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use obsr_db::pool::Db;
use obsr_storage_client::{
    ServiceToken, ShardRouter, StorageClient, cache::CacheKey, v1::repr_digest_header,
    worker::PlannerCacheClient,
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
    time,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_util::sync::CancellationToken;

use crate::{
    catalog::SourceCatalog,
    config::Settings,
    controller::{self, Services},
    egress::Egress,
    job::{EgressNetwork, JobClient, JobConfig},
    output::DiffLimits,
    run_with_transfer,
    transfer::Transfer,
};

const NAMESPACE: &str = "sandbox";
const CONTROLLER_NAMESPACE: &str = "planner-system";
const JOBS: &str = "/apis/batch/v1/namespaces/sandbox/jobs";
const CORE: &str = "/api/v1/namespaces/sandbox";
const KUBE_TOKEN: &str = "fixture-kubernetes";
const INTERNAL_TOKEN: &str = "fixture-internal";
const CACHE_TOKEN: &str = "fixture-cache";
const EGRESS_TOKEN: &str = "fixture-egress";
pub(crate) const WAIT: Duration = Duration::from_secs(8);
pub(crate) const POLL: Duration = Duration::from_millis(15);

pub(crate) fn executor_digest() -> String {
    format!("sha256:{}", "a".repeat(64))
}

#[derive(Default)]
struct Cluster {
    objects: BTreeMap<String, Value>,
    after_startup: Option<Value>,
    job_lists: usize,
    pod_statuses: BTreeMap<String, Value>,
    created_jobs: Vec<String>,
    deleted: BTreeMap<String, usize>,
    cache: BTreeMap<String, Bytes>,
    next_session: u64,
    sessions: BTreeSet<u64>,
    revoked_sessions: Vec<u64>,
}

pub(crate) struct Api {
    state: Arc<Mutex<Cluster>>,
    account: TempDir,
    address: SocketAddr,
    source_address: SocketAddr,
    ca: Vec<u8>,
    acceptor: TlsAcceptor,
    https: JoinHandle<()>,
    source: JoinHandle<()>,
}

impl Api {
    pub(crate) async fn start() -> Result<Self> {
        // Match the worker's projected-account fixture: discover an assigned
        // non-loopback address without sending traffic.
        let route = UdpSocket::bind("0.0.0.0:0")?;
        route.connect("192.0.2.1:9")?;
        let tcp = TcpListener::bind((route.local_addr()?.ip(), 0)).await?;
        let address = tcp.local_addr()?;
        let source = TcpListener::bind(("127.0.0.1", 0)).await?;
        let source_address = source.local_addr()?;
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_key = KeyPair::generate()?;
        let ca_pem = ca.self_signed(&ca_key)?.pem().into_bytes();
        let key = KeyPair::generate()?;
        let cert = CertificateParams::new(vec![address.ip().to_string()])?
            .signed_by(&key, &Issuer::new(ca, ca_key))?;
        #[expect(deprecated, reason = "Explicitly select the workspace's ring provider")]
        let provider = rustls::crypto::ring::default_provider();
        let tls = ServerConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )?;
        let acceptor = TlsAcceptor::from(Arc::new(tls));

        let account = tempfile::tempdir()?;
        for (file, bytes) in [
            ("ca.crt", ca_pem.as_slice()),
            ("namespace", CONTROLLER_NAMESPACE.as_bytes()),
            ("token", KUBE_TOKEN.as_bytes()),
            ("internal-token", INTERNAL_TOKEN.as_bytes()),
            ("cache-token", CACHE_TOKEN.as_bytes()),
            ("egress-token", EGRESS_TOKEN.as_bytes()),
        ] {
            tokio::fs::write(account.path().join(file), bytes).await?;
        }
        let state = Arc::new(Mutex::new(Cluster::default()));
        let app = Router::new()
            .fallback(request)
            .with_state(Arc::clone(&state));
        let listener = Https {
            tcp,
            tls: acceptor.clone(),
        };
        let https = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve fake HTTPS API");
        });
        let source = tokio::spawn(async move {
            axum::serve(source, Router::new().fallback(manifest))
                .await
                .expect("serve fake source API");
        });
        Ok(Self {
            state,
            account,
            address,
            source_address,
            ca: ca_pem,
            acceptor,
            https,
            source,
        })
    }

    pub(crate) fn source_url(&self) -> String {
        format!("http://{}", self.source_address)
    }

    pub(crate) async fn services(&self, db: &Db) -> Result<Arc<Services>> {
        self.build_services(db, false).await
    }

    pub(crate) async fn online_services(&self, db: &Db) -> Result<Arc<Services>> {
        self.build_services(db, true).await
    }

    async fn build_services(&self, db: &Db, online: bool) -> Result<Arc<Services>> {
        let kube =
            obsr_kube::Client::from_projected_account(self.address, self.account.path(), |ns| {
                ns == CONTROLLER_NAMESPACE
            })
            .await?;
        let digest = executor_digest();
        let executor = format!("registry.invalid/executor@{digest}");
        let settings = Settings {
            slots: 3,
            lease: Duration::from_secs(60),
            renewal: Duration::from_millis(100),
            jobs: 1,
            plan_bytes: 1024 * 1024,
            parse_cache_bytes: 1024 * 1024,
            executors: BTreeMap::from([(digest, executor.clone())]),
        };
        let jobs = JobClient::new(
            kube,
            JobConfig {
                namespace: NAMESPACE.into(),
                instance: "fixture".into(),
                image: format!("registry.invalid/planner@sha256:{}", "b".repeat(64)),
                executors: vec![executor],
                runtime_class: "kata".into(),
                runtime_handler: "kata".into(),
                transfer_url: "https://transfer.planner-system.svc:8443/".into(),
                transfer_ip: self.address.ip(),
                controller_namespace: CONTROLLER_NAMESPACE.into(),
                controller_service: "transfer".into(),
                work_storage_class: "work".into(),
                domain_storage_class: "domain".into(),
                work_size: "1Gi".into(),
                fetch_work_size: "1Gi".into(),
                download_file_limit: 1 << 20,
                download_total_limit: 1 << 20,
                egress: online.then(|| EgressNetwork {
                    service_address: self.address.ip(),
                    service_name: "egress".into(),
                }),
                domain_size: "1Gi".into(),
                cpu: "1".into(),
                memory: "1Gi".into(),
                deadline_seconds: 60,
                pids_limit: 128,
                plan_limit: settings.plan_bytes,
                diff_limits: DiffLimits::default(),
                retry_seconds: 10,
            },
        );
        let internal_credential = ServiceToken::new(self.account.path().join("internal-token"));
        let cache_credential = ServiceToken::new(self.account.path().join("cache-token"));
        let source = StorageClient::new(
            ShardRouter::new(Arc::new(SourceCatalog(db.clone()))),
            internal_credential.clone(),
        )?;
        let cache = PlannerCacheClient::builder(&format!("https://{}", self.address))?
            .ca_pem(&self.ca)
            .build_planner()?;
        let download_cache = PlannerCacheClient::builder(&format!("https://{}", self.address))?
            .ca_pem(&self.ca)
            .build()?;
        let egress = if online {
            Some(Egress::for_test(
                self.http()?,
                format!("https://{}/", self.address).parse()?,
                ServiceToken::new(self.account.path().join("egress-token")),
                jobs.config(),
                self.account.path().to_owned(),
                String::from_utf8(self.ca.clone())?,
            )?)
        } else {
            None
        };
        let transfer = Arc::new(Transfer::new(
            source.clone(),
            cache.clone(),
            cache_credential.clone(),
            settings.plan_bytes,
            jobs.config().diff_limits,
        ));
        Ok(Arc::new(Services {
            pool: db.pool().clone(),
            source,
            cache,
            download_cache,
            egress,
            internal_credential,
            cache_credential,
            jobs,
            settings,
            transfer,
        }))
    }

    pub(crate) async fn run(&self, services: Arc<Services>) -> Result<Running> {
        let tcp = TcpListener::bind((self.address.ip(), 0)).await?;
        let address = tcp.local_addr()?;
        let http = self.http()?;
        let stop = CancellationToken::new();
        let (fail_transfer, failure) = oneshot::channel::<()>();
        let serve = services
            .transfer
            .clone()
            .serve(tcp, self.acceptor.clone(), stop.clone());
        let server = async move {
            tokio::select! {
                result = serve => result,
                result = failure => {
                    result.context("fixture transfer failure sender dropped")?;
                    anyhow::bail!("injected transfer server failure")
                }
            }
        };
        let shutdown = stop.clone();
        let app = tokio::spawn(async move {
            let work = controller::run(services, shutdown.clone());
            run_with_transfer(&shutdown, server, work).await
        });
        Ok(Running {
            stop,
            app,
            fail_transfer: Some(fail_transfer),
            http,
            address,
        })
    }

    fn http(&self) -> Result<reqwest::Client> {
        Ok(reqwest::Client::builder()
            .no_proxy()
            .tls_certs_only([reqwest::Certificate::from_pem(&self.ca)?])
            .timeout(WAIT)
            .build()?)
    }

    pub(crate) fn revoked_sessions(&self) -> Vec<u64> {
        let state = self.state.lock().expect("fake API state");
        state.revoked_sessions.clone()
    }

    pub(crate) fn seed_job(&self, job: Value, at_sweep: bool) {
        let job = admit(JOBS, job);
        let mut state = self.state.lock().expect("fake API state");
        if at_sweep {
            assert!(state.after_startup.replace(job).is_none());
        } else {
            let key = object_key(JOBS, &job);
            assert!(state.objects.insert(key, job).is_none());
        }
    }

    pub(crate) fn has_job(&self, name: &str) -> bool {
        self.state
            .lock()
            .expect("fake API state")
            .objects
            .contains_key(&format!("{JOBS}/{name}"))
    }

    pub(crate) async fn activated(&self, name: &str) -> Result<()> {
        let key = format!("{JOBS}/{name}");
        wait_until("Job activation", || {
            let state = self.state.lock().expect("fake API state");
            (state.objects.get(&key)?["spec"]["suspend"] == false).then_some(())
        })
        .await
    }

    pub(crate) fn pod_status(&self, name: &str, status: Value) {
        let mut state = self.state.lock().expect("fake API state");
        assert!(state.objects.contains_key(&format!("{JOBS}/{name}")));
        state.pod_statuses.insert(name.to_owned(), status);
    }

    pub(crate) fn complete(&self, name: &str) {
        let mut state = self.state.lock().expect("fake API state");
        state
            .objects
            .get_mut(&format!("{JOBS}/{name}"))
            .expect("running Job")["status"]["conditions"] =
            json!([{"type": "Complete", "status": "True"}]);
    }

    pub(crate) fn ticket(&self, job: &str, role: &str) -> Result<String> {
        let state = self.state.lock().expect("fake API state");
        let secret = state
            .objects
            .get(&format!("{CORE}/secrets/{job}-{role}"))
            .context("Job ticket Secret absent")?;
        let token = secret["data"]["token"]
            .as_str()
            .context("Job ticket field absent")?;
        Ok(String::from_utf8(STANDARD.decode(token)?)?)
    }

    pub(crate) fn created_jobs(&self) -> Vec<String> {
        self.state
            .lock()
            .expect("fake API state")
            .created_jobs
            .clone()
    }

    pub(crate) async fn deleted(&self, resource: &str, name: &str) -> Result<usize> {
        let prefix = if resource == "jobs" {
            JOBS.to_owned()
        } else {
            format!("{CORE}/{resource}")
        };
        let key = format!("{prefix}/{name}");
        wait_until("UID-fenced foreground deletion", || {
            let state = self.state.lock().expect("fake API state");
            state.deleted.get(&key).copied()
        })
        .await
    }

    pub(crate) fn seed_cache(&self, key: &CacheKey, bytes: impl Into<Bytes>) {
        self.state
            .lock()
            .expect("fake API state")
            .cache
            .insert(cache_path(key), bytes.into());
    }

    pub(crate) fn cached(&self, key: &CacheKey) -> Option<Bytes> {
        self.state
            .lock()
            .expect("fake API state")
            .cache
            .get(&cache_path(key))
            .cloned()
    }
}

impl Drop for Api {
    fn drop(&mut self) {
        self.https.abort();
        self.source.abort();
    }
}

pub(crate) struct Running {
    stop: CancellationToken,
    app: JoinHandle<Result<()>>,
    fail_transfer: Option<oneshot::Sender<()>>,
    http: reqwest::Client,
    address: SocketAddr,
}

impl Running {
    pub(crate) fn transfer(
        &self,
        method: Method,
        endpoint: &str,
        ticket: &str,
    ) -> reqwest::RequestBuilder {
        self.http
            .request(method, format!("https://{}/v1/{endpoint}", self.address))
            .bearer_auth(ticket)
    }

    pub(crate) async fn stop(self) -> Result<()> {
        self.stop.cancel();
        self.wait().await
    }

    pub(crate) async fn fail_transfer(mut self) -> Result<()> {
        self.fail_transfer
            .take()
            .context("fixture transfer failure already injected")?
            .send(())
            .map_err(|()| anyhow::anyhow!("fixture transfer server already exited"))?;
        self.wait().await
    }

    pub(crate) async fn wait(mut self) -> Result<()> {
        time::timeout(WAIT, &mut self.app).await??
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.app.abort();
    }
}

async fn wait_until<T>(what: &str, mut read: impl FnMut() -> Option<T>) -> Result<T> {
    time::timeout(WAIT, async {
        loop {
            if let Some(value) = read() {
                return value;
            }
            time::sleep(POLL).await;
        }
    })
    .await
    .with_context(|| format!("timed out waiting for {what}"))
}

struct Https {
    tcp: TcpListener,
    tls: TlsAcceptor,
}

impl Listener for Https {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (tcp, address) = Listener::accept(&mut self.tcp).await;
            if let Ok(Ok(stream)) =
                time::timeout(Duration::from_secs(1), self.tls.accept(tcp)).await
            {
                return (stream, address);
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

fn authorized(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        == Some(token)
}

async fn manifest(request: Request) -> Response {
    if !authorized(request.headers(), INTERNAL_TOKEN) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let path = request.uri().path();
    if request.method() == Method::GET
        && path.starts_with("/v1/layers/")
        && path.ends_with("/1/manifest")
    {
        Json(json!({"version": 1, "entries": []})).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn request(State(state): State<Arc<Mutex<Cluster>>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path();
    let bytes = to_bytes(body, 1024 * 1024)
        .await
        .expect("fixture request size");
    let mut state = state.lock().expect("fake API state");
    if (parts.method == Method::POST && path == "/v1/fetch-sessions")
        || (parts.method == Method::DELETE && path.starts_with("/v1/sessions/"))
    {
        if !authorized(&parts.headers, EGRESS_TOKEN) {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        if parts.method == Method::POST {
            state.next_session += 1;
            let session = state.next_session;
            assert!(state.sessions.insert(session));
            return (
                StatusCode::CREATED,
                Json(json!({
                    "id": session.to_string(),
                    "token": format!("{session:064x}"),
                })),
            )
                .into_response();
        }
        let id = path
            .trim_start_matches("/v1/sessions/")
            .parse()
            .expect("fixture session ID");
        if !state.sessions.remove(&id) {
            return StatusCode::NOT_FOUND.into_response();
        }
        state.revoked_sessions.push(id);
        return Json(json!({"origins": []})).into_response();
    }
    if let Some(key) = path.strip_prefix("/v1/cache-plan/") {
        if !authorized(&parts.headers, CACHE_TOKEN) {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        if parts.method == Method::HEAD {
            return match state.cache.get(key) {
                Some(bytes) => (
                    [
                        ("content-length", bytes.len().to_string()),
                        ("repr-digest", representation_digest(bytes)),
                    ],
                    (),
                )
                    .into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            };
        }
        if parts.method != Method::PUT {
            return StatusCode::NOT_FOUND.into_response();
        }
        assert_eq!(parts.headers[header::IF_NONE_MATCH], "*");
        assert_eq!(
            parts.headers["content-digest"]
                .to_str()
                .expect("cache upload digest"),
            representation_digest(&bytes)
        );
        return match state.cache.get(key) {
            Some(old) if *old == bytes => StatusCode::NO_CONTENT,
            Some(_) => StatusCode::CONFLICT,
            None => {
                state.cache.insert(key.to_owned(), bytes);
                StatusCode::CREATED
            }
        }
        .into_response();
    }
    if let Some(key) = path.strip_prefix("/v1/cache-internal/") {
        if !authorized(&parts.headers, INTERNAL_TOKEN) {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        return match state.cache.get(key) {
            Some(bytes) if parts.method == Method::GET => (
                [("repr-digest", representation_digest(bytes))],
                bytes.clone(),
            )
                .into_response(),
            _ => StatusCode::NOT_FOUND.into_response(),
        };
    }
    if !authorized(&parts.headers, KUBE_TOKEN) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let collection = path == JOBS
        || path.strip_prefix(CORE).is_some_and(|tail| {
            matches!(
                tail,
                "/persistentvolumeclaims" | "/configmaps" | "/secrets" | "/pods"
            )
        });
    let query: BTreeMap<_, _> =
        url::form_urlencoded::parse(parts.uri.query().unwrap_or_default().as_bytes()).collect();
    let body = || serde_json::from_slice::<Value>(&bytes).expect("fixture Kubernetes JSON");
    match parts.method {
        Method::GET if path.ends_with("/pods") => {
            let uid = query["labelSelector"]
                .strip_prefix("batch.kubernetes.io/controller-uid=")
                .expect("Pod owner selector");
            let pods: Vec<_> = state
                .objects
                .values()
                .find(|object| object["kind"] == "Job" && object["metadata"]["uid"] == uid)
                .and_then(|job| {
                    let name = object_name(job);
                    state
                        .pod_statuses
                        .get(name)
                        .map(|status| pod(job, name, uid, status))
                })
                .into_iter()
                .collect();
            Json(json!({"items": pods})).into_response()
        }
        Method::GET if collection => {
            let prefix = format!("{path}/");
            let items: Vec<_> = state
                .objects
                .iter()
                .filter(|(key, _)| key.starts_with(&prefix))
                .map(|(_, object)| object.clone())
                .collect();
            // The first Job list belongs to startup. This orphan appears only
            // after that response's snapshot, so only the sweep can remove it.
            if path == JOBS {
                state.job_lists += 1;
                if let Some(job) = state.after_startup.take() {
                    state.objects.insert(object_key(JOBS, &job), job);
                }
            }
            Json(json!({"items": items})).into_response()
        }
        Method::GET => match state.objects.get(path) {
            Some(object) => Json(object.clone()).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        },
        Method::POST if collection => {
            let object = admit(path, body());
            if query.get("dryRun").is_some_and(|value| value == "All") {
                return (StatusCode::CREATED, Json(object)).into_response();
            }
            let key = object_key(path, &object);
            if state.objects.contains_key(&key) {
                return StatusCode::CONFLICT.into_response();
            }
            if path == JOBS {
                state.created_jobs.push(object_name(&object).to_owned());
            }
            state.objects.insert(key, object.clone());
            (StatusCode::CREATED, Json(object)).into_response()
        }
        Method::PATCH => {
            let Some(object) = state.objects.get_mut(path) else {
                return StatusCode::NOT_FOUND.into_response();
            };
            let patch = body();
            assert_eq!(
                patch["metadata"]["resourceVersion"],
                object["metadata"]["resourceVersion"]
            );
            assert_eq!(object["spec"]["suspend"], true);
            assert_eq!(patch["spec"]["suspend"], false);
            object["metadata"]["resourceVersion"] = json!("2");
            object["spec"]["suspend"] = json!(false);
            Json(object.clone()).into_response()
        }
        Method::DELETE => {
            let Some(object) = state.objects.get(path) else {
                return StatusCode::NOT_FOUND.into_response();
            };
            let options = body();
            if options["preconditions"]["uid"] != object["metadata"]["uid"]
                || options["propagationPolicy"] != "Foreground"
            {
                return StatusCode::CONFLICT.into_response();
            }
            let object = state.objects.remove(path).expect("existing object");
            let uid = &object["metadata"]["uid"];
            state
                .objects
                .retain(|_, child| child["metadata"]["ownerReferences"][0]["uid"] != *uid);
            state.pod_statuses.remove(object_name(&object));
            let job_lists = state.job_lists;
            state.deleted.insert(path.to_owned(), job_lists);
            Json(json!({"status": "Success"})).into_response()
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

fn cache_path(key: &CacheKey) -> String {
    format!(
        "{}/{}/{}",
        key.domain(),
        key.class().as_str(),
        key.path().as_str()
    )
}

fn representation_digest(bytes: &[u8]) -> String {
    repr_digest_header(
        &hex::encode(Sha256::digest(bytes))
            .parse()
            .expect("valid SHA-256"),
    )
}

fn object_name(object: &Value) -> &str {
    object["metadata"]["name"].as_str().expect("object name")
}

fn object_key(path: &str, object: &Value) -> String {
    format!("{path}/{}", object_name(object))
}

fn admit(path: &str, mut object: Value) -> Value {
    let name = object_name(&object).to_owned();
    let uid = format!("{name}-uid");
    object["metadata"]["uid"] = json!(uid);
    object["metadata"]["resourceVersion"] = json!("1");
    if path == JOBS {
        object["spec"]["selector"] =
            json!({"matchLabels": {"batch.kubernetes.io/controller-uid": uid}});
        let labels = &mut object["spec"]["template"]["metadata"]["labels"];
        for key in ["batch.kubernetes.io/controller-uid", "controller-uid"] {
            labels[key] = json!(uid);
        }
        for key in ["batch.kubernetes.io/job-name", "job-name"] {
            labels[key] = json!(name);
        }
    } else if path.ends_with("/secrets") {
        let token = object["stringData"]["token"]
            .as_str()
            .expect("Secret stringData");
        object["data"] = json!({"token": STANDARD.encode(token)});
        object
            .as_object_mut()
            .expect("Secret object")
            .remove("stringData");
    }
    object
}

fn pod(job: &Value, name: &str, uid: &str, status: &Value) -> Value {
    let template = &job["spec"]["template"];
    let mut metadata = template["metadata"].clone();
    metadata["name"] = json!(format!("{name}-pod"));
    metadata["namespace"] = json!(NAMESPACE);
    metadata["ownerReferences"] = json!([obsr_kube::job_owner_reference(name, uid, true)]);
    json!({"metadata": metadata, "spec": template["spec"], "status": status})
}
