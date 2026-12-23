use std::{
    collections::BTreeMap,
    io,
    net::{SocketAddr, UdpSocket},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json, Router, body,
    extract::{Request, State},
    http::header,
    response::{IntoResponse, Response},
    serve::Listener,
};
use obsr_proto::worker::v1::{CancelMode, JobOutcome};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
use tempfile::TempDir;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use super::*;
use crate::{Runtime, cache::BinaryCache, config::WorkerConfig, gateway::Gateway, resources, slot};

const JOBS: &str = "/apis/batch/v1/namespaces/builds/jobs";
const PODS: &str = "/api/v1/namespaces/builds/pods";
const TOKEN: &str = "fixture-projected-identity";

#[tokio::test]
async fn restart_preserves_active_round_cleans_owned_orphans_and_deletes_on_discard() -> Result<()>
{
    let api = Api::start().await?;
    let root = tempfile::tempdir()?;
    let config: WorkerConfig = serde_json::from_value(json!({
        "worker": {"id": "test-controller", "pool": "test"},
        "gateway": {"url": "https://gateway.example.invalid", "ca_file": api.account.path().join("ca.crt")},
        "oidc": {"issuer": "https://issuer.example.invalid", "client_id": "test", "client_secret_file": root.path().join("unused")},
        "storage": {"trusted_origins": ["https://storage.example.invalid"], "ca_file": api.account.path().join("ca.crt")},
        "build": {"obs_build": "/usr/bin/obs-build", "root_dir": root.path(), "vm_type": "kube"},
        "cache": {"dir": root.path().join("cache")},
        "kubernetes": {
            "namespace": "builds",
            "owner": "controller",
            "image": format!("registry.example.invalid/worker@sha256:{}", "1".repeat(64)),
            "apparmor_profile": "obsr-test",
            "storage_ip": "192.0.2.10",
            "storage_hostname": "storage.example.invalid",
            "node_selector": {"obsr.io.node-restriction.kubernetes.io/build": "true"}
        }
    }))?;
    let cfg = config.kubernetes.as_ref().context("Kubernetes settings")?;
    let initial = api.controller(cfg, root.path()).await?;
    api.put(PREFLIGHT_JOB, "controller", "preflight-old");
    initial.preflight().await.context("run startup preflight")?;
    {
        let state = api.state.lock().expect("fake API state");
        assert!(
            state.preflight_pod_read,
            "preflight did not observe its new Job's Pod"
        );
        assert!(
            !state.jobs.contains_key(PREFLIGHT_JOB),
            "preflight Job was left behind"
        );
    }

    const SLOT: u32 = 2;
    const CURRENT: &str = "obsrb-29-2-1";
    const OLD_ROUND: &str = "obsrb-29-2-0";
    const FOREIGN: &str = "obsrb-2a-1-0";
    let mut assignment = AssignJob {
        job_id: 41,
        attempt: 2,
        lease_id: 10,
        ..Default::default()
    };
    initial.initialize(SLOT, &assignment)?;
    let mut progress = state::Progress::default();
    progress.retry("old-node");
    progress.started = true;
    progress.save(&initial.slot_root(SLOT))?;
    assignment.lease_id = 11;
    initial.persist_lease(SLOT, assignment.lease_id)?;
    api.put(CURRENT, "controller", "active-uid");
    api.put(OLD_ROUND, "controller", "orphan-uid");
    api.put(FOREIGN, "another-controller", "foreign-uid");
    drop(initial);

    let restarted = api.controller(cfg, root.path()).await?;
    assert_eq!(
        restarted.recover().await?,
        vec![(SLOT, assignment.clone(), true)],
        "restart did not restore the active slot, lease, and started state"
    );
    {
        let state = api.state.lock().expect("fake API state");
        assert!(
            state.jobs.contains_key(CURRENT),
            "restart deleted the active retry round"
        );
        assert!(
            !state.jobs.contains_key(OLD_ROUND),
            "restart retained an owned orphan"
        );
        assert!(
            state.jobs.contains_key(FOREIGN),
            "restart deleted another controller's Job"
        );
    }

    let runtime = Arc::new(Runtime {
        plane: config.plane()?,
        gateway: Gateway::new(&config).await?,
        cache: BinaryCache::open(&config.cache).await?,
        resources: resources::Resources::fixture(
            ResourceVector::default(),
            ResourceVector::default(),
        ),
        cgroups: None,
        native_kvm: None,
        ready: watch::channel(false).0,
        kube: Some(restarted),
        config,
    });
    let (events, mut received) = mpsc::unbounded_channel();
    let recovered = slot::recover(runtime, SLOT, assignment, events);
    recovered.stop(CancelMode::Discard);
    let event = timeout(Duration::from_secs(3), received.recv())
        .await?
        .context("recovered slot closed before reporting cancellation")?;
    let slot::Event::Finished(slot, result) = event else {
        bail!("cancellation did not finish the slot without draining");
    };
    assert_eq!((slot, result.job_id, result.attempt), (SLOT, 41, 2));
    assert_eq!(result.outcome(), JobOutcome::Failed);
    assert!(
        !result.committed,
        "a discarded Job attempted to publish results"
    );
    let state = api.state.lock().expect("fake API state");
    assert!(
        !state.jobs.contains_key(CURRENT),
        "discard left the recovered Job running"
    );
    assert!(
        state.jobs.contains_key(FOREIGN),
        "discard touched an unrelated Job"
    );
    Ok(())
}

#[derive(Default)]
struct Cluster {
    jobs: BTreeMap<String, Value>,
    preflight_pod_read: bool,
}

struct Api {
    state: Arc<Mutex<Cluster>>,
    account: TempDir,
    address: SocketAddr,
    task: JoinHandle<()>,
}

impl Api {
    async fn start() -> Result<Self> {
        // Route lookup chooses an assigned non-loopback address without sending any traffic.
        // The projected-account client intentionally rejects loopback service addresses.
        let route = UdpSocket::bind("0.0.0.0:0")?;
        route
            .connect("192.0.2.1:9")
            .context("find local Kubernetes fixture address")?;
        let tcp = TcpListener::bind((route.local_addr()?.ip(), 0)).await?;
        let address = tcp.local_addr()?;
        let account = tempfile::tempdir()?;
        let mut ca = CertificateParams::default();
        ca.distinguished_name
            .push(DnType::CommonName, "OBSR Kubernetes test CA");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_key = KeyPair::generate()?;
        fs::write(
            account.path().join("ca.crt"),
            ca.self_signed(&ca_key)?.pem(),
        )?;
        fs::write(account.path().join("namespace"), "controller-system\n")?;
        fs::write(account.path().join("token"), TOKEN)?;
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
        let listener = Https {
            tcp,
            tls: TlsAcceptor::from(Arc::new(tls)),
        };
        let state = Arc::new(Mutex::new(Cluster::default()));
        let app = Router::new().fallback(request).with_state(state.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve fake Kubernetes API");
        });
        Ok(Self {
            state,
            account,
            address,
            task,
        })
    }

    async fn controller(&self, cfg: &Kubernetes, root: &Path) -> Result<Controller> {
        let client = Client::from_projected_account(self.address, self.account.path(), |ns| {
            ns != cfg.namespace
        })
        .await?;
        Controller::with_client(cfg, root.to_owned(), client).await
    }

    fn put(&self, name: &str, owner: &str, uid: &str) {
        self.state.lock().expect("fake API state").jobs.insert(
            name.to_owned(),
            json!({"metadata": {"name": name, "labels": {(OWNER): owner}, "uid": uid}}),
        );
    }
}

impl Drop for Api {
    fn drop(&mut self) {
        self.task.abort();
    }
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
            if let Ok(Ok(stream)) = timeout(Duration::from_secs(1), self.tls.accept(tcp)).await {
                return (stream, address);
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

async fn request(State(state): State<Arc<Mutex<Cluster>>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    if parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        != Some(TOKEN)
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let body = if matches!(parts.method, Method::POST | Method::DELETE) {
        let Ok(bytes) = body::to_bytes(body, 256 * 1024).await else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let Ok(json) = serde_json::from_slice(&bytes) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        json
    } else {
        Value::Null
    };
    let mut cluster = state.lock().expect("fake API state");
    let selector = parts.uri.query().and_then(|query| {
        url::form_urlencoded::parse(query.as_bytes())
            .find(|(key, _)| key == "labelSelector")
            .map(|(_, selector)| selector)
    });
    match (parts.method, parts.uri.path()) {
        (Method::GET, "/version") => Json(json!({"major": "1", "minor": "36+"})).into_response(),
        (Method::GET, JOBS) => {
            if selector.as_deref() != Some("obsr.build/owner=controller") {
                return StatusCode::BAD_REQUEST.into_response();
            }
            let owned: Vec<_> = cluster
                .jobs
                .values()
                .filter(|job| job["metadata"]["labels"][OWNER] == "controller")
                .collect();
            Json(json!({"kind": "JobList", "items": owned})).into_response()
        }
        (Method::POST, JOBS) if body["metadata"]["name"] == PREFLIGHT_JOB => {
            if cluster.jobs.contains_key(PREFLIGHT_JOB) {
                return StatusCode::CONFLICT.into_response();
            }
            let mut body = body;
            body["metadata"]["uid"] = json!("preflight-new");
            let response = Json(&body).into_response();
            cluster.jobs.insert(PREFLIGHT_JOB.to_owned(), body);
            response
        }
        (Method::GET, PODS) => {
            if selector.as_deref()
                != Some("batch.kubernetes.io/job-name=obsrb-preflight,obsr.build/owner=controller")
                || cluster
                    .jobs
                    .get(PREFLIGHT_JOB)
                    .is_none_or(|job| job["metadata"]["uid"] != "preflight-new")
            {
                return StatusCode::BAD_REQUEST.into_response();
            }
            cluster.preflight_pod_read = true;
            Json(json!({"kind": "PodList", "items": [{
                "metadata": {
                    "name": "node-preflight",
                    "ownerReferences": [{"kind": "Job", "uid": "preflight-new"}]
                },
                "status": {"phase": "Succeeded"}
            }]}))
            .into_response()
        }
        (method, path) => {
            let Some(job) = path
                .strip_prefix(JOBS)
                .and_then(|path| path.strip_prefix('/'))
            else {
                return StatusCode::METHOD_NOT_ALLOWED.into_response();
            };
            let Some(existing) = cluster.jobs.get(job) else {
                return StatusCode::NOT_FOUND.into_response();
            };
            match method {
                Method::GET => Json(existing).into_response(),
                Method::DELETE
                    if body["propagationPolicy"] == "Foreground"
                        && body["preconditions"]["uid"] == existing["metadata"]["uid"] =>
                {
                    cluster.jobs.remove(job);
                    Json(json!({"status": "Success"})).into_response()
                }
                Method::DELETE => StatusCode::CONFLICT.into_response(),
                _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
            }
        }
    }
}
