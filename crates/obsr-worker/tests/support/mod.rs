mod gateway;
mod idp;
pub(crate) mod replay;
mod storage;
mod tls;

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::OnceLock;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use md5::Md5;
use obsr_proto::worker::v1::{AssignJob, CancelJob, CancelMode, LeaseRenewed};
use rustix::process::{Pid, Signal, kill_process};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tokio::process::{Child, Command};
use tokio::time::{interval, timeout};

pub(crate) use self::gateway::{
    CertificateReply, CommitReply, GatewayServer, ProjectInputReply, ProjectServices, Published,
    ResolveReply, Session,
};
use self::idp::{CLIENT_ID, Idp, SECRET};
use self::storage::ReplayInputs;
pub(crate) use self::storage::{PatchFault, StoreServer};
use self::tls::Pki;

pub(crate) const RECIPE_NAME: &str = "demo.spec";
pub(crate) const RECIPE: &[u8] = b"Name: demo\n";
pub(crate) const BINARY: &[u8] = b"fixture build dependency\n";
pub(crate) const BINARY_MD5: &str = "0123456789abcdef0123456789abcdef";
pub(crate) const LOG_START: &str = "fixture build has started and is awaiting release";
pub(crate) const LOG_END: &str = "fixture build is complete";

const FIXTURE: &str = include_str!("../fixtures/fake-obs-build");
const DEADLINE: Duration = Duration::from_secs(10);

pub(crate) fn project_public_key_armor() -> &'static [u8] {
    static ARMOR: OnceLock<String> = OnceLock::new();
    // Valid, noncanonical wire bytes make accidental normalization observable.
    ARMOR
        .get_or_init(|| include_str!("../fixtures/project-public-key.asc").replace('\n', "\r\n"))
        .as_bytes()
}

pub(crate) struct Worker {
    child: Child,
    root: TempDir,
    replay_group: Option<PathBuf>,
    pub(crate) gateway: GatewayServer,
    pub(crate) storage: StoreServer,
    idp: Idp,
}

enum BuildRunner {
    Fixture,
    ProjectInputs {
        sources: &'static [(&'static str, &'static [u8])],
        services: ProjectServices,
    },
    Resources {
        timeout: &'static str,
    },
    ObsBuild,
}

impl Worker {
    pub(crate) async fn start(slots: u32, token_ttl: u64) -> Self {
        Self::with_sandbox(slots, token_ttl, "podman").await
    }

    pub(crate) async fn with_sandbox(slots: u32, token_ttl: u64, sandbox: &str) -> Self {
        Self::launch(slots, token_ttl, sandbox, BuildRunner::Fixture, None).await
    }

    pub(crate) async fn with_resources(slots: u32, timeout: &'static str) -> Self {
        Self::launch(slots, 120, "kvm", BuildRunner::Resources { timeout }, None).await
    }

    pub(crate) async fn with_certificate(
        sources: &'static [(&'static str, &'static [u8])],
        service: bool,
    ) -> Self {
        Self::with_project_inputs(
            sources,
            ProjectServices {
                certificate: service,
                public_key: false,
            },
        )
        .await
    }

    pub(crate) async fn with_project_inputs(
        sources: &'static [(&'static str, &'static [u8])],
        services: ProjectServices,
    ) -> Self {
        Self::launch(
            1,
            120,
            "kvm",
            BuildRunner::ProjectInputs { sources, services },
            None,
        )
        .await
    }

    pub(crate) fn expect_build_certificate(&self, pem: &[u8]) {
        fs::write(
            self.root.path().join("control/project-certificate.pem"),
            pem,
        )
        .expect("write expected public certificate");
    }

    pub(crate) fn expect_build_public_key(&self, armor: &[u8]) {
        fs::write(
            self.root.path().join("control/project-public-key.asc"),
            armor,
        )
        .expect("write expected public key");
    }

    async fn launch(
        slots: u32,
        token_ttl: u64,
        sandbox: &str,
        runner: BuildRunner,
        replay: Option<ReplayInputs>,
    ) -> Self {
        let pki = Pki::new();
        let storage = if let BuildRunner::ProjectInputs { sources, .. } = runner {
            StoreServer::start_with_sources(&pki, replay, sources).await
        } else {
            StoreServer::start(&pki, replay).await
        };
        let idp = Idp::start(&pki, token_ttl).await;
        let gateway = match runner {
            BuildRunner::ProjectInputs {
                services:
                    ProjectServices {
                        certificate: true,
                        public_key: false,
                    },
                ..
            } => {
                GatewayServer::start_with_project_certificate(
                    &pki,
                    idp.credentials.clone(),
                    &storage,
                )
                .await
            }
            BuildRunner::ProjectInputs { services, .. } => {
                GatewayServer::start_with_project_inputs(
                    &pki,
                    idp.credentials.clone(),
                    &storage,
                    services,
                )
                .await
            }
            _ => GatewayServer::start(&pki, idp.credentials.clone(), &storage).await,
        };
        let root = tempfile::tempdir().expect("create worker test directory");
        let ca = root.path().join("ca.pem");
        let cert = root.path().join("client.pem");
        let key = root.path().join("client.key");
        let secret = root.path().join("secret");
        let config = root.path().join("worker.yaml");
        let (build, build_timeout, idle_timeout) = match runner {
            BuildRunner::ObsBuild => (PathBuf::from("/usr/bin/build"), "20m", "5m"),
            BuildRunner::Fixture
            | BuildRunner::ProjectInputs { .. }
            | BuildRunner::Resources { .. } => {
                let build = root.path().join("fake-obs-build");
                fs::create_dir(root.path().join("control")).expect("create build controls");
                fs::write(&build, FIXTURE).expect("write fake build executable");
                fs::set_permissions(&build, fs::Permissions::from_mode(0o700))
                    .expect("make fixture executable");
                let timeout = match runner {
                    BuildRunner::Resources { timeout } => timeout,
                    _ => "30s",
                };
                (build, timeout, "25s")
            }
        };
        let (capacity, capabilities, vm, cache_size) = match runner {
            BuildRunner::Resources { .. } => (
                "capacity: {cpu_millis: 1000, memory: 128, disk: 128}",
                "  capabilities: [fixture-resource]",
                "  vm: {memory: 16, disk: 32, swap: 2, overhead: 8}",
                "  size: 1048576",
            ),
            BuildRunner::ObsBuild => (
                "capacity: {cpu_millis: 1000, memory: 2048, disk: 2048}",
                "",
                "",
                "  size: 1073741824",
            ),
            BuildRunner::Fixture | BuildRunner::ProjectInputs { .. } => ("", "", "", ""),
        };
        let roots = root.path().join("roots");
        let cache = root.path().join("cache");
        fs::create_dir(&roots).expect("create slot parent");
        fs::create_dir(&cache).expect("create cache directory");
        fs::write(&ca, pki.ca).expect("write trusted CA");
        fs::write(&cert, pki.client_cert).expect("write mTLS certificate");
        write_private(&key, &pki.client_key);
        write_private(&secret, SECRET);
        fs::write(
            &config,
            format!(
                r#"
{capacity}
worker:
  id: integration-worker
  pool: integration
  hostarch: x86_64
  slots: {slots}
  shutdown_grace: 3s
{capabilities}
gateway:
  url: "{gateway_url}"
  ca_file: "{ca}"
  cert_file: "{cert}"
  key_file: "{key}"
oidc:
  issuer: "{issuer}"
  client_id: "{CLIENT_ID}"
  client_secret_file: "{secret}"
  ca_file: "{ca}"
storage:
  trusted_origins: ["{origin}"]
  ca_file: "{ca}"
  retry:
    initial_backoff: 10ms
    max_backoff: 40ms
build:
  obs_build: "{build}"
  root_dir: "{roots}"
  vm_type: {sandbox}
  timeout: {build_timeout}
  logidlelimit: {idle_timeout}
  kill_grace: 3s
{vm}
cache:
  dir: "{cache}"
{cache_size}
telemetry:
  listen: "127.0.0.1:0"
"#,
                gateway_url = gateway.url,
                issuer = idp.issuer,
                origin = storage.origin,
                ca = ca.display(),
                cert = cert.display(),
                key = key.display(),
                secret = secret.display(),
                build = build.display(),
                roots = roots.display(),
                cache = cache.display(),
            ),
        )
        .expect("write worker settings");
        let replay_group =
            matches!(runner, BuildRunner::ObsBuild).then(|| replay_group(root.path()));
        let child = Self::spawn(root.path(), replay_group.as_deref());
        Self {
            child,
            root,
            replay_group,
            gateway,
            storage,
            idp,
        }
    }

    fn spawn(root: &Path, replay_group: Option<&Path>) -> Child {
        let stdout = File::create(root.join("worker.log")).expect("capture worker output");
        let stderr = File::create(root.join("worker.err")).expect("capture worker errors");
        let mut command = if let Some(group) = replay_group {
            let mut shell = Command::new("/bin/sh");
            shell
                .args([
                    "-ec",
                    "printf '%s\\n' \"$$\" > \"$1/cgroup.procs\"; shift; exec \"$@\"",
                    "replay-worker",
                ])
                .arg(group)
                .arg(env!("CARGO_BIN_EXE_obsr-worker"));
            shell
        } else {
            Command::new(env!("CARGO_BIN_EXE_obsr-worker"))
        };
        command
            .args(["run", "--config"])
            .arg(root.join("worker.yaml"))
            .env("OBSR_TEST_OUTSIDE_ENV", "not-for-builds")
            .env("TOKIO_WORKER_THREADS", "2")
            .env("RUST_LOG", "info,obsr_worker::slot::runner=debug")
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1")
            .stdout(stdout)
            .stderr(stderr)
            .kill_on_drop(true)
            .spawn()
            .expect("launch obsr-worker")
    }

    pub(crate) async fn restart(&mut self) {
        self.child.kill().await.expect("kill old worker");
        self.child = Self::spawn(self.root.path(), self.replay_group.as_deref());
    }

    pub(crate) async fn connect(&mut self) -> Session {
        // A startup/configuration error is substantially more useful than a
        // timeout waiting for the first network frame.
        tokio::select! {
            session = self.gateway.accept() => session,
            status = self.child.wait() => panic!(
                "worker exited before connecting ({status:?}): {}",
                self.output()
            ),
        }
    }

    pub(crate) async fn wait_build(&self, slot: u32) -> Build {
        let control = self.root.path().join("control");
        let prefix = format!("running.{slot}.");
        let mut ticker = interval(Duration::from_millis(10));
        within(
            "fake build to read its inputs and reach its release gate",
            async {
                loop {
                    ticker.tick().await;
                    for entry in fs::read_dir(&control).expect("read fixture controls") {
                        let entry = entry.expect("read fixture control entry");
                        let name = entry.file_name();
                        if let Some(pid) = name.to_str().and_then(|name| name.strip_prefix(&prefix))
                        {
                            fs::remove_file(entry.path()).expect("consume build-start marker");
                            return Build {
                                control,
                                pid: pid.to_owned(),
                            };
                        }
                    }
                }
            },
        )
        .await
    }

    pub(crate) fn block_slot_initialization(&self, slot: u32) {
        fs::write(self.root.path().join("roots").join(slot.to_string()), [])
            .expect("block creation of private job directory");
    }

    pub(crate) fn block_slot_cleanup(&self, slot: u32) {
        let root = self.root.path();
        fs::rename(
            root.join("roots").join(slot.to_string()),
            root.join(format!("saved-slot-{slot}")),
        )
        .expect("move staged slot root");
        self.block_slot_initialization(slot);
    }

    pub(crate) fn hold_kills(&self) {
        fs::write(self.root.path().join("control/hold-kills"), []).expect("hold fake build kills");
    }

    pub(crate) fn allow_kills(&self) {
        fs::remove_file(self.root.path().join("control/hold-kills"))
            .expect("allow fake build kills");
    }

    pub(crate) fn cache_file(&self) -> PathBuf {
        let sha = hex_sha256(BINARY);
        self.root.path().join("cache").join(&sha[..2]).join(sha)
    }

    pub(crate) fn cache_temp_is_empty(&self) -> bool {
        fs::read_dir(self.root.path().join("cache/.tmp"))
            .expect("cache temporary directory")
            .next()
            .is_none()
    }

    pub(crate) fn rotate_secret(&self) {
        const NEW_SECRET: &str = "rotated-test-secret";
        let replacement = self.root.path().join("replacement-secret");
        write_private(&replacement, NEW_SECRET);
        fs::rename(replacement, self.root.path().join("secret")).expect("rotate secret file");
        self.idp.credentials.rotate(NEW_SECRET);
    }

    pub(crate) fn interrupt_idp(&self) {
        self.idp.credentials.interrupt();
    }

    pub(crate) fn refresh_failures(&self) -> usize {
        self.idp.credentials.failures()
    }

    pub(crate) fn use_untrusted_input(&self) {
        self.gateway
            .use_input_url(format!("{}/untrusted-input", self.idp.issuer));
    }

    pub(crate) fn untrusted_input_gets(&self) -> usize {
        self.idp.untrusted_gets.load(Ordering::Relaxed)
    }

    pub(crate) fn terminate(&self) {
        let pid = self.child.id().expect("worker has a process ID");
        let pid = Pid::from_raw(i32::try_from(pid).expect("process ID fits pid_t"))
            .expect("worker process ID is nonzero");
        kill_process(pid, Signal::TERM).expect("signal SIGTERM to obsr-worker");
    }

    pub(crate) async fn exited(&mut self) -> ExitStatus {
        within("obsr-worker to exit after draining", self.child.wait())
            .await
            .expect("wait for obsr-worker")
    }

    pub(crate) fn output(&self) -> String {
        let stdout =
            fs::read_to_string(self.root.path().join("worker.log")).expect("read daemon output");
        format!("{stdout}\n{}", self.stderr())
    }

    pub(crate) fn stderr(&self) -> String {
        fs::read_to_string(self.root.path().join("worker.err")).expect("read daemon stderr")
    }
}

pub(crate) struct Build {
    control: PathBuf,
    pid: String,
}

impl Build {
    pub(crate) fn hold_pipes(&self) {
        fs::write(self.control.join("hold-pipes"), []).expect("request inherited output pipes");
    }

    pub(crate) fn held_pipes(&self) -> bool {
        self.control
            .join(format!("holding-pipes.{}", self.pid))
            .exists()
    }

    pub(crate) fn finish(&self) {
        fs::write(self.control.join(format!("build.{}", self.pid)), [])
            .expect("release fake build");
    }

    pub(crate) async fn wait_for_kill(&self) {
        let path = self.control.join(format!("killing.{}", self.pid));
        let mut ticker = interval(Duration::from_millis(10));
        within("build --kill to reach its release gate", async {
            while !path.exists() {
                ticker.tick().await;
            }
        })
        .await;
    }

    pub(crate) fn release_kill(&self) {
        fs::write(self.control.join(format!("kill.{}", self.pid)), [])
            .expect("release fake build --kill");
    }
}

pub(crate) fn assign(job: u64, lease: u64) -> AssignJob {
    assign_sources(job, lease, &[(RECIPE_NAME, RECIPE)])
}

pub(crate) fn assign_sources(job: u64, lease: u64, sources: &[(&str, &[u8])]) -> AssignJob {
    let revision = source_revision(sources);
    let buildinfo = format!(
        r#"<buildinfo project="Test" package="demo" repository="standard">
  <arch>x86_64</arch>
  <srcmd5>{revision}</srcmd5>
  <verifymd5>{revision}</verifymd5>
  <file>{RECIPE_NAME}</file>
  <config>Type: spec</config>
  <bdep name="toolchain" version="1" release="1" arch="x86_64" project="Base" repository="standard" repoarch="x86_64" package="toolchain" binary="toolchain.rpm" hdrmd5="{BINARY_MD5}"/>
</buildinfo>"#,
    );
    assignment(job, lease, 90, buildinfo)
}

fn assignment(job: u64, lease: u64, lease_ttl: u64, buildinfo: String) -> AssignJob {
    AssignJob {
        job_id: job,
        attempt: 1,
        lease_id: lease,
        lease_expires_at: unix_after(lease_ttl),
        job_name: format!("fixture-{job}"),
        buildinfo: buildinfo.into_bytes(),
        capability_token: capability(job, lease),
        ..Default::default()
    }
}

pub(crate) fn renew(job_id: u64, lease_id: u64) -> LeaseRenewed {
    LeaseRenewed {
        job_id,
        attempt: 1,
        lease_id,
        lease_expires_at: unix_after(90),
        capability_token: capability(job_id, lease_id),
    }
}

fn replay_group(root: &Path) -> PathBuf {
    static DELEGATION: OnceLock<()> = OnceLock::new();
    let delegated = Path::new("/sys/fs/cgroup");
    DELEGATION.get_or_init(|| {
        // Never enable controllers at the host hierarchy root.
        assert_eq!(
            std::process::id(),
            1,
            "run the real replay binary as container PID 1"
        );
        assert!(
            delegated.join("cgroup.type").is_file(),
            "real replays require a private cgroup namespace"
        );
        let harness = delegated.join("replay-harness");
        fs::create_dir(&harness).expect("create replay harness cgroup");
        fs::write(harness.join("cgroup.procs"), "1").expect("move harness into its own cgroup");
        fs::write(
            delegated.join("cgroup.subtree_control"),
            "+cpu +memory +pids",
        )
        .expect("enable controllers in the private container cgroup");
    });
    let slot = delegated.join(root.file_name().expect("temporary replay directory name"));
    fs::create_dir(&slot).expect("delegate a cgroup to the replay worker");
    slot
}

pub(crate) fn cancel(job_id: u64, mode: CancelMode) -> CancelJob {
    CancelJob {
        job_id,
        attempt: 1,
        mode: mode.into(),
    }
}

pub(crate) fn revision() -> String {
    source_revision(&[(RECIPE_NAME, RECIPE)])
}

fn source_revision(sources: &[(&str, &[u8])]) -> String {
    let mut sources = sources.to_vec();
    sources.sort_unstable_by_key(|(name, _)| *name);
    let mut listing = String::new();
    for (name, bytes) in sources {
        writeln!(&mut listing, "{}  {name}", hex_md5(bytes)).expect("write source revision");
    }
    hex_md5(listing.as_bytes())
}

fn capability(job: u64, lease: u64) -> String {
    format!("obsrcap.fixture-{job}-{lease}")
}

fn unix_after(seconds: u64) -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("Unix clock")
        .as_secs()
        + seconds
}

fn hex_md5(data: &[u8]) -> String {
    lower_hex(&Md5::digest(data))
}

fn hex_sha256(data: &[u8]) -> String {
    lower_hex(&Sha256::digest(data))
}

fn lower_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut text, "{byte:02x}").expect("write hex into string");
    }
    text
}

fn write_private(path: &Path, value: &str) {
    OpenOptions::new()
        .mode(0o600)
        .create_new(true)
        .write(true)
        .open(path)
        .expect("create private fixture file")
        .write_all(value.as_bytes())
        .expect("write private fixture file");
}

pub(crate) async fn within<T>(description: &str, future: impl Future<Output = T>) -> T {
    timeout(DEADLINE, future)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {description}"))
}
