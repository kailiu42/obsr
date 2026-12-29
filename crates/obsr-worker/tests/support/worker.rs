//! A real native KVM daemon with isolated loopback peers and a delegated cgroup.

use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use obsr_builder::kvm::{
    PROJECT_BOOT_EXTRACTOR_MEMORY_BYTES, PROJECT_BOOT_OVERLAY_MAX_BYTES,
    PROJECT_BOOT_PAIR_MAX_BYTES,
};
use rustix::process::{Pid, Signal, kill_process};
use tempfile::TempDir;
use tokio::process::{Child, Command};

use super::{
    GatewayServer, ProjectServices, StoreServer,
    gateway::Session,
    idp::{CLIENT_ID, Idp, SECRET},
    storage::ReplayInputs,
    tls::Pki,
    within, write_private,
};

pub(super) const MIB: u64 = 1024 * 1024;
const LOG_LIMIT: u64 = 8 * MIB;

pub(super) struct Settings {
    pub(super) memory_mib: u64,
    pub(super) root_mib: u64,
    pub(super) input_mib: u64,
    pub(super) output_mib: u64,
    pub(super) filesystem_mib: u64,
    pub(super) guest_reserved_mib: u64,
    pub(super) max_output_files: u32,
    pub(super) cache_mib: u64,
}

impl Settings {
    fn write(
        &self,
        root: &Path,
        pki: &Pki,
        gateway: &str,
        issuer: &str,
        storage: &str,
    ) -> Result<PathBuf> {
        let boot_memory = (self.input_mib * MIB)
            .min(PROJECT_BOOT_PAIR_MAX_BYTES + PROJECT_BOOT_OVERLAY_MAX_BYTES + 3)
            + PROJECT_BOOT_EXTRACTOR_MEMORY_BYTES;
        let overhead = 256;
        let memory_capacity =
            self.memory_mib + self.guest_reserved_mib + overhead + boot_memory.div_ceil(MIB);
        let disk_capacity = self.root_mib + self.input_mib + self.output_mib + self.filesystem_mib;
        fs::write(root.join("ca.pem"), &pki.ca)?;
        fs::write(root.join("client.pem"), &pki.client_cert)?;
        write_private(&root.join("client.key"), &pki.client_key);
        write_private(&root.join("secret"), SECRET);
        let config = root.join("worker.yaml");
        fs::write(
            &config,
            format!(
                r#"
capacity: {{cpu_millis: 1000, memory: {memory_capacity}, disk: {disk_capacity}}}
worker:
  id: integration-worker
  pool: integration
  hostarch: x86_64
  slots: 1
  jobs: 1
  shutdown_grace: 3s
gateway:
  url: "{gateway}"
  ca_file: "{root}/ca.pem"
  cert_file: "{root}/client.pem"
  key_file: "{root}/client.key"
oidc:
  issuer: "{issuer}"
  client_id: "{CLIENT_ID}"
  client_secret_file: "{root}/secret"
  ca_file: "{root}/ca.pem"
storage:
  trusted_origins: ["{storage}"]
  ca_file: "{root}/ca.pem"
build:
  root_dir: "{root}/roots"
  vm_type: kvm
  timeout: 20m
  logidlelimit: 5m
  logsizelimit: {LOG_LIMIT}
  kill_grace: 3s
  vm: {{memory: {memory}, disk: {disk}, overhead: {overhead}}}
  native_kvm:
    input_mib: {input}
    output_mib: {output}
    filesystem_mib: {filesystem}
    guest_reserved_mib: {reserved}
    max_output_files: {max_output_files}
    root_overcommit_ratio: 1
cache:
  dir: "{root}/cache"
  size: {cache_bytes}
telemetry:
  listen: "127.0.0.1:0"
"#,
                root = root.display(),
                memory = self.memory_mib,
                disk = self.root_mib,
                input = self.input_mib,
                output = self.output_mib,
                filesystem = self.filesystem_mib,
                reserved = self.guest_reserved_mib,
                max_output_files = self.max_output_files,
                cache_bytes = self.cache_mib * MIB,
            ),
        )?;
        Ok(config)
    }
}

pub(super) struct Worker {
    child: Child,
    pub(super) root: TempDir,
    cgroup: PathBuf,
    pub(super) gateway: GatewayServer,
    pub(super) storage: StoreServer,
    _idp: Idp,
}

impl Worker {
    pub(super) async fn start(
        inputs: ReplayInputs,
        services: ProjectServices,
        settings: &Settings,
    ) -> Result<Self> {
        let delegated = fs::canonicalize(
            std::env::var_os("OBSR_NATIVE_KVM_CGROUP").context("set OBSR_NATIVE_KVM_CGROUP")?,
        )?;
        ensure!(
            delegated.join("cgroup.type").is_file(),
            "OBSR_NATIVE_KVM_CGROUP must name a dedicated writable cgroup v2 directory"
        );
        let pki = Pki::new();
        let storage = StoreServer::start(&pki, Some(inputs)).await;
        let idp = Idp::start(&pki, 1800).await;
        let gateway = GatewayServer::start_with_project_inputs(
            &pki,
            idp.credentials.clone(),
            &storage,
            services,
        )
        .await;
        let root = tempfile::tempdir()?;
        let config = settings.write(
            root.path(),
            &pki,
            &gateway.url,
            &idp.issuer,
            &storage.origin,
        )?;
        let executable = env!("CARGO_BIN_EXE_obsr-worker");
        let validate = Command::new(executable)
            .args(["config", "validate", "--config"])
            .arg(&config)
            .kill_on_drop(true)
            .output()
            .await
            .context("run obsr-worker config validate")?;
        ensure!(
            validate.status.success(),
            "native worker configuration rejected: {}",
            String::from_utf8_lossy(&validate.stderr)
        );
        let stdout = File::create(root.path().join("worker.log"))?;
        let stderr = File::create(root.path().join("worker.err"))?;
        let cgroup = delegated.join(root.path().file_name().context("unnamed fixture root")?);
        fs::create_dir(&cgroup).with_context(|| format!("create {}", cgroup.display()))?;
        let child = Command::new("/bin/sh")
            .args([
                "-ec",
                "printf '%s\\n' \"$$\" > \"$1/cgroup.procs\"; shift; exec \"$@\"",
                "native-worker",
            ])
            .arg(&cgroup)
            .arg(executable)
            .args(["run", "--config"])
            .arg(config)
            .env("TOKIO_WORKER_THREADS", "2")
            .env("RUST_LOG", "info")
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1")
            .stdout(stdout)
            .stderr(stderr)
            .kill_on_drop(true)
            .spawn()
            .context("launch obsr-worker")?;
        Ok(Self {
            child,
            root,
            cgroup,
            gateway,
            storage,
            _idp: idp,
        })
    }

    pub(super) async fn connect(&mut self) -> Result<Session> {
        tokio::select! {
            session = self.gateway.accept_within(Duration::from_secs(75)) => {
                session.with_context(|| format!("no worker session: {}", self.output()))
            }
            status = self.child.wait() => {
                anyhow::bail!("worker exited before connecting ({status:?}): {}", self.output())
            }
        }
    }

    pub(super) fn output(&self) -> String {
        let read = |name| match fs::read(self.root.path().join(name)) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(error) => format!("could not read {name}: {error}"),
        };
        format!("{}\n{}", read("worker.log"), read("worker.err"))
    }

    pub(super) async fn stop(mut self, mut session: Session) -> Result<()> {
        let pid = self.child.id().context("worker has no process ID")?;
        let pid = Pid::from_raw(i32::try_from(pid)?).context("worker process ID is zero")?;
        kill_process(pid, Signal::TERM).context("signal SIGTERM to obsr-worker")?;
        within("worker to close its request stream", async {
            while session.next_or_eof().await.is_some() {}
        })
        .await;
        drop(session);
        let status = within("obsr-worker to exit after draining", self.child.wait()).await?;
        ensure!(
            status.success(),
            "worker did not stop cleanly ({status}): {}",
            self.output()
        );
        for child in fs::read_dir(&self.cgroup)? {
            let child = child?;
            if child.file_type()?.is_dir() {
                fs::remove_dir(child.path())?;
            }
        }
        fs::remove_dir(self.cgroup)?;
        Ok(())
    }
}
