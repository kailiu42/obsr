//! The local source service boundary: no package code executes on the host.

mod config;

use std::{
    borrow::Cow,
    env,
    path::Path,
    process::Stdio,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use obsr_model::service::{ServiceProgram, ServiceStep};
use serde::de::DeserializeOwned;
use tempfile::TempDir;
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdout, Command},
    time::{Instant, timeout, timeout_at},
};

use super::WcError;
use config::{Download, Host, Image};

const PODMAN: &str = "/usr/bin/podman";
const LAUNCHER: &str = include_str!("podman/launcher.py");
const CONFIG_OVERRIDE: &str = "sandbox.conf";
// Keep the user's storage, runtime, and cgroup settings, not convenience mounts
// or devices from inherited containers.conf files.
const CONTAINER_POLICY: &str = r#"
[containers]
annotations = [{append = false}]
devices = [{append = false}]
volumes = [{append = false}]
host_containers_internal_ip = "none"
keyring = true
label = true
no_hosts = false
"#;
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);
const STEP_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_ARG_BYTES: usize = 64 * 1024;
const MAX_METADATA_BYTES: u64 = 256 * 1024;
const MEMORY_BYTES: u64 = 1 << 30;
// Match the service worker's input/output/tmp transfer ceilings.
const WORK_BYTES: u64 = 512 << 20;
const OUTPUT_BYTES: u64 = 896 << 20;
const TEMP_BYTES: u64 = 128 << 20;
const OUTPUT_FILES: usize = 4_096;
const PIDS: u64 = 128;

/// Bound literal arguments for all selected steps before starting the first one.
pub(super) fn validate_step(step: &ServiceStep) -> Result<(), WcError> {
    step.validate_program()
        .map_err(|_| invalid("invalid local source service arguments"))?;
    let bytes = step.params.iter().try_fold(0, |total, param| {
        // The worker passes each pair as `--name`, `value`, including repeatable parameters.
        let total = total + param.name.len() + param.value.len() + 4;
        (total <= MAX_ARG_BYTES).then_some(total)
    });
    bytes
        .map(|_| ())
        .ok_or_else(|| invalid("local source service arguments exceed the size limit"))
}

pub(super) struct Sandbox {
    image_id: String,
    seccomp_profile: String,
    seccomp_filters: u32,
    download: Option<Download>,
    state: TempDir,
    name_prefix: String,
    sequence: AtomicUsize,
}

impl Sandbox {
    /// Verify the local image and launch an empty probe under each required isolation policy.
    pub(super) async fn prepare(network: bool) -> Result<Self, WcError> {
        if !cfg!(target_os = "linux") {
            return Err(invalid(
                "local source services require rootless Podman on Linux",
            ));
        }
        let image = Image::configured()?;
        let host: Host = inspect(
            &["info", "--format", "{{json .Host}}"],
            "could not inspect local Podman",
        )
        .await?;
        let seccomp_profile = host.check(network)?;
        let seccomp_filters = fs::read_to_string("/proc/self/status")
            .await?
            .lines()
            .find_map(|line| line.strip_prefix("Seccomp_filters:"))
            .and_then(|count| count.trim().parse().ok())
            .ok_or_else(|| invalid("cannot verify local source service seccomp filters"))?;
        let image_id = image.local_id().await?;
        let state = tempfile::Builder::new()
            .prefix("obsr-source-service-")
            .rand_bytes(16)
            .tempdir_in("/tmp")?;
        let name_prefix = state
            .path()
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| invalid("could not allocate a local source service name"))?
            .to_owned();
        let download = if network {
            Some(Download::prepare(state.path()).await?)
        } else {
            None
        };
        let empty = state.path().join("empty");
        fs::create_dir(&empty).await?;
        fs::write(state.path().join(CONFIG_OVERRIDE), CONTAINER_POLICY).await?;
        let sandbox = Self {
            image_id,
            seccomp_profile,
            seccomp_filters,
            download,
            state,
            name_prefix,
            sequence: AtomicUsize::new(0),
        };
        sandbox
            .execute(Task::Probe(None), &empty, Instant::now() + PROBE_TIMEOUT)
            .await?;
        if let Some(download) = &sandbox.download {
            sandbox
                .execute(
                    Task::Probe(Some(download)),
                    &empty,
                    Instant::now() + PROBE_TIMEOUT,
                )
                .await?;
        }
        Ok(sandbox)
    }

    /// Execute a single validated step, transferring only regular bounded files to `output`.
    pub(super) async fn run(
        &self,
        program: ServiceProgram,
        step: &ServiceStep,
        input: &Path,
        output: &Path,
        deadline: Instant,
    ) -> Result<(), WcError> {
        validate_step(step)?;
        if step.program() != Some(program) {
            return Err(invalid("invalid local source service program"));
        }
        let deadline = deadline.min(Instant::now() + STEP_TIMEOUT);
        let download = if program == ServiceProgram::DownloadFiles {
            let proxy = self
                .download
                .as_ref()
                .ok_or_else(|| invalid("local download requires an isolated egress proxy"))?;
            timeout_at(deadline, proxy.check_network())
                .await
                .map_err(|_| deadline_error())??;
            Some(proxy)
        } else {
            None
        };
        let mut argv = Vec::with_capacity(3 + step.params.len() * 2);
        argv.extend([program.name(), "--outdir", "/output"].map(Cow::Borrowed));
        for param in &step.params {
            argv.push(format!("--{}", param.name).into());
            argv.push(param.value.as_str().into());
        }
        // Do not persist project arguments in the Podman command line or container metadata.
        let mut request = serde_json::to_vec(&argv)
            .map_err(|_| invalid("could not encode local source service arguments"))?;
        request.push(b'\n');
        self.execute(
            Task::Service {
                download,
                recompress: program == ServiceProgram::Recompress,
                request: &request,
                output,
            },
            input,
            deadline,
        )
        .await
    }

    async fn execute(
        &self,
        task: Task<'_>,
        input: &Path,
        deadline: Instant,
    ) -> Result<(), WcError> {
        let wall_time = deadline.saturating_duration_since(Instant::now());
        if wall_time.is_zero() {
            return Err(deadline_error());
        }
        let name = format!(
            "{}-{}",
            self.name_prefix,
            self.sequence.fetch_add(1, Ordering::Relaxed)
        );
        let mut cmd = podman();
        cmd.env(
            "CONTAINERS_CONF_OVERRIDE",
            self.state.path().join(CONFIG_OVERRIDE),
        );
        cmd.arg("--hooks-dir")
            .arg(self.state.path())
            .args([
                "run",
                "--rm",
                "--pull=never",
                "--restart=no",
                "--interactive",
                "--sig-proxy=false",
                "--attach=stdin",
                "--attach=stdout",
                "--log-driver=none",
                "--entrypoint=/usr/bin/python3.13",
                "--userns=keep-id:uid=10001,gid=10001",
                "--user=10001:10001",
                "--ipc=none",
                "--pid=private",
                "--uts=private",
                "--passwd=false",
                "--workdir=/",
                "--cgroupns=private",
                "--cgroups=enabled",
                "--cpus=1",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--privileged=false",
                "--read-only",
                "--read-only-tmpfs=false",
                "--image-volume=ignore",
                "--ulimit=core=0:0",
                "--no-healthcheck",
                "--systemd=false",
                "--init=false",
                "--env-host=false",
                "--http-proxy=false",
                "--unsetenv-all",
                "--env=PATH=/usr/bin:/bin",
                "--env=HOME=/nonexistent",
                "--env=TMPDIR=/tmp",
                "--env=CURL_HOME=/etc/obsr/source-services",
                "--env=LANG=C.UTF-8",
                "--stop-timeout=0",
            ])
            .arg(format!("--security-opt=seccomp={}", self.seccomp_profile))
            .arg(format!("--memory={MEMORY_BYTES}"))
            .arg(format!("--memory-swap={MEMORY_BYTES}"))
            .arg(format!("--pids-limit={PIDS}"))
            // Host deadline is authoritative; conmon is the backstop if the caller exits.
            .arg(format!("--timeout={}", wall_time.as_secs() + 2))
            .args(["--name", &name])
            .arg(bind_argument(input, "/input")?)
            .arg(tmpfs_argument("/tmp", TEMP_BYTES))
            .arg(tmpfs_argument("/output", OUTPUT_BYTES));
        if task.needs_work_mount() {
            cmd.arg(tmpfs_argument("/work", WORK_BYTES));
        }
        if let Some(download) = task.download() {
            download.apply(&mut cmd);
        } else {
            cmd.args(["--network=none", "--no-hosts"]);
        }
        cmd.arg(&self.image_id)
            .args(["-I", "-B", "-u", "-c", LAUNCHER, task.mode()])
            .args([
                self.seccomp_filters.to_string(),
                MEMORY_BYTES.to_string(),
                PIDS.to_string(),
                OUTPUT_BYTES.to_string(),
                OUTPUT_FILES.to_string(),
                TEMP_BYTES.to_string(),
                WORK_BYTES.to_string(),
                (MAX_ARG_BYTES * 8).to_string(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        let child = cmd
            .spawn()
            .map_err(|_| invalid("could not start rootless Podman for local source services"))?;
        let mut running = Running {
            name: Some(name),
            child,
        };
        let result = timeout_at(deadline, running.exchange(task)).await;
        match result {
            Ok(Ok(code)) => {
                // Successful `podman run --rm` has reaped the container.
                running.name = None;
                if code == 0 {
                    Ok(())
                } else {
                    Err(WcError::ServiceExit(code))
                }
            }
            Ok(Err(error)) => {
                running.remove().await?;
                Err(error)
            }
            Err(_) => {
                running.remove().await?;
                Err(deadline_error())
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Task<'a> {
    Probe(Option<&'a Download>),
    Service {
        download: Option<&'a Download>,
        recompress: bool,
        request: &'a [u8],
        output: &'a Path,
    },
}

impl<'a> Task<'a> {
    fn download(self) -> Option<&'a Download> {
        match self {
            Self::Probe(download) | Self::Service { download, .. } => download,
        }
    }

    fn needs_work_mount(self) -> bool {
        matches!(
            self,
            Self::Probe(_)
                | Self::Service {
                    recompress: true,
                    ..
                }
        )
    }

    fn mode(self) -> &'static str {
        match self {
            Self::Probe(_) => "probe",
            Self::Service {
                recompress: true, ..
            } => "recompress",
            Self::Service { .. } => "service",
        }
    }
}

struct Running {
    name: Option<String>,
    child: Child,
}

impl Running {
    async fn exchange(&mut self, task: Task<'_>) -> Result<u8, WcError> {
        let mut stdin = self.child.stdin.take().ok_or_else(protocol_error)?;
        let mut stdout = BufReader::new(self.child.stdout.take().ok_or_else(protocol_error)?);
        if stdout.read_u8().await.ok() != Some(b'R') {
            return Err(invalid(
                "local source service sandbox did not pass its isolation checks",
            ));
        }
        let code = if let Task::Service {
            request, output, ..
        } = task
        {
            stdin
                .write_all(request)
                .await
                .map_err(|_| protocol_error())?;
            drop(stdin);
            receive(&mut stdout, output).await?
        } else {
            drop(stdin);
            0
        };
        // The launcher must finish without any trailing protocol data, and Podman must
        // return successfully. Program exits (even 125, 126 and 127) use the separate frame.
        let mut trailing = [0];
        if stdout.read(&mut trailing).await.ok() != Some(0)
            || !self.child.wait().await.is_ok_and(|status| status.success())
        {
            return Err(protocol_error());
        }
        Ok(code)
    }

    async fn remove(&mut self) -> Result<(), WcError> {
        let _ = self.child.start_kill();
        timeout(CLEANUP_TIMEOUT, self.child.wait())
            .await
            .map_err(|_| cleanup_error())?
            .map_err(|_| cleanup_error())?;
        if let Some(name) = &self.name {
            let success = timeout(CLEANUP_TIMEOUT, remove_command(name).status())
                .await
                .is_ok_and(|status| status.is_ok_and(|status| status.success()));
            if !success {
                return Err(cleanup_error());
            }
        }
        self.name = None;
        Ok(())
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(name) = &self.name {
            // A dropped request cannot await cleanup. Kill the local client and issue
            // an independent forced removal, with conmon's timeout and --rm as backstops.
            let _ = self.child.start_kill();
            let mut cleanup = remove_command(name);
            if tokio::runtime::Handle::try_current().is_ok() {
                let _ = cleanup.kill_on_drop(false).spawn();
            } else {
                // API users can drop a polled future outside its original runtime.
                let _ = cleanup.into_std().spawn();
            }
        }
    }
}

fn remove_command(name: &str) -> Command {
    let mut cmd = podman();
    cmd.args(["rm", "--ignore", "--force", "--time=0", "--volumes", name]);
    cmd
}

async fn receive(stream: &mut BufReader<ChildStdout>, output: &Path) -> Result<u8, WcError> {
    let mut bytes = OUTPUT_BYTES;
    let mut files = 0;
    let mut name = [0; 255];
    loop {
        match stream.read_u8().await.map_err(|_| protocol_error())? {
            b'S' => {
                let code = stream.read_u8().await.map_err(|_| protocol_error())?;
                if code != 0 && files != 0 {
                    return Err(protocol_error());
                }
                return Ok(code);
            }
            b'F' if files < OUTPUT_FILES => {
                files += 1;
                let len = usize::from(stream.read_u8().await.map_err(|_| protocol_error())?);
                let size = stream.read_u64().await.map_err(|_| protocol_error())?;
                bytes = bytes.checked_sub(size).ok_or_else(protocol_error)?;
                stream
                    .read_exact(&mut name[..len])
                    .await
                    .map_err(|_| protocol_error())?;
                let name = std::str::from_utf8(&name[..len]).map_err(|_| protocol_error())?;
                if name.is_empty()
                    || matches!(name, "." | "..")
                    || name.contains(['/', '\\'])
                    || name.chars().any(char::is_control)
                {
                    return Err(protocol_error());
                }
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(output.join(name))
                    .await?;
                if tokio::io::copy(&mut (&mut *stream).take(size), &mut file).await? != size {
                    return Err(protocol_error());
                }
                file.flush().await?;
            }
            _ => return Err(protocol_error()),
        }
    }
}

fn podman() -> Command {
    let mut cmd = Command::new(PODMAN);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .current_dir("/")
        .args([
            "--remote=false",
            "--events-backend=none",
            "--default-mounts-file=/dev/null",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    // Rootless storage and the systemd cgroup manager need these local settings;
    // no registry auth, SSH agent, proxy, or remote-Podman overrides are inherited.
    for key in [
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
    ] {
        if let Some(value) = env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd
}

async fn inspect<T: DeserializeOwned>(args: &[&str], reason: &'static str) -> Result<T, WcError> {
    timeout(PROBE_TIMEOUT, async {
        let mut child = podman()
            .args(args)
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| invalid(reason))?;
        let mut bytes = Vec::new();
        child
            .stdout
            .take()
            .ok_or_else(|| invalid(reason))?
            .take(MAX_METADATA_BYTES + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| invalid(reason))?;
        if bytes.len() as u64 > MAX_METADATA_BYTES
            || !child.wait().await.is_ok_and(|status| status.success())
        {
            return Err(invalid(reason));
        }
        serde_json::from_slice(&bytes).map_err(|_| invalid(reason))
    })
    .await
    .map_err(|_| invalid(reason))?
}

fn bind_argument(source: &Path, target: &str) -> Result<String, WcError> {
    let source = source
        .to_str()
        .filter(|_| source.is_absolute())
        .ok_or_else(|| invalid("unsupported local source service staging path"))?;
    // Podman's mount argument uses CSV; quote the entire source field, not just its value.
    let source = if source.contains('"') {
        Cow::Owned(source.replace('"', "\"\""))
    } else {
        Cow::Borrowed(source)
    };
    Ok(format!(
        "--mount=type=bind,\"source={source}\",target={target},ro,bind-nonrecursive,bind-propagation=private,relabel=private,nosuid,nodev,noexec"
    ))
}

fn tmpfs_argument(target: &str, bytes: u64) -> String {
    format!(
        "--tmpfs={target}:rw,nosuid,nodev,noexec,notmpcopyup,uid=10001,gid=10001,mode=0700,size={bytes},nr_inodes=8192"
    )
}

fn invalid(reason: &'static str) -> WcError {
    WcError::Invalid(reason.to_owned())
}

fn protocol_error() -> WcError {
    invalid("local source service failed to return valid bounded output")
}

fn deadline_error() -> WcError {
    invalid("local source service exceeded its time limit")
}

fn cleanup_error() -> WcError {
    invalid("could not confirm removal of the local source service sandbox")
}

#[cfg(test)]
mod tests {
    use super::*;
    use obsr_model::service::{ServiceMode, ServiceParam};

    #[test]
    fn rejects_a_valid_model_step_with_overlong_argv() {
        let step = ServiceStep {
            name: "set_version".parse().unwrap(),
            mode: ServiceMode::Default,
            params: vec![ServiceParam {
                name: "regex".to_owned(),
                value: "x".repeat(MAX_ARG_BYTES),
            }],
        };
        assert!(step.validate_program().is_ok());
        assert!(validate_step(&step).is_err());
    }
}
