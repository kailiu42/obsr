//! Dedicated containerd runc BinaryName and protected host-side OCI hook.

use std::env;
use std::ffi::OsString;
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use obsr_scratch::gate::{
    self, BUNDLES, CriContext, GateCommand, GateReply, GateRequest, MESSAGE_LIMIT, MountStage,
    SOCKET,
};
use rustix::fs::{Mode, OFlags};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use socket2::{Domain, SockAddr, Socket, Type};

const WRAPPER: &str = "/usr/local/libexec/obsr-scratch-runc";
const RUNC: &str = "/usr/bin/runc";
const STATE_ROOT: &str = "/run/obsr-scratch/runc/k8s.io";
const HOOK: &str = "--obsr-scratch-hook";
const PROBE: &str = "--obsr-scratch-xattr";
const PROOF: &str = "obsr-scratch-gate.json";
const CONFIG_LIMIT: usize = 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
enum Invocation<'a> {
    Delegate,
    Create { bundle: &'a Path, id: &'a str },
    Start { id: &'a str },
}

#[derive(Debug, PartialEq, Eq)]
enum Container {
    Ungated,
    Build,
}

#[derive(Deserialize)]
struct OciState {
    #[serde(rename = "ociVersion")]
    version: String,
    id: String,
    status: String,
    pid: u32,
    bundle: PathBuf,
    annotations: CriContext,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("obsr-scratch-runc: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if let [arg, mount_id] = args.as_slice()
        && arg == PROBE
    {
        return gate::probe_xattr(mount_id.to_str().context("non-UTF-8 mount ID")?.parse()?);
    }
    gate::require_host_root()?;
    if let [arg] = args.as_slice()
        && arg == HOOK
    {
        return oci_hook();
    }
    // The dedicated state directory prevents `start` from reaching objects created by another
    // runtime. The actual exec preserves the shim's stdio, FDs, signal delivery, and exit status.
    match invocation(&args)? {
        Invocation::Delegate => {}
        Invocation::Create { bundle, id } => create(bundle, id)?,
        Invocation::Start { id } => start(id)?,
    }
    Err(Command::new(RUNC).args(args).exec().into())
}

fn invocation(args: &[OsString]) -> Result<Invocation<'_>> {
    if matches!(args, [arg] if ["--version", "-v", "features"].iter().any(|flag| arg == *flag)) {
        return Ok(Invocation::Delegate);
    }
    let mut args = args.iter();
    let mut has_root = false;
    let command = loop {
        match args.next().and_then(|arg| arg.to_str()) {
            Some("--root") if !has_root => {
                ensure!(
                    args.next().is_some_and(|arg| arg == STATE_ROOT),
                    "unexpected runc state root"
                );
                has_root = true;
            }
            Some("--debug" | "--systemd-cgroup") => {}
            Some("--log" | "--log-format") => {
                args.next().context("missing runc flag value")?;
            }
            Some(command) if has_root => break command,
            _ => bail!("unexpected runc invocation"),
        }
    };
    match command {
        "create" => {
            let mut bundle = None;
            while let Some(arg) = args.next() {
                match arg.to_str() {
                    Some("--bundle") if bundle.is_none() => {
                        bundle = Some(Path::new(args.next().context("missing OCI bundle")?));
                    }
                    Some("--pid-file" | "--pidfd-socket" | "--console-socket") => {
                        args.next().context("missing create flag value")?;
                    }
                    Some("--no-new-keyring") => {}
                    Some(id) if gate::valid_container_id(id) && args.next().is_none() => {
                        let bundle = bundle.context("create requires an absolute OCI bundle")?;
                        exact_bundle(bundle, id)?;
                        return Ok(Invocation::Create { bundle, id });
                    }
                    _ => bail!("unsupported runc create flag or container ID"),
                }
            }
            bail!("runc create is missing its container ID")
        }
        "start" => match (args.next().and_then(|arg| arg.to_str()), args.next()) {
            (Some(id), None) if gate::valid_container_id(id) => Ok(Invocation::Start { id }),
            _ => bail!("unsupported runc start invocation"),
        },
        // None of these lifecycle operations creates an init process or starts another
        // executable. Do not delegate run, restore, exec, or unrecognized commands.
        "delete" | "kill" | "state" | "ps" | "list" | "events" | "update" | "pause" | "resume"
        | "features" => Ok(Invocation::Delegate),
        _ => bail!("runc operation is not permitted on the scratch runtime"),
    }
}

fn create(bundle: &Path, id: &str) -> Result<()> {
    require_shim()?;
    trusted_bundle(bundle, id)?;
    let config = bundle.join("config.json");
    let mut spec: Value = read_json(&config, CONFIG_LIMIT)?;
    let cri: CriContext = serde_json::from_value(spec["annotations"].clone())?;
    let container = classify(id, &cri)?;
    match container {
        Container::Ungated => ensure!(no_hooks(&spec), "unexpected OCI hooks"),
        Container::Build => {
            require_runc()?;
            check_spec(&spec)?;
            let hook = protected_hook();
            ensure!(
                no_hooks(&spec) || spec["hooks"] == hook,
                "OCI hook set is not protected"
            );
            spec["hooks"] = hook;
            // `runc create` opens only config.json in the supplied bundle. Commit the replacement
            // before invoking runc; the image and mounted volumes cannot modify this directory.
            persist_json(bundle, &config, &spec)?;
        }
    }
    Ok(())
}

fn start(id: &str) -> Result<()> {
    require_shim()?;
    let bundle = Path::new(BUNDLES).join(id);
    trusted_bundle(&bundle, id)?;
    let spec: Value = read_json(&bundle.join("config.json"), CONFIG_LIMIT)?;
    let cri: CriContext = serde_json::from_value(spec["annotations"].clone())?;
    if classify(id, &cri)? == Container::Ungated {
        ensure!(no_hooks(&spec), "unexpected OCI hooks");
        return Ok(());
    }

    require_runc()?;
    check_spec(&spec)?;
    ensure!(
        spec["hooks"] == protected_hook(),
        "missing protected create hook"
    );
    let request: GateRequest = read_json(&bundle.join(PROOF), MESSAGE_LIMIT)?;
    ensure!(
        request.container_id == id && request.bundle == bundle && matches_cri(&request, &cri),
        "permit does not match the pinned containerd metadata"
    );
    let state = Command::new(RUNC)
        .args(["--root", STATE_ROOT, "state", id])
        .output()?;
    ensure!(
        state.status.success() && state.stdout.len() <= MESSAGE_LIMIT,
        "cannot read runc state before exec"
    );
    let state: OciState = serde_json::from_slice(&state.stdout)?;
    ensure!(
        state.status == "created"
            && state.id == id
            && state.pid == request.pid
            && state.bundle == bundle
            && matches_cri(&request, &state.annotations),
        "permit does not match created runc state"
    );
    // The host OCI hook ran before pivot_root. At `start` runc is still blocked on its exec
    // FIFO, but its final /proc/PID/root now exposes all completed mount changes.
    gate::validate_mounts(&request, MountStage::Running)?;
    // Do not retry a running-stage request whose reply was lost. The ledger may already
    // have consumed the permit; runc must not open the FIFO in that case.
    release(&GateCommand {
        stage: MountStage::Running,
        request,
    })
}

fn oci_hook() -> Result<()> {
    require_runc_parent()?;
    let state: OciState = json_input(io::stdin().lock(), MESSAGE_LIMIT)?;
    ensure!(
        state.version == "1.2.1"
            && state.status == "creating"
            && classify(&state.id, &state.annotations)? == Container::Build,
        "OCI state is not a blocked scratch build"
    );
    check_parent(state.pid)?;
    trusted_bundle(&state.bundle, &state.id)?;
    let spec: Value = read_json(&state.bundle.join("config.json"), CONFIG_LIMIT)?;
    check_spec(&spec)?;
    ensure!(
        spec["hooks"] == protected_hook(),
        "missing protected create hook"
    );
    let cri: CriContext = serde_json::from_value(spec["annotations"].clone())?;
    let request = gate::observe(state.id, state.annotations, state.pid, state.bundle)?;
    ensure!(
        matches_cri(&request, &cri),
        "runc state changed CRI context"
    );
    gate::run_probe(&request, Path::new(WRAPPER), PROBE)?;
    let command = GateCommand {
        stage: MountStage::Creating,
        request,
    };
    release(&command)?;
    gate::validate_mounts(&command.request, MountStage::Creating)?;
    persist_json(
        &command.request.bundle,
        &command.request.bundle.join(PROOF),
        &command.request,
    )?;
    Ok(())
}

fn check_parent(pid: u32) -> Result<()> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let (_, fields) = stat
        .rsplit_once(") ")
        .context("malformed runc init process state")?;
    let ppid: i32 = fields
        .split_ascii_whitespace()
        .nth(1)
        .context("missing runc init parent")?
        .parse()?;
    ensure!(
        parent_pid()? == ppid,
        "OCI PID is not a child of the host runc"
    );
    Ok(())
}

fn parent_pid() -> Result<i32> {
    Ok(rustix::process::getppid()
        .context("missing runtime parent PID")?
        .as_raw_nonzero()
        .get())
}

fn require_runc_parent() -> Result<()> {
    let parent = fs::metadata(format!("/proc/{}/exe", parent_pid()?))?;
    let expected = fs::metadata(RUNC)?;
    ensure!(
        trusted(&expected, 0o022)
            && parent.dev() == expected.dev()
            && parent.ino() == expected.ino(),
        "OCI hook parent is not the installed host runc"
    );
    Ok(())
}

fn require_runc() -> Result<()> {
    ensure!(
        trusted(&fs::metadata(RUNC)?, 0o022),
        "runc executable is not protected"
    );
    let output = Command::new(RUNC)
        .args(["--version"])
        .env_clear()
        .output()?;
    let version = std::str::from_utf8(&output.stdout)?;
    let mut lines = version.lines();
    ensure!(
        output.status.success()
            && lines.next() == Some("runc version 1.3.6")
            && lines.next() == Some("commit: v1.3.6-0-g491b69bab9fa"),
        "scratch runtime requires pinned runc v1.3.6"
    );
    Ok(())
}

fn require_shim() -> Result<()> {
    let parent = PathBuf::from(format!("/proc/{}/exe", parent_pid()?));
    ensure!(
        fs::read_link(&parent)?
            .file_name()
            .is_some_and(|name| name == "containerd-shim-runc-v2")
            && trusted(&fs::metadata(&parent)?, 0o022),
        "scratch runtime create/start must be called by the host containerd shim"
    );
    let output = Command::new(parent).arg("--version").env_clear().output()?;
    let version = std::str::from_utf8(&output.stdout)?;
    ensure!(
        output.status.success()
            && version.lines().any(|line| {
                line.trim()
                    .strip_prefix("Version:")
                    .is_some_and(|v| v.trim() == "v2.3.4" || v.trim() == "2.3.4")
            }),
        "scratch runtime requires the pinned containerd v2.3.4 shim"
    );
    Ok(())
}

fn protected_hook() -> Value {
    json!({
        "createRuntime": [{"path": WRAPPER, "args": [WRAPPER, HOOK], "env": [], "timeout": 45}]
    })
}

fn no_hooks(spec: &Value) -> bool {
    spec["hooks"].is_null()
        || spec["hooks"]
            .as_object()
            .is_some_and(serde_json::Map::is_empty)
}

fn classify(id: &str, cri: &CriContext) -> Result<Container> {
    ensure!(
        gate::valid_container_id(id)
            && gate::valid_container_id(&cri.sandbox_id)
            && !cri.namespace.is_empty()
            && !cri.pod_uid.is_empty()
            && !cri.pod_name.is_empty(),
        "incomplete pinned containerd CRI identity"
    );
    match (cri.container_type.as_str(), cri.container_name.as_deref()) {
        ("sandbox", None) if id == cri.sandbox_id => Ok(Container::Ungated),
        ("container", Some("build" | "preflight")) if id != cri.sandbox_id => Ok(Container::Build),
        ("container", Some("fetch" | "transfer")) if id != cri.sandbox_id => Ok(Container::Ungated),
        _ => bail!("unexpected container in the dedicated scratch sandbox"),
    }
}

fn matches_cri(request: &GateRequest, cri: &CriContext) -> bool {
    cri.container_type == "container"
        && cri.container_name.as_deref() == Some(request.container_name.as_str())
        && cri.sandbox_id == request.sandbox_id
        && cri.namespace == request.namespace
        && cri.pod_name == request.pod_name
        && cri.pod_uid == request.pod_uid
}

fn check_spec(spec: &Value) -> Result<()> {
    let linux = &spec["linux"];
    ensure!(
        spec["root"]["path"].as_str() == Some("rootfs")
            && spec["root"]["readonly"].as_bool() == Some(true)
            && spec["process"]["noNewPrivileges"].as_bool() == Some(true)
            && spec["process"]["apparmorProfile"].as_str() == Some("obsr-pod-build")
            && linux["seccomp"]["defaultAction"].as_str() == Some("SCMP_ACT_ERRNO")
            && matches!(
                linux["rootfsPropagation"].as_str(),
                None | Some("" | "private" | "rprivate")
            ),
        "OCI build isolation settings do not match the dedicated runtime"
    );
    let namespaces = linux["namespaces"]
        .as_array()
        .context("missing OCI namespaces")?;
    ensure!(
        namespaces
            .iter()
            .any(|ns| ns["type"].as_str() == Some("user"))
            && namespaces.iter().any(|ns| {
                ns["type"].as_str() == Some("mount")
                    && matches!(ns["path"].as_str(), None | Some(""))
            }),
        "private build mount and user namespaces are required"
    );
    for key in ["maskedPaths", "readonlyPaths"] {
        if let Some(paths) = linux[key].as_array() {
            for path in paths {
                let path = absolute(path)?;
                ensure!(
                    !["/work", "/input", "/output"].iter().any(|scratch| {
                        path.starts_with(scratch) || Path::new(scratch).starts_with(path)
                    }),
                    "OCI masking overlaps a scratch destination"
                );
            }
        }
    }
    let mut count = [0; 3];
    for mount in spec["mounts"].as_array().context("missing OCI mounts")? {
        let path = absolute(&mount["destination"])?;
        for (index, target) in ["/work", "/input", "/output"]
            .iter()
            .map(Path::new)
            .enumerate()
        {
            if path == target {
                count[index] += 1;
            } else {
                ensure!(
                    !path.starts_with(target) && !target.starts_with(path),
                    "OCI mount overlaps scratch destination"
                );
            }
        }
    }
    ensure!(
        count == [1; 3],
        "OCI spec did not declare exactly one mount per scratch role"
    );
    Ok(())
}

fn absolute(value: &Value) -> Result<&Path> {
    let path = Path::new(value.as_str().context("OCI mount path is not a string")?);
    ensure!(
        path.is_absolute()
            && !path
                .components()
                .any(|component| component == Component::ParentDir),
        "invalid OCI destination path"
    );
    Ok(path)
}

fn release(command: &GateCommand) -> Result<()> {
    let parent = Path::new(SOCKET)
        .parent()
        .context("invalid gate socket path")?;
    let directory = fs::symlink_metadata(parent)?;
    let socket = fs::symlink_metadata(SOCKET)?;
    ensure!(
        directory.is_dir()
            && trusted(&directory, 0o022)
            && socket.file_type().is_socket()
            && trusted(&socket, 0o077),
        "gate socket is not root-only"
    );
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    socket.set_nonblocking(true)?;
    socket.connect(&SockAddr::unix(SOCKET)?)?;
    socket.set_nonblocking(false)?;
    let mut socket: UnixStream = socket.into();
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut message = serde_json::to_vec(command)?;
    message.push(b'\n');
    ensure!(message.len() <= MESSAGE_LIMIT, "gate request is too large");
    socket.write_all(&message)?;
    let timeout = match command.stage {
        MountStage::Creating => Duration::from_secs(40),
        MountStage::Running => Duration::from_secs(10),
    };
    let reply = read_reply(&mut socket, Instant::now() + timeout)?;
    ensure!(reply.allowed, "node service refused scratch execution");
    Ok(())
}

fn read_reply(socket: &mut UnixStream, deadline: Instant) -> Result<GateReply> {
    let mut response = [0; MESSAGE_LIMIT];
    let mut offset = 0;
    while offset < response.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "gate reply deadline elapsed");
        socket.set_read_timeout(Some(remaining))?;
        let len = socket.read(&mut response[offset..])?;
        ensure!(len > 0, "incomplete gate reply");
        if let Some(newline) = response[offset..offset + len]
            .iter()
            .position(|b| *b == b'\n')
        {
            ensure!(newline + 1 == len, "unexpected data after gate reply");
            return Ok(serde_json::from_slice(&response[..offset + newline])?);
        }
        offset += len;
    }
    bail!("oversized gate reply");
}

fn exact_bundle(bundle: &Path, id: &str) -> Result<()> {
    ensure!(
        bundle.as_os_str() == Path::new(BUNDLES).join(id).as_os_str(),
        "unexpected containerd OCI bundle"
    );
    Ok(())
}

fn trusted_bundle(bundle: &Path, id: &str) -> Result<()> {
    exact_bundle(bundle, id)?;
    for path in bundle.ancestors() {
        let metadata = fs::symlink_metadata(path)?;
        ensure!(
            metadata.is_dir() && trusted(&metadata, 0o022),
            "OCI bundle path is not protected"
        );
    }
    Ok(())
}

fn trusted(metadata: &Metadata, forbidden_mode: u32) -> bool {
    metadata.uid() == 0 && metadata.mode() & forbidden_mode == 0
}

fn json_input<T: DeserializeOwned>(reader: impl Read, limit: usize) -> Result<T> {
    let mut buffer = Vec::new();
    reader.take(limit as u64 + 1).read_to_end(&mut buffer)?;
    ensure!(buffer.len() <= limit, "oversized runtime JSON input");
    Ok(serde_json::from_slice(&buffer)?)
}

fn read_json<T: DeserializeOwned>(path: &Path, limit: usize) -> Result<T> {
    let file: File = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?
    .into();
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && trusted(&metadata, 0o022),
        "unprotected runtime file"
    );
    json_input(file, limit)
}

fn persist_json(directory: &Path, path: &Path, value: &impl serde::Serialize) -> Result<()> {
    let mut temp = tempfile::NamedTempFile::new_in(directory)?;
    serde_json::to_writer(temp.as_file_mut(), value)?;
    temp.persist(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Container, Invocation, STATE_ROOT, check_spec, classify, invocation, read_reply};
    use obsr_scratch::gate::{BUNDLES, CriContext};
    use serde_json::json;
    use std::ffi::OsString;
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    #[test]
    fn dedicated_cli_cannot_dispatch_an_unchecked_launch() {
        let id = "a".repeat(64);
        let bundle = format!("{BUNDLES}/{id}");
        let parse = |command: &[&str]| {
            let args: Vec<_> = ["--root", STATE_ROOT, "--log-format", "json"]
                .into_iter()
                .chain(command.iter().copied())
                .map(OsString::from)
                .collect();
            invocation(&args).map(|command| match command {
                Invocation::Create { .. } => "create",
                Invocation::Start { .. } => "start",
                Invocation::Delegate => "delegate",
            })
        };
        assert_eq!(
            parse(&["create", "--bundle", &bundle, &id]).ok(),
            Some("create")
        );
        assert_eq!(parse(&["start", &id]).ok(), Some("start"));
        assert!(parse(&["create", "--bundle", &bundle, "--no-pivot", &id]).is_err());
        assert!(parse(&["create", "--bundle", &bundle, "--preserve-fds", "1", &id]).is_err());
        assert!(parse(&["restore", &id]).is_err());
        assert!(parse(&["run", &id]).is_err());
        assert!(parse(&["exec", &id]).is_err());
    }

    #[test]
    fn only_real_cri_sandbox_or_expected_support_containers_are_ungated() {
        let id = "a".repeat(64);
        let mut cri = CriContext {
            sandbox_id: "b".repeat(64),
            namespace: "jobs".into(),
            pod_name: "fixture".into(),
            pod_uid: "test-pod-uid".into(),
            container_type: "sandbox".into(),
            container_name: None,
        };
        assert!(classify(&id, &cri).is_err());
        assert_eq!(
            classify(&cri.sandbox_id, &cri).ok(),
            Some(Container::Ungated)
        );
        cri.container_type = "container".into();
        cri.container_name = Some("preflight".into());
        assert_eq!(classify(&id, &cri).ok(), Some(Container::Build));
        cri.container_name = Some("unknown".into());
        assert!(classify(&id, &cri).is_err());
    }

    #[test]
    fn protected_build_disallows_late_overlays_and_permissive_seccomp() {
        let mut spec = json!({
            "root": {"path": "rootfs", "readonly": true},
            "process": {"noNewPrivileges": true, "apparmorProfile": "obsr-pod-build"},
            "linux": {
                "namespaces": [{"type": "user"}, {"type": "mount"}],
                "seccomp": {"defaultAction": "SCMP_ACT_ERRNO"},
            },
            "mounts": [
                {"destination": "/work"},
                {"destination": "/input"},
                {"destination": "/output"}
            ],
        });
        assert!(check_spec(&spec).is_ok());
        spec["linux"]["maskedPaths"] = json!(["/work/./overlaid"]);
        assert!(check_spec(&spec).is_err());
        spec["linux"]["maskedPaths"] = json!(["/proc/kcore"]);
        spec["linux"]["seccomp"]["defaultAction"] = json!("SCMP_ACT_LOG");
        assert!(check_spec(&spec).is_err());
    }

    #[test]
    fn truncated_positive_reply_does_not_authorize_exec() -> anyhow::Result<()> {
        let (mut hook, mut server) = UnixStream::pair()?;
        server.write_all(br#"{"allowed":true}"#)?;
        drop(server);
        assert!(read_reply(&mut hook, Instant::now() + Duration::from_secs(1)).is_err());
        Ok(())
    }
}
