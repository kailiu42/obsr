//! Read-only virtiofs views of the worker's prepared Yocto inputs.

use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use tempfile::TempDir;
use tokio::io::{self, AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::{Child, ChildStderr, Command};
use tokio::task::JoinHandle;
use tokio::time;

use super::super::Mount;
use super::Run;

const NS: &str = "/usr/bin/unshare";
const STARTUP_LIMIT: Duration = Duration::from_secs(15);
const READY: &str = "Waiting for vhost-user socket connection...";
const EXPORTS: [&str; 3] = ["layers", "downloads", "bitbake"];

// Every bind is nonrecursive: unrelated submounts of source trees must not
// enter the sandbox. The second mount changes only this namespace's view of
// the inode tree. The BitBake source is mounted on its prepared mountpoint
// *after* the parent bind, so both retain independent read-only flags.
const ENTER: &str = r#"
virtiofsd=$1 root=$2 socket=$3
shift 3
while [ "$#" -ne 0 ]; do
    /usr/bin/mount -ic --bind -- "$1" "$root/$2"
    /usr/bin/mount -ic -o remount,bind,ro,nodev,nosuid -- "$root/$2"
    shift 2
done
exec "$virtiofsd" --shared-dir "$root" --socket-path "$socket" \
    --sandbox=namespace --seccomp=kill --log-level=info \
    --translate-uid=map:1000:0:1 --translate-gid=map:1000:0:1 \
    --modcaps=-chown:-dac_override:-fowner:-fsetid:-setgid:-setuid:-mknod:-setfcap
"#;

struct Inputs<'a> {
    layers: Vec<(&'a Path, &'a Path)>,
    downloads: &'a Path,
    bitbake: &'a Path,
    bitbake_source: &'a Path,
}

impl<'a> Inputs<'a> {
    fn from_mounts(mounts: &'a [Mount]) -> Result<Self> {
        let mut layers = Vec::new();
        let mut names = HashSet::new();
        let (mut downloads, mut bitbake, mut bitbake_source) = (None, None, None);
        for mount in mounts {
            let destination = mount.destination.as_path();
            let slot = match destination.to_str() {
                // Work uses the VM disk and relay sockets live inside the guest.
                Some("/obsr/work" | "/obsr/sockets") => continue,
                Some("/obsr/downloads") => Some(&mut downloads),
                Some("/obsr/bitbake") => Some(&mut bitbake),
                Some("/obsr/bitbake/source") => Some(&mut bitbake_source),
                _ => None,
            };
            ensure!(
                mount.readonly,
                "writable KVM export: {}",
                destination.display()
            );
            let source = mount.source.as_path();
            ensure!(
                source.is_absolute() && !source.components().any(|c| c == Component::ParentDir),
                "invalid KVM export source: {}",
                source.display()
            );
            directory(source)?;
            if let Some(slot) = slot {
                ensure!(
                    slot.replace(source).is_none(),
                    "duplicate KVM export: {}",
                    destination.display()
                );
            } else {
                let name = destination.strip_prefix("/obsr/layers").with_context(|| {
                    format!(
                        "unexpected KVM mount destination: {}",
                        destination.display()
                    )
                })?;
                let mut components = name.components();
                ensure!(
                    matches!(components.next(), Some(Component::Normal(_)))
                        && components.next().is_none(),
                    "invalid KVM layer destination: {}",
                    destination.display()
                );
                ensure!(
                    names.insert(name),
                    "duplicate KVM layer: {}",
                    name.display()
                );
                layers.push((source, name));
            }
        }
        let bitbake = bitbake.context("missing BitBake export")?;
        directory(&bitbake.join("source"))?;
        Ok(Self {
            layers,
            downloads: downloads.context("missing downloads export")?,
            bitbake,
            bitbake_source: bitbake_source.context("missing nested BitBake source export")?,
        })
    }
}

fn directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("checking virtiofs directory {}", path.display()))?;
    ensure!(
        metadata.is_dir(),
        "not a virtiofs directory: {}",
        path.display()
    );
    Ok(())
}

pub(super) struct Shares {
    daemons: [Daemon; 3],
    socket_dir: String,
    _directory: TempDir,
}

pub(super) async fn start(spec: &Run<'_>, virtiofsd: &Path) -> Result<Shares> {
    non_root()?;
    let inputs = Inputs::from_mounts(spec.mounts)?;
    let directory = tempfile::Builder::new()
        .prefix(".virtiofs-")
        .tempdir_in(spec.workspace)
        .context("creating private virtiofs directory")?;
    let socket_dir = directory
        .path()
        .file_name()
        .and_then(|name| name.to_str())
        .context("invalid virtiofs directory name")?
        .to_owned();
    let relative = Path::new(&socket_dir);
    let [layers, downloads, bitbake] = EXPORTS.map(|name| relative.join(name));
    for root in [&layers, &downloads, &bitbake] {
        fs::create_dir(spec.workspace.join(root))?;
    }
    for (_, name) in &inputs.layers {
        fs::create_dir(spec.workspace.join(&layers).join(name))?;
    }

    let launch = |root: &Path| {
        launch_command(
            super::job_command(Path::new(NS), spec.group),
            spec.workspace,
            virtiofsd,
            root,
        )
    };
    let mut layer_cmd = launch(&layers);
    // Self-bind the empty layout before adding the individual layer mounts.
    layer_cmd.arg(&layers).arg("");
    for (source, name) in inputs.layers {
        layer_cmd.arg(source).arg(name);
    }
    let mut downloads_cmd = launch(&downloads);
    downloads_cmd.arg(inputs.downloads).arg("");
    let mut bitbake_cmd = launch(&bitbake);
    bitbake_cmd
        .arg(inputs.bitbake)
        .arg("")
        .arg(inputs.bitbake_source)
        .arg("source");
    let mut daemons = [
        Daemon::spawn(&mut layer_cmd, EXPORTS[0])?,
        Daemon::spawn(&mut downloads_cmd, EXPORTS[1])?,
        Daemon::spawn(&mut bitbake_cmd, EXPORTS[2])?,
    ];
    let [layers, downloads, bitbake] = &mut daemons;
    tokio::try_join!(layers.ready(), downloads.ready(), bitbake.ready())?;
    Ok(Shares {
        daemons,
        socket_dir,
        _directory: directory,
    })
}

impl Shares {
    pub(super) fn qemu_args(&self, cmd: &mut Command) {
        let directory = &self.socket_dir;
        for name in EXPORTS {
            cmd.arg("-chardev")
                .arg(format!(
                    "socket,id=obsr-{name},path={directory}/{name}.sock"
                ))
                .arg("-device")
                .arg(format!(
                    "vhost-user-fs-pci,chardev=obsr-{name},tag=obsr-{name}"
                ));
        }
    }

    pub(super) async fn exited(&mut self) -> Result<()> {
        let [layers, downloads, bitbake] = &mut self.daemons;
        tokio::select! {
            result = layers.exited() => result,
            result = downloads.exited() => result,
            result = bitbake.exited() => result,
        }
    }
}

pub(super) async fn probe(virtiofsd: &Path) -> Result<()> {
    non_root()?;
    let workspace = tempfile::tempdir().context("creating virtiofs probe directory")?;
    let root = Path::new("export");
    for dir in ["export", "parent", "parent/source", "nested"] {
        fs::create_dir(workspace.path().join(dir))?;
    }
    let mut cmd = super::command("/usr/bin/setpriv");
    cmd.args(["--no-new-privs", "--", NS]);
    let mut cmd = launch_command(cmd, workspace.path(), virtiofsd, root);
    cmd.args(["parent", "", "nested", "source"]);
    Daemon::spawn(&mut cmd, "probe")?.ready().await
}

fn non_root() -> Result<()> {
    ensure!(
        !rustix::process::geteuid().is_root(),
        "virtiofsd requires a non-root worker"
    );
    Ok(())
}

fn launch_command(mut cmd: Command, workspace: &Path, virtiofsd: &Path, root: &Path) -> Command {
    cmd.current_dir(workspace)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        // The launcher binds the private namespace's PID 1 to its lifetime.
        // Killing it also tears down virtiofsd's forked sandbox and mount helpers.
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--pid",
            "--kill-child",
            "--propagation",
            "private",
            "--",
            "/bin/sh",
            "-eu",
            "-c",
            ENTER,
            "obsr-virtiofs",
        ])
        .arg(virtiofsd)
        .arg(root)
        .arg(root.with_extension("sock"));
    cmd
}

struct Daemon {
    child: Child,
    export: &'static str,
    drain: Option<JoinHandle<()>>,
}

impl Daemon {
    fn spawn(cmd: &mut Command, export: &'static str) -> Result<Self> {
        let child = cmd
            .spawn()
            .with_context(|| format!("starting virtiofsd for {export}"))?;
        Ok(Self {
            child,
            export,
            drain: None,
        })
    }

    async fn ready(&mut self) -> Result<()> {
        let stderr = self
            .child
            .stderr
            .take()
            .context("missing virtiofsd stderr")?;
        let mut reader = time::timeout(STARTUP_LIMIT, wait_for_listen(stderr))
            .await
            .with_context(|| format!("timed out starting virtiofsd for {}", self.export))?
            .with_context(|| format!("initializing virtiofsd for {}", self.export))?;
        // virtiofsd accepts only one frontend; readiness must never consume
        // that connection. Continue draining its diagnostics after startup.
        self.drain = Some(tokio::spawn(async move {
            let _ = io::copy(&mut reader, &mut io::sink()).await;
        }));
        Ok(())
    }

    async fn exited(&mut self) -> Result<()> {
        let status = self
            .child
            .wait()
            .await
            .with_context(|| format!("waiting for virtiofsd for {}", self.export))?;
        bail!(
            "virtiofsd for {} exited unexpectedly: {status}",
            self.export
        )
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(drain) = self.drain.take() {
            drain.abort();
        }
    }
}

async fn wait_for_listen(stderr: ChildStderr) -> Result<BufReader<ChildStderr>> {
    // The socket inode appears before sandbox and filesystem initialization.
    // The post-initialization diagnostic also detects unsupported daemon flags.
    let mut reader = BufReader::new(stderr).take(64 * 1024);
    let mut line = Vec::new();
    let mut diagnostic = String::new();
    while reader.read_until(b'\n', &mut line).await? != 0 {
        let text = String::from_utf8_lossy(&line);
        if text.trim_end().ends_with(READY) {
            return Ok(reader.into_inner());
        }
        if !text.trim().is_empty() && diagnostic.len() < 1024 {
            diagnostic.extend(text.trim_end().chars().take(256));
            diagnostic.push('\n');
        }
        line.clear();
    }
    bail!(
        "virtiofsd did not reach its listener: {}",
        diagnostic.trim_end()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mount(source: &Path, destination: &str, readonly: bool) -> Mount {
        Mount {
            source: source.into(),
            destination: destination.into(),
            readonly,
        }
    }

    #[test]
    fn rejects_writable_duplicate_and_escaping_export_inputs() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        fs::create_dir(dir.join("source"))?;
        let mut mounts = vec![
            mount(dir, "/obsr/downloads", true),
            mount(dir, "/obsr/bitbake", true),
            mount(dir, "/obsr/bitbake/source", true),
            mount(dir, "/obsr/layers/meta", true),
        ];
        assert!(Inputs::from_mounts(&mounts).is_ok());
        for (invalid, message) in [
            (
                mount(dir, "/obsr/layers/extra", false),
                "writable KVM export",
            ),
            (mount(dir, "/obsr/layers/meta", true), "duplicate KVM layer"),
            (
                mount(dir, "/obsr/layers/../bitbake", true),
                "invalid KVM layer destination",
            ),
        ] {
            mounts.push(invalid);
            let error = Inputs::from_mounts(&mounts)
                .err()
                .context("accepted invalid export")?;
            assert!(error.to_string().contains(message), "{error:#}");
            mounts.pop();
        }
        Ok(())
    }

    #[test]
    fn rejects_a_symlink_mountpoint_inside_bitbake() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        std::os::unix::fs::symlink(dir, dir.join("source"))?;
        let mounts = [
            mount(dir, "/obsr/downloads", true),
            mount(dir, "/obsr/bitbake", true),
            mount(dir, "/obsr/bitbake/source", true),
        ];
        let error = Inputs::from_mounts(&mounts)
            .err()
            .context("accepted a symlink mountpoint")?;
        assert!(
            error.to_string().contains("not a virtiofs directory"),
            "{error:#}"
        );
        Ok(())
    }
}
