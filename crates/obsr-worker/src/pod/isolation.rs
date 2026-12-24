use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{self, Stdio};

use anyhow::{Context, Result, ensure};
use rustix::fs::{XattrFlags, fgetxattr_query, fsetxattr};
use tokio::process::Command;

use super::payload::WORK;
use crate::executor::{args::POD_OBS_BUILD, vm};

const UNSHARE: &str = "/usr/bin/unshare";
const PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
const TOOL_ERROR: i32 = 70;
const ISOLATION: &str = "OBSR_POD_ISOLATION";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Runtime {
    Userns,
    Kata,
}

pub(super) fn runtime() -> Result<Runtime> {
    match std::env::var(ISOLATION) {
        Ok(value) if value == "kata" => Ok(Runtime::Kata),
        Err(std::env::VarError::NotPresent) => Ok(Runtime::Userns),
        _ => anyhow::bail!("invalid Pod isolation mode"),
    }
}

/// Exit status identifying a failure of the Pod sandbox's positive checks.
pub const PREFLIGHT_EXIT_CODE: i32 = 78;

pub(super) fn enter(preflight: bool) -> Result<()> {
    let net = namespace("net")?;
    let mount = namespace("mnt")?;
    let executable = std::env::current_exe()?;
    let isolation = runtime()?;
    let mut command = command();
    command
        .args(["--net", "--"])
        .arg(executable)
        .args(["pod", "isolated", "--net"])
        .arg(net.to_string())
        .arg("--mount")
        .arg(mount.to_string());
    if preflight {
        command.arg("--preflight");
    }
    if isolation == Runtime::Kata {
        command.env(ISOLATION, "kata");
    }
    Err(command.exec()).context("launching private namespace")
}

pub(super) fn build_error(error: anyhow::Error) -> ! {
    eprintln!("worker build infrastructure failed: {error:#}");
    std::process::exit(TOOL_ERROR)
}

fn namespace(name: &str) -> Result<u64> {
    Ok(fs::metadata(Path::new("/proc/self/ns").join(name))?.ino())
}

pub(super) fn isolated_command() -> Command {
    let mut command = Command::from(command());
    command.kill_on_drop(true);
    command
}

pub(super) fn native_command() -> process::Command {
    let mut command = command();
    command.args(["--net", "--"]);
    command
}

fn command() -> process::Command {
    let mut cmd = process::Command::new(UNSHARE);
    cmd.args([
        "--mount",
        "--propagation",
        "unchanged",
        "--pid",
        "--fork",
        "--kill-child=KILL",
    ])
    .env_clear()
    .env("PATH", PATH)
    .env("LC_ALL", "C")
    .env("LIBMOUNT_FORCE_MOUNT2", "always")
    .current_dir(WORK)
    .stdin(Stdio::null());
    cmd
}

pub(super) async fn verify(net: u64, mount: u64, preflight: bool) -> Result<()> {
    ensure!(
        namespace("net")? != net,
        "build did not enter a private network namespace"
    );
    ensure!(
        namespace("mnt")? != mount,
        "build did not enter a private mount namespace"
    );
    ensure!(
        std::process::id() == 1,
        "build did not enter a private PID namespace"
    );
    ensure!(
        private_work_mount(&fs::read_to_string("/proc/self/mountinfo")?),
        "work volume is not a private mount"
    );
    let status = fs::read_to_string("/proc/self/status")?;
    ensure!(
        status_value(&status, "Seccomp") == Some("2")
            && status_value(&status, "NoNewPrivs") == Some("1"),
        "sandbox requires seccomp filtering and no-new-privileges"
    );
    if runtime()? == Runtime::Userns {
        for mapping in ["uid_map", "gid_map"] {
            let path = Path::new("/proc/self").join(mapping);
            ensure!(
                mapped_build_ids(&fs::read_to_string(path)?),
                "build process IDs are not mapped into a non-root user namespace"
            );
        }
        ensure!(
            fs::read_to_string("/proc/self/attr/current")?.trim() == "obsr-pod-build (enforce)",
            "bounded AppArmor profile is not enforcing"
        );
    }
    ensure!(
        loopback_only(&fs::read_to_string("/proc/net/dev")?),
        "the private build network has unexpected interfaces"
    );
    ensure!(
        no_ipv4_routes(&fs::read_to_string("/proc/net/route")?),
        "the private build network has unexpected routes"
    );
    no_credentials()?;
    ensure!(
        fs::metadata(POD_OBS_BUILD)?.is_file(),
        "obs-build is not installed"
    );
    if preflight {
        positive_preflight().await?;
    }
    Ok(())
}

pub(super) fn no_credentials() -> Result<()> {
    for path in [
        "/ticket/token",
        "/ticket/upload",
        "/job/input.gz",
        "/var/run/secrets/kubernetes.io/serviceaccount/token",
    ] {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => anyhow::bail!("unexpected credential or controller volume at {path}"),
            Err(error) => {
                return Err(error).with_context(|| format!("checking absent volume {path}"));
            }
        }
    }
    Ok(())
}

fn status_value<'a>(status: &'a str, key: &str) -> Option<&'a str> {
    status.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name == key).then(|| value.trim())
    })
}

fn private_work_mount(mountinfo: &str) -> bool {
    mountinfo.lines().any(|line| {
        let Some((mount, _)) = line.split_once(" - ") else {
            return false;
        };
        let mut fields = mount.split_ascii_whitespace();
        fields.nth(4) == Some("/work")
            && fields.next().is_some()
            && !fields.any(|flag| flag.starts_with("shared:"))
    })
}

fn mapped_build_ids(text: &str) -> bool {
    text.lines().any(|line| {
        let mut fields = line.split_ascii_whitespace();
        fields.next() == Some("0")
            && fields.next().and_then(|id| id.parse::<u32>().ok()).is_some_and(|id| id != 0)
            // Upstream creates its abuild account at id 399.
            && fields.next().and_then(|count| count.parse::<u32>().ok()).is_some_and(|count| count > 399)
    })
}

fn loopback_only(text: &str) -> bool {
    let mut interfaces = text.lines().skip(2);
    interfaces.next().is_some_and(|line| {
        line.split_once(':')
            .is_some_and(|(name, _)| name.trim() == "lo")
    }) && interfaces.all(|line| line.trim().is_empty())
}

fn no_ipv4_routes(text: &str) -> bool {
    let mut rows = text.lines();
    // The kernel emits no header until the namespace has a main routing table.
    rows.next().is_none_or(|header| {
        header.starts_with("Iface\t") && rows.all(|line| line.trim().is_empty())
    })
}

async fn positive_preflight() -> Result<()> {
    let file = tempfile::tempfile_in(WORK).context("checking writable work volume")?;
    // Linux vfs capability v2, a permitted CAP_CHOWN bit, no effective bits.
    // This anonymous data file is never executed.
    let mut capability = [0_u8; 20];
    capability[..4].copy_from_slice(&0x0200_0000_u32.to_le_bytes());
    capability[4] = 1;
    fsetxattr(
        &file,
        c"security.capability",
        &capability,
        XattrFlags::CREATE,
    )
    .context("checking file capability support on the work volume")?;
    ensure!(
        matches!(fgetxattr_query(&file, c"security.capability")?, 20 | 24),
        "work volume did not retain the capability attribute"
    );
    drop(file);

    let build_root = vm::build_root(Path::new(WORK));
    let proc = build_root.join("proc");
    fs::create_dir(&build_root)?;
    fs::create_dir(&proc)?;
    let mount = Command::new("/usr/bin/mount")
        .env("LIBMOUNT_FORCE_MOUNT2", "always")
        .args(["--no-mtab", "-t", "proc", "proc"])
        .arg(&proc)
        .status()
        .await?;
    ensure!(
        mount.success(),
        "could not mount proc inside the build root"
    );
    let status = fs::read_to_string(proc.join("self/status"));
    let unmount = Command::new("/usr/bin/umount")
        .args(["--no-mtab"])
        .arg(&proc)
        .status()
        .await?;
    ensure!(
        unmount.success(),
        "could not release the build root proc mount"
    );
    ensure!(
        status_value(&status?, "Pid") == Some("1"),
        "build root proc does not reflect the private PID namespace"
    );
    fs::remove_dir(proc)?;
    fs::remove_dir(build_root)?;

    let tool = isolated_command()
        .args(["--", POD_OBS_BUILD, "--help"])
        .stdout(Stdio::null())
        .status()
        .await?;
    ensure!(
        tool.success(),
        "obs-build could not start in its process sandbox"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_namespace_requires_build_ids_mapped_to_unprivileged_outer_ids() {
        assert!(mapped_build_ids("         0      65536      65536\n"));
        assert!(!mapped_build_ids("         0          0 4294967295\n"));
        assert!(!mapped_build_ids("         0      65536          1\n"));
    }

    #[test]
    fn only_loopback_is_a_positive_network_prerequisite() {
        let empty = "Inter-| Receive | Transmit\n face |bytes|bytes\n";
        assert!(loopback_only(&format!("{empty} lo: 0 0\n")));
        assert!(!loopback_only(empty));
        assert!(!loopback_only(&format!("{empty} lo: 0 0\n eth0: 0 0\n")));
    }

    #[test]
    fn a_fresh_routing_table_can_be_empty_without_a_header() {
        assert!(no_ipv4_routes(""));
        assert!(no_ipv4_routes("Iface\tDestination\tGateway\n"));
        assert!(!no_ipv4_routes(
            "Iface\tDestination\tGateway\neth0\t00000000\t0100000A\n"
        ));
    }

    #[test]
    fn work_mount_must_not_propagate_outward() {
        assert!(private_work_mount(
            "22 13 0:21 /job /work rw - tmpfs tmpfs rw"
        ));
        assert!(!private_work_mount(
            "22 13 0:21 /job /work rw shared:17 - tmpfs tmpfs rw"
        ));
        assert!(!private_work_mount(
            "22 13 0:21 /job /work-old rw - tmpfs tmpfs rw"
        ));
    }
}
