#![cfg(target_os = "linux")]

use std::env;
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use anyhow::{Context as _, Result, ensure};

#[test]
#[ignore = "requires signed Leap inputs, qualified Podman profile and size-capped reflink mount"]
fn podman_rpm_build_offline_and_reenter() -> Result<()> {
    replay("podman", "OBSR_LOCAL_PODMAN_ROOTS")
}

#[test]
#[ignore = "requires signed Leap inputs, qualified KVM profile, signed bundle and raw reflinks"]
fn kvm_rpm_build_offline_and_reenter() -> Result<()> {
    replay("kvm", "OBSR_LOCAL_KVM_REFLINK_DIR")
}

fn required(name: &str) -> Result<PathBuf> {
    env::var_os(name)
        .map(PathBuf::from)
        .with_context(|| format!("set {name} for real native RPM acceptance"))
}

fn replay(backend: &str, root_store: &str) -> Result<()> {
    let fixtures = required("OBSR_OSC_RPM_CHECKOUT")?;
    let roots = tempfile::tempdir_in(required(root_store)?)?;
    let work = tempfile::tempdir()?;
    let osc = env!("CARGO_BIN_EXE_osc");
    checked(
        Command::new("cp")
            .args(["-aT", "--"])
            .arg(fixtures)
            .arg(work.path())
            .output()?,
        "copy the real package checkout",
    )?;
    let repo = env::var("OBSR_OSC_RPM_REPOSITORY").context("set OBSR_OSC_RPM_REPOSITORY")?;
    let arch = env::var("OBSR_OSC_RPM_ARCH").context("set OBSR_OSC_RPM_ARCH")?;
    let mut outputs = Vec::new();
    for (name, offline) in [("online", false), ("offline", true)] {
        let root = roots.path().join(name);
        let mut command = Command::new(osc);
        command
            .current_dir(work.path())
            .args(["build", "--backend", backend, "--root"])
            .arg(&root)
            .args([&repo, &arch]);
        if offline {
            command.arg("--offline");
        }
        let output = checked(command.output()?, name)?;
        let stdout = String::from_utf8(output.stdout)?;
        let products = stdout
            .lines()
            .find_map(|line| line.strip_prefix("RPM artifacts: "))
            .map(PathBuf::from)
            .context("builder did not publish artifacts")?;
        ensure!(
            products.starts_with(&root),
            "artifacts outside the selected root"
        );
        outputs.push(products);
    }

    let install_image = env::var("OBSR_OSC_RPM_INSTALL_IMAGE")
        .context("set OBSR_OSC_RPM_INSTALL_IMAGE to a preloaded disposable Leap image digest")?;
    ensure!(
        install_image.contains("@sha256:"),
        "pin the install image digest"
    );
    let package = env::var("OBSR_OSC_RPM_BINARY").context("set OBSR_OSC_RPM_BINARY")?;
    ensure!(
        Path::new(&package)
            .file_name()
            .is_some_and(|name| name == package.as_str()),
        "OBSR_OSC_RPM_BINARY must be a basename"
    );
    for artifacts in &outputs {
        ensure!(artifacts.join(&package).is_file(), "missing {package}");
        checked(
            Command::new("podman")
                .args(["run", "--rm", "--pull=never", "--network=none", "--volume"])
                .arg(format!("{}:/rpms:ro,Z", artifacts.display()))
                .args([&install_image, "rpm", "-U"])
                .arg(format!("/rpms/{package}"))
                .output()?,
            "install the built RPM in a clean, offline container",
        )?;
    }

    let mut moved = 0;
    for entry in fs::read_dir(work.path())? {
        let path = entry?.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "spec")
        {
            fs::rename(&path, path.with_extension("saved-spec"))?;
            moved += 1;
        }
    }
    ensure!(moved != 0, "the real checkout must contain a spec");
    let enter = |name: &str, input: &str| {
        let root = roots.path().join(name);
        let root = root.to_str().context("non-UTF-8 acceptance test root")?;
        let line = shell_words::join([osc, "chroot", "--backend", backend, "--root", root]);
        run_pty(work.path(), &line, input, false)
    };
    let first = enter(
        "online",
        "test \"$(id -u)\" -ne 0 && test -z \"$SSH_AUTH_SOCK\" && test ! -e /objects && \
         awk 'NR > 1 && $2 == \"00000000\" { found = 1 } END { exit found }' /proc/net/route && \
         printf 'working-copy\\n' >/tmp/obsr-work && exit 23\nexit 99\n",
    )?;
    ensure!(
        first.status.code() == Some(23),
        "native chroot lost the exit code: {first:?}"
    );
    let saved = enter("online", "cat /tmp/obsr-work && exit 0\nexit 99\n")?;
    let saved = checked(saved, "reenter the first root")?;
    ensure!(
        String::from_utf8_lossy(&saved.stdout)
            .lines()
            .any(|line| line.trim() == "working-copy"),
        "first root did not retain its writable state"
    );
    checked(
        enter("offline", "test ! -e /tmp/obsr-work && exit 0\nexit 99\n")?,
        "the second COW root must not see changes to the first",
    )?;
    let root = roots.path().join("online");
    let root = root.to_str().context("non-UTF-8 acceptance test root")?;
    let line = shell_words::join([osc, "chroot", "--backend", backend, "--root", root]);
    let interrupted = run_pty(
        work.path(),
        &line,
        "test \"$(stty size)\" = '31 92' || exit 98; trap 'exit 42' INT; \
         printf 'osc-signal-%s\\n' ready; while :; do sleep 1; done\n",
        true,
    )?;
    ensure!(
        interrupted.status.code() == Some(42),
        "Ctrl-C did not reach the guest foreground shell or the host terminal was not restored: {interrupted:?}"
    );
    Ok(())
}

fn run_pty(work: &Path, line: &str, input: &str, interrupt: bool) -> Result<Output> {
    // util-linux script allocates a real PTY and forwards the child status.
    let command = format!(
        "stty rows 31 cols 92 || exit 125; before=$(stty -g) || exit 125; \
         {line}; status=$?; test \"$before\" = \"$(stty -g)\" || exit 125; exit \"$status\""
    );
    let mut child = Command::new("timeout")
        .args([
            "--kill-after=5s",
            "120s",
            "script",
            "-qefc",
            &command,
            "/dev/null",
        ])
        .current_dir(work)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input_pipe = child.stdin.take().context("missing terminal input")?;
    let mut output_pipe = child.stdout.take().context("missing terminal output")?;
    let mut greeting = Vec::new();
    // The frontend uses TCSAFLUSH when switching to raw mode.
    read_until(&mut output_pipe, &mut greeting, &[b"$ ", b"> "])?;
    input_pipe.write_all(input.as_bytes())?;
    if interrupt {
        read_until(&mut output_pipe, &mut greeting, &[b"osc-signal-ready"])?;
        input_pipe.write_all(b"\x03")?;
    }
    output_pipe.read_to_end(&mut greeting)?;
    let mut output = child.wait_with_output()?;
    output.stdout = greeting;
    Ok(output)
}

fn read_until(mut pipe: impl std::io::Read, output: &mut Vec<u8>, markers: &[&[u8]]) -> Result<()> {
    let mut byte = [0];
    while !markers.iter().any(|marker| output.ends_with(marker)) {
        ensure!(
            pipe.read(&mut byte)? != 0 && output.len() < 16 * 1024,
            "native chroot did not produce the expected terminal output: {}",
            String::from_utf8_lossy(output)
        );
        output.push(byte[0]);
    }
    Ok(())
}

fn checked(output: Output, action: &str) -> Result<Output> {
    ensure!(
        output.status.success(),
        "{action}: {}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output)
}
