#![cfg(target_os = "linux")]

use std::env;
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};

use anyhow::{Context as _, Result, ensure};

const OSC: &str = env!("CARGO_BIN_EXE_osc");

#[derive(Clone, Copy)]
enum Sample {
    LeapPatch,
    DebianPatch,
    ArchWhich,
    AlpinePatch,
}

impl Sample {
    fn fixture(self, key: &str) -> String {
        let format = match self {
            Self::LeapPatch => "RPM",
            Self::DebianPatch => "DEB",
            Self::ArchWhich => "ARCH",
            Self::AlpinePatch => "APK",
        };
        format!("OBSR_OSC_{format}_{key}")
    }

    fn package(self) -> &'static str {
        match self {
            Self::ArchWhich => "which",
            _ => "patch",
        }
    }

    fn is_recipe(self, path: &Path) -> bool {
        match self {
            Self::LeapPatch => path.extension().is_some_and(|ext| ext == "spec"),
            Self::DebianPatch => path.extension().is_some_and(|ext| ext == "dsc"),
            Self::ArchWhich => path.file_name().is_some_and(|name| name == "PKGBUILD"),
            Self::AlpinePatch => path.file_name().is_some_and(|name| name == "APKBUILD"),
        }
    }

    fn install_command(self) -> &'static [&'static str] {
        match self {
            Self::LeapPatch => &["rpm", "-U"],
            Self::DebianPatch => &["dpkg", "-i"],
            Self::ArchWhich => &["pacman", "-U", "--noconfirm"],
            Self::AlpinePatch => &["apk", "add", "--no-network", "--allow-untrusted"],
        }
    }
}

// Each sample needs OBSR_OSC_<FORMAT>_{CHECKOUT,REPOSITORY,ARCH,BINARY,INSTALL_IMAGE}.
// BINARY is the relative path to the built package; INSTALL_IMAGE is a preloaded
// image digest with that package's runtime dependencies, but not the package.
// Each offline runner must exec its arguments with API access
// disconnected, retaining the caller's UID, environment, files, and backend access.
macro_rules! matrix {
    ($backend:literal, $root_store:literal, $runner:literal; $($case:ident: $sample:ident),+ $(,)?) => {
        $(
            #[test]
            #[ignore = "requires a real checkout, configured native backend, reflinks and a disconnected runner"]
            fn $case() -> Result<()> {
                replay(Sample::$sample, $backend, $root_store, $runner)
            }
        )+
    };
}

matrix!(
    "podman", "OBSR_LOCAL_PODMAN_ROOTS", "OBSR_OSC_PODMAN_OFFLINE_RUNNER";
    podman_leap_patch: LeapPatch,
    podman_debian_patch: DebianPatch,
    podman_arch_which: ArchWhich,
    podman_alpine_patch: AlpinePatch,
);
matrix!(
    "kvm", "OBSR_LOCAL_KVM_REFLINK_DIR", "OBSR_OSC_KVM_OFFLINE_RUNNER";
    kvm_leap_patch: LeapPatch,
    kvm_debian_patch: DebianPatch,
    kvm_arch_which: ArchWhich,
    kvm_alpine_patch: AlpinePatch,
);

fn required(name: &str) -> Result<String> {
    env::var(name).with_context(|| format!("set {name} for real native acceptance"))
}

fn replay(sample: Sample, backend: &str, root_store: &str, runner: &str) -> Result<()> {
    let fixtures = required(&sample.fixture("CHECKOUT"))?;
    let repo = required(&sample.fixture("REPOSITORY"))?;
    let arch = required(&sample.fixture("ARCH"))?;
    let binary = required(&sample.fixture("BINARY"))?;
    let image = required(&sample.fixture("INSTALL_IMAGE"))?;
    let runner = required(runner)?;
    let roots = tempfile::tempdir_in(fs::canonicalize(required(root_store)?)?)?;
    let work = tempfile::tempdir()?;
    ensure!(
        image.rsplit_once("@sha256:").is_some_and(|(_, digest)| {
            digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        }),
        "pin the preloaded install image by SHA-256 digest"
    );
    ensure!(
        !binary.is_empty()
            && Path::new(&binary)
                .components()
                .all(|part| matches!(part, Component::Normal(_))),
        "BINARY must be a relative artifact path"
    );
    checked(
        Command::new("cp")
            .args(["-aT", "--"])
            .arg(fixtures)
            .arg(work.path())
            .output()?,
        "copy the real package checkout",
    )?;
    let package = fs::read_to_string(work.path().join(".osc/_package"))?;
    ensure!(
        package.trim() == sample.package(),
        "expected a real {} checkout, got {package:?}",
        sample.package()
    );
    let api = fs::read_to_string(work.path().join(".osc/_apiurl"))?;
    let probe = [
        "curl",
        "--silent",
        "--show-error",
        "--max-time",
        "10",
        "--output",
        "/dev/null",
        "--",
        api.trim(),
    ];
    checked(
        Command::new(probe[0])
            .current_dir(work.path())
            .args(&probe[1..])
            .output()?,
        "the real OBS API must be reachable in the online environment",
    )?;

    let online = roots.path().join("online");
    let offline = roots.path().join("offline");
    let build = |root: &Path, flags: &[&str], disconnected: bool| -> Result<(PathBuf, String)> {
        let mut command = if disconnected {
            let mut command = Command::new(&runner);
            command.arg(OSC);
            command
        } else {
            Command::new(OSC)
        };
        command
            .current_dir(work.path())
            .args(["build", "--backend", backend, "--root"])
            .arg(root)
            .args(flags)
            .args([&repo, &arch]);
        let output = checked(command.output()?, "native build")?;
        let stdout = String::from_utf8(output.stdout)?;
        let products = stdout
            .lines()
            .find_map(|line| line.strip_prefix("Published artifacts: "))
            .map(PathBuf::from)
            .context("builder did not publish artifacts")?;
        ensure!(
            products.starts_with(root),
            "artifacts outside the selected root"
        );
        let stderr = String::from_utf8(output.stderr)?;
        let policy = stderr
            .lines()
            .find_map(|line| line.strip_prefix("Recipe checks: "))
            .context("osc did not report the effective recipe check policy")?;
        Ok((products, policy.to_owned()))
    };
    let install = |artifacts: &Path| -> Result<()> {
        ensure!(artifacts.join(&binary).is_file(), "missing {binary}");
        let mut install = sample.install_command().to_vec();
        let artifact = format!("/artifacts/{binary}");
        install.push(&artifact);
        let install_and_run = format!(
            "{} && {} --version",
            shell_words::join(install),
            sample.package()
        );
        checked(
            Command::new("podman")
                .args([
                    "run",
                    "--rm",
                    "--pull=never",
                    "--network=none",
                    "--entrypoint=/bin/sh",
                    "--volume",
                ])
                .arg(format!("{}:/artifacts:ro,Z", artifacts.display()))
                .arg(&image)
                .args(["-ec", &install_and_run])
                .output()?,
            "install and run the built package in a clean, offline container",
        )?;
        Ok(())
    };

    let (products, online_policy) = build(&online, &[], false)?;
    install(&products)?;
    let (offline_policy, online_override) = match online_policy.as_str() {
        "true (online buildinfo)" => ("true (offline lock)", "--nocheck"),
        "false (online buildinfo)" => ("false (offline lock)", "--check"),
        "true (default)" => ("true (default)", "--nocheck"),
        other => anyhow::bail!("unexpected online recipe check policy: {other}"),
    };

    let saved_recipes = tempfile::tempdir_in(work.path())?;
    let mut recipes = Vec::new();
    for entry in fs::read_dir(work.path())? {
        let entry = entry?;
        let path = entry.path();
        if sample.is_recipe(&path) {
            let saved = saved_recipes.path().join(entry.file_name());
            fs::rename(&path, &saved)?;
            recipes.push((path, saved));
        }
    }
    ensure!(!recipes.is_empty(), "the checkout has no sample recipe");
    let enter = |root: &Path, input: &str, interrupt| {
        let root = root.to_str().context("non-UTF-8 acceptance test root")?;
        let line = shell_words::join([OSC, "chroot", "--backend", backend, "--root", root]);
        run_pty(work.path(), &line, input, interrupt)
    };
    let first = enter(
        &online,
        "test \"$(id -u)\" -ne 0 && test -z \"$SSH_AUTH_SOCK\" && test ! -e /objects && \
         awk 'NR > 1 && $2 == \"00000000\" { found = 1 } END { exit found }' /proc/net/route && \
         printf 'working-copy\\n' >/tmp/obsr-work && exit 23\nexit 99\n",
        false,
    )?;
    ensure!(
        first.status.code() == Some(23),
        "native chroot lost the exit code: {first:?}"
    );
    let saved = enter(&online, "cat /tmp/obsr-work && exit 0\nexit 99\n", false)?;
    let saved = checked(saved, "reenter the first root")?;
    ensure!(
        String::from_utf8_lossy(&saved.stdout)
            .lines()
            .any(|line| line.trim() == "working-copy"),
        "first root did not retain its writable state"
    );
    let interrupted = enter(
        &online,
        "test \"$(stty size)\" = '31 92' || exit 98; trap 'exit 42' INT; \
         printf 'osc-signal-%s\\n' ready; while :; do sleep 1; done\n",
        true,
    )?;
    ensure!(
        interrupted.status.code() == Some(42),
        "Ctrl-C did not reach the guest foreground shell or the host terminal was not restored: {interrupted:?}"
    );

    for (path, saved) in &recipes {
        fs::rename(saved, path)?;
    }
    let disconnected = Command::new(&runner)
        .current_dir(work.path())
        .args(probe)
        .output()?;
    ensure!(
        matches!(disconnected.status.code(), Some(5 | 6 | 7 | 28)),
        "the offline runner did not disconnect the OBS API: {disconnected:?}"
    );
    for (flag, expected) in [
        ("--check", "true (override)"),
        ("--nocheck", "false (override)"),
    ] {
        let (_, policy) = build(&offline, &["--offline", flag], true)?;
        ensure!(policy == expected, "{flag} reported {policy:?}");
    }
    checked(
        enter(
            &offline,
            "test ! -e /tmp/obsr-work && exit 0\nexit 99\n",
            false,
        )?,
        "the second COW root must not see changes to the first",
    )?;
    let (_, policy) = build(&online, &["--clean", online_override], false)?;
    let expected = if online_override == "--check" {
        "true (override)"
    } else {
        "false (override)"
    };
    ensure!(policy == expected, "{online_override} reported {policy:?}");
    let (products, policy) = build(&offline, &["--offline"], true)?;
    ensure!(
        policy == offline_policy,
        "one-run overrides changed the offline policy: {policy:?}, expected {offline_policy:?}"
    );
    install(&products)?;
    checked(
        enter(
            &online,
            "test ! -e /tmp/obsr-work && exit 0\nexit 99\n",
            false,
        )?,
        "--clean must discard the previous working state",
    )?;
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
        .stderr(Stdio::inherit())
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
