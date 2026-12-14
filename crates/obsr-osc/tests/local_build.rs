#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::{Output, Stdio};
use std::time::Duration;

use anyhow::{Context as _, Result};
use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::Command;
use tokio::time::timeout;

const SPEC: &[u8] = b"Name: pkg\nVersion: 1\nRelease: 1\nSummary: Local build test\nLicense: MIT\n";
const DIST: &[u8] = b"Type: spec\nPreinstall: compat-filesystem\n";
const BUILDINFO: &[u8] = br#"<buildinfo project="P" repository="standard" package="pkg"><arch>x86_64</arch>
  <bdep name="compat-filesystem" version="1" release="1" arch="noarch" project="Deps" repository="R" hdrmd5="8a5ae04416e29428b25366bfacc5434d" preinstall="1" runscripts="1" />
</buildinfo>"#;
const RPM: &[u8] = include_bytes!(
    "../../obsr-compat-qa/scenarios/p2/data/osc-build/fixtures/compat-filesystem-1-1.noarch.rpm"
);
const BUILDER: &str = r#"#!/bin/sh
set -eu
printf '%s\n' "$@" > "$CAPTURE/argv"
for arg do
    case "$arg" in
        --dist=*) cp "${arg#*=}" "$CAPTURE/dist" ;;
        --rpmlist=*) cp "${arg#*=}" "$CAPTURE/rpmlist" ;;
    esac
done
if [ "${WAIT_TO_EXIT:-0}" = 1 ]; then
    printf 'running\n'
    IFS= read -r _
fi
exit "${BUILD_STATUS:-0}"
"#;

fn setup(server: &ScriptedServer) -> Result<TempDir> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let api = server.uri();
    let builder = path.join("build runner");
    fs::write(&builder, BUILDER)?;
    fs::set_permissions(&builder, fs::Permissions::from_mode(0o755))?;
    fs::write(
        path.join("oscrc"),
        format!(
            "[general]\napiurl={api}\nbuild-cmd={}\nsu-wrapper=\npackagecachedir=cache\nbuild-root=roots/%(repo)s-%(arch)s\n[{api}]\nallow_http=1\noidc_token_store=file\n",
            builder.display(),
        ),
    )?;
    let store = path.join(".osc");
    fs::create_dir_all(store.join("sources"))?;
    for (name, value) in [
        ("_project", "P\n".to_owned()),
        ("_package", "pkg\n".to_owned()),
        ("_apiurl", format!("{api}\n")),
        ("_osclib_version", "2.0\n".to_owned()),
    ] {
        fs::write(store.join(name), value)?;
    }
    fs::write(path.join("pkg.spec"), SPEC)?;
    Ok(dir)
}

fn command(dir: &TempDir, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_osc"));
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir.path())
        .env("OSC_CONFIG", dir.path().join("oscrc"))
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env("CAPTURE", dir.path())
        .current_dir(dir.path())
        .args(args)
        .kill_on_drop(true);
    command
}

fn assert_exit(output: &Output, code: i32) {
    assert_eq!(
        output.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn local_build_caches_build_inputs_and_validates_offline_dependencies() -> Result<()> {
    let server = ScriptedServer::start([
        ScriptedStep::new("GET", "/build/P/standard/_buildconfig", 200, DIST),
        ScriptedStep::new(
            "POST",
            "/build/P/standard/x86_64/pkg/_buildinfo",
            200,
            BUILDINFO,
        )
        .with_body(SPEC, false),
        ScriptedStep::new(
            "GET",
            "/build/Deps/R/x86_64/_repository/compat-filesystem",
            200,
            RPM,
        ),
    ])
    .await;
    let dir = setup(&server)?;
    let output = command(
        &dir,
        &[
            "build",
            "--no-verify",
            "--clean",
            "standard",
            "x86_64",
            "pkg.spec",
        ],
    )
    .env("BUILD_STATUS", "37")
    .output()
    .await?;
    assert_exit(&output, 37);
    let argv = fs::read_to_string(dir.path().join("argv"))?;
    let cwd = dir.path().canonicalize()?;
    let root = cwd.join("roots/standard-x86_64");
    assert!(
        argv.lines()
            .any(|arg| arg == format!("--root={}", root.display()))
    );
    assert!(argv.lines().any(|arg| arg == "--clean"));
    assert!(argv.lines().any(|arg| arg == "--arch=x86_64"));
    assert!(argv.ends_with(&format!("{}/pkg.spec\n", cwd.display())));
    assert_eq!(fs::read(dir.path().join("dist"))?, DIST);
    assert_eq!(
        fs::read_to_string(dir.path().join(".osc/_last_buildroot"))?,
        "standard\nx86_64\n\n"
    );
    let rpmlist = fs::read_to_string(dir.path().join("rpmlist"))?;
    assert!(
        rpmlist
            .lines()
            .any(|line| line == "preinstall: compat-filesystem"),
        "{rpmlist}"
    );
    assert!(
        rpmlist
            .lines()
            .any(|line| line == "runscripts: compat-filesystem"),
        "{rpmlist}"
    );
    let rpm = rpmlist
        .lines()
        .find_map(|line| line.strip_prefix("compat-filesystem "))
        .context("RPM cache path in the rpmlist")?;
    assert_eq!(fs::read(rpm)?, RPM);

    for name in ["argv", "dist", "rpmlist"] {
        fs::remove_file(dir.path().join(name))?;
    }
    let output = command(&dir, &["build", "--offline", "--no-verify"])
        .output()
        .await?;
    assert_exit(&output, 0);
    assert_eq!(fs::read(dir.path().join("dist"))?, DIST);
    assert_eq!(fs::read_to_string(dir.path().join("rpmlist"))?, rpmlist);
    assert!(
        fs::read_to_string(dir.path().join("argv"))?
            .lines()
            .any(|arg| arg == "--arch=x86_64")
    );

    fs::remove_file(dir.path().join("argv"))?;
    let mut corrupt = RPM.to_vec();
    *corrupt.last_mut().context("RPM fixture payload")? ^= 1;
    fs::write(rpm, corrupt)?;
    let output = command(&dir, &["build", "--offline", "--no-verify"])
        .output()
        .await?;
    assert_exit(&output, 1);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("compat-filesystem"), "{stderr}");
    assert!(
        !dir.path().join("argv").exists(),
        "corrupt dependency reached obs-build"
    );
    server
        .verify()
        .expect("only the online build may send requests");
    Ok(())
}

#[tokio::test]
async fn offline_build_reports_both_missing_metadata_inputs() -> Result<()> {
    let server = ScriptedServer::start([]).await;
    let dir = setup(&server)?;
    let output = command(&dir, &["build", "--offline", "standard", "x86_64"])
        .output()
        .await?;
    assert_exit(&output, 1);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for needed in ["--offline", "buildconfig", "buildinfo"] {
        assert!(stderr.contains(needed), "{stderr}");
    }
    assert!(!dir.path().join("argv").exists());
    server
        .verify()
        .expect("offline build must not send requests");
    Ok(())
}

#[tokio::test]
async fn vm_chroot_uses_alternative_project_and_multibuild_flavor() -> Result<()> {
    let server = ScriptedServer::start([
        ScriptedStep::new(
            "GET",
            "/build/Alt/standard/_buildconfig",
            200,
            b"Type: spec\n",
        ),
        ScriptedStep::new(
            "POST",
            "/build/Alt/standard/x86_64/_repository:blue/_buildinfo",
            200,
            b"<buildinfo><arch>x86_64</arch></buildinfo>",
        )
        .with_body(SPEC, false),
    ])
    .await;
    let dir = setup(&server)?;
    let output = command(
        &dir,
        &[
            "chroot",
            "--alternative-project",
            "Alt",
            "--vm-type=kvm",
            "-M",
            "blue",
            "--root",
            "root with spaces",
            "standard",
            "x86_64",
            "pkg.spec",
        ],
    )
    .output()
    .await?;
    assert_exit(&output, 0);
    let argv = fs::read_to_string(dir.path().join("argv"))?;
    for flag in [
        "--vm-type=kvm",
        "--shell",
        "--buildflavor=blue",
        "--arch=x86_64",
    ] {
        assert!(argv.lines().any(|arg| arg == flag), "{argv}");
    }
    let root = dir.path().canonicalize()?.join("root with spaces");
    assert_vm_paths(&argv, &root, true);
    assert!(!argv.lines().any(|arg| arg == "--noinit"), "{argv}");
    assert_eq!(
        fs::read_to_string(dir.path().join(".osc/_last_buildroot"))?,
        "standard\nx86_64\nkvm\n"
    );
    for backend in ["qemu", "lxc", "nspawn"] {
        let output = command(
            &dir,
            &[
                "build",
                "--offline",
                "--alternative-project",
                "Alt",
                "--vm-type",
                backend,
                "-M",
                "blue",
                "--root",
                "root with spaces",
                "standard",
                "x86_64",
                "pkg.spec",
            ],
        )
        .output()
        .await?;
        assert_exit(&output, 0);
        let argv = fs::read_to_string(dir.path().join("argv"))?;
        assert_vm_paths(&argv, &root, backend == "qemu");
    }
    fs::write(dir.path().join(".osc/_package"), "other\n")?;
    let output = command(
        &dir,
        &[
            "chroot",
            "--offline",
            "--alternative-project",
            "Alt",
            "--vm-type=kvm",
            "-M",
            "blue",
            "standard",
            "x86_64",
            "pkg.spec",
        ],
    )
    .output()
    .await?;
    assert_exit(&output, 1);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot read cached buildconfig and buildinfo"),
        "{stderr}"
    );
    server
        .verify()
        .expect("VM shell prepares inputs using the selected project and flavor");
    Ok(())
}

fn assert_vm_paths(argv: &str, root: &std::path::Path, disk_backed: bool) {
    let mut expected = Vec::new();
    if disk_backed {
        for (flag, file) in [
            ("--root", ".mount"),
            ("--vm-disk", "img"),
            ("--vm-swap", "swap"),
            ("--logfile", ".build.log"),
        ] {
            expected.push(format!("{flag}={}", root.join(file).display()));
        }
    } else {
        expected.push(format!("--root={}", root.display()));
    }
    let actual: Vec<_> = argv
        .lines()
        .filter(|arg| {
            matches!(
                arg.split_once('='),
                Some(("--root" | "--vm-disk" | "--vm-swap" | "--logfile", _))
            )
        })
        .collect();
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn buildinfo_error_in_successful_http_response_stops_the_build() -> Result<()> {
    let server = ScriptedServer::start([
        ScriptedStep::new("GET", "/source/P/_meta", 200,
            b"<project name=\"P\"><repository name=\"other\"><arch>x86_64</arch></repository><repository name=\"standard\"><arch>x86_64</arch></repository></project>",
        ),
        ScriptedStep::new("GET", "/build/P/standard/_buildconfig", 200, b"Type: spec\n"),
        ScriptedStep::new("POST", "/build/P/standard/x86_64/pkg/_buildinfo", 200,
            b"<buildinfo><error>nothing provides Missing</error></buildinfo>",
        ).with_body(SPEC, false),
    ]).await;
    let dir = setup(&server)?;
    let output = command(&dir, &["build", "x86_64", "pkg.spec"])
        .output()
        .await?;
    assert_exit(&output, 1);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("nothing provides Missing"), "{stderr}");
    assert!(!dir.path().join("argv").exists());
    assert!(!dir.path().join(".osc/_last_buildroot").exists());
    server
        .verify()
        .expect("buildinfo error must stop dependency preparation");
    Ok(())
}

#[tokio::test]
async fn chroot_enters_and_locks_the_existing_root_without_a_recipe() -> Result<()> {
    let server = ScriptedServer::start([]).await;
    let dir = setup(&server)?;
    fs::remove_file(dir.path().join("pkg.spec"))?;
    let root = dir.path().join("existing root");
    fs::create_dir(&root)?;
    symlink(&root, dir.path().join("root alias"))?;
    let mut first = command(
        &dir,
        &["chroot", "--root", "existing root", "standard", "x86_64"],
    )
    .env("WAIT_TO_EXIT", "1")
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()?;
    let mut ready = String::new();
    let mut stdout = BufReader::new(first.stdout.take().context("first build stdout")?);
    timeout(Duration::from_secs(3), stdout.read_line(&mut ready)).await??;
    assert_eq!(ready, "running\n");
    let argv = fs::read_to_string(dir.path().join("argv"))?;
    assert!(argv.lines().any(|arg| arg == "--noinit"), "{argv}");
    assert!(argv.lines().any(|arg| arg == "--shell"), "{argv}");
    assert!(
        !argv.lines().any(|arg| arg.starts_with("--dist=")),
        "{argv}"
    );

    let output = timeout(
        Duration::from_secs(3),
        command(
            &dir,
            &["chroot", "--root", "root alias", "standard", "x86_64"],
        )
        .env("OSC_PACKAGE_CACHE_DIR", "another-cache")
        .output(),
    )
    .await??;
    assert_exit(&output, 1);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("build root is already in use"), "{stderr}");
    first
        .stdin
        .take()
        .context("first build stdin")?
        .write_all(b"done\n")
        .await?;
    assert_exit(
        &timeout(Duration::from_secs(3), first.wait_with_output()).await??,
        0,
    );

    let output = command(
        &dir,
        &["chroot", "--root", "root alias", "standard", "x86_64"],
    )
    .output()
    .await?;
    assert_exit(&output, 0);
    server
        .verify()
        .expect("existing chroot must not send requests");
    Ok(())
}
