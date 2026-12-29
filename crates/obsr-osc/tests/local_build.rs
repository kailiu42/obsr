#![cfg(unix)]

use std::fs;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use std::os::unix::fs::PermissionsExt as _;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use std::path::Path;
use std::process::Output;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use anyhow::Context as _;
use anyhow::Result;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use obsr_osc_core::local_build::deps::api_cache_key;
use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};
use tempfile::TempDir;
use tokio::process::Command;

const SPEC: &[u8] = b"Name: pkg\nVersion: 1\nRelease: 1\nSummary: Local build test\nLicense: MIT\n";

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "fixtures/multiformat/local_kvm.rs"]
mod local_kvm;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const LEGACY_KVM_ENV: [&str; 5] = [
    "OBSR_NATIVE_KVM_RUNNER",
    "OBSR_NATIVE_KVM_FALLBACK_KERNEL",
    "OBSR_NATIVE_KVM_FALLBACK_INITRD",
    "OBSR_NATIVE_KVM_BUNDLE",
    "OBSR_NATIVE_KVM_PUBLIC_KEY",
];

fn setup(server: &ScriptedServer) -> Result<TempDir> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let api = server.uri();
    fs::write(
        path.join("oscrc"),
        format!(
            "[general]\napiurl={api}\npackagecachedir=cache\nbuild-root=roots/%(repo)s-%(arch)s\n[{api}]\nallow_http=1\noidc_token_store=file\n"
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
    configure_command(Command::new(env!("CARGO_BIN_EXE_osc")), dir, args)
}

fn configure_command(mut command: Command, dir: &TempDir, args: &[&str]) -> Command {
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir.path())
        .env("OSC_CONFIG", dir.path().join("oscrc"))
        .env("XDG_STATE_HOME", dir.path().join("state"))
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
async fn recipe_check_overrides_conflict_before_any_api_call() -> Result<()> {
    let server = ScriptedServer::start([]).await;
    let dir = setup(&server)?;
    for options in [["--check", "--nocheck"], ["--nocheck", "--check"]] {
        let output = command(&dir, &["build"]).args(options).output().await?;
        assert_exit(&output, 2);
        let error = String::from_utf8(output.stderr)?;
        assert!(
            error.contains("--check")
                && error.contains("--nocheck")
                && error.contains("cannot be used with"),
            "{error}"
        );
    }
    server
        .verify()
        .expect("clap conflict must precede API calls");
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn legacy_options_report_how_to_migrate() -> Result<()> {
    let server = ScriptedServer::start([]).await;
    let dir = setup(&server)?;
    for action in ["build", "chroot"] {
        let mut cmd = command(&dir, &[action, "--engine", "legacy", "standard", "x86_64"]);
        if action == "build" {
            cmd.arg("--nocheck");
        }
        let output = cmd.output().await?;
        let error = String::from_utf8(output.stderr)?;
        assert!(!output.status.success());
        assert!(
            error.contains("--engine legacy has been retired"),
            "{error}"
        );
        assert!(
            error.contains("--engine native or omit --engine"),
            "{error}"
        );
    }
    let output = command(&dir, &["build", "--vm-type", "lxc", "standard", "x86_64"])
        .output()
        .await?;
    let error = String::from_utf8(output.stderr)?;
    assert!(!output.status.success());
    assert!(
        error.contains("use --backend podman or --backend kvm"),
        "{error}"
    );

    let config = dir.path().join("oscrc");
    let base = fs::read_to_string(&config)?;
    fs::write(
        &config,
        base.replacen("[general]", "[general]\nbuild-cmd=/retired/build", 1),
    )?;
    let output = command(&dir, &["build", "standard", "x86_64"])
        .output()
        .await?;
    let error = String::from_utf8(output.stderr)?;
    assert!(!output.status.success());
    assert!(
        error.contains("remove custom build-cmd and su-wrapper"),
        "{error}"
    );
    server
        .verify()
        .expect("migration errors must precede API requests");
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn reusing_a_legacy_vm_target_requires_explicit_kvm() -> Result<()> {
    let server = ScriptedServer::start([]).await;
    let dir = setup(&server)?;
    for vm_type in ["kvm", "qemu"] {
        fs::write(
            dir.path().join(".osc/_last_buildroot"),
            format!("standard\nx86_64\n{vm_type}\n"),
        )?;
        for flags in [&[][..], &["--offline"][..], &["--backend", "podman"][..]] {
            let output = command(&dir, &["build"]).args(flags).output().await?;
            let error = String::from_utf8(output.stderr)?;
            assert!(!output.status.success());
            assert!(
                error.contains("previous build used legacy VM type")
                    && error.contains("rerun with --backend kvm"),
                "{error}"
            );
        }
    }
    server
        .verify()
        .expect("migration errors must precede API requests");
    Ok(())
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[tokio::test]
async fn explicit_kvm_rejects_each_legacy_override_even_when_empty() -> Result<()> {
    const RETIRED_PATH: &str = "/retired/kvm-override";
    let server = ScriptedServer::start([]).await;
    let dir = setup(&server)?;
    for action in ["build", "chroot"] {
        for variable in LEGACY_KVM_ENV {
            for value in ["", RETIRED_PATH] {
                let output = command(
                    &dir,
                    &[
                        action,
                        "--backend",
                        "kvm",
                        "standard",
                        std::env::consts::ARCH,
                    ],
                )
                .env(variable, value)
                .output()
                .await?;
                let error = String::from_utf8(output.stderr)?;
                assert!(
                    !output.status.success()
                        && error.contains(variable)
                        && error.contains("unset")
                        && !error.contains(RETIRED_PATH),
                    "{action} with {variable}={value:?}: {}: {error}",
                    output.status
                );
            }
        }
    }
    server
        .verify()
        .expect("explicit KVM migration errors must precede API requests");
    Ok(())
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[tokio::test]
async fn backend_preflight_needs_no_qualification_and_never_falls_back() -> Result<()> {
    for (options, policy, backend) in [
        (&[][..], "any", "podman"),
        (&["--engine", "auto", "--check"][..], "any", "podman"),
        (&["--engine", "native", "--nocheck"][..], "any", "podman"),
        (&["--backend", "podman"][..], "any", "podman"),
        (&[][..], "vm", "kvm"),
        (&["--backend", "kvm"][..], "any", "kvm"),
    ] {
        let mut steps = vec![
            ScriptedStep::new("GET", "/build/P/standard/_buildconfig", 200, "Type: spec\n"),
            ScriptedStep::new(
                "GET",
                "/obsr/v1/projects/P/packages/pkg/build-isolation",
                200,
                format!(r#"{{"isolation_policy":"{policy}"}}"#),
            ),
        ];
        if backend == "kvm" {
            let arch = std::env::consts::ARCH;
            steps.push(
                ScriptedStep::new(
                    "POST",
                    &format!("/build/P/standard/{arch}/pkg/_buildinfo"),
                    200,
                    format!(r#"<buildinfo project="P" repository="standard" package="pkg"><arch>{arch}</arch></buildinfo>"#),
                )
                .with_body(SPEC, false),
            );
        }
        let server = ScriptedServer::start(steps).await;
        let dir = setup(&server)?;
        let mut build = command(&dir, &["build", "standard", std::env::consts::ARCH]);
        build.args(options).env("OSC_ACCESS_TOKEN", "account-a");
        if backend == "podman" {
            build.envs(LEGACY_KVM_ENV.map(|variable| (variable, "")));
        }
        let output = build.output().await?;
        let error = String::from_utf8(output.stderr)?;
        assert!(!output.status.success());
        server.verify().unwrap_or_else(|mismatch| {
            panic!("{options:?}: {mismatch}\n{error}");
        });
        if backend == "podman" {
            assert!(
                error.contains("OBSR_LOCAL_PODMAN_ROOTS") || error.contains("must run rootless"),
                "{options:?}: {error}"
            );
            assert!(
                LEGACY_KVM_ENV
                    .iter()
                    .all(|&variable| !error.contains(variable)),
                "{options:?}: {error}"
            );
        } else {
            assert!(
                error.contains("kernel-obs-build") && error.contains("VMinstall"),
                "{error}"
            );
        }
    }
    Ok(())
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[tokio::test]
async fn native_chroot_rejects_work_registered_for_a_different_credential() -> Result<()> {
    let server = ScriptedServer::start([]).await;
    let dir = setup(&server)?;
    let root = register_native_root(&dir, "podman", "podman:fixture", std::env::consts::ARCH)?;
    let explicit = [
        "chroot",
        "--backend",
        "podman",
        "--root",
        root.to_str().context("non-UTF-8 root")?,
    ];
    for args in [&["chroot"][..], &explicit[..]] {
        let output = command(&dir, args)
            .env("OSC_ACCESS_TOKEN", "account-b")
            .output()
            .await?;
        let error = String::from_utf8(output.stderr)?;
        assert!(!output.status.success());
        assert!(
            error.contains("belongs to a different API identity"),
            "{error}"
        );
    }
    let owner = command(&dir, &explicit)
        .env("OSC_ACCESS_TOKEN", "account-a")
        .envs(LEGACY_KVM_ENV.map(|variable| (variable, "")))
        .output()
        .await?;
    let error = String::from_utf8(owner.stderr)?;
    assert!(
        error.contains("OBSR_LOCAL_PODMAN_ROOTS") || error.contains("must run rootless"),
        "the original credential should reach backend preflight: {error}"
    );
    assert!(
        LEGACY_KVM_ENV
            .iter()
            .all(|&variable| !error.contains(variable)),
        "{error}"
    );
    server.verify().expect("chroot must not send a request");
    Ok(())
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[tokio::test]
async fn kvm_chroot_rejects_invalid_options_before_entry() -> Result<()> {
    let server = ScriptedServer::start([]).await;
    let dir = setup(&server)?;
    let arch = std::env::consts::ARCH;
    let profile = format!("kvm:{}", "aa".repeat(32));
    let root = register_native_root(&dir, "kvm", &profile, arch)?;
    let check_unchanged = check_native_registry_unchanged(&dir, &root)?;
    let chroot = || {
        let mut cmd = command(&dir, &["chroot", "--backend", "kvm"]);
        cmd.env("OSC_ACCESS_TOKEN", "account-a");
        cmd
    };

    let output = chroot().arg("--clean").output().await?;
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr)?;
    assert!(error.contains("--clean"), "{error}");
    assert!(error.contains("existing"), "{error}");
    check_unchanged()?;

    for flag in ["--check", "--nocheck"] {
        let output = chroot().arg(flag).output().await?;
        assert!(!output.status.success());
        let error = String::from_utf8(output.stderr)?;
        assert!(
            error.contains("existing") && error.contains(flag),
            "{error}"
        );
        check_unchanged()?;
    }

    server.verify().expect("chroot must not send a request");
    Ok(())
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[tokio::test]
async fn kvm_chroot_tells_old_roots_to_rebuild_without_touching_the_registry() -> Result<()> {
    let server = ScriptedServer::start([]).await;
    let dir = setup(&server)?;
    let arch = std::env::consts::ARCH;
    let profile = format!("kvm:{}", "aa".repeat(32));
    let root = register_native_root(&dir, "kvm", &profile, arch)?;
    let check_unchanged = check_native_registry_unchanged(&dir, &root)?;
    let output = command(&dir, &["chroot", "--backend", "kvm"])
        .env("OSC_ACCESS_TOKEN", "account-a")
        .output()
        .await?;
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr)?;
    assert!(error.contains("frozen project KVM boot inputs"), "{error}");
    assert!(
        error.contains("osc build --backend kvm --clean online"),
        "{error}"
    );
    check_unchanged()?;

    server.verify().expect("chroot must not send a request");
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn kvm_extractor_dispatches_before_cli_parsing() -> Result<()> {
    let output = Command::new(env!("CARGO_BIN_EXE_osc"))
        .arg(obsr_builder::kvm::extract::CHILD_ARG)
        .output()
        .await?;
    assert_eq!(output.status.code(), Some(2));
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn check_native_registry_unchanged(dir: &TempDir, root: &Path) -> Result<impl Fn() -> Result<()>> {
    let root_entry = root.join("_obsr_native_root_v1");
    let checkout_entry = dir.path().join(".osc/_obsr_native_root_v1");
    let registry = root.join(".obsr-local-v1");
    let format = registry.join("format");
    let files = [root_entry, checkout_entry, format];
    let original = files
        .iter()
        .map(fs::read)
        .collect::<std::io::Result<Vec<_>>>()?;
    Ok(move || {
        for (path, bytes) in files.iter().zip(&original) {
            assert_eq!(&fs::read(path)?, bytes, "changed {}", path.display());
        }
        assert_eq!(fs::read_dir(&registry)?.count(), 1);
        Ok(())
    })
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn register_native_root(
    dir: &TempDir,
    backend: &str,
    profile: &str,
    arch: &str,
) -> Result<std::path::PathBuf> {
    use sha2::{Digest as _, Sha256};

    let cwd = dir.path().canonicalize()?;
    let config = obsr_osc_core::config::Config::load(Some(&cwd.join("oscrc")), None, &[], None)?;
    let api = config.active.apiurl.as_str();
    let root = cwd.join("native");
    let registry = root.join(".obsr-local-v1");
    fs::create_dir_all(&registry)?;
    fs::set_permissions(&registry, fs::Permissions::from_mode(0o700))?;
    fs::write(registry.join("format"), b"OSCRG\0\x01\n")?;
    fs::set_permissions(registry.join("format"), fs::Permissions::from_mode(0o600))?;
    let hash_fields = |fields: &[&[u8]]| {
        let mut digest = Sha256::new();
        for field in fields {
            digest.update((field.len() as u64).to_le_bytes());
            digest.update(field);
        }
        hex::encode(digest.finalize())
    };
    let client_id = config.active.client_id.as_bytes();
    let scope = hash_fields(&[
        b"osc-build-cache-scope-v1",
        api.as_bytes(),
        client_id,
        b"external",
        b"account-a",
    ]);
    let domain = hash_fields(&[
        b"osc-native-root-v1",
        api.as_bytes(),
        client_id,
        b"P",
        b"pkg",
        b"standard",
        arch.as_bytes(),
        cwd.as_os_str().as_encoded_bytes(),
        b"pkg",
        profile.as_bytes(),
    ]);
    let registration = serde_json::to_vec(&serde_json::json!({
        "backend": backend, "profile": profile, "api_url": api, "project": "P",
        "package": "pkg", "repo": "standard", "arch": arch, "flavor": null,
        "checkout": cwd, "root": root, "verify_signatures": true,
        "key": api_cache_key(&format!("{domain}:{scope}:true")),
    }))?;
    fs::write(root.join("_obsr_native_root_v1"), &registration)?;
    fs::write(cwd.join(".osc/_obsr_native_root_v1"), registration)?;
    Ok(root)
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn cold_offline_build_reports_how_to_create_a_trusted_lock() -> Result<()> {
    let server = ScriptedServer::start([]).await;
    let dir = setup(&server)?;
    let output = command(&dir, &["build", "--offline", "standard", "x86_64"])
        .output()
        .await?;
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr)?;
    for hint in [
        "--offline",
        "trusted native lock",
        "rerun without --offline",
    ] {
        assert!(error.contains(hint), "{error}");
    }
    server
        .verify()
        .expect("offline build must not send requests");
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn chroot_rejects_unregistered_roots() -> Result<()> {
    let server = ScriptedServer::start([]).await;
    let dir = setup(&server)?;
    fs::remove_file(dir.path().join("pkg.spec"))?;
    fs::create_dir(dir.path().join("existing root"))?;
    let output = command(
        &dir,
        &["chroot", "--root", "existing root", "standard", "x86_64"],
    )
    .output()
    .await?;
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr)?;
    assert!(error.contains("no registered native root"), "{error}");
    assert!(error.contains("build this target"), "{error}");
    server
        .verify()
        .expect("unregistered chroot must not send requests");
    Ok(())
}

#[tokio::test]
async fn debian_buildconfig_and_buildinfo_return_the_server_response() -> Result<()> {
    const DSC: &[u8] = include_bytes!("fixtures/multiformat/pkg.dsc");
    const DEB_INFO: &[u8] = include_bytes!("fixtures/multiformat/debian-buildinfo.xml");
    for config in [
        include_bytes!("fixtures/multiformat/debian.config").as_slice(),
        include_bytes!("fixtures/multiformat/debian-alias.config").as_slice(),
    ] {
        let server = ScriptedServer::start([
            ScriptedStep::new("GET", "/build/P/standard/_buildconfig", 200, config),
            ScriptedStep::new(
                "POST",
                "/build/P/standard/x86_64/pkg/_buildinfo",
                200,
                DEB_INFO,
            )
            .with_body(DSC, false),
        ])
        .await;
        let dir = setup(&server)?;
        fs::write(dir.path().join("pkg.dsc"), DSC)?;
        let output = command(&dir, &["buildconfig", "standard"]).output().await?;
        assert_exit(&output, 0);
        assert_eq!(output.stdout, config);
        let output = command(&dir, &["buildinfo", "standard", "x86_64", "pkg.dsc"])
            .output()
            .await?;
        assert_exit(&output, 0);
        assert_eq!(output.stdout, DEB_INFO);
        server.verify().expect("exact metadata requests");
    }
    Ok(())
}
