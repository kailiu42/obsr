#![cfg(unix)]

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::{Output, Stdio};
use std::time::Duration;

use anyhow::{Context as _, Result};
use obsr_osc_core::local_build::deps::api_cache_key;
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
const DEB: &[u8] = include_bytes!("../../obsr-repostore/tests/data/fixture.deb");
const ARCH_ANY: &[u8] = include_bytes!("../../obsr-repostore/tests/data/fixture-split.pkg.tar.zst");
const ARCH_XZ: &[u8] = include_bytes!("../../obsr-repostore/tests/data/fixture-2.pkg.tar.xz");
const ARCH_GZ: &[u8] = include_bytes!("../../obsr-repostore/tests/data/fixture-1.pkg.tar.gz");
const DSC: &[u8] = include_bytes!("fixtures/multiformat/pkg.dsc");
const DEB_CONFIG: &[u8] = include_bytes!("fixtures/multiformat/debian.config");
const DEB_ALIAS_CONFIG: &[u8] = include_bytes!("fixtures/multiformat/debian-alias.config");
const DEB_INFO: &[u8] = include_bytes!("fixtures/multiformat/debian-buildinfo.xml");
const PKGBUILD: &[u8] = include_bytes!("fixtures/multiformat/PKGBUILD");
const ARCH_CONFIG: &[u8] = include_bytes!("fixtures/multiformat/arch.config");
const ARCH_INFO: &[u8] = include_bytes!("fixtures/multiformat/arch-buildinfo.xml");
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

#[cfg(target_os = "linux")]
#[tokio::test]
async fn explicit_native_backend_never_starts_legacy_without_replay_evidence() -> Result<()> {
    let api = ScriptedServer::start([]).await;
    let dir = setup(&api)?;
    for backend in ["podman", "kvm"] {
        let output = command(
            &dir,
            &[
                "build",
                "--offline",
                "--backend",
                backend,
                "standard",
                "x86_64",
            ],
        )
        .output()
        .await?;
        assert!(!output.status.success());
        let error = String::from_utf8(output.stderr)?;
        assert!(
            error.contains("no current qualifying replay evidence"),
            "{error}"
        );
        assert!(
            error.contains("OBSR_OSC_LOCAL_NATIVE_COMPARISONS"),
            "{error}"
        );
        assert!(!dir.path().join("argv").exists());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn engine_selection_checks_legacy_migration_and_explicit_native() -> Result<()> {
    let server = ScriptedServer::start([]).await;
    let dir = setup(&server)?;
    for (args, message) in [
        (
            vec!["--engine", "native"],
            "no current qualifying replay evidence",
        ),
        (
            vec!["--engine", "legacy", "--backend", "podman"],
            "--backend cannot be used with --engine legacy",
        ),
        (
            vec!["--engine", "auto"],
            "OBSR_OSC_LOCAL_RPM_COMPARISONS is obsolete",
        ),
        (vec!["--engine", "legacy"], "buildconfig"),
    ] {
        let mut child = command(&dir, &["build", "--offline", "standard", "x86_64"]);
        child.args(&args);
        if args != ["--engine", "native"] {
            child.env("OBSR_OSC_LOCAL_RPM_COMPARISONS", "old.json");
        }
        let output = child.output().await?;
        let stderr = String::from_utf8(output.stderr)?;
        assert!(!output.status.success());
        assert!(stderr.contains(message), "{stderr}");
        assert!(!dir.path().join("argv").exists());
    }
    server
        .verify()
        .expect("offline mode must not send a request");
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn auto_skips_native_selection_when_only_another_recipe_format_qualifies() -> Result<()> {
    use std::io::BufRead as _;
    use std::time::{SystemTime, UNIX_EPOCH};

    use serde_json::json;
    use sha2::{Digest as _, Sha256};

    let config = b"Type: spec\n";
    let server = ScriptedServer::start(prep_steps(
        config,
        b"<buildinfo><arch>x86_64</arch></buildinfo>",
        SPEC,
    ))
    .await;
    let dir = setup(&server)?;
    fs::write(dir.path().join("pkg.dsc"), DSC)?;

    let mut executable = std::io::BufReader::new(fs::File::open(env!("CARGO_BIN_EXE_osc"))?);
    let mut hash = Sha256::new();
    loop {
        let chunk = executable.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        hash.update(chunk);
        let len = chunk.len();
        executable.consume(len);
    }
    let pairs: Vec<_> = (0..30)
        .map(|replay| {
            let scenario = match replay {
                0 => "multi_subpackage",
                1 => "failure",
                2 => "dynamic_dependencies",
                3 => "resource_limit",
                4 => "interrupt",
                _ => "sample",
            };
            json!({
                "replay": format!("{replay:064x}"),
                "scenario": scenario,
                "fresh_root": replay % 2 == 0,
                "outcome_matches": true,
                "baseline_ms": 100,
                "candidate_ms": 100,
                "matching_inputs_and_limits": true,
                "unexplained_differences": 0,
                "installed": true,
                "isolation_passed": true,
                "publication_passed": true
            })
        })
        .collect();
    let evidence = json!({
        "version": 2,
        "combinations": [{
            "api": url::Url::parse(&server.uri())?.as_str(),
            "project": "P",
            "repository": "standard",
            "package": "pkg",
            "architecture": "x86_64",
            "format": "deb",
            "backend": "podman",
            "profile": format!("podman:{}", "1".repeat(64)),
            "candidate": hex::encode(hash.finalize()),
            "baseline": "2".repeat(64),
            "expires_unix_seconds": SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 3600,
            "pairs": pairs
        }]
    });
    let evidence_path = dir.path().join("comparisons.json");
    fs::write(&evidence_path, serde_json::to_vec(&evidence)?)?;
    fs::set_permissions(&evidence_path, fs::Permissions::from_mode(0o600))?;

    let output = command(&dir, &["build", "--engine", "auto", "standard", "x86_64"])
        .env("OBSR_OSC_LOCAL_NATIVE_COMPARISONS", evidence_path)
        .output()
        .await?;
    assert_exit(&output, 0);
    assert_executor(&dir, "pkg.spec", config)?;
    server
        .verify()
        .expect("legacy build must not request build isolation");
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn native_chroot_rejects_work_registered_for_a_different_credential() -> Result<()> {
    let server = ScriptedServer::start([]).await;
    let dir = setup(&server)?;
    let root = register_native_root(&dir, "podman", "podman:fixture", "x86_64")?;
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
        .output()
        .await?;
    let error = String::from_utf8(owner.stderr)?;
    assert!(
        error.contains("OBSR_LOCAL_PODMAN_ROOTS") || error.contains("must run rootless"),
        "the original credential should reach backend preflight: {error}"
    );
    server.verify().expect("chroot must not send a request");
    Ok(())
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[path = "fixtures/kvm/support.rs"]
mod kvm_fixture;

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

    // Legacy env vars report migration error without echoing values.
    for (env_name, secret_val) in [
        (
            "OBSR_NATIVE_KVM_BUNDLE",
            "/secret/legacy/bundle/RECOGNIZABLE",
        ),
        ("OBSR_NATIVE_KVM_PUBLIC_KEY", "RECOGNIZABLE_KEY_VALUE"),
    ] {
        let output = chroot().env(env_name, secret_val).output().await?;
        assert!(!output.status.success());
        let error = String::from_utf8(output.stderr)?;
        for hint in [
            "OBSR_NATIVE_KVM_BUNDLE",
            "OBSR_NATIVE_KVM_PUBLIC_KEY",
            "removed",
        ] {
            assert!(error.contains(hint), "{error}");
        }
        assert!(!error.contains("RECOGNIZABLE"), "{error}");
        check_unchanged()?;
    }

    // Half-pair env vars are rejected without echoing values.
    for (env_name, val) in [
        (
            "OBSR_NATIVE_KVM_FALLBACK_KERNEL",
            "/boot/RECOGNIZABLE_KERNEL",
        ),
        (
            "OBSR_NATIVE_KVM_FALLBACK_INITRD",
            "/boot/RECOGNIZABLE_INITRD",
        ),
    ] {
        let output = chroot().env(env_name, val).output().await?;
        assert!(!output.status.success());
        let error = String::from_utf8(output.stderr)?;
        assert!(
            error.contains("must be set together or both omitted"),
            "{error}"
        );
        assert!(!error.contains("RECOGNIZABLE"), "{error}");
        check_unchanged()?;
    }

    for explicit_fallback in [false, true] {
        let mut cmd = chroot();
        cmd.env("OBSR_NATIVE_KVM_RUNNER", dir.path().join("missing-runner"));
        if explicit_fallback {
            cmd.env(
                "OBSR_NATIVE_KVM_FALLBACK_KERNEL",
                dir.path().join("missing-kernel"),
            )
            .env(
                "OBSR_NATIVE_KVM_FALLBACK_INITRD",
                dir.path().join("missing-initrd"),
            );
        }
        let output = cmd.output().await?;
        assert!(!output.status.success());
        let error = String::from_utf8(output.stderr)?;
        for hint in [
            "explicit OBSR_NATIVE_KVM_RUNNER",
            "missing-runner",
            "never fall back",
        ] {
            assert!(error.contains(hint), "{error}");
        }
        if explicit_fallback {
            assert!(
                error.contains("explicit OBSR_NATIVE_KVM_FALLBACK_KERNEL"),
                "{error}"
            );
            assert!(error.contains("OBSR_NATIVE_KVM_FALLBACK_INITRD"), "{error}");
            assert!(!error.contains("dedicated /boot/"), "{error}");
        } else {
            assert!(
                error.contains("dedicated /boot/kernel.obs.guest"),
                "{error}"
            );
            assert!(
                error.contains("generic host kernels are not auto-discovered"),
                "{error}"
            );
        }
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
async fn kvm_chroot_rejects_missing_fallback_and_changed_profile_before_entry() -> Result<()> {
    // Production requires root-owned, non-writable boot ancestors. The fixture does not boot.
    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let server = ScriptedServer::start([]).await;
    let dir = setup(&server)?;
    let arch = std::env::consts::ARCH;
    let profile = format!("kvm:{}", "aa".repeat(32));
    let root = register_native_root(&dir, "kvm", &profile, arch)?;
    let check_unchanged = check_native_registry_unchanged(&dir, &root)?;
    let boot = tempfile::tempdir_in("/")?;
    let (runner, kernel, initrd) = kvm_fixture::install(boot.path(), arch, "fixture", 1, None)?;
    let chroot = || {
        let mut cmd = command(&dir, &["chroot", "--backend", "kvm"]);
        cmd.env("OSC_ACCESS_TOKEN", "account-a")
            .env("OBSR_NATIVE_KVM_RUNNER", &runner);
        cmd
    };

    // Do not touch the host /boot; exercise omission when the dedicated pair is absent.
    if [
        obsr_builder::kvm::DEFAULT_FALLBACK_KERNEL_PATH,
        obsr_builder::kvm::DEFAULT_FALLBACK_INITRD_PATH,
    ]
    .iter()
    .any(|path| {
        fs::symlink_metadata(path).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    }) {
        let output = chroot().output().await?;
        assert!(!output.status.success());
        let error = String::from_utf8(output.stderr)?;
        for hint in [
            "explicit OBSR_NATIVE_KVM_FALLBACK_KERNEL",
            "OBSR_NATIVE_KVM_FALLBACK_INITRD",
            "/boot/",
        ] {
            assert!(error.contains(hint), "{error}");
        }
        check_unchanged()?;
    }

    let enter_with = |kernel: &Path| {
        let mut cmd = chroot();
        cmd.env("OBSR_NATIVE_KVM_FALLBACK_KERNEL", kernel)
            .env("OBSR_NATIVE_KVM_FALLBACK_INITRD", &initrd);
        cmd
    };
    let output = enter_with(&boot.path().join("missing-kernel"))
        .output()
        .await?;
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr)?;
    assert!(
        error.contains("explicit OBSR_NATIVE_KVM_FALLBACK_KERNEL"),
        "{error}"
    );
    assert!(error.contains("OBSR_NATIVE_KVM_FALLBACK_INITRD"), "{error}");
    assert!(!error.contains("/boot/"), "{error}");
    check_unchanged()?;

    let output = enter_with(&kernel).output().await?;
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr)?;
    assert!(error.contains("profile changed"), "{error}");
    assert!(
        error.contains("osc build --backend kvm --clean online"),
        "{error}"
    );
    check_unchanged()?;

    server.verify().expect("chroot must not send a request");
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

#[cfg(target_os = "linux")]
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

// A minimal native Debian binary with an all-architecture control file,
// repacked from the existing widget fixture with its original data member.
fn deb_all() -> Vec<u8> {
    include_str!("fixtures/multiformat/widget-common_1_all.deb.hex")
        .lines()
        .flat_map(|line| line.as_bytes().as_chunks::<2>().0)
        .map(|pair| {
            u8::from_str_radix(str::from_utf8(pair).expect("ASCII hex"), 16)
                .expect("Debian fixture is hex")
        })
        .collect()
}

fn cpio(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = Vec::new();
    for (name, contents) in members
        .iter()
        .copied()
        .chain(std::iter::once(("TRAILER!!!", &[][..])))
    {
        let size = contents.len();
        let namesize = name.len() + 1;
        write!(
            archive,
            "07070100000000000081a400000000000000000000000100000000{size:08x}00000000000000000000000000000000{namesize:08x}00000000{name}\0",
        )
        .expect("memory buffer");
        archive.resize(archive.len().next_multiple_of(4), 0);
        archive.extend_from_slice(contents);
        archive.resize(archive.len().next_multiple_of(4), 0);
    }
    archive
}

fn prep_steps(config: &[u8], info: &[u8], recipe: &[u8]) -> [ScriptedStep; 2] {
    [
        ScriptedStep::new("GET", "/build/P/standard/_buildconfig", 200, config),
        ScriptedStep::new("POST", "/build/P/standard/x86_64/pkg/_buildinfo", 200, info)
            .with_body(recipe, false),
    ]
}

fn assert_executor(dir: &TempDir, recipe: &str, config: &[u8]) -> Result<String> {
    let cwd = dir.path().canonicalize()?;
    let argv = fs::read_to_string(cwd.join("argv"))?;
    assert!(argv.ends_with(&format!("{}/{recipe}\n", cwd.display())));
    for flag in [
        format!("--root={}/roots/standard-x86_64", cwd.display()),
        "--arch=x86_64".to_owned(),
    ] {
        assert!(argv.lines().any(|arg| arg == flag), "{argv}");
    }
    for flag in ["--dist=", "--rpmlist="] {
        assert!(argv.lines().any(|arg| arg.starts_with(flag)), "{argv}");
    }
    assert_eq!(fs::read(cwd.join("dist"))?, config);
    Ok(fs::read_to_string(cwd.join("rpmlist"))?)
}

fn assert_downloads<'a>(
    entries: &'a str,
    expected: &[(&str, &str, &[u8])],
) -> Result<Vec<&'a Path>> {
    let mut paths = Vec::new();
    for (line, &(name, filename, bytes)) in entries.lines().zip(expected) {
        let path = Path::new(line.strip_prefix(name).context("rpmlist name and order")?);
        assert!(path.is_absolute(), "{line}");
        assert_eq!(
            path.file_name().and_then(|name| name.to_str()),
            Some(filename)
        );
        assert_eq!(fs::read(path)?, bytes, "{line}");
        paths.push(path);
    }
    assert_eq!(paths.len(), expected.len(), "{entries}");
    Ok(paths)
}

#[tokio::test]
async fn debian_resolves_epoch_all_and_cross_repository_inputs_then_rebuilds_offline() -> Result<()>
{
    let all = deb_all();
    // concat_configs_for_arches appends a canonical Type: dsc override to the
    // effective configuration while retaining the original Type: deb directive.
    for config in [DEB_CONFIG, DEB_ALIAS_CONFIG] {
        let steps = [
            ScriptedStep::new("GET", "/build/P/standard/_buildconfig", 200, config),
            ScriptedStep::new(
                "POST",
                "/build/P/standard/x86_64/pkg/_buildinfo",
                200,
                DEB_INFO,
            )
            .with_body(DSC, false),
        ];
        let server = ScriptedServer::start(
            steps.into_iter().chain(prep_steps(config, DEB_INFO, DSC)).chain([
                ScriptedStep::new("GET", "/build/Deps/R/x86_64/_repository?view=cpio&binary=obsr-fixture-deb&binary=widget-common", 200,
                    cpio(&[("widget-common.deb", &all), ("obsr-fixture-deb.deb", DEB)])),
                ScriptedStep::new("GET", "/build/Alt/R/aarch64/_repository?view=cpio&binary=widget-common", 200,
                    cpio(&[("widget-common.deb", &all)])),
                ScriptedStep::new("GET", "/build/Alt/R/x86_64/_repository?view=cpio&binary=widget-common", 200,
                    cpio(&[("widget-common.deb", &all)])),
            ]),
        )
        .await;
        let dir = setup(&server)?;
        fs::remove_file(dir.path().join("pkg.spec"))?;
        fs::write(dir.path().join("pkg.dsc"), DSC)?;
        let output = command(&dir, &["buildconfig", "standard"]).output().await?;
        assert_exit(&output, 0);
        assert_eq!(output.stdout, config);
        assert!(output.stderr.is_empty());
        let output = command(&dir, &["buildinfo", "standard", "x86_64", "pkg.dsc"])
            .output()
            .await?;
        assert_exit(&output, 0);
        assert_eq!(output.stdout, DEB_INFO);
        assert!(output.stderr.is_empty());

        let output = command(&dir, &["build", "standard", "x86_64"])
            .output()
            .await?;
        assert_exit(&output, 0);
        assert!(output.stdout.is_empty() && output.stderr.is_empty());
        let list = assert_executor(&dir, "pkg.dsc", config)?;
        let (entries, flags) = list.split_once("preinstall: ").expect("rpmlist flags");
        let paths = assert_downloads(
            entries,
            &[
                (
                    "obsr-fixture-deb ",
                    "obsr-fixture-deb_2.0~rc1-3_amd64.deb",
                    DEB,
                ),
                ("widget-common ", "widget-common_1_all.deb", &all),
                ("widget-common ", "widget-common_1_all.deb", &all),
                ("sysroot: widget-common ", "widget-common_1_all.deb", &all),
            ],
        )?;
        assert_eq!(entries.lines().count(), 4);
        assert_ne!(paths[1], paths[2], "different source projects");
        assert_ne!(paths[2], paths[3], "different repository architectures");
        assert_eq!(
            flags,
            "obsr-fixture-deb\nvminstall: widget-common\nrunscripts: obsr-fixture-deb\nnoinstall: widget-common\ninstallonly: widget-common\n",
        );

        fs::remove_file(dir.path().join("argv"))?;
        let output = command(&dir, &["build", "--offline"]).output().await?;
        assert_exit(&output, 0);
        assert_eq!(assert_executor(&dir, "pkg.dsc", config)?, list);

        fs::remove_file(dir.path().join("argv"))?;
        // Only alter data.tar.gz, leaving the compressed control header unchanged.
        let mut damaged = DEB.to_vec();
        let last = damaged.len() - 4;
        damaged[last] ^= 1;
        fs::write(paths[0], &damaged)?;
        let output = command(&dir, &["build", "--offline"]).output().await?;
        assert_exit(&output, 1);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.contains("obsr-fixture-deb") && error.contains("SHA-256"),
            "{error}"
        );
        assert!(!dir.path().join("argv").exists());
        server
            .verify()
            .expect("offline hits and corruption sent no requests");
    }
    Ok(())
}

#[tokio::test]
async fn offline_rejects_changed_install_flags_in_cached_buildinfo() -> Result<()> {
    let info = br#"<buildinfo><arch>x86_64</arch><bdep name="obsr-fixture-deb" epoch="1" version="2.0~rc1" release="3" arch="amd64" project="Deps" repository="R" hdrmd5="9f7c69aeb22f5a1affa8b7a91c890549" preinstall="1"/></buildinfo>"#;
    let server = ScriptedServer::start(prep_steps(DEB_CONFIG, info, DSC).into_iter().chain([
        ScriptedStep::new(
            "GET",
            "/build/Deps/R/x86_64/_repository?view=cpio&binary=obsr-fixture-deb",
            200,
            cpio(&[("obsr-fixture-deb.deb", DEB)]),
        ),
    ]))
    .await;
    let dir = setup(&server)?;
    fs::write(dir.path().join("pkg.dsc"), DSC)?;
    let output = command(&dir, &["build", "standard", "x86_64", "pkg.dsc"])
        .output()
        .await?;
    assert_exit(&output, 0);
    let list = assert_executor(&dir, "pkg.dsc", DEB_CONFIG)?;
    assert!(list.contains("preinstall: obsr-fixture-deb\n"));
    fs::remove_file(dir.path().join("argv"))?;

    let snapshot = dir
        .path()
        .join("cache/build-metadata")
        .join(api_cache_key(&format!("{}/", server.uri())))
        .join("P/standard/x86_64/pkg/snapshot");
    let mut bytes = fs::read(&snapshot).with_context(|| format!("read {}", snapshot.display()))?;
    let flag = br#"preinstall="1""#;
    let start = bytes
        .windows(flag.len())
        .position(|window| window == flag)
        .context("preinstall flag in saved buildinfo")?;
    bytes[start + flag.len() - 2] = b'0';
    fs::write(snapshot, bytes)?;

    let output = command(
        &dir,
        &["build", "--offline", "standard", "x86_64", "pkg.dsc"],
    )
    .output()
    .await?;
    assert_exit(&output, 1);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("--offline") && error.contains("corrupt"),
        "{error}"
    );
    assert!(
        !dir.path().join("argv").exists(),
        "executor ran with corrupt metadata"
    );
    server.verify().expect("offline rejection sent no requests");
    Ok(())
}

#[tokio::test]
async fn arch_prefers_the_configured_recipe_and_preserves_actual_package_suffixes() -> Result<()> {
    let exact = "obsr-fixture-arch-1.9-1-x86_64.pkg.tar.gz";
    let next_info =
        str::from_utf8(ARCH_INFO)?.replacen(r#"version="1.10""#, r#"version="1.11""#, 1);
    let server = ScriptedServer::start(
        prep_steps(ARCH_CONFIG, ARCH_INFO, PKGBUILD)
            .into_iter()
            .chain([
                ScriptedStep::new(
                    "GET",
                    "/build/Deps/R/x86_64/_repository?view=cpio&binary=obsr-fixture-split&binary=obsr-fixture-arch",
                    200,
                    cpio(&[("obsr-fixture-arch.pkg.tar.xz", ARCH_XZ), ("obsr-fixture-split.pkg.tar.zst", ARCH_ANY)]),
                ),
                ScriptedStep::new(
                    "GET",
                    &format!("/build/Other/R/x86_64/arch-header-base?view=cpio&binary={exact}"),
                    200,
                    cpio(&[(exact, ARCH_GZ)]),
                ),
            ])
            .chain(prep_steps(ARCH_CONFIG, next_info.as_bytes(), PKGBUILD))
            .chain([ScriptedStep::new(
                "GET",
                "/build/Deps/R/x86_64/_repository?view=cpio&binary=obsr-fixture-split",
                404,
                b"no longer present",
            )]),
    )
    .await;
    let dir = setup(&server)?; // Deliberately also contains pkg.spec.
    fs::write(dir.path().join("PKGBUILD"), PKGBUILD)?;
    fs::write(dir.path().join("pkg.dsc"), DSC)?;
    let output = command(&dir, &["build", "standard", "x86_64"])
        .output()
        .await?;
    assert_exit(&output, 0);
    let list = assert_executor(&dir, "PKGBUILD", ARCH_CONFIG)?;
    let (entries, flags) = list.split_once("preinstall: ").expect("rpmlist flags");
    let paths = assert_downloads(
        entries,
        &[
            (
                "obsr-fixture-split ",
                "obsr-fixture-split-1.10-2-any.pkg.tar.zst",
                ARCH_ANY,
            ),
            (
                "obsr-fixture-arch ",
                "obsr-fixture-arch-1.10-2-x86_64.pkg.tar.xz",
                ARCH_XZ,
            ),
            ("obsr-fixture-arch ", exact, ARCH_GZ),
        ],
    )?;
    assert_eq!(entries.lines().count(), 3);
    assert_eq!(flags, "obsr-fixture-split\nvminstall: \nrunscripts: \n");

    fs::remove_file(dir.path().join("argv"))?;
    let output = command(&dir, &["build", "standard", "x86_64"])
        .output()
        .await?;
    assert_exit(&output, 1);
    assert!(String::from_utf8_lossy(&output.stderr).contains("404"));
    assert!(!dir.path().join("argv").exists());

    let output = command(&dir, &["build", "--offline"]).output().await?;
    assert_exit(&output, 0);
    assert_eq!(assert_executor(&dir, "PKGBUILD", ARCH_CONFIG)?, list);

    fs::remove_file(dir.path().join("argv"))?;
    fs::write(dir.path().join("PKGBUILD"), b"pkgname=other\npkgver=2\n")?;
    let output = command(&dir, &["build", "--offline"]).output().await?;
    assert_exit(&output, 1);
    assert!(String::from_utf8_lossy(&output.stderr).contains("--offline"));
    assert!(!dir.path().join("argv").exists());
    fs::write(dir.path().join("PKGBUILD"), PKGBUILD)?;

    fs::remove_file(paths[0])?;
    let output = command(&dir, &["build", "--offline"]).output().await?;
    assert_exit(&output, 1);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("--offline") && error.contains("obsr-fixture-split"),
        "{error}"
    );
    assert!(!dir.path().join("argv").exists());
    server.verify().expect("no HTTP in offline mode");
    Ok(())
}

#[tokio::test]
async fn alpine_downloads_validated_apks_and_reports_all_offline_damage() -> Result<()> {
    const APKBUILD: &[u8] = b"pkgname=pkg\npkgver=1\npkgrel=0\narch=all\n";
    const CONFIG: &[u8] = b"Type: apk\nRepotype: apk\nPreinstall: apk-tools\n";
    const INFO: &[u8] = br#"<buildinfo><arch>x86_64</arch>
        <bdep name="busybox" version="1.37.0" release="r24" arch="x86_64" project="Deps" repository="R" hdrmd5="1a14a4e11916eec2f491772273b6c820" preinstall="1"/>
        <bdep name="busybox-binsh" version="1.37.0" release="r24" arch="noarch" project="Deps" repository="R" hdrmd5="68da2315549125ed1316d027f55e8150"/>
    </buildinfo>"#;
    const BUSYBOX: &[u8] = include_bytes!("../../obsr-solv/difftest/corpus/busybox-1.37.0-r24.apk");
    const BINSH: &[u8] =
        include_bytes!("../../obsr-solv/difftest/corpus/busybox-binsh-1.37.0-r24.apk");
    let server = ScriptedServer::start(prep_steps(CONFIG, INFO, APKBUILD).into_iter().chain([
        ScriptedStep::new(
            "GET",
            "/build/Deps/R/x86_64/_repository?view=cpio&binary=busybox&binary=busybox-binsh",
            200,
            cpio(&[("busybox.apk", BUSYBOX), ("busybox-binsh.apk", BINSH)]),
        ),
    ]))
    .await;
    let dir = setup(&server)?;
    fs::write(dir.path().join("APKBUILD"), APKBUILD)?;
    let output = command(&dir, &["build", "--engine", "legacy", "standard", "x86_64"])
        .env("OBSR_OSC_LOCAL_NATIVE_COMPARISONS", "absent.json")
        .output()
        .await?;
    assert_exit(&output, 0);
    let list = assert_executor(&dir, "APKBUILD", CONFIG)?;
    let (entries, _) = list.split_once("preinstall: ").context("rpmlist flags")?;
    let paths = assert_downloads(
        entries,
        &[
            ("busybox ", "busybox-1.37.0-r24.apk", BUSYBOX),
            ("busybox-binsh ", "busybox-binsh-1.37.0-r24.apk", BINSH),
        ],
    )?;
    assert!(
        paths
            .iter()
            .all(|path| path.to_string_lossy().contains("/package-binaries/apk/")),
        "{list}"
    );

    let output = command(&dir, &["build", "--offline", "--clean"])
        .output()
        .await?;
    assert_exit(&output, 0);
    assert_eq!(assert_executor(&dir, "APKBUILD", CONFIG)?, list);
    fs::remove_file(dir.path().join("argv"))?;
    fs::remove_file(paths[0])?;
    fs::write(paths[1], b"not an APK")?;
    let output = command(&dir, &["build", "--offline", "--no-verify"])
        .output()
        .await?;
    assert_exit(&output, 1);
    let stderr = String::from_utf8(output.stderr)?;
    for failure in [
        "_repository/busybox: ",
        "_repository/busybox-binsh: cached package SHA-256 mismatch",
    ] {
        assert!(stderr.contains(failure), "{stderr}");
    }
    assert!(!dir.path().join("argv").exists());
    server
        .verify()
        .expect("offline builds must not send requests");
    Ok(())
}

#[tokio::test]
async fn rejected_dependency_archives_never_start_the_executor_or_create_an_offline_snapshot()
-> Result<()> {
    let info = br#"<buildinfo><arch>x86_64</arch><bdep name="obsr-fixture-deb" epoch="1" version="2.0~rc1" release="3" arch="amd64" project="Deps" repository="R" hdrmd5="9f7c69aeb22f5a1affa8b7a91c890549"/></buildinfo>"#;
    let archive = cpio(&[("obsr-fixture-deb.deb", DEB)]);
    let all = deb_all();
    for (status, body) in [
        (403, b"forbidden".to_vec()),
        (404, b"not found".to_vec()),
        (200, archive[..archive.len() - 1].to_vec()),
        (
            200,
            cpio(&[
                ("obsr-fixture-deb.deb", DEB),
                (".errors", b"missing other binary\n"),
            ]),
        ),
        (200, cpio(&[])),
        (
            200,
            cpio(&[("obsr-fixture-deb.deb", DEB), ("obsr-fixture-deb.deb", DEB)]),
        ),
        (200, cpio(&[("other.deb", DEB)])),
        (200, cpio(&[("obsr-fixture-deb.deb", &all)])),
    ] {
        let server = ScriptedServer::start(prep_steps(DEB_CONFIG, info, DSC).into_iter().chain([
            ScriptedStep::new(
                "GET",
                "/build/Deps/R/x86_64/_repository?view=cpio&binary=obsr-fixture-deb",
                status,
                body,
            ),
        ]))
        .await;
        let dir = setup(&server)?;
        fs::write(dir.path().join("pkg.dsc"), DSC)?;
        let args = ["build", "standard", "x86_64", "pkg.dsc"];
        let output = command(&dir, &args).output().await?;
        assert_exit(&output, 1);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("Deps/R/x86_64/_repository"), "{error}");
        if status != 200 {
            assert!(error.contains(&status.to_string()), "{error}");
        }
        assert!(!dir.path().join("argv").exists());

        let output = command(
            &dir,
            &["build", "--offline", "standard", "x86_64", "pkg.dsc"],
        )
        .output()
        .await?;
        assert_exit(&output, 1);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.contains("--offline") && error.contains("buildinfo"),
            "{error}"
        );
        assert!(!dir.path().join("argv").exists());
        server.verify().expect("do not retry other sources");
    }
    Ok(())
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
