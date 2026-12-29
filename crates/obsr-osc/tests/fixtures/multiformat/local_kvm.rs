use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;

use super::{configure_command, setup};
use tokio::process::Command;

#[path = "cpio.rs"]
mod cpio;

const DEB: &str = include_str!("kvm-deb.hex");
const SELECTED: &str = "selected native KVM boot inputs:";
const BUILDINFO: &str = "/build/P/standard/x86_64/pkg/_buildinfo";
const KERNEL_SHA256: &str = "99bb402ac077c8ede76f0f48738e944f95d89b1b3b54d6cee78d123fab0ba467";
const AGENT_SHA256: &str = "322f5a69f15a1dee895476395eb670d5a9bf19576dad2c3cbc076c125e8a1b5b";

// Hex fixtures contain genuine native package framing and metadata. The kernel
// and agent have synthetic headers accepted by the validators; never boot them.
struct Artifact<'a> {
    name: &'a str,
    filename: &'a str,
    release: &'a str,
    arch: &'a str,
    hdrmd5: Option<&'a str>,
    bytes: Vec<u8>,
}

fn artifacts(input: &str) -> Result<Vec<Artifact<'_>>> {
    let lines: Vec<_> = input.lines().collect();
    let (records, remainder) = lines.as_chunks::<2>();
    assert!(remainder.is_empty(), "missing hex payload");
    records
        .iter()
        .map(|[fields, bytes]| {
            let mut fields = fields.split_ascii_whitespace();
            let artifact = Artifact {
                name: fields.next().context("fixture name")?,
                filename: fields.next().context("fixture filename")?,
                release: fields.next().context("fixture release")?,
                arch: fields.next().context("fixture architecture")?,
                hdrmd5: fields.next(),
                bytes: hex::decode(bytes)?,
            };
            assert!(fields.next().is_none());
            Ok(artifact)
        })
        .collect()
}

fn steps(config: &str, recipe: &[u8], packages: &[(&Artifact<'_>, bool)]) -> Vec<ScriptedStep> {
    let mut info = String::from(
        r#"<buildinfo project="P" repository="standard" package="pkg"><arch>x86_64</arch>"#,
    );
    for (package, vminstall) in packages {
        let vm = if *vminstall { r#" vminstall="1""# } else { "" };
        let md5 = package
            .hdrmd5
            .map_or_else(String::new, |md5| format!(r#" hdrmd5="{md5}""#));
        write!(
            info,
            r#"<bdep name="{}" version="1" release="{}" arch="{}" project="Boot" repository="native"{md5}{vm}/>"#,
            package.name, package.release, package.arch
        )
        .expect("write to String");
    }
    info.push_str("</buildinfo>");
    let mut steps = vec![
        ScriptedStep::new("GET", "/build/P/standard/_buildconfig", 200, config),
        ScriptedStep::new(
            "GET",
            "/obsr/v1/projects/P/packages/pkg/build-isolation",
            200,
            r#"{"isolation_policy":"vm"}"#,
        ),
        ScriptedStep::new("POST", BUILDINFO, 200, info).with_body(recipe, false),
    ];
    if config.contains("Type: spec") {
        steps.extend(packages.iter().map(|(artifact, _)| {
            ScriptedStep::new(
                "GET",
                &format!("/build/Boot/native/x86_64/_repository/{}", artifact.name),
                200,
                &artifact.bytes,
            )
        }));
    } else if !packages.is_empty() {
        let mut target = String::from("/build/Boot/native/x86_64/_repository?view=cpio");
        let mut members = Vec::with_capacity(packages.len());
        for (artifact, _) in packages {
            write!(target, "&binary={}", artifact.name).expect("write to String");
            members.push((artifact.filename, artifact.bytes.as_slice()));
        }
        steps.push(ScriptedStep::new("GET", &target, 200, cpio::cpio(&members)));
    }
    steps
}

fn workspace(server: &ScriptedServer, recipe: &str, body: &[u8]) -> Result<TempDir> {
    let dir = setup(server)?;
    if recipe != "pkg.spec" {
        fs::remove_file(dir.path().join("pkg.spec"))?;
        fs::write(dir.path().join(recipe), body)?;
    }
    // On a KVM-capable host this stops after boot selection and lock publication,
    // but before allocating or starting a guest. Non-KVM hosts stop at preflight.
    let root = dir.path().join("reserved-root");
    fs::create_dir(&root)?;
    fs::write(root.join("keep"), b"not a build root")?;
    Ok(dir)
}

async fn build(dir: &TempDir, offline: bool) -> Result<String> {
    // Cargo can pass jobserver descriptors into the integration test. Start
    // osc with only stdio, as the restricted boot extractor expects.
    let mut launcher = Command::new("/bin/bash");
    launcher.args([
        "-c",
        r#"
            for entry in /proc/self/fd/*; do
                fd=${entry##*/}
                if (( fd > 2 )); then
                    exec {fd}>&-
                fi
            done
            exec "$@"
        "#,
        "osc-kvm-test",
        env!("CARGO_BIN_EXE_osc"),
    ]);
    let mut run = configure_command(
        launcher,
        dir,
        &[
            "build",
            "--backend",
            "kvm",
            "--root",
            "reserved-root",
            "--no-verify",
            "standard",
            "x86_64",
        ],
    );
    if offline {
        run.arg("--offline");
    }
    let out = run.env("OSC_ACCESS_TOKEN", "account-a").output().await?;
    let err = String::from_utf8(out.stderr)?;
    assert!(!out.status.success(), "{err}");
    assert!(!dir.path().join("reserved-root/.obsr-local-v1").exists());
    Ok(err)
}

fn selected(stderr: &str) -> Result<&str> {
    stderr
        .lines()
        .find(|line| line.starts_with(SELECTED))
        .with_context(|| format!("boot selection did not complete: {stderr}"))
}

const DSC: &[u8] = include_bytes!("pkg.dsc");
const DEB_CONFIG: &str = "Type: dsc\n";

#[tokio::test]
async fn selects_the_project_kernel_and_agent_in_all_four_native_formats() -> Result<()> {
    for (fixture, config, recipe, body, expected_format) in [
        (
            include_str!("kvm-rpm.hex"),
            "Type: spec\n",
            "pkg.spec",
            super::SPEC,
            "RECIPE_FORMAT_RPM",
        ),
        (DEB, DEB_CONFIG, "pkg.dsc", DSC, "RECIPE_FORMAT_DEBIAN"),
        (
            include_str!("kvm-arch.hex"),
            "Type: arch\n",
            "PKGBUILD",
            b"pkgname=pkg\npkgver=1\npkgrel=1\n",
            "RECIPE_FORMAT_ARCH",
        ),
        (
            include_str!("kvm-apk.hex"),
            "Type: apk\nRepotype: apk\n",
            "APKBUILD",
            b"pkgname=pkg\npkgver=1\npkgrel=1\n",
            "RECIPE_FORMAT_ALPINE",
        ),
    ] {
        let artifacts = artifacts(fixture)?;
        let kernel = &artifacts[0];
        let server = ScriptedServer::start(steps(
            config,
            body,
            &[(kernel, true), (&artifacts[1], true)],
        ))
        .await;
        let dir = workspace(&server, recipe, body)?;
        let stderr = build(&dir, false).await?;
        server
            .verify()
            .unwrap_or_else(|error| panic!("{stderr}\n{error}"));
        let boot = selected(&stderr)?;
        let object = hex::encode(Sha256::digest(&kernel.bytes));
        for evidence in [
            format!("repository=Boot/native object={object}"),
            format!("format={expected_format}"),
            format!("kernel={KERNEL_SHA256}"),
            format!("agent={AGENT_SHA256}"),
        ] {
            assert!(boot.contains(&evidence), "{boot}");
        }
        // Unlike the archive formats, unsigned RPMs may not seed an offline lock.
        if expected_format != "RECIPE_FORMAT_RPM" {
            let offline = build(&dir, true).await?;
            assert_eq!(boot, selected(&offline)?);
        }
        server
            .verify()
            .expect("only the specified online project dependency requests");
    }
    Ok(())
}

#[tokio::test]
async fn rejects_ineligible_or_invalid_project_boot_inputs() -> Result<()> {
    let artifacts = artifacts(DEB)?;
    let [kernel, _, missing_initrd, wrong_arch, invalid_agent] = artifacts.as_slice() else {
        panic!("unexpected Debian fixture contents");
    };
    for (packages, expected) in [
        (vec![(kernel, false)], "VMinstall: kernel-obs-build"),
        (
            vec![(kernel, true), (missing_initrd, true)],
            "duplicate native dependency kernel-obs-build",
        ),
        (vec![(missing_initrd, true)], "matching initrd"),
        (
            vec![(wrong_arch, true)],
            "requires a frozen version and native architecture amd64",
        ),
        (
            vec![(kernel, true), (invalid_agent, true)],
            "guest agent protocol member missing",
        ),
    ] {
        let mut script = steps(DEB_CONFIG, DSC, &packages);
        if packages
            .iter()
            .filter(|(package, _)| package.name == kernel.name)
            .count()
            > 1
        {
            // Duplicate identities are rejected before downloading either candidate.
            script.pop();
        }
        let server = ScriptedServer::start(script).await;
        let dir = workspace(&server, "pkg.dsc", DSC)?;
        let stderr = build(&dir, false).await?;
        server
            .verify()
            .unwrap_or_else(|error| panic!("{stderr}\n{error}"));
        assert!(
            stderr.contains(expected) && !stderr.contains(SELECTED),
            "{stderr}"
        );
        let offline = build(&dir, true).await?;
        assert!(offline.contains("trusted native lock"), "{offline}");
        server
            .verify()
            .expect("offline must not make an API request");
    }
    Ok(())
}

fn cached_object(dir: &Path, digest: &str) -> Result<Option<PathBuf>> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            if let Some(path) = cached_object(&entry.path(), digest)? {
                return Ok(Some(path));
            }
        } else if entry.file_name() == digest {
            return Ok(Some(entry.path()));
        }
    }
    Ok(None)
}

#[tokio::test]
async fn offline_rejects_a_changed_cached_boot_object() -> Result<()> {
    let artifacts = artifacts(DEB)?;
    let kernel = &artifacts[0];
    let server = ScriptedServer::start(steps(
        DEB_CONFIG,
        DSC,
        &[(kernel, true), (&artifacts[1], true)],
    ))
    .await;
    let dir = workspace(&server, "pkg.dsc", DSC)?;
    let online = build(&dir, false).await?;
    server
        .verify()
        .unwrap_or_else(|error| panic!("{online}\n{error}"));
    selected(&online)?;

    let digest = hex::encode(Sha256::digest(&kernel.bytes));
    let object = cached_object(&dir.path().join("cache"), &digest)?
        .context("kernel must be staged as a pinned native object")?;
    let mut corrupted = kernel.bytes.clone();
    corrupted[0] ^= 1;
    fs::write(object, corrupted)?;
    let stderr = build(&dir, true).await?;
    for expected in [kernel.filename, "SHA-256 mismatch", "--offline"] {
        assert!(stderr.contains(expected), "{stderr}");
    }
    assert!(!stderr.contains(SELECTED), "{stderr}");
    server
        .verify()
        .expect("offline builds may not contact the API");
    Ok(())
}
