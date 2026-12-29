use std::fmt::Write as _;
use std::fs;

use anyhow::{Context as _, Result};
use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};
use tempfile::TempDir;

use super::{configure_command, setup};
use tokio::process::Command;

#[path = "cpio.rs"]
mod cpio;

pub const DEB: &str = include_str!("kvm-deb.hex");
pub const SELECTED: &str = "selected native KVM boot inputs:";
const BUILDINFO: &str = "/build/P/standard/x86_64/pkg/_buildinfo";

// Hex fixtures contain genuine native package framing and metadata. The kernel
// and agent have synthetic headers accepted by the validators; never boot them.
pub struct Artifact<'a> {
    pub name: &'a str,
    pub filename: &'a str,
    pub release: &'a str,
    pub arch: &'a str,
    pub hdrmd5: Option<&'a str>,
    pub bytes: Vec<u8>,
}

pub fn artifacts(input: &str) -> Result<Vec<Artifact<'_>>> {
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

pub fn steps(config: &str, recipe: &[u8], packages: &[(&Artifact<'_>, bool)]) -> Vec<ScriptedStep> {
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

pub fn workspace(server: &ScriptedServer, recipe: &str, body: &[u8]) -> Result<TempDir> {
    let dir = setup(server)?;
    if recipe != "pkg.spec" {
        fs::remove_file(dir.path().join("pkg.spec"))?;
        fs::write(dir.path().join(recipe), body)?;
    }
    // Stop after boot selection and lock publication, before allocating or
    // starting a guest, even on a KVM-capable host.
    let root = dir.path().join("reserved-root");
    fs::create_dir(&root)?;
    fs::write(root.join("keep"), b"not a build root")?;
    Ok(dir)
}

pub fn stdio_command(executable: &std::ffi::OsStr) -> Command {
    // Cargo can pass jobserver descriptors into the integration test. Start
    // both selector hosts with only stdio, as the restricted extractor expects.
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
    ]);
    launcher.arg(executable);
    launcher
}

pub async fn build(dir: &TempDir, offline: bool) -> Result<String> {
    let mut run = configure_command(
        stdio_command(env!("CARGO_BIN_EXE_osc").as_ref()),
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

pub fn selected(stderr: &str) -> Result<&str> {
    stderr
        .lines()
        .find(|line| line.starts_with(SELECTED))
        .with_context(|| format!("boot selection did not complete: {stderr}"))
}

pub const DSC: &[u8] = include_bytes!("pkg.dsc");
pub const DEB_CONFIG: &str = "Type: dsc\n";
