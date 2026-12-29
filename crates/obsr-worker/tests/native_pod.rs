// SPDX-License-Identifier: GPL-2.0-or-later
//! Opt-in RPM acceptance against a real, isolated pilot pool.
//!
//! Seed the Leap patch and file-attributes fixtures in a disposable project
//! routed exclusively to the certified native worker. Set
//! `OBSR_NATIVE_POD_API`, `OBSR_NATIVE_POD_PROJECT`, `OBSR_NATIVE_POD_REPOSITORY`,
//! `OBSR_NATIVE_POD_WORKER`, and `OBSR_NATIVE_POD_RUNTIME` (`userns` or `kata`).
//! Build `osc` with `cargo build --locked -p obsr-osc --bin osc` and set
//! `OBSR_NATIVE_POD_OSC` to its explicit path. Authenticate that binary
//! against the pilot API before running. Prepare `OBSR_LEAP_PATCH_FIXTURE`
//! as for `native_kvm`.
//! This test requests three real rebuilds and never supplies an engine fallback.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

#[expect(
    dead_code,
    reason = "fixture helpers are shared with the KVM acceptance test"
)]
#[path = "../../obsr-builder/tests/fixtures/leap_patch/support.rs"]
mod fixture;

use std::{
    env,
    ffi::OsString,
    fs::{self, File},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use obsr_model::{
    types::BuildOutcome,
    xml::{self, binary::BinaryList, history::JobHistList},
};
use tokio::{process::Command, time};

const OSC_SETUP: &str = "set OBSR_NATIVE_POD_OSC to the OBSR Rust osc binary \
    built with `cargo build --locked -p obsr-osc --bin osc`";

fn osc_path(value: Option<OsString>) -> Result<PathBuf> {
    let path = PathBuf::from(value.filter(|value| !value.is_empty()).context(OSC_SETUP)?);
    ensure!(
        path.as_os_str().as_encoded_bytes().contains(&b'/'),
        "OBSR_NATIVE_POD_OSC must be an explicit path, not a PATH command: {}; {OSC_SETUP}",
        path.display()
    );
    fs::canonicalize(&path)
        .with_context(|| format!("could not resolve OSC path {}: {OSC_SETUP}", path.display()))
}

async fn check_osc(path: &Path) -> Result<()> {
    let output = time::timeout(
        Duration::from_secs(45),
        Command::new(path).arg("--help").kill_on_drop(true).output(),
    )
    .await
    .with_context(|| format!("{} --help timed out: {OSC_SETUP}", path.display()))?
    .with_context(|| format!("could not execute {} --help: {OSC_SETUP}", path.display()))?;
    ensure!(
        output.status.success(),
        "{} --help failed ({}): {OSC_SETUP}",
        path.display(),
        output.status
    );
    let help = String::from_utf8_lossy(&output.stdout);
    let commands = help
        .split_once("\nCommands:\n")
        .map_or("", |(_, list)| list);
    let has_command = |name| {
        commands
            .lines()
            .take_while(|line| line.starts_with("  "))
            .any(|line| line.split_whitespace().next() == Some(name))
    };
    ensure!(
        has_command("login") && has_command("yocto"),
        "{} is not the expected OBSR Rust osc: --help must list login and yocto commands; {OSC_SETUP}",
        path.display()
    );
    Ok(())
}

struct Pilot {
    osc: PathBuf,
    api: String,
    project: String,
    repository: String,
    worker: String,
    runtime: String,
}

impl Pilot {
    fn from_env(osc: PathBuf) -> Result<Self> {
        let required = |key| env::var(key).with_context(|| format!("set {key} for the pilot"));
        let project = required("OBSR_NATIVE_POD_PROJECT")?;
        let repository = required("OBSR_NATIVE_POD_REPOSITORY")?;
        ensure!(
            [&project, &repository].into_iter().all(|segment| {
                !segment.is_empty()
                    && segment.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')
                    })
                    && !matches!(segment.as_str(), "." | "..")
            }),
            "project and repository must be single OBS path components"
        );
        let runtime = required("OBSR_NATIVE_POD_RUNTIME")?;
        ensure!(
            matches!(runtime.as_str(), "userns" | "kata"),
            "invalid pilot runtime"
        );
        Ok(Self {
            osc,
            api: required("OBSR_NATIVE_POD_API")?,
            project,
            repository,
            worker: required("OBSR_NATIVE_POD_WORKER")?,
            runtime,
        })
    }

    async fn command(&self, args: &[&str]) -> Result<Vec<u8>> {
        let output = time::timeout(
            Duration::from_secs(45),
            Command::new(&self.osc)
                .args(["-A", &self.api])
                .args(args)
                .kill_on_drop(true)
                .output(),
        )
        .await??;
        ensure!(
            output.status.success(),
            "osc {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(output.stdout)
    }

    async fn get(&self, path: &str) -> Result<Vec<u8>> {
        self.command(&["api", path]).await
    }

    async fn history(&self, target: &str, package: &str) -> Result<JobHistList> {
        let data = self
            .get(&format!("{target}/_jobhistory?package={package}&limit=1"))
            .await?;
        Ok(xml::from_str(std::str::from_utf8(&data)?)?)
    }

    async fn rebuild<const N: usize>(
        &self,
        package: &str,
        specs: [(&str, &str); N],
        dir: &Path,
    ) -> Result<[PathBuf; N]> {
        let target = format!(
            "/build/{}/{}/{}",
            self.project,
            self.repository,
            fixture::ARCH
        );
        let previous = self.history(&target, package).await?;
        self.command(&[
            "rebuild",
            &self.project,
            package,
            &self.repository,
            fixture::ARCH,
        ])
        .await?;
        let record = time::timeout(Duration::from_secs(900), async {
            loop {
                let history = self.history(&target, package).await?;
                if history != previous
                    && let Some(job) = history.jobs.into_iter().last()
                {
                    return Ok::<_, anyhow::Error>(job);
                }
                time::sleep(Duration::from_secs(2)).await;
            }
        })
        .await
        .context("no new completed job in the pilot history")??;
        ensure!(
            record.code == BuildOutcome::Succeeded
                && record.worker_id.as_deref() == Some(self.worker.as_str()),
            "unexpected pilot result for {package}: {record:?}"
        );
        let path = format!("{target}/{package}");
        let log = self.get(&format!("{path}/_log")).await?;
        let marker = format!("[worker] native RPM Pod ({})", self.runtime);
        ensure!(
            log.split(|&byte| byte == b'\n').next() == Some(marker.as_bytes()),
            "{package} did not record the expected native runtime"
        );
        let listing = self.get(&path).await?;
        let list: BinaryList = xml::from_str(std::str::from_utf8(&listing)?)?;
        let mut artifacts = std::array::from_fn(|_| PathBuf::new());
        for ((prefix, suffix), artifact) in specs.into_iter().zip(&mut artifacts) {
            let name = |name: &str| {
                name.strip_prefix(prefix)
                    .and_then(|version| version.strip_suffix(suffix))
                    .is_some_and(|version| version.starts_with(|c: char| c.is_ascii_digit()))
            };
            let mut names = list
                .binaries
                .iter()
                .filter(|item| name(item.filename.as_str()));
            let file = names.next().context("missing expected RPM in new build")?;
            ensure!(names.next().is_none(), "ambiguous RPM for {prefix}{suffix}");
            let filename = file.filename.as_str();
            *artifact = dir.join(filename);
            let status = time::timeout(
                Duration::from_secs(45),
                Command::new(&self.osc)
                    .args(["-A", &self.api, "api", &format!("{path}/{filename}")])
                    .stdout(Stdio::from(File::create_new(&*artifact)?))
                    .kill_on_drop(true)
                    .status(),
            )
            .await??;
            ensure!(status.success(), "could not download {filename}: {status}");
        }
        Ok(artifacts)
    }
}

#[test]
fn osc_requires_an_explicit_path() -> Result<()> {
    for value in [None, Some(OsString::new())] {
        let error = osc_path(value).unwrap_err().to_string();
        assert!(error.contains("set OBSR_NATIVE_POD_OSC"));
        assert!(error.contains("cargo build --locked -p obsr-osc --bin osc"));
    }
    let error = osc_path(Some("osc".into())).unwrap_err().to_string();
    assert!(error.contains("not a PATH command: osc"));

    let expected = fs::canonicalize("Cargo.toml")?;
    assert_eq!(osc_path(Some("./Cargo.toml".into()))?, expected);
    assert_eq!(osc_path(Some(expected.clone().into_os_string()))?, expected);
    Ok(())
}

#[tokio::test]
async fn osc_preflight_reports_unusable_clients() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("osc");
    let error = osc_path(Some(path.clone().into_os_string())).unwrap_err();
    assert!(error.to_string().contains("could not resolve OSC path"));
    assert!(error.to_string().contains("OBSR_NATIVE_POD_OSC"));
    assert!(error.to_string().contains(&*path.to_string_lossy()));

    fs::write(&path, "#!/bin/sh\nexit 7\n")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let path = osc_path(Some(path.into_os_string()))?;
    let error = check_osc(&path).await.unwrap_err().to_string();
    assert!(error.contains("could not execute"));
    assert!(error.contains(&*path.to_string_lossy()));

    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    let error = check_osc(&path).await.unwrap_err().to_string();
    assert!(error.contains("--help failed (exit status: 7)"));

    fs::write(
        &path,
        "#!/bin/sh\nprintf 'Usage: osc\\n\\nCommands:\\n  login  Sign in\\n  info  yocto details\\n'",
    )?;
    let error = check_osc(&path).await.unwrap_err().to_string();
    assert!(error.contains("--help must list login and yocto commands"));
    assert!(error.contains("set OBSR_NATIVE_POD_OSC"));
    Ok(())
}

#[tokio::test]
#[ignore = "requires an explicit path to the built OBSR Rust osc"]
async fn rust_osc_preflight() -> Result<()> {
    let path = osc_path(env::var_os("OBSR_NATIVE_POD_OSC"))?;
    check_osc(&path).await
}

#[tokio::test]
#[ignore = "requires a disposable real K3s native RPM pilot and offline inspection image"]
async fn real_native_pod_builds_and_installs_rpm() -> Result<()> {
    let osc = osc_path(env::var_os("OBSR_NATIVE_POD_OSC"))?;
    check_osc(&osc).await?;
    let pilot = Pilot::from_env(osc)?;
    for _ in 0..2 {
        let tmp = tempfile::tempdir()?;
        let [binary, source] = pilot
            .rebuild(
                "patch",
                [("patch-", ".x86_64.rpm"), ("patch-", ".src.rpm")],
                tmp.path(),
            )
            .await?;
        fixture::install_and_apply(&binary, &source)?;
    }
    let tmp = tempfile::tempdir()?;
    let [main, helper] = pilot
        .rebuild(
            fixture::ATTRIBUTE_PACKAGE,
            [
                ("obsr-file-attributes-", ".x86_64.rpm"),
                ("obsr-file-attributes-helper-", ".x86_64.rpm"),
            ],
            tmp.path(),
        )
        .await?;
    fixture::verify_file_attributes(&main, &helper)
}
