// SPDX-License-Identifier: GPL-2.0-or-later
//! Opt-in RPM acceptance against a real, isolated pilot pool.
//!
//! Seed the Leap patch and file-attributes fixtures in a disposable project
//! routed exclusively to the certified native worker. Set
//! `OBSR_NATIVE_POD_API`, `OBSR_NATIVE_POD_PROJECT`, `OBSR_NATIVE_POD_REPOSITORY`,
//! `OBSR_NATIVE_POD_WORKER`, and `OBSR_NATIVE_POD_RUNTIME` (`userns` or `kata`).
//! The `osc` binary (overridable with `OBSR_NATIVE_POD_OSC`) must already be
//! authenticated. Prepare `OBSR_LEAP_PATCH_FIXTURE` as for `native_kvm`.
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
    fs::File,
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

struct Pilot {
    osc: OsString,
    api: String,
    project: String,
    repository: String,
    worker: String,
    runtime: String,
}

impl Pilot {
    fn from_env() -> Result<Self> {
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
            osc: env::var_os("OBSR_NATIVE_POD_OSC").unwrap_or_else(|| "osc".into()),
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

#[tokio::test]
#[ignore = "requires a disposable real K3s native RPM pilot and offline inspection image"]
async fn real_native_pod_builds_and_installs_rpm() -> Result<()> {
    let pilot = Pilot::from_env()?;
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
