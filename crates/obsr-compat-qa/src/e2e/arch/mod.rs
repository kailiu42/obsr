//! Arch lifecycle. Only the authenticated API supplies trust and build identities.

mod build;
pub(super) mod oracle;
mod seed;
mod snapshot;

use std::fs;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use reqwest::{Method, StatusCode};
use tokio::process::Command;

use super::{Run, publish};

pub(super) const PROJECT: &str = "obsr-e2e:arch";
const BASE: &str = "obsr-e2e:archbase";

pub(super) const STEPS: &[(&str, &[&str])] = &[
    ("auth.token", &[]),
    ("osc.whois", &["auth.token"]),
    ("pod.preflight", &["osc.whois"]),
    ("arch.projects", &["pod.preflight"]),
    ("arch.seed", &["arch.projects"]),
    ("arch.build-v1", &["arch.seed"]),
    ("arch.install-v1", &["arch.build-v1"]),
    ("arch.oracle", &["arch.install-v1"]),
    // A differential failure is fatal but should not suppress the upgrade evidence.
    ("arch.build-v2", &["arch.install-v1"]),
    ("arch.install-v2", &["arch.build-v2"]),
    ("arch.withdraw", &["arch.install-v2"]),
];

impl Run {
    pub(super) async fn arch_projects(&mut self) -> Result<()> {
        self.login_admin().await?;
        self.reset_projects(&[PROJECT, BASE]).await?;
        self.project_meta("prj", BASE, "arch/base.xml").await?;
        self.project_meta("prjconf", BASE, "arch/prjconf").await?;
        // The child inherits the base configuration along its sole repository path.
        self.project_meta("prj", PROJECT, "arch/project.xml")
            .await?;
        self.require_pod_policy(&[PROJECT]).await?;
        self.exec(
            Command::new("sha256sum")
                .current_dir(self.root.join("e2e/fixtures/arch"))
                .args([
                    "prjconf",
                    "base.xml",
                    "project.xml",
                    "obsr-lib/PKGBUILD",
                    "obsr-lib/obsr.h",
                    "obsr-lib/obsr.c",
                    "obsr-app/PKGBUILD",
                    "obsr-app/main.c",
                    "oracle/PKGBUILD.missing",
                ]),
        )
        .await?;
        Ok(())
    }

    async fn arch_url(&self) -> Result<String> {
        let url = publish::repository_url(&self.get("/configuration").await?, PROJECT)?;
        ensure!(
            url == format!(
                "{}/obsr-e2e:/arch/standard",
                self.download_url.as_str().trim_end_matches('/')
            ),
            "unexpected Arch publication URL"
        );
        Ok(format!("{url}/x86_64"))
    }

    async fn wait_arch_publication(&mut self, url: &str, removed: &[&str]) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(600), async {
            loop {
                self.refresh().await?;
                let result = self.get(&format!("/build/{PROJECT}/_result")).await?;
                if publish::is_published(&result, PROJECT)? {
                    let mut done = true;
                    for name in removed {
                        let status = self
                            .client
                            .get(format!("{url}/{name}"))
                            .send()
                            .await?
                            .status();
                        ensure!(
                            matches!(status, StatusCode::OK | StatusCode::NOT_FOUND),
                            "checking withdrawal of {name}: {status}"
                        );
                        done &= status == StatusCode::NOT_FOUND;
                    }
                    if done {
                        fs::write(
                            self.artifacts.join(format!("{}.xml", self.step)),
                            self.scrub(&result),
                        )?;
                        return Ok(());
                    }
                }
                tokio::time::sleep(self.poll).await;
            }
        })
        .await
        .context("waiting for clean Arch publication or withdrawal")?
    }

    pub(super) async fn arch_install(&mut self, phase: &str) -> Result<()> {
        let url = self.arch_url().await?;
        let work = self.private.join("pacman");
        let manifest = fs::read_to_string(self.private.join("expected.tsv"))?;
        let mut expected = String::new();
        let mut removed = Vec::new();
        for line in manifest.lines() {
            let (_, name) = line.split_once('\t').context("invalid build manifest")?;
            if phase == "withdrawn" && name.starts_with("obsr-app-") {
                removed.push(name);
            } else {
                expected.push_str(line);
                expected.push('\n');
            }
        }
        if phase == "withdrawn" {
            ensure!(
                removed.len() == 2 && removed.iter().any(|name| name.ends_with(".sig")),
                "missing app or signature before withdrawal"
            );
            let status = self.request(Method::POST, &format!("/build/{PROJECT}?cmd=unpublish&repository=standard&arch=x86_64&package=obsr-app")).send().await?.status();
            ensure!(status.is_success(), "unpublishing obsr-app: {status}");
        }
        self.wait_arch_publication(&url, &removed).await?;
        fs::write(work.join("expected.tsv"), &expected)?;
        fs::write(
            self.artifacts.join(format!("{phase}-expected.tsv")),
            expected,
        )?;
        let image = self.pinned_image("arch")?;
        let fingerprint = fs::read_to_string(work.join("fingerprint"))?;
        let script = self.root.join("e2e/container/verify-pacman.sh");
        let mut cmd = Command::new(&self.engine);
        cmd.args(["run", "--rm", "--network", "host"]);
        if let Some(host) = publish::loopback_host(&self.download_url) {
            cmd.arg("--add-host").arg(host);
        }
        // Share only public material and signed databases. Never mount the runner's HOME.
        cmd.arg("--mount")
            .arg(format!(
                "type=bind,source={},target=/verify.sh,readonly",
                script.display()
            ))
            .arg("--mount")
            .arg(format!("type=bind,source={},target=/work", work.display()))
            .args([
                "--workdir",
                "/work",
                &image,
                "bash",
                "/verify.sh",
                phase,
                &url,
                &fingerprint,
            ]);
        fs::write(
            self.artifacts.join(format!("{phase}-client.txt")),
            format!("{image} bash /verify.sh {phase} {url} {fingerprint}\n"),
        )?;
        self.exec(&mut cmd).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_must_be_clean_and_for_this_project() -> Result<()> {
        let xml = format!(
            r#"<resultlist><result project="{PROJECT}" repository="standard" arch="x86_64" code="published" dirty="false"/></resultlist>"#
        );
        assert!(publish::is_published(&xml, PROJECT)?);
        assert!(!publish::is_published(&xml, BASE)?);
        assert!(!publish::is_published(
            &xml.replace("false", "true"),
            PROJECT
        )?);
        assert!(!publish::is_published(&xml.replace("false", "1"), PROJECT)?);
        Ok(())
    }
}
