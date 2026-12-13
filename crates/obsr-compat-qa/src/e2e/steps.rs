use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::time::timeout;

use super::{Run, pending::Pending, report::Report};

// Only block consumers of a failed check. In particular, missing build APIs
// must not prevent either client from exercising the source API.
pub(super) const STEPS: &[(&str, &[&str])] = &[
    ("auth.token", &[]),
    ("osc.whois", &["auth.token"]),
    ("base.project", &["osc.whois"]),
    ("base.upload", &["base.project"]),
    ("base.ready", &["base.upload"]),
    ("hello.project", &["base.project"]),
    ("hello.package", &["hello.project"]),
    ("hello.signkey", &["hello.project"]),
    ("osc.checkout-commit", &["hello.package"]),
    ("build.wait", &["base.ready", "osc.checkout-commit"]),
    ("build.log", &["build.wait"]),
    ("build.binaries", &["build.wait"]),
    ("sign.rpm-k", &["build.binaries", "hello.signkey"]),
    ("publish.wait", &["build.wait"]),
    ("publish.repomd-sig", &["publish.wait", "hello.signkey"]),
    ("install.zypper", &["publish.repomd-sig", "sign.rpm-k"]),
    ("install.dnf", &["publish.repomd-sig", "sign.rpm-k"]),
    ("upstream-osc.readonly", &["osc.checkout-commit"]),
    (
        "upstream-osc.build",
        &["build.wait", "upstream-osc.readonly"],
    ),
    ("compat.smoke-replay", &[]),
];

fn step_timeout(id: &str, build_timeout: Duration) -> Duration {
    match id {
        // Let the inner deadline report the last package status first.
        "build.wait" => build_timeout.saturating_add(Duration::from_secs(60)),
        "base.upload" => Duration::from_secs(1800),
        "publish.wait" => Duration::from_secs(600),
        _ => Duration::from_secs(900),
    }
}

impl Run {
    pub(super) async fn execute(&mut self, pending: &Pending) -> Result<ExitCode> {
        let mut report = Report::default();
        for &(id, deps) in STEPS {
            self.step = id;
            if let Some(dep) = deps.iter().find(|dep| !report.passed(dep)) {
                report.skip(id, dep);
            } else {
                println!("Running {id}");
                let result = timeout(step_timeout(id, self.build_timeout), self.perform())
                    .await
                    .context("step timed out")
                    .and_then(|result| result);
                report.record(
                    id,
                    pending.get(id).map(String::as_str),
                    result.err().map(|error| self.scrub(&format!("{error:#}"))),
                );
            }
            report.write(&self.artifacts)?;
        }
        if report.failed() {
            self.diagnose().await?;
            return Ok(ExitCode::FAILURE);
        }
        Ok(ExitCode::SUCCESS)
    }

    async fn perform(&mut self) -> Result<()> {
        if self.step == "compat.smoke-replay" {
            return self.replay().await;
        }
        self.refresh().await?;
        match self.step {
            "auth.token" => Ok(()),
            "osc.whois" => self.whois().await,
            "base.project" => {
                self.login_admin().await?;
                self.reset_projects().await?;
                self.base_project().await
            }
            "base.upload" => self.base_upload().await,
            "base.ready" => self.base_ready().await,
            "hello.project" => {
                self.login_admin().await?;
                self.hello_project().await
            }
            "hello.package" => self.hello_package().await,
            "hello.signkey" => self.signkey().await,
            "osc.checkout-commit" => self.checkout_commit().await,
            "build.wait" => self.build_wait().await,
            "build.log" => self.build_log().await,
            "build.binaries" => self.build_binaries().await,
            "sign.rpm-k" => self.rpm_k().await,
            "publish.wait" => self.publish_wait().await,
            "publish.repomd-sig" => self.repomd_sig().await,
            "install.zypper" => self.zypper().await,
            "install.dnf" => self.dnf().await,
            "upstream-osc.readonly" => self.readonly().await,
            "upstream-osc.build" => self.upstream_build().await,
            _ => unreachable!("unknown step {}", self.step),
        }
    }
}

#[test]
fn build_step_leaves_time_for_timeout_diagnostics() {
    let limit = Duration::from_secs(3600);
    assert!(step_timeout("build.wait", limit) > limit);
}
