use std::fs::OpenOptions;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::process::{Output, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use tokio::process::Command;
use tokio::time::timeout;

use super::Run;

pub(super) fn read_admin_token() -> Result<String> {
    let stdin = io::stdin();
    ensure!(
        !stdin.is_terminal(),
        "refusing to read admin token from a terminal; pipe it into stdin"
    );
    let mut token = io::read_to_string(stdin.lock()).context("reading admin token from stdin")?;
    token.truncate(token.trim_end().len());
    ensure!(
        !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic()),
        "invalid admin token on stdin"
    );
    Ok(token)
}

pub(super) enum Commands<'a> {
    Nightly(&'a Run),
    Standalone(&'a Path),
}

impl Commands<'_> {
    pub(super) fn private(&self) -> &Path {
        match self {
            Self::Nightly(run) => &run.private,
            Self::Standalone(private) => private,
        }
    }

    pub(super) async fn exec(&self, cmd: &mut Command) -> Result<String> {
        if let Self::Nightly(run) = self {
            return run.exec(cmd).await;
        }
        let output = capture(cmd, self.private()).await?;
        ensure!(
            output.status.success(),
            "{} failed ({}): {}",
            cmd.as_std().get_program().to_string_lossy(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim_end()
        );
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

fn redact(text: &str, values: &[&str]) -> String {
    let mut result = text.to_owned();
    for &value in values {
        if !value.is_empty() {
            result = result.replace(value, "[redacted]");
        }
    }
    result
}

pub(super) async fn capture(cmd: &mut Command, private: &Path) -> Result<Output> {
    if cmd.as_std().get_current_dir().is_none() {
        cmd.current_dir(private);
    }
    for name in ["OSC_OIDC_CLIENT_SECRET", "OSC_ACCESS_TOKEN"] {
        if !cmd.as_std().get_envs().any(|(key, _)| key == name) {
            cmd.env_remove(name);
        }
    }
    cmd.env("HOME", private)
        .stdin(Stdio::null())
        .kill_on_drop(true);
    timeout(Duration::from_secs(600), cmd.output())
        .await
        .context("command timed out")?
        .with_context(|| format!("starting {}", cmd.as_std().get_program().to_string_lossy()))
}

impl Run {
    pub(super) fn scrub(&self, text: &str) -> String {
        super::oracle::scrub_upstream_auth(redact(
            text,
            &[&self.admin_token, &self.token, &self.secret],
        ))
    }

    pub(super) async fn login_admin(&mut self) -> Result<()> {
        self.admin_token = self.kind_token("admin-login").await?;
        Ok(())
    }

    pub(super) async fn reader_token(&self) -> Result<String> {
        self.kind_token("reader-login").await
    }

    pub(super) async fn allow_containers(&self, projects: &[&str]) -> Result<()> {
        self.require_pod_policy(projects, "any").await
    }

    pub(super) async fn require_pod_vm(&self, projects: &[&str]) -> Result<()> {
        self.require_pod_policy(projects, "vm").await
    }

    async fn require_pod_policy(&self, projects: &[&str], isolation: &str) -> Result<()> {
        let config = self
            .pod_worker
            .as_ref()
            .context("native Pod worker policy requires a disposable Pod deployment")?;
        ensure!(
            config.isolation() == isolation,
            "Pod worker isolation is {}, expected {isolation}",
            config.isolation()
        );
        super::p2_source::bff::Browser::set_worker_policy(self, projects, isolation, config.pool())
            .await
    }

    pub(super) async fn require_kvm(&self, projects: &[&str]) -> Result<()> {
        let pool = std::env::var("OBSR_E2E_KVM_POOL").unwrap_or_else(|_| "qa-kvm".to_owned());
        self.require_kvm_pool(projects, &pool).await
    }

    pub(super) async fn require_kvm_pool(&self, projects: &[&str], pool: &str) -> Result<()> {
        super::p2_source::bff::Browser::set_worker_policy(self, projects, "kvm", pool).await
    }

    fn environment(&self, action: &str) -> Command {
        let mut cmd = Command::new("bash");
        if let Some(config) = &self.pod_worker {
            cmd.arg(self.root.join("e2e/pod-worker.sh"))
                .arg(action)
                .arg(config.work());
        } else {
            cmd.arg(self.root.join("e2e/env.sh")).arg(action);
        }
        cmd.arg(&self.api);
        cmd
    }

    pub(super) async fn kind_token(&self, login: &str) -> Result<String> {
        // Never send the login helper's output through the command log.
        let output = timeout(
            Duration::from_secs(90),
            self.environment(login)
                .env_remove("OSC_ACCESS_TOKEN")
                .env_remove("OSC_OIDC_CLIENT_SECRET")
                .kill_on_drop(true)
                .output(),
        )
        .await
        .with_context(|| format!("{login} timed out"))??;
        ensure!(output.status.success(), "{login} failed: {}", output.status);
        let token = std::str::from_utf8(&output.stdout)?.trim_end();
        ensure!(
            !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic()),
            "invalid {login} token"
        );
        Ok(token.into())
    }

    pub(super) async fn exec(&self, cmd: &mut Command) -> Result<String> {
        let output = capture(cmd, &self.private).await?;
        let stdout = self.scrub(&String::from_utf8_lossy(&output.stdout));
        let stderr = self.scrub(&String::from_utf8_lossy(&output.stderr));
        let mut log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.artifacts.join(format!("{}.log", self.step)))?;
        writeln!(
            log,
            "{}: {}\n{stdout}\n{stderr}",
            cmd.as_std().get_program().to_string_lossy(),
            output.status
        )?;
        ensure!(
            output.status.success(),
            "command failed ({}); see {}.log",
            output.status,
            self.step
        );
        Ok(stdout)
    }
}

#[cfg(test)]
mod tests {
    use super::redact;

    #[test]
    fn redacts_repeated_values_and_handles_missing_token() {
        assert_eq!(
            redact("abc XYZ abc", &["abc", "XYZ"]),
            "[redacted] [redacted] [redacted]"
        );
        assert_eq!(
            redact("secret failed", &["secret", ""]),
            "[redacted] failed"
        );
    }
}
