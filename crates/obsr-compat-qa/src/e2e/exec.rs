use std::fs::OpenOptions;
use std::io::Write;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use tokio::process::Command;
use tokio::time::timeout;

use super::Run;

fn redact(text: &str, secret: &str, token: &str) -> String {
    let mut result = text.to_owned();
    for value in [token, secret] {
        if !value.is_empty() {
            result = result.replace(value, "[redacted]");
        }
    }
    result
}

impl Run {
    pub(super) fn scrub(&self, text: &str) -> String {
        redact(text, &self.secret, &self.token)
    }

    pub(super) async fn exec(&self, cmd: &mut Command) -> Result<String> {
        if cmd.as_std().get_current_dir().is_none() {
            cmd.current_dir(&self.private);
        }
        if !cmd
            .as_std()
            .get_envs()
            .any(|(key, _)| key == "OSC_OIDC_CLIENT_SECRET")
        {
            cmd.env_remove("OSC_OIDC_CLIENT_SECRET");
        }
        cmd.env("HOME", &self.private)
            .stdin(Stdio::null())
            .kill_on_drop(true);
        let output = timeout(Duration::from_secs(600), cmd.output())
            .await
            .context("command timed out")?
            .with_context(|| {
                format!("starting {}", cmd.as_std().get_program().to_string_lossy())
            })?;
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
            redact("abc XYZ abc", "abc", "XYZ"),
            "[redacted] [redacted] [redacted]"
        );
        assert_eq!(redact("secret failed", "secret", ""), "[redacted] failed");
    }
}
