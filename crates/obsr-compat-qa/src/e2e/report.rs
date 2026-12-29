use std::fs;
use std::path::Path;

use anyhow::Result;
use serde::Serialize;

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Status {
    Pass,
    Fail,
    Xfail,
    Xpass,
    Skipped,
    #[serde(rename = "not_run")]
    NotRun,
}

#[derive(Serialize)]
struct Entry {
    id: &'static str,
    status: Status,
    detail: String,
}

#[derive(Default, Serialize)]
pub(super) struct Report {
    steps: Vec<Entry>,
}

impl Report {
    pub(super) fn passed(&self, id: &str) -> bool {
        self.steps
            .iter()
            .any(|s| s.id == id && matches!(s.status, Status::Pass | Status::Xpass))
    }

    pub(super) fn failed(&self) -> bool {
        self.steps.iter().any(|s| s.status == Status::Fail)
    }

    pub(super) fn skip(&mut self, id: &'static str, dependency: &str) {
        self.steps.push(Entry {
            id,
            status: Status::Skipped,
            detail: format!("requires {dependency}"),
        });
    }

    pub(super) fn not_run(&mut self, id: &'static str, detail: &str) {
        self.steps.push(Entry {
            id,
            status: Status::NotRun,
            detail: detail.into(),
        });
    }

    pub(super) fn record(&mut self, id: &'static str, issue: Option<&str>, error: Option<String>) {
        let (status, detail) = match (issue, error) {
            (None, None) => (Status::Pass, String::new()),
            (None, Some(error)) => (Status::Fail, error),
            (Some(issue), Some(error)) => (Status::Xfail, format!("{issue}: {error}")),
            (Some(issue), None) => {
                let message = format!("XPASS {id}: remove {issue} from pending.toml");
                eprintln!("::warning::{message}");
                (Status::Xpass, message)
            }
        };
        self.steps.push(Entry { id, status, detail });
    }

    pub(super) fn write(&self, dir: &Path, scenario: super::Scenario) -> Result<()> {
        fs::write(dir.join("report.json"), serde_json::to_vec_pretty(self)?)?;
        let platform = match scenario {
            super::Scenario::Arch
            | super::Scenario::Debian
            | super::Scenario::Alpine
            | super::Scenario::PodWorker
            | super::Scenario::PodWorkerLifecycle
            | super::Scenario::PodWorkerVm => "K3s",
            _ => "kind",
        };
        let mut md = format!(
            "# {platform} {scenario:?} lifecycle\n\n| Step | Status | Detail |\n| --- | --- | --- |\n",
        );
        for entry in &self.steps {
            let detail = entry.detail.replace('|', "\\|").replace(['\r', '\n'], " ");
            md.push_str(&format!(
                "| `{}` | {} | {} |\n",
                entry.id,
                format!("{:?}", entry.status).to_uppercase(),
                detail
            ));
        }
        fs::write(dir.join("report.md"), md)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_pass_and_xpass_unblock_dependents() {
        let mut report = Report::default();
        report.record("a", None, None);
        report.record("b", Some("OBSR-22"), None);
        report.record("c", Some("OBSR-27"), Some("not deployed".into()));
        report.skip("d", "c");
        assert!(report.passed("a") && report.passed("b"));
        assert!(!report.passed("c") && !report.passed("d") && !report.failed());
        report.record("e", None, Some("unexpected".into()));
        assert!(report.failed() && !report.passed("e"));
    }
}
