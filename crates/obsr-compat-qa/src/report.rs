use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::Path;

use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Status {
    Pass,
    Diff,
    ExpectedDiff,
    Pending,
    ChecksumMismatch,
    SchemaInvalid,
    Error,
}

impl Status {
    fn label(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Diff => "diff",
            Self::ExpectedDiff => "expected-diff",
            Self::Pending => "pending",
            Self::ChecksumMismatch => "checksum-mismatch",
            Self::SchemaInvalid => "schema-invalid",
            Self::Error => "error",
        }
    }
}

#[derive(Serialize)]
pub(crate) struct StepReport {
    pub(crate) scenario: String,
    pub(crate) step: String,
    pub(crate) status: Status,
    pub(crate) details: Vec<String>,
    pub(crate) xml_differences: Vec<crate::xml::Difference>,
    pub(crate) mask_hits: Vec<MaskHits>,
}

#[derive(Serialize)]
pub(crate) struct MaskHits {
    pub(crate) selector: String,
    pub(crate) left: usize,
    pub(crate) right: Option<usize>,
}

impl StepReport {
    pub(crate) fn defer(&mut self, pending: &crate::scenario::Pending, http: Option<u16>) {
        if self.status == Status::ChecksumMismatch
            || pending.only.is_some_and(|expected| self.status != expected)
            || pending.http.is_some_and(|expected| http != Some(expected))
        {
            return;
        }
        if let Some(path) = &pending.changed_attribute {
            let [difference] = self.xml_differences.as_slice() else {
                return;
            };
            if !self.details.is_empty()
                || difference.kind != "attribute-changed"
                || difference.path != *path
            {
                return;
            }
        }
        self.details.push(format!(
            "{}: {} ({})",
            self.status.label(),
            pending.reason,
            pending.refs.join(", ")
        ));
        self.status = Status::Pending;
    }

    pub(crate) fn new(scenario: &str, step: &str) -> Self {
        Self {
            scenario: scenario.to_owned(),
            step: step.to_owned(),
            status: Status::Pass,
            details: Vec::new(),
            xml_differences: Vec::new(),
            mask_hits: Vec::new(),
        }
    }
}

#[derive(Default, Serialize)]
pub(crate) struct Report {
    pub(crate) breaking: Vec<crate::known::Breaking>,
    pub(crate) steps: Vec<StepReport>,
    pub(crate) warnings: Vec<String>,
    pub(crate) provenance: Vec<crate::recording::Provenance>,
}

impl Report {
    pub(crate) fn apply_pending(
        &mut self,
        result: &mut StepReport,
        scenario: &crate::scenario::Scenario,
        step: &crate::scenario::Step,
        http: u16,
    ) {
        if let Some(pending) = step.pending.as_ref().or(scenario.pending.as_ref()) {
            if !matches!(result.status, Status::Pass | Status::ExpectedDiff) {
                result.defer(pending, Some(http));
            } else if step.pending.is_some() {
                self.warnings.push(format!(
                    "{}/{} passed: remove pending",
                    scenario.id, step.name
                ));
            }
        }
    }

    pub(crate) fn exit_code(&self) -> u8 {
        self.steps
            .iter()
            .map(|step| match step.status {
                Status::Pass | Status::ExpectedDiff | Status::Pending => 0,
                Status::Error => 2,
                _ => 1,
            })
            .max()
            .unwrap_or(0)
    }

    pub(crate) fn markdown(&self) -> String {
        const MAX_XML_PREVIEWS: usize = 50;

        let mut output = String::from("## OBSR compatibility report\n\n");
        if !self.breaking.is_empty() {
            output.push_str("### Breaking changes\n\n| ID | Change | Reference | Coverage or limitation |\n|---|---|---|---|\n");
            for item in &self.breaking {
                let coverage = match &item.covered_by {
                    Some(steps) => steps.join(", "),
                    None => format!(
                        "Untestable: {}",
                        item.untestable.as_deref().unwrap_or_default()
                    ),
                };
                let _ = writeln!(
                    output,
                    "| {} | {} | {} | {} |",
                    item.id, item.title, item.reference, coverage
                );
            }
            output.push_str("\n### Steps\n\n");
        }
        for step in &self.steps {
            let _ = writeln!(
                output,
                "- **{}** — {}/{}",
                step.status.label(),
                step.scenario,
                step.step
            );
            for detail in &step.details {
                for line in detail.lines() {
                    let _ = writeln!(output, "    {line}");
                }
            }
            for diff in step.xml_differences.iter().take(MAX_XML_PREVIEWS) {
                let _ = writeln!(output, "    {}: {}", diff.path, diff.kind);
                if let Some(before) = &diff.before {
                    let _ = writeln!(output, "    - {before:?}");
                }
                if let Some(after) = &diff.after {
                    let _ = writeln!(output, "    + {after:?}");
                }
            }
            let remaining = step.xml_differences.len().saturating_sub(MAX_XML_PREVIEWS);
            if remaining != 0 {
                let _ = writeln!(
                    output,
                    "    {remaining} more XML differences in report.json"
                );
            }
            for mask in &step.mask_hits {
                if let Some(right) = mask.right {
                    let _ = writeln!(
                        output,
                        "    mask {}: left {}, right {}",
                        mask.selector, mask.left, right
                    );
                } else {
                    let _ = writeln!(output, "    mask {}: {}", mask.selector, mask.left);
                }
            }
        }
        for warning in &self.warnings {
            let _ = writeln!(output, "- Warning: {warning}");
        }
        for provenance in &self.provenance {
            let _ = writeln!(
                output,
                "- {}: harness {}, upstream {}",
                provenance.target,
                provenance.harness,
                provenance.upstream.as_deref().unwrap_or("not recorded")
            );
            if let Some(images) = &provenance.images {
                let _ = writeln!(output, "    {images}");
            }
        }
        output
    }

    pub(crate) fn write(&self, directory: &Path) -> Result<()> {
        fs::create_dir_all(directory)?;
        serde_json::to_writer_pretty(File::create(directory.join("report.json"))?, self)?;
        let markdown = self.markdown();
        fs::write(directory.join("report.md"), &markdown)?;
        if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") {
            OpenOptions::new()
                .append(true)
                .create(true)
                .open(path)?
                .write_all(markdown.as_bytes())?;
        }
        Ok(())
    }
}
