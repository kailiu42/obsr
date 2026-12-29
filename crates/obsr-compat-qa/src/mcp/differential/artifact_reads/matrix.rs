use std::{collections::BTreeSet, io, path::Path};

use anyhow::Result;
use serde::Serialize;

use super::{Format, Observation, RustOsc, osc_actions, report};

struct Requirement {
    action: &'static str,
    scopes: &'static [&'static str],
}

const REQUIREMENTS: [Requirement; 8] = [
    Requirement {
        action: "obsr_artifact_read.binaries_download",
        scopes: &["build_binary"],
    },
    Requirement {
        action: "obsr_artifact_read.download_build_binary",
        scopes: &["build_binary"],
    },
    Requirement {
        action: "obsr_artifact_read.download_build_log",
        scopes: &["archived_log"],
    },
    Requirement {
        action: "obsr_artifact_read.log_get",
        scopes: &["bounded_archived_log"],
    },
    Requirement {
        action: "obsr_artifact_read.log_metadata",
        scopes: &["archived_log_entry"],
    },
    Requirement {
        action: "obsr_artifact_read.published_descendant",
        scopes: &["published_binary"],
    },
    Requirement {
        action: "obsr_artifact_read.published_repository",
        scopes: &["published_directory"],
    },
    Requirement {
        action: "obsr_artifact_read.stream_build_log",
        // The fixture exercises terminal cursor behavior, not live delivery.
        scopes: &["completed_attempt_end_only"],
    },
];

impl Requirement {
    fn scopes(&self, format: Format) -> impl Iterator<Item = &'static str> {
        let format_scopes: &[_] = if self.action == "obsr_artifact_read.published_descendant" {
            match format {
                Format::Rpm => &["rpm_repomd"],
                Format::Deb => &["deb_release", "deb_packages"],
            }
        } else {
            &[]
        };
        self.scopes.iter().chain(format_scopes).copied()
    }
}

pub(in crate::mcp) fn is_matrix_action(action: &str) -> bool {
    REQUIREMENTS
        .iter()
        .any(|requirement| requirement.action == action)
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Passed,
    MissingFormat,
    InvalidFormat,
    MissingComparison,
    DuplicateComparison,
    FailedComparison,
    MissingOscComparison,
    FailedOscComparison,
}

enum FormatEvidence {
    Missing,
    Invalid,
    Read(Vec<Observation>),
}

impl FormatEvidence {
    fn load(path: &Path, format: Format) -> Self {
        match report::read(path, format.report()) {
            Ok(observations) => Self::Read(observations),
            Err(error)
                if error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|error| error.kind() == io::ErrorKind::NotFound) =>
            {
                Self::Missing
            }
            Err(_) => Self::Invalid,
        }
    }

    fn status(&self, action: &str, scope: &str, osc_required: bool) -> Status {
        let rows = match self {
            Self::Missing => return Status::MissingFormat,
            Self::Invalid => return Status::InvalidFormat,
            Self::Read(rows) => rows,
        };
        let mut matching = rows
            .iter()
            .filter(|row| row.action == action && row.scope == scope);
        let Some(row) = matching.next() else {
            return Status::MissingComparison;
        };
        if matching.next().is_some() {
            return Status::DuplicateComparison;
        }
        if !row.matched {
            return Status::FailedComparison;
        }
        match row.rust_osc {
            state if state.passed(osc_required) => Status::Passed,
            RustOsc::Missing | RustOsc::NotApplicable if osc_required => {
                Status::MissingOscComparison
            }
            _ => Status::FailedOscComparison,
        }
    }

    fn passed(&self, osc: &BTreeSet<String>) -> bool {
        // The producer also fails a format if any of its supplemental probes fail.
        matches!(self, Self::Read(rows) if !rows.is_empty()
            && rows.iter().all(|row| row.passed(osc.contains(&row.action))))
    }
}

#[derive(Serialize)]
struct Comparison {
    scope: &'static str,
    status: Status,
}

#[derive(Serialize)]
struct ActionEvidence {
    action: &'static str,
    passed: bool,
    osc_required: bool,
    rpm: Vec<Comparison>,
    deb: Vec<Comparison>,
}

impl ActionEvidence {
    fn evaluate(
        requirement: &Requirement,
        osc_required: bool,
        rpm: &FormatEvidence,
        deb: &FormatEvidence,
    ) -> Self {
        let comparisons = |format, evidence: &FormatEvidence| {
            requirement
                .scopes(format)
                .map(|scope| Comparison {
                    scope,
                    status: evidence.status(requirement.action, scope, osc_required),
                })
                .collect::<Vec<_>>()
        };
        let rpm = comparisons(Format::Rpm, rpm);
        let deb = comparisons(Format::Deb, deb);
        let passed = rpm
            .iter()
            .chain(&deb)
            .all(|comparison| comparison.status == Status::Passed);
        Self {
            action: requirement.action,
            passed,
            osc_required,
            rpm,
            deb,
        }
    }
}

#[derive(Serialize)]
struct FormatOutcome {
    format: Format,
    evidence: &'static str,
    passed: bool,
}

#[derive(Serialize)]
pub(in crate::mcp) struct Gate {
    passed: bool,
    formats: [FormatOutcome; 2],
    actions: [ActionEvidence; REQUIREMENTS.len()],
}

impl Gate {
    pub(in crate::mcp) fn passed(&self) -> bool {
        self.passed
    }

    pub(in crate::mcp) fn actions(&self) -> impl Iterator<Item = (&'static str, bool)> + '_ {
        self.actions.iter().map(|row| (row.action, row.passed))
    }
}

pub(in crate::mcp) fn gate(path: &Path) -> Result<Gate> {
    let osc = osc_actions()?;
    let rpm = FormatEvidence::load(path, Format::Rpm);
    let deb = FormatEvidence::load(path, Format::Deb);
    let actions = REQUIREMENTS.map(|requirement| {
        ActionEvidence::evaluate(&requirement, osc.contains(requirement.action), &rpm, &deb)
    });
    let formats =
        [(Format::Rpm, rpm), (Format::Deb, deb)].map(|(format, evidence)| FormatOutcome {
            format,
            evidence: format.report(),
            passed: evidence.passed(&osc)
                && actions
                    .iter()
                    .flat_map(|action| match format {
                        Format::Rpm => &action.rpm,
                        Format::Deb => &action.deb,
                    })
                    .all(|comparison| comparison.status == Status::Passed),
        });
    Ok(Gate {
        passed: formats.iter().all(|format| format.passed),
        formats,
        actions,
    })
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;
    use serde_json::{Value, json};

    use super::*;

    fn report_rows(format: Format) -> Vec<Value> {
        let mut rows = vec![
            json!({"action":"obsr_artifact_read.binaries_download", "scope":"build_binary", "matched":true, "rust_osc":"passed"}),
            json!({"action":"obsr_artifact_read.download_build_binary", "scope":"build_binary", "matched":true, "rust_osc":"not_applicable"}),
            json!({"action":"obsr_artifact_read.download_build_log", "scope":"archived_log", "matched":true, "rust_osc":"not_applicable"}),
            json!({"action":"obsr_artifact_read.log_get", "scope":"bounded_archived_log", "matched":true, "rust_osc":"passed"}),
            json!({"action":"obsr_artifact_read.log_metadata", "scope":"archived_log_entry", "matched":true, "rust_osc":"passed"}),
            json!({"action":"obsr_artifact_read.published_descendant", "scope":"published_binary", "matched":true, "rust_osc":"not_applicable"}),
            json!({"action":"obsr_artifact_read.published_repository", "scope":"published_directory", "matched":true, "rust_osc":"not_applicable"}),
            json!({"action":"obsr_artifact_read.stream_build_log", "scope":"completed_attempt_end_only", "matched":true, "rust_osc":"not_applicable"}),
        ];
        let index_scopes: &[_] = match format {
            Format::Rpm => &["rpm_repomd"],
            Format::Deb => &["deb_release", "deb_packages"],
        };
        rows.extend(index_scopes.iter().map(|scope| {
            json!({"action":"obsr_artifact_read.published_descendant", "scope":scope, "matched":true, "rust_osc":"not_applicable"})
        }));
        rows
    }

    #[test]
    fn reconciles_only_exact_actions_and_scopes() -> Result<()> {
        let path = tempfile::tempdir()?;
        for format in [Format::Rpm, Format::Deb] {
            report::write(path.path(), format.report(), &report_rows(format))?;
        }
        let outcome = gate(path.path())?;
        assert!(outcome.passed());
        let evidence = serde_json::to_value(outcome)?;
        let rows = evidence["actions"].as_array().context("missing actions")?;
        assert_eq!(
            rows.iter()
                .find(|row| row["action"] == "obsr_artifact_read.stream_build_log"),
            Some(&json!({
                "action": "obsr_artifact_read.stream_build_log",
                "passed": true,
                "osc_required": false,
                "rpm": [{"scope": "completed_attempt_end_only", "status": "passed"}],
                "deb": [{"scope": "completed_attempt_end_only", "status": "passed"}],
            }))
        );
        assert!(!is_matrix_action("other_tool.log_get"));
        assert!(!is_matrix_action("obsr_artifact_read.get_build_log"));
        assert!(!is_matrix_action("obsr_artifact_read.log_get.more"));
        Ok(())
    }

    #[test]
    fn missing_invalid_or_incomplete_format_evidence_cannot_pass() -> Result<()> {
        let path = tempfile::tempdir()?;
        let rpm = report_rows(Format::Rpm);
        report::write(path.path(), Format::Rpm.report(), &rpm)?;
        let status = |action: &str, scope: &str| -> Result<Value> {
            let outcome = gate(path.path())?;
            assert!(!outcome.passed());
            let evidence = serde_json::to_value(outcome)?;
            let row = evidence["actions"]
                .as_array()
                .and_then(|rows| rows.iter().find(|row| row["action"] == action))
                .context("missing action")?;
            assert_eq!(row["passed"], false);
            Ok(row["deb"]
                .as_array()
                .and_then(|scopes| scopes.iter().find(|row| row["scope"] == scope))
                .context("missing scope")?["status"]
                .clone())
        };
        let artifact = "obsr_artifact_read.binaries_download";
        assert_eq!(status(artifact, "build_binary")?, "missing_format");
        let write_deb = |rows: &[Value]| report::write(path.path(), Format::Deb.report(), &rows);
        write_deb(&rpm)?;
        assert_eq!(
            status("obsr_artifact_read.published_descendant", "deb_packages")?,
            "missing_comparison"
        );

        let mut deb = report_rows(Format::Deb);
        let valid = deb[0].clone();
        for (fields, expected) in [
            (json!({}), "invalid_format"),
            (json!({"osc": [true, true]}), "invalid_format"),
            (json!({"rust_osc": true}), "invalid_format"),
            (
                json!({"rust_osc": "passed", "osc": [true, true]}),
                "invalid_format",
            ),
            (
                json!({"rust_osc": "passed", "unexpected": true}),
                "invalid_format",
            ),
            (json!({"rust_osc": "missing"}), "missing_osc_comparison"),
            (
                json!({"rust_osc": "not_applicable"}),
                "missing_osc_comparison",
            ),
            (json!({"rust_osc": "failed"}), "failed_osc_comparison"),
        ] {
            deb[0] = json!({"action": artifact, "scope": "build_binary", "matched": true});
            deb[0]
                .as_object_mut()
                .context("expected artifact row")?
                .extend(
                    fields
                        .as_object()
                        .context("expected status fields")?
                        .clone(),
                );
            write_deb(&deb)?;
            assert_eq!(status(artifact, "build_binary")?, expected);
        }
        deb[0] = valid;
        deb[1]["rust_osc"] = json!("passed");
        write_deb(&deb)?;
        assert_eq!(
            status("obsr_artifact_read.download_build_binary", "build_binary")?,
            "failed_osc_comparison"
        );
        deb[1]["rust_osc"] = json!("not_applicable");
        deb[0]["matched"] = json!(false);
        write_deb(&deb)?;
        assert_eq!(status(artifact, "build_binary")?, "failed_comparison");
        deb[0]["matched"] = json!(true);
        deb.push(deb[0].clone());
        write_deb(&deb)?;
        assert_eq!(status(artifact, "build_binary")?, "duplicate_comparison");
        Ok(())
    }

    #[test]
    fn failed_supplemental_probe_fails_format_without_changing_action_coverage() -> Result<()> {
        let path = tempfile::tempdir()?;
        report::write(path.path(), Format::Rpm.report(), &report_rows(Format::Rpm))?;
        let mut deb = report_rows(Format::Deb);
        deb.push(json!({
            "action": "obsr_artifact_read.cpio",
            "scope": "selected_binary_archive",
            "matched": false,
            "rust_osc": "passed",
        }));
        let assert_failed_format = |deb: &[Value]| -> Result<()> {
            report::write(path.path(), Format::Deb.report(), &deb)?;
            let outcome = gate(path.path())?;
            assert!(!outcome.passed());
            assert!(outcome.actions().all(|(_, passed)| passed));
            assert!(outcome.formats[0].passed);
            assert!(!outcome.formats[1].passed);
            Ok(())
        };
        assert_failed_format(&deb)?;
        let supplemental = deb.last_mut().context("missing supplemental probe")?;
        supplemental["matched"] = json!(true);
        supplemental["rust_osc"] = json!("not_applicable");
        assert_failed_format(&deb)?;
        Ok(())
    }
}
