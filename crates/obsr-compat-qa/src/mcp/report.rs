use std::{
    fs::{self, File},
    io::Write,
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

const PHASES: &[&str] = &[
    "both",
    "cancel-stream",
    "conditional-race",
    "write-deadline",
    "both-prepare",
    "both-verify-expiration",
    "readonly",
    "dev-alice",
    "dev-admin",
    "faults-prepare",
    "faults-baseline",
    "faults-valkey",
    "faults-api",
    "faults-keycloak-prepare",
    "faults-keycloak-warm",
    "faults-keycloak-cold",
    "faults-keycloak-recovered",
    "faults-cleanup",
    "ingress",
    "disabled",
];

#[derive(Deserialize, Serialize)]
struct Outcome {
    case: String,
    passed: bool,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Phase {
    name: String,
    outcomes: Vec<Outcome>,
}

impl Phase {
    pub(super) fn new(name: String) -> Self {
        Self {
            name,
            outcomes: Vec::new(),
        }
    }

    pub(super) fn observe(&mut self, name: &str, result: Result<()>) {
        // Only emit suite IDs and booleans as artifacts. Diagnostic errors are for the
        // private runner log, never copied into the publicly shareable evidence.
        if let Err(error) = &result {
            eprintln!("MCP {} {name}: {error:#}", self.name);
        }
        self.outcomes.push(Outcome {
            case: name.to_owned(),
            passed: result.is_ok(),
        });
    }

    pub(super) fn finish(self, report: &Path) -> Result<()> {
        write(report, &format!("phase-{}.json", self.name), &self)?;
        ensure!(
            !self.outcomes.is_empty() && self.outcomes.iter().all(|step| step.passed),
            "MCP phase {} did not pass",
            self.name
        );
        Ok(())
    }
}

pub(super) fn write(report: &Path, name: &str, value: &impl Serialize) -> Result<()> {
    fs::create_dir_all(report)?;
    let mut tmp = tempfile::NamedTempFile::new_in(report)?;
    serde_json::to_writer_pretty(&mut tmp, value)?;
    writeln!(&mut tmp)?;
    tmp.persist(report.join(name))?;
    Ok(())
}

pub(super) fn read<T: DeserializeOwned>(report: &Path, name: &str) -> Result<T> {
    let file = File::open(report.join(name)).with_context(|| format!("missing evidence {name}"))?;
    serde_json::from_reader(file).with_context(|| format!("invalid evidence {name}"))
}

pub(super) fn summarize(report: &Path) -> Result<()> {
    use std::fmt::Write as _;

    let mut paragraphs =
        String::from("# MCP 独立验收\n\n| 阶段 | 通过 | 执行 | 状态 |\n|---|---:|---:|---|\n");
    let mut stages = Vec::new();
    let mut missing = Vec::new();
    for &expected in PHASES {
        let file = format!("phase-{expected}.json");
        if !report.join(&file).try_exists()? {
            missing.push(expected);
            writeln!(&mut paragraphs, "| {expected} | 0 | 0 | 缺少证据 |")?;
            continue;
        }
        let phase: Phase = read(report, &file)?;
        ensure!(
            phase.name == expected && !phase.outcomes.is_empty(),
            "invalid phase evidence"
        );
        let total = phase.outcomes.len();
        let passed = phase
            .outcomes
            .iter()
            .filter(|outcome| outcome.passed)
            .count();
        let state = if total == passed { "通过" } else { "失败" };
        writeln!(
            &mut paragraphs,
            "| {expected} | {passed} | {total} | {state} |"
        )?;
        stages.push(phase);
    }
    let (mut passed_egress, mut evidence) = (true, String::new());
    for phase in ["both", "readonly"] {
        let name = format!("egress-{phase}-verified.json");
        let result = read::<std::collections::BTreeMap<uuid::Uuid, usize>>(report, &name);
        let verified = result.is_ok_and(|result| !result.is_empty());
        passed_egress &= verified;
        writeln!(
            &mut evidence,
            "- `{phase}` 只读出口：{}",
            if verified { "已验证" } else { "未验证" }
        )?;
    }
    let mut matrix = Vec::<super::matrix::Evidence>::new();
    for phase in ["both", "readonly", "dev-alice", "dev-admin"] {
        if let Ok(mut rows) = read(report, &format!("matrix-{phase}.json")) {
            matrix.append(&mut rows);
        }
    }
    let passed_matrix = super::matrix::evaluate(&matrix).is_ok();
    writeln!(
        &mut evidence,
        "- 权限矩阵：{}（{} 格）",
        if passed_matrix {
            "通过"
        } else {
            "缺格或不符"
        },
        matrix.len()
    )?;
    write(report, "matrix.json", &matrix)?;
    let native = super::native::summarize(report);
    let native_passed = native.iter().all(|phase| phase.missing.is_empty());
    for phase in &native {
        writeln!(
            &mut evidence,
            "- `{}` 原生诊断及出口：{}/{}",
            phase.phase,
            phase.verified.len(),
            phase.verified.len() + phase.missing.len()
        )?;
        if !phase.missing.is_empty() {
            writeln!(
                &mut evidence,
                "  - 缺少证据：`{}`",
                phase.missing.join("`、`")
            )?;
        }
    }
    let artifacts_passed = read::<bool>(report, "native-install.json").is_ok_and(|value| value);
    let osc_twins_passed = read::<bool>(report, "osc-build-twins.json").is_ok_and(|value| value);
    writeln!(
        &mut evidence,
        "- RPM/deb 签名与安装：{}",
        if artifacts_passed {
            "通过"
        } else {
            "未通过或缺少证据"
        }
    )?;
    writeln!(
        &mut evidence,
        "- RPM/deb 与两个 osc 客户端的产物对照：{}",
        if osc_twins_passed {
            "通过"
        } else {
            "未通过或缺少证据"
        }
    )?;
    let artifact_reads = super::differential::gate_artifact_reads(report)?;
    writeln!(
        &mut evidence,
        "- RPM/deb 已完成构建的产物读取对照：{}（日志流仅验证已结束游标，不含实时传输）",
        if artifact_reads.passed() {
            "通过"
        } else {
            "未通过或缺少证据"
        }
    )?;
    for (action, passed) in artifact_reads.actions() {
        writeln!(
            &mut evidence,
            "  - `{action}`：{}",
            if passed {
                "通过"
            } else {
                "未通过或缺少证据"
            }
        )?;
    }
    let deferred = super::differential::DEFERRED_ACTIONS;
    writeln!(
        &mut evidence,
        "- `obsr_build_write.send_sysrq` 的 KVM 执行结果：未验收；stock Kind 门禁仅验授权和分发。"
    )?;
    writeln!(&mut evidence, "- 已延期（不计为通过）：")?;
    for action in deferred {
        writeln!(&mut evidence, "  - `{action}`")?;
    }
    let failed = stages
        .iter()
        .any(|phase| phase.outcomes.iter().any(|step| !step.passed));
    let success = missing.is_empty()
        && !failed
        && passed_egress
        && passed_matrix
        && native_passed
        && artifacts_passed
        && osc_twins_passed
        && artifact_reads.passed();
    write(
        report,
        "report.json",
        &serde_json::json!({
            "passed": success, "phases": stages, "missing": missing,
            "egress_passed": passed_egress, "matrix_passed": passed_matrix, "artifacts_passed": artifacts_passed,
            "native_passed": native_passed, "native": native, "osc_twins_passed": osc_twins_passed,
            "artifact_reads": artifact_reads, "deferred_actions": deferred,
            "sysrq_kvm_execution": "unaccepted",
        }),
    )?;
    fs::write(
        report.join("report.md"),
        format!("{paragraphs}\n{evidence}"),
    )?;
    ensure!(success, "MCP acceptance is incomplete; see report.md");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_evidence_cannot_pass_acceptance() -> Result<()> {
        let report = tempfile::tempdir()?;
        let mut phase = Phase::new("both".to_owned());
        phase.observe("catalog", Ok(()));
        phase.finish(report.path())?;
        assert!(summarize(report.path()).is_err());
        let result = read::<serde_json::Value>(report.path(), "report.json")?;
        assert_eq!(result["passed"], false);
        assert_eq!(result["artifacts_passed"], false);
        assert_eq!(result["native_passed"], false);
        assert_eq!(result["osc_twins_passed"], false);
        assert_eq!(result["artifact_reads"]["passed"], false);
        let missing = result["missing"]
            .as_array()
            .context("missing phases array")?;
        assert!(missing.iter().any(|phase| phase == "readonly"));
        assert!(!missing.iter().any(|phase| phase == "both"));
        Ok(())
    }
}
