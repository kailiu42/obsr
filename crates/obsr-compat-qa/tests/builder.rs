//! Black-box tests of the offline evidence contract, not build or rollout measurements.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context as _, Result};
use serde_json::{Value, json};
use tempfile::TempDir;

#[path = "support/builder_fixture.rs"]
mod fixture;
use fixture::{
    FILE, MAIN, RECEIPT, package, pair_reference, run, write_json, write_run,
    write_run_with_receipt,
};

const SOURCE: &str = "patch-1-1.src.rpm";
const FILE_POINTER: &str = "~1usr~1bin~1example";
const SOURCE_DIGEST: &str = "1a4b78d9b9b2d33688bb0ca4610129613894718ef471ef28249fadd86ff5a6cc";
const CHANGED_SOURCE_DIGEST: &str =
    "69cfc427b23383730892c557f2246bda0f876f834893ed0d04b361a95e72a9c0";

struct Bundle {
    temp: TempDir,
    pairs: Vec<Value>,
}

impl Bundle {
    fn new() -> Result<Self> {
        let temp = tempfile::tempdir()?;
        fs::create_dir(temp.path().join("bundle"))?;
        Ok(Self {
            temp,
            pairs: Vec::new(),
        })
    }

    fn path(&self) -> PathBuf {
        self.temp.path().join("bundle")
    }

    fn add(&mut self, id: usize, legacy: Value, candidate: Value) -> Result<()> {
        let pair = format!("pair-{id}");
        write_run(&self.path().join(&pair).join("legacy"), legacy)?;
        self.write_candidate(id, candidate)?;
        self.pairs.push(pair_reference(&pair));
        Ok(())
    }

    fn write_candidate(&self, id: usize, candidate: Value) -> Result<()> {
        write_run(&self.path().join(format!("pair-{id}/native")), candidate)
    }

    fn write_candidate_with_receipt(
        &self,
        id: usize,
        candidate: Value,
        receipt: &str,
    ) -> Result<()> {
        write_run_with_receipt(
            &self.path().join(format!("pair-{id}/native")),
            candidate,
            receipt,
        )
    }

    fn compare(&self, exceptions: &[Value]) -> Result<Value> {
        let bundle = self.path();
        write_json(
            &bundle.join("bundle.json"),
            &json!({"schema_version": 1, "pairs": self.pairs, "exceptions": exceptions}),
        )?;
        // A rejected invocation must publish its own report rather than leave a stale one.
        let report_dir = tempfile::tempdir_in(self.temp.path())?;
        let output = Command::new(env!("CARGO_BIN_EXE_obsr-compat-qa"))
            .args(["builder", "compare", "--bundle"])
            .arg(bundle)
            .arg("--report-dir")
            .arg(report_dir.path())
            .output()?;
        let report: Value = serde_json::from_slice(
            &fs::read(report_dir.path().join("builder-report.json")).with_context(|| {
                format!(
                    "compare exited {} without writing a report: {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr)
                )
            })?,
        )?;
        assert_eq!(report["schema_version"], 1, "{report}");
        let semantic = report["semantic_success"]
            .as_bool()
            .context("report must include semantic_success")?;
        assert_eq!(output.status.code(), Some(i32::from(!semantic)), "{report}");
        Ok(report)
    }
}

fn clean_pair(bundle: &mut Bundle, id: usize, candidate_ms: u64) -> Result<()> {
    bundle.add(
        id,
        run(id, "legacy", 1_000),
        run(id, "native", candidate_ms),
    )
}

fn assert_verdict(report: &Value, semantic: bool, promotion: bool) {
    assert_eq!(report["semantic_success"], semantic, "{report}");
    assert_eq!(report["promotion_ready"], promotion, "{report}");
}

fn assert_difference(pair: &Value, path: &str) {
    assert!(
        pair["differences"]
            .as_array()
            .expect("pair differences")
            .iter()
            .any(|diff| diff["path"] == path),
        "expected a difference at {path}: {pair}"
    );
}

fn assert_error(errors: &Value, fragment: &str) {
    assert!(
        errors
            .as_array()
            .expect("diagnostic array")
            .iter()
            .filter_map(Value::as_str)
            .any(|error| error.to_ascii_lowercase().contains(fragment)),
        "expected {fragment:?} in {errors}"
    );
}

fn assert_pair_diagnostic(pair: &Value, fragment: &str) {
    assert!(
        ["errors", "vetoes"]
            .iter()
            .filter_map(|field| pair[*field].as_array())
            .flatten()
            .filter_map(Value::as_str)
            .any(|error| error.to_ascii_lowercase().contains(fragment)),
        "expected {fragment:?} in pair diagnostics: {pair}"
    );
}

#[test]
fn capture_rejects_missing_exports_without_publishing_partial_bundle() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let input = temp.path().join("exports");
    let output = temp.path().join("baseline");
    fs::create_dir(&input)?;
    let result = Command::new(env!("CARGO_BIN_EXE_obsr-compat-qa"))
        .args(["builder", "capture", "--runs"])
        .arg(input)
        .arg("--out")
        .arg(&output)
        .output()?;
    assert_eq!(result.status.code(), Some(2));
    assert!(!output.exists(), "published an incomplete legacy bundle");
    Ok(())
}

#[test]
fn reports_removed_package_mode_and_capability_differences() -> Result<()> {
    let mut bundle = Bundle::new()?;
    let mut legacy = run(0, "legacy", 1_000);
    legacy["observation"]["packages"][SOURCE] = package("source", "src");
    legacy["observation"]["submission"]["artifacts"] = json!([MAIN, SOURCE]);
    bundle.add(0, legacy, run(0, "native", 1_000))?;
    for (id, field, value) in [
        (6, "mode", json!(0o644)),
        (12, "capabilities", json!(["cap_net_bind_service=ep"])),
    ] {
        let mut candidate = run(id, "native", 1_000);
        candidate["observation"]["packages"][MAIN]["files"][FILE][field] = value;
        bundle.add(id, run(id, "legacy", 1_000), candidate)?;
    }
    let report = bundle.compare(&[])?;
    assert_verdict(&report, false, false);
    assert_difference(
        &report["pairs"][0],
        &format!("/observation/packages/{SOURCE}"),
    );
    for (index, field) in [(1, "mode"), (2, "capabilities")] {
        assert_difference(
            &report["pairs"][index],
            &format!("/observation/packages/{MAIN}/files/{FILE_POINTER}/{field}"),
        );
    }
    Ok(())
}

#[test]
fn exceptions_can_normalize_metadata_but_not_file_permissions() -> Result<()> {
    let mut bundle = Bundle::new()?;
    let mut candidate = run(0, "native", 1_000);
    candidate["observation"]["packages"][MAIN]["metadata"]["build_timestamp"] = json!(101);
    bundle.add(0, run(0, "legacy", 1_000), candidate)?;
    let path = format!("/observation/packages/{MAIN}/metadata/build_timestamp");
    assert_difference(&bundle.compare(&[])?["pairs"][0], &path);
    let exception = json!({
        "path": path,
        "reason": "fixture timestamp differs because the formats were exported separately",
        "expires": "2999-12-31",
        "legacy": 100,
        "candidate": 101,
    });
    let report = bundle.compare(&[exception])?;
    assert_verdict(&report, true, false);
    let normalized = &report["pairs"][0]["normalizations"][0];
    assert_eq!(normalized["path"], path, "{report}");
    assert_eq!(normalized["legacy"], 100, "{report}");
    assert_eq!(normalized["candidate"], 101, "{report}");

    let mut candidate = run(0, "native", 1_000);
    candidate["observation"]["packages"][MAIN]["files"][FILE]["mode"] = json!(0o644);
    bundle.write_candidate(0, candidate)?;
    let forbidden = json!({
        "path": format!("/observation/packages/{MAIN}/files/{FILE_POINTER}/mode"),
        "reason": "must not be allowed to hide permission changes",
        "expires": "2999-12-31",
        "legacy": 0o755,
        "candidate": 0o644,
    });
    let report = bundle.compare(&[forbidden])?;
    assert_verdict(&report, false, false);
    assert_error(&report["errors"], "allowlist");
    Ok(())
}

#[test]
fn rejects_unexplained_semantic_and_missing_statistics_differences() -> Result<()> {
    let mut bundle = Bundle::new()?;
    let mut candidate = run(0, "native", 1_000);
    candidate["observation"]["packages"][MAIN]["dependencies"] = json!(["surprise"]);
    bundle.add(0, run(0, "legacy", 1_000), candidate)?;
    let mut legacy = run(6, "legacy", 1_000);
    let mut candidate = run(6, "native", 1_000);
    for run in [&mut legacy, &mut candidate] {
        run["observation"]["statistics"]["build"] =
            json!({"unit": "ms", "value": null, "missing": true});
    }
    bundle.add(6, legacy, candidate)?;
    let report = bundle.compare(&[])?;
    assert_verdict(&report, false, false);
    assert_difference(
        &report["pairs"][0],
        &format!("/observation/packages/{MAIN}/dependencies"),
    );
    assert_pair_diagnostic(&report["pairs"][1], "build");
    Ok(())
}

#[test]
fn compares_verified_receipt_inventory_instead_of_receipt_bytes_or_input_ids() -> Result<()> {
    let mut bundle = Bundle::new()?;
    clean_pair(&mut bundle, 0, 1_000)?;
    let reordered = RECEIPT
        .lines()
        .rev()
        .map(|line| line.replacen("  ", "  ./", 1) + "\n")
        .collect::<String>();
    bundle.write_candidate_with_receipt(0, run(0, "native", 1_000), &reordered)?;
    assert_verdict(&bundle.compare(&[])?, true, false);

    let changed_source = reordered.replace(SOURCE_DIGEST, CHANGED_SOURCE_DIGEST);
    bundle.write_candidate_with_receipt(0, run(0, "native", 1_000), &changed_source)?;
    let report = bundle.compare(&[])?;
    assert_verdict(&report, false, false);
    assert_difference(&report["pairs"][0], "/input/snapshot/source~1patch.spec");
    Ok(())
}

#[test]
fn validates_output_metadata_by_result() -> Result<()> {
    let mut bundle = Bundle::new()?;
    let mut failed = run(2, "native", 1_000);
    failed["observation"]["buildenv"] = Value::Null;
    failed["observation"]["statistics"] = Value::Null;
    bundle.add(2, run(2, "legacy", 1_000), failed)?;
    clean_pair(&mut bundle, 3, 1_000)?;
    assert_verdict(&bundle.compare(&[])?, true, false);

    let cases = [
        (0, "buildenv", None),
        (6, "statistics", None),
        (8, "resources", None),
        (9, "statistics", None),
        (
            14,
            "buildenv",
            Some(json!("<buildinfo><bdep/></buildinfo>")),
        ),
        (
            20,
            "statistics",
            Some(json!({"build": {"unit": "ms", "value": 1_000, "missing": false}})),
        ),
    ];
    for (id, field, value) in &cases {
        let mut candidate = run(*id, "native", 1_000);
        let observation = candidate["observation"]
            .as_object_mut()
            .context("synthetic observation must be an object")?;
        if let Some(value) = value {
            observation.insert((*field).to_owned(), value.clone());
        } else {
            observation.remove(*field);
        }
        bundle.add(*id, run(*id, "legacy", 1_000), candidate)?;
    }
    let report = bundle.compare(&[])?;
    assert_verdict(&report, false, false);
    for (index, (_, field, _)) in cases.iter().enumerate() {
        assert_pair_diagnostic(&report["pairs"][index + 2], field);
    }
    Ok(())
}

#[test]
fn maps_legacy_protocol_codes_independently_of_tool_exit() -> Result<()> {
    let mut bundle = Bundle::new()?;
    clean_pair(&mut bundle, 3, 1_000)?;
    for (failed_id, retry_id, code) in [(2, 5, 3), (4, 11, 4)] {
        let mut legacy = run(failed_id, "legacy", 1_000);
        let mut candidate = run(failed_id, "native", 1_000);
        if code == 3 {
            // Raw tool exit 2 does not mean the legacy protocol reported unchanged.
            legacy["observation"]["result"]["tool_exit"] = json!(2);
            candidate["observation"]["result"]["tool_exit"] = json!(2);
        }
        bundle.add(failed_id, legacy, candidate)?;

        let mut legacy = run(retry_id, "legacy", 1_000);
        let mut candidate = run(retry_id, "native", 1_000);
        legacy["observation"]["result"]["legacy_code"] = json!(code);
        for run in [&mut legacy, &mut candidate] {
            run["observation"]["result"]["status"] = json!("retry");
        }
        bundle.add(retry_id, legacy, candidate)?;
    }
    assert_verdict(&bundle.compare(&[])?, true, false);

    let cases = [
        (0, 2, false, "succeeded"),
        (9, 0, false, "unchanged"),
        (8, 3, false, "failed"),
        (10, 4, false, "failed"),
        (17, 3, true, "retry"),
        (23, 4, true, "retry"),
    ];
    for (id, code, package_error, status) in cases {
        let mut legacy = run(id, "legacy", 1_000);
        let mut candidate = run(id, "native", 1_000);
        let result = &mut legacy["observation"]["result"];
        result["legacy_code"] = json!(code);
        result["package_error"] = json!(package_error);
        result["status"] = json!(status);
        candidate["observation"]["result"]["status"] = json!(status);
        bundle.add(id, legacy, candidate)?;
    }
    let report = bundle.compare(&[])?;
    assert_verdict(&report, false, false);
    for index in 0..cases.len() {
        assert_pair_diagnostic(&report["pairs"][index + 5], "legacy_code");
    }
    Ok(())
}

#[test]
fn legacy_same_result_marker_respects_format_and_rebuild_reason() -> Result<()> {
    for (format, code, reason, status, expected) in [
        ("apk", 0, None, "succeeded", None),
        ("apk", 0, None, "unchanged", Some("legacy_code")),
        ("rpm", 0, None, "unchanged", None),
        ("rpm", 0, None, "succeeded", Some("legacy_code")),
        ("rpm", 2, None, "unchanged", None),
        ("rpm", 0, Some("rebuild counter sync"), "succeeded", None),
        ("rpm", 2, Some("rebuild counter sync"), "succeeded", None),
        (
            "rpm",
            0,
            Some("rebuild counter sync"),
            "unchanged",
            Some("legacy_code"),
        ),
        (
            "rpm",
            2,
            Some("rebuild counter sync"),
            "unchanged",
            Some("legacy_code"),
        ),
    ] {
        let id = if status == "succeeded" { 0 } else { 3 };
        let mut legacy = run(id, "legacy", 1_000);
        let mut candidate = run(id, "native", 1_000);
        for run in [&mut legacy, &mut candidate] {
            run["format"] = json!(format);
            run["scenario"] = json!("dynamic_dependencies");
            if let Some(reason) = reason {
                run["input"]["reason"] = json!(reason);
            }
            if format == "apk" && status == "succeeded" {
                let packages = run["observation"]["packages"]
                    .as_object_mut()
                    .context("synthetic package inventory")?;
                let main = packages.remove(MAIN).context("synthetic main package")?;
                packages.insert("patch-1-r0.apk".to_owned(), main);
                run["observation"]["submission"]["artifacts"] = json!(["patch-1-r0.apk"]);
            }
            if code == 2 && reason.is_some() && status == "succeeded" {
                run["observation"]["result"]["tool_exit"] = json!(2);
            }
        }
        legacy["observation"]["result"]["legacy_code"] = json!(code);
        legacy["observation"]["result"]["same_result_marker"] = json!(true);
        let mut bundle = Bundle::new()?;
        bundle.add(id, legacy, candidate.clone())?;
        let report = bundle.compare(&[])?;
        assert_verdict(&report, expected.is_none(), false);
        if let Some(diagnostic) = expected {
            assert_pair_diagnostic(&report["pairs"][0], diagnostic);
        }
        if code == 0 && reason.is_some() && status == "succeeded" {
            // The counter-sync reason is a paired input, not a legacy-only waiver.
            candidate["input"]["reason"] = json!("ordinary rebuild");
            bundle.write_candidate(id, candidate)?;
            let report = bundle.compare(&[])?;
            assert_verdict(&report, false, false);
            assert_difference(&report["pairs"][0], "/input/reason");
        } else if code == 2 && reason.is_some() && status == "succeeded" {
            // The semantic exception must not hide different raw tool exits.
            candidate["observation"]["result"]["tool_exit"] = json!(0);
            bundle.write_candidate(id, candidate)?;
            let report = bundle.compare(&[])?;
            assert_verdict(&report, false, false);
            assert_difference(&report["pairs"][0], "/observation/result/tool_exit");
        }
    }
    Ok(())
}

#[test]
fn constrains_resource_limit_and_interruption_outcomes() -> Result<()> {
    let mut bundle = Bundle::new()?;
    clean_pair(&mut bundle, 4, 1_000)?;
    clean_pair(&mut bundle, 5, 1_000)?;
    assert_verdict(&bundle.compare(&[])?, true, false);

    for (id, scenario, result) in [
        (11, "resource_limit", "retry"),
        (17, "resource_limit", "cancelled"),
        (10, "interruption", "failed"),
    ] {
        let mut legacy = run(id, "legacy", 1_000);
        let mut candidate = run(id, "native", 1_000);
        for run in [&mut legacy, &mut candidate] {
            run["scenario"] = json!(scenario);
            run["observation"]["result"]["status"] = json!(result);
        }
        bundle.add(id, legacy, candidate)?;
    }
    let report = bundle.compare(&[])?;
    assert_verdict(&report, false, false);
    for index in 2..5 {
        assert_pair_diagnostic(&report["pairs"][index], "scenario");
    }
    Ok(())
}

#[test]
fn requires_thirty_unique_pairs_and_includes_exactly_ten_percent_p95() -> Result<()> {
    let mut bundle = Bundle::new()?;
    for id in 0..29 {
        clean_pair(&mut bundle, id, 1_100)?;
    }
    let report = bundle.compare(&[])?;
    assert_verdict(&report, true, false);
    assert_eq!(report["groups"][0]["valid_pairs"], 29, "{report}");

    // The worst sample is above the limit, but the 29th sample (nearest-rank p95) is not.
    clean_pair(&mut bundle, 29, 5_000)?;
    let report = bundle.compare(&[])?;
    assert_verdict(&report, true, true);
    let group = &report["groups"][0];
    let performance = &group["performance"][0];
    assert_eq!(group["valid_pairs"], 30, "{group}");
    assert_eq!(performance["within_p95_gate"], true, "{performance}");
    assert_eq!(
        performance["metrics"]["total_ms"]["candidate"]["p95"], 1_100,
        "{performance}"
    );

    // Move the p95 one millisecond over the limit while leaving the median unchanged.
    bundle.write_candidate(28, run(28, "native", 1_101))?;
    let report = bundle.compare(&[])?;
    assert_verdict(&report, true, false);
    let performance = &report["groups"][0]["performance"][0];
    assert_eq!(performance["within_p95_gate"], false, "{performance}");
    let percentiles = &performance["metrics"]["total_ms"]["candidate"];
    assert_eq!(percentiles, &json!({"p50": 1_100, "p95": 1_101}));
    Ok(())
}

#[test]
fn rejects_duplicate_pairs_even_when_reimported_under_new_paths() -> Result<()> {
    let mut bundle = Bundle::new()?;
    for id in 0..29 {
        clean_pair(&mut bundle, id, 1_000)?;
    }
    bundle.pairs.push(pair_reference("pair-0"));
    let report = bundle.compare(&[])?;
    assert_verdict(&report, false, false);
    assert_error(&report["pairs"][29]["errors"], "duplicate");

    bundle.pairs.pop();
    let mut legacy = run(0, "legacy", 1_000);
    let mut candidate = run(0, "native", 1_000);
    for run in [&mut legacy, &mut candidate] {
        run["run_id"] = json!(format!("reimported-{}", run["run_id"]));
        run["root_id"] = json!(format!("reimported-{}", run["root_id"]));
    }
    bundle.add(29, legacy, candidate)?;
    let report = bundle.compare(&[])?;
    assert_verdict(&report, false, false);
    assert_error(
        &report["pairs"][29]["errors"],
        "duplicate raw evidence fingerprint",
    );
    Ok(())
}

#[test]
fn does_not_pool_samples_across_rollout_groups() -> Result<()> {
    let mut bundle = Bundle::new()?;
    for id in 0..29 {
        clean_pair(&mut bundle, id, 1_000)?;
    }
    let mut legacy = run(29, "legacy", 1_000);
    let mut candidate = run(29, "native", 1_000);
    legacy["pool"] = json!("other-pool");
    candidate["pool"] = json!("other-pool");
    bundle.add(29, legacy, candidate)?;
    let report = bundle.compare(&[])?;
    assert_verdict(&report, true, false);
    let groups = report["groups"].as_array().context("rollout groups")?;
    assert_eq!(groups.len(), 2, "{report}");
    let counts: BTreeMap<_, _> = groups
        .iter()
        .map(|group| {
            let pool = group["key"]["pool"]
                .as_str()
                .context("rollout group pool")?;
            Ok((pool, &group["valid_pairs"]))
        })
        .collect::<Result<_>>()?;
    assert_eq!(counts["test-pool"], 29, "{report}");
    assert_eq!(counts["other-pool"], 1, "{report}");

    let mut candidate = run(29, "native", 1_000);
    candidate["input"]["worker_image"] = json!(format!("sha256:{SOURCE_DIGEST}"));
    write_run(
        &bundle.path().join("pair-29/legacy"),
        run(29, "legacy", 1_000),
    )?;
    bundle.write_candidate(29, candidate)?;
    let report = bundle.compare(&[])?;
    assert_verdict(&report, true, false);
    let groups = report["groups"].as_array().context("image groups")?;
    assert_eq!(groups.len(), 2, "{report}");
    assert!(
        groups
            .iter()
            .all(|group| group["key"]["pool"] == "test-pool"),
        "{report}"
    );
    Ok(())
}

#[test]
fn matching_unsafe_outcomes_still_veto_promotion() -> Result<()> {
    let mut bundle = Bundle::new()?;
    for id in 0..30 {
        clean_pair(&mut bundle, id, 1_000)?;
    }
    for (section, field, value, diagnostic) in [
        (
            "security",
            "violations",
            json!(["network policy violated"]),
            "security",
        ),
        ("submission", "status", json!("rejected"), "submission"),
        ("install", "offline", json!(false), "install"),
    ] {
        let mut legacy = run(30, "legacy", 1_000);
        let mut candidate = run(30, "native", 1_000);
        for run in [&mut legacy, &mut candidate] {
            run["observation"][section][field] = value.clone();
        }
        bundle.add(30, legacy, candidate)?;
        let report = bundle.compare(&[])?;
        assert_verdict(&report, false, false);
        assert_pair_diagnostic(&report["pairs"][30], diagnostic);
        bundle.pairs.pop();
    }
    Ok(())
}
