//! Synthetic, content-addressed replay fixtures; not live qualification evidence.

use std::{fs, io::Write as _};

use flate2::{Compression, write::GzEncoder};
use serde_json::{Value, json};

use super::*;

const RECIPE: &str = include_str!("../../../e2e/check/recipes/alpine/APKBUILD");
const SCRIPT: &str = include_str!("../../../e2e/check/recipes/run-check");
const ALPINE_BAD_DIGEST: &str = "\
>>> obsr-check-probe: Checking sha512sums...
sha512sum: WARNING: 1 computed checksum did NOT match
run-check: FAILED
abuild build failed: exit status: 1
";

fn file(dir: &Path, name: &str, bytes: impl AsRef<[u8]>) -> Result<Value> {
    let bytes = bytes.as_ref();
    fs::write(dir.join(name), bytes)?;
    Ok(json!({"name": name, "bytes": bytes.len(), "sha256": digest(bytes)}))
}

fn save(dir: &Path, name: &str, value: &Value) -> Result<Value> {
    file(dir, name, serde_json::to_vec(value)?)
}

fn digest(bytes: impl AsRef<[u8]>) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn log(dir: &Path, name: &str, id: &str, text: &str, process: bool) -> Result<Value> {
    Ok(json!({
        "id": id,
        "first_byte": 0,
        "end_byte": text.len(),
        "boundary": if process { "process_eof" } else { "terminal_log_eof" },
        "file": file(dir, name, text)?,
    }))
}

fn tar_gz(entries: &[(&str, &[u8])]) -> Result<Vec<u8>> {
    let mut archive = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    for &(name, bytes) in entries {
        let mut header = tar::Header::new_ustar();
        header.set_size(bytes.len().try_into()?);
        header.set_mode(0o755);
        archive.append_data(&mut header, name, bytes)?;
    }
    Ok(archive.into_inner()?.finish()?)
}

fn deb() -> Result<Vec<u8>> {
    let mut bytes = b"!<arch>\n".to_vec();
    let control = tar_gz(&[(
        "control",
        b"Package: obsr-check-a-ptest\nVersion: 1.0\nArchitecture: all\nMaintainer: OBSR\nDescription: Replay probe\n",
    )])?;
    let data = tar_gz(&[("opt/obsr-check-a/ptest/run-ptest", PTEST_PAYLOAD)])?;
    for (name, member) in [
        ("debian-binary", &b"2.0\n"[..]),
        ("control.tar.gz", &control[..]),
        ("data.tar.gz", &data[..]),
    ] {
        writeln!(
            bytes,
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`",
            0,
            0,
            0,
            100_644,
            member.len()
        )?;
        bytes.extend_from_slice(member);
        if member.len() % 2 != 0 {
            bytes.push(b'\n');
        }
    }
    Ok(bytes)
}

fn cell(format: &str, version: &str, mode: &str, wave: &str, cache: &str) -> BuildCell {
    BuildCell {
        format: format.into(),
        version: version.into(),
        arch: "x86_64".into(),
        backend: "podman".into(),
        mode: mode.into(),
        wave: wave.into(),
        cache: cache.into(),
    }
}

fn cell_dir(root: &Path, cell: &BuildCell) -> Result<std::path::PathBuf> {
    let dir = root.join("builds").join(cell.id());
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn alpine_inputs(dir: &Path, case: &str) -> Result<Vec<Value>> {
    let root = case.starts_with("checkroot-");
    let result = if matches!(case, "enabled-pass" | "checkroot-pass") {
        "pass"
    } else {
        "fail"
    };
    let script = SCRIPT
        .replace("@ROOT@", if root { "root" } else { "nonroot" })
        .replace("@RESULT@", result);
    let mut recipe = RECIPE.replace("@OPTIONS@", if root { "checkroot" } else { "" });
    if case == "no-test" {
        let start = recipe.find("# BEGIN CHECK").context("recipe check start")?;
        let end = recipe.find("# END CHECK\n").context("recipe check end")?;
        recipe.replace_range(start..end + "# END CHECK\n".len(), "");
    }
    let script = if case == "bad-digest" {
        script + "\n# wrong source digest\n"
    } else {
        script
    };
    Ok(vec![
        file(dir, "APKBUILD", recipe)?,
        file(dir, PROBE, PAYLOAD)?,
        file(dir, "run-check", script)?,
    ])
}

fn alpine(root: &Path, cell: &BuildCell) -> Result<Value> {
    let dir = cell_dir(root, cell)?;
    let apk = tar_gz(&[
        (".PKGINFO", b"pkgname = obsr-check-probe\npkgver = 1.0-r1\n"),
        ("usr/bin/obsr-check-probe", PAYLOAD),
    ])?;
    // (case, frozen policy, log, CLI flags)
    let plans: [(_, _, _, &[_]); 16] = [
        ("enabled-fail", true, "fail", &[]),
        ("disabled", false, "skip", &[]),
        ("enabled-pass", true, "pass", &[]),
        ("no-test", true, "skip", &[]),
        ("bad-digest", false, "digest", &[]),
        ("checkroot-fail", true, "fail", &[]),
        ("checkroot-disabled", false, "skip", &[]),
        ("checkroot-pass", true, "pass", &[]),
        ("override-off", true, "skip", &["--nocheck"]),
        ("follow-after-override-off", true, "fail", &[]),
        ("override-on", false, "fail", &["--check"]),
        ("follow-after-override-on", false, "skip", &[]),
        ("offline", false, "skip", &["--offline"]),
        ("online-unavailable", false, "unreachable", &[]),
        (
            "conflicting-flags",
            false,
            "conflict",
            &["--check", "--nocheck"],
        ),
        (
            "legacy-disabled",
            false,
            "legacy",
            &["--engine", "legacy", "--nocheck"],
        ),
    ];
    let mut evidence = json!({
        "cell": cell.id(), "project": "Replay:Alpine", "repository": "target",
        "tool_version": cell.version, "attempts": [],
    });
    let mut attempts = Vec::new();
    for (case, frozen, marker, flags) in plans {
        let path = dir.join(case);
        fs::create_dir(&path)?;
        let id = format!("alpine-{case}");
        let rejected = matches!(marker, "unreachable" | "conflict" | "legacy");
        let success = matches!(marker, "skip" | "pass");
        let effective = flags.contains(&"--check") || (frozen && !flags.contains(&"--nocheck"));
        let policy = if effective { "enabled" } else { "disabled" };
        let action = if effective {
            "obsr_check-tool-decides"
        } else {
            "skip-obsr_check"
        };
        let source = match case {
            "offline" => "offline lock",
            "override-on" | "override-off" => "override",
            _ => "online buildinfo",
        };
        let mut text = if rejected {
            match marker {
                "unreachable" => "error sending request: Connection refused\n",
                "conflict" => "--check cannot be used with --nocheck\n",
                _ => "--engine legacy has been retired; use --engine native\n",
            }
            .to_owned()
        } else {
            format!("Recipe checks: {effective} ({source})\n")
        };
        if marker == "digest" {
            text.push_str(ALPINE_BAD_DIGEST);
        } else if !rejected {
            text.push_str(&format!(
                "recipe_checks={policy} format=alpine action={action}\n"
            ));
            if matches!(marker, "pass" | "fail") {
                let uid = if case.starts_with("checkroot-") {
                    "0"
                } else {
                    "nonroot"
                };
                let verdict = if success { PASS } else { FAIL };
                text.push_str(&format!(
                    "OBSR_CHECK_POLICY_UID={uid}\n{ENTER}\n{verdict}\n"
                ));
            }
        }
        let artifacts = if success {
            vec![json!({
                "file": file(&path, "obsr-check-probe-1.0-r1.apk", &apk)?,
                "payload": file(&path, "probe.payload", PAYLOAD)?,
            })]
        } else {
            Vec::new()
        };
        let buildinfo = if rejected {
            Value::Null
        } else {
            let check = u8::from(frozen);
            file(
                &path,
                "buildinfo.xml",
                format!(
                    "<buildinfo project=\"Replay:Alpine\" repository=\"target\" package=\"{PROBE}\" arch=\"x86_64\"><check>{check}</check></buildinfo>"
                ),
            )?
        };
        if case.starts_with("override-") {
            evidence[case.replace('-', "_")] = json!({
                "meta": {
                    "before": file(&path, "before.xml", "<package/>")?,
                    "after": file(&path, "after.xml", "<package/>")?,
                },
                "local_settings": {
                    "before": file(&path, "before.conf", "default_repository=target\n")?,
                    "after": file(&path, "after.conf", "default_repository=target\n")?,
                },
            });
        }
        let mut command = vec!["osc", "build", "target", "x86_64", "APKBUILD"];
        command.extend_from_slice(flags);
        attempts.push(json!({
            "case": case, "id": id, "arch": "x86_64",
            "backend": (!rejected).then_some("podman"),
            "outcome": if rejected { "rejected" } else if success { "succeeded" } else { "failed" },
            "log": log(&path, "process.log", &id, &text, true)?,
            "inputs": if rejected { Vec::new() } else { alpine_inputs(&path, case)? },
            "artifacts": artifacts, "buildinfo": buildinfo, "command": command,
        }));
    }
    evidence["attempts"] = json!(attempts);
    save(&dir, "evidence.json", &evidence)?;
    Ok(evidence)
}

const ROOT: &str = ROOT_UNIT;
const REPORT: &str = "do_obsr_report";
const CHECK: &str = "do_check";
const PTEST: &str = "do_ptest";
const QA: &str = "do_package_qa";
const DEPLOY: &str = "do_deploy";
const TEST: &str = "do_test";
const WRITE: &str = "do_package_write_deb";

fn key(unit: &str, task: &str) -> Value {
    json!({"unit": unit, "task": task})
}

fn task_hash(id: &str, unit: &str, name: &str) -> String {
    digest(format!("{id}:{unit}:{name}"))
}

fn yocto_queue(
    dir: &Path,
    id: &str,
    case: &str,
    disabled: &[&str],
    native: bool,
    warm: bool,
) -> Result<(Value, String, String)> {
    let tasks: [(_, _, &[_]); 11] = [
        (
            ROOT,
            REPORT,
            &[(ROOT, DEPLOY), (A, REPORT), (NATIVE, REPORT), (B, REPORT)],
        ),
        (ROOT, DEPLOY, &[]),
        (A, REPORT, &[(A, CHECK), (A, PTEST), (A, QA), (A, WRITE)]),
        (A, CHECK, &[]),
        (A, PTEST, &[]),
        (A, QA, &[(A, CHECK), (A, PTEST)]),
        (A, WRITE, &[]),
        (NATIVE, REPORT, &[(NATIVE, CHECK), (NATIVE, PTEST)]),
        (NATIVE, CHECK, &[]),
        (NATIVE, PTEST, &[]),
        (B, REPORT, &[(B, TEST)]),
    ];
    let mut rows = Vec::new();
    let mut cache = Vec::new();
    let mut hashes = BTreeMap::new();
    let mut job = String::from("BitBake runqueue started\n");
    for (unit, name, deps) in tasks.into_iter().chain([(B, TEST, &[][..])]) {
        let unihash = task_hash(id, unit, name);
        if unit == ROOT {
            hashes.insert(name, unihash.clone());
        }
        let skipped = disabled.contains(&unit) && matches!(name, CHECK | PTEST | TEST);
        let failed = unit == A
            && ((name == CHECK && case == "manual-fail") || (name == QA && case == "bad-qa"));
        let mut output = Value::Null;
        let result = if skipped {
            if native {
                "native_noexec"
            } else {
                job.push_str(&format!(
                    "OBSR check policy: [{unit}:{name}] skipped_by_policy\n"
                ));
                "policy_skip"
            }
        } else if warm && (unit, name) == (ROOT, DEPLOY) {
            cache.push(json!({
                "key": key(unit, name), "unihash": unihash,
                "request": format!("/sstate/{unihash}.tgz"), "response": 200,
            }));
            "setscene"
        } else {
            let pn = if unit == NATIVE {
                "obsr-check-a-native"
            } else {
                unit
            };
            let text = match name {
                CHECK => format!(
                    "OBSR_YOCTO_PRE {pn}\nOBSR_YOCTO_ENTER {pn}\nOBSR_YOCTO_{} {pn}\n",
                    if failed { "FAIL" } else { "POST" }
                ),
                PTEST => format!("OBSR_YOCTO_PTEST_EXEC {pn}\n"),
                TEST => format!("OBSR_YOCTO_ENTER {pn}\n"),
                QA if failed => format!("ERROR: OBSR_YOCTO_BAD_QA {pn}\n"),
                _ => String::new(),
            };
            if !text.is_empty() {
                output = log(dir, &format!("task-{}.log", rows.len()), id, &text, true)?;
                job.push_str(&text);
            }
            if failed { "failed" } else { "executed" }
        };
        rows.push(json!({
            "key": key(unit, name), "logical": if unit == NATIVE { A } else { unit },
            "deps": deps.iter().map(|(u, n)| key(u, n)).collect::<Vec<_>>(),
            "taskhash": digest(&unihash), "unihash": unihash,
            "result": result, "output": output,
        }));
    }
    let signature = digest(serde_json::to_vec(&hashes.into_iter().collect::<Vec<_>>())?);
    Ok((
        save(
            dir,
            "queue.json",
            &json!({"id": id, "tasks": rows, "cache": cache}),
        )?,
        signature,
        job,
    ))
}

fn yocto(root: &Path, cell: &BuildCell) -> Result<Value> {
    let dir = cell_dir(root, cell)?;
    let package = deb()?;
    let warm = cell.cache == "warm";
    let mut attempts = Vec::new();
    let mut baseline = None;
    let plans: [(_, &[_], _, _, _); 7] = [
        ("a-disabled", &[A, NATIVE], "qa-a-fail.inc", true, None),
        ("b-disabled", &[B], "qa-b-fail.inc", true, None),
        ("enabled-pass", &[], "qa-base.inc", true, None),
        ("manual-fail", &[], "qa-a-fail.inc", false, None),
        ("bad-qa", &[A, NATIVE], "qa-bad-qa.inc", false, None),
        (
            "explicit-conflict",
            &[A],
            "qa-base.inc",
            false,
            Some((
                "virtual/obsr-policy-a:check",
                "check policy conflicts with explicitly requested obsr-check-a:do_check",
            )),
        ),
        (
            "output-conflict",
            &[PRODUCER],
            "qa-base.inc",
            false,
            Some((
                "obsr-check-artifact:deploy",
                "check policy cannot skip output-producing obsr-check-artifact:do_check",
            )),
        ),
    ];
    for (case, disabled, fragment, success, conflict) in plans {
        let scope = dir.join(case);
        fs::create_dir(&scope)?;
        let id = format!("{}-{case}", cell.cache);
        let mut inputs = vec![
            file(
                &scope,
                "qa-base.inc",
                include_bytes!("../../../e2e/check/recipes/yocto/conf/qa-base.inc"),
            )?,
            file(&scope, "run-ptest", PTEST_PAYLOAD)?,
        ];
        let config: Option<&[u8]> = match fragment {
            "qa-a-fail.inc" => Some(include_bytes!(
                "../../../e2e/check/recipes/yocto/conf/qa-a-fail.inc"
            )),
            "qa-b-fail.inc" => Some(include_bytes!(
                "../../../e2e/check/recipes/yocto/conf/qa-b-fail.inc"
            )),
            "qa-bad-qa.inc" => Some(include_bytes!(
                "../../../e2e/check/recipes/yocto/conf/qa-bad-qa.inc"
            )),
            _ => None,
        };
        if let Some(config) = config {
            inputs.push(file(&scope, fragment, config)?);
        }
        let frozen = save(
            &scope,
            "frozen.json",
            &json!({
                "mode": "precise", "units": [ROOT], "check_disabled_units": disabled,
                "targets": [conflict.map_or("obsr-check-root:obsr_report", |(target, _)| target)],
                "ignore_sstate": if case == "manual-fail" { &[ROOT][..] } else { &[] },
            }),
        )?;
        let mut native = Value::Null;
        let mut artifacts = Vec::new();
        let (queue, receipt, output) = if let Some((_, diagnostic)) = conflict {
            (Value::Null, Value::Null, diagnostic.into())
        } else {
            let (queue, signature, output) = yocto_queue(&scope, &id, case, disabled, false, warm)?;
            let status = if success {
                json!({"code": "succeeded", "actual_signature": signature})
            } else {
                json!({"code": "blocked", "dependency": A})
            };
            let mut deployments = Vec::new();
            if success {
                let data = file(
                    &scope,
                    "obsr-check-root.txt",
                    b"obsr-check-root deployment\n",
                )?;
                let ptest = file(&scope, "obsr-check-a-ptest_1.0_all.deb", &package)?;
                artifacts.push(json!({"file": data, "payload": null}));
                artifacts.push(json!({"file": ptest,
                                      "payload": file(&scope, "ptest.payload", PTEST_PAYLOAD)?}));
                deployments.push(json!({
                    "unit": ROOT, "path": "deploy/obsr-check-root.txt",
                    "sha256": data["sha256"], "size": data["bytes"],
                }));
                if case == "a-disabled" {
                    baseline = Some((id.clone(), signature, data["sha256"].clone()));
                }
                let control = scope.join("native");
                fs::create_dir(&control)?;
                let native_id = format!("native-{id}");
                let (queue, _, output) =
                    yocto_queue(&control, &native_id, case, disabled, true, warm)?;
                native = json!({
                    "id": native_id, "command": ["bitbake", "obsr-check-root:obsr_report"],
                    "log": log(&control, "process.log", &native_id, &output, true)?, "queue": queue,
                });
            }
            let receipt = save(
                &scope,
                "receipt.json",
                &json!({
                    "schema_version": 1, "units": [{"unit": ROOT, "status": status}],
                    "artifacts": deployments,
                }),
            )?;
            (queue, receipt, output)
        };
        attempts.push(json!({
            "attempt": {
                "case": case, "id": id, "arch": "x86_64", "backend": "podman",
                "outcome": if success { "succeeded" } else { "failed" },
                "log": log(&scope, "job.log", &id, &output, false)?,
                "inputs": inputs, "artifacts": artifacts, "buildinfo": null, "command": null,
            },
            "frozen": frozen, "queue": queue, "receipt": receipt, "native": native,
        }));
    }
    let (source, signature, artifact) = baseline.context("fixture baseline")?;
    let toggle = dir.join("toggle");
    fs::create_dir(&toggle)?;
    let mut state = json!({
        "check_enabled": false, "jobs": [source], "plan_sha256": digest("plan"),
        "successful_signatures": {"obsr-check-root": signature},
        "artifacts": {"obsr-check-root.txt": artifact}, "publications": ["publish-1"],
    });
    let before = save(&toggle, "before.json", &state)?;
    state["check_enabled"] = json!(true);
    let after = save(&toggle, "after.json", &state)?;
    let evidence = json!({
        "cell": cell.id(), "bitbake_version": "2.0.5", "attempts": attempts,
        "toggle": {
            "source_job": source, "rebuild_job": format!("{}-manual-fail", cell.cache),
            "change_event": 30, "consumed_event": 30, "quick_event": 31, "full_event": 31,
            "before": before, "after": after,
        },
    });
    save(&dir, "evidence.json", &evidence)?;
    Ok(evidence)
}

#[test]
fn source_integrity_diagnostics_identify_the_format_and_fixture_source() {
    let debian = cell("debian", "13", "server", "none", "none");
    for algorithm in ["MD5", "SHA-1", "SHA-256"] {
        let diagnostic = format!(
            "worker: verifying Debian artifact {DEBIAN_ARCHIVE}: declared {algorithm} does not match"
        );
        assert!(source_digest_failure(&debian, &diagnostic, &[]));
    }
    let size = format!(
        "verifying Debian artifact {DEBIAN_ARCHIVE}: declared size does not match file size"
    );
    assert!(!source_digest_failure(&debian, &size, &[]));
    let wrong_archive = format!(
        "unpacking {DEBIAN_ARCHIVE}\nverifying Debian artifact other.tar.xz: declared MD5 does not match"
    );
    assert!(!source_digest_failure(&debian, &wrong_archive, &[]));

    let rpm = cell("rpm", "42", "server", "none", "none");
    let server = concat!(
        "obsr-worker: input preparation failed: ",
        "source file MD5 differs from the input manifest\n",
    );
    assert!(source_digest_failure(&rpm, server, &[]));
    assert!(!source_digest_failure(
        &rpm,
        "obsr-worker: input preparation failed: source file length differs from the input manifest",
        &[],
    ));
    let local = cell("rpm", "42", "local", "none", "none");
    assert!(source_digest_failure(
        &local,
        "builder: source 2 MD5 mismatch",
        &[],
    ));
    let input = EvidenceFile {
        name: "run-check".into(),
        bytes: 1,
        sha256: digest("x"),
    };
    assert!(source_digest_failure(
        &local,
        "source run-check MD5 mismatch",
        std::slice::from_ref(&input),
    ));
    assert!(!source_digest_failure(
        &local,
        "source unrelated.rpm MD5 mismatch",
        &[input],
    ));
    assert!(!source_digest_failure(&local, server, &[]));
    assert!(!source_digest_failure(
        &local,
        "local input size or SHA-256 changed",
        &[],
    ));

    let arch = cell("arch", "rolling", "local", "none", "none");
    let makepkg = "\
==> Validating source files with sha256sums...
    obsr-check-probe ... Passed
    run-check ... FAILED
==> ERROR: One or more files did not pass the validity check!
makepkg --nobuild failed: exit status: 1
";
    assert!(source_digest_failure(&arch, makepkg, &[]));
    assert!(!source_digest_failure(
        &arch,
        &makepkg
            .replace("obsr-check-probe ... Passed", "obsr-check-probe ... FAILED")
            .replace("run-check ... FAILED", "run-check ... Passed"),
        &[],
    ));
    assert!(!source_digest_failure(
        &arch,
        "==> ERROR: One or more files did not pass the validity check!\n==> ERROR: run-check failed in build()",
        &[],
    ));

    let alpine = cell("alpine", "3.22", "local", "none", "none");
    assert!(source_digest_failure(&alpine, ALPINE_BAD_DIGEST, &[]));
    assert!(source_digest_failure(
        &alpine,
        "obsr-check-probe: OK\nrun-check: FAILED\nsha512sum: WARNING: 1 of 1 computed checksums did NOT match",
        &[],
    ));
    assert!(!source_digest_failure(
        &alpine,
        "sha512sum: run-check: No such file or directory\nrun-check: FAILED open or read",
        &[],
    ));
    assert!(!source_digest_failure(
        &alpine,
        "WARNING: run-check checksum mismatch in an unrelated dependency build\nabuild build failed: exit status: 1",
        &[],
    ));
}

#[test]
fn debian_bad_digest_declaration_preserves_the_archive_entry() -> Result<()> {
    let actual = digest("the original source archive");
    let altered = digest("different bytes");
    let expected = format!(
        "Format: 3.0 (native)\nChecksums-Sha256:\n {actual} 146 {DEBIAN_ARCHIVE}\nFiles:\n abcd 146 {DEBIAN_ARCHIVE}\n"
    );
    let changed = expected.replace(&actual, &altered);
    debian_digest_declaration(&expected, &changed, &actual)?;
    assert!(debian_digest_declaration(&expected, &expected, &actual).is_err());
    assert!(debian_digest_declaration(&expected, &changed.replace("146", "147"), &actual).is_err());
    assert!(
        debian_digest_declaration(&expected, &changed.replace("abcd", "a000"), &actual).is_err()
    );
    assert!(debian_digest_declaration(&expected, &changed, &altered).is_err());
    Ok(())
}

#[test]
fn replays_ordinary_local_attempts_and_rejects_cross_case_log_attribution() -> Result<()> {
    let root = tempfile::tempdir()?;
    let cell = cell("alpine", "3.21", "local", "none", "none");
    let dir = cell_dir(root.path(), &cell)?;
    let mut evidence = alpine(root.path(), &cell)?;
    let scope = Scope {
        root: root.path(),
        dir: format!("builds/{}", cell.id()),
    };
    verify_ordinary(&scope, &cell, &mut BTreeSet::new())?;

    evidence["attempts"][10]["log"]["id"] = json!("alpine-override-off");
    save(&dir, "evidence.json", &evidence)?;
    let error = verify_ordinary(&scope, &cell, &mut BTreeSet::new())
        .expect_err("an intact log cannot be attributed to a different case");
    assert!(format!("{error:#}").contains("misattributed or incomplete log"));
    Ok(())
}

#[test]
fn replays_yocto_native_and_scheduler_comparisons_and_rejects_an_added_job() -> Result<()> {
    let root = tempfile::tempdir()?;
    for cache in ["cold", "warm"] {
        let cell = cell("yocto", "kirkstone", "server", "precise", cache);
        let mut evidence = yocto(root.path(), &cell)?;
        let scope = Scope {
            root: root.path(),
            dir: format!("builds/{}", cell.id()),
        };
        verify_yocto(&scope, &cell, &mut BTreeSet::new())?;

        let path = root.path().join(&scope.dir);
        let toggle = path.join("toggle");
        let mut after: Value = serde_json::from_slice(&fs::read(toggle.join("after.json"))?)?;
        after["jobs"]
            .as_array_mut()
            .context("fixture jobs")?
            .push(json!("unasked-rebuild"));
        evidence["toggle"]["after"] = save(&toggle, "after.json", &after)?;
        save(&path, "evidence.json", &evidence)?;
        let error = verify_yocto(&scope, &cell, &mut BTreeSet::new())
            .expect_err("policy-only toggle cannot create another job");
        assert!(format!("{error:#}").contains("policy-only change altered jobs"));
    }
    Ok(())
}
