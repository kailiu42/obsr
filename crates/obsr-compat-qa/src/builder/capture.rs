//! Seal raw run exports without executing anything from the evidence directory.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

use super::compare;

pub(super) fn seal(runs: &Path, out: &Path) -> Result<()> {
    let name = out
        .file_name()
        .context("output must name a new directory")?;
    let parent = out.parent().unwrap_or_else(|| Path::new("."));
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    fs::create_dir_all(parent)?;
    ensure!(
        fs::symlink_metadata(out).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
        "output already exists or cannot be checked: {}",
        out.display()
    );
    let stage = tempfile::tempdir_in(parent)?;
    let bundle = stage.path().join(name);
    fs::create_dir(&bundle)?;
    let mut pairs = Vec::new();
    for format in ["rpm", "deb", "arch", "apk"] {
        let input = runs.join(format);
        ensure!(
            input.symlink_metadata()?.is_dir(),
            "expected a run directory: {}",
            input.display()
        );
        seal_run(&input, &bundle.join(format), format)
            .with_context(|| format!("capture {}", input.display()))?;
        let path = format!("{format}/run.json");
        pairs.push(json!({"legacy": path, "candidate": path}));
    }
    write_json(
        &bundle.join("bundle.json"),
        &json!({"schema_version": 1, "pairs": pairs}),
    )?;
    compare::verify_bundle(&bundle)?;
    // Rename the complete, verified directory only after all four runs succeeded.
    fs::rename(&bundle, out).with_context(|| format!("publish {}", out.display()))
}

fn seal_run(input: &Path, output: &Path, format: &str) -> Result<()> {
    fs::create_dir(output)?;
    let mut checksums = BTreeMap::new();
    copy_evidence(input, output, Path::new(""), &mut checksums)?;
    let provenance: Value = read_json(output, "provenance.json")?;
    let mut run = match provenance {
        Value::Object(fields) => fields,
        _ => bail!("provenance.json must be an object"),
    };
    ensure!(
        run.get("engine") == Some(&json!("legacy")),
        "not a legacy run"
    );
    ensure!(
        run.get("format") == Some(&json!(format)),
        "wrong package format"
    );
    ensure!(
        !run.contains_key("observation") && !run.contains_key("evidence"),
        "provenance cannot override sealed fields"
    );
    verify_inputs(output, &run, &checksums)?;
    let observation: Value = read_json(output, "observation.json")?;
    ensure!(
        observation
            .pointer("/install/status")
            .and_then(Value::as_str)
            == Some("passed"),
        "baseline installation must pass"
    );
    run.insert("observation".to_owned(), observation);
    run.insert("evidence".to_owned(), serde_json::to_value(checksums)?);
    write_json(&output.join("run.json"), &Value::Object(run))
}

fn verify_inputs(
    root: &Path,
    provenance: &serde_json::Map<String, Value>,
    checksums: &BTreeMap<String, String>,
) -> Result<()> {
    let input = provenance
        .get("input")
        .and_then(Value::as_object)
        .context("missing input provenance")?;
    let image = input
        .get("worker_image")
        .and_then(Value::as_str)
        .context("missing worker image digest")?;
    ensure!(
        image.strip_prefix("sha256:").is_some_and(valid_digest),
        "worker image must be pinned by digest"
    );
    let locked = input.get("receipt").and_then(Value::as_str);
    ensure!(locked == Some("input.sha256"), "missing input receipt");
    ensure!(
        input.get("receipt_sha256").and_then(Value::as_str)
            == checksums.get("input.sha256").map(String::as_str),
        "input receipt digest does not match"
    );
    for file in [
        "worker-toolchain.txt",
        "worker-tools.sha256",
        "worker-image.json",
    ] {
        ensure!(checksums.contains_key(file), "missing {file}");
    }
    let measured: Value = read_json(root, "worker-image.json")?;
    ensure!(
        measured.get("digest").and_then(Value::as_str) == Some(image)
            && measured.get("arch") == provenance.get("arch")
            && measured.get("build") == provenance.get("engine_version")
            && measured
                .get("build_mkbaselibs")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            && measured
                .get("patch_sha256")
                .and_then(Value::as_str)
                .is_some_and(valid_digest),
        "image receipt does not identify the recorded worker and patch"
    );
    let manifest = fs::read_to_string(root.join("input.sha256"))?;
    let mut entries = BTreeMap::new();
    for line in manifest.lines() {
        let (digest, path) = line
            .split_once("  ")
            .context("invalid input manifest line")?;
        let key = format!("inputs/{path}");
        ensure!(
            checksums.get(&key).is_some_and(|actual| actual == digest),
            "snapshot missing or differs from receipt: {path}"
        );
        ensure!(
            entries.insert(path, digest).is_none(),
            "duplicate input {path}"
        );
    }
    ensure!(
        entries.len()
            == checksums
                .keys()
                .filter(|key| key.starts_with("inputs/"))
                .count()
            && ["build.conf", "rpmlist", "recipe"]
                .iter()
                .all(|path| entries.contains_key(path))
            && entries.keys().any(|path| path.starts_with("packages/"))
            && entries.keys().any(|path| path.starts_with("source/")),
        "snapshot does not match the complete source and dependency inventory"
    );
    Ok(())
}

fn copy_evidence(
    input: &Path,
    output: &Path,
    relative: &Path,
    checksums: &mut BTreeMap<String, String>,
) -> Result<()> {
    for entry in fs::read_dir(input.join(relative))? {
        let entry = entry?;
        let path = relative.join(entry.file_name());
        let kind = entry.file_type()?;
        let destination = output.join(&path);
        if kind.is_dir() {
            fs::create_dir(&destination)?;
            copy_evidence(input, output, &path, checksums)?;
        } else {
            ensure!(
                kind.is_file() && path != Path::new("run.json"),
                "not a raw evidence file: {}",
                path.display()
            );
            let name = path.to_str().context("evidence path must be UTF-8")?;
            fs::copy(entry.path(), &destination)?;
            checksums.insert(name.to_owned(), sha256(File::open(destination)?)?);
        }
    }
    Ok(())
}

fn sha256(file: File) -> Result<String> {
    let result = Command::new("sha256sum")
        .stdin(Stdio::from(file))
        .output()
        .context("run sha256sum")?;
    ensure!(
        result.status.success(),
        "sha256sum failed: {}",
        result.status
    );
    let text = String::from_utf8(result.stdout)?;
    let (digest, _) = text.split_once(' ').context("invalid sha256sum output")?;
    ensure!(valid_digest(digest), "invalid SHA-256 digest");
    Ok(digest.to_owned())
}

fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn write_json(path: &Path, value: &Value) -> Result<()> {
    serde_json::to_writer_pretty(File::create_new(path)?, value)?;
    Ok(())
}

fn read_json(directory: &Path, name: &str) -> Result<Value> {
    let file = File::open(directory.join(name)).with_context(|| format!("missing {name}"))?;
    serde_json::from_reader(file).with_context(|| format!("invalid {name}"))
}
