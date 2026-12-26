//! Seal raw run exports without executing anything from the evidence directory.

use std::fs::{self, File};
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

use super::compare;
use super::receipt::{self, Inventory};

pub(super) fn seal(runs: &Path, out: &Path) -> Result<()> {
    let stage = stage_for(runs, out)?;
    let bundle = stage.path().join("bundle");
    fs::create_dir(&bundle)?;
    let mut pairs = Vec::new();
    for format in ["rpm", "deb", "arch", "apk"] {
        let input = runs.join(format);
        ensure!(
            input.symlink_metadata()?.is_dir(),
            "expected a run directory: {}",
            input.display()
        );
        seal_baseline(&input, &bundle.join(format), format)
            .with_context(|| format!("capture {}", input.display()))?;
        let path = format!("{format}/run.json");
        pairs.push(json!({"legacy": path, "candidate": path}));
    }
    write_json(
        &bundle.join("bundle.json"),
        &json!({"schema_version": 1, "pairs": pairs}),
    )?;
    compare::verify_bundle(&bundle)?;
    fs::rename(&bundle, out).with_context(|| format!("publish {}", out.display()))
}

pub(super) fn publish_run(input: &Path, out: &Path) -> Result<()> {
    ensure!(
        input.symlink_metadata()?.is_dir(),
        "expected a raw run directory"
    );
    let stage = stage_for(input, out)?;
    let run = stage.path().join("run");
    fs::create_dir(&run)?;
    let mut checksums = Inventory::new();
    collect_evidence(input, Some(&run), Path::new(""), &mut checksums)?;
    seal_measured(&run, &checksums)?;
    fs::rename(run, out).with_context(|| format!("publish {}", out.display()))
}

/// Seal a controller-owned staging directory before exposing it to consumers.
pub(super) fn seal_staged_run(run: &Path) -> Result<()> {
    let mut checksums = Inventory::new();
    collect_evidence(run, None, Path::new(""), &mut checksums)?;
    seal_measured(run, &checksums)
}

fn seal_measured(run: &Path, checksums: &Inventory) -> Result<()> {
    let provenance = read_json(run, "provenance.json")?;
    let observation = read_json(run, "observation.json")?;
    write_run(run, provenance, observation, checksums)?;
    compare::verify_run(run)
}

fn stage_for(input: &Path, out: &Path) -> Result<tempfile::TempDir> {
    out.file_name()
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
    ensure!(
        !parent.canonicalize()?.starts_with(input.canonicalize()?),
        "output cannot be inside the input evidence tree"
    );
    Ok(tempfile::tempdir_in(parent)?)
}

fn seal_baseline(input: &Path, output: &Path, format: &str) -> Result<()> {
    fs::create_dir(output)?;
    let mut checksums = Inventory::new();
    collect_evidence(input, Some(output), Path::new(""), &mut checksums)?;
    let provenance: Value = read_json(output, "provenance.json")?;
    ensure!(
        provenance.get("engine") == Some(&json!("legacy")),
        "not a legacy run"
    );
    ensure!(
        provenance.get("format") == Some(&json!(format)),
        "wrong package format"
    );
    verify_inputs(
        output,
        provenance.as_object().context("invalid provenance")?,
        &checksums,
    )?;
    let observation: Value = read_json(output, "observation.json")?;
    ensure!(
        observation
            .pointer("/install/status")
            .and_then(Value::as_str)
            == Some("passed"),
        "baseline installation must pass"
    );
    write_run(output, provenance, observation, &checksums)
}

fn write_run(
    output: &Path,
    provenance: Value,
    observation: Value,
    checksums: &Inventory,
) -> Result<()> {
    let Value::Object(mut run) = provenance else {
        bail!("provenance.json must be an object");
    };
    ensure!(
        !run.contains_key("observation") && !run.contains_key("evidence"),
        "provenance cannot override sealed fields"
    );
    run.insert("observation".to_owned(), observation);
    run.insert("evidence".to_owned(), serde_json::to_value(checksums)?);
    write_json(&output.join("run.json"), &Value::Object(run))
}

fn verify_inputs(
    root: &Path,
    provenance: &serde_json::Map<String, Value>,
    checksums: &Inventory,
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
    let locked = input
        .get("receipt")
        .and_then(Value::as_str)
        .filter(|path| *path == "input.sha256")
        .context("missing input receipt")?;
    let receipt_digest = checksums.get(locked).context("missing input receipt")?;
    ensure!(
        input.get("receipt_sha256").and_then(Value::as_str) == Some(receipt_digest.as_str()),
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
    let entries = receipt::read(&root.join(locked))?;
    for (path, digest) in &entries {
        let key = format!("inputs/{path}");
        ensure!(
            checksums.get(&key) == Some(digest),
            "snapshot missing or differs from receipt: {path}"
        );
    }
    ensure!(
        entries.len()
            == checksums
                .keys()
                .filter(|key| key.starts_with("inputs/"))
                .count(),
        "snapshot does not match the complete source and dependency inventory"
    );
    Ok(())
}

fn collect_evidence(
    input: &Path,
    output: Option<&Path>,
    relative: &Path,
    checksums: &mut Inventory,
) -> Result<()> {
    for entry in fs::read_dir(input.join(relative))? {
        let entry = entry?;
        let path = relative.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            if let Some(output) = output {
                fs::create_dir(output.join(&path))?;
            }
            collect_evidence(input, output, &path, checksums)?;
        } else {
            ensure!(
                kind.is_file() && path != Path::new("run.json"),
                "not a raw evidence file: {}",
                path.display()
            );
            let name = path.to_str().context("evidence path must be UTF-8")?;
            let source = entry.path();
            let digest = if let Some(output) = output {
                let destination = output.join(&path);
                fs::copy(source, &destination)?;
                sha256(File::open(destination)?)?
            } else {
                sha256(File::open(source)?)?
            };
            checksums.insert(name.to_owned(), digest);
        }
    }
    Ok(())
}

pub(super) fn sha256(file: File) -> Result<String> {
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
    compare::read_json(&directory.join(name))
}
