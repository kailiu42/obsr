//! CLI compatibility against fixtures recorded from Python osc.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use obsr_osc_core::testing::{ScriptedServer, ScriptedStep, xml_equal};
use serde_json::Value;
use tokio::io::AsyncWriteExt as _;
use tokio::process::Command;

const SCENARIOS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/scenarios");
const TIMEOUT: Duration = Duration::from_secs(15);

#[tokio::test]
async fn python_osc_goldens() -> Result<()> {
    let root = Path::new(SCENARIOS);
    let selected = std::env::var("OBSR_GOLDEN_CASE").ok();
    let mut scenarios = fs::read_dir(root)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    scenarios.retain(|path| {
        path.join("scenario.json").is_file()
            && selected
                .as_deref()
                .is_none_or(|name| path.file_name().is_some_and(|leaf| leaf == name))
    });
    scenarios.sort_unstable();
    ensure!(
        !scenarios.is_empty(),
        "no golden scenarios for {selected:?}"
    );
    let mut failures = Vec::new();
    for path in &scenarios {
        if let Err(error) = run(root, path).await {
            failures.push(format!(
                "{}:\n{error:#}",
                path.file_name().unwrap_or_default().to_string_lossy()
            ));
        }
    }
    ensure!(
        failures.is_empty(),
        "{} of {} osc goldens failed:\n\n{}",
        failures.len(),
        scenarios.len(),
        failures.join("\n\n")
    );
    Ok(())
}

async fn run(root: &Path, scenario: &Path) -> Result<()> {
    let spec: Value = serde_json::from_slice(&fs::read(scenario.join("scenario.json"))?)?;
    let server = ScriptedServer::start(steps(root, &spec)?).await;
    let api = server.uri();
    let temp = tempfile::tempdir()?;
    let work = temp.path().join("work");
    fs::create_dir(&work)?;
    if let Some(bases) = spec["before_from"].as_array() {
        for base in bases {
            let snapshot = root.join(text(base)?).join("after");
            ensure!(
                snapshot.is_dir(),
                "missing base snapshot {}",
                snapshot.display()
            );
            copy_tree(&snapshot, &work, &api)?;
        }
    }
    copy_tree(&scenario.join("before"), &work, &api)?;
    if let Some(files) = spec["files"].as_object() {
        for (name, contents) in files {
            let path = work.join(name);
            if contents.is_null() {
                fs::remove_file(&path)?;
            } else {
                fs::create_dir_all(path.parent().context("overlay file has no parent")?)?;
                fs::write(path, text(contents)?)?;
            }
        }
    }
    let cwd = work.join(spec["cwd"].as_str().unwrap_or("."));
    if let Some(git) = spec["git"].as_object() {
        ensure!(
            std::process::Command::new("git")
                .args(["init", "--quiet", "--initial-branch=main"])
                .current_dir(&cwd)
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                .env("HOME", temp.path())
                .status()?
                .success(),
            "cannot set up Git working copy"
        );
        let mut metadata = git.clone();
        metadata.insert("apiurl".into(), api.as_str().into());
        let path = cwd.join(".git/obs/main");
        fs::create_dir_all(&path)?;
        fs::write(path.join("meta.json"), serde_json::to_vec(&metadata)?)?;
    }
    let config = temp.path().join("oscrc");
    let general = spec["oscrc"].as_str().unwrap_or_default();
    fs::write(
        &config,
        format!(
            "[general]\napiurl={api}\ncheck_for_request_on_action=0\n\
             status_mtime_heuristic=0\nhttp_retries=1\n{general}\n\
             [{api}]\nallow_http=1\noidc_token_store=file\n"
        ),
    )?;

    let args = spec["argv"]
        .as_array()
        .context("expected an argv array")?
        .iter()
        .map(|arg| text(arg).map(|arg| arg.replace("@API@", &api)))
        .collect::<Result<Vec<_>>>()?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_osc"));
    command
        .args(args)
        .current_dir(&cwd)
        .env_clear()
        .env("HOME", temp.path())
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("LANG", "C.UTF-8")
        .env("TZ", "UTC")
        .env("OSC_CONFIG", config)
        .env("XDG_CACHE_HOME", temp.path().join("cache"))
        .env("XDG_STATE_HOME", temp.path().join("state"))
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(editor) = spec["editor"].as_str() {
        command.env(
            "VISUAL",
            format!("/bin/sh '{}' {editor}", root.join("editor.sh").display()),
        );
    }
    if let Some(env) = spec["rust_env"].as_object() {
        for (key, value) in env {
            command.env(key, text(value)?);
        }
    }
    let output = tokio::time::timeout(TIMEOUT, async {
        let mut child = command.spawn()?;
        if let Some(input) = spec["stdin"].as_str() {
            child
                .stdin
                .take()
                .context("stdin not piped")?
                .write_all(input.as_bytes())
                .await?;
        }
        Ok::<_, anyhow::Error>(child.wait_with_output().await?)
    })
    .await
    .context("osc exceeded its scenario timeout")??;
    let actual_out = String::from_utf8_lossy(&output.stdout);
    let actual_err = String::from_utf8_lossy(&output.stderr);
    server
        .verify()
        .map_err(anyhow::Error::msg)
        .with_context(|| {
            format!(
                "osc exited {}\nstdout: {actual_out:?}\nstderr: {actual_err:?}",
                output.status
            )
        })?;

    let exit = if let Some(code) = spec["rust_exit_code"].as_i64() {
        i32::try_from(code)?
    } else {
        fs::read_to_string(scenario.join("exit_code"))?
            .trim()
            .parse()?
    };
    ensure!(
        output.status.code() == Some(exit),
        "exit: expected {exit}, got {}\nstdout: {actual_out:?}\nstderr: {actual_err:?}",
        output.status
    );
    let expected_stdout = expected_stream(scenario, &spec, "stdout")?;
    let mut expected_stderr = expected_stream(scenario, &spec, "stderr")?;
    // Python emits a filename per download even without a TTY; Rust has no download meter.
    if let Some(progress) = spec["python_progress"].as_array() {
        let stderr = str::from_utf8(&expected_stderr)?;
        let mut lines: Vec<_> = stderr.split_inclusive('\n').collect();
        for line in progress {
            let line = text(line)?;
            let index = lines
                .iter()
                .position(|entry| entry.strip_suffix('\n') == Some(line))
                .with_context(|| format!("missing recorded progress line {line:?}"))?;
            lines.remove(index);
        }
        expected_stderr = lines.concat().into_bytes();
    }
    let expand = |data: Vec<u8>| {
        replace(
            &replace(&data, b"@API@", api.as_bytes()),
            b"@ROOT@",
            temp.path().as_os_str().as_encoded_bytes(),
        )
    };
    equal_bytes(&output.stdout, &expand(expected_stdout), "stdout")?;
    equal_bytes(&output.stderr, &expand(expected_stderr), "stderr")?;
    compare_tree(&scenario.join("after"), &work, &api)
}

fn expected_stream(scenario: &Path, spec: &Value, stream: &str) -> Result<Vec<u8>> {
    if let Some(value) = spec.get(format!("rust_{stream}")).and_then(Value::as_str) {
        Ok(value.as_bytes().to_vec())
    } else {
        Ok(fs::read(scenario.join(stream))?)
    }
}

fn text(value: &Value) -> Result<&str> {
    value
        .as_str()
        .with_context(|| format!("expected a string, got {value}"))
}

fn payload(root: &Path, value: &Value) -> Result<Vec<u8>> {
    if let Some(file) = value["body_file"].as_str() {
        let path = root.join(file);
        fs::read(&path).with_context(|| format!("reading {}", path.display()))
    } else {
        Ok(value["body"]
            .as_str()
            .unwrap_or_default()
            .as_bytes()
            .to_vec())
    }
}

fn steps(root: &Path, spec: &Value) -> Result<Vec<ScriptedStep>> {
    let mut steps = Vec::new();
    for step in spec["requests"].as_array().into_iter().flatten() {
        let request = step.get("rust_request").unwrap_or(&step["request"]);
        if request.is_null() {
            continue;
        }
        let response = step.get("rust_response").unwrap_or(&step["response"]);
        let status = u16::try_from(response["status"].as_u64().unwrap_or(200))?;
        let mut exchange = ScriptedStep::new(
            request["method"].as_str().unwrap_or("GET"),
            text(&request["target"])?,
            status,
            payload(root, response)?,
        )
        .with_body(payload(root, request)?, request["xml_body"] == true);
        if request["optional"] == true {
            exchange = exchange.optional();
        }
        steps.push(exchange);
    }
    Ok(steps)
}

fn copy_tree(from: &Path, to: &Path, api: &str) -> Result<()> {
    if !from.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let path = to.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            fs::create_dir_all(&path)?;
            copy_tree(&entry.path(), &path, api)?;
        } else if kind.is_file() {
            if entry.file_name() == "_apiurl" {
                fs::write(
                    path,
                    replace(&fs::read(entry.path())?, b"@API@", api.as_bytes()),
                )?;
            } else {
                fs::copy(entry.path(), path)?;
            }
        } else {
            bail!("unexpected fixture file type: {}", entry.path().display());
        }
    }
    Ok(())
}

fn paths(root: &Path, here: &Path, result: &mut BTreeSet<PathBuf>) -> Result<()> {
    if here == root && !here.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(here)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let path = entry.path();
        if kind.is_dir() {
            if entry.file_name() != ".git" {
                if entry.file_name() == "_in_update" || entry.file_name() == "_in_commit" {
                    // An empty transaction directory is still observable on the next invocation.
                    result.insert(path.strip_prefix(root)?.to_path_buf());
                }
                paths(root, &path, result)?;
            }
        } else {
            ensure!(
                kind.is_file(),
                "unexpected working-copy file type: {}",
                path.display()
            );
            result.insert(path.strip_prefix(root)?.to_path_buf());
        }
    }
    Ok(())
}

fn compare_tree(expected: &Path, actual: &Path, api: &str) -> Result<()> {
    let mut want = BTreeSet::new();
    let mut got = BTreeSet::new();
    paths(expected, expected, &mut want)?;
    paths(actual, actual, &mut got)?;
    ensure!(
        want == got,
        "working-copy paths differ\nmissing: {:?}\nextra: {:?}",
        want.difference(&got).collect::<Vec<_>>(),
        got.difference(&want).collect::<Vec<_>>(),
    );
    for path in want {
        let expected_path = expected.join(&path);
        if expected_path.is_dir() {
            ensure!(
                actual.join(&path).is_dir(),
                "expected directory {}",
                path.display()
            );
            continue;
        }
        let want = fs::read(expected_path)?;
        let got = fs::read(actual.join(&path))?;
        let label = path.to_string_lossy();
        let store = path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == ".osc");
        match (store, path.file_name().and_then(|name| name.to_str())) {
            (true, Some("_apiurl")) => {
                equal_bytes(&got, &replace(&want, b"@API@", api.as_bytes()), &label)?;
            }
            (true, Some("_files" | "_packages")) if !want.is_empty() => {
                ensure!(
                    xml_equal(&got, &want),
                    "{label}: XML differs\nexpected: {:?}\nactual:   {:?}",
                    String::from_utf8_lossy(&want),
                    String::from_utf8_lossy(&got),
                );
            }
            _ => equal_bytes(&got, &want, &label)?,
        }
    }
    Ok(())
}

fn equal_bytes(actual: &[u8], expected: &[u8], label: &str) -> Result<()> {
    ensure!(
        actual == expected,
        "{label} differs ({} expected bytes, {} actual bytes)\nexpected: {:?}\nactual:   {:?}",
        expected.len(),
        actual.len(),
        String::from_utf8_lossy(expected),
        String::from_utf8_lossy(actual),
    );
    Ok(())
}

fn replace(data: &[u8], pattern: &[u8], substitution: &[u8]) -> Vec<u8> {
    let mut remaining = data;
    let mut out = Vec::with_capacity(data.len());
    while let Some(offset) = remaining
        .windows(pattern.len())
        .position(|part| part == pattern)
    {
        out.extend_from_slice(&remaining[..offset]);
        out.extend_from_slice(substitution);
        remaining = &remaining[offset + pattern.len()..];
    }
    out.extend_from_slice(remaining);
    out
}
