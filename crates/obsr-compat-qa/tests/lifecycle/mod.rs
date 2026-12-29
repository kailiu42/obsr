use std::fs;
use std::process::Command;

use anyhow::Result;

fn command(scenario: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_obsr-compat-qa"));
    cmd.env_remove("OBSR_QA_POD_WORK").args([
        "e2e",
        "run",
        "--scenario",
        scenario,
        "--api",
        "https://localhost",
        "--download-url",
        "https://localhost/repositories",
        "--secret-file",
        "not-read",
    ]);
    cmd
}

pub fn check_bootstrap(scenario: &str) -> Result<()> {
    for (args, expected) in [
        (
            &[
                "--token-url",
                "https://localhost",
                "--pending",
                "waivers.toml",
            ][..],
            "--pending is forbidden",
        ),
        (&["--token-url", "https://localhost"][..], "requires --ca"),
        (
            &["--token-url", "http://127.0.0.1", "--ca", "not-read"][..],
            "requires HTTPS",
        ),
        (
            &["--token-url", "https://localhost", "--ca", "not-read"][..],
            "requires a disposable runner workspace",
        ),
    ] {
        let output = command(scenario).args(args).output()?;
        let error = String::from_utf8(output.stderr)?;
        assert_eq!(output.status.code(), Some(2), "{error}");
        assert!(error.contains(expected), "{error}");
    }
    Ok(())
}

pub fn check_auth_failure(scenario: &str, last_step: &str) -> Result<()> {
    let root = tempfile::tempdir()?;
    fs::create_dir(root.path().join("e2e"))?;
    fs::write(
        root.path().join("e2e/pending.toml"),
        "'auth.token' = 'OBSR-230'",
    )?;
    let secret = "disposable-e2e-secret";
    fs::write(root.path().join("secret"), secret)?;
    fs::write(root.path().join("empty-bundle"), "")?;
    // A loopback peer closes during TLS negotiation, before any HTTP exchange.
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let endpoint = format!("https://{}", listener.local_addr()?);
    fs::write(root.path().join("mode"), "userns\n")?;
    fs::write(
        root.path().join("deploy.env"),
        format!(
            "API_URL={endpoint}\nBUILD_NAMESPACE=qa-builds\n\
             POD_WORKER_DEPLOYMENT=obsr-pod-worker\nPOD_WORKER_POOL=qa-pod-worker\n\
             DISK_OVERHEAD_MIB=512\n"
        ),
    )?;
    let peer = std::thread::spawn(move || drop(listener.accept()));
    let output = Command::new(env!("CARGO_BIN_EXE_obsr-compat-qa"))
        .current_dir(root.path())
        .env("OBSR_QA_POD_WORK", root.path())
        .args([
            "--root",
            ".",
            "--report-dir",
            "report",
            "e2e",
            "run",
            "--scenario",
            scenario,
            "--api",
            &endpoint,
            "--download-url",
            &endpoint,
            "--token-url",
            &endpoint,
            "--ca",
            "empty-bundle",
            "--secret-file",
            "secret",
        ])
        .output()?;
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    peer.join().expect("loopback peer");
    let report = fs::read_to_string(root.path().join("report/report.json"))?;
    assert!(!report.contains(secret));
    let json: serde_json::Value = serde_json::from_str(&report)?;
    let steps = json["steps"].as_array().expect("reported steps");
    assert_eq!(steps[0]["status"], "fail");
    assert!(steps.iter().skip(1).all(|s| s["status"] == "skipped"));
    assert!(steps.iter().any(|s| s["id"] == last_step));
    Ok(())
}
