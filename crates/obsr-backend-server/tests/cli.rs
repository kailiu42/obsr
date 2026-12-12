use std::process::Command;

#[test]
fn unfinished_backend_roles_parse_and_fail_closed() -> std::io::Result<()> {
    for role in ["signer", "publisher"] {
        let output = Command::new(env!("CARGO_BIN_EXE_obsr-backend"))
            .arg(role)
            .output()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{role}: {stderr}");
        assert!(
            stderr.contains(&format!("obsr-backend {role}: not implemented yet")),
            "{stderr}"
        );
    }
    Ok(())
}

#[test]
fn implemented_roles_reject_a_missing_explicit_config() -> std::io::Result<()> {
    let dir = tempfile::tempdir()?;
    let config = dir.path().join("missing.yaml");
    for role in ["dispatcher", "scheduler", "srcstore", "repostore"] {
        let output = Command::new(env!("CARGO_BIN_EXE_obsr-backend"))
            .args([role, "--config"])
            .arg(&config)
            .output()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{role}: {stderr}");
        assert!(stderr.contains("configuration file not found"), "{stderr}");
    }
    Ok(())
}

#[test]
fn scheduler_rejects_invalid_architecture_and_missing_credentials() -> std::io::Result<()> {
    let dir = tempfile::tempdir()?;
    let config = dir.path().join("scheduler.yaml");
    let token = dir.path().join("missing-token");
    for (arch, error) in [
        ("invalid/arch", "invalid scheduler.arch"),
        ("x86_64", "read scheduler storage token"),
    ] {
        std::fs::write(
            &config,
            format!(
                "database:\n  url: postgres://obsr@postgres.example.test/obsr\n\
                 redis:\n  url: redis://valkey.example.test\n\
                 probes:\n  listen: '127.0.0.1:0'\n\
                 scheduler:\n  arch: {arch}\n  solv_cache_dir: /var/cache/obsr/solv\n"
            ),
        )?;
        let output = Command::new(env!("CARGO_BIN_EXE_obsr-backend"))
            .args(["scheduler", "--pod", "scheduler-0", "--config"])
            .arg(&config)
            .arg("--storage-token-file")
            .arg(&token)
            .output()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{arch}: {stderr}");
        assert!(stderr.contains(error), "{arch}: {stderr}");
    }
    Ok(())
}
