use std::process::Command;

#[test]
fn unfinished_backend_roles_parse_and_fail_closed() -> std::io::Result<()> {
    for role in ["scheduler", "signer", "publisher"] {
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
    for role in ["dispatcher", "srcstore", "repostore"] {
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
