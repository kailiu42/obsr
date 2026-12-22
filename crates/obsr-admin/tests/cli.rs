use std::process::Command;

#[test]
fn component_status_build_info_needs_no_installation_config() -> anyhow::Result<()> {
    let output = Command::new(env!("CARGO_BIN_EXE_obsr-admin"))
        .arg("build-info")
        .env_clear()
        .output()?;
    assert!(output.status.success(), "{:?}", output.stderr);
    let info: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let commit = info["git_commit"].as_str().expect("Git commit string");
    assert_eq!(commit.len(), 12);
    assert!(
        commit
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert_eq!(info["version"], env!("CARGO_PKG_VERSION"));
    let crates = info["crates"]
        .as_array()
        .expect("workspace dependency array");
    assert!(crates.iter().any(|package| package["name"] == "obsr-db"));
    assert!(crates.iter().all(|package| {
        package["name"]
            .as_str()
            .is_some_and(|name| name.starts_with("obsr-") && name != "obsr-admin")
    }));
    Ok(())
}

#[test]
fn admin_commands_parse_and_fail_closed() -> std::io::Result<()> {
    let output = Command::new(env!("CARGO_BIN_EXE_obsr-admin"))
        .arg("fsck")
        .env_remove("RUST_LOG")
        .output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "fsck: {stderr}");
    assert!(
        stderr.contains("obsr-admin fsck: not implemented yet"),
        "{stderr}"
    );
    Ok(())
}
