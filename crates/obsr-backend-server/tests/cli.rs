use std::process::Command;

#[test]
fn backend_roles_parse_and_fail_closed() -> std::io::Result<()> {
    for role in [
        "scheduler",
        "dispatcher",
        "signer",
        "srcstore",
        "repostore",
        "publisher",
    ] {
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
