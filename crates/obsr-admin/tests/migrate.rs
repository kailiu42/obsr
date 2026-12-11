use std::process::{Command, Output};

use obsr_db::testing::TestDb;

fn migrate() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_obsr-admin"));
    command
        .arg("migrate")
        .env_remove("OBSR__DATABASE__URL")
        .env_remove("OBSR__DATABASE__URL_FILE");
    command
}

fn stdout(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("migration output is UTF-8")
}

#[test]
fn requires_exactly_one_connection_source() -> std::io::Result<()> {
    let missing = migrate().output()?;
    assert_eq!(missing.status.code(), Some(2));
    let error = String::from_utf8_lossy(&missing.stderr);
    assert!(
        error.contains("--database-url") && error.contains("--database-url-file"),
        "{error}"
    );

    let conflicting = migrate()
        .arg("--database-url-file")
        .arg("not-read")
        .env("OBSR__DATABASE__URL", "redacted-example")
        .output()?;
    let error = String::from_utf8_lossy(&conflicting.stderr);
    assert_eq!(conflicting.status.code(), Some(2), "{error}");
    assert!(!error.contains("redacted-example"), "{error}");
    Ok(())
}

#[tokio::test]
async fn migrates_empty_database_and_can_repeat() -> std::io::Result<()> {
    let db = TestDb::empty().await;
    let call = |args: &[&str]| {
        migrate()
            .env("OBSR__DATABASE__URL", db.url())
            .args(args)
            .output()
            .map(stdout)
    };
    let before = call(&["--status", "--wait", "3s"])?;
    assert!(
        before.starts_with("Applied: []\n") && !before.contains("Pending: []"),
        "{before}"
    );

    let first = call(&[])?;
    assert!(
        first.starts_with("Previously applied: []\n") && !first.contains("Newly applied: []"),
        "{first}"
    );
    let second = call(&[])?;
    assert!(
        !second.contains("Previously applied: []") && second.ends_with("Newly applied: []\n"),
        "{second}"
    );
    let status = call(&["--status"])?;
    assert!(
        !status.contains("Applied: []") && status.ends_with("Pending: []\n"),
        "{status}"
    );
    db.close().await;
    Ok(())
}
