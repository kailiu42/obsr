mod common;

use std::process::Output;

use obsr_db::{migrate, testing::TestDb};
use tempfile::tempdir;

use common::{DatabaseYaml, admin};

#[test]
fn rejects_out_of_range_batch_sizes_before_connecting() -> anyhow::Result<()> {
    for size in ["0", "1001"] {
        let output = admin()
            .args(["search", "backfill", "--batch-size", size])
            .output()?;
        let error = String::from_utf8(output.stderr)?;
        assert_eq!(output.status.code(), Some(2), "{error}");
        assert!(error.contains("batch size between 1 and 1000"), "{error}");
    }
    Ok(())
}

#[tokio::test]
async fn preflight_before_and_after_upgrade_and_backfill_reentry() -> anyhow::Result<()> {
    let db = TestDb::empty().await;
    let dir = tempdir()?;
    let config = DatabaseYaml::from_fixture(&db)?.write(dir.path())?;
    let search = |args: &[&str]| {
        admin()
            .arg("search")
            .args(args)
            .arg("--config")
            .arg(&config)
            .output()
    };

    let before = stdout(search(&["preflight"])?)?;
    assert!(before.contains("pg_trgm: available=true"), "{before}");
    assert!(
        before.contains("projects.projects_search_name_trgm_idx: missing"),
        "{before}"
    );
    assert_eq!(
        before,
        stdout(search(&["preflight"])?)?,
        "preflight must not install the extension or create indexes"
    );
    let early = search(&["backfill"])?;
    let error = String::from_utf8(early.stderr)?;
    assert_eq!(early.status.code(), Some(1), "{error}");
    assert!(
        error.contains("apply migrations before backfill"),
        "{error}"
    );

    migrate::run(db.db()).await?;
    let after = stdout(search(&["preflight"])?)?;
    assert!(
        after.contains("installed=true") && after.contains("gin_visible=true"),
        "{after}"
    );
    assert!(
        after.contains("projects.projects_search_name_trgm_idx: valid"),
        "{after}"
    );
    assert!(
        !after.contains(": missing") && !after.contains(": invalid"),
        "{after}"
    );
    for _ in 0..2 {
        let report = stdout(search(&["backfill", "--batch-size", "1"])?)?;
        assert_eq!(
            report,
            "Sweep progress only (not a readiness check):\nPending: 0\nCompleted: 0\nStale: 0\nNewly enqueued: 0\n"
        );
    }
    db.close().await;
    Ok(())
}

fn stdout(output: Output) -> anyhow::Result<String> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?)
}
