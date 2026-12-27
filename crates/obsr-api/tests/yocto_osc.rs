#[path = "support/source.rs"]
pub mod source;
#[path = "support/yocto_osc.rs"]
mod support;
pub use source::ui_session;

use anyhow::Result;
use serde_json::{Value, json};
use support::{ARCH, ARTIFACT, ARTIFACT_BYTES, LOG, PROJECT, REPOSITORY, UNIT, YoctoOsc};

#[tokio::test]
#[ignore = "requires upstream Python osc 1.28.0 via OBSR_PYTHON_OSC"]
async fn upstream_python_osc_reads_and_rebuilds_a_yocto_flavor() -> Result<()> {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let test = YoctoOsc::start().await?;
    let outcome = exercise(&test).await;
    test.close().await;
    outcome
}

async fn exercise(test: &YoctoOsc) -> Result<()> {
    let results = test
        .run(&[
            "results",
            PROJECT,
            UNIT,
            "--repo",
            REPOSITORY,
            "--arch",
            ARCH,
            "--csv",
            "--format",
            "package,repository,arch,code",
        ])
        .await?;
    assert_eq!(
        String::from_utf8(results)?.trim_end(),
        format!("\"{UNIT}\",\"{REPOSITORY}\",\"{ARCH}\",\"succeeded\"")
    );

    for (flag, offset, expected) in [("--last", "0", LOG), ("--last-succeeded", "4", &LOG[4..])] {
        let log = test
            .run(&[
                "buildlog", flag, "--offset", offset, PROJECT, UNIT, REPOSITORY, ARCH,
            ])
            .await?;
        assert_eq!(log, expected, "osc buildlog {flag}");
    }

    test.run(&[
        "getbinaries",
        "--destdir",
        "downloads",
        PROJECT,
        UNIT,
        REPOSITORY,
        ARCH,
    ])
    .await?;
    let output = test.workdir().join("downloads");
    let alias = format!("yocto-zdTsaGklWk0NCfPJSJbKPth_tSQzt4j5UKlGkDRyLIo--{ARTIFACT}");
    assert_eq!(std::fs::read(output.join(alias))?, ARTIFACT_BYTES);
    assert_eq!(std::fs::read_dir(output)?.count(), 1);

    let receipt = test
        .run(&["rebuild", PROJECT, UNIT, REPOSITORY, ARCH])
        .await?;
    assert_eq!(String::from_utf8(receipt)?.trim(), "ok");
    let events: Vec<Value> =
        sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'repo.rebuild'")
            .fetch_all(test.db().pool())
            .await?;
    assert_eq!(
        events,
        vec![json!({
            "project": PROJECT, "package": UNIT, "repository": REPOSITORY,
            "arch": ARCH, "repository_id": test.repository_id(),
        })]
    );
    Ok(())
}
