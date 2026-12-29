#[path = "support/source.rs"]
pub mod source;
#[path = "support/yocto_osc.rs"]
mod support;
pub use source::ui_session;

use anyhow::Result;
use axum::http::{Method, StatusCode, header};
use obsr_model::{
    types::{MultibuildName, PackageCode},
    xml::{self, ResultList, binary::BinaryList, result::ResultEntry},
};
use serde_json::{Value, json};
use source::{ADMIN, BOB};
use support::{ARCH, ARTIFACT_BYTES, LOG, PROJECT, REPOSITORY, UNIT, YoctoApi};

const ALIAS: &str = "yocto-zdTsaGklWk0NCfPJSJbKPth_tSQzt4j5UKlGkDRyLIo--disk.wic.zst";

#[tokio::test]
async fn build_api_reads_and_rebuilds_a_yocto_flavor() -> Result<()> {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let test = YoctoApi::start().await?;
    let outcome = exercise(&test).await;
    test.close().await;
    outcome
}

async fn exercise(test: &YoctoApi) -> Result<()> {
    let api = &test.api;
    let results = api
        .call(
            Method::GET,
            &format!("/build/{PROJECT}/_result?package={UNIT}&repository={REPOSITORY}&arch={ARCH}"),
            Some(ADMIN),
            "",
        )
        .await;
    results.assert_backend_xml(StatusCode::OK, "buildresult.rng");
    let results: ResultList = xml::from_str(results.text())?;
    let [target] = results.results.as_slice() else {
        panic!("expected one repository result, got {:?}", results.results);
    };
    assert_eq!(
        (
            target.project.as_str(),
            target.repository.as_str(),
            target.arch.as_str()
        ),
        (PROJECT, REPOSITORY, ARCH)
    );
    let [ResultEntry::Status(status)] = target.entries.as_slice() else {
        panic!("expected only the flavor status, got {:?}", target.entries);
    };
    assert_eq!(
        status.package.as_ref().map(MultibuildName::as_str),
        Some(UNIT)
    );
    assert_eq!(status.code, Some(PackageCode::Succeeded));

    let unit_path = format!("/build/{PROJECT}/{REPOSITORY}/{ARCH}/{UNIT}");
    for (flag, offset, expected) in [("last", 0, LOG), ("lastsucceeded", 4, &LOG[4..])] {
        let log = api
            .call(
                Method::GET,
                &format!("{unit_path}/_log?{flag}&start={offset}"),
                Some(ADMIN),
                "",
            )
            .await;
        log.assert_status(StatusCode::OK);
        assert_eq!(log.body.as_ref(), expected, "_log?{flag}&start={offset}");
    }

    let binaries = api.call(Method::GET, &unit_path, Some(ADMIN), "").await;
    binaries.assert_status(StatusCode::OK);
    let binaries: BinaryList = xml::from_str(binaries.text())?;
    let [binary] = binaries.binaries.as_slice() else {
        panic!("expected one artifact, got {:?}", binaries.binaries);
    };
    let alias = binary.filename.as_str();
    assert_eq!(alias, ALIAS);
    let artifact = api
        .call(
            Method::GET,
            &format!("{unit_path}/{alias}"),
            Some(ADMIN),
            "",
        )
        .await;
    artifact.assert_status(StatusCode::OK);
    assert_eq!(artifact.body.as_ref(), ARTIFACT_BYTES);

    let rebuild =
        format!("/build/{PROJECT}?cmd=rebuild&package={UNIT}&repository={REPOSITORY}&arch={ARCH}");
    let anonymous = api.call(Method::POST, &rebuild, None, "").await;
    anonymous.assert_status(StatusCode::UNAUTHORIZED);
    assert!(
        anonymous.headers[header::WWW_AUTHENTICATE]
            .to_str()?
            .starts_with("Bearer ")
    );
    api.call(Method::POST, &rebuild, Some(BOB), "")
        .await
        .assert_status(StatusCode::FORBIDDEN);
    let pool = api.db().pool();
    assert!(rebuild_events(pool).await?.is_empty());

    api.call(Method::POST, &rebuild, Some(ADMIN), "")
        .await
        .assert_backend_ok();
    assert_eq!(
        rebuild_events(pool).await?,
        vec![json!({
            "project": PROJECT, "package": UNIT, "repository": REPOSITORY,
            "arch": ARCH, "repository_id": test.repository_id,
        })]
    );
    Ok(())
}

async fn rebuild_events(pool: &sqlx::PgPool) -> sqlx::Result<Vec<Value>> {
    sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'repo.rebuild'")
        .fetch_all(pool)
        .await
}
