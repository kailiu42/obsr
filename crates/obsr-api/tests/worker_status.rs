#[path = "support/source.rs"]
pub mod support;
#[path = "support/workers.rs"]
mod workers;

use std::sync::Arc;

use axum::http::{Method, StatusCode, header};
use obsr_model::xml::{self, WorkerStatus, worker::WorkerPartition};
use support::{ADMIN, BOB, SourceApi};
use workers::Workers;

#[tokio::test]
async fn aliases_share_an_unpartitioned_snapshot_without_private_assignments_or_worker_uris() {
    let mut sample: WorkerStatus = xml::from_str(include_str!(
        "../../obsr-model/tests/data/upstream/samples/workerstatus.xml"
    ))
    .expect("upstream snapshot");
    sample.building[0].project = "Core".parse().expect("visible project");
    sample.building[1].project = "Hidden".parse().expect("hidden project");
    sample.building[0].uri = Some("http://private-worker".into());
    sample.idle[0].uri = Some("http://private-idle".into());
    sample.partitions[0].name = Some("storage".into());
    let api = SourceApi::configured(None, |api, _| {
        api.with_workers(Arc::new(Workers(sample.clone())))
    })
    .await;
    for (name, meta) in [
        ("Core", "<project/>"),
        ("Hidden", "<project><access><disable/></access></project>"),
    ] {
        api.call(
            Method::PUT,
            &format!("/source/{name}/_meta"),
            Some(ADMIN),
            meta,
        )
        .await
        .assert_ok();
    }
    sample.building.truncate(1);
    sample.building[0].uri = None;
    sample.idle[0].uri = None;
    sample.partitions = vec![WorkerPartition::default()];
    for path in [
        "/worker/_status",
        "/build/_workerstatus",
        "/status/workerstatus",
    ] {
        let anonymous = api.call(Method::GET, path, None, "").await;
        anonymous.assert_status(StatusCode::UNAUTHORIZED);
        assert!(anonymous.headers.contains_key(header::WWW_AUTHENTICATE));
        let result = api
            .call(
                Method::GET,
                &format!("{path}?partition=ignored"),
                Some(BOB),
                "",
            )
            .await;
        result.assert_api_wire_xml(StatusCode::OK);
        assert_eq!(
            xml::from_str::<WorkerStatus>(result.text()).expect("snapshot"),
            sample
        );
        assert!(!result.text().contains("uri="));
        assert!(!result.text().contains("Hidden"));
    }
    let admin = api
        .call(Method::GET, "/worker/_status", Some(ADMIN), "")
        .await;
    admin.assert_status(StatusCode::OK);
    assert!(admin.text().contains("project=\"Hidden\""));
    api.close().await;
}
