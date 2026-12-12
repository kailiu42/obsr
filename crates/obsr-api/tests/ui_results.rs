#[path = "support/ui_builds.rs"]
pub mod support;
#[path = "support/ui_session.rs"]
pub mod ui_session;

use axum::{
    body::to_bytes,
    http::{Request, StatusCode, header},
};
use obsr_model::{
    types::{PackageCode, RepoStateCode},
    xml::{BuildStatus, ResultList, result::ResultEntry},
};
use serde_json::json;
use support::{EVENTS, Events, Fixture, RESULTS, options, snapshot, status, target};

#[tokio::test]
async fn matrix_summary_filters_and_conditional_get() {
    let fixture = Fixture::start().await;
    let failed = ResultEntry::Status(BuildStatus {
        package: Some("pkg".parse().expect("valid package")),
        code: Some(PackageCode::Failed),
        details: vec!["compile error".into()],
        ..BuildStatus::default()
    });
    let mut standard = target(
        "standard",
        "x86_64",
        vec![status("other", PackageCode::Succeeded), failed],
    );
    standard.details = Some("recalculating".into());
    standard.dirty = Some(true);
    fixture.reads.set_results(ResultList {
        results: vec![
            target(
                "extra",
                "x86_64",
                vec![status("pkg", PackageCode::Building)],
            ),
            target(
                "standard",
                "aarch64",
                vec![status("other", PackageCode::Scheduled)],
            ),
            standard,
        ],
        ..ResultList::default()
    });
    fixture
        .reads
        .set_lastbuild(snapshot(PackageCode::Succeeded));
    let api = fixture.replica(None, options());
    let response = api.get(RESULTS).await;
    assert_eq!(response.status(), StatusCode::OK);
    let etag = response.headers()[header::ETAG].clone();
    let matrix = support::json(response).await;
    assert!(matrix["cursor"].as_str().is_some_and(|id| !id.is_empty()));
    assert_eq!(
        matrix["targets"][2],
        json!({
            "repository":"standard", "arch":"x86_64", "state":"building", "details":"recalculating", "dirty":true
        })
    );
    assert_eq!(
        matrix["rows"],
        json!([
            {"package":"other", "codes":[null,"scheduled","succeeded"], "details":{}},
            {"package":"pkg", "codes":["building",null,"failed"], "details":{"2":"compile error"}}
        ])
    );
    let unchanged = api
        .send(Request::get(RESULTS).header(header::IF_NONE_MATCH, &etag))
        .await;
    assert_eq!(unchanged.status(), StatusCode::NOT_MODIFIED);
    assert!(
        to_bytes(unchanged.into_body(), 0)
            .await
            .expect("304 body")
            .is_empty()
    );

    let summary = api.json(&format!("{RESULTS}?view=summary")).await;
    assert_eq!(summary["targets"][0]["counts"], json!({"building":1}));
    assert_eq!(summary["targets"][1]["counts"], json!({"scheduled":1}));
    assert_eq!(
        summary["targets"][2]["counts"],
        json!({"succeeded":1,"failed":1})
    );
    let filtered = api
        .json(&format!(
            "{RESULTS}?repository=standard&arch=x86_64&package=pkg&view=matrix"
        ))
        .await;
    assert_eq!(filtered["targets"], json!([matrix["targets"][2]]));
    assert_eq!(
        filtered["rows"],
        json!([{"package":"pkg","codes":["failed"],"details":{"0":"compile error"}}])
    );
    let failed = api.json(&format!("{RESULTS}?code=failed")).await;
    assert_eq!(
        failed["rows"],
        json!([{"package":"pkg","codes":[null,null,"failed"],"details":{"2":"compile error"}}])
    );
    let last = api.json(&format!("{RESULTS}?lastbuild=true")).await;
    assert_eq!(last["rows"][0]["codes"], json!(["succeeded"]));
    fixture.reads.set_results(snapshot(PackageCode::Building));
    let changed = api
        .send(Request::get(RESULTS).header(header::IF_NONE_MATCH, &etag))
        .await;
    assert_eq!(changed.status(), StatusCode::OK);
    assert_ne!(changed.headers()[header::ETAG], etag);
    api.stop().await;
    fixture.db.close().await;
}

#[tokio::test]
async fn cursors_suppress_duplicates_and_replay_retained_cell_and_target_deltas() {
    let fixture = Fixture::start().await;
    let api = fixture.replica(None, options());
    let mut stream = api.events(EVENTS).await;
    let initial = stream.next("reset").await;
    assert_eq!(initial.data["cursor"], initial.id);
    assert_eq!(api.json(RESULTS).await["cursor"], initial.id);
    let mut since = api.events(&format!("{EVENTS}?since={}", initial.id)).await;
    let mut last_id = Events::new(
        api.send(Request::get(EVENTS).header("last-event-id", &initial.id))
            .await,
    );

    // A duplicate initial snapshot would appear before this first changed cell.
    fixture.reads.set_results(snapshot(PackageCode::Succeeded));
    let cell = stream.next("result").await;
    assert_ne!(cell.id, initial.id);
    assert_eq!(
        cell.data,
        json!({
            "repository":"standard", "arch":"x86_64", "package":"pkg", "code":"succeeded", "details":null
        })
    );
    for listener in [&mut since, &mut last_id] {
        let event = listener.next("result").await;
        assert_eq!(event.id, cell.id);
        assert_eq!(event.data, cell.data);
    }
    let mut replay = api.events(&format!("{EVENTS}?since={}", initial.id)).await;
    assert_eq!(replay.next("result").await.id, cell.id);

    let mut finished = snapshot(PackageCode::Succeeded);
    let target = &mut finished.results[0];
    target.code = Some(RepoStateCode::Publishing);
    target.details = Some("syncing".into());
    target.dirty = Some(true);
    fixture.reads.set_results(finished);
    let publishing = stream.next("target").await;
    assert_ne!(publishing.id, cell.id);
    assert_eq!(
        publishing.data,
        json!({
            "repository":"standard", "arch":"x86_64", "state":"publishing", "details":"syncing", "dirty":true
        })
    );
    // The browser's Last-Event-ID advances past the original query cursor.
    let mut reconnect = Events::new(
        api.send(
            Request::get(format!("{EVENTS}?since={}", initial.id)).header("last-event-id", cell.id),
        )
        .await,
    );
    assert_eq!(reconnect.next("target").await.id, publishing.id);
    api.stop().await;
    fixture.db.close().await;
}

#[tokio::test]
async fn package_subscriptions_resume_from_a_filtered_matrix_without_leaking_other_cells() {
    let fixture = Fixture::start().await;
    let mut builds = snapshot(PackageCode::Building);
    builds.results[0]
        .entries
        .push(status("other", PackageCode::Scheduled));
    fixture.reads.set_results(builds.clone());
    let api = fixture.replica(None, options());
    let matrix = api.json(&format!("{RESULTS}?package=pkg")).await;
    let cursor = matrix["cursor"].as_str().expect("filtered cursor");
    let mut single = api
        .events(&format!("{EVENTS}?package=pkg&since={cursor}"))
        .await;
    let mut all = api.events(EVENTS).await;
    all.next("reset").await;
    builds.results[0].entries[1] = status("other", PackageCode::Building);
    fixture.reads.set_results(builds.clone());
    let other = all.next("result").await;
    assert_eq!(other.data["package"], "other");
    assert!(!other.id.is_empty());
    assert_eq!(single.next("").await.id, other.id);
    builds.results[0].entries[0] = status("pkg", PackageCode::Succeeded);
    builds.results[0].entries[1] = status("other", PackageCode::Failed);
    fixture.reads.set_results(builds);
    let first = all.next("result").await;
    assert_eq!(first.data["package"], "other");
    assert!(first.id.is_empty(), "do not acknowledge a partial batch");
    let last = all.next("result").await;
    assert_eq!(last.data["package"], "pkg");
    assert!(!last.id.is_empty());
    let filtered = single.next("result").await;
    assert_eq!(filtered.id, last.id);
    assert_eq!(filtered.data, last.data);
    api.stop().await;
    fixture.db.close().await;
}

#[tokio::test]
async fn structural_changes_large_deltas_and_evicted_cursors_reset_the_client() {
    let fixture = Fixture::start().await;
    let api = fixture.replica(None, options());
    let mut stream = api.events(EVENTS).await;
    let initial = stream.next("reset").await;
    let mut expanded = snapshot(PackageCode::Building);
    expanded.results.push(target(
        "testing",
        "aarch64",
        vec![status("pkg", PackageCode::Building)],
    ));
    fixture.reads.set_results(expanded.clone());
    let new_target = stream.next("reset").await;
    assert_ne!(initial.id, new_target.id);
    expanded.results[0].entries = (0..501)
        .map(|n| status(&format!("pkg{n}"), PackageCode::Building))
        .collect();
    fixture.reads.set_results(expanded.clone());
    let new_packages = stream.next("reset").await;
    assert_ne!(new_target.id, new_packages.id);
    expanded.results[0].entries = (0..501)
        .map(|n| status(&format!("pkg{n}"), PackageCode::Failed))
        .collect();
    fixture.reads.set_results(expanded);
    let large_delta = stream.next("reset").await;
    assert_ne!(large_delta.id, new_packages.id);
    assert_eq!(large_delta.data["cursor"], large_delta.id);

    // Keep the shape stable while aging an actual cursor out of the eight snapshots.
    let mut small = snapshot(PackageCode::Failed);
    fixture.reads.set_results(small.clone());
    let first = stream.next("reset").await;
    let mut current = first.id.clone();
    for n in 1..=9 {
        small.results[0].details = Some(format!("pass {n}"));
        fixture.reads.set_results(small.clone());
        current = stream.next("target").await.id;
    }
    let mut stale = api.events(&format!("{EVENTS}?since={}", first.id)).await;
    let reset = stale.next("reset").await;
    assert_eq!(reset.id, current);
    assert_eq!(reset.data["cursor"], current);
    api.stop().await;
    fixture.db.close().await;
}
