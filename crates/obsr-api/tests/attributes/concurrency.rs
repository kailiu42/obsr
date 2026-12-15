use std::{future::Future, pin::pin, time::Duration};

use obsr_db::{advisory, source::attributes::PgAttributes};
use sqlx::PgTransaction;
use tokio::time::{sleep, timeout};

use super::{
    ADMIN, ALICE, BOB, Method, PACKAGE, PACKAGE_ATTRIBUTES, PACKAGE_META, SourceApi, StatusCode,
    TestResponse, current, define, history, parse_attributes, setup_catalog, snapshot, sources,
    write,
};

const TIMEOUT: Duration = Duration::from_secs(5);

async fn project_gate(api: &SourceApi) -> PgTransaction<'static> {
    let mut gate = api.db().pool().begin().await.expect("begin advisory gate");
    advisory::xact_lock(&mut gate, "source-meta", "home:alice:attrs")
        .await
        .expect("hold the project metadata lock");
    gate
}

async fn wait_for_queue(api: &SourceApi, blocker: i32, waiters: i64) {
    timeout(TIMEOUT, async {
        loop {
            // A request can wait on the gate directly or on the previous waiter.
            let waiting = sqlx::query_scalar::<_, i64>(
                "WITH RECURSIVE queue(pid) AS (
                     SELECT $1::integer
                     UNION
                     SELECT activity.pid
                     FROM pg_stat_activity AS activity
                     JOIN queue ON queue.pid = ANY(pg_blocking_pids(activity.pid))
                     WHERE activity.datname = current_database()
                 )
                 SELECT count(*) - 1 FROM queue",
            )
            .bind(blocker)
            .fetch_one(api.db().pool())
            .await
            .expect("inspect PostgreSQL's lock queue");
            if waiting >= waiters {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|error| panic!("expected {waiters} blocked writers: {error}"));
}

async fn queued_requests(
    api: &SourceApi,
    mut gate: PgTransaction<'_>,
    first: impl Future<Output = TestResponse>,
    second: impl Future<Output = TestResponse>,
) -> (TestResponse, TestResponse) {
    let blocker = sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .expect("read gate's backend PID");
    let mut first = pin!(first);
    let mut second = pin!(second);
    tokio::select! {
        response = &mut first => panic!("first request bypassed the lock: {}", response.text()),
        () = wait_for_queue(api, blocker, 1) => {}
    }
    tokio::select! {
        response = &mut first => panic!("first request bypassed the lock: {}", response.text()),
        response = &mut second => panic!("second request bypassed the lock: {}", response.text()),
        () = wait_for_queue(api, blocker, 2) => {}
    }
    gate.commit().await.expect("release the queued requests");
    timeout(TIMEOUT, async { tokio::join!(first, second) })
        .await
        .expect("both writers must finish after the gate opens")
}

#[tokio::test]
async fn concurrent_overlapping_batches_each_publish_one_complete_revision() {
    const FIRST: &str = r#"<attributes><attribute namespace="Catalog" name="A"><value>first-a</value></attribute><attribute namespace="Catalog" name="B"><value>first-b</value></attribute></attributes>"#;
    const SECOND: &str = r#"<attributes><attribute namespace="Catalog" name="C"><value>second-c</value></attribute><attribute namespace="Catalog" name="B"><value>second-b</value></attribute></attributes>"#;
    const MERGED: &str = r#"<attributes><attribute namespace="Catalog" name="A"><value>first-a</value></attribute><attribute namespace="Catalog" name="B"><value>second-b</value></attribute><attribute namespace="Catalog" name="C"><value>second-c</value></attribute></attributes>"#;
    let api = SourceApi::start().await;
    sources(&api, "<package/>").await;
    setup_catalog(&api).await;
    for name in ["A", "B", "C"] {
        define(&api, name, "<count>1</count>").await;
    }
    let before = history(&api, PACKAGE).await;
    let (first, second) = queued_requests(
        &api,
        project_gate(&api).await,
        api.call(Method::POST, PACKAGE_ATTRIBUTES, Some(ALICE), FIRST),
        api.call(Method::POST, PACKAGE_ATTRIBUTES, Some(ADMIN), SECOND),
    )
    .await;
    first.assert_ok();
    second.assert_ok();
    let after = history(&api, PACKAGE).await;
    let [first, second] = after
        .revisions
        .strip_prefix(before.revisions.as_slice())
        .expect("history prefix")
    else {
        panic!("each batch must add exactly one revision: {after:?}");
    };
    assert_eq!(first.user.as_str(), "alice");
    assert_eq!(second.user.as_str(), "admin");
    assert_eq!(
        snapshot(
            &api,
            &format!("{PACKAGE_ATTRIBUTES}?rev={}", first.rev.get())
        )
        .await,
        parse_attributes(FIRST),
    );
    let merged = parse_attributes(MERGED);
    assert_eq!(
        snapshot(
            &api,
            &format!("{PACKAGE_ATTRIBUTES}?rev={}", second.rev.get())
        )
        .await,
        merged,
    );
    assert_eq!(current(&api, PACKAGE_ATTRIBUTES).await, merged);
    api.close().await;
}

#[tokio::test]
async fn waiting_batch_uses_the_committed_catalog_rule_for_every_item() {
    const ORIGINAL: &str = r#"<attributes><attribute namespace="Catalog" name="A"><value>original-a</value></attribute><attribute namespace="Catalog" name="B"><value>original-b</value></attribute></attributes>"#;
    const EDIT: &str = r#"<attributes><attribute namespace="Catalog" name="A"><value>new-a</value></attribute><attribute namespace="Catalog" name="B"><value>new-b</value></attribute></attributes>"#;
    const REVOKE: &str =
        r#"<definition namespace="Catalog" name="B"><modifiable_by user="alice"/></definition>"#;
    let api = SourceApi::start().await;
    sources(
        &api,
        r#"<package><person userid="bob" role="maintainer"/></package>"#,
    )
    .await;
    setup_catalog(&api).await;
    define(&api, "A", "").await;
    define(&api, "B", r#"<modifiable_by user="bob"/>"#).await;
    write(&api, Method::POST, PACKAGE_ATTRIBUTES, BOB, ORIGINAL).await;
    let before = history(&api, PACKAGE).await;
    let mut gate = api.db().pool().begin().await.expect("begin catalog gate");
    let _namespace = PgAttributes
        .lock_namespace(&mut gate, "Catalog")
        .await
        .expect("hold exclusive namespace lock")
        .expect("fixture namespace");
    let (catalog, instance) = queued_requests(
        &api,
        gate,
        api.call(
            Method::PUT,
            "/attribute/Catalog/B/_meta",
            Some(ADMIN),
            REVOKE,
        ),
        api.call(Method::POST, PACKAGE_ATTRIBUTES, Some(BOB), EDIT),
    )
    .await;
    catalog.assert_ok();
    instance.assert_error(StatusCode::FORBIDDEN, "create_attrib_not_authorized");
    assert_eq!(
        current(&api, PACKAGE_ATTRIBUTES).await,
        parse_attributes(ORIGINAL)
    );
    assert_eq!(history(&api, PACKAGE).await, before);
    api.close().await;
}

#[tokio::test]
async fn role_revocation_while_a_post_waits_prevents_writing_with_old_authority() {
    const ORIGINAL: &str = r#"<attributes><attribute namespace="Catalog" name="Text"><value>before</value></attribute></attributes>"#;
    const EDIT: &str = r#"<attributes><attribute namespace="Catalog" name="Text"><value>after</value></attribute></attributes>"#;
    let api = SourceApi::start().await;
    sources(
        &api,
        r#"<package><person userid="bob" role="maintainer"/></package>"#,
    )
    .await;
    setup_catalog(&api).await;
    define(&api, "Text", "").await;
    write(&api, Method::POST, PACKAGE_ATTRIBUTES, BOB, ORIGINAL).await;
    let before = history(&api, PACKAGE).await;
    let (meta, attribute) = queued_requests(
        &api,
        project_gate(&api).await,
        api.call(Method::PUT, PACKAGE_META, Some(ADMIN), "<package/>"),
        api.call(Method::POST, PACKAGE_ATTRIBUTES, Some(BOB), EDIT),
    )
    .await;
    meta.assert_ok();
    attribute.assert_error(StatusCode::FORBIDDEN, "create_attrib_not_authorized");
    let after = history(&api, PACKAGE).await;
    assert_eq!(
        after.revisions.len(),
        before.revisions.len() + 1,
        "{after:?}"
    );
    assert_eq!(
        current(&api, PACKAGE_ATTRIBUTES).await,
        parse_attributes(ORIGINAL)
    );
    api.close().await;
}
