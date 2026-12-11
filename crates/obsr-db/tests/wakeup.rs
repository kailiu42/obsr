#![cfg(feature = "testing")]

use std::time::Duration;

use obsr_db::testing::TestDb;
use obsr_db::wakeup::{self, PgWakeupBus, Subscription, Topic, Wakeup, WakeupBus};
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(5);

#[tokio::test]
async fn only_committed_notifications_reach_subscribers_on_the_right_topic() {
    let test = TestDb::start().await;
    let db = test.db();
    let bus = PgWakeupBus::connect(db).await.unwrap();
    let mut subscription = bus.subscribe(&[Topic::Tasks]).await.unwrap();

    let mut rolled_back = db.pool().begin().await.unwrap();
    wakeup::notify(&mut rolled_back, Topic::Tasks, "abandoned")
        .await
        .unwrap();
    assert!(
        timeout(Duration::from_millis(100), subscription.recv())
            .await
            .is_err(),
        "open transactions must not reveal notifications",
    );
    rolled_back.rollback().await.unwrap();

    let mut committed = db.pool().begin().await.unwrap();
    bus.notify(&mut committed, Topic::Events, "ignored")
        .await
        .unwrap();
    bus.notify(&mut committed, Topic::Tasks, "ready")
        .await
        .unwrap();
    committed.commit().await.unwrap();

    assert_eq!(
        timeout(DEADLINE, subscription.recv()).await.unwrap(),
        Some(hint(Topic::Tasks, "ready")),
    );
    drop(bus);
    assert_eq!(timeout(DEADLINE, subscription.recv()).await.unwrap(), None);
    test.close().await;
}

#[tokio::test]
async fn a_disconnected_listener_requests_resync_after_it_can_receive_again() {
    let test = TestDb::start().await;
    let db = test.db();
    let bus = PgWakeupBus::connect(db).await.unwrap();
    let mut subscription = bus.subscribe(&[Topic::Dispatch]).await.unwrap();
    let listener_pid = sqlx::query_scalar::<_, i32>(
        "SELECT pid FROM pg_stat_activity
         WHERE datname = current_database() AND pid <> pg_backend_pid()
           AND query LIKE 'LISTEN %'",
    )
    .fetch_one(db.pool())
    .await
    .unwrap();
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT pg_terminate_backend($1, 2000)")
            .bind(listener_pid)
            .fetch_one(db.pool())
            .await
            .unwrap(),
    );
    assert_eq!(
        timeout(DEADLINE, subscription.recv()).await.unwrap(),
        Some(Wakeup::Resync),
    );

    let mut writer = db.pool().acquire().await.unwrap();
    wakeup::notify(&mut writer, Topic::Dispatch, "x86_64")
        .await
        .unwrap();
    assert_eq!(
        timeout(DEADLINE, subscription.recv()).await.unwrap(),
        Some(hint(Topic::Dispatch, "x86_64")),
    );
    drop(writer);
    drop(bus);
    test.close().await;
}

#[tokio::test]
async fn a_lagging_subscription_requests_resync_and_delivery_continues() {
    let test = TestDb::start().await;
    let db = test.db();
    let bus = PgWakeupBus::connect(db).await.unwrap();
    let mut slow = bus.subscribe(&[Topic::Events]).await.unwrap();
    let mut observer = bus.subscribe(&[Topic::Dispatch]).await.unwrap();

    let mut writer = db.pool().begin().await.unwrap();
    sqlx::query("SELECT pg_notify('obsr_events', n::text) FROM generate_series(1, 2048) AS n")
        .execute(&mut *writer)
        .await
        .unwrap();
    wakeup::notify(&mut writer, Topic::Dispatch, "sentinel")
        .await
        .unwrap();
    writer.commit().await.unwrap();
    timeout(DEADLINE, async {
        loop {
            if observer.recv().await.unwrap() == hint(Topic::Dispatch, "sentinel") {
                break;
            }
        }
    })
    .await
    .expect("all notifications should pass the broadcast sender before checking lag");
    assert_eq!(
        timeout(DEADLINE, slow.recv()).await.unwrap(),
        Some(Wakeup::Resync),
    );

    drop(bus);
    test.close().await;
}

fn hint(topic: Topic, hint: &str) -> Wakeup {
    Wakeup::Hint {
        topic,
        hint: hint.to_owned(),
    }
}
