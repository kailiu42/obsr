#![cfg(feature = "testing")]

use obsr_db::{egress, testing::TestDb};
use obsr_model::egress::EgressOrigin;
use sqlx::PgConnection;

async fn user(conn: &mut PgConnection, login: &str) -> i64 {
    sqlx::query_scalar("INSERT INTO users (login) VALUES ($1) RETURNING id")
        .bind(login)
        .fetch_one(conn)
        .await
        .expect("create allowlist administrator")
}

#[tokio::test]
async fn allowlist_keeps_first_creator_and_supports_concurrent_idempotent_add() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut a = pool
        .acquire()
        .await
        .expect("acquire first database connection");
    let mut b = pool
        .acquire()
        .await
        .expect("acquire second database connection");
    let alice = user(&mut a, "alice").await;
    let bob = user(&mut b, "bob").await;
    let git = EgressOrigin::new("git.example".into(), 443).expect("valid origin");
    let other_port = EgressOrigin::new("git.example".into(), 8443).expect("valid origin");

    assert!(
        egress::add(&mut a, &other_port, alice)
            .await
            .expect("add origin")
    );
    let first = egress::list(&mut a)
        .await
        .expect("read allowlist")
        .remove(0);
    assert!(
        !egress::add(&mut b, &other_port, bob)
            .await
            .expect("repeat add")
    );

    let (one, two) = tokio::join!(
        egress::add(&mut a, &git, alice),
        egress::add(&mut b, &git, bob)
    );
    assert_ne!(
        one.expect("first concurrent insert"),
        two.expect("second concurrent insert")
    );
    let entries = egress::list(&mut a).await.expect("read allowlist");
    assert_eq!(entries[0].origin, git);
    assert_eq!(entries[1], first);
    assert_eq!(first.creator.as_str(), "alice");
    assert_eq!(first.created_by, alice);
    assert!(
        egress::remove(&mut a, &other_port)
            .await
            .expect("remove origin")
    );
    assert!(
        !egress::remove(&mut a, &other_port)
            .await
            .expect("repeat removal")
    );
    assert_eq!(
        egress::list(&mut a).await.expect("read allowlist"),
        &entries[..1]
    );
}

#[tokio::test]
async fn sql_and_model_agree_on_allowed_origins() {
    let fixture = TestDb::start().await;
    let mut conn = fixture
        .db()
        .pool()
        .acquire()
        .await
        .expect("acquire database connection");
    let alice = user(&mut conn, "alice").await;
    let longest = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    let oversized = format!("{longest}a");
    let long_label = format!("{}.example", "a".repeat(64));
    for (host, port) in [
        ("git.example", 1),
        ("git.example", 65535),
        ("git.example", 0),
        ("git.example", 65536),
        ("git.example", -1),
        ("1.1example", 443),
        ("a-b.example", 443),
        ("xn--bcher-kva.example", 443),
        (&longest, 443),
        (&oversized, 443),
        (&long_label, 443),
        ("", 443),
        ("git", 443),
        ("GIT.example", 443),
        ("*.example", 443),
        ("git.example.", 443),
        ("git..example", 443),
        ("git.example\n", 443),
        ("git-.example", 443),
        ("git.-example", 443),
        ("g_it.example", 443),
        ("gít.example", 443),
        ("https://git.example", 443),
        ("git.example:443", 443),
        ("git.example/path", 443),
        ("127.0.0.1", 443),
        ("0177.0.0.01", 443),
        ("0x7f.0x0.0x0.0x1", 443),
        ("2130706433", 443),
        ("0x7f000001", 443),
        ("1.0x", 443),
        ("::1", 443),
        ("[::1]", 443),
    ] {
        let accepted =
            u16::try_from(port).is_ok_and(|port| EgressOrigin::new(host.into(), port).is_ok());
        let result =
            sqlx::query("INSERT INTO egress_origins (host, port, created_by) VALUES ($1, $2, $3)")
                .bind(host)
                .bind(port)
                .bind(alice)
                .execute(&mut *conn)
                .await;
        if accepted {
            result.expect("SQL should accept the model's valid origin");
        } else {
            let error = result.expect_err("SQL should reject the model's invalid origin");
            assert_eq!(
                error
                    .as_database_error()
                    .and_then(|error| error.code())
                    .as_deref(),
                Some("23514"),
                "{host:?}:{port}"
            );
        }
    }
}
