#![cfg(feature = "testing")]

use std::time::Duration;

use obsr_db::auth::sessions::{
    LoginStateHash, NewLoginRequest, NewSession, PgSessions, SessionError, SessionHash,
    SessionRepository, SessionTokens,
};
use obsr_db::testing::TestDb;
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::sync::Barrier;

async fn seed_user(pool: &PgPool, login: &str) -> i64 {
    sqlx::query_scalar("INSERT INTO users (login) VALUES ($1) RETURNING id")
        .bind(login)
        .fetch_one(pool)
        .await
        .expect("seed session owner")
}

async fn db_time(pool: &PgPool) -> OffsetDateTime {
    sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(pool)
        .await
        .expect("read the database clock")
}

fn session(
    id_hash: SessionHash,
    user_id: i64,
    expires_at: OffsetDateTime,
    idp_sid: Option<&str>,
) -> NewSession<'_> {
    NewSession {
        id_hash,
        user_id,
        csrf_secret: b"csrf-secret",
        tokens: SessionTokens {
            refresh_token_sealed: Some(b"sealed-refresh"),
            id_token_sealed: Some(b"sealed-id-token"),
            access_expires_at: expires_at - time::Duration::hours(2),
            idp_sid,
        },
        expires_at,
    }
}

fn request(state_hash: LoginStateHash, expires_at: OffsetDateTime) -> NewLoginRequest<'static> {
    NewLoginRequest {
        state_hash,
        pkce_verifier_sealed: b"sealed-verifier",
        nonce: "nonce",
        return_to: "/home",
        expires_at,
    }
}

#[tokio::test]
async fn live_sessions_refresh_and_throttle_but_an_expired_session_never_updates() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let user = seed_user(pool, "user").await;
    let now = db_time(pool).await;
    let future = now + time::Duration::hours(1);
    let id = SessionHash([1; 32]);
    let mut tx = pool.begin().await.expect("begin session writes");
    let new_session = session(id, user, future, Some("sid"));
    assert_sealed_id_token_redacted(&new_session, b"sealed-id-token");
    assert_sealed_id_token_redacted(&new_session.tokens, b"sealed-id-token");
    PgSessions
        .create(&mut tx, new_session)
        .await
        .expect("create refreshable session");
    let created = PgSessions
        .get_live(&mut tx, id)
        .await
        .expect("read session")
        .expect("an expired access token is not an expired session");
    assert_eq!(created.user_id, user);
    assert_eq!(created.csrf_secret.as_slice(), b"csrf-secret");
    assert_eq!(created.expires_at, future);
    assert_eq!(
        created.id_token_sealed.as_deref(),
        Some(b"sealed-id-token".as_slice())
    );
    assert_sealed_id_token_redacted(&created, b"sealed-id-token");
    let min_interval = Duration::from_secs(60);
    assert!(
        !PgSessions
            .touch(&mut tx, id, min_interval)
            .await
            .expect("throttle a recent touch")
    );
    sqlx::query("UPDATE ui_sessions SET last_seen_at = last_seen_at - interval '2 minutes'")
        .execute(&mut *tx)
        .await
        .expect("age session activity without sleeping");
    assert!(
        PgSessions
            .touch(&mut tx, id, min_interval)
            .await
            .expect("touch an idle session")
    );
    assert!(
        !PgSessions
            .touch(&mut tx, id, min_interval)
            .await
            .expect("throttle repeated touch")
    );

    let replacement = SessionTokens {
        refresh_token_sealed: Some(b"replacement"),
        id_token_sealed: Some(b"replacement-id-token"),
        access_expires_at: future,
        idp_sid: Some("replacement-sid"),
    };
    assert!(
        PgSessions
            .update_tokens(&mut tx, id, replacement)
            .await
            .expect("rotate tokens")
    );
    let rotated = PgSessions
        .get_live(&mut tx, id)
        .await
        .expect("read rotated session")
        .expect("session remains live");
    assert!(rotated.last_seen_at >= created.last_seen_at);
    assert_eq!(
        rotated.refresh_token_sealed.as_deref(),
        Some(b"replacement".as_slice())
    );
    assert_eq!(rotated.access_expires_at, future);
    assert_eq!(rotated.idp_sid.as_deref(), Some("replacement-sid"));
    assert_eq!(
        rotated.id_token_sealed.as_deref(),
        Some(b"replacement-id-token".as_slice())
    );
    assert!(
        PgSessions
            .update_tokens(
                &mut tx,
                id,
                SessionTokens {
                    id_token_sealed: None,
                    ..replacement
                },
            )
            .await
            .expect("clear the ID token")
    );
    let cleared = PgSessions
        .get_live(&mut tx, id)
        .await
        .expect("read session after clearing token")
        .expect("clearing the token does not expire the session");
    assert!(cleared.id_token_sealed.is_none());

    // Set expiry after this transaction started, to catch checks against transaction time.
    sqlx::query("UPDATE ui_sessions SET expires_at = clock_timestamp()")
        .execute(&mut *tx)
        .await
        .expect("expire the session");
    assert!(
        PgSessions
            .get_live(&mut tx, id)
            .await
            .expect("read expired session")
            .is_none()
    );
    assert!(
        !PgSessions
            .touch(&mut tx, id, Duration::ZERO)
            .await
            .expect("deny expired touch")
    );
    assert!(
        !PgSessions
            .update_tokens(
                &mut tx,
                id,
                SessionTokens {
                    refresh_token_sealed: None,
                    ..replacement
                }
            )
            .await
            .expect("deny expired token rotation")
    );
    tx.commit().await.expect("commit session changes");
    fixture.close().await;
}

fn assert_sealed_id_token_redacted(value: &impl std::fmt::Debug, sealed: &[u8]) {
    let debug = format!("{value:?}");
    assert!(!debug.contains("id_token_sealed"));
    assert!(!debug.contains(&format!("{sealed:?}")));
    assert!(!debug.contains(String::from_utf8_lossy(sealed).as_ref()));
}

#[tokio::test]
async fn legacy_session_insert_can_be_read_and_updated_without_an_id_token() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let user = seed_user(pool, "legacy").await;
    let expires_at = db_time(pool).await + time::Duration::hours(1);
    let id = SessionHash([1; 32]);
    let mut tx = pool.begin().await.expect("begin legacy session writes");
    sqlx::query(
        "INSERT INTO ui_sessions
         (id_hash, user_id, csrf_secret, refresh_token_sealed, access_expires_at, idp_sid, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(id.0.as_slice())
    .bind(user)
    .bind(b"legacy-csrf".as_slice())
    .bind(b"legacy-refresh".as_slice())
    .bind(expires_at)
    .bind("legacy-sid")
    .bind(expires_at)
    .execute(&mut *tx)
    .await
    .expect("insert using the previous version's column list");

    let legacy = PgSessions
        .get_live(&mut tx, id)
        .await
        .expect("read legacy session")
        .expect("legacy session is live");
    assert!(legacy.id_token_sealed.is_none());
    assert!(
        PgSessions
            .update_tokens(&mut tx, id, session(id, user, expires_at, None).tokens)
            .await
            .expect("update legacy session")
    );
    let updated = PgSessions
        .get_live(&mut tx, id)
        .await
        .expect("read updated legacy session")
        .expect("legacy session remains live");
    assert_eq!(
        updated.id_token_sealed.as_deref(),
        Some(b"sealed-id-token".as_slice())
    );
    tx.commit().await.expect("commit legacy session writes");
    fixture.close().await;
}

#[tokio::test]
async fn revocation_targets_the_exact_idp_session_and_local_user() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let owner = seed_user(pool, "owner").await;
    let other = seed_user(pool, "other").await;
    let expires_at = db_time(pool).await + time::Duration::hours(1);
    let mut tx = pool.begin().await.expect("begin revocation test");
    for (key, user, sid) in [
        (1, owner, Some("sid")),
        (2, other, Some("sid")),
        (3, other, Some("SID")),
        (4, owner, None),
        (5, owner, None),
        (6, other, None),
    ] {
        PgSessions
            .create(
                &mut tx,
                session(SessionHash([key; 32]), user, expires_at, sid),
            )
            .await
            .expect("create session fixture");
    }
    assert_eq!(
        PgSessions
            .revoke_by_idp_sid(&mut tx, "sid")
            .await
            .expect("back-channel logout"),
        2
    );
    for key in [1, 2] {
        assert!(
            PgSessions
                .get_live(&mut tx, SessionHash([key; 32]))
                .await
                .expect("read revoked session")
                .is_none()
        );
    }
    assert!(
        PgSessions
            .get_live(&mut tx, SessionHash([3; 32]))
            .await
            .expect("keep different SID")
            .is_some()
    );
    assert_eq!(
        PgSessions
            .revoke_all_for_user(&mut tx, owner)
            .await
            .expect("revoke by user"),
        2
    );
    assert!(
        PgSessions
            .revoke(&mut tx, SessionHash([3; 32]))
            .await
            .expect("revoke by hash")
    );
    assert!(
        !PgSessions
            .revoke(&mut tx, SessionHash([3; 32]))
            .await
            .expect("revoke again")
    );
    assert!(
        PgSessions
            .get_live(&mut tx, SessionHash([6; 32]))
            .await
            .expect("keep unrelated session")
            .is_some()
    );
    tx.commit().await.expect("commit revocations");

    let mut tx = pool.begin().await.expect("test duplicate session hash");
    assert!(matches!(
        PgSessions
            .create(
                &mut tx,
                session(SessionHash([6; 32]), owner, expires_at, None)
            )
            .await,
        Err(SessionError::SessionExists)
    ));
    tx.rollback().await.expect("roll back duplicate session");
    fixture.close().await;
}

#[tokio::test]
async fn concurrent_login_callbacks_consume_unexpired_state_only_once() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let now = db_time(pool).await;
    let live = LoginStateHash([1; 32]);
    let expired = LoginStateHash([2; 32]);
    let mut tx = pool.begin().await.expect("seed login requests");
    PgSessions
        .create_login_request(&mut tx, request(live, now + time::Duration::hours(1)))
        .await
        .expect("store a fresh login request");
    PgSessions
        .create_login_request(&mut tx, request(expired, now))
        .await
        .expect("store an expired login request");
    assert!(
        PgSessions
            .take_login_request(&mut tx, expired)
            .await
            .expect("drop expired state without returning credentials")
            .is_none()
    );
    tx.commit().await.expect("commit login request fixtures");

    let start = Barrier::new(2);
    let callback = async || {
        let mut tx = pool.begin().await.expect("begin login callback");
        start.wait().await;
        let login = PgSessions
            .take_login_request(&mut tx, live)
            .await
            .expect("consume login state");
        tx.commit().await.expect("commit consumption");
        login
    };
    let (a, b) = tokio::join!(callback(), callback());
    assert_ne!(
        a.is_some(),
        b.is_some(),
        "only one callback gets credentials"
    );
    let taken = a.or(b).expect("one consumer");
    assert_eq!(taken.pkce_verifier_sealed.as_slice(), b"sealed-verifier");
    assert_eq!(taken.nonce, "nonce");
    assert_eq!(taken.return_to, "/home");
    let mut tx = pool.begin().await.expect("retry login callback");
    assert!(
        PgSessions
            .take_login_request(&mut tx, live)
            .await
            .expect("block replay")
            .is_none()
    );
    tx.commit().await.expect("commit callback retry");
    fixture.close().await;
}

#[tokio::test]
async fn cleanup_is_bounded_and_leaves_unexpired_state_alone() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let user = seed_user(pool, "owner").await;
    let now = db_time(pool).await;
    let live_time = now + time::Duration::hours(1);
    let mut tx = pool.begin().await.expect("create cleanup fixtures");
    for (key, expires_at) in [(1, now), (2, now), (3, live_time)] {
        PgSessions
            .create(
                &mut tx,
                session(SessionHash([key; 32]), user, expires_at, None),
            )
            .await
            .expect("store session");
    }
    for (key, expires_at) in [(1, now), (2, live_time)] {
        PgSessions
            .create_login_request(&mut tx, request(LoginStateHash([key; 32]), expires_at))
            .await
            .expect("store login state");
    }
    assert_eq!(
        PgSessions
            .delete_expired(&mut tx, 1)
            .await
            .expect("delete a single row"),
        1
    );
    assert_eq!(
        PgSessions
            .delete_expired(&mut tx, 10)
            .await
            .expect("delete remaining expired rows"),
        2
    );
    assert_eq!(
        PgSessions
            .delete_expired(&mut tx, 10)
            .await
            .expect("cleanup is exhausted"),
        0
    );
    assert!(
        PgSessions
            .get_live(&mut tx, SessionHash([3; 32]))
            .await
            .expect("read live session")
            .is_some()
    );
    assert!(
        PgSessions
            .take_login_request(&mut tx, LoginStateHash([2; 32]))
            .await
            .expect("consume live request")
            .is_some()
    );
    tx.commit().await.expect("commit cleanup");
    fixture.close().await;
}
