#![cfg(feature = "testing")]

use std::{num::NonZeroU64, time::Duration};

use futures_util::TryStreamExt;
use obsr_db::{
    mcp::{
        self, AppendOutcome, ClaimOutcome, CompletionClaim, ConsumeOutcome, CreateError,
        McpStoreError, Sha256Digest, UploadSpec,
        handoffs::{
            self, Authorization, AuthorizeOutcome, ConsumeOutcome as HandoffConsumeOutcome,
            CreateError as HandoffCreateError, HandoffPurpose, NewHandoff,
        },
    },
    testing::TestDb,
};
use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

const TTL: Duration = Duration::from_secs(3600);
const TARGET: Sha256Digest = Sha256Digest([1; 32]);
const OTHER_TARGET: Sha256Digest = Sha256Digest([2; 32]);
const TOOL: &str = "source";
const ACTION: &str = "upload";
const PAYLOAD: &[u8] = b"abcdef";

async fn user(conn: &mut PgConnection, login: &str) -> i64 {
    sqlx::query_scalar("INSERT INTO users (login) VALUES ($1) RETURNING id")
        .bind(login)
        .fetch_one(conn)
        .await
        .expect("seed MCP subject")
}

async fn sha256(conn: &mut PgConnection, data: &[u8]) -> Sha256Digest {
    let digest: Vec<u8> = sqlx::query_scalar("SELECT sha256($1::bytea)")
        .bind(data)
        .fetch_one(conn)
        .await
        .expect("hash the fixture bytes");
    Sha256Digest(digest.try_into().expect("SHA-256 is 32 bytes"))
}

async fn upload_spec(conn: &mut PgConnection, subject_id: i64) -> UploadSpec<'static> {
    UploadSpec {
        subject_id,
        tool: TOOL,
        action: ACTION,
        target_digest: TARGET,
        size: NonZeroU64::new(PAYLOAD.len() as u64).expect("nonempty fixture"),
        sha256: sha256(conn, PAYLOAD).await,
    }
}

async fn upload(conn: &mut PgConnection, subject: i64) -> Uuid {
    let spec = upload_spec(conn, subject).await;
    mcp::create_upload(conn, spec, TTL, 100)
        .await
        .expect("create upload")
        .id
}

async fn append(
    conn: &mut PgConnection,
    id: Uuid,
    subject: i64,
    offset: u64,
    data: &[u8],
) -> AppendOutcome {
    let digest = sha256(conn, data).await;
    mcp::append_chunk(conn, id, subject, TARGET, offset, data, digest)
        .await
        .expect("append request")
}

async fn claim(conn: &mut PgConnection, id: Uuid, subject: i64) -> CompletionClaim {
    match mcp::claim_complete(conn, id, subject, TARGET, TTL)
        .await
        .expect("claim request")
    {
        ClaimOutcome::Claimed(claim) => claim,
        _ => panic!("expected an available completion claim"),
    }
}

async fn chunks(conn: &mut PgConnection, claim: &CompletionClaim) -> Vec<(u64, Vec<u8>)> {
    mcp::chunks(conn, claim)
        .map_ok(|chunk| (chunk.offset, chunk.data))
        .try_collect()
        .await
        .expect("read completion stream")
}

async fn chunk_count(conn: &mut PgConnection, id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM mcp_upload_chunks WHERE upload_id = $1")
        .bind(id)
        .fetch_one(conn)
        .await
        .expect("count persisted chunks")
}

async fn expire_uploads(conn: &mut PgConnection, ids: &[Uuid]) {
    sqlx::query(
        "UPDATE mcp_upload_sessions
         SET created_at = statement_timestamp() - interval '2 hours',
             expires_at = statement_timestamp() - interval '1 hour'
         WHERE id = ANY($1)",
    )
    .bind(ids)
    .execute(conn)
    .await
    .expect("expire uploads without sleeping");
}

async fn expire_lease(conn: &mut PgConnection, id: Uuid) {
    sqlx::query(
        "UPDATE mcp_upload_sessions
         SET completing_until = statement_timestamp() - interval '1 minute'
         WHERE id = $1",
    )
    .bind(id)
    .execute(conn)
    .await
    .expect("expire completion lease without sleeping");
}

async fn confirmation(conn: &mut PgConnection, subject: i64) -> Uuid {
    mcp::issue_confirmation(conn, subject, TOOL, ACTION, TARGET, TTL)
        .await
        .expect("issue confirmation")
}

async fn expire_confirmations(conn: &mut PgConnection, ids: &[Uuid]) {
    sqlx::query(
        "UPDATE mcp_confirmations
         SET created_at = statement_timestamp() - interval '2 hours',
             expires_at = statement_timestamp() - interval '1 hour'
         WHERE id = ANY($1)",
    )
    .bind(ids)
    .execute(conn)
    .await
    .expect("expire confirmations without sleeping");
}

#[tokio::test]
async fn chunk_retries_validate_content_and_preserve_sequential_progress() {
    let fixture = TestDb::start().await;
    let mut conn = fixture.db().pool().acquire().await.expect("connect");
    let subject = user(&mut conn, "owner").await;
    let id = upload(&mut conn, subject).await;
    let digest = sha256(&mut conn, b"ab").await;

    assert!(matches!(
        append(&mut conn, id, subject, 2, b"cd").await,
        AppendOutcome::OutOfOrder { received: 0 }
    ));
    assert!(matches!(
        mcp::append_chunk(&mut conn, id, subject, TARGET, 0, b"zz", digest).await,
        Ok(AppendOutcome::Mismatch)
    ));
    for data in [b"".as_slice(), &[0; 49_153]] {
        assert!(matches!(
            mcp::append_chunk(&mut conn, id, subject, TARGET, 0, data, digest).await,
            Err(McpStoreError::InvalidChunkLength)
        ));
    }
    assert!(matches!(
        append(&mut conn, id, subject, 0, b"ab").await,
        AppendOutcome::Appended { received: 2 }
    ));
    assert!(matches!(
        mcp::claim_complete(&mut conn, id, subject, TARGET, TTL).await,
        Ok(ClaimOutcome::Incomplete { received: 2 })
    ));
    for (offset, data, digest) in [
        (0, b"zz".as_slice(), digest),
        (0, b"zz".as_slice(), sha256(&mut conn, b"zz").await),
        (1, b"bc".as_slice(), sha256(&mut conn, b"bc").await),
        (2, b"cdefg".as_slice(), sha256(&mut conn, b"cdefg").await),
    ] {
        assert!(matches!(
            mcp::append_chunk(&mut conn, id, subject, TARGET, offset, data, digest).await,
            Ok(AppendOutcome::Mismatch)
        ));
    }
    assert!(matches!(
        append(&mut conn, id, subject, 2, b"cd").await,
        AppendOutcome::Appended { received: 4 }
    ));
    assert!(matches!(
        append(&mut conn, id, subject, 0, b"ab").await,
        AppendOutcome::Duplicate { received: 4 }
    ));
    assert!(matches!(
        append(&mut conn, id, subject, 4, b"ef").await,
        AppendOutcome::Appended { received: 6 }
    ));

    let claim = claim(&mut conn, id, subject).await;
    assert_eq!(claim.size(), PAYLOAD.len() as u64);
    assert_eq!(claim.sha256(), sha256(&mut conn, PAYLOAD).await);
    assert_eq!(
        chunks(&mut conn, &claim).await,
        [
            (0, b"ab".to_vec()),
            (2, b"cd".to_vec()),
            (4, b"ef".to_vec())
        ]
    );
}

#[tokio::test]
async fn accepted_chunk_lengths_include_both_boundaries() {
    let fixture = TestDb::start().await;
    let mut conn = fixture.db().pool().acquire().await.expect("connect");
    let subject = user(&mut conn, "owner").await;
    let payload = vec![42; 49_153];
    let spec = UploadSpec {
        subject_id: subject,
        tool: TOOL,
        action: ACTION,
        target_digest: TARGET,
        size: NonZeroU64::new(49_153).expect("positive upload size"),
        sha256: sha256(&mut conn, &payload).await,
    };
    let session = mcp::create_upload(&mut conn, spec, TTL, 1)
        .await
        .expect("create upload");
    assert!(matches!(
        append(&mut conn, session.id, subject, 0, &payload[..49_152]).await,
        AppendOutcome::Appended { received: 49_152 }
    ));
    assert!(matches!(
        append(&mut conn, session.id, subject, 49_152, &payload[49_152..]).await,
        AppendOutcome::Appended { received: 49_153 }
    ));
}

#[tokio::test]
async fn uploads_do_not_disclose_sessions_to_the_wrong_subject_or_target() {
    let fixture = TestDb::start().await;
    let mut conn = fixture.db().pool().acquire().await.expect("connect");
    let subject = user(&mut conn, "owner").await;
    let other = user(&mut conn, "other").await;
    let id = upload(&mut conn, subject).await;
    let digest = sha256(&mut conn, PAYLOAD).await;

    for (subject, target) in [(other, TARGET), (subject, OTHER_TARGET)] {
        assert!(matches!(
            mcp::append_chunk(&mut conn, id, subject, target, 0, PAYLOAD, digest).await,
            Ok(AppendOutcome::NotFound)
        ));
        assert!(matches!(
            mcp::claim_complete(&mut conn, id, subject, target, TTL).await,
            Ok(ClaimOutcome::NotFound)
        ));
    }
    assert!(matches!(
        mcp::append_chunk(&mut conn, id, subject, TARGET, 0, PAYLOAD, digest).await,
        Ok(AppendOutcome::Appended { received: 6 })
    ));
    expire_uploads(&mut conn, &[id]).await;
    assert!(matches!(
        mcp::append_chunk(&mut conn, id, subject, TARGET, 0, PAYLOAD, digest).await,
        Ok(AppendOutcome::Expired)
    ));
    assert!(matches!(
        mcp::claim_complete(&mut conn, id, subject, TARGET, TTL).await,
        Ok(ClaimOutcome::Expired)
    ));
}

#[tokio::test]
async fn concurrent_append_and_claim_have_one_winner_and_reclaim_fences_the_old_claim() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut a = pool.acquire().await.expect("connect first client");
    let mut b = pool.acquire().await.expect("connect second client");
    let subject = user(&mut a, "owner").await;
    let id = upload(&mut a, subject).await;
    let digest = sha256(&mut a, PAYLOAD).await;

    let appended = tokio::join!(
        mcp::append_chunk(&mut a, id, subject, TARGET, 0, PAYLOAD, digest),
        mcp::append_chunk(&mut b, id, subject, TARGET, 0, PAYLOAD, digest),
    );
    assert!(matches!(
        appended,
        (
            Ok(AppendOutcome::Appended { received: 6 }),
            Ok(AppendOutcome::Duplicate { received: 6 })
        ) | (
            Ok(AppendOutcome::Duplicate { received: 6 }),
            Ok(AppendOutcome::Appended { received: 6 })
        )
    ));
    assert_eq!(chunk_count(&mut a, id).await, 1);

    let claimed = tokio::join!(
        mcp::claim_complete(&mut a, id, subject, TARGET, TTL),
        mcp::claim_complete(&mut b, id, subject, TARGET, TTL),
    );
    let old = match claimed {
        (Ok(ClaimOutcome::Claimed(claim)), Ok(ClaimOutcome::InProgress))
        | (Ok(ClaimOutcome::InProgress), Ok(ClaimOutcome::Claimed(claim))) => claim,
        _ => panic!("expected exactly one completion claim"),
    };
    expire_lease(&mut a, id).await;
    let current = claim(&mut b, id, subject).await;

    assert!(chunks(&mut a, &old).await.is_empty());
    assert!(matches!(
        mcp::finish_complete(&mut a, &old, &json!({"winner": "stale"})).await,
        Err(McpStoreError::Fenced)
    ));
    assert!(matches!(
        mcp::release_complete(&mut a, &old).await,
        Err(McpStoreError::Fenced)
    ));
    assert_eq!(chunks(&mut b, &current).await, [(0, PAYLOAD.to_vec())]);

    mcp::release_complete(&mut b, &current)
        .await
        .expect("release the current claim");
    assert!(matches!(
        append(&mut a, id, subject, 0, PAYLOAD).await,
        AppendOutcome::Duplicate { received: 6 }
    ));
    let final_claim = claim(&mut a, id, subject).await;
    // Lease expiry allows another claimant, but does not supersede this one on its own.
    expire_lease(&mut b, id).await;
    let result = json!({"winner": "current", "bytes": 6});
    mcp::finish_complete(&mut a, &final_claim, &result)
        .await
        .expect("finish the unsuperseded claim");
    assert_eq!(chunk_count(&mut b, id).await, 0);
    assert!(matches!(
        mcp::claim_complete(&mut b, id, subject, TARGET, TTL).await,
        Ok(ClaimOutcome::Completed(cached)) if cached == result
    ));
    let spec = upload_spec(&mut b, subject).await;
    mcp::create_upload(&mut b, spec, TTL, 1)
        .await
        .expect("a completed session no longer counts toward the active limit");
}

#[tokio::test]
async fn concurrent_creation_respects_the_subject_limit_and_cleanup_is_bounded() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut a = pool.acquire().await.expect("connect first client");
    let mut b = pool.acquire().await.expect("connect second client");
    let subject = user(&mut a, "owner").await;
    let other = user(&mut a, "other").await;
    let first = upload_spec(&mut a, subject).await;
    let second = upload_spec(&mut b, subject).await;

    let raced = tokio::join!(
        mcp::create_upload(&mut a, first, TTL, 1),
        mcp::create_upload(&mut b, second, TTL, 1),
    );
    let winner = match raced {
        (Ok(session), Err(CreateError::TooMany)) | (Err(CreateError::TooMany), Ok(session)) => {
            session
        }
        _ => panic!("expected exactly one creation at the active limit"),
    };
    let spec = upload_spec(&mut a, subject).await;
    assert!(matches!(
        mcp::create_upload(&mut a, spec, TTL, 1).await,
        Err(CreateError::TooMany)
    ));

    let mut expired = vec![winner.id];
    for _ in 0..16 {
        expired.push(upload(&mut a, subject).await);
    }
    let other_upload = upload(&mut b, other).await;
    expire_uploads(&mut b, &expired).await;
    expire_uploads(&mut b, &[other_upload]).await;

    let spec = upload_spec(&mut a, subject).await;
    mcp::create_upload(&mut a, spec, TTL, 1)
        .await
        .expect("expired uploads do not count toward the active limit");
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mcp_upload_sessions WHERE id = ANY($1)")
            .bind(&expired)
            .fetch_one(&mut *b)
            .await
            .expect("count the original expired uploads");
    assert_eq!(remaining, 1, "a create prunes at most 16 expired uploads");
    assert!(matches!(
        mcp::claim_complete(&mut b, other_upload, other, TARGET, TTL).await,
        Ok(ClaimOutcome::Expired)
    ));
}

#[tokio::test]
async fn purge_limits_each_table_and_cascades_chunks_but_skips_an_active_lease() {
    let fixture = TestDb::start().await;
    let mut conn = fixture.db().pool().acquire().await.expect("connect");
    let subject = user(&mut conn, "owner").await;
    let leased = upload(&mut conn, subject).await;
    let first = upload(&mut conn, subject).await;
    let second = upload(&mut conn, subject).await;
    for id in [leased, first, second] {
        assert!(matches!(
            append(&mut conn, id, subject, 0, PAYLOAD).await,
            AppendOutcome::Appended { received: 6 }
        ));
    }
    let active = claim(&mut conn, leased, subject).await;
    expire_uploads(&mut conn, &[leased]).await;
    expire_uploads(&mut conn, &[first, second]).await;
    let first_confirmation = confirmation(&mut conn, subject).await;
    let second_confirmation = confirmation(&mut conn, subject).await;
    expire_confirmations(&mut conn, &[first_confirmation, second_confirmation]).await;
    let expired_handoffs = [
        handoff(&mut conn, subject, None).await,
        handoff(&mut conn, subject, None).await,
    ];
    let live_handoff = handoff(&mut conn, subject, None).await;
    expire_handoffs(&mut conn, &expired_handoffs).await;

    assert_eq!(mcp::purge_expired(&mut conn, 1).await.expect("purge"), 3);
    assert_eq!(chunk_count(&mut conn, leased).await, 1);
    assert_eq!(
        chunk_count(&mut conn, first).await + chunk_count(&mut conn, second).await,
        1
    );
    let mut confirmations = 0;
    for id in [first_confirmation, second_confirmation] {
        match mcp::consume_confirmation(&mut conn, id, subject, TOOL, ACTION, TARGET)
            .await
            .expect("check confirmation after purge")
        {
            ConsumeOutcome::Expired => confirmations += 1,
            ConsumeOutcome::NotFound => {}
            _ => panic!("expected an expired or purged confirmation"),
        }
    }
    assert_eq!(confirmations, 1);
    assert_eq!(handoff_count(&mut conn, &expired_handoffs).await, 1);
    assert_eq!(chunks(&mut conn, &active).await, [(0, PAYLOAD.to_vec())]);

    expire_lease(&mut conn, leased).await;
    assert_eq!(
        mcp::purge_expired(&mut conn, 10)
            .await
            .expect("purge after lease expiry"),
        4
    );
    for id in [leased, first, second] {
        assert_eq!(chunk_count(&mut conn, id).await, 0);
    }
    assert_eq!(handoff_count(&mut conn, &expired_handoffs).await, 0);
    assert!(matches!(
        handoffs::client_view(&mut conn, live_handoff, subject).await,
        Ok(Some(_))
    ));
}

#[tokio::test]
async fn confirmation_binds_subject_tool_action_and_digest_and_can_only_be_consumed_once() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut a = pool.acquire().await.expect("connect first client");
    let mut b = pool.acquire().await.expect("connect second client");
    let subject = user(&mut a, "owner").await;
    let other = user(&mut a, "other").await;
    let id = confirmation(&mut a, subject).await;

    assert!(matches!(
        mcp::consume_confirmation(&mut b, id, other, TOOL, ACTION, TARGET).await,
        Ok(ConsumeOutcome::NotFound)
    ));
    for (tool, action, digest) in [
        ("wrong-tool", ACTION, TARGET),
        (TOOL, "wrong-action", TARGET),
        (TOOL, ACTION, OTHER_TARGET),
    ] {
        assert!(matches!(
            mcp::consume_confirmation(&mut b, id, subject, tool, action, digest).await,
            Ok(ConsumeOutcome::Mismatch)
        ));
    }
    let raced = tokio::join!(
        mcp::consume_confirmation(&mut a, id, subject, TOOL, ACTION, TARGET),
        mcp::consume_confirmation(&mut b, id, subject, TOOL, ACTION, TARGET),
    );
    assert!(matches!(
        raced,
        (Ok(ConsumeOutcome::Consumed), Ok(ConsumeOutcome::Used))
            | (Ok(ConsumeOutcome::Used), Ok(ConsumeOutcome::Consumed))
    ));

    let expired = confirmation(&mut a, subject).await;
    expire_confirmations(&mut b, &[expired]).await;
    assert!(matches!(
        mcp::consume_confirmation(&mut a, expired, subject, TOOL, ACTION, TARGET).await,
        Ok(ConsumeOutcome::Expired)
    ));
    assert!(matches!(
        mcp::consume_confirmation(&mut b, expired, other, TOOL, ACTION, TARGET).await,
        Ok(ConsumeOutcome::NotFound)
    ));
}

async fn trigger_token(conn: &mut PgConnection, owner: i64, tag: u8) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO trigger_tokens
            (owner_id, operation, description, digest, ciphertext, nonce, key_id)
         VALUES ($1, 'rebuild', 'handoff fixture', $2, $3, $4, 'fixture-key')
         RETURNING id",
    )
    .bind(owner)
    .bind(&[tag; 32][..])
    .bind(&b"sealed fixture"[..])
    .bind(&[0_u8; 12][..])
    .fetch_one(conn)
    .await
    .expect("seed trigger token")
}

fn handoff_spec(
    subject_id: i64,
    token_id: Option<i64>,
    summary: &serde_json::Value,
) -> NewHandoff<'_> {
    NewHandoff {
        id: Uuid::new_v4(),
        subject_id,
        purpose: if token_id.is_some() {
            HandoffPurpose::Trigger
        } else {
            HandoffPurpose::TokenCreate
        },
        tool: TOOL,
        action: ACTION,
        digest: TARGET,
        summary,
        token_id,
        ttl: TTL,
    }
}

async fn handoff(conn: &mut PgConnection, subject: i64, token: Option<i64>) -> Uuid {
    let summary = json!({"target": "fixture"});
    let spec = handoff_spec(subject, token, &summary);
    let id = spec.id;
    handoffs::create_handoff(conn, spec, 100)
        .await
        .expect("create handoff");
    id
}

async fn expire_handoffs(conn: &mut PgConnection, ids: &[Uuid]) {
    sqlx::query(
        "UPDATE mcp_handoffs
         SET created_at = statement_timestamp() - interval '2 hours',
             expires_at = statement_timestamp() - interval '1 hour'
         WHERE id = ANY($1)",
    )
    .bind(ids)
    .execute(conn)
    .await
    .expect("expire handoffs without sleeping");
}

async fn handoff_count(conn: &mut PgConnection, ids: &[Uuid]) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM mcp_handoffs WHERE id = ANY($1)")
        .bind(ids)
        .fetch_one(conn)
        .await
        .expect("count persisted handoffs")
}

async fn assert_handoff_invalid(conn: &mut PgConnection, id: Uuid, subject: i64, token: i64) {
    assert!(matches!(
        handoffs::client_view(conn, id, subject).await,
        Ok(None)
    ));
    assert!(matches!(
        handoffs::authorize(
            conn,
            id,
            subject,
            Authorization::Trigger {
                expected_token_id: token,
            },
        )
        .await,
        Ok(AuthorizeOutcome::Invalid)
    ));
    for tool in [TOOL, "wrong-tool"] {
        assert!(matches!(
            handoffs::consume(conn, id, subject, tool, ACTION, TARGET).await,
            Ok(HandoffConsumeOutcome::Invalid)
        ));
    }
}

#[tokio::test]
async fn handoff_quota_serializes_concurrent_creation_and_excludes_expired_rows() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut a = pool.acquire().await.expect("connect first client");
    let mut b = pool.acquire().await.expect("connect second client");
    let subject = user(&mut a, "owner").await;
    let other = user(&mut a, "other").await;
    let token = trigger_token(&mut a, subject, 1).await;
    let summary = json!({});
    let first = handoff_spec(subject, Some(token), &summary);
    let second = handoff_spec(subject, None, &summary);
    let (first_id, second_id) = (first.id, second.id);

    let winner = match tokio::join!(
        handoffs::create_handoff(&mut a, first, 1),
        handoffs::create_handoff(&mut b, second, 1),
    ) {
        (Ok(_), Err(HandoffCreateError::TooMany)) => first_id,
        (Err(HandoffCreateError::TooMany), Ok(_)) => second_id,
        _ => panic!("expected exactly one handoff at the subject limit"),
    };
    assert!(matches!(
        handoffs::create_handoff(&mut b, handoff_spec(subject, None, &summary), 1).await,
        Err(HandoffCreateError::TooMany)
    ));
    handoffs::create_handoff(&mut b, handoff_spec(other, None, &summary), 1)
        .await
        .expect("one subject does not use another subject's quota");

    expire_handoffs(&mut a, &[winner]).await;
    handoffs::create_handoff(&mut b, handoff_spec(subject, None, &summary), 1)
        .await
        .expect("an expired handoff does not count toward quota");
}

#[tokio::test]
async fn handoff_creation_rejects_invalid_summaries_and_purpose_token_pairs() {
    let fixture = TestDb::start().await;
    let mut conn = fixture.db().pool().acquire().await.expect("connect");
    let subject = user(&mut conn, "owner").await;
    let token = trigger_token(&mut conn, subject, 1).await;
    let summary = json!({});

    for invalid in [
        json!(null),
        json!([]),
        json!({"value": "x".repeat(4096)}),
        // The compact JSON fits, but JSONB inserts a space after the colon.
        json!({"description": "x".repeat(4078)}),
    ] {
        assert!(matches!(
            handoffs::create_handoff(&mut conn, handoff_spec(subject, None, &invalid), 1).await,
            Err(HandoffCreateError::InvalidInput)
        ));
    }
    for (purpose, token_id) in [
        (HandoffPurpose::Trigger, None),
        (HandoffPurpose::TokenCreate, Some(token)),
    ] {
        let spec = NewHandoff {
            purpose,
            ..handoff_spec(subject, token_id, &summary)
        };
        assert!(matches!(
            handoffs::create_handoff(&mut conn, spec, 1).await,
            Err(HandoffCreateError::InvalidInput)
        ));
    }
    let largest = json!({"description": "x".repeat(4077)});
    handoffs::create_handoff(&mut conn, handoff_spec(subject, Some(token), &largest), 1)
        .await
        .expect("a 4096-byte JSONB summary fits and invalid requests did not fill the quota");
}

#[tokio::test]
async fn handoffs_do_not_disclose_foreign_expired_or_consumed_rows() {
    let fixture = TestDb::start().await;
    let mut conn = fixture.db().pool().acquire().await.expect("connect");
    let subject = user(&mut conn, "owner").await;
    let other = user(&mut conn, "other").await;
    let token = trigger_token(&mut conn, subject, 1).await;
    let id = handoff(&mut conn, subject, Some(token)).await;
    let authorization = Authorization::Trigger {
        expected_token_id: token,
    };

    assert_handoff_invalid(&mut conn, Uuid::new_v4(), subject, token).await;
    assert_handoff_invalid(&mut conn, id, other, token).await;
    let expired_pending = handoff(&mut conn, subject, Some(token)).await;
    let expired_authorized = handoff(&mut conn, subject, Some(token)).await;
    for current in [id, expired_authorized] {
        assert!(matches!(
            handoffs::authorize(&mut conn, current, subject, authorization).await,
            Ok(AuthorizeOutcome::Authorized)
        ));
    }
    expire_handoffs(&mut conn, &[expired_pending, expired_authorized]).await;
    for expired in [expired_pending, expired_authorized] {
        assert_handoff_invalid(&mut conn, expired, subject, token).await;
    }
    assert_handoff_invalid(&mut conn, id, other, token).await;
    assert!(matches!(
        handoffs::consume(&mut conn, id, subject, TOOL, ACTION, TARGET).await,
        Ok(HandoffConsumeOutcome::Consumed { token_id }) if token_id == token
    ));
    assert_handoff_invalid(&mut conn, id, subject, token).await;
}

#[tokio::test]
async fn trigger_handoff_binds_authorization_and_is_consumed_once_after_matching() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut a = pool.acquire().await.expect("connect first client");
    let mut b = pool.acquire().await.expect("connect second client");
    let subject = user(&mut a, "owner").await;
    let token = trigger_token(&mut a, subject, 1).await;
    let wrong_token = trigger_token(&mut a, subject, 2).await;
    let id = handoff(&mut a, subject, Some(token)).await;
    let view = handoffs::client_view(&mut a, id, subject)
        .await
        .expect("read pending handoff")
        .expect("pending handoff is visible to its subject");
    assert!(matches!(view.purpose, HandoffPurpose::Trigger));
    assert_eq!(view.summary, json!({"target": "fixture"}));
    assert_eq!(view.token_id, Some(token));

    for authorization in [
        Authorization::Trigger {
            expected_token_id: wrong_token,
        },
        Authorization::TokenCreate {
            result_token_id: token,
        },
    ] {
        assert!(matches!(
            handoffs::authorize(&mut b, id, subject, authorization).await,
            Ok(AuthorizeOutcome::Invalid)
        ));
    }
    assert!(matches!(
        handoffs::consume(&mut b, id, subject, TOOL, ACTION, TARGET).await,
        Ok(HandoffConsumeOutcome::Pending { expires_at }) if expires_at == view.expires_at
    ));
    assert!(matches!(
        handoffs::authorize(
            &mut a,
            id,
            subject,
            Authorization::Trigger {
                expected_token_id: token,
            },
        )
        .await,
        Ok(AuthorizeOutcome::Authorized)
    ));
    for (tool, action, digest) in [
        ("wrong-tool", ACTION, TARGET),
        (TOOL, "wrong-action", TARGET),
        (TOOL, ACTION, OTHER_TARGET),
    ] {
        assert!(matches!(
            handoffs::consume(&mut b, id, subject, tool, action, digest).await,
            Ok(HandoffConsumeOutcome::Mismatch)
        ));
    }
    let consumed = tokio::join!(
        handoffs::consume(&mut a, id, subject, TOOL, ACTION, TARGET),
        handoffs::consume(&mut b, id, subject, TOOL, ACTION, TARGET),
    );
    assert!(matches!(
        consumed,
        (Ok(HandoffConsumeOutcome::Consumed { token_id }), Ok(HandoffConsumeOutcome::Invalid))
            | (Ok(HandoffConsumeOutcome::Invalid), Ok(HandoffConsumeOutcome::Consumed { token_id }))
            if token_id == token
    ));
}

#[tokio::test]
async fn token_create_handoff_rejects_foreign_tokens_and_keeps_only_the_winning_authorization() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut a = pool.acquire().await.expect("connect first client");
    let mut b = pool.acquire().await.expect("connect second client");
    let subject = user(&mut a, "owner").await;
    let other = user(&mut a, "other").await;
    let foreign = trigger_token(&mut a, other, 1).await;
    let first = trigger_token(&mut a, subject, 2).await;
    let second = trigger_token(&mut a, subject, 3).await;
    let id = handoff(&mut a, subject, None).await;
    let view = handoffs::client_view(&mut b, id, subject)
        .await
        .expect("read pending token creation")
        .expect("pending token creation is visible to its subject");
    assert!(matches!(view.purpose, HandoffPurpose::TokenCreate));
    assert_eq!(view.token_id, None);

    for authorization in [
        Authorization::TokenCreate {
            result_token_id: foreign,
        },
        Authorization::Trigger {
            expected_token_id: first,
        },
    ] {
        assert!(matches!(
            handoffs::authorize(&mut a, id, subject, authorization).await,
            Ok(AuthorizeOutcome::Invalid)
        ));
    }
    let winner = match tokio::join!(
        handoffs::authorize(
            &mut a,
            id,
            subject,
            Authorization::TokenCreate {
                result_token_id: first,
            },
        ),
        handoffs::authorize(
            &mut b,
            id,
            subject,
            Authorization::TokenCreate {
                result_token_id: second,
            },
        ),
    ) {
        (Ok(AuthorizeOutcome::Authorized), Ok(AuthorizeOutcome::Invalid)) => first,
        (Ok(AuthorizeOutcome::Invalid), Ok(AuthorizeOutcome::Authorized)) => second,
        _ => panic!("expected exactly one authorization"),
    };
    assert!(matches!(
        handoffs::consume(&mut b, id, subject, TOOL, ACTION, TARGET).await,
        Ok(HandoffConsumeOutcome::Consumed { token_id }) if token_id == winner
    ));
}

#[tokio::test]
async fn authorization_and_token_creation_roll_back_with_the_caller_transaction() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut conn = pool.acquire().await.expect("connect");
    let subject = user(&mut conn, "owner").await;
    let id = handoff(&mut conn, subject, None).await;

    let mut tx = pool.begin().await.expect("begin token issuance");
    let token = trigger_token(&mut tx, subject, 1).await;
    assert!(matches!(
        handoffs::authorize(
            &mut tx,
            id,
            subject,
            Authorization::TokenCreate {
                result_token_id: token,
            },
        )
        .await,
        Ok(AuthorizeOutcome::Authorized)
    ));
    tx.rollback().await.expect("roll back token issuance");

    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM trigger_tokens WHERE id = $1)")
            .bind(token)
            .fetch_one(&mut *conn)
            .await
            .expect("check rolled-back token");
    assert!(!exists);
    assert!(matches!(
        handoffs::client_view(&mut conn, id, subject).await,
        Ok(Some(view)) if view.purpose == HandoffPurpose::TokenCreate && view.token_id.is_none()
    ));
    assert!(matches!(
        handoffs::consume(&mut conn, id, subject, TOOL, ACTION, TARGET).await,
        Ok(HandoffConsumeOutcome::Pending { .. })
    ));
}

#[tokio::test]
async fn handoffs_are_deleted_with_their_subject_or_token() {
    let fixture = TestDb::start().await;
    let mut conn = fixture.db().pool().acquire().await.expect("connect");
    let subject = user(&mut conn, "subject").await;
    let owner = user(&mut conn, "token-owner").await;
    let token = trigger_token(&mut conn, owner, 1).await;
    let subject_handoff = handoff(&mut conn, subject, None).await;
    let token_handoff = handoff(&mut conn, owner, Some(token)).await;

    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(subject)
        .execute(&mut *conn)
        .await
        .expect("delete handoff subject");
    assert_eq!(handoff_count(&mut conn, &[subject_handoff]).await, 0);
    assert_eq!(handoff_count(&mut conn, &[token_handoff]).await, 1);

    sqlx::query("DELETE FROM trigger_tokens WHERE id = $1")
        .bind(token)
        .execute(&mut *conn)
        .await
        .expect("delete referenced token");
    assert_eq!(handoff_count(&mut conn, &[token_handoff]).await, 0);
}
