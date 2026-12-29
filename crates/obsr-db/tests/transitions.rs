#![cfg(feature = "testing")]

use std::collections::BTreeSet;

use obsr_db::build::jobs::BuildJobState;
use obsr_db::publish::PublishState;
use obsr_db::sign::SignTaskState;
use obsr_db::source::scm::ScmState;
use obsr_db::testing::TestDb;
use obsr_db::transitions::StateMachine;
use obsr_model::scc::RunState;
use obsr_model::types::TransferState;
use sqlx::PgPool;

#[path = "common/transitions.rs"]
mod transitions;

use transitions::Trace;

#[tokio::test]
async fn state_sets_match_the_live_postgres_check_constraints() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    check_states::<BuildJobState>(pool).await;
    check_states::<SignTaskState>(pool).await;
    check_states::<PublishState>(pool).await;
    check_states::<TransferState>(pool).await;
    check_states::<ScmState>(pool).await;
    check_states::<RunState>(pool).await;
    db.close().await;
}

#[tokio::test]
async fn recorder_captures_committed_artifact_transfer_transitions() {
    let db = TestDb::start().await;
    let mut trace = Trace::install(db.db()).await;
    let mut tx = db
        .db()
        .pool()
        .begin()
        .await
        .expect("begin transfer fixture");

    sqlx::query!(
        "INSERT INTO artifact_transfers
             (operation_key, kind, source_package_id, source_revision_id, plan)
         VALUES (sha256('commit'::bytea), 'release', 1, 1, '{}'),
                (sha256('abort-preparing'::bytea), 'release', 1, 1, '{}'),
                (sha256('abort-verified'::bytea), 'aggregate', 1, 1, '{}')"
    )
    .execute(&mut *tx)
    .await
    .expect("register three transfer fixtures");

    sqlx::query!(
        "UPDATE artifact_transfers
         SET state = 'verified', attempt = 1, owner = 'test',
             lease_until = now(), verified_attempt = 1
         WHERE operation_key IN (sha256('commit'::bytea), sha256('abort-verified'::bytea))"
    )
    .execute(&mut *tx)
    .await
    .expect("verify two transfer fixtures");

    sqlx::query!(
        "UPDATE artifact_transfers
         SET state = CASE WHEN operation_key = sha256('commit'::bytea)
                          THEN 'committed' ELSE 'aborted' END,
             owner = NULL, lease_until = NULL, finished_at = now()"
    )
    .execute(&mut *tx)
    .await
    .expect("finish the transfer fixtures");

    trace.expect(&[]).await;
    tx.commit().await.expect("commit transfer fixture");

    let machine = TransferState::MACHINE;
    trace
        .expect(&[
            (machine, None, "preparing"),
            (machine, None, "preparing"),
            (machine, None, "preparing"),
            (machine, Some("preparing"), "verified"),
            (machine, Some("preparing"), "verified"),
            (machine, Some("preparing"), "aborted"),
            (machine, Some("verified"), "aborted"),
            (machine, Some("verified"), "committed"),
        ])
        .await;
    trace.assert_complete::<TransferState>();

    db.close().await;
}

async fn check_states<S: StateMachine>(pool: &PgPool) {
    let constraint = format!("{}_state_check", S::MACHINE);
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT literal[1]
         FROM pg_constraint AS c
         CROSS JOIN LATERAL regexp_matches(pg_get_constraintdef(c.oid), '''([^'']+)''', 'g') AS literal
         WHERE c.conrelid = to_regclass($1) AND c.conname = $2 AND c.contype = 'c'",
    )
    .bind(S::MACHINE)
    .bind(constraint)
    .fetch_all(pool)
    .await
    .expect("read persisted state CHECK constraint");
    assert_eq!(
        names.iter().map(String::as_str).collect::<BTreeSet<_>>(),
        S::STATES.iter().map(|state| state.as_str()).collect(),
        "{} accepted state names",
        S::MACHINE
    );
}
