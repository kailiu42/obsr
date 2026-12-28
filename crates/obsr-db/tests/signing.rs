#![cfg(feature = "testing")]

use std::collections::HashMap;
use std::fmt::Debug;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use obsr_db::build::jobs::{
    BuildJobRepository, BuildJobSelector, CancelMode, JobAttempt, NewBuildJob, PgBuildJobQueue,
    PgBuildJobs, ResultFile,
};
use obsr_db::build::{SchedulerEpoch, Target};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::leader::LeaderElector;
use obsr_db::lease::Claim;
use obsr_db::sign::{
    GlobalKeyInstall, NewSigningKey, PgSignTaskQueue, PgSigningKeys, PublicSigningKey,
    SignCompletion, SignDeferral, SignDeferred, SignOutcome, SignTask, SignTaskError,
    SignTaskState, SignedFile, SignedFormat, SignedOutputs, SigningKeyError, SigningKeyRepository,
    WrappedSecret,
};
use obsr_db::testing::{TestDb, expire_sign_task_lease};
use obsr_db::wakeup::{self, PgWakeupBus, Subscription, Topic, Wakeup, WakeupBus};
use obsr_model::types::{Attempt, BuildOutcome, JobId};
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{PgConnection, PgPool, PgTransaction};
use time::OffsetDateTime;
use tokio::sync::Barrier;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

#[path = "common/metrics.rs"]
mod test_metrics;
#[path = "common/transitions.rs"]
mod transitions;

use test_metrics::CountingRecorder;

const V4: &str = "0123456789abcdef0123456789abcdef01234567";
const V6: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const EXTENDED_ARMOR: &str =
    "-----BEGIN PGP PUBLIC KEY BLOCK-----\nextended\n-----END PGP PUBLIC KEY BLOCK-----";
const CERTIFICATE_A: &str = "-----BEGIN CERTIFICATE-----\nfixture-a\n-----END CERTIFICATE-----";
const CERTIFICATE_B: &str = "-----BEGIN CERTIFICATE-----\nfixture-b\n-----END CERTIFICATE-----";
const CERTIFICATE_C: &str = "-----BEGIN CERTIFICATE-----\nfixture-c\n-----END CERTIFICATE-----";
const LEASE: Duration = Duration::from_secs(30);
const DEADLINE: Duration = Duration::from_secs(5);
const SIGNED: SignOutcome<'static> = SignOutcome::Succeeded {
    key_fingerprint: V4,
};
const REFUSED: SignOutcome<'static> = SignOutcome::Failed {
    error: "signing refused",
};
const UNAVAILABLE_DIAGNOSTIC: &str = "signer temporarily unavailable";
const UNAVAILABLE: SignDeferral<'static> = SignDeferral::Unavailable {
    diagnostic: UNAVAILABLE_DIAGNOSTIC,
};

#[tokio::test]
async fn signing_keys_inherit_only_from_live_projects_and_rotate_per_scope() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let src = shard(pool, "src", "sources").await;
    let repo = shard(pool, "repo", "repositories").await;
    let a = project(pool, "A", src, repo).await;
    let b = project(pool, "A:B", src, repo).await;
    let c = project(pool, "A:B:C", src, repo).await;
    let project_name = "A:B:C".parse().expect("valid project name");
    let keys = PgSigningKeys;
    let mut conn = pool.acquire().await.expect("connect for key reads");
    assert!(
        keys.resolve(&mut conn, &project_name)
            .await
            .expect("resolve empty scope")
            .is_none()
    );

    let global = install_key(pool, None, V4).await;
    let key_a = install_key(pool, Some(a), V6).await;
    let key_b = install_key(pool, Some(b), V4).await;
    let key_c = install_key(pool, Some(c), V6).await;

    for key in [&global, &key_b] {
        let duplicate = sqlx::query(
            "INSERT INTO signing_keys (project_id, fingerprint, algorithm, key_size, user_id, public_key)
             SELECT project_id, fingerprint, algorithm, key_size, user_id, public_key
             FROM signing_keys WHERE id = $1",
        )
        .bind(key.id)
        .execute(pool)
        .await
        .expect_err("second active key in a scope must be rejected by PostgreSQL");
        assert_eq!(
            duplicate
                .as_database_error()
                .and_then(|error| error.constraint()),
            Some("signing_keys_active_scope_key"),
        );
    }

    assert_eq!(
        keys.resolve(&mut conn, &project_name)
            .await
            .expect("resolve own key"),
        Some(key_c),
    );

    let expires_at = OffsetDateTime::from_unix_timestamp(2_000_000_000).expect("valid expiration");
    let mut tx = pool.begin().await.expect("begin extension");
    let extended = keys
        .extend(&mut tx, key_b.id, EXTENDED_ARMOR, Some(expires_at))
        .await
        .expect("extend active key");
    tx.commit().await.expect("commit extension");
    assert_eq!(extended.fingerprint, key_b.fingerprint);
    assert_eq!(extended.public_key, EXTENDED_ARMOR);
    assert_eq!(extended.expires_at, Some(expires_at));

    // Public lookups must work without touching the table that holds encrypted material.
    let mut private = pool.begin().await.expect("begin private table lock");
    sqlx::query("LOCK TABLE signing_key_secrets IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *private)
        .await
        .expect("lock secret storage");
    assert_eq!(
        timeout(DEADLINE, keys.active_global_key(&mut conn))
            .await
            .expect("global key lookup does not wait for secret storage")
            .expect("read active global key")
            .as_ref(),
        Some(&global),
    );
    assert_eq!(
        timeout(DEADLINE, keys.public_key(&mut conn, extended.id))
            .await
            .expect("public lookup does not wait for secret storage")
            .expect("read public key"),
        Some(extended.clone()),
    );
    archive(pool, c).await;
    assert_eq!(
        timeout(DEADLINE, keys.resolve(&mut conn, &project_name))
            .await
            .expect("public resolution does not wait for secret storage")
            .expect("resolve immediate parent key"),
        Some(extended),
    );
    private.rollback().await.expect("unlock secret storage");

    let secret = keys
        .load_secret(&mut conn, key_b.id)
        .await
        .expect("load secret after extension")
        .expect("the extension preserved the secret");
    assert_eq!(secret.kek_id(), "kek-example");
    assert_eq!(secret.envelope(), &[0x13, 0x57, 0x9b, 0xdf]);

    archive(pool, b).await;
    assert_eq!(
        keys.resolve(&mut conn, &project_name)
            .await
            .expect("resolve root key"),
        Some(key_a),
    );
    archive(pool, a).await;
    assert_eq!(
        keys.resolve(&mut conn, &project_name)
            .await
            .expect("resolve global key"),
        Some(global.clone()),
    );

    let (first, second) = tokio::join!(install_key(pool, None, V6), install_key(pool, None, V4));
    let active = keys
        .resolve(&mut conn, &project_name)
        .await
        .expect("resolve rotated global key")
        .expect("rotations preserved an active key");
    let concurrent_retired = match active.id {
        id if id == first.id => second.id,
        id if id == second.id => first.id,
        id => panic!("unexpected active global key {id} after concurrent rotations"),
    };
    for id in [global.id, concurrent_retired] {
        assert!(
            keys.load_secret(&mut conn, id)
                .await
                .expect("look up previously resolved key after rotation")
                .is_none(),
            "retired key {id} must not expose its envelope"
        );
        assert!(
            keys.public_key(&mut conn, id)
                .await
                .expect("read prior public key")
                .expect("rotation preserves public key history")
                .retired_at
                .is_some(),
        );
        let mut tx = pool.begin().await.expect("begin retired extension");
        assert!(matches!(
            keys.extend(&mut tx, id, EXTENDED_ARMOR, None).await,
            Err(SigningKeyError::ActiveKeyNotFound)
        ));
        tx.rollback().await.expect("discard rejected extension");
    }
    drop(conn);
    test.close().await;
}

#[tokio::test]
async fn missing_certificates_page_by_id_while_eligibility_changes() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let keys = PgSigningKeys;
    let src = shard(pool, "src", "sources").await;
    let repo = shard(pool, "repo", "repositories").await;
    let retired_project = project(pool, "Retired", src, repo).await;
    let certified_project = project(pool, "Certified", src, repo).await;
    let expired_project = project(pool, "Expired", src, repo).await;
    let later_project = project(pool, "Later", src, repo).await;
    let last_project = project(pool, "Last", src, repo).await;

    let global = install_key(pool, None, V4).await;
    install_key(pool, Some(retired_project), V4).await;
    let certified = install_key(pool, Some(certified_project), V4).await;
    let expired = install_key(pool, Some(expired_project), V4).await;
    let later = install_key(pool, Some(later_project), V4).await;
    let last = install_key(pool, Some(last_project), V4).await;
    let mut tx = begin_read_committed(pool).await;
    keys.retire_project_key(&mut tx, retired_project)
        .await
        .expect("retire key before scanning")
        .expect("project had an active key");
    assert!(
        keys.set_certificate_if_current(&mut tx, &certified, CERTIFICATE_A)
            .await
            .expect("certify one key before scanning")
    );
    let expired = keys
        .extend(
            &mut tx,
            expired.id,
            &expired.public_key,
            Some(OffsetDateTime::UNIX_EPOCH),
        )
        .await
        .expect("give one candidate an elapsed expiration");
    tx.commit().await.expect("commit scan fixtures");

    let mut conn = pool.acquire().await.expect("connect for certificate scans");
    assert!(
        keys.list_missing_certificates(&mut conn, None, 0)
            .await
            .expect("scan with a zero limit")
            .is_empty()
    );
    let first = keys
        .list_missing_certificates(&mut conn, None, 2)
        .await
        .expect("read first page");
    assert_eq!(first, [global, expired]);
    let cursor = first.last().expect("first page has a cursor");

    // The cursor row disappears from the result set, and an older row becomes eligible.
    let mut tx = begin_read_committed(pool).await;
    assert!(
        keys.set_certificate_if_current(&mut tx, cursor, CERTIFICATE_A)
            .await
            .expect("certify the cursor row")
    );
    let newly_eligible = keys
        .extend(&mut tx, certified.id, EXTENDED_ARMOR, None)
        .await
        .expect("invalidate the earlier certificate");
    tx.commit().await.expect("commit changes between pages");

    let second = keys
        .list_missing_certificates(&mut conn, Some(cursor.id), 2)
        .await
        .expect("resume after the now-certified cursor");
    let last_id = last.id;
    assert_eq!(second, [later, last]);
    assert!(
        keys.list_missing_certificates(&mut conn, Some(last_id), 2)
            .await
            .expect("scan after the last ID")
            .is_empty()
    );
    let restarted = keys
        .list_missing_certificates(&mut conn, None, 3)
        .await
        .expect("restart scan to find newly eligible older keys");
    assert!(
        restarted
            .iter()
            .eq([&first[0], &newly_eligible, &second[0]]),
        "unexpected candidates after restarting scan: {restarted:?}",
    );
    let largest = keys
        .list_missing_certificates(&mut conn, None, u8::MAX)
        .await
        .expect("scan with the largest supported page size");
    assert!(
        largest
            .iter()
            .eq([&first[0], &newly_eligible, &second[0], &second[1]]),
        "unexpected candidates in largest page: {largest:?}",
    );
    drop(conn);
    test.close().await;
}

#[tokio::test]
async fn certificate_writes_recheck_the_expected_certificate_after_a_lock_wait() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let keys = PgSigningKeys;
    let missing = install_key(pool, None, V4).await;
    let mut winner = begin_read_committed(pool).await;
    let mut loser = begin_read_committed(pool).await;
    let blocker = backend_pid(&mut winner).await;
    let waiter = backend_pid(&mut loser).await;

    assert!(
        keys.set_certificate_if_current(&mut winner, &missing, CERTIFICATE_A)
            .await
            .expect("first writer sets the missing certificate")
    );
    assert!(
        !after_lock_release(
            pool,
            blocker,
            Some(waiter),
            keys.set_certificate_if_current(&mut loser, &missing, CERTIFICATE_B),
            winner.commit(),
        )
        .await
        .expect("losing write returns a CAS miss")
    );
    loser
        .commit()
        .await
        .expect("commit without overwriting winner");

    let mut conn = pool.acquire().await.expect("connect for certificate reads");
    let first = keys
        .public_key(&mut conn, missing.id)
        .await
        .expect("read winning certificate")
        .expect("key still exists");
    assert_eq!(first.ssl_certificate.as_deref(), Some(CERTIFICATE_A));

    let mut refresh = begin_read_committed(pool).await;
    assert!(
        keys.set_certificate_if_current(&mut refresh, &first, CERTIFICATE_B)
            .await
            .expect("replace a matching non-null certificate")
    );
    refresh.commit().await.expect("commit certificate refresh");
    let mut stale = begin_read_committed(pool).await;
    assert!(
        !keys
            .set_certificate_if_current(&mut stale, &first, CERTIFICATE_C)
            .await
            .expect("reject a different non-null certificate")
    );
    stale
        .commit()
        .await
        .expect("commit without overwriting refresh");
    assert_eq!(
        keys.public_key(&mut conn, missing.id)
            .await
            .expect("read refreshed certificate")
            .expect("key still exists")
            .ssl_certificate
            .as_deref(),
        Some(CERTIFICATE_B),
    );
    drop(conn);
    test.close().await;
}

#[tokio::test]
async fn certificate_writes_reject_stale_material_and_inactive_key_ids() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let keys = PgSigningKeys;
    let src = shard(pool, "src", "sources").await;
    let repo = shard(pool, "repo", "repositories").await;
    let project_id = project(pool, "Renewed", src, repo).await;
    let mut current = install_key(pool, Some(project_id), V4).await;
    let first_expiry =
        OffsetDateTime::from_unix_timestamp(2_000_000_000).expect("valid expiration");
    let later_expiry =
        OffsetDateTime::from_unix_timestamp(2_100_000_000).expect("valid expiration");
    let mut conn = pool.acquire().await.expect("connect for certificate reads");

    // Change only one CAS field at a time, including both directions for NULL expiration.
    for (armor, expires_at) in [
        (EXTENDED_ARMOR, None),
        (EXTENDED_ARMOR, Some(first_expiry)),
        (EXTENDED_ARMOR, Some(later_expiry)),
        (EXTENDED_ARMOR, None),
    ] {
        let mut tx = begin_read_committed(pool).await;
        let extended = keys
            .extend(&mut tx, current.id, armor, expires_at)
            .await
            .expect("extend the key without changing its fingerprint");
        tx.commit().await.expect("commit the new key version");
        assert_eq!(extended.id, current.id);
        assert_eq!(extended.fingerprint, current.fingerprint);
        assert_eq!(extended.public_key, armor);
        assert_eq!(extended.expires_at, expires_at);

        let mut tx = begin_read_committed(pool).await;
        assert!(
            !keys
                .set_certificate_if_current(&mut tx, &current, CERTIFICATE_A)
                .await
                .expect("check the pre-extension snapshot"),
            "stale snapshot must not certify armor {armor:?} with expiration {expires_at:?}",
        );
        tx.commit()
            .await
            .expect("commit without certifying the key");
        current = extended;
    }

    let mut tx = begin_read_committed(pool).await;
    let replacement = keys
        .create_or_replace(
            &mut tx,
            Some(project_id),
            &NewSigningKey {
                public_key: EXTENDED_ARMOR,
                ..signing_key(V4)
            },
            &signing_secret(),
        )
        .await
        .expect("rotate to identical public material under a new ID");
    tx.commit().await.expect("commit rotation");
    assert_ne!(replacement.id, current.id);

    let mut tx = begin_read_committed(pool).await;
    assert!(
        !keys
            .set_certificate_if_current(&mut tx, &current, CERTIFICATE_A)
            .await
            .expect("reject the retired ID")
    );
    tx.commit()
        .await
        .expect("commit without certifying retired key");
    assert_eq!(
        keys.public_key(&mut conn, replacement.id)
            .await
            .expect("read replacement after stale write")
            .as_ref(),
        Some(&replacement),
    );

    sqlx::query("DELETE FROM projects WHERE id = $1")
        .bind(project_id)
        .execute(pool)
        .await
        .expect("delete the project and its signing keys");
    let mut tx = begin_read_committed(pool).await;
    assert!(
        !keys
            .set_certificate_if_current(&mut tx, &replacement, CERTIFICATE_B)
            .await
            .expect("reject the deleted ID")
    );
    tx.commit()
        .await
        .expect("commit without certifying deleted key");
    assert_eq!(
        keys.public_key(&mut conn, replacement.id)
            .await
            .expect("check deleted key ID"),
        None,
    );
    drop(conn);
    test.close().await;
}

#[tokio::test]
async fn certificate_invalidation_and_replacement_are_atomic_and_public_only() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let keys = PgSigningKeys;
    let secret = signing_secret();
    let initial = expect_global_install(
        install_global(
            pool,
            &NewSigningKey {
                ssl_certificate: Some(CERTIFICATE_A),
                ..signing_key(V4)
            },
            &secret,
        )
        .await,
    );
    let mut conn = pool.acquire().await.expect("connect for key reads");
    let mut private = pool.begin().await.expect("begin private table lock");
    sqlx::query("LOCK TABLE signing_key_secrets IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *private)
        .await
        .expect("lock secret storage");

    timeout(DEADLINE, async {
        let expiry = OffsetDateTime::from_unix_timestamp(2_000_000_000).expect("valid expiration");
        let mut tx = begin_read_committed(pool).await;
        let mut refreshed = keys
            .extend(&mut tx, initial.id, EXTENDED_ARMOR, Some(expiry))
            .await
            .expect("extend before issuing a new certificate");
        assert_eq!(refreshed.ssl_certificate, None);
        assert!(
            keys.set_certificate_if_current(&mut tx, &refreshed, CERTIFICATE_B)
                .await
                .expect("certify the returned snapshot in the extension transaction")
        );
        assert_eq!(
            keys.public_key(&mut conn, initial.id)
                .await
                .expect("read material and certificate while extension is uncommitted")
                .as_ref(),
            Some(&initial),
        );
        tx.commit().await.expect("commit extension and certificate");
        refreshed.ssl_certificate = Some(CERTIFICATE_B.into());
        assert_eq!(
            keys.public_key(&mut conn, initial.id)
                .await
                .expect("read committed material and certificate")
                .as_ref(),
            Some(&refreshed),
        );

        let mut tx = begin_read_committed(pool).await;
        let abandoned = keys
            .extend(&mut tx, initial.id, &initial.public_key, None)
            .await
            .expect("extend before rolling back");
        assert_eq!(abandoned.ssl_certificate, None);
        assert!(
            keys.set_certificate_if_current(&mut tx, &abandoned, CERTIFICATE_C)
                .await
                .expect("stage another certificate before rolling back")
        );
        tx.rollback()
            .await
            .expect("roll back extension and certificate");
        assert_eq!(
            keys.public_key(&mut conn, initial.id)
                .await
                .expect("read original material, expiration and certificate after rollback")
                .as_ref(),
            Some(&refreshed),
        );

        let mut tx = begin_read_committed(pool).await;
        let extended = keys
            .extend(&mut tx, initial.id, &initial.public_key, None)
            .await
            .expect("extend without replacing the certificate");
        tx.commit().await.expect("commit standalone extension");
        assert_eq!(extended.ssl_certificate, None);
        let missing = keys
            .list_missing_certificates(&mut conn, None, 1)
            .await
            .expect("scan the committed extension");
        assert_eq!(missing.as_slice(), std::slice::from_ref(&extended));
    })
    .await
    .expect("public certificate operations must not wait for secret storage");

    private.rollback().await.expect("unlock secret storage");
    assert_key_secret(&mut conn, initial.id, &secret).await;
    drop(conn);
    test.close().await;
}

#[tokio::test]
async fn retiring_a_project_key_falls_back_and_purges_its_envelope() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let src = shard(pool, "src", "sources").await;
    let repo = shard(pool, "repo", "repositories").await;
    let solo = project(pool, "Solo", src, repo).await;
    let solo_name = "Solo".parse().expect("valid project name");
    let solo_key = install_key(pool, Some(solo), V4).await;
    let keys = PgSigningKeys;
    let secret = signing_secret();
    let mut conn = pool.acquire().await.expect("connect for key reads");

    let mut tx = begin_read_committed(pool).await;
    let retired = keys
        .retire_project_key(&mut tx, solo)
        .await
        .expect("retire standalone key")
        .expect("standalone project has an active key");
    assert_eq!(retired.id, solo_key.id);
    tx.rollback().await.expect("roll back retirement");
    assert_eq!(
        keys.resolve(&mut conn, &solo_name)
            .await
            .expect("resolve after rollback")
            .as_ref(),
        Some(&solo_key),
    );
    assert_key_secret(&mut conn, solo_key.id, &secret).await;

    let mut tx = begin_read_committed(pool).await;
    assert_eq!(
        keys.retire_project_key(&mut tx, solo)
            .await
            .expect("retire standalone key again")
            .map(|key| key.id),
        Some(solo_key.id),
    );
    tx.commit().await.expect("commit standalone retirement");
    assert_eq!(
        keys.resolve(&mut conn, &solo_name)
            .await
            .expect("resolve without a fallback key"),
        None,
    );

    let a = project(pool, "A", src, repo).await;
    let b = project(pool, "A:B", src, repo).await;
    let empty = project(pool, "Empty", src, repo).await;
    let a_name = "A".parse().expect("valid project name");
    let b_name = "A:B".parse().expect("valid project name");
    let global = install_key(pool, None, V4).await;
    let key_a = install_key(pool, Some(a), V6).await;
    let mut key_b = install_key(pool, Some(b), V4).await;

    let mut tx = begin_read_committed(pool).await;
    let retired = keys
        .retire_project_key(&mut tx, b)
        .await
        .expect("retire child key")
        .expect("child project has an active key");
    tx.commit().await.expect("commit child retirement");
    key_b.retired_at = Some(retired.retired_at.expect("returned key is marked retired"));
    assert_eq!(retired, key_b, "only the retirement timestamp may change");
    assert_eq!(
        keys.public_key(&mut conn, key_b.id)
            .await
            .expect("read retired public key")
            .as_ref(),
        Some(&key_b),
    );
    assert!(
        keys.load_secret(&mut conn, key_b.id)
            .await
            .expect("look up retired envelope")
            .is_none(),
        "retiring the child key must remove its envelope",
    );
    assert_eq!(
        keys.resolve(&mut conn, &b_name)
            .await
            .expect("resolve parent fallback")
            .as_ref(),
        Some(&key_a),
    );
    assert_key_secret(&mut conn, key_a.id, &secret).await;
    assert_key_secret(&mut conn, global.id, &secret).await;

    let mut tx = begin_read_committed(pool).await;
    let error = keys
        .extend(&mut tx, key_b.id, &key_b.public_key, None)
        .await
        .expect_err("a retired key cannot be extended");
    assert!(
        matches!(error, SigningKeyError::ActiveKeyNotFound),
        "unexpected extension error: {error:?}",
    );
    tx.rollback().await.expect("discard rejected extension");

    let mut tx = begin_read_committed(pool).await;
    for id in [b, empty] {
        assert_eq!(
            keys.retire_project_key(&mut tx, id)
                .await
                .expect("retiring a live project without an active key succeeds"),
            None,
            "project {id} had no active key to retire",
        );
    }
    assert_eq!(
        keys.retire_project_key(&mut tx, a)
            .await
            .expect("retire parent key")
            .map(|key| key.id),
        Some(key_a.id),
    );
    tx.commit().await.expect("commit parent retirement");
    for name in [&a_name, &b_name] {
        assert_eq!(
            keys.resolve(&mut conn, name)
                .await
                .expect("resolve global fallback")
                .as_ref(),
            Some(&global),
            "project {name} should inherit the global key",
        );
    }

    let archived_key = install_key(pool, Some(empty), V6).await;
    archive(pool, empty).await;
    for id in [empty, i64::MAX] {
        let mut tx = begin_read_committed(pool).await;
        let error = keys
            .retire_project_key(&mut tx, id)
            .await
            .expect_err("retirement requires a live project");
        assert!(
            matches!(error, SigningKeyError::ProjectNotFound),
            "unexpected retirement error for project {id}: {error:?}",
        );
        tx.rollback().await.expect("discard rejected retirement");
    }
    assert_key_secret(&mut conn, archived_key.id, &secret).await;
    drop(conn);
    test.close().await;
}

#[tokio::test]
async fn project_key_retirement_and_rotation_serialize_in_both_orders() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let src = shard(pool, "src", "sources").await;
    let repo = shard(pool, "repo", "repositories").await;
    let project_id = project(pool, "Scoped", src, repo).await;
    let name = "Scoped".parse().expect("valid project name");
    let global = install_key(pool, None, V4).await;
    let keys = PgSigningKeys;
    let secret = signing_secret();

    // With no old key row to lock, retirement must wait on the project row.
    let mut rotate = begin_read_committed(pool).await;
    let rotated = keys
        .create_or_replace(&mut rotate, Some(project_id), &signing_key(V4), &secret)
        .await
        .expect("install before retirement");
    let mut retire = begin_read_committed(pool).await;
    let retired = after_lock_release(
        pool,
        backend_pid(&mut rotate).await,
        Some(backend_pid(&mut retire).await),
        keys.retire_project_key(&mut retire, project_id),
        rotate.commit(),
    )
    .await
    .expect("retire after rotation commits")
    .expect("retirement must see the newly installed key");
    assert_eq!(retired.id, rotated.id);
    retire.commit().await.expect("commit retirement");

    let mut conn = pool.acquire().await.expect("connect for key reads");
    assert_eq!(
        keys.resolve(&mut conn, &name)
            .await
            .expect("resolve after retirement wins"),
        Some(global),
    );

    let initial = install_key(pool, Some(project_id), V4).await;
    let mut retire = begin_read_committed(pool).await;
    assert_eq!(
        keys.retire_project_key(&mut retire, project_id)
            .await
            .expect("retire before rotation")
            .map(|key| key.id),
        Some(initial.id),
    );
    let mut rotate = begin_read_committed(pool).await;
    let rotated = after_lock_release(
        pool,
        backend_pid(&mut retire).await,
        Some(backend_pid(&mut rotate).await),
        keys.create_or_replace(&mut rotate, Some(project_id), &signing_key(V6), &secret),
        retire.commit(),
    )
    .await
    .expect("rotate without a conflict after retirement commits");
    rotate.commit().await.expect("commit rotation");
    assert_eq!(
        keys.resolve(&mut conn, &name)
            .await
            .expect("resolve after rotation wins"),
        Some(rotated),
    );
    let active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM signing_keys WHERE project_id = $1 AND retired_at IS NULL",
    )
    .bind(project_id)
    .fetch_one(&mut *conn)
    .await
    .expect("count active project keys");
    assert_eq!(active, 1, "only the replacement key may be active");
    drop(conn);
    test.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_retirements_and_rotations_never_conflict() {
    const WORKERS: usize = 8;
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let src = shard(pool, "src", "sources").await;
    let repo = shard(pool, "repo", "repositories").await;
    let project_id = project(pool, "Scoped", src, repo).await;
    let barrier = Arc::new(Barrier::new(WORKERS));
    let mut workers = JoinSet::new();
    for n in 0..WORKERS {
        let pool = pool.clone();
        let barrier = Arc::clone(&barrier);
        workers.spawn(async move {
            let mut tx = begin_read_committed(&pool).await;
            let keys = PgSigningKeys;
            barrier.wait().await;
            if n % 2 == 0 {
                keys.retire_project_key(&mut tx, project_id)
                    .await
                    .expect("retire without a conflict under contention");
            } else {
                let fingerprint = format!("{n:040x}");
                keys.create_or_replace(
                    &mut tx,
                    Some(project_id),
                    &signing_key(&fingerprint),
                    &signing_secret(),
                )
                .await
                .expect("rotate without a conflict under contention");
            }
            tx.commit().await.expect("commit contender");
        });
    }
    while let Some(worker) = timeout(DEADLINE, workers.join_next())
        .await
        .expect("all project key contenders must finish")
    {
        worker.expect("project key contender task");
    }

    let (total, active, retired_envelopes): (i64, i64, i64) = sqlx::query_as(
        "SELECT count(*),
                count(*) FILTER (WHERE key.retired_at IS NULL),
                count(secret.key_id) FILTER (WHERE key.retired_at IS NOT NULL)
         FROM signing_keys AS key
         LEFT JOIN signing_key_secrets AS secret ON secret.key_id = key.id
         WHERE key.project_id = $1",
    )
    .bind(project_id)
    .fetch_one(pool)
    .await
    .expect("count active keys and retired envelopes");
    assert_eq!(total, 4, "all rotations must persist their public keys");
    assert!(active <= 1, "found {active} active keys for one project");
    assert_eq!(
        retired_envelopes, 0,
        "retired keys must lose their envelopes"
    );
    test.close().await;
}

#[tokio::test]
async fn first_global_install_is_resolvable_with_its_envelope() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let keys = PgSigningKeys;
    let mut conn = pool.acquire().await.expect("connect for key reads");
    assert_eq!(
        keys.active_global_key(&mut conn)
            .await
            .expect("read empty scope"),
        None,
    );

    let secret = signing_secret();
    let key = expect_global_install(install_global(pool, &signing_key(V4), &secret).await);
    assert_eq!(key.project_id, None);
    assert_eq!(key.fingerprint, V4);
    let project = "Missing:Project".parse().expect("valid project name");
    assert_eq!(
        keys.resolve(&mut conn, &project)
            .await
            .expect("resolve global fallback")
            .as_ref(),
        Some(&key),
    );
    assert_eq!(
        keys.active_global_key(&mut conn)
            .await
            .expect("read installed key")
            .as_ref(),
        Some(&key),
    );
    assert_key_secret(&mut conn, key.id, &secret).await;
    drop(conn);
    test.close().await;
}

#[tokio::test]
async fn global_install_keeps_the_project_key_and_its_precedence() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let src = shard(pool, "src", "sources").await;
    let repo = shard(pool, "repo", "repositories").await;
    let project_id = project(pool, "Scoped", src, repo).await;
    let scoped = install_key(pool, Some(project_id), V4).await;
    let keys = PgSigningKeys;
    let mut conn = pool.acquire().await.expect("connect for key reads");
    assert_eq!(
        keys.active_global_key(&mut conn)
            .await
            .expect("read global scope"),
        None,
    );

    let global =
        expect_global_install(install_global(pool, &signing_key(V6), &signing_secret()).await);
    let project = "Scoped".parse().expect("valid project name");
    assert_eq!(
        keys.resolve(&mut conn, &project)
            .await
            .expect("resolve project key"),
        Some(scoped),
    );
    assert_eq!(
        keys.active_global_key(&mut conn)
            .await
            .expect("read global key"),
        Some(global),
    );
    drop(conn);
    test.close().await;
}

#[tokio::test]
async fn global_lookup_ignores_retired_keys_and_install_preserves_their_history() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let previous = install_key(pool, None, V4).await;
    let rotated = install_key(pool, None, V6).await;
    let keys = PgSigningKeys;
    let mut conn = pool.acquire().await.expect("connect for key reads");
    assert_eq!(
        keys.active_global_key(&mut conn)
            .await
            .expect("read rotated key")
            .as_ref(),
        Some(&rotated),
    );

    let retired_at: OffsetDateTime = sqlx::query_scalar(
        "UPDATE signing_keys SET retired_at = clock_timestamp() WHERE id = $1 RETURNING retired_at",
    )
    .bind(rotated.id)
    .fetch_one(&mut *conn)
    .await
    .expect("retire the last active global key");
    assert_eq!(
        keys.active_global_key(&mut conn)
            .await
            .expect("read retired scope"),
        None,
    );
    let fresh =
        expect_global_install(install_global(pool, &signing_key(V4), &signing_secret()).await);
    assert_ne!(fresh.id, previous.id);
    assert_ne!(fresh.id, rotated.id);
    let history = keys
        .public_key(&mut conn, rotated.id)
        .await
        .expect("read retired public key");
    assert_eq!(history.and_then(|key| key.retired_at), Some(retired_at));
    assert_eq!(
        keys.active_global_key(&mut conn)
            .await
            .expect("read fresh global key"),
        Some(fresh),
    );
    drop(conn);
    test.close().await;
}

#[tokio::test]
async fn repeated_global_install_does_not_replace_even_an_expired_key() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let expired = NewSigningKey {
        expires_at: Some(OffsetDateTime::UNIX_EPOCH),
        ..signing_key(V4)
    };
    let secret = signing_secret();
    let installed = expect_global_install(install_global(pool, &expired, &secret).await);
    let other_secret = WrappedSecret::new("another-kek".into(), vec![0x00, 0xff]);
    let repeated = install_global(pool, &signing_key(V6), &other_secret).await;
    assert!(
        matches!(&repeated, GlobalKeyInstall::Existing(key) if key == &installed),
        "repeat must return the unchanged key, got {repeated:?}",
    );

    let mut conn = pool.acquire().await.expect("connect for key reads");
    assert_eq!(
        PgSigningKeys
            .active_global_key(&mut conn)
            .await
            .expect("read original global key")
            .as_ref(),
        Some(&installed),
    );
    assert_key_secret(&mut conn, installed.id, &secret).await;
    let (fingerprints, secrets): (Vec<String>, i64) = sqlx::query_as(
        "SELECT ARRAY(SELECT fingerprint FROM signing_keys),
                (SELECT count(*) FROM signing_key_secrets)",
    )
    .fetch_one(&mut *conn)
    .await
    .expect("read all persisted public keys and count envelopes");
    assert_eq!(
        fingerprints,
        [V4],
        "the second key must not be stored, even as history",
    );
    assert_eq!(secrets, 1, "only the first envelope may be stored");
    drop(conn);
    test.close().await;
}

#[tokio::test]
async fn waiting_global_installer_observes_commit_or_takes_over_after_rollback() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let keys = PgSigningKeys;
    let secret = signing_secret();

    // Run rollback first so neither race starts with a committed key.
    for commit in [false, true] {
        let mut first = begin_read_committed(pool).await;
        let first_key = expect_global_install(
            keys.install_global_key_if_missing(&mut first, &signing_key(V4), &secret)
                .await
                .expect("install first candidate"),
        );
        let mut second = begin_read_committed(pool).await;
        let result = after_lock_release(
            pool,
            backend_pid(&mut first).await,
            Some(backend_pid(&mut second).await),
            keys.install_global_key_if_missing(&mut second, &signing_key(V6), &secret),
            async move {
                if commit {
                    first.commit().await
                } else {
                    first.rollback().await
                }
            },
        )
        .await
        .expect("install after the first transaction finishes");

        if commit {
            assert!(
                matches!(&result, GlobalKeyInstall::Existing(key) if key == &first_key),
                "the waiter must return the committed key, got {result:?}",
            );
            second.commit().await.expect("commit existing lookup");
        } else {
            let second_key = expect_global_install(result);
            assert_eq!(second_key.fingerprint, V6);
            assert_ne!(second_key.id, first_key.id);
            second
                .rollback()
                .await
                .expect("clear the scope for the commit race");
        }
    }
    test.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn eight_global_installers_elect_one_key() {
    const INSTALLERS: usize = 8;
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let barrier = Arc::new(Barrier::new(INSTALLERS));
    let mut workers = JoinSet::new();
    for n in 0..INSTALLERS {
        let pool = pool.clone();
        let barrier = Arc::clone(&barrier);
        workers.spawn(async move {
            let fingerprint = format!("{n:040x}");
            let mut tx = begin_read_committed(&pool).await;
            barrier.wait().await;
            let result = PgSigningKeys
                .install_global_key_if_missing(
                    &mut tx,
                    &signing_key(&fingerprint),
                    &signing_secret(),
                )
                .await
                .expect("install under contention");
            tx.commit().await.expect("commit contender");
            result
        });
    }
    let mut installed = 0;
    let mut observed = None;
    while let Some(worker) = timeout(DEADLINE, workers.join_next())
        .await
        .expect("all global installers must finish")
    {
        let result = worker.expect("global installer task");
        let id = result.key().id;
        assert_eq!(
            *observed.get_or_insert(id),
            id,
            "all contenders must return the same key",
        );
        if matches!(result, GlobalKeyInstall::Installed(_)) {
            installed += 1;
        } else {
            assert!(
                matches!(result, GlobalKeyInstall::Existing(_)),
                "unexpected outcome {result:?}",
            );
        }
    }
    assert_eq!(installed, 1);
    test.close().await;
}

#[tokio::test]
async fn global_install_and_rotation_serialize_in_both_orders() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let keys = PgSigningKeys;
    let secret = signing_secret();

    let mut install = begin_read_committed(pool).await;
    let initial = expect_global_install(
        keys.install_global_key_if_missing(&mut install, &signing_key(V4), &secret)
            .await
            .expect("install before rotation"),
    );
    let mut rotate = begin_read_committed(pool).await;
    let rotated = after_lock_release(
        pool,
        backend_pid(&mut install).await,
        Some(backend_pid(&mut rotate).await),
        keys.create_or_replace(&mut rotate, None, &signing_key(V6), &secret),
        install.commit(),
    )
    .await
    .expect("rotate after install commits");
    rotate.commit().await.expect("commit rotation");

    let mut conn = pool.acquire().await.expect("connect for key reads");
    let retired = keys
        .public_key(&mut conn, initial.id)
        .await
        .expect("read first key");
    assert!(
        retired.is_some_and(|key| key.retired_at.is_some()),
        "rotation must retire the installed key",
    );
    assert_eq!(
        keys.active_global_key(&mut conn)
            .await
            .expect("read rotated key"),
        Some(rotated),
    );
    assert_one_active_global(&mut conn).await;

    let mut rotate = begin_read_committed(pool).await;
    let rotated = keys
        .create_or_replace(&mut rotate, None, &signing_key(V4), &secret)
        .await
        .expect("rotate before install");
    let mut install = begin_read_committed(pool).await;
    let result = after_lock_release(
        pool,
        backend_pid(&mut rotate).await,
        Some(backend_pid(&mut install).await),
        keys.install_global_key_if_missing(&mut install, &signing_key(V6), &secret),
        rotate.commit(),
    )
    .await
    .expect("install after rotation commits");
    assert!(
        matches!(&result, GlobalKeyInstall::Existing(key) if key == &rotated),
        "install must return the newly rotated key, got {result:?}",
    );
    install.commit().await.expect("commit existing lookup");
    assert_eq!(
        keys.active_global_key(&mut conn)
            .await
            .expect("read rotated key"),
        Some(rotated),
    );
    assert_one_active_global(&mut conn).await;
    drop(conn);
    test.close().await;
}

#[tokio::test]
async fn repeatable_read_install_loser_cannot_replace_the_winner() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let keys = PgSigningKeys;
    let secret = signing_secret();
    let mut first = begin_read_committed(pool).await;
    let winner = expect_global_install(
        keys.install_global_key_if_missing(&mut first, &signing_key(V4), &secret)
            .await
            .expect("install winner"),
    );

    let mut stale = pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
        .await
        .expect("begin repeatable read");
    assert_eq!(
        keys.active_global_key(&mut stale)
            .await
            .expect("establish snapshot without the winner"),
        None,
    );
    let loser_secret = WrappedSecret::new("another-kek".into(), vec![0x00, 0xff]);
    let error = after_lock_release(
        pool,
        backend_pid(&mut first).await,
        Some(backend_pid(&mut stale).await),
        keys.install_global_key_if_missing(&mut stale, &signing_key(V6), &loser_secret),
        first.commit(),
    )
    .await
    .expect_err("the stale snapshot cannot install or replace the committed key");
    match error {
        SigningKeyError::ActiveKeyConflict => {}
        SigningKeyError::Database(error) => assert_eq!(
            error
                .as_database_error()
                .and_then(|error| error.code())
                .as_deref(),
            Some("40001"),
            "only a serialization failure is expected here: {error}",
        ),
        other => panic!("unexpected error for a stale snapshot: {other:?}"),
    }
    stale.rollback().await.expect("roll back stale installer");

    let mut conn = pool.acquire().await.expect("connect for key reads");
    assert_eq!(
        keys.active_global_key(&mut conn)
            .await
            .expect("read surviving global key")
            .as_ref(),
        Some(&winner),
    );
    assert_key_secret(&mut conn, winner.id, &secret).await;
    assert_one_active_global(&mut conn).await;
    drop(conn);
    test.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_signing_claims_skip_locked_rows_and_stay_in_their_shard() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let one = repo_fixture(pool, "One").await;
    let two = repo_fixture(pool, "Two").await;
    let mut expected: HashMap<_, _> = seed_signing_jobs(pool, one, 128)
        .await
        .into_iter()
        .collect();
    let other = seed_signing_jobs(pool, two, 1).await[0];
    let (&locked_id, &locked_job_id) = expected.iter().next().expect("seeded a batch");
    expected.remove(&locked_id);
    let mut lock = pool.begin().await.expect("begin claim contention");
    sqlx::query("SELECT id FROM sign_tasks WHERE id = $1 FOR UPDATE")
        .bind(locked_id)
        .execute(&mut *lock)
        .await
        .expect("lock one pending task");

    let queue = PgSignTaskQueue::new(test.db());
    let barrier = Arc::new(Barrier::new(8));
    let mut workers = JoinSet::new();
    for n in 0..8 {
        let queue = queue.clone();
        let barrier = barrier.clone();
        workers.spawn(async move {
            let owner = format!("signer-{n}");
            barrier.wait().await;
            let mut seen = Vec::new();
            loop {
                let batch = queue
                    .claim(&one.shard, 7, LEASE, &owner)
                    .await
                    .expect("claim batch");
                if batch.is_empty() {
                    return seen;
                }
                seen.extend(batch);
            }
        });
    }
    while let Some(worker) = timeout(DEADLINE, workers.join_next())
        .await
        .expect("claimers must not wait on the locked task")
    {
        for claim in worker.expect("signing claimer") {
            assert_eq!(
                expected.remove(&claim.id),
                Some(claim.item.job_id.get()),
                "duplicate or wrong-shard claim: {claim:?}",
            );
            assert_eq!(claim.item.repo_shard_id, one.shard);
            assert_eq!(claim.item.job_attempt.get(), 3);
            assert_eq!(claim.attempt.number(), 1);
        }
    }
    assert!(
        expected.is_empty(),
        "all unlocked tasks in shard one were claimed"
    );
    lock.rollback().await.expect("unlock pending task");
    let released = claim_one(&queue, one.shard).await;
    assert_eq!(
        (released.id, released.item.job_id.get()),
        (locked_id, locked_job_id)
    );
    let remaining = claim_one(&queue, two.shard).await;
    assert_eq!((remaining.id, remaining.item.job_id.get()), other);
    test.close().await;
}

#[tokio::test]
async fn completion_finishes_live_jobs_and_cancels_tasks_for_cancelled_jobs() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let repo = repo_fixture(pool, "Project").await;
    seed_signing_jobs(pool, repo, 3).await;
    let queue = PgSignTaskQueue::new(test.db());
    let bus = PgWakeupBus::connect(test.db())
        .await
        .expect("start dispatch listener");
    let mut hints = bus
        .subscribe(&[Topic::Dispatch])
        .await
        .expect("subscribe to dispatch");
    assert!(matches!(
        queue.claim(&repo.shard, 3, LEASE, "signer\0other").await,
        Err(SignTaskError::InvalidLeaseOwner)
    ));
    let [success, failed, cancelled]: [_; 3] = queue
        .claim(&repo.shard, 3, LEASE, "signer")
        .await
        .expect("claim pending tasks")
        .try_into()
        .expect("three pending tasks");

    for key_fingerprint in ["invalid", "key\0fingerprint"] {
        assert!(matches!(
            queue
                .complete(&success, SignOutcome::Succeeded { key_fingerprint })
                .await,
            Err(SignTaskError::InvalidFingerprint)
        ));
    }
    let done = SignOutcome::Succeeded {
        key_fingerprint: V6,
    };
    assert_eq!(
        queue
            .complete(&success, done)
            .await
            .expect("complete successful signature"),
        SignCompletion::Succeeded,
    );
    assert_hint(&mut hints, "import", repo.shard).await;
    let stored = settled(pool, success.id).await;
    assert_eq!(stored.task_state, "succeeded");
    assert_eq!(stored.fingerprint.as_deref(), Some(V6));
    assert_eq!(stored.job_state, "finished");
    assert_eq!(stored.result.as_deref(), Some("succeeded"));
    assert_eq!(stored.job_finished_at, seeded_finished_at());
    assert!(matches!(
        queue.complete(&success, done).await,
        Err(SignTaskError::LeaseLost(_))
    ));

    assert!(matches!(
        queue
            .complete(
                &failed,
                SignOutcome::Failed {
                    error: "signing\0refused"
                }
            )
            .await,
        Err(SignTaskError::InvalidDiagnostic)
    ));
    let still_running = settled(pool, failed.id).await;
    assert_eq!(still_running.task_state, "running");
    assert_eq!(still_running.job_state, "signing");
    assert_eq!(
        queue
            .complete(
                &failed,
                SignOutcome::Failed {
                    error: "signing refused"
                }
            )
            .await
            .expect("settle permanent signing failure"),
        SignCompletion::Failed,
    );
    assert_hint(&mut hints, "import", repo.shard).await;
    let stored = settled(pool, failed.id).await;
    assert_eq!(stored.task_state, "failed");
    assert_eq!(stored.task_error.as_deref(), Some("signing refused"));
    assert_eq!(stored.signed_outputs, None);
    assert_eq!(stored.job_state, "finished");
    assert_eq!(stored.result.as_deref(), Some("failed"));
    assert_eq!(stored.failure_reason.as_deref(), Some("signing refused"));

    cancel_job(pool, &cancelled).await;
    assert_eq!(
        queue
            .complete(&cancelled, done)
            .await
            .expect("settle cancelled job's task"),
        SignCompletion::Cancelled,
    );
    let stored = settled(pool, cancelled.id).await;
    assert_eq!(stored.task_state, "cancelled");
    assert_eq!(stored.fingerprint, None);
    assert_eq!(stored.job_state, "cancelled");
    assert_eq!(stored.result, None);
    drop(bus);
    test.close().await;
}

#[tokio::test]
async fn malformed_signing_outputs_and_mismatched_claims_leave_the_lease_live() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let repo = repo_fixture(pool, "Validation").await;
    let manifest = arch_result_files();
    let jobs = seed_signing_jobs_with_manifest(pool, repo, 2, &manifest).await;
    let queue = PgSignTaskQueue::new(test.db());
    let claim = claim_one(&queue, repo.shard).await;
    let bus = PgWakeupBus::connect(test.db())
        .await
        .expect("start dispatch listener");
    let mut hints = bus
        .subscribe(&[Topic::Dispatch])
        .await
        .expect("subscribe to dispatch");
    let original = settled(pool, claim.id).await;
    let valid = arch_outputs(&manifest, &claim);

    let (_, other_job_id) = jobs
        .into_iter()
        .find(|&(id, _)| id != claim.id)
        .expect("another signing job exists");
    let mut wrong_job_id = claim.clone();
    wrong_job_id.item.job_id = JobId::new(other_job_id);
    let mut wrong_build_attempt = claim.clone();
    wrong_build_attempt.item.job_attempt = Attempt::new(claim.item.job_attempt.get() - 1);
    for mismatched in [&wrong_job_id, &wrong_build_attempt] {
        assert!(
            matches!(
                queue.complete(mismatched, signed_with(V4, &valid)).await,
                Err(SignTaskError::LeaseLost(lost))
                    if lost.id == claim.id && lost.attempt == claim.attempt
            ),
            "reject a completion for a different build: {mismatched:?}",
        );
    }

    assert!(
        queue.complete(&claim, SIGNED).await.is_err(),
        "legacy success must not bypass the Arch output requirement",
    );
    type Change = fn(&mut SignedOutputs);
    let invalid: [(&str, Change); 9] = [
        ("unknown version", |outputs| outputs.version += 1),
        ("wrong signing attempt", |outputs| outputs.sign_attempt += 1),
        ("empty list", |outputs| outputs.files.clear()),
        ("missing signature", |outputs| {
            outputs.files.remove(0);
        }),
        ("unknown source", |outputs| {
            outputs.files[0].source_name = "missing.pkg.tar.zst".into();
        }),
        ("wrong source digest", |outputs| {
            outputs.files[0].source_sha256 = outputs.files[0].sha256.clone();
        }),
        ("incorrect signature name", |outputs| {
            outputs.files[0].name = outputs.files[0].source_name.clone();
        }),
        ("duplicate mapping", |outputs| {
            outputs.files.push(outputs.files[0].clone());
        }),
        ("wrong format", |outputs| outputs.format = SignedFormat::Apk),
    ];
    for (case, change) in invalid {
        let mut outputs = valid.clone();
        change(&mut outputs);
        assert!(
            queue
                .complete(&claim, signed_with(V4, &outputs))
                .await
                .is_err(),
            "reject {case}: {outputs:?}",
        );
    }
    assert_eq!(settled(pool, claim.id).await, original);
    assert_dispatch_quiet(pool, &mut hints).await;

    assert_eq!(
        queue
            .complete(&claim, signed_with(V4, &valid))
            .await
            .expect("the original lease accepts corrected outputs"),
        SignCompletion::Succeeded,
    );
    assert_hint(&mut hints, "import", repo.shard).await;
    drop(bus);
    test.close().await;
}

#[tokio::test]
async fn invalid_signing_outputs_release_job_and_task_locks_before_returning() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let repo = repo_fixture(pool, "InvalidOutputLocks").await;
    seed_signing_jobs_with_manifest(pool, repo, 1, &arch_result_files()).await;
    let queue = PgSignTaskQueue::new(test.db());
    let claim = claim_one(&queue, repo.shard).await;
    let job_id = claim.item.job_id.get();
    let task_id = claim.id;
    let mut probe = pool
        .begin()
        .await
        .expect("reserve a separate lock probe transaction");
    let (completed, completion) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let worker = tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("start the signing completion runtime");
        let result = runtime.block_on(queue.complete(&claim, SIGNED));
        // Leave the runtime idle so it cannot run a rollback queued by transaction drop.
        if completed.send(result).is_ok() {
            let _ = released.blocking_recv();
        }
    });

    let result = completion.await.expect("receive the signing completion");
    assert!(
        matches!(result, Err(SignTaskError::InvalidOutputs(_))),
        "a signable manifest requires signed outputs: {result:?}",
    );

    let job_state: String =
        sqlx::query_scalar("SELECT state FROM build_jobs WHERE id = $1 FOR UPDATE NOWAIT")
            .bind(job_id)
            .fetch_one(&mut *probe)
            .await
            .expect("invalid signing completion must release the build job row lock");
    let task_state: String =
        sqlx::query_scalar("SELECT state FROM sign_tasks WHERE id = $1 FOR UPDATE NOWAIT")
            .bind(task_id)
            .fetch_one(&mut *probe)
            .await
            .expect("invalid signing completion must release the sign task row lock");
    assert_eq!(
        job_state, "signing",
        "invalid outputs must not finish the build job"
    );
    assert_eq!(
        task_state, "running",
        "invalid outputs must not finish the sign task"
    );
    probe
        .commit()
        .await
        .expect("release the lock probe's row locks");
    release
        .send(())
        .expect("release the signing completion runtime");
    worker.await.expect("join the signing completion worker");
    test.close().await;
}

#[tokio::test]
async fn signing_outputs_are_fenced_after_a_lock_wait_and_only_the_winner_is_persisted() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let repo = repo_fixture(pool, "OutputRace").await;
    let manifest = arch_result_files();
    let [(_, job_id)]: [_; 1] = seed_signing_jobs_with_manifest(pool, repo, 1, &manifest)
        .await
        .try_into()
        .expect("one signing job");
    let queue = PgSignTaskQueue::new(test.db());
    let first = claim_one(&queue, repo.shard).await;
    let first_outputs = arch_outputs(&manifest, &first);
    let bus = PgWakeupBus::connect(test.db())
        .await
        .expect("start dispatch listener");
    let mut hints = bus
        .subscribe(&[Topic::Dispatch])
        .await
        .expect("subscribe to dispatch");

    let mut blocker = pool.begin().await.expect("begin contended completion");
    sqlx::query("SELECT id FROM build_jobs WHERE id = $1 FOR UPDATE")
        .bind(job_id)
        .execute(&mut *blocker)
        .await
        .expect("hold the job lock");
    sqlx::query("SET LOCAL lock_timeout = '1s'")
        .execute(&mut *blocker)
        .await
        .expect("bound the test's task update if lock order regresses");
    let result = after_lock_release(
        pool,
        backend_pid(&mut blocker).await,
        None,
        queue.complete(&first, signed_with(V4, &first_outputs)),
        async {
            // The deadline is after the waiting transaction's start, but before acquisition.
            sqlx::query("UPDATE sign_tasks SET lease_expires_at = clock_timestamp() WHERE id = $1")
                .bind(first.id)
                .execute(&mut *blocker)
                .await?;
            blocker.commit().await
        },
    )
    .await;
    assert!(
        matches!(result, Err(SignTaskError::LeaseLost(_))),
        "check lease expiry after acquiring the job lock: {result:?}",
    );
    let expired = settled(pool, first.id).await;
    assert_eq!(expired.task_state, "running");
    assert_eq!(expired.job_state, "signing");
    assert_eq!(expired.fingerprint, None);
    assert_eq!(expired.signed_outputs, None);
    assert_dispatch_quiet(pool, &mut hints).await;

    assert_eq!(
        queue
            .requeue_expired(&(), 1)
            .await
            .expect("reap the expired attempt"),
        1,
    );
    assert_hint(&mut hints, "sign", repo.shard).await;
    make_signing_task_due(pool, first.id).await;
    let second = claim_one(&queue, repo.shard).await;
    assert_eq!(second.id, first.id);
    assert_eq!(second.attempt.number(), first.attempt.number() + 1);
    assert!(
        matches!(
            queue
                .complete(&first, signed_with(V4, &first_outputs))
                .await,
            Err(SignTaskError::LeaseLost(_))
        ),
        "a late signer must not settle another signer's running attempt",
    );
    let second_outputs = arch_outputs(&manifest, &second);
    let mut competing_outputs = second_outputs.clone();
    competing_outputs.files[0].size += 1;
    let (left, right) = tokio::join!(
        queue.complete(&second, signed_with(V4, &second_outputs)),
        queue.complete(&second, signed_with(V6, &competing_outputs)),
    );
    let (fingerprint, outputs) = match (left, right) {
        (Ok(SignCompletion::Succeeded), Err(SignTaskError::LeaseLost(_))) => (V4, &second_outputs),
        (Err(SignTaskError::LeaseLost(_)), Ok(SignCompletion::Succeeded)) => {
            (V6, &competing_outputs)
        }
        results => panic!("exactly one completion must win: {results:?}"),
    };
    assert_hint(&mut hints, "import", repo.shard).await;

    for (claim, outputs) in [(&first, &first_outputs), (&second, outputs)] {
        assert!(
            matches!(
                queue
                    .complete(claim, signed_with(fingerprint, outputs))
                    .await,
                Err(SignTaskError::LeaseLost(_))
            ),
            "reject both late older attempts and replay of the winner",
        );
    }
    let stored = settled(pool, second.id).await;
    assert_eq!(stored.task_state, "succeeded");
    assert_eq!(stored.job_state, "finished");
    assert_eq!(stored.fingerprint.as_deref(), Some(fingerprint));
    assert_eq!(
        stored.signed_outputs,
        Some(serde_json::to_value(outputs).expect("encode the winning outputs")),
    );
    assert_dispatch_quiet(pool, &mut hints).await;
    drop(bus);
    test.close().await;
}

#[tokio::test]
async fn signing_cancellation_and_rollback_do_not_publish_outputs_or_an_import_hint() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let repo = repo_fixture(pool, "OutputRollback").await;
    let manifest = arch_result_files();
    seed_signing_jobs_with_manifest(pool, repo, 2, &manifest).await;
    let queue = PgSignTaskQueue::new(test.db());
    let [rollback, cancelled]: [_; 2] = queue
        .claim(&repo.shard, 2, LEASE, "signer")
        .await
        .expect("claim work")
        .try_into()
        .expect("two signing claims");
    let bus = PgWakeupBus::connect(test.db())
        .await
        .expect("start dispatch listener");
    let mut hints = bus
        .subscribe(&[Topic::Dispatch])
        .await
        .expect("subscribe to dispatch");

    // Abort at commit, after completion has done its writes and queued the notification.
    sqlx::query(
        "CREATE FUNCTION reject_signing_commit() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             RAISE check_violation USING CONSTRAINT = 'reject_signing_commit';
         END
         $$",
    )
    .execute(pool)
    .await
    .expect("install a test-only commit failure");
    sqlx::query(
        "CREATE CONSTRAINT TRIGGER reject_signing_commit AFTER UPDATE ON build_jobs
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.state = 'finished')
         EXECUTE FUNCTION reject_signing_commit()",
    )
    .execute(pool)
    .await
    .expect("defer the failure until commit");
    let before = settled(pool, rollback.id).await;
    let rollback_outputs = arch_outputs(&manifest, &rollback);
    let result = queue
        .complete(&rollback, signed_with(V4, &rollback_outputs))
        .await;
    assert!(
        matches!(
            &result,
            Err(SignTaskError::Database(error)) if error.as_database_error()
                .and_then(|db| db.constraint()) == Some("reject_signing_commit")
        ),
        "signing completion must surface the deferred commit failure: {result:?}",
    );
    assert_eq!(settled(pool, rollback.id).await, before);
    assert_dispatch_quiet(pool, &mut hints).await;

    let mut blocker = pool.begin().await.expect("begin cancelling the build");
    cancel_job(&mut *blocker, &cancelled).await;
    let cancelled_outputs = arch_outputs(&manifest, &cancelled);
    assert_eq!(
        after_lock_release(
            pool,
            backend_pid(&mut blocker).await,
            None,
            queue.complete(&cancelled, signed_with(V4, &cancelled_outputs)),
            blocker.commit(),
        )
        .await
        .expect("observe cancellation that commits before signing"),
        SignCompletion::Cancelled,
    );
    let stored = settled(pool, cancelled.id).await;
    assert_eq!(stored.task_state, "cancelled");
    assert_eq!(stored.job_state, "cancelled");
    assert_eq!(stored.fingerprint, None);
    assert_eq!(stored.signed_outputs, None);
    assert_dispatch_quiet(pool, &mut hints).await;
    drop(bus);
    test.close().await;
}

#[tokio::test]
async fn reaper_backs_off_then_finishes_an_exhausted_signing_job() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let repo = repo_fixture(pool, "Project").await;
    let (task_id, job_id) = seed_signing_jobs(pool, repo, 1).await[0];
    sqlx::query("UPDATE sign_tasks SET max_attempts = 2 WHERE id = $1")
        .bind(task_id)
        .execute(pool)
        .await
        .expect("limit retries for this fixture");
    let queue = PgSignTaskQueue::new(test.db());
    let counters = CountingRecorder::default();
    let first = claim_one(&queue, repo.shard).await;
    let renewed = queue
        .renew(&first, LEASE * 2)
        .await
        .expect("renew live attempt");
    assert!(renewed > first.lease_expires_at);
    assert_eq!(
        counters
            .record(queue.requeue_expired(&(), 1))
            .await
            .expect("skip live leases"),
        0
    );

    expire_sign_task_lease(pool, first.id)
        .await
        .expect("expire first signing attempt");
    assert!(matches!(
        queue.renew(&first, LEASE).await,
        Err(SignTaskError::LeaseLost(_))
    ));
    assert!(matches!(
        queue.complete(&first, SIGNED).await,
        Err(SignTaskError::LeaseLost(_))
    ));
    let mut lock = pool.begin().await.expect("begin job contention");
    sqlx::query("SELECT id FROM build_jobs WHERE id = $1 FOR UPDATE")
        .bind(job_id)
        .execute(&mut *lock)
        .await
        .expect("lock signing job");
    assert_eq!(
        timeout(DEADLINE, queue.requeue_expired(&(), 1))
            .await
            .expect("reaper must skip locked job without taking its task lock")
            .expect("run concurrent reaper"),
        0,
    );
    lock.rollback().await.expect("unlock signing job");
    assert_eq!(
        counters
            .record(queue.requeue_expired(&(), 1))
            .await
            .expect("retry expired task"),
        1
    );
    let stored = settled(pool, first.id).await;
    assert_eq!(stored.task_state, "pending");
    assert_eq!(stored.job_state, "signing");
    let delayed: bool =
        sqlx::query_scalar("SELECT run_at > updated_at FROM sign_tasks WHERE id = $1")
            .bind(first.id)
            .fetch_one(pool)
            .await
            .expect("check the durable backoff");
    assert!(delayed, "an expired attempt must not hot-loop");
    make_signing_task_due(pool, first.id).await;
    let second = claim_one(&queue, repo.shard).await;
    assert_eq!(second.id, first.id);
    assert_eq!(second.attempt.number(), first.attempt.number() + 1);
    assert!(matches!(
        queue.complete(&first, SIGNED).await,
        Err(SignTaskError::LeaseLost(_))
    ));

    seed_signing_jobs(pool, repo, 1).await;
    let cancelled = claim_one(&queue, repo.shard).await;
    cancel_job(pool, &cancelled).await;
    expire_sign_task_lease(pool, second.id)
        .await
        .expect("expire final signing attempt");
    expire_sign_task_lease(pool, cancelled.id)
        .await
        .expect("expire lease for cancelled job");
    let bus = PgWakeupBus::connect(test.db())
        .await
        .expect("start dispatch listener");
    let mut hints = bus
        .subscribe(&[Topic::Dispatch])
        .await
        .expect("subscribe to dispatch");
    assert_eq!(
        counters
            .record(queue.requeue_expired(&(), 2))
            .await
            .expect("settle expired batch"),
        2
    );
    assert_hint(&mut hints, "import", repo.shard).await;
    let stored = settled(pool, second.id).await;
    assert_eq!(stored.task_state, "failed");
    assert_eq!(stored.task_error.as_deref(), Some("lease expired"));
    assert_eq!(
        stored.job_state, "finished",
        "exhaustion must not strand the build in signing"
    );
    assert_eq!(stored.result.as_deref(), Some("failed"));
    assert_eq!(stored.failure_reason, stored.task_error);
    let stored = settled(pool, cancelled.id).await;
    assert_eq!(stored.task_state, "cancelled");
    assert_eq!(stored.job_state, "cancelled");

    seed_signing_jobs(pool, repo, 2).await;
    let claims = queue
        .claim(&repo.shard, 2, LEASE, "signer")
        .await
        .expect("claim a batch to retry together");
    for claim in claims {
        expire_sign_task_lease(pool, claim.id)
            .await
            .expect("expire an attempt in the batch");
    }
    assert_eq!(
        counters
            .record(queue.requeue_expired(&(), 2))
            .await
            .expect("retry a batch on the same shard"),
        2
    );
    assert_hint(&mut hints, "sign", repo.shard).await;
    for (outcome, expected) in [("pending", 3), ("failed", 1), ("cancelled", 1)] {
        let key = metrics::Key::from_parts(
            "obsr_db_sign_tasks_reaped_total",
            vec![metrics::Label::new("outcome", outcome)],
        );
        assert_eq!(counters.count(&key), expected, "reaped outcome {outcome}");
    }
    drop(bus);
    test.close().await;
}

#[tokio::test]
async fn signing_deferrals_do_not_consume_the_retry_budget() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let repo = repo_fixture(pool, "DeferralBudget").await;
    let (task_id, _) = seed_signing_jobs(pool, repo, 1).await[0];
    sqlx::query("UPDATE sign_tasks SET max_attempts = 2 WHERE id = $1")
        .bind(task_id)
        .execute(pool)
        .await
        .expect("set a two-attempt retry budget");
    let queue = PgSignTaskQueue::new(test.db());
    let bus = PgWakeupBus::connect(test.db())
        .await
        .expect("start dispatch listener");
    let mut hints = bus
        .subscribe(&[Topic::Dispatch])
        .await
        .expect("subscribe to dispatch");

    for attempt in 1..=5 {
        make_signing_task_due(pool, task_id).await;
        let claim = claim_one(&queue, repo.shard).await;
        assert_eq!(claim.id, task_id);
        assert_eq!(claim.attempt.number(), attempt);
        let result = queue
            .defer(&claim, UNAVAILABLE)
            .await
            .expect("defer an unavailable signer without using the budget");
        let stored = settled(pool, task_id).await;
        assert_eq!(
            result,
            SignDeferred::Pending {
                run_at: stored.run_at
            }
        );
        assert_eq!((stored.attempt, stored.deferrals), (attempt, attempt));
        assert_eq!(stored.task_state, "pending");
        assert_eq!(stored.task_error.as_deref(), Some(UNAVAILABLE_DIAGNOSTIC));
        assert_eq!(stored.lease_owner, None);
        assert_eq!(stored.lease_expires_at, None);
        assert_eq!(stored.task_finished_at, None);
        assert_eq!(stored.job_state, "signing");
        assert_eq!(stored.result.as_deref(), Some("succeeded"));
        assert_eq!(stored.job_finished_at, seeded_finished_at());
    }
    assert_dispatch_quiet(pool, &mut hints).await;

    for attempt in 6..=7 {
        make_signing_task_due(pool, task_id).await;
        let claim = claim_one(&queue, repo.shard).await;
        assert_eq!(claim.id, task_id);
        assert_eq!(claim.attempt.number(), attempt);
        expire_sign_task_lease(pool, claim.id)
            .await
            .expect("expire an attempt that consumes budget");
        assert_eq!(
            queue
                .requeue_expired(&(), 1)
                .await
                .expect("reap the expired claim"),
            1,
        );
        let stored = settled(pool, task_id).await;
        assert_eq!((stored.attempt, stored.deferrals), (attempt, 5));
        assert_eq!(stored.task_error.as_deref(), Some("lease expired"));
        if attempt == 6 {
            assert_eq!(stored.task_state, "pending");
            assert_eq!(stored.job_state, "signing");
            assert_eq!(stored.backoff_seconds(), 5.0);
            assert_hint(&mut hints, "sign", repo.shard).await;
        } else {
            assert_eq!(stored.task_state, "failed");
            assert_eq!(stored.job_state, "finished");
            assert_eq!(stored.result.as_deref(), Some("failed"));
            assert_eq!(stored.failure_reason.as_deref(), Some("lease expired"));
            assert_hint(&mut hints, "import", repo.shard).await;
        }
    }
    assert_dispatch_quiet(pool, &mut hints).await;
    drop(bus);
    test.close().await;
}

#[tokio::test]
async fn unavailable_signing_deferrals_back_off_and_cap_at_five_minutes() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let repo = repo_fixture(pool, "DeferralBackoff").await;
    let (task_id, _) = seed_signing_jobs(pool, repo, 1).await[0];
    let queue = PgSignTaskQueue::new(test.db());

    for (deferrals, seconds) in (1..).zip([5.0, 10.0, 20.0, 40.0, 80.0, 160.0, 300.0, 300.0]) {
        make_signing_task_due(pool, task_id).await;
        let claim = claim_one(&queue, repo.shard).await;
        let result = queue
            .defer(&claim, UNAVAILABLE)
            .await
            .expect("defer signing");
        let stored = settled(pool, task_id).await;
        assert_eq!(
            result,
            SignDeferred::Pending {
                run_at: stored.run_at
            }
        );
        assert_eq!(
            stored.backoff_seconds(),
            seconds,
            "backoff after {deferrals} deferrals",
        );
    }
    test.close().await;
}

#[tokio::test]
async fn shutdown_signing_deferral_preserves_queue_position_and_notifies() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let repo = repo_fixture(pool, "ShutdownDeferral").await;
    let (task_id, _) = seed_signing_jobs(pool, repo, 2).await[0];
    let run_at = seeded_finished_at();
    sqlx::query("UPDATE sign_tasks SET run_at = $2 WHERE id = $1")
        .bind(task_id)
        .bind(run_at)
        .execute(pool)
        .await
        .expect("make one task due earlier than the other");
    let queue = PgSignTaskQueue::new(test.db());
    let first = claim_one(&queue, repo.shard).await;
    assert_eq!(first.id, task_id);
    let bus = PgWakeupBus::connect(test.db())
        .await
        .expect("start dispatch listener");
    let mut hints = bus
        .subscribe(&[Topic::Dispatch])
        .await
        .expect("subscribe to dispatch");

    assert_eq!(
        queue
            .defer(&first, SignDeferral::Shutdown)
            .await
            .expect("release the claim on shutdown"),
        SignDeferred::Pending { run_at },
    );
    assert_hint(&mut hints, "sign", repo.shard).await;
    let stored = settled(pool, first.id).await;
    assert_eq!(stored.run_at, run_at);
    assert_eq!(stored.deferrals, 1);
    assert_eq!(stored.task_error.as_deref(), Some("executor shutdown"));

    let resumed = claim_one(&queue, repo.shard).await;
    assert_eq!(
        resumed.id, first.id,
        "shutdown must not move the task to the tail",
    );
    assert_eq!(resumed.attempt.number(), first.attempt.number() + 1);
    drop(bus);
    test.close().await;
}

#[tokio::test]
async fn signing_deferral_rejects_invalid_diagnostics_and_lost_leases() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let repo = repo_fixture(pool, "DeferralFencing").await;
    seed_signing_jobs(pool, repo, 1).await;
    let queue = PgSignTaskQueue::new(test.db());
    let first = claim_one(&queue, repo.shard).await;
    let before = settled(pool, first.id).await;
    assert!(matches!(
        queue
            .defer(
                &first,
                SignDeferral::Unavailable {
                    diagnostic: "signer\0unavailable",
                },
            )
            .await,
        Err(SignTaskError::InvalidDiagnostic)
    ));
    assert_eq!(settled(pool, first.id).await, before);

    queue
        .defer(&first, SignDeferral::Shutdown)
        .await
        .expect("release a live claim");
    assert_signing_lease_lost(&queue, &first).await;

    let resumed = claim_one(&queue, repo.shard).await;
    assert_eq!(resumed.id, first.id);
    assert_eq!(resumed.attempt.number(), first.attempt.number() + 1);
    assert_signing_lease_lost(&queue, &first).await;

    expire_sign_task_lease(pool, resumed.id)
        .await
        .expect("expire the current claim");
    assert_signing_lease_lost(&queue, &resumed).await;
    test.close().await;
}

#[tokio::test]
async fn signing_deferral_respects_cancellation_even_while_waiting_for_the_job_lock() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let repo = repo_fixture(pool, "DeferralCancellation").await;
    seed_signing_jobs(pool, repo, 3).await;
    let arch = "x86_64".parse().expect("valid architecture");
    let leader = LeaderElector::new(test.db())
        .acquire(
            &SchedulerEpoch::election_name(&arch),
            "deferral-cancellation",
        )
        .await
        .expect("elect scheduler")
        .expect("become scheduler");
    let epoch = SchedulerEpoch {
        arch,
        epoch: leader.epoch(),
    };
    let queue = PgSignTaskQueue::new(test.db());
    let [pending, running, contended]: [_; 3] = queue
        .claim(&repo.shard, 3, LEASE, "signer")
        .await
        .expect("claim signing tasks")
        .try_into()
        .expect("three signing claims");
    queue
        .defer(&running, UNAVAILABLE)
        .await
        .expect("give the running cancellation a prior deferral diagnostic");
    make_signing_task_due(pool, running.id).await;
    let running = claim_one(&queue, repo.shard).await;

    let bus = PgWakeupBus::connect(test.db())
        .await
        .expect("start dispatch listener");
    let mut hints = bus
        .subscribe(&[Topic::Dispatch])
        .await
        .expect("subscribe to dispatch");
    let result = queue
        .defer(&pending, UNAVAILABLE)
        .await
        .expect("defer pending work");
    assert!(matches!(result, SignDeferred::Pending { .. }), "{result:?}");
    discard_signing_jobs(
        pool,
        &epoch,
        &[signing_job(&pending), signing_job(&running)],
    )
    .await;
    assert_eq!(
        queue
            .defer(&running, SignDeferral::Shutdown)
            .await
            .expect("defer after the job is cancelled"),
        SignDeferred::Cancelled,
    );

    let mut blocker = pool.begin().await.expect("begin contended cancellation");
    PgBuildJobs
        .cancel(
            &mut blocker,
            &epoch,
            signing_job(&contended),
            CancelMode::Discard,
        )
        .await
        .expect("cancel under the job row lock without committing");
    assert_eq!(
        after_lock_release(
            pool,
            backend_pid(&mut blocker).await,
            None, // defer acquires its own pooled connection.
            queue.defer(&contended, SignDeferral::Shutdown),
            blocker.commit(),
        )
        .await
        .expect("defer after the cancellation commits"),
        SignDeferred::Cancelled,
    );
    for (claim, deferrals, diagnostic) in [
        (&pending, 1, Some(UNAVAILABLE_DIAGNOSTIC)),
        (&running, 1, Some(UNAVAILABLE_DIAGNOSTIC)),
        (&contended, 0, None),
    ] {
        let stored = settled(pool, claim.id).await;
        assert_eq!(stored.task_state, "cancelled");
        assert_eq!(stored.job_state, "cancelled");
        assert_eq!(stored.result, None);
        assert_eq!(stored.deferrals, deferrals);
        assert_eq!(stored.task_error.as_deref(), diagnostic);
        assert!(stored.task_finished_at.is_some());
    }
    assert_dispatch_quiet(pool, &mut hints).await;
    drop(bus);
    drop(leader);
    test.close().await;
}

#[tokio::test]
async fn signing_backlog_counts_pending_deferrals_and_running_tasks_only_in_its_shard() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let repo = repo_fixture(pool, "Backlog").await;
    let other = repo_fixture(pool, "OtherBacklog").await;
    let empty = shard(pool, "repo", "EmptyBacklog").await;
    let (pending_id, _) = seed_signing_jobs(pool, repo, 4).await[0];
    let other_tasks = seed_signing_jobs(pool, other, 2).await;
    sqlx::query("UPDATE sign_tasks SET run_at = 'infinity' WHERE id = $1")
        .bind(pending_id)
        .execute(pool)
        .await
        .expect("keep one never-deferred task pending and not due");

    let queue = PgSignTaskQueue::new(test.db());
    let [running, deferred, terminal]: [_; 3] = queue
        .claim(&repo.shard, 3, LEASE, "signer")
        .await
        .expect("claim tasks for the backlog fixture")
        .try_into()
        .expect("three due tasks");
    queue
        .complete(&terminal, SIGNED)
        .await
        .expect("finish one task");
    queue
        .defer(&running, UNAVAILABLE)
        .await
        .expect("defer a task before reclaiming it");
    make_signing_task_due(pool, running.id).await;
    let reclaimed = claim_one(&queue, repo.shard).await;
    assert_eq!(reclaimed.id, running.id);
    queue
        .defer(&deferred, UNAVAILABLE)
        .await
        .expect("defer a task that stays pending");
    make_signing_task_due(pool, deferred.id).await;
    claim_one(&queue, other.shard).await;

    let oldest = seeded_finished_at();
    let older = oldest - time::Duration::seconds(1);
    for (id, created_at) in [(running.id, oldest), (terminal.id, older)]
        .into_iter()
        .chain(other_tasks.into_iter().map(|(id, _)| (id, older)))
    {
        sqlx::query("UPDATE sign_tasks SET created_at = $2 WHERE id = $1")
            .bind(id)
            .bind(created_at)
            .execute(pool)
            .await
            .expect("set known task creation times");
    }
    let backlog = queue.backlog(repo.shard).await.expect("read shard backlog");
    assert_eq!(
        (backlog.pending, backlog.deferred, backlog.running),
        (2, 1, 1),
    );
    assert_eq!(backlog.oldest_created_at, Some(oldest));

    let backlog = queue
        .backlog(empty)
        .await
        .expect("read empty shard backlog");
    assert_eq!(
        (backlog.pending, backlog.deferred, backlog.running),
        (0, 0, 0),
    );
    assert_eq!(backlog.oldest_created_at, None);
    test.close().await;
}

#[tokio::test]
async fn signing_repository_obeys_the_transition_matrix() {
    const CASES: u32 = 8;
    const BUILD: &str = "build_jobs";
    const SIGN: &str = "sign_tasks";

    let test = TestDb::start().await;
    let pool = test.db().pool();
    let repo = repo_fixture(pool, "SigningTransitions").await;
    let arch = "x86_64".parse().expect("valid architecture");
    let leader = LeaderElector::new(test.db())
        .acquire(&SchedulerEpoch::election_name(&arch), "signing-transitions")
        .await
        .expect("elect scheduler")
        .expect("become scheduler");
    let target = Target {
        repository_id: repo.id,
        arch: arch.clone(),
    };
    let epoch = SchedulerEpoch {
        arch: arch.clone(),
        epoch: leader.epoch(),
    };
    let srcmd5 = "0123456789abcdef0123456789abcdef"
        .parse()
        .expect("valid source checksum");
    let mut tx = pool.begin().await.expect("begin scheduling");
    for name in [
        "cancel-pending",
        "success",
        "failure",
        "cancel",
        "cancel-expired",
        "retry",
        "defer",
        "defer-cancelled",
    ] {
        PgBuildJobs
            .create(
                &mut tx,
                &epoch,
                NewBuildJob {
                    recipe_type: None,
                    recipe_max_jobs: None,
                    target: &target,
                    package_name: &name.parse().expect("valid package name"),
                    job_name: name,
                    srcmd5: &srcmd5,
                    meta: "",
                    meta_md5: &obsr_db::build::meta::meta_md5(""),
                    verifymd5: None,
                    rev: None,
                    versrel: "1-1",
                    bcnt: 1,
                    reason: None,
                    buildinfo: "<buildinfo/>",
                    sign: true,
                    dispatch_score: 0.0,
                },
            )
            .await
            .expect("schedule build requiring a signature");
    }
    tx.commit().await.expect("commit scheduled builds");
    let builds = PgBuildJobQueue::new(test.db())
        .claim(
            &BuildJobSelector {
                worker_incarnation: None,
                host_arch: arch.clone(),
                arch,
                session_id: "signing-transitions".into(),
            },
            CASES,
            LEASE,
            "worker",
        )
        .await
        .expect("claim builds that require signing");
    let delayed_job = builds
        .iter()
        .find(|build| build.item.job_name == "cancel-pending")
        .expect("claim the build designated for pending cancellation")
        .item
        .lease
        .job;
    let mut trace = transitions::Trace::install(test.db()).await;
    let mut tx = pool.begin().await.expect("begin result submission");
    for build in builds {
        PgBuildJobs
            .commit_result(&mut tx, build.item.lease, &BuildOutcome::Succeeded, &[])
            .await
            .expect("submit result requiring a signature");
    }
    tx.commit().await.expect("commit results and signing tasks");
    trace
        .expect(
            [
                [(BUILD, Some("dispatched"), "signing"); CASES as usize],
                [(SIGN, None, "pending"); CASES as usize],
            ]
            .as_flattened(),
        )
        .await;

    sqlx::query("UPDATE sign_tasks SET run_at = 'infinity' WHERE job_id = $1")
        .bind(delayed_job.id.get())
        .execute(pool)
        .await
        .expect("defer one pending signing task");
    let queue = PgSignTaskQueue::new(test.db());
    let [
        success,
        failure,
        cancelled,
        cancelled_expiry,
        retry,
        deferred,
        deferred_cancelled,
    ]: [_; 7] = queue
        .claim(&repo.shard, CASES, LEASE, "signer")
        .await
        .expect("claim only due tasks")
        .try_into()
        .expect("seven due tasks");
    trace.expect(&[(SIGN, Some("pending"), "running"); 7]).await;

    let renewed = queue
        .renew(&retry, LEASE * 2)
        .await
        .expect("renew live claim");
    assert!(renewed > retry.lease_expires_at);
    trace.expect(&[]).await;

    let running_jobs = [&cancelled, &cancelled_expiry, &deferred_cancelled].map(signing_job);
    discard_signing_jobs(pool, &epoch, &running_jobs).await;
    trace
        .expect(&[(BUILD, Some("signing"), "cancelled"); 3])
        .await;

    for (claim, outcome, completion, expected) in [
        (
            &success,
            SIGNED,
            SignCompletion::Succeeded,
            &[
                (SIGN, Some("running"), "succeeded"),
                (BUILD, Some("signing"), "finished"),
            ][..],
        ),
        (
            &failure,
            REFUSED,
            SignCompletion::Failed,
            &[
                (SIGN, Some("running"), "failed"),
                (BUILD, Some("signing"), "finished"),
            ][..],
        ),
        (
            &cancelled,
            SIGNED,
            SignCompletion::Cancelled,
            &[(SIGN, Some("running"), "cancelled")][..],
        ),
    ] {
        assert_eq!(
            queue
                .complete(claim, outcome)
                .await
                .expect("settle signing attempt"),
            completion,
        );
        trace.expect(expected).await;
    }

    assert!(
        queue
            .claim(&repo.shard, CASES, LEASE, "signer")
            .await
            .expect("skip running, terminal, and delayed tasks")
            .is_empty()
    );
    trace.expect(&[]).await;
    assert_eq!(
        queue
            .requeue_expired(&(), CASES)
            .await
            .expect("skip live, pending, and terminal tasks"),
        0,
    );
    trace.expect(&[]).await;

    discard_signing_jobs(pool, &epoch, &[delayed_job]).await;
    trace
        .expect(&[
            (BUILD, Some("signing"), "cancelled"),
            (SIGN, Some("pending"), "cancelled"),
        ])
        .await;

    for claim in [&retry, &cancelled_expiry] {
        expire_sign_task_lease(pool, claim.id)
            .await
            .expect("expire running signing task");
    }
    assert_signing_lease_lost(&queue, &retry).await;
    assert!(
        queue
            .claim(&repo.shard, CASES, LEASE, "signer")
            .await
            .expect("only the reaper may recover expired running tasks")
            .is_empty()
    );
    trace.expect(&[]).await;
    assert_eq!(
        queue
            .requeue_expired(&(), CASES)
            .await
            .expect("reap expired tasks"),
        2
    );
    trace
        .expect(&[
            (SIGN, Some("running"), "pending"),
            (SIGN, Some("running"), "cancelled"),
        ])
        .await;

    for claim in [&retry, &success, &failure, &cancelled, &cancelled_expiry] {
        assert_signing_lease_lost(&queue, claim).await;
        trace.expect(&[]).await;
    }

    sqlx::query("UPDATE sign_tasks SET max_attempts = 2, run_at = now() WHERE id = $1")
        .bind(retry.id)
        .execute(pool)
        .await
        .expect("make the final retry due without waiting");
    let final_claim = claim_one(&queue, repo.shard).await;
    assert_eq!(final_claim.id, retry.id);
    assert_eq!(final_claim.attempt.number(), retry.attempt.number() + 1);
    trace.expect(&[(SIGN, Some("pending"), "running")]).await;
    assert_signing_lease_lost(&queue, &retry).await;
    trace.expect(&[]).await;

    expire_sign_task_lease(pool, final_claim.id)
        .await
        .expect("expire final signing attempt");
    assert_eq!(
        queue
            .requeue_expired(&(), CASES)
            .await
            .expect("reap final attempt"),
        1
    );
    trace
        .expect(&[
            (SIGN, Some("running"), "failed"),
            (BUILD, Some("signing"), "finished"),
        ])
        .await;

    let result = queue
        .defer(&deferred, SignDeferral::Shutdown)
        .await
        .expect("defer a live signing task");
    assert!(matches!(result, SignDeferred::Pending { .. }), "{result:?}");
    trace.expect(&[(SIGN, Some("running"), "pending")]).await;
    assert_eq!(
        queue
            .defer(&deferred_cancelled, SignDeferral::Shutdown)
            .await
            .expect("defer a cancelled build's signing task"),
        SignDeferred::Cancelled,
    );
    trace.expect(&[(SIGN, Some("running"), "cancelled")]).await;
    trace.assert_complete::<SignTaskState>();
    drop(leader);
    test.close().await;
}

async fn discard_signing_jobs(pool: &PgPool, epoch: &SchedulerEpoch, jobs: &[JobAttempt]) {
    let mut tx = pool.begin().await.expect("begin cancelling builds");
    for &job in jobs {
        PgBuildJobs
            .cancel(&mut tx, epoch, job, CancelMode::Discard)
            .await
            .expect("discard build that awaits signing");
    }
    tx.commit().await.expect("commit build cancellations");
}

async fn assert_signing_lease_lost(queue: &PgSignTaskQueue, claim: &Claim<SignTask>) {
    for outcome in [SIGNED, REFUSED] {
        let result = queue.complete(claim, outcome).await;
        assert!(
            matches!(
                result,
                Err(SignTaskError::LeaseLost(lost))
                    if lost.id == claim.id && lost.attempt == claim.attempt
            ),
            "completion must fence {claim:?}, got {result:?}",
        );
    }
    let result = queue.renew(claim, LEASE).await;
    assert!(
        matches!(
            result,
            Err(SignTaskError::LeaseLost(lost))
                if lost.id == claim.id && lost.attempt == claim.attempt
        ),
        "renewal must fence {claim:?}, got {result:?}",
    );
    let result = queue.defer(claim, SignDeferral::Shutdown).await;
    assert!(
        matches!(
            result,
            Err(SignTaskError::LeaseLost(lost))
                if lost.id == claim.id && lost.attempt == claim.attempt
        ),
        "deferral must fence {claim:?}, got {result:?}",
    );
}

async fn install_key(pool: &PgPool, project: Option<i64>, fingerprint: &str) -> PublicSigningKey {
    let mut tx = pool.begin().await.expect("begin rotation");
    let installed = PgSigningKeys
        .create_or_replace(
            &mut tx,
            project,
            &signing_key(fingerprint),
            &signing_secret(),
        )
        .await
        .expect("rotate signing key");
    tx.commit().await.expect("commit rotation");
    installed
}

fn signing_key(fingerprint: &str) -> NewSigningKey<'_> {
    NewSigningKey {
        fingerprint,
        algorithm: "RSA",
        key_size: 4096,
        user_id: "Build Service",
        public_key: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nfixture\n-----END PGP PUBLIC KEY BLOCK-----",
        ssl_certificate: None,
        expires_at: None,
    }
}

fn signing_secret() -> WrappedSecret {
    WrappedSecret::new("kek-example".into(), vec![0x13, 0x57, 0x9b, 0xdf])
}

async fn install_global(
    pool: &PgPool,
    key: &NewSigningKey<'_>,
    secret: &WrappedSecret,
) -> GlobalKeyInstall {
    let mut tx = begin_read_committed(pool).await;
    let result = PgSigningKeys
        .install_global_key_if_missing(&mut tx, key, secret)
        .await
        .expect("install global key");
    tx.commit().await.expect("commit global install");
    result
}

fn expect_global_install(result: GlobalKeyInstall) -> PublicSigningKey {
    match result {
        GlobalKeyInstall::Installed(key) => key,
        other => panic!("expected a fresh global install, got {other:?}"),
    }
}

async fn assert_key_secret(conn: &mut PgConnection, id: i64, expected: &WrappedSecret) {
    let stored = PgSigningKeys
        .load_secret(conn, id)
        .await
        .expect("load installed key envelope")
        .expect("installed key must have an envelope");
    assert_eq!(stored.kek_id(), expected.kek_id());
    assert_eq!(stored.envelope(), expected.envelope());
}

async fn assert_one_active_global(conn: &mut PgConnection) {
    let active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM signing_keys WHERE project_id IS NULL AND retired_at IS NULL",
    )
    .fetch_one(conn)
    .await
    .expect("count active global keys");
    assert_eq!(active, 1);
}

async fn begin_read_committed(pool: &PgPool) -> PgTransaction<'static> {
    pool.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await
        .expect("begin read committed transaction")
}

async fn backend_pid(conn: &mut PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(conn)
        .await
        .expect("identify transaction backend")
}

async fn after_lock_release<T: Debug>(
    pool: &PgPool,
    blocker: i32,
    waiter: Option<i32>,
    contender: impl Future<Output = T>,
    release: impl Future<Output = Result<(), sqlx::Error>>,
) -> T {
    let mut contender = pin!(contender);
    tokio::select! {
        result = &mut contender => panic!("contender returned before waiting for the lock: {result:?}"),
        observed = timeout(DEADLINE, async {
            while !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (
                     SELECT FROM pg_locks WHERE NOT granted
                       AND ($1::int IS NULL OR pid = $1)
                       AND $2 = ANY(pg_blocking_pids(pid))
                 )",
            )
            .bind(waiter)
            .bind(blocker)
            .fetch_one(pool)
            .await
            .expect("inspect PostgreSQL lock wait")
            {
                sleep(Duration::from_millis(10)).await;
            }
        }) => observed.expect("contender must wait on the first transaction's lock"),
    }
    assert!(
        timeout(Duration::from_millis(20), &mut contender)
            .await
            .is_err(),
        "contender must remain blocked until the first transaction finishes",
    );
    release.await.expect("release the lock");
    timeout(DEADLINE, contender)
        .await
        .expect("contender must finish after the lock is released")
}

async fn shard(pool: &PgPool, kind: &str, name: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url)
         VALUES ($1, $2, 'http://internal', 'https://external') RETURNING id",
    )
    .bind(kind)
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("register shard")
}

async fn project(pool: &PgPool, name: &str, src: i64, repo: i64) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO projects (name, src_shard_id, repo_shard_id) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(name)
    .bind(src)
    .bind(repo)
    .fetch_one(pool)
    .await
    .expect("create project")
}

async fn archive(pool: &PgPool, project_id: i64) {
    sqlx::query("UPDATE projects SET deleted_at = now() WHERE id = $1")
        .bind(project_id)
        .execute(pool)
        .await
        .expect("archive project");
}

#[derive(Clone, Copy)]
struct Repo {
    shard: i64,
    id: i64,
}

async fn repo_fixture(pool: &PgPool, name: &str) -> Repo {
    let src = shard(pool, "src", name).await;
    let repo = shard(pool, "repo", name).await;
    let project = project(pool, name, src, repo).await;
    let id = sqlx::query_scalar(
        "INSERT INTO repositories (project_id, name) VALUES ($1, 'standard') RETURNING id",
    )
    .bind(project)
    .fetch_one(pool)
    .await
    .expect("create repository");
    Repo { shard: repo, id }
}

fn seeded_finished_at() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("valid worker completion time")
}

async fn seed_signing_jobs(pool: &PgPool, repo: Repo, count: i32) -> Vec<(i64, i64)> {
    seed_signing_jobs_with_manifest(pool, repo, count, &[]).await
}

async fn seed_signing_jobs_with_manifest(
    pool: &PgPool,
    repo: Repo,
    count: i32,
    manifest: &[ResultFile],
) -> Vec<(i64, i64)> {
    sqlx::query_as(
        "WITH jobs AS (
             INSERT INTO build_jobs
                 (repository_id, arch, package_name, repo_shard_id, job_name, srcmd5, versrel, bcnt,
                  buildinfo, sign, epoch, state, attempt, result, manifest, manifest_digest,
                  committed_lease_id, committed_at, finished_at)
             SELECT $1, 'x86_64', 'pkg' || n, $2, 'job' || n, repeat('0', 32), '1-1', 1,
                    '<buildinfo/>', true, 1, 'signing', 3, 'succeeded', $5::jsonb,
                    sha256(convert_to(jsonb_build_array('succeeded', $5::jsonb)::text, 'UTF8')),
                    nextval('build_job_lease_seq'), $4::timestamptz, $4::timestamptz
             FROM generate_series(1, $3::integer) AS n
             RETURNING id, attempt, repo_shard_id
         )
         INSERT INTO sign_tasks (job_id, job_attempt, repo_shard_id)
         SELECT id, attempt, repo_shard_id FROM jobs RETURNING id, job_id",
    )
    .bind(repo.id)
    .bind(repo.shard)
    .bind(count)
    .bind(seeded_finished_at())
    .bind(Json(manifest))
    .fetch_all(pool)
    .await
    .expect("seed committed jobs with pending signing tasks")
}

fn arch_result_files() -> [ResultFile; 2] {
    [
        "pkg-1-1-x86_64.pkg.tar.zst",
        "pkg-extra-1-1-x86_64.pkg.tar.zst",
    ]
    .map(|name| ResultFile {
        name: name.into(),
        size: 100,
        md5: "0123456789abcdef0123456789abcdef"
            .parse()
            .expect("valid MD5"),
        sha256: V6.parse().expect("valid source SHA-256"),
    })
}

fn arch_outputs(manifest: &[ResultFile], claim: &Claim<SignTask>) -> SignedOutputs {
    SignedOutputs {
        version: 1,
        format: SignedFormat::Arch,
        sign_attempt: claim.attempt.number(),
        files: manifest
            .iter()
            .map(|source| SignedFile {
                source_name: source.name.clone(),
                source_sha256: source.sha256.clone(),
                name: format!("{}.sig", source.name),
                size: 70,
                sha256: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
                    .parse()
                    .expect("valid signature SHA-256"),
            })
            .collect(),
    }
}

fn signed_with<'a>(key_fingerprint: &'a str, outputs: &'a SignedOutputs) -> SignOutcome<'a> {
    SignOutcome::SucceededWithOutputs {
        key_fingerprint,
        outputs,
    }
}

async fn claim_one(queue: &PgSignTaskQueue, shard: i64) -> Claim<SignTask> {
    let [claim]: [_; 1] = queue
        .claim(&shard, 1, LEASE, "signer")
        .await
        .expect("claim work")
        .try_into()
        .expect("one claim");
    claim
}

async fn make_signing_task_due(pool: &PgPool, id: i64) {
    sqlx::query("UPDATE sign_tasks SET run_at = now() WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("make signing task due without waiting");
}

fn signing_job(claim: &Claim<SignTask>) -> JobAttempt {
    JobAttempt {
        id: claim.item.job_id,
        attempt: claim.item.job_attempt,
    }
}

async fn cancel_job<'executor>(
    executor: impl sqlx::PgExecutor<'executor>,
    claim: &Claim<SignTask>,
) {
    sqlx::query("UPDATE build_jobs SET state = 'cancelled', result = NULL WHERE id = $1")
        .bind(claim.item.job_id.get())
        .execute(executor)
        .await
        .expect("cancel job after it was claimed for signing");
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct StoredState {
    task_state: String,
    fingerprint: Option<String>,
    signed_outputs: Option<Value>,
    task_error: Option<String>,
    attempt: i32,
    deferrals: i32,
    run_at: OffsetDateTime,
    lease_owner: Option<String>,
    lease_expires_at: Option<OffsetDateTime>,
    task_updated_at: OffsetDateTime,
    task_finished_at: Option<OffsetDateTime>,
    job_state: String,
    result: Option<String>,
    failure_reason: Option<String>,
    job_finished_at: OffsetDateTime,
}

impl StoredState {
    fn backoff_seconds(&self) -> f64 {
        (self.run_at - self.task_updated_at)
            .as_seconds_f64()
            .round()
    }
}

async fn settled(pool: &PgPool, task_id: i64) -> StoredState {
    sqlx::query_as(
        "SELECT t.state AS task_state, t.key_fingerprint AS fingerprint, t.last_error AS task_error,
                t.signed_outputs, t.attempt, t.deferrals, t.run_at, t.lease_owner, t.lease_expires_at,
                t.updated_at AS task_updated_at, t.finished_at AS task_finished_at,
                j.state AS job_state, j.result, j.failure_reason, j.finished_at AS job_finished_at
         FROM sign_tasks AS t JOIN build_jobs AS j ON j.id = t.job_id
         WHERE t.id = $1",
    )
    .bind(task_id)
    .fetch_one(pool)
    .await
    .expect("read signing task and job together")
}

async fn assert_hint(sub: &mut impl Subscription, kind: &str, shard: i64) {
    assert_dispatch_hint(sub, format!("{kind}:{shard}")).await;
}

async fn assert_dispatch_quiet(pool: &PgPool, sub: &mut impl Subscription) {
    const SENTINEL: &str = "end-of-signing-operation";
    let mut conn = pool
        .acquire()
        .await
        .expect("acquire connection for hint sentinel");
    // The listener delivers earlier committed notifications before the sentinel.
    wakeup::notify(&mut conn, Topic::Dispatch, SENTINEL)
        .await
        .expect("send hint sentinel");
    assert_dispatch_hint(sub, SENTINEL.to_owned()).await;
}

async fn assert_dispatch_hint(sub: &mut impl Subscription, hint: String) {
    assert_eq!(
        timeout(DEADLINE, sub.recv())
            .await
            .expect("receive dispatch notification"),
        Some(Wakeup::Hint {
            topic: Topic::Dispatch,
            hint,
        }),
    );
}
