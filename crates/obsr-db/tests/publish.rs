#![cfg(feature = "testing")]

use obsr_db::advisory;
use obsr_db::build::Target;
use obsr_db::publish::{
    PgPublishWithdrawals, PgPublishedRepos, PublishError, PublishInputs, PublishState,
    PublishWithdrawalRepository, PublishedRepoRepository, SnapshotPublication,
};
use obsr_db::testing::TestDb;
use obsr_db::transitions::StateMachine;
use obsr_model::types::{Arch, Sha256};

#[path = "common/transitions.rs"]
mod transitions;

use transitions::Trace;

async fn fixture() -> (TestDb, i64) {
    let db = TestDb::start().await;
    let repository_id = sqlx::query_scalar(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'http://src.test', 'https://src.test'),
                    ('repo', 'results', 'http://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Test', s.id, r.id FROM shards s, shards r WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id
         )
         INSERT INTO repositories (project_id, name) SELECT id, 'standard' FROM project RETURNING id",
    )
    .fetch_one(db.db().pool())
    .await
    .expect("create repository");
    (db, repository_id)
}

#[tokio::test]
async fn publish_state_machine_matches_committed_cas_updates() {
    #[derive(Debug)]
    enum Operation {
        Begin,
        SwitchSnapshot(bool),
        MarkFailed,
        Unpublish,
    }
    use Operation::{Begin, MarkFailed, SwitchSnapshot, Unpublish};
    use PublishState::{Failed, Published, Publishing, Unpublished};

    let (db, repo) = fixture().await;
    let pool = db.db().pool();
    let mut trace = Trace::install(db.db()).await;

    let inputs = PublishInputs::new();
    let mut generation = 0;
    let mut previous = None;

    // A rejected operation uses the current generation, so it exercises the state guard.
    for (operation, expected) in [
        (Begin, Some(Publishing)),
        (Begin, Some(Publishing)),
        (SwitchSnapshot(true), Some(Published)),
        (SwitchSnapshot(false), None),
        (MarkFailed, None),
        (Begin, Some(Publishing)),
        (SwitchSnapshot(false), Some(Published)),
        (Unpublish, Some(Unpublished)),
        (Unpublish, Some(Unpublished)),
        (SwitchSnapshot(true), None),
        (MarkFailed, None),
        (Begin, Some(Publishing)),
        (MarkFailed, Some(Failed)),
        (SwitchSnapshot(true), None),
        (MarkFailed, None),
        (Begin, Some(Publishing)),
        (Unpublish, Some(Unpublished)),
        (Begin, Some(Publishing)),
        (SwitchSnapshot(false), Some(Published)),
        (Begin, Some(Publishing)),
        (MarkFailed, Some(Failed)),
        (Unpublish, Some(Unpublished)),
    ] {
        let mut tx = pool.begin().await.expect("begin publisher transaction");
        let result = match operation {
            Begin => PgPublishedRepos.begin(&mut tx, repo).await,
            SwitchSnapshot(served_empty) => {
                PgPublishedRepos
                    .switch_snapshot(
                        &mut tx,
                        repo,
                        generation,
                        "snapshot-1",
                        &inputs,
                        served_empty,
                    )
                    .await
            }
            MarkFailed => {
                PgPublishedRepos
                    .mark_failed(&mut tx, repo, generation, "metadata write failed")
                    .await
            }
            Unpublish => PgPublishedRepos.unpublish(&mut tx, repo, generation).await,
        };
        if let Some(next_state) = expected {
            let next_generation =
                result.unwrap_or_else(|err| panic!("{operation:?} from {previous:?}: {err}"));
            assert!(
                next_generation > generation,
                "{operation:?} from {previous:?} did not advance generation {generation}"
            );
            if previous == expected || matches!(operation, SwitchSnapshot(_)) {
                let row = PgPublishedRepos
                    .get(&mut tx, repo)
                    .await
                    .expect("load updated publication")
                    .expect("publication still exists");
                assert_eq!(row.state, next_state, "{operation:?} changed state");
                assert_eq!(
                    row.generation, next_generation,
                    "{operation:?} did not persist the new generation"
                );
                if let SwitchSnapshot(served_empty) = operation {
                    assert_eq!(
                        row.served_empty, served_empty,
                        "{operation:?} did not persist whether the snapshot is empty"
                    );
                }
            }
            generation = next_generation;
        } else {
            assert!(
                matches!(result, Err(PublishError::StaleGeneration)),
                "{operation:?} from {previous:?} at generation {generation}: {result:?}"
            );
        }
        tx.commit().await.expect("commit publisher operation");

        match expected {
            Some(next_state) if previous != expected => {
                trace
                    .expect(&[(
                        PublishState::MACHINE,
                        previous.map(StateMachine::as_str),
                        next_state.as_str(),
                    )])
                    .await;
                previous = expected;
            }
            _ => trace.expect(&[]).await,
        }
    }
    trace.assert_complete::<PublishState>();
}

#[tokio::test]
async fn stale_publishers_cannot_switch_fail_or_unpublish_a_newer_snapshot() {
    let (db, repo) = fixture().await;
    let mut tx = db
        .db()
        .pool()
        .begin()
        .await
        .expect("begin publisher transaction");
    let inputs = PublishInputs::from([
        ("x86_64".parse().expect("valid arch"), 5),
        ("aarch64".parse().expect("valid arch"), 8),
    ]);
    let policy: Sha256 = "a".repeat(64).parse().expect("valid policy digest");
    let snapshot = SnapshotPublication {
        snapshot: "snapshot-2",
        inputs: &inputs,
        served_empty: true,
    };

    let old = PgPublishedRepos
        .begin(&mut tx, repo)
        .await
        .expect("start old publish");
    let current = PgPublishedRepos
        .begin(&mut tx, repo)
        .await
        .expect("start replacement publish");
    assert!(current > old);
    assert!(matches!(
        PgPublishedRepos
            .switch_snapshot_with_policy(&mut tx, repo, old, snapshot, &policy)
            .await,
        Err(PublishError::StaleGeneration)
    ));
    assert!(matches!(
        PgPublishedRepos
            .mark_failed(&mut tx, repo, old, "old failure")
            .await,
        Err(PublishError::StaleGeneration)
    ));
    assert!(matches!(
        PgPublishedRepos.unpublish(&mut tx, repo, old).await,
        Err(PublishError::StaleGeneration)
    ));
    let published = PgPublishedRepos
        .switch_snapshot_with_policy(&mut tx, repo, current, snapshot, &policy)
        .await
        .expect("switch current snapshot");
    assert!(matches!(
        PgPublishedRepos
            .switch_snapshot_with_policy(&mut tx, repo, published, snapshot, &policy)
            .await,
        Err(PublishError::StaleGeneration)
    ));
    assert!(matches!(
        PgPublishedRepos.unpublish(&mut tx, repo, current).await,
        Err(PublishError::StaleGeneration)
    ));
    assert!(matches!(
        PgPublishedRepos
            .mark_failed(&mut tx, repo, published, "late failure")
            .await,
        Err(PublishError::StaleGeneration)
    ));
    let before = PgPublishedRepos
        .get(&mut tx, repo)
        .await
        .expect("load published snapshot")
        .expect("publication exists");
    assert_eq!(before.current_snapshot.as_deref(), Some("snapshot-2"));
    assert_eq!(before.inputs, inputs);
    assert_eq!(before.state, PublishState::Published);
    assert!(before.served_empty);
    assert_eq!(before.policy_digest.as_ref(), Some(&policy));

    let retry = PgPublishedRepos
        .begin(&mut tx, repo)
        .await
        .expect("start next publish");
    let publishing = PgPublishedRepos
        .get(&mut tx, repo)
        .await
        .expect("load in-flight operation")
        .expect("publication exists");
    assert_eq!(publishing.current_snapshot, before.current_snapshot);
    assert_eq!(publishing.inputs, before.inputs);
    assert_eq!(publishing.published_at, before.published_at);
    assert!(publishing.served_empty);
    assert_eq!(publishing.policy_digest, before.policy_digest);
    assert!(matches!(
        PgPublishedRepos
            .mark_failed(&mut tx, repo, retry, "metadata\0write failed")
            .await,
        Err(PublishError::InvalidDiagnostic)
    ));
    let failed_generation = PgPublishedRepos
        .mark_failed(&mut tx, repo, retry, "metadata write failed")
        .await
        .expect("record failure");
    let failed = PgPublishedRepos
        .get(&mut tx, repo)
        .await
        .expect("load failed operation")
        .expect("publication exists");
    assert_eq!(failed.state, PublishState::Failed);
    assert_eq!(failed.last_error.as_deref(), Some("metadata write failed"));
    assert_eq!(failed.current_snapshot, before.current_snapshot);
    assert_eq!(failed.inputs, before.inputs);
    assert_eq!(failed.published_at, before.published_at);
    assert!(failed.served_empty);
    assert_eq!(failed.policy_digest, before.policy_digest);

    let pending = PgPublishedRepos
        .begin(&mut tx, repo)
        .await
        .expect("start in-flight publish");
    assert!(matches!(
        PgPublishedRepos
            .unpublish(&mut tx, repo, failed_generation)
            .await,
        Err(PublishError::StaleGeneration)
    ));
    let cleared = PgPublishedRepos
        .unpublish(&mut tx, repo, pending)
        .await
        .expect("clear current snapshot");
    assert!(matches!(
        PgPublishedRepos
            .switch_snapshot_with_policy(&mut tx, repo, pending, snapshot, &policy)
            .await,
        Err(PublishError::StaleGeneration)
    ));
    tx.commit().await.expect("commit publication updates");
    let mut reader = db.db().pool().acquire().await.expect("open reader");
    let row = PgPublishedRepos
        .get(&mut reader, repo)
        .await
        .expect("read committed unpublish")
        .expect("publication exists");
    assert_eq!(row.generation, cleared);
    assert_eq!(row.state, PublishState::Unpublished);
    assert_eq!(row.current_snapshot, None);
    assert_eq!(row.published_at, None);
    assert_eq!(row.last_error, None);
    assert!(row.inputs.is_empty());
    assert!(!row.served_empty);
    assert_eq!(row.policy_digest, None);
    drop(reader);
    db.close().await;
}

#[tokio::test]
async fn publication_can_switch_only_the_policy_and_legacy_publication_clears_it() {
    let (db, repo) = fixture().await;
    let pool = db.db().pool();
    let inputs = PublishInputs::from([("x86_64".parse().expect("valid arch"), 5)]);
    let snapshot = SnapshotPublication {
        snapshot: "snapshot-policy",
        inputs: &inputs,
        served_empty: false,
    };
    let first: Sha256 = "a".repeat(64).parse().expect("valid first policy digest");
    let second: Sha256 = "b".repeat(64).parse().expect("valid second policy digest");
    let mut reader = pool.acquire().await.expect("open separate reader");

    for policy in [Some(&first), Some(&second), None] {
        let mut tx = pool.begin().await.expect("begin publisher transaction");
        let publishing = PgPublishedRepos
            .begin(&mut tx, repo)
            .await
            .expect("start publication");
        let published = match policy {
            Some(digest) => {
                PgPublishedRepos
                    .switch_snapshot_with_policy(&mut tx, repo, publishing, snapshot, digest)
                    .await
            }
            None => {
                PgPublishedRepos
                    .switch_snapshot(
                        &mut tx,
                        repo,
                        publishing,
                        snapshot.snapshot,
                        &inputs,
                        snapshot.served_empty,
                    )
                    .await
            }
        }
        .expect("switch snapshot");
        tx.commit().await.expect("commit publication");

        let served = PgPublishedRepos
            .get(&mut reader, repo)
            .await
            .expect("read committed publication")
            .expect("publication exists");
        assert_eq!(served.generation, published);
        assert_eq!(served.current_snapshot.as_deref(), Some(snapshot.snapshot));
        assert_eq!(served.inputs, inputs);
        assert_eq!(served.policy_digest.as_ref(), policy);
    }
    drop(reader);
    db.close().await;
}

#[tokio::test]
async fn snapshot_pointers_must_be_safe_directory_names() {
    let (db, repo) = fixture().await;
    let pool = db.db().pool();
    let mut tx = pool.begin().await.expect("begin publisher transaction");
    let generation = PgPublishedRepos
        .begin(&mut tx, repo)
        .await
        .expect("begin publish");
    let inputs = PublishInputs::new();
    for name in [
        "",
        ".",
        "..",
        "../escape",
        "/absolute",
        "nested/name",
        "name\\nested",
        "x\n",
    ] {
        assert!(matches!(
            PgPublishedRepos
                .switch_snapshot(&mut tx, repo, generation, name, &inputs, false)
                .await,
            Err(PublishError::InvalidSnapshot)
        ));
    }
    PgPublishedRepos
        .switch_snapshot(&mut tx, repo, generation, "snapshot-a9.1", &inputs, false)
        .await
        .expect("switch to valid snapshot after rejecting invalid names");
    tx.commit().await.expect("commit snapshot");

    let error = sqlx::query(
        "UPDATE published_repos SET current_snapshot = '../escape' WHERE repository_id = $1",
    )
    .bind(repo)
    .execute(pool)
    .await
    .expect_err("schema also rejects path traversal");
    assert_eq!(
        error.as_database_error().and_then(|e| e.constraint()),
        Some("published_repos_snapshot_check")
    );
}

#[tokio::test]
async fn unpublish_clears_withdrawals_only_for_the_target_repository() {
    let (db, repo) = fixture().await;
    let pool = db.db().pool();
    let other: i64 = sqlx::query_scalar(
        "INSERT INTO repositories (project_id, name)
         SELECT project_id, 'updates' FROM repositories WHERE id = $1 RETURNING id",
    )
    .bind(repo)
    .fetch_one(pool)
    .await
    .expect("create an unrelated repository");
    let x86: Arch = "x86_64".parse().expect("valid arch");
    let arm: Arch = "aarch64".parse().expect("valid arch");
    let packages = ["example:flavor".parse().expect("valid build container")];

    let mut tx = pool.begin().await.expect("begin publish transaction");
    for id in [repo, other] {
        advisory::xact_lock(&mut tx, "publish-request", &id.to_string())
            .await
            .expect("serialize publish requests");
    }
    let publishing = PgPublishedRepos
        .begin(&mut tx, repo)
        .await
        .expect("begin publish");
    let published = PgPublishedRepos
        .switch_snapshot(
            &mut tx,
            repo,
            publishing,
            "snapshot-1",
            &PublishInputs::from([(x86.clone(), 0), (arm.clone(), 0)]),
            false,
        )
        .await
        .expect("publish snapshot");
    for (repository_id, arch, packages) in [
        (repo, x86.clone(), Some(packages.as_slice())),
        (repo, arm, None),
        (other, x86, None),
    ] {
        PgPublishWithdrawals
            .withdraw(
                &mut tx,
                &Target {
                    repository_id,
                    arch,
                },
                packages,
            )
            .await
            .expect("record withdrawal");
    }
    tx.commit()
        .await
        .expect("commit publication and withdrawals");

    let mut tx = pool.begin().await.expect("begin unpublish transaction");
    advisory::xact_lock(&mut tx, "publish-request", &repo.to_string())
        .await
        .expect("serialize unpublish request");
    assert!(matches!(
        PgPublishedRepos.unpublish(&mut tx, repo, publishing).await,
        Err(PublishError::StaleGeneration)
    ));
    assert_eq!(
        PgPublishWithdrawals
            .list(&mut tx, repo, None)
            .await
            .expect("list withdrawals after stale unpublish")
            .len(),
        2,
        "a rejected unpublish must not clear any withdrawals"
    );
    PgPublishedRepos
        .unpublish(&mut tx, repo, published)
        .await
        .expect("unpublish the current generation");
    tx.commit().await.expect("commit unpublish");

    let mut reader = pool.acquire().await.expect("open reader");
    assert!(
        PgPublishWithdrawals
            .list(&mut reader, repo, None)
            .await
            .expect("read committed unpublish")
            .is_empty(),
        "the committed unpublish must clear withdrawals across the whole repository"
    );
    assert!(
        PgPublishWithdrawals
            .has_pending(&mut reader, other)
            .await
            .expect("check the unrelated repository"),
        "another repository's withdrawal must survive"
    );
    drop(reader);
    db.close().await;
}

#[tokio::test]
async fn deleting_a_repository_cascades_to_its_withdrawals() {
    let (db, repo) = fixture().await;
    let pool = db.db().pool();
    let target = Target {
        repository_id: repo,
        arch: "x86_64".parse().expect("valid arch"),
    };
    let mut tx = pool.begin().await.expect("begin publish request");
    advisory::xact_lock(&mut tx, "publish-request", &repo.to_string())
        .await
        .expect("serialize publish requests");
    assert_eq!(
        PgPublishWithdrawals
            .withdraw(&mut tx, &target, None)
            .await
            .expect("record an arch-wide withdrawal"),
        1
    );
    tx.commit().await.expect("commit withdrawal");

    sqlx::query("DELETE FROM repositories WHERE id = $1")
        .bind(repo)
        .execute(pool)
        .await
        .expect("delete repository with an existing withdrawal");
    let remains: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM published_withdrawals WHERE repository_id = $1)",
    )
    .bind(repo)
    .fetch_one(pool)
    .await
    .expect("look for orphaned withdrawals");
    assert!(!remains, "repository deletion must cascade to withdrawals");
    db.close().await;
}
