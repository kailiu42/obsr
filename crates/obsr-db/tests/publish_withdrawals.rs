#![cfg(feature = "testing")]

use obsr_db::advisory;
use obsr_db::build::Target;
use obsr_db::build::binaries::{BinaryRepository, PgBinaries};
use obsr_db::publish::{
    AppliedWithdrawal, PgPublishWithdrawals, PgPublishedRepos, PublishError, PublishInputs,
    PublishWithdrawalRepository, PublishedRepoRepository, SnapshotPublication, Withdrawal,
};
use obsr_db::testing::TestDb;
use obsr_model::types::{MultibuildName, Producer, Sha256};
use sqlx::PgTransaction;

async fn fixture() -> (TestDb, i64, i64) {
    let db = TestDb::start().await;
    let repos: Vec<i64> = sqlx::query_scalar(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'http://src.test', 'https://src.test'),
                    ('repo', 'results', 'http://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Test', s.id, r.id FROM shards s, shards r WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id
         ), repos AS (
             INSERT INTO repositories (project_id, name)
             SELECT id, name FROM project CROSS JOIN (VALUES ('standard'), ('updates')) AS t(name)
             RETURNING id, name
         )
         SELECT id FROM repos ORDER BY name",
    )
    .fetch_all(db.db().pool())
    .await
    .expect("create repositories");
    let [repo, other_repo] = repos.try_into().expect("fixture has two repositories");
    (db, repo, other_repo)
}

fn target(repository_id: i64, arch: &str) -> Target {
    Target {
        repository_id,
        arch: arch.parse().expect("syntactically valid architecture"),
    }
}

async fn lock_requests(tx: &mut PgTransaction<'_>, repository_id: i64) {
    advisory::xact_lock(tx, "publish-request", &repository_id.to_string())
        .await
        .expect("serialize publish requests");
}

fn capture(row: Withdrawal) -> AppliedWithdrawal {
    AppliedWithdrawal {
        arch: row.arch,
        package_name: row.package_name,
        seq: row.seq,
    }
}

#[tokio::test]
async fn withdrawals_are_scoped_sorted_and_idempotent_within_a_generation() {
    let (db, repo, other_repo) = fixture().await;
    let pool = db.db().pool();
    let x86 = target(repo, "x86_64");
    let arm = target(repo, "aarch64");
    let other = target(other_repo, "x86_64");
    let packages = [
        "zeta".parse().expect("valid package"),
        "alpha:flavor".parse().expect("valid build container"),
    ];

    let mut tx = pool.begin().await.expect("begin publish request");
    lock_requests(&mut tx, repo).await;
    lock_requests(&mut tx, other_repo).await;
    assert_eq!(
        PgPublishWithdrawals
            .withdraw(&mut tx, &x86, Some(&[]))
            .await
            .expect("request an empty set of packages"),
        0
    );
    for (target, packages, inserted) in [
        (&x86, Some(packages.as_slice()), 2),
        (&x86, None, 1),
        (&arm, None, 1),
        (&other, None, 1),
    ] {
        assert_eq!(
            PgPublishWithdrawals
                .withdraw(&mut tx, target, packages)
                .await
                .expect("record new withdrawals"),
            inserted,
            "target {target:?}"
        );
    }
    tx.commit().await.expect("commit withdrawals");

    let mut tx = pool.begin().await.expect("begin snapshot update");
    lock_requests(&mut tx, repo).await;
    let rows = PgPublishWithdrawals
        .list(&mut tx, repo, None)
        .await
        .expect("list committed withdrawals");
    let keys: Vec<_> = rows
        .iter()
        .map(|row| {
            (
                row.arch.as_str(),
                row.package_name.as_ref().map(MultibuildName::as_str),
            )
        })
        .collect();
    assert_eq!(
        keys,
        [
            ("aarch64", None),
            ("x86_64", None),
            ("x86_64", Some("alpha:flavor")),
            ("x86_64", Some("zeta")),
        ],
        "list only the requested repository with arch-wide withdrawals first"
    );
    assert!(
        rows.iter()
            .all(|row| row.repository_id == repo && row.full_generation == 0 && !row.applied),
        "new withdrawals are pending at generation zero without binary index state"
    );
    let captured: Vec<_> = rows.into_iter().map(capture).collect();
    let inputs = PublishInputs::from([(x86.arch.clone(), 0), (arm.arch, 0)]);
    assert_eq!(
        PgPublishWithdrawals
            .settle(&mut tx, repo, &captured, &inputs)
            .await
            .expect("settle all captured withdrawals"),
        4
    );
    assert_eq!(
        PgPublishWithdrawals
            .withdraw(&mut tx, &x86, Some(&packages))
            .await
            .expect("repeat package withdrawals at the same generation"),
        0
    );
    assert_eq!(
        PgPublishWithdrawals
            .withdraw(&mut tx, &x86, None)
            .await
            .expect("repeat the arch-wide withdrawal at the same generation"),
        0
    );
    tx.commit().await.expect("commit snapshot update");

    let mut reader = pool.acquire().await.expect("open reader");
    let rows = PgPublishWithdrawals
        .list(&mut reader, repo, Some(&x86.arch))
        .await
        .expect("list withdrawals for one architecture");
    assert!(
        rows.iter().map(|row| (row.seq, row.applied)).eq(captured
            .iter()
            .filter(|row| row.arch == x86.arch)
            .map(|row| (row.seq, true))),
        "same-generation requests retain the original rows and applied state: {rows:?}"
    );
    assert!(
        !PgPublishWithdrawals
            .has_pending(&mut reader, repo)
            .await
            .expect("check settled repository"),
        "a repeated withdrawal must not request a new publication"
    );
    assert!(
        PgPublishWithdrawals
            .has_pending(&mut reader, other_repo)
            .await
            .expect("check the unrelated repository"),
        "settlement must not apply withdrawals in another repository"
    );
    drop(reader);
    db.close().await;
}

#[tokio::test]
async fn settlement_uses_captured_sequences_and_published_input_generations() {
    let (db, repo, _) = fixture().await;
    let pool = db.db().pool();
    let x86 = target(repo, "x86_64");
    let arm = target(repo, "aarch64");
    let packages = [
        "alpha".parse().expect("valid package"),
        "beta".parse().expect("valid package"),
    ];
    let old_inputs = PublishInputs::from([(x86.arch.clone(), 0), (arm.arch.clone(), 0)]);

    let mut tx = pool.begin().await.expect("begin initial publication");
    lock_requests(&mut tx, repo).await;
    PgPublishWithdrawals
        .withdraw(&mut tx, &x86, Some(&packages))
        .await
        .expect("withdraw two packages");
    PgPublishWithdrawals
        .withdraw(&mut tx, &arm, None)
        .await
        .expect("withdraw the whole architecture");
    let captured: Vec<_> = PgPublishWithdrawals
        .list(&mut tx, repo, None)
        .await
        .expect("capture initial withdrawals")
        .into_iter()
        .map(capture)
        .collect();
    PgPublishWithdrawals
        .settle(&mut tx, repo, &captured, &old_inputs)
        .await
        .expect("publish at the initial generations");
    tx.commit().await.expect("commit initial publication");

    let [alpha, beta] = packages;
    let mut tx = pool.begin().await.expect("begin result import");
    let generation = PgBinaries
        .replace_package_results(&mut tx, &x86, &Producer::Package(beta), &[], Some(0))
        .await
        .expect("advance generation by replacing beta's results");
    tx.commit().await.expect("commit result import");

    let mut tx = pool.begin().await.expect("begin next publish request");
    lock_requests(&mut tx, repo).await;
    assert_eq!(
        PgPublishWithdrawals
            .withdraw(&mut tx, &x86, Some(std::slice::from_ref(&alpha)))
            .await
            .expect("renew alpha's withdrawal after the import"),
        1
    );
    let publishing = PgPublishedRepos
        .begin(&mut tx, repo)
        .await
        .expect("start an operation for the captured snapshot");
    let policy: Sha256 = "a".repeat(64).parse().expect("valid policy digest");
    PgPublishedRepos
        .switch_snapshot_with_policy(
            &mut tx,
            repo,
            publishing,
            SnapshotPublication {
                snapshot: "snapshot-captured",
                inputs: &old_inputs,
                served_empty: false,
            },
            &policy,
        )
        .await
        .expect("switch to the captured snapshot with its policy");
    assert_eq!(
        PgPublishWithdrawals
            .settle(&mut tx, repo, &captured, &old_inputs)
            .await
            .expect("settle a snapshot captured before the import"),
        0,
        "old sequences cannot settle a renewed withdrawal, and old inputs cannot expire it"
    );
    let [omitted, renewed, expired]: [Withdrawal; 3] = PgPublishWithdrawals
        .list(&mut tx, repo, None)
        .await
        .expect("read withdrawals after settling the old snapshot")
        .try_into()
        .expect("older inputs must retain all three withdrawals");
    let old = captured
        .iter()
        .find(|row| row.package_name.as_ref() == Some(&alpha))
        .expect("capture includes alpha's original withdrawal");
    assert_eq!(renewed.package_name.as_ref(), Some(&alpha));
    assert_eq!(renewed.full_generation, generation);
    assert!(renewed.seq > old.seq, "renewal must get a fresh sequence");
    assert!(
        !renewed.applied,
        "a stale sequence must leave the renewal pending"
    );
    assert!(
        omitted.applied && expired.applied,
        "stale settlement preserves applied rows"
    );
    assert!(
        PgPublishWithdrawals
            .has_pending(&mut tx, repo)
            .await
            .expect("check for the renewed withdrawal")
    );

    let seq = renewed.seq;
    let inputs = PublishInputs::from([(x86.arch, generation)]);
    assert_eq!(
        PgPublishWithdrawals
            .settle(&mut tx, repo, &[capture(renewed)], &inputs)
            .await
            .expect("settle the new snapshot"),
        3,
        "mark the renewed withdrawal, expire beta's older generation, and drop the omitted arch"
    );
    tx.commit().await.expect("commit the new snapshot");

    let mut reader = pool.acquire().await.expect("open reader");
    let remaining = PgPublishWithdrawals
        .list(&mut reader, repo, None)
        .await
        .expect("read withdrawals after the new snapshot");
    assert_eq!(remaining.len(), 1, "only the current withdrawal survives");
    assert_eq!(remaining[0].seq, seq);
    assert!(remaining[0].applied, "the current sequence was applied");
    assert!(
        !PgPublishWithdrawals
            .has_pending(&mut reader, repo)
            .await
            .expect("check pending status after settlement")
    );
    drop(reader);
    db.close().await;
}

#[tokio::test]
async fn rollback_restores_publication_policy_and_withdrawals_together() {
    let (db, repo, _) = fixture().await;
    let pool = db.db().pool();
    let target = target(repo, "x86_64");
    let inputs = PublishInputs::from([(target.arch.clone(), 0)]);
    let old_policy: Sha256 = "a".repeat(64).parse().expect("valid old policy digest");
    let new_policy: Sha256 = "b".repeat(64).parse().expect("valid new policy digest");

    let mut tx = pool.begin().await.expect("begin initial publication");
    advisory::xact_lock(&mut tx, "publish", &repo.to_string())
        .await
        .expect("serialize publishers");
    lock_requests(&mut tx, repo).await;
    let publishing = PgPublishedRepos
        .begin(&mut tx, repo)
        .await
        .expect("start initial publish");
    PgPublishedRepos
        .switch_snapshot_with_policy(
            &mut tx,
            repo,
            publishing,
            SnapshotPublication {
                snapshot: "snapshot-old",
                inputs: &inputs,
                served_empty: false,
            },
            &old_policy,
        )
        .await
        .expect("serve the initial policy");
    PgPublishWithdrawals
        .withdraw(&mut tx, &target, None)
        .await
        .expect("request a withdrawal for the next snapshot");
    tx.commit().await.expect("commit initial publication");

    let mut reader = pool.acquire().await.expect("open separate reader");
    let before = PgPublishedRepos
        .get(&mut reader, repo)
        .await
        .expect("read initial publication");
    let [pending]: [Withdrawal; 1] = PgPublishWithdrawals
        .list(&mut reader, repo, None)
        .await
        .expect("load committed withdrawal")
        .try_into()
        .expect("one withdrawal was requested");
    let seq = pending.seq;

    let mut tx = pool.begin().await.expect("begin replacement publication");
    advisory::xact_lock(&mut tx, "publish", &repo.to_string())
        .await
        .expect("serialize publishers");
    lock_requests(&mut tx, repo).await;
    let publishing = PgPublishedRepos
        .begin(&mut tx, repo)
        .await
        .expect("start replacement publish");
    PgPublishedRepos
        .switch_snapshot_with_policy(
            &mut tx,
            repo,
            publishing,
            SnapshotPublication {
                snapshot: "snapshot-new",
                inputs: &inputs,
                served_empty: true,
            },
            &new_policy,
        )
        .await
        .expect("switch snapshot before settlement");
    assert_eq!(
        PgPublishWithdrawals
            .settle(&mut tx, repo, &[capture(pending)], &inputs)
            .await
            .expect("settle captured withdrawal in the switch transaction"),
        1
    );
    tx.rollback()
        .await
        .expect("abort the entire switch transaction");

    let after = PgPublishedRepos
        .get(&mut reader, repo)
        .await
        .expect("read publication after rollback");
    assert_eq!(
        after, before,
        "rollback restored the entire publication row"
    );
    let [row]: [Withdrawal; 1] = PgPublishWithdrawals
        .list(&mut reader, repo, None)
        .await
        .expect("read withdrawal after rollback")
        .try_into()
        .expect("rollback preserved the captured withdrawal");
    assert_eq!(row.seq, seq);
    assert!(!row.applied, "rollback left the withdrawal pending");
    drop(reader);
    db.close().await;
}

#[tokio::test]
async fn withdrawal_rejects_unknown_repository_and_architecture() {
    let (db, repo, other_repo) = fixture().await;
    let pool = db.db().pool();
    let missing_repo = repo.max(other_repo) + 1;
    for target in [target(repo, "unknown-arch"), target(missing_repo, "x86_64")] {
        let mut tx = pool.begin().await.expect("begin invalid publish request");
        lock_requests(&mut tx, target.repository_id).await;
        let error = PgPublishWithdrawals
            .withdraw(&mut tx, &target, None)
            .await
            .expect_err("withdrawal must identify an existing repository and architecture");
        assert!(
            matches!(error, PublishError::NotFound),
            "expected NotFound for {target:?}, got {error:?}"
        );
        tx.rollback().await.expect("roll back failed withdrawal");
    }
    db.close().await;
}
