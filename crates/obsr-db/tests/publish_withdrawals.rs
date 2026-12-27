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
use serde_json::{Value, json};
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

#[tokio::test]
async fn yocto_withdrawal_uses_the_served_generation_during_replanning() {
    let (db, repo, _) = fixture().await;
    let pool = db.db().pool();
    let x86 = target(repo, "x86_64");
    let served = PublishInputs::from([(x86.arch.clone(), 7)]);

    let mut tx = pool.begin().await.expect("begin Yocto setup");
    lock_publisher(&mut tx, repo).await;
    install_yocto_plan(&mut tx, &x86, 7, true).await;
    assert_eq!(switch_and_settle(&mut tx, repo, &served, &[]).await, 0);
    install_yocto_plan(&mut tx, &x86, 8, true).await;
    let publishing = PgPublishedRepos
        .begin(&mut tx, repo)
        .await
        .expect("begin a replacement while generation 7 still serves");
    tx.commit().await.expect("commit Yocto setup");

    let mut planner = pool.begin().await.expect("begin concurrent Yocto planner");
    advisory::xact_lock(
        &mut planner,
        "yocto-target",
        &format!("{repo}:{}", x86.arch),
    )
    .await
    .expect("hold the Yocto scheduling lock");
    sqlx::query_scalar::<_, i64>(
        "SELECT requested_generation FROM yocto_targets
         WHERE repository_id = $1 AND arch = $2 FOR UPDATE",
    )
    .bind(repo)
    .bind(x86.arch.as_str())
    .fetch_one(&mut *planner)
    .await
    .expect("hold the Yocto target row lock");

    let mut tx = pool.begin().await.expect("begin publish request");
    sqlx::query("SET LOCAL lock_timeout = '500ms'")
        .execute(&mut *tx)
        .await
        .expect("bound waits for either Yocto lock");
    lock_requests(&mut tx, repo).await;
    assert_eq!(
        PgPublishWithdrawals
            .withdraw(&mut tx, &x86, None)
            .await
            .expect("withdraw without waiting for the concurrent planner"),
        1
    );
    let pending = only_withdrawal(&mut tx, &x86).await;
    assert_eq!(pending.full_generation, 7);
    assert!(!pending.applied);
    let captured = capture(pending);
    tx.commit()
        .await
        .expect("commit while the planner holds its locks");
    planner.rollback().await.expect("release the Yocto locks");

    let mut tx = pool.begin().await.expect("begin withdrawal publication");
    lock_publisher(&mut tx, repo).await;
    PgPublishedRepos
        .mark_failed(&mut tx, repo, publishing, "replacement failed")
        .await
        .expect("keep serving the old snapshot after a failed replacement");
    assert_eq!(
        PgPublishWithdrawals
            .withdraw(&mut tx, &x86, None)
            .await
            .expect("repeat the withdrawal while the replacement is failed"),
        0
    );
    assert_eq!(
        switch_and_settle(&mut tx, repo, &served, std::slice::from_ref(&captured)).await,
        1
    );
    assert_eq!(
        PgPublishWithdrawals
            .withdraw(&mut tx, &x86, None)
            .await
            .expect("repeat the applied withdrawal at generation 7"),
        0
    );
    let applied = only_withdrawal(&mut tx, &x86).await;
    assert_eq!((applied.full_generation, applied.seq), (7, captured.seq));
    assert!(applied.applied);

    let next = PublishInputs::from([(x86.arch.clone(), 8)]);
    assert_eq!(switch_and_settle(&mut tx, repo, &next, &[]).await, 1);
    assert_no_withdrawals(&mut tx, repo).await;
    tx.commit().await.expect("commit withdrawal expiry");
    db.close().await;
}

#[tokio::test]
async fn yocto_checkpoint_renews_a_withdrawal_without_applying_a_stale_capture() {
    let (db, repo, _) = fixture().await;
    let pool = db.db().pool();
    let x86 = target(repo, "x86_64");
    let served = PublishInputs::from([(x86.arch.clone(), 7)]);
    let packages = ["core-image-minimal".parse().expect("valid Yocto target")];

    let mut tx = pool.begin().await.expect("begin initial publication");
    lock_publisher(&mut tx, repo).await;
    install_yocto_plan(&mut tx, &x86, 7, true).await;
    assert_eq!(switch_and_settle(&mut tx, repo, &served, &[]).await, 0);
    assert_eq!(
        PgPublishWithdrawals
            .withdraw(&mut tx, &x86, Some(&packages))
            .await
            .expect("request a withdrawal at the served generation"),
        1
    );
    let prior = capture(only_withdrawal(&mut tx, &x86).await);
    assert_eq!(
        switch_and_settle(&mut tx, repo, &served, std::slice::from_ref(&prior)).await,
        1
    );
    tx.commit()
        .await
        .expect("commit the generation 7 withdrawal");

    let mut tx = pool.begin().await.expect("begin checkpoint publication");
    lock_publisher(&mut tx, repo).await;
    install_yocto_plan(&mut tx, &x86, 9, true).await;
    install_yocto_plan(&mut tx, &x86, 10, true).await;
    store_lastcheck(&mut tx, &x86, checkpoint(json!(9))).await;
    assert_eq!(
        PgPublishWithdrawals
            .withdraw(&mut tx, &x86, Some(&packages))
            .await
            .expect("renew at the checked generation ahead of the served snapshot"),
        1
    );
    let renewed = only_withdrawal(&mut tx, &x86).await;
    assert_eq!(renewed.full_generation, 9);
    assert!(renewed.seq > prior.seq);
    assert!(!renewed.applied);
    let renewed = capture(renewed);

    let checked = PublishInputs::from([(x86.arch.clone(), 9)]);
    assert_eq!(
        switch_and_settle(&mut tx, repo, &checked, &[prior]).await,
        0
    );
    let pending = only_withdrawal(&mut tx, &x86).await;
    assert_eq!(pending.seq, renewed.seq);
    assert!(
        !pending.applied,
        "the stale capture left the renewal pending"
    );
    assert_eq!(
        switch_and_settle(&mut tx, repo, &checked, std::slice::from_ref(&renewed)).await,
        1
    );
    let applied = only_withdrawal(&mut tx, &x86).await;
    assert_eq!((applied.full_generation, applied.seq), (9, renewed.seq));
    assert_eq!(applied.package_name.as_ref(), Some(&packages[0]));
    assert!(applied.applied);

    let next = PublishInputs::from([(x86.arch.clone(), 10)]);
    assert_eq!(switch_and_settle(&mut tx, repo, &next, &[]).await, 1);
    assert_no_withdrawals(&mut tx, repo).await;
    tx.commit()
        .await
        .expect("commit checkpoint withdrawal expiry");
    db.close().await;
}

#[tokio::test]
async fn yocto_checkpoints_require_a_successful_plan_at_the_exact_target() {
    let (db, repo, other_repo) = fixture().await;
    let pool = db.db().pool();
    let x86 = target(repo, "x86_64");
    let arm = target(repo, "aarch64");
    let other_x86 = target(other_repo, "x86_64");
    let ordinary = target(repo, "ppc64le");
    let ordinary_zero = target(other_repo, "aarch64");
    let mut tx = pool.begin().await.expect("begin checkpoint cases");
    lock_publisher(&mut tx, repo).await;
    lock_publisher(&mut tx, other_repo).await;

    for (target, generation, succeeded) in [
        (&x86, 6, true),
        (&x86, 7, true),
        (&x86, 9, true),
        (&x86, 11, false),
        (&arm, 13, true),
        (&other_x86, 14, true),
    ] {
        install_yocto_plan(&mut tx, target, generation, succeeded).await;
    }
    store_lastcheck(&mut tx, &arm, checkpoint(json!(13))).await;
    store_lastcheck(&mut tx, &other_x86, checkpoint(json!(14))).await;

    let inputs = PublishInputs::from([(x86.arch.clone(), 7), (ordinary.arch.clone(), 30)]);
    assert_eq!(switch_and_settle(&mut tx, repo, &inputs, &[]).await, 0);
    let other_inputs = PublishInputs::from([(ordinary_zero.arch.clone(), 40)]);
    assert_eq!(
        switch_and_settle(&mut tx, other_repo, &other_inputs, &[]).await,
        0
    );
    assert_eq!(
        PgPublishWithdrawals
            .withdraw(&mut tx, &x86, None)
            .await
            .expect("use the served generation without a checkpoint at this target"),
        1
    );
    let initial = only_withdrawal(&mut tx, &x86).await;
    assert_eq!(initial.full_generation, 7);

    for (case, lastcheck) in [
        ("no publication", json!({})),
        (
            "missing generation",
            json!({"publication": {"format": "yocto"}}),
        ),
        (
            "wrong format",
            json!({"publication": {"format": "rpm", "input_generation": 9}}),
        ),
        ("numeric string", checkpoint(json!("9"))),
        ("decimal", checkpoint(json!(9.0))),
        ("array", checkpoint(json!([9]))),
        ("out of bigint range", checkpoint(json!(u64::MAX))),
        ("older successful plan", checkpoint(json!(6))),
        ("failed plan", checkpoint(json!(11))),
        ("missing plan", checkpoint(json!(12))),
        ("plan in another architecture", checkpoint(json!(13))),
        ("plan in another repository", checkpoint(json!(14))),
    ] {
        store_lastcheck(&mut tx, &x86, lastcheck).await;
        assert_eq!(
            PgPublishWithdrawals
                .withdraw(&mut tx, &x86, None)
                .await
                .unwrap_or_else(|error| panic!("{case}: {error}")),
            0,
            "{case} must not override the served generation"
        );
    }

    let generation = PgBinaries
        .replace_package_results(
            &mut tx,
            &ordinary,
            &Producer::Package("alpha".parse().expect("valid package")),
            &[],
            Some(0),
        )
        .await
        .expect("record an ordinary full-index generation");
    for (target, expected) in [(&ordinary, generation), (&ordinary_zero, 0)] {
        store_lastcheck(&mut tx, target, checkpoint(json!(14))).await;
        assert_eq!(
            PgPublishWithdrawals
                .withdraw(&mut tx, target, None)
                .await
                .expect("withdraw at an ordinary target despite Yocto checkpoint JSON"),
            1
        );
        assert_eq!(
            only_withdrawal(&mut tx, target).await.full_generation,
            expected,
            "ordinary target {target:?} uses only its full-index generation"
        );
    }
    tx.commit().await.expect("commit checkpoint cases");
    db.close().await;
}

async fn lock_publisher(tx: &mut PgTransaction<'_>, repo: i64) {
    advisory::xact_lock(tx, "publish", &repo.to_string())
        .await
        .expect("serialize publishers");
    lock_requests(tx, repo).await;
}

async fn switch_and_settle(
    tx: &mut PgTransaction<'_>,
    repo: i64,
    inputs: &PublishInputs,
    captured: &[AppliedWithdrawal],
) -> u64 {
    let publishing = PgPublishedRepos
        .begin(tx, repo)
        .await
        .expect("begin snapshot switch");
    PgPublishedRepos
        .switch_snapshot(
            tx,
            repo,
            publishing,
            &format!("snapshot-{publishing}"),
            inputs,
            false,
        )
        .await
        .expect("switch the served snapshot");
    PgPublishWithdrawals
        .settle(tx, repo, captured, inputs)
        .await
        .expect("settle withdrawals against the switched inputs")
}

async fn only_withdrawal(tx: &mut PgTransaction<'_>, target: &Target) -> Withdrawal {
    let [row]: [Withdrawal; 1] = PgPublishWithdrawals
        .list(tx, target.repository_id, Some(&target.arch))
        .await
        .expect("read the target's withdrawals")
        .try_into()
        .expect("exactly one withdrawal for the target");
    row
}

async fn assert_no_withdrawals(tx: &mut PgTransaction<'_>, repo: i64) {
    assert!(
        PgPublishWithdrawals
            .list(tx, repo, None)
            .await
            .expect("read withdrawals after publication")
            .is_empty(),
        "a higher published input generation must expire the withdrawal"
    );
}

async fn install_yocto_plan(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    generation: i64,
    succeeded: bool,
) {
    sqlx::query(
        "INSERT INTO yocto_targets (repository_id, arch) VALUES ($1, $2)
         ON CONFLICT DO NOTHING",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .execute(&mut **tx)
    .await
    .expect("register a Yocto planning target");
    sqlx::query(
        "WITH context AS (
             INSERT INTO yocto_contexts (repository_id, arch, digest, inputs)
             VALUES ($1, $2, lpad(to_hex($3::bigint), 64, '0'), '{}')
             RETURNING id, repository_id, arch
         ), task AS (
             INSERT INTO yocto_tasks (context_id, repository_id, arch, kind, state,
                                      max_attempts, attempt, generation, settled_at)
             SELECT id, repository_id, arch, 'plan',
                    CASE WHEN $4 THEN 'succeeded' ELSE 'failed' END, 1, 1, $3, 0
             FROM context
             RETURNING id, context_id, repository_id, arch
         ), plan AS (
             INSERT INTO yocto_plans (task_id, context_id, repository_id, arch, epoch,
                                      generation, settled_at, blob_sha256, failure)
             SELECT id, context_id, repository_id, arch, 1, $3, 0,
                    CASE WHEN $4 THEN repeat('a', 64) END,
                    CASE WHEN NOT $4 THEN jsonb_build_object('message', 'planning failed') END
             FROM task
             RETURNING id, repository_id, arch, generation
         )
         UPDATE yocto_targets t SET requested_generation = p.generation, current_plan_id = p.id
         FROM plan p WHERE (t.repository_id, t.arch) = (p.repository_id, p.arch)",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(generation)
    .bind(succeeded)
    .execute(&mut **tx)
    .await
    .expect("install a completed Yocto plan");
}

fn checkpoint(generation: Value) -> Value {
    json!({"publication": {"format": "yocto", "input_generation": generation}})
}

async fn store_lastcheck(tx: &mut PgTransaction<'_>, target: &Target, lastcheck: Value) {
    sqlx::query(
        "INSERT INTO prpa_state
             (repository_id, arch, epoch, state, dirty, packstatus, packstatus_digest, lastcheck)
         VALUES ($1, $2, 1, 'finished', false, '{}', decode(repeat('a', 64), 'hex'), $3)
         ON CONFLICT (repository_id, arch) DO UPDATE SET lastcheck = EXCLUDED.lastcheck",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(lastcheck)
    .execute(&mut **tx)
    .await
    .expect("store the scheduler publication checkpoint");
}
