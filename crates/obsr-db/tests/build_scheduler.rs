#![cfg(feature = "testing")]

use std::{collections::BTreeMap, num::NonZeroU32, time::Duration};

use obsr_db::build::diagnostics::{
    DecisionEvidence, DecisionInput, SchedulerReason, prune_decisions, read_decision,
    store_decisions,
};
use obsr_db::build::jobs::{BuildJobRepository, PgBuildJobs};
use obsr_db::build::meta::{BuildMeta, BuildMetaContents, BuildMetaRepository, PgBuildMeta};
use obsr_db::build::prpa_state::{
    PackStatusSnapshot, PackageStatus, PgPrpaState, PrpaState, PrpaStateRepository, PrpaStateUpdate,
};
use obsr_db::build::{BuildError, SchedulerEpoch, Target};
use obsr_db::leader::LeaderElector;
use obsr_db::testing::TestDb;
use obsr_model::types::{Attempt, JobId, MultibuildName, PackageCode, RepoStateCode, Rev};
use serde_json::json;
use sqlx::PgPool;
use tokio::time::{sleep, timeout};

const ELECTION: &str = "scheduler:x86_64";

async fn target(pool: &PgPool) -> Target {
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url, is_default)
         VALUES ('src', 'default', 'http://src.test', 'https://src.test', true),
                ('repo', 'default', 'http://repo.test', 'https://repo.test', true)",
    )
    .execute(pool)
    .await
    .expect("seed shard assignments");
    let repository_id = sqlx::query_scalar(
        "WITH project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Build', src.id, repo.id
             FROM storage_shards src CROSS JOIN storage_shards repo
             WHERE src.kind = 'src' AND repo.kind = 'repo'
             RETURNING id
         )
         INSERT INTO repositories (project_id, name)
         SELECT id, 'standard' FROM project RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("create a build repository");
    Target {
        repository_id,
        arch: "x86_64".parse().expect("valid architecture"),
    }
}

async fn load_state(pool: &PgPool, target: &Target) -> PrpaState {
    let mut conn = pool.acquire().await.expect("acquire read connection");
    PgPrpaState
        .load(&mut conn, target)
        .await
        .expect("load scheduler state")
        .expect("scheduler state was persisted")
}

fn evidence<'a>(
    input: &'a DecisionInput,
    reasons: &'a [SchedulerReason],
    package: &MultibuildName,
) -> (MultibuildName, DecisionEvidence<'a>) {
    (
        package.clone(),
        DecisionEvidence {
            input,
            reasons,
            job: None,
        },
    )
}

#[tokio::test]
async fn decision_replacement_is_versioned_atomic_and_expires()
-> Result<(), Box<dyn std::error::Error>> {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let target = target(pool).await;
    sqlx::query("INSERT INTO repository_architectures VALUES ($1, $2, 0)")
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .execute(pool)
        .await?;
    let first = DecisionInput {
        rev: Rev::new(2),
        version: "1".repeat(64).parse()?,
    };
    let second = DecisionInput {
        rev: first.rev,
        version: "2".repeat(64).parse()?,
    };
    let third = DecisionInput {
        rev: first.rev,
        version: "3".repeat(64).parse()?,
    };
    let package: MultibuildName = "tool:tests".parse()?;
    let sibling: MultibuildName = "tool:docs".parse()?;
    let reasons = [SchedulerReason::MissingProvider {
        capability: "libmissing.so".to_owned(),
        constraint: Some(">= 2".to_owned()),
    }];
    let status = PackageStatus {
        code: PackageCode::Blocked,
        details: None,
    };
    let update = PrpaStateUpdate {
        state: RepoStateCode::Building,
        details: None,
        dirty: false,
        packstatus: PackStatusSnapshot {
            format: 1,
            packages: BTreeMap::from([
                (package.clone(), status.clone()),
                (sibling.clone(), status),
            ]),
        },
        lastcheck: None,
    };
    let elector = LeaderElector::new(db.db());
    let leader = elector
        .acquire(ELECTION, "first")
        .await?
        .expect("elect scheduler");
    let epoch = SchedulerEpoch {
        arch: target.arch.clone(),
        epoch: leader.epoch(),
    };
    let mut tx = pool.begin().await?;
    assert!(
        store_decisions(
            &mut tx,
            &epoch,
            &target,
            None,
            &update,
            &BTreeMap::from([
                evidence(&first, &reasons, &package),
                evidence(&third, &reasons, &sibling)
            ]),
        )
        .await?
    );
    tx.commit().await?;
    let base = load_state(pool, &target).await;
    let mut conn = pool.acquire().await?;
    let read = |input: DecisionInput, package: MultibuildName| {
        let target = &target;
        async move {
            let mut conn = pool
                .acquire()
                .await
                .expect("open an independent diagnostic connection");
            read_decision(&mut conn, target, &package, &input)
                .await
                .expect("read a decision")
        }
    };
    assert_eq!(
        read(first.clone(), package.clone())
            .await
            .expect("read initial evidence")
            .reasons,
        reasons
    );
    assert!(read(first.clone(), sibling.clone()).await.is_none());
    assert!(read(third.clone(), sibling.clone()).await.is_some());

    let mut tx = pool.begin().await?;
    assert!(
        !store_decisions(
            &mut tx,
            &epoch,
            &target,
            Some(base.generation),
            &update,
            &BTreeMap::from([evidence(&second, &reasons, &package)]),
        )
        .await?
    );
    assert!(read(second.clone(), package.clone()).await.is_none());
    tx.rollback().await?;
    assert!(read(first.clone(), package.clone()).await.is_some());

    let replace = |input: DecisionInput| {
        let target = &target;
        let epoch = &epoch;
        let update = &update;
        let reasons = &reasons;
        let package = &package;
        let generation = base.generation;
        async move {
            let mut tx = pool.begin().await?;
            let result = store_decisions(
                &mut tx,
                epoch,
                target,
                Some(generation),
                update,
                &BTreeMap::from([evidence(&input, reasons, package)]),
            )
            .await;
            tx.commit().await?;
            result
        }
    };
    let (left, right) = tokio::join!(replace(second.clone()), replace(third.clone()));
    let current = match (left, right) {
        (Ok(false), Err(BuildError::Conflict)) => second,
        (Err(BuildError::Conflict), Ok(false)) => third,
        outcomes => panic!("exactly one replacement must win: {outcomes:?}"),
    };
    assert_eq!(load_state(pool, &target).await.checked_at, base.checked_at);
    assert!(read(first, package.clone()).await.is_none());
    assert!(read(current.clone(), sibling.clone()).await.is_none());
    assert_eq!(
        read(current.clone(), package.clone())
            .await
            .expect("read winning decision")
            .code,
        PackageCode::Blocked
    );

    drop(leader);
    let successor = timeout(Duration::from_secs(5), async {
        loop {
            if let Some(lease) = elector.acquire(ELECTION, "second").await? {
                break Ok::<_, sqlx::Error>(lease);
            }
            tokio::task::yield_now().await;
        }
    })
    .await??;
    let generation = load_state(pool, &target).await.generation;
    let mut tx = pool.begin().await?;
    assert!(matches!(
        store_decisions(
            &mut tx,
            &epoch,
            &target,
            Some(generation),
            &update,
            &BTreeMap::new()
        )
        .await,
        Err(BuildError::Fenced)
    ));
    tx.rollback().await?;

    sqlx::query("UPDATE scheduler_decisions SET expires_at = statement_timestamp()")
        .execute(&mut *conn)
        .await?;
    assert!(read(current.clone(), package.clone()).await.is_none());
    let one = NonZeroU32::MIN;
    let mut tx = pool.begin().await?;
    assert_eq!(prune_decisions(&mut tx, one).await?, 1);
    assert_eq!(prune_decisions(&mut tx, one).await?, 0);
    tx.commit().await?;
    assert_eq!(load_state(pool, &target).await.content, update);

    let epoch = SchedulerEpoch {
        arch: target.arch.clone(),
        epoch: successor.epoch(),
    };
    let mut tx = pool.begin().await?;
    store_decisions(
        &mut tx,
        &epoch,
        &target,
        Some(generation),
        &update,
        &BTreeMap::from([evidence(&current, &reasons, &package)]),
    )
    .await?;
    tx.commit().await?;
    assert!(read(current.clone(), package.clone()).await.is_some());
    let mut tx = pool.begin().await?;
    PgPrpaState
        .mark_dirty(&mut tx, &epoch, std::slice::from_ref(&target))
        .await?;
    tx.commit().await?;
    assert!(read(current.clone(), package.clone()).await.is_none());

    let generation = load_state(pool, &target).await.generation;
    let mut tx = pool.begin().await?;
    store_decisions(
        &mut tx,
        &epoch,
        &target,
        Some(generation),
        &update,
        &BTreeMap::from([evidence(&current, &reasons, &package)]),
    )
    .await?;
    tx.commit().await?;
    sqlx::query("DELETE FROM repository_architectures WHERE repository_id = $1")
        .bind(target.repository_id)
        .execute(&mut *conn)
        .await?;
    assert!(read(current, package).await.is_none());
    Ok(())
}

#[tokio::test]
async fn scheduler_state_fences_old_epochs_and_preserves_unchanged_rows() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let target = target(pool).await;
    let package: MultibuildName = "tool:tests".parse().expect("valid multibuild name");
    let mut update = PrpaStateUpdate {
        state: RepoStateCode::Building,
        details: None,
        dirty: false,
        packstatus: PackStatusSnapshot {
            format: 1,
            packages: BTreeMap::from([(
                package.clone(),
                PackageStatus {
                    code: PackageCode::Building,
                    details: Some("worker: builder\\pool\nslot: 1".to_owned()),
                },
            )]),
        },
        lastcheck: Some(json!({"sources_generation": 17})),
    };
    let elector = LeaderElector::new(test.db());
    let old = elector
        .acquire(ELECTION, "old")
        .await
        .expect("elect first scheduler")
        .expect("election is available");
    let old_epoch = SchedulerEpoch {
        arch: target.arch.clone(),
        epoch: old.epoch(),
    };
    let mut tx = pool.begin().await.expect("begin first scheduler write");
    assert!(
        PgPrpaState
            .store_if_changed(&mut tx, &old_epoch, &target, &update)
            .await
            .expect("persist the initial state")
    );
    tx.commit().await.expect("commit initial state");
    let initial = load_state(pool, &target).await;
    assert_eq!(initial.content, update);
    assert_eq!(initial.epoch, old.epoch());
    let read_xmin = || {
        sqlx::query_scalar::<_, String>(
            "SELECT xmin::text FROM prpa_state WHERE repository_id = $1 AND arch = $2",
        )
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .fetch_one(pool)
    };
    let xmin = read_xmin().await.expect("read the initial tuple version");

    drop(old);
    let current = timeout(Duration::from_secs(5), async {
        loop {
            if let Some(current) = elector
                .acquire(ELECTION, "current")
                .await
                .expect("elect successor")
            {
                break current;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("old scheduler relinquishes election");
    let current_epoch = SchedulerEpoch {
        arch: target.arch.clone(),
        epoch: current.epoch(),
    };
    assert!(current_epoch.epoch > old_epoch.epoch);

    let mut tx = pool.begin().await.expect("begin a stale scheduler write");
    assert!(matches!(
        old_epoch.fence(&mut tx).await,
        Err(BuildError::Fenced)
    ));
    assert!(matches!(
        PgPrpaState
            .mark_dirty(&mut tx, &old_epoch, std::slice::from_ref(&target))
            .await,
        Err(BuildError::Fenced)
    ));
    assert!(matches!(
        PgBuildJobs
            .refresh_dispatch_scores(&mut tx, &old_epoch, &[])
            .await,
        Err(BuildError::Fenced)
    ));
    assert!(matches!(
        PgPrpaState
            .store_if_changed(&mut tx, &old_epoch, &target, &update)
            .await,
        Err(BuildError::Fenced)
    ));
    tx.rollback()
        .await
        .expect("roll back fenced scheduler write");
    let mut tx = pool.begin().await.expect("begin unchanged scheduler write");
    assert!(
        !PgPrpaState
            .store_if_changed(&mut tx, &current_epoch, &target, &update)
            .await
            .expect("identical payload is a no-op even with a new epoch")
    );
    tx.commit().await.expect("commit the no-op");
    assert_eq!(
        read_xmin().await.expect("read unchanged tuple version"),
        xmin
    );
    assert_eq!(load_state(pool, &target).await, initial);

    let mut tx = pool.begin().await.expect("begin wrong architecture write");
    let other_target = Target {
        repository_id: target.repository_id,
        arch: "aarch64".parse().expect("valid architecture"),
    };
    assert!(matches!(
        PgPrpaState
            .mark_dirty(
                &mut tx,
                &current_epoch,
                &[target.clone(), other_target.clone()]
            )
            .await,
        Err(BuildError::Fenced)
    ));
    assert!(matches!(
        PgPrpaState
            .store_if_changed(&mut tx, &current_epoch, &other_target, &update)
            .await,
        Err(BuildError::Fenced)
    ));
    tx.rollback()
        .await
        .expect("roll back wrong architecture write");

    let missing = Target {
        repository_id: target.repository_id + 1,
        arch: target.arch.clone(),
    };
    let mut tx = pool.begin().await.expect("begin dirty notification");
    let targets = [missing, target.clone(), target.clone()];
    for expected in [1, 0] {
        assert_eq!(
            PgPrpaState
                .mark_dirty(&mut tx, &current_epoch, &targets)
                .await
                .expect("mark dirty"),
            expected
        );
    }
    assert!(
        PgPrpaState
            .load(&mut tx, &targets[0])
            .await
            .expect("read missing target")
            .is_none()
    );
    tx.commit().await.expect("persist dirty flag");
    let dirty = load_state(pool, &target).await;
    assert!(dirty.updated_at > initial.updated_at);
    assert_ne!(dirty.generation, initial.generation);
    let mut expected = initial;
    expected.content.dirty = true;
    expected.updated_at = dirty.updated_at;
    expected.generation = dirty.generation;
    assert_eq!(dirty, expected);

    update
        .packstatus
        .packages
        .get_mut(&package)
        .expect("package in snapshot")
        .code = PackageCode::Succeeded;
    let mut tx = pool.begin().await.expect("begin changed scheduler write");
    assert!(
        PgPrpaState
            .store_if_changed(&mut tx, &current_epoch, &target, &update)
            .await
            .expect("persist a package-only status change")
    );
    tx.commit().await.expect("commit the status change");
    let changed = load_state(pool, &target).await;
    assert_eq!(changed.content, update);
    assert_eq!(changed.epoch, current_epoch.epoch);
    drop(current);
    test.close().await;
}

#[tokio::test]
async fn build_meta_uses_byte_threshold_and_caller_transaction() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let target = target(pool).await;
    let package: MultibuildName = "tool:tests".parse().expect("valid multibuild name");
    let inline = BuildMeta {
        srcmd5: "0123456789abcdef0123456789abcdef01234567"
            .parse()
            .expect("valid source digest"),
        meta_md5: "d41d8cd98f00b204e9800998ecf8427e"
            .parse()
            .expect("valid meta digest"),
        is_fake: true,
        contents: BuildMetaContents::Inline("é".repeat(32_768)),
        job_id: JobId::new(10),
        job_attempt: Attempt::new(2),
        consecutive_failures: 3,
    };
    let mut tx = pool.begin().await.expect("begin inline metadata import");
    PgBuildMeta
        .put(&mut tx, &target, &package, &inline)
        .await
        .expect("import 64 KiB inline");
    tx.commit().await.expect("commit inline metadata");

    let mut conn = pool.acquire().await.expect("acquire read connection");
    let initial = PgBuildMeta
        .get(&mut conn, &target, &package)
        .await
        .expect("read inline metadata")
        .expect("inline metadata exists");
    assert_eq!(initial.metadata, inline);

    let external = BuildMeta {
        contents: BuildMetaContents::OnVolume { size: 65_537 },
        job_id: JobId::new(11),
        job_attempt: Attempt::new(1),
        consecutive_failures: 0,
        is_fake: false,
        ..inline
    };
    let mut tx = pool.begin().await.expect("begin external metadata import");
    PgBuildMeta
        .put(&mut tx, &target, &package, &external)
        .await
        .expect("put volume reference");
    tx.rollback().await.expect("roll back external metadata");
    assert_eq!(
        PgBuildMeta
            .get(&mut conn, &target, &package)
            .await
            .expect("read after rollback"),
        Some(initial)
    );
    let mut tx = pool.begin().await.expect("begin committed external import");
    PgBuildMeta
        .put(&mut tx, &target, &package, &external)
        .await
        .expect("put volume reference");
    tx.commit().await.expect("commit external metadata");
    assert_eq!(
        PgBuildMeta
            .get(&mut conn, &target, &package)
            .await
            .expect("read external metadata")
            .expect("stored volume reference")
            .metadata,
        external
    );

    let invalid = BuildMeta {
        contents: BuildMetaContents::OnVolume { size: 65_536 },
        ..external
    };
    let mut tx = pool.begin().await.expect("begin invalid metadata import");
    assert!(matches!(
        PgBuildMeta.put(&mut tx, &target, &package, &invalid).await,
        Err(BuildError::InvalidInput)
    ));
    tx.rollback().await.expect("roll back invalid metadata");
    drop(conn);
    test.close().await;
}
