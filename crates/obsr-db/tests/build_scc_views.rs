#![cfg(feature = "testing")]

use obsr_db::build::{
    BuildError, SchedulerEpoch, Target,
    binaries::{BinaryFile, BinaryKind, BinaryOrigin, BinaryRepository, PgBinaries},
    lock_repository_writer,
    scc::{
        SccError,
        views::{self, BinaryIdentity, InterfaceEvidence, PinKind, ViewKind},
    },
};
use obsr_db::testing::TestDb;
use obsr_model::scc::{ArtifactRef, ViewRevision};
use obsr_model::types::{Attempt, JobId, Producer};
use sqlx::PgPool;
use time::OffsetDateTime;

#[tokio::test]
async fn stable_cas_requires_a_current_base_and_never_publishes_a_candidate() {
    let (db, target, epoch) = fixture().await;
    let pool = db.db().pool();

    let base = create(pool, &target, ViewKind::Ordinary, None, "base").await;
    let candidate = create(pool, &target, ViewKind::Candidate, None, "candidate").await;
    let mut tx = pool.begin().await.unwrap();
    let stale_epoch = SchedulerEpoch {
        epoch: epoch.epoch + 1,
        ..epoch.clone()
    };
    assert!(matches!(
        views::publish_ordinary(&mut tx, &stale_epoch, &target, None, base).await,
        Err(SccError::Build(BuildError::Fenced))
    ));
    tx.rollback().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    sqlx::query("DELETE FROM repository_architectures WHERE repository_id = $1 AND arch = $2")
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(matches!(
        views::publish_ordinary(&mut tx, &epoch, &target, None, base).await,
        Err(SccError::Stale)
    ));
    tx.rollback().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    assert!(matches!(
        views::publish_ordinary(&mut tx, &epoch, &target, None, candidate).await,
        Err(SccError::InvalidInput)
    ));
    views::publish_ordinary(&mut tx, &epoch, &target, None, base)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // Two publishers start from the same stable revision.
    let first = create(pool, &target, ViewKind::Ordinary, Some(base), "component-a").await;
    let second = create(pool, &target, ViewKind::Ordinary, Some(base), "component-b").await;
    let mut tx = pool.begin().await.unwrap();
    views::publish_ordinary(&mut tx, &epoch, &target, Some(base), first)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    assert!(matches!(
        views::publish_ordinary(&mut tx, &epoch, &target, Some(base), second).await,
        Err(SccError::Conflict)
    ));
    assert!(matches!(
        views::publish_ordinary(&mut tx, &epoch, &target, Some(first), second).await,
        Err(SccError::Conflict)
    ));
    assert!(matches!(
        views::publish_ordinary(&mut tx, &epoch, &target, Some(first), base).await,
        Err(SccError::InvalidInput)
    ));
    let pinned = views::pin_stable(&mut tx, &target, PinKind::Reader)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pinned.revision, first);
    assert_eq!(
        views::read_view(&mut tx, &target, pinned.revision)
            .await
            .unwrap(),
        Some(artifact("component-a"))
    );
    views::release_pin(&mut tx, pinned.id).await.unwrap();
    tx.commit().await.unwrap();

    let merged = create(
        pool,
        &target,
        ViewKind::Ordinary,
        Some(first),
        "components-a-b",
    )
    .await;
    let mut tx = pool.begin().await.unwrap();
    views::publish_ordinary(&mut tx, &epoch, &target, Some(first), merged)
        .await
        .unwrap();
    let stable = views::pin_stable(&mut tx, &target, PinKind::Reader)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stable.revision, merged);
    assert_eq!(
        views::read_view(&mut tx, &target, stable.revision)
            .await
            .unwrap(),
        Some(artifact("components-a-b"))
    );
    views::release_pin(&mut tx, stable.id).await.unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn writer_only_cas_requires_an_active_target_and_an_ordinary_view_of_its_current_base() {
    let (db, target) = writer_fixture().await;
    let pool = db.db().pool();
    let other = Target {
        repository_id: target.repository_id,
        arch: "aarch64".parse().unwrap(),
    };
    sqlx::query(
        "INSERT INTO repository_architectures (repository_id, arch, position) VALUES ($1, $2, 1)",
    )
    .bind(other.repository_id)
    .bind(other.arch.as_str())
    .execute(pool)
    .await
    .unwrap();

    let base = create(pool, &target, ViewKind::Ordinary, None, "base").await;
    let candidate = create(pool, &target, ViewKind::Candidate, None, "candidate").await;
    let wrong_base = create(pool, &target, ViewKind::Ordinary, None, "wrong-base").await;
    let next = create(pool, &target, ViewKind::Ordinary, Some(base), "next").await;

    let mut tx = pool.begin().await.unwrap();
    assert!(matches!(
        views::publish_ordinary_with_writer(&mut tx, &other, None, base).await,
        Err(SccError::InvalidInput)
    ));
    tx.rollback().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    assert!(matches!(
        views::publish_ordinary_with_writer(&mut tx, &target, None, candidate).await,
        Err(SccError::InvalidInput)
    ));
    views::publish_ordinary_with_writer(&mut tx, &target, None, base)
        .await
        .unwrap();
    assert!(matches!(
        views::publish_ordinary_with_writer(&mut tx, &target, Some(base), wrong_base).await,
        Err(SccError::Conflict)
    ));
    tx.commit().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    sqlx::query("DELETE FROM repository_architectures WHERE repository_id = $1 AND arch = $2")
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(matches!(
        views::publish_ordinary_with_writer(&mut tx, &target, Some(base), next).await,
        Err(SccError::Stale)
    ));
    tx.rollback().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    views::publish_ordinary_with_writer(&mut tx, &target, Some(base), next)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    let stable = views::pin_stable(&mut tx, &target, PinKind::Reader)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stable.revision, next);
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn writer_only_cas_conflict_rolls_back_the_ordinary_binary_result() {
    let (db, target) = writer_fixture().await;
    let pool = db.db().pool();
    let stable = create(pool, &target, ViewKind::Ordinary, None, "winner").await;

    let mut tx = pool.begin().await.unwrap();
    views::publish_ordinary_with_writer(&mut tx, &target, None, stable)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let producer = Producer::Package("example".parse().unwrap());
    let file = BinaryFile {
        filename: "rpmlint.log".parse().unwrap(),
        kind: BinaryKind::Other,
        sha256: "a".repeat(64).parse().unwrap(),
        size: 42,
        mtime: OffsetDateTime::UNIX_EPOCH,
        origin: BinaryOrigin::Job {
            id: JobId::new(1),
            attempt: Attempt::new(1),
        },
    };
    let mut tx = pool.begin().await.unwrap();
    lock_repository_writer(&mut tx, &target).await.unwrap();
    PgBinaries
        .replace_package_results(
            &mut tx,
            &target,
            &producer,
            std::slice::from_ref(&file),
            None,
        )
        .await
        .unwrap();
    let stale_view = views::create_view(
        &mut tx,
        &target,
        ViewKind::Ordinary,
        None,
        &artifact("loser"),
    )
    .await
    .unwrap();
    assert!(matches!(
        views::publish_ordinary_with_writer(&mut tx, &target, None, stale_view).await,
        Err(SccError::Conflict)
    ));
    tx.rollback().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    assert!(
        PgBinaries
            .find_file(&mut tx, &target, &producer, &file.filename)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        PgBinaries.full_generation(&mut tx, &target).await.unwrap(),
        0
    );
    assert!(
        views::read_view(&mut tx, &target, stale_view)
            .await
            .unwrap()
            .is_none()
    );
    let pinned = views::pin_stable(&mut tx, &target, PinKind::Reader)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pinned.revision, stable);
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn gc_preserves_stable_and_both_kinds_of_durable_pins() {
    let (db, target, epoch) = fixture().await;
    let pool = db.db().pool();
    let old = create(pool, &target, ViewKind::Ordinary, None, "before").await;
    let new = create(pool, &target, ViewKind::Ordinary, Some(old), "after").await;

    let mut tx = pool.begin().await.unwrap();
    views::publish_ordinary(&mut tx, &epoch, &target, None, old)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(!views::collect_view(pool, &target, old).await.unwrap());

    let mut tx = pool.begin().await.unwrap();
    let reader = views::pin_stable(&mut tx, &target, PinKind::Reader)
        .await
        .unwrap()
        .unwrap();
    let rollback = views::pin_view(&mut tx, &target, old, PinKind::Rollback)
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    views::publish_ordinary(&mut tx, &epoch, &target, Some(old), new)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(reader.revision, old);

    let mut connection = pool.acquire().await.unwrap();
    assert!(!views::collect_view(pool, &target, old).await.unwrap());
    assert!(
        views::release_pin(&mut connection, reader.id)
            .await
            .unwrap()
    );
    assert!(!views::collect_view(pool, &target, old).await.unwrap());
    assert_eq!(
        views::read_view(&mut connection, &target, old)
            .await
            .unwrap(),
        Some(artifact("before"))
    );
    assert!(views::release_pin(&mut connection, rollback).await.unwrap());
    assert!(views::collect_view(pool, &target, old).await.unwrap());
    assert!(
        views::pin_view(&mut connection, &target, old, PinKind::Reader)
            .await
            .unwrap()
            .is_none()
    );
    assert!(!views::collect_view(pool, &target, new).await.unwrap());
}

#[tokio::test]
async fn interface_evidence_is_versioned_and_never_replaced_by_conflicting_evidence() {
    let db = TestDb::start().await;
    let mut connection = db.db().pool().acquire().await.unwrap();
    let binary = BinaryIdentity("1".repeat(64).parse().unwrap());
    let algorithm = "rpm-interface/v1";
    let mut bad_reference = artifact("interface");
    bad_reference.sha256 = "not-a-checksum".to_owned();
    let invalid = InterfaceEvidence::Verified {
        digest: "2".repeat(64).parse().unwrap(),
        evidence: bad_reference,
    };
    assert!(matches!(
        views::record_interface_evidence(&mut connection, &binary, algorithm, &invalid).await,
        Err(SccError::InvalidInput)
    ));
    assert!(
        views::read_interface_evidence(&mut connection, &binary, algorithm)
            .await
            .unwrap()
            .is_none()
    );

    let verified = InterfaceEvidence::Verified {
        digest: "2".repeat(64).parse().unwrap(),
        evidence: artifact("interface"),
    };
    views::record_interface_evidence(&mut connection, &binary, algorithm, &verified)
        .await
        .unwrap();
    views::record_interface_evidence(&mut connection, &binary, algorithm, &verified)
        .await
        .unwrap();
    let unsupported = InterfaceEvidence::Unsupported(None);
    assert!(matches!(
        views::record_interface_evidence(&mut connection, &binary, algorithm, &unsupported).await,
        Err(SccError::Conflict)
    ));
    assert_eq!(
        views::read_interface_evidence(&mut connection, &binary, algorithm)
            .await
            .unwrap(),
        Some(verified)
    );

    let newer = "rpm-interface/v2";
    views::record_interface_evidence(&mut connection, &binary, newer, &unsupported)
        .await
        .unwrap();
    assert_eq!(
        views::read_interface_evidence(&mut connection, &binary, newer)
            .await
            .unwrap(),
        Some(unsupported)
    );
}

async fn writer_fixture() -> (TestDb, Target) {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let repository_id = sqlx::query_scalar(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.invalid', 'https://src.invalid'),
                    ('repo', 'results', 'https://repo.invalid', 'https://repo.invalid')
             RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Test', s.id, r.id FROM shards s, shards r
             WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id
         ), repository AS (
             INSERT INTO repositories (project_id, name)
             SELECT id, 'standard' FROM project
             RETURNING id
         )
         INSERT INTO repository_architectures (repository_id, arch, position)
         SELECT id, 'x86_64', 0 FROM repository
         RETURNING repository_id",
    )
    .fetch_one(pool)
    .await
    .expect("create target with configured architecture");
    let target = Target {
        repository_id,
        arch: "x86_64".parse().expect("valid architecture"),
    };
    (db, target)
}

async fn fixture() -> (TestDb, Target, SchedulerEpoch) {
    let (db, target) = writer_fixture().await;
    let epoch = SchedulerEpoch {
        epoch: 1,
        arch: target.arch.clone(),
    };
    sqlx::query(
        "INSERT INTO leader_epochs (name, epoch, holder, acquired_at) VALUES ($1, 1, 'test', now())",
    )
    .bind(SchedulerEpoch::election_name(&epoch.arch))
    .execute(db.db().pool())
    .await
    .expect("register scheduler epoch");
    (db, target, epoch)
}

fn artifact(key: &str) -> ArtifactRef {
    ArtifactRef {
        key: key.to_owned(),
        sha256: "a".repeat(64),
        size_bytes: 42,
    }
}

async fn create(
    pool: &PgPool,
    target: &Target,
    kind: ViewKind,
    base: Option<ViewRevision>,
    key: &str,
) -> ViewRevision {
    let mut connection = pool.acquire().await.expect("connect to fixture");
    views::create_view(&mut connection, target, kind, base, &artifact(key))
        .await
        .expect("persist immutable view reference")
}
