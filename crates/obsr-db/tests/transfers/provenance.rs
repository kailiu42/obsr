use obsr_db::build::jobs::{JobAttempt, PgBuildJobs};
use obsr_db::source::packages::{PackageRepository, PgPackages};

use super::*;

#[tokio::test]
async fn release_requires_a_build_for_the_current_package_incarnation() {
    let mut fixture = Fixture::start().await;
    let old_package = fixture.plan.source_package_id;
    let mut tx = fixture
        .pool()
        .begin()
        .await
        .expect("begin source recreation");
    PgPackages
        .soft_delete(&mut tx, old_package)
        .await
        .expect("archive the original producer without clearing its binaries");
    let package: i64 = sqlx::query_scalar(
        "INSERT INTO packages (project_id, name, releasename)
         SELECT project_id, name, releasename FROM packages WHERE id = $1
         RETURNING id",
    )
    .bind(old_package)
    .fetch_one(&mut *tx)
    .await
    .expect("recreate the same producer name");
    let revision = seed_revision(&mut tx, package, "app.spec").await;
    tx.commit().await.expect("commit package recreation");
    assert_ne!(package, old_package);
    assert_ne!(revision, fixture.plan.source_revision_id);
    fixture.plan.source_package_id = package;
    fixture.plan.source_revision_id = revision;
    fixture.plan.inputs[0].package_id = package;
    fixture.plan.inputs[0].revision_id = revision;

    // The selected binary, generation, producer name, revision number, and
    // source checksum still match; only the source package identity changed.
    let stale = register_and_verify(fixture.pool(), &fixture.plan).await;
    let error = PgTransfers
        .commit(fixture.pool(), &stale)
        .await
        .expect_err("a build for the archived package cannot release the recreated one");
    assert!(matches!(error, TransferError::Conflict), "{error:?}");
    assert_no_release_import(fixture.pool(), &fixture).await;

    let input = &fixture.plan.inputs[0];
    let old_binary = input.files[0].binary_id;
    let mut tx = fixture.pool().begin().await.expect("begin fresh import");
    let job: i64 = sqlx::query_scalar(
        "WITH job AS (
             INSERT INTO build_jobs (
                 repository_id, arch, package_name, repo_shard_id, job_name, srcmd5, rev, versrel,
                 bcnt, buildinfo, epoch, state, attempt, result, finished_at,
                 manifest, manifest_digest, committed_lease_id, committed_at
             )
             SELECT j.repository_id, j.arch, j.package_name, j.repo_shard_id, 'recreated-app',
                    j.srcmd5, j.rev, j.versrel, j.bcnt + 1, j.buildinfo, j.epoch + 1,
                    'finished', j.attempt, 'succeeded', now(), j.manifest, j.manifest_digest,
                    nextval('build_job_lease_seq'), now()
             FROM binaries b JOIN build_jobs j ON j.id = b.job_id WHERE b.id = $1
             RETURNING id
         )
         INSERT INTO build_job_producers (job_id, package_id)
         SELECT id, $2 FROM job RETURNING job_id",
    )
    .bind(old_binary)
    .bind(package)
    .fetch_one(&mut *tx)
    .await
    .expect("store a finished build bound to the recreated package");
    let job = JobAttempt {
        id: JobId::new(job),
        attempt: Attempt::new(ATTEMPT.cast_unsigned()),
    };
    let file = rpm(
        RPM,
        BinaryOrigin::Job {
            id: job.id,
            attempt: job.attempt,
        },
    );
    let producer = Producer::Package(input.producer.clone());
    let (generation, binary_id) =
        index(&mut tx, input.repository_id, &producer, &file, FULL_NAME).await;
    PgBuildJobs
        .mark_imported_with_files(&mut tx, job, std::slice::from_ref(&file))
        .await
        .expect("import with proof for the recreated package");
    tx.commit().await.expect("commit the new build");
    assert_ne!(binary_id, old_binary, "the new build has its own binary ID");
    fixture.plan.inputs[0].generation = generation;
    fixture.plan.inputs[0].files[0].binary_id = binary_id;

    let pool = fixture.pool();
    let fresh = register_and_verify(pool, &fixture.plan).await;
    PgTransfers
        .commit(pool, &fresh)
        .await
        .expect("release the recreated package's build");
    let results = PgTransfers
        .results(pool, fresh.id)
        .await
        .expect("read committed targets");
    let mut conn = pool.acquire().await.expect("read released binaries");
    assert_imported(
        &mut conn,
        &fixture.plan,
        &receipts(&fixture.plan, &fresh),
        &results,
    )
    .await;
    drop(conn);
    assert_eq!(event_payloads(pool, "artifact.transferred").await.len(), 1);
    assert_eq!(event_payloads(pool, "repo.finished").await.len(), 2);
    fixture.db.close().await;
}
