use std::future::Future;
use std::pin::pin;
use std::time::Duration;

use obsr_db::source::packages::DevelopmentPackage;
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use sqlx::{PgPool, PgTransaction};
use tokio::time::{sleep, timeout};

use super::*;

const DEADLINE: Duration = Duration::from_secs(5);

#[tokio::test]
async fn missing_source_project_stays_absent_until_the_reader_commits() {
    let f = Fixture::start().await;
    let name: ProjectName = "MissingSource".parse().expect("project");
    let spec = ProjectMetaSpec::default();
    for restore in [false, true] {
        if restore {
            f.service
                .delete_project(&name)
                .await
                .expect("archive project");
        }
        let mut tx = f.db.db().pool().begin().await.expect("link reader");
        obsr_db::advisory::xact_lock(&mut tx, "source-project-name", name.as_str())
            .await
            .expect("lock absent project");
        let pid = backend_pid(&mut tx).await;
        let mut writer = pin!(async {
            if restore {
                f.service.undelete_project(&name).await
            } else {
                f.service
                    .create_project(&name, meta_update(&spec, b"<project/>", &f.user))
                    .await
                    .map(|_| ())
            }
        });
        timeout(DEADLINE, async {
            tokio::select! {
                result = &mut writer => panic!("writer bypassed name guard: {result:?}"),
                _ = blocked_backend(&mut tx, pid) => {}
            }
            assert!(
                PgProjects
                    .get_by_name(&mut tx, &name)
                    .await
                    .expect("read project")
                    .is_none()
            );
            tx.commit().await.expect("release name guard");
            writer.await.expect("publish project");
        })
        .await
        .expect("writer waits until reader commits");
    }
    f.close().await;
}

async fn backend_pid(tx: &mut PgTransaction<'_>) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **tx)
        .await
        .expect("read backend PID")
}

#[tokio::test]
async fn project_delete_sees_development_reference_committed_by_waited_on_writer() {
    let fixture = Fixture::start().await;
    let spec = fixture.devel_spec();
    let (write, delete) = run_in_lock_order(
        fixture.db.db().pool(),
        fixture.write_reference(&spec),
        fixture.service.delete_project_checked(
            &fixture.target,
            checked_options(&fixture.user, DeleteMode::Normal),
            &Renderer,
        ),
    )
    .await;

    write.expect("commit the new development reference");
    let error = delete.expect_err("the committed development reference must prevent deletion");
    assert_eq!(error.kind, SourceErrorKind::BadRequest);
    assert_eq!(error.code, "delete_error");
    fixture
        .service
        .project_meta(&fixture.target)
        .await
        .expect("the referenced project must remain live");
    assert_eq!(fixture.read_consumer().await, spec);
    fixture.close().await;
}

#[tokio::test]
async fn package_writer_cannot_reference_target_after_waiting_for_checked_delete() {
    let fixture = Fixture::start().await;
    let spec = fixture.devel_spec();
    let (delete, write) = run_in_lock_order(
        fixture.db.db().pool(),
        fixture.service.delete_package_checked(
            &fixture.target,
            &fixture.package,
            checked_options(&fixture.user, DeleteMode::Normal),
            &Renderer,
        ),
        fixture.write_reference(&spec),
    )
    .await;

    delete.expect("commit the checked package deletion");
    let error = write.expect_err("the target archived while the writer waited");
    assert_eq!(error.kind, SourceErrorKind::NotFound);
    assert_eq!(error.code, "unknown_package");
    assert_eq!(fixture.read_consumer().await, PackageMetaSpec::default());
    fixture.close().await;
}

#[tokio::test]
async fn restored_path_blocks_normal_project_delete() {
    use obsr_db::source::meta::RepositoryPathKind::Path;
    use projects::{path, project_meta, repository};

    let f = Fixture::start().await;
    let db = f.db.db();
    let base = project_meta(vec![repository("standard", vec![])]);
    let consumer = project_meta(vec![repository(
        "build",
        vec![path(Path, "Base", "standard")],
    )]);
    for (name, spec) in [(&f.target, &base), (&f.consumer, &consumer)] {
        f.service
            .put_project_meta(name, meta_update(spec, b"<project/>", &f.user))
            .await
            .expect("set repository");
    }
    let mut tx = db.pool().begin().await.expect("begin archive");
    let owner = PgProjects
        .get_by_name(&mut tx, &f.consumer)
        .await
        .expect("find project")
        .expect("live project");
    PgProjects
        .soft_delete(&mut tx, owner.id)
        .await
        .expect("archive consumer");
    tx.commit().await.expect("commit archive");
    let mut restore = db.pool().begin().await.expect("begin restore");
    PgProjects
        .undelete(&mut restore, owner.id)
        .await
        .expect("restore consumer");
    let delete = f.service.delete_project_checked(
        &f.target,
        checked_options(&f.user, DeleteMode::Normal),
        &Renderer,
    );
    assert_restore_blocks(db, restore, delete, "repo_dependency").await;
    assert_eq!(
        f.service
            .project_meta(&f.target)
            .await
            .expect("live target"),
        base
    );
    assert_eq!(
        f.service
            .project_meta(&f.consumer)
            .await
            .expect("live consumer"),
        consumer
    );
    f.close().await;
}

#[tokio::test]
async fn restored_devel_blocks_normal_package_delete() {
    assert_restored_devel(DeleteMode::Normal).await;
}

#[tokio::test]
async fn restored_devel_blocks_forced_project_delete() {
    assert_restored_devel(DeleteMode::Force).await;
}

async fn assert_restored_devel(mode: DeleteMode) {
    let f = Fixture::start().await;
    let db = f.db.db();
    let spec = f.devel_spec();
    f.write_reference(&spec).await.expect("write devel");
    let owner = f
        .service
        .list_packages(&f.consumer, Visibility::Live)
        .await
        .expect("list consumers")
        .into_iter()
        .find(|p| p.name == f.package)
        .expect("live consumer");
    f.service
        .delete_package(&f.consumer, &f.package)
        .await
        .expect("archive consumer");
    let mut restore = db.pool().begin().await.expect("begin restore");
    PgPackages
        .undelete(&mut restore, owner.id)
        .await
        .expect("restore consumer");
    let options = checked_options(&f.user, mode);
    let delete = match mode {
        DeleteMode::Normal => f
            .service
            .delete_package_checked(&f.target, &f.package, options, &Renderer),
        DeleteMode::Force => f
            .service
            .delete_project_checked(&f.target, options, &Renderer),
    };
    assert_restore_blocks(db, restore, delete, "delete_error").await;
    f.service
        .package_meta(&f.target, &f.package)
        .await
        .expect("target remains live");
    assert_eq!(f.read_consumer().await, spec);
    f.close().await;
}

async fn assert_restore_blocks(
    db: &Db,
    mut restore: PgTransaction<'_>,
    mut delete: obsr_backend::source::SourceFuture<'_, ()>,
    code: &str,
) {
    let before = projects::checkpoint(db).await;
    let pid = backend_pid(&mut restore).await;
    let result = timeout(DEADLINE, async {
        tokio::select! {
            result = &mut delete => panic!("delete bypassed pending restore: {result:?}"),
            _ = blocked_backend(&mut restore, pid) => {}
        }
        restore.commit().await.expect("commit restore");
        delete.await
    })
    .await
    .expect("delete waited for restore");
    let error = result.expect_err("restored live reference must prevent deletion");
    assert_eq!(error.kind, SourceErrorKind::BadRequest);
    assert_eq!(error.code, code);
    assert_eq!(projects::checkpoint(db).await, before);
}

async fn run_in_lock_order(
    pool: &PgPool,
    first: impl Future<Output = Result<(), SourceServiceError>>,
    second: impl Future<Output = Result<(), SourceServiceError>>,
) -> (
    Result<(), SourceServiceError>,
    Result<(), SourceServiceError>,
) {
    timeout(DEADLINE, async {
        let mut gate = pool.begin().await.expect("begin metadata audit gate");
        // Pause the first operation at the revision insert, after it locks the
        // reference target but before it commits (or archives the target).
        sqlx::query("LOCK TABLE meta_revisions IN SHARE MODE")
            .execute(&mut *gate)
            .await
            .expect("hold the audit gate");
        let gate_pid = backend_pid(&mut gate).await;

        let mut first = pin!(first);
        let first_pid = tokio::select! {
            result = &mut first => panic!("first operation bypassed the audit gate: {result:?}"),
            pid = blocked_backend(&mut gate, gate_pid) => pid,
        };
        let mut second = pin!(second);
        tokio::select! {
            result = &mut second => panic!("second operation did not wait for the first: {result:?}"),
            _ = blocked_backend(&mut gate, first_pid) => {}
        }

        gate.commit().await.expect("release the audit gate");
        tokio::join!(first, second)
    })
    .await
    .expect("observe both lock waits and finish both operations after releasing the gate")
}

async fn blocked_backend(gate: &mut PgTransaction<'_>, blocker_pid: i32) -> i32 {
    loop {
        // Inspect actual lock dependencies on the gate connection; the
        // metadata writer and checked delete use separate connections.
        if let Some(pid) = sqlx::query_scalar(
            "SELECT pid FROM pg_locks WHERE NOT granted AND $1 = ANY(pg_blocking_pids(pid))",
        )
        .bind(blocker_pid)
        .fetch_optional(&mut **gate)
        .await
        .expect("inspect the metadata lock wait")
        {
            return pid;
        }
        sleep(Duration::from_millis(10)).await;
    }
}

struct Fixture {
    db: TestDb,
    shard: TestSrcstore,
    service: Arc<dyn SourceService>,
    target: ProjectName,
    consumer: ProjectName,
    package: PackageName,
    user: Login,
}

impl Fixture {
    async fn start() -> Self {
        let db = TestDb::start().await;
        let shard = TestSrcstore::start(db.db()).await;
        register_other_shards(db.db()).await;
        let service = source_service(db.db(), &shard);
        let target = "Base".parse().expect("target project name");
        let consumer = "Consumer".parse().expect("consumer project name");
        let package = "src".parse().expect("package name");
        let user = "tester".parse().expect("user name");
        for project in [&target, &consumer] {
            service
                .create_project(
                    project,
                    meta_update(&ProjectMetaSpec::default(), b"<project/>", &user),
                )
                .await
                .expect("create project");
            service
                .create_package(
                    project,
                    &package,
                    meta_update(&PackageMetaSpec::default(), b"<package/>", &user),
                )
                .await
                .expect("create package");
        }
        Self {
            db,
            shard,
            service,
            target,
            consumer,
            package,
            user,
        }
    }

    fn devel_spec(&self) -> PackageMetaSpec {
        PackageMetaSpec {
            fields: PackageFields {
                devel_package: Some(DevelopmentPackage {
                    project: self.target.clone(),
                    package: self.package.clone(),
                }),
                ..PackageFields::default()
            },
            ..PackageMetaSpec::default()
        }
    }

    async fn write_reference(&self, spec: &PackageMetaSpec) -> Result<(), SourceServiceError> {
        self.service
            .put_package_meta(
                &self.consumer,
                &self.package,
                meta_update(
                    spec,
                    b"<package><devel project=\"Base\" package=\"src\"/></package>",
                    &self.user,
                ),
            )
            .await
    }

    async fn read_consumer(&self) -> PackageMetaSpec {
        self.service
            .package_meta(&self.consumer, &self.package)
            .await
            .expect("read consumer metadata")
    }

    async fn close(self) {
        drop(self.service);
        drop(self.shard);
        self.db.close().await;
    }
}
