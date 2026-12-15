use std::fmt::Debug;
use std::future::Future;
use std::pin::{Pin, pin};
use std::time::Duration;

use obsr_db::source::meta::RepositoryPathKind::{HostSystem, Path};
use obsr_db::source::meta::{MetaError, RepositoryPathKind};
use obsr_db::source::packages::{PackageError, PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectError, ProjectMetaSpec, ProjectRepository};
use obsr_db::source::references::DevelReferrer;
use sqlx::{PgPool, PgTransaction};
use tokio::time::timeout;

use super::{
    archive_owner_with_live_package, create_package, create_project, fixture, load_package,
    package_meta, path, project_link, project_meta, repository, set_project,
};

const DEADLINE: Duration = Duration::from_secs(5);

async fn backend_pid(tx: &mut PgTransaction<'_>) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **tx)
        .await
        .expect("read transaction backend ID")
}

async fn wait_until_blocked<T: Debug>(
    blocker: &mut PgTransaction<'_>,
    waiters: &[i32],
    operations: Pin<&mut impl Future<Output = T>>,
) {
    let blocker_pid = backend_pid(blocker).await;
    tokio::select! {
        result = operations => {
            panic!("transactions {waiters:?} finished without waiting for {blocker_pid}: {result:?}");
        }
        () = async {
            for &waiter in waiters {
                while !sqlx::query_scalar::<_, bool>("SELECT $1 = ANY(pg_blocking_pids($2))")
                    .bind(blocker_pid)
                    .bind(waiter)
                    .fetch_one(&mut **blocker)
                    .await
                    .expect("inspect source reference lock wait")
                {
                    // Each query yields while the waiter drives its own connection.
                }
            }
        } => {}
    }
}

async fn finish_after_blocker_commits<T: Debug>(
    mut blocker: PgTransaction<'_>,
    waiters: &[i32],
    operations: impl Future<Output = T>,
) -> T {
    timeout(DEADLINE, async {
        let mut operations = pin!(operations);
        wait_until_blocked(&mut blocker, waiters, operations.as_mut()).await;
        blocker
            .commit()
            .await
            .expect("commit the blocking transaction");
        operations.await
    })
    .await
    .unwrap_or_else(|_| {
        panic!("transactions {waiters:?} must wait for the blocker and resume after it commits")
    })
}

async fn create_project_with_repo(tx: &mut PgTransaction<'_>, name: &str) -> i64 {
    let project_id = create_project(tx, name).await;
    PgProjects
        .replace_meta(
            tx,
            project_id,
            &project_meta(vec![repository("build", vec![])]),
        )
        .await
        .expect("create the project's build repository");
    project_id
}

fn path_meta(target: &str) -> ProjectMetaSpec {
    project_meta(vec![repository(
        "build",
        vec![path(RepositoryPathKind::Path, target, "build")],
    )])
}

async fn load_project_meta(pool: &PgPool, project_id: i64) -> ProjectMetaSpec {
    let mut conn = pool.acquire().await.expect("acquire metadata reader");
    PgProjects
        .load_meta(&mut conn, project_id)
        .await
        .expect("load committed project metadata")
}

#[tokio::test]
async fn project_writers_wait_for_deletion_and_reject_archived_targets() {
    let db = fixture().await;
    let pool = db.db().pool();
    let mut setup = pool.begin().await.expect("begin fixture setup");
    let path_target = create_project_with_repo(&mut setup, "PathTarget").await;
    let link_target = create_project(&mut setup, "LinkTarget").await;
    let devel_target = create_project(&mut setup, "DevelTarget").await;
    let path_source = create_project(&mut setup, "PathSource").await;
    let link_source = create_project(&mut setup, "LinkSource").await;
    let devel_source = create_project(&mut setup, "DevelSource").await;
    setup.commit().await.expect("commit the fixture");

    let mut deletion = pool.begin().await.expect("begin project deletion");
    // Separate target rows keep each writer directly blocked by the deletion.
    for target in [path_target, link_target, devel_target] {
        PgProjects
            .soft_delete(&mut deletion, target)
            .await
            .expect("archive the target without committing yet");
    }

    let mut path_writer = pool.begin().await.expect("begin path replacement");
    let mut link_writer = pool.begin().await.expect("begin link replacement");
    let mut devel_writer = pool
        .begin()
        .await
        .expect("begin development project replacement");
    let waiters = [
        backend_pid(&mut path_writer).await,
        backend_pid(&mut link_writer).await,
        backend_pid(&mut devel_writer).await,
    ];
    let path_spec = path_meta("PathTarget");
    let link_spec = ProjectMetaSpec {
        links: vec![project_link("LinkTarget")],
        ..ProjectMetaSpec::default()
    };
    let mut devel_spec = ProjectMetaSpec::default();
    devel_spec.fields.devel_project = Some("DevelTarget".parse().expect("valid project name"));

    let (path_result, link_result, devel_result) =
        finish_after_blocker_commits(deletion, &waiters, async {
            tokio::join!(
                PgProjects.replace_meta(&mut path_writer, path_source, &path_spec),
                PgProjects.replace_meta(&mut link_writer, link_source, &link_spec),
                PgProjects.replace_meta(&mut devel_writer, devel_source, &devel_spec),
            )
        })
        .await;
    assert!(
        matches!(&path_result, Err(ProjectError::Meta(MetaError::UnknownRepository(repo))) if repo.as_str() == "build"),
        "expected the archived path target to be rejected: {path_result:?}"
    );
    for (target, result) in [("LinkTarget", link_result), ("DevelTarget", devel_result)] {
        assert!(
            matches!(&result, Err(ProjectError::UnknownProject(project)) if project.as_str() == target),
            "expected the archived project {target} to be rejected: {result:?}"
        );
    }
    path_writer
        .rollback()
        .await
        .expect("roll back rejected path");
    link_writer
        .rollback()
        .await
        .expect("roll back rejected link");
    devel_writer
        .rollback()
        .await
        .expect("roll back rejected development project");
    db.close().await;
}

#[tokio::test]
async fn package_writer_waits_for_deletion_and_rejects_archived_target() {
    let db = fixture().await;
    let pool = db.db().pool();
    let mut setup = pool.begin().await.expect("begin fixture setup");
    let target_project = create_project(&mut setup, "Target").await;
    let source_project = create_project(&mut setup, "Source").await;
    let target = create_package(&mut setup, target_project, "target").await;
    let source = create_package(&mut setup, source_project, "source").await;
    setup.commit().await.expect("commit the fixture");

    let mut deletion = pool.begin().await.expect("begin package deletion");
    PgPackages
        .soft_delete(&mut deletion, target)
        .await
        .expect("archive the target without committing yet");

    let mut writer = pool.begin().await.expect("begin package replacement");
    let writer_pid = backend_pid(&mut writer).await;
    let spec = package_meta("Target", "target");
    let result = finish_after_blocker_commits(
        deletion,
        &[writer_pid],
        PgPackages.replace_meta(&mut writer, source, &spec),
    )
    .await;
    assert!(
        matches!(&result, Err(PackageError::UnknownDevelopmentPackage { project, package })
            if project.as_str() == "Target" && package.as_str() == "target"),
        "expected the archived development package to be rejected: {result:?}"
    );
    writer
        .rollback()
        .await
        .expect("roll back rejected package metadata");
    db.close().await;
}

enum PackageWrite {
    Create,
    Restore,
}

struct EmptyProject {
    id: i64,
    archived_package: Option<i64>,
}

impl EmptyProject {
    async fn create(pool: &PgPool, name: &str, write: PackageWrite) -> Self {
        let mut setup = pool.begin().await.expect("begin empty project fixture");
        let id = create_project(&mut setup, name).await;
        let archived_package = match write {
            PackageWrite::Create => None,
            PackageWrite::Restore => {
                let package = create_package(&mut setup, id, "package").await;
                PgPackages
                    .soft_delete(&mut setup, package)
                    .await
                    .expect("archive the package independently");
                Some(package)
            }
        };
        setup.commit().await.expect("commit empty project fixture");
        Self {
            id,
            archived_package,
        }
    }

    async fn write_package(&self, tx: &mut PgTransaction<'_>) -> Result<i64, PackageError> {
        if let Some(id) = self.archived_package {
            PgPackages.undelete(tx, id).await?;
            Ok(id)
        } else {
            let name = "package".parse().expect("valid fixture package name");
            PgPackages
                .create(tx, self.id, &name)
                .await
                .map(|package| package.id)
        }
    }

    async fn assert_live_rows(&self, pool: &PgPool, name: &str, package: Option<i64>) {
        // Check package liveness independently: live lookups hide even an
        // unarchived package if its owning project is archived.
        let live: (bool, Option<i64>) = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM projects WHERE id = $1 AND deleted_at IS NULL),
                    (SELECT id FROM packages WHERE project_id = $1 AND deleted_at IS NULL)",
        )
        .bind(self.id)
        .fetch_one(pool)
        .await
        .expect("read committed project and package liveness");
        assert_eq!(live, (package.is_some(), package), "{name}");
    }
}

#[tokio::test]
async fn conditional_project_deletion_waits_for_package_create_or_restore() {
    let db = fixture().await;
    let pool = db.db().pool();
    for (name, write, commit_writer) in [
        ("CreateCommit", PackageWrite::Create, true),
        ("CreateRollback", PackageWrite::Create, false),
        ("RestoreCommit", PackageWrite::Restore, true),
        ("RestoreRollback", PackageWrite::Restore, false),
    ] {
        let project = EmptyProject::create(pool, name, write).await;
        let mut writer = pool.begin().await.expect("begin package write");
        let package = project
            .write_package(&mut writer)
            .await
            .expect("write package without committing");

        let mut deletion = pool
            .begin()
            .await
            .expect("begin conditional project delete");
        let deletion_pid = backend_pid(&mut deletion).await;
        let result = timeout(DEADLINE, async {
            let mut delete = pin!(PgProjects.soft_delete_if_empty(&mut deletion, project.id));
            wait_until_blocked(&mut writer, &[deletion_pid], delete.as_mut()).await;
            if commit_writer {
                writer.commit().await.expect("commit package write");
            } else {
                writer.rollback().await.expect("roll back package write");
            }
            delete.await
        })
        .await
        .unwrap_or_else(|_| panic!("{name}: deletion must wait for the package write to finish"));

        if commit_writer {
            assert!(
                matches!(result, Err(ProjectError::NotEmpty)),
                "{name}: deletion must see the committed package, got {result:?}"
            );
            deletion.rollback().await.expect("end rejected deletion");
            project.assert_live_rows(pool, name, Some(package)).await;
        } else {
            result.expect("deletion must succeed after package write rolls back");
            deletion
                .commit()
                .await
                .expect("commit conditional deletion");
            project.assert_live_rows(pool, name, None).await;
        }
    }
    db.close().await;
}

#[tokio::test]
async fn package_create_or_restore_waits_for_conditional_project_deletion() {
    let db = fixture().await;
    let pool = db.db().pool();
    for (name, write, commit_deletion) in [
        ("CreateAfterCommit", PackageWrite::Create, true),
        ("CreateAfterRollback", PackageWrite::Create, false),
        ("RestoreAfterCommit", PackageWrite::Restore, true),
        ("RestoreAfterRollback", PackageWrite::Restore, false),
    ] {
        let project = EmptyProject::create(pool, name, write).await;
        let mut deletion = pool
            .begin()
            .await
            .expect("begin conditional project delete");
        PgProjects
            .soft_delete_if_empty(&mut deletion, project.id)
            .await
            .expect("delete empty project without committing");

        let mut writer = pool.begin().await.expect("begin package write");
        let writer_pid = backend_pid(&mut writer).await;
        let result = timeout(DEADLINE, async {
            let mut write = pin!(project.write_package(&mut writer));
            wait_until_blocked(&mut deletion, &[writer_pid], write.as_mut()).await;
            if commit_deletion {
                deletion
                    .commit()
                    .await
                    .expect("commit conditional deletion");
            } else {
                deletion
                    .rollback()
                    .await
                    .expect("roll back conditional deletion");
            }
            write.await
        })
        .await
        .unwrap_or_else(|_| panic!("{name}: package write must wait for the deletion to finish"));

        if commit_deletion {
            assert!(
                matches!(result, Err(PackageError::NotFound)),
                "{name}: package write must reject the archived project, got {result:?}"
            );
            writer.rollback().await.expect("end rejected package write");
            project.assert_live_rows(pool, name, None).await;
        } else {
            let package = result.expect("package write must succeed after deletion rolls back");
            writer.commit().await.expect("commit package write");
            project.assert_live_rows(pool, name, Some(package)).await;
        }
    }
    db.close().await;
}

#[tokio::test]
async fn project_deletion_check_waits_for_writer_and_sees_the_committed_path() {
    let db = fixture().await;
    let pool = db.db().pool();
    let mut setup = pool.begin().await.expect("begin fixture setup");
    let target = create_project_with_repo(&mut setup, "Target").await;
    let source = create_project(&mut setup, "Source").await;
    setup.commit().await.expect("commit the fixture");

    let mut writer = pool.begin().await.expect("begin project replacement");
    PgProjects
        .replace_meta(&mut writer, source, &path_meta("Target"))
        .await
        .expect("leave the new path uncommitted");

    let mut deletion = pool.begin().await.expect("begin project deletion check");
    let deletion_pid = backend_pid(&mut deletion).await;
    let referrers = finish_after_blocker_commits(
        writer,
        &[deletion_pid],
        PgProjects.deletion_referrers(&mut deletion, target),
    )
    .await
    .expect("read deletion referrers after the writer commits");
    let [referrer] = referrers.repository_paths.as_slice() else {
        panic!("expected the committed path: {referrers:?}");
    };
    assert_eq!(
        (
            referrer.project.as_str(),
            referrer.repository.as_str(),
            referrer.kind,
            referrer.target.as_str(),
        ),
        ("Source", "build", RepositoryPathKind::Path, "build")
    );
    deletion.rollback().await.expect("release deletion lock");
    db.close().await;
}

#[tokio::test]
async fn project_deletion_check_waits_for_writer_and_sees_the_committed_package_reference() {
    let db = fixture().await;
    let pool = db.db().pool();
    let mut setup = pool.begin().await.expect("begin fixture setup");
    let target = create_project(&mut setup, "Target").await;
    let source = create_project(&mut setup, "Source").await;
    create_package(&mut setup, target, "target").await;
    let source_package = create_package(&mut setup, source, "source").await;
    setup.commit().await.expect("commit the fixture");

    let mut writer = pool.begin().await.expect("begin package replacement");
    PgPackages
        .replace_meta(
            &mut writer,
            source_package,
            &package_meta("Target", "target"),
        )
        .await
        .expect("leave the new development package reference uncommitted");

    let mut deletion = pool.begin().await.expect("begin project deletion check");
    let deletion_pid = backend_pid(&mut deletion).await;
    let referrers = finish_after_blocker_commits(
        writer,
        &[deletion_pid],
        PgProjects.deletion_referrers(&mut deletion, target),
    )
    .await
    .expect("read deletion referrers after the writer commits");
    let [referrer] = referrers.devel_packages.as_slice() else {
        panic!("expected the committed development package reference: {referrers:?}");
    };
    assert_eq!(
        (
            referrer.project.as_str(),
            referrer.package.as_str(),
            referrer.target.as_str(),
        ),
        ("Source", "source", "target")
    );
    deletion.rollback().await.expect("release deletion lock");
    db.close().await;
}

fn path_and_host_meta(target: &str, repo: &str) -> ProjectMetaSpec {
    project_meta(vec![
        repository("build", vec![path(Path, target, repo)]),
        repository("host", vec![path(HostSystem, target, repo)]),
    ])
}

struct DevelFixture {
    target_project: i64,
    target_package: i64,
    source_project: i64,
    source_package: i64,
}

impl DevelFixture {
    async fn create(tx: &mut PgTransaction<'_>) -> Self {
        let target_project = create_project(tx, "Target").await;
        let source_project = create_project(tx, "Source").await;
        let target_package = create_package(tx, target_project, "target").await;
        let source_package = create_package(tx, source_project, "source").await;
        PgPackages
            .replace_meta(tx, source_package, &package_meta("Target", "target"))
            .await
            .expect("seed the external development reference");
        Self {
            target_project,
            target_package,
            source_project,
            source_package,
        }
    }
}

fn assert_devel_referrer(referrers: &[DevelReferrer]) {
    let [referrer] = referrers else {
        panic!("expected exactly the restored development reference: {referrers:?}");
    };
    assert_eq!(
        (
            referrer.project.as_str(),
            referrer.package.as_str(),
            referrer.target.as_str(),
        ),
        ("Source", "source", "target"),
    );
}

#[tokio::test]
async fn project_deletion_check_waits_for_restored_paths_and_ignores_rolled_back_restores() {
    let db = fixture().await;
    let pool = db.db().pool();
    let mut setup = pool.begin().await.expect("begin path fixture");
    let target = create_project_with_repo(&mut setup, "Target").await;
    let source = create_project(&mut setup, "Source").await;
    set_project(&mut setup, source, &path_and_host_meta("Target", "build")).await;
    PgProjects
        .soft_delete(&mut setup, source)
        .await
        .expect("archive the project that owns the paths");
    setup.commit().await.expect("commit the archived project");

    let mut restoration = pool.begin().await.expect("begin project restore");
    PgProjects
        .undelete(&mut restoration, source)
        .await
        .expect("restore the paths without committing yet");
    let mut deletion = pool.begin().await.expect("begin project deletion check");
    let deletion_pid = backend_pid(&mut deletion).await;
    let referrers = timeout(DEADLINE, async {
        let mut lookup = pin!(PgProjects.deletion_referrers(&mut deletion, target));
        wait_until_blocked(&mut restoration, &[deletion_pid], lookup.as_mut()).await;
        restoration.rollback().await.expect("roll back the restore");
        lookup.await.expect("read referrers after rollback")
    })
    .await
    .expect("lookup must wait for the restore and resume after rollback");
    assert_eq!(referrers.repository_paths, []);
    assert_eq!(referrers.devel_packages, []);
    deletion.rollback().await.expect("release deletion lock");

    let mut restoration = pool.begin().await.expect("begin project restore again");
    PgProjects
        .undelete(&mut restoration, source)
        .await
        .expect("restore the archived paths");
    let mut deletion = pool.begin().await.expect("begin project deletion check");
    let deletion_pid = backend_pid(&mut deletion).await;
    let referrers = finish_after_blocker_commits(
        restoration,
        &[deletion_pid],
        PgProjects.deletion_referrers(&mut deletion, target),
    )
    .await
    .expect("read referrers after restore commits");
    let mut paths: Vec<_> = referrers
        .repository_paths
        .iter()
        .map(|r| {
            (
                r.project.as_str(),
                r.repository.as_str(),
                r.kind,
                r.target.as_str(),
            )
        })
        .collect();
    paths.sort_unstable_by_key(|path| path.1);
    assert_eq!(
        paths,
        [
            ("Source", "build", Path, "build"),
            ("Source", "host", HostSystem, "build"),
        ]
    );
    assert_eq!(referrers.devel_packages, []);
    deletion.rollback().await.expect("release deletion lock");
    db.close().await;
}

#[tokio::test]
async fn package_deletion_check_waits_for_restored_referrer_parent() {
    let db = fixture().await;
    let pool = db.db().pool();
    let mut setup = pool.begin().await.expect("begin archived parent fixture");
    let ids = DevelFixture::create(&mut setup).await;
    archive_owner_with_live_package(&mut setup, ids.source_project, ids.source_package).await;
    setup
        .commit()
        .await
        .expect("commit archived parent fixture");

    let mut restoration = pool.begin().await.expect("begin parent restore");
    PgProjects
        .undelete(&mut restoration, ids.source_project)
        .await
        .expect("restore only the referrer's parent");
    let mut deletion = pool.begin().await.expect("begin package deletion check");
    let deletion_pid = backend_pid(&mut deletion).await;
    let referrers = finish_after_blocker_commits(
        restoration,
        &[deletion_pid],
        PgPackages.devel_referrers(&mut deletion, ids.target_package),
    )
    .await
    .expect("read the development reference made live by its parent");
    assert_devel_referrer(&referrers);
    deletion.rollback().await.expect("release deletion lock");
    db.close().await;
}

#[tokio::test]
async fn package_and_project_deletion_checks_wait_for_restored_devel_referrer() {
    let db = fixture().await;
    let pool = db.db().pool();
    let mut setup = pool.begin().await.expect("begin archived package fixture");
    let ids = DevelFixture::create(&mut setup).await;
    setup.commit().await.expect("commit development reference");

    // The lookups take conflicting locks on the target project. Exercise them
    // separately so each must wait for the restore, not for the other lookup.
    for check_project in [false, true] {
        let mut archive = pool.begin().await.expect("begin package archive");
        PgPackages
            .soft_delete(&mut archive, ids.source_package)
            .await
            .expect("archive the development referrer independently");
        archive.commit().await.expect("commit archived referrer");

        let mut restoration = pool.begin().await.expect("begin referrer restore");
        PgPackages
            .undelete(&mut restoration, ids.source_package)
            .await
            .expect("restore only the development referrer");
        let mut deletion = pool.begin().await.expect("begin deletion check");
        let deletion_pid = backend_pid(&mut deletion).await;
        let referrers = if check_project {
            finish_after_blocker_commits(
                restoration,
                &[deletion_pid],
                PgProjects.deletion_referrers(&mut deletion, ids.target_project),
            )
            .await
            .expect("read project referrers after the package restore")
            .devel_packages
        } else {
            finish_after_blocker_commits(
                restoration,
                &[deletion_pid],
                PgPackages.devel_referrers(&mut deletion, ids.target_package),
            )
            .await
            .expect("read package referrers after the package restore")
        };
        assert_devel_referrer(&referrers);
        deletion.rollback().await.expect("release deletion lock");
    }
    db.close().await;
}

#[tokio::test]
async fn project_deletion_check_waits_for_restored_devel_target_in_project() {
    let db = fixture().await;
    let pool = db.db().pool();
    let mut setup = pool.begin().await.expect("begin archived target fixture");
    let ids = DevelFixture::create(&mut setup).await;
    PgPackages
        .soft_delete(&mut setup, ids.target_package)
        .await
        .expect("archive the development target but not its project");
    setup
        .commit()
        .await
        .expect("commit archived target fixture");

    let mut restoration = pool.begin().await.expect("begin target restore");
    PgPackages
        .undelete(&mut restoration, ids.target_package)
        .await
        .expect("restore the package referenced from another project");
    let mut deletion = pool.begin().await.expect("begin project deletion check");
    let deletion_pid = backend_pid(&mut deletion).await;
    let referrers = finish_after_blocker_commits(
        restoration,
        &[deletion_pid],
        PgProjects.deletion_referrers(&mut deletion, ids.target_project),
    )
    .await
    .expect("read project referrers after the target package restore");
    assert_devel_referrer(&referrers.devel_packages);
    deletion.rollback().await.expect("release deletion lock");
    db.close().await;
}

#[tokio::test]
async fn project_restore_waits_for_target_deletion_before_restoring_detached_metadata() {
    let db = fixture().await;
    let pool = db.db().pool();
    let mut setup = pool.begin().await.expect("begin project detach fixture");
    let ids = DevelFixture::create(&mut setup).await;
    set_project(
        &mut setup,
        ids.target_project,
        &project_meta(vec![repository("build", vec![])]),
    )
    .await;
    set_project(
        &mut setup,
        ids.source_project,
        &path_and_host_meta("Target", "build"),
    )
    .await;
    PgProjects
        .soft_delete(&mut setup, ids.source_project)
        .await
        .expect("archive the referrer and its package");
    setup.commit().await.expect("commit project detach fixture");

    let mut deletion = pool.begin().await.expect("begin project deletion");
    let referrers = PgProjects
        .deletion_referrers(&mut deletion, ids.target_project)
        .await
        .expect("check project referrers before starting the restore");
    assert_eq!(referrers.repository_paths, []);
    assert_eq!(referrers.devel_packages, []);

    let mut restoration = pool.begin().await.expect("begin project restore");
    let restoration_pid = backend_pid(&mut restoration).await;
    timeout(DEADLINE, async {
        let mut restore = pin!(PgProjects.undelete(&mut restoration, ids.source_project));
        wait_until_blocked(&mut deletion, &[restoration_pid], restore.as_mut()).await;
        let detached = PgProjects
            .detach_referrers(&mut deletion, ids.target_project)
            .await
            .expect("detach archived referrers while the restore waits");
        assert_eq!(detached.projects, []);
        assert_eq!(detached.packages, []);
        PgProjects
            .soft_delete(&mut deletion, ids.target_project)
            .await
            .expect("archive the target project after detach");
        deletion.commit().await.expect("commit the target deletion");
        restore.await.expect("restore the project after detach");
    })
    .await
    .expect("restore must wait before detach and resume after deletion commits");
    restoration
        .commit()
        .await
        .expect("commit the project restore");

    let mut restored = load_project_meta(pool, ids.source_project).await;
    restored
        .children
        .repositories
        .sort_unstable_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
    assert_eq!(restored, path_and_host_meta("deleted", "deleted"));
    let mut conn = pool
        .acquire()
        .await
        .expect("read restored package metadata");
    assert_eq!(
        load_package(&mut conn, ids.source_package)
            .await
            .fields
            .devel_package,
        None,
    );
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn package_restore_waits_for_target_deletion_before_restoring_detached_metadata() {
    let db = fixture().await;
    let pool = db.db().pool();
    let mut setup = pool.begin().await.expect("begin package detach fixture");
    let ids = DevelFixture::create(&mut setup).await;
    PgPackages
        .soft_delete(&mut setup, ids.source_package)
        .await
        .expect("archive the development referrer");
    setup.commit().await.expect("commit package detach fixture");

    let mut deletion = pool.begin().await.expect("begin package deletion");
    let referrers = PgPackages
        .devel_referrers(&mut deletion, ids.target_package)
        .await
        .expect("check package referrers before starting the restore");
    assert_eq!(referrers, []);

    let mut restoration = pool.begin().await.expect("begin package restore");
    let restoration_pid = backend_pid(&mut restoration).await;
    timeout(DEADLINE, async {
        let mut restore = pin!(PgPackages.undelete(&mut restoration, ids.source_package));
        wait_until_blocked(&mut deletion, &[restoration_pid], restore.as_mut()).await;
        let detached = PgPackages
            .detach_devel_referrers(&mut deletion, ids.target_package)
            .await
            .expect("detach the archived referrer while the restore waits");
        assert_eq!(detached, []);
        PgPackages
            .soft_delete(&mut deletion, ids.target_package)
            .await
            .expect("archive the target package after detach");
        deletion.commit().await.expect("commit the target deletion");
        restore.await.expect("restore the package after detach");
    })
    .await
    .expect("restore must wait before detach and resume after deletion commits");
    restoration
        .commit()
        .await
        .expect("commit the package restore");

    let mut conn = pool
        .acquire()
        .await
        .expect("read restored package metadata");
    assert_eq!(
        load_package(&mut conn, ids.source_package)
            .await
            .fields
            .devel_package,
        None,
    );
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn concurrent_detaches_reuse_one_placeholder() {
    let db = fixture().await;
    let pool = db.db().pool();
    let mut setup = pool.begin().await.expect("begin fixture setup");
    let first_target = create_project_with_repo(&mut setup, "FirstTarget").await;
    let second_target = create_project_with_repo(&mut setup, "SecondTarget").await;
    let first_source = create_project(&mut setup, "FirstSource").await;
    let second_source = create_project(&mut setup, "SecondSource").await;
    PgProjects
        .replace_meta(&mut setup, first_source, &path_meta("FirstTarget"))
        .await
        .expect("seed the first path");
    PgProjects
        .replace_meta(&mut setup, second_source, &path_meta("SecondTarget"))
        .await
        .expect("seed the second path");
    setup.commit().await.expect("commit the fixture");

    let mut first = pool.begin().await.expect("begin first detach");
    let first_detached = PgProjects
        .detach_referrers(&mut first, first_target)
        .await
        .expect("create the placeholder without committing yet");

    let mut second = pool.begin().await.expect("begin second detach");
    let second_pid = backend_pid(&mut second).await;
    let second_detached = finish_after_blocker_commits(
        first,
        &[second_pid],
        PgProjects.detach_referrers(&mut second, second_target),
    )
    .await
    .expect("detach a different target after the placeholder is committed");
    second.commit().await.expect("commit second detach");

    assert!(
        first_detached.created_placeholder,
        "the first detach must create the placeholder"
    );
    assert!(
        !second_detached.created_placeholder,
        "the second detach must reuse the placeholder"
    );
    let placeholder_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM projects WHERE name = 'deleted'")
            .fetch_one(pool)
            .await
            .expect("count placeholder projects");
    assert_eq!(
        placeholder_count, 1,
        "both detaches must use one placeholder"
    );
    let expected = vec![repository(
        "build",
        vec![path(RepositoryPathKind::Path, "deleted", "deleted")],
    )];
    for source in [first_source, second_source] {
        let meta = load_project_meta(pool, source).await;
        assert_eq!(
            meta.children.repositories, expected,
            "source {source} must point to the placeholder"
        );
    }
    db.close().await;
}

#[tokio::test]
async fn mutual_paths_can_be_written_without_waiting_for_the_other_commit() {
    let db = fixture().await;
    let pool = db.db().pool();
    let mut setup = pool.begin().await.expect("begin fixture setup");
    let left = create_project_with_repo(&mut setup, "Left").await;
    let right = create_project_with_repo(&mut setup, "Right").await;
    setup.commit().await.expect("commit the fixture");

    let left_spec = path_meta("Right");
    let right_spec = path_meta("Left");
    let mut left_writer = pool.begin().await.expect("begin left replacement");
    let mut right_writer = pool.begin().await.expect("begin right replacement");
    // Do not commit either transaction until both have acquired all their locks.
    let (left_result, right_result) = timeout(DEADLINE, async {
        tokio::join!(
            PgProjects.replace_meta(&mut left_writer, left, &left_spec),
            PgProjects.replace_meta(&mut right_writer, right, &right_spec),
        )
    })
    .await
    .expect("both replacements must finish without waiting for a commit");
    left_result.expect("write the path from Left to Right");
    right_result.expect("write the path from Right to Left");
    left_writer.commit().await.expect("commit left path");
    right_writer.commit().await.expect("commit right path");
    assert_eq!(load_project_meta(pool, left).await, left_spec);
    assert_eq!(load_project_meta(pool, right).await, right_spec);
    db.close().await;
}
