#![cfg(feature = "testing")]

use obsr_db::source::meta::RepositoryPathKind::{HostSystem, Path};
use obsr_db::source::meta::{
    ProjectMetaChildren, RepositoryPathKind, RepositoryPathSpec, RepositorySpec,
};
use obsr_db::source::packages::{
    DevelopmentPackage, PackageError, PackageFields, PackageMetaSpec, PackageRepository, PgPackages,
};
use obsr_db::source::projects::{
    LinkRevisionMode, PgProjects, ProjectError, ProjectFields, ProjectLinkSpec, ProjectMetaSpec,
    ProjectRepository,
};
use obsr_db::testing::TestDb;
use obsr_model::types::Prp;
use sqlx::{PgConnection, PgTransaction};

#[tokio::test]
async fn package_devel_referrers_are_live_and_detach_includes_archived_referrers() {
    let db = fixture().await;
    let pool = db.db().pool();
    let mut tx = pool.begin().await.expect("begin package fixture");
    let origin = create_project(&mut tx, "Origin").await;
    let other = create_project(&mut tx, "Other").await;
    let archived = create_project(&mut tx, "Archived").await;
    let target = create_package(&mut tx, origin, "target").await;
    let cross_project = create_package(&mut tx, other, "z-cross").await;
    let same_project = create_package(&mut tx, origin, "a-same").await;
    let archived_package = create_package(&mut tx, origin, "archived").await;
    let archived_owner = create_package(&mut tx, archived, "live-row").await;
    let spec = package_meta("Origin", "target");
    for id in [
        target,
        cross_project,
        same_project,
        archived_package,
        archived_owner,
    ] {
        PgPackages
            .replace_meta(&mut tx, id, &spec)
            .await
            .expect("set development target");
    }
    PgPackages
        .soft_delete(&mut tx, archived_package)
        .await
        .expect("archive the package alone");
    archive_owner_with_live_package(&mut tx, archived, archived_owner).await;
    tx.commit().await.expect("commit package fixture");

    let mut tx = pool.begin().await.expect("begin package detach");
    let refs = PgPackages
        .devel_referrers(&mut tx, target)
        .await
        .expect("list development referrers");
    let refs: Vec<_> = refs
        .iter()
        .map(|r| (r.project.as_str(), r.package.as_str(), r.target.as_str()))
        .collect();
    assert_eq!(
        refs,
        [
            ("Other", "z-cross", "target"),
            ("Origin", "a-same", "target")
        ]
    );
    assert!(matches!(
        PgPackages.devel_referrers(&mut tx, archived_owner).await,
        Err(PackageError::NotFound)
    ));
    assert!(matches!(
        PgPackages
            .detach_devel_referrers(&mut tx, archived_owner)
            .await,
        Err(PackageError::NotFound)
    ));
    let detached = PgPackages
        .detach_devel_referrers(&mut tx, target)
        .await
        .expect("detach development referrers");
    let detached: Vec<_> = detached
        .iter()
        .map(|r| (r.project.as_str(), r.package.as_str()))
        .collect();
    assert_eq!(detached, [("Other", "z-cross"), ("Origin", "a-same")]);
    tx.commit().await.expect("commit package detach");

    let mut tx = pool
        .begin()
        .await
        .expect("begin restore of archived referrers");
    PgProjects
        .undelete(&mut tx, archived)
        .await
        .expect("restore the archived owner");
    PgPackages
        .undelete(&mut tx, archived_package)
        .await
        .expect("restore the independently archived package");
    for id in [
        cross_project,
        same_project,
        archived_package,
        archived_owner,
    ] {
        assert_eq!(
            load_package(&mut tx, id).await.fields.devel_package,
            None,
            "package {id} retained a development reference"
        );
    }
    assert_eq!(
        load_package(&mut tx, target).await,
        spec,
        "detach must preserve the target's own self-reference"
    );
    tx.commit().await.expect("commit restoration");
    db.close().await;
}

#[tokio::test]
async fn project_devel_check_groups_live_cross_project_referrers_by_target_id() {
    let db = fixture().await;
    let mut tx = db
        .db()
        .pool()
        .begin()
        .await
        .expect("begin project devel fixture");
    let origin = create_project(&mut tx, "Origin").await;
    let consumer = create_project(&mut tx, "Consumer").await;
    let archived = create_project(&mut tx, "Archived").await;
    create_package(&mut tx, origin, "z-target").await;
    create_package(&mut tx, origin, "a-target").await;
    let archived_target = create_package(&mut tx, origin, "archived-target").await;
    for (project, package, target) in [
        (consumer, "a-for-second", "a-target"),
        (consumer, "z-for-first", "z-target"),
        (consumer, "b-for-first", "z-target"),
        (consumer, "for-archived", "archived-target"),
        (origin, "internal", "z-target"),
    ] {
        let id = create_package(&mut tx, project, package).await;
        PgPackages
            .replace_meta(&mut tx, id, &package_meta("Origin", target))
            .await
            .expect("set development target");
    }
    let id = create_package(&mut tx, consumer, "independently-archived").await;
    PgPackages
        .replace_meta(&mut tx, id, &package_meta("Origin", "z-target"))
        .await
        .expect("set development target");
    let archived_owner = create_package(&mut tx, archived, "in-archived-project").await;
    PgPackages
        .replace_meta(&mut tx, archived_owner, &package_meta("Origin", "z-target"))
        .await
        .expect("set development target");
    PgPackages
        .soft_delete(&mut tx, id)
        .await
        .expect("archive a referrer");
    PgPackages
        .soft_delete(&mut tx, archived_target)
        .await
        .expect("archive a target");
    archive_owner_with_live_package(&mut tx, archived, archived_owner).await;
    tx.commit().await.expect("commit project devel fixture");

    let mut tx = db
        .db()
        .pool()
        .begin()
        .await
        .expect("begin project devel check");
    let refs = PgProjects
        .deletion_referrers(&mut tx, origin)
        .await
        .expect("list project deletion referrers");
    let devel: Vec<_> = refs
        .devel_packages
        .iter()
        .map(|r| (r.project.as_str(), r.package.as_str(), r.target.as_str()))
        .collect();
    assert_eq!(
        devel,
        [
            ("Consumer", "z-for-first", "z-target"),
            ("Consumer", "b-for-first", "z-target"),
            ("Consumer", "a-for-second", "a-target"),
        ]
    );
    tx.rollback().await.expect("release project deletion lock");
    db.close().await;
}

#[tokio::test]
async fn project_path_check_includes_internal_paths_and_hostsystems_but_not_archived_owners() {
    let db = fixture().await;
    let mut tx = db.db().pool().begin().await.expect("begin path fixture");
    let origin = create_project(&mut tx, "Origin").await;
    let consumer = create_project(&mut tx, "Consumer").await;
    let archived = create_project(&mut tx, "Archived").await;
    set_project(
        &mut tx,
        origin,
        &project_meta(vec![
            repository("z-target", vec![]),
            repository("a-target", vec![path(Path, "Origin", "z-target")]),
        ]),
    )
    .await;
    set_project(
        &mut tx,
        consumer,
        &project_meta(vec![
            repository(
                "z-build",
                vec![
                    path(HostSystem, "Origin", "z-target"),
                    path(Path, "Origin", "a-target"),
                    path(Path, "Origin", "z-target"),
                ],
            ),
            repository("a-build", vec![path(Path, "Origin", "z-target")]),
        ]),
    )
    .await;
    set_project(
        &mut tx,
        archived,
        &project_meta(vec![repository(
            "build",
            vec![path(HostSystem, "Origin", "z-target")],
        )]),
    )
    .await;
    PgProjects
        .soft_delete(&mut tx, archived)
        .await
        .expect("archive a referencing project");
    tx.commit().await.expect("commit path fixture");

    let mut tx = db.db().pool().begin().await.expect("begin path check");
    let refs = PgProjects
        .deletion_referrers(&mut tx, origin)
        .await
        .expect("list repository path referrers");
    let paths: Vec<_> = refs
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
    assert_eq!(
        paths,
        [
            ("Origin", "a-target", Path, "z-target"),
            ("Consumer", "z-build", Path, "z-target"),
            ("Consumer", "z-build", HostSystem, "z-target"),
            ("Consumer", "a-build", Path, "z-target"),
            ("Consumer", "z-build", Path, "a-target"),
        ]
    );
    tx.rollback().await.expect("release project deletion lock");
    db.close().await;
}

#[tokio::test]
async fn project_detach_rolls_back_or_commits_all_external_metadata_changes() {
    let db = fixture().await;
    let pool = db.db().pool();
    let mut tx = pool.begin().await.expect("begin detach fixture");
    let origin = create_project(&mut tx, "Origin").await;
    let consumer = create_project(&mut tx, "ZConsumer").await;
    let linker = create_project(&mut tx, "ALinker").await;
    let devel = create_project(&mut tx, "Development").await;
    let archived = create_project(&mut tx, "Archived").await;
    let unrelated = create_project(&mut tx, "Unrelated").await;
    let internal = project_meta(vec![
        repository("b", vec![path(Path, "Origin", "a")]),
        repository("a", vec![]),
    ]);
    let external = project_meta(vec![
        repository(
            "main",
            vec![
                path(Path, "Origin", "a"),
                path(Path, "Unrelated", "y"),
                path(Path, "Origin", "b"),
                path(HostSystem, "Origin", "b"),
            ],
        ),
        repository("host", vec![path(HostSystem, "Origin", "a")]),
    ]);
    let links = ProjectMetaSpec {
        links: vec![project_link("Origin"), project_link("Unrelated")],
        ..Default::default()
    };
    let development = ProjectMetaSpec {
        fields: ProjectFields {
            devel_project: Some("Origin".parse().expect("valid development project")),
            ..Default::default()
        },
        ..Default::default()
    };
    let archived_refs = ProjectMetaSpec {
        fields: development.fields.clone(),
        links: vec![project_link("Origin")],
        ..project_meta(vec![repository("build", vec![path(Path, "Origin", "a")])])
    };
    set_project(&mut tx, origin, &internal).await;
    set_project(
        &mut tx,
        unrelated,
        &project_meta(vec![repository("y", vec![])]),
    )
    .await;
    for (id, meta) in [
        (consumer, &external),
        (linker, &links),
        (devel, &development),
        (archived, &archived_refs),
    ] {
        set_project(&mut tx, id, meta).await;
    }
    create_package(&mut tx, origin, "current").await;
    let archived_target = create_package(&mut tx, origin, "retired").await;
    let internal_package = create_package(&mut tx, origin, "internal").await;
    let live_package = create_package(&mut tx, consumer, "refers-to-retired").await;
    let second_live_package = create_package(&mut tx, unrelated, "refers-to-current").await;
    let archived_package = create_package(&mut tx, consumer, "archived-referrer").await;
    let package_in_archived = create_package(&mut tx, archived, "in-archived-project").await;
    let current = package_meta("Origin", "current");
    let retired = package_meta("Origin", "retired");
    let package_refs = [
        (internal_package, &current),
        (live_package, &retired),
        (second_live_package, &current),
        (archived_package, &current),
        (package_in_archived, &current),
    ];
    for (id, meta) in package_refs {
        PgPackages
            .replace_meta(&mut tx, id, meta)
            .await
            .expect("set development target");
    }
    PgPackages
        .soft_delete(&mut tx, archived_target)
        .await
        .expect("archive a target package");
    PgPackages
        .soft_delete(&mut tx, archived_package)
        .await
        .expect("archive the external package alone");
    PgProjects
        .soft_delete(&mut tx, archived)
        .await
        .expect("archive the external project");
    tx.commit().await.expect("commit detach fixture");

    let mut tx = pool.begin().await.expect("begin detach to roll back");
    PgProjects
        .detach_referrers(&mut tx, origin)
        .await
        .expect("detach project referrers");
    tx.rollback().await.expect("roll back detach");

    let mut tx = pool.begin().await.expect("read rolled-back metadata");
    assert_eq!(
        placeholder_id(&mut tx).await,
        None,
        "rollback left a live placeholder"
    );
    PgProjects
        .undelete(&mut tx, archived)
        .await
        .expect("temporarily restore archived project");
    PgPackages
        .undelete(&mut tx, archived_package)
        .await
        .expect("temporarily restore archived package");
    for (id, expected) in [
        (origin, &internal),
        (consumer, &external),
        (linker, &links),
        (devel, &development),
        (archived, &archived_refs),
    ] {
        assert_eq!(
            &load_project(&mut tx, id).await,
            expected,
            "rollback changed project {id}"
        );
    }
    for (id, expected) in package_refs {
        assert_eq!(
            &load_package(&mut tx, id).await,
            expected,
            "rollback changed package {id}"
        );
    }
    tx.rollback().await.expect("undo temporary restores");

    let mut tx = pool.begin().await.expect("begin detach and delete");
    let detached = PgProjects
        .detach_referrers(&mut tx, origin)
        .await
        .expect("detach project referrers");
    let projects: Vec<_> = detached.projects.iter().map(|name| name.as_str()).collect();
    assert_eq!(projects, ["ALinker", "Development", "ZConsumer"]);
    let packages: Vec<_> = detached
        .packages
        .iter()
        .map(|r| (r.project.as_str(), r.package.as_str()))
        .collect();
    assert_eq!(
        packages,
        [
            ("ZConsumer", "refers-to-retired"),
            ("Unrelated", "refers-to-current")
        ]
    );
    assert!(
        detached.created_placeholder,
        "first committed detach must create the placeholder project"
    );
    PgProjects
        .soft_delete(&mut tx, origin)
        .await
        .expect("archive the detached project");
    tx.commit()
        .await
        .expect("commit detach and deletion together");

    let mut tx = pool.begin().await.expect("inspect committed detach");
    let placeholder = placeholder_id(&mut tx)
        .await
        .expect("look up committed placeholder");
    let placeholder_meta = load_project(&mut tx, placeholder).await;
    assert_eq!(
        placeholder_meta.fields.title,
        "Place holder for a deleted project instance"
    );
    assert_eq!(
        placeholder_meta.children.repositories,
        [repository("deleted", vec![])]
    );
    let detached_external = project_meta(vec![
        repository(
            "main",
            vec![
                path(Path, "deleted", "deleted"),
                path(Path, "Unrelated", "y"),
            ],
        ),
        repository("host", vec![path(HostSystem, "deleted", "deleted")]),
    ]);
    assert_eq!(load_project(&mut tx, consumer).await, detached_external);
    assert_eq!(
        load_project(&mut tx, linker).await.links,
        [project_link("Unrelated")]
    );
    assert_eq!(
        load_project(&mut tx, devel).await.fields.devel_project,
        None
    );
    assert_eq!(
        load_package(&mut tx, live_package)
            .await
            .fields
            .devel_package,
        None
    );
    PgProjects
        .undelete(&mut tx, archived)
        .await
        .expect("restore the archived referrer project");
    PgPackages
        .undelete(&mut tx, archived_package)
        .await
        .expect("restore the independently archived referrer package");
    PgProjects
        .undelete(&mut tx, origin)
        .await
        .expect("restore the detached project");
    PgPackages
        .undelete(&mut tx, archived_target)
        .await
        .expect("restore the independently archived target package");
    assert_eq!(load_project(&mut tx, consumer).await, detached_external);
    assert_eq!(
        load_project(&mut tx, archived).await,
        project_meta(vec![repository(
            "build",
            vec![path(Path, "deleted", "deleted")]
        ),])
    );
    for id in [
        live_package,
        second_live_package,
        archived_package,
        package_in_archived,
    ] {
        assert_eq!(
            load_package(&mut tx, id).await.fields.devel_package,
            None,
            "restoring the target did not restore external reference {id}"
        );
    }
    assert_eq!(load_project(&mut tx, origin).await, internal);
    assert_eq!(load_package(&mut tx, internal_package).await, current);
    assert_eq!(
        load_project(&mut tx, linker).await.links,
        [project_link("Unrelated")]
    );
    assert_eq!(
        load_project(&mut tx, devel).await.fields.devel_project,
        None
    );
    tx.commit().await.expect("commit restores");

    let mut tx = pool
        .begin()
        .await
        .expect("begin detach with an existing placeholder");
    set_project(
        &mut tx,
        consumer,
        &project_meta(vec![
            repository(
                "main",
                vec![
                    path(Path, "Origin", "a"),
                    path(HostSystem, "deleted", "deleted"),
                ],
            ),
            repository("host", vec![path(HostSystem, "Origin", "a")]),
        ]),
    )
    .await;
    let detached = PgProjects
        .detach_referrers(&mut tx, origin)
        .await
        .expect("detach new paths");
    assert!(
        !detached.created_placeholder,
        "reuse the committed placeholder"
    );
    assert_eq!(placeholder_id(&mut tx).await, Some(placeholder));
    let expected = project_meta(vec![
        repository("main", vec![path(HostSystem, "deleted", "deleted")]),
        repository("host", vec![path(HostSystem, "deleted", "deleted")]),
    ]);
    assert_eq!(
        load_project(&mut tx, consumer).await,
        expected,
        "preserve an existing placeholder reference even with a different kind"
    );
    tx.commit()
        .await
        .expect("commit detach reusing the placeholder");
    db.close().await;
}

#[tokio::test]
async fn project_detach_adds_the_missing_repository_to_a_user_owned_placeholder_project() {
    let db = fixture().await;
    let mut tx = db
        .db()
        .pool()
        .begin()
        .await
        .expect("begin placeholder reuse fixture");
    let origin = create_project(&mut tx, "Origin").await;
    let consumer = create_project(&mut tx, "Consumer").await;
    let existing = create_project(&mut tx, "deleted").await;
    let mut user_meta = project_meta(vec![repository("custom", vec![])]);
    user_meta.fields.title = "User-owned metadata".into();
    set_project(&mut tx, existing, &user_meta).await;
    set_project(
        &mut tx,
        origin,
        &project_meta(vec![repository("source", vec![])]),
    )
    .await;
    set_project(
        &mut tx,
        consumer,
        &project_meta(vec![repository(
            "build",
            vec![path(Path, "Origin", "source")],
        )]),
    )
    .await;

    let detached = PgProjects
        .detach_referrers(&mut tx, origin)
        .await
        .expect("detach with a user-owned placeholder project");
    assert!(!detached.created_placeholder);
    let projects: Vec<_> = detached.projects.iter().map(|name| name.as_str()).collect();
    assert_eq!(projects, ["Consumer", "deleted"]);
    assert_eq!(placeholder_id(&mut tx).await, Some(existing));
    user_meta
        .children
        .repositories
        .insert(0, repository("deleted", vec![]));
    assert_eq!(load_project(&mut tx, existing).await, user_meta);
    assert_eq!(
        load_project(&mut tx, consumer).await,
        project_meta(vec![repository(
            "build",
            vec![path(Path, "deleted", "deleted")]
        ),])
    );
    tx.commit()
        .await
        .expect("commit placeholder repository addition");
    db.close().await;
}

#[tokio::test]
async fn project_detach_does_not_create_a_placeholder_without_external_paths() {
    let db = fixture().await;
    let mut tx = db
        .db()
        .pool()
        .begin()
        .await
        .expect("begin detach without external paths");
    let origin = create_project(&mut tx, "Origin").await;
    let consumer = create_project(&mut tx, "Consumer").await;
    let internal = project_meta(vec![
        repository("build", vec![path(Path, "Origin", "base")]),
        repository("base", vec![]),
    ]);
    set_project(&mut tx, origin, &internal).await;
    set_project(
        &mut tx,
        consumer,
        &ProjectMetaSpec {
            links: vec![project_link("Origin")],
            ..Default::default()
        },
    )
    .await;

    let detached = PgProjects
        .detach_referrers(&mut tx, origin)
        .await
        .expect("detach the project link without rewriting paths");
    assert!(!detached.created_placeholder);
    assert_eq!(placeholder_id(&mut tx).await, None);
    assert_eq!(load_project(&mut tx, origin).await, internal);
    assert!(
        load_project(&mut tx, consumer).await.links.is_empty(),
        "external link was not removed"
    );
    tx.commit()
        .await
        .expect("commit detach without a placeholder");
    db.close().await;
}

#[tokio::test]
async fn delete_primitives_reject_missing_and_archived_targets() {
    let db = fixture().await;
    let mut tx = db
        .db()
        .pool()
        .begin()
        .await
        .expect("begin archived target fixture");
    let archived = create_project(&mut tx, "Archived").await;
    let live = create_project(&mut tx, "Live").await;
    let package = create_package(&mut tx, live, "archived").await;
    PgPackages
        .soft_delete(&mut tx, package)
        .await
        .expect("archive the package alone");
    PgProjects
        .soft_delete(&mut tx, archived)
        .await
        .expect("archive the project");
    tx.commit().await.expect("commit archived targets");

    let mut tx = db
        .db()
        .pool()
        .begin()
        .await
        .expect("begin missing target checks");
    for id in [-1, archived] {
        assert!(
            matches!(
                PgProjects.deletion_referrers(&mut tx, id).await,
                Err(ProjectError::NotFound)
            ),
            "checking missing/archived project {id}"
        );
        assert!(
            matches!(
                PgProjects.detach_referrers(&mut tx, id).await,
                Err(ProjectError::NotFound)
            ),
            "detaching missing/archived project {id}"
        );
    }
    for id in [-1, package] {
        assert!(
            matches!(
                PgPackages.devel_referrers(&mut tx, id).await,
                Err(PackageError::NotFound)
            ),
            "checking missing/archived package {id}"
        );
        assert!(
            matches!(
                PgPackages.detach_devel_referrers(&mut tx, id).await,
                Err(PackageError::NotFound)
            ),
            "detaching missing/archived package {id}"
        );
    }
    tx.rollback().await.expect("end missing target checks");
    db.close().await;
}

#[tokio::test]
async fn delete_primitives_require_read_committed() {
    let db = fixture().await;
    let pool = db.db().pool();
    let mut tx = pool.begin().await.expect("begin isolation fixture");
    let project = create_project(&mut tx, "Origin").await;
    let package = create_package(&mut tx, project, "target").await;
    tx.commit().await.expect("commit live targets");

    let mut tx = pool.begin().await.expect("begin isolation check");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await
        .expect("select repeatable read for the transaction");
    assert!(matches!(
        PgProjects.deletion_referrers(&mut tx, project).await,
        Err(ProjectError::RequiresReadCommitted)
    ));
    assert!(matches!(
        PgProjects.detach_referrers(&mut tx, project).await,
        Err(ProjectError::RequiresReadCommitted)
    ));
    assert!(matches!(
        PgPackages.devel_referrers(&mut tx, package).await,
        Err(PackageError::RequiresReadCommitted)
    ));
    assert!(matches!(
        PgPackages.detach_devel_referrers(&mut tx, package).await,
        Err(PackageError::RequiresReadCommitted)
    ));
    tx.rollback().await.expect("end isolation check");
    db.close().await;
}

async fn fixture() -> TestDb {
    let fixture = TestDb::start().await;
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url, is_default)
         VALUES ('src', 'default', 'http://src.test', 'https://src.test', true),
                ('repo', 'default', 'http://repo.test', 'https://repo.test', true)",
    )
    .execute(fixture.db().pool())
    .await
    .expect("seed default shards");
    fixture
}

async fn create_project(tx: &mut PgTransaction<'_>, name: &str) -> i64 {
    PgProjects
        .create(tx, &name.parse().expect("valid fixture project name"))
        .await
        .expect("create project")
        .id
}

async fn create_package(tx: &mut PgTransaction<'_>, project_id: i64, name: &str) -> i64 {
    PgPackages
        .create(
            tx,
            project_id,
            &name.parse().expect("valid fixture package name"),
        )
        .await
        .expect("create package")
        .id
}

async fn archive_owner_with_live_package(tx: &mut PgTransaction<'_>, project: i64, package: i64) {
    PgProjects
        .soft_delete(tx, project)
        .await
        .expect("archive the owning project");
    // Isolate the owning-project predicate from the package's own archived state.
    sqlx::query(
        "UPDATE packages SET deleted_at = NULL, deleted_with_project = false WHERE id = $1",
    )
    .bind(package)
    .execute(&mut **tx)
    .await
    .expect("seed a non-archived package row under an archived project");
}

fn repository(name: &str, paths: Vec<RepositoryPathSpec>) -> RepositorySpec {
    RepositorySpec {
        name: name.parse().expect("valid fixture repository name"),
        rebuild: None,
        block: None,
        linked_build: None,
        paths,
        architectures: Vec::new(),
    }
}

fn path(kind: RepositoryPathKind, project: &str, repository: &str) -> RepositoryPathSpec {
    RepositoryPathSpec {
        kind,
        target: Prp::new(
            project.parse().expect("valid path target project"),
            repository.parse().expect("valid path target repository"),
        ),
    }
}

fn project_meta(repositories: Vec<RepositorySpec>) -> ProjectMetaSpec {
    ProjectMetaSpec {
        children: ProjectMetaChildren {
            repositories,
            ..Default::default()
        },
        ..Default::default()
    }
}

fn package_meta(project: &str, package: &str) -> PackageMetaSpec {
    PackageMetaSpec {
        fields: PackageFields {
            devel_package: Some(DevelopmentPackage {
                project: project.parse().expect("valid development project"),
                package: package.parse().expect("valid development package"),
            }),
            ..Default::default()
        },
        ..Default::default()
    }
}

fn project_link(project: &str) -> ProjectLinkSpec {
    ProjectLinkSpec {
        project: project.parse().expect("valid link target project"),
        vrevmode: LinkRevisionMode::Standard,
    }
}

async fn set_project(tx: &mut PgTransaction<'_>, id: i64, meta: &ProjectMetaSpec) {
    PgProjects
        .replace_meta(tx, id, meta)
        .await
        .expect("replace project metadata");
}

async fn load_project(conn: &mut PgConnection, id: i64) -> ProjectMetaSpec {
    PgProjects
        .load_meta(conn, id)
        .await
        .expect("load project metadata")
}

async fn load_package(conn: &mut PgConnection, id: i64) -> PackageMetaSpec {
    PgPackages
        .load_meta(conn, id)
        .await
        .expect("load package metadata")
}

async fn placeholder_id(conn: &mut PgConnection) -> Option<i64> {
    PgProjects
        .get_by_name(
            conn,
            &"deleted".parse().expect("valid placeholder project name"),
        )
        .await
        .expect("look up placeholder project")
        .map(|p| p.id)
}

#[path = "source_references/concurrency.rs"]
mod concurrency;
