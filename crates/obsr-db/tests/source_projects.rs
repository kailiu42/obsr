#![cfg(feature = "testing")]

use obsr_db::source::Visibility;
use obsr_db::source::packages::{
    DevelopmentPackage, PackageError, PackageFields, PackageMetaSpec, PackageRepository, PgPackages,
};
use obsr_db::source::projects::{
    LinkRevisionMode, PageLimit, PgProjects, ProjectError, ProjectFields, ProjectLinkSpec,
    ProjectMetaSpec, ProjectRepository, home_project_name,
};
use obsr_db::testing::TestDb;
use obsr_model::types::{PackageName, ProjectKind, ProjectName};

async fn start() -> TestDb {
    let fixture = TestDb::start().await;
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url, is_default)
         VALUES ('src', 'main', 'http://src', 'https://src.example', true),
                ('repo', 'main', 'http://repo', 'https://repo.example', true)",
    )
    .execute(fixture.db().pool())
    .await
    .expect("register standalone default shards");
    fixture
}

#[tokio::test]
async fn live_package_name_pages_are_bounded_and_keyset_ordered() {
    let fixture = start().await;
    let mut tx = fixture.db().pool().begin().await.expect("start fixture");
    let project_name: ProjectName = "Paged".parse().expect("valid project name");
    let project = PgProjects
        .create(&mut tx, &project_name)
        .await
        .expect("create project");
    let [zeta, beta, delta, alpha, upper] = ["zeta", "beta", "delta", "alpha", "Zeta"]
        .map(|name| name.parse::<PackageName>().expect("valid package name"));
    for name in [&zeta, &beta, &delta, &alpha, &upper] {
        let package = PgPackages
            .create(&mut tx, project.id, name)
            .await
            .expect("create package");
        if name == &beta {
            PgPackages
                .soft_delete(&mut tx, package.id)
                .await
                .expect("archive package between pages");
        }
    }

    let limit = PageLimit::new(2).expect("valid page size");
    let first = PgPackages
        .list_live_names_page(&mut tx, project.id, None, limit)
        .await
        .expect("list first page");
    assert_eq!(first.items, [upper, alpha]);
    assert_eq!(
        first.next_after.as_ref(),
        first.items.last(),
        "lookahead must return the last included name as the cursor"
    );
    let second = PgPackages
        .list_live_names_page(&mut tx, project.id, first.next_after.as_ref(), limit)
        .await
        .expect("list second page");
    assert_eq!(second.items, [delta, zeta]);
    assert_eq!(second.next_after, None, "a full last page has no cursor");

    let live = PgPackages
        .list(&mut tx, project.id, Visibility::Live)
        .await
        .expect("list all live packages");
    assert!(
        first
            .items
            .into_iter()
            .chain(second.items)
            .eq(live.into_iter().map(|package| package.name)),
        "pages must match the live package listing"
    );

    // Leave the package rows live so the project filter is tested independently.
    sqlx::query("UPDATE projects SET deleted_at = now() WHERE id = $1")
        .bind(project.id)
        .execute(&mut *tx)
        .await
        .expect("archive just the project row");
    let archived = PgPackages
        .list_live_names_page(&mut tx, project.id, None, limit)
        .await
        .expect("list names from archived project");
    assert!(archived.items.is_empty());
    assert_eq!(archived.next_after, None);
    tx.rollback().await.expect("roll back fixture");
    fixture.close().await;
}

#[tokio::test]
async fn project_restore_does_not_restore_independently_deleted_packages() {
    let fixture = start().await;
    let pool = fixture.db().pool();
    let name = home_project_name(&"Foo".parse().expect("valid login")).expect("valid home name");
    assert_eq!(name.as_str(), "home:Foo");
    let independent: PackageName = "independent".parse().expect("valid package name");
    let coupled: PackageName = "coupled".parse().expect("valid package name");

    let mut tx = pool.begin().await.expect("start create transaction");
    let project = PgProjects
        .create(&mut tx, &name)
        .await
        .expect("create project");
    let upper: ProjectName = "home:FOO".parse().expect("valid project name");
    PgProjects
        .create(&mut tx, &upper)
        .await
        .expect("case distinguishes projects");
    let independent_id = PgPackages
        .create(&mut tx, project.id, &independent)
        .await
        .expect("create package")
        .id;
    let coupled_id = PgPackages
        .create(&mut tx, project.id, &coupled)
        .await
        .expect("create package")
        .id;
    tx.commit().await.expect("commit creates");

    let mut tx = pool
        .begin()
        .await
        .expect("start duplicate package transaction");
    assert!(matches!(
        PgPackages.create(&mut tx, project.id, &coupled).await,
        Err(PackageError::PackageExists)
    ));
    tx.rollback().await.expect("rollback duplicate package");
    let mut tx = pool
        .begin()
        .await
        .expect("start duplicate project transaction");
    assert!(matches!(
        PgProjects.create(&mut tx, &name).await,
        Err(ProjectError::ProjectExists)
    ));
    tx.rollback().await.expect("rollback duplicate project");

    let mut tx = pool.begin().await.expect("start deletes");
    PgPackages
        .soft_delete(&mut tx, independent_id)
        .await
        .expect("delete independent package");
    PgProjects
        .soft_delete(&mut tx, project.id)
        .await
        .expect("delete project and remaining package");
    tx.commit().await.expect("commit deletes");

    let mut conn = pool.acquire().await.expect("connect for reads");
    assert!(
        PgProjects
            .get_by_name(&mut conn, &name)
            .await
            .expect("lookup deleted project")
            .is_none()
    );
    assert!(
        PgPackages
            .list(&mut conn, project.id, Visibility::Live)
            .await
            .expect("list live packages")
            .is_empty()
    );
    let deleted = PgPackages
        .list(&mut conn, project.id, Visibility::IncludeDeleted)
        .await
        .expect("list deleted packages");
    assert_eq!(deleted[0].id, coupled_id);
    assert_eq!(deleted[1].id, independent_id);
    assert!(deleted[0].deleted_at.is_some());
    assert_eq!(deleted[0].deleted_at, deleted[1].deleted_at);
    assert_eq!(
        PgProjects
            .list(&mut conn, Visibility::Live)
            .await
            .expect("list live projects")[0]
            .name,
        upper
    );
    drop(conn);

    let mut tx = pool.begin().await.expect("start recreate transaction");
    let replacement = PgProjects
        .create(&mut tx, &name)
        .await
        .expect("reuse archived name");
    tx.commit().await.expect("commit recreate");
    assert_ne!(replacement.id, project.id);

    let mut tx = pool.begin().await.expect("start conflicting restore");
    assert!(matches!(
        PgProjects.undelete(&mut tx, project.id).await,
        Err(ProjectError::ProjectExists)
    ));
    tx.rollback().await.expect("rollback conflicting restore");

    let mut tx = pool.begin().await.expect("start successful restore");
    PgProjects
        .soft_delete(&mut tx, replacement.id)
        .await
        .expect("delete replacement");
    PgProjects
        .undelete(&mut tx, project.id)
        .await
        .expect("restore original project");
    let mut live = PgPackages
        .list(&mut tx, project.id, Visibility::Live)
        .await
        .expect("list restored packages");
    assert_eq!(live.pop().expect("coupled package restored").id, coupled_id);
    assert!(live.is_empty(), "independent package restored unexpectedly");

    PgPackages
        .undelete(&mut tx, independent_id)
        .await
        .expect("restore independent package explicitly");
    tx.commit().await.expect("commit restore");
    let mut conn = pool.acquire().await.expect("connect for restored lookup");
    let found = PgPackages
        .get_by_name(&mut conn, project.id, &independent)
        .await
        .expect("look up package");
    assert_eq!(found.expect("package restored").id, independent_id);
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn soft_delete_if_empty_can_be_rolled_back_by_the_caller() {
    let fixture = start().await;
    let pool = fixture.db().pool();
    let name: ProjectName = "Empty".parse().expect("valid project name");
    let mut tx = pool.begin().await.expect("start create transaction");
    let project = PgProjects
        .create(&mut tx, &name)
        .await
        .expect("create empty project");
    tx.commit().await.expect("commit create");

    let mut tx = pool.begin().await.expect("start delete transaction");
    PgProjects
        .soft_delete_if_empty(&mut tx, project.id)
        .await
        .expect("delete empty project");
    assert!(
        PgProjects
            .list(&mut tx, Visibility::IncludeDeleted)
            .await
            .expect("list projects after deleting")
            .iter()
            .any(|archived| archived.id == project.id && archived.deleted_at.is_some()),
        "the caller must see the archived project before rollback"
    );
    tx.rollback().await.expect("roll back empty project delete");

    let mut conn = pool.acquire().await.expect("connect after rollback");
    assert_eq!(
        PgProjects
            .get_by_name(&mut conn, &name)
            .await
            .expect("look up project after rollback"),
        Some(project)
    );
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn soft_delete_if_empty_rejects_live_packages_without_writing() {
    let fixture = start().await;
    let pool = fixture.db().pool();
    let name: ProjectName = "Nonempty".parse().expect("valid project name");
    let package_name: PackageName = "pkg".parse().expect("valid package name");
    let mut tx = pool.begin().await.expect("start create transaction");
    let project = PgProjects
        .create(&mut tx, &name)
        .await
        .expect("create project");
    let package = PgPackages
        .create(&mut tx, project.id, &package_name)
        .await
        .expect("create live package");
    tx.commit().await.expect("commit creates");

    let live_versions = || {
        sqlx::query_as::<_, (String, String)>(
            "SELECT j.xmin::text, p.xmin::text FROM projects j JOIN packages p ON p.project_id = j.id
             WHERE j.id = $1 AND p.id = $2 AND j.deleted_at IS NULL AND p.deleted_at IS NULL",
        )
        .bind(project.id)
        .bind(package.id)
    };
    let before = live_versions()
        .fetch_one(pool)
        .await
        .expect("read initial live row versions");

    let mut tx = pool.begin().await.expect("start delete transaction");
    assert!(matches!(
        PgProjects.soft_delete_if_empty(&mut tx, project.id).await,
        Err(ProjectError::NotEmpty)
    ));
    assert_eq!(
        live_versions()
            .fetch_one(&mut *tx)
            .await
            .expect("project and package remain live before rollback"),
        before,
        "refusing deletion must not update either row"
    );
    tx.rollback().await.expect("roll back refused delete");
    fixture.close().await;
}

#[tokio::test]
async fn soft_delete_if_empty_leaves_historical_packages_unchanged() {
    let fixture = start().await;
    let pool = fixture.db().pool();
    let name: ProjectName = "Historical".parse().expect("valid project name");
    let package_name: PackageName = "pkg".parse().expect("valid package name");
    let mut tx = pool.begin().await.expect("start fixture transaction");
    let project = PgProjects
        .create(&mut tx, &name)
        .await
        .expect("create project");
    let package = PgPackages
        .create(&mut tx, project.id, &package_name)
        .await
        .expect("create package");
    PgPackages
        .soft_delete(&mut tx, package.id)
        .await
        .expect("archive package independently");
    tx.commit().await.expect("commit historical package");

    let archived_version = || {
        sqlx::query_scalar::<_, String>(
            "SELECT xmin::text FROM packages WHERE id = $1 AND deleted_at IS NOT NULL",
        )
        .bind(package.id)
    };
    let before = archived_version()
        .fetch_one(pool)
        .await
        .expect("read the historical package version");

    let mut tx = pool.begin().await.expect("start delete transaction");
    PgProjects
        .soft_delete_if_empty(&mut tx, project.id)
        .await
        .expect("archive project with only a historical package");
    tx.commit().await.expect("commit project delete");

    let mut tx = pool.begin().await.expect("start restore transaction");
    PgProjects
        .undelete(&mut tx, project.id)
        .await
        .expect("restore project");
    tx.commit().await.expect("commit project restore");

    let mut conn = pool.acquire().await.expect("connect after restore");
    assert_eq!(
        PgProjects
            .get_by_name(&mut conn, &name)
            .await
            .expect("look up restored project"),
        Some(project)
    );
    assert_eq!(
        archived_version()
            .fetch_one(&mut *conn)
            .await
            .expect("historical package remains deleted"),
        before,
        "deleting and restoring the project must not update the historical package"
    );
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn soft_delete_if_empty_does_not_count_linked_packages() {
    let fixture = start().await;
    let pool = fixture.db().pool();
    let name: ProjectName = "LinkOnly".parse().expect("valid project name");
    let linked_name: ProjectName = "Linked".parse().expect("valid project name");
    let package_name: PackageName = "pkg".parse().expect("valid package name");
    let mut tx = pool.begin().await.expect("start fixture transaction");
    let project = PgProjects
        .create(&mut tx, &name)
        .await
        .expect("create link-only project");
    let linked = PgProjects
        .create(&mut tx, &linked_name)
        .await
        .expect("create linked project");
    let package = PgPackages
        .create(&mut tx, linked.id, &package_name)
        .await
        .expect("create package in linked project");
    let spec = ProjectMetaSpec {
        links: vec![ProjectLinkSpec {
            project: linked_name,
            vrevmode: LinkRevisionMode::Standard,
        }],
        ..ProjectMetaSpec::default()
    };
    PgProjects
        .replace_meta(&mut tx, project.id, &spec)
        .await
        .expect("link the projects");
    tx.commit().await.expect("commit linked projects");

    let mut tx = pool.begin().await.expect("start delete transaction");
    PgProjects
        .soft_delete_if_empty(&mut tx, project.id)
        .await
        .expect("delete link-only project");
    tx.commit().await.expect("commit project delete");

    let mut conn = pool.acquire().await.expect("connect after delete");
    assert!(
        PgProjects
            .get_by_name(&mut conn, &name)
            .await
            .expect("look up deleted project")
            .is_none()
    );
    assert_eq!(
        PgPackages
            .get_by_name(&mut conn, linked.id, &package_name)
            .await
            .expect("look up live package in linked project"),
        Some(package)
    );
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn soft_delete_if_empty_requires_read_committed() {
    let fixture = start().await;
    let pool = fixture.db().pool();
    let name: ProjectName = "Empty".parse().expect("valid project name");
    let mut tx = pool.begin().await.expect("start create transaction");
    let project = PgProjects
        .create(&mut tx, &name)
        .await
        .expect("create empty project");
    tx.commit().await.expect("commit create");

    let mut tx = pool.begin().await.expect("start isolation check");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await
        .expect("select repeatable read for the transaction");
    assert!(matches!(
        PgProjects.soft_delete_if_empty(&mut tx, project.id).await,
        Err(ProjectError::RequiresReadCommitted)
    ));
    tx.rollback().await.expect("end isolation check");
    fixture.close().await;
}

#[tokio::test]
async fn soft_delete_if_empty_uses_the_live_project_id_not_its_name() {
    let fixture = start().await;
    let pool = fixture.db().pool();
    let name: ProjectName = "Reused".parse().expect("valid project name");
    let mut tx = pool.begin().await.expect("start fixture transaction");
    let original = PgProjects
        .create(&mut tx, &name)
        .await
        .expect("create original project");
    PgProjects
        .soft_delete(&mut tx, original.id)
        .await
        .expect("archive original project");
    let replacement = PgProjects
        .create(&mut tx, &name)
        .await
        .expect("create same-name replacement");
    tx.commit().await.expect("commit fixture");

    let mut tx = pool.begin().await.expect("start missing ID checks");
    for id in [original.id, -1] {
        assert!(
            matches!(
                PgProjects.soft_delete_if_empty(&mut tx, id).await,
                Err(ProjectError::NotFound)
            ),
            "deleting missing or archived project {id}"
        );
    }
    assert_eq!(
        PgProjects
            .get_by_name(&mut tx, &name)
            .await
            .expect("look up same-name replacement"),
        Some(replacement)
    );
    tx.rollback().await.expect("end missing ID checks");
    fixture.close().await;
}

#[tokio::test]
async fn names_are_immutable_and_metadata_resolves_names_to_current_ids() {
    let fixture = start().await;
    let pool = fixture.db().pool();
    let main_name: ProjectName = "Main".parse().expect("valid project name");
    let other_name: ProjectName = "devel".parse().expect("valid project name");
    let third_name: ProjectName = "base".parse().expect("valid project name");
    let package_name: PackageName = "pkg".parse().expect("valid package name");
    let mut tx = pool.begin().await.expect("start fixture transaction");
    let main = PgProjects
        .create(&mut tx, &main_name)
        .await
        .expect("create main");
    let other = PgProjects
        .create(&mut tx, &other_name)
        .await
        .expect("create development project");
    PgProjects
        .create(&mut tx, &third_name)
        .await
        .expect("create base");
    let package = PgPackages
        .create(&mut tx, main.id, &package_name)
        .await
        .expect("create package");
    PgPackages
        .create(&mut tx, other.id, &package_name)
        .await
        .expect("create development package");

    let project_spec = ProjectMetaSpec {
        fields: ProjectFields {
            kind: ProjectKind::Maintenance,
            title: "Main".into(),
            description: "Main project".into(),
            url: Some("https://main.example".into()),
            devel_project: Some(other_name.clone()),
        },
        links: vec![
            ProjectLinkSpec {
                project: other_name.clone(),
                vrevmode: LinkRevisionMode::Unextend,
            },
            ProjectLinkSpec {
                project: third_name,
                vrevmode: LinkRevisionMode::Extend,
            },
        ],
        ..ProjectMetaSpec::default()
    };
    let package_spec = PackageMetaSpec {
        fields: PackageFields {
            title: "Package".into(),
            description: "Main package".into(),
            url: Some("https://package.example".into()),
            releasename: Some("Release".into()),
            bcntsynctag: Some("TAG".into()),
            devel_package: Some(DevelopmentPackage {
                project: other_name,
                package: package_name,
            }),
        },
        ..PackageMetaSpec::default()
    };
    PgProjects
        .replace_meta(&mut tx, main.id, &project_spec)
        .await
        .expect("write project meta");
    PgPackages
        .replace_meta(&mut tx, package.id, &package_spec)
        .await
        .expect("write package meta");
    tx.commit().await.expect("commit fixture");

    let mut conn = pool.acquire().await.expect("connect for reads");
    assert_eq!(
        PgProjects
            .load_meta(&mut conn, main.id)
            .await
            .expect("load project meta"),
        project_spec
    );
    assert_eq!(
        PgPackages
            .load_meta(&mut conn, package.id)
            .await
            .expect("load package meta"),
        package_spec
    );
    drop(conn);

    let duplicate = ProjectMetaSpec {
        links: vec![project_spec.links[0].clone(); 2],
        ..ProjectMetaSpec::default()
    };
    let mut tx = pool.begin().await.expect("start duplicate link");
    assert!(matches!(
        PgProjects.replace_meta(&mut tx, main.id, &duplicate).await,
        Err(ProjectError::DuplicateLink)
    ));
    tx.rollback().await.expect("rollback duplicate link");

    for (sql, id, constraint) in [
        (
            "UPDATE projects SET name = 'Renamed' WHERE id = $1",
            main.id,
            "projects_immutable",
        ),
        (
            "UPDATE packages SET name = 'Renamed' WHERE id = $1",
            package.id,
            "packages_immutable",
        ),
    ] {
        let error = sqlx::query(sql)
            .bind(id)
            .execute(pool)
            .await
            .expect_err("renaming must fail");
        assert_eq!(
            error.as_database_error().and_then(|db| db.constraint()),
            Some(constraint)
        );
    }

    let mut conn = pool
        .acquire()
        .await
        .expect("connect after rejected mutations");
    assert_eq!(
        PgProjects
            .load_meta(&mut conn, main.id)
            .await
            .expect("load unchanged metadata"),
        project_spec
    );
    drop(conn);
    fixture.close().await;
}
