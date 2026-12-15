#![cfg(feature = "testing")]

use obsr_db::source::meta::{
    FlagSpec, GroupSpec, MetaError, PackageMetaChildren, PersonSpec, ProjectMetaChildren,
    RepositoryPathKind, RepositoryPathSpec, RepositorySpec,
};
use obsr_db::source::packages::{PackageMetaSpec, PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectError, ProjectMetaSpec, ProjectRepository};
use obsr_db::testing::TestDb;
use obsr_model::types::{
    BlockMode, FlagKind, FlagState, LinkedBuildMode, LocalRole, Prp, RebuildMode,
};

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

async fn create_project(db: &TestDb, name: &str) -> i64 {
    let mut tx = db
        .db()
        .pool()
        .begin()
        .await
        .expect("begin project creation");
    let project = PgProjects
        .create(&mut tx, &name.parse().expect("valid project name"))
        .await
        .expect("create project");
    tx.commit().await.expect("commit project creation");
    project.id
}

async fn replace_project(
    db: &TestDb,
    id: i64,
    children: ProjectMetaChildren,
) -> Result<(), ProjectError> {
    let mut tx = db
        .db()
        .pool()
        .begin()
        .await
        .expect("begin project metadata");
    let spec = ProjectMetaSpec {
        children,
        ..ProjectMetaSpec::default()
    };
    match PgProjects.replace_meta(&mut tx, id, &spec).await {
        Ok(()) => tx.commit().await.expect("commit project metadata"),
        Err(error) => {
            tx.rollback().await.expect("roll back rejected metadata");
            return Err(error);
        }
    }
    Ok(())
}

async fn load_project(db: &TestDb, id: i64) -> ProjectMetaChildren {
    let mut conn = db.db().pool().acquire().await.expect("acquire connection");
    PgProjects
        .load_meta(&mut conn, id)
        .await
        .expect("load project metadata")
        .children
}

fn repository(name: &str) -> RepositorySpec {
    RepositorySpec {
        name: name.parse().expect("valid repository name"),
        rebuild: None,
        block: None,
        linked_build: None,
        paths: Vec::new(),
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

fn person(login: &str, role: LocalRole) -> PersonSpec {
    PersonSpec {
        login: login.parse().expect("valid login"),
        role,
    }
}

fn group(title: &str, role: LocalRole) -> GroupSpec {
    GroupSpec {
        title: title.parse().expect("valid group title"),
        role,
    }
}

#[tokio::test]
async fn metadata_children_round_trip_in_render_order_and_keep_scopes_separate() {
    let db = fixture().await;
    let project_id = create_project(&db, "Test").await;
    let mut tx = db.db().pool().begin().await.expect("begin metadata setup");
    sqlx::query("INSERT INTO users (login) VALUES ('Foo'), ('foo')")
        .execute(&mut *tx)
        .await
        .expect("seed case-distinct users");
    sqlx::query("INSERT INTO groups (title) VALUES ('Zebra'), ('alpha')")
        .execute(&mut *tx)
        .await
        .expect("seed groups");
    let package = PgPackages
        .create(
            &mut tx,
            project_id,
            &"sample".parse().expect("valid package name"),
        )
        .await
        .expect("create package");
    tx.commit().await.expect("commit metadata setup");

    let mut main = repository("a");
    main.rebuild = Some(RebuildMode::Direct);
    main.block = Some(BlockMode::Never);
    main.linked_build = Some(LinkedBuildMode::AllDirectOrLocalDep);
    main.architectures = ["x86_64", "i586"]
        .into_iter()
        .map(|arch| arch.parse().expect("valid architecture"))
        .collect();
    let host = path(RepositoryPathKind::HostSystem, "Test", "B");
    let fallback = path(RepositoryPathKind::Path, "Test", "B");
    let dependency = path(RepositoryPathKind::Path, "Test", "base");
    main.paths = vec![host.clone(), fallback.clone(), dependency.clone()];

    let broad = FlagSpec {
        kind: FlagKind::Build,
        state: FlagState::Disable,
        repository: None,
        arch: None,
    };
    let scoped = FlagSpec {
        state: FlagState::Enable,
        repository: Some(main.name.clone()),
        arch: Some("i586".parse().expect("valid architecture")),
        ..broad.clone()
    };
    let flags = vec![scoped, broad.clone()];
    let input = ProjectMetaChildren {
        repositories: vec![repository("B"), main.clone(), repository("base")],
        release_targets: Default::default(),
        flags: flags.clone(),
        people: vec![
            person("foo", LocalRole::Maintainer),
            person("Foo", LocalRole::Maintainer),
            person("foo", LocalRole::Bugowner),
        ],
        groups: vec![
            group("ZEBRA", LocalRole::Maintainer),
            group("Alpha", LocalRole::Maintainer),
            group("zebra", LocalRole::Bugowner),
        ],
    };
    replace_project(&db, project_id, input)
        .await
        .expect("write project metadata");
    main.paths = vec![fallback, dependency, host];
    let expected_project = ProjectMetaChildren {
        repositories: vec![repository("base"), main, repository("B")],
        release_targets: Default::default(),
        flags,
        people: vec![
            person("foo", LocalRole::Bugowner),
            person("Foo", LocalRole::Maintainer),
            person("foo", LocalRole::Maintainer),
        ],
        groups: vec![
            group("Zebra", LocalRole::Bugowner),
            group("alpha", LocalRole::Maintainer),
            group("Zebra", LocalRole::Maintainer),
        ],
    };
    assert_eq!(load_project(&db, project_id).await, expected_project);

    let mut tx = db
        .db()
        .pool()
        .begin()
        .await
        .expect("begin package metadata");
    let mut package_spec = PackageMetaSpec {
        children: PackageMetaChildren {
            flags: vec![FlagSpec {
                state: FlagState::Enable,
                ..broad
            }],
            people: vec![person("Foo", LocalRole::Maintainer)],
            groups: vec![group("aLPhA", LocalRole::Maintainer)],
        },
        ..PackageMetaSpec::default()
    };
    PgPackages
        .replace_meta(&mut tx, package.id, &package_spec)
        .await
        .expect("write package metadata independently of project scopes");
    tx.commit().await.expect("commit package metadata");

    package_spec.children.groups = vec![group("alpha", LocalRole::Maintainer)];
    let mut conn = db.db().pool().acquire().await.expect("acquire connection");
    let actual = PgPackages
        .load_meta(&mut conn, package.id)
        .await
        .expect("load package metadata");
    assert_eq!(actual, package_spec);
    drop(conn);
    assert_eq!(load_project(&db, project_id).await, expected_project);

    let mut tx = db
        .db()
        .pool()
        .begin()
        .await
        .expect("begin package replacement");
    PgPackages
        .replace_meta(&mut tx, package.id, &PackageMetaSpec::default())
        .await
        .expect("clear package metadata");
    tx.commit().await.expect("commit package replacement");
    let mut conn = db.db().pool().acquire().await.expect("acquire connection");
    let actual = PgPackages
        .load_meta(&mut conn, package.id)
        .await
        .expect("load cleared package metadata");
    assert_eq!(actual, PackageMetaSpec::default());
    drop(conn);
    assert_eq!(load_project(&db, project_id).await, expected_project);
    db.close().await;
}

#[tokio::test]
async fn repository_replacement_preserves_ids_and_distinguishes_retained_from_removed_paths() {
    let db = fixture().await;
    let origin = create_project(&db, "Origin").await;
    let consumer = create_project(&db, "Consumer").await;

    let mut owner = repository("owner");
    owner.paths = vec![path(RepositoryPathKind::Path, "Origin", "base")];
    let initial = ProjectMetaChildren {
        repositories: vec![repository("base"), owner],
        ..ProjectMetaChildren::default()
    };
    replace_project(&db, origin, initial)
        .await
        .expect("resolve a path to a repository introduced by this replacement");
    let first_id: i64 =
        sqlx::query_scalar("SELECT id FROM repositories WHERE project_id = $1 AND name = 'base'")
            .bind(origin)
            .fetch_one(db.db().pool())
            .await
            .expect("fetch original repository ID");

    let mut external = repository("build");
    external.paths = vec![path(RepositoryPathKind::HostSystem, "Origin", "base")];
    let external_spec = ProjectMetaChildren {
        repositories: vec![external],
        ..ProjectMetaChildren::default()
    };
    replace_project(&db, consumer, external_spec.clone())
        .await
        .expect("create external reference");

    let mut base = repository("base");
    base.rebuild = Some(RebuildMode::Local);
    let mut owner = repository("owner");
    owner.paths = vec![path(RepositoryPathKind::Path, "Origin", "base")];
    let retained = ProjectMetaChildren {
        repositories: vec![owner, base],
        ..ProjectMetaChildren::default()
    };
    replace_project(&db, origin, retained.clone())
        .await
        .expect("update a referenced repository without replacing its ID");
    let new_id: i64 =
        sqlx::query_scalar("SELECT id FROM repositories WHERE project_id = $1 AND name = 'base'")
            .bind(origin)
            .fetch_one(db.db().pool())
            .await
            .expect("fetch retained repository ID");
    assert_eq!(new_id, first_id);
    assert_eq!(load_project(&db, consumer).await, external_spec);

    let blocked = replace_project(&db, origin, ProjectMetaChildren::default()).await;
    assert!(matches!(
        blocked,
        Err(ProjectError::Meta(MetaError::RepositoryInUse))
    ));
    assert_eq!(load_project(&db, origin).await, retained);
    replace_project(&db, consumer, ProjectMetaChildren::default())
        .await
        .expect("remove the external reference");
    replace_project(&db, origin, ProjectMetaChildren::default())
        .await
        .expect("omit both endpoints of an internal path");
    assert_eq!(
        load_project(&db, origin).await,
        ProjectMetaChildren::default()
    );
    db.close().await;
}

#[tokio::test]
async fn unresolved_names_and_duplicate_children_return_typed_errors() {
    let db = fixture().await;
    let project_id = create_project(&db, "Test").await;
    sqlx::query("INSERT INTO users (login) VALUES ('Owner')")
        .execute(db.db().pool())
        .await
        .expect("seed owner");
    sqlx::query("INSERT INTO groups (title) VALUES ('Team')")
        .execute(db.db().pool())
        .await
        .expect("seed team");
    let baseline = ProjectMetaChildren {
        repositories: vec![repository("Base")],
        people: vec![person("Owner", LocalRole::Maintainer)],
        ..ProjectMetaChildren::default()
    };
    replace_project(&db, project_id, baseline.clone())
        .await
        .expect("seed prior metadata");

    let flag = FlagSpec {
        kind: FlagKind::Build,
        state: FlagState::Enable,
        repository: None,
        arch: None,
    };
    let error = replace_project(
        &db,
        project_id,
        ProjectMetaChildren {
            people: vec![person("owner", LocalRole::Maintainer)],
            ..baseline.clone()
        },
    )
    .await;
    assert!(matches!(
        error,
        Err(ProjectError::Meta(MetaError::UnknownUser(login))) if login.as_str() == "owner"
    ));
    let error = replace_project(
        &db,
        project_id,
        ProjectMetaChildren {
            groups: vec![group("Missing", LocalRole::Maintainer)],
            ..baseline.clone()
        },
    )
    .await;
    assert!(matches!(
        error,
        Err(ProjectError::Meta(MetaError::UnknownGroup(title))) if title.as_str() == "Missing"
    ));
    let error = replace_project(
        &db,
        project_id,
        ProjectMetaChildren {
            flags: vec![FlagSpec {
                repository: Some("base".parse().expect("valid repository name")),
                ..flag.clone()
            }],
            ..baseline.clone()
        },
    )
    .await;
    assert!(matches!(
        error,
        Err(ProjectError::Meta(MetaError::UnknownRepository(name))) if name.as_str() == "base"
    ));
    let error = replace_project(
        &db,
        project_id,
        ProjectMetaChildren {
            repositories: vec![RepositorySpec {
                paths: vec![path(RepositoryPathKind::Path, "Test", "base")],
                ..repository("Base")
            }],
            ..baseline.clone()
        },
    )
    .await;
    assert!(matches!(
        error,
        Err(ProjectError::Meta(MetaError::UnknownRepository(name))) if name.as_str() == "base"
    ));
    let error = replace_project(
        &db,
        project_id,
        ProjectMetaChildren {
            repositories: vec![RepositorySpec {
                architectures: vec!["X86_64".parse().expect("valid architecture syntax")],
                ..repository("Base")
            }],
            ..baseline.clone()
        },
    )
    .await;
    assert!(matches!(
        error,
        Err(ProjectError::Meta(MetaError::UnknownArch(name))) if name.as_str() == "X86_64"
    ));
    let error = replace_project(
        &db,
        project_id,
        ProjectMetaChildren {
            repositories: vec![repository("Base"), repository("Base")],
            ..baseline.clone()
        },
    )
    .await;
    assert!(matches!(
        error,
        Err(ProjectError::Meta(MetaError::RepositoryExists(name))) if name.as_str() == "Base"
    ));
    let error = replace_project(
        &db,
        project_id,
        ProjectMetaChildren {
            flags: vec![
                FlagSpec {
                    state: FlagState::Disable,
                    ..flag.clone()
                },
                flag,
            ],
            ..baseline.clone()
        },
    )
    .await;
    assert!(matches!(
        error,
        Err(ProjectError::Meta(MetaError::DuplicateFlag))
    ));
    let error = replace_project(
        &db,
        project_id,
        ProjectMetaChildren {
            groups: vec![
                group("Team", LocalRole::Maintainer),
                group("TEAM", LocalRole::Maintainer),
            ],
            ..baseline.clone()
        },
    )
    .await;
    assert!(matches!(
        error,
        Err(ProjectError::Meta(MetaError::DuplicateRoleAssignment))
    ));
    assert_eq!(load_project(&db, project_id).await, baseline);
    db.close().await;
}
