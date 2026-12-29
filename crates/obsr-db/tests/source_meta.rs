#![cfg(feature = "testing")]

use std::time::Duration;

use obsr_db::build::{Target, scc::ledger::latest_effective_inputs, scheduling::load_check_rules};
use obsr_db::source::meta::{
    FlagSpec, GroupSpec, MetaError, PackageMetaChildren, PersonSpec, ProjectMetaChildren,
    RepositoryPathKind, RepositoryPathSpec, RepositorySpec,
};
use obsr_db::source::packages::{
    PackageError, PackageFields, PackageMetaSpec, PackageRepository, PgPackages,
};
use obsr_db::source::projects::{PgProjects, ProjectError, ProjectMetaSpec, ProjectRepository};
use obsr_db::source::scm;
use obsr_db::source::scm::queue::{self, PgScmQueue, ScmError};
use obsr_db::testing::TestDb;
use obsr_model::scm::{CommitSha, ScmUrl};
use obsr_model::types::{
    BlockMode, FlagKind, FlagState, LinkedBuildMode, LocalRole, Prp, RebuildMode,
};
use sqlx::PgPool;
use time::OffsetDateTime;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type SourceSchedule = (
    Option<OffsetDateTime>,
    Option<String>,
    Option<String>,
    Option<OffsetDateTime>,
);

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

#[tokio::test]
async fn architecture_reorder_preserves_baselines_but_removal_clears_them() -> TestResult {
    let db = fixture().await;
    let project = create_project(&db, "Stable").await;
    let x86 = "x86_64".parse()?;
    let i586 = "i586".parse()?;
    let mut children = ProjectMetaChildren {
        repositories: vec![RepositorySpec {
            architectures: vec![x86, i586],
            ..repository("standard")
        }],
        ..ProjectMetaChildren::default()
    };
    replace_project(&db, project, children.clone()).await?;
    let pool = db.db().pool();
    let repository_id: i64 =
        sqlx::query_scalar("SELECT id FROM repositories WHERE project_id = $1")
            .bind(project)
            .fetch_one(pool)
            .await?;
    sqlx::query(
        "INSERT INTO stable_job_input_baseline
             (repository_id, arch, member, job_id, attempt, outcome, finished_at)
         VALUES ($1, 'x86_64', 'pkg', 1, 1, 'succeeded', now()),
                ($1, 'i586', 'pkg', 2, 1, 'succeeded', now())",
    )
    .bind(repository_id)
    .execute(pool)
    .await?;

    children.repositories[0].architectures.swap(0, 1);
    replace_project(&db, project, children.clone()).await?;
    assert_eq!(
        load_project(&db, project).await.repositories,
        children.repositories
    );
    children.repositories[0].architectures.pop();
    replace_project(&db, project, children.clone()).await?;
    assert_eq!(
        load_project(&db, project).await.repositories,
        children.repositories
    );

    let pkg = "pkg".parse()?;
    let removed = Target {
        repository_id,
        arch: "x86_64".parse()?,
    };
    let retained = Target {
        repository_id,
        arch: "i586".parse()?,
    };
    let mut tx = pool.begin().await?;
    assert!(
        latest_effective_inputs(&mut tx, &removed, &pkg)
            .await?
            .is_none()
    );
    let baseline = latest_effective_inputs(&mut tx, &retained, &pkg)
        .await?
        .expect("reordering did not erase the retained baseline");
    assert_eq!(baseline.job.id.get(), 2);
    Ok(())
}

#[tokio::test]
async fn package_meta_replaces_only_its_exact_scm_registration() -> TestResult {
    let db = fixture().await;
    let pool = db.db().pool();
    let project = create_project(&db, "Scm").await;
    let mut tx = pool.begin().await?;
    let package = PgPackages.create(&mut tx, project, &"pkg".parse()?).await?;
    let url = ScmUrl::parse("https://example.invalid/pkg#main")?;
    let spec = PackageMetaSpec {
        scmsync: Some(url),
        ..PackageMetaSpec::default()
    };
    PgPackages.replace_meta(&mut tx, package.id, &spec).await?;
    tx.commit().await?;

    let id = scm::find_source(&mut *pool.acquire().await?, project, Some(package.id))
        .await?
        .expect("metadata registered a source")
        .id;
    let pending = source_schedule(pool, id).await?;
    assert!(pending.0.is_some(), "new registration must be scheduled");
    let mut tx = pool.begin().await?;
    let mut amended = PgPackages.load_meta(&mut tx, package.id).await?;
    assert_eq!(amended, spec);
    amended.fields.title = "Amended".into();
    PgPackages
        .replace_meta(&mut tx, package.id, &amended)
        .await?;
    tx.commit().await?;
    assert_eq!(source_schedule(pool, id).await?, pending);

    let queue = PgScmQueue::new(db.db());
    let lease = Duration::from_secs(60);
    let worker = "metadata-test";
    let commit: CommitSha = "0123456789abcdef0123456789abcdef01234567".parse()?;
    let claimed = queue
        .claim(1, lease, worker)
        .await?
        .pop()
        .expect("claim package");
    let mut tx = pool.begin().await?;
    queue::finish(&mut tx, &claimed, &commit).await?;
    scm::request_sync(&mut tx, project, Some(package.id)).await?;
    tx.commit().await?;
    let claimed = queue
        .claim(1, lease, worker)
        .await?
        .pop()
        .expect("reclaim package");
    let running = source_schedule(pool, id).await?;
    assert_eq!(running.1.as_deref(), Some(commit.as_str()));
    assert_eq!(running.2.as_deref(), Some(worker));
    assert!(running.3.is_some());

    let mut tx = pool.begin().await?;
    PgPackages
        .replace_meta(&mut tx, package.id, &amended)
        .await?;
    tx.commit().await?;
    assert_eq!(source_schedule(pool, id).await?, running);
    assert_eq!(
        queue::find_claim(&mut *pool.acquire().await?, id, claimed.attempt, worker)
            .await?
            .claim,
        claimed
    );

    let mut tx = pool.begin().await?;
    amended.scmsync = Some(ScmUrl::parse("https://example.invalid/other#main")?);
    PgPackages
        .replace_meta(&mut tx, package.id, &amended)
        .await?;
    tx.commit().await?;
    assert_claim_lost(pool, &claimed, worker).await;
    assert_eq!(
        PgPackages
            .load_meta(&mut *pool.acquire().await?, package.id)
            .await?,
        amended
    );
    let claimed = queue
        .claim(1, lease, worker)
        .await?
        .pop()
        .expect("claim new URL");

    let mut tx = pool.begin().await?;
    let project_source = ScmUrl::parse("https://example.invalid/project#main")?;
    scm::set_source(&mut tx, project, None, &project_source).await?;
    amended.scmsync = None;
    PgPackages
        .replace_meta(&mut tx, package.id, &amended)
        .await?;
    tx.commit().await?;
    assert_claim_lost(pool, &claimed, worker).await;
    let mut conn = pool.acquire().await?;
    assert_eq!(PgPackages.load_meta(&mut conn, package.id).await?, amended);
    assert!(
        scm::find_source(&mut conn, project, Some(package.id))
            .await?
            .is_none()
    );
    assert_eq!(
        scm::find_managing_source(&mut conn, project, Some(package.id))
            .await?
            .expect("project registration was not removed")
            .url,
        project_source
    );
    drop(conn);
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn package_scm_change_rolls_back_with_invalid_metadata_children() -> TestResult {
    let db = fixture().await;
    let pool = db.db().pool();
    let project = create_project(&db, "Scm").await;
    let mut tx = pool.begin().await?;
    let package = PgPackages.create(&mut tx, project, &"pkg".parse()?).await?;
    let original = PackageMetaSpec {
        fields: PackageFields {
            title: "Original".into(),
            ..Default::default()
        },
        scmsync: Some(ScmUrl::parse("https://example.invalid/original#main")?),
        ..PackageMetaSpec::default()
    };
    PgPackages
        .replace_meta(&mut tx, package.id, &original)
        .await?;
    tx.commit().await?;

    let mut tx = pool.begin().await?;
    let mut invalid = original.clone();
    invalid.fields.title = "Rejected".into();
    invalid.scmsync = Some(ScmUrl::parse("https://example.invalid/rejected#main")?);
    invalid.children.flags.push(FlagSpec {
        kind: FlagKind::Build,
        state: FlagState::Enable,
        repository: None,
        arch: Some("unknown_arch".parse()?),
    });
    assert!(matches!(
        PgPackages.replace_meta(&mut tx, package.id, &invalid).await,
        Err(PackageError::Meta(MetaError::UnknownArch(_)))
    ));
    tx.rollback().await?;
    assert_eq!(
        PgPackages
            .load_meta(&mut *pool.acquire().await?, package.id)
            .await?,
        original
    );

    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE scm_sources SET url = 'not a git url' WHERE package_id = $1")
        .bind(package.id)
        .execute(&mut *tx)
        .await?;
    assert!(matches!(
        PgPackages.load_meta(&mut tx, package.id).await,
        Err(PackageError::InvalidMetadata)
    ));
    tx.rollback().await?;
    db.close().await;
    Ok(())
}

async fn source_schedule(pool: &PgPool, id: i64) -> Result<SourceSchedule, sqlx::Error> {
    sqlx::query_as(
        "SELECT run_at, current_commit, lease_owner, lease_expires_at FROM scm_sources WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
}

async fn assert_claim_lost(pool: &PgPool, claim: &queue::ScmClaim, worker: &str) {
    let mut conn = pool.acquire().await.expect("acquire claim reader");
    assert!(matches!(
        queue::find_claim(&mut conn, claim.id, claim.attempt, worker).await,
        Err(ScmError::LeaseLost(_))
    ));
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
async fn check_rules_round_trip_and_snapshot_both_layers() -> TestResult {
    let db = fixture().await;
    let pool = db.db().pool();
    let project_id = create_project(&db, "Check").await;
    let other_id = create_project(&db, "Other").await;
    replace_project(
        &db,
        other_id,
        ProjectMetaChildren {
            repositories: vec![repository("other")],
            ..ProjectMetaChildren::default()
        },
    )
    .await?;
    let mut writer = pool.begin().await?;
    let package = PgPackages
        .create(&mut writer, project_id, &"sample".parse()?)
        .await?;
    sqlx::query("INSERT INTO users (login) VALUES ('check-owner')")
        .execute(&mut *writer)
        .await?;
    writer.commit().await?;

    let project_rules = [
        (Some("standard"), Some("x86_64"), FlagState::Disable),
        (None, None, FlagState::Enable),
        (None, Some("x86_64"), FlagState::Disable),
        (Some("standard"), None, FlagState::Enable),
    ]
    .into_iter()
    .map(
        |(repo, arch, state)| -> Result<_, obsr_model::types::NameError> {
            Ok(FlagSpec {
                kind: FlagKind::Check,
                state,
                repository: repo.map(str::parse).transpose()?,
                arch: arch.map(str::parse).transpose()?,
            })
        },
    )
    .collect::<Result<Vec<_>, _>>()?;
    let package_rules: Vec<_> = project_rules
        .iter()
        .map(|rule| FlagSpec {
            state: match rule.state {
                FlagState::Enable => FlagState::Disable,
                FlagState::Disable => FlagState::Enable,
            },
            ..rule.clone()
        })
        .collect();
    let build = FlagSpec {
        kind: FlagKind::Build,
        state: FlagState::Enable,
        repository: None,
        arch: None,
    };
    let project = ProjectMetaSpec {
        children: ProjectMetaChildren {
            repositories: vec![repository("standard")],
            flags: [std::slice::from_ref(&build), &project_rules].concat(),
            people: vec![person("check-owner", LocalRole::Maintainer)],
            ..ProjectMetaChildren::default()
        },
        ..ProjectMetaSpec::default()
    };
    let package_meta = PackageMetaSpec {
        children: PackageMetaChildren {
            flags: [&package_rules[..], std::slice::from_ref(&build)].concat(),
            people: vec![person("check-owner", LocalRole::Bugowner)],
            ..PackageMetaChildren::default()
        },
        ..PackageMetaSpec::default()
    };

    let mut reader = pool.begin().await?;
    let mut writer = pool.begin().await?;
    PgProjects
        .replace_meta(&mut writer, project_id, &project)
        .await?;
    PgPackages
        .replace_meta(&mut writer, package.id, &package_meta)
        .await?;
    let own = load_check_rules(&mut writer, project_id, Some(package.id)).await?;
    assert_eq!(own.project, project_rules);
    assert_eq!(own.package, package_rules);
    let before = load_check_rules(&mut reader, project_id, Some(package.id)).await?;
    assert!(before.project.is_empty() && before.package.is_empty());
    writer.commit().await?;
    let after = load_check_rules(&mut reader, project_id, Some(package.id)).await?;
    assert_eq!(after, own);
    let linked = load_check_rules(&mut reader, other_id, Some(package.id)).await?;
    assert!(linked.project.is_empty());
    assert_eq!(linked.package, package_rules);
    let project_only = load_check_rules(&mut reader, project_id, None).await?;
    assert_eq!(project_only.project, project_rules);
    assert!(project_only.package.is_empty());

    for (invalid, expected) in [
        (vec![package_rules[1].clone(); 2], MetaError::DuplicateFlag),
        (
            vec![package_rules[1].clone(), project_rules[1].clone()],
            MetaError::DuplicateFlag,
        ),
        (
            vec![FlagSpec {
                repository: Some("other".parse()?),
                ..package_rules[1].clone()
            }],
            MetaError::UnknownRepository("other".parse()?),
        ),
        (
            vec![FlagSpec {
                arch: Some("X86_64".parse()?),
                ..package_rules[1].clone()
            }],
            MetaError::UnknownArch("X86_64".parse()?),
        ),
    ] {
        let mut writer = pool.begin().await?;
        let mut rejected = package_meta.clone();
        rejected.children.flags = invalid;
        let Err(PackageError::Meta(actual)) = PgPackages
            .replace_meta(&mut writer, package.id, &rejected)
            .await
        else {
            panic!("expected metadata error: {expected}");
        };
        match (actual, expected) {
            (MetaError::DuplicateFlag, MetaError::DuplicateFlag) => {}
            (MetaError::UnknownRepository(actual), MetaError::UnknownRepository(expected)) => {
                assert_eq!(actual, expected);
            }
            (MetaError::UnknownArch(actual), MetaError::UnknownArch(expected)) => {
                assert_eq!(actual, expected);
            }
            (actual, expected) => panic!("expected {expected:?}, got {actual:?}"),
        }
        writer.rollback().await?;
        assert_eq!(
            load_check_rules(&mut reader, project_id, Some(package.id)).await?,
            own
        );
    }
    assert_eq!(
        PgPackages.load_meta(&mut reader, package.id).await?,
        package_meta
    );
    assert_eq!(
        PgProjects
            .load_meta(&mut reader, project_id)
            .await?
            .children,
        project.children
    );
    reader.commit().await?;
    db.close().await;
    Ok(())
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
