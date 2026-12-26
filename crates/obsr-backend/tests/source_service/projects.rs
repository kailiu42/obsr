use obsr_db::source::meta::RepositoryPathKind::{HostSystem, Path};
use obsr_db::source::meta::{
    ProjectMetaChildren, RepositoryPathKind, RepositoryPathSpec, RepositorySpec,
};
use obsr_db::source::packages::DevelopmentPackage;
use obsr_db::source::projects::{PgProjects, ProjectLinkSpec, ProjectRepository};
use obsr_model::types::Prp;
use serde_json::{Value, json};

use super::*;

#[tokio::test]
async fn delete_project_if_empty_archives_project_with_only_archived_and_inherited_packages() {
    let (fixture, shard, service) = setup().await;
    let db = fixture.db();
    let project: ProjectName = "Target".parse().expect("target project");
    let base = "Base".parse().expect("linked project");
    let retired = "retired".parse().expect("archived package");
    let inherited = "inherited".parse().expect("linked package");
    let author = "author".parse().expect("fixture author");
    let plain = PackageMetaSpec::default();

    create_project(
        service.as_ref(),
        &base,
        &ProjectMetaSpec::default(),
        &author,
    )
    .await;
    let inherited_id = create_package(service.as_ref(), &base, &inherited, &plain, &author).await;
    let project_id = create_project(
        service.as_ref(),
        &project,
        &ProjectMetaSpec {
            links: vec![link(&base)],
            ..Default::default()
        },
        &author,
    )
    .await;
    create_package(service.as_ref(), &project, &retired, &plain, &author).await;
    service
        .delete_package(&project, &retired)
        .await
        .expect("archive the only local package");

    let before = checkpoint(db).await;
    service
        .delete_project_if_empty(project_id, &project)
        .await
        .expect("neither an archived nor an inherited package makes the project nonempty");
    let target = service
        .list_projects(Visibility::IncludeDeleted)
        .await
        .expect("list projects including history")
        .into_iter()
        .find(|row| row.id == project_id)
        .expect("deletion keeps the original project record");
    assert!(target.deleted_at.is_some(), "the project must be archived");
    let base_packages = service
        .list_packages(&base, Visibility::Live)
        .await
        .expect("list live packages in linked project");
    assert!(
        base_packages.iter().any(|row| row.id == inherited_id),
        "the inherited package must remain live in its own project"
    );
    assert_changes(db, before, &[event(project.as_str(), None, "deleted")], &[]).await;

    let after = checkpoint(db).await;
    let error = service
        .delete_project_if_empty(project_id, &project)
        .await
        .expect_err("an archived project cannot be deleted again");
    assert_eq!(error.kind, SourceErrorKind::NotFound);
    assert_eq!(error.code, "unknown_project");
    assert_changes(db, after, &[], &[]).await;

    drop(service);
    drop(shard);
    fixture.close().await;
}

#[tokio::test]
async fn delete_project_if_empty_requires_matching_live_id_and_name() {
    let (fixture, shard, service) = setup().await;
    let db = fixture.db();
    let project = "Target".parse().expect("target project");
    let other = "Other".parse().expect("other live project");
    let author = "author".parse().expect("fixture author");
    let spec = ProjectMetaSpec::default();
    let id = create_project(service.as_ref(), &project, &spec, &author).await;
    create_project(service.as_ref(), &other, &spec, &author).await;
    let projects = service
        .list_projects(Visibility::IncludeDeleted)
        .await
        .expect("list the original project records");

    let before = checkpoint(db).await;
    for (id, name) in [(id, &other), (i64::MAX, &project)] {
        let error = service
            .delete_project_if_empty(id, name)
            .await
            .expect_err("the ID and name must identify the same live project");
        assert_eq!(error.kind, SourceErrorKind::NotFound, "{id}/{name}");
        assert_eq!(error.code, "unknown_project", "{id}/{name}");
    }
    assert_eq!(
        service
            .list_projects(Visibility::IncludeDeleted)
            .await
            .expect("list project records after rejected deletions"),
        projects
    );
    assert_changes(db, before, &[], &[]).await;

    drop(service);
    drop(shard);
    fixture.close().await;
}

#[tokio::test]
async fn delete_project_if_empty_does_not_delete_same_name_replacement() {
    let (fixture, shard, service) = setup().await;
    let db = fixture.db();
    let project = "Target".parse().expect("target project");
    let author = "author".parse().expect("fixture author");
    let spec = ProjectMetaSpec::default();
    let old_id = create_project(service.as_ref(), &project, &spec, &author).await;
    service
        .delete_project(&project)
        .await
        .expect("archive the original project");
    let replacement_id = create_project(service.as_ref(), &project, &spec, &author).await;
    assert_ne!(old_id, replacement_id, "the replacement is a new project");

    let before = checkpoint(db).await;
    let error = service
        .delete_project_if_empty(old_id, &project)
        .await
        .expect_err("an archived ID cannot delete the live replacement");
    assert_eq!(error.kind, SourceErrorKind::NotFound);
    assert_eq!(error.code, "unknown_project");
    let live = service
        .list_projects(Visibility::Live)
        .await
        .expect("list live projects after the rejected deletion");
    assert!(
        live.iter().any(|row| row.id == replacement_id),
        "the same-name replacement must remain live"
    );
    assert_changes(db, before, &[], &[]).await;

    drop(service);
    drop(shard);
    fixture.close().await;
}

#[tokio::test]
async fn delete_project_if_empty_rolls_back_when_deleted_event_is_rejected() {
    let (fixture, shard, service) = setup().await;
    let db = fixture.db();
    let project = "Target".parse().expect("target project");
    let author = "author".parse().expect("fixture author");
    let id = create_project(
        service.as_ref(),
        &project,
        &ProjectMetaSpec::default(),
        &author,
    )
    .await;
    sqlx::query(
        "ALTER TABLE events ADD CONSTRAINT reject_project_deleted
         CHECK (NOT (kind = 'project.changed' AND payload ->> 'change' = 'deleted'))",
    )
    .execute(db.pool())
    .await
    .expect("reject only project deletion events in this test database");

    let before = checkpoint(db).await;
    let error = service
        .delete_project_if_empty(id, &project)
        .await
        .expect_err("a failed event write must abort the deletion");
    assert_eq!(error.kind, SourceErrorKind::Internal);
    assert_eq!(error.code, "internal_error");
    let live = service
        .list_projects(Visibility::Live)
        .await
        .expect("list live projects after rollback");
    assert!(
        live.iter().any(|row| row.id == id),
        "event write failure must leave the original project live"
    );
    assert_changes(db, before, &[], &[]).await;

    drop(service);
    drop(shard);
    fixture.close().await;
}

#[tokio::test]
async fn checked_project_delete_prioritizes_external_devel_in_both_modes() {
    let (fixture, shard, service) = setup().await;
    let db = fixture.db();
    let origin = "Origin".parse().expect("target project");
    let consumer = "Consumer".parse().expect("dependent project");
    let target = "base".parse().expect("target package");
    let dependent = "dependent".parse().expect("dependent package");
    let author = "author".parse().expect("fixture author");
    let deleter = "deleter".parse().expect("deleting user");
    let origin_meta = project_meta(vec![repository("base", vec![])]);
    let consumer_meta = project_meta(vec![repository(
        "build",
        vec![path(Path, "Origin", "base")],
    )]);
    let devel = package_devel(&origin, &target);
    create_project(service.as_ref(), &origin, &origin_meta, &author).await;
    create_project(service.as_ref(), &consumer, &consumer_meta, &author).await;
    create_package(
        service.as_ref(),
        &origin,
        &target,
        &PackageMetaSpec::default(),
        &author,
    )
    .await;
    create_package(service.as_ref(), &consumer, &dependent, &devel, &author).await;

    let before = checkpoint(db).await;
    for mode in [DeleteMode::Normal, DeleteMode::Force] {
        let error = service
            .delete_project_checked(&origin, checked_options(&deleter, mode), &Renderer)
            .await
            .expect_err("the external package devel reference takes priority over paths");
        assert_eq!(error.kind, SourceErrorKind::BadRequest, "{mode:?}");
        assert_eq!(error.code, "delete_error", "{mode:?}");
        assert!(!error.summary.contains(consumer.as_str()));
        assert!(!error.summary.contains(dependent.as_str()));
    }
    assert_eq!(
        service
            .project_meta(&origin)
            .await
            .expect("target remains live"),
        origin_meta
    );
    assert_eq!(
        service
            .project_meta(&consumer)
            .await
            .expect("dependent project"),
        consumer_meta
    );
    assert_eq!(
        service
            .package_meta(&consumer, &dependent)
            .await
            .expect("dependent package"),
        devel
    );
    assert_changes(db, before, &[], &[]).await;

    drop(service);
    drop(shard);
    fixture.close().await;
}

#[tokio::test]
async fn checked_project_delete_requires_force_for_paths_and_preserves_internal_references() {
    let (fixture, shard, service) = setup().await;
    let db = fixture.db();
    let origin = "Origin".parse().expect("target project");
    let consumer = "Consumer".parse().expect("dependent project");
    let placeholder = "deleted".parse().expect("placeholder project");
    let target = "base".parse().expect("target package");
    let internal_package = "internal".parse().expect("internal dependent package");
    let author = "author".parse().expect("fixture author");
    let deleter = "deleter".parse().expect("deleting user");
    let base = project_meta(vec![repository("base", vec![])]);
    let empty = ProjectMetaSpec::default();
    create_project(service.as_ref(), &origin, &base, &author).await;
    create_project(service.as_ref(), &consumer, &empty, &author).await;

    for (owner, original) in [(&origin, &base), (&consumer, &empty)] {
        for kind in [Path, HostSystem] {
            let mut spec = original.clone();
            spec.children
                .repositories
                .push(repository("build", vec![path(kind, "Origin", "base")]));
            put_project(service.as_ref(), owner, &spec, &author).await;
            let error = service
                .delete_project_checked(
                    &origin,
                    checked_options(&deleter, DeleteMode::Normal),
                    &Renderer,
                )
                .await
                .expect_err("each internal or external repository reference must block on its own");
            assert_eq!(error.kind, SourceErrorKind::BadRequest, "{owner}: {kind:?}");
            assert_eq!(error.code, "repo_dependency", "{owner}: {kind:?}");
            assert!(!error.summary.contains(owner.as_str()));
        }
        put_project(service.as_ref(), owner, original, &author).await;
    }

    let internal = project_meta(vec![
        repository(
            "build",
            vec![
                path(Path, "Origin", "base"),
                path(HostSystem, "Origin", "base"),
            ],
        ),
        repository("base", vec![]),
    ]);
    let external = ProjectMetaSpec {
        fields: ProjectFields {
            devel_project: Some(origin.clone()),
            ..Default::default()
        },
        links: vec![link(&origin)],
        ..project_meta(vec![
            repository("other", vec![]),
            repository(
                "main",
                vec![
                    path(Path, "Origin", "base"),
                    path(Path, "Consumer", "other"),
                    path(Path, "Origin", "build"),
                    path(HostSystem, "Origin", "base"),
                ],
            ),
            repository("host", vec![path(HostSystem, "Origin", "build")]),
        ])
    };
    put_project(service.as_ref(), &origin, &internal, &author).await;
    put_project(service.as_ref(), &consumer, &external, &author).await;
    create_package(
        service.as_ref(),
        &origin,
        &target,
        &PackageMetaSpec::default(),
        &author,
    )
    .await;
    let internal_devel = package_devel(&origin, &target);
    create_package(
        service.as_ref(),
        &origin,
        &internal_package,
        &internal_devel,
        &author,
    )
    .await;

    let before = checkpoint(db).await;
    service
        .delete_project_checked(
            &origin,
            checked_options(&deleter, DeleteMode::Force),
            &Renderer,
        )
        .await
        .expect("force past repository dependencies");
    let detached = project_meta(vec![
        repository("other", vec![]),
        repository(
            "main",
            vec![
                path(Path, "deleted", "deleted"),
                path(Path, "Consumer", "other"),
            ],
        ),
        repository("host", vec![path(HostSystem, "deleted", "deleted")]),
    ]);
    assert_eq!(
        service
            .project_meta(&consumer)
            .await
            .expect("detached project"),
        detached
    );
    let mut placeholder_meta = project_meta(vec![repository("deleted", vec![])]);
    placeholder_meta.fields.title = "Place holder for a deleted project instance".into();
    assert_eq!(
        service
            .project_meta(&placeholder)
            .await
            .expect("created placeholder"),
        placeholder_meta
    );
    assert_eq!(
        service
            .project_meta(&origin)
            .await
            .expect_err("target archived")
            .kind,
        SourceErrorKind::NotFound
    );
    assert_changes(
        db,
        before,
        &[
            event("Consumer", None, "meta"),
            event("deleted", None, "created"),
            event("Origin", None, "deleted"),
        ],
        &[
            ("Consumer", None, 6),
            ("deleted", None, 1),
            ("Origin", None, 6),
        ],
    )
    .await;

    service
        .undelete_project(&origin)
        .await
        .expect("restore deleted project");
    assert_eq!(
        service
            .project_meta(&origin)
            .await
            .expect("restored project"),
        internal
    );
    assert_eq!(
        service
            .package_meta(&origin, &internal_package)
            .await
            .expect("restored development reference"),
        internal_devel
    );
    assert_eq!(
        service
            .project_meta(&consumer)
            .await
            .expect("detached project after restore"),
        detached
    );
    for (name, spec) in [
        (&consumer, &detached),
        (&placeholder, &placeholder_meta),
        (&origin, &internal),
    ] {
        let xml: Vec<u8> = sqlx::query_scalar(
            "SELECT f.content FROM meta_revisions r JOIN projects j ON j.id = r.project_id
             JOIN meta_revision_files f ON f.meta_revision_id = r.id
             WHERE j.name = $1 AND r.package_id IS NULL AND f.name = '_meta'
             ORDER BY r.rev DESC LIMIT 1",
        )
        .bind(name.as_str())
        .fetch_one(db.pool())
        .await
        .expect("latest project snapshot");
        assert_eq!(
            xml,
            Renderer
                .project(name, spec)
                .expect("render expected metadata")
                .as_bytes()
        );
    }

    drop(service);
    drop(shard);
    fixture.close().await;
}

#[tokio::test]
async fn checked_project_delete_cleans_nonblocking_and_archived_references() {
    let (fixture, shard, service) = setup().await;
    let db = fixture.db();
    let origin: ProjectName = "Origin".parse().expect("target project");
    let consumer = "ZConsumer".parse().expect("dependent project");
    let linker = "ALinker".parse().expect("linking project");
    let archived = "Archived".parse().expect("archived dependent project");
    let target = "base".parse().expect("live target package");
    let retired = "retired".parse().expect("archived target package");
    let archived_package = "archived".parse().expect("independently archived package");
    let author = "author".parse().expect("fixture author");
    let deleter = "deleter".parse().expect("deleting user");
    let plain = PackageMetaSpec::default();
    let linked = ProjectMetaSpec {
        fields: ProjectFields {
            devel_project: Some(origin.clone()),
            ..Default::default()
        },
        links: vec![link(&origin)],
        ..Default::default()
    };
    create_project(
        service.as_ref(),
        &origin,
        &project_meta(vec![repository("base", vec![])]),
        &author,
    )
    .await;
    create_project(service.as_ref(), &consumer, &linked, &author).await;
    create_project(
        service.as_ref(),
        &linker,
        &ProjectMetaSpec {
            links: vec![link(&origin)],
            ..Default::default()
        },
        &author,
    )
    .await;
    let archived_id = create_project(
        service.as_ref(),
        &archived,
        &ProjectMetaSpec {
            children: project_meta(vec![repository(
                "host",
                vec![path(HostSystem, "Origin", "base")],
            )])
            .children,
            ..linked
        },
        &author,
    )
    .await;
    create_package(service.as_ref(), &origin, &target, &plain, &author).await;
    let retired_id = create_package(service.as_ref(), &origin, &retired, &plain, &author).await;
    let live_referrers: [PackageName; 2] =
        ["z-referrer", "a-referrer"].map(|s| s.parse().expect("package"));
    for name in &live_referrers {
        create_package(
            service.as_ref(),
            &consumer,
            name,
            &package_devel(&origin, &retired),
            &author,
        )
        .await;
    }
    let devel = package_devel(&origin, &target);
    let archived_package_id = create_package(
        service.as_ref(),
        &consumer,
        &archived_package,
        &devel,
        &author,
    )
    .await;
    create_package(
        service.as_ref(),
        &archived,
        &archived_package,
        &devel,
        &author,
    )
    .await;
    let mut tx = db.pool().begin().await.expect("begin archive fixture");
    PgProjects
        .soft_delete(&mut tx, archived_id)
        .await
        .expect("archive dependent project");
    for package_id in [retired_id, archived_package_id] {
        PgPackages
            .soft_delete(&mut tx, package_id)
            .await
            .expect("archive package");
    }
    tx.commit().await.expect("commit archive fixture");

    let before = checkpoint(db).await;
    service
        .delete_project_checked(
            &origin,
            checked_options(&deleter, DeleteMode::Normal),
            &Renderer,
        )
        .await
        .expect(
            "links, project devel and references involving archived owners do not block deletion",
        );
    assert_changes(
        db,
        before,
        &[
            event("ALinker", None, "meta"),
            event("ZConsumer", None, "meta"),
            event("deleted", None, "created"),
            event("ZConsumer", Some("z-referrer"), "meta"),
            event("ZConsumer", Some("a-referrer"), "meta"),
            event("Origin", None, "deleted"),
        ],
        &[
            ("ALinker", None, 2),
            ("ZConsumer", None, 2),
            ("deleted", None, 1),
            ("ZConsumer", Some("z-referrer"), 2),
            ("ZConsumer", Some("a-referrer"), 2),
            ("Origin", None, 2),
        ],
    )
    .await;
    for name in [&linker, &consumer] {
        assert_eq!(
            service
                .project_meta(name)
                .await
                .expect("live dependent project"),
            ProjectMetaSpec::default()
        );
    }
    for name in &live_referrers {
        assert_eq!(
            service
                .package_meta(&consumer, name)
                .await
                .expect("live dependent package"),
            plain
        );
    }

    service
        .undelete_project(&archived)
        .await
        .expect("restore the archived dependent project");
    service
        .undelete_package(&consumer, &archived_package)
        .await
        .expect("restore the archived dependent package");
    assert_eq!(
        service
            .project_meta(&archived)
            .await
            .expect("restored dependent project"),
        project_meta(vec![repository(
            "host",
            vec![path(HostSystem, "deleted", "deleted")]
        )])
    );
    for owner in [&archived, &consumer] {
        assert_eq!(
            service
                .package_meta(owner, &archived_package)
                .await
                .expect("restored dependent package"),
            plain
        );
    }

    drop(service);
    drop(shard);
    fixture.close().await;
}

#[tokio::test]
async fn checked_project_delete_adds_missing_placeholder_repository_then_reuses_it() {
    let (fixture, shard, service) = setup().await;
    let db = fixture.db();
    let origin = "Origin".parse().expect("target project");
    let consumer = "Consumer".parse().expect("dependent project");
    let placeholder = "deleted".parse().expect("user-owned placeholder project");
    let author = "author".parse().expect("fixture author");
    let deleter = "deleter".parse().expect("deleting user");
    let mut custom = project_meta(vec![repository("custom", vec![])]);
    custom.fields.title = "User-owned metadata".into();
    let placeholder_id = create_project(service.as_ref(), &placeholder, &custom, &author).await;
    create_project(
        service.as_ref(),
        &origin,
        &project_meta(vec![repository("base", vec![])]),
        &author,
    )
    .await;
    let external = project_meta(vec![repository(
        "build",
        vec![path(Path, "Origin", "base")],
    )]);
    create_project(service.as_ref(), &consumer, &external, &author).await;

    let before = checkpoint(db).await;
    service
        .delete_project_checked(
            &origin,
            checked_options(&deleter, DeleteMode::Force),
            &Renderer,
        )
        .await
        .expect("add a repository to the existing placeholder project");
    custom
        .children
        .repositories
        .insert(0, repository("deleted", vec![]));
    assert_eq!(
        service
            .project_meta(&placeholder)
            .await
            .expect("updated placeholder"),
        custom
    );
    assert_eq!(
        service
            .project_meta(&consumer)
            .await
            .expect("detached repository"),
        project_meta(vec![repository(
            "build",
            vec![path(Path, "deleted", "deleted")]
        )])
    );
    assert_changes(
        db,
        before,
        &[
            event("Consumer", None, "meta"),
            event("deleted", None, "meta"),
            event("Origin", None, "deleted"),
        ],
        &[
            ("Consumer", None, 2),
            ("deleted", None, 2),
            ("Origin", None, 2),
        ],
    )
    .await;
    let repository_id = || {
        sqlx::query_scalar::<_, i64>(
            "SELECT id FROM repositories WHERE project_id = $1 AND name = 'deleted'",
        )
        .bind(placeholder_id)
        .fetch_one(db.pool())
    };
    let id = repository_id().await.expect("created repository identity");

    service
        .undelete_project(&origin)
        .await
        .expect("restore target");
    let mut external = external;
    external.children.repositories[0]
        .paths
        .push(path(HostSystem, "deleted", "deleted"));
    put_project(service.as_ref(), &consumer, &external, &author).await;
    let before = checkpoint(db).await;
    service
        .delete_project_checked(
            &origin,
            checked_options(&deleter, DeleteMode::Force),
            &Renderer,
        )
        .await
        .expect("reuse the existing placeholder and its existing reference");
    assert_eq!(
        repository_id().await.expect("reused repository identity"),
        id
    );
    assert_eq!(
        service
            .project_meta(&placeholder)
            .await
            .expect("untouched placeholder"),
        custom
    );
    assert_eq!(
        service
            .project_meta(&consumer)
            .await
            .expect("existing hostsystem wins over rewritten path"),
        project_meta(vec![repository(
            "build",
            vec![path(HostSystem, "deleted", "deleted")]
        )])
    );
    assert_changes(
        db,
        before,
        &[
            event("Consumer", None, "meta"),
            event("Origin", None, "deleted"),
        ],
        &[("Consumer", None, 4), ("Origin", None, 3)],
    )
    .await;

    drop(service);
    drop(shard);
    fixture.close().await;
}

pub(super) fn repository(name: &str, paths: Vec<RepositoryPathSpec>) -> RepositorySpec {
    RepositorySpec {
        name: name.parse().expect("repository name"),
        rebuild: None,
        block: None,
        linked_build: None,
        paths,
        architectures: Vec::new(),
    }
}

pub(super) fn path(
    kind: RepositoryPathKind,
    project: &str,
    repository: &str,
) -> RepositoryPathSpec {
    RepositoryPathSpec {
        kind,
        target: Prp::new(
            project.parse().expect("path project"),
            repository.parse().expect("path repository"),
        ),
    }
}

pub(super) fn project_meta(repositories: Vec<RepositorySpec>) -> ProjectMetaSpec {
    ProjectMetaSpec {
        children: ProjectMetaChildren {
            repositories,
            ..Default::default()
        },
        ..Default::default()
    }
}

fn link(project: &ProjectName) -> ProjectLinkSpec {
    ProjectLinkSpec {
        project: project.clone(),
        vrevmode: Default::default(),
    }
}

fn package_devel(project: &ProjectName, package: &PackageName) -> PackageMetaSpec {
    PackageMetaSpec {
        fields: PackageFields {
            devel_package: Some(DevelopmentPackage {
                project: project.clone(),
                package: package.clone(),
            }),
            ..Default::default()
        },
        ..Default::default()
    }
}

pub(super) async fn setup() -> (TestDb, TestSrcstore, Arc<dyn SourceService>) {
    let fixture = TestDb::start().await;
    let shard = TestSrcstore::start(fixture.db()).await;
    register_other_shards(fixture.db()).await;
    let service = source_service(fixture.db(), &shard);
    (fixture, shard, service)
}

pub(super) async fn create_project(
    service: &dyn SourceService,
    name: &ProjectName,
    spec: &ProjectMetaSpec,
    user: &Login,
) -> i64 {
    service
        .create_project(name, meta_update(spec, b"<project/>", user))
        .await
        .expect("create project")
        .id
}

pub(super) async fn put_project(
    service: &dyn SourceService,
    name: &ProjectName,
    spec: &ProjectMetaSpec,
    user: &Login,
) {
    service
        .put_project_meta(name, meta_update(spec, b"<project/>", user))
        .await
        .expect("replace project metadata");
}

pub(super) async fn create_package(
    service: &dyn SourceService,
    project: &ProjectName,
    name: &PackageName,
    spec: &PackageMetaSpec,
    user: &Login,
) -> i64 {
    service
        .create_package(project, name, meta_update(spec, b"<package/>", user))
        .await
        .expect("create package")
        .id
}

pub(super) async fn checkpoint(db: &Db) -> (i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT coalesce(max(id), 0) FROM events),
                (SELECT coalesce(max(id), 0) FROM meta_revisions)",
    )
    .fetch_one(db.pool())
    .await
    .expect("checkpoint events and metadata history")
}

pub(super) fn event(
    project: &str,
    package: Option<&str>,
    change: &str,
) -> (&'static str, i16, Value) {
    match package {
        Some(package) => (
            "source.changed",
            1,
            json!({ "project": project, "package": package, "change": change }),
        ),
        None => (
            "project.changed",
            1,
            json!({ "project": project, "change": change }),
        ),
    }
}

pub(super) async fn assert_changes(
    db: &Db,
    (event_before, revision_before): (i64, i64),
    expected_events: &[(&str, i16, Value)],
    expected_revisions: &[(&str, Option<&str>, i64)],
) {
    let events: Vec<(String, i16, Value)> =
        sqlx::query_as("SELECT kind, version, payload FROM events WHERE id > $1 ORDER BY id")
            .bind(event_before)
            .fetch_all(db.pool())
            .await
            .expect("read emitted events");
    let actual: Vec<_> = events
        .iter()
        .map(|(kind, version, payload)| (kind.as_str(), *version, payload))
        .collect();
    let expected: Vec<_> = expected_events
        .iter()
        .map(|(kind, version, payload)| (*kind, *version, payload))
        .collect();
    assert_eq!(actual, expected);

    type Audit = (
        String,
        Option<String>,
        i64,
        String,
        Option<String>,
        Option<i64>,
    );
    let revisions: Vec<Audit> = sqlx::query_as(
        "SELECT j.name, p.name, r.rev, r.user_login, r.comment, r.requestid
         FROM meta_revisions r JOIN projects j ON j.id = r.project_id
         LEFT JOIN packages p ON p.id = r.package_id
         WHERE r.id > $1 ORDER BY r.id",
    )
    .bind(revision_before)
    .fetch_all(db.pool())
    .await
    .expect("read deletion metadata audit");
    let owners: Vec<_> = revisions
        .iter()
        .map(|(project, package, rev, user, comment, request)| {
            assert_eq!(user, "deleter");
            assert_eq!(comment.as_deref(), Some("  delete audit  "));
            assert_eq!(*request, None);
            (project.as_str(), package.as_deref(), *rev)
        })
        .collect();
    assert_eq!(owners, expected_revisions);
}
