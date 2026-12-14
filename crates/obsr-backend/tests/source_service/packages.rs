use super::*;
use obsr_db::source::packages::DevelopmentPackage;

#[tokio::test]
async fn checked_package_delete_blocks_live_referrers_unless_forced() {
    let fixture = TestDb::start().await;
    let db = fixture.db();
    let shard = TestSrcstore::start(db).await;
    register_other_shards(db).await;
    let service = source_service(db, &shard);
    let project = "Delete:Target".parse().expect("target project");
    let external = "Delete:External".parse().expect("referring project");
    let target = "target".parse().expect("target package");
    let dependent = "blocked-referrer".parse().expect("referring package");
    let author: Login = "author".parse().expect("metadata author");
    let deleter: Login = "deleter".parse().expect("deleting user");
    create_projects(service.as_ref(), [&project, &external], &author).await;
    let (target_id, target_xml) = seed_package(
        service.as_ref(),
        &project,
        &target,
        &PackageMetaSpec::default(),
        &author,
    )
    .await;
    let spec = referring_meta(&project, &target);

    let cross = seed_package(service.as_ref(), &external, &dependent, &spec, &author).await;
    assert_blocked(
        db,
        service.as_ref(),
        &project,
        &target,
        (&external, &dependent),
        &deleter,
    )
    .await;
    service
        .delete_package(&external, &dependent)
        .await
        .expect("archive external referrer");

    // The archived external referrer cannot account for this refusal.
    let same = seed_package(service.as_ref(), &project, &dependent, &spec, &author).await;
    assert_blocked(
        db,
        service.as_ref(),
        &project,
        &target,
        (&project, &dependent),
        &deleter,
    )
    .await;
    service
        .undelete_package(&external, &dependent)
        .await
        .expect("restore external referrer");
    for owner in [&external, &project] {
        assert_eq!(
            service
                .package_meta(owner, &dependent)
                .await
                .expect("read referrer after refusal"),
            spec
        );
    }

    let before = event_head(db).await;
    service
        .delete_package_checked(
            &project,
            &target,
            checked_options(&deleter, DeleteMode::Force),
            &Renderer,
        )
        .await
        .expect("force-delete package with both kinds of live referrer");
    let mut detached = spec;
    detached.fields.devel_package = None;
    for (owner, (id, xml)) in [(&external, cross), (&project, same)] {
        assert_eq!(
            service
                .package_meta(owner, &dependent)
                .await
                .expect("read detached referrer"),
            detached
        );
        let rendered = format!("{owner}/{dependent}:{detached:?}");
        assert_history(
            db,
            id,
            &[
                original_snapshot(&xml, &author),
                (
                    2,
                    rendered.as_bytes(),
                    deleter.as_str(),
                    Some("  delete audit  "),
                    None,
                ),
            ],
        )
        .await;
    }
    let missing = service
        .package_meta(&project, &target)
        .await
        .expect_err("target should be archived");
    assert_eq!(missing.code, "unknown_package");
    assert_history(
        db,
        target_id,
        &[
            original_snapshot(&target_xml, &author),
            (
                2,
                target_xml.as_bytes(),
                deleter.as_str(),
                Some("  delete audit  "),
                None,
            ),
        ],
    )
    .await;
    assert_events(
        db,
        before,
        &[
            (external.as_str(), dependent.as_str(), "meta"),
            (project.as_str(), dependent.as_str(), "meta"),
            (project.as_str(), target.as_str(), "deleted"),
        ],
    )
    .await;

    drop(service);
    drop(shard);
    fixture.close().await;
}

#[tokio::test]
async fn checked_package_delete_ignores_archived_referrers_and_clears_them_on_restore() {
    let fixture = TestDb::start().await;
    let db = fixture.db();
    let shard = TestSrcstore::start(db).await;
    register_other_shards(db).await;
    let service = source_service(db, &shard);
    let project = "Delete:Target".parse().expect("target project");
    let archive = "Delete:Archive".parse().expect("archived project");
    let target = "target".parse().expect("target package");
    let dependent = "dependent".parse().expect("referring package");
    let user: Login = "tester".parse().expect("user");
    create_projects(service.as_ref(), [&project, &archive], &user).await;
    let (target_id, target_xml) = seed_package(
        service.as_ref(),
        &project,
        &target,
        &PackageMetaSpec::default(),
        &user,
    )
    .await;
    let spec = referring_meta(&project, &target);
    let archived_package = seed_package(service.as_ref(), &project, &dependent, &spec, &user).await;
    let archived_project = seed_package(service.as_ref(), &archive, &dependent, &spec, &user).await;
    service
        .delete_package(&project, &dependent)
        .await
        .expect("archive package alone");
    service
        .delete_project(&archive)
        .await
        .expect("archive project and its referrer");

    let before = event_head(db).await;
    service
        .delete_package_checked(
            &project,
            &target,
            DeleteOptions {
                comment: None,
                ..checked_options(&user, DeleteMode::Normal)
            },
            &Renderer,
        )
        .await
        .expect("ordinary delete with no live referrer");
    assert_events(
        db,
        before,
        &[(project.as_str(), target.as_str(), "deleted")],
    )
    .await;
    assert_history(
        db,
        target_id,
        &[
            original_snapshot(&target_xml, &user),
            (2, target_xml.as_bytes(), user.as_str(), None, None),
        ],
    )
    .await;

    // Restore the referrers while the target is still archived.
    service
        .undelete_package(&project, &dependent)
        .await
        .expect("restore independently archived referrer");
    service
        .undelete_project(&archive)
        .await
        .expect("restore project and its referrer");
    let mut detached = spec;
    detached.fields.devel_package = None;
    for (owner, (id, xml)) in [(&project, archived_package), (&archive, archived_project)] {
        assert_eq!(
            service
                .package_meta(owner, &dependent)
                .await
                .expect("read restored referrer"),
            detached
        );
        assert_history(db, id, &[original_snapshot(&xml, &user)]).await;
    }
    service
        .undelete_package(&project, &target)
        .await
        .expect("restore normally deleted target");
    let live = service
        .list_packages(&project, Visibility::Live)
        .await
        .expect("list restored packages");
    assert_eq!(
        live.iter()
            .find(|row| row.name == target)
            .expect("restored target")
            .id,
        target_id
    );

    drop(service);
    drop(shard);
    fixture.close().await;
}

#[tokio::test]
async fn checked_package_delete_reports_missing_live_targets_in_both_modes() {
    let fixture = TestDb::start().await;
    let db = fixture.db();
    let shard = TestSrcstore::start(db).await;
    register_other_shards(db).await;
    let service = source_service(db, &shard);
    let project = "Delete:Target".parse().expect("live project");
    let absent_project = "Delete:Missing".parse().expect("missing project");
    let absent_package = "missing".parse().expect("missing package");
    let archived = "archived".parse().expect("archived package");
    let user: Login = "tester".parse().expect("user");
    create_projects(service.as_ref(), [&project], &user).await;
    seed_package(
        service.as_ref(),
        &project,
        &archived,
        &PackageMetaSpec::default(),
        &user,
    )
    .await;
    service
        .delete_package(&project, &archived)
        .await
        .expect("archive package");

    let before = event_head(db).await;
    for (owner, package, code) in [
        (&absent_project, &archived, "unknown_project"),
        (&project, &absent_package, "unknown_package"),
        (&project, &archived, "unknown_package"),
    ] {
        for mode in [DeleteMode::Normal, DeleteMode::Force] {
            let error = service
                .delete_package_checked(owner, package, checked_options(&user, mode), &Renderer)
                .await
                .expect_err("checked delete must only target live packages");
            assert_eq!(error.kind, SourceErrorKind::NotFound);
            assert_eq!(error.code, code, "{owner}/{package}");
        }
    }
    assert_events(db, before, &[]).await;

    drop(service);
    drop(shard);
    fixture.close().await;
}

async fn create_projects<const N: usize>(
    service: &dyn SourceService,
    projects: [&ProjectName; N],
    user: &Login,
) {
    for project in projects {
        let xml = format!("<project name=\"{project}\"/>");
        service
            .create_project(
                project,
                meta_update(&ProjectMetaSpec::default(), xml.as_bytes(), user),
            )
            .await
            .expect("create fixture project");
    }
}

fn referring_meta(project: &ProjectName, package: &PackageName) -> PackageMetaSpec {
    let mut spec = PackageMetaSpec {
        fields: PackageFields {
            title: "Keep this title".to_owned(),
            devel_package: Some(DevelopmentPackage {
                project: project.clone(),
                package: package.clone(),
            }),
            ..PackageFields::default()
        },
        ..PackageMetaSpec::default()
    };
    spec.children.flags.push(FlagSpec {
        kind: FlagKind::Build,
        state: FlagState::Disable,
        repository: None,
        arch: None,
    });
    spec
}

async fn seed_package(
    service: &dyn SourceService,
    project: &ProjectName,
    package: &PackageName,
    spec: &PackageMetaSpec,
    user: &Login,
) -> (i64, String) {
    let xml = Renderer
        .package(project, package, spec)
        .expect("render initial snapshot");
    let row = service
        .create_package(project, package, meta_update(spec, xml.as_bytes(), user))
        .await
        .expect("create fixture package");
    (row.id, xml)
}

async fn assert_blocked(
    db: &Db,
    service: &dyn SourceService,
    project: &ProjectName,
    target: &PackageName,
    (referrer_project, referrer_package): (&ProjectName, &PackageName),
    user: &Login,
) {
    let before = event_head(db).await;
    let error = service
        .delete_package_checked(
            project,
            target,
            checked_options(user, DeleteMode::Normal),
            &Renderer,
        )
        .await
        .expect_err("live development referrer should block normal deletion");
    assert_eq!(error.kind, SourceErrorKind::BadRequest);
    assert_eq!(error.code, "delete_error");
    assert!(
        !error.summary.contains(referrer_package.as_str()),
        "referrer package leaked in {:?}",
        error.summary,
    );
    if referrer_project != project {
        assert!(
            !error.summary.contains(referrer_project.as_str()),
            "referrer project leaked in {:?}",
            error.summary,
        );
    }
    assert_events(db, before, &[]).await;
}

type Snapshot<'a> = (i64, &'a [u8], &'a str, Option<&'a str>, Option<i64>);

fn original_snapshot<'a>(xml: &'a str, user: &'a Login) -> Snapshot<'a> {
    (
        1,
        xml.as_bytes(),
        user.as_str(),
        Some("write metadata"),
        Some(43),
    )
}

async fn assert_history(db: &Db, package: i64, expected: &[Snapshot<'_>]) {
    type Row = (i64, Vec<u8>, String, Option<String>, Option<i64>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT r.rev, f.content, r.user_login, r.comment, r.requestid FROM meta_revisions r
         JOIN meta_revision_files f ON f.meta_revision_id = r.id
         WHERE r.package_id = $1 ORDER BY r.rev",
    )
    .bind(package)
    .fetch_all(db.pool())
    .await
    .expect("read package metadata history");
    let actual: Vec<_> = rows
        .iter()
        .map(|(rev, xml, user, comment, request)| {
            (
                *rev,
                xml.as_slice(),
                user.as_str(),
                comment.as_deref(),
                *request,
            )
        })
        .collect();
    assert_eq!(
        actual, expected,
        "metadata history for package ID {package}"
    );
}

async fn event_head(db: &Db) -> i64 {
    sqlx::query_scalar("SELECT COALESCE(MAX(id), 0) FROM events")
        .fetch_one(db.pool())
        .await
        .expect("read event head")
}

async fn assert_events(db: &Db, after: i64, expected: &[(&str, &str, &str)]) {
    let rows: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT kind, payload ->> 'project', payload ->> 'package', payload ->> 'change'
         FROM events WHERE id > $1 ORDER BY id",
    )
    .bind(after)
    .fetch_all(db.pool())
    .await
    .expect("read deletion events");
    let actual: Vec<_> = rows
        .iter()
        .map(|(kind, project, package, change)| {
            assert_eq!(kind, "source.changed");
            (project.as_str(), package.as_str(), change.as_str())
        })
        .collect();
    assert_eq!(actual, expected);
}
