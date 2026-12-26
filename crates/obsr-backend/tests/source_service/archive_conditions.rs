use obsr_backend::source::collaboration::{
    CollaborationAccess, CollaborationCandidate, CopyOptions, MutationPreview, SourcePackage,
};
use obsr_backend::source::{
    MetaVersion, PackageArchiveCondition, PackageArchivePreview, ProjectArchiveCondition,
    ProjectArchivePreview, ServiceAccess, SourceFuture,
};
use obsr_db::source::meta::RepositoryPathKind::Path;
use obsr_db::source::packages::DevelopmentPackage;
use obsr_db::source::projects::ProjectLinkSpec;

use super::projects::{
    assert_changes, checkpoint, create_package, create_project, event, path, project_meta,
    put_project, repository, setup,
};
use super::*;

#[tokio::test]
async fn project_condition_rejects_metadata_changes_and_same_name_recreation() {
    let (fixture, shard, service) = setup().await;
    let db = fixture.db();
    let project: ProjectName = "Archive:OriginalProject".parse().unwrap();
    let author = "author".parse().unwrap();
    let deleter = "deleter".parse().unwrap();
    let plain = ProjectMetaSpec::default();
    let original_id = create_project(service.as_ref(), &project, &plain, &author).await;

    let before = checkpoint(db).await;
    let preview = project_preview(service.as_ref(), &project).await;
    assert_eq!(preview.id, original_id);
    assert_eq!(preview.name, project);
    assert_eq!(
        preview.meta,
        MetaVersion::of(&Renderer.project(&project, &plain).unwrap())
    );
    let condition = project_condition(preview);
    assert_changes(db, before, &[], &[]).await;

    let mut revised = plain.clone();
    revised.fields.title = "revised project title".to_owned();
    put_project(service.as_ref(), &project, &revised, &author).await;

    let before = checkpoint(db).await;
    let error = service
        .delete_project_if_unchanged(
            &project,
            &condition,
            checked_options(&deleter, DeleteMode::Force),
            &Renderer,
        )
        .await
        .expect_err("force cannot bypass a stale project metadata version");
    assert_stale(&error);
    assert_eq!(service.project_meta(&project).await.unwrap(), revised);
    assert_changes(db, before, &[], &[]).await;

    service.delete_project(&project).await.unwrap();
    let replacement_id = create_project(service.as_ref(), &project, &plain, &author).await;
    assert_ne!(replacement_id, original_id);
    let before = checkpoint(db).await;
    let error = service
        .delete_project_if_unchanged(
            &project,
            &condition,
            checked_options(&deleter, DeleteMode::Normal),
            &Renderer,
        )
        .await
        .expect_err("matching name and initial metadata cannot authorize a new project ID");
    assert_stale(&error);
    let replacement = project_preview(service.as_ref(), &project).await;
    assert_eq!(replacement.id, replacement_id);
    assert_eq!(replacement.meta, condition.meta);
    assert_eq!(replacement.impact, condition.impact);
    assert_changes(db, before, &[], &[]).await;

    drop(service);
    drop(shard);
    fixture.close().await;
}

#[tokio::test]
async fn project_condition_preserves_checked_force_semantics_for_live_repository_paths() {
    let (fixture, shard, service) = setup().await;
    let db = fixture.db();
    let project: ProjectName = "Archive:Origin".parse().unwrap();
    let consumer: ProjectName = "Archive:Consumer".parse().unwrap();
    let placeholder: ProjectName = "deleted".parse().unwrap();
    let author = "author".parse().unwrap();
    let deleter = "deleter".parse().unwrap();
    create_project(
        service.as_ref(),
        &project,
        &project_meta(vec![repository("base", vec![])]),
        &author,
    )
    .await;
    let condition = project_condition(project_preview(service.as_ref(), &project).await);
    let consumer_meta = project_meta(vec![repository(
        "build",
        vec![path(Path, project.as_str(), "base")],
    )]);
    create_project(service.as_ref(), &consumer, &consumer_meta, &author).await;

    let before = checkpoint(db).await;
    let error = service
        .delete_project_if_unchanged(
            &project,
            &condition,
            checked_options(&deleter, DeleteMode::Normal),
            &Renderer,
        )
        .await
        .expect_err("current conditions still require force for repository paths");
    assert_eq!(error.kind, SourceErrorKind::BadRequest);
    assert_eq!(error.code, "repo_dependency");
    assert_eq!(
        service.project_meta(&consumer).await.unwrap(),
        consumer_meta
    );
    assert_changes(db, before, &[], &[]).await;

    service
        .delete_project_if_unchanged(
            &project,
            &condition,
            checked_options(&deleter, DeleteMode::Force),
            &Renderer,
        )
        .await
        .expect("a current force condition allows detaching the live referrer");
    assert_eq!(
        service.project_meta(&consumer).await.unwrap(),
        project_meta(vec![repository(
            "build",
            vec![path(Path, "deleted", "deleted")],
        )])
    );
    assert_eq!(
        service.project_meta(&project).await.unwrap_err().code,
        "unknown_project"
    );
    assert_changes(
        db,
        before,
        &[
            event(consumer.as_str(), None, "meta"),
            event(placeholder.as_str(), None, "created"),
            event(project.as_str(), None, "deleted"),
        ],
        &[
            (consumer.as_str(), None, 2),
            (placeholder.as_str(), None, 1),
            (project.as_str(), None, 2),
        ],
    )
    .await;

    drop(service);
    drop(shard);
    fixture.close().await;
}

#[tokio::test]
async fn package_condition_guards_the_instance_and_metadata_but_uses_live_referrers() {
    let (fixture, shard, service) = setup().await;
    let db = fixture.db();
    let project: ProjectName = "Archive:PackageOwner".parse().unwrap();
    let package: PackageName = "original-target".parse().unwrap();
    let consumer: ProjectName = "Archive:PackageConsumer".parse().unwrap();
    let referrer: PackageName = "devel-referrer".parse().unwrap();
    let author = "author".parse().unwrap();
    let deleter = "deleter".parse().unwrap();
    let plain = PackageMetaSpec::default();
    let project_id = create_project(
        service.as_ref(),
        &project,
        &ProjectMetaSpec::default(),
        &author,
    )
    .await;
    let original_id = create_package(service.as_ref(), &project, &package, &plain, &author).await;

    let before = checkpoint(db).await;
    let preview = package_preview(service.as_ref(), &project, &package).await;
    assert_eq!(preview.project_id, project_id);
    assert_eq!(preview.project, project);
    assert_eq!(preview.id, original_id);
    assert_eq!(preview.name, package);
    assert_eq!(
        preview.meta,
        MetaVersion::of(&Renderer.package(&project, &package, &plain).unwrap())
    );
    let condition = package_condition(preview);
    assert_changes(db, before, &[], &[]).await;

    let mut revised = plain.clone();
    revised.fields.title = "revised package title".to_owned();
    service
        .put_package_meta(
            &project,
            &package,
            meta_update(&revised, b"<package/>", &author),
        )
        .await
        .unwrap();
    let before = checkpoint(db).await;
    let error = service
        .delete_package_if_unchanged(
            &project,
            &package,
            &condition,
            checked_options(&deleter, DeleteMode::Force),
            &Renderer,
        )
        .await
        .expect_err("force cannot bypass a stale package metadata version");
    assert_stale(&error);
    assert_eq!(
        service.package_meta(&project, &package).await.unwrap(),
        revised
    );
    assert_changes(db, before, &[], &[]).await;

    service.delete_package(&project, &package).await.unwrap();
    let replacement_id =
        create_package(service.as_ref(), &project, &package, &plain, &author).await;
    assert_ne!(replacement_id, original_id);
    let before = checkpoint(db).await;
    let error = service
        .delete_package_if_unchanged(
            &project,
            &package,
            &condition,
            checked_options(&deleter, DeleteMode::Normal),
            &Renderer,
        )
        .await
        .expect_err("matching name and initial metadata cannot authorize a new package ID");
    assert_stale(&error);
    let preview = package_preview(service.as_ref(), &project, &package).await;
    assert_eq!(preview.id, replacement_id);
    assert_eq!(preview.meta, condition.meta);
    let condition = package_condition(preview);
    assert_changes(db, before, &[], &[]).await;

    create_project(
        service.as_ref(),
        &consumer,
        &ProjectMetaSpec::default(),
        &author,
    )
    .await;
    let mut referring_meta = plain.clone();
    referring_meta.fields.devel_package = Some(DevelopmentPackage {
        project: project.clone(),
        package: package.clone(),
    });
    create_package(
        service.as_ref(),
        &consumer,
        &referrer,
        &referring_meta,
        &author,
    )
    .await;

    let before = checkpoint(db).await;
    let error = service
        .delete_package_if_unchanged(
            &project,
            &package,
            &condition,
            checked_options(&deleter, DeleteMode::Normal),
            &Renderer,
        )
        .await
        .expect_err("a live referrer added after preview still blocks normal deletion");
    assert_eq!(error.kind, SourceErrorKind::BadRequest);
    assert_eq!(error.code, "delete_error");
    assert_changes(db, before, &[], &[]).await;

    service
        .delete_package_if_unchanged(
            &project,
            &package,
            &condition,
            checked_options(&deleter, DeleteMode::Force),
            &Renderer,
        )
        .await
        .expect("force detaches the live referrer for a current package");
    assert_eq!(
        service.package_meta(&consumer, &referrer).await.unwrap(),
        plain
    );
    assert_eq!(
        service
            .package_meta(&project, &package)
            .await
            .unwrap_err()
            .code,
        "unknown_package"
    );
    assert_changes(
        db,
        before,
        &[
            event(consumer.as_str(), Some(referrer.as_str()), "meta"),
            event(project.as_str(), Some(package.as_str()), "deleted"),
        ],
        &[
            (consumer.as_str(), Some(referrer.as_str()), 2),
            (project.as_str(), Some(package.as_str()), 2),
        ],
    )
    .await;

    drop(service);
    drop(shard);
    fixture.close().await;
}

#[tokio::test]
async fn empty_condition_guards_identity_and_meta_before_checking_live_membership() {
    let (fixture, shard, service) = setup().await;
    let db = fixture.db();
    let project: ProjectName = "Archive:EmptyTarget".parse().unwrap();
    let package: PackageName = "local-member".parse().unwrap();
    let author = "author".parse().unwrap();
    let plain = ProjectMetaSpec::default();
    create_project(service.as_ref(), &project, &plain, &author).await;
    let condition = project_condition(project_preview(service.as_ref(), &project).await);

    service.delete_project(&project).await.unwrap();
    let replacement_id = create_project(service.as_ref(), &project, &plain, &author).await;
    assert_ne!(replacement_id, condition.id);

    let before = checkpoint(db).await;
    let error = service
        .delete_empty_project_if_unchanged(&project, &condition, &Renderer)
        .await
        .expect_err("a same-name empty replacement is not the authorized instance");
    assert_stale(&error);
    let preview = project_preview(service.as_ref(), &project).await;
    assert_eq!(preview.id, replacement_id);
    let condition = project_condition(preview);
    assert_changes(db, before, &[], &[]).await;

    let mut revised = plain;
    revised.fields.title = "new metadata on empty project".to_owned();
    put_project(service.as_ref(), &project, &revised, &author).await;
    create_package(
        service.as_ref(),
        &project,
        &package,
        &PackageMetaSpec::default(),
        &author,
    )
    .await;

    let before = checkpoint(db).await;
    let error = service
        .delete_empty_project_if_unchanged(&project, &condition, &Renderer)
        .await
        .expect_err("stale metadata takes precedence over the nonempty guard");
    assert_stale(&error);
    assert_changes(db, before, &[], &[]).await;

    service.delete_package(&project, &package).await.unwrap();
    let preview = project_preview(service.as_ref(), &project).await;
    assert!(preview.packages.is_empty());
    let condition = project_condition(preview);
    service.undelete_package(&project, &package).await.unwrap();

    let before = checkpoint(db).await;
    let error = service
        .delete_empty_project_if_unchanged(&project, &condition, &Renderer)
        .await
        .expect_err("a member restored after preview makes the current project nonempty");
    assert_eq!(error.kind, SourceErrorKind::Conflict);
    assert_eq!(error.code, "project_not_empty");
    assert_changes(db, before, &[], &[]).await;

    let nonempty = project_condition(project_preview(service.as_ref(), &project).await);
    assert_ne!(nonempty.impact, condition.impact);
    service.delete_package(&project, &package).await.unwrap();
    let before = checkpoint(db).await;
    service
        .delete_empty_project_if_unchanged(&project, &nonempty, &Renderer)
        .await
        .expect("empty archival uses current membership, not the preview impact");
    assert_eq!(
        service.project_meta(&project).await.unwrap_err().code,
        "unknown_project"
    );
    assert_changes(db, before, &[event(project.as_str(), None, "deleted")], &[]).await;

    drop(service);
    drop(shard);
    fixture.close().await;
}

#[tokio::test]
async fn project_condition_tracks_created_restored_and_same_name_copied_members() {
    let (fixture, shard, service) = setup().await;
    let db = fixture.db();
    let project: ProjectName = "Archive:MemberTarget".parse().unwrap();
    let base: ProjectName = "Archive:Base".parse().unwrap();
    let source: PackageName = "source-member".parse().unwrap();
    let missing: PackageName = "a-created".parse().unwrap();
    let restored: PackageName = "m-restored".parse().unwrap();
    let anchor: PackageName = "z-anchor".parse().unwrap();
    let author = "author".parse().unwrap();
    let deleter = "deleter".parse().unwrap();
    let plain = PackageMetaSpec::default();

    create_project(
        service.as_ref(),
        &base,
        &ProjectMetaSpec::default(),
        &author,
    )
    .await;
    create_package(service.as_ref(), &base, &source, &plain, &author).await;
    let file = "fixture.txt".parse().unwrap();
    service
        .upload_file(
            &base,
            &source,
            upload(&file, UploadTarget::Commit, commit(&author)),
            body([FILE]),
        )
        .await
        .unwrap();
    create_project(
        service.as_ref(),
        &project,
        &ProjectMetaSpec {
            links: vec![ProjectLinkSpec {
                project: base.clone(),
                vrevmode: Default::default(),
            }],
            ..Default::default()
        },
        &author,
    )
    .await;
    let anchor_id = create_package(service.as_ref(), &project, &anchor, &plain, &author).await;
    let restored_id = create_package(service.as_ref(), &project, &restored, &plain, &author).await;
    service.delete_package(&project, &restored).await.unwrap();
    let preview = project_preview(service.as_ref(), &project).await;
    assert_members(&preview, &[(anchor_id, &anchor)]);
    let condition = project_condition(preview);

    let created_id = create_package(service.as_ref(), &project, &missing, &plain, &author).await;
    assert_stale_membership(db, service.as_ref(), &project, &condition, &deleter).await;
    let preview = project_preview(service.as_ref(), &project).await;
    assert_members(&preview, &[(anchor_id, &anchor), (created_id, &missing)]);
    let condition = project_condition(preview);

    service.undelete_package(&project, &restored).await.unwrap();
    assert_stale_membership(db, service.as_ref(), &project, &condition, &deleter).await;
    let preview = project_preview(service.as_ref(), &project).await;
    assert_members(
        &preview,
        &[
            (anchor_id, &anchor),
            (restored_id, &restored),
            (created_id, &missing),
        ],
    );
    let condition = project_condition(preview);

    service.delete_package(&project, &missing).await.unwrap();
    service
        .copy_sources(
            CopyOptions {
                source: SourcePackage {
                    project: base,
                    package: source,
                },
                target: SourcePackage {
                    project: project.clone(),
                    package: missing.clone(),
                },
                orev: None,
                olinkrev: None,
                expand: false,
                keeplink: false,
            },
            commit(&author),
            &Renderer,
            &AllowCopy,
        )
        .await
        .expect("copy creates a new package under the archived member's name");

    assert_stale_membership(db, service.as_ref(), &project, &condition, &deleter).await;
    let preview = project_preview(service.as_ref(), &project).await;
    assert_eq!(preview.id, condition.id);
    assert_eq!(preview.meta, condition.meta);
    let [_, _, replacement] = preview.packages.as_slice() else {
        panic!("expected the same three member names after copying");
    };
    assert_ne!(replacement.id, created_id);
    assert_members(
        &preview,
        &[
            (anchor_id, &anchor),
            (restored_id, &restored),
            (replacement.id, &missing),
        ],
    );

    let before = checkpoint(db).await;
    service
        .delete_project_if_unchanged(
            &project,
            &project_condition(preview),
            checked_options(&deleter, DeleteMode::Normal),
            &Renderer,
        )
        .await
        .expect("a refreshed project condition allows normal archival");
    assert_eq!(
        service.project_meta(&project).await.unwrap_err().code,
        "unknown_project"
    );
    assert_changes(
        db,
        before,
        &[event(project.as_str(), None, "deleted")],
        &[(project.as_str(), None, 2)],
    )
    .await;

    drop(service);
    drop(shard);
    fixture.close().await;
}

async fn project_preview(
    service: &dyn SourceService,
    project: &ProjectName,
) -> ProjectArchivePreview {
    service
        .preview_project_archive(project, &Renderer)
        .await
        .expect("preview the live project")
}

async fn package_preview(
    service: &dyn SourceService,
    project: &ProjectName,
    package: &PackageName,
) -> PackageArchivePreview {
    service
        .preview_package_archive(project, package, &Renderer)
        .await
        .expect("preview the live package")
}

fn project_condition(preview: ProjectArchivePreview) -> ProjectArchiveCondition {
    ProjectArchiveCondition {
        id: preview.id,
        meta: preview.meta,
        impact: preview.impact,
    }
}

fn package_condition(preview: PackageArchivePreview) -> PackageArchiveCondition {
    PackageArchiveCondition {
        project_id: preview.project_id,
        id: preview.id,
        meta: preview.meta,
    }
}

fn assert_stale(error: &SourceServiceError) {
    assert_eq!(error.kind, SourceErrorKind::Conflict);
    assert_eq!(error.code, "archive_target_changed");
    assert_eq!(error.summary, "Archive target changed since confirmation");
}

fn assert_members(preview: &ProjectArchivePreview, expected: &[(i64, &PackageName)]) {
    assert_eq!(preview.packages.len(), expected.len());
    for (actual, &(id, name)) in preview.packages.iter().zip(expected) {
        assert_eq!((actual.id, &actual.name), (id, name));
    }
}

async fn assert_stale_membership(
    db: &Db,
    service: &dyn SourceService,
    project: &ProjectName,
    condition: &ProjectArchiveCondition,
    deleter: &Login,
) {
    let before = checkpoint(db).await;
    let error = service
        .delete_project_if_unchanged(
            project,
            condition,
            checked_options(deleter, DeleteMode::Force),
            &Renderer,
        )
        .await
        .expect_err("changes in live package identity invalidate a project condition");
    assert_stale(&error);
    assert_changes(db, before, &[], &[]).await;
}

struct AllowCopy;

impl ServiceAccess for AllowCopy {
    fn check<'a>(
        &'a self,
        _project: &'a ProjectName,
        _package: Option<&'a PackageName>,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

impl CollaborationAccess for AllowCopy {
    fn check_target<'a>(&'a self, _target: &'a MutationPreview) -> SourceFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn check_candidate<'a>(
        &'a self,
        _candidate: &'a CollaborationCandidate<'_>,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}
