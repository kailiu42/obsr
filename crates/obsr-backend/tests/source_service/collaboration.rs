use obsr_backend::source::collaboration::{
    BranchOptions, CollaborationAccess, CollaborationCandidate, CopyOptions, DiffOptions,
    MutationPreview, ReadObservation, SourcePackage,
};
use obsr_backend::source::{ServiceAccess, SourceFuture};
use obsr_db::auth::users::{OidcIdentity, PgUsers, UserProfile, UserRepository};
use obsr_db::source::attributes::PgAttributes;
use obsr_db::source::meta::{PersonSpec, RepositoryPathKind};
use obsr_db::source::meta_revisions::MetaOwner;
use obsr_db::source::packages::DevelopmentPackage;
use obsr_db::source::project_services::NewProjectService;
use obsr_db::source::projects::{PgProjects, ProjectLinkSpec, ProjectRepository};
use obsr_model::scm::ScmUrl;
use obsr_model::types::{LocalRole, ProjectKind};
use obsr_model::xml::attribute::{Attribute, Attributes, Definition, Namespace};

use super::projects::{path, project_meta, repository};
use super::*;

#[path = "branch_policy.rs"]
mod branch_policy;
#[path = "collaboration_aggregate.rs"]
mod collaboration_aggregate;
#[path = "pure.rs"]
mod pure;

const EARLY: &[u8] = b"early content\n";
const LATE: &[u8] = b"later content\n";
const SERVICE: &[u8] = br#"<services><service name="set_version" mode="buildtime"/></services>"#;
const SERVER_DOWNLOAD: &[u8] =
    br#"<services><service name="download_files" mode="serveronly"/></services>"#;

#[tokio::test]
async fn branch_and_copy_do_not_adopt_a_package_scm_source() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let source = address("Origin", "pkg");
    let copy_target = address("Destination", "copy");
    f.project(&source.project, &ProjectMetaSpec::default())
        .await?;
    f.project(&copy_target.project, &ProjectMetaSpec::default())
        .await?;
    f.package(&source, &PackageMetaSpec::default()).await?;
    f.put(&source, "file.txt", EARLY, UploadTarget::Commit)
        .await?;
    let url = ScmUrl::parse("https://example.invalid/source#main")?;
    let source_id = f.package_id(&source).await?;
    let mut tx = f.db.db().pool().begin().await?;
    let mut spec = PgPackages.load_meta(&mut tx, source_id).await?;
    spec.scmsync = Some(url.clone());
    PgPackages.replace_meta(&mut tx, source_id, &spec).await?;
    tx.commit().await?;

    let branched = f
        .service
        .branch_sources(branch(&source), commit(&f.user), &Renderer, &Gate::Allow)
        .await?;
    f.service
        .copy_sources(
            copy(&source, &copy_target),
            commit(&f.user),
            &Renderer,
            &Gate::Allow,
        )
        .await?;

    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT package_id, url FROM scm_sources WHERE package_id = ANY($1) ORDER BY package_id",
    )
    .bind(
        &[
            source_id,
            f.package_id(&branched.target).await?,
            f.package_id(&copy_target).await?,
        ][..],
    )
    .fetch_all(f.db.db().pool())
    .await?;
    assert_eq!(rows, [(source_id, url.as_str().to_owned())]);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn copy_pins_requested_source_revision() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let source = address("Origin", "pkg");
    let target = address("Destination", "copy");
    f.project(&source.project, &ProjectMetaSpec::default())
        .await?;
    f.project(&target.project, &ProjectMetaSpec::default())
        .await?;
    f.package(&source, &PackageMetaSpec::default()).await?;
    f.put(&source, "file.txt", EARLY, UploadTarget::Commit)
        .await?;
    let source_history = f.service.history(&source.project, &source.package).await?;
    let copied = f
        .service
        .copy_sources(
            CopyOptions {
                orev: Some("1".parse()?),
                ..copy(&source, &target)
            },
            commit(&f.user),
            &Renderer,
            &Gate::AdvanceSourceOnTargetCheck(&f),
        )
        .await?;
    assert_eq!(copied.srcmd5, source_history.revisions[0].srcmd5);
    assert_eq!(copied.user, f.user);
    assert_eq!(copied.request_id, Some(42));
    assert_eq!(
        f.service
            .history(&target.project, &target.package)
            .await?
            .revisions,
        [copied]
    );
    assert_eq!(
        f.read(&target, "file.txt", &ReadOptions::default()).await?,
        EARLY
    );
    assert_eq!(
        f.read(&source, "file.txt", &ReadOptions::default()).await?,
        LATE
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn branch_reexpands_links_and_publishes_target_metadata() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let upstream = address("Origin", "upstream");
    let linked = address("Origin", "linked");
    f.project(
        &upstream.project,
        &project_meta(vec![repository("standard", vec![])]),
    )
    .await?;
    f.package(&upstream, &PackageMetaSpec::default()).await?;
    f.package(
        &linked,
        &PackageMetaSpec {
            fields: PackageFields {
                title: "Linked sources".into(),
                ..PackageFields::default()
            },
            ..PackageMetaSpec::default()
        },
    )
    .await?;
    f.put(&upstream, "file.txt", EARLY, UploadTarget::Commit)
        .await?;
    f.put(
        &linked,
        "_link",
        br#"<link package="upstream"/>"#,
        UploadTarget::Commit,
    )
    .await?;

    let branched = f
        .service
        .branch_sources(branch(&linked), commit(&f.user), &Renderer, &Gate::Allow)
        .await?;
    assert_eq!(branched.source, linked);
    assert_eq!(
        branched.target,
        address("home:owner:branches:Origin", "linked")
    );
    let target = &branched.target;
    assert_eq!(
        f.service
            .history(&target.project, &target.package)
            .await?
            .revisions,
        [branched.revision]
    );
    let meta = f.service.project_meta(&target.project).await?;
    assert_eq!(
        meta.children.people,
        [PersonSpec {
            login: f.user.clone(),
            role: LocalRole::Maintainer,
        }]
    );
    assert_eq!(
        meta.children.repositories,
        [repository(
            "standard",
            vec![path(RepositoryPathKind::Path, "Origin", "standard")]
        )]
    );
    assert_eq!(
        f.service
            .package_meta(&target.project, &target.package)
            .await?
            .fields
            .title,
        "Linked sources"
    );
    let raw = f.read(target, "_link", &ReadOptions::default()).await?;
    let link: obsr_model::xml::Link = obsr_model::xml::from_str(std::str::from_utf8(&raw)?)?;
    assert_eq!(link.project.as_ref(), Some(&linked.project));
    assert_eq!(
        link.package.as_ref().map(|name| name.as_str()),
        Some("linked")
    );
    assert!(link.rev.is_none(), "an unpinned branch follows its source");
    assert_eq!(
        f.read(target, "file.txt", &ReadOptions::default()).await?,
        EARLY
    );

    let expanded = ReadOptions {
        expand: true,
        ..ReadOptions::default()
    };
    assert_eq!(f.read(target, "file.txt", &expanded).await?, EARLY);
    f.put(target, "local.txt", b"branch only\n", UploadTarget::Commit)
        .await?;
    f.put(&upstream, "file.txt", LATE, UploadTarget::Commit)
        .await?;
    assert_eq!(f.read(target, "file.txt", &expanded).await?, LATE);
    assert_eq!(
        f.read(target, "local.txt", &expanded).await?,
        b"branch only\n"
    );
    f.service
        .copy_sources(
            CopyOptions {
                orev: Some("1".parse()?),
                keeplink: true,
                ..copy(&upstream, target)
            },
            commit(&f.user),
            &Renderer,
            &Gate::Allow,
        )
        .await?;
    let raw = f.read(target, "_link", &ReadOptions::default()).await?;
    let kept: obsr_model::xml::Link = obsr_model::xml::from_str(std::str::from_utf8(&raw)?)?;
    assert_eq!(kept.project, link.project);
    assert_eq!(kept.package, link.package);
    assert_ne!(kept.baserev, link.baserev);
    assert_eq!(f.read(target, "file.txt", &expanded).await?, EARLY);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn collaboration_rejects_a_floating_link_change_after_approval() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let upstream = address("Origin", "upstream");
    let linked = address("Origin", "linked");
    let target = address("Destination", "copy");
    for project in [&linked.project, &target.project] {
        f.project(project, &ProjectMetaSpec::default()).await?;
    }
    for package in [&upstream, &linked] {
        f.package(package, &PackageMetaSpec::default()).await?;
    }
    f.put(&upstream, "file.txt", EARLY, UploadTarget::Commit)
        .await?;
    f.put(
        &linked,
        "_link",
        br#"<link package="upstream"/>"#,
        UploadTarget::Commit,
    )
    .await?;
    let error = f
        .service
        .copy_sources(
            CopyOptions {
                expand: true,
                ..copy(&linked, &target)
            },
            commit(&f.user),
            &Renderer,
            &Gate::AdvanceLinkTarget(&f, &upstream),
        )
        .await
        .expect_err("the authorized expansion no longer matches the floating link");
    assert_eq!(
        (error.kind, error.code.as_str()),
        (SourceErrorKind::Conflict, "stale_revision")
    );
    assert!(
        f.service
            .list_packages(&target.project, Visibility::Live)
            .await?
            .is_empty()
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn collaboration_denies_source_and_target_before_writing() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let upstream = address("Origin", "upstream");
    let linked = address("Origin", "linked");
    let copy_target = address("Destination", "copy");
    for project in [&upstream.project, &copy_target.project] {
        f.project(project, &ProjectMetaSpec::default()).await?;
    }
    for package in [&upstream, &linked] {
        f.package(package, &PackageMetaSpec::default()).await?;
    }
    f.put(&upstream, "file.txt", EARLY, UploadTarget::Commit)
        .await?;
    f.put(
        &linked,
        "_link",
        br#"<link package="upstream"/>"#,
        UploadTarget::Commit,
    )
    .await?;

    let denied = f
        .service
        .branch_sources(
            branch(&linked),
            commit(&f.user),
            &Renderer,
            &Gate::DenyRead(&upstream),
        )
        .await
        .expect_err("branch must authorize the real link dependency");
    assert_eq!(
        (denied.kind, denied.code.as_str()),
        (SourceErrorKind::Forbidden, "source_denied")
    );
    let target = address("home:owner:branches:Origin", "linked");
    assert_eq!(
        f.service
            .project_meta(&target.project)
            .await
            .expect_err("branch project leaked")
            .kind,
        SourceErrorKind::NotFound
    );

    let denied = f
        .service
        .copy_sources(
            copy(&upstream, &copy_target),
            commit(&f.user),
            &Renderer,
            &Gate::DenyTarget,
        )
        .await
        .expect_err("copy must authorize creating the target package");
    assert_eq!(
        (denied.kind, denied.code.as_str()),
        (SourceErrorKind::Forbidden, "target_denied")
    );
    assert!(
        f.service
            .list_packages(&copy_target.project, Visibility::Live)
            .await?
            .is_empty()
    );

    let denied = f
        .service
        .diff_sources(
            DiffOptions {
                old_package: Some(upstream.package.clone()),
                ..diff(&linked)
            },
            &Gate::DenyRead(&upstream),
        )
        .await
        .expect_err("diff must not reveal the inaccessible old package");
    assert_eq!(
        (denied.kind, denied.code.as_str()),
        (SourceErrorKind::Forbidden, "source_denied")
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn copy_authorizes_the_real_source_and_target_before_a_revision_error() -> anyhow::Result<()>
{
    let f = Fixture::start().await?;
    let source = address("Origin", "pkg");
    let physical = address("Private", "pkg");
    let target = address("Destination", "copy");
    f.project(&physical.project, &ProjectMetaSpec::default())
        .await?;
    f.link_project(&source.project, &physical.project).await?;
    f.project(&target.project, &ProjectMetaSpec::default())
        .await?;
    f.package(&physical, &PackageMetaSpec::default()).await?;
    f.put(&physical, "file.txt", EARLY, UploadTarget::Commit)
        .await?;
    let physical_id = f.package_id(&physical).await?;
    let options = CopyOptions {
        orev: Some("99".parse()?),
        ..copy(&source, &target)
    };
    let snapshot = f.project_snapshot(&target.project).await?;
    for (gate, kind, code) in [
        (
            Gate::DenyObserved(&physical, physical_id, "99"),
            SourceErrorKind::Forbidden,
            "source_denied",
        ),
        (
            Gate::DenyTarget,
            SourceErrorKind::Forbidden,
            "target_denied",
        ),
        (Gate::Allow, SourceErrorKind::NotFound, "revision_not_found"),
    ] {
        let error = f
            .service
            .copy_sources(options.clone(), commit(&f.user), &Renderer, &gate)
            .await
            .expect_err("copy cannot select the requested revision");
        assert_eq!((error.kind, error.code.as_str()), (kind, code));
        assert!(!error.summary.contains(physical.project.as_str()));
        assert!(
            f.service
                .list_packages(&target.project, Visibility::Live)
                .await?
                .is_empty()
        );
        assert_eq!(f.project_snapshot(&target.project).await?, snapshot);
    }
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn branch_authorizes_intermediate_project_links_before_missingok_rejection()
-> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let source = address("Origin", "pkg");
    let physical = address("Private", "pkg");
    let middle = "Intermediate".parse()?;
    let target = address("Destination", "branch");
    f.project(&physical.project, &ProjectMetaSpec::default())
        .await?;
    f.package(&physical, &PackageMetaSpec::default()).await?;
    f.link_project(&middle, &physical.project).await?;
    f.link_project(&source.project, &middle).await?;
    let options = BranchOptions {
        missingok: true,
        ..branch_to(&source, &target)
    };
    let denied = f
        .service
        .branch_sources(
            options.clone(),
            commit(&f.user),
            &Renderer,
            &Gate::DenyProject(&middle),
        )
        .await
        .expect_err("a traversed project link must be authorized on failure");
    assert_eq!(
        (denied.kind, denied.code.as_str()),
        (SourceErrorKind::Forbidden, "source_denied")
    );
    let error = f
        .service
        .branch_sources(options, commit(&f.user), &Renderer, &Gate::Allow)
        .await
        .expect_err("missingok cannot branch a package provided by a project link");
    assert_eq!(
        (error.kind, error.code.as_str()),
        (SourceErrorKind::BadRequest, "not_missing")
    );
    assert_eq!(
        f.service
            .project_meta(&target.project)
            .await
            .expect_err("no target was created")
            .kind,
        SourceErrorKind::NotFound
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn branch_authorizes_update_project_before_reporting_unsupported_kind() -> anyhow::Result<()>
{
    let f = Fixture::start().await?;
    let source = address("Origin", "pkg");
    let target = address("Destination", "branch");
    let update = "PrivateUpdate".parse()?;
    f.project(&source.project, &ProjectMetaSpec::default())
        .await?;
    f.package(&source, &PackageMetaSpec::default()).await?;
    f.project(
        &update,
        &ProjectMetaSpec {
            fields: ProjectFields {
                kind: ProjectKind::Maintenance,
                ..ProjectFields::default()
            },
            ..ProjectMetaSpec::default()
        },
    )
    .await?;
    let mut tx = f.db.db().pool().begin().await?;
    let origin = PgProjects
        .get_by_name(&mut tx, &source.project)
        .await?
        .expect("origin project");
    PgAttributes
        .put_namespace(
            &mut tx,
            &Namespace {
                name: "OBS".into(),
                modifiable_by: vec![],
            },
        )
        .await?;
    PgAttributes
        .put_definition(
            &mut tx,
            &Definition {
                namespace: "OBS".into(),
                name: "UpdateProject".into(),
                description: None,
                defaults: None,
                allowed: None,
                count: None,
                issue_list: false,
                modifiable_by: vec![],
            },
        )
        .await?;
    PgAttributes
        .replace(
            &mut tx,
            MetaOwner::Project(origin.id),
            &Attributes {
                attributes: vec![Attribute {
                    namespace: "OBS".into(),
                    name: "UpdateProject".into(),
                    binary: None,
                    values: vec![update.to_string()],
                    issues: vec![],
                }],
            },
            &f.user,
        )
        .await?;
    tx.commit().await?;
    let options = branch_to(&source, &target);
    for (gate, kind, code) in [
        (
            Gate::DenyProject(&update),
            SourceErrorKind::Forbidden,
            "source_denied",
        ),
        (Gate::Allow, SourceErrorKind::BadRequest, "unsupported"),
    ] {
        let error = f
            .service
            .branch_sources(options.clone(), commit(&f.user), &Renderer, &gate)
            .await
            .expect_err("maintenance update projects cannot be branched");
        assert_eq!((error.kind, error.code.as_str()), (kind, code));
        assert!(!error.summary.contains(update.as_str()));
    }
    assert_eq!(
        f.service
            .project_meta(&target.project)
            .await
            .expect_err("no target was created")
            .kind,
        SourceErrorKind::NotFound
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn branch_authorizes_a_devel_redirect_and_its_target_before_failure() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let source = address("Origin", "pkg");
    let devel = address("PrivateDevelopment", "pkg");
    let target = address("Destination", "branch");
    f.project(&source.project, &ProjectMetaSpec::default())
        .await?;
    f.project(
        &devel.project,
        &ProjectMetaSpec {
            fields: ProjectFields {
                kind: ProjectKind::Maintenance,
                ..ProjectFields::default()
            },
            ..ProjectMetaSpec::default()
        },
    )
    .await?;
    f.project(&target.project, &ProjectMetaSpec::default())
        .await?;
    f.package(&devel, &PackageMetaSpec::default()).await?;
    f.package(
        &source,
        &PackageMetaSpec {
            fields: PackageFields {
                devel_package: Some(DevelopmentPackage {
                    project: devel.project.clone(),
                    package: devel.package.clone(),
                }),
                ..PackageFields::default()
            },
            ..PackageMetaSpec::default()
        },
    )
    .await?;
    let snapshot = f.project_snapshot(&target.project).await?;
    for (gate, code) in [
        (Gate::DenyRead(&devel), "source_denied"),
        (Gate::DenyTarget, "target_denied"),
        (Gate::Allow, "unsupported"),
    ] {
        let error = f
            .service
            .branch_sources(
                branch_to(&source, &target),
                commit(&f.user),
                &Renderer,
                &gate,
            )
            .await
            .expect_err("the development target's project kind prevents branching");
        assert_eq!(error.code, code);
        assert!(!error.summary.contains(devel.project.as_str()));
        assert!(
            f.service
                .list_packages(&target.project, Visibility::Live)
                .await?
                .is_empty()
        );
        assert_eq!(f.project_snapshot(&target.project).await?, snapshot);
    }
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn collaboration_authorizes_service_dependencies_before_reporting_prepare_error()
-> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let source = address("Origin", "pkg");
    let target = address("Destination", "copy");
    let inherited = address("Inherited", "copy");
    for project in [&source.project, &target.project, &inherited.project] {
        f.project(project, &ProjectMetaSpec::default()).await?;
    }
    f.package(&source, &PackageMetaSpec::default()).await?;
    f.package(&inherited, &PackageMetaSpec::default()).await?;
    f.put(&source, "file.txt", EARLY, UploadTarget::Commit)
        .await?;
    f.project_service(&inherited.project, SERVER_DOWNLOAD)
        .await?;
    f.project_service(
        &target.project,
        br#"<services><link project="Inherited"/></services>"#,
    )
    .await?;
    let snapshot = f.project_snapshot(&target.project).await?;
    for (gate, code) in [
        (Gate::DenyProject(&inherited.project), "source_denied"),
        (Gate::Allow, "invalid_service_plan"),
    ] {
        let error = f
            .service
            .copy_sources(copy(&source, &target), commit(&f.user), &Renderer, &gate)
            .await
            .expect_err("the inherited service needs configured download egress");
        assert_eq!(error.code, code);
        assert!(
            f.service
                .list_packages(&target.project, Visibility::Live)
                .await?
                .is_empty()
        );
        assert_eq!(f.project_snapshot(&target.project).await?, snapshot);
    }
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn collaboration_conflicts_on_upload_added_during_target_authorization() -> anyhow::Result<()>
{
    let f = Fixture::start().await?;
    let source = address("Origin", "pkg");
    let target = address("Destination", "branch");
    f.project(
        &source.project,
        &project_meta(vec![repository("standard", vec![])]),
    )
    .await?;
    f.project(&target.project, &ProjectMetaSpec::default())
        .await?;
    f.package(&source, &PackageMetaSpec::default()).await?;
    f.package(&target, &PackageMetaSpec::default()).await?;
    f.put(&source, "upstream.txt", EARLY, UploadTarget::Commit)
        .await?;
    f.put(&target, "target.txt", LATE, UploadTarget::Commit)
        .await?;
    let history = f.service.history(&target.project, &target.package).await?;
    let metadata = f.project_snapshot(&target.project).await?;

    let error = f
        .service
        .branch_sources(
            BranchOptions {
                force: true,
                add_repositories: true,
                ..branch_to(&source, &target)
            },
            commit(&f.user),
            &Renderer,
            &Gate::UploadOnTarget(&f),
        )
        .await
        .expect_err("branch must not overwrite uploads made after its preview");
    assert_eq!(error.kind, SourceErrorKind::Conflict);
    assert_eq!(
        f.service.history(&target.project, &target.package).await?,
        history
    );
    assert_eq!(f.project_snapshot(&target.project).await?, metadata);
    assert_eq!(
        f.service.project_meta(&target.project).await?,
        ProjectMetaSpec::default()
    );
    assert_eq!(
        f.read(&target, "upload.txt", &ReadOptions::default())
            .await?,
        b"pending upload\n"
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn collaboration_conflicts_on_inherited_service_change_without_partial_metadata()
-> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let source = address("Origin", "pkg");
    let target = address("Destination", "branch");
    let inherited = "Inherited".parse()?;
    f.project(
        &source.project,
        &project_meta(vec![repository("standard", vec![])]),
    )
    .await?;
    f.project(&target.project, &ProjectMetaSpec::default())
        .await?;
    f.project(&inherited, &ProjectMetaSpec::default()).await?;
    f.package(&source, &PackageMetaSpec::default()).await?;
    // A project-link service applies only if that project supplies the same package.
    f.package(
        &SourcePackage {
            project: inherited.clone(),
            package: target.package.clone(),
        },
        &PackageMetaSpec::default(),
    )
    .await?;
    f.put(&source, "file.txt", EARLY, UploadTarget::Commit)
        .await?;
    f.project_service(&inherited, SERVICE).await?;
    f.project_service(
        &target.project,
        br#"<services><link project="Inherited"/></services>"#,
    )
    .await?;
    let metadata = f.project_snapshot(&target.project).await?;

    let error = f
        .service
        .branch_sources(
            BranchOptions {
                add_repositories: true,
                ..branch_to(&source, &target)
            },
            commit(&f.user),
            &Renderer,
            &Gate::ChangeServiceOnRead(&f, &inherited),
        )
        .await
        .expect_err("branch must fence inherited services between approval and apply");
    assert_eq!(
        (error.kind, error.code.as_str()),
        (SourceErrorKind::Conflict, "stale_revision")
    );
    assert_eq!(f.project_snapshot(&target.project).await?, metadata);
    assert_eq!(
        f.service.project_meta(&target.project).await?,
        ProjectMetaSpec::default()
    );
    assert!(
        f.service
            .list_packages(&target.project, Visibility::Live)
            .await?
            .is_empty()
    );
    assert_eq!(
        f.service
            .project_service_definition(&inherited, None)
            .await?
            .and_then(|revision| revision.content)
            .as_deref(),
        Some(SERVER_DOWNLOAD)
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn diff_defaults_to_previous_revision_and_reverses_to_empty() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let source = address("Origin", "pkg");
    f.project(&source.project, &ProjectMetaSpec::default())
        .await?;
    f.package(&source, &PackageMetaSpec::default()).await?;
    f.put(&source, "file.txt", EARLY, UploadTarget::Commit)
        .await?;
    f.put(&source, "file.txt", LATE, UploadTarget::Commit)
        .await?;
    f.put(
        &source,
        "another.txt",
        b"added content\n",
        UploadTarget::Commit,
    )
    .await?;

    let result = f.service.diff_sources(diff(&source), &Gate::Allow).await?;
    assert_eq!(result.content_type, "text/xml");
    assert!(
        result
            .body
            .contains(r#"<old project="Origin" package="pkg" rev="2""#),
        "{}",
        result.body
    );
    assert!(
        result
            .body
            .contains(r#"<new project="Origin" package="pkg" rev="3""#),
        "{}",
        result.body
    );
    assert!(
        result.body.contains(r#"<file state="added">"#),
        "{}",
        result.body
    );
    assert!(result.body.contains("+added content\n"), "{}", result.body);
    assert!(!result.body.contains("file.txt"), "{}", result.body);

    let reverse = f
        .service
        .diff_sources(
            DiffOptions {
                rev: Some("0".parse()?),
                orev: Some("latest".parse()?),
                files: vec!["file.txt".into(), "file.txt".into()],
                ..diff(&source)
            },
            &Gate::Allow,
        )
        .await?;
    assert!(
        reverse
            .body
            .contains(r#"<old project="Origin" package="pkg" rev="3""#),
        "{}",
        reverse.body
    );
    assert!(
        reverse
            .body
            .contains(r#"<new project="Origin" package="pkg" rev="0""#),
        "{}",
        reverse.body
    );
    assert_eq!(
        reverse.body.matches(r#"<file state="deleted">"#).count(),
        1,
        "{}",
        reverse.body
    );
    assert!(
        reverse.body.contains("-later content\n"),
        "{}",
        reverse.body
    );
    assert!(!reverse.body.contains("another.txt"), "{}", reverse.body);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn diff_authorizes_an_independent_old_side_when_the_new_side_is_empty_or_invalid()
-> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let new = address("Origin", "new");
    let old = address("OldAlias", "pkg");
    let physical = address("Private", "pkg");
    f.project(&new.project, &ProjectMetaSpec::default()).await?;
    f.project(&physical.project, &ProjectMetaSpec::default())
        .await?;
    f.link_project(&old.project, &physical.project).await?;
    f.package(&new, &PackageMetaSpec::default()).await?;
    f.package(&physical, &PackageMetaSpec::default()).await?;
    f.put(&physical, "file.txt", EARLY, UploadTarget::Commit)
        .await?;
    let physical_id = f.package_id(&physical).await?;
    for rev in ["0", "99"] {
        let options = DiffOptions {
            old_project: Some(old.project.clone()),
            old_package: Some(old.package.clone()),
            rev: Some(rev.parse()?),
            missingok: true,
            ..diff(&new)
        };
        let denied = f
            .service
            .diff_sources(
                options.clone(),
                &Gate::DenyObserved(&physical, physical_id, "latest"),
            )
            .await
            .expect_err("the physical old side must be authorized before the outcome");
        assert_eq!(
            (denied.kind, denied.code.as_str()),
            (SourceErrorKind::Forbidden, "source_denied")
        );
        assert!(!denied.summary.contains(physical.project.as_str()));
        let allowed = f.service.diff_sources(options, &Gate::Allow).await;
        if rev == "0" {
            assert!(allowed?.body.contains("-early content\n"));
        } else {
            let error = allowed.expect_err("missingok does not accept a missing selected revision");
            assert_eq!(
                (error.kind, error.code.as_str()),
                (SourceErrorKind::NotFound, "revision_not_found")
            );
        }
    }
    let missing = address("Origin", "missing");
    let result = f
        .service
        .diff_sources(
            DiffOptions {
                old_project: Some(old.project),
                old_package: Some(old.package),
                missingok: true,
                ..diff(&missing)
            },
            &Gate::Allow,
        )
        .await?;
    assert!(
        result
            .body
            .contains(r#"<new project="Origin" package="missing" rev="0""#)
    );
    assert!(result.body.contains("-early content\n"));
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn diff_authorizes_link_failures_and_fences_render_drift() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let linked = address("Origin", "linked");
    let physical = address("Private", "pkg");
    for name in [&linked, &physical] {
        f.project(&name.project, &ProjectMetaSpec::default())
            .await?;
        f.package(name, &PackageMetaSpec::default()).await?;
    }
    f.put(&physical, "file.txt", EARLY, UploadTarget::Commit)
        .await?;
    f.put(
        &linked,
        "_link",
        br#"<link project="Private" package="pkg"/>"#,
        UploadTarget::Commit,
    )
    .await?;
    let physical_id = f.package_id(&physical).await?;
    let absent = "11111111111111111111111111111111";
    let missing_link_revision = DiffOptions {
        orev: Some("0".parse()?),
        linkrev: Some(absent.parse()?),
        expand: true,
        missingok: true,
        ..diff(&linked)
    };
    for (gate, code) in [
        (
            Gate::DenyObserved(&physical, physical_id, absent),
            "source_denied",
        ),
        (Gate::Allow, "link_error"),
    ] {
        let error = f
            .service
            .diff_sources(missing_link_revision.clone(), &gate)
            .await
            .expect_err("missingok does not accept a nonexistent link revision");
        assert_eq!(error.code, code);
        assert!(!error.summary.contains(physical.project.as_str()));
    }
    let error = f
        .service
        .diff_sources(
            DiffOptions {
                orev: Some("0".parse()?),
                expand: true,
                ..diff(&linked)
            },
            &Gate::RemoveOnObserved(&f, &physical),
        )
        .await
        .expect_err("the resolved old approval cannot authorize a newly broken link");
    assert_eq!(
        (error.kind, error.code.as_str()),
        (SourceErrorKind::Conflict, "stale_revision")
    );
    assert!(!error.summary.contains(physical.project.as_str()));
    assert!(
        f.service
            .list_packages(&physical.project, Visibility::Live)
            .await?
            .is_empty()
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn diff_uses_the_selected_floating_link_base_unless_orev_is_explicit() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let upstream = address("Origin", "upstream");
    let linked = address("Origin", "linked");
    f.project(&upstream.project, &ProjectMetaSpec::default())
        .await?;
    f.package(&upstream, &PackageMetaSpec::default()).await?;
    f.package(&linked, &PackageMetaSpec::default()).await?;
    f.put(&upstream, "file.txt", EARLY, UploadTarget::Commit)
        .await?;
    f.put(&upstream, "file.txt", LATE, UploadTarget::Commit)
        .await?;
    let history = f
        .service
        .history(&upstream.project, &upstream.package)
        .await?;
    let first = &history.revisions[0].srcmd5;
    let latest = &history.revisions[1].srcmd5;
    for fixed in [false, true] {
        let rev = if fixed { r#" rev="1""# } else { "" };
        let link = format!("<link package=\"upstream\" baserev=\"{first}\"{rev}/>");
        let name: FileName = "_link".parse()?;
        f.service
            .upload_file_authorized(
                &linked.project,
                &linked.package,
                upload(&name, UploadTarget::Commit, commit(&f.user)),
                Box::pin(stream::once(async move { Ok(Bytes::from(link)) })),
                &Gate::Allow,
            )
            .await?;
        for (expand, orev) in [(true, None), (false, None), (true, Some("latest"))] {
            let options = DiffOptions {
                old_package: Some(upstream.package.clone()),
                expand,
                linkrev: Some("base".parse()?),
                orev: orev.map(str::parse).transpose()?,
                ..diff(&linked)
            };
            let result = f.service.diff_sources(options, &Gate::Allow).await?;
            let expected = if fixed || orev.is_some() {
                latest
            } else {
                first
            };
            let old = result
                .body
                .lines()
                .find(|line| line.trim_start().starts_with("<old "))
                .expect("source diff includes its old revision");
            assert!(
                old.contains(&format!("srcmd5=\"{expected}\"")),
                "{}",
                result.body
            );
            if fixed || orev.is_some() {
                assert!(result.body.contains("-later content\n"), "{}", result.body);
                assert!(result.body.contains("+early content\n"), "{}", result.body);
            } else {
                assert!(!result.body.contains(r#"<file "#), "{}", result.body);
            }
        }
    }
    f.close().await;
    Ok(())
}

enum Gate<'a> {
    Allow,
    DenyRead(&'a SourcePackage),
    DenyProject(&'a ProjectName),
    DenyObserved(&'a SourcePackage, i64, &'a str),
    RemoveOnObserved(&'a Fixture, &'a SourcePackage),
    DenyTarget,
    AdvanceSourceOnTargetCheck(&'a Fixture),
    AdvanceLinkTarget(&'a Fixture, &'a SourcePackage),
    UploadOnTarget(&'a Fixture),
    ChangeServiceOnRead(&'a Fixture, &'a ProjectName),
}

impl ServiceAccess for Gate<'_> {
    fn check<'a>(
        &'a self,
        project: &'a ProjectName,
        package: Option<&'a PackageName>,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            match self {
                Self::DenyProject(denied) if *denied == project && package.is_none() => {
                    Err(SourceServiceError::new(
                        SourceErrorKind::Forbidden,
                        "source_denied",
                        "source denied",
                    ))
                }
                Self::DenyRead(denied)
                    if &denied.project == project && Some(&denied.package) == package =>
                {
                    Err(SourceServiceError::new(
                        SourceErrorKind::Forbidden,
                        "source_denied",
                        "source denied",
                    ))
                }
                Self::ChangeServiceOnRead(f, inherited)
                    if *inherited == project && package.is_none() =>
                {
                    f.project_service(inherited, SERVER_DOWNLOAD).await
                }
                _ => Ok(()),
            }
        })
    }

    fn check_observed<'a>(&'a self, input: &'a ReadObservation) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            match self {
                Self::DenyObserved(denied, id, selector)
                    if input.project == denied.project
                        && input.package.as_ref() == Some(&denied.package) =>
                {
                    assert_eq!(input.package_id, Some(*id));
                    assert!(input.project_id.is_some());
                    assert!(
                        input
                            .selections
                            .iter()
                            .any(|selected| selected.selector == *selector)
                    );
                    Err(SourceServiceError::new(
                        SourceErrorKind::Forbidden,
                        "source_denied",
                        "source denied",
                    ))
                }
                Self::RemoveOnObserved(f, package)
                    if input.project == package.project
                        && input.package.as_ref() == Some(&package.package) =>
                {
                    assert!(input.package_id.is_some());
                    f.service
                        .delete_package(&package.project, &package.package)
                        .await
                }
                _ if input.package_id.is_some()
                    || input.package.is_none() && input.project_id.is_some() =>
                {
                    self.check(&input.project, input.package.as_ref()).await
                }
                _ => Ok(()),
            }
        })
    }
}

impl CollaborationAccess for Gate<'_> {
    fn check_target<'a>(&'a self, preview: &'a MutationPreview) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            match self {
                Self::DenyTarget => Err(SourceServiceError::new(
                    SourceErrorKind::Forbidden,
                    "target_denied",
                    "target denied",
                )),
                Self::AdvanceSourceOnTargetCheck(f) => {
                    f.put(&preview.source, "file.txt", LATE, UploadTarget::Commit)
                        .await
                }
                Self::AdvanceLinkTarget(f, target) => {
                    f.put(target, "file.txt", LATE, UploadTarget::Commit).await
                }
                Self::UploadOnTarget(f) => {
                    assert_eq!(preview.head, Some(Rev::new(1)));
                    assert!(preview.upload.is_none());
                    f.put(
                        &preview.target,
                        "upload.txt",
                        b"pending upload\n",
                        UploadTarget::Upload,
                    )
                    .await
                }
                _ => Ok(()),
            }
        })
    }

    fn check_candidate<'a>(
        &'a self,
        candidate: &'a CollaborationCandidate<'_>,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            assert_absent_aggregate(candidate);
            Ok(())
        })
    }
}

fn assert_absent_aggregate(candidate: &CollaborationCandidate<'_>) {
    assert!(candidate.aggregate().is_none(), "no aggregate was proposed");
    assert!(candidate.inputs().next().is_none());
    assert!(candidate.repositories().next().is_none());
}

struct Fixture {
    service: Arc<dyn SourceService>,
    shard: TestSrcstore,
    db: TestDb,
    user: Login,
}

impl Fixture {
    async fn start() -> anyhow::Result<Self> {
        let db = TestDb::start().await;
        let shard = TestSrcstore::start(db.db()).await;
        register_other_shards(db.db()).await;
        let service = source_service(db.db(), &shard);
        let user: Login = "owner".parse()?;
        let mut tx = db.db().pool().begin().await?;
        PgUsers
            .login_upsert(
                &mut tx,
                OidcIdentity {
                    issuer: "https://auth.example.test",
                    subject: user.as_str(),
                },
                &user,
                UserProfile::default(),
            )
            .await?;
        tx.commit().await?;
        Ok(Self {
            service,
            shard,
            db,
            user,
        })
    }

    async fn project(&self, name: &ProjectName, spec: &ProjectMetaSpec) -> anyhow::Result<()> {
        let xml = Renderer.project(name, spec)?;
        self.service
            .create_project(name, meta_update(spec, xml.as_bytes(), &self.user))
            .await?;
        Ok(())
    }

    async fn link_project(&self, name: &ProjectName, target: &ProjectName) -> anyhow::Result<()> {
        self.project(
            name,
            &ProjectMetaSpec {
                links: vec![ProjectLinkSpec {
                    project: target.clone(),
                    vrevmode: Default::default(),
                }],
                ..ProjectMetaSpec::default()
            },
        )
        .await
    }

    async fn package_id(&self, package: &SourcePackage) -> anyhow::Result<i64> {
        Ok(self
            .service
            .list_packages(&package.project, Visibility::Live)
            .await?
            .into_iter()
            .find(|row| row.name == package.package)
            .expect("the fixture's physical package exists")
            .id)
    }

    async fn package(&self, name: &SourcePackage, spec: &PackageMetaSpec) -> anyhow::Result<()> {
        let xml = Renderer.package(&name.project, &name.package, spec)?;
        self.service
            .create_package(
                &name.project,
                &name.package,
                meta_update(spec, xml.as_bytes(), &self.user),
            )
            .await?;
        Ok(())
    }

    async fn put(
        &self,
        package: &SourcePackage,
        name: &str,
        bytes: &'static [u8],
        target: UploadTarget,
    ) -> Result<(), SourceServiceError> {
        let name = name.parse().expect("valid fixture filename");
        self.service
            .upload_file_authorized(
                &package.project,
                &package.package,
                upload(&name, target, commit(&self.user)),
                body([bytes]),
                &Gate::Allow,
            )
            .await?;
        Ok(())
    }

    async fn read(
        &self,
        package: &SourcePackage,
        name: &str,
        options: &ReadOptions,
    ) -> anyhow::Result<Vec<u8>> {
        let file = self
            .service
            .open_file(
                &package.project,
                &package.package,
                &name.parse()?,
                options,
                None,
            )
            .await?;
        Ok(collect(file.body).await)
    }

    async fn project_snapshot(&self, project: &ProjectName) -> anyhow::Result<Vec<u8>> {
        let owner = SourcePackage {
            project: project.clone(),
            package: "_project".parse()?,
        };
        self.read(&owner, "_meta", &meta_read(None)).await
    }

    async fn project_service(
        &self,
        project: &ProjectName,
        content: &'static [u8],
    ) -> Result<(), SourceServiceError> {
        self.service
            .put_project_service_definition(
                project,
                NewProjectService {
                    content: Some(content),
                    user_login: &self.user,
                },
            )
            .await?;
        Ok(())
    }

    async fn close(self) {
        drop(self.service);
        drop(self.shard);
        self.db.close().await;
    }
}

fn address(project: &str, package: &str) -> SourcePackage {
    SourcePackage {
        project: project.parse().expect("valid fixture project name"),
        package: package.parse().expect("valid fixture package name"),
    }
}

fn copy(source: &SourcePackage, target: &SourcePackage) -> CopyOptions {
    CopyOptions {
        target: target.clone(),
        source: source.clone(),
        orev: None,
        olinkrev: None,
        expand: false,
        keeplink: false,
    }
}

fn branch(source: &SourcePackage) -> BranchOptions {
    BranchOptions {
        source: source.clone(),
        target_project: None,
        target_package: None,
        rev: None,
        linkrev: None,
        ignoredevel: false,
        force: false,
        noaccess: false,
        missingok: false,
        newinstance: false,
        add_repositories: false,
    }
}

fn branch_to(source: &SourcePackage, target: &SourcePackage) -> BranchOptions {
    BranchOptions {
        target_project: Some(target.project.clone()),
        target_package: Some(target.package.clone()),
        ..branch(source)
    }
}

fn diff(new: &SourcePackage) -> DiffOptions {
    DiffOptions {
        new: new.clone(),
        old_project: None,
        old_package: None,
        rev: None,
        orev: None,
        linkrev: None,
        olinkrev: None,
        link_diff: false,
        expand: false,
        meta: false,
        missingok: false,
        files: Vec::new(),
        unified: false,
        xml: true,
        file_limit: None,
        tar_limit: None,
        with_issues: false,
        only_issues: false,
    }
}
