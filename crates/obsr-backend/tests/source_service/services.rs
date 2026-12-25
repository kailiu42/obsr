use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use obsr_backend::source::{ServiceAccess, SourceFuture};
use obsr_db::events::{self, EventConsumer, NewEvent};
use obsr_db::source::project_services::NewProjectService;
use obsr_db::source::revisions::{PgSources, PseudoEntry, SourceRepository, TreeEntry};
use obsr_db::source::services::{
    self, Failure, Outcome, Receipt, RunSelector, RunState, ServiceRun,
};
use obsr_db::tasks::PgTaskQueue;
use obsr_model::events::{EventPayload, SourceChangedV1, SourceServiceChangedV1};
use obsr_model::service::ServiceMode;
use obsr_model::xml::{Services, directory::ServiceInfo};
use tokio::sync::Notify;
use tokio::time::timeout;

use super::*;

const ACTIVE_PLAN: &[u8] = br#"<services>
    <service name="set_version"><param name="version">3</param></service>
    <service name="set_version" mode="buildtime"><param name="version">4</param></service>
</services>"#;
const BUILD_TIME: &[u8] = br#"<services>
    <service mode="buildtime" name="set_version"><param name="version">7</param></service>
</services>"#;
const WAIT: Duration = Duration::from_secs(5);
const RUNNER: &str = "test-runner";

#[tokio::test]
async fn wait_service_accepts_no_task_and_run_service_leaves_inactive_head_unchanged()
-> anyhow::Result<()> {
    let fixture = Fixture::new().await?;
    let service = fixture.service();
    timeout(
        WAIT,
        service.wait_service(&fixture.project, &fixture.package),
    )
    .await??;
    let error = service
        .run_service(
            &fixture.project,
            &fixture.package,
            commit(&fixture.user),
            &Allow,
        )
        .await
        .expect_err("no services or inherited result");
    assert_eq!(error.kind, SourceErrorKind::NotFound);
    assert!(
        service
            .history(&fixture.project, &fixture.package)
            .await?
            .revisions
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn wait_service_and_expanded_reads_do_not_fall_back_to_older_success() -> anyhow::Result<()> {
    let fixture = Fixture::new().await?;
    let service = fixture.service();
    let original = fixture.commit_plan(service.as_ref()).await?;
    let first = fixture.head_run(1).await?;
    let first_output = fixture
        .put_output("_service:set_version:example.spec", b"result v1")
        .await?;
    fixture.finish_success(&first, [first_output]).await?;
    timeout(
        WAIT,
        service.wait_service(&fixture.project, &fixture.package),
    )
    .await??;
    let expanded_options = ReadOptions {
        expand: true,
        ..ReadOptions::default()
    };
    let expanded = service
        .list_files(&fixture.project, &fixture.package, &expanded_options)
        .await?;
    assert_eq!(
        service_info(&expanded).lsrcmd5.as_ref(),
        Some(digest(&original))
    );
    assert_eq!(digest(&expanded).as_str(), first.mark.0.as_str());

    service
        .run_service(
            &fixture.project,
            &fixture.package,
            commit(&fixture.user),
            &Allow,
        )
        .await?;
    let second = fixture.head_run(2).await?;
    assert_ne!(second.mark, first.mark);
    assert_eq!(
        service
            .list_files(&fixture.project, &fixture.package, &expanded_options)
            .await
            .expect_err("there is no expanded tree until the new run settles")
            .code,
        "source_service_running"
    );
    let (waited, finished) = tokio::join!(
        timeout(
            WAIT,
            service.wait_service(&fixture.project, &fixture.package)
        ),
        fixture.finish(&second, Outcome::Failure(Failure::Verification)),
    );
    finished?;
    let error = waited?.expect_err("the current service run failed");
    assert_eq!(error.code, "source_service_failed");
    assert_eq!(error.summary, "source service verification failed");
    let raw = service
        .list_files(&fixture.project, &fixture.package, &ReadOptions::default())
        .await?;
    assert_eq!(digest(&raw), &second.srcmd5);
    assert_eq!(service_info(&raw).code.as_deref(), Some("failed"));
    assert_eq!(
        service_info(&raw).xsrcmd5.as_ref().map(SrcMd5::as_str),
        Some(second.mark.0.as_str())
    );
    let output = "_service:set_version:example.spec".parse()?;
    assert_eq!(
        service
            .open_file(
                &fixture.project,
                &fixture.package,
                &output,
                &expanded_options,
                None
            )
            .await
            .unwrap_err()
            .code,
        "source_service_failed"
    );
    assert_eq!(
        service
            .build_source_error(&fixture.project, &fixture.package)
            .await?
            .as_deref(),
        Some("source service verification failed\n")
    );
    Ok(())
}

#[tokio::test]
async fn multibuild_download_prefers_the_last_generated_manifest_in_effective_trees()
-> anyhow::Result<()> {
    const GENERATED: &str = "_service:z:_multibuild";
    const PLAIN: &[u8] =
        br#"<multibuild buildemptyflavor="true"><package>base</package></multibuild>"#;
    const LAST: &[u8] = br#"<multibuild buildemptyflavor="false"><flavor>z</flavor><flavor>a</flavor><flavor>z</flavor></multibuild>"#;
    let fixture = Fixture::new().await?;
    let service = fixture.service();
    let manifest = "_multibuild".parse()?;
    // A project service does not contribute an authored `_service` to the tree.
    service
        .put_project_service_definition(
            &fixture.project,
            NewProjectService {
                content: Some(ACTIVE_PLAN),
                user_login: &fixture.user,
            },
        )
        .await?;
    service
        .upload_file(
            &fixture.project,
            &fixture.package,
            upload(&manifest, UploadTarget::Commit, commit(&fixture.user)),
            body([PLAIN]),
        )
        .await?;
    let run = fixture.head_run(1).await?;
    let last = fixture.put_output(GENERATED, LAST).await?;
    let first = fixture
        .put_output(
            "_service:a:_multibuild",
            b"<multibuild><flavor>other</flavor></multibuild>",
        )
        .await?;
    fixture.finish_success(&run, [last, first]).await?;
    let raw = ReadOptions::default();
    let expanded = ReadOptions {
        expand: true,
        ..ReadOptions::default()
    };
    let pinned_service = ReadOptions {
        rev: Some(run.mark.0.as_str().parse()?),
        ..ReadOptions::default()
    };
    for (options, expected, effective) in [
        (&raw, PLAIN, None),
        (&expanded, LAST, Some(GENERATED)),
        (&pinned_service, LAST, Some(GENERATED)),
    ] {
        let download = service
            .open_file(&fixture.project, &fixture.package, &manifest, options, None)
            .await?;
        assert_eq!(collect(download.body).await, expected, "{options:?}");
        let listing = service
            .list_files_pure(&fixture.project, &fixture.package, options, &Allow)
            .await?;
        assert_eq!(
            listing
                .effective_multibuild
                .as_ref()
                .map(|name| name.as_str()),
            effective,
            "{options:?}"
        );
        if let Some(name) = effective {
            assert_ne!(
                entry(&listing.directory, "_multibuild").md5,
                entry(&listing.directory, name).md5
            );
        }
    }

    let linked = "linked".parse()?;
    service
        .create_package(
            &fixture.project,
            &linked,
            meta_update(
                &PackageMetaSpec::default(),
                br#"<package name="linked" project="ServiceTest"/>"#,
                &fixture.user,
            ),
        )
        .await?;
    let link = "_link".parse()?;
    service
        .upload_file(
            &fixture.project,
            &linked,
            upload(&link, UploadTarget::Upload, commit(&fixture.user)),
            body([br#"<link package="sample"/>"#]),
        )
        .await?;
    let directory = service
        .list_files(&fixture.project, &linked, &expanded)
        .await?;
    let pinned_link = ReadOptions {
        rev: Some(digest(&directory).as_str().parse()?),
        ..ReadOptions::default()
    };
    for options in [&expanded, &pinned_link] {
        let download = service
            .open_file(&fixture.project, &linked, &manifest, options, None)
            .await?;
        assert_eq!(collect(download.body).await, LAST, "{options:?}");
    }
    Ok(())
}

#[tokio::test]
async fn merge_service_preserves_upload_and_cannot_commit_twice_from_the_same_mark()
-> anyhow::Result<()> {
    let fixture = Fixture::new().await?;
    let service = fixture.service();
    fixture.link_project(service.as_ref()).await?;
    fixture.commit_plan(service.as_ref()).await?;
    let run = fixture.head_run(1).await?;
    let first = fixture
        .put_output("_service:extract_file:example.txt", b"first")
        .await?;
    let last = fixture
        .put_output("_service:set_version:extract_file:example.txt", b"last")
        .await?;
    fixture.finish_success(&run, [last, first]).await?;

    let staged = "staged.txt".parse()?;
    service
        .upload_file(
            &fixture.project,
            &fixture.package,
            upload(&staged, UploadTarget::Upload, commit(&fixture.user)),
            body([b"staged"]),
        )
        .await?;
    let error = service
        .merge_service(
            &fixture.project,
            &fixture.package,
            commit(&fixture.user),
            Some(&run.mark),
            &Allow,
        )
        .await
        .expect_err("a staged upload wins over merge");
    assert_eq!(error.kind, SourceErrorKind::Conflict);
    let directory = service
        .list_files(&fixture.project, &fixture.package, &ReadOptions::default())
        .await?;
    assert_eq!(entry(&directory, "staged.txt").size, Some(6));
    service
        .delete_upload(&fixture.project, &fixture.package, commit(&fixture.user))
        .await?;

    let gate = Gate::default();
    let stale = service.merge_service(
        &fixture.project,
        &fixture.package,
        commit(&fixture.user),
        Some(&run.mark),
        &gate,
    );
    tokio::pin!(stale);
    tokio::select! {
        result = &mut stale => panic!("merge should authorize its dependencies first: {result:?}"),
        result = timeout(WAIT, gate.entered.notified()) => result?,
    }
    let merged = service
        .merge_service(
            &fixture.project,
            &fixture.package,
            commit(&fixture.user),
            Some(&run.mark),
            &Allow,
        )
        .await?;
    assert_eq!(merged.rev, Rev::new(2));
    gate.proceed.notify_one();
    assert_eq!(
        timeout(WAIT, stale)
            .await?
            .expect_err("the other merge already advanced HEAD")
            .kind,
        SourceErrorKind::Conflict
    );

    let name = "example.txt".parse()?;
    let original = "_service".parse()?;
    let options = ReadOptions::default();
    let content = service
        .open_file(&fixture.project, &fixture.package, &name, &options, None)
        .await?;
    assert_eq!(collect(content.body).await, b"last");
    let remaining = service
        .open_file(
            &fixture.project,
            &fixture.package,
            &original,
            &options,
            None,
        )
        .await?;
    let remaining = collect(remaining.body).await;
    let plan = Services::parse(&remaining)?;
    assert_eq!(plan.plan().steps().len(), 1);
    assert_eq!(plan.plan().steps()[0].mode, ServiceMode::BuildTime);
    let history = service.history(&fixture.project, &fixture.package).await?;
    assert_eq!(history.revisions.len(), 2);
    assert_eq!(history.revisions[1].srcmd5, merged.srcmd5);
    Ok(())
}

#[tokio::test]
async fn merge_service_rejects_an_expected_mark_from_a_deleted_incarnation() -> anyhow::Result<()> {
    let mut fixture = Fixture::new().await?;
    let service = fixture.service();
    fixture.commit_plan(service.as_ref()).await?;
    let observed = fixture.head_run(1).await?;
    let output = fixture
        .put_output("_service:set_version:example.txt", b"original")
        .await?;
    fixture.finish_success(&observed, [output]).await?;
    service
        .delete_package(&fixture.project, &fixture.package)
        .await?;
    fixture.package_id = service
        .create_package(
            &fixture.project,
            &fixture.package,
            meta_update(
                &PackageMetaSpec::default(),
                br#"<package name="sample" project="ServiceTest"/>"#,
                &fixture.user,
            ),
        )
        .await?
        .id;
    // Identical first revisions within one second have the same OBS mark.
    // Give the replacement distinct service input, independent of wall time.
    let name = "_service".parse()?;
    service
        .upload_file_authorized(
            &fixture.project,
            &fixture.package,
            upload(&name, UploadTarget::Commit, commit(&fixture.user)),
            body([br#"<services><service name="set_version"/></services>"#.as_slice()]),
            &Allow,
        )
        .await?;
    let replacement = fixture.head_run(1).await?;
    assert_eq!(replacement.rev, observed.rev);
    assert_ne!(replacement.mark, observed.mark);
    let output = fixture
        .put_output("_service:set_version:example.txt", b"replacement")
        .await?;
    fixture.finish_success(&replacement, [output]).await?;

    let options = CommitOptions {
        expected_rev: Some(observed.rev),
        ..commit(&fixture.user)
    };
    let rejected = service
        .merge_service(
            &fixture.project,
            &fixture.package,
            options,
            Some(&observed.mark),
            &Allow,
        )
        .await
        .expect_err("the same revision now belongs to a different successful run");
    assert_eq!(rejected.kind, SourceErrorKind::Conflict);
    let history = service.history(&fixture.project, &fixture.package).await?;
    assert_eq!(history.revisions.len(), 1);
    assert_eq!(history.revisions[0].srcmd5, replacement.srcmd5);
    let merged = service
        .merge_service(
            &fixture.project,
            &fixture.package,
            options,
            Some(&replacement.mark),
            &Allow,
        )
        .await?;
    assert_eq!(merged.rev, Rev::new(2));
    Ok(())
}

#[tokio::test]
async fn ordinary_commit_rejects_denied_or_stale_first_link_without_writes() -> anyhow::Result<()> {
    let fixture = Fixture::new().await?;
    let service = fixture.service();
    let (base, target) = fixture.private_link_target(service.as_ref()).await?;
    let link = "_link".parse()?;
    let upload = upload(&link, UploadTarget::Commit, commit(&fixture.user));
    let deny = Deny(&base, Some(&target));
    let error = service
        .upload_file_authorized(
            &fixture.project,
            &fixture.package,
            upload,
            body([PRIVATE_LINK]),
            &deny,
        )
        .await
        .expect_err("the first _link introduces a dependency not in HEAD");
    assert_eq!(error.code, "forbidden");
    let error = service
        .upload_file(
            &fixture.project,
            &fixture.package,
            upload,
            body([PRIVATE_LINK]),
        )
        .await
        .expect_err("the ordinary facade without a callback must fail closed");
    assert_eq!(error.kind, SourceErrorKind::Forbidden);
    assert_eq!(error.code, "service_authorization_required");
    fixture.assert_uncommitted(service.as_ref(), None).await?;

    let gate = Gate::default();
    let pending = service.upload_file_authorized(
        &fixture.project,
        &fixture.package,
        upload,
        body([PRIVATE_LINK]),
        &gate,
    );
    tokio::pin!(pending);
    tokio::select! {
        result = &mut pending => panic!("commit should authorize its dependencies first: {result:?}"),
        result = timeout(WAIT, gate.entered.notified()) => result?,
    }
    service
        .put_project_service_definition(
            &base,
            NewProjectService {
                content: Some(BUILD_TIME),
                user_login: &fixture.user,
            },
        )
        .await?;
    gate.proceed.notify_one();
    assert_eq!(
        timeout(WAIT, pending)
            .await?
            .expect_err("inherited service inputs changed after preview")
            .kind,
        SourceErrorKind::Conflict
    );
    fixture.assert_uncommitted(service.as_ref(), None).await?;
    Ok(())
}

#[tokio::test]
async fn commit_filelist_authorizes_the_autocommit_upload_before_writing_either_tree()
-> anyhow::Result<()> {
    let fixture = Fixture::new().await?;
    let service = fixture.service();
    let (base, target) = fixture.private_link_target(service.as_ref()).await?;
    let deny = Deny(&base, Some(&target));
    let link = "_link".parse()?;
    let options = commit(&fixture.user);
    let staged = service
        .upload_file(
            &fixture.project,
            &fixture.package,
            upload(&link, UploadTarget::Upload, options),
            body([PRIVATE_LINK]),
        )
        .await?
        .directory
        .expect("the link is staged");
    let file = "hello.txt".parse()?;
    let mut request = FileListCommit {
        entries: vec![CommitEntry {
            name: file,
            md5: FILE_MD5.parse()?,
            hash: None,
        }],
        validate: true,
        target: CommitTarget::Revision,
        commit: options,
    };
    let missing = service
        .commit_filelist_authorized(&fixture.project, &fixture.package, request.clone(), &deny)
        .await?;
    assert_eq!(missing.error.as_deref(), Some("missing"));
    assert_eq!(entry(&missing, "hello.txt").md5, Some(FILE_MD5.parse()?));
    service
        .upload_file(
            &fixture.project,
            &fixture.package,
            upload(&request.entries[0].name, UploadTarget::Repository, options),
            body([FILE]),
        )
        .await?;
    request.validate = false;
    let error = service
        .commit_filelist_authorized(&fixture.project, &fixture.package, request.clone(), &deny)
        .await
        .expect_err("the submitted file list has no link, but its autocommit upload does");
    assert_eq!(error.code, "forbidden");
    let error = service
        .commit_filelist(&fixture.project, &fixture.package, request.clone())
        .await
        .expect_err("autocommit must not implicitly authorize the link");
    assert_eq!(error.code, "service_authorization_required");
    let error = service
        .commit_upload_authorized(&fixture.project, &fixture.package, options, &deny)
        .await
        .expect_err("committing a staged upload directly also requires access");
    assert_eq!(error.code, "forbidden");
    let staged_digest = linkinfo(&staged)
        .lsrcmd5
        .as_ref()
        .expect("local upload digest");
    fixture
        .assert_uncommitted(service.as_ref(), Some(staged_digest))
        .await?;
    service
        .commit_filelist_authorized(&fixture.project, &fixture.package, request, &Allow)
        .await?;
    let history = service.history(&fixture.project, &fixture.package).await?;
    assert_eq!(
        history.revisions.len(),
        2,
        "the upload precedes the file list"
    );
    assert_eq!(
        fixture.head_run(1).await?.srcmd5,
        history.revisions[0].srcmd5
    );
    Ok(())
}

#[tokio::test]
async fn get_project_services_authorizes_inheritance_and_excludes_package_services()
-> anyhow::Result<()> {
    let fixture = Fixture::new().await?;
    let service = fixture.service();
    let base = fixture.link_project(service.as_ref()).await?;
    service
        .put_project_service_definition(
            &base,
            NewProjectService {
                content: Some(BUILD_TIME),
                user_login: &fixture.user,
            },
        )
        .await?;
    let target = "target".parse()?;
    service
        .create_package(
            &base,
            &target,
            meta_update(
                &PackageMetaSpec::default(),
                br#"<package name="target" project="Inherited"/>"#,
                &fixture.user,
            ),
        )
        .await?;
    fixture.commit_plan(service.as_ref()).await?;
    let link = "_link".parse()?;
    service
        .upload_file_authorized(
            &fixture.project,
            &fixture.package,
            upload(&link, UploadTarget::Commit, commit(&fixture.user)),
            body([PRIVATE_LINK]),
            &Allow,
        )
        .await?;
    let error = service
        .get_project_services(&fixture.project, &fixture.package, &Deny(&base, None))
        .await
        .expect_err("private inherited definition must not reach the caller");
    assert_eq!(error.kind, SourceErrorKind::Forbidden);
    let error = service
        .get_project_services(
            &fixture.project,
            &fixture.package,
            &Deny(&base, Some(&target)),
        )
        .await
        .expect_err("project visibility does not authorize the linked package");
    assert_eq!(error.kind, SourceErrorKind::Forbidden);

    let xml = service
        .get_project_services(&fixture.project, &fixture.package, &Allow)
        .await?;
    let visible = Services::parse(xml.as_bytes())?;
    assert_eq!(visible.plan(), Services::parse(BUILD_TIME)?.plan());
    let virtual_package = "_project".parse()?;
    let project_xml = service
        .get_project_services(&fixture.project, &virtual_package, &Allow)
        .await?;
    assert_eq!(project_xml, xml);
    let name = "_service".parse()?;
    let original = service
        .open_file(
            &fixture.project,
            &virtual_package,
            &name,
            &ReadOptions::default(),
            None,
        )
        .await?;
    assert_eq!(collect(original.body).await, PROJECT_LINK);
    Ok(())
}

const PROJECT_LINK: &[u8] = br#"<services><link project="Inherited"/></services>"#;
const PRIVATE_LINK: &[u8] = br#"<link project="Inherited" package="target"/>"#;

struct Allow;

impl ServiceAccess for Allow {
    fn check<'a>(&'a self, _: &'a ProjectName, _: Option<&'a PackageName>) -> SourceFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

struct Deny<'a>(&'a ProjectName, Option<&'a PackageName>);

impl ServiceAccess for Deny<'_> {
    fn check<'a>(
        &'a self,
        name: &'a ProjectName,
        package: Option<&'a PackageName>,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            if self.0 == name && self.1 == package {
                return Err(SourceServiceError::new(
                    SourceErrorKind::Forbidden,
                    "forbidden",
                    "denied",
                ));
            }
            Ok(())
        })
    }
}

#[derive(Default)]
struct Gate {
    entered: Notify,
    proceed: Notify,
    first: AtomicBool,
}

impl ServiceAccess for Gate {
    fn check<'a>(&'a self, _: &'a ProjectName, _: Option<&'a PackageName>) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            if !self.first.swap(true, Ordering::Relaxed) {
                self.entered.notify_one();
                self.proceed.notified().await;
            }
            Ok(())
        })
    }
}

struct Fixture {
    shard: TestSrcstore,
    db: TestDb,
    project: ProjectName,
    package: PackageName,
    user: Login,
    package_id: i64,
}

impl Fixture {
    async fn new() -> anyhow::Result<Self> {
        let db = TestDb::start().await;
        let shard = TestSrcstore::start(db.db()).await;
        register_other_shards(db.db()).await;
        let service = source_service(db.db(), &shard);
        let project = "ServiceTest".parse()?;
        let package = "sample".parse()?;
        let user = "tester".parse()?;
        service
            .create_project(
                &project,
                meta_update(
                    &ProjectMetaSpec::default(),
                    br#"<project name="ServiceTest"/>"#,
                    &user,
                ),
            )
            .await?;
        let record = service
            .create_package(
                &project,
                &package,
                meta_update(
                    &PackageMetaSpec::default(),
                    br#"<package name="sample" project="ServiceTest"/>"#,
                    &user,
                ),
            )
            .await?;
        Ok(Self {
            shard,
            db,
            project,
            package,
            user,
            package_id: record.id,
        })
    }

    fn service(&self) -> Arc<dyn SourceService> {
        source_service(self.db.db(), &self.shard)
    }

    async fn link_project(&self, service: &dyn SourceService) -> anyhow::Result<ProjectName> {
        let base = self.inherited_package(service, &self.package).await?;
        service
            .put_project_service_definition(
                &self.project,
                NewProjectService {
                    content: Some(PROJECT_LINK),
                    user_login: &self.user,
                },
            )
            .await?;
        Ok(base)
    }

    async fn private_link_target(
        &self,
        service: &dyn SourceService,
    ) -> anyhow::Result<(ProjectName, PackageName)> {
        let target = "target".parse()?;
        let base = self.inherited_package(service, &target).await?;
        service
            .put_project_service_definition(
                &base,
                NewProjectService {
                    content: Some(ACTIVE_PLAN),
                    user_login: &self.user,
                },
            )
            .await?;
        Ok((base, target))
    }

    async fn inherited_package(
        &self,
        service: &dyn SourceService,
        package: &PackageName,
    ) -> anyhow::Result<ProjectName> {
        let base = "Inherited".parse()?;
        service
            .create_project(
                &base,
                meta_update(
                    &ProjectMetaSpec::default(),
                    br#"<project name="Inherited"/>"#,
                    &self.user,
                ),
            )
            .await?;
        let xml = format!(r#"<package project="{base}" name="{package}"/>"#);
        service
            .create_package(
                &base,
                package,
                meta_update(&PackageMetaSpec::default(), xml.as_bytes(), &self.user),
            )
            .await?;
        let name = "base.txt".parse()?;
        service
            .upload_file(
                &base,
                package,
                upload(&name, UploadTarget::Commit, commit(&self.user)),
                body([b"base"]),
            )
            .await?;
        Ok(base)
    }

    async fn assert_uncommitted(
        &self,
        service: &dyn SourceService,
        upload: Option<&SrcMd5>,
    ) -> anyhow::Result<()> {
        let db = self.db.db();
        assert!(
            service
                .history(&self.project, &self.package)
                .await?
                .revisions
                .is_empty(),
            "the rejected commit must leave source history unchanged",
        );
        {
            let mut conn = db.pool().acquire().await?;
            let stored = PgSources.get_upload(&mut conn, self.package_id).await?;
            assert_eq!(
                stored.as_ref(),
                upload,
                "the upload pointer must not change"
            );
        }
        assert!(
            PgTaskQueue::new(db)
                .claim(services::QUEUE, 1, Duration::from_secs(60), RUNNER)
                .await?
                .is_empty(),
            "the rejected commit must not enqueue services",
        );
        // A negative assertion is meaningful only after the consumer's low
        // watermark has advanced past the attempted commit.
        let barrier = events::append(
            &mut *db.pool().acquire().await?,
            &NewEvent {
                kind: "test.barrier",
                version: 1,
                payload: &serde_json::json!({}),
            },
        )
        .await?;
        let kinds = [
            SourceChangedV1::TYPE.to_owned(),
            SourceServiceChangedV1::TYPE.to_owned(),
            "test.barrier".to_owned(),
        ];
        let consumer = EventConsumer::register(db.pool(), "ordinary-commit", Some(&kinds)).await?;
        let batch = timeout(WAIT, async {
            loop {
                let batch = consumer
                    .begin(NonZeroU32::new(100).expect("positive limit"))
                    .await?;
                if batch.events().iter().any(|event| event.id == barrier) {
                    return Ok::<_, anyhow::Error>(batch);
                }
                batch.rollback().await?;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await??;
        assert!(
            !batch.events().iter().any(|event| {
                event.payload["project"].as_str() == Some(self.project.as_str())
                    && event.payload["package"].as_str() == Some(self.package.as_str())
                    && (event.kind == SourceServiceChangedV1::TYPE
                        || event.payload["change"].as_str() == Some("commit"))
            }),
            "the rejected commit must not emit source revision or service events",
        );
        batch.rollback().await?;
        Ok(())
    }

    async fn commit_plan(&self, service: &dyn SourceService) -> anyhow::Result<Directory> {
        let name = "_service".parse()?;
        Ok(service
            .upload_file_authorized(
                &self.project,
                &self.package,
                upload(&name, UploadTarget::Commit, commit(&self.user)),
                body([ACTIVE_PLAN]),
                &Allow,
            )
            .await?
            .directory
            .expect("committing the plan returns a listing"))
    }

    async fn head_run(&self, rev: u64) -> anyhow::Result<ServiceRun> {
        let mut conn = self.db.db().pool().acquire().await?;
        Ok(services::get(
            &mut conn,
            RunSelector::Revision(self.package_id, Rev::new(rev)),
        )
        .await?
        .expect("the commit queued a service run"))
    }

    async fn put_output(&self, name: &str, bytes: &'static [u8]) -> anyhow::Result<TreeEntry> {
        let router = ShardRouter::new(Arc::new(PgShardCatalog::new(self.db.db().clone())));
        let storage = StorageClient::new(router, ServiceToken::new(self.shard.token_path()))?;
        let name = name.parse()?;
        let blob = storage
            .put_source_blob(&self.project, &self.package, &name, body([bytes]), None)
            .await?;
        Ok(TreeEntry::File {
            name,
            md5: blob.md5,
            sha256: blob.sha256,
            size: blob.size,
        })
    }

    async fn finish_success(
        &self,
        run: &ServiceRun,
        outputs: impl IntoIterator<Item = TreeEntry>,
    ) -> anyhow::Result<()> {
        let mut entries = {
            let mut conn = self.db.db().pool().acquire().await?;
            PgSources
                .get_tree(&mut conn, self.package_id, &run.srcmd5)
                .await?
                .expect("the committed tree exists")
        };
        entries.retain(|entry| entry.name() != "/SERVICE");
        entries.push(TreeEntry::Pseudo {
            kind: PseudoEntry::LService,
            md5: run.srcmd5.as_str().parse()?,
        });
        entries.extend(outputs);
        entries.sort_by(|left, right| left.name().cmp(right.name()));
        self.finish(run, Outcome::Success(&entries)).await
    }

    async fn finish(&self, run: &ServiceRun, outcome: Outcome<'_>) -> anyhow::Result<()> {
        let queue = PgTaskQueue::new(self.db.db());
        let mut claims = queue
            .claim(services::QUEUE, 1, Duration::from_secs(60), RUNNER)
            .await?;
        let claim = claims.pop().expect("claimable source service run");
        assert_eq!(Some(claim.id), run.task_id);
        let receipt = Receipt {
            run_id: run.id,
            mark: &run.mark,
            plan_digest: &run.plan_digest,
            task_id: claim.id,
            attempt: claim.attempt,
            owner: RUNNER,
        };
        let mut tx = self.db.db().pool().begin().await?;
        let settled = services::finish(&mut tx, receipt, outcome).await?;
        tx.commit().await?;
        assert_eq!(
            settled,
            match outcome {
                Outcome::Success(_) => RunState::Succeeded,
                Outcome::Failure(_) => RunState::Failed,
            }
        );
        Ok(())
    }
}

fn service_info(directory: &Directory) -> &ServiceInfo {
    directory
        .items
        .iter()
        .find_map(|item| match item {
            DirectoryItem::ServiceInfo(info) => Some(info),
            _ => None,
        })
        .expect("service state in listing")
}
