use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use obsr_backend::source::{ServiceAccess, SourceFuture};
use obsr_db::source::project_services::NewProjectService;
use obsr_db::source::revisions::{PgSources, PseudoEntry, SourceRepository, TreeEntry};
use obsr_db::source::services::{
    self, Failure, Outcome, Receipt, RunSelector, RunState, ServiceRun,
};
use obsr_db::tasks::PgTaskQueue;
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
        .upload_file(
            &fixture.project,
            &fixture.package,
            upload(&link, UploadTarget::Commit, commit(&fixture.user)),
            body([br#"<link project="Inherited" package="target"/>"#]),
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

    async fn commit_plan(&self, service: &dyn SourceService) -> anyhow::Result<Directory> {
        let name = "_service".parse()?;
        Ok(service
            .upload_file(
                &self.project,
                &self.package,
                upload(&name, UploadTarget::Commit, commit(&self.user)),
                body([ACTIVE_PLAN]),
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
