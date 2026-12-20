use std::sync::Mutex;
use std::time::Duration;

use obsr_backend::source::collaboration::ReadObservation;
use obsr_backend::source::{
    CommitAccess, CommitCandidate, CommitCandidateKind, CommitControl, ServiceAccess, SourceFuture,
};
use obsr_db::source::projects::ProjectLinkSpec;
use obsr_db::source::revisions::{PgSources, PseudoEntry, SourceRepository, TreeEntry};
use obsr_db::source::services::{self as service_runs, RunSelector, RunState};
use obsr_model::types::Sha256;
use tokio::sync::Notify;
use tokio::time::timeout;

use super::*;

const WAIT: Duration = Duration::from_secs(5);
const CONTROLS: [CommitControl; 3] = [
    CommitControl::Link,
    CommitControl::Aggregate,
    CommitControl::Multibuild,
];
const LINK: &[u8] = br#"<link project="Bridge" package="input"/>"#;
const AGGREGATE: &[u8] = br#"<aggregatelist resign="true"><aggregate project="Upstream">
    <package>input</package><repository source="base" target="consumer"/>
    <nosources/></aggregate></aggregatelist>"#;
const ACTIVE_PLAN: &[u8] = br#"<services>
    <service name="set_version"><param name="version">1</param></service>
</services>"#;
const UPDATED_PLAN: &[u8] = br#"<services>
    <service name="set_version"><param name="version">2</param></service>
</services>"#;

#[tokio::test]
async fn commit_checks_exact_control_blobs_for_direct_put_and_delete() -> anyhow::Result<()> {
    let f = Fixture::new().await?;
    let policy = Policy::default();
    for (slot, name, original, replacement) in [
        (0, "_link", LINK, br#"<link package="other"/>"#.as_slice()),
        (
            1,
            "_aggregate",
            AGGREGATE,
            br#"<aggregatelist><aggregate/></aggregatelist>"#.as_slice(),
        ),
        (
            2,
            "_multibuild",
            br#"<multibuild><flavor>one</flavor></multibuild>"#.as_slice(),
            br#"<multibuild><flavor>two</flavor></multibuild>"#.as_slice(),
        ),
    ] {
        let name: FileName = name.parse()?;
        for bytes in [original, replacement] {
            let blob = f
                .service
                .upload_file_authorized(
                    &f.project,
                    &f.package,
                    upload(&name, UploadTarget::Commit, commit(&f.user)),
                    body([bytes]),
                    &policy,
                )
                .await?
                .blob;
            let candidate = policy.pop();
            assert_eq!(candidate.kind, CommitCandidateKind::Revision);
            assert_eq!(
                candidate.controls[slot],
                Some((blob.sha256, blob.size, Bytes::from_static(bytes))),
            );
        }
        f.service
            .delete_file_authorized(
                &f.project,
                &f.package,
                &name,
                CommitTarget::Revision,
                commit(&f.user),
                &policy,
            )
            .await?;
        let candidate = policy.pop();
        assert_eq!(
            candidate.controls,
            [None, None, None],
            "deleted control must be absent"
        );
    }
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn commit_authorizes_upload_and_implicit_staged_tree_before_writing_either_revision()
-> anyhow::Result<()> {
    let f = Fixture::new().await?;
    let upstream = "Upstream".parse()?;
    let input = "input".parse()?;
    let input_id = f
        .add_package(
            &upstream,
            &input,
            &projects::project_meta(vec![projects::repository("base", vec![])]),
        )
        .await?;
    f.service
        .upload_file(
            &upstream,
            &input,
            upload(&"base.txt".parse()?, UploadTarget::Commit, commit(&f.user)),
            body([FILE]),
        )
        .await?;
    let bridge = "Bridge".parse()?;
    f.service
        .create_project(
            &bridge,
            meta_update(
                &ProjectMetaSpec {
                    links: vec![ProjectLinkSpec {
                        project: upstream.clone(),
                        vrevmode: Default::default(),
                    }],
                    ..Default::default()
                },
                b"<project/>",
                &f.user,
            ),
        )
        .await?;
    let policy = Policy::default();
    for (name, bytes) in [("_link", LINK), ("_aggregate", AGGREGATE)] {
        let name = name.parse()?;
        f.service
            .upload_file_authorized(
                &f.project,
                &f.package,
                upload(&name, UploadTarget::Upload, commit(&f.user)),
                body([bytes]),
                &policy,
            )
            .await?;
    }
    let candidate = policy.pop();
    assert_eq!(candidate.kind, CommitCandidateKind::Upload);
    assert_eq!(candidate.links, [(input_id, Some(Rev::new(1)))]);
    assert_eq!(candidate.repositories, [(Some(true), Some(true))]);
    assert!(policy.read.lock().unwrap().iter().any(|seen| {
        seen.project == upstream
            && seen.package_id == Some(input_id)
            && seen
                .selections
                .iter()
                .any(|selected| selected.rev == Some(Rev::new(1)))
    }));
    assert!(
        policy.read.lock().unwrap().iter().any(|seen| {
            seen.project == bridge
                && seen.package.as_ref() == Some(&input)
                && seen.package_id.is_none()
        }),
        "the missing alias package is a distinct lookup from the physical package"
    );

    let before = f.state().await?;
    let filelist = FileListCommit {
        entries: Vec::new(),
        target: CommitTarget::Revision,
        validate: false,
        commit: commit(&f.user),
    };
    let deny = Policy {
        reject_kind: Some(CommitCandidateKind::Staged),
        ..Policy::default()
    };
    let rejected = f
        .service
        .commit_filelist_authorized(&f.project, &f.package, filelist.clone(), &deny)
        .await
        .expect_err("the implicit upload needs its own approval");
    assert_eq!(rejected.kind, SourceErrorKind::Forbidden);
    assert!(deny.pop().controls[0].is_some());
    assert_eq!(f.state().await?, before);

    let deny = Policy {
        reject_project: Some(upstream),
        ..Policy::default()
    };
    let rejected = f
        .service
        .commit_upload_authorized(&f.project, &f.package, commit(&f.user), &deny)
        .await
        .expect_err("the physical target of a link is protected");
    assert_eq!(rejected.code, "commit_denied");
    assert_eq!(f.state().await?, before);
    let allow = Policy::default();
    f.service
        .commit_filelist_authorized(&f.project, &f.package, filelist, &allow)
        .await?;
    let [staged, current] = allow
        .seen
        .into_inner()
        .unwrap()
        .try_into()
        .unwrap_or_else(|_: Vec<Seen>| panic!("expected staged then current"));
    assert_eq!(staged.kind, CommitCandidateKind::Staged);
    assert!(staged.controls[0].is_some());
    assert_eq!(current.kind, CommitCandidateKind::Revision);
    assert_eq!(current.controls, [None, None, None]);
    assert_eq!(f.state().await?.revisions, 2);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn commit_approved_upload_delta_does_not_rebase_after_upload_only_drift() -> anyhow::Result<()>
{
    let f = Fixture::new().await?;
    let gate = Policy {
        pause: Some(Pause::default()),
        ..Policy::default()
    };
    let pause = gate.pause.as_ref().unwrap();
    let first = "_multibuild".parse()?;
    let second = "competing.txt".parse()?;
    let before = {
        let pending = f.service.upload_file_authorized(
            &f.project,
            &f.package,
            upload(&first, UploadTarget::Upload, commit(&f.user)),
            body([br#"<multibuild><flavor>one</flavor></multibuild>"#]),
            &gate,
        );
        tokio::pin!(pending);
        tokio::select! {
            result = &mut pending => panic!("approval should precede apply: {result:?}"),
            ready = timeout(WAIT, pause.entered.notified()) => ready?,
        }
        f.service
            .upload_file(
                &f.project,
                &f.package,
                upload(&second, UploadTarget::Upload, commit(&f.user)),
                body([FILE]),
            )
            .await?;
        let before = f.state().await?;
        pause.proceed.notify_one();
        let error = timeout(WAIT, &mut pending)
            .await?
            .expect_err("the approved upload was absent");
        assert_eq!(error.kind, SourceErrorKind::Conflict);
        before
    };
    assert_eq!(f.state().await?, before);
    let tree = PgSources
        .get_tree(
            &mut *f.db.db().pool().acquire().await?,
            f.package_id,
            &before.upload.expect("winning upload"),
        )
        .await?
        .expect("winning tree");
    assert_eq!(
        tree.iter().map(|entry| entry.name()).collect::<Vec<_>>(),
        ["competing.txt"]
    );
    f.service
        .delete_upload_authorized(&f.project, &f.package, commit(&f.user), &Policy::default())
        .await?;
    assert_eq!(f.state().await?.upload, None);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn commit_conflicts_when_an_approved_dependency_becomes_protected() -> anyhow::Result<()> {
    let f = Fixture::new().await?;
    let upstream = "Bridge".parse()?;
    let input = "input".parse()?;
    f.add_package(&upstream, &input, &ProjectMetaSpec::default())
        .await?;
    let gate = Policy {
        pause: Some(Pause::default()),
        ..Policy::default()
    };
    let pause = gate.pause.as_ref().unwrap();
    let name = "_link".parse()?;
    let before = {
        let pending = f.service.upload_file_authorized(
            &f.project,
            &f.package,
            upload(&name, UploadTarget::Commit, commit(&f.user)),
            body([LINK]),
            &gate,
        );
        tokio::pin!(pending);
        tokio::select! {
            result = &mut pending => panic!("approval should precede apply: {result:?}"),
            ready = timeout(WAIT, pause.entered.notified()) => ready?,
        }
        let mut protected = PackageMetaSpec::default();
        protected.children.flags.push(FlagSpec {
            kind: FlagKind::Access,
            state: FlagState::Disable,
            repository: None,
            arch: None,
        });
        f.service
            .put_package_meta(
                &upstream,
                &input,
                meta_update(
                    &protected,
                    b"<package><access><disable/></access></package>",
                    &f.user,
                ),
            )
            .await?;
        let before = f.state().await?;
        pause.proceed.notify_one();
        let error = timeout(WAIT, &mut pending)
            .await?
            .expect_err("the approved protections changed");
        assert_eq!(error.kind, SourceErrorKind::Conflict);
        before
    };
    assert_eq!(f.state().await?, before);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn commit_missing_and_repository_staging_do_not_approve_or_publish() -> anyhow::Result<()> {
    let f = Fixture::new().await?;
    let deny = Policy {
        reject_kind: Some(CommitCandidateKind::Revision),
        ..Policy::default()
    };
    let name = "hello.txt".parse()?;
    let filelist = FileListCommit {
        entries: vec![CommitEntry {
            name,
            md5: FILE_MD5.parse()?,
            hash: None,
        }],
        target: CommitTarget::Revision,
        validate: false,
        commit: commit(&f.user),
    };
    let before = f.state().await?;
    let missing = f
        .service
        .commit_filelist_authorized(&f.project, &f.package, filelist.clone(), &deny)
        .await?;
    assert_eq!(missing.error.as_deref(), Some("missing"));
    let uploaded = f
        .service
        .upload_file_authorized(
            &f.project,
            &f.package,
            upload(
                &filelist.entries[0].name,
                UploadTarget::Repository,
                commit(&f.user),
            ),
            body([FILE]),
            &deny,
        )
        .await?;
    assert!(uploaded.directory.is_none());
    assert!(deny.seen.lock().unwrap().is_empty());
    assert!(deny.read.lock().unwrap().is_empty());
    assert_eq!(f.state().await?, before);
    let rejected = f
        .service
        .commit_filelist_authorized(&f.project, &f.package, filelist.clone(), &deny)
        .await
        .expect_err("the uploaded bytes still need an approved candidate");
    assert_eq!(rejected.kind, SourceErrorKind::Forbidden);
    assert_eq!(f.state().await?, before);
    f.service
        .commit_filelist_authorized(&f.project, &f.package, filelist, &Policy::default())
        .await?;
    assert_eq!(f.state().await?.revisions, 1);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn commit_filelist_receipt_pins_expanded_link_when_target_head_moves() -> anyhow::Result<()> {
    assert_pinned_link_receipt(None).await
}

#[tokio::test]
async fn commit_filelist_receipt_expands_link_by_digest_while_local_service_is_pending()
-> anyhow::Result<()> {
    assert_pinned_link_receipt(Some(ACTIVE_PLAN)).await
}

async fn assert_pinned_link_receipt(plan: Option<&'static [u8]>) -> anyhow::Result<()> {
    const LOCAL: &[u8] = b"local source";

    let f = Fixture::new().await?;
    let upstream = "Bridge".parse()?;
    let input = "input".parse()?;
    f.add_package(&upstream, &input, &ProjectMetaSpec::default())
        .await?;
    let base = "base.txt".parse()?;
    let options = commit(&f.user);
    let target = f
        .service
        .upload_file(
            &upstream,
            &input,
            upload(&base, UploadTarget::Commit, options),
            body([FILE]),
        )
        .await?
        .directory
        .expect("upstream commit receipt");
    let target_srcmd5 = Some(DirectorySource::Digest(digest(&target).clone()));

    let policy = Policy::default();
    let files = [("_link", LINK), ("local.txt", LOCAL)];
    let mut entries = Vec::with_capacity(files.len() + usize::from(plan.is_some()));
    for (name, bytes) in files
        .into_iter()
        .chain(plan.map(|bytes| ("_service", bytes)))
    {
        let name = name.parse()?;
        let blob = f
            .service
            .upload_file_authorized(
                &f.project,
                &f.package,
                upload(&name, UploadTarget::Repository, options),
                body([bytes]),
                &policy,
            )
            .await?
            .blob;
        entries.push(CommitEntry {
            name,
            md5: blob.md5,
            hash: Some(format!("sha256:{}", blob.sha256)),
        });
    }
    let receipt = f
        .service
        .commit_filelist_authorized(
            &f.project,
            &f.package,
            FileListCommit {
                entries,
                validate: true,
                target: CommitTarget::Revision,
                commit: options,
            },
            &policy,
        )
        .await?;
    assert_eq!(receipt.rev, Some(revision("1")));
    let info = linkinfo(&receipt);
    assert_eq!(info.srcmd5, target_srcmd5);
    assert_eq!(info.lsrcmd5.as_ref(), Some(digest(&receipt)));
    let expanded = info.xsrcmd5.as_ref().expect("commit expansion digest");
    assert_ne!(expanded, digest(&receipt));

    f.service
        .upload_file(
            &upstream,
            &input,
            upload(&base, UploadTarget::Commit, options),
            body([b"new upstream content"]),
        )
        .await?;
    // osc uses the receipt digest to read the expanded commit, without asking
    // the server to expand the floating link again.
    let pinned = ReadOptions {
        rev: Some(expanded.as_str().parse()?),
        ..ReadOptions::default()
    };
    let directory = f
        .service
        .list_files(&f.project, &f.package, &pinned)
        .await?;
    assert_eq!(digest(&directory), expanded);
    assert_eq!(linkinfo(&directory).srcmd5, target_srcmd5);
    let files: Vec<_> = directory
        .items
        .iter()
        .filter_map(|item| match item {
            DirectoryItem::Entry(entry) => entry.name.as_deref(),
            _ => None,
        })
        .collect();
    let expected: &[&str] = if plan.is_some() {
        &["_service", "base.txt", "local.txt"]
    } else {
        &["base.txt", "local.txt"]
    };
    assert_eq!(files, expected);
    for (name, expected) in [(&base, FILE), (&"local.txt".parse()?, LOCAL)] {
        let opened = f
            .service
            .open_file(&f.project, &f.package, name, &pinned, None)
            .await?;
        assert_eq!(collect(opened.body).await.as_slice(), expected);
    }
    let floating = f
        .service
        .list_files(
            &f.project,
            &f.package,
            &ReadOptions {
                expand: true,
                ..ReadOptions::default()
            },
        )
        .await;
    if plan.is_some() {
        assert_eq!(
            floating
                .expect_err("floating expansion must still wait for the local service")
                .code,
            "source_service_running"
        );
    } else {
        assert_ne!(digest(&floating?), expanded);
    }
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn commit_receipt_reports_running_service_mark_for_committed_revision() -> anyhow::Result<()>
{
    let f = Fixture::new().await?;
    let policy = Policy::default();
    let name = "_service".parse()?;
    for (rev, plan) in [(1, ACTIVE_PLAN), (2, UPDATED_PLAN)] {
        let receipt = f
            .service
            .upload_file_authorized(
                &f.project,
                &f.package,
                upload(&name, UploadTarget::Commit, commit(&f.user)),
                body([plan]),
                &policy,
            )
            .await?
            .directory
            .expect("service commit receipt");
        let (run, tree) = {
            let mut conn = f.db.db().pool().acquire().await?;
            let run = service_runs::get(
                &mut conn,
                RunSelector::Revision(f.package_id, Rev::new(rev)),
            )
            .await?
            .expect("service run for the committed revision");
            let tree = PgSources
                .get_tree(&mut conn, f.package_id, digest(&receipt))
                .await?
                .expect("committed service tree");
            (run, tree)
        };
        assert_eq!(run.state, RunState::Pending);
        assert_eq!(receipt.rev, Some(revision(&rev.to_string())));
        assert_eq!(digest(&receipt), &run.srcmd5);
        let mark = tree.iter().find_map(|entry| match entry {
            TreeEntry::Pseudo {
                kind: PseudoEntry::Service,
                md5,
            } => Some(md5),
            _ => None,
        });
        assert_eq!(mark, Some(&run.mark.0), "service mark for revision {rev}");
        let info = receipt
            .items
            .iter()
            .find_map(|item| match item {
                DirectoryItem::ServiceInfo(info) => Some(info),
                _ => None,
            })
            .expect("service state in the commit receipt");
        assert_eq!(info.code.as_deref(), Some("running"));
    }
    f.close().await;
    Ok(())
}

#[derive(Debug)]
struct Seen {
    kind: CommitCandidateKind,
    controls: [Option<(Sha256, u64, Bytes)>; 3],
    links: Vec<(i64, Option<Rev>)>,
    repositories: Vec<(Option<bool>, Option<bool>)>,
}

#[derive(Default)]
struct Pause {
    entered: Notify,
    proceed: Notify,
}

#[derive(Default)]
struct Policy {
    seen: Mutex<Vec<Seen>>,
    read: Mutex<Vec<ReadObservation>>,
    reject_kind: Option<CommitCandidateKind>,
    reject_project: Option<ProjectName>,
    pause: Option<Pause>,
}

impl Policy {
    fn pop(&self) -> Seen {
        self.seen
            .lock()
            .expect("candidate observations lock")
            .pop()
            .expect("observed candidate")
    }
}

fn denied() -> SourceServiceError {
    SourceServiceError::new(
        SourceErrorKind::Forbidden,
        "commit_denied",
        "candidate not allowed",
    )
}

impl ServiceAccess for Policy {
    fn check<'a>(&'a self, _: &'a ProjectName, _: Option<&'a PackageName>) -> SourceFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn commit_policy(&self) -> Option<&dyn CommitAccess> {
        Some(self)
    }
}

impl CommitAccess for Policy {
    fn check_dependency<'a>(&'a self, observation: &'a ReadObservation) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            self.read
                .lock()
                .expect("dependency observations lock")
                .push(observation.clone());
            if self.reject_project.as_ref() == Some(&observation.project) {
                return Err(denied());
            }
            Ok(())
        })
    }

    fn validate_candidate<'a>(
        &'a self,
        candidate: &'a CommitCandidate<'_>,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            let mut controls = [None, None, None];
            let wrong: Sha256 = "0".repeat(64).parse().expect("valid SHA-256");
            for (slot, control) in CONTROLS.into_iter().enumerate() {
                let error = candidate
                    .read_control(control, &wrong)
                    .await
                    .expect_err("a candidate can only read its own exact control digest");
                assert_eq!(error.kind, SourceErrorKind::NotFound);
                if let Some(info) = candidate.control(control) {
                    let bytes = candidate.read_control(control, info.sha256).await?;
                    controls[slot] = Some((info.sha256.clone(), info.size, bytes));
                }
            }
            let seen = Seen {
                kind: candidate.kind(),
                controls,
                links: candidate
                    .links()
                    .filter_map(|link| link.package_id.map(|id| (id, link.rev)))
                    .collect(),
                repositories: candidate
                    .repositories()
                    .map(|repo| (repo.source_exists, repo.target_exists))
                    .collect(),
            };
            self.seen
                .lock()
                .expect("candidate observations lock")
                .push(seen);
            if self.reject_kind == Some(candidate.kind()) {
                return Err(denied());
            }
            if let Some(pause) = &self.pause {
                pause.entered.notify_one();
                timeout(WAIT, pause.proceed.notified())
                    .await
                    .expect("resume candidate approval");
            }
            Ok(())
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
struct VisibleState {
    upload: Option<SrcMd5>,
    revisions: i64,
    service_runs: i64,
    trees: i64,
    meta: i64,
    events: i64,
}

struct Fixture {
    db: TestDb,
    shard: TestSrcstore,
    service: Arc<dyn SourceService>,
    project: ProjectName,
    package: PackageName,
    package_id: i64,
    user: Login,
}

impl Fixture {
    async fn new() -> anyhow::Result<Self> {
        let db = TestDb::start().await;
        let shard = TestSrcstore::start(db.db()).await;
        register_other_shards(db.db()).await;
        let service = source_service(db.db(), &shard);
        let mut fixture = Self {
            db,
            shard,
            service,
            project: "Candidate".parse()?,
            package: "sample".parse()?,
            package_id: 0,
            user: "author".parse()?,
        };
        fixture.package_id = fixture
            .add_package(
                &fixture.project,
                &fixture.package,
                &projects::project_meta(vec![projects::repository("consumer", vec![])]),
            )
            .await?;
        Ok(fixture)
    }

    async fn add_package(
        &self,
        project: &ProjectName,
        package: &PackageName,
        meta: &ProjectMetaSpec,
    ) -> anyhow::Result<i64> {
        self.service
            .create_project(project, meta_update(meta, b"<project/>", &self.user))
            .await?;
        let package = self
            .service
            .create_package(
                project,
                package,
                meta_update(&PackageMetaSpec::default(), b"<package/>", &self.user),
            )
            .await?;
        Ok(package.id)
    }

    async fn state(&self) -> anyhow::Result<VisibleState> {
        let mut conn = self.db.db().pool().acquire().await?;
        let upload = PgSources.get_upload(&mut conn, self.package_id).await?;
        let (revisions, service_runs, trees, meta, events) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM source_revisions WHERE package_id = $1),
                    (SELECT count(*) FROM source_service_runs WHERE package_id = $1),
                    (SELECT count(*) FROM source_trees WHERE package_id = $1),
                    (SELECT count(*) FROM meta_revisions), (SELECT count(*) FROM events)",
        )
        .bind(self.package_id)
        .fetch_one(&mut *conn)
        .await?;
        Ok(VisibleState {
            upload,
            revisions,
            service_runs,
            trees,
            meta,
            events,
        })
    }

    async fn close(self) {
        drop(self.service);
        drop(self.shard);
        self.db.close().await;
    }
}
