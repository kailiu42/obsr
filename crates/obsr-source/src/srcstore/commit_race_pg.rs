use std::pin::pin;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::response::IntoResponse as _;
use obsr_db::source::packages::Package;
use obsr_db::source::projects::Project;
use obsr_storage_client::v1::ErrorBody;
use sqlx::Postgres;
use sqlx::pool::PoolConnection;

use super::*;
use crate::commitinfo_pg::Fixture;

const OPTIMISTIC: usize = 1;
const FINAL: usize = 3;

#[tokio::test]
async fn approved_staged_predecessor_is_not_published_after_locked_dependency_drift() {
    let fixture = Fixture::start().await;
    let project = fixture.project("CommitRace", None).await;
    let target = TestPackage::new(&fixture, &project, "input").await;
    let source = TestPackage::new(&fixture, &project, "source").await;
    target.commit(Vec::new()).await;
    let (rev, head) = source.commit(Vec::new()).await;
    let link = source.upload("_link", br#"<link package="input"/>"#).await;
    let staged = source.stage(vec![link.clone()]).await;
    let requested = source.upload("requested", b"replacement").await;
    let mut change = source.change(CommitFiles::Full(vec![requested]));
    let draft = source.approved_draft(&mut change).await;

    let winner = target.upload("content", b"new dependency tree").await;
    target.commit(vec![winner]).await;
    let before = source.write_counts().await;
    assert_error(
        source.apply(&change, draft, OPTIMISTIC).await,
        StatusCode::CONFLICT,
        "stale_revision",
    )
    .await;
    source.assert_head(rev.get(), &head).await;
    source.assert_upload(&staged, &[&link]).await;
    assert_eq!(source.write_counts().await, before);
    fixture.close().await;
}

#[tokio::test]
async fn approved_upload_discard_checks_locked_upload_before_clearing_it() {
    let fixture = Fixture::start().await;
    let project = fixture.project("CommitRace", None).await;
    let pkg = TestPackage::new(&fixture, &project, "pkg").await;
    let (rev, head) = pkg.commit(Vec::new()).await;
    let initial = pkg.upload("initial", b"old staged tree").await;
    pkg.stage(vec![initial]).await;
    let mut discard = pkg.change(CommitFiles::DeleteUpload);
    let draft = pkg.approved_draft(&mut discard).await;

    let winner = pkg.upload("winner", b"new staged tree").await;
    let upload = pkg.stage(vec![winner.clone()]).await;
    let before = pkg.write_counts().await;
    assert_error(
        pkg.apply(&discard, draft, FINAL).await,
        StatusCode::CONFLICT,
        "stale_revision",
    )
    .await;
    pkg.assert_head(rev.get(), &head).await;
    pkg.assert_upload(&upload, &[&winner]).await;
    assert_eq!(pkg.write_counts().await, before);
    fixture.close().await;
}

// Pause writer A after drafting, commit writer B through the router, then resume A.
// Holding two drafts lets both apply modes see exactly the same pre-B inputs.

#[tokio::test]
async fn full_replacement_can_commit_over_a_new_nonlink_head() {
    let fixture = Fixture::start().await;
    let project = fixture.project("CommitRace", None).await;
    let pkg = TestPackage::new(&fixture, &project, "pkg").await;
    pkg.commit(vec![]).await;
    let a = pkg.upload("a", b"writer A").await;
    let change = pkg.change(CommitFiles::Full(vec![a.clone()]));
    let draft = pkg.draft(&change).await;

    let b = pkg.upload("b", b"writer B").await;
    let (rev_b, _) = pkg.commit(vec![b]).await;

    let response = pkg
        .apply(&change, draft, OPTIMISTIC)
        .await
        .expect("apply full replacement");
    pkg.assert_commit(response, rev_b.get() + 1, &[&a]).await;
    fixture.close().await;
}

#[tokio::test]
async fn stale_delta_recomposes_against_the_locked_tree() {
    let fixture = Fixture::start().await;
    let project = fixture.project("CommitRace", None).await;
    let pkg = TestPackage::new(&fixture, &project, "pkg").await;
    let old = pkg.upload("old", b"file replaced by writer B").await;
    pkg.commit(vec![old]).await;
    let a = pkg.upload("a", b"writer A").await;
    let change = pkg.change(CommitFiles::Delta {
        put: vec![a.clone()],
        delete: vec![],
    });
    let first = pkg.draft(&change).await;
    let last = pkg.draft(&change).await;

    let b = pkg.upload("b", b"writer B").await;
    let (rev_b, _) = pkg.commit(vec![b.clone()]).await;

    assert_eq!(
        pkg.apply(&change, first, OPTIMISTIC)
            .await
            .expect("optimistic delta"),
        None,
        "a stale delta must retry before writing",
    );
    let response = pkg
        .apply(&change, last, FINAL)
        .await
        .expect("recompose delta under lock");
    pkg.assert_commit(response, rev_b.get() + 1, &[&a, &b])
        .await;
    fixture.close().await;
}

#[tokio::test]
async fn stale_validation_requires_a_hash_for_a_file_no_longer_in_head() {
    let fixture = Fixture::start().await;
    let project = fixture.project("CommitRace", None).await;
    let pkg = TestPackage::new(&fixture, &project, "pkg").await;
    let file = pkg.upload("file", b"still on disk after deletion").await;
    pkg.commit(vec![file.clone()]).await;
    let mut change = pkg.change(CommitFiles::Full(vec![file.clone()]));
    change.request.validate = true;
    let first = pkg.draft(&change).await;
    let last = pkg.draft(&change).await;

    let (rev_b, tree_b) = pkg.commit(vec![]).await;

    assert_eq!(
        pkg.apply(&change, first, OPTIMISTIC)
            .await
            .expect("optimistic validation"),
        None,
        "validation based on the old head must retry",
    );
    assert_eq!(
        pkg.apply(&change, last, FINAL)
            .await
            .expect("revalidate files under lock"),
        Some(CommitResponse::Missing {
            entries: vec![CommitEntry {
                hash: Some("missing".to_owned()),
                ..file
            }],
        }),
        "a blob that still exists cannot bypass hash negotiation",
    );
    pkg.assert_head(rev_b.get(), &tree_b).await;
    fixture.close().await;
}

#[tokio::test]
async fn unlink_discards_the_expanded_floor_when_the_locked_head_is_nonlink() {
    let fixture = Fixture::start().await;
    let project = fixture.project("CommitRace", None).await;
    let target = TestPackage::new(&fixture, &project, "linktarget").await;
    let spec = target
        .upload(
            "linktarget.spec",
            b"Name: linktarget\nVersion: 1\nRelease: 9\n",
        )
        .await;
    target.commit(vec![spec]).await;
    let raced = TestPackage::new(&fixture, &project, "raced").await;
    let serial = TestPackage::new(&fixture, &project, "serial").await;
    let link = b"<link package=\"linktarget\"/>\n";
    let raced_link = raced.upload("_link", link).await;
    raced.commit(vec![raced_link]).await;
    let serial_link = serial.upload("_link", link).await;
    let (_, srcmd5) = serial.commit(vec![serial_link]).await;
    let expanded = expand_tree(
        &fixture.state,
        &project.name,
        &serial.package.name,
        ExpandRequest {
            srcmd5,
            linkrev: None,
        },
    )
    .await
    .expect("expand the original link");
    assert_eq!(
        expanded.vrev.as_ref().map(VRev::as_str),
        Some("10"),
        "the original link has a higher floor than the serial successor",
    );
    let a_spec = b"Name: pkg\nVersion: 2\nRelease: 2\n";
    let a = raced.upload("raced.spec", a_spec).await;
    let change = raced.change(CommitFiles::Full(vec![a.clone()]));
    let draft = raced.draft(&change).await;

    let b = raced
        .upload("notes", b"no recipe, so version stays unknown")
        .await;
    let (rev_b, _) = raced.commit(vec![b]).await;
    let response = raced
        .apply(&change, draft, OPTIMISTIC)
        .await
        .expect("apply replacement after writer B unlinked the package");
    let actual = raced.assert_commit(response, rev_b.get() + 1, &[&a]).await;

    let b = serial
        .upload("notes", b"no recipe, so version stays unknown")
        .await;
    let (rev_b, tree_b) = serial.commit(vec![b]).await;
    let b = serial.assert_head(rev_b.get(), &tree_b).await;
    assert_eq!(
        b.version.as_deref(),
        Some("unknown"),
        "transitioning from B to A must still use the predecessor's vrev",
    );
    let a = serial.upload("serial.spec", a_spec).await;
    let (rev_a, tree_a) = serial.commit(vec![a]).await;
    let expected = serial.assert_head(rev_a.get(), &tree_a).await;
    assert_eq!(actual.version.as_deref(), Some("2"));
    assert_eq!(
        actual.vrev, expected.vrev,
        "writer A must get the serial vrev without the obsolete link floor",
    );
    fixture.close().await;
}

#[tokio::test]
async fn unlink_rejects_a_different_link_on_the_final_attempt() {
    let fixture = Fixture::start().await;
    let project = fixture.project("CommitRace", None).await;
    let pkg = TestPackage::new(&fixture, &project, "pkg").await;
    for (name, file, spec) in [
        (
            "first",
            "first.spec",
            b"Name: first\nVersion: 1\nRelease: 9\n".as_slice(),
        ),
        (
            "second",
            "second.spec",
            b"Name: second\nVersion: 1\nRelease: 30\n",
        ),
    ] {
        let target = TestPackage::new(&fixture, &project, name).await;
        let spec = target.upload(file, spec).await;
        target.commit(vec![spec]).await;
    }
    let link = pkg.upload("_link", b"<link package=\"first\"/>\n").await;
    pkg.commit(vec![link]).await;
    let spec = pkg
        .upload("pkg.spec", b"Name: pkg\nVersion: 2\nRelease: 2\n")
        .await;
    let change = pkg.change(CommitFiles::Full(vec![spec]));
    let first = pkg.draft(&change).await;
    let last = pkg.draft(&change).await;

    let link = pkg.upload("_link", b"<link package=\"second\"/>\n").await;
    let (rev_b, tree_b) = pkg.commit(vec![link]).await;

    assert_eq!(
        pkg.apply(&change, first, OPTIMISTIC)
            .await
            .expect("optimistic unlink"),
        None,
        "an unlink seed prepared from a different link must retry",
    );
    assert_error(
        pkg.apply(&change, last, FINAL).await,
        StatusCode::CONFLICT,
        "stale_revision",
    )
    .await;
    pkg.assert_head(rev_b.get(), &tree_b).await;
    fixture.close().await;
}

#[tokio::test]
async fn expected_revision_is_checked_after_the_head_moves() {
    let fixture = Fixture::start().await;
    let project = fixture.project("CommitRace", None).await;
    let pkg = TestPackage::new(&fixture, &project, "pkg").await;
    let (expected, _) = pkg.commit(vec![]).await;
    let a = pkg.upload("a", b"writer A").await;
    let mut change = pkg.change(CommitFiles::Full(vec![a]));
    change.request.expected_rev = Some(expected);
    let first = pkg.draft(&change).await;
    let last = pkg.draft(&change).await;

    let b = pkg.upload("b", b"writer B").await;
    let (rev_b, tree_b) = pkg.commit(vec![b]).await;

    for (draft, attempt) in [(first, OPTIMISTIC), (last, FINAL)] {
        assert_error(
            pkg.apply(&change, draft, attempt).await,
            StatusCode::CONFLICT,
            "stale_revision",
        )
        .await;
    }
    pkg.assert_head(rev_b.get(), &tree_b).await;
    fixture.close().await;
}

#[tokio::test]
async fn stale_delta_delete_returns_not_found_when_the_file_disappears() {
    let fixture = Fixture::start().await;
    let project = fixture.project("CommitRace", None).await;
    let pkg = TestPackage::new(&fixture, &project, "pkg").await;
    let file = pkg.upload("delete-me", b"writer B will remove this").await;
    let change = pkg.change(CommitFiles::Delta {
        put: vec![],
        delete: vec![file.name.clone()],
    });
    pkg.commit(vec![file]).await;
    let first = pkg.draft(&change).await;
    let last = pkg.draft(&change).await;

    let (rev_b, tree_b) = pkg.commit(vec![]).await;

    assert_eq!(
        pkg.apply(&change, first, OPTIMISTIC)
            .await
            .expect("optimistic delete"),
        None,
        "a delete composed from the old tree must retry",
    );
    assert_error(
        pkg.apply(&change, last, FINAL).await,
        StatusCode::NOT_FOUND,
        "file_not_found",
    )
    .await;
    pkg.assert_head(rev_b.get(), &tree_b).await;
    fixture.close().await;
}

#[tokio::test]
async fn full_replacement_autocommits_an_upload_that_appeared_after_drafting() {
    let fixture = Fixture::start().await;
    let project = fixture.project("CommitRace", None).await;
    let pkg = TestPackage::new(&fixture, &project, "pkg").await;
    let (old_rev, _) = pkg.commit(vec![]).await;
    let a = pkg.upload("a", b"writer A").await;
    let change = pkg.change(CommitFiles::Full(vec![a.clone()]));
    let first = pkg.draft(&change).await;
    let last = pkg.draft(&change).await;

    let b = pkg.upload("b", b"staged by writer B").await;
    let (revision, staged_tree) = fixture
        .commit(&project, &pkg.package, CommitTarget::Upload, vec![b])
        .await;
    assert_eq!(
        revision, None,
        "writer B must not advance the numbered head"
    );

    assert_eq!(
        pkg.apply(&change, first, OPTIMISTIC)
            .await
            .expect("optimistic full commit"),
        None,
        "an upload change must invalidate the autocommit plan",
    );
    let response = pkg
        .apply(&change, last, FINAL)
        .await
        .expect("autocommit the newly staged upload");
    pkg.assert_commit(response, old_rev.get() + 2, &[&a]).await;
    let mut conn = pkg.conn().await;
    let staged = PgSources
        .get_revision(
            &mut conn,
            pkg.package.id,
            RevisionSelector::Number(Rev::new(old_rev.get() + 1)),
        )
        .await
        .expect("load the autocommitted revision")
        .expect("writer B's upload must be autocommitted");
    assert_eq!(staged.srcmd5, staged_tree);
    let upload = PgSources
        .get_upload(&mut conn, pkg.package.id)
        .await
        .expect("load the remaining upload");
    assert_eq!(upload, None, "autocommit must consume the upload");
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn checked_file_commits_reject_an_existing_upload() {
    let fixture = Fixture::start().await;
    let project = fixture.project("CommitRace", None).await;
    let pkg = TestPackage::new(&fixture, &project, "pkg").await;
    let (rev, head_tree) = pkg.commit(vec![]).await;
    let staged = pkg.upload("staged", b"writer B's upload").await;
    let staged_tree = pkg.stage(vec![staged.clone()]).await;
    let file = pkg.upload("replacement", b"writer A's file").await;

    for files in [
        CommitFiles::Full(vec![file.clone()]),
        CommitFiles::Delta {
            put: vec![file],
            delete: vec![],
        },
    ] {
        let change = pkg.checked_change(rev, files);
        assert_error(
            change.run().await.map(Some),
            StatusCode::CONFLICT,
            "upload_pending",
        )
        .await;
        pkg.assert_head(rev.get(), &head_tree).await;
        pkg.assert_upload(&staged_tree, &[&staged]).await;
    }
    fixture.close().await;
}

#[tokio::test]
async fn checked_file_commits_reject_an_upload_staged_after_drafting() {
    let fixture = Fixture::start().await;
    let project = fixture.project("CommitRace", None).await;
    let pkg = TestPackage::new(&fixture, &project, "pkg").await;
    let (rev, head_tree) = pkg.commit(vec![]).await;
    let file = pkg.upload("replacement", b"writer A's file").await;
    let full = pkg.checked_change(rev, CommitFiles::Full(vec![file.clone()]));
    let delta = pkg.checked_change(
        rev,
        CommitFiles::Delta {
            put: vec![file],
            delete: vec![],
        },
    );
    let full_drafts = [pkg.draft(&full).await, pkg.draft(&full).await];
    let delta_drafts = [pkg.draft(&delta).await, pkg.draft(&delta).await];

    let staged = pkg.upload("staged", b"writer B's upload").await;
    let staged_tree = pkg.stage(vec![staged.clone()]).await;

    for (change, drafts) in [(&full, full_drafts), (&delta, delta_drafts)] {
        for (draft, attempt) in drafts.into_iter().zip([OPTIMISTIC, FINAL]) {
            assert_error(
                pkg.apply(change, draft, attempt).await,
                StatusCode::CONFLICT,
                "upload_pending",
            )
            .await;
            pkg.assert_head(rev.get(), &head_tree).await;
            pkg.assert_upload(&staged_tree, &[&staged]).await;
        }
    }
    fixture.close().await;
}

#[tokio::test]
async fn checked_full_without_an_upload_appends_one_revision() {
    let fixture = Fixture::start().await;
    let project = fixture.project("CommitRace", None).await;
    let pkg = TestPackage::new(&fixture, &project, "pkg").await;
    let old = pkg.upload("old", b"previous file").await;
    let (rev, head_tree) = pkg.commit(vec![old]).await;
    let previous = pkg.assert_head(rev.get(), &head_tree).await;
    let file = pkg.upload("replacement", b"new file").await;
    let mut change = pkg.checked_change(rev, CommitFiles::Full(vec![file.clone()]));
    change.request.user = "committer".parse().expect("valid test login");
    change.request.comment = Some("Replace sources".to_owned());
    change.request.request_id = Some(42);

    let response = change.run().await.expect("commit with no pending upload");
    let current = pkg
        .assert_commit(Some(response), rev.get() + 1, &[&file])
        .await;
    assert_eq!(current.user_login.as_str(), "committer");
    assert_eq!(current.comment.as_deref(), Some("Replace sources"));
    assert_eq!(current.request_id, Some(42));

    let mut conn = pkg.conn().await;
    let history = PgSources
        .history(&mut conn, pkg.package.id)
        .await
        .expect("read revision history");
    assert_eq!(
        history.as_slice(),
        &[previous, current],
        "checked full must preserve history and append exactly one revision",
    );
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn stale_revision_takes_precedence_over_a_pending_upload() {
    let fixture = Fixture::start().await;
    let project = fixture.project("CommitRace", None).await;
    let pkg = TestPackage::new(&fixture, &project, "pkg").await;
    let (rev, _) = pkg.commit(vec![]).await;
    let file = pkg.upload("replacement", b"writer A's file").await;
    let change = pkg.checked_change(rev, CommitFiles::Full(vec![file]));
    let first = pkg.draft(&change).await;
    let last = pkg.draft(&change).await;

    let winner = pkg.upload("winner", b"writer B's numbered head").await;
    let (head_rev, head_tree) = pkg.commit(vec![winner]).await;
    let staged = pkg.upload("staged", b"writer B's upload").await;
    let staged_tree = pkg.stage(vec![staged.clone()]).await;

    assert_error(
        change.run().await.map(Some),
        StatusCode::CONFLICT,
        "stale_revision",
    )
    .await;
    pkg.assert_head(head_rev.get(), &head_tree).await;
    pkg.assert_upload(&staged_tree, &[&staged]).await;

    for (draft, attempt) in [(first, OPTIMISTIC), (last, FINAL)] {
        assert_error(
            pkg.apply(&change, draft, attempt).await,
            StatusCode::CONFLICT,
            "stale_revision",
        )
        .await;
        pkg.assert_head(head_rev.get(), &head_tree).await;
        pkg.assert_upload(&staged_tree, &[&staged]).await;
    }
    fixture.close().await;
}

#[tokio::test]
async fn same_project_link_target_cannot_change_between_recheck_and_enqueue() {
    let fixture = Fixture::start().await;
    let project = fixture.project("CommitRace", None).await;
    let target = TestPackage::new(&fixture, &project, "target").await;
    let old_base = target.upload("base.txt", b"old linked sources").await;
    let old_md5 = old_base.md5.clone();
    target.commit(vec![old_base]).await;
    let new_base = target.upload("base.txt", b"new linked sources").await;
    let target_change = target.change(CommitFiles::Full(vec![new_base.clone()]));
    let target_draft = target.draft(&target_change).await;

    let source = TestPackage::new(&fixture, &project, "source").await;
    let link = source.upload("_link", br#"<link package="target"/>"#).await;
    let service = source
        .upload(
            "_service",
            br#"<services><service name="set_version"/></services>"#,
        )
        .await;
    let change = source.change(CommitFiles::Full(vec![link, service]));
    let Draft {
        entries, prepared, ..
    } = source.draft(&change).await;
    let prepared = prepared.expect("prepare the linked revision");
    let scan = &prepared
        .current
        .service
        .as_ref()
        .expect("scan the linked service inputs")
        .scan;

    {
        // Split A's apply at the recheck so that B attempts to publish its new
        // HEAD on a second connection before A has inserted or queued anything.
        let mut tx = fixture.state.db().pool().begin().await.expect("begin A");
        assert!(
            Scan::lock_projects(&mut tx, project.id, source.package.id, [scan])
                .await
                .expect("lock the scanned dependencies"),
            "the scanned packages are still live"
        );
        let head = PgSources
            .lock_for_commit(&mut tx, source.package.id)
            .await
            .expect("lock A for commit");
        assert!(
            scan.is_current(&mut tx).await.expect("recheck A's inputs"),
            "B has not yet changed the linked input"
        );
        let mut write_target = pin!(target.apply(&target_change, target_draft, OPTIMISTIC));
        assert!(
            tokio::time::timeout(Duration::from_millis(500), &mut write_target)
                .await
                .is_err(),
            "B completed while A held its checked service inputs but had not enqueued"
        );
        change
            .insert(
                &mut tx,
                source.package.id,
                head.as_ref(),
                (entries, prepared.current, None),
                None,
            )
            .await
            .expect("insert A's linked revision and enqueue its service");
        tx.commit().await.expect("publish A's revision and run");

        let response = tokio::time::timeout(Duration::from_secs(5), write_target)
            .await
            .expect("B resumes after A commits")
            .expect("apply B");
        target.assert_commit(response, 2, &[&new_base]).await;
    }

    let mut conn = source.conn().await;
    let run = services::get(
        &mut conn,
        RunSelector::Revision(source.package.id, Rev::new(1)),
    )
    .await
    .expect("read A's service run")
    .expect("A's service run was enqueued");
    assert_eq!(
        run.state,
        RunState::Pending,
        "A's run is ready for a worker"
    );
    let input = PgSources
        .get_tree(
            &mut conn,
            source.package.id,
            &plan::service_input_key(&run.mark),
        )
        .await
        .expect("read the frozen service input")
        .expect("the linked service has a frozen input tree");
    let expanded = plan::marker(&input, PseudoEntry::LxService)
        .expect("the run references the pre-service expansion")
        .clone()
        .into();
    let tree = PgSources
        .get_tree(&mut conn, source.package.id, &expanded)
        .await
        .expect("read the expansion referenced by the run")
        .expect("the expansion is available");
    assert!(
        tree.iter().any(|entry| matches!(
            entry,
            TreeEntry::File { name, md5, .. } if name.as_str() == "base.txt" && md5 == &old_md5
        )),
        "the enqueued run must use B's old contents, not its new HEAD"
    );
    drop(conn);
    fixture.close().await;
}

struct TestPackage<'a> {
    fixture: &'a Fixture,
    project: &'a Project,
    package: Package,
}

impl<'a> TestPackage<'a> {
    async fn new(fixture: &'a Fixture, project: &'a Project, name: &str) -> Self {
        let package = fixture
            .package(project, &name.parse().expect("valid test package name"))
            .await;
        Self {
            fixture,
            project,
            package,
        }
    }

    fn change(&self, files: CommitFiles) -> Commit<'_> {
        Commit {
            state: &self.fixture.state,
            authorization: Authorization::Local,
            project: &self.project.name,
            package: &self.package.name,
            request: CommitRequest {
                files,
                target: CommitTarget::Revision,
                validate: false,
                user: "tester".parse().expect("valid test login"),
                comment: None,
                request_id: None,
                expected_rev: None,
            },
        }
    }

    fn checked_change(&self, expected: Rev, files: CommitFiles) -> Commit<'_> {
        let mut change = self.change(files);
        change.request.expected_rev = Some(expected);
        change
    }

    async fn conn(&self) -> PoolConnection<Postgres> {
        self.fixture
            .state
            .db()
            .pool()
            .acquire()
            .await
            .expect("checkout PostgreSQL connection")
    }

    async fn draft(&self, change: &Commit<'_>) -> Draft {
        self.draft_with(change, &mut Approval::default()).await
    }

    async fn approved_draft(&self, change: &mut Commit<'_>) -> Draft {
        change.authorization = Authorization::Preview;
        let mut approval = Approval::default();
        let preview = self.draft_with(change, &mut approval).await;
        let fingerprint = change
            .fingerprint(self.project.id, self.package.id, &preview, &approval)
            .expect("fingerprint approved candidates");
        change.authorization = Authorization::Checked(fingerprint.clone());
        let mut approval = Approval::default();
        let mut draft = self.draft_with(change, &mut approval).await;
        assert_eq!(
            change
                .fingerprint(self.project.id, self.package.id, &draft, &approval)
                .unwrap(),
            fingerprint
        );
        draft.approval = Some(approval);
        draft
    }

    async fn draft_with(&self, change: &Commit<'_>, approval: &mut Approval) -> Draft {
        let listed: &[CommitEntry] = match &change.request.files {
            CommitFiles::Full(entries)
            | CommitFiles::MergeServices { put: entries, .. }
            | CommitFiles::Delta { put: entries, .. } => entries,
            CommitFiles::Upload | CommitFiles::DeleteUpload | CommitFiles::RerunServices { .. } => {
                &[]
            }
        };
        match change
            .draft(
                self.project.id,
                self.package.id,
                listed,
                self.conn().await,
                approval,
            )
            .await
            .expect("draft must start from a valid head")
        {
            Ok(draft) => draft,
            Err(response) => panic!("expected writer A to reach apply, got {response:?}"),
        }
    }

    async fn write_counts(&self) -> (i64, i64, i64, i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM source_revisions WHERE package_id = $1),
                    (SELECT count(*) FROM source_service_runs WHERE package_id = $1),
                    (SELECT count(*) FROM source_trees WHERE package_id = $1),
                    (SELECT count(*) FROM meta_revisions), (SELECT count(*) FROM events)",
        )
        .bind(self.package.id)
        .fetch_one(&mut *self.conn().await)
        .await
        .expect("read write counts")
    }

    async fn apply(
        &self,
        change: &Commit<'_>,
        draft: Draft,
        attempt: usize,
    ) -> Result<Option<CommitResponse>, ApiError> {
        change
            .apply(self.project.id, self.package.id, draft, attempt)
            .await
    }

    async fn upload(&self, name: &str, bytes: &'static [u8]) -> CommitEntry {
        self.fixture
            .upload(
                self.project,
                &self.package,
                name.parse().expect("valid test filename"),
                Body::from(bytes),
            )
            .await
    }

    async fn commit(&self, entries: Vec<CommitEntry>) -> (Rev, SrcMd5) {
        let (revision, srcmd5) = self
            .fixture
            .commit(self.project, &self.package, CommitTarget::Revision, entries)
            .await;
        (revision.expect("numbered test revision"), srcmd5)
    }

    async fn stage(&self, entries: Vec<CommitEntry>) -> SrcMd5 {
        let (revision, srcmd5) = self
            .fixture
            .commit(self.project, &self.package, CommitTarget::Upload, entries)
            .await;
        assert_eq!(revision, None, "staging must not create a revision");
        srcmd5
    }

    async fn assert_upload(&self, srcmd5: &SrcMd5, expected: &[&CommitEntry]) {
        let mut conn = self.conn().await;
        let upload = PgSources
            .get_upload(&mut conn, self.package.id)
            .await
            .expect("load staged upload");
        assert_eq!(upload.as_ref(), Some(srcmd5), "staged upload tree");
        self.assert_tree(&mut conn, srcmd5, expected).await;
    }

    async fn assert_head(&self, rev: u64, srcmd5: &SrcMd5) -> SourceRevision {
        let mut conn = self.conn().await;
        let head = PgSources
            .get_revision(&mut conn, self.package.id, RevisionSelector::Latest)
            .await
            .expect("load the latest revision")
            .expect("package has a numbered revision");
        assert_eq!(head.rev, Rev::new(rev), "latest revision number");
        assert_eq!(&head.srcmd5, srcmd5, "latest revision tree");
        head
    }

    async fn assert_commit(
        &self,
        response: Option<CommitResponse>,
        rev: u64,
        expected: &[&CommitEntry],
    ) -> SourceRevision {
        let Some(CommitResponse::Committed {
            revision, srcmd5, ..
        }) = response
        else {
            panic!("expected a successful numbered commit, got {response:?}");
        };
        assert_eq!(revision, Some(Rev::new(rev)), "commit response revision");
        let head = self.assert_head(rev, &srcmd5).await;
        let mut conn = self.conn().await;
        self.assert_tree(&mut conn, &srcmd5, expected).await;
        head
    }

    async fn assert_tree(
        &self,
        conn: &mut PgConnection,
        srcmd5: &SrcMd5,
        expected: &[&CommitEntry],
    ) {
        let tree = PgSources
            .get_tree(conn, self.package.id, srcmd5)
            .await
            .expect("load source tree")
            .expect("source tree is registered");
        let actual: Vec<_> = tree
            .iter()
            .map(|entry| match entry {
                TreeEntry::File { name, md5, .. } => (name, md5),
                _ => panic!("unexpected pseudo-entry: {entry:?}"),
            })
            .collect();
        let expected: Vec<_> = expected
            .iter()
            .map(|file| (&file.name, &file.md5))
            .collect();
        assert_eq!(actual, expected, "source tree file names and digests");
    }
}

async fn assert_error(
    result: Result<Option<CommitResponse>, ApiError>,
    status: StatusCode,
    code: &str,
) {
    let response = result.expect_err("commit should fail").into_response();
    assert_eq!(response.status(), status);
    let body = to_bytes(response.into_body(), 1024)
        .await
        .expect("read commit error");
    let error: ErrorBody = serde_json::from_slice(&body).expect("decode commit error");
    assert_eq!(error.error, code);
}
