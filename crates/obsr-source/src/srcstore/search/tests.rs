use axum::body::Body;
use obsr_db::search::backfill::{Report, scan_batch};
use obsr_db::search::query::{Details, PgSearch, SearchRow};
use obsr_db::source::meta::{ProjectMetaChildren, RepositorySpec};
use obsr_db::source::packages::Package;
use obsr_db::source::projects::{Project, ProjectMetaSpec, ProjectViewer};
use obsr_db::source::revisions::RevisionSelector;
use obsr_model::search::{Page, Predicate, Resource};
use obsr_storage_client::v1::CommitTarget;

use super::*;
use crate::commitinfo_pg::Fixture;

#[test]
fn source_search_changelogs_recognize_tracker_forms_without_substring_matches() {
    let issues = parse::changes(
        b"boo # 47, bnc:47 and BSC#47; fakeboo#51 and boo#3things \
          CVE-2026-2241, fate # 344, github#suse/example#9 and bko#4, K#4.",
    )
    .expect("parse changelog references");
    assert_eq!(
        issues,
        [
            ("bko", "4"),
            ("bnc", "47"),
            ("cve", "2026-2241"),
            ("fate", "344"),
            ("gh", "suse/example#9"),
        ]
        .into_iter()
        .map(|(tracker, issue)| (tracker.into(), issue.into()))
        .collect()
    );
}

#[test]
fn source_search_patchinfo_reads_direct_issues_and_rejects_invalid_documents() {
    let input = br#"<?xml version="1.0"?>
        <patchinfo>
            <issue tracker="boo" id="005"/>
            <issue id="005" tracker="bsc"/>
            <issue tracker="custom" id="A&amp;B">optional text &#x26;</issue>
            <description><![CDATA[<issue tracker="boo" id="bad"/>]]></description>
        </patchinfo>"#;
    assert_eq!(
        parse::patchinfo(input).expect("parse patchinfo"),
        [
            ("bnc".into(), "005".into()),
            ("custom".into(), "A&B".into())
        ]
        .into_iter()
        .collect()
    );
    for malformed in [
        "<patchinfo><issue tracker='bnc'/></patchinfo>",
        "<patchinfo><issue id='5' tracker='bnc'>",
        "<patchinfo/><patchinfo/>",
        "<!DOCTYPE patchinfo [<!ENTITY issue '5'>]><patchinfo/>",
        "<patchinfo><description>&unknown;</description></patchinfo>",
    ] {
        assert!(
            parse::patchinfo(malformed.as_bytes()).is_err(),
            "invalid patchinfo accepted: {malformed}"
        );
    }
}

#[test]
fn source_search_channel_preserves_list_and_binary_scopes() {
    let input = br#"<channel>
        <product project="Home" name="example"/>
        <target project="Home:Updates" repository="standard"><disabled/></target>
        <binaries project="Home" repository="standard" arch="i586">
            <binary name="example" package="source:flavor" binaryarch="noarch"/>
            <binary name="custom" project="Home:Other" repository="special" arch="aarch64"/>
        </binaries>
        <binaries><binary name="other"/></binaries>
    </channel>"#;
    let lists = parse::channel(input).expect("parse OBS channel");
    assert_eq!(
        lists,
        [
            parse::BinaryList {
                project: Some("Home".parse().expect("valid project")),
                repository: Some("standard".parse().expect("valid repository")),
                arch: Some("i586".into()),
                binaries: vec![
                    parse::Binary {
                        name: "example".into(),
                        binaryarch: Some("noarch".into()),
                        arch: None,
                        project: None,
                        repository: None,
                        package: Some("source".parse().expect("valid base package")),
                    },
                    parse::Binary {
                        name: "custom".into(),
                        binaryarch: None,
                        arch: Some("aarch64".into()),
                        project: Some("Home:Other".parse().expect("valid project")),
                        repository: Some("special".parse().expect("valid repository")),
                        package: None,
                    },
                ],
            },
            parse::BinaryList {
                project: None,
                repository: None,
                arch: None,
                binaries: vec![parse::Binary {
                    name: "other".into(),
                    binaryarch: None,
                    arch: None,
                    project: None,
                    repository: None,
                    package: None,
                }],
            },
        ]
    );
    for malformed in [
        "<channel><binaries><binary/></binaries></channel>",
        "<channel><binaries/></channel>",
        "<channel><binary name='flat'/></channel>",
    ] {
        assert!(
            parse::channel(malformed.as_bytes()).is_err(),
            "invalid channel accepted: {malformed}"
        );
    }
}

#[tokio::test]
async fn source_search_projects_patchinfo_and_channels_to_a_repo_without_architectures() {
    let fixture = Fixture::start().await;
    let project = fixture.project("Home:Channels", None).await;
    let target_project = fixture.project("Home:Updates", None).await;
    configure_target_repo(&fixture, &target_project).await;
    let target = fixture
        .package(
            &target_project,
            &"producer".parse().expect("valid target name"),
        )
        .await;
    let package = fixture
        .package(
            &project,
            &"updates".parse().expect("valid channel package name"),
        )
        .await;
    let patchinfo =
        br#"<patchinfo><issue tracker="bsc" id="17"/><issue tracker="bnc" id="17"/></patchinfo>"#;
    let channel =
        br#"<channel><binaries project="Home:Updates" repository="standard" arch="x86_64">
        <binary name="application" package="producer:flavor" binaryarch="noarch"/>
        <binary name="application" package="producer" binaryarch="noarch"/>
    </binaries></channel>"#;
    let version = revision(
        &fixture,
        &project,
        &package,
        &[
            ("source.changes", b"boo#19 ignored for patchinfo"),
            ("_patchinfo", patchinfo),
            ("_channel", channel),
        ],
    )
    .await;
    project_version(&fixture, version).await;
    assert_eq!(issue_rows(&fixture).await, [issue("bnc", "17")]);
    assert_eq!(
        search(&fixture, Resource::Channel).await,
        [SearchRow {
            name: "updates.Home_Channels".into(),
            project: Some("Home:Channels".into()),
            details: Details::Channel {
                package: "updates".into(),
            },
        }]
    );
    assert_eq!(
        search(&fixture, Resource::ChannelBinary).await,
        [SearchRow {
            name: "application".into(),
            project: Some("Home:Channels".into()),
            details: Details::ChannelBinary {
                package: "updates".into(),
                channel: "updates.Home_Channels".into(),
                arch: Some("noarch".into()),
                destination_project: Some("Home:Updates".into()),
                destination_package: Some("producer".into()),
                destination_repository: Some("standard".into()),
            },
        }]
    );

    delete(&fixture, &target).await;
    fixture.package(&target_project, &target.name).await;
    project_version(&fixture, version).await;
    assert!(
        search(&fixture, Resource::ChannelBinary).await.is_empty(),
        "replaying a complete revision must not attach a previous channel to a replacement target"
    );
    fixture.close().await;
}

#[tokio::test]
async fn source_search_advancing_removing_and_recreating_source_never_exposes_old_facts() {
    let fixture = Fixture::start().await;
    let owner = fixture.project("Home:Source", None).await;
    let package = fixture
        .package(
            &owner,
            &"source".parse().expect("valid source package name"),
        )
        .await;
    let files: &[(&str, &'static [u8])] = &[
        ("a.changes", b"boo#27"),
        ("b.changes", b"bnc:27 and bsc#28"),
    ];
    let first = revision(&fixture, &owner, &package, files).await;
    project_version(&fixture, first).await;
    assert_eq!(
        issue_rows(&fixture).await,
        [issue("bnc", "27"), issue("bnc", "28")]
    );

    let empty = revision(&fixture, &owner, &package, &[]).await;
    assert!(issue_rows(&fixture).await.is_empty());
    project_version(&fixture, first).await;
    assert_eq!(
        sweep(&fixture).await.pending,
        1,
        "stale work did not complete HEAD"
    );
    project_version(&fixture, empty).await;
    assert_eq!(
        sweep(&fixture).await.completed,
        1,
        "file removal records an empty batch"
    );
    assert!(issue_rows(&fixture).await.is_empty());

    let restored = revision(&fixture, &owner, &package, files).await;
    assert!(
        issue_rows(&fixture).await.is_empty(),
        "reusing an old tree is not reusing its projection"
    );
    project_version(&fixture, restored).await;
    assert_eq!(
        issue_rows(&fixture).await,
        [issue("bnc", "27"), issue("bnc", "28")]
    );
    delete(&fixture, &package).await;
    let replacement = fixture.package(&owner, &package.name).await;
    let current = revision(&fixture, &owner, &replacement, &[("a.changes", b"boo#37")]).await;
    project_version(&fixture, first).await;
    project_version(&fixture, empty).await;
    project_version(&fixture, restored).await;
    assert_eq!(sweep(&fixture).await.pending, 1);
    project_version(&fixture, current).await;
    assert_eq!(issue_rows(&fixture).await, [issue("bnc", "37")]);
    fixture.close().await;
}

#[tokio::test]
async fn source_search_projects_original_link_tree_without_inheriting_target_changelogs() {
    let fixture = Fixture::start().await;
    let owner = fixture.project("Home:Source", None).await;
    let target = fixture
        .package(
            &owner,
            &"origin".parse().expect("valid target package name"),
        )
        .await;
    revision(&fixture, &owner, &target, &[("a.changes", b"boo#81")]).await;
    let link = fixture
        .package(&owner, &"link".parse().expect("valid link package name"))
        .await;
    let version = revision(
        &fixture,
        &owner,
        &link,
        &[
            ("_link", br#"<link package="origin"/>"#),
            ("b.changes", b"bsc#82"),
        ],
    )
    .await;
    project_version(&fixture, version).await;
    assert_eq!(issue_rows(&fixture).await, [issue("bnc", "82")]);
    fixture.close().await;
}

#[tokio::test]
async fn source_search_bad_input_stays_pending_and_can_be_rebuilt_from_original_blob() {
    let fixture = Fixture::start().await;
    let owner = fixture.project("Home:Source", None).await;
    let package = fixture
        .package(
            &owner,
            &"source".parse().expect("valid source package name"),
        )
        .await;
    let malformed = revision(
        &fixture,
        &owner,
        &package,
        &[(
            "_patchinfo",
            b"<patchinfo><issue tracker='bnc'/></patchinfo>",
        )],
    )
    .await;
    assert!(
        fixture.state.project_search(malformed).await.is_err(),
        "missing patchinfo ID cannot turn into a completed empty batch"
    );
    assert_eq!(sweep(&fixture).await.pending, 1);

    let version = revision(&fixture, &owner, &package, &[("a.changes", b"bsc#47")]).await;
    let mut conn = fixture
        .state
        .db()
        .pool()
        .acquire()
        .await
        .expect("read HEAD");
    let head = PgSources
        .get_revision(&mut conn, package.id, RevisionSelector::Latest)
        .await
        .expect("load current revision")
        .expect("there is a source revision");
    let tree = PgSources
        .get_tree(&mut conn, package.id, &head.srcmd5)
        .await
        .expect("load registered tree")
        .expect("there is a registered tree");
    drop(conn);
    let [TreeEntry::File { name, md5, .. }] = tree.as_slice() else {
        panic!("expected only the changelog in the original tree");
    };
    let path = blob_path(&package.name, md5, name).expect("resolve source storage path");
    fixture
        .state
        .volume()
        .remove_file(&path)
        .await
        .expect("simulate a missing registered blob");
    assert!(
        matches!(
            fixture.state.project_search(version).await,
            Err(SourceProjectionError(Failure::Input {
                error: InputError::Store(StoreError::NotFound),
                ..
            }))
        ),
        "missing metadata must not complete the projection"
    );
    replace_blob(&fixture, &path, b"bsc#99").await;
    assert!(matches!(
        fixture.state.project_search(version).await,
        Err(SourceProjectionError(Failure::Input {
            error: InputError::BlobMismatch,
            ..
        }))
    ));
    assert!(issue_rows(&fixture).await.is_empty());
    assert_eq!(
        sweep(&fixture).await.pending,
        1,
        "corrupt input does not finish backfill"
    );

    replace_blob(&fixture, &path, b"bsc#47").await;
    project_version(&fixture, version).await;
    let original = issue_rows(&fixture).await;
    assert_eq!(original, [issue("bnc", "47")]);
    fixture
        .state
        .volume()
        .remove_file(&path)
        .await
        .expect("remove original blob after the batch is complete");
    project_version(&fixture, version).await;
    assert_eq!(issue_rows(&fixture).await, original);
    assert_eq!(sweep(&fixture).await.completed, 1);
    fixture.close().await;
}

async fn configure_target_repo(fixture: &Fixture, project: &Project) {
    let mut tx = fixture
        .state
        .db()
        .pool()
        .begin()
        .await
        .expect("begin repo setup");
    PgProjects
        .replace_meta(
            &mut tx,
            project.id,
            &ProjectMetaSpec {
                children: ProjectMetaChildren {
                    repositories: vec![RepositorySpec {
                        name: "standard".parse().expect("valid repository name"),
                        rebuild: None,
                        block: None,
                        linked_build: None,
                        paths: Vec::new(),
                        architectures: Vec::new(),
                    }],
                    ..ProjectMetaChildren::default()
                },
                ..ProjectMetaSpec::default()
            },
        )
        .await
        .expect("configure test destination repository");
    tx.commit().await.expect("commit repo setup");
}

async fn revision(
    fixture: &Fixture,
    project: &Project,
    package: &Package,
    files: &[(&str, &'static [u8])],
) -> SourceVersion {
    let mut entries = Vec::with_capacity(files.len());
    for &(name, content) in files {
        entries.push(
            fixture
                .upload(
                    project,
                    package,
                    name.parse().expect("valid file name"),
                    Body::from(content),
                )
                .await,
        );
    }
    fixture
        .commit(project, package, CommitTarget::Revision, entries)
        .await;
    let mut conn = fixture
        .state
        .db()
        .pool()
        .acquire()
        .await
        .expect("read revision ID");
    let head = PgSources
        .get_revision(&mut conn, package.id, RevisionSelector::Latest)
        .await
        .expect("query latest test revision")
        .expect("source commit creates revision");
    SourceVersion {
        package_id: package.id,
        revision_id: head.id,
    }
}

async fn project_version(fixture: &Fixture, version: SourceVersion) {
    fixture
        .state
        .project_search(version)
        .await
        .expect("project source search facts");
}

async fn search(fixture: &Fixture, resource: Resource) -> Vec<SearchRow> {
    let mut conn = fixture
        .state
        .db()
        .pool()
        .acquire()
        .await
        .expect("begin search");
    PgSearch::search(
        &mut conn,
        ProjectViewer::Admin,
        resource,
        &Predicate::All,
        Page::default(),
    )
    .await
    .expect("read visible search facts")
    .rows
}

async fn issue_rows(fixture: &Fixture) -> Vec<SearchRow> {
    search(fixture, Resource::Issue).await
}

fn issue(tracker: &str, name: &str) -> SearchRow {
    SearchRow {
        name: name.into(),
        project: None,
        details: Details::Issue {
            tracker: tracker.into(),
        },
    }
}

async fn sweep(fixture: &Fixture) -> Report {
    loop {
        if let Some(report) = scan_batch(fixture.state.db(), 10)
            .await
            .expect("discover pending work")
        {
            return report;
        }
    }
}

async fn delete(fixture: &Fixture, package: &Package) {
    let mut tx = fixture
        .state
        .db()
        .pool()
        .begin()
        .await
        .expect("begin archive");
    PgPackages
        .soft_delete(&mut tx, package.id)
        .await
        .expect("archive the package");
    tx.commit().await.expect("commit package archive");
}

async fn replace_blob(fixture: &Fixture, path: &obsr_filestore::VolumePath, bytes: &[u8]) {
    let mut writer = fixture
        .state
        .volume()
        .writer()
        .await
        .expect("open fixture blob writer");
    writer
        .write_chunk(bytes)
        .await
        .expect("write replacement bytes");
    writer
        .commit_replace(path)
        .await
        .expect("replace fixture blob");
}
