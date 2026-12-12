//! Smoke test for the `testing` feature's source storage fixture.
#![cfg(feature = "testing")]

use bytes::Bytes;
use futures_util::stream;
use obsr_backend::source::{
    BackendSourceService, CommitEntry, CommitOptions, CommitTarget, DeferredOptions,
    FileListCommit, MetaUpdate, ReadOptions, SourceService, UploadFile, UploadTarget,
};
use obsr_backend::testing::TestSourceStore;
use obsr_db::source::packages::PackageMetaSpec;
use obsr_db::source::projects::ProjectMetaSpec;
use obsr_db::testing::TestDb;
use obsr_model::types::{FileName, Login, PackageName, ProjectName, Rev};
use obsr_model::xml::directory::{DirectoryItem, DirectoryRevision};

const CONTENT: &[u8] = b"hello world";
const CONTENT_MD5: &str = "5eb63bbbe01eeed093cb22bb8f5acdc3";

#[tokio::test]
async fn fixture_serves_project_package_upload_commit_and_listing() {
    let database = TestDb::start().await;
    let db = database.db();
    let store = TestSourceStore::start(db).await;
    let service = BackendSourceService::connect(db.clone(), store.token_path())
        .expect("configure storage client");
    let project: ProjectName = "Fixture:Smoke".parse().expect("project name");
    let package: PackageName = "hello".parse().expect("package name");
    let file: FileName = "hello.txt".parse().expect("file name");
    let user: Login = "tester".parse().expect("login");

    let created = service
        .create_project(
            &project,
            MetaUpdate {
                spec: &ProjectMetaSpec::default(),
                xml: b"<project name=\"Fixture:Smoke\"/>",
                user: &user,
                comment: None,
                request_id: None,
            },
        )
        .await
        .expect("create project");
    assert_eq!(created.src_shard_id, store.shard_id());
    assert_eq!(created.repo_shard_id, store.repo_shard_id());
    service
        .create_package(
            &project,
            &package,
            MetaUpdate {
                spec: &PackageMetaSpec::default(),
                xml: b"<package project=\"Fixture:Smoke\" name=\"hello\"/>",
                user: &user,
                comment: None,
                request_id: None,
            },
        )
        .await
        .expect("create package");

    let options = CommitOptions {
        user: &user,
        comment: Some("smoke"),
        request_id: None,
        expected_rev: None,
        deferred: DeferredOptions::default(),
    };
    let uploaded = service
        .upload_file(
            &project,
            &package,
            UploadFile {
                name: &file,
                target: UploadTarget::Repository,
                digest: None,
                commit: options,
            },
            Box::pin(stream::iter([Ok(Bytes::from_static(CONTENT))])),
        )
        .await
        .expect("upload file");
    let committed = service
        .commit_filelist(
            &project,
            &package,
            FileListCommit {
                entries: vec![CommitEntry {
                    name: file.clone(),
                    md5: CONTENT_MD5.parse().expect("file MD5"),
                    hash: Some(format!("sha256:{}", uploaded.blob.sha256)),
                }],
                validate: true,
                target: CommitTarget::Revision,
                commit: CommitOptions {
                    expected_rev: Some(Rev::new(0)),
                    ..options
                },
            },
        )
        .await
        .expect("commit file list");
    assert_eq!(committed.error, None);

    let listing = service
        .list_files(&project, &package, &ReadOptions::default())
        .await
        .expect("list committed files");
    assert_eq!(
        listing.rev,
        Some(DirectoryRevision::Revision("1".parse().expect("revision")))
    );
    let entry = listing
        .items
        .iter()
        .find_map(|item| match item {
            DirectoryItem::Entry(entry) if entry.name.as_deref() == Some("hello.txt") => {
                Some(entry)
            }
            _ => None,
        })
        .expect("committed file is listed");
    assert_eq!(entry.size, Some(CONTENT.len() as u64));
    assert_eq!(
        entry.md5.as_ref().map(ToString::to_string).as_deref(),
        Some(CONTENT_MD5)
    );
}
