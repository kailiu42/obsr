//! Smoke test for the `testing` feature's source storage fixture.
#![cfg(feature = "testing")]

use bytes::Bytes;
use futures_util::{TryStreamExt as _, stream};
use obsr_backend::source::layers::{
    LayerDiffChangeKind, LayerFileDiff, LayerTreeEntryKind, TreePath,
};
use obsr_backend::source::{
    BackendSourceService, CommitEntry, CommitOptions, CommitTarget, DeferredOptions,
    FileListCommit, MetaUpdate, ReadOptions, SourceService, UploadFile, UploadTarget,
    render_package_meta,
};
use obsr_backend::testing::{TestLayerCommit, TestLayerFile, TestSourceStore};
use obsr_db::pool::Db;
use obsr_db::source::Visibility;
use obsr_db::source::meta::{FlagSpec, GroupSpec, PackageMetaChildren, PersonSpec};
use obsr_db::source::packages::{DevelopmentPackage, PackageFields, PackageMetaSpec};
use obsr_db::source::projects::{PgProjects, ProjectMetaSpec, ProjectRepository as _};
use obsr_db::source::scm::{self, ScmState};
use obsr_db::testing::TestDb;
use obsr_db::yocto::projects;
use obsr_model::scm::ScmUrl;
use obsr_model::types::{
    FileName, FlagKind, FlagState, LocalRole, Login, PackageName, ProjectName, Rev,
};
use obsr_model::xml::directory::{DirectoryItem, DirectoryRevision};
use obsr_model::yocto::YoctoRole;
use time::OffsetDateTime;

const CONTENT: &[u8] = b"hello world";
const CONTENT_MD5: &str = "5eb63bbbe01eeed093cb22bb8f5acdc3";

#[test]
fn package_metadata_matches_the_canonical_source_renderer() {
    let project = "Fixture:Meta".parse().expect("project name");
    let package = "hello".parse().expect("package name");
    let rich = PackageMetaSpec {
        fields: PackageFields {
            title: "Fish & chips".into(),
            description: "<stable> \"release\"".into(),
            releasename: Some("hello&friends".into()),
            devel_package: Some(DevelopmentPackage {
                project: "Fixture:Devel".parse().expect("devel project"),
                package: "hello-next".parse().expect("devel package"),
            }),
            ..PackageFields::default()
        },
        children: PackageMetaChildren {
            people: vec![PersonSpec {
                login: "tester".parse().expect("login"),
                role: LocalRole::Maintainer,
            }],
            groups: vec![GroupSpec {
                title: "TestGroup".parse().expect("group title"),
                role: LocalRole::Bugowner,
            }],
            flags: [
                FlagKind::Lock,
                FlagKind::Build,
                FlagKind::Publish,
                FlagKind::Debuginfo,
                FlagKind::UseForBuild,
                FlagKind::BinaryDownload,
                FlagKind::SourceAccess,
                FlagKind::Access,
            ]
            .into_iter()
            .map(|kind| FlagSpec {
                kind,
                state: FlagState::Disable,
                repository: None,
                arch: None,
            })
            .chain([FlagSpec {
                kind: FlagKind::Build,
                state: FlagState::Enable,
                repository: Some("standard".parse().expect("repository")),
                arch: Some("x86_64".parse().expect("architecture")),
            }])
            .collect(),
        },
        ..PackageMetaSpec::default()
    };
    for spec in [PackageMetaSpec::default(), rich] {
        assert_eq!(
            render_package_meta(&project, &package, &spec).expect("facade renders valid package"),
            obsr_source::package_meta::render(&project, &package, &spec)
                .expect("source renders valid package"),
        );
    }
}

const LAYER_CONF: TestLayerFile<'static> = file("meta/conf/layer.conf", b"# fixture layer\n");
const HELLO: &str = "recipes-demo/hello/hello_1.0.bb";

const fn file(path: &'static str, content: &'static [u8]) -> TestLayerFile<'static> {
    TestLayerFile {
        path,
        content,
        executable: false,
    }
}

fn commit(message: &str) -> TestLayerCommit<'_> {
    TestLayerCommit {
        author: "Fixture Author <fixture@example.invalid>",
        authored_at: OffsetDateTime::UNIX_EPOCH,
        message,
    }
}

async fn register_layer(db: &Db, name: &ProjectName) -> i64 {
    let mut tx = db.pool().begin().await.expect("begin layer setup");
    let project = PgProjects
        .create(&mut tx, name)
        .await
        .expect("create project");
    projects::install_role(&mut tx, project.id, YoctoRole::Layer)
        .await
        .expect("install layer role");
    scm::set_source(
        &mut tx,
        project.id,
        None,
        &ScmUrl::parse("https://git.example.invalid/layer.git?subdir=meta#main")
            .expect("layer source URL"),
    )
    .await
    .expect("register layer source");
    tx.commit().await.expect("commit layer setup");
    project.id
}

#[tokio::test]
async fn layer_fixture_exposes_two_immutable_snapshots_and_updates_packages() {
    let database = TestDb::start().await;
    let db = database.db();
    let store = TestSourceStore::start(db).await;
    let service = BackendSourceService::connect(db.clone(), store.token_path())
        .expect("configure storage client");
    let project = "Fixture:Layer".parse().expect("layer name");
    register_layer(db, &project).await;

    let script = file("meta/tools/example.sh", b"#!/bin/sh\n");
    let outside = file("outside.bb", b"# outside the layer\n");
    let before = store
        .publish_layer(
            &project,
            &[
                script,
                file(
                    "meta/recipes-demo/obsolete/obsolete_1.0.bb",
                    b"# obsolete\n",
                ),
                LAYER_CONF,
                outside,
                file("meta/recipes-demo/hello/hello_1.0.bb", b"# old content\n"),
            ],
            commit("Initial layer"),
        )
        .await;
    let initial_packages = service
        .list_packages(&project, Visibility::Live)
        .await
        .expect("read initial projection");
    assert_eq!(
        initial_packages
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>(),
        ["hello", "obsolete"],
    );

    let mut next_files = [
        file("meta/recipes-demo/new/new_1.0.bb", b"# new recipe\n"),
        file("meta/recipes-demo/hello/hello_1.0.bb", b"# new content\n"),
        TestLayerFile {
            executable: true,
            ..script
        },
        outside,
        LAYER_CONF,
    ];
    let after = store
        .publish_layer(&project, &next_files, commit("Update layer"))
        .await;
    assert_ne!(before.id, after.id);
    assert_ne!(before.commit, after.commit);
    next_files.reverse();
    let repeated = store
        .publish_layer(&project, &next_files, commit("Update layer"))
        .await;
    assert_eq!((repeated.id, repeated.commit), (after.id, after.commit));

    let packages = service
        .list_packages(&project, Visibility::Live)
        .await
        .expect("read updated projection");
    assert_eq!(
        packages.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
        ["hello", "new"],
    );
    assert_eq!(packages[0].id, initial_packages[0].id);
    let archived = service
        .list_packages(&project, Visibility::IncludeDeleted)
        .await
        .expect("read archived packages")
        .into_iter()
        .find(|package| package.id == initial_packages[1].id)
        .expect("obsolete package was archived rather than deleted");
    assert!(archived.deleted_at.is_some());

    let layers = service.layers();
    let hello = TreePath::parse(HELLO).expect("recipe path");
    let script = TreePath::parse("tools/example.sh").expect("script path");
    for (id, expected, executable) in [
        (before.id, b"# old content\n", false),
        (after.id, b"# new content\n", true),
    ] {
        let tree = layers
            .tree(&project, id, None)
            .await
            .expect("read layer root");
        assert_eq!(
            tree.entries
                .iter()
                .map(|entry| entry.path.as_str())
                .collect::<Vec<_>>(),
            ["conf", "recipes-demo", "tools"],
        );
        let tree = layers
            .tree(&project, id, Some(&script))
            .await
            .expect("read mode");
        if executable {
            assert!(matches!(
                tree.entries[0].kind,
                LayerTreeEntryKind::Exec { .. }
            ));
        } else {
            assert!(matches!(
                tree.entries[0].kind,
                LayerTreeEntryKind::File { .. }
            ));
        }
        let download = layers
            .open_file(&project, id, &hello, None)
            .await
            .expect("open recipe");
        let content = download
            .body
            .try_fold(Vec::new(), |mut content, chunk| async move {
                content.extend_from_slice(&chunk);
                Ok(content)
            })
            .await
            .expect("download recipe");
        assert_eq!(content, expected);
    }

    let diff = layers
        .diff(&project, before.id, after.id)
        .await
        .expect("read snapshot diff");
    use LayerDiffChangeKind::{Added, Deleted, ModeChanged, Modified};
    assert_eq!(
        diff.changes
            .iter()
            .map(|c| (c.path.as_str(), c.kind))
            .collect::<Vec<_>>(),
        [
            (HELLO, Modified),
            ("recipes-demo/new/new_1.0.bb", Added),
            ("recipes-demo/obsolete/obsolete_1.0.bb", Deleted),
            ("tools/example.sh", ModeChanged),
        ],
    );
    let file_diff = layers
        .file_diff(&project, before.id, after.id, &hello)
        .await
        .expect("file diff");
    let LayerFileDiff::Text { patch } = file_diff else {
        panic!("expected a text diff, got {file_diff:?}");
    };
    assert!(
        patch.contains("-# old content\n+# new content\n"),
        "{patch}"
    );
}

#[tokio::test]
async fn layer_fixture_claims_the_requested_project_with_other_sources_pending() {
    let database = TestDb::start().await;
    let db = database.db();
    let store = TestSourceStore::start(db).await;
    let first = "Fixture:First".parse().expect("first project");
    let second = "Fixture:Second".parse().expect("second project");
    let first_id = register_layer(db, &first).await;
    let second_id = register_layer(db, &second).await;

    async fn source_row(db: &Db, project_id: i64) -> serde_json::Value {
        sqlx::query_scalar("SELECT to_jsonb(s) FROM scm_sources s WHERE s.project_id = $1")
            .bind(project_id)
            .fetch_one(db.pool())
            .await
            .expect("read source registration")
    }

    let original = source_row(db, first_id).await;
    assert_eq!(original["state"], "pending");
    let files = [LAYER_CONF];
    store
        .publish_layer(&second, &files, commit("Second project first"))
        .await;
    assert_eq!(source_row(db, first_id).await, original);
    let (published_first, published_second) = tokio::join!(
        store.publish_layer(&first, &files, commit("First project")),
        store.publish_layer(&second, &files, commit("Second project again")),
    );
    let mut conn = db
        .pool()
        .acquire()
        .await
        .expect("inspect final source registrations");
    for (project_id, published) in [(first_id, published_first), (second_id, published_second)] {
        let source = scm::find_source(&mut conn, project_id, None)
            .await
            .expect("read layer source")
            .expect("layer source exists");
        assert_eq!(source.current_commit, Some(published.commit));
        assert_eq!(source.state, ScmState::Idle);
    }
}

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
