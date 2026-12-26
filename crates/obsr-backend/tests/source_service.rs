use std::sync::Arc;

use bytes::Bytes;
use futures_util::{TryStreamExt as _, stream};
use md5::{Digest as _, Md5 as Md5Hasher};
use obsr_backend::source::{
    BackendSourceService, BlobRead, ByteRange, CommitEntry, CommitOptions, CommitTarget,
    ContentRange, DeferredOptions, DeleteMode, DeleteOptions, FileListCommit, MetaRenderer,
    MetaUpdate, ReadOptions, SourceErrorKind, SourceService, SourceServiceError, SourceStream,
    UploadFile, UploadTarget,
};
use obsr_db::pool::Db;
use obsr_db::source::Visibility;
use obsr_db::source::meta::FlagSpec;
use obsr_db::source::packages::{PackageFields, PackageMetaSpec, PackageRepository, PgPackages};
use obsr_db::source::prjconf::NewProjectConfig;
use obsr_db::source::projects::{ProjectFields, ProjectMetaSpec};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind, ShardMatcher, ShardRule,
    StorageShardRepository,
};
use obsr_db::testing::TestDb;
use obsr_model::types::{
    FileName, FlagKind, FlagState, Login, PackageName, ProjectName, Rev, SrcMd5, VRev,
};
use obsr_model::xml::Directory;
use obsr_model::xml::directory::{DirectoryEntry, DirectoryItem, DirectorySource, LinkInfo};
use obsr_source::manifest::EMPTY_SRCMD5;
use obsr_source::placement::PgShardCatalog;
use obsr_source::testing::TestSrcstore;
use obsr_storage_client::routes::{SOURCE_EXPAND_PATH, SOURCE_READ_PATH, SOURCE_TREE_MTIMES_PATH};
use obsr_storage_client::v1::SOURCE_MTIME;
use obsr_storage_client::{ServiceToken, ShardRouter, StorageClient};
use reqwest::Method;

#[path = "source_service/archive_conditions.rs"]
mod archive_conditions;
#[path = "source_service/authorization.rs"]
mod authorization;
#[path = "source_service/collaboration.rs"]
mod collaboration;
#[path = "source_service/concurrency.rs"]
mod concurrency;
#[path = "source_service/packages.rs"]
mod packages;
#[path = "source_service/projects.rs"]
mod projects;
#[path = "source_service/services.rs"]
mod services;

fn checked_options(user: &Login, mode: DeleteMode) -> DeleteOptions<'_> {
    DeleteOptions {
        mode,
        user,
        comment: Some("  delete audit  "),
    }
}

// Make every normalized field observable without duplicating the API's XML serializer.
struct Renderer;

impl MetaRenderer for Renderer {
    fn project(
        &self,
        name: &ProjectName,
        spec: &ProjectMetaSpec,
    ) -> Result<String, SourceServiceError> {
        Ok(format!("{name}:{spec:?}"))
    }

    fn package(
        &self,
        project: &ProjectName,
        name: &PackageName,
        spec: &PackageMetaSpec,
    ) -> Result<String, SourceServiceError> {
        Ok(format!("{project}/{name}:{spec:?}"))
    }
}

#[tokio::test]
async fn failed_target_snapshot_rolls_back_detach_placeholder_revisions_and_events() {
    use obsr_db::source::meta::RepositoryPathKind::Path;
    use projects::{path, project_meta, repository};

    struct RejectTarget;

    impl MetaRenderer for RejectTarget {
        fn project(
            &self,
            name: &ProjectName,
            spec: &ProjectMetaSpec,
        ) -> Result<String, SourceServiceError> {
            if name.as_str() == "Base" {
                return Err(SourceServiceError::new(
                    SourceErrorKind::BadRequest,
                    "render",
                    "private diagnostic",
                ));
            }
            Renderer.project(name, spec)
        }

        fn package(
            &self,
            project: &ProjectName,
            name: &PackageName,
            spec: &PackageMetaSpec,
        ) -> Result<String, SourceServiceError> {
            Renderer.package(project, name, spec)
        }
    }

    let fixture = TestDb::start().await;
    let db = fixture.db();
    let shard = TestSrcstore::start(db).await;
    register_other_shards(db).await;
    let service = source_service(db, &shard);
    let user = "owner".parse().expect("login");
    let base = "Base".parse().expect("base");
    let consumer = "Consumer".parse().expect("consumer");
    let base_spec = project_meta(vec![repository("standard", vec![])]);
    let consumer_spec = project_meta(vec![repository(
        "standard",
        vec![path(Path, "Base", "standard")],
    )]);
    for (name, spec) in [(&base, &base_spec), (&consumer, &consumer_spec)] {
        service
            .create_project(name, meta_update(spec, b"<project/>", &user))
            .await
            .expect("create project");
    }
    let error = service
        .delete_project_checked(
            &base,
            checked_options(&user, DeleteMode::Force),
            &RejectTarget,
        )
        .await
        .expect_err("final rendering fails");
    assert_eq!(error.kind, SourceErrorKind::Internal);
    assert_eq!(error.code, "internal_error");
    assert!(!error.summary.contains("private diagnostic"));
    assert_eq!(
        service.project_meta(&base).await.expect("still live"),
        base_spec
    );
    assert_eq!(
        service
            .project_meta(&consumer)
            .await
            .expect("original path"),
        consumer_spec
    );
    let counts: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM projects WHERE name = 'deleted'),
                (SELECT count(*) FROM meta_revisions), (SELECT count(*) FROM events)",
    )
    .fetch_one(db.pool())
    .await
    .expect("read committed state");
    assert_eq!(counts, (0, 2, 2));
    drop(service);
    drop(shard);
    fixture.close().await;
}

const FILE: &[u8] = b"hello world";
const FILE_MD5: &str = "5eb63bbbe01eeed093cb22bb8f5acdc3";

fn assert_requests(shard: &TestSrcstore, expected: &[(Method, &str)]) {
    let requests = shard.requests();
    let actual: Vec<_> = requests
        .iter()
        .map(|(method, path)| (method.clone(), path.as_str()))
        .collect();
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn republishing_layer_uploads_only_missing_content() {
    use obsr_db::source::projects::{PgProjects, ProjectRepository};
    use obsr_db::source::scm;
    use obsr_db::yocto::{layers, projects as yocto_projects};
    use obsr_model::scm::ScmUrl;
    use obsr_model::yocto::YoctoRole;
    use obsr_source::testing::{TestLayerCommit, TestLayerFile};
    use obsr_storage_client::routes::{LAYER_FINISH_PATH, LAYER_NEGOTIATE_PATH, LAYER_UPLOAD_PATH};
    use time::OffsetDateTime;

    let fixture = TestDb::start().await;
    let db = fixture.db();
    let shard = TestSrcstore::start(db).await;
    register_other_shards(db).await;
    let project = "LayerPublish".parse().expect("layer project name");
    let mut tx = db.pool().begin().await.expect("begin layer project setup");
    let project_id = PgProjects
        .create(&mut tx, &project)
        .await
        .expect("create layer project")
        .id;
    yocto_projects::install_role(&mut tx, project_id, YoctoRole::Layer)
        .await
        .expect("install layer role");
    scm::set_source(
        &mut tx,
        project_id,
        None,
        &ScmUrl::parse("https://git.example.invalid/meta.git?subdir=meta#main")
            .expect("layer SCM URL"),
    )
    .await
    .expect("register layer SCM source");
    tx.commit().await.expect("commit layer project setup");

    let config = TestLayerFile {
        path: "meta/conf/layer.conf",
        content: b"BBFILE_COLLECTIONS += 'example'\n",
        executable: false,
    };
    let recipe = TestLayerFile {
        path: "meta/recipes-example/example/example_1.bb",
        content: b"SUMMARY = 'original recipe'\n",
        executable: false,
    };
    let timestamp = OffsetDateTime::UNIX_EPOCH;
    let author = "Fixture <fixture@example.invalid>";
    let first = shard
        .publish_layer(
            &project,
            &[config, recipe],
            TestLayerCommit {
                author,
                authored_at: timestamp,
                message: "Publish initial recipe",
            },
        )
        .await;

    shard.clear_requests();
    let updated = b"SUMMARY = 'updated recipe'\n";
    let second = shard
        .publish_layer(
            &project,
            &[
                TestLayerFile {
                    content: updated,
                    ..recipe
                },
                TestLayerFile {
                    path: "meta/docs/recipe.txt",
                    content: updated,
                    executable: true,
                },
                config,
            ],
            TestLayerCommit {
                author,
                authored_at: timestamp,
                message: "Update recipe",
            },
        )
        .await;
    assert_requests(
        &shard,
        &[
            (Method::POST, LAYER_NEGOTIATE_PATH),
            (Method::PUT, LAYER_UPLOAD_PATH),
            (Method::POST, LAYER_FINISH_PATH),
        ],
    );
    assert_ne!(second.id, first.id);
    let mut conn = db.pool().acquire().await.expect("snapshot connection");
    let current = layers::current(&mut conn, project_id)
        .await
        .expect("load current layer snapshot")
        .expect("current layer snapshot exists");
    assert_eq!((current.id, current.commit_sha), (second.id, second.commit));
    drop(conn);
    drop(shard);
    fixture.close().await;
}

#[tokio::test]
async fn build_source_error_uses_committed_links_and_prefers_local_diagnostics() {
    const MISSING_LINK: &[u8] = br#"<link package="absent"/>"#;
    const EXPANSION_ERROR: &str = "BuildSourceError/absent: package 'absent' does not exist\n";
    const LINK_ERROR: &str = "local link diagnostic\nsecond line";
    const SERVICE_ERROR: &[u8] = b"service failed: \xff";
    const LOG_SIZE_LIMIT: usize = 1024 * 1024;

    let fixture = TestDb::start().await;
    let db = fixture.db();
    let shard = TestSrcstore::start(db).await;
    register_other_shards(db).await;
    let service = source_service(db, &shard);
    let project = "BuildSourceError".parse().expect("project");
    let plain = "plain".parse().expect("ordinary package");
    let linked = "linked".parse().expect("linked package");
    let staged = "staged".parse().expect("upload-only package");
    let absent = "absent".parse().expect("missing package");
    let link = "_link".parse().expect("link file name");
    let user = "tester".parse().expect("user");
    let audit = commit(&user);
    service
        .create_project(
            &project,
            meta_update(
                &ProjectMetaSpec::default(),
                br#"<project name="BuildSourceError"/>"#,
                &user,
            ),
        )
        .await
        .expect("create project");
    for package in [&plain, &linked, &staged] {
        let xml = format!("<package project=\"{project}\" name=\"{package}\"/>");
        service
            .create_package(
                &project,
                package,
                meta_update(&PackageMetaSpec::default(), xml.as_bytes(), &user),
            )
            .await
            .expect("create package");
    }

    for (name, contents) in [("file", FILE), ("_serviceerror", SERVICE_ERROR)] {
        let file = name.parse().expect("file name");
        service
            .upload_file(
                &project,
                &plain,
                upload(&file, UploadTarget::Commit, audit),
                body([contents]),
            )
            .await
            .expect("commit ordinary package file");
        shard.clear_requests();
        assert_eq!(
            service
                .build_source_error(&project, &plain)
                .await
                .expect("check ordinary package"),
            None,
            "an ordinary package must not report a build source error after committing {name}"
        );
        assert_requests(&shard, &[]);
    }
    service
        .upload_file(
            &project,
            &staged,
            upload(&link, UploadTarget::Upload, audit),
            body([MISSING_LINK]),
        )
        .await
        .expect("stage a broken link without committing it");
    shard.clear_requests();
    for package in [&staged, &absent] {
        assert_eq!(
            service
                .build_source_error(&project, package)
                .await
                .expect("check package without a committed revision"),
            None,
            "{package} has no committed link"
        );
    }
    assert_requests(&shard, &[]);

    for (xml, expected) in [
        (br#"<link package="plain"/>"#.as_slice(), None),
        (MISSING_LINK, Some(EXPANSION_ERROR)),
    ] {
        service
            .upload_file(
                &project,
                &linked,
                upload(&link, UploadTarget::Commit, audit),
                body([xml]),
            )
            .await
            .expect("commit link");
        shard.clear_requests();
        assert_eq!(
            service
                .build_source_error(&project, &linked)
                .await
                .expect("check committed link")
                .as_deref(),
            expected
        );
        assert_requests(&shard, &[(Method::POST, SOURCE_EXPAND_PATH)]);
    }

    let oversized: SourceStream = Box::pin(stream::iter([Ok(Bytes::from(vec![
        b'x';
        LOG_SIZE_LIMIT + 1
    ]))]));
    for (name, contents, expected) in [
        ("_linkerror", body([LINK_ERROR.as_bytes()]), LINK_ERROR),
        (
            "_serviceerror",
            body([SERVICE_ERROR]),
            "service failed: \u{fffd}",
        ),
        ("_serviceerror", oversized, LINK_ERROR),
    ] {
        let file = name.parse().expect("diagnostic file name");
        service
            .upload_file(
                &project,
                &linked,
                upload(&file, UploadTarget::Commit, audit),
                contents,
            )
            .await
            .expect("commit local diagnostic");
        assert_eq!(
            service
                .build_source_error(&project, &linked)
                .await
                .expect("read broken link diagnostic")
                .as_deref(),
            Some(expected),
            "unexpected log after committing {name}"
        );
    }

    drop(service);
    drop(shard);
    fixture.close().await;
}

#[tokio::test]
async fn read_blob_is_bounded_name_qualified_and_reports_absent_blobs() {
    let fixture = TestDb::start().await;
    let db = fixture.db();
    let shard = TestSrcstore::start(db).await;
    register_other_shards(db).await;
    let service = source_service(db, &shard);
    let project = "BlobRead".parse().expect("project");
    let package = "sources".parse().expect("package");
    let user = "tester".parse().expect("user");
    let name = "file".parse().expect("file name");
    service
        .create_project(
            &project,
            meta_update(
                &ProjectMetaSpec::default(),
                br#"<project name="BlobRead"/>"#,
                &user,
            ),
        )
        .await
        .expect("create project");
    service
        .create_package(
            &project,
            &package,
            meta_update(
                &PackageMetaSpec::default(),
                br#"<package project="BlobRead" name="sources"/>"#,
                &user,
            ),
        )
        .await
        .expect("create package");
    let uploaded = service
        .upload_file(
            &project,
            &package,
            upload(&name, UploadTarget::Repository, commit(&user)),
            body([FILE]),
        )
        .await
        .expect("upload repo-only blob");
    let request = BlobRead {
        name: &name,
        md5: &uploaded.blob.md5,
        max_len: FILE.len() as u64,
    };
    let downloaded = service
        .read_blob(&project, &package, request)
        .await
        .expect("read at the size limit")
        .expect("find the blob without a source revision");
    assert_eq!(downloaded.as_ref(), FILE);

    let other_name = "other".parse().expect("different file name");
    let absent_md5 = EMPTY_SRCMD5.parse().expect("different digest");
    for request in [
        BlobRead {
            name: &other_name,
            ..request
        },
        BlobRead {
            md5: &absent_md5,
            ..request
        },
    ] {
        let missing = service
            .read_blob(&project, &package, request)
            .await
            .expect("treat a missing blob as absent");
        assert_eq!(missing, None, "unexpected blob for {request:?}");
    }

    let too_large = service
        .read_blob(
            &project,
            &package,
            BlobRead {
                max_len: request.max_len - 1,
                ..request
            },
        )
        .await
        .expect_err("reject a blob exceeding the read size limit");
    assert_eq!(too_large.kind, SourceErrorKind::BadRequest);
    assert_eq!(too_large.code, "blob_too_large");
}

#[tokio::test]
async fn listing_batches_file_mtimes_and_matches_blob_heads() {
    let fixture = TestDb::start().await;
    let db = fixture.db();
    let shard = TestSrcstore::start(db).await;
    register_other_shards(db).await;
    let router = ShardRouter::new(Arc::new(PgShardCatalog::new(db.clone())));
    let storage = StorageClient::new(router, ServiceToken::new(shard.token_path()))
        .expect("configure storage client");
    let service = BackendSourceService::new(db.clone(), storage.clone());
    let project = "Batch".parse().expect("project");
    let package = "sources".parse().expect("package");
    let user = "tester".parse().expect("user");
    service
        .create_project(
            &project,
            meta_update(
                &ProjectMetaSpec::default(),
                br#"<project name="Batch"/>"#,
                &user,
            ),
        )
        .await
        .expect("create project");
    service
        .create_package(
            &project,
            &package,
            meta_update(
                &PackageMetaSpec::default(),
                br#"<package project="Batch" name="sources"/>"#,
                &user,
            ),
        )
        .await
        .expect("create package");
    shard.clear_requests();
    let empty = service
        .list_files(&project, &package, &ReadOptions::default())
        .await
        .expect("list empty package");
    assert!(empty.items.is_empty());
    assert_requests(&shard, &[]);

    let mut entries = Vec::new();
    for i in 0..40 {
        let name = format!("file-{i:02}").parse().expect("file name");
        let uploaded = service
            .upload_file(
                &project,
                &package,
                upload(&name, UploadTarget::Repository, commit(&user)),
                body([FILE]),
            )
            .await
            .expect("upload blob");
        entries.push(CommitEntry {
            name,
            md5: uploaded.blob.md5,
            hash: None,
        });
    }
    let committed = service
        .commit_filelist(
            &project,
            &package,
            FileListCommit {
                entries: entries.clone(),
                validate: false,
                target: CommitTarget::Revision,
                commit: commit(&user),
            },
        )
        .await
        .expect("commit tree");
    shard.clear_requests();
    let listing = service
        .list_files(&project, &package, &ReadOptions::default())
        .await
        .expect("list tree");
    assert_requests(&shard, &[(Method::GET, SOURCE_TREE_MTIMES_PATH)]);
    assert_eq!(listing.items.len(), entries.len());
    for file in entries {
        let head = storage
            .head_source_blob(&project, &package, &file.md5, &file.name)
            .await
            .expect("read individual blob metadata");
        let seconds = head.headers()[SOURCE_MTIME]
            .to_str()
            .expect("mtime header")
            .parse::<u64>()
            .expect("unix seconds");
        for directory in [&committed, &listing] {
            assert_eq!(entry(directory, file.name.as_str()).mtime, Some(seconds));
        }
    }
    drop(service);
    drop(storage);
    drop(shard);
    fixture.close().await;
}

#[tokio::test]
async fn osc_negotiation_streams_and_pins_old_link_expansions() {
    let fixture = TestDb::start().await;
    let db = fixture.db();
    let shard = TestSrcstore::start(db).await;
    let (repo_shard, second_source) = register_other_shards(db).await;
    let service = source_service(db, &shard);
    let project_name: ProjectName = "Facade:Core".parse().expect("project name");
    let package: PackageName = "base".parse().expect("package name");
    let linked: PackageName = "linked".parse().expect("package name");
    let name: FileName = "hello.txt".parse().expect("source file name");
    let link_file: FileName = "_link".parse().expect("link file name");
    let user = "tester".parse().expect("source commit author");
    let audit = commit(&user);

    let created = service
        .create_project(
            &project_name,
            meta_update(
                &ProjectMetaSpec::default(),
                b"<project name=\"Facade:Core\"/>",
                &user,
            ),
        )
        .await
        .expect("create project");
    assert_eq!(created.src_shard_id, shard.shard_id());
    assert_eq!(created.repo_shard_id, repo_shard);
    let mut tx = db.pool().begin().await.expect("begin shard rule update");
    PgStorageShards
        .replace_rules(
            &mut tx,
            ShardKind::Src,
            &[ShardRule {
                matcher: ShardMatcher::Prefix("Facade:"),
                shard_id: second_source,
            }],
        )
        .await
        .expect("replace source shard rules");
    tx.commit().await.expect("commit shard rule update");
    let future_project = "Facade:Future".parse().expect("project name");
    assert_eq!(
        service
            .create_project(
                &future_project,
                meta_update(
                    &ProjectMetaSpec::default(),
                    b"<project name=\"Facade:Future\"/>",
                    &user,
                ),
            )
            .await
            .expect("create project under changed rules")
            .src_shard_id,
        second_source
    );
    assert_eq!(
        service
            .list_projects(Visibility::Live)
            .await
            .expect("list projects")[0]
            .src_shard_id,
        shard.shard_id()
    );
    for package in [&package, &linked] {
        let xml = format!("<package project=\"Facade:Core\" name=\"{package}\"/>");
        service
            .create_package(
                &project_name,
                package,
                meta_update(&PackageMetaSpec::default(), xml.as_bytes(), &user),
            )
            .await
            .expect("create package");
    }
    let filelist = FileListCommit {
        entries: vec![CommitEntry {
            name: name.clone(),
            md5: FILE_MD5.parse().expect("known MD5"),
            hash: None,
        }],
        validate: true,
        target: CommitTarget::Revision,
        commit: CommitOptions {
            expected_rev: Some(Rev::new(0)),
            ..audit
        },
    };
    let missing = service
        .commit_filelist(&project_name, &package, filelist.clone())
        .await
        .expect("negotiate missing blob");
    assert_eq!(missing.error.as_deref(), Some("missing"));
    assert_eq!(entry(&missing, "hello.txt").hash.as_deref(), Some("new"));
    assert!(
        service
            .history(&project_name, &package)
            .await
            .expect("read history")
            .revisions
            .is_empty()
    );
    let uploaded = service
        .upload_file(
            &project_name,
            &package,
            upload(&name, UploadTarget::Repository, audit),
            body([b"hello ", b"world"]),
        )
        .await
        .expect("stream required blob");
    let unvalidated = service
        .commit_filelist(&project_name, &package, filelist.clone())
        .await
        .expect("negotiate validation for an uploaded blob");
    assert_eq!(
        entry(&unvalidated, "hello.txt").hash.as_deref(),
        Some("missing")
    );
    let mut filelist = filelist;
    filelist.entries[0].hash = Some(format!("sha256:{}", uploaded.blob.sha256));
    let committed = service
        .commit_filelist(&project_name, &package, filelist.clone())
        .await
        .expect("commit file list");
    assert_eq!(committed.rev.as_ref(), Some(&revision("1")));
    assert_eq!(entry(&committed, "hello.txt").size, Some(FILE.len() as u64));
    assert!(
        entry(&committed, "hello.txt").mtime.is_some(),
        "osc requires file mtimes"
    );
    let stale = service
        .commit_filelist(&project_name, &package, filelist)
        .await
        .expect_err("reject stale expected head");
    assert_eq!(stale.kind, SourceErrorKind::Conflict);
    assert_eq!(stale.code, "stale_revision");
    let original_target = digest(&committed).clone();
    let history = service
        .history(&project_name, &package)
        .await
        .expect("read committed history");
    assert_eq!(history.revisions[0].srcmd5, original_target);
    assert_eq!(history.revisions[0].user, user);
    assert_eq!(history.revisions[0].request_id, Some(42));

    let link = service
        .upload_file(
            &project_name,
            &linked,
            upload(&link_file, UploadTarget::Commit, audit),
            body([b"<link package=\"base\" missingok=\"true\"/>"]),
        )
        .await
        .expect("commit link")
        .directory
        .expect("link commit directory");
    let info = linkinfo(&link);
    let original_local = digest(&link).clone();
    let original_expanded = info
        .xsrcmd5
        .clone()
        .expect("unexpanded listing includes expansion digest");
    assert_eq!(
        info.srcmd5,
        Some(DirectorySource::Digest(original_target.clone()))
    );
    assert_eq!(info.missingok, Some(true));
    assert!(
        info.rev.is_none(),
        "linkinfo only emits an explicitly authored rev"
    );
    let options = ReadOptions {
        expand: true,
        ..ReadOptions::default()
    };
    shard.clear_requests();
    let expanded = service
        .list_files(&project_name, &linked, &options)
        .await
        .expect("expand link");
    assert_requests(
        &shard,
        &[
            (Method::POST, SOURCE_EXPAND_PATH),
            (Method::GET, SOURCE_READ_PATH),
            (Method::GET, SOURCE_TREE_MTIMES_PATH),
        ],
    );
    assert_eq!(digest(&expanded), &original_expanded);
    assert_eq!(linkinfo(&expanded).lsrcmd5.as_ref(), Some(&original_local));
    assert_eq!(
        expanded.items.len(),
        2,
        "expanded files contain no pseudo entries"
    );
    let download = service
        .open_file(
            &project_name,
            &linked,
            &name,
            &options,
            Some(ByteRange::Inclusive { start: 6, end: 10 }),
        )
        .await
        .expect("open expanded file range");
    assert_eq!(download.content_length, 5);
    assert_eq!(
        download.content_range,
        Some(ContentRange::Satisfied {
            start: 6,
            end: 10,
            complete_length: 11
        })
    );
    assert_eq!(collect(download.body).await.as_slice(), b"world");
    let bad_range = service
        .open_file(
            &project_name,
            &linked,
            &name,
            &options,
            Some(ByteRange::From(11)),
        )
        .await
        .expect_err("reject out-of-bounds download");
    assert_eq!(
        bad_range.content_range(),
        Some(ContentRange::Unsatisfied {
            complete_length: 11
        })
    );

    service
        .upload_file(
            &project_name,
            &package,
            upload(&name, UploadTarget::Commit, audit),
            body([b"new content"]),
        )
        .await
        .expect("advance linked package head");
    let now = service
        .list_files(&project_name, &linked, &options)
        .await
        .expect("expand new target head");
    assert_ne!(digest(&now), &original_expanded);
    let historical = ReadOptions {
        rev: Some(
            original_expanded
                .as_str()
                .parse()
                .expect("xsrcmd5 selector"),
        ),
        ..ReadOptions::default()
    };
    shard.clear_requests();
    let old = service
        .list_files(&project_name, &linked, &historical)
        .await
        .expect("list persisted expanded revision");
    assert_requests(
        &shard,
        &[
            (Method::POST, SOURCE_EXPAND_PATH),
            (Method::GET, SOURCE_READ_PATH),
            (Method::GET, SOURCE_TREE_MTIMES_PATH),
        ],
    );
    assert!(entry(&old, "hello.txt").mtime.is_some());
    assert_eq!(
        linkinfo(&old).srcmd5,
        Some(DirectorySource::Digest(original_target))
    );
    assert_eq!(linkinfo(&old).lsrcmd5, Some(original_local));
    let download = service
        .open_file(&project_name, &linked, &name, &historical, None)
        .await
        .expect("open file from historical expansion");
    assert_eq!(collect(download.body).await.as_slice(), FILE);

    let broken = service.upload_file(
        &project_name, &linked, upload(&link_file, UploadTarget::Commit, audit),
        body([b"<link package=\"base\" missingok=\"true\"><patches><apply name=\"absent.patch\"/></patches></link>"]),
    ).await.expect("commit broken patch link").directory.expect("link commit directory");
    let info = linkinfo(&broken);
    assert!(
        info.error
            .as_deref()
            .is_some_and(|error| error.contains("absent.patch"))
    );
    let cached_error = ReadOptions {
        rev: Some(
            info.xsrcmd5
                .as_ref()
                .expect("stored diagnostic digest")
                .as_str()
                .parse()
                .expect("xsrcmd5 selector"),
        ),
        ..ReadOptions::default()
    };
    let error_file = "_linkerror".parse().expect("diagnostic file name");
    let diagnostic = service
        .open_file(&project_name, &linked, &error_file, &cached_error, None)
        .await
        .expect("open cached link diagnostic");
    let diagnostic = String::from_utf8(collect(diagnostic.body).await).expect("text diagnostic");
    assert!(diagnostic.contains("absent.patch"));

    let mut protected = PackageMetaSpec::default();
    protected.children.flags.push(FlagSpec {
        kind: FlagKind::SourceAccess,
        state: FlagState::Disable,
        repository: None,
        arch: None,
    });
    service
        .put_package_meta(
            &project_name,
            &package,
            meta_update(
                &protected,
                b"<package project=\"Facade:Core\" name=\"base\"><sourceaccess><disable/></sourceaccess></package>",
                &user,
            ),
        )
        .await
        .expect("protect target sources");
    let denied = service
        .list_files(&project_name, &linked, &ReadOptions::default())
        .await
        .expect("list retained local sources of broken link");
    assert!(
        linkinfo(&denied)
            .error
            .as_deref()
            .is_some_and(|error| error.contains("source access"))
    );
    assert!(
        linkinfo(&denied).xsrcmd5.is_none(),
        "access denial does not advertise a cached tree"
    );
    let denied = service
        .open_file(&project_name, &linked, &name, &historical, None)
        .await
        .expect_err("historical expansion also rechecks link permission");
    assert!(denied.summary.contains("source access"));
    let denied = service
        .open_file(&project_name, &linked, &error_file, &cached_error, None)
        .await
        .expect_err("historical diagnostic also rechecks link permission");
    assert!(denied.summary.contains("source access"));

    drop(service);
    drop(shard);
    fixture.close().await;
}

#[tokio::test]
async fn checked_filelist_commit_preserves_pending_upload() {
    let fixture = TestDb::start().await;
    let db = fixture.db();
    let shard = TestSrcstore::start(db).await;
    register_other_shards(db).await;
    let service = source_service(db, &shard);
    let project = "Facade:Upload".parse().expect("project name");
    let package = "sources".parse().expect("package name");
    let file = "hello.txt".parse().expect("source file name");
    let user = "tester".parse().expect("user name");
    let audit = commit(&user);
    service
        .create_project(
            &project,
            meta_update(
                &ProjectMetaSpec::default(),
                br#"<project name="Facade:Upload"/>"#,
                &user,
            ),
        )
        .await
        .expect("create project");
    service
        .create_package(
            &project,
            &package,
            meta_update(
                &PackageMetaSpec::default(),
                br#"<package project="Facade:Upload" name="sources"/>"#,
                &user,
            ),
        )
        .await
        .expect("create package");
    service
        .upload_file(
            &project,
            &package,
            upload(&file, UploadTarget::Commit, audit),
            body([FILE]),
        )
        .await
        .expect("create numbered head");
    let history = service
        .history(&project, &package)
        .await
        .expect("read initial history");
    let head = history.revisions.last().expect("numbered head").rev;
    let staged = service
        .upload_file(
            &project,
            &package,
            upload(&file, UploadTarget::Upload, audit),
            body([b"pending source content"]),
        )
        .await
        .expect("stage a change to the file");

    let error = service
        .commit_filelist(
            &project,
            &package,
            FileListCommit {
                entries: Vec::new(),
                validate: false,
                target: CommitTarget::Revision,
                commit: CommitOptions {
                    expected_rev: Some(head),
                    ..audit
                },
            },
        )
        .await
        .expect_err("checked file list must not replace the pending upload");
    assert_eq!(error.kind, SourceErrorKind::Conflict);
    assert_eq!(error.code, "upload_pending");
    assert_eq!(
        service
            .history(&project, &package)
            .await
            .expect("read history after conflict"),
        history
    );

    let committed = service
        .commit_upload(&project, &package, audit)
        .await
        .expect("commit the original staged upload");
    assert_eq!(committed.rev, Some(revision("2")));
    assert_eq!(
        entry(&committed, file.as_str())
            .md5
            .as_ref()
            .map(|md5| md5.as_str()),
        Some(staged.blob.md5.as_str())
    );

    drop(service);
    drop(shard);
    fixture.close().await;
}

#[tokio::test]
async fn link_listing_matches_upstream_p1_link_checksums() {
    // Tree and file digests from the upstream p1/link directory recordings.
    const TARGET_BASE: &str = "ea252f346b28ab423bc6c16403528291";
    const TARGET_HEAD: &str = "fda463bd4247e98061778452e5b7d8c6";
    const LOCAL: &str = "126dc33482dfd74890a58ecee86aefb3";
    const LOCAL_OVERLAY: &str = "a1d54797986f233cecaaa63ec24f5fd4";
    const EXPANDED_BASE: &str = "5a0a02a828745a1bbe6fbdb965eb24d4";
    const EXPANDED_HEAD: &str = "e063215a6dbc03c8326a12ecf5299089";
    const EXPANDED_OVERLAY: &str = "ce07e99bbb3677f4580099bd3e897f2e";
    const LINK_MD5: &str = "1db46125f26777fc47bb8266769106a1";
    const SHARED_TARGET_MD5: &str = "9d62325d35d82a1a9fdd358c91210e57";
    const SHARED_LOCAL_MD5: &str = "2ab3e75d6c7e01ef73fa9b59bfe5db5a";
    const TARGET_ONLY_HEAD_MD5: &str = "a8bd7d8120888a0750243874c60bb3c7";

    let fixture = TestDb::start().await;
    let db = fixture.db();
    let shard = TestSrcstore::start(db).await;
    register_other_shards(db).await;
    let service = source_service(db, &shard);
    let project = "home:alice:compat-link".parse().expect("project name");
    let target = "target".parse().expect("target package name");
    let linked = "linked".parse().expect("link package name");
    let shared = "shared.txt".parse().expect("shared file name");
    let target_only = "target-only.txt".parse().expect("target-only file name");
    let link_file = "_link".parse().expect("link file name");
    let user = "alice".parse().expect("commit author");
    let audit = commit(&user);

    service
        .create_project(
            &project,
            meta_update(
                &ProjectMetaSpec::default(),
                include_bytes!("../../obsr-compat-qa/scenarios/p1/data/link/project.xml"),
                &user,
            ),
        )
        .await
        .expect("create compatibility project");
    for (package, xml) in [
        (
            &target,
            include_bytes!("../../obsr-compat-qa/scenarios/p1/data/link/target.xml").as_slice(),
        ),
        (
            &linked,
            include_bytes!("../../obsr-compat-qa/scenarios/p1/data/link/linked.xml").as_slice(),
        ),
    ] {
        service
            .create_package(
                &project,
                package,
                meta_update(&PackageMetaSpec::default(), xml, &user),
            )
            .await
            .expect("create compatibility package");
    }
    let target_inputs = [
        (
            &shared,
            include_bytes!("../../obsr-compat-qa/scenarios/p1/data/link/shared-target.txt")
                .as_slice(),
        ),
        (
            &target_only,
            include_bytes!("../../obsr-compat-qa/scenarios/p1/data/link/target-base.txt")
                .as_slice(),
        ),
    ];
    for (name, bytes) in target_inputs {
        service
            .upload_file(
                &project,
                &target,
                upload(name, UploadTarget::Commit, audit),
                body([bytes]),
            )
            .await
            .expect("commit target base sources");
    }
    let link_xml = format!(r#"<link package="target" baserev="{TARGET_BASE}"/>"#);
    service
        .upload_file(
            &project,
            &linked,
            upload(&link_file, UploadTarget::Commit, audit),
            Box::pin(stream::iter([Ok(Bytes::from(link_xml))])),
        )
        .await
        .expect("commit link to target");

    let expected_link = LinkInfo {
        project: Some(project.clone()),
        package: Some(target.as_str().parse().expect("link target name")),
        baserev: Some(TARGET_BASE.parse().expect("recorded base revision")),
        ..LinkInfo::default()
    };
    let recorded_digest = |md5: &str| md5.parse::<SrcMd5>().expect("recorded tree digest");
    let local_options = ReadOptions::default();
    let local = service
        .list_files(&project, &linked, &local_options)
        .await
        .expect("list unexpanded link");
    assert_recorded_link_listing(
        &local,
        ("1", "1", LOCAL),
        &LinkInfo {
            srcmd5: Some(DirectorySource::Digest(recorded_digest(TARGET_BASE))),
            lsrcmd5: Some(recorded_digest(LOCAL)),
            xsrcmd5: Some(recorded_digest(EXPANDED_BASE)),
            ..expected_link.clone()
        },
        &[("_link", LINK_MD5)],
    );

    service
        .upload_file(
            &project,
            &target,
            upload(&target_only, UploadTarget::Commit, audit),
            body([include_bytes!(
                "../../obsr-compat-qa/scenarios/p1/data/link/target-head.txt"
            )]),
        )
        .await
        .expect("advance target to revision 3");
    let expand = ReadOptions {
        expand: true,
        ..ReadOptions::default()
    };
    let head = service
        .list_files(&project, &linked, &expand)
        .await
        .expect("expand against target head");
    assert_recorded_link_listing(
        &head,
        (EXPANDED_HEAD, "4", EXPANDED_HEAD),
        &LinkInfo {
            srcmd5: Some(DirectorySource::Digest(recorded_digest(TARGET_HEAD))),
            lsrcmd5: Some(recorded_digest(LOCAL)),
            ..expected_link.clone()
        },
        &[
            ("shared.txt", SHARED_TARGET_MD5),
            ("target-only.txt", TARGET_ONLY_HEAD_MD5),
        ],
    );
    let base = service
        .list_files(
            &project,
            &linked,
            &ReadOptions {
                linkrev: Some("base".parse().expect("base link revision selector")),
                ..expand.clone()
            },
        )
        .await
        .expect("expand against target base");
    assert_recorded_link_listing(
        &base,
        (EXPANDED_BASE, "1", EXPANDED_BASE),
        &LinkInfo {
            srcmd5: Some(DirectorySource::Digest(recorded_digest(TARGET_BASE))),
            lsrcmd5: Some(recorded_digest(LOCAL)),
            ..expected_link.clone()
        },
        &[
            ("shared.txt", SHARED_TARGET_MD5),
            ("target-only.txt", "f4464299b2af33c458defb9f2c1f75a3"),
        ],
    );

    service
        .upload_file(
            &project,
            &linked,
            upload(&shared, UploadTarget::Commit, audit),
            body([include_bytes!(
                "../../obsr-compat-qa/scenarios/p1/data/link/shared-local.txt"
            )]),
        )
        .await
        .expect("commit shared file overlay");
    let overlay = service
        .list_files(&project, &linked, &expand)
        .await
        .expect("expand overlay against target head");
    assert_recorded_link_listing(
        &overlay,
        (EXPANDED_OVERLAY, "5", EXPANDED_OVERLAY),
        &LinkInfo {
            srcmd5: Some(DirectorySource::Digest(recorded_digest(TARGET_HEAD))),
            lsrcmd5: Some(recorded_digest(LOCAL_OVERLAY)),
            ..expected_link.clone()
        },
        &[
            ("shared.txt", SHARED_LOCAL_MD5),
            ("target-only.txt", TARGET_ONLY_HEAD_MD5),
        ],
    );

    service
        .delete_package(&project, &target)
        .await
        .expect("delete target package");
    let broken = service
        .list_files(&project, &linked, &local_options)
        .await
        .expect("list local sources after target deletion");
    let error = format!("{project}/target: package 'target' does not exist");
    assert_recorded_link_listing(
        &broken,
        ("2", "2", LOCAL_OVERLAY),
        &LinkInfo {
            error: Some(error.clone()),
            ..expected_link
        },
        &[("_link", LINK_MD5), ("shared.txt", SHARED_LOCAL_MD5)],
    );
    let rejected = service
        .list_files(&project, &linked, &expand)
        .await
        .expect_err("cannot expand after target deletion");
    assert_eq!(rejected.kind, SourceErrorKind::BadRequest);
    assert_eq!(rejected.code, "broken_link");
    assert_eq!(rejected.summary, error);

    drop(service);
    drop(shard);
    fixture.close().await;
}

fn assert_recorded_link_listing(
    directory: &Directory,
    (rev, vrev, srcmd5): (&str, &str, &str),
    expected_link: &LinkInfo,
    entries: &[(&str, &str)],
) {
    assert_eq!(directory.rev, Some(revision(rev)));
    assert_eq!(directory.vrev.as_ref().map(VRev::as_str), Some(vrev));
    assert_eq!(digest(directory).as_str(), srcmd5);
    assert_eq!(linkinfo(directory), expected_link);
    assert_eq!(directory.items.len(), entries.len() + 1);
    for &(name, md5) in entries {
        assert_eq!(
            entry(directory, name).md5.as_ref().map(|md5| md5.as_str()),
            Some(md5),
            "entry {name} in tree {srcmd5}"
        );
    }
}

#[tokio::test]
async fn metadata_config_and_upload_lifecycle_preserve_history_and_events() {
    let fixture = TestDb::start().await;
    let db = fixture.db();
    let shard = TestSrcstore::start(db).await;
    register_other_shards(db).await;
    let service = source_service(db, &shard);
    let project_name = "Prjconf:Core".parse().expect("project name");
    let config_package = "_project".parse().expect("pseudo package name");
    let config_file = "_config".parse().expect("config name");
    let package = "ordinary".parse().expect("package name");
    let file = "sources.tar".parse().expect("source file name");
    let user = "tester".parse().expect("user name");
    let audit = commit(&user);

    let mut project_spec = ProjectMetaSpec {
        fields: ProjectFields {
            title: "Project title".to_owned(),
            ..ProjectFields::default()
        },
        ..ProjectMetaSpec::default()
    };
    let project = service
        .create_project(
            &project_name,
            meta_update(
                &project_spec,
                b"<project name=\"Prjconf:Core\"><title>Project title</title></project>",
                &user,
            ),
        )
        .await
        .expect("create normalized project");
    assert_eq!(
        service
            .project_meta(&project_name)
            .await
            .expect("read metadata"),
        project_spec
    );
    project_spec.fields.description = "New description".to_owned();
    service
        .put_project_meta(
            &project_name,
            meta_update(
                &project_spec,
                b"<project name=\"Prjconf:Core\"><title>Project title</title><description>New description</description></project>",
                &user,
            ),
        )
        .await
        .expect("replace project metadata");
    assert_eq!(
        service
            .project_meta(&project_name)
            .await
            .expect("read new metadata"),
        project_spec
    );
    let spec = PackageMetaSpec {
        fields: PackageFields {
            title: "Package title".to_owned(),
            ..PackageFields::default()
        },
        ..PackageMetaSpec::default()
    };
    let pkg = service
        .create_package(
            &project_name,
            &package,
            meta_update(
                &spec,
                b"<package project=\"Prjconf:Core\" name=\"ordinary\"><title>Package title</title></package>",
                &user,
            ),
        )
        .await
        .expect("create package");
    assert_eq!(
        service
            .package_meta(&project_name, &package)
            .await
            .expect("read package metadata"),
        spec
    );

    let config = NewProjectConfig {
        content: "Macros:\n:Macros\n",
        user_login: &user,
        comment: Some("setup"),
        request_id: None,
    };
    let first = service
        .put_project_config(&project_name, config)
        .await
        .expect("write prjconf");
    let removed = service
        .put_project_config(
            &project_name,
            NewProjectConfig {
                content: "",
                ..config
            },
        )
        .await
        .expect("delete prjconf via empty revision");
    assert_eq!(
        service
            .project_config(&project_name, None)
            .await
            .expect("read prjconf")
            .expect("head")
            .rev,
        removed.rev
    );
    assert_eq!(
        service
            .project_config(&project_name, Some(first.rev))
            .await
            .expect("read historical config")
            .expect("first config")
            .content,
        config.content
    );
    assert!(
        service
            .list_files(&project_name, &config_package, &ReadOptions::default())
            .await
            .expect("list deleted config tree")
            .items
            .is_empty()
    );
    let old_config = ReadOptions {
        rev: Some("1".parse().expect("rev selector")),
        ..ReadOptions::default()
    };
    let config_download = service
        .open_file(
            &project_name,
            &config_package,
            &config_file,
            &old_config,
            None,
        )
        .await
        .expect("open historical config");
    assert_eq!(
        collect(config_download.body).await.as_slice(),
        config.content.as_bytes()
    );
    assert_eq!(
        service
            .history(&project_name, &config_package)
            .await
            .expect("read config history")
            .revisions
            .len(),
        2
    );

    let staged = service
        .upload_file(
            &project_name,
            &package,
            upload(&file, UploadTarget::Upload, audit),
            body([b"first staging"]),
        )
        .await
        .expect("stage file");
    assert_eq!(
        staged.directory.expect("staged tree").rev,
        Some(revision("upload"))
    );
    service
        .delete_upload(&project_name, &package, audit)
        .await
        .expect("discard staged upload");
    let empty = service
        .list_files(&project_name, &package, &ReadOptions::default())
        .await
        .expect("read empty head");
    assert!(empty.items.is_empty());
    service
        .upload_file(
            &project_name,
            &package,
            upload(&file, UploadTarget::Upload, audit),
            body([b"staged commit"]),
        )
        .await
        .expect("stage file again");
    service
        .commit_upload(&project_name, &package, audit)
        .await
        .expect("commit staged tree");
    service
        .delete_file(
            &project_name,
            &package,
            &file,
            CommitTarget::Revision,
            audit,
        )
        .await
        .expect("commit deletion of file");
    let absent = service
        .delete_file(
            &project_name,
            &package,
            &file,
            CommitTarget::Revision,
            audit,
        )
        .await
        .expect_err("file no longer exists");
    assert_eq!(absent.kind, SourceErrorKind::NotFound);
    let unsupported = service
        .list_files(
            &project_name,
            &package,
            &ReadOptions {
                deferred: DeferredOptions {
                    lastworking: true,
                    ..DeferredOptions::default()
                },
                ..ReadOptions::default()
            },
        )
        .await
        .expect_err("P2 option cannot be ignored");
    assert_eq!(unsupported.kind, SourceErrorKind::Unsupported);

    service
        .delete_package(&project_name, &package)
        .await
        .expect("archive package");
    assert!(
        service
            .list_packages(&project_name, Visibility::Live)
            .await
            .expect("list live packages")
            .is_empty()
    );
    service
        .undelete_package(&project_name, &package)
        .await
        .expect("restore archived package");
    assert_eq!(
        service
            .list_packages(&project_name, Visibility::Live)
            .await
            .expect("list restored package")[0]
            .id,
        pkg.id
    );
    service
        .delete_project(&project_name)
        .await
        .expect("archive project and package");
    assert_eq!(
        service
            .project_meta(&project_name)
            .await
            .expect_err("archived project not live")
            .kind,
        SourceErrorKind::NotFound
    );
    service
        .undelete_project(&project_name)
        .await
        .expect("restore project and package");
    assert_eq!(
        service
            .list_projects(Visibility::Live)
            .await
            .expect("list restored project")[0]
            .id,
        project.id
    );
    assert_eq!(
        service
            .history(&project_name, &package)
            .await
            .expect("file history survives restoration")
            .revisions
            .len(),
        2
    );

    let events: Vec<(String, String)> = sqlx::query_as(
        "SELECT kind, payload ->> 'change' FROM events WHERE payload ->> 'project' = $1 ORDER BY id",
    ).bind(project_name.as_str()).fetch_all(db.pool()).await.expect("read lifecycle events");
    assert_eq!(
        events
            .iter()
            .map(|(kind, change)| (kind.as_str(), change.as_str()))
            .collect::<Vec<_>>(),
        [
            ("project.changed", "created"),
            ("project.changed", "meta"),
            ("source.changed", "meta"),
            ("project.changed", "config"),
            ("project.changed", "config"),
            ("source.changed", "commit"),
            ("source.changed", "commit"),
            ("source.changed", "deleted"),
            ("source.changed", "meta"),
            ("project.changed", "deleted"),
            ("project.changed", "created"),
        ],
    );
    drop(service);
    drop(shard);
    fixture.close().await;
}

#[tokio::test]
async fn metadata_mode_preserves_project_and_package_snapshots() {
    const PROJECT_V1: &[u8] = b"<project name=\"Meta:Core\">\n  <title /> \n</project>\n";
    const PROJECT_V2: &[u8] =
        b"<project name=\"Meta:Core\">\r\n  <title></title>\r\n</project>\r\n";
    const PACKAGE_V1: &[u8] =
        b"<package project=\"Meta:Core\" name=\"pkg\">\n  <title /> \n</package>\n";
    const PACKAGE_V2: &[u8] =
        b"<package name=\"pkg\" project=\"Meta:Core\">\r\n  <title></title>\r\n</package>\r\n";

    let fixture = TestDb::start().await;
    let db = fixture.db();
    let shard = TestSrcstore::start(db).await;
    register_other_shards(db).await;
    let service = source_service(db, &shard);
    let project_name = "Meta:Core".parse().expect("project name");
    let project_package = "_project".parse().expect("project pseudo package");
    let package = "pkg".parse().expect("package name");
    let legacy = "legacy".parse().expect("package without snapshots");
    let meta_file = "_meta".parse().expect("metadata file name");
    let source_file = "hello.txt".parse().expect("source file name");
    let user = "tester".parse().expect("metadata author");
    let project_spec = ProjectMetaSpec::default();
    let package_spec = PackageMetaSpec::default();
    let project = service
        .create_project(&project_name, meta_update(&project_spec, PROJECT_V1, &user))
        .await
        .expect("create project with its XML snapshot");
    service
        .create_package(
            &project_name,
            &package,
            meta_update(&package_spec, PACKAGE_V1, &user),
        )
        .await
        .expect("create package with its XML snapshot");
    service
        .upload_file(
            &project_name,
            &package,
            upload(&source_file, UploadTarget::Commit, commit(&user)),
            body([FILE]),
        )
        .await
        .expect("commit an ordinary source file");
    let source_history = service
        .history(&project_name, &package)
        .await
        .expect("read ordinary history");
    assert_eq!(source_history.revisions.len(), 1);
    assert_eq!(source_history.revisions[0].rev, Rev::new(1));
    service
        .put_project_meta(&project_name, meta_update(&project_spec, PROJECT_V2, &user))
        .await
        .expect("append project metadata revision");
    service
        .put_package_meta(
            &project_name,
            &package,
            meta_update(&package_spec, PACKAGE_V2, &user),
        )
        .await
        .expect("append package metadata revision");

    let mut tx = db.pool().begin().await.expect("begin legacy fixture setup");
    PgPackages
        .create(&mut tx, project.id, &legacy)
        .await
        .expect("create legacy package without snapshots");
    // Distinguish each entry's stored mtime from the revision time without sleeps.
    sqlx::query(
        "UPDATE meta_revision_files AS f SET mtime = to_timestamp(1000000000 + r.rev)
         FROM meta_revisions AS r WHERE f.meta_revision_id = r.id AND r.project_id = $1",
    )
    .bind(project.id)
    .execute(&mut *tx)
    .await
    .expect("backdate fixture snapshots");
    tx.commit().await.expect("commit legacy fixture setup");

    let latest = meta_read(Some("latest"));
    let empty = service
        .list_files(&project_name, &legacy, &latest)
        .await
        .expect("list empty metadata head");
    assert_eq!(digest(&empty).as_str(), EMPTY_SRCMD5);
    assert_eq!(empty.rev, None);
    assert!(empty.items.is_empty());
    assert_eq!(
        service
            .open_file(&project_name, &legacy, &meta_file, &latest, None)
            .await
            .expect_err("do not synthesize a snapshot from normalized metadata")
            .kind,
        SourceErrorKind::NotFound
    );

    for (owner, first, current) in [
        (&project_package, PROJECT_V1, PROJECT_V2),
        (&package, PACKAGE_V1, PACKAGE_V2),
    ] {
        assert_meta_versions(service.as_ref(), &project_name, owner, first, current).await;
    }
    let other_owner = service
        .list_files(&project_name, &project_package, &latest)
        .await
        .expect("list project metadata");
    for selector in [
        "0",
        "01",
        "3",
        "9223372036854775808",
        "build",
        "upload",
        "repository",
        digest(&other_owner).as_str(),
    ] {
        let options = meta_read(Some(selector));
        let missing = service
            .list_files(&project_name, &package, &options)
            .await
            .expect_err("reject missing explicit metadata revision");
        assert_eq!(missing.kind, SourceErrorKind::NotFound, "{selector}");
        let missing = service
            .open_file(&project_name, &package, &meta_file, &options, None)
            .await
            .expect_err("do not fall back when an explicit metadata revision is missing");
        assert_eq!(missing.kind, SourceErrorKind::NotFound, "{selector}");
    }
    assert_eq!(
        service
            .open_file(&project_name, &package, &source_file, &latest, None)
            .await
            .expect_err("metadata tree does not include ordinary sources")
            .kind,
        SourceErrorKind::NotFound
    );
    assert_eq!(
        service
            .history(&project_name, &package)
            .await
            .expect("read ordinary history after metadata writes"),
        source_history
    );
    let ordinary = service
        .list_files(&project_name, &package, &ReadOptions::default())
        .await
        .expect("list ordinary sources after metadata writes");
    assert_eq!(digest(&ordinary), &source_history.revisions[0].srcmd5);
    assert_eq!(ordinary.items.len(), 1);
    assert_eq!(
        entry(&ordinary, source_file.as_str())
            .md5
            .as_ref()
            .map(|md5| md5.as_str()),
        Some(FILE_MD5)
    );

    drop(service);
    drop(shard);
    fixture.close().await;
}

async fn assert_meta_versions(
    service: &dyn SourceService,
    project: &ProjectName,
    owner: &PackageName,
    first: &[u8],
    current: &[u8],
) {
    let name = "_meta".parse().expect("metadata file name");
    for (number, xml, mtime) in [("1", first, 1_000_000_001), ("2", current, 1_000_000_002)] {
        let md5_hex = |bytes: &[u8]| {
            format!(
                "{:032x}",
                u128::from_be_bytes(Md5Hasher::digest(bytes).into())
            )
        };
        let md5 = md5_hex(xml);
        let srcmd5 = md5_hex(format!("{md5}  _meta\n").as_bytes());
        let selectors = if number == "1" {
            [(Some(number), Some(number)), (Some(srcmd5.as_str()), None)]
        } else {
            [(None, Some(number)), (Some("latest"), Some(number))]
        };
        for (selector, expected_rev) in selectors {
            let options = meta_read(selector);
            let directory = service
                .list_files(project, owner, &options)
                .await
                .expect("list metadata snapshot");
            assert_eq!(directory.rev, expected_rev.map(revision));
            assert_eq!(digest(&directory).as_str(), srcmd5);
            assert_eq!(directory.items.len(), 1);
            let file = entry(&directory, "_meta");
            assert_eq!(file.size, Some(xml.len() as u64));
            assert_eq!(file.mtime, Some(mtime));
            assert_eq!(file.md5.as_ref().expect("file MD5").as_str(), md5);
            let opened = service
                .open_file(project, owner, &name, &options, None)
                .await
                .expect("open metadata snapshot");
            assert_eq!(opened.md5.as_str(), md5);
            assert_eq!(opened.size, xml.len() as u64);
            assert_eq!(opened.content_length, opened.size);
            assert_eq!(opened.content_range, None);
            assert_eq!(collect(opened.body).await, xml);
        }
    }
    let options = meta_read(Some("1"));
    let opened = service
        .open_file(
            project,
            owner,
            &name,
            &options,
            Some(ByteRange::Inclusive { start: 1, end: 5 }),
        )
        .await
        .expect("open a range of a historical metadata file");
    assert_eq!(opened.content_length, 5);
    assert_eq!(
        opened.content_range,
        Some(ContentRange::Satisfied {
            start: 1,
            end: 5,
            complete_length: first.len() as u64,
        })
    );
    assert_eq!(collect(opened.body).await, &first[1..=5]);
    let unsatisfiable = service
        .open_file(
            project,
            owner,
            &name,
            &options,
            Some(ByteRange::From(first.len() as u64)),
        )
        .await
        .expect_err("reject an out-of-bounds metadata range");
    assert_eq!(
        unsatisfiable.content_range(),
        Some(ContentRange::Unsatisfied {
            complete_length: first.len() as u64,
        })
    );
}

fn meta_read(rev: Option<&str>) -> ReadOptions {
    ReadOptions {
        rev: rev.map(|value| value.parse().expect("valid wire revision selector")),
        meta: true,
        ..ReadOptions::default()
    }
}

fn meta_update<'a, T>(spec: &'a T, xml: &'a [u8], user: &'a Login) -> MetaUpdate<'a, T> {
    MetaUpdate {
        spec,
        xml,
        user,
        comment: Some("write metadata"),
        request_id: Some(43),
    }
}

fn source_service(db: &Db, shard: &TestSrcstore) -> Arc<dyn SourceService> {
    Arc::new(
        BackendSourceService::connect(db.clone(), shard.token_path())
            .expect("configure storage client"),
    )
}

fn body<const N: usize>(chunks: [&'static [u8]; N]) -> SourceStream {
    Box::pin(stream::iter(
        chunks.map(|chunk| Ok(Bytes::from_static(chunk))),
    ))
}

async fn collect(body: SourceStream) -> Vec<u8> {
    body.try_fold(Vec::new(), |mut bytes, chunk| async move {
        bytes.extend_from_slice(&chunk);
        Ok(bytes)
    })
    .await
    .expect("collect response body")
}

fn commit(user: &Login) -> CommitOptions<'_> {
    CommitOptions {
        user,
        comment: Some("check in sources"),
        request_id: Some(42),
        expected_rev: None,
        deferred: DeferredOptions::default(),
    }
}

fn upload<'a>(
    name: &'a FileName,
    target: UploadTarget,
    commit: CommitOptions<'a>,
) -> UploadFile<'a> {
    UploadFile {
        name,
        target,
        digest: None,
        commit,
    }
}

fn entry<'a>(directory: &'a Directory, name: &str) -> &'a DirectoryEntry {
    directory
        .items
        .iter()
        .find_map(|item| match item {
            DirectoryItem::Entry(entry) if entry.name.as_deref() == Some(name) => Some(entry),
            _ => None,
        })
        .expect("listed file")
}

fn linkinfo(directory: &Directory) -> &LinkInfo {
    directory
        .items
        .iter()
        .find_map(|item| match item {
            DirectoryItem::LinkInfo(info) => Some(info),
            _ => None,
        })
        .expect("source link metadata")
}

fn digest(directory: &Directory) -> &SrcMd5 {
    let Some(DirectorySource::Digest(digest)) = &directory.srcmd5 else {
        panic!("missing tree digest: {directory:?}");
    };
    digest
}

fn revision(value: &str) -> obsr_model::xml::directory::DirectoryRevision {
    obsr_model::xml::directory::DirectoryRevision::Revision(value.parse().expect("valid revision"))
}

async fn register_other_shards(db: &Db) -> (i64, i64) {
    let mut tx = db.pool().begin().await.expect("begin shard setup");
    let repo = PgStorageShards
        .register_shard(
            &mut tx,
            NewStorageShard {
                kind: ShardKind::Repo,
                name: "default-repo",
                internal_url: "http://repo.test",
                external_url: "https://storage.test/repo/",
                default: ShardDefault::Promote,
            },
        )
        .await
        .expect("register repository shard");
    let source = PgStorageShards
        .register_shard(
            &mut tx,
            NewStorageShard {
                kind: ShardKind::Src,
                name: "alternate-source",
                internal_url: "http://src.test",
                external_url: "https://storage.test/src/",
                default: ShardDefault::Keep,
            },
        )
        .await
        .expect("register alternate source shard");
    tx.commit().await.expect("commit shard setup");
    (repo.id, source.id)
}
