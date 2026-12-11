use std::sync::Arc;

use bytes::Bytes;
use futures_util::{TryStreamExt as _, stream};
use obsr_backend::source::{
    BackendSourceService, ByteRange, CommitEntry, CommitOptions, CommitTarget, ContentRange,
    DeferredOptions, FileListCommit, ReadOptions, SourceErrorKind, SourceService, SourceStream,
    UploadFile, UploadTarget,
};
use obsr_db::pool::Db;
use obsr_db::source::Visibility;
use obsr_db::source::meta::FlagSpec;
use obsr_db::source::packages::{PackageFields, PackageMetaSpec};
use obsr_db::source::prjconf::NewProjectConfig;
use obsr_db::source::projects::{ProjectFields, ProjectMetaSpec};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind, ShardMatcher, ShardRule,
    StorageShardRepository,
};
use obsr_db::testing::TestDb;
use obsr_model::types::{
    FileName, FlagKind, FlagState, Login, PackageName, ProjectName, Rev, SrcMd5,
};
use obsr_model::xml::Directory;
use obsr_model::xml::directory::{DirectoryEntry, DirectoryItem, DirectorySource, LinkInfo};
use obsr_source::testing::TestSrcstore;

const FILE: &[u8] = b"hello world";
const FILE_MD5: &str = "5eb63bbbe01eeed093cb22bb8f5acdc3";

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
        .create_project(&project_name, &ProjectMetaSpec::default())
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
            .create_project(&future_project, &ProjectMetaSpec::default())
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
        service
            .create_package(&project_name, package, &PackageMetaSpec::default())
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
    let expanded = service
        .list_files(&project_name, &linked, &options)
        .await
        .expect("expand link");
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
    let old = service
        .list_files(&project_name, &linked, &historical)
        .await
        .expect("list persisted expanded revision");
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
        .put_package_meta(&project_name, &package, &protected)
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
        .create_project(&project_name, &project_spec)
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
        .put_project_meta(&project_name, &project_spec)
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
        .create_package(&project_name, &package, &spec)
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
    let metadata_history = service
        .list_files(
            &project_name,
            &package,
            &ReadOptions {
                meta: true,
                ..ReadOptions::default()
            },
        )
        .await
        .expect_err("normalized metadata cannot impersonate a metadata tree");
    assert_eq!(metadata_history.kind, SourceErrorKind::Unsupported);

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
            ("source.changed", "deleted"),
            ("project.changed", "deleted"),
            ("project.changed", "created"),
        ],
    );
    drop(service);
    drop(shard);
    fixture.close().await;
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
