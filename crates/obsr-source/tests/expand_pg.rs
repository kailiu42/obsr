#[path = "support/peer_requests.rs"]
mod peer_requests;
#[path = "support/pure_read_pg.rs"]
mod pure_read_pg;
mod support;
// Include the shared audit so this suite also runs without the `testing` feature.
#[path = "../src/testing/write_audit.rs"]
mod write_audit;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Method, Request, StatusCode};
use md5::{Digest as _, Md5};
use obsr_db::events::EventConsumer;
use obsr_db::pool::Db;
use obsr_db::source::meta::FlagSpec;
use obsr_db::source::meta_revisions::{MetaOwner, MetaRevisionRepository, PgMetaRevisions};
use obsr_db::source::packages::{Package, PackageRepository, PgPackages};
use obsr_db::source::projects::{
    LinkRevisionMode, PgProjects, Project, ProjectLinkSpec, ProjectMetaSpec, ProjectRepository,
};
use obsr_db::source::revisions::{
    NewRevision, PgSources, RevisionSelector, SourceRepository, TreeEntry,
};
use obsr_db::source::services::{self, Failure, NewRun, Outcome, Receipt, RunSelector};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind, ShardMatcher, ShardRule,
    StorageShardRepository,
};
use obsr_db::tasks::PgTaskQueue;
use obsr_db::testing::TestDb;
use obsr_filestore::{Volume, VolumeIdentity, VolumeOptions, VolumePath};
use obsr_model::service::{ServiceMode, ServicePlan, ServiceStep};
use obsr_model::types::{FlagKind, FlagState, Rev, SrcMd5, VRev};
use obsr_proto::capability::CapabilityKeyring;
use obsr_source::manifest::{mark_service_tree, tree_digest};
use obsr_source::placement::PgShardCatalog;
use obsr_source::srcstore::collaboration::{preview_mutation, stage_mutation};
use obsr_source::srcstore::{SrcstoreState, router};
use obsr_storage_client::v1::collaboration::{
    CopyOptions, GuardedMutation, Mutation, RenderedMetadata, SourceMutation, SourcePackage,
};
use obsr_storage_client::v1::{ExpandRequest, ExpandResponse, ExpandServiceState};
use obsr_storage_client::{ServiceToken, ShardCatalog, ShardId, ShardRouter, StorageClient};
use sha2::Sha256;
use tower::ServiceExt as _;

use peer_requests::{PeerRequests, observe_peer};
use support::{SERVICE_TOKEN, authenticator, register};

struct Fixture {
    pg: TestDb,
    root: tempfile::TempDir,
    volume: Volume,
    state: SrcstoreState,
    app: Router,
    storage: StorageClient,
    shard: ShardId,
    remote: Remote,
}

struct Remote {
    volume: Volume,
    root: tempfile::TempDir,
    requests: PeerRequests,
    task: tokio::task::JoinHandle<()>,
    primary_task: tokio::task::JoinHandle<()>,
    _token: tempfile::NamedTempFile,
}

impl Drop for Remote {
    fn drop(&mut self) {
        self.task.abort();
        self.primary_task.abort();
    }
}

impl Fixture {
    async fn start() -> Self {
        let pg = TestDb::start().await;
        let db = pg.db();
        let primary_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind primary source server");
        let primary_url = format!(
            "http://{}/",
            primary_listener.local_addr().expect("primary address"),
        );
        let shard = register(
            db,
            NewStorageShard {
                kind: ShardKind::Src,
                name: "main",
                internal_url: &primary_url,
                external_url: "https://storage.test/srcstore/main/",
                default: ShardDefault::Promote,
            },
        )
        .await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind remote source server");
        let remote_url = format!("http://{}/", listener.local_addr().expect("remote address"));
        let remote = register(
            db,
            NewStorageShard {
                kind: ShardKind::Src,
                name: "remote",
                internal_url: &remote_url,
                external_url: "https://storage.test/srcstore/remote/",
                default: ShardDefault::Keep,
            },
        )
        .await;
        register(
            db,
            NewStorageShard {
                kind: ShardKind::Repo,
                name: "repo",
                internal_url: "http://repo.test",
                external_url: "https://storage.test/repostore/repo/",
                default: ShardDefault::Promote,
            },
        )
        .await;
        let mut tx = db.pool().begin().await.expect("begin shard routing setup");
        PgStorageShards
            .replace_rules(
                &mut tx,
                ShardKind::Src,
                &[ShardRule {
                    matcher: ShardMatcher::Prefix("Remote:"),
                    shard_id: remote.id,
                }],
            )
            .await
            .expect("set the remote project routing rule");
        tx.commit().await.expect("commit shard routing setup");
        let root = tempfile::tempdir().expect("create isolated volume root");
        let volume = Volume::open(
            root.path(),
            VolumeIdentity::new("src", shard.id),
            VolumeOptions::default(),
        )
        .await
        .expect("open the source volume");
        let catalog = PgShardCatalog::new(db.clone());
        let endpoints = catalog
            .endpoints()
            .await
            .expect("list registered source endpoints");
        let endpoint = endpoints
            .iter()
            .find(|endpoint| endpoint.id == ShardId(shard.id))
            .expect("find the default source endpoint");
        let keyring = CapabilityKeyring::from_pem_entries(std::iter::empty::<(&str, &str)>())
            .expect("service-only fixture uses no worker keys");
        let auth = authenticator(keyring);
        let remote_root = tempfile::tempdir().expect("create independent remote volume root");
        let remote_volume = Volume::open(
            remote_root.path(),
            VolumeIdentity::new("src", remote.id),
            VolumeOptions::default(),
        )
        .await
        .expect("open the distinct remote source volume");
        let remote_endpoint = endpoints
            .iter()
            .find(|endpoint| endpoint.id == ShardId(remote.id))
            .expect("find the remote source endpoint");
        let token = tempfile::NamedTempFile::new().expect("create peer token file");
        fs::write(token.path(), SERVICE_TOKEN).expect("write peer service token");
        let peers = StorageClient::new(
            ShardRouter::new(Arc::new(catalog)),
            ServiceToken::new(token.path()),
        )
        .expect("connect source shard to its peers");
        let remote_state = SrcstoreState::new(
            remote_volume.clone(),
            remote_endpoint,
            db.clone(),
            auth.clone(),
        )
        .expect("initialize remote source shard")
        .with_peer_storage(peers.clone());
        let requests = PeerRequests::default();
        let remote_app = router(remote_state).layer(axum::middleware::from_fn_with_state(
            requests.clone(),
            observe_peer,
        ));
        let remote_task = tokio::spawn(async move {
            axum::serve(listener, remote_app)
                .await
                .expect("serve remote source");
        });
        let state = SrcstoreState::new(volume.clone(), endpoint, db.clone(), auth)
            .expect("initialize source shard")
            .with_peer_storage(peers.clone());
        let app = router(state.clone());
        let primary_app = app.clone();
        let primary_task = tokio::spawn(async move {
            axum::serve(primary_listener, primary_app)
                .await
                .expect("serve primary source");
        });
        Self {
            pg,
            root,
            volume,
            state,
            app,
            storage: peers,
            shard: ShardId(shard.id),
            remote: Remote {
                volume: remote_volume,
                root: remote_root,
                requests,
                task: remote_task,
                primary_task,
                _token: token,
            },
        }
    }

    fn db(&self) -> &Db {
        self.pg.db()
    }

    async fn project(&self, project: &str) -> Project {
        let mut tx = self
            .db()
            .pool()
            .begin()
            .await
            .expect("begin project creation");
        let row = PgProjects
            .create(&mut tx, &project.parse().expect("valid project name"))
            .await
            .expect("create project");
        tx.commit().await.expect("commit project");
        row
    }

    async fn package(&self, project: &Project, package: &str) -> Package {
        let mut tx = self
            .db()
            .pool()
            .begin()
            .await
            .expect("begin package creation");
        let row = PgPackages
            .create(
                &mut tx,
                project.id,
                &package.parse().expect("valid package name"),
            )
            .await
            .expect("create package");
        tx.commit().await.expect("commit package");
        row
    }

    fn blob(&self, package: &Package, filename: &str, bytes: &[u8]) -> std::path::PathBuf {
        let md5 = hex(&Md5::digest(bytes));
        self.root
            .path()
            .join(format!("sources/{}/{md5}-{filename}", package.name))
    }

    async fn revision(
        &self,
        package: &Package,
        rev: u64,
        vrev: &str,
        files: &[(&str, &[u8])],
    ) -> SrcMd5 {
        self.revision_on(&self.volume, package, rev, vrev, files)
            .await
    }

    async fn revision_on(
        &self,
        volume: &Volume,
        package: &Package,
        rev: u64,
        vrev: &str,
        files: &[(&str, &[u8])],
    ) -> SrcMd5 {
        let dir: VolumePath = format!("sources/{}", package.name)
            .parse()
            .expect("source package volume path");
        let mut entries = Vec::new();
        let mut manifest = BTreeMap::new();
        for (name, bytes) in files {
            let mut writer = volume.writer().await.expect("stage source file");
            writer
                .write_chunk(bytes)
                .await
                .expect("write source file contents");
            let info = writer.info();
            writer
                .commit_content_addressed(&dir, name)
                .await
                .expect("publish source blob");
            let md5 = hex(&Md5::digest(bytes));
            manifest.insert(name, md5.clone());
            entries.push(TreeEntry::File {
                name: name.parse().expect("valid file name"),
                md5: md5.parse().expect("file MD5"),
                sha256: hex(&Sha256::digest(bytes)).parse().expect("SHA-256 digest"),
                size: info.size,
            });
        }
        let mut hash = Md5::new();
        for (name, md5) in manifest {
            hash.update(format!("{md5}  {name}\n"));
        }
        let srcmd5 = hex(&hash.finalize()).parse().expect("source tree digest");
        let mut tx = self
            .db()
            .pool()
            .begin()
            .await
            .expect("begin registering source revision");
        PgSources
            .put_tree(&mut tx, package.id, &srcmd5, &entries)
            .await
            .expect("register source tree");
        PgSources
            .insert_revision(
                &mut tx,
                package.id,
                NewRevision {
                    rev: Rev::new(rev),
                    vrev: Some(&VRev::from(vrev)),
                    srcmd5: &srcmd5,
                    version: Some("unknown"),
                    user_login: &"tester".parse().expect("valid fixture login"),
                    comment: None,
                    request_id: None,
                },
                None,
            )
            .await
            .expect("insert numbered source revision");
        tx.commit().await.expect("commit source revision");
        srcmd5
    }

    async fn request(
        &self,
        project: &Project,
        package: &Package,
        srcmd5: &SrcMd5,
        linkrev: Option<&str>,
    ) -> (StatusCode, Vec<u8>) {
        let request = ExpandRequest {
            srcmd5: srcmd5.clone(),
            linkrev: linkrev.map(str::to_owned),
        };
        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/v1/package/{}/{}/expand",
                        project.name, package.name
                    ))
                    .header(AUTHORIZATION, format!("Bearer {SERVICE_TOKEN}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&request).expect("encode expansion request"),
                    ))
                    .expect("construct expansion request"),
            )
            .await
            .expect("serve expansion request");
        (
            response.status(),
            to_bytes(response.into_body(), 1024 * 1024)
                .await
                .expect("read expansion response")
                .to_vec(),
        )
    }

    async fn expand(
        &self,
        project: &Project,
        package: &Package,
        srcmd5: &SrcMd5,
        linkrev: Option<&str>,
    ) -> ExpandResponse {
        let (status, bytes) = self.request(project, package, srcmd5, linkrev).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
        serde_json::from_slice(&bytes).expect("decode expansion response")
    }

    async fn tree(&self, package: &Package, srcmd5: &SrcMd5) -> Vec<TreeEntry> {
        let mut conn = self
            .db()
            .pool()
            .acquire()
            .await
            .expect("acquire connection for tree read");
        PgSources
            .get_tree(&mut conn, package.id, srcmd5)
            .await
            .expect("query tree entries")
            .expect("registered tree exists")
    }

    async fn disable_flag(&self, project: &Project, kind: FlagKind) {
        let mut tx = self
            .db()
            .pool()
            .begin()
            .await
            .expect("begin flag metadata change");
        let mut meta = ProjectMetaSpec::default();
        meta.children.flags.push(FlagSpec {
            kind,
            state: FlagState::Disable,
            repository: None,
            arch: None,
        });
        PgProjects
            .replace_meta(&mut tx, project.id, &meta)
            .await
            .expect("replace project flags");
        tx.commit().await.expect("commit project flags");
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(output, "{byte:02x}").expect("writing into a String is infallible");
    }
    output
}

fn folded(inner: &SrcMd5, local: &SrcMd5) -> SrcMd5 {
    hex(&Md5::digest(format!("{inner}  /LINK\n{local}  /LOCAL\n")))
        .parse()
        .expect("expanded source tree digest")
}

#[tokio::test]
async fn expands_and_materializes_two_hops_and_recovers_a_pinned_result() {
    let fixture = Fixture::start().await;
    let project = fixture.project("Demo").await;
    let target = fixture.package(&project, "target").await;
    let inner = fixture.package(&project, "inner").await;
    let outer = fixture.package(&project, "outer").await;
    let base = fixture
        .revision(&target, 1, "20.3", &[("keep", b"shared"), ("drop", b"old")])
        .await;
    let link = fixture
        .revision(
            &inner,
            1,
            "1",
            &[
                (
                    "_link",
                    br#"<link package="target"><patches><delete name="drop"/></patches></link>"#,
                ),
                ("only-inner", b"middle"),
            ],
        )
        .await;
    let top = fixture
        .revision(&outer, 1, "2", &[("_link", br#"<link package="inner"/>"#)])
        .await;
    let target_keep = fixture.blob(&target, "keep", b"shared");
    // Distinguish the target's mtime from any timestamp written during expansion.
    File::open(&target_keep)
        .expect("open target keep blob to set its mtime")
        .set_modified(UNIX_EPOCH + Duration::from_millis(1_000_250))
        .expect("backdate target keep blob mtime");
    let keep_mtime = fs::metadata(&target_keep)
        .expect("stat target keep blob before expansion")
        .modified()
        .expect("read target keep mtime before expansion");

    let mut result = fixture.expand(&project, &outer, &top, None).await;
    assert_eq!(result.error, None);
    let inner_xsrcmd5 = folded(&base, &link);
    assert_eq!(result.xsrcmd5, folded(&inner_xsrcmd5, &top));
    assert_eq!(result.vrev.as_ref().map(VRev::as_str), Some("20.6"));
    assert_eq!(
        result
            .hops
            .iter()
            .map(|hop| hop.srcmd5.clone())
            .collect::<Vec<_>>(),
        [link, base.clone()]
    );
    assert_eq!(
        fixture
            .tree(&outer, &result.xsrcmd5)
            .await
            .iter()
            .map(TreeEntry::name)
            .collect::<Vec<_>>(),
        ["/LINK", "/LOCAL", "keep", "only-inner",]
    );
    let outer_keep = fixture.blob(&outer, "keep", b"shared");
    assert_eq!(
        fs::read(&outer_keep).expect("expanded shared blob"),
        b"shared"
    );
    assert_eq!(
        fs::metadata(&outer_keep)
            .expect("stat outer keep blob")
            .modified()
            .expect("read outer keep mtime"),
        keep_mtime,
        "materialized keep blob must retain the target's original mtime"
    );
    assert_eq!(
        fs::metadata(&target_keep)
            .expect("stat target keep blob after expansion")
            .modified()
            .expect("read target keep mtime after expansion"),
        keep_mtime,
        "materialization must not change the target keep blob's mtime"
    );

    fixture
        .revision(&target, 2, "20.4", &[("keep", b"changed")])
        .await;
    let latest = fixture.expand(&project, &outer, &top, None).await;
    assert_ne!(latest.xsrcmd5, result.xsrcmd5);
    assert_eq!(result.hops[0].package_id, Some(inner.id));
    assert_eq!(result.hops[1].package_id, Some(target.id));
    assert!(result.hops.iter().all(|hop| hop.floating));
    for hop in &mut result.hops {
        hop.floating = false;
    }
    let pinned = fixture
        .expand(&project, &outer, &result.xsrcmd5, None)
        .await;
    assert_eq!(
        pinned, result,
        "a registered expanded revision must retain the old target chain"
    );
    let pinned_first_hop = fixture
        .expand(&project, &outer, &top, Some(inner_xsrcmd5.as_str()))
        .await;
    assert_eq!(pinned_first_hop.xsrcmd5, result.xsrcmd5);
    assert_eq!(pinned_first_hop.hops, result.hops);
    assert_eq!(pinned_first_hop.vrev.as_ref().map(VRev::as_str), Some("2"));
    fixture.pg.close().await;
}

#[tokio::test]
async fn nested_service_status_takes_precedence_over_its_broken_link() {
    let fixture = Fixture::start().await;
    let project = fixture.project("Demo").await;
    let target = fixture.package(&project, "target").await;
    let inner = fixture.package(&project, "inner").await;
    let outer = fixture.package(&project, "outer").await;
    let old = fixture
        .revision(&target, 1, "1", &[("_link", b"malformed link")])
        .await;
    fixture
        .revision(&inner, 1, "1", &[("_link", br#"<link package="target"/>"#)])
        .await;
    let top = fixture
        .revision(&outer, 1, "1", &[("_link", br#"<link package="inner"/>"#)])
        .await;
    let mut entries = fixture.tree(&target, &old).await;
    let mark = mark_service_tree(
        &project.name,
        &target.name,
        1,
        Some(Rev::new(1)),
        &mut entries,
    );
    let original = tree_digest(&entries);
    let actor = "tester".parse().expect("valid fixture actor");
    let plan = ServicePlan::new(vec![ServiceStep {
        name: "download_files".parse().expect("valid fixture service"),
        mode: ServiceMode::Default,
        params: Vec::new(),
    }])
    .expect("valid fixture plan");
    let pool = fixture.db().pool();
    let mut tx = pool.begin().await.expect("begin service commit");
    PgSources
        .put_tree(&mut tx, target.id, &original, &entries)
        .await
        .expect("register marked tree");
    let revision = PgSources
        .insert_revision(
            &mut tx,
            target.id,
            NewRevision {
                rev: Rev::new(2),
                vrev: None,
                srcmd5: &original,
                version: None,
                user_login: &actor,
                comment: None,
                request_id: None,
            },
            None,
        )
        .await
        .expect("register marked revision");
    let run_id = services::enqueue(
        &mut tx,
        NewRun {
            package_id: target.id,
            revision_id: revision.id,
            mark: &mark,
            plan: &plan,
            projects: &[],
            actor: &actor,
        },
    )
    .await
    .expect("enqueue service");
    tx.commit().await.expect("publish service commit");

    let pending = fixture.expand(&project, &outer, &top, None).await;
    assert_eq!(pending.xsrcmd5, top);
    assert!(pending.verifymd5.is_none());
    assert!(pending.error.is_none());
    let service = pending.service.expect("nested service blocks the link");
    assert_eq!(service.state, ExpandServiceState::Pending);
    assert_eq!(service.package, target.name);
    assert_eq!(service.mark, mark);
    assert_eq!(pending.hops[1].rev, Some(Rev::new(2)));
    assert_eq!(pending.hops[1].srcmd5, original);

    let claim = PgTaskQueue::new(fixture.db())
        .claim(services::QUEUE, 1, Duration::from_secs(60), "runner")
        .await
        .expect("claim service")
        .pop()
        .expect("one queued service");
    let mut tx = pool.begin().await.expect("begin service settlement");
    let run = services::get(&mut tx, RunSelector::Id(run_id))
        .await
        .expect("read frozen run")
        .expect("run exists");
    services::finish(
        &mut tx,
        Receipt {
            run_id,
            mark: &mark,
            plan_digest: &run.plan_digest,
            task_id: claim.id,
            attempt: claim.attempt,
            owner: "runner",
        },
        Outcome::Failure(Failure::Verification),
    )
    .await
    .expect("settle terminal failure");
    tx.commit().await.expect("publish service failure");

    let failed = fixture.expand(&project, &outer, &top, None).await;
    assert_eq!(failed.hops, pending.hops);
    assert!(failed.error.is_none());
    assert!(failed.verifymd5.is_none());
    let service = failed
        .service
        .expect("nested failure precedes link parsing");
    assert_eq!(service.state, ExpandServiceState::Failed);
    assert_eq!(service.mark, mark);
    assert_eq!(service.error.as_deref(), Some("verification"));
    fixture.pg.close().await;
}

#[tokio::test]
async fn checksum_selected_targets_follow_upstream_vrev() {
    let fixture = Fixture::start().await;
    let project = fixture.project("Demo").await;
    let target = fixture.package(&project, "target").await;
    let linked = fixture.package(&project, "linked").await;
    let outer = fixture.package(&project, "outer").await;
    let base = fixture
        .revision(&target, 1, "4", &[("file", b"base")])
        .await;
    let head = fixture
        .revision(&target, 2, "11", &[("file", b"head")])
        .await;
    let xml = format!(r#"<link package="target" baserev="{base}"/>"#);
    let local = fixture
        .revision(&linked, 1, "1", &[("_link", xml.as_bytes())])
        .await;

    let latest = fixture.expand(&project, &linked, &local, None).await;
    assert_eq!(latest.error, None);
    assert_eq!(latest.vrev.as_ref().map(VRev::as_str), Some("12"));
    for (linkrev, target_digest, target_rev) in [("base", &base, 1), (head.as_str(), &head, 2)] {
        let expanded = fixture
            .expand(&project, &linked, &local, Some(linkrev))
            .await;
        assert_eq!(expanded.error, None, "linkrev={linkrev}");
        assert_eq!(
            expanded.xsrcmd5,
            folded(target_digest, &local),
            "linkrev={linkrev}"
        );
        assert_eq!(
            expanded.hops[0].rev,
            Some(Rev::new(target_rev)),
            "linkrev={linkrev}"
        );
        assert_eq!(
            expanded.vrev.as_ref().map(VRev::as_str),
            Some("1"),
            "linkrev={linkrev}"
        );
    }

    let top = fixture
        .revision(&outer, 1, "3", &[("_link", br#"<link package="linked"/>"#)])
        .await;
    let mut unpinned = fixture.expand(&project, &outer, &top, None).await;
    assert_eq!(unpinned.error, None);
    assert_eq!(unpinned.vrev.as_ref().map(VRev::as_str), Some("15"));
    let selected = fixture
        .expand(&project, &outer, &top, Some(latest.xsrcmd5.as_str()))
        .await;
    assert_eq!(selected.error, None);
    assert_eq!(selected.xsrcmd5, unpinned.xsrcmd5);
    for hop in &mut unpinned.hops {
        hop.floating = false;
    }
    assert_eq!(selected.hops, unpinned.hops);
    assert_eq!(selected.vrev.as_ref().map(VRev::as_str), Some("3"));

    for (rev, target_rev, attributes, expected_vrev) in [
        (2, head.as_str(), "", "2"),
        (3, head.as_str(), r#" vrev="7""#, "10"),
        (4, "2", "", "15"),
    ] {
        let xml = format!(r#"<link package="target" rev="{target_rev}"{attributes}/>"#);
        let local = fixture
            .revision(&linked, rev, &rev.to_string(), &[("_link", xml.as_bytes())])
            .await;
        let expanded = fixture.expand(&project, &linked, &local, None).await;
        assert_eq!(expanded.error, None, "{xml}");
        assert_eq!(expanded.xsrcmd5, folded(&head, &local), "{xml}");
        assert_eq!(
            expanded.vrev.as_ref().map(VRev::as_str),
            Some(expected_vrev),
            "{xml}"
        );
    }
    fixture.pg.close().await;
}

#[tokio::test]
async fn reports_missing_link_target_package_and_project() {
    let fixture = Fixture::start().await;
    let project = fixture.project("Demo").await;
    let linked = fixture.package(&project, "linked").await;
    for (rev, xml, expected_error) in [
        (
            1,
            r#"<link package="target"/>"#,
            "Demo/target: package 'target' does not exist",
        ),
        (
            2,
            r#"<link project="Gone" package="target"/>"#,
            "Gone/target: project 'Gone' does not exist",
        ),
    ] {
        let local = fixture
            .revision(&linked, rev, "1", &[("_link", xml.as_bytes())])
            .await;
        let expanded = fixture.expand(&project, &linked, &local, None).await;
        assert_eq!(expanded.error.as_deref(), Some(expected_error), "{xml}");
    }
    fixture.pg.close().await;
}

#[tokio::test]
async fn applies_patch_and_spec_edits_and_merges_branch_changes() {
    let fixture = Fixture::start().await;
    let project = fixture.project("Demo").await;
    let target = fixture.package(&project, "target").await;
    let patcher = fixture.package(&project, "patcher").await;
    let branch = fixture.package(&project, "branch").await;
    let spec = b"Name: demo\nVersion: 1\nSource0: demo.tar.gz\n\n%prep\n%setup -q\n\n%build\n";
    fixture
        .revision(
            &target,
            1,
            "1",
            &[
                ("demo.spec", spec),
                (
                    "text",
                    b"prefix\nactual-first\nkeep\nold\nkeep2\nactual-last\n",
                ),
            ],
        )
        .await;
    let patch = b"--- a/text\n+++ b/text\n@@ -1,5 +1,5 @@\n old-first\n keep\n-old\n+new\n keep2\n old-last\n";
    let link = fixture.revision(&patcher, 1, "1", &[
        ("_link", br#"<link package="target" rev="1"><patches><apply name="edit.diff"/><add name="declared.patch"/><topadd># added</topadd></patches></link>"#),
        ("edit.diff", patch), ("declared.patch", b"to be applied by rpm"),
    ]).await;
    let patched = fixture.expand(&project, &patcher, &link, None).await;
    assert_eq!(patched.error, None);
    assert_eq!(
        std::fs::read(fixture.blob(
            &patcher,
            "text",
            b"prefix\nactual-first\nkeep\nnew\nkeep2\nactual-last\n"
        ))
        .expect("expanded patched blob"),
        b"prefix\nactual-first\nkeep\nnew\nkeep2\nactual-last\n"
    );
    let entries = fixture.tree(&patcher, &patched.xsrcmd5).await;
    assert!(!entries.iter().any(|entry| entry.name() == "edit.diff"));
    let TreeEntry::File { md5, .. } = entries
        .iter()
        .find(|entry| entry.name() == "demo.spec")
        .expect("find the edited spec in the expanded tree")
    else {
        panic!("spec edit did not produce a file");
    };
    let edited = std::fs::read_to_string(
        fixture
            .root
            .path()
            .join(format!("sources/patcher/{md5}-demo.spec")),
    )
    .expect("read edited spec contents");
    assert!(edited.starts_with("# added\n"));
    assert!(edited.contains("Patch: declared.patch\n"));
    assert!(edited.contains("%patch"));

    let base = fixture
        .revision(&target, 2, "2", &[("merge", b"one\nmiddle\nlast\n")])
        .await;
    fixture
        .revision(&target, 3, "3", &[("merge", b"one\nmiddle\ntheirs\n")])
        .await;
    let xml =
        format!(r#"<link package="target" baserev="{base}"><patches><branch/></patches></link>"#);
    let mine = fixture
        .revision(
            &branch,
            1,
            "1",
            &[
                ("_link", xml.as_bytes()),
                ("merge", b"mine\nmiddle\nlast\n"),
            ],
        )
        .await;
    let merged = fixture.expand(&project, &branch, &mine, None).await;
    assert_eq!(merged.error, None);
    assert_eq!(
        std::fs::read(fixture.blob(&branch, "merge", b"mine\nmiddle\ntheirs\n"))
            .expect("read clean branch merge"),
        b"mine\nmiddle\ntheirs\n"
    );
    let based = fixture.expand(&project, &branch, &mine, Some("base")).await;
    assert_eq!(based.error, None);
    assert_eq!(based.hops[0].srcmd5, base);
    assert_ne!(based.xsrcmd5, merged.xsrcmd5);
    fixture
        .revision(
            &target,
            4,
            "4",
            &[("merge", b"theirs conflict\nmiddle\nlast\n")],
        )
        .await;
    let conflicted = fixture.expand(&project, &branch, &mine, None).await;
    assert_eq!(conflicted.error.as_deref(), Some("conflict in file merge"));
    assert_eq!(
        fixture
            .tree(&branch, &conflicted.xsrcmd5)
            .await
            .iter()
            .map(TreeEntry::name)
            .collect::<Vec<_>>(),
        ["_linkerror"]
    );
    fixture.pg.close().await;
}

#[tokio::test]
async fn link_patch_prefers_gnu_best_name() {
    let fixture = Fixture::start().await;
    let project = fixture.project("Demo").await;
    let target = fixture.package(&project, "target").await;
    let patcher = fixture.package(&project, "patcher").await;
    let backup = b"Name: backup\nVersion: 1\n";
    fixture
        .revision(
            &target,
            1,
            "1",
            &[
                ("x.spec", b"Name: demo\nVersion: 1\n"),
                ("x.spec.orig", backup),
            ],
        )
        .await;

    let link = fixture
        .revision(
            &patcher,
            1,
            "1",
            &[
                (
                    "_link",
                    br#"<link package="target" rev="1"><patches><apply name="edit.diff"/><apply name="create.diff"/></patches></link>"#,
                ),
                (
                    "edit.diff",
                    b"--- x.spec.orig\n+++ x.spec\n@@ -2 +2 @@\n-Version: 1\n+Version: 2\n",
                ),
                (
                    "create.diff",
                    b"--- new.txt.orig\n+++ new.txt\n@@ -0,0 +1 @@\n+created\n",
                ),
            ],
        )
        .await;
    let expanded = fixture.expand(&project, &patcher, &link, None).await;
    assert_eq!(expanded.error, None);
    let entries = fixture.tree(&patcher, &expanded.xsrcmd5).await;
    let expected: [(&str, &[u8]); 3] = [
        ("x.spec", b"Name: demo\nVersion: 2\n"),
        ("x.spec.orig", backup),
        ("new.txt", b"created\n"),
    ];
    for (name, contents) in expected {
        let Some(TreeEntry::File { md5, .. }) = entries.iter().find(|entry| entry.name() == name)
        else {
            panic!("{name} is not a file in the expanded tree");
        };
        let path = fixture
            .root
            .path()
            .join(format!("sources/{}/{md5}-{name}", patcher.name));
        assert_eq!(
            std::fs::read(path).expect("read expanded source blob"),
            contents,
            "unexpected contents for {name}"
        );
    }
    assert!(
        !entries.iter().any(|entry| entry.name() == "new.txt.orig"),
        "the creation patch must not create new.txt.orig"
    );
    fixture.pg.close().await;
}

#[tokio::test]
async fn caches_deterministic_patch_conflicts_but_rechecks_target_access() {
    let fixture = Fixture::start().await;
    let project = fixture.project("Demo").await;
    let protected = fixture.project("Protected").await;
    let target = fixture.package(&protected, "target").await;
    let client = fixture.package(&project, "client").await;
    let guard = fixture.package(&project, "target").await;
    let target_head = fixture
        .revision(&target, 1, "1", &[("file", b"original\n")])
        .await;
    let patch = b"--- file\n+++ file\n@@ -1 +1 @@\n-never matches\n+replacement\n";
    let bad = fixture.revision(&client, 1, "1", &[
        ("_link", br#"<link project="Protected" package="target"><patches><apply name="bad.diff"/></patches></link>"#),
        ("bad.diff", patch),
    ]).await;
    let physical_patch = fixture.blob(&client, "bad.diff", patch);
    std::fs::write(&physical_patch, vec![b' '; patch.len()])
        .expect("simulate volume data corruption");
    let (status, _) = fixture.request(&project, &client, &bad, None).await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "corrupt input is not a cached patch error"
    );
    std::fs::write(&physical_patch, patch).expect("restore original source blob");
    let first = fixture.expand(&project, &client, &bad, None).await;
    assert_eq!(first.xsrcmd5, folded(&target_head, &bad));
    assert_eq!(
        first.error.as_deref(),
        Some("could not apply patch 'bad.diff'")
    );
    assert_eq!(
        fixture.tree(&client, &first.xsrcmd5).await[0].name(),
        "_linkerror"
    );
    std::fs::remove_file(physical_patch).expect("remove applied patch input to test cache reuse");
    let cached = fixture.expand(&project, &client, &bad, None).await;
    assert_eq!(
        cached, first,
        "a cached error does not open the original patch"
    );
    let mut pinned = first.clone();
    pinned.hops[0].floating = false;
    assert_eq!(
        fixture
            .expand(&project, &client, &first.xsrcmd5, None)
            .await,
        pinned,
        "an expanded error digest pins the original link target",
    );

    let missing = fixture
        .revision(
            &client,
            2,
            "2",
            &[
                ("_link", br#"<link package="gone" missingok="1"/>"#),
                ("file", b"local"),
            ],
        )
        .await;
    let existing = fixture.expand(&project, &client, &missing, None).await;
    assert_eq!(existing.error, None);
    assert!(existing.hops[0].missingok);
    assert_eq!(
        existing.hops[0].srcmd5.as_str(),
        "d41d8cd98f00b204e9800998ecf8427e"
    );

    let implicit = fixture
        .revision(
            &guard,
            1,
            "1",
            &[("_link", br#"<link project="Protected"/>"#)],
        )
        .await;
    let permitted = fixture.expand(&project, &guard, &implicit, None).await;
    assert_eq!(permitted.error, None);
    let explicit_missingok = fixture
        .revision(
            &guard,
            2,
            "2",
            &[(
                "_link",
                br#"<link project="Protected" package="target" missingok="true"/>"#,
            )],
        )
        .await;
    fixture
        .disable_flag(&protected, FlagKind::SourceAccess)
        .await;
    for srcmd5 in [&implicit, &permitted.xsrcmd5, &explicit_missingok] {
        let denied = fixture.expand(&project, &guard, srcmd5, None).await;
        assert!(
            denied
                .error
                .as_deref()
                .is_some_and(|error| error.ends_with("source access denied"))
        );
        assert!(
            denied.hops.is_empty(),
            "unauthorized target metadata must not be returned"
        );
    }
    fixture.disable_flag(&protected, FlagKind::Access).await;
    let hidden = fixture
        .expand(&project, &guard, &explicit_missingok, None)
        .await;
    assert_eq!(
        hidden.error.as_deref(),
        Some("Protected/target: package 'target' does not exist")
    );
    assert!(hidden.hops.is_empty());

    let circular = fixture
        .revision(
            &client,
            3,
            "3",
            &[("_link", br#"<link package="client"/>"#)],
        )
        .await;
    assert_eq!(
        fixture
            .expand(&project, &client, &circular, None)
            .await
            .error
            .as_deref(),
        Some("circular package link")
    );
    fixture.pg.close().await;
}

#[tokio::test]
async fn expands_and_verifies_a_virtual_target_across_distinct_volumes() {
    let fixture = Fixture::start().await;
    let project = fixture.project("Demo").await;
    let remote = fixture.project("Remote:Core").await;
    let virtual_project = fixture.project("Virtual").await;
    let cycle = fixture.project("Cycle").await;
    let meta = |projects: &[&Project]| ProjectMetaSpec {
        links: projects
            .iter()
            .map(|project| ProjectLinkSpec {
                project: project.name.clone(),
                vrevmode: LinkRevisionMode::Standard,
            })
            .collect(),
        ..ProjectMetaSpec::default()
    };
    let mut tx = fixture
        .db()
        .pool()
        .begin()
        .await
        .expect("begin project link setup");
    PgProjects
        .replace_meta(&mut tx, virtual_project.id, &meta(&[&cycle, &remote]))
        .await
        .expect("give the virtual project ordered providers");
    PgProjects
        .replace_meta(&mut tx, cycle.id, &meta(&[&virtual_project]))
        .await
        .expect("create a cycle in the first provider");
    tx.commit().await.expect("commit project links");
    let client = fixture.package(&project, "client").await;
    let target = fixture.package(&remote, "target").await;
    let contents = b"remote original\n";
    let head = fixture
        .revision_on(
            &fixture.remote.volume,
            &target,
            1,
            "1",
            &[("file", contents)],
        )
        .await;
    let foreign = fixture
        .revision(
            &client,
            1,
            "1",
            &[("_link", br#"<link project="Virtual" package="target"/>"#)],
        )
        .await;
    let remote_file = fixture.remote.root.path().join(format!(
        "sources/{}/{}-file",
        target.name,
        hex(&Md5::digest(contents)),
    ));
    fs::write(&remote_file, vec![b'x'; contents.len()])
        .expect("corrupt peer file without changing its length");
    let (status, _) = fixture.request(&project, &client, &foreign, None).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!fixture.blob(&client, "file", contents).exists());
    fs::write(remote_file, contents).expect("restore the peer blob");
    let expanded = fixture.expand(&project, &client, &foreign, None).await;
    assert_eq!(expanded.error, None);
    assert_eq!(expanded.xsrcmd5, folded(&head, &foreign));
    assert_eq!(expanded.hops[0].package_id, Some(target.id));
    assert_eq!(
        fs::read(fixture.blob(&client, "file", contents)).expect("read materialized local blob"),
        contents,
    );
    let direct = fixture.package(&virtual_project, "target").await;
    let direct_head = fixture
        .revision(&direct, 1, "1", &[("file", b"preferred local source")])
        .await;
    let preferred = fixture.expand(&project, &client, &foreign, None).await;
    assert_eq!(preferred.xsrcmd5, folded(&direct_head, &foreign));
    assert_eq!(preferred.hops[0].package_id, Some(direct.id));
    fixture.pg.close().await;
}

#[tokio::test]
async fn cross_volume_copy_never_registers_a_corrupt_or_short_source() {
    let fixture = Fixture::start().await;
    let primary = fixture.project("Destination").await;
    let remote = fixture.project("Remote:Origin").await;
    let source = fixture.package(&remote, "original").await;
    let target = fixture.package(&primary, "copy").await;
    let contents = b"bytes stored only on the origin shard";
    let source_digest = fixture
        .revision_on(
            &fixture.remote.volume,
            &source,
            1,
            "1",
            &[("file", contents)],
        )
        .await;
    let request = SourceMutation {
        operation: Mutation::Copy(CopyOptions {
            source: SourcePackage {
                project: remote.name,
                package: source.name.clone(),
            },
            target: SourcePackage {
                project: primary.name,
                package: target.name.clone(),
            },
            orev: Some("1".parse().expect("source revision number")),
            olinkrev: None,
            expand: false,
            keeplink: false,
        }),
        user: "builder".parse().expect("valid committer"),
        comment: None,
        request_id: None,
        expected_rev: Some(Rev::new(0)),
    };
    let preview = fixture
        .storage
        .preview_source_mutation(fixture.shard, &request)
        .await
        .expect("discover the remote source revision")
        .preview
        .outcome
        .expect("freeze the remote source revision");
    let mut guarded = GuardedMutation {
        request,
        preview: preview.fingerprint,
        apply: None,
    };
    let remote_file = fixture.remote.root.path().join(format!(
        "sources/{}/{}-file",
        source.name,
        hex(&Md5::digest(contents)),
    ));
    let corrupt = vec![b'x'; contents.len()];
    for invalid in [&corrupt[..], &contents[..contents.len() - 1]] {
        fs::write(&remote_file, invalid).expect("inject corrupt peer bytes");
        assert!(
            fixture
                .storage
                .prepare_source_mutation(fixture.shard, &guarded)
                .await
                .expect("receive the observed staging outcome")
                .outcome
                .is_err(),
            "staging must fail on digest or length mismatch",
        );
        assert!(!fixture.blob(&target, "file", contents).exists());
        let mut conn = fixture
            .db()
            .pool()
            .acquire()
            .await
            .expect("read copy target");
        assert!(
            PgSources
                .get_revision(&mut conn, target.id, RevisionSelector::Latest)
                .await
                .expect("read target revision")
                .is_none(),
            "failed staging must not create the target revision",
        );
    }
    fs::write(remote_file, contents).expect("restore the original peer file");
    let prepared = fixture
        .storage
        .prepare_source_mutation(fixture.shard, &guarded)
        .await
        .expect("receive the observed staging outcome")
        .outcome
        .expect("stage the verified cross-volume copy");
    guarded.apply = Some((
        prepared.fingerprint,
        RenderedMetadata {
            fingerprint: preview.metadata,
            project: None,
            package: None,
        },
    ));
    let result = fixture
        .storage
        .apply_source_mutation(fixture.shard, &guarded)
        .await
        .expect("publish the prepared copy");
    assert_eq!(result.srcmd5, source_digest);
    assert_eq!(result.rev, Rev::new(1));
    assert_eq!(
        fs::read(fixture.blob(&target, "file", contents)).expect("read copied blob"),
        contents
    );
    fixture.pg.close().await;
}

#[tokio::test]
async fn caller_rollback_discards_staged_copy_revision_metadata_and_outbox() {
    let fixture = Fixture::start().await;
    let origin = fixture.project("Origin").await;
    let destination = fixture.project("Destination").await;
    let package = fixture.package(&origin, "original").await;
    let digest = fixture
        .revision(&package, 1, "1", &[("file", b"pinned content")])
        .await;
    let target = SourcePackage {
        project: destination.name,
        package: "released".parse().expect("valid target package"),
    };
    let request = SourceMutation {
        operation: Mutation::Copy(CopyOptions {
            source: SourcePackage {
                project: origin.name,
                package: package.name,
            },
            target: target.clone(),
            orev: Some("1".parse().expect("valid revision selector")),
            olinkrev: None,
            expand: false,
            keeplink: false,
        }),
        user: "builder".parse().expect("valid committer"),
        comment: None,
        request_id: None,
        expected_rev: Some(Rev::new(0)),
    };
    let consumer = EventConsumer::register(fixture.db().pool(), "release", None)
        .await
        .expect("register event consumer");
    for publish in [false, true] {
        let preview = preview_mutation(&fixture.state, &request)
            .await
            .expect("preview staged copy");
        let staged = stage_mutation(&fixture.state, request.clone(), &preview.fingerprint)
            .await
            .expect("stage copy before opening transaction");
        let approved = staged.authorization().authorization.fingerprint.clone();
        let mut tx = fixture.db().pool().begin().await.expect("begin release");
        let revision = staged
            .register(
                &mut tx,
                &approved,
                RenderedMetadata {
                    fingerprint: preview.metadata,
                    project: None,
                    package: Some("<package name=\"released\" project=\"Destination\"/>\n".into()),
                },
            )
            .await
            .expect("register in caller transaction");
        let row = PgPackages
            .get_by_name(&mut tx, destination.id, &target.package)
            .await
            .expect("look up registered package")
            .expect("caller sees package before settlement");
        assert_eq!(revision.srcmd5, digest);
        assert_eq!(
            PgSources
                .get_revision(&mut tx, row.id, RevisionSelector::Latest)
                .await
                .expect("look up registered revision")
                .expect("caller sees revision")
                .srcmd5,
            digest
        );
        assert!(
            PgMetaRevisions
                .get_tree(
                    &mut tx,
                    MetaOwner::Package(row.id),
                    RevisionSelector::Latest
                )
                .await
                .expect("read metadata history")
                .is_some()
        );
        if publish {
            tx.commit().await.expect("commit caller transaction");
        } else {
            tx.rollback().await.expect("roll back caller transaction");
        }

        let mut conn = fixture
            .db()
            .pool()
            .acquire()
            .await
            .expect("read after settlement");
        assert_eq!(
            PgPackages
                .get_by_name(&mut conn, destination.id, &target.package)
                .await
                .expect("read settled destination")
                .is_some(),
            publish
        );
        assert_eq!(
            PgSources
                .get_revision(&mut conn, row.id, RevisionSelector::Latest)
                .await
                .expect("read settled revision")
                .is_some(),
            publish
        );
        assert_eq!(
            PgMetaRevisions
                .get_tree(
                    &mut conn,
                    MetaOwner::Package(row.id),
                    RevisionSelector::Latest
                )
                .await
                .expect("read settled metadata")
                .is_some(),
            publish
        );
        drop(conn);
        let events = consumer
            .begin(32.try_into().expect("nonzero event limit"))
            .await
            .expect("read committed outbox");
        assert_eq!(
            events
                .events()
                .iter()
                .filter(|event| {
                    event.payload["project"] == "Destination"
                        && event.payload["package"] == "released"
                })
                .count(),
            if publish { 2 } else { 0 },
            "only a committed operation publishes metadata and source events"
        );
        events.commit().await.expect("advance event cursor");
    }
    fixture.pg.close().await;
}

#[tokio::test]
async fn staged_aggregate_copy_rechecks_wildcard_inputs_under_lock() {
    let fixture = Fixture::start().await;
    let origin = fixture.project("Origin").await;
    let artifacts = fixture.project("Artifacts").await;
    let destination = fixture.project("Destination").await;
    let source = fixture.package(&origin, "aggregate").await;
    let input = fixture.package(&artifacts, "producer").await;
    let target = fixture.package(&destination, "copy").await;
    fixture
        .revision(
            &source,
            1,
            "1",
            &[(
                "_aggregate",
                br#"<aggregatelist><aggregate project="Artifacts"/></aggregatelist>"#,
            )],
        )
        .await;
    fixture
        .revision(&input, 1, "1", &[("file", b"first")])
        .await;
    let request = SourceMutation {
        operation: Mutation::Copy(CopyOptions {
            source: SourcePackage {
                project: origin.name,
                package: source.name,
            },
            target: SourcePackage {
                project: destination.name,
                package: target.name,
            },
            orev: Some("1".parse().expect("valid revision selector")),
            olinkrev: None,
            expand: false,
            keeplink: false,
        }),
        user: "builder".parse().expect("valid committer"),
        comment: None,
        request_id: None,
        expected_rev: Some(Rev::new(0)),
    };
    #[derive(Debug)]
    enum Change {
        Revision,
        Membership,
        ProjectMeta,
    }
    for change in [Change::Revision, Change::Membership, Change::ProjectMeta] {
        let preview = preview_mutation(&fixture.state, &request)
            .await
            .expect("preview aggregate copy");
        let staged = stage_mutation(&fixture.state, request.clone(), &preview.fingerprint)
            .await
            .expect("authorize the staged aggregate before changing its inputs");
        let approved = staged.authorization().authorization.fingerprint.clone();
        match change {
            Change::Revision => {
                fixture
                    .revision(&input, 2, "2", &[("file", b"second")])
                    .await;
            }
            Change::Membership => {
                fixture.package(&artifacts, "another-producer").await;
            }
            Change::ProjectMeta => {
                let mut tx = fixture
                    .db()
                    .pool()
                    .begin()
                    .await
                    .expect("edit project metadata");
                let mut meta = ProjectMetaSpec::default();
                meta.fields.title = "revised input policy".into();
                PgProjects
                    .replace_meta(&mut tx, artifacts.id, &meta)
                    .await
                    .expect("change the wildcard project's metadata");
                tx.commit().await.expect("commit metadata change");
            }
        }
        let mut tx = fixture
            .db()
            .pool()
            .begin()
            .await
            .expect("begin apply transaction");
        let error = staged
            .register(
                &mut tx,
                &approved,
                RenderedMetadata {
                    fingerprint: preview.metadata,
                    project: None,
                    package: None,
                },
            )
            .await
            .expect_err("a staged aggregate cannot publish against changed dependencies");
        assert_eq!(error.into_parts().0, StatusCode::CONFLICT, "{change:?}");
        tx.rollback().await.expect("roll back the rejected apply");
    }
    let mut conn = fixture
        .db()
        .pool()
        .acquire()
        .await
        .expect("read copy target");
    assert!(
        PgSources
            .get_revision(&mut conn, target.id, RevisionSelector::Latest)
            .await
            .expect("read rejected target HEAD")
            .is_none()
    );
    drop(conn);
    fixture.pg.close().await;
}

#[tokio::test]
async fn copy_does_not_authorize_a_new_self_link_against_the_predecessor() {
    let fixture = Fixture::start().await;
    let origin = fixture.project("Origin").await;
    let destination = fixture.project("Destination").await;
    let source = fixture.package(&origin, "linked").await;
    let target = fixture.package(&destination, "copy").await;
    fixture
        .revision(
            &source,
            1,
            "1",
            &[("_link", br#"<link project="Destination" package="copy"/>"#)],
        )
        .await;
    fixture.revision(&target, 1, "1", &[("file", b"old")]).await;
    let request = SourceMutation {
        operation: Mutation::Copy(CopyOptions {
            source: SourcePackage {
                project: origin.name,
                package: source.name,
            },
            target: SourcePackage {
                project: destination.name,
                package: target.name,
            },
            orev: Some("1".parse().expect("valid revision selector")),
            olinkrev: None,
            expand: false,
            keeplink: false,
        }),
        user: "builder".parse().expect("valid committer"),
        comment: None,
        request_id: None,
        expected_rev: Some(Rev::new(1)),
    };
    let preview = preview_mutation(&fixture.state, &request)
        .await
        .expect("preview raw source copy");
    let error = stage_mutation(&fixture.state, request, &preview.fingerprint)
        .await
        .expect_err("the destination's prospective HEAD links to itself");
    let (status, body) = error.into_parts();
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body.error, "link_error");
    fixture.pg.close().await;
}

#[tokio::test]
async fn rejects_acyclic_chains_longer_than_the_expansion_bound() {
    let fixture = Fixture::start().await;
    let project = fixture.project("Demo").await;
    let root = fixture.package(&project, "chain0").await;
    let digest = fixture
        .revision(&root, 1, "1", &[("_link", br#"<link package="chain1"/>"#)])
        .await;
    for index in 1..=64 {
        let package = fixture.package(&project, &format!("chain{index}")).await;
        let xml = format!(r#"<link package="chain{}"/>"#, index + 1);
        fixture
            .revision(&package, 1, "1", &[("_link", xml.as_bytes())])
            .await;
    }
    fixture.package(&project, "chain65").await;
    let stopped = fixture.expand(&project, &root, &digest, None).await;
    assert_eq!(
        stopped.error.as_deref(),
        Some("package link depth exceeds 64")
    );
    assert_eq!(stopped.xsrcmd5, digest);
    fixture.pg.close().await;
}
