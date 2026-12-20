#[path = "../tests/support/mod.rs"]
mod support;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Method, Request, StatusCode};
use obsr_db::source::packages::{Package, PackageRepository, PgPackages};
use obsr_db::source::prjconf::{NewProjectConfig, PgProjectConfigs, ProjectConfigRepository};
use obsr_db::source::projects::{PgProjects, Project, ProjectRepository};
use obsr_db::source::revisions::{PgSources, SourceRepository, SourceRevision};
use obsr_db::storage::{NewStorageShard, ShardDefault, ShardKind};
use obsr_db::testing::TestDb;
use obsr_filestore::{Volume, VolumeIdentity, VolumeOptions};
use obsr_model::types::{FileName, PackageName, Rev, SrcMd5, VRev};
use obsr_proto::capability::CapabilityKeyring;
use obsr_storage_client::v1::{
    CommitEntry, CommitFiles, CommitTarget, ExpandRequest, ExpandResponse, PackageCommitRequest,
    PackageCommitResponse,
};
use obsr_storage_client::{BlobInfo, ShardCatalog, ShardId};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use tower::ServiceExt as _;

use crate::placement::PgShardCatalog;
use crate::srcstore::{SrcstoreState, router};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    package: PackageName,
    prjconf: Option<PathBuf>,
    #[serde(default)]
    setup: Vec<SetupPackage>,
    commits: Vec<Commit>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupPackage {
    package: PackageName,
    commits: Vec<Commit>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Commit {
    files: BTreeMap<FileName, PathBuf>,
    expanded_vrev: Option<VRev>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedRevision {
    version: Option<String>,
    vrev: Option<VRev>,
}

#[tokio::test]
async fn commit_history_matches_upstream_golden() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/upstream/commitinfo");
    let mut cases = fs::read_dir(&root)
        .expect("open upstream commitinfo fixtures")
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()
        .expect("list upstream commitinfo fixtures");
    cases.sort_unstable();
    assert!(!cases.is_empty(), "no cases in {}", root.display());

    let fixture = Fixture::start().await;
    for path in cases {
        let case: Case = load_json(&path.join("input.json"));
        let expected: Vec<ExpectedRevision> = load_json(&path.join("expected.json"));
        assert_eq!(
            case.commits.len(),
            expected.len(),
            "{}: expected one golden row per commit",
            path.display()
        );
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .expect("case name");
        let prjconf = case.prjconf.map(|config| {
            let config = path.join(config);
            fs::read_to_string(&config)
                .unwrap_or_else(|error| panic!("read {}: {error}", config.display()))
        });
        let project = fixture
            .project(&format!("CommitInfo-{name}"), prjconf.as_deref())
            .await;
        for setup in case.setup {
            let package = fixture.package(&project, &setup.package).await;
            fixture
                .replay(&path, &project, &package, setup.commits)
                .await;
        }
        let package = fixture.package(&project, &case.package).await;
        fixture
            .replay(&path, &project, &package, case.commits)
            .await;
        let history = fixture.history(&package).await;
        assert_eq!(history.len(), expected.len(), "{name}: history length");
        for (actual, expected) in history.iter().zip(&expected) {
            assert_eq!(
                (&actual.version, &actual.vrev),
                (&expected.version, &expected.vrev),
                "{name}: revision {}",
                actual.rev,
            );
        }
    }
    fixture.close().await;
}

#[tokio::test]
async fn autocommit_seeds_each_revision_from_its_own_recipe() {
    let fixture = Fixture::start().await;
    let project = fixture.project("CommitInfo-Autocommit", None).await;
    let package = fixture
        .package(&project, &"pkg".parse().expect("valid package name"))
        .await;

    for (spec, target, expected_rev) in [
        (
            b"Name: pkg\nVersion: 11\nRelease: 6\n".as_slice(),
            CommitTarget::Revision,
            Some(Rev::new(1)),
        ),
        (
            b"Name: pkg\nVersion: 12\nRelease: 8\n",
            CommitTarget::Upload,
            None,
        ),
        (
            b"Name: pkg\nVersion: 12\nRelease: 1\n",
            CommitTarget::Revision,
            Some(Rev::new(3)),
        ),
    ] {
        let entry = fixture
            .upload(
                &project,
                &package,
                "pkg.spec".parse().expect("valid spec filename"),
                Body::from(spec),
            )
            .await;
        let (revision, _) = fixture
            .commit(&project, &package, target, vec![entry])
            .await;
        assert_eq!(revision, expected_rev, "{target:?}: commit response");
    }

    let history = fixture.history(&package).await;
    let [initial, staged, current] = history.as_slice() else {
        panic!("expected three revisions, got {history:?}");
    };
    assert_eq!(
        [initial, staged, current].map(|row| (
            row.rev.get(),
            row.version.as_deref(),
            row.vrev.as_ref().map(VRev::as_str),
        )),
        [
            (1, Some("11"), Some("6")),
            (2, Some("12"), Some("8")),
            (3, Some("12"), Some("9")),
        ],
        "the final commit must increment the matching version in the autocommitted revision",
    );
    fixture.close().await;
}

pub(crate) struct Fixture {
    pg: TestDb,
    app: Router,
    pub(crate) state: SrcstoreState,
    _root: tempfile::TempDir,
}

impl Fixture {
    pub(crate) async fn start() -> Self {
        let pg = TestDb::start().await;
        let db = pg.db();
        let shard = |kind| NewStorageShard {
            kind,
            name: "main",
            internal_url: "http://localhost",
            external_url: "http://localhost/worker",
            default: ShardDefault::Promote,
        };
        let src = support::register(db, shard(ShardKind::Src)).await;
        support::register(db, shard(ShardKind::Repo)).await;
        let endpoint = PgShardCatalog::new(db.clone())
            .endpoints()
            .await
            .expect("read registered shards")
            .into_iter()
            .find(|endpoint| endpoint.id == ShardId(src.id))
            .expect("find the source endpoint");
        let root = tempfile::tempdir().expect("create isolated volume root");
        let volume = Volume::open(
            root.path(),
            VolumeIdentity::new("src", src.id),
            VolumeOptions::default(),
        )
        .await
        .expect("open source volume");
        let keyring = CapabilityKeyring::from_pem_entries(std::iter::empty::<(&str, &str)>())
            .expect("service-only fixture uses no worker keys");
        let state = SrcstoreState::new(
            volume,
            &endpoint,
            db.clone(),
            support::authenticator(keyring),
        )
        .expect("initialize source shard")
        .with_ungated_spec_recipes();
        Self {
            pg,
            app: router(state.clone()),
            state,
            _root: root,
        }
    }

    pub(crate) async fn close(self) {
        self.pg.close().await;
    }

    pub(crate) async fn project(&self, name: &str, prjconf: Option<&str>) -> Project {
        let mut tx = self
            .pg
            .db()
            .pool()
            .begin()
            .await
            .expect("begin project setup");
        let project = PgProjects
            .create(&mut tx, &name.parse().expect("valid project name"))
            .await
            .expect("create project");
        if let Some(content) = prjconf {
            PgProjectConfigs
                .commit(
                    &mut tx,
                    project.id,
                    NewProjectConfig {
                        content,
                        user_login: &"tester".parse().expect("valid login"),
                        comment: None,
                        request_id: None,
                    },
                )
                .await
                .expect("commit fixture prjconf");
        }
        tx.commit().await.expect("commit project setup");
        project
    }

    pub(crate) async fn package(&self, project: &Project, name: &PackageName) -> Package {
        let mut tx = self
            .pg
            .db()
            .pool()
            .begin()
            .await
            .expect("begin package setup");
        let package = PgPackages
            .create(&mut tx, project.id, name)
            .await
            .expect("create package");
        tx.commit().await.expect("commit package setup");
        package
    }

    async fn replay(
        &self,
        path: &Path,
        project: &Project,
        package: &Package,
        commits: Vec<Commit>,
    ) {
        let mut expansions = Vec::new();
        for (idx, commit) in commits.into_iter().enumerate() {
            let mut entries = Vec::with_capacity(commit.files.len());
            for (name, file) in commit.files {
                let file = path.join(file);
                let bytes = fs::read(&file)
                    .unwrap_or_else(|error| panic!("read {}: {error}", file.display()));
                entries.push(self.upload(project, package, name, Body::from(bytes)).await);
            }
            let (revision, srcmd5) = self
                .commit(project, package, CommitTarget::Revision, entries)
                .await;
            let rev = Rev::new(u64::try_from(idx + 1).expect("fixture revision number"));
            assert_eq!(revision, Some(rev), "{}/{}", project.name, package.name);
            if let Some(expected) = commit.expanded_vrev {
                expansions.push((rev, srcmd5, expected));
            }
        }
        // Let a link-to-nolink commit resolve its old tree without a prior expansion request.
        for (rev, srcmd5, expected) in expansions {
            let uri = format!("/v1/package/{}/{}/expand", project.name, package.name);
            let request = ExpandRequest {
                srcmd5,
                linkrev: None,
            };
            let expanded: ExpandResponse = self
                .request(
                    Method::POST,
                    &uri,
                    Body::from(serde_json::to_vec(&request).expect("encode expansion request")),
                    &[StatusCode::OK],
                )
                .await;
            assert!(
                expanded.error.is_none() && !expanded.hops.is_empty(),
                "{uri} revision {rev}: {expanded:?}",
            );
            assert_eq!(expanded.vrev, Some(expected), "{uri} revision {rev}");
        }
    }

    pub(crate) async fn upload(
        &self,
        project: &Project,
        package: &Package,
        name: FileName,
        body: Body,
    ) -> CommitEntry {
        let uri = format!("/v1/src/{}/{}/{name}", project.name, package.name);
        let blob: BlobInfo = self
            .request(
                Method::PUT,
                &uri,
                body,
                &[StatusCode::CREATED, StatusCode::OK],
            )
            .await;
        CommitEntry {
            name,
            md5: blob.md5,
            hash: None,
        }
    }

    pub(crate) async fn commit(
        &self,
        project: &Project,
        package: &Package,
        target: CommitTarget,
        entries: Vec<CommitEntry>,
    ) -> (Option<Rev>, SrcMd5) {
        let uri = format!("/v1/package/{}/{}/commit", project.name, package.name);
        let request = PackageCommitRequest {
            files: CommitFiles::Full(entries),
            target,
            validate: false,
            user: "tester".parse().expect("valid login"),
            comment: None,
            request_id: None,
            expected_rev: None,
        };
        let response = self
            .request(
                Method::POST,
                &uri,
                Body::from(serde_json::to_vec(&request).expect("encode commit request")),
                &[StatusCode::OK],
            )
            .await;
        let PackageCommitResponse::Committed {
            revision, srcmd5, ..
        } = response
        else {
            panic!("{uri}: expected committed tree, got {response:?}");
        };
        (revision, srcmd5)
    }

    async fn history(&self, package: &Package) -> Vec<SourceRevision> {
        let mut conn = self
            .pg
            .db()
            .pool()
            .acquire()
            .await
            .expect("checkout PostgreSQL connection");
        PgSources
            .history(&mut conn, package.id)
            .await
            .expect("read revision history")
    }

    async fn request<T: DeserializeOwned>(
        &self,
        method: Method,
        uri: &str,
        body: Body,
        statuses: &[StatusCode],
    ) -> T {
        let content_type = if method == Method::POST {
            "application/json"
        } else {
            "application/octet-stream"
        };
        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(AUTHORIZATION, format!("Bearer {}", support::SERVICE_TOKEN))
                    .header(CONTENT_TYPE, content_type)
                    .body(body)
                    .expect("construct srcstore request"),
            )
            .await
            .expect("serve srcstore request");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 16 * 1024)
            .await
            .expect("read srcstore response");
        assert!(
            statuses.contains(&status),
            "{uri}: {status} {}",
            String::from_utf8_lossy(&bytes),
        );
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|error| panic!("{uri}: invalid srcstore response: {error}"))
    }
}

fn load_json<T: DeserializeOwned>(path: &Path) -> T {
    let bytes = fs::read(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    serde_json::from_slice(&bytes)
        .unwrap_or_else(|error| panic!("parse {}: {error}", path.display()))
}
