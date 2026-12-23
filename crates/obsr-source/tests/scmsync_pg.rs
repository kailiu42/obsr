mod support;

use std::convert::Infallible;
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::stream;
use md5::{Digest as _, Md5};
use obsr_config::components::ScmsyncConfig;
use obsr_db::build::scheduling::{
    ProjectBuildInputs, SourceUpdateState, load_project_build_inputs,
};
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::source::scm;
use obsr_db::source::scm::issues::list_sync_issues;
use obsr_db::source::scm::queue::{PgScmQueue, ScmClaim};
use obsr_db::storage::{NewStorageShard, ShardDefault, ShardKind};
use obsr_db::testing::TestDb;
use obsr_filestore::{Volume, VolumeIdentity, VolumeOptions};
use obsr_model::scm::ScmUrl;
use obsr_proto::capability::CapabilityKeyring;
use obsr_source::placement::PgShardCatalog;
use obsr_source::srcstore::{SrcstoreState, router};
use obsr_storage_client::server::auth::{AuthError, RunnerTokenVerifier, RunnerVerification};
use obsr_storage_client::v1::scmsync::{
    ScmsyncFile, ScmsyncManifest, ScmsyncOutput, ScmsyncPackage, ScmsyncProject, ScmsyncRejection,
};
use obsr_storage_client::{
    RunnerClient, ScmsyncUploadError, ServiceToken, ShardCatalog, ShardId, ShardRouter,
};
use sha2::Sha256;
use sqlx::{PgConnection, PgPool};
use tokio::io::AsyncBufReadExt as _;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

const SHA1: &str = "1111111111111111111111111111111111111111";
const SHA2: &str = "2222222222222222222222222222222222222222";
const PROJECT: &str = "Scmsync";
const OWNER: &str = "system:serviceaccount:scm:runner";
const TOKEN: &str = "scmsync-test-runner";
const LEASE: Duration = Duration::from_secs(90);
const POLL_INTERVAL: Duration = Duration::from_secs(30 * 60);

struct Tokens;

impl RunnerTokenVerifier for Tokens {
    fn verify_runner<'a>(&'a self, bearer: &'a str) -> RunnerVerification<'a> {
        Box::pin(async move {
            match bearer {
                TOKEN => Ok(Arc::from(OWNER)),
                "different-runner" => Ok(Arc::from("system:serviceaccount:other:runner")),
                _ => Err(AuthError::InvalidToken),
            }
        })
    }
}

struct Fixture {
    db: TestDb,
    project: i64,
    shard: ShardId,
    client: RunnerClient,
    volume: tempfile::TempDir,
    server: JoinHandle<()>,
}

impl Fixture {
    async fn start(max_packages: u32) -> Self {
        let db = TestDb::start().await;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("source listener");
        let endpoint = format!(
            "http://{}",
            listener.local_addr().expect("listener address")
        );
        let source = support::register(
            db.db(),
            NewStorageShard {
                kind: ShardKind::Src,
                name: "src",
                internal_url: &endpoint,
                external_url: &endpoint,
                default: ShardDefault::Promote,
            },
        )
        .await;
        support::register(
            db.db(),
            NewStorageShard {
                kind: ShardKind::Repo,
                name: "repo",
                internal_url: "http://repository.test",
                external_url: "http://repository.test",
                default: ShardDefault::Promote,
            },
        )
        .await;
        let shard = ShardId(source.id);
        let catalog = PgShardCatalog::new(db.db().clone());
        let source = catalog
            .endpoints()
            .await
            .expect("shard catalog")
            .into_iter()
            .find(|entry| entry.id == shard)
            .expect("source shard");
        let path = tempfile::tempdir().expect("source volume directory");
        let volume = Volume::open(
            path.path(),
            VolumeIdentity::new("src", shard.0),
            VolumeOptions::default(),
        )
        .await
        .expect("source volume");
        let mut tx = db.db().pool().begin().await.expect("fixture transaction");
        let project = PgProjects
            .create(&mut tx, &PROJECT.parse().expect("project name"))
            .await
            .expect("create project")
            .id;
        tx.commit().await.expect("publish project");
        let keyring = CapabilityKeyring::from_pem_entries([(
            "unused", "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAA6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=\n-----END PUBLIC KEY-----\n",
        )]).expect("capability verifier");
        let auth = support::authenticator(keyring).with_runner(Tokens);
        let mut limits = ScmsyncConfig::default();
        limits.max_packages = max_packages.try_into().expect("positive package limit");
        let state = SrcstoreState::new(volume, &source, db.db().clone(), auth)
            .expect("source state")
            .with_scmsync_limits(limits);
        #[cfg(feature = "testing")]
        let state = state.with_ungated_spec_recipes();
        let server = tokio::spawn(async move {
            axum::serve(listener, router(state))
                .await
                .expect("serve source shard");
        });
        let token = path.path().join("runner-token");
        std::fs::write(&token, TOKEN).expect("project runner token");
        let client = RunnerClient::new(
            ShardRouter::new(Arc::new(catalog)),
            ServiceToken::new(token),
        )
        .expect("runner client");
        Self {
            db,
            project,
            shard,
            client,
            volume: path,
            server,
        }
    }

    fn pool(&self) -> &PgPool {
        self.db.db().pool()
    }

    async fn close(self) {
        self.server.abort();
        let _ = self.server.await;
        self.db.close().await;
    }

    async fn claim(&self) -> ScmClaim {
        PgScmQueue::new(self.db.db())
            .claim(1, LEASE, OWNER)
            .await
            .expect("claim SCM source")
            .pop()
            .expect("pending SCM claim")
    }

    async fn register(&self, package: Option<i64>, git_ref: &str) -> ScmClaim {
        let scm_url = ScmUrl::parse(&format!("https://git.example.test/source.git#{git_ref}"))
            .expect("source URL");
        let mut tx = self.pool().begin().await.expect("registration transaction");
        scm::set_source(&mut tx, self.project, package, &scm_url)
            .await
            .expect("register SCM source");
        tx.commit().await.expect("publish registration");
        self.claim().await
    }

    async fn refresh(&self, package: Option<i64>) -> ScmClaim {
        self.request_sync(package).await;
        self.claim().await
    }

    async fn request_sync(&self, package: Option<i64>) {
        let mut tx = self.pool().begin().await.expect("refresh transaction");
        scm::request_sync(&mut tx, self.project, package)
            .await
            .expect("schedule resync");
        tx.commit().await.expect("publish request");
    }

    async fn age_project_check(&self, claim: &ScmClaim) {
        sqlx::query(
            "UPDATE scm_sources SET checked_at = clock_timestamp() - interval '1 hour' WHERE id = $1",
        )
        .bind(claim.id)
        .execute(self.pool())
        .await
        .expect("make the project check overdue");
    }

    async fn assert_project_issues(&self, claim: &ScmClaim, expected: &[(&str, &str)]) {
        let issues = list_sync_issues(
            &mut self.pool().acquire().await.expect("issue connection"),
            claim.id,
        )
        .await
        .expect("project issues");
        let issues: Vec<_> = issues
            .iter()
            .map(|issue| (issue.package_name(), issue.code().as_str()))
            .collect();
        assert_eq!(
            issues,
            expected,
            "project attempt {}",
            claim.attempt.number()
        );
    }

    async fn assert_project_idle(&self) {
        let state = scm::find_source(
            &mut self.pool().acquire().await.expect("source connection"),
            self.project,
            None,
        )
        .await
        .expect("read project source")
        .expect("registered project source")
        .state;
        assert_eq!(state, scm::ScmState::Idle, "no retry remains scheduled");
        assert!(
            PgScmQueue::new(self.db.db())
                .claim(1, LEASE, OWNER)
                .await
                .expect("check queue for another claim")
                .is_empty()
        );
    }

    async fn package(&self, name: &str) -> i64 {
        let mut tx = self.pool().begin().await.expect("package transaction");
        let id = PgPackages
            .create(&mut tx, self.project, &name.parse().expect("package name"))
            .await
            .expect("create package")
            .id;
        tx.commit().await.expect("publish package");
        id
    }

    async fn lock(&self, package: Option<i64>) {
        sqlx::query("INSERT INTO flags(project_id, package_id, kind, state, position) VALUES ($1, $2, 'lock', 'enable', 0)")
            .bind(self.project).bind(package).execute(self.pool()).await.expect("lock target");
    }

    async fn finish_package(
        &self,
        claim: &ScmClaim,
        input: &ScmsyncPackage,
    ) -> Result<(), ScmsyncUploadError> {
        self.client
            .finish_scmsync_package(self.shard, claim.id, claim.attempt.number(), input)
            .await
    }

    async fn finish_project(
        &self,
        claim: &ScmClaim,
        commit: &str,
        files: &[(&str, &[u8])],
    ) -> Result<(), ScmsyncUploadError> {
        self.client
            .finish_scmsync_project(
                self.shard,
                claim.id,
                claim.attempt.number(),
                &project_result(commit, files),
            )
            .await
    }

    async fn upload(
        &self,
        claim: &ScmClaim,
        file: &ScmsyncFile,
        bytes: &'static [u8],
    ) -> Result<(), ScmsyncUploadError> {
        self.client
            .upload_scmsync_file(
                self.shard,
                claim.id,
                claim.attempt.number(),
                file,
                stream::once(async move { Ok::<_, Infallible>(Bytes::from_static(bytes)) }),
            )
            .await
    }

    async fn inputs(&self) -> ProjectBuildInputs {
        inputs(
            &mut self.pool().acquire().await.expect("snapshot connection"),
            self.project,
        )
        .await
    }

    async fn revisions(&self, package: i64) -> Vec<(i64, String, String, Option<String>)> {
        sqlx::query_as("SELECT rev, srcmd5, user_login, comment FROM source_revisions WHERE package_id = $1 ORDER BY rev")
            .bind(package).fetch_all(self.pool()).await.expect("source history")
    }
}

async fn inputs(conn: &mut PgConnection, project: i64) -> ProjectBuildInputs {
    load_project_build_inputs(conn, project)
        .await
        .expect("scheduler inputs")
        .expect("live project")
}

fn output(name: &str, bytes: &[u8]) -> ScmsyncFile {
    fn hex(bytes: &[u8]) -> String {
        let mut hex = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            write!(hex, "{byte:02x}").expect("format digest byte");
        }
        hex
    }
    ScmsyncFile {
        name: name.parse().expect("valid output name"),
        md5: hex(&Md5::digest(bytes)).parse().expect("MD5"),
        sha256: hex(&Sha256::digest(bytes)).parse().expect("SHA-256"),
        size: bytes.len() as u64,
    }
}

fn package_result(commit: &str, files: Vec<ScmsyncFile>) -> ScmsyncPackage {
    ScmsyncPackage {
        commit: commit.parse().expect("Git commit"),
        info: Some("abc".to_owned()),
        files,
    }
}

fn project_result(commit: &str, files: &[(&str, &[u8])]) -> ScmsyncProject {
    ScmsyncProject {
        commit: commit.parse().expect("Git commit"),
        files: files
            .iter()
            .map(|(name, data)| ScmsyncOutput::from_bytes((*name).to_owned(), data))
            .collect(),
    }
}

fn rejected(result: Result<(), ScmsyncUploadError>, expected: ScmsyncRejection) {
    assert!(
        matches!(result, Err(ScmsyncUploadError::Rejected(reason)) if reason == expected),
        "expected {expected:?}, got {result:?}"
    );
}

#[cfg(feature = "testing")]
#[tokio::test]
async fn package_sync_keeps_the_expanded_link_vrev_floor() {
    const TARGET: &[u8] =
        include_bytes!("fixtures/upstream/commitinfo/link-to-nolink/linktarget.spec");
    const DOWNSTREAM: &[u8] =
        include_bytes!("fixtures/upstream/commitinfo/link-to-nolink/downstream.spec");
    const SCM_META: &[u8] =
        b"<package><scmsync>https://git.example.test/source.git#main</scmsync></package>";
    let fx = Fixture::start(8).await;
    let target = fx.package("linktarget").await;
    let claim = fx.register(Some(target), "main").await;
    let file = output("linktarget.spec", TARGET);
    fx.upload(&claim, &file, TARGET)
        .await
        .expect("stage base recipe");
    fx.finish_package(&claim, &package_result(SHA1, vec![file]))
        .await
        .expect("commit base recipe");

    let claim = fx.register(None, "main").await;
    fx.finish_project(
        &claim,
        SHA1,
        &[
            ("linktarget.xml", SCM_META),
            ("downstream.xml", b"<package/>"),
            ("downstream.link", b"<link package=\"linktarget\"/>"),
        ],
    )
    .await
    .expect("publish package link");
    let claim = fx.refresh(None).await;
    fx.finish_project(
        &claim,
        SHA2,
        &[("linktarget.xml", SCM_META), ("downstream.xml", SCM_META)],
    )
    .await
    .expect("switch the linked package to SCM management");
    let child = fx.claim().await;
    let child_id = child.item.package_id.expect("direct package source");
    assert_ne!(child_id, target);
    let file = output("downstream.spec", DOWNSTREAM);
    fx.upload(&child, &file, DOWNSTREAM)
        .await
        .expect("stage concrete recipe");
    fx.finish_package(&child, &package_result(SHA2, vec![file]))
        .await
        .expect("commit concrete recipe");
    let history: Vec<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT version, vrev FROM source_revisions WHERE package_id = $1 ORDER BY rev",
    )
    .bind(child_id)
    .fetch_all(fx.pool())
    .await
    .expect("linked and concrete revision history");
    assert_eq!(
        history,
        [
            (Some("unknown".to_owned()), Some("1".to_owned())),
            (Some("1".to_owned()), Some("11".to_owned())),
        ]
    );
    fx.close().await;
}

#[tokio::test]
async fn project_sync_retries_the_whole_transaction_but_isolates_a_package_error() {
    const FILES: &[(&str, &[u8])] = &[
        ("before.xml", b"<package/>"),
        ("deadlock-once.xml", b"<package/>"),
        ("invalid-row.xml", b"<package/>"),
        ("later.xml", b"<package/>"),
    ];
    let fx = Fixture::start(8).await;
    let claim = fx.register(None, "main").await;
    sqlx::raw_sql(
        "CREATE SEQUENCE scmsync_test_retry;
         CREATE FUNCTION scmsync_test_fault() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           IF new.name = 'deadlock-once' AND nextval('scmsync_test_retry') = 1 THEN
             RAISE EXCEPTION USING ERRCODE = '40P01', MESSAGE = 'test deadlock';
           ELSIF new.name = 'invalid-row' THEN
             RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'test package constraint';
           END IF;
           RETURN new;
         END $$;
         CREATE TRIGGER scmsync_test_fault BEFORE INSERT ON packages
           FOR EACH ROW EXECUTE FUNCTION scmsync_test_fault();",
    )
    .execute(fx.pool())
    .await
    .expect("install deterministic PostgreSQL faults");
    fx.finish_project(&claim, SHA1, FILES)
        .await
        .expect("retry deadlock and skip only invalid row");
    let snapshot = fx.inputs().await;
    let names: Vec<_> = snapshot
        .packages
        .iter()
        .map(|pkg| pkg.package.as_str())
        .collect();
    assert_eq!(names, ["before", "deadlock-once", "later"]);
    fx.assert_project_issues(&claim, &[("invalid-row", "storage")])
        .await;
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE kind = 'source.changed' AND payload->>'package' = 'before'",
    ).fetch_one(fx.pool()).await.expect("outbox after transaction retry");
    assert_eq!(events, 1);

    let retry = fx.claim().await;
    assert_eq!(retry.id, claim.id);
    assert_eq!(retry.attempt.number(), claim.attempt.number() + 1);
    fx.finish_project(&retry, SHA1, FILES)
        .await
        .expect("settle immediate retry with the fault still active");
    fx.assert_project_issues(&retry, &[("invalid-row", "storage")])
        .await;
    fx.assert_project_idle().await;

    let queue = PgScmQueue::new(fx.db.db());
    assert_eq!(
        queue
            .enqueue_due(POLL_INTERVAL, 2)
            .await
            .expect("poll freshly checked project"),
        0
    );
    fx.age_project_check(&retry).await;
    assert_eq!(
        queue
            .enqueue_due(POLL_INTERVAL, 2)
            .await
            .expect("poll overdue branch"),
        1
    );
    let poll = fx.claim().await;
    assert_eq!(poll.id, retry.id);
    assert_eq!(poll.attempt.number(), retry.attempt.number() + 1);
    fx.finish_project(&poll, SHA1, FILES)
        .await
        .expect("settle ordinary branch poll with the fault still active");
    fx.assert_project_issues(&poll, &[("invalid-row", "storage")])
        .await;
    fx.assert_project_idle().await;
    fx.close().await;
}

#[tokio::test]
async fn project_storage_retry_repairs_same_commit_without_republishing_successes() {
    const FILES: &[(&str, &[u8])] = &[
        ("alias.xml", b"<package/>"),
        ("alias.link", b"<link package='base' />"),
        ("base.xml", b"<package/>"),
        ("broken.xml", b"<package><lock><enable/></lock></package>"),
        ("later.xml", b"<package/>"),
    ];
    const ALIAS_EVENTS: &str = "SELECT count(*) FROM events WHERE kind = 'source.changed' AND payload->>'package' = 'alias'";
    let fx = Fixture::start(8).await;
    let claim = fx.register(None, "main").await;
    sqlx::raw_sql(
        "CREATE SEQUENCE scmsync_test_storage_once;
         CREATE FUNCTION scmsync_test_storage_fault() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           IF new.name = 'later' AND nextval('scmsync_test_storage_once') = 1 THEN
             RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'test package constraint';
           END IF;
           RETURN new;
         END $$;
         CREATE TRIGGER scmsync_test_storage_fault BEFORE INSERT ON packages
           FOR EACH ROW EXECUTE FUNCTION scmsync_test_storage_fault();",
    )
    .execute(fx.pool())
    .await
    .expect("fail one package insert without rolling back the PostgreSQL sequence");
    fx.finish_project(&claim, SHA1, FILES)
        .await
        .expect("publish a partially successful project");
    fx.assert_project_issues(&claim, &[("broken", "invalid_meta"), ("later", "storage")])
        .await;
    let project = fx.inputs().await;
    let names: Vec<_> = project
        .packages
        .iter()
        .map(|pkg| pkg.package.as_str())
        .collect();
    assert_eq!(names, ["alias", "base"]);
    let alias = project.packages[0].package_id;
    let history = fx.revisions(alias).await;
    assert_eq!(
        history.len(),
        1,
        "the successful link already has a revision"
    );
    let events: i64 = sqlx::query_scalar(ALIAS_EVENTS)
        .fetch_one(fx.pool())
        .await
        .expect("successful package outbox");
    assert_eq!(events, 2, "one metadata event and one source commit");
    let commit: String = sqlx::query_scalar("SELECT current_commit FROM scm_sources WHERE id = $1")
        .bind(claim.id)
        .fetch_one(fx.pool())
        .await
        .expect("the partial import already published the commit");
    assert_eq!(commit, SHA1);

    let retry = fx.claim().await;
    assert_eq!(retry.id, claim.id);
    assert_eq!(retry.attempt.number(), claim.attempt.number() + 1);
    fx.finish_project(&retry, SHA1, FILES)
        .await
        .expect("retry the same commit without a refresh request");
    fx.assert_project_issues(&retry, &[("broken", "invalid_meta")])
        .await;
    let project = fx.inputs().await;
    let names: Vec<_> = project
        .packages
        .iter()
        .map(|pkg| pkg.package.as_str())
        .collect();
    assert_eq!(names, ["alias", "base", "later"]);
    assert_eq!(project.packages[0].package_id, alias);
    assert_eq!(fx.revisions(alias).await, history);
    assert_eq!(
        sqlx::query_scalar::<_, i64>(ALIAS_EVENTS)
            .fetch_one(fx.pool())
            .await
            .expect("successful package outbox after retry"),
        events
    );
    fx.assert_project_idle().await;
    fx.close().await;
}

#[tokio::test]
async fn fixed_project_storage_retry_coalesces_with_rerun_and_does_not_poll() {
    const FILES: &[(&str, &[u8])] = &[("broken.xml", b"<package/>")];
    let fx = Fixture::start(2).await;
    let claim = fx.register(None, SHA1).await;
    sqlx::query("ALTER TABLE packages ADD CHECK (name <> 'broken')")
        .execute(fx.pool())
        .await
        .expect("install persistent PostgreSQL package fault");

    // Request a rerun while the original attempt still owns the lease.
    fx.request_sync(None).await;
    fx.finish_project(&claim, SHA1, FILES)
        .await
        .expect("settle fixed project with a storage issue and a concurrent rerun");
    fx.assert_project_issues(&claim, &[("broken", "storage")])
        .await;
    let rerun = fx.claim().await;
    assert_eq!(rerun.id, claim.id);
    assert_eq!(rerun.attempt.number(), claim.attempt.number() + 1);
    fx.finish_project(&rerun, SHA1, FILES)
        .await
        .expect("settle the coalesced rerun with the fault still active");
    fx.assert_project_issues(&rerun, &[("broken", "storage")])
        .await;
    fx.assert_project_idle().await;

    fx.age_project_check(&rerun).await;
    assert_eq!(
        PgScmQueue::new(fx.db.db())
            .enqueue_due(POLL_INTERVAL, 2)
            .await
            .expect("poll overdue fixed project"),
        0
    );
    fx.assert_project_idle().await;
    fx.close().await;
}

#[tokio::test]
async fn package_sync_publishes_ordinary_history() {
    let fx = Fixture::start(100).await;
    let id = fx.package("scm").await;
    let claim = fx.register(Some(id), SHA1).await;
    let bytes = [
        ("main.txt", b"source\n".as_slice()),
        ("tree.obscpio", b"archive bytes\0\n".as_slice()),
        ("_scmsync.obsinfo", b"commit: abc\n".as_slice()),
    ];
    let mut result = package_result(
        SHA1,
        bytes
            .iter()
            .map(|(name, bytes)| output(name, bytes))
            .collect(),
    );
    let manifest = ScmsyncManifest {
        files: result.files.clone(),
    };
    let missing = fx
        .client
        .negotiate_scmsync(fx.shard, claim.id, claim.attempt.number(), &manifest)
        .await
        .expect("negotiate package blobs")
        .missing;
    assert_eq!(missing.len(), 3);
    match fx.finish_package(&claim, &result).await {
        Err(ScmsyncUploadError::Missing(report)) => assert_eq!(report.missing, missing),
        other => panic!("expected missing blobs, got {other:?}"),
    }
    rejected(
        fx.upload(&claim, &result.files[0], b"wrong").await,
        ScmsyncRejection::InvalidResult,
    );
    for (entry, (_, bytes)) in result.files.iter().zip(bytes) {
        fx.upload(&claim, entry, bytes)
            .await
            .expect("upload checked source");
    }
    let real_sha = std::mem::replace(&mut result.commit, SHA2.parse().expect("other commit"));
    rejected(
        fx.finish_package(&claim, &result).await,
        ScmsyncRejection::InvalidResult,
    );
    result.commit = real_sha;
    assert!(fx.revisions(id).await.is_empty());
    fx.finish_package(&claim, &result)
        .await
        .expect("publish package");
    assert_eq!(
        fx.revisions(id).await,
        [(
            1,
            "7fc2a261aa123e683cc3e6c2426202be".to_owned(),
            "_scmsync".to_owned(),
            Some("[info=abc]".to_owned()),
        )]
    );
    rejected(
        fx.finish_package(&claim, &result).await,
        ScmsyncRejection::LeaseLost,
    );
    let claim = fx.refresh(Some(id)).await;
    let missing = fx
        .client
        .negotiate_scmsync(fx.shard, claim.id, claim.attempt.number(), &manifest)
        .await
        .expect("negotiate existing blobs");
    assert!(missing.missing.is_empty());
    fx.finish_package(&claim, &result)
        .await
        .expect("settle identical package");
    assert_eq!(fx.revisions(id).await.len(), 1);
    let claim = fx.refresh(Some(id)).await;
    result.info = Some("abcd".to_owned());
    fx.finish_package(&claim, &result)
        .await
        .expect("settle info-only change");
    let history = fx.revisions(id).await;
    assert_eq!(
        (&history[0].1, history[1].3.as_deref()),
        (&history[1].1, Some("[info=abcd]"))
    );
    let claim = fx.refresh(Some(id)).await;
    result.files[0] = output("main.txt", b"new source\n");
    fx.upload(&claim, &result.files[0], b"new source\n")
        .await
        .expect("upload new source");
    fx.finish_package(&claim, &result)
        .await
        .expect("publish changed source");
    let history = fx.revisions(id).await;
    assert_ne!(history[1].1, history[2].1);
    fx.close().await;
}

#[tokio::test]
async fn package_sync_rejections_leave_history_and_attempt_intact() {
    let fx = Fixture::start(100).await;
    let id = fx.package("bad").await;
    let claim = fx.register(Some(id), "main").await;
    for name in [
        "_link",
        "_meta",
        "_serviceerror",
        "_service:output",
        "_service_output",
    ] {
        let result = package_result(SHA1, vec![output(name, b"x")]);
        let failure = fx.finish_package(&claim, &result).await;
        assert!(
            matches!(
                failure,
                Err(ScmsyncUploadError::Rejected(
                    ScmsyncRejection::UnsafePath | ScmsyncRejection::InvalidResult
                ))
            ),
            "{name} was not rejected: {failure:?}"
        );
    }
    let result = package_result(SHA1, vec![output("source", b"x"), output("source", b"y")]);
    assert!(matches!(
        fx.finish_package(&claim, &result).await,
        Err(ScmsyncUploadError::Rejected(_))
    ));
    let result = package_result(
        SHA1,
        vec![
            output("_patchinfo", b"<patchinfo/>"),
            output("source", b"x"),
        ],
    );
    rejected(
        fx.finish_package(&claim, &result).await,
        ScmsyncRejection::InvalidResult,
    );
    let mut large = output("source", b"");
    large.size = u64::MAX;
    rejected(
        fx.finish_package(&claim, &package_result(SHA1, vec![large]))
            .await,
        ScmsyncRejection::LimitExceeded,
    );
    let multibuild = output("_multibuild", b"<invalid/>");
    fx.upload(&claim, &multibuild, b"<invalid/>")
        .await
        .expect("stage malformed multibuild");
    rejected(
        fx.finish_package(&claim, &package_result(SHA1, vec![multibuild]))
            .await,
        ScmsyncRejection::InvalidResult,
    );

    let mut tx = fx
        .pool()
        .begin()
        .await
        .expect("protected project transaction");
    let protected = PgProjects
        .create(&mut tx, &"Protected".parse().expect("project name"))
        .await
        .expect("protected project")
        .id;
    sqlx::query(
        "INSERT INTO flags(project_id, kind, state, position) VALUES ($1, 'access', 'disable', 0)",
    )
    .bind(protected)
    .execute(&mut *tx)
    .await
    .expect("disable anonymous access");
    tx.commit().await.expect("publish protected project");
    const AGG: &[u8] = b"<aggregatelist><aggregate project=\"Protected\"><package>secret</package></aggregate></aggregatelist>";
    let aggregate = output("_aggregate", AGG);
    fx.upload(&claim, &aggregate, AGG)
        .await
        .expect("stage aggregate");
    rejected(
        fx.finish_package(&claim, &package_result(SHA1, vec![aggregate]))
            .await,
        ScmsyncRejection::InvalidResult,
    );
    rejected(
        fx.finish_project(&claim, SHA1, &[]).await,
        ScmsyncRejection::InvalidResult,
    );
    assert!(fx.revisions(id).await.is_empty());
    let other_token = fx.volume.path().join("other-token");
    std::fs::write(&other_token, "different-runner").expect("other runner token");
    let catalog = PgShardCatalog::new(fx.db.db().clone());
    let other = RunnerClient::new(
        ShardRouter::new(Arc::new(catalog)),
        ServiceToken::new(other_token),
    )
    .expect("other runner client");
    rejected(
        other
            .finish_scmsync_package(
                fx.shard,
                claim.id,
                claim.attempt.number(),
                &package_result(SHA1, Vec::new()),
            )
            .await,
        ScmsyncRejection::LeaseLost,
    );
    PgScmQueue::new(fx.db.db())
        .renew(&claim, LEASE)
        .await
        .expect("rejections leave attempt live");
    fx.lock(Some(id)).await;
    rejected(
        fx.finish_package(&claim, &package_result(SHA1, vec![]))
            .await,
        ScmsyncRejection::PackageLocked,
    );
    assert!(fx.revisions(id).await.is_empty());
    fx.close().await;
}

#[tokio::test]
async fn project_sync_applies_valid_packages_and_restores_archived_history() {
    let fx = Fixture::start(8).await;
    let locked = fx.package("locked").await;
    fx.lock(Some(locked)).await;
    let claim = fx.register(None, "main").await;
    fx.finish_project(&claim, SHA1, &[
        ("stable.xml", b"<package name=\"ignored\" project=\"Elsewhere\"><title>original</title><person userid=\"no-user\" role=\"maintainer\"/><group groupid=\"no-group\" role=\"maintainer\"/></package>"),
        ("alias.xml", b"<package/>"),
        ("alias.link", b"<link package='stable' />"),
        ("_config", b"Macros:\n"),
    ]).await.expect("first project import");
    let first = fx.inputs().await;
    let alias = first
        .packages
        .iter()
        .find(|pkg| pkg.package.as_str() == "alias")
        .expect("created alias")
        .package_id;
    let stable = first
        .packages
        .iter()
        .find(|pkg| pkg.package.as_str() == "stable")
        .expect("created stable")
        .package_id;
    assert_eq!(
        fx.revisions(alias).await[0].1,
        "12fd3778e623537775ceaa16a74d0877"
    );
    assert_eq!(
        first.prjconf.expect("initial configuration").content,
        "Macros:\n"
    );
    let meta = PgPackages
        .load_meta(
            &mut fx.pool().acquire().await.expect("meta connection"),
            stable,
        )
        .await
        .expect("stable metadata");
    assert_eq!(meta.fields.title, "original");
    assert!(meta.children.people.is_empty() && meta.children.groups.is_empty());

    let claim = fx.refresh(None).await;
    let oversize = vec![b'a'; 1_000_001];
    fx.finish_project(
        &claim,
        SHA2,
        &[
            ("stable.xml", b"<package><lock><enable/></lock></package>"),
            ("added.xml", b"<package><title>new</title></package>"),
            (".xml", b"<package/>"),
            ("bad\x07name.xml", b"<package/>"),
            ("over.xml", &oversize),
            ("_config", b"\xff"),
        ],
    )
    .await
    .expect("publish remaining valid packages");
    let snapshot = fx.inputs().await;
    assert!(
        snapshot
            .packages
            .iter()
            .any(|pkg| pkg.package.as_str() == "added")
    );
    assert!(snapshot.packages.iter().any(|pkg| pkg.package_id == stable));
    assert!(snapshot.packages.iter().any(|pkg| pkg.package_id == locked));
    assert!(!snapshot.packages.iter().any(|pkg| pkg.package_id == alias));
    assert_eq!(
        snapshot.prjconf.expect("configuration preserved").content,
        "Macros:\n"
    );
    let issues = list_sync_issues(
        &mut fx.pool().acquire().await.expect("issue connection"),
        claim.id,
    )
    .await
    .expect("project issues");
    let issues: Vec<_> = issues
        .iter()
        .map(|issue| (issue.package_name(), issue.code().as_str()))
        .collect();
    assert_eq!(
        issues,
        [
            (".xml", "invalid_name"),
            ("_config", "invalid_config"),
            ("bad?name", "invalid_name"),
            ("locked", "package_locked"),
            ("over", "too_large"),
            ("stable", "invalid_meta"),
        ]
    );

    let claim = fx.refresh(None).await;
    fx.finish_project(
        &claim,
        SHA2,
        &[
            ("alias.xml", b"<package/>"),
            ("alias.link", b"<link package=\"stable\"/>"),
            ("stable.xml", b"<package><title>updated</title></package>"),
            ("locked.xml", b"<package/>"),
            ("_config", b"new config"),
        ],
    )
    .await
    .expect("restore alias and update project");
    let after = fx.inputs().await;
    assert!(after.packages.iter().any(|pkg| pkg.package_id == alias));
    assert_eq!(
        fx.revisions(alias).await.len(),
        1,
        "same canonical link preserves the source history"
    );
    assert_eq!(
        after.prjconf.expect("changed configuration").content,
        "new config"
    );
    let meta = PgPackages
        .load_meta(
            &mut fx.pool().acquire().await.expect("meta connection"),
            stable,
        )
        .await
        .expect("stable metadata");
    assert_eq!(meta.fields.title, "updated");
    let remaining = list_sync_issues(
        &mut fx.pool().acquire().await.expect("issue connection"),
        claim.id,
    )
    .await
    .expect("replaced project issues");
    assert!(
        remaining
            .iter()
            .all(|issue| issue.package_name() == "locked")
    );
    let claim = fx.refresh(None).await;
    fx.finish_project(
        &claim,
        SHA2,
        &[("alias.xml", b"<package/>"), ("stable.xml", b"<package/>")],
    )
    .await
    .expect("remove project config");
    assert!(
        fx.inputs()
            .await
            .prjconf
            .expect("config deletion revision")
            .content
            .is_empty()
    );
    fx.close().await;
}

#[tokio::test]
async fn project_info_change_and_same_url_restore_requeue_child() {
    let fx = Fixture::start(8).await;
    let project = fx.register(None, "main").await;
    const META: &[u8] =
        b"<package><scmsync>https://git.example.test/source.git#main</scmsync></package>";
    fx.finish_project(
        &project,
        SHA1,
        &[("child.xml", META), ("child.info", b"abc\n")],
    )
    .await
    .expect("publish child");
    let child = fx.claim().await;
    let id = child.item.package_id.expect("child SCM source");
    fx.finish_package(&child, &package_result(SHA1, Vec::new()))
        .await
        .expect("settle child");
    let project = fx.refresh(None).await;
    fx.finish_project(
        &project,
        SHA2,
        &[("child.xml", META), ("child.info", b"ab\n")],
    )
    .await
    .expect("identical commit info prefix");
    assert_eq!(fx.inputs().await.packages[0].source_update, None);
    let old_event: i64 = sqlx::query_scalar("SELECT coalesce(max(id), 0) FROM events")
        .fetch_one(fx.pool())
        .await
        .expect("event watermark");
    let project = fx.refresh(None).await;
    fx.finish_project(
        &project,
        SHA2,
        &[("child.xml", META), ("child.info", b"def")],
    )
    .await
    .expect("publish info update");
    assert_eq!(
        fx.inputs().await.packages[0].source_update,
        Some(SourceUpdateState::Pending)
    );
    let events: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT payload FROM events WHERE id > $1 AND kind = 'source.changed' AND payload->>'package' = 'child'",
    ).bind(old_event).fetch_all(fx.pool()).await.expect("child notifications");
    assert_eq!(
        events,
        [serde_json::json!({"project": PROJECT, "package": "child", "change": "commit"})]
    );
    let child = fx.claim().await;
    let mut updated = package_result(SHA2, Vec::new());
    updated.info = Some("def".to_owned());
    fx.finish_package(&child, &updated)
        .await
        .expect("settle updated child");
    let project = fx.refresh(None).await;
    fx.finish_project(&project, SHA2, &[])
        .await
        .expect("archive child");
    let project = fx.refresh(None).await;
    fx.finish_project(
        &project,
        SHA2,
        &[("child.xml", META), ("child.info", b"def")],
    )
    .await
    .expect("restore same-url child");
    let inputs = fx.inputs().await;
    assert_eq!(inputs.packages[0].package_id, id);
    assert_eq!(
        inputs.packages[0].source_update,
        Some(SourceUpdateState::Pending)
    );
    assert_eq!(fx.claim().await.item.package_id, Some(id));
    fx.close().await;
}

#[tokio::test]
async fn project_sync_is_atomically_visible_and_renews_while_writing() {
    let fx = Fixture::start(2).await;
    let claim = fx.register(None, "main").await;
    fx.finish_project(
        &claim,
        SHA1,
        &[("old.xml", b"<package/>"), ("_config", b"old")],
    )
    .await
    .expect("seed old project");
    let claim = fx.refresh(None).await;
    rejected(
        fx.finish_project(
            &claim,
            SHA2,
            &[
                ("a.xml", b"<package/>"),
                ("b.xml", b"<package/>"),
                ("c.xml", b"<package/>"),
            ],
        )
        .await,
        ScmsyncRejection::LimitExceeded,
    );
    rejected(
        fx.finish_project(
            &claim,
            SHA2,
            &[("a.xml", b"<package/>"), ("a.xml", b"<package/>")],
        )
        .await,
        ScmsyncRejection::InvalidResult,
    );
    sqlx::raw_sql(
        "CREATE FUNCTION pause_scm_config() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN PERFORM pg_advisory_xact_lock(778364); RETURN new; END $$;
         CREATE TRIGGER pause_scm_config BEFORE INSERT ON project_config_revisions
             FOR EACH ROW EXECUTE FUNCTION pause_scm_config();",
    )
    .execute(fx.pool())
    .await
    .expect("install write barrier after all package changes");
    let mut barrier = fx.pool().begin().await.expect("barrier transaction");
    sqlx::query("SELECT pg_advisory_xact_lock(778364)")
        .execute(&mut *barrier)
        .await
        .expect("hold barrier");
    let client = fx.client.clone();
    let shard = fx.shard;
    let (source, attempt) = (claim.id, claim.attempt.number());
    let finish = tokio::spawn(async move {
        client
            .finish_scmsync_project(
                shard,
                source,
                attempt,
                &project_result(
                    SHA2,
                    &[
                        ("a.xml", b"<package/>"),
                        ("b.xml", b"<package/>"),
                        ("_config", b"new"),
                    ],
                ),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT FROM pg_locks WHERE locktype = 'advisory'
                   AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
                   AND classid = 0 AND objid = 778364 AND NOT granted)",
            )
            .fetch_one(fx.pool())
            .await
            .expect("observe the write barrier");
            if waiting {
                break;
            }
            assert!(
                !finish.is_finished(),
                "commit ended before reaching the write barrier"
            );
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("project write reached the barrier");
    let mut reader = fx.pool().begin().await.expect("scheduler transaction");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *reader)
        .await
        .expect("scheduler snapshot isolation");
    let old = inputs(&mut reader, fx.project).await;
    assert_eq!(old.packages[0].package.as_str(), "old");
    assert_eq!(old.packages.len(), 1);
    assert_eq!(old.prjconf.as_ref().expect("old config").content, "old");
    tokio::time::timeout(
        Duration::from_secs(2),
        PgScmQueue::new(fx.db.db()).renew(&claim, LEASE),
    )
    .await
    .expect("renew must not wait for project publication")
    .expect("renew live attempt");
    barrier.commit().await.expect("release project write");
    finish
        .await
        .expect("join settlement")
        .expect("commit project snapshot");
    assert_eq!(
        inputs(&mut reader, fx.project).await,
        old,
        "same scheduler snapshot stays consistent"
    );
    reader.commit().await.expect("close scheduler snapshot");
    let new = fx.inputs().await;
    let names: Vec<_> = new
        .packages
        .iter()
        .map(|pkg| pkg.package.as_str())
        .collect();
    assert_eq!(names, ["a", "b"]);
    assert_eq!(new.prjconf.expect("new config").content, "new");

    let claim = fx.refresh(None).await;
    // Lose the lease immediately before settlement. Project mutations and
    // diagnostics must roll back together, not just the final status update.
    sqlx::raw_sql(
        "CREATE FUNCTION expire_scm_attempt() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN UPDATE scm_sources SET lease_expires_at = clock_timestamp() - interval '1 second'
           WHERE project_id = new.project_id AND package_id IS NULL;
           RETURN new;
         END $$;
         CREATE TRIGGER expire_scm_attempt BEFORE INSERT ON project_config_revisions
             FOR EACH ROW EXECUTE FUNCTION expire_scm_attempt();",
    )
    .execute(fx.pool())
    .await
    .expect("install settlement fence");
    let before = fx.inputs().await;
    let event_count: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(fx.pool())
        .await
        .expect("outbox watermark");
    rejected(
        fx.finish_project(
            &claim,
            SHA1,
            &[("c.xml", b"<package/>"), ("_config", b"late")],
        )
        .await,
        ScmsyncRejection::LeaseLost,
    );
    assert_eq!(fx.inputs().await, before);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM events")
            .fetch_one(fx.pool())
            .await
            .expect("outbox after rollback"),
        event_count
    );
    fx.lock(None).await;
    rejected(
        fx.finish_project(&claim, SHA1, &[]).await,
        ScmsyncRejection::ProjectLocked,
    );
    fx.close().await;
}

#[tokio::test]
async fn unchanged_project_sync_executes_the_same_sql_for_two_and_two_thousand_packages() {
    let fx = Fixture::start(2_000).await;
    let initial = fx.register(None, "main").await;
    fx.finish_project(&initial, SHA1, &[])
        .await
        .expect("settle initial check");
    let mut stderr = fx.db.follow_docker_stderr().map(|stream| stream.lines());
    if stderr.is_some() {
        let mut sessions = Vec::new();
        for _ in 0..fx.pool().options().get_max_connections() {
            let mut session = fx
                .pool()
                .acquire()
                .await
                .expect("configure fixture connection");
            sqlx::query("SET log_parameter_max_length = 0")
                .execute(&mut *session)
                .await
                .expect("disable parameter logging");
            sqlx::query("SET log_statement = 'all'")
                .execute(&mut *session)
                .await
                .expect("enable fixture statement logging");
            sessions.push(session);
        }
    }
    let mut counts = Vec::new();
    for (before, count) in [(0, 2), (2, 2_000)] {
        sqlx::query(
            "INSERT INTO packages(project_id, name)
             SELECT $1, 'package-' || i FROM generate_series($2::integer + 1, $3::integer) i",
        )
        .bind(fx.project)
        .bind(before)
        .bind(count)
        .execute(fx.pool())
        .await
        .expect("seed project packages");
        let claim = fx.refresh(None).await;
        let result = ScmsyncProject {
            commit: SHA1.parse().expect("unchanged commit"),
            files: (1..=count)
                .map(|i| ScmsyncOutput::from_bytes(format!("package-{i}.xml"), b"<package/>"))
                .collect(),
        };
        fx.client
            .finish_scmsync_project(fx.shard, claim.id, claim.attempt.number(), &result)
            .await
            .expect("settle unchanged project at scale");
        if let Some(stderr) = &mut stderr {
            let count = tokio::time::timeout(Duration::from_secs(5), async {
                let mut session = None;
                let mut count = 0;
                while let Some(line) = stderr.next_line().await.expect("read PostgreSQL log") {
                    let Some((prefix, log)) = line.split_once(" LOG:") else {
                        continue;
                    };
                    let Some((entry, sql)) = log.trim_start().split_once(": ") else {
                        continue;
                    };
                    if entry != "statement" && !entry.starts_with("execute ") {
                        continue;
                    }
                    if sql == "BEGIN ISOLATION LEVEL READ COMMITTED" {
                        session = Some(
                            prefix
                                .rsplit_once(" [")
                                .expect("PostgreSQL PID prefix")
                                .1
                                .to_owned(),
                        );
                    } else if session.as_ref().is_some_and(|pid| prefix.ends_with(pid)) {
                        if sql == "COMMIT" {
                            return count;
                        }
                        count += 1;
                    }
                }
                panic!("PostgreSQL log ended before project COMMIT");
            })
            .await
            .expect("observe project settlement statements");
            counts.push(count);
        }
        assert_eq!(
            fx.inputs().await.packages.len(),
            usize::try_from(count).expect("package count")
        );
    }
    if let [small, large] = counts.as_slice() {
        assert_eq!(
            small, large,
            "project settlement SQL executions for 2 and 2,000 unchanged packages"
        );
    }
    fx.close().await;
}

#[tokio::test]
async fn initial_project_sync_imports_two_thousand_packages() {
    const COUNT: usize = 2_000;
    let fx = Fixture::start(COUNT as u32).await;
    let claim = fx.register(None, "main").await;
    assert!(
        fx.inputs().await.packages.is_empty(),
        "start with no packages"
    );
    let result = ScmsyncProject {
        commit: SHA1.parse().expect("initial commit"),
        files: (1..=COUNT)
            .map(|i| ScmsyncOutput::from_bytes(format!("package-{i}.xml"), b"<package/>"))
            .collect(),
    };

    let started = Instant::now();
    fx.client
        .finish_scmsync_project(fx.shard, claim.id, claim.attempt.number(), &result)
        .await
        .expect("import new project packages");
    println!(
        "finish_scmsync_project initial import: {COUNT} packages, one <package/> XML per package, no links, info, or config, elapsed {:?}",
        started.elapsed()
    );

    assert_eq!(fx.inputs().await.packages.len(), COUNT);
    fx.close().await;
}
