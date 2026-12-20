use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use bytes::Bytes;
use obsr_db::events::{self, Event, EventConsumer, NewEvent};
use obsr_db::lease::Claim;
use obsr_db::pool::Db;
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::project_services::{
    NewProjectService, PgProjectServices, ProjectServiceRepository, ProjectServiceRevision,
};
use obsr_db::source::projects::{
    LinkRevisionMode, PgProjects, Project, ProjectLinkSpec, ProjectMetaSpec, ProjectRepository,
};
use obsr_db::source::revisions::{PgSources, SourceRepository, SourceRevision, TreeEntry};
use obsr_db::source::services::{self, QUEUE, RunSelector, ServiceRun};
use obsr_db::storage::{NewStorageShard, ShardDefault, ShardKind};
use obsr_db::tasks::{PgTaskQueue, Task};
use obsr_db::testing::TestDb;
use obsr_filestore::{Volume, VolumeIdentity, VolumeOptions};
use obsr_model::types::{Login, PackageName, ProjectName, Rev, SrcMd5};
use obsr_proto::capability::CapabilityKeyring;
use obsr_source::placement::PgShardCatalog;
use obsr_source::srcstore::{SrcstoreState, router};
use obsr_storage_client::server::auth::{AuthError, RunnerTokenVerifier, RunnerVerification};
use obsr_storage_client::v1::services::{
    ServiceFinishOutcome, ServiceFinishRequest, ServiceInput, ServiceManifest, ServiceOutputFile,
};
use obsr_storage_client::v1::{
    CommitEntry, CommitFiles, CommitPreview, CommitTarget, ExpandRequest, ExpandResponse,
    OBSR_SERVICE_PLAN, PackageCommitRequest, PackageCommitResponse, ServicePlanPreview,
};
use obsr_storage_client::{BlobInfo, ShardCatalog, ShardId};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use tower::ServiceExt as _;

use crate::support::{SERVICE_TOKEN, authenticator, register};

pub const RUNNER: &str = "system:serviceaccount:test:obsr-service-runner";
pub const RUNNER_TOKEN: &str = "runner-test-token";
pub const OTHER_RUNNER_TOKEN: &str = "other-runner-test-token";
pub const LEASE: Duration = Duration::from_secs(60);

struct RunnerTokens;

impl RunnerTokenVerifier for RunnerTokens {
    fn verify_runner<'a>(&'a self, bearer: &'a str) -> RunnerVerification<'a> {
        Box::pin(async move {
            match bearer {
                RUNNER_TOKEN => Ok(Arc::from(RUNNER)),
                OTHER_RUNNER_TOKEN => {
                    Ok(Arc::from("system:serviceaccount:other:obsr-service-runner"))
                }
                _ => Err(AuthError::InvalidToken),
            }
        })
    }
}

pub struct Fixture {
    pg: TestDb,
    root: tempfile::TempDir,
    shard: ShardId,
    pub app: Router,
    pub project: Project,
    pub package: Target,
}

pub struct Target {
    pub id: i64,
    pub project: ProjectName,
    pub name: PackageName,
}

impl Fixture {
    pub async fn start() -> Self {
        let pg = TestDb::start().await;
        let db = pg.db();
        let shard = |kind| NewStorageShard {
            kind,
            name: "main",
            internal_url: "http://storage.test",
            external_url: "https://storage.test/worker/",
            default: ShardDefault::Promote,
        };
        let src = register(db, shard(ShardKind::Src)).await;
        register(db, shard(ShardKind::Repo)).await;
        let mut tx = db.pool().begin().await.expect("begin fixture setup");
        let project = PgProjects
            .create(&mut tx, &"Demo".parse().expect("project name"))
            .await
            .expect("create project");
        let package = PgPackages
            .create(&mut tx, project.id, &"pkg".parse().expect("package name"))
            .await
            .expect("create package");
        tx.commit()
            .await
            .expect("publish fixture project and package");
        let root = tempfile::tempdir().expect("temporary source volume");
        let shard = ShardId(src.id);
        let app = router(open_state(db, shard, root.path()).await);
        Self {
            pg,
            root,
            shard,
            app,
            package: Target {
                id: package.id,
                project: project.name.clone(),
                name: package.name,
            },
            project,
        }
    }

    pub async fn close(self) {
        self.pg.close().await;
    }

    pub fn db(&self) -> &Db {
        self.pg.db()
    }

    pub async fn restart_storage(&mut self) {
        // Release the old router's exclusive volume lock before reopening it.
        drop(std::mem::take(&mut self.app));
        let state = open_state(self.db(), self.shard, self.root.path()).await;
        state
            .recover_service_staging()
            .await
            .expect("recover volume after restart");
        self.app = router(state);
    }

    pub async fn other_shard(&self) -> Router {
        let shard = register(
            self.db(),
            NewStorageShard {
                kind: ShardKind::Src,
                name: "other",
                internal_url: "http://other.storage.test",
                external_url: "https://other.storage.test/worker/",
                default: ShardDefault::Keep,
            },
        )
        .await;
        let root = self.root.path().join("other");
        std::fs::create_dir(&root).expect("mount second shard");
        router(open_state(self.db(), ShardId(shard.id), &root).await)
    }

    pub async fn create_project(&self, name: &str) -> Project {
        let mut tx = self.db().pool().begin().await.expect("begin project setup");
        let project = PgProjects
            .create(&mut tx, &name.parse().expect("linked project name"))
            .await
            .expect("create linked project");
        tx.commit().await.expect("publish linked project");
        project
    }

    pub async fn create_package(&self, project: &Project, name: &str) -> Target {
        let mut tx = self.db().pool().begin().await.expect("begin package setup");
        let package = PgPackages
            .create(
                &mut tx,
                project.id,
                &name.parse().expect("linked package name"),
            )
            .await
            .expect("create linked package");
        tx.commit().await.expect("publish linked package");
        Target {
            id: package.id,
            project: project.name.clone(),
            name: package.name,
        }
    }

    pub async fn link_projects(&self, project: &Project, links: &[&Project]) {
        let spec = ProjectMetaSpec {
            links: links
                .iter()
                .map(|target| ProjectLinkSpec {
                    project: target.name.clone(),
                    vrevmode: LinkRevisionMode::Standard,
                })
                .collect(),
            ..ProjectMetaSpec::default()
        };
        let mut tx = self.db().pool().begin().await.expect("begin project links");
        PgProjects
            .replace_meta(&mut tx, project.id, &spec)
            .await
            .expect("write project links");
        tx.commit().await.expect("publish project links");
    }

    pub async fn definition(&self, project: &Project, xml: &str) -> ProjectServiceRevision {
        let mut tx = self
            .db()
            .pool()
            .begin()
            .await
            .expect("begin project definition");
        let row = PgProjectServices
            .commit(
                &mut tx,
                project.id,
                NewProjectService {
                    content: Some(xml.as_bytes()),
                    user_login: &login(),
                },
            )
            .await
            .expect("write project definition");
        tx.commit().await.expect("publish project definition");
        row
    }

    pub async fn put(&self, package: &Target, name: &str, content: &[u8]) -> CommitEntry {
        let path = blob_path(package, name);
        let reply = self
            .send(
                Method::PUT,
                &path,
                SERVICE_TOKEN,
                Body::from(Bytes::copy_from_slice(content)),
            )
            .await;
        assert!(
            matches!(reply.status, StatusCode::CREATED | StatusCode::OK),
            "upload of {name} returned {}: {}",
            reply.status,
            String::from_utf8_lossy(&reply.body)
        );
        let blob: BlobInfo = reply.json(reply.status);
        CommitEntry {
            name: name.parse().expect("source filename"),
            md5: blob.md5,
            hash: None,
        }
    }

    pub async fn commit(&self, package: &Target, request: &PackageCommitRequest) -> Reply {
        self.send(
            Method::POST,
            &package_path(package, "commit"),
            SERVICE_TOKEN,
            json_body(request),
        )
        .await
    }

    pub async fn preview_commit(
        &self,
        package: &Target,
        request: &PackageCommitRequest,
    ) -> CommitPreview {
        self.send(
            Method::POST,
            &package_path(package, "commit-preview"),
            SERVICE_TOKEN,
            json_body(request),
        )
        .await
        .json(StatusCode::OK)
    }

    pub async fn commit_with_plan(
        &self,
        package: &Target,
        request: &PackageCommitRequest,
        fingerprint: &obsr_model::types::Sha256,
    ) -> Reply {
        let request = Request::post(package_path(package, "commit"))
            .header(header::AUTHORIZATION, format!("Bearer {SERVICE_TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(OBSR_SERVICE_PLAN, fingerprint.as_str())
            .body(json_body(request))
            .expect("authorized commit");
        serve(&self.app, request).await
    }

    pub async fn checked_in(&self, package: &Target, files: CommitFiles, rev: Rev) -> SrcMd5 {
        let proposed = request(files, CommitTarget::Revision);
        let CommitPreview::Ready { fingerprint, .. } =
            self.preview_commit(package, &proposed).await
        else {
            panic!("all files must be uploaded");
        };
        let response = self
            .commit_with_plan(package, &proposed, &fingerprint)
            .await
            .json(StatusCode::OK);
        let PackageCommitResponse::Committed {
            revision, srcmd5, ..
        } = response
        else {
            panic!("expected a numbered commit, got {response:?}");
        };
        assert_eq!(revision, Some(rev), "one expected revision was returned");
        srcmd5
    }

    pub async fn expand(&self, package: &Target, srcmd5: SrcMd5) -> ExpandResponse {
        self.send(
            Method::POST,
            &package_path(package, "expand"),
            SERVICE_TOKEN,
            json_body(&ExpandRequest {
                srcmd5,
                linkrev: None,
            }),
        )
        .await
        .json(StatusCode::OK)
    }

    pub async fn preview(&self, package: &Target) -> ServicePlanPreview {
        self.send(
            Method::POST,
            &package_path(package, "services"),
            SERVICE_TOKEN,
            json_body(&()),
        )
        .await
        .json(StatusCode::OK)
    }

    pub async fn history(&self, package: &Target) -> Vec<SourceRevision> {
        let mut conn = self.db().pool().acquire().await.expect("revision reader");
        PgSources
            .history(&mut conn, package.id)
            .await
            .expect("revision history")
    }

    pub async fn upload_tree(&self, package: &Target) -> Option<SrcMd5> {
        let mut conn = self.db().pool().acquire().await.expect("upload reader");
        PgSources
            .get_upload(&mut conn, package.id)
            .await
            .expect("upload tree")
    }

    pub async fn tree(&self, package: &Target, checksum: &SrcMd5) -> Option<Vec<TreeEntry>> {
        let mut conn = self.db().pool().acquire().await.expect("tree reader");
        PgSources
            .get_tree(&mut conn, package.id, checksum)
            .await
            .expect("stored tree")
    }

    pub async fn find_run(&self, selector: RunSelector<'_>) -> Option<ServiceRun> {
        let mut conn = self.db().pool().acquire().await.expect("run reader");
        services::get(&mut conn, selector)
            .await
            .expect("read service run")
    }

    pub async fn run(&self, package: &Target, rev: Rev) -> ServiceRun {
        self.find_run(RunSelector::Revision(package.id, rev))
            .await
            .expect("revision has a service run")
    }

    pub fn queue(&self) -> PgTaskQueue {
        PgTaskQueue::new(self.db())
    }

    pub async fn claim(&self, run: &ServiceRun) -> Claim<Task> {
        let mut claims = self
            .queue()
            .claim(QUEUE, 1, LEASE, RUNNER)
            .await
            .expect("claim service task");
        let claim = claims.pop().expect("queued service attempt");
        check_claim(&claim, run);
        claim
    }

    pub async fn outbox(&self) -> Vec<Event> {
        // Another test database on the same server can pin snapshot xmin.
        // Only compare snapshots after a later transaction becomes visible.
        const BARRIER: &str = "test.barrier";
        let pool = self.db().pool();
        let barrier = events::append(
            &mut pool.acquire().await.expect("outbox writer"),
            &NewEvent {
                kind: BARRIER,
                version: 1,
                payload: &json!({}),
            },
        )
        .await
        .expect("append snapshot barrier");
        let outbox = EventConsumer::register(pool, "service-runs-test", None)
            .await
            .expect("open test outbox consumer");
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let batch = outbox
                    .begin(NonZeroU32::new(100).expect("positive event limit"))
                    .await
                    .expect("read outbox snapshot");
                if batch.events().iter().any(|event| event.id == barrier) {
                    return batch
                        .events()
                        .iter()
                        .filter(|event| event.kind != BARRIER)
                        .cloned()
                        .collect();
                }
                batch.rollback().await.expect("release snapshot");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("outbox watermark advanced beyond the snapshot")
    }

    pub async fn manifest(&self, attempt: &str) -> ServiceManifest {
        self.send(
            Method::GET,
            &format!("{attempt}/manifest"),
            RUNNER_TOKEN,
            Body::empty(),
        )
        .await
        .json(StatusCode::OK)
    }

    pub async fn archive(&self, attempt: &str, input: &ServiceInput) -> Reply {
        self.send(
            Method::GET,
            &format!("{attempt}/archive?{}", query(input)),
            RUNNER_TOKEN,
            Body::empty(),
        )
        .await
    }

    pub async fn stage(
        &self,
        attempt: &str,
        input: &ServiceInput,
        file: &str,
        content: Body,
    ) -> Reply {
        self.send(
            Method::PUT,
            &format!("{attempt}/files/{file}?{}", query(input)),
            RUNNER_TOKEN,
            content,
        )
        .await
    }

    pub async fn output(
        &self,
        attempt: &str,
        input: &ServiceInput,
        file: &str,
        content: &'static [u8],
    ) -> ServiceOutputFile {
        self.stage(attempt, input, file, Body::from(content))
            .await
            .json(StatusCode::CREATED)
    }

    pub async fn finish(
        &self,
        attempt: &str,
        input: &ServiceInput,
        outcome: ServiceFinishOutcome,
    ) -> Reply {
        self.send(
            Method::POST,
            &format!("{attempt}/finish"),
            RUNNER_TOKEN,
            json_body(&ServiceFinishRequest {
                project: self.package.project.clone(),
                package: self.package.name.clone(),
                input: input.clone(),
                outcome,
            }),
        )
        .await
    }

    pub async fn send(&self, method: Method, path: &str, token: &str, body: Body) -> Reply {
        send(&self.app, method, path, token, body).await
    }
}

async fn open_state(db: &Db, shard: ShardId, root: &std::path::Path) -> SrcstoreState {
    let endpoint = PgShardCatalog::new(db.clone())
        .endpoints()
        .await
        .expect("list source endpoints")
        .into_iter()
        .find(|endpoint| endpoint.id == shard)
        .expect("fixture source endpoint");
    let volume = Volume::open(
        root,
        VolumeIdentity::new("src", shard.0),
        VolumeOptions::default(),
    )
    .await
    .expect("open source volume");
    let keys = CapabilityKeyring::from_pem_entries(std::iter::empty::<(&str, &str)>())
        .expect("empty worker keyring");
    let policy = serde_json::from_value(json!({
        "limits": { "output_bytes": 64, "output_files": 2 }
    }))
    .expect("small test service limits");
    SrcstoreState::new(
        volume,
        &endpoint,
        db.clone(),
        authenticator(keys).with_runner(RunnerTokens),
    )
    .expect("source state")
    .with_service_policy(policy)
}

pub async fn send(app: &Router, method: Method, path: &str, token: &str, body: Body) -> Reply {
    let request = Request::builder()
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(
            header::CONTENT_TYPE,
            if method == Method::POST {
                "application/json"
            } else {
                "application/octet-stream"
            },
        )
        .method(method)
        .uri(path)
        .body(body)
        .expect("test HTTP request");
    serve(app, request).await
}

async fn serve(app: &Router, request: Request<Body>) -> Reply {
    let response = app.clone().oneshot(request).await.expect("serve request");
    Reply {
        status: response.status(),
        body: to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("test HTTP response"),
    }
}

pub struct Reply {
    pub status: StatusCode,
    pub body: Bytes,
}

impl Reply {
    #[track_caller]
    pub fn expect(&self, status: StatusCode) {
        assert_eq!(
            self.status,
            status,
            "{}",
            String::from_utf8_lossy(&self.body)
        );
    }

    #[track_caller]
    pub fn reject(&self) {
        assert!(
            self.status.is_client_error(),
            "expected client error, got {}: {}",
            self.status,
            String::from_utf8_lossy(&self.body)
        );
    }

    #[track_caller]
    pub fn json<T: DeserializeOwned>(&self, status: StatusCode) -> T {
        self.expect(status);
        serde_json::from_slice(&self.body).expect("test response JSON")
    }
}

pub fn blob_path(package: &Target, name: &str) -> String {
    format!("/v1/src/{}/{}/{name}", package.project, package.name)
}

fn package_path(package: &Target, operation: &str) -> String {
    format!(
        "/v1/package/{}/{}/{operation}",
        package.project, package.name
    )
}

pub fn attempt_path(run: &ServiceRun, claim: &Claim<Task>) -> String {
    format!(
        "/v1/runner/services/{}/{}/{}",
        run.id,
        claim.id,
        claim.attempt.number()
    )
}

pub fn check_claim(claim: &Claim<Task>, run: &ServiceRun) {
    assert_eq!(Some(claim.id), run.task_id);
    assert_eq!(claim.item.payload, json!({"run_id": run.id.get()}));
}

pub fn request(files: CommitFiles, target: CommitTarget) -> PackageCommitRequest {
    PackageCommitRequest {
        files,
        target,
        validate: false,
        user: login(),
        comment: None,
        request_id: None,
        expected_rev: None,
    }
}

fn login() -> Login {
    "test".parse().expect("test login")
}

pub fn json_body(value: &impl Serialize) -> Body {
    Body::from(serde_json::to_vec(value).expect("encode request"))
}

pub fn query(input: &ServiceInput) -> String {
    let mut query = format!(
        "srcmd5={}&mark={}&plan_digest={}",
        input.srcmd5, input.mark, input.plan_digest
    );
    if let Some(digest) = &input.lsrcmd5 {
        use std::fmt::Write as _;

        write!(query, "&lsrcmd5={digest}").expect("write query");
    }
    query
}
