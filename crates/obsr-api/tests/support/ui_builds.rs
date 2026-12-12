//! HTTP fixtures for the browser build and event APIs.

#[path = "backend.rs"]
mod backend;
#[path = "build_reads.rs"]
pub mod build_reads;
use crate::ui_session;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Router,
    body::{Body, BodyDataStream, to_bytes},
    extract::ConnectInfo,
    http::{Request, StatusCode, header, request::Builder},
    response::Response,
};
use build_reads::FakeBuildReads;
use futures_util::StreamExt;
use obsr_api::{Api, SseOptions};
use obsr_db::{
    redis::Redis,
    source::{
        meta::{FlagSpec, ProjectMetaChildren},
        packages::{PackageRepository, PgPackages},
        projects::{PgProjects, ProjectMetaSpec, ProjectRepository},
    },
    storage::{NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository},
    testing::TestDb,
};
use obsr_model::{
    types::{FlagKind, FlagState, PackageCode, RepoStateCode},
    xml::{
        BuildStatus, ResultList,
        result::{RepositoryResult, ResultEntry},
    },
};
use serde_json::Value;
use tokio::{task::JoinHandle, time::timeout};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

pub const RESULTS: &str = "/ui-api/v1/projects/Example/results";
pub const EVENTS: &str = "/ui-api/v1/projects/Example/results/events";
pub const LOG: &str = "/ui-api/v1/projects/Example/packages/pkg/repositories/standard/x86_64/log";
const WAIT: Duration = Duration::from_secs(5);

pub fn options() -> SseOptions {
    SseOptions {
        poll_interval: Duration::from_millis(40),
        log_poll_interval: Duration::from_millis(20),
        ..SseOptions::default()
    }
}

pub fn status(package: &str, code: PackageCode) -> ResultEntry {
    ResultEntry::Status(BuildStatus {
        package: Some(package.parse().expect("fixture package")),
        code: Some(code),
        ..BuildStatus::default()
    })
}

pub fn target(repository: &str, arch: &str, entries: Vec<ResultEntry>) -> RepositoryResult {
    RepositoryResult {
        project: "Example".parse().expect("fixture project"),
        repository: repository.parse().expect("fixture repository"),
        arch: arch.parse().expect("fixture arch"),
        code: Some(RepoStateCode::Building),
        state: None,
        details: None,
        dirty: Some(false),
        scm_sync: None,
        scm_info: None,
        entries,
    }
}

pub fn snapshot(code: PackageCode) -> ResultList {
    ResultList {
        results: vec![target("standard", "x86_64", vec![status("pkg", code)])],
        ..ResultList::default()
    }
}

pub struct Fixture {
    pub db: TestDb,
    pub reads: Arc<FakeBuildReads>,
    project: i64,
}

impl Fixture {
    pub async fn start() -> Self {
        let db = TestDb::start().await;
        let mut tx = db.db().pool().begin().await.expect("begin fixture");
        for kind in [ShardKind::Src, ShardKind::Repo] {
            PgStorageShards
                .register_shard(
                    &mut tx,
                    NewStorageShard {
                        kind,
                        name: "default",
                        internal_url: "http://storage.example.test",
                        external_url: "https://storage.example.test",
                        default: ShardDefault::Promote,
                    },
                )
                .await
                .expect("register fixture shard");
        }
        let project = PgProjects
            .create(&mut tx, &"Example".parse().expect("project"))
            .await
            .expect("create project")
            .id;
        PgPackages
            .create(&mut tx, project, &"pkg".parse().expect("package"))
            .await
            .expect("create package");
        tx.commit().await.expect("commit fixture");
        let reads = Arc::new(FakeBuildReads::default());
        reads.set_results(snapshot(PackageCode::Building));
        Self { db, reads, project }
    }

    /// Replace, rather than accumulate, access rules between cases.
    pub async fn disable(&self, kind: FlagKind) {
        let mut tx = self
            .db
            .db()
            .pool()
            .begin()
            .await
            .expect("begin flag change");
        PgProjects
            .replace_meta(
                &mut tx,
                self.project,
                &ProjectMetaSpec {
                    children: ProjectMetaChildren {
                        flags: vec![FlagSpec {
                            kind,
                            state: FlagState::Disable,
                            repository: None,
                            arch: None,
                        }],
                        ..ProjectMetaChildren::default()
                    },
                    ..ProjectMetaSpec::default()
                },
            )
            .await
            .expect("change project flag");
        tx.commit().await.expect("commit flag change");
    }

    pub fn replica(&self, redis: Option<Redis>, options: SseOptions) -> Replica {
        let api = Api::new(
            &ui_session::config(),
            self.db.db().pool().clone(),
            redis,
            backend::sources(&self.db),
        )
        .expect("assemble UI replica")
        .with_build_reads(self.reads.clone())
        .with_sse_options(options);
        let router = api.router();
        let shutdown = CancellationToken::new();
        let token = shutdown.clone();
        let events = tokio::spawn(async move { api.ui_events(token).await });
        Replica {
            router,
            shutdown,
            events,
        }
    }
}

pub struct Replica {
    router: Router,
    shutdown: CancellationToken,
    events: JoinHandle<()>,
}

impl Replica {
    pub async fn stop(self) {
        self.shutdown.cancel();
        timeout(WAIT, self.events)
            .await
            .expect("event loop stopped")
            .expect("event loop completed");
    }

    pub async fn send(&self, request: Builder) -> Response {
        self.router
            .clone()
            .oneshot(request.body(Body::empty()).expect("HTTP request"))
            .await
            .expect("infallible API router")
    }

    pub async fn get(&self, path: &str) -> Response {
        self.send(Request::get(path)).await
    }

    pub async fn json(&self, path: &str) -> Value {
        let response = self.get(path).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        json(response).await
    }

    pub async fn events(&self, path: &str) -> Events {
        Events::new(self.get(path).await)
    }
}

pub fn from_ip(path: &str, ip: [u8; 4]) -> Builder {
    Request::get(path).extension(ConnectInfo(SocketAddr::from((ip, 12345))))
}

pub async fn json(response: Response) -> Value {
    let bytes = to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read response");
    serde_json::from_slice(&bytes).expect("UI JSON")
}

pub async fn problem(response: Response, status: StatusCode, code: &str) {
    assert_eq!(response.status(), status, "expected {code}");
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "application/problem+json"
    );
    let body = json(response).await;
    assert_eq!(body["status"], status.as_u16());
    assert_eq!(body["code"], code);
}

#[derive(Debug)]
pub struct Event {
    pub id: String,
    pub data: Value,
}

pub struct Events {
    body: BodyDataStream,
    buffer: Vec<u8>,
    first: bool,
}

impl Events {
    pub fn new(response: Response) -> Self {
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/event-stream"
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()["x-accel-buffering"], "no");
        Self {
            body: response.into_body().into_data_stream(),
            buffer: Vec::new(),
            first: true,
        }
    }

    // HTTP body boundaries need not coincide with SSE frames or UTF-8 characters.
    async fn read(&mut self, expected: &str) -> Option<Event> {
        loop {
            if let Some(end) = self.buffer.windows(2).position(|pair| pair == b"\n\n") {
                let frame = std::str::from_utf8(&self.buffer[..end]).expect("UTF-8 event");
                let field = |name: &str| {
                    frame
                        .lines()
                        .find_map(|line| line.strip_prefix(name).map(str::trim_start))
                };
                if field("data:").is_some() || field("id:").is_some() {
                    assert_eq!(field("event:").unwrap_or_default(), expected, "{frame}");
                    if self.first {
                        assert_eq!(field("retry:"), Some("3000"), "{frame}");
                        self.first = false;
                    }
                    let event = Event {
                        id: field("id:").unwrap_or_default().to_owned(),
                        data: match field("data:") {
                            Some(data) => {
                                assert!(!expected.is_empty(), "unexpected message: {frame}");
                                serde_json::from_str(data).expect("event JSON")
                            }
                            None => {
                                assert!(expected.is_empty(), "missing payload: {frame}");
                                Value::Null
                            }
                        },
                    };
                    self.buffer.drain(..end + 2);
                    return Some(event);
                }
                self.buffer.drain(..end + 2);
                continue;
            }
            let Some(chunk) = self.body.next().await else {
                assert!(self.buffer.is_empty(), "incomplete SSE frame at EOF");
                return None;
            };
            self.buffer
                .extend_from_slice(&chunk.expect("SSE response chunk"));
        }
    }

    pub async fn next(&mut self, name: &str) -> Event {
        timeout(WAIT, self.read(name))
            .await
            .unwrap_or_else(|_| panic!("timeout waiting for {name}"))
            .unwrap_or_else(|| panic!("stream closed before {name}"))
    }

    pub async fn closed(&mut self) {
        assert!(
            timeout(WAIT, self.read("EOF"))
                .await
                .expect("stream should close")
                .is_none()
        );
    }
}
