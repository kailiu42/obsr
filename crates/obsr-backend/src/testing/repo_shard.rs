use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use axum::body::Body;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use bytes::Bytes;
use md5::{Digest as _, Md5};
use obsr_db::build::jobs::JobAttempt;
use obsr_db::pool::Db;
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository,
};
use obsr_model::types::{
    Arch, Attempt, FileName, JobId, MultibuildName, ProjectName, Prp, Prpa, RepoName,
};
use obsr_storage_client::routes::{
    JOB_LOG_PATH, PACKAGE_LOG_PATH, PUBLISHED_PATH, PUBLISHED_ROOT, REPO_BINARY_PATH,
    REPOSITORY_BINARY_PATH,
};
use obsr_storage_client::server::auth::AuthError;
use obsr_storage_client::server::response::{ApiError, BlobRead, ReadMethod, ReadSelection};
use obsr_storage_client::v1::{LogSelect as StorageLogSelect, PublishedListEntry};
use serde::Deserialize;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use super::TEST_REPO_SHARD_NAME;
use crate::LogSelect;

const SERVICE_TOKEN: &str = "repo-loopback-fixture";
const TOKEN_FILE: &str = "token";

type Files = Arc<Mutex<HashMap<Key, Blob>>>;

/// Serves preloaded build logs, binaries and published files over loopback.
///
/// This fixture serves bytes only: it does not check PostgreSQL job state or
/// simulate misdirected requests (421) or unavailable repository views (503).
/// Populate the PostgreSQL binary index separately when testing listings.
/// Dropping the fixture stops its server.
#[derive(Debug)]
pub struct TestRepoShard {
    server: JoinHandle<()>,
    files: Files,
    temp: TempDir,
    shard: i64,
}

impl TestRepoShard {
    /// Starts the server and registers it as the default repository shard.
    ///
    /// Start it before creating projects or making storage requests. It can
    /// start before or after [`super::TestSourceStore`]: it uses the same shard
    /// name as the source fixture's placeholder, preserving its ID.
    ///
    /// # Panics
    ///
    /// Panics if the port, database, or filesystem cannot provision the fixture.
    pub async fn start(db: &Db) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind test repository server to loopback");
        let endpoint = format!(
            "http://{}",
            listener.local_addr().expect("loopback address")
        );
        let temp = tempfile::tempdir().expect("create test repository fixture directory");
        std::fs::write(temp.path().join(TOKEN_FILE), SERVICE_TOKEN)
            .expect("write repository fixture token");

        let mut tx = db
            .pool()
            .begin()
            .await
            .expect("begin repository shard registration");
        let shard = PgStorageShards
            .register_shard(
                &mut tx,
                NewStorageShard {
                    kind: ShardKind::Repo,
                    name: TEST_REPO_SHARD_NAME,
                    internal_url: &endpoint,
                    external_url: &endpoint,
                    default: ShardDefault::Promote,
                },
            )
            .await
            .expect("register default test repository shard");
        tx.commit()
            .await
            .expect("commit repository shard registration");

        let files = Files::default();
        let app = Router::new()
            .route(PACKAGE_LOG_PATH, get(package_log).head(package_log))
            .route(JOB_LOG_PATH, get(job_log).head(job_log))
            .route(PUBLISHED_ROOT, get(published))
            .route(PUBLISHED_PATH, get(published))
            .route(REPO_BINARY_PATH, get(package_binary).head(package_binary))
            .route(
                REPOSITORY_BINARY_PATH,
                get(repository_binary).head(repository_binary),
            )
            .route_layer(middleware::from_fn(authorize))
            .with_state(Arc::clone(&files));
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve repository fixture");
        });
        Self {
            server,
            files,
            temp,
            shard: shard.id,
        }
    }

    /// Returns the token file path to pass to [`crate::Backend::connect`].
    #[must_use]
    pub fn token_path(&self) -> PathBuf {
        self.temp.path().join(TOKEN_FILE)
    }

    /// Returns the ID of the default repository shard served by this fixture.
    #[must_use]
    pub fn shard_id(&self) -> i64 {
        self.shard
    }

    /// Sets or replaces one selected package's archived build log.
    ///
    /// # Panics
    ///
    /// Panics if `modified` cannot be represented as an HTTP date.
    pub fn put_package_log(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
        which: LogSelect,
        bytes: impl Into<Bytes>,
        modified: SystemTime,
    ) {
        self.put(
            Key::package_log(prpa.clone(), package.clone(), which),
            bytes.into(),
            Some(modified),
        );
    }

    /// Removes one selected package log so subsequent requests for it return 404.
    pub fn remove_package_log(&self, prpa: &Prpa, package: &MultibuildName, which: LogSelect) {
        self.remove(&Key::package_log(prpa.clone(), package.clone(), which));
    }

    /// Sets or replaces a staged log for a job attempt.
    ///
    /// # Panics
    ///
    /// Panics if `modified` cannot be represented as an HTTP date.
    pub fn put_job_log(&self, job: JobAttempt, bytes: impl Into<Bytes>, modified: SystemTime) {
        self.put(Key::JobLog(job), bytes.into(), Some(modified));
    }

    /// Removes a staged log, as happens when the importer reclaims it.
    pub fn remove_job_log(&self, job: JobAttempt) {
        self.remove(&Key::JobLog(job));
    }

    /// Sets or replaces a package binary without updating its PostgreSQL index.
    pub fn put_binary(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
        name: &FileName,
        bytes: impl Into<Bytes>,
    ) {
        self.put(
            Key::PackageBinary(prpa.clone(), package.clone(), name.clone()),
            bytes.into(),
            None,
        );
    }

    /// Sets or replaces a repository-wide binary independently of package binaries.
    pub fn put_repository_binary(&self, prpa: &Prpa, name: &FileName, bytes: impl Into<Bytes>) {
        self.put(
            Key::RepositoryBinary(prpa.clone(), name.clone()),
            bytes.into(),
            None,
        );
    }

    /// Adds a published file and makes its parent directories listable.
    ///
    /// # Panics
    ///
    /// Panics for an empty path or a timestamp outside the HTTP date range.
    pub fn put_published(
        &self,
        prp: &Prp,
        path: &[FileName],
        bytes: impl Into<Bytes>,
        modified: SystemTime,
    ) {
        assert!(!path.is_empty(), "a published file needs a name");
        self.put(
            Key::Published(prp.clone(), path.to_vec()),
            bytes.into(),
            Some(modified),
        );
    }

    fn put(&self, key: Key, bytes: Bytes, modified: Option<SystemTime>) {
        let digest = u128::from_be_bytes(Md5::digest(&bytes).into());
        let etag =
            HeaderValue::try_from(format!("\"{digest:032x}\"")).expect("MD5 ETags are ASCII");
        let last_modified = modified.map(|time| {
            HeaderValue::try_from(httpdate::fmt_http_date(time)).expect("HTTP dates are ASCII")
        });
        let blob = Blob {
            bytes,
            etag,
            last_modified,
        };
        self.files
            .lock()
            .expect("repository fixture files lock poisoned")
            .insert(key, blob);
    }

    fn remove(&self, key: &Key) {
        self.files
            .lock()
            .expect("repository fixture files lock poisoned")
            .remove(key);
    }
}

impl Drop for TestRepoShard {
    fn drop(&mut self) {
        self.server.abort();
    }
}

#[derive(Debug, PartialEq, Eq, Hash)]
enum Key {
    PackageLog(Prpa, MultibuildName),
    SuccessfulPackageLog(Prpa, MultibuildName),
    JobLog(JobAttempt),
    PackageBinary(Prpa, MultibuildName, FileName),
    RepositoryBinary(Prpa, FileName),
    Published(Prp, Vec<FileName>),
}

impl Key {
    fn package_log(prpa: Prpa, package: MultibuildName, which: LogSelect) -> Self {
        match which {
            LogSelect::Last => Self::PackageLog(prpa, package),
            LogSelect::LastSucceeded => Self::SuccessfulPackageLog(prpa, package),
        }
    }
}

#[derive(Debug)]
struct Blob {
    bytes: Bytes,
    etag: HeaderValue,
    last_modified: Option<HeaderValue>,
}

async fn authorize(request: Request, next: Next) -> Result<Response, AuthError> {
    let mut values = request.headers().get_all(header::AUTHORIZATION).iter();
    let bearer = values
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '));
    if values.next().is_some()
        || !bearer.is_some_and(|(scheme, token)| {
            scheme.eq_ignore_ascii_case("Bearer") && token.trim_start_matches(' ') == SERVICE_TOKEN
        })
    {
        return Err(AuthError::InvalidToken);
    }
    Ok(next.run(request).await)
}

type CheckedPath<T> = Result<Path<T>, PathRejection>;
type PackagePath = (ProjectName, RepoName, Arch, MultibuildName);
type BinaryPath = (ProjectName, RepoName, Arch, MultibuildName, FileName);
type RepositoryBinaryPath = (ProjectName, RepoName, Arch, FileName);

#[derive(Deserialize)]
struct LogQuery {
    #[serde(default)]
    which: StorageLogSelect,
}

async fn package_log(
    State(files): State<Files>,
    path: CheckedPath<PackagePath>,
    query: Result<Query<LogQuery>, QueryRejection>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let Path((project, repo, arch, package)) = path.map_err(invalid_path)?;
    let Query(query) = query.map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_log_selection",
            "expected which=last or which=succeeded",
        )
    })?;
    let which = match query.which {
        StorageLogSelect::Last => LogSelect::Last,
        StorageLogSelect::LastSucceeded => LogSelect::LastSucceeded,
    };
    let key = Key::package_log(Prpa::new(project, repo, arch), package, which);
    read(&files, &key, method, &headers)
}

async fn job_log(
    State(files): State<Files>,
    path: CheckedPath<(JobId, Attempt)>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let Path((id, attempt)) = path.map_err(invalid_path)?;
    read(
        &files,
        &Key::JobLog(JobAttempt { id, attempt }),
        method,
        &headers,
    )
}

async fn package_binary(
    State(files): State<Files>,
    path: CheckedPath<BinaryPath>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let Path((project, repo, arch, package, name)) = path.map_err(invalid_path)?;
    let key = Key::PackageBinary(Prpa::new(project, repo, arch), package, name);
    read(&files, &key, method, &headers)
}

async fn repository_binary(
    State(files): State<Files>,
    path: CheckedPath<RepositoryBinaryPath>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let Path((project, repo, arch, name)) = path.map_err(invalid_path)?;
    let key = Key::RepositoryBinary(Prpa::new(project, repo, arch), name);
    read(&files, &key, method, &headers)
}

#[derive(Deserialize)]
struct PublishedPath {
    project: ProjectName,
    repo: RepoName,
    #[serde(default)]
    path: String,
}

async fn published(
    State(files): State<Files>,
    path: CheckedPath<PublishedPath>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let Path(PublishedPath {
        project,
        repo,
        path,
    }) = path.map_err(invalid_path)?;
    let path = path
        .split_terminator('/')
        .map(str::parse)
        .collect::<Result<Vec<FileName>, _>>()
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_path", "invalid path"))?;
    let key = Key::Published(Prp::new(project, repo), path);
    read(&files, &key, method, &headers)
}

fn listing(files: &HashMap<Key, Blob>, prp: &Prp, path: &[FileName]) -> Option<Response> {
    let mut children = BTreeMap::new();
    for (key, blob) in files {
        let Key::Published(repo, file) = key else {
            continue;
        };
        if repo != prp {
            continue;
        }
        let Some([name, rest @ ..]) = file.strip_prefix(path) else {
            continue;
        };
        children.entry(name).or_insert_with(|| PublishedListEntry {
            name: name.to_string(),
            directory: !rest.is_empty(),
            size: if rest.is_empty() {
                blob.bytes.len() as u64
            } else {
                0
            },
        });
    }
    (!children.is_empty()).then(|| Json(children.into_values().collect::<Vec<_>>()).into_response())
}

fn invalid_path(_: PathRejection) -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_path",
        "invalid repository download path",
    )
}

fn read(
    files: &Files,
    key: &Key,
    method: Method,
    headers: &HeaderMap,
) -> Result<Response, ApiError> {
    let method = if method == Method::HEAD {
        ReadMethod::Head
    } else {
        ReadMethod::Get
    };
    let (read, body, last_modified) = {
        let files = files
            .lock()
            .expect("repository fixture files lock poisoned");
        let Some(blob) = files.get(key) else {
            if let Key::Published(prp, path) = key
                && let Some(response) = listing(&files, prp, path)
            {
                return Ok(response);
            }
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "repository download not found",
            ));
        };
        if matches!(key, Key::Published(..))
            && headers.get(header::IF_NONE_MATCH) == Some(&blob.etag)
        {
            return Ok((
                StatusCode::NOT_MODIFIED,
                [(header::ETAG, blob.etag.clone())],
            )
                .into_response());
        }
        let read = BlobRead::with_etag(
            method,
            headers,
            blob.bytes.len() as u64,
            blob.etag.clone(),
            None,
        )?;
        let body = match read.selection() {
            ReadSelection::Head => Body::empty(),
            ReadSelection::Body { offset, length } => Body::from(
                blob.bytes
                    .slice(offset as usize..(offset + length) as usize),
            ),
        };
        (read, body, blob.last_modified.clone())
    };
    let mut response = read.into_response(body);
    if let Some(last_modified) = last_modified {
        response
            .headers_mut()
            .insert(header::LAST_MODIFIED, last_modified);
    }
    Ok(response)
}
