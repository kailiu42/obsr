use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use axum::body::Body;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{FromRequest, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use bytes::Bytes;
use futures_util::stream;
use md5::{Digest as _, Md5};
use obsr_db::build::jobs::JobAttempt;
use obsr_db::pool::Db;
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository,
};
use obsr_model::types::{
    Arch, Attempt, FileName, JobId, MultibuildName, ProjectName, Prp, Prpa, RepoName, Sha256,
};
use obsr_storage_client::routes::{
    ATTEMPT_LOG_PATH, JOB_LOG_PATH, PACKAGE_CPIO_PATH, PACKAGE_LOG_PATH, PUBLISHED_PATH,
    PUBLISHED_ROOT, REPO_BINARY_PATH, REPOSITORY_BINARY_PATH, REPOSITORY_CPIO_PATH,
    REPOSITORY_UPLOAD_PATH, REPOSITORY_UPLOADS_PATH,
};
use obsr_storage_client::server::auth::AuthError;
use obsr_storage_client::server::response::{ApiError, BlobRead, ReadMethod, ReadSelection};
use obsr_storage_client::v1::{
    ByteRange, ContentRange, CpioQuery, LogSelect as StorageLogSelect, OBSR_BINARY_NAME,
    PublishedListEntry, RepositoryChange, RepositoryUpload, RepositoryUploadSet, RepositoryVersion,
    encode_binary_name, repository_upload_fingerprint,
};
use serde::Deserialize;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use super::TEST_REPO_SHARD_NAME;
use crate::LogSelect;

const SERVICE_TOKEN: &str = "repo-loopback-fixture";
const TOKEN_FILE: &str = "token";

type Files = HashMap<Key, Blob>;

#[derive(Debug)]
struct ShardData {
    db: Db,
    files: Mutex<Files>,
    archives: Mutex<HashMap<CpioKey, CpioFixture>>,
    uploads: Mutex<HashMap<Prpa, UploadRepository>>,
}

#[derive(Debug)]
struct UploadRepository {
    files: BTreeMap<FileName, UploadFile>,
    generation: u64,
    version: RepositoryVersion,
}

impl Default for UploadRepository {
    fn default() -> Self {
        Self {
            files: BTreeMap::new(),
            generation: 0,
            version: RepositoryVersion::EMPTY,
        }
    }
}

impl UploadRepository {
    fn finish_change(&mut self) -> Response {
        let version = if self.files.is_empty() {
            RepositoryVersion::EMPTY
        } else {
            RepositoryVersion::from_digest(repository_upload_fingerprint(
                self.files.iter().map(|(name, file)| (name, &file.sha256)),
            ))
        };
        let changed = version != self.version;
        if changed {
            self.generation += 1;
            self.version = version;
        }
        versioned(
            RepositoryChange {
                generation: self.generation,
                changed,
            },
            version,
        )
    }
}

#[derive(Debug)]
struct UploadFile {
    blob: Blob,
    sha256: Sha256,
}

/// Serves preloaded build logs, binaries, cpio archives, and published files over loopback.
///
/// Direct uploads are stored separately as opaque files. The fixture does not import cpio
/// uploads, parse package headers or apply package version ordering (`ignoreolder`).
/// It does not check PostgreSQL job state or simulate misdirected requests (421)
/// or unavailable repository views (503).
/// Populate the PostgreSQL binary index separately when testing listings.
/// Dropping the fixture stops its server.
#[derive(Debug)]
pub struct TestRepoShard {
    server: JoinHandle<()>,
    data: Arc<ShardData>,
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

        let data = Arc::new(ShardData {
            db: db.clone(),
            files: Mutex::default(),
            archives: Mutex::default(),
            uploads: Mutex::default(),
        });
        let app = Router::new()
            .route(PACKAGE_LOG_PATH, get(package_log).head(package_log))
            .route(ATTEMPT_LOG_PATH, get(attempt_log).head(attempt_log))
            .route(JOB_LOG_PATH, get(job_log).head(job_log))
            .route(PUBLISHED_ROOT, get(published))
            .route(PUBLISHED_PATH, get(published))
            .route(REPO_BINARY_PATH, get(package_binary).head(package_binary))
            .route(
                REPOSITORY_BINARY_PATH,
                get(repository_binary)
                    .head(repository_binary)
                    .put(repository_mutation::<false>)
                    .delete(repository_mutation::<false>),
            )
            .route(REPOSITORY_CPIO_PATH, get(repository_cpio))
            .route(REPOSITORY_UPLOADS_PATH, get(repository_uploads))
            .route(
                REPOSITORY_UPLOAD_PATH,
                put(repository_mutation::<true>).delete(repository_mutation::<true>),
            )
            .route(PACKAGE_CPIO_PATH, get(package_cpio))
            .route_layer(middleware::from_fn(authorize))
            .with_state(Arc::clone(&data));
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve repository fixture");
        });
        Self {
            server,
            data,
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
            Blob::new(bytes.into(), Some(modified)),
        );
    }

    /// Removes one selected package log so subsequent requests for it return 404.
    pub fn remove_package_log(&self, prpa: &Prpa, package: &MultibuildName, which: LogSelect) {
        self.remove(&Key::package_log(prpa.clone(), package.clone(), which));
    }

    /// Sets the archived log for an exact package attempt, separately from staged and latest logs.
    ///
    /// # Panics
    ///
    /// Panics if `modified` cannot be represented as an HTTP date.
    pub fn put_attempt_log(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
        job: JobAttempt,
        bytes: impl Into<Bytes>,
        modified: SystemTime,
    ) {
        self.put(
            Key::AttemptLog(prpa.clone(), package.clone(), job),
            Blob::new(bytes.into(), Some(modified)),
        );
    }

    /// Sets or replaces a staged log for a job attempt.
    ///
    /// # Panics
    ///
    /// Panics if `modified` cannot be represented as an HTTP date.
    pub fn put_job_log(&self, job: JobAttempt, bytes: impl Into<Bytes>, modified: SystemTime) {
        self.put(Key::JobLog(job), Blob::new(bytes.into(), Some(modified)));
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
            Blob::new(bytes.into(), None),
        );
    }

    /// Sets or replaces a repository-wide binary independently of package binaries.
    pub fn put_repository_binary(&self, prpa: &Prpa, name: &FileName, bytes: impl Into<Bytes>) {
        self.put_repository_alias(prpa, name, name, bytes);
    }

    /// Serves a repository binary by `requested` and reports `resolved` in download responses.
    pub fn put_repository_alias(
        &self,
        prpa: &Prpa,
        requested: &FileName,
        resolved: &FileName,
        bytes: impl Into<Bytes>,
    ) {
        self.put(
            Key::RepositoryBinary(prpa.clone(), requested.clone()),
            Blob::repository_binary(bytes.into(), resolved),
        );
    }

    /// Sets the cpio bytes returned for a repository target, independent of requested filters.
    pub fn put_repository_cpio(&self, prpa: &Prpa, bytes: impl Into<Bytes>) {
        self.put_cpio(CpioKey::Repository(prpa.clone()), bytes.into());
    }

    /// Sets the cpio bytes returned for a package or flavor, independent of requested filters.
    pub fn put_package_cpio(&self, prpa: &Prpa, package: &MultibuildName, bytes: impl Into<Bytes>) {
        self.put_cpio(
            CpioKey::Package(prpa.clone(), package.clone()),
            bytes.into(),
        );
    }

    /// Returns the repository cpio queries received so far, in arrival order.
    pub fn repository_cpio_queries(&self, prpa: &Prpa) -> Vec<CpioQuery> {
        self.cpio_queries(&CpioKey::Repository(prpa.clone()))
    }

    /// Returns the package or flavor's cpio queries received so far, in arrival order.
    pub fn package_cpio_queries(&self, prpa: &Prpa, package: &MultibuildName) -> Vec<CpioQuery> {
        self.cpio_queries(&CpioKey::Package(prpa.clone(), package.clone()))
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
            Blob::new(bytes.into(), Some(modified)),
        );
    }

    fn put(&self, key: Key, blob: Blob) {
        self.data
            .files
            .lock()
            .expect("repository fixture files lock poisoned")
            .insert(key, blob);
    }

    fn remove(&self, key: &Key) {
        self.data
            .files
            .lock()
            .expect("repository fixture files lock poisoned")
            .remove(key);
    }

    fn put_cpio(&self, key: CpioKey, bytes: Bytes) {
        self.data
            .archives
            .lock()
            .expect("repository fixture archives lock poisoned")
            .entry(key)
            .or_default()
            .bytes = Some(bytes);
    }

    fn cpio_queries(&self, key: &CpioKey) -> Vec<CpioQuery> {
        self.data
            .archives
            .lock()
            .expect("repository fixture archives lock poisoned")
            .get(key)
            .map_or_else(Vec::new, |archive| archive.queries.clone())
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
    AttemptLog(Prpa, MultibuildName, JobAttempt),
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
    binary_name: Option<HeaderValue>,
}

impl Blob {
    fn new(bytes: Bytes, modified: Option<SystemTime>) -> Self {
        let digest = u128::from_be_bytes(Md5::digest(&bytes).into());
        let etag =
            HeaderValue::try_from(format!("\"{digest:032x}\"")).expect("MD5 ETags are ASCII");
        let last_modified = modified.map(|time| {
            HeaderValue::try_from(httpdate::fmt_http_date(time)).expect("HTTP dates are ASCII")
        });
        Self {
            bytes,
            etag,
            last_modified,
            binary_name: None,
        }
    }

    fn repository_binary(bytes: Bytes, name: &FileName) -> Self {
        let mut blob = Self::new(bytes, None);
        blob.binary_name = Some(
            HeaderValue::try_from(encode_binary_name(name)).expect("encoded filenames are ASCII"),
        );
        blob
    }
}

#[derive(Debug, PartialEq, Eq, Hash)]
enum CpioKey {
    Repository(Prpa),
    Package(Prpa, MultibuildName),
}

#[derive(Debug, Default)]
struct CpioFixture {
    bytes: Option<Bytes>,
    queries: Vec<CpioQuery>,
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
type AttemptLogPath = (ProjectName, RepoName, Arch, MultibuildName, JobId, Attempt);
type BinaryPath = (ProjectName, RepoName, Arch, MultibuildName, FileName);
type RepositoryPath = (ProjectName, RepoName, Arch);
type RepositoryBinaryPath = (ProjectName, RepoName, Arch, FileName);

#[derive(Deserialize)]
struct LogQuery {
    #[serde(default)]
    which: StorageLogSelect,
}

async fn package_log(
    State(data): State<Arc<ShardData>>,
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
    read(&data, &key, method, &headers)
}

async fn attempt_log(
    State(data): State<Arc<ShardData>>,
    path: CheckedPath<AttemptLogPath>,
    method: Method,
    mut headers: HeaderMap,
) -> Result<Response, ApiError> {
    let Path((project, repo, arch, package, id, attempt)) = path.map_err(invalid_path)?;
    let key = Key::AttemptLog(
        Prpa::new(project, repo, arch),
        package,
        JobAttempt { id, attempt },
    );
    headers.remove(header::IF_RANGE);
    if method == Method::HEAD {
        headers.remove(header::RANGE);
    }
    read(&data, &key, method, &headers)
}

async fn job_log(
    State(data): State<Arc<ShardData>>,
    path: CheckedPath<(JobId, Attempt)>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let Path((id, attempt)) = path.map_err(invalid_path)?;
    read(
        &data,
        &Key::JobLog(JobAttempt { id, attempt }),
        method,
        &headers,
    )
}

async fn package_binary(
    State(data): State<Arc<ShardData>>,
    path: CheckedPath<BinaryPath>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let Path((project, repo, arch, package, name)) = path.map_err(invalid_path)?;
    let key = Key::PackageBinary(Prpa::new(project, repo, arch), package, name);
    read(&data, &key, method, &headers)
}

async fn repository_binary(
    State(data): State<Arc<ShardData>>,
    path: CheckedPath<RepositoryBinaryPath>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let Path((project, repo, arch, name)) = path.map_err(invalid_path)?;
    let key = Key::RepositoryBinary(Prpa::new(project, repo, arch), name);
    read(&data, &key, method, &headers)
}

async fn repository_uploads(
    State(data): State<Arc<ShardData>>,
    path: CheckedPath<RepositoryPath>,
) -> Result<Response, ApiError> {
    let Path((project, repo, arch)) = path.map_err(invalid_path)?;
    let prpa = Prpa::new(project, repo, arch);
    let uploads = data
        .uploads
        .lock()
        .expect("repository fixture uploads lock poisoned");
    let (version, files) = uploads.get(&prpa).map_or_else(
        || (RepositoryVersion::EMPTY, Vec::new()),
        |repo| {
            (
                repo.version,
                repo.files
                    .iter()
                    .map(|(name, file)| RepositoryUpload {
                        name: name.clone(),
                        sha256: file.sha256.clone(),
                        size: file.blob.bytes.len() as u64,
                    })
                    .collect(),
            )
        },
    );
    drop(uploads);
    Ok(versioned(RepositoryUploadSet { version, files }, version))
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct UploadQuery {
    wipe: u8,
    ignoreolder: u8,
}

async fn repository_mutation<const CONDITIONAL: bool>(
    State(data): State<Arc<ShardData>>,
    path: CheckedPath<RepositoryBinaryPath>,
    request: Request,
) -> Result<Response, ApiError> {
    let Path((project, repo, arch, name)) = path.map_err(invalid_path)?;
    let prpa = Prpa::new(project, repo, arch);
    let expected = CONDITIONAL
        .then(|| expected_version(request.headers()))
        .transpose()?;
    let replacement = if request.method() == Method::PUT {
        let Query(query) = Query::<UploadQuery>::try_from_uri(request.uri())
            .ok()
            .filter(|Query(query)| query.wipe <= 1 && query.ignoreolder <= 1)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_query",
                    "expected wipe and ignoreolder to be 0 or 1",
                )
            })?;
        if name.as_str().ends_with(".cpio") {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "unsupported_upload",
                "repository fixture does not import cpio uploads",
            ));
        }
        if expected.is_some() {
            let uploads = data
                .uploads
                .lock()
                .expect("repository fixture uploads lock poisoned");
            check_version(expected, uploads.get(&prpa))?;
        }
        let bytes = Bytes::from_request(request, &data)
            .await
            .map_err(|error| ApiError::new(error.status(), "invalid_body", error.body_text()))?;
        // Use the existing fixture database to hash opaque bytes without another dependency.
        let sha256: String = sqlx::query_scalar("SELECT encode(sha256($1), 'hex')")
            .bind(bytes.as_ref())
            .fetch_one(data.db.pool())
            .await
            .expect("hash repository fixture upload");
        let sha256 = sha256
            .parse()
            .expect("PostgreSQL returns lowercase SHA-256 hex");
        let blob = Blob::repository_binary(bytes, &name);
        Some((query.wipe == 1, UploadFile { blob, sha256 }))
    } else {
        None
    };

    let mut uploads = data
        .uploads
        .lock()
        .expect("repository fixture uploads lock poisoned");
    check_version(expected, uploads.get(&prpa))?;
    if let Some((wipe, file)) = replacement {
        let repo = uploads.entry(prpa).or_default();
        if wipe {
            repo.files.clear();
        }
        repo.files.insert(name, file);
        return Ok(repo.finish_change());
    }

    if let Some(repo) = uploads.get_mut(&prpa)
        && repo.files.remove(&name).is_some()
    {
        return Ok(repo.finish_change());
    }
    Err(ApiError::new(
        StatusCode::NOT_FOUND,
        "not_found",
        format!("{prpa}/{name}: No such file or directory"),
    ))
}

fn expected_version(headers: &HeaderMap) -> Result<RepositoryVersion, ApiError> {
    let mut values = headers.get_all(header::IF_MATCH).iter();
    let first = values.next().ok_or_else(|| {
        ApiError::new(
            StatusCode::PRECONDITION_REQUIRED,
            "precondition_required",
            "If-Match is required for a conditional repository change",
        )
    })?;
    first
        .to_str()
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|_| values.next().is_none())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_precondition",
                "If-Match must be a single strong repository version",
            )
        })
}

fn check_version(
    expected: Option<RepositoryVersion>,
    repo: Option<&UploadRepository>,
) -> Result<(), ApiError> {
    let current = repo.map_or(RepositoryVersion::EMPTY, |repo| repo.version);
    if expected.is_some_and(|expected| expected != current) {
        return Err(ApiError::new(
            StatusCode::PRECONDITION_FAILED,
            "precondition_failed",
            "repository upload set changed",
        )
        .with_etag(current));
    }
    Ok(())
}

fn versioned<T: serde::Serialize>(body: T, version: RepositoryVersion) -> Response {
    ([(header::ETAG, version.to_string())], Json(body)).into_response()
}

async fn repository_cpio(
    State(data): State<Arc<ShardData>>,
    path: CheckedPath<(ProjectName, RepoName, Arch)>,
    uri: Uri,
) -> Result<Response, ApiError> {
    let Path((project, repo, arch)) = path.map_err(invalid_path)?;
    let key = CpioKey::Repository(Prpa::new(project, repo, arch));
    read_cpio(&data, key, &uri)
}

async fn package_cpio(
    State(data): State<Arc<ShardData>>,
    path: CheckedPath<PackagePath>,
    uri: Uri,
) -> Result<Response, ApiError> {
    let Path((project, repo, arch, package)) = path.map_err(invalid_path)?;
    let key = CpioKey::Package(Prpa::new(project, repo, arch), package);
    read_cpio(&data, key, &uri)
}

fn read_cpio(data: &ShardData, key: CpioKey, uri: &Uri) -> Result<Response, ApiError> {
    let query = CpioQuery::parse(uri.query().unwrap_or_default()).map_err(|code| {
        let message = match code {
            "unsupported_view" => "expected view=cpio",
            _ => "invalid cpio query",
        };
        ApiError::new(StatusCode::BAD_REQUEST, code, message)
    })?;
    let bytes = {
        let mut archives = data
            .archives
            .lock()
            .expect("repository fixture archives lock poisoned");
        let archive = archives.entry(key).or_default();
        archive.queries.push(query);
        archive.bytes.clone()
    }
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "cpio archive not found"))?;
    let body = Body::from_stream(stream::iter([Ok::<_, Infallible>(bytes)]));
    Ok(([(header::CONTENT_TYPE, "application/x-cpio")], body).into_response())
}

#[derive(Deserialize)]
struct PublishedPath {
    project: ProjectName,
    repo: RepoName,
    #[serde(default)]
    path: String,
}

async fn published(
    State(data): State<Arc<ShardData>>,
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
    read(&data, &key, method, &headers)
}

fn listing(files: &Files, prp: &Prp, path: &[FileName]) -> Option<Response> {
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
    data: &ShardData,
    key: &Key,
    method: Method,
    headers: &HeaderMap,
) -> Result<Response, ApiError> {
    let method = if method == Method::HEAD {
        ReadMethod::Head
    } else {
        ReadMethod::Get
    };
    {
        let files = data
            .files
            .lock()
            .expect("repository fixture files lock poisoned");
        if let Some(blob) = files.get(key) {
            if matches!(key, Key::AttemptLog(..)) && matches!(method, ReadMethod::Get) {
                return read_attempt_blob(blob, headers);
            }
            if matches!(key, Key::Published(..))
                && headers.get(header::IF_NONE_MATCH) == Some(&blob.etag)
            {
                return Ok((
                    StatusCode::NOT_MODIFIED,
                    [(header::ETAG, blob.etag.clone())],
                )
                    .into_response());
            }
            return read_blob(blob, method, headers);
        }
        if let Key::Published(prp, path) = key
            && let Some(response) = listing(&files, prp, path)
        {
            return Ok(response);
        }
    }
    if let Key::RepositoryBinary(prpa, name) = key {
        let uploads = data
            .uploads
            .lock()
            .expect("repository fixture uploads lock poisoned");
        if let Some(file) = uploads.get(prpa).and_then(|repo| repo.files.get(name)) {
            return read_blob(&file.blob, method, headers);
        }
    }
    Err(ApiError::new(
        StatusCode::NOT_FOUND,
        "not_found",
        "repository download not found",
    ))
}

fn read_attempt_blob(blob: &Blob, headers: &HeaderMap) -> Result<Response, ApiError> {
    let mut ranges = headers.get_all(header::RANGE).iter();
    let range = ranges
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<ByteRange>().ok());
    let Some(ByteRange::Inclusive { start, end }) = range else {
        return Err(invalid_attempt_range());
    };
    if ranges.next().is_some() || end - start == u64::MAX {
        return Err(invalid_attempt_range());
    }
    let complete_length = blob.bytes.len() as u64;
    if end >= complete_length {
        let error = ApiError::new(
            StatusCode::RANGE_NOT_SATISFIABLE,
            "range_not_satisfiable",
            "requested byte range is not satisfiable",
        );
        let range = ContentRange::Unsatisfied { complete_length };
        return Ok(([(header::CONTENT_RANGE, range.to_string())], error).into_response());
    }
    read_blob(blob, ReadMethod::Get, headers)
}

fn invalid_attempt_range() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_range",
        "expected one inclusive byte range",
    )
}

fn read_blob(blob: &Blob, method: ReadMethod, headers: &HeaderMap) -> Result<Response, ApiError> {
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
    let mut response = read.into_response(body);
    if let Some(last_modified) = &blob.last_modified {
        response
            .headers_mut()
            .insert(header::LAST_MODIFIED, last_modified.clone());
    }
    if let Some(binary_name) = &blob.binary_name {
        response
            .headers_mut()
            .insert(OBSR_BINARY_NAME, binary_name.clone());
    }
    Ok(response)
}
