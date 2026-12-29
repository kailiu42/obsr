use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use obsr_proto::dataplane::{REPR_DIGEST, UPLOAD_CONTENT_TYPE, UPLOAD_OFFSET};
use obsr_proto::worker::v1::{
    BinaryInput, CommitResultRequest, ResolveInputsResponse, SourceInput,
};
use obsr_storage_client::v1::encode_repr_digest;
use sha2::{Digest as _, Sha256};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::tls::{self, Peer, Pki};
use super::{BINARY, BINARY_MD5, RECIPE, RECIPE_NAME, hex_md5, hex_sha256};

const FIXTURE_CHUNK: usize = 16;
const REPLAY_CHUNK: usize = 256 * 1024;

pub(crate) struct ReplayInputs {
    pub(super) sources: &'static [(&'static str, &'static [u8])],
    pub(super) binaries: Vec<LockedBinary>,
}

pub(super) struct LockedBinary {
    pub(super) record: BinaryInput,
    pub(super) path: PathBuf,
    pub(super) sha256: [u8; 32],
}

enum DownloadData {
    Static(&'static [u8]),
    File(PathBuf),
}

struct Download {
    data: DownloadData,
    repr_digest: String,
    is_binary: bool,
}

#[derive(Default)]
struct Downloads {
    manifest: ResolveInputsResponse,
    by_path: BTreeMap<String, Arc<Download>>,
}

impl Downloads {
    fn source(&mut self, origin: &str, name: &str, bytes: &'static [u8]) {
        let path = format!("/input/source/{}", self.manifest.sources.len());
        self.manifest.sources.push(SourceInput {
            name: name.into(),
            md5: hex_md5(bytes),
            sha256: hex_sha256(bytes),
            size: bytes.len() as u64,
            url: format!("{origin}{path}"),
        });
        self.by_path.insert(
            path,
            Arc::new(Download {
                data: DownloadData::Static(bytes),
                repr_digest: encode_repr_digest(&Sha256::digest(bytes).into()),
                is_binary: false,
            }),
        );
    }

    fn binary(
        &mut self,
        origin: &str,
        mut record: BinaryInput,
        data: DownloadData,
        sha256: &[u8; 32],
    ) {
        let path = format!("/input/binary/{}", self.manifest.binaries.len());
        record.url = format!("{origin}{path}");
        self.manifest.binaries.push(record);
        self.by_path.insert(
            path,
            Arc::new(Download {
                data,
                repr_digest: encode_repr_digest(sha256),
                is_binary: true,
            }),
        );
    }
}

pub(crate) enum PatchFault {
    Disconnect(usize),
    OffsetMismatch(usize),
    Unauthorized {
        entered: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    },
    Fenced,
}

#[derive(Debug)]
pub(crate) struct Seen {
    pub(crate) method: Method,
    pub(crate) name: String,
    pub(crate) lease: u64,
    pub(crate) offset: Option<usize>,
}

struct SourceUnauthorized {
    entered: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
    body: &'static str,
}

#[derive(Default)]
struct StorageState {
    downloads: BTreeMap<String, Arc<Download>>,
    chunk: usize,
    // Upload bytes are isolated by job and attempt, like the real staging directories.
    staged: BTreeMap<(u64, u32), BTreeMap<String, Vec<u8>>>,
    binary_fetches: usize,
    source_leases: Vec<u64>,
    source_unauthorized: Option<SourceUnauthorized>,
    binary_gate: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
    corrupt_binary: bool,
    patches: VecDeque<PatchFault>,
    seen: Vec<Seen>,
    required_lease: Option<u64>,
    required_input_capability: Option<(u64, u64)>,
}

#[derive(Clone)]
pub(super) struct Storage(Arc<Mutex<StorageState>>);

pub(crate) struct StoreServer {
    state: Storage,
    pub(crate) origin: String,
    pub(super) chunk: usize,
    inputs: ResolveInputsResponse,
    task: JoinHandle<()>,
}

impl StoreServer {
    pub(crate) async fn start(pki: &Pki, replay: Option<ReplayInputs>) -> Self {
        Self::start_with_sources(pki, replay, &[(RECIPE_NAME, RECIPE)]).await
    }

    pub(super) async fn start_with_sources(
        pki: &Pki,
        replay: Option<ReplayInputs>,
        fixture_sources: &[(&str, &'static [u8])],
    ) -> Self {
        let (listener, address) = tls::bind().await;
        let origin = format!("https://{address}");
        let mut downloads = Downloads::default();
        let chunk = if let Some(replay) = replay {
            for &(name, bytes) in replay.sources {
                downloads.source(&origin, name, bytes);
            }
            for binary in replay.binaries {
                downloads.binary(
                    &origin,
                    binary.record,
                    DownloadData::File(binary.path),
                    &binary.sha256,
                );
            }
            REPLAY_CHUNK
        } else {
            for &(name, bytes) in fixture_sources {
                downloads.source(&origin, name, bytes);
            }
            downloads.binary(
                &origin,
                BinaryInput {
                    project: "Base".into(),
                    repository: "standard".into(),
                    arch: "x86_64".into(),
                    package: "toolchain:bootstrap".into(),
                    name: "toolchain".into(),
                    filename: "toolchain.rpm".into(),
                    hdrmd5: BINARY_MD5.into(),
                    sha256: hex_sha256(BINARY),
                    size: BINARY.len() as u64,
                    url: String::new(),
                },
                DownloadData::Static(BINARY),
                &Sha256::digest(BINARY).into(),
            );
            FIXTURE_CHUNK
        };
        let state = Storage(Arc::new(Mutex::new(StorageState {
            downloads: downloads.by_path,
            chunk,
            ..StorageState::default()
        })));
        let router = Router::new()
            .route("/input/{kind}/{index}", get(download))
            .fallback(upload)
            .with_state(state.clone());
        Self {
            state,
            origin,
            chunk,
            inputs: downloads.manifest,
            task: pki.http(listener, router),
        }
    }

    pub(super) fn inputs(&self) -> ResolveInputsResponse {
        self.inputs.clone()
    }

    pub(crate) fn binary_fetches(&self) -> usize {
        self.state.0.lock().expect("storage state").binary_fetches
    }

    pub(crate) fn source_fetches(&self) -> usize {
        self.state
            .0
            .lock()
            .expect("storage state")
            .source_leases
            .len()
    }

    pub(crate) fn source_leases(&self) -> Vec<u64> {
        self.state
            .0
            .lock()
            .expect("storage state")
            .source_leases
            .clone()
    }

    pub(crate) fn expire_next_source(
        &self,
        body: &'static str,
    ) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (enter, entered) = oneshot::channel();
        let (release, released) = oneshot::channel();
        self.state
            .0
            .lock()
            .expect("storage state")
            .source_unauthorized = Some(SourceUnauthorized {
            entered: enter,
            release: released,
            body,
        });
        (entered, release)
    }

    pub(crate) fn hold_binary(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (enter, entered) = oneshot::channel();
        let (release, released) = oneshot::channel();
        self.state.0.lock().expect("storage state").binary_gate = Some((enter, released));
        (entered, release)
    }

    pub(crate) fn corrupt_binary(&self) {
        self.state.0.lock().expect("storage state").corrupt_binary = true;
    }

    pub(crate) fn patch_faults(&self, faults: impl IntoIterator<Item = PatchFault>) {
        self.state
            .0
            .lock()
            .expect("storage state")
            .patches
            .extend(faults);
    }

    pub(crate) fn require_lease(&self, lease: u64) {
        self.state.0.lock().expect("storage state").required_lease = Some(lease);
    }

    #[allow(dead_code, reason = "only the native PESIGN target opts in")]
    pub(crate) fn require_input_capability(&self, job: u64, lease: u64) {
        self.state
            .0
            .lock()
            .expect("storage state")
            .required_input_capability = Some((job, lease));
    }

    pub(crate) fn take_seen(&self) -> Vec<Seen> {
        std::mem::take(&mut self.state.0.lock().expect("storage state").seen)
    }

    pub(crate) fn staged(&self, job: u64, attempt: u32, name: &str) -> Vec<u8> {
        self.state.0.lock().expect("storage state").staged[&(job, attempt)][name].clone()
    }

    pub(crate) fn staged_names(&self, job: u64, attempt: u32) -> Vec<String> {
        self.state
            .0
            .lock()
            .expect("storage state")
            .staged
            .get(&(job, attempt))
            .into_iter()
            .flat_map(BTreeMap::keys)
            .cloned()
            .collect()
    }

    pub(super) fn storage(&self) -> Storage {
        self.state.clone()
    }
}

impl Storage {
    pub(super) fn mismatched(&self, commit: &CommitResultRequest) -> Vec<String> {
        let store = self.0.lock().expect("storage state");
        let mut unique = std::collections::BTreeSet::new();
        commit
            .files
            .iter()
            .filter(|file| {
                let matches = unique.insert(file.name.as_str())
                    && store
                        .staged
                        .get(&(commit.job_id, commit.attempt))
                        .and_then(|files| files.get(&file.name))
                        .is_some_and(|bytes| {
                            bytes.len() as u64 == file.size
                                && hex_sha256(bytes) == file.sha256
                                && hex_md5(bytes) == file.md5
                        });
                !matches
            })
            .map(|file| file.name.clone())
            .collect()
    }
}

impl Drop for StoreServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn capability(headers: &HeaderMap) -> Option<(u64, u64)> {
    let token = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (job, lease) = token
        .strip_prefix("Bearer obsrcap.fixture-")?
        .split_once('-')?;
    Some((job.parse().ok()?, lease.parse().ok()?))
}

async fn download(State(store): State<Storage>, request: Request) -> Response {
    let Some(capability @ (_, lease)) = capability(request.headers()) else {
        return unauthorized();
    };
    let (download, corrupt, gate, fault) = {
        let mut store = store.0.lock().expect("storage state");
        if store
            .required_input_capability
            .is_some_and(|expected| expected != capability)
        {
            return unauthorized();
        }
        let Some(download) = store.downloads.get(request.uri().path()).cloned() else {
            return StatusCode::NOT_FOUND.into_response();
        };
        if download.is_binary {
            store.binary_fetches += 1;
            (
                download,
                store.corrupt_binary,
                store.binary_gate.take(),
                None,
            )
        } else {
            store.source_leases.push(lease);
            (download, false, None, store.source_unauthorized.take())
        }
    };
    if let Some(fault) = fault {
        let _ = fault.entered.send(());
        let _ = fault.release.await;
        return unauthorized().map(|_| Body::from(fault.body));
    }
    if let Some((entered, release)) = gate {
        let _ = entered.send(());
        let _ = release.await;
    }
    let data = match &download.data {
        DownloadData::Static(_) if corrupt => {
            const CORRUPT_BINARY: &[u8; BINARY.len()] = b"fixture BUILD dependency\n";
            Bytes::from_static(CORRUPT_BINARY)
        }
        DownloadData::Static(bytes) => Bytes::from_static(bytes),
        DownloadData::File(path) => match tokio::fs::read(path).await {
            Ok(bytes) => Bytes::from(bytes),
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        },
    };

    let etag = "\"fixture-representation\"";
    let headers = request.headers();
    let mut response = if let Some(range) = headers.get(header::RANGE) {
        let start = range.to_str().ok().and_then(|value| {
            value
                .strip_prefix("bytes=")?
                .strip_suffix('-')?
                .parse::<usize>()
                .ok()
        });
        match start {
            Some(start)
                if start < data.len()
                    && headers
                        .get(header::IF_RANGE)
                        .is_some_and(|value| value == etag) =>
            {
                (
                    StatusCode::PARTIAL_CONTENT,
                    [(
                        header::CONTENT_RANGE,
                        format!("bytes {start}-{}/{}", data.len() - 1, data.len()),
                    )],
                    data.slice(start..),
                )
                    .into_response()
            }
            _ => return StatusCode::RANGE_NOT_SATISFIABLE.into_response(),
        }
    } else {
        ([(REPR_DIGEST, download.repr_digest.as_str())], data).into_response()
    };
    response
        .headers_mut()
        .insert(header::ETAG, HeaderValue::from_static(etag));
    response
}

async fn upload(
    State(store): State<Storage>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let Some((job, lease)) = capability(&parts.headers) else {
        return unauthorized();
    };
    let mut path = parts.uri.path().splitn(5, '/').skip(1);
    if path.next() != Some("upload") || path.next().and_then(|job| job.parse().ok()) != Some(job) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(attempt) = path.next().and_then(|attempt| attempt.parse::<u32>().ok()) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let Some(name) = path.next() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let key = (job, attempt);
    let offset = parts
        .headers
        .get(UPLOAD_OFFSET)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok());
    let (fault, chunk) = {
        let mut store = store.0.lock().expect("storage state");
        store.seen.push(Seen {
            method: parts.method.clone(),
            name: name.to_owned(),
            lease,
            offset,
        });
        if store
            .required_lease
            .is_some_and(|expected| expected != lease)
        {
            return unauthorized();
        }
        match parts.method {
            Method::HEAD => {
                return store
                    .staged
                    .get(&key)
                    .and_then(|files| files.get(name))
                    .map_or_else(
                        || StatusCode::NOT_FOUND.into_response(),
                        |bytes| offset_response(StatusCode::OK, bytes.len()),
                    );
            }
            Method::PATCH => (store.patches.pop_front(), store.chunk),
            _ => return StatusCode::METHOD_NOT_ALLOWED.into_response(),
        }
    };
    if parts.headers.get(header::CONTENT_TYPE)
        != Some(&HeaderValue::from_static(UPLOAD_CONTENT_TYPE))
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let Ok(bytes) = to_bytes(body, chunk).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    if let Some(PatchFault::Unauthorized { entered, release }) = fault {
        let _ = entered.send(());
        let _ = release.await;
        return unauthorized();
    }
    if matches!(fault, Some(PatchFault::Fenced)) {
        return (
            StatusCode::CONFLICT,
            [(header::CONTENT_TYPE, "application/json")],
            r#"{"error":"fenced"}"#,
        )
            .into_response();
    }
    let mut store = store.0.lock().expect("storage state");
    let staged = store
        .staged
        .entry(key)
        .or_default()
        .entry(name.to_owned())
        .or_default();
    if offset != Some(staged.len()) {
        return offset_response(StatusCode::CONFLICT, staged.len());
    }
    match fault {
        Some(PatchFault::Disconnect(count)) => {
            staged.extend_from_slice(&bytes[..count]);
            peer.disconnect();
            // The socket is already gone; nothing should reach the client.
            Response::new(Body::empty())
        }
        Some(PatchFault::OffsetMismatch(count)) => {
            // Model another writer straddling our HEAD/PATCH, not a successful PATCH.
            staged.extend_from_slice(&bytes[..count]);
            offset_response(StatusCode::CONFLICT, staged.len())
        }
        _ => {
            staged.extend_from_slice(&bytes);
            offset_response(StatusCode::NO_CONTENT, staged.len())
        }
    }
}

fn offset_response(status: StatusCode, offset: usize) -> Response {
    (status, [(UPLOAD_OFFSET, offset.to_string())]).into_response()
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, r#"Bearer error="invalid_token""#)],
    )
        .into_response()
}
