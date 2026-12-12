use std::collections::{BTreeMap, VecDeque};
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

const BINARY_PATH: &str = "/input/toolchain.rpm";
const RECIPE_PATH: &str = "/input/demo.spec";
pub(super) const CHUNK: usize = 16;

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

#[derive(Default)]
struct StorageState {
    // Upload bytes are isolated by job, just like the real staging directories.
    staged: BTreeMap<(u64, String), Vec<u8>>,
    binary_fetches: usize,
    source_fetches: usize,
    binary_gate: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
    corrupt_binary: bool,
    patches: VecDeque<PatchFault>,
    seen: Vec<Seen>,
    required_lease: Option<u64>,
}

#[derive(Clone)]
pub(super) struct Storage(Arc<Mutex<StorageState>>);

pub(crate) struct StoreServer {
    state: Storage,
    pub(super) origin: String,
    task: JoinHandle<()>,
}

impl StoreServer {
    pub(super) async fn start(pki: &Pki) -> Self {
        let (listener, address) = tls::bind().await;
        let state = Storage(Arc::default());
        let router = Router::new()
            .route(RECIPE_PATH, get(download))
            .route(BINARY_PATH, get(download))
            .fallback(upload)
            .with_state(state.clone());
        Self {
            state,
            origin: format!("https://{address}"),
            task: pki.http(listener, router),
        }
    }

    pub(super) fn inputs(&self) -> ResolveInputsResponse {
        ResolveInputsResponse {
            sources: vec![SourceInput {
                name: RECIPE_NAME.into(),
                md5: hex_md5(RECIPE),
                sha256: hex_sha256(RECIPE),
                size: RECIPE.len() as u64,
                url: format!("{}{RECIPE_PATH}", self.origin),
            }],
            binaries: vec![BinaryInput {
                project: "Test".into(),
                repository: "standard".into(),
                arch: "x86_64".into(),
                package: "toolchain".into(),
                name: "toolchain".into(),
                filename: "toolchain.rpm".into(),
                hdrmd5: BINARY_MD5.into(),
                sha256: hex_sha256(BINARY),
                size: BINARY.len() as u64,
                url: format!("{}{BINARY_PATH}", self.origin),
            }],
        }
    }

    pub(crate) fn binary_fetches(&self) -> usize {
        self.state.0.lock().expect("storage state").binary_fetches
    }

    pub(crate) fn source_fetches(&self) -> usize {
        self.state.0.lock().expect("storage state").source_fetches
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

    pub(crate) fn take_seen(&self) -> Vec<Seen> {
        std::mem::take(&mut self.state.0.lock().expect("storage state").seen)
    }

    pub(crate) fn staged(&self, job: u64, name: &str) -> Vec<u8> {
        self.state.0.lock().expect("storage state").staged[&(job, name.into())].clone()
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
                        .get(&(commit.job_id, file.name.clone()))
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
    if capability(request.headers()).is_none() {
        return unauthorized();
    }
    let (data, advertised) = if request.uri().path() == BINARY_PATH {
        const CORRUPT_BINARY: &[u8; BINARY.len()] = b"fixture BUILD dependency\n";
        let (corrupt, gate) = {
            let mut store = store.0.lock().expect("storage state");
            store.binary_fetches += 1;
            (store.corrupt_binary, store.binary_gate.take())
        };
        if let Some((entered, release)) = gate {
            let _ = entered.send(());
            let _ = release.await;
        }
        let data: &[u8] = if corrupt { CORRUPT_BINARY } else { BINARY };
        (data, BINARY)
    } else {
        store.0.lock().expect("storage state").source_fetches += 1;
        (RECIPE, RECIPE)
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
                    Bytes::from_static(&data[start..]),
                )
                    .into_response()
            }
            _ => return StatusCode::RANGE_NOT_SATISFIABLE.into_response(),
        }
    } else {
        let digest = encode_repr_digest(&Sha256::digest(advertised).into());
        ([(REPR_DIGEST, digest)], Bytes::from_static(data)).into_response()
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
    if path.next() != Some("upload")
        || path.next().and_then(|job| job.parse().ok()) != Some(job)
        || path.next() != Some("1")
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(name) = path.next() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let key = (job, name.to_owned());
    let offset = parts
        .headers
        .get(UPLOAD_OFFSET)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok());
    let fault = {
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
                return store.staged.get(&key).map_or_else(
                    || StatusCode::NOT_FOUND.into_response(),
                    |bytes| offset_response(StatusCode::OK, bytes.len()),
                );
            }
            Method::PATCH => store.patches.pop_front(),
            _ => return StatusCode::METHOD_NOT_ALLOWED.into_response(),
        }
    };
    if parts.headers.get(header::CONTENT_TYPE)
        != Some(&HeaderValue::from_static(UPLOAD_CONTENT_TYPE))
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let Ok(bytes) = to_bytes(body, CHUNK).await else {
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
    let staged = store.staged.entry(key).or_default();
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
