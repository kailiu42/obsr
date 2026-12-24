use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::{pending, ready};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{Request, State};
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::http::{Method, StatusCode, Version};
use axum::response::{IntoResponse as _, Response};
use axum::serve::Listener as _;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::{StreamExt as _, stream};
use obsr_proto::capability::{
    CapabilityKeyring, CapabilitySigner, CapabilityToken, StorageAccess, VerifyError,
};
use obsr_proto::dataplane::{REPR_DIGEST, UPLOAD_CONTENT_TYPE, UPLOAD_OFFSET};
use obsr_proto::worker::v1::{CapabilityClaims, SourceGrant};
use obsr_storage_client::v1::encode_repr_digest;
use sha2::{Digest as _, Sha256};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep};

use super::tls::{Protocol, TlsListener};

const PROJECT: &str = "test-project";
const PACKAGE: &str = "pkg";
const REVISION: &str = "0123456789abcdef0123456789abcdef";
const JOB_ID: u64 = 42;
const ATTEMPT: u32 = 3;
const NOW: u64 = 1_700_000_000;
const KEY_ID: &str = "fixture";
const PUBLIC_PEM: &str = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAA6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=
-----END PUBLIC KEY-----
";

pub(crate) const UPLOAD_PATH: &str = "/v1/worker/incoming/42/3";
pub(crate) const RESULT_NAME: &str = "nested/result.rpm";
pub(crate) const SOURCE_PATH: &str =
    "/v1/worker/src/test-project/pkg/0123456789abcdef0123456789abcdef/input.tar";
pub(crate) const RETRY_AFTER_SECONDS: &str = "1";

#[derive(Clone, Copy)]
pub(crate) enum Token {
    Valid,
    UnknownKey,
    WrongGrant,
    Expired,
}

impl Token {
    pub(crate) fn issue(self) -> CapabilityToken {
        // RFC 8410 PKCS#8 header and the deterministic OBSR Ed25519 test vector.
        let mut der = [0; 48];
        der[..16]
            .copy_from_slice(b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20");
        for (byte, value) in der[16..].iter_mut().zip(0..32) {
            *byte = value;
        }
        let kid = if matches!(self, Self::UnknownKey) {
            der[16..].reverse();
            "unknown"
        } else {
            KEY_ID
        };
        let label = ["PRIVATE", "KEY"].join(" ");
        let pem = format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            STANDARD.encode(der)
        );
        let signer = CapabilitySigner::from_pkcs8_pem(kid, &pem).expect("load fixture signer");
        let (issued_at, not_after) = if matches!(self, Self::Expired) {
            (NOW - 180, NOW - 120)
        } else {
            (NOW - 10, NOW + 60)
        };
        let srcmd5 = if matches!(self, Self::WrongGrant) {
            "fedcba9876543210fedcba9876543210"
        } else {
            REVISION
        };
        signer
            .issue(&CapabilityClaims {
                job_id: JOB_ID,
                attempt: ATTEMPT,
                lease_id: 9,
                worker_id: "fixture-worker".into(),
                issued_at,
                not_after,
                sources: vec![SourceGrant {
                    project: PROJECT.into(),
                    package: PACKAGE.into(),
                    srcmd5: srcmd5.into(),
                }],
                binaries: vec![],
                project_boot_capable: false,
            })
            .expect("issue fixture capability")
    }
}

#[derive(Clone, Copy)]
pub(crate) enum GetFault {
    None,
    CutAfter(usize),
    IgnoreRange,
    NoReprDigest,
    WrongReprDigest,
    ExtraByte,
}

pub(crate) enum Step {
    Get {
        data: &'static [u8],
        etag: &'static str,
        fault: GetFault,
    },
    Redirect,
    RetryAfter,
    Head,
    Patch(Patch),
}

impl Step {
    pub(crate) const fn get(data: &'static [u8], etag: &'static str) -> Self {
        Self::Get {
            data,
            etag,
            fault: GetFault::None,
        }
    }
}

pub(crate) enum Patch {
    Accept,
    StallAfter(usize),
    ConcurrentPrefix(&'static [u8]),
    Fenced,
    TooLarge,
}

#[derive(Debug)]
pub(crate) struct Seen {
    pub(crate) method: Method,
    pub(crate) version: Version,
    pub(crate) path: String,
    pub(crate) headers: HeaderMap,
    pub(crate) at: Instant,
}

impl Seen {
    pub(crate) fn bearer_is(&self, token: &CapabilityToken) -> bool {
        bearer(&self.headers) == Some(token.as_str())
    }
}

struct Script {
    steps: VecDeque<Step>,
    seen: Vec<Seen>,
    staged: Option<Vec<u8>>,
    rotation: Option<(watch::Sender<CapabilityToken>, CapabilityToken)>,
}

struct Store {
    script: Mutex<Script>,
    keyring: CapabilityKeyring,
    port: u16,
}

pub(crate) struct FakeStore {
    state: Arc<Store>,
    task: JoinHandle<()>,
    pub(crate) ca_pem: String,
}

impl FakeStore {
    pub(crate) async fn start(
        protocol: Protocol,
        steps: impl IntoIterator<Item = Step>,
        staged: Option<&[u8]>,
    ) -> Self {
        let (listener, ca_pem) = TlsListener::bind(protocol).await;
        let addr = listener.local_addr().expect("fixture listen address");
        let state = Arc::new(Store {
            script: Mutex::new(Script {
                steps: steps.into_iter().collect(),
                seen: Vec::new(),
                staged: staged.map(<[u8]>::to_vec),
                rotation: None,
            }),
            keyring: CapabilityKeyring::from_pem_entries([(KEY_ID, PUBLIC_PEM)])
                .expect("load fixture keyring"),
            port: addr.port(),
        });
        let app = Router::new().fallback(serve).with_state(Arc::clone(&state));
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve fixture");
        });
        Self {
            state,
            task,
            ca_pem,
        }
    }

    pub(crate) fn origin(&self) -> String {
        format!("https://127.0.0.1:{}", self.state.port)
    }

    pub(crate) fn alternate_origin(&self) -> String {
        format!("https://localhost:{}", self.state.port)
    }

    pub(crate) fn rotate_on_expiry(
        &self,
        sender: watch::Sender<CapabilityToken>,
        fresh: CapabilityToken,
    ) {
        self.state.script.lock().expect("fixture script").rotation = Some((sender, fresh));
    }

    pub(crate) fn requests(&self, protocol: Protocol) -> Vec<Seen> {
        let mut script = self.state.script.lock().expect("fixture script");
        assert!(script.steps.is_empty(), "unconsumed fixture responses");
        let seen = std::mem::take(&mut script.seen);
        for request in &seen {
            assert_eq!(request.version, protocol.version(), "{request:?}");
        }
        seen
    }

    pub(crate) fn assert_staged(&self, expected: &[u8]) {
        let script = self.state.script.lock().expect("fixture script");
        assert_eq!(script.staged.as_deref(), Some(expected));
    }
}

impl Drop for FakeStore {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve(State(store): State<Arc<Store>>, request: Request) -> Response {
    let (mut parts, body) = request.into_parts();
    if let Some(value) = parts.headers.get_mut(header::AUTHORIZATION) {
        value.set_sensitive(true);
    }
    let access = if parts.method == Method::GET && parts.uri.path() == SOURCE_PATH {
        StorageAccess::ReadSource {
            project: PROJECT,
            package: PACKAGE,
            srcmd5: REVISION,
        }
    } else if matches!(parts.method, Method::HEAD | Method::PATCH)
        && parts
            .uri
            .path()
            .strip_prefix(UPLOAD_PATH)
            .and_then(|path| path.strip_prefix('/'))
            == Some(RESULT_NAME)
    {
        StorageAccess::WriteIncoming {
            job_id: JOB_ID,
            attempt: ATTEMPT,
        }
    } else {
        record(&store, &parts);
        return StatusCode::NOT_FOUND.into_response();
    };

    let verified = bearer(&parts.headers)
        .ok_or(VerifyError::MalformedToken)
        .and_then(|token| store.keyring.verify(token, NOW));
    let step = {
        let mut script = store.script.lock().expect("fixture script");
        script.seen.push(seen(&parts));
        match verified {
            Ok(cap) if cap.authorize(&access).is_ok() => {}
            Ok(_) => return error(StatusCode::FORBIDDEN, "forbidden"),
            Err(reason) => {
                if matches!(reason, VerifyError::Expired)
                    && let Some((sender, fresh)) = script.rotation.take()
                {
                    sender.send_replace(fresh);
                }
                let mut response = error(StatusCode::UNAUTHORIZED, "unauthorized");
                response.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static("Bearer error=\"invalid_token\""),
                );
                return response;
            }
        }
        script.steps.pop_front()
    };

    match (step, parts.method) {
        (Some(Step::Get { data, etag, fault }), Method::GET) => {
            download(&parts.headers, data, etag, fault)
        }
        (Some(Step::Redirect), Method::GET) => {
            let mut response = StatusCode::TEMPORARY_REDIRECT.into_response();
            let redirect = format!("https://localhost:{}{SOURCE_PATH}", store.port);
            response
                .headers_mut()
                .insert(header::LOCATION, header_value(&redirect));
            response
        }
        (Some(Step::RetryAfter), Method::GET) => {
            let mut response = error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
            response.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from_static(RETRY_AFTER_SECONDS),
            );
            response
        }
        (Some(Step::Head), Method::HEAD) => {
            let script = store.script.lock().expect("fixture script");
            script.staged.as_ref().map_or_else(
                || StatusCode::NOT_FOUND.into_response(),
                |staged| offset_response(StatusCode::OK.into_response(), staged.len()),
            )
        }
        (Some(Step::Patch(effect)), Method::PATCH) => {
            patch(&store, &parts.headers, body, effect).await
        }
        _ => error(StatusCode::BAD_REQUEST, "unexpected_request"),
    }
}

fn record(store: &Store, parts: &axum::http::request::Parts) {
    store
        .script
        .lock()
        .expect("fixture script")
        .seen
        .push(seen(parts));
}

fn seen(parts: &axum::http::request::Parts) -> Seen {
    Seen {
        method: parts.method.clone(),
        version: parts.version,
        path: parts.uri.path().to_owned(),
        headers: parts.headers.clone(),
        at: Instant::now(),
    }
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

fn download(
    headers: &HeaderMap,
    data: &'static [u8],
    etag: &'static str,
    fault: GetFault,
) -> Response {
    let start = if matches!(fault, GetFault::IgnoreRange)
        || headers
            .get(header::IF_RANGE)
            .is_some_and(|value| value != etag)
    {
        None
    } else {
        headers
            .get(header::RANGE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| {
                value
                    .strip_prefix("bytes=")?
                    .strip_suffix('-')?
                    .parse()
                    .ok()
            })
    };
    let piece = if let Some(start) = start {
        if start >= data.len() {
            let mut response = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            response.headers_mut().insert(
                header::CONTENT_RANGE,
                header_value(&format!("bytes */{}", data.len())),
            );
            return response;
        }
        &data[start..]
    } else {
        data
    };
    let body = match fault {
        GetFault::CutAfter(n) => {
            let prefix = stream::once(ready(Ok(Bytes::from_static(&piece[..n]))));
            let cut = stream::once(async {
                // Let the wire driver flush the visible prefix before resetting the body.
                sleep(Duration::from_millis(20)).await;
                Err(io::Error::from(io::ErrorKind::ConnectionReset))
            });
            Body::from_stream(prefix.chain(cut))
        }
        GetFault::WrongReprDigest => {
            Body::from_stream(stream::pending::<Result<Bytes, Infallible>>())
        }
        GetFault::ExtraByte => Body::from_stream(stream::iter([
            Ok::<_, Infallible>(Bytes::from_static(&piece[..piece.len() - 1])),
            Ok(Bytes::from_static(b"!!")),
        ])),
        GetFault::None | GetFault::IgnoreRange | GetFault::NoReprDigest => Body::from(piece),
    };
    let mut response = Response::new(body);
    if let Some(start) = start {
        *response.status_mut() = StatusCode::PARTIAL_CONTENT;
        response.headers_mut().insert(
            header::CONTENT_RANGE,
            header_value(&format!("bytes {start}-{}/{}", data.len() - 1, data.len())),
        );
    } else if !matches!(fault, GetFault::NoReprDigest) {
        let digest: [u8; 32] = if matches!(fault, GetFault::WrongReprDigest) {
            Sha256::digest(b"another representation").into()
        } else {
            Sha256::digest(data).into()
        };
        response
            .headers_mut()
            .insert(REPR_DIGEST, header_value(&encode_repr_digest(&digest)));
    }
    if !matches!(fault, GetFault::ExtraByte) {
        response.headers_mut().insert(
            header::CONTENT_LENGTH,
            header_value(&piece.len().to_string()),
        );
    }
    response
        .headers_mut()
        .insert(header::ETAG, HeaderValue::from_static(etag));
    response
}

async fn patch(store: &Store, headers: &HeaderMap, body: Body, effect: Patch) -> Response {
    let mut offsets = headers.get_all(UPLOAD_OFFSET).iter();
    let offset = offsets
        .next()
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse::<usize>().ok());
    if offsets.next().is_some()
        || headers.get(header::CONTENT_TYPE) != Some(&HeaderValue::from_static(UPLOAD_CONTENT_TYPE))
    {
        return error(StatusCode::BAD_REQUEST, "invalid_upload_headers");
    }
    let Some(offset) = offset else {
        return error(StatusCode::BAD_REQUEST, "invalid_upload_offset");
    };
    match effect {
        Patch::Fenced => return error(StatusCode::CONFLICT, "fenced"),
        Patch::TooLarge => return error(StatusCode::PAYLOAD_TOO_LARGE, "chunk_too_large"),
        _ => {}
    }
    let bytes = to_bytes(body, 8192).await.expect("read fixture PATCH");
    {
        let mut script = store.script.lock().expect("fixture script");
        if let Patch::ConcurrentPrefix(prefix) = effect {
            let staged = script.staged.get_or_insert_with(Vec::new);
            staged.extend_from_slice(prefix);
        }
        let current = script.staged.as_ref().map_or(0, Vec::len);
        if current != offset {
            return offset_response(error(StatusCode::CONFLICT, "offset_mismatch"), current);
        }
        let staged = script.staged.get_or_insert_with(Vec::new);
        if let Patch::StallAfter(n) = effect {
            staged.extend_from_slice(&bytes[..n]);
        } else {
            staged.extend_from_slice(&bytes);
            return offset_response(StatusCode::NO_CONTENT.into_response(), staged.len());
        }
    }
    // Drop neither the staged bytes nor the request until the client times out.
    pending().await
}

fn offset_response(mut response: Response, offset: usize) -> Response {
    response
        .headers_mut()
        .insert(UPLOAD_OFFSET, header_value(&offset.to_string()));
    response
}

fn error(status: StatusCode, code: &str) -> Response {
    let mut response = Response::new(Body::from(format!(r#"{{"error":"{code}"}}"#)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

fn header_value(value: &str) -> HeaderValue {
    HeaderValue::from_str(value).expect("valid fixture header")
}
