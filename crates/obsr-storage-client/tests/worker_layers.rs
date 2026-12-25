#[path = "support/fake.rs"]
#[expect(
    dead_code,
    reason = "this suite uses the shared signer, not source or upload scripts"
)]
mod fake;
#[path = "support/tls.rs"]
mod tls;

use std::{
    collections::VecDeque,
    convert::Infallible,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{Request, State},
    http::{Method, StatusCode, header},
    response::{IntoResponse as _, Response},
    serve::Listener as _,
};
use fake::Token;
use futures_util::stream;
use obsr_model::types::{ProjectName, Sha256};
use obsr_proto::capability::CapabilityToken;
use obsr_storage_client::{
    v1::layers::{
        LAYER_MANIFEST_VERSION, LayerEntry, LayerEntryKind, LayerManifest, MAX_LAYER_JSON_BYTES,
    },
    worker::{DataPlaneError, RetryPolicy, TrustedOrigins, WorkerDataPlane},
};
use tls::{Protocol, TlsListener};
use url::Url;

const PREFIX: &str = "/srcstore/1";
const PROJECT: &str = "home:alice";
const SNAPSHOT: i64 = 42;
const MANIFEST_PATH: &str = "/srcstore/1/v1/layers/home:alice/42/manifest";
const FILE_BYTES: &[u8] = b"hello";
const FILE_SHA256: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

fn project() -> ProjectName {
    PROJECT.parse().expect("project name")
}

fn manifest() -> LayerManifest {
    LayerManifest {
        version: LAYER_MANIFEST_VERSION,
        entries: vec![LayerEntry {
            path: "layer.conf".parse().expect("tree path"),
            kind: LayerEntryKind::File {
                sha256: FILE_SHA256.parse::<Sha256>().expect("file checksum"),
                size: FILE_BYTES.len() as u64,
            },
        }],
    }
}

fn manifest_response(manifest: &LayerManifest) -> Response {
    Response::new(Body::from(
        serde_json::to_vec(manifest).expect("serialize fixture manifest"),
    ))
}

#[derive(Default)]
struct Script {
    replies: VecDeque<Response>,
    requests: Vec<axum::http::request::Parts>,
}

struct Store {
    script: Arc<Mutex<Script>>,
    server: tokio::task::JoinHandle<()>,
    port: u16,
    ca_pem: String,
}

impl Store {
    async fn start(protocol: Protocol, replies: impl IntoIterator<Item = Response>) -> Self {
        let (listener, ca_pem) = TlsListener::bind(protocol).await;
        let port = listener.local_addr().expect("fixture address").port();
        let script = Arc::new(Mutex::new(Script {
            replies: replies.into_iter().collect(),
            ..Script::default()
        }));
        let router = Router::new()
            .fallback(reply)
            .with_state(Arc::clone(&script));
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.expect("serve fixture");
        });
        Self {
            script,
            server,
            port,
            ca_pem,
        }
    }

    fn origin(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }

    fn external_url(&self) -> Url {
        Url::parse(&format!("{}{PREFIX}/", self.origin())).expect("shard URL")
    }

    fn plane(&self) -> WorkerDataPlane {
        WorkerDataPlane::builder(TrustedOrigins::new([self.origin()]).expect("trusted origin"))
            .ca_pem(self.ca_pem.as_bytes())
            .read_timeout(Duration::from_secs(2))
            .retry(RetryPolicy {
                max_stalled_attempts: 3,
                initial_backoff: Duration::ZERO,
                ..RetryPolicy::default()
            })
            .build()
            .expect("worker data plane")
    }

    fn assert_requests(&self, protocol: Protocol, expected: &[(&str, &CapabilityToken)]) {
        let script = self.script.lock().expect("fixture script");
        assert!(script.replies.is_empty(), "unconsumed fixture responses");
        assert_eq!(script.requests.len(), expected.len());
        for (request, (path, cap)) in script.requests.iter().zip(expected) {
            assert_eq!(request.method, Method::GET);
            assert_eq!(request.version, protocol.version());
            assert_eq!(request.uri.path(), *path);
            assert_eq!(request.headers[header::ACCEPT_ENCODING], "identity");
            let bearer = request.headers[header::AUTHORIZATION]
                .to_str()
                .expect("ASCII authorization")
                .strip_prefix("Bearer ");
            assert!(bearer == Some(cap.as_str()), "unexpected bearer token");
        }
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn reply(State(script): State<Arc<Mutex<Script>>>, request: Request) -> Response {
    let (mut parts, _) = request.into_parts();
    if let Some(value) = parts.headers.get_mut(header::AUTHORIZATION) {
        value.set_sensitive(true);
    }
    let mut script = script.lock().expect("fixture script");
    script.requests.push(parts);
    script.replies.pop_front().expect("unexpected request")
}

async fn get_manifest(
    store: &Store,
    cap: &impl obsr_storage_client::worker::CapabilitySource,
) -> Result<LayerManifest, DataPlaneError> {
    store
        .plane()
        .layer_manifest(&store.external_url(), &project(), SNAPSHOT, cap)
        .await
}

#[tokio::test]
async fn manifest_retries_request_errors_and_uses_the_renewed_capability() {
    let expired = Token::Expired.issue();
    let fresh = Token::Valid.issue();
    let expected = manifest();
    for protocol in Protocol::ALL {
        let store = Store::start(
            protocol,
            [
                StatusCode::SERVICE_UNAVAILABLE.into_response(),
                StatusCode::UNAUTHORIZED.into_response(),
                manifest_response(&expected),
            ],
        )
        .await;
        let loads = AtomicUsize::new(0);
        let cap = || {
            if loads.fetch_add(1, Ordering::Relaxed) < 2 {
                expired.clone()
            } else {
                fresh.clone()
            }
        };
        assert_eq!(
            get_manifest(&store, &cap).await.expect("manifest"),
            expected
        );
        store.assert_requests(
            protocol,
            &[
                (MANIFEST_PATH, &expired),
                (MANIFEST_PATH, &expired),
                (MANIFEST_PATH, &fresh),
            ],
        );
    }
}

#[tokio::test]
async fn manifest_stops_after_unchanged_or_rejected_renewal() {
    let protocol = Protocol::H2;
    let expired = Token::Expired.issue();
    let fresh = Token::Valid.issue();
    let store = Store::start(protocol, [StatusCode::UNAUTHORIZED.into_response()]).await;
    assert!(matches!(
        get_manifest(&store, &expired).await,
        Err(DataPlaneError::Unauthorized)
    ));
    store.assert_requests(protocol, &[(MANIFEST_PATH, &expired)]);

    let store = Store::start(
        protocol,
        [
            StatusCode::UNAUTHORIZED.into_response(),
            StatusCode::UNAUTHORIZED.into_response(),
        ],
    )
    .await;
    let tokens = [expired.clone(), fresh.clone()];
    let loads = AtomicUsize::new(0);
    let cap = || tokens[loads.fetch_add(1, Ordering::Relaxed)].clone();
    assert!(matches!(
        get_manifest(&store, &cap).await,
        Err(DataPlaneError::Unauthorized)
    ));
    store.assert_requests(
        protocol,
        &[(MANIFEST_PATH, &expired), (MANIFEST_PATH, &fresh)],
    );
}

#[tokio::test]
async fn manifest_rejects_invalid_layout_and_oversized_chunked_json() {
    let protocol = Protocol::Http1;
    let cap = Token::Valid.issue();
    let mut invalid = manifest();
    invalid.entries.push(invalid.entries[0].clone());
    let whitespace = Bytes::from(vec![b' '; 1024 * 1024]);
    let chunks = stream::iter(
        std::iter::repeat_n(
            Ok::<_, Infallible>(whitespace),
            MAX_LAYER_JSON_BYTES / (1024 * 1024),
        )
        .chain([Ok(Bytes::from_static(b" "))]),
    );
    let store = Store::start(
        protocol,
        [
            manifest_response(&invalid),
            Response::new(Body::from_stream(chunks)),
        ],
    )
    .await;
    assert!(matches!(
        get_manifest(&store, &cap).await,
        Err(DataPlaneError::Protocol)
    ));
    assert!(matches!(
        get_manifest(&store, &cap).await,
        Err(DataPlaneError::TooLarge)
    ));
    store.assert_requests(protocol, &[(MANIFEST_PATH, &cap), (MANIFEST_PATH, &cap)]);
}

#[tokio::test]
async fn manifest_never_sends_credentials_to_an_untrusted_url_or_follows_a_redirect() {
    let protocol = Protocol::Http1;
    let cap = Token::Valid.issue();
    let redirect = (
        StatusCode::TEMPORARY_REDIRECT,
        [(header::LOCATION, "/redirect-target")],
    )
        .into_response();
    let store = Store::start(protocol, [redirect]).await;
    let mut untrusted = store.external_url();
    untrusted
        .set_host(Some("localhost"))
        .expect("alternate origin");
    let must_not_load = || panic!("untrusted URL must not obtain a capability");
    assert!(matches!(
        store
            .plane()
            .layer_manifest(&untrusted, &project(), SNAPSHOT, &must_not_load)
            .await,
        Err(DataPlaneError::UntrustedUrl)
    ));
    assert!(matches!(
        get_manifest(&store, &cap).await,
        Err(DataPlaneError::Status {
            status: StatusCode::TEMPORARY_REDIRECT,
            ..
        })
    ));
    store.assert_requests(protocol, &[(MANIFEST_PATH, &cap)]);
}

#[cfg(all(feature = "layer-tree", unix))]
mod blobs {
    use std::{io, path::Path};

    use futures_util::StreamExt as _;
    use obsr_proto::dataplane::REPR_DIGEST;
    use obsr_storage_client::{
        layer_tree::{LayerBlobSource, LayerCache, LayerCacheError},
        v1::encode_repr_digest,
        worker::WorkerLayerSource,
    };
    use sha2::{Digest as _, Sha256 as Sha256Hasher};

    use super::*;

    fn blob_path() -> String {
        format!("{PREFIX}/v1/layers/{PROJECT}/{SNAPSHOT}/blobs/{FILE_SHA256}")
    }

    fn blob_response(body: impl Into<Body>, length: u64) -> Response {
        ([(header::CONTENT_LENGTH, length.to_string())], body.into()).into_response()
    }

    #[tokio::test]
    async fn worker_assembles_layer_from_its_manifest() {
        let protocol = Protocol::H2;
        let cap = Token::Valid.issue();
        let mut expected = manifest();
        expected.entries.push(LayerEntry {
            path: "run".parse().expect("tree path"),
            kind: LayerEntryKind::Exec {
                sha256: FILE_SHA256.parse().expect("digest"),
                size: FILE_BYTES.len() as u64,
            },
        });
        let mut advertised = blob_response(FILE_BYTES, FILE_BYTES.len() as u64);
        advertised.headers_mut().insert(
            REPR_DIGEST,
            encode_repr_digest(&Sha256Hasher::digest(FILE_BYTES).into())
                .parse()
                .expect("digest header"),
        );
        let store = Store::start(
            protocol,
            [
                manifest_response(&expected),
                StatusCode::SERVICE_UNAVAILABLE.into_response(),
                advertised,
                blob_response(FILE_BYTES, FILE_BYTES.len() as u64),
            ],
        )
        .await;
        let (plane, url, project) = (store.plane(), store.external_url(), project());
        let manifest = plane
            .layer_manifest(&url, &project, SNAPSHOT, &cap)
            .await
            .expect("manifest");
        let source = WorkerLayerSource::new(&plane, &url, &project, SNAPSHOT, &cap, &manifest);
        let root = tempfile::tempdir().expect("cache directory");
        let cache = LayerCache::open(root.path()).await.expect("cache");
        let tree = cache.assemble(manifest, &source).await.expect("layer tree");
        for file in ["layer.conf", "run"] {
            assert_eq!(
                std::fs::read(tree.path().join(file)).expect("published file"),
                FILE_BYTES
            );
        }
        let path = blob_path();
        store.assert_requests(
            protocol,
            &[
                (MANIFEST_PATH, &cap),
                (&path, &cap),
                (&path, &cap),
                (&path, &cap),
            ],
        );
    }

    #[tokio::test]
    async fn unknown_digest_is_local_and_blob_statuses_are_preserved() {
        let protocol = Protocol::Http1;
        let cap = Token::Valid.issue();
        let store = Store::start(
            protocol,
            [
                StatusCode::FORBIDDEN.into_response(),
                StatusCode::NOT_FOUND.into_response(),
                StatusCode::UNAUTHORIZED.into_response(),
            ],
        )
        .await;
        let (plane, url, project) = (store.plane(), store.external_url(), project());
        let source = WorkerLayerSource::new(&plane, &url, &project, SNAPSHOT, &cap, &manifest());
        let unknown = "0".repeat(64).parse().expect("unknown digest");
        assert!(matches!(
            plane_error(
                &source
                    .download(&unknown)
                    .await
                    .err()
                    .expect("not in manifest")
            ),
            DataPlaneError::NotFound
        ));
        let known = FILE_SHA256.parse().expect("file digest");
        for status in [
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
            StatusCode::UNAUTHORIZED,
        ] {
            let error = source
                .download(&known)
                .await
                .err()
                .expect("blob request rejection");
            assert!(matches!(
                (status, plane_error(&error)),
                (StatusCode::FORBIDDEN, DataPlaneError::Forbidden)
                    | (StatusCode::NOT_FOUND, DataPlaneError::NotFound)
                    | (StatusCode::UNAUTHORIZED, DataPlaneError::Unauthorized)
            ));
        }
        let path = blob_path();
        store.assert_requests(protocol, &[(&path, &cap), (&path, &cap), (&path, &cap)]);
    }

    #[derive(Clone, Copy, Debug)]
    enum Fault {
        MissingLength,
        IncorrectLength,
        Encoded,
        MalformedHeaderDigest,
        IncorrectHeaderDigest,
        Truncated,
        Overlong,
        IncorrectBodyDigest,
    }

    impl Fault {
        fn response(self) -> Response {
            let expected_size = FILE_BYTES.len() as u64;
            let body = |suffix| {
                let prefix = stream::iter([Ok::<_, io::Error>(Bytes::from_static(b"he"))]);
                let suffix = stream::once(async move {
                    // Flush a prefix before sending extra bytes or severing the transfer.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    suffix
                });
                Body::from_stream(prefix.chain(suffix))
            };
            match self {
                Self::MissingLength => {
                    Response::new(Body::from_stream(stream::iter([Ok::<_, Infallible>(
                        Bytes::from_static(FILE_BYTES),
                    )])))
                }
                Self::IncorrectLength => blob_response(b"hellooo".as_slice(), expected_size + 2),
                Self::Truncated => blob_response(
                    body(Err(io::Error::from(io::ErrorKind::ConnectionReset))),
                    expected_size,
                ),
                Self::Overlong => {
                    blob_response(body(Ok(Bytes::from_static(b"lloo"))), expected_size)
                }
                Self::IncorrectBodyDigest => blob_response(b"other".as_slice(), expected_size),
                other => {
                    let mut response = blob_response(FILE_BYTES, expected_size);
                    let headers = response.headers_mut();
                    match other {
                        Self::Encoded => {
                            headers
                                .insert(header::CONTENT_ENCODING, "gzip".parse().expect("header"));
                        }
                        Self::MalformedHeaderDigest => {
                            headers.insert(REPR_DIGEST, "invalid".parse().expect("header"));
                        }
                        Self::IncorrectHeaderDigest => {
                            headers.insert(
                                REPR_DIGEST,
                                encode_repr_digest(&[0; 32]).parse().expect("header"),
                            );
                        }
                        _ => unreachable!(),
                    }
                    response
                }
            }
        }
    }

    #[tokio::test]
    async fn invalid_blob_responses_never_publish_a_tree_or_retry_the_body() {
        let cap = Token::Valid.issue();
        for fault in [
            Fault::MissingLength,
            Fault::IncorrectLength,
            Fault::Encoded,
            Fault::MalformedHeaderDigest,
            Fault::IncorrectHeaderDigest,
            Fault::Truncated,
            Fault::Overlong,
            Fault::IncorrectBodyDigest,
        ] {
            // HTTP/2 reports a body exceeding Content-Length as a stream error.
            let protocol = Protocol::H2;
            let store = Store::start(protocol, [fault.response()]).await;
            let (plane, url, project) = (store.plane(), store.external_url(), project());
            let manifest = manifest();
            let source = WorkerLayerSource::new(&plane, &url, &project, SNAPSHOT, &cap, &manifest);
            let root = tempfile::tempdir().expect("cache directory");
            let cache = LayerCache::open(root.path()).await.expect("cache");
            let error = cache
                .assemble(manifest, &source)
                .await
                .expect_err("bad blob must not publish a tree");
            let LayerCacheError::Download { source, .. } = error else {
                panic!("{fault:?}: worker layer source did not reject the body: {error:?}");
            };
            let expected_digest_error = matches!(
                fault,
                Fault::IncorrectHeaderDigest | Fault::IncorrectBodyDigest
            );
            assert!(
                match plane_error(&source) {
                    DataPlaneError::DigestMismatch => expected_digest_error,
                    DataPlaneError::Protocol => !expected_digest_error,
                    _ => false,
                },
                "{fault:?}: {source:?}"
            );
            for dir in ["trees", "tmp"] {
                assert_empty(&root.path().join(dir));
            }
            store.assert_requests(protocol, &[(&blob_path(), &cap)]);
        }
    }

    fn plane_error(error: &io::Error) -> &DataPlaneError {
        error
            .get_ref()
            .and_then(|source| source.downcast_ref())
            .expect("data plane error")
    }

    fn assert_empty(dir: &Path) {
        assert!(
            std::fs::read_dir(dir)
                .expect("cache subdirectory")
                .next()
                .is_none()
        );
    }
}
