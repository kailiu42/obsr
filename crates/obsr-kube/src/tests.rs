use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
use serde_json::json;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{self, timeout};
use tokio_rustls::TlsAcceptor;

use super::{
    API_TIMEOUT, Client, Error, MAX_API_BYTES, METADATA_LIST, Method, PodLogs, StatusCode, decode,
};

const PATH: &str = "/api/v1/pods";
const FIRST_PAGE: &str = r#"{"kind":"PartialObjectMetadataList","metadata":{"continue":"next+/="},"items":[{"metadata":{"name":"first"}}]}"#;
const LAST_PAGE: &str =
    r#"{"kind":"PartialObjectMetadataList","items":[{"metadata":{"name":"second"}}]}"#;

struct Reply {
    status: &'static str,
    headers: String,
    body: String,
    tail: Option<(oneshot::Receiver<()>, &'static str)>,
}

impl Reply {
    fn json(body: impl Into<String>) -> Self {
        Self {
            status: "200 OK",
            headers: String::new(),
            body: body.into(),
            tail: None,
        }
    }

    fn split(first: &'static str, rest: &'static str) -> (Self, oneshot::Sender<()>) {
        let (release, wait) = oneshot::channel();
        let mut reply = Self::json(first);
        reply.tail = Some((wait, rest));
        (reply, release)
    }
}

struct Fixture {
    client: Client,
    server: JoinHandle<Vec<String>>,
    _root: TempDir,
}

impl Fixture {
    async fn start<const N: usize>(replies: [Reply; N]) -> Self {
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_key = KeyPair::generate().expect("generate loopback CA key");
        let ca_pem = ca.self_signed(&ca_key).expect("generate loopback CA").pem();
        let key = KeyPair::generate().expect("generate loopback server key");
        let cert = CertificateParams::new(vec!["127.0.0.1".into()])
            .expect("configure loopback certificate")
            .signed_by(&key, &Issuer::new(ca, ca_key))
            .expect("sign loopback certificate");
        #[expect(deprecated, reason = "Explicitly select the workspace's ring provider")]
        let provider = rustls::crypto::ring::default_provider();
        let tls = ServerConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .expect("configure TLS versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .expect("configure loopback certificate");
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind loopback HTTPS");
        let root = tempfile::tempdir().expect("create isolated token directory");
        let token_path = root.path().join("token");
        tokio::fs::write(&token_path, "first-token\n")
            .await
            .expect("write initial token");
        let client = Client::new(
            listener.local_addr().expect("get loopback HTTPS address"),
            "controller\n".into(),
            token_path,
            ca_pem.as_bytes(),
        )
        .expect("build Kubernetes HTTPS client");
        let server = tokio::spawn(async move {
            let mut requests = Vec::with_capacity(N);
            for reply in replies {
                let (stream, _) = listener.accept().await.expect("accept loopback connection");
                let mut request =
                    BufReader::new(acceptor.accept(stream).await.expect("accept loopback TLS"));
                let mut headers = String::new();
                while !headers.ends_with("\r\n\r\n") {
                    assert_ne!(
                        request.read_line(&mut headers).await.expect("read request"),
                        0,
                        "connection ended before request headers"
                    );
                }
                let body_len = headers
                    .lines()
                    .skip(1)
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("Content-Length"))
                    .map_or(0, |(_, length)| {
                        length.trim().parse().expect("parse request length")
                    });
                if body_len > 0 {
                    let mut body = vec![0; body_len];
                    request
                        .read_exact(&mut body)
                        .await
                        .expect("read request body");
                    headers.push_str(std::str::from_utf8(&body).expect("decode request body"));
                }
                requests.push(headers);
                let response_len =
                    reply.body.len() + reply.tail.as_ref().map_or(0, |(_, tail)| tail.len());
                let response = format!(
                    "HTTP/1.1 {}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{}\r\n",
                    reply.status, response_len, reply.headers
                );
                let stream = request.get_mut();
                stream
                    .write_all(response.as_bytes())
                    .await
                    .expect("write response headers");
                stream
                    .write_all(reply.body.as_bytes())
                    .await
                    .expect("write response body");
                stream.flush().await.expect("flush response");
                if let Some((wait, tail)) = reply.tail
                    && wait.await.is_ok()
                {
                    stream
                        .write_all(tail.as_bytes())
                        .await
                        .expect("write response tail");
                    stream.flush().await.expect("flush response tail");
                }
            }
            requests
        });
        Self {
            client,
            server,
            _root: root,
        }
    }

    async fn requests(self) -> Vec<String> {
        timeout(API_TIMEOUT, self.server)
            .await
            .expect("fixture received all expected requests")
            .expect("fixture served all requests")
    }
}

fn has_header(request: &str, name: &str, value: &str) -> bool {
    request.lines().skip(1).any(|line| {
        line.split_once(':')
            .is_some_and(|(key, actual)| key.eq_ignore_ascii_case(name) && actual.trim() == value)
    })
}

#[tokio::test]
async fn rejects_a_mismatched_namespace_before_reading_the_ca() {
    let root = tempfile::tempdir().expect("create isolated service account directory");
    tokio::fs::write(root.path().join("namespace"), "controller\n")
        .await
        .expect("write projected namespace");
    let address = ([192, 0, 2, 1], 443).into();
    for (expected, error) in [
        ("wrong", Error::InvalidConfig),
        ("controller", Error::Environment),
    ] {
        assert_eq!(
            Client::from_projected_account(address, root.path(), |namespace| namespace == expected)
                .await
                .expect_err("namespace rejected or CA missing"),
            error
        );
    }
}

#[tokio::test]
async fn rejects_invalid_api_addresses_before_reading_the_projection() {
    let root = tempfile::tempdir().expect("create empty service account directory");
    for address in [([127, 0, 0, 1], 443), ([192, 0, 2, 1], 0)] {
        assert_eq!(
            Client::from_projected_account(address.into(), root.path(), |_| true)
                .await
                .expect_err("reject invalid address without reading missing files"),
            Error::InvalidConfig
        );
    }
}

#[tokio::test]
async fn reads_rotated_token_on_the_next_request() {
    let fixture = Fixture::start([Reply::json("{}"), Reply::json("{}")]).await;
    fixture
        .client
        .get(PATH)
        .await
        .expect("fetch with initial token");

    let rotated = fixture.client.token_path.with_extension("rotated");
    tokio::fs::write(&rotated, "second-token\n")
        .await
        .expect("write rotated token");
    tokio::fs::rename(rotated, &fixture.client.token_path)
        .await
        .expect("replace projected token");
    fixture
        .client
        .get(PATH)
        .await
        .expect("fetch with rotated token");

    let requests = fixture.requests().await;
    assert!(has_header(
        &requests[0],
        "authorization",
        "Bearer first-token"
    ));
    assert!(has_header(
        &requests[1],
        "authorization",
        "Bearer second-token"
    ));
}

#[tokio::test]
async fn rejects_redirect_without_contacting_target() {
    let target = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind redirect target");
    target
        .set_nonblocking(true)
        .expect("set nonblocking target");
    let fixture = Fixture::start([Reply {
        status: "302 Found",
        headers: format!(
            "Location: https://{}/target\r\n",
            target.local_addr().expect("get redirect target address")
        ),
        body: String::new(),
        tail: None,
    }])
    .await;
    assert_eq!(
        fixture.client.get(PATH).await,
        Err(Error::Status(StatusCode::FOUND))
    );
    fixture.requests().await;
    assert_eq!(
        target
            .accept()
            .expect_err("no redirect target connection")
            .kind(),
        ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn rejects_valid_json_over_the_body_limit() {
    let mut body = String::with_capacity(MAX_API_BYTES + 1);
    body.push_str("{}");
    body.extend(std::iter::repeat_n(' ', MAX_API_BYTES - 1));
    let fixture = Fixture::start([Reply::json(body)]).await;
    assert_eq!(fixture.client.get(PATH).await, Err(Error::Response));
    fixture.requests().await;
}

#[tokio::test]
async fn json_body_retains_the_total_request_deadline() {
    let (reply, release) = Reply::split("{", "}");
    let fixture = Fixture::start([reply]).await;
    let response = fixture
        .client
        .request(Method::GET, PATH, &[], None, None)
        .await
        .expect("open JSON response while its body is incomplete");

    elapse_api_deadline().await;
    assert_eq!(
        timeout(API_TIMEOUT, decode(response))
            .await
            .expect("JSON response reaches its own deadline"),
        Err(Error::Response)
    );
    drop(release);
    fixture.requests().await;
}

#[tokio::test]
async fn sends_a_merge_patch_with_the_patch_media_type() {
    let fixture = Fixture::start([Reply::json(r#"{"metadata":{"name":"worker"}}"#)]).await;
    let patch = json!({"metadata":{"annotations":{"obsr.build/finished":null}}});
    let updated = fixture
        .client
        .merge_patch("/apis/batch/v1/namespaces/controller/jobs/worker", &patch)
        .await
        .expect("apply merge patch");
    assert_eq!(updated, json!({"metadata":{"name":"worker"}}));

    let requests = fixture.requests().await;
    let (head, body) = requests[0]
        .split_once("\r\n\r\n")
        .expect("separate patch headers and body");
    assert!(
        head.starts_with("PATCH /apis/batch/v1/namespaces/controller/jobs/worker HTTP/1.1\r\n")
    );
    assert!(has_header(
        head,
        "content-type",
        "application/merge-patch+json"
    ));
    assert!(has_header(head, "authorization", "Bearer first-token"));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(body).expect("decode transmitted patch"),
        patch
    );
}

#[tokio::test]
async fn follows_pod_logs_incrementally_beyond_the_json_deadline() {
    let (reply, release) = Reply::split("started\n", "finished\n");
    let fixture = Fixture::start([reply]).await;
    let mut logs = timeout(
        API_TIMEOUT,
        fixture
            .client
            .follow_pod_logs("controller", "worker", "build"),
    )
    .await
    .expect("open logs before the server sends the whole body")
    .expect("follow pod logs");
    read_log_bytes(&mut logs, b"started\n").await;

    elapse_api_deadline().await;
    release.send(()).expect("release remaining logs");
    read_log_bytes(&mut logs, b"finished\n").await;
    assert!(
        timeout(API_TIMEOUT, logs.chunk())
            .await
            .expect("logs end")
            .expect("read EOF")
            .is_none()
    );
    let requests = fixture.requests().await;
    assert!(requests[0].starts_with(
        "GET /api/v1/namespaces/controller/pods/worker/log?container=build&follow=true HTTP/1.1\r\n"
    ));
    assert!(has_header(
        &requests[0],
        "authorization",
        "Bearer first-token"
    ));
}

#[tokio::test]
async fn snapshots_pod_logs_without_following() {
    let fixture = Fixture::start([Reply::json("finished\n")]).await;
    let mut logs = fixture
        .client
        .snapshot_pod_logs("controller", "worker", "transfer")
        .await
        .expect("open pod log snapshot");
    read_log_bytes(&mut logs, b"finished\n").await;
    let requests = fixture.requests().await;
    assert!(requests[0].starts_with(
        "GET /api/v1/namespaces/controller/pods/worker/log?container=transfer&follow=false HTTP/1.1\r\n"
    ));
}

#[tokio::test]
async fn pod_logs_return_status_without_reading_or_exposing_the_error_body() {
    let (mut reply, release) = Reply::split("untrusted error details", "\n");
    reply.status = "403 Forbidden";
    let fixture = Fixture::start([reply]).await;
    let error = timeout(
        API_TIMEOUT,
        fixture
            .client
            .follow_pod_logs("controller", "worker", "build"),
    )
    .await
    .expect("reject status before reading its incomplete body")
    .expect_err("reject non-success response");
    assert_eq!(error, Error::Status(StatusCode::FORBIDDEN));
    assert_eq!(
        error.to_string(),
        "Kubernetes API returned HTTP 403 Forbidden"
    );
    drop(release);
    fixture.requests().await;
}

async fn elapse_api_deadline() {
    time::pause();
    time::sleep(API_TIMEOUT + Duration::from_secs(1)).await;
    time::resume();
}

async fn read_log_bytes(logs: &mut PodLogs, mut expected: &[u8]) {
    timeout(API_TIMEOUT, async {
        while !expected.is_empty() {
            let chunk = logs
                .chunk()
                .await
                .expect("read log chunk")
                .expect("more log bytes");
            let bytes = chunk.as_ref();
            assert!(
                expected.starts_with(bytes),
                "unexpected log bytes: {bytes:?}"
            );
            expected = &expected[bytes.len()..];
        }
    })
    .await
    .expect("read available log bytes without waiting for the rest of the stream");
}

#[tokio::test]
async fn lists_pages_with_the_original_filter_and_encoded_continuation() {
    let fixture = Fixture::start([Reply::json(FIRST_PAGE), Reply::json(LAST_PAGE)]).await;
    let items = fixture
        .client
        .list(
            PATH,
            &[("labelSelector", "app=runner")],
            Some(METADATA_LIST),
        )
        .await
        .expect("read both metadata pages");
    assert_eq!(
        items,
        [
            json!({"metadata": {"name": "first"}}),
            json!({"metadata": {"name": "second"}})
        ]
    );

    let requests = fixture.requests().await;
    assert!(
        requests[0]
            .starts_with("GET /api/v1/pods?labelSelector=app%3Drunner&limit=100 HTTP/1.1\r\n")
    );
    assert!(requests[1].starts_with(
        "GET /api/v1/pods?labelSelector=app%3Drunner&limit=100&continue=next%2B%2F%3D HTTP/1.1\r\n"
    ));
    assert!(
        requests
            .iter()
            .all(|request| has_header(request, "accept", METADATA_LIST))
    );
}

#[tokio::test]
async fn rejects_repeated_continuation() {
    let fixture = Fixture::start([Reply::json(FIRST_PAGE), Reply::json(FIRST_PAGE)]).await;
    assert_eq!(
        fixture.client.list(PATH, &[], Some(METADATA_LIST)).await,
        Err(Error::Response)
    );
    fixture.requests().await;
}

#[tokio::test]
async fn rejects_full_objects_when_metadata_is_requested() {
    let fixture = Fixture::start([Reply::json(r#"{"kind":"PodList","items":[]}"#)]).await;
    assert_eq!(
        fixture.client.list(PATH, &[], Some(METADATA_LIST)).await,
        Err(Error::UnexpectedKind)
    );
    fixture.requests().await;
}
