mod support;

use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::header;
use axum::http::{Method, StatusCode};
use md5::Md5;
use obsr_proto::capability::CapabilityToken;
use obsr_proto::dataplane::{UPLOAD_CONTENT_TYPE, UPLOAD_OFFSET};
use obsr_proto::worker::v1::{BeginUploadResponse, ResultFile, SourceInput};
use obsr_storage_client::worker::{
    ConflictKind, DataPlaneError, InputFile, RetryPolicy, TrustedOrigins, UploadTarget,
    UploadedFile, WorkerDataPlane,
};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tokio::sync::watch;

use support::Protocol;
use support::fake::{
    FakeStore, GetFault, Patch, RESULT_NAME, SOURCE_PATH, Seen, Step, Token, UPLOAD_PATH,
};

const DATA: &[u8] = b"abcdefghijkl";
const CHANGED: &[u8] = b"ABCDEFGHIJKL";
const ETAG: &str = "\"original\"";
const NEW_ETAG: &str = "\"changed\"";
const CUT: usize = 3;
const MAX_RETRY_AFTER: Duration = Duration::from_millis(75);

struct Fixture {
    protocol: Protocol,
    store: FakeStore,
    dir: TempDir,
    client: WorkerDataPlane,
}

impl Fixture {
    async fn start(
        protocol: Protocol,
        steps: impl IntoIterator<Item = Step>,
        staged: Option<&[u8]>,
    ) -> Self {
        let store = FakeStore::start(protocol, steps, staged).await;
        let client = Self::client_for(&store, [store.origin()]);
        Self {
            protocol,
            store,
            dir: tempfile::tempdir().expect("fixture directory"),
            client,
        }
    }

    fn client_for(store: &FakeStore, origins: impl IntoIterator<Item = String>) -> WorkerDataPlane {
        WorkerDataPlane::builder(TrustedOrigins::new(origins).expect("fixture origins"))
            .ca_pem(store.ca_pem.as_bytes())
            .connect_timeout(Duration::from_millis(750))
            .read_timeout(Duration::from_millis(750))
            .request_timeout(Duration::from_millis(250))
            .retry(RetryPolicy {
                max_stalled_attempts: 2,
                initial_backoff: Duration::ZERO,
                max_backoff: Duration::ZERO,
                max_retry_after: MAX_RETRY_AFTER,
            })
            .build()
            .expect("fixture worker client")
    }

    fn input(&self) -> InputFile {
        source_input(&self.store.origin())
    }

    fn requests(&self) -> Vec<Seen> {
        self.store.requests(self.protocol)
    }

    fn target(&self, expires_at: u64) -> UploadTarget {
        self.client
            .upload_target(&BeginUploadResponse {
                upload_url: format!("{}{UPLOAD_PATH}", self.store.origin()),
                max_chunk_bytes: 4,
                expires_at,
            })
            .expect("accept fixture upload target")
    }

    async fn upload(&self, bytes: &[u8]) -> Result<UploadedFile, DataPlaneError> {
        let src = self.dir.path().join("result");
        fs::write(&src, bytes).expect("prepare upload source");
        self.client
            .upload_file(
                &self.target(future_expiry()),
                RESULT_NAME,
                &Token::Valid.issue(),
                &src,
            )
            .await
    }
}

fn source_input(origin: &str) -> InputFile {
    InputFile::try_from(&SourceInput {
        url: format!("{origin}{SOURCE_PATH}"),
        sha256: sha256(DATA),
        size: DATA.len() as u64,
        ..SourceInput::default()
    })
    .expect("valid source manifest")
}

fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(text, "{byte:02x}").expect("format digest in memory");
    }
    text
}

fn future_expiry() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("valid clock")
        .as_secs()
        + 3600
}

fn assert_download(path: &Path) {
    assert_eq!(fs::read(path).expect("downloaded bytes"), DATA);
}

fn assert_get(seen: &Seen, resume: Option<(usize, &str)>) {
    assert_eq!(seen.method, Method::GET);
    assert_eq!(seen.path, SOURCE_PATH);
    assert_eq!(seen.headers[header::ACCEPT_ENCODING], "identity");
    if let Some((offset, etag)) = resume {
        assert_eq!(seen.headers[header::RANGE], format!("bytes={offset}-"));
        assert_eq!(seen.headers[header::IF_RANGE], etag);
    } else {
        assert!(!seen.headers.contains_key(header::RANGE));
        assert!(!seen.headers.contains_key(header::IF_RANGE));
    }
}

fn cut(data: &'static [u8], etag: &'static str) -> Step {
    Step::Get {
        data,
        etag,
        fault: GetFault::CutAfter(CUT),
    }
}

#[tokio::test]
async fn invalid_capability_and_wrong_source_grant_are_not_retried() {
    for protocol in Protocol::ALL {
        let fixture = Fixture::start(protocol, [], None).await;
        let dest = fixture.dir.path().join("input");
        let unknown = Token::UnknownKey.issue();
        let error = fixture
            .client
            .download(&fixture.input(), &unknown, &dest)
            .await
            .expect_err("unknown signing key must be rejected");
        assert!(matches!(error, DataPlaneError::Unauthorized), "{error:?}");
        assert!(!error.is_retryable());
        let requests = fixture.requests();
        let [request] = requests.as_slice() else {
            panic!("an unchanged unauthorized capability was retried: {requests:?}");
        };
        assert!(request.bearer_is(&unknown));

        let wrong_grant = Token::WrongGrant.issue();
        let error = fixture
            .client
            .download(&fixture.input(), &wrong_grant, &dest)
            .await
            .expect_err("a grant for another source revision must be rejected");
        assert!(matches!(error, DataPlaneError::Forbidden), "{error:?}");
        assert!(!error.is_retryable());
        let requests = fixture.requests();
        let [request] = requests.as_slice() else {
            panic!("a forbidden read was retried: {requests:?}");
        };
        assert!(request.bearer_is(&wrong_grant));
    }
}

#[tokio::test]
async fn expired_capability_uses_the_rotated_watch_value_on_401() {
    for protocol in Protocol::ALL {
        let fixture = Fixture::start(protocol, [Step::get(DATA, ETAG)], None).await;
        let expired = Token::Expired.issue();
        let fresh = Token::Valid.issue();
        let (sender, receiver) = watch::channel(expired.clone());
        fixture.store.rotate_on_expiry(sender, fresh.clone());
        let dest = fixture.dir.path().join("input");

        let result = fixture
            .client
            .download(&fixture.input(), &receiver, &dest)
            .await
            .expect("use rotated capability after 401");
        assert_download(&dest);
        assert_eq!(result.requests, 2);
        let requests = fixture.requests();
        let [first, second] = requests.as_slice() else {
            panic!("expected one request with each capability: {requests:?}");
        };
        assert!(first.bearer_is(&expired));
        assert!(second.bearer_is(&fresh));
    }
}

#[tokio::test]
async fn untrusted_origin_cannot_touch_destination_or_request_credentials() {
    for protocol in Protocol::ALL {
        let fixture = Fixture::start(protocol, [], None).await;
        let dest = fixture.dir.path().join("input");
        fs::write(&dest, b"leave intact").expect("existing destination");
        let input = source_input(&fixture.store.alternate_origin());
        let capability =
            || -> CapabilityToken { panic!("untrusted origin requested a capability") };

        let error = fixture
            .client
            .download(&input, &capability, &dest)
            .await
            .expect_err("reject untrusted origin before transfer");
        assert!(matches!(error, DataPlaneError::UntrustedUrl), "{error:?}");
        assert_eq!(
            fs::read(dest).expect("existing destination"),
            b"leave intact"
        );
        assert!(
            fixture.requests().is_empty(),
            "untrusted origin received a request"
        );
    }
}

#[tokio::test]
async fn cross_origin_307_never_reaches_the_redirect_target() {
    for protocol in Protocol::ALL {
        let fixture = Fixture::start(protocol, [Step::Redirect], None).await;
        // A redirect must not be followed even if both origins are trusted.
        let client = Fixture::client_for(
            &fixture.store,
            [fixture.store.origin(), fixture.store.alternate_origin()],
        );
        let token = Token::Valid.issue();
        let error = client
            .download(&fixture.input(), &token, &fixture.dir.path().join("input"))
            .await
            .expect_err("do not follow temporary redirect");
        assert!(
            matches!(
                error,
                DataPlaneError::Status {
                    status: StatusCode::TEMPORARY_REDIRECT,
                    ..
                }
            ),
            "{error:?}"
        );
        assert!(!error.is_retryable());
        let requests = fixture.requests();
        let [original] = requests.as_slice() else {
            panic!("redirect target received a request: {requests:?}");
        };
        assert!(original.bearer_is(&token));
    }
}

#[tokio::test]
async fn interrupted_source_blob_resumes_with_range_and_if_range() {
    for protocol in Protocol::ALL {
        let fixture =
            Fixture::start(protocol, [cut(DATA, ETAG), Step::get(DATA, ETAG)], None).await;
        let dest = fixture.dir.path().join("input");
        let result = fixture
            .client
            .download(&fixture.input(), &Token::Valid.issue(), &dest)
            .await
            .expect("resume interrupted source blob");
        assert_download(&dest);
        assert_eq!(result.size, DATA.len() as u64);
        assert_eq!(result.sha256, sha256(DATA));
        assert_eq!(result.requests, 2);
        assert_eq!(result.resumed, 1);
        assert_eq!(result.restarted, 0);
        let requests = fixture.requests();
        assert_eq!(requests.len(), 2);
        assert_get(&requests[0], None);
        assert_get(&requests[1], Some((CUT, ETAG)));
    }
}

#[tokio::test]
async fn if_range_miss_cannot_accept_a_different_representation() {
    for protocol in Protocol::ALL {
        let fixture = Fixture::start(
            protocol,
            [
                cut(DATA, ETAG),
                Step::Get {
                    data: CHANGED,
                    etag: NEW_ETAG,
                    fault: GetFault::NoReprDigest,
                },
            ],
            None,
        )
        .await;
        let error = fixture
            .client
            .download(
                &fixture.input(),
                &Token::Valid.issue(),
                &fixture.dir.path().join("input"),
            )
            .await
            .expect_err("a full replacement still must match the manifest SHA-256");
        assert!(matches!(error, DataPlaneError::DigestMismatch), "{error:?}");
        let requests = fixture.requests();
        assert_eq!(requests.len(), 2);
        assert_get(&requests[1], Some((CUT, ETAG)));
    }
}

#[tokio::test]
async fn ignored_range_restarts_file_and_hash_even_with_the_same_etag() {
    for protocol in Protocol::ALL {
        let fixture = Fixture::start(
            protocol,
            [
                cut(DATA, ETAG),
                Step::Get {
                    data: DATA,
                    etag: ETAG,
                    fault: GetFault::IgnoreRange,
                },
            ],
            None,
        )
        .await;
        let dest = fixture.dir.path().join("input");
        let result = fixture
            .client
            .download(&fixture.input(), &Token::Valid.issue(), &dest)
            .await
            .expect("accept a full representation when Range is ignored");
        assert_download(&dest);
        assert_eq!((result.restarted, result.resumed), (1, 0));
        let requests = fixture.requests();
        assert_eq!(requests.len(), 2);
        assert_get(&requests[1], Some((CUT, ETAG)));
    }
}

#[tokio::test]
async fn repeatedly_changing_etags_exhaust_the_restart_limit() {
    for protocol in Protocol::ALL {
        let etags = [ETAG, NEW_ETAG, ETAG, NEW_ETAG, ETAG];
        let fixture = Fixture::start(protocol, etags.map(|etag| cut(DATA, etag)), None).await;
        let error = fixture
            .client
            .download(
                &fixture.input(),
                &Token::Valid.issue(),
                &fixture.dir.path().join("input"),
            )
            .await
            .expect_err("three restarts cannot stabilize this transfer");
        assert!(matches!(error, DataPlaneError::Unstable), "{error:?}");
        assert!(error.is_retryable());
        let requests = fixture.requests();
        assert_eq!(requests.len(), etags.len());
        assert_get(&requests[0], None);
        for (request, etag) in requests[1..].iter().zip(etags) {
            assert_get(request, Some((CUT, etag)));
        }
    }
}

#[tokio::test]
async fn manifest_digest_is_checked_without_repr_digest() {
    for protocol in Protocol::ALL {
        let fixture = Fixture::start(
            protocol,
            [Step::Get {
                data: CHANGED,
                etag: ETAG,
                fault: GetFault::NoReprDigest,
            }],
            None,
        )
        .await;
        let error = fixture
            .client
            .download(
                &fixture.input(),
                &Token::Valid.issue(),
                &fixture.dir.path().join("input"),
            )
            .await
            .expect_err("a correctly framed body is not sufficient");
        assert!(matches!(error, DataPlaneError::DigestMismatch), "{error:?}");
        assert!(!error.is_retryable());
        assert_eq!(fixture.requests().len(), 1);
    }
}

#[tokio::test]
async fn wrong_repr_digest_is_rejected_before_body_io() {
    for protocol in Protocol::ALL {
        let fixture = Fixture::start(
            protocol,
            [Step::Get {
                data: DATA,
                etag: ETAG,
                fault: GetFault::WrongReprDigest,
            }],
            None,
        )
        .await;
        let dest = fixture.dir.path().join("input");
        let error = fixture
            .client
            .download(&fixture.input(), &Token::Valid.issue(), &dest)
            .await
            .expect_err("bad representation digest must fail before reading the stalled body");
        assert!(matches!(error, DataPlaneError::DigestMismatch), "{error:?}");
        assert_eq!(fs::metadata(dest).expect("destination metadata").len(), 0);
        assert_eq!(fixture.requests().len(), 1);
    }
}

#[tokio::test]
async fn excess_partial_body_bytes_are_never_written_past_manifest_size() {
    for protocol in Protocol::ALL {
        let fixture = Fixture::start(
            protocol,
            [
                cut(DATA, ETAG),
                Step::Get {
                    data: DATA,
                    etag: ETAG,
                    fault: GetFault::ExtraByte,
                },
            ],
            None,
        )
        .await;
        let dest = fixture.dir.path().join("input");
        let error = fixture
            .client
            .download(&fixture.input(), &Token::Valid.issue(), &dest)
            .await
            .expect_err("range body exceeds the manifest size");
        assert!(matches!(error, DataPlaneError::Protocol), "{error:?}");
        let size = fs::metadata(dest).expect("destination metadata").len();
        assert!(size <= DATA.len() as u64, "oversize destination: {size}");
        let requests = fixture.requests();
        assert_eq!(requests.len(), 2);
        assert_get(&requests[1], Some((CUT, ETAG)));
    }
}

#[tokio::test]
async fn unavailable_storage_honors_retry_after_then_downloads() {
    for protocol in Protocol::ALL {
        let fixture =
            Fixture::start(protocol, [Step::RetryAfter, Step::get(DATA, ETAG)], None).await;
        let dest = fixture.dir.path().join("input");
        let result = fixture
            .client
            .download(&fixture.input(), &Token::Valid.issue(), &dest)
            .await
            .expect("retry after temporary storage failure");
        assert_download(&dest);
        assert_eq!(result.requests, 2);
        let requests = fixture.requests();
        let [first, second] = requests.as_slice() else {
            panic!("expected exactly one retry after 503: {requests:?}");
        };
        assert!(
            second.at.duration_since(first.at) >= MAX_RETRY_AFTER,
            "503 Retry-After was ignored"
        );
        assert_get(second, None);
    }
}

fn assert_upload(result: &UploadedFile, fixture: &Fixture, expected: &[u8]) {
    fixture.store.assert_staged(expected);
    assert_eq!(
        ResultFile::from(result),
        ResultFile {
            name: RESULT_NAME.into(),
            size: expected.len() as u64,
            sha256: sha256(expected),
            md5: hex(&Md5::digest(expected)),
        }
    );
}

fn assert_upload_requests(requests: &[Seen], offsets: &[Option<usize>]) {
    assert_eq!(requests.len(), offsets.len(), "{requests:?}");
    for (request, offset) in requests.iter().zip(offsets) {
        assert_eq!(request.path, format!("{UPLOAD_PATH}/{RESULT_NAME}"));
        if let Some(offset) = offset {
            assert_eq!(request.method, Method::PATCH);
            assert_eq!(request.headers[UPLOAD_OFFSET], offset.to_string());
            assert_eq!(request.headers[header::CONTENT_TYPE], UPLOAD_CONTENT_TYPE);
        } else {
            assert_eq!(request.method, Method::HEAD);
            assert!(!request.headers.contains_key(UPLOAD_OFFSET));
        }
    }
}

#[tokio::test]
async fn patch_timeout_after_retaining_prefix_reconciles_with_head() {
    for protocol in Protocol::ALL {
        let fixture = Fixture::start(
            protocol,
            [
                Step::Head,
                Step::Patch(Patch::StallAfter(2)),
                Step::Head,
                Step::Patch(Patch::Accept),
                Step::Patch(Patch::Accept),
                Step::Patch(Patch::Accept),
            ],
            None,
        )
        .await;
        let result = fixture
            .upload(DATA)
            .await
            .expect("resume after PATCH timeout");
        assert_upload(&result, &fixture, DATA);
        assert_eq!(result.requests, 6);
        assert_eq!(result.bytes_sent, DATA.len() as u64 + 2);
        assert_upload_requests(
            &fixture.requests(),
            &[None, Some(0), None, Some(2), Some(6), Some(10)],
        );
    }
}

#[tokio::test]
async fn offset_mismatch_409_reconciles_with_the_returned_offset() {
    for protocol in Protocol::ALL {
        let fixture = Fixture::start(
            protocol,
            [
                Step::Head,
                Step::Patch(Patch::ConcurrentPrefix(&DATA[..6])),
                Step::Patch(Patch::Accept),
                Step::Patch(Patch::Accept),
            ],
            None,
        )
        .await;
        let result = fixture.upload(DATA).await.expect("correct offset from 409");
        assert_upload(&result, &fixture, DATA);
        assert_upload_requests(&fixture.requests(), &[None, Some(0), Some(6), Some(10)]);
    }
}

#[tokio::test]
async fn absent_empty_upload_is_created_with_one_empty_patch() {
    for protocol in Protocol::ALL {
        let fixture =
            Fixture::start(protocol, [Step::Head, Step::Patch(Patch::Accept)], None).await;
        let result = fixture.upload(b"").await.expect("create empty staged file");
        assert_upload(&result, &fixture, b"");
        assert_eq!(result.bytes_sent, 0);
        assert_upload_requests(&fixture.requests(), &[None, Some(0)]);
    }
}

#[tokio::test]
async fn complete_staged_upload_returns_digests_without_patch() {
    for protocol in Protocol::ALL {
        for bytes in [b"".as_slice(), DATA] {
            let fixture = Fixture::start(protocol, [Step::Head], Some(bytes)).await;
            let result = fixture.upload(bytes).await.expect("file is already staged");
            assert_upload(&result, &fixture, bytes);
            assert_eq!(result.bytes_sent, 0);
            assert_upload_requests(&fixture.requests(), &[None]);
        }
    }
}

#[tokio::test]
async fn head_offset_past_local_size_cannot_start_a_patch() {
    for protocol in Protocol::ALL {
        let fixture = Fixture::start(protocol, [Step::Head], Some(DATA)).await;
        let error = fixture
            .upload(&DATA[..4])
            .await
            .expect_err("remote offset exceeds the local file length");
        assert!(matches!(error, DataPlaneError::Protocol), "{error:?}");
        assert_upload_requests(&fixture.requests(), &[None]);
    }
}

#[tokio::test]
async fn upload_fencing_and_size_limits_fail_without_retry() {
    for protocol in Protocol::ALL {
        for (patch, expected) in [
            (
                Patch::Fenced,
                DataPlaneError::Conflict(ConflictKind::Fenced),
            ),
            (Patch::TooLarge, DataPlaneError::TooLarge),
        ] {
            let fixture = Fixture::start(protocol, [Step::Head, Step::Patch(patch)], None).await;
            let error = fixture
                .upload(DATA)
                .await
                .expect_err("PATCH rejected by storage");
            assert!(
                matches!(
                    (&error, expected),
                    (
                        DataPlaneError::Conflict(ConflictKind::Fenced),
                        DataPlaneError::Conflict(ConflictKind::Fenced)
                    ) | (DataPlaneError::TooLarge, DataPlaneError::TooLarge)
                ),
                "{error:?}"
            );
            assert!(!error.is_retryable());
            assert_upload_requests(&fixture.requests(), &[None, Some(0)]);
        }
    }
}

#[tokio::test]
async fn invalid_result_name_and_expired_upload_fail_before_network() {
    for protocol in Protocol::ALL {
        let fixture = Fixture::start(protocol, [], None).await;
        let src = fixture.dir.path().join("result");
        fs::write(&src, DATA).expect("prepare upload source");
        let token = Token::Valid.issue();
        let error = fixture
            .client
            .upload_file(&fixture.target(future_expiry()), "../escape", &token, &src)
            .await
            .expect_err("reject invalid result name");
        assert!(matches!(error, DataPlaneError::InvalidName), "{error:?}");
        let error = fixture
            .client
            .upload_file(&fixture.target(1), RESULT_NAME, &token, &src)
            .await
            .expect_err("reject upload expired beyond clock skew");
        assert!(matches!(error, DataPlaneError::UploadExpired), "{error:?}");
        assert!(
            fixture.requests().is_empty(),
            "failed preflight contacted storage"
        );
    }
}
