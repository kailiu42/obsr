#![cfg(feature = "testing")]

use std::collections::BTreeMap;

use obsr_backend::testing::TestBuildInfoServer;
use obsr_backend::{
    BackendErrorKind, BuildInfoRequest, BuildInfoService, BuildInfoSubject,
    MAX_BUILDINFO_UPLOAD_BYTES,
};
use obsr_model::types::Prpa;
use obsr_model::xml::buildinfo::{BuildDependency, BuildInfo};
use tokio::sync::mpsc;
use tonic::{Code, Status};

fn target(arch: &str) -> Prpa {
    format!("Example:Testing/standard/{arch}")
        .parse()
        .expect("valid target")
}

fn package() -> BuildInfoSubject {
    BuildInfoSubject::Package("example:tools".parse().expect("valid package flavor"))
}

fn facade(server: &TestBuildInfoServer) -> BuildInfoService {
    BuildInfoService::new(
        BTreeMap::from([("x86_64".into(), server.endpoint().clone())]),
        server.token_path(),
    )
    .expect("configure test scheduler")
}

#[tokio::test]
async fn routes_each_arch_and_preserves_get_and_post_inputs() {
    let (x86_tx, mut x86_rx) = mpsc::unbounded_channel();
    let x86 = TestBuildInfoServer::start(move |call| {
        x86_tx.send(call).expect("test is receiving x86 calls");
        let mut info = BuildInfo::default();
        info.error = Some("excluded".into());
        Ok(info)
    })
    .await
    .expect("start x86 scheduler");
    let (arm_tx, mut arm_rx) = mpsc::unbounded_channel();
    let arm = TestBuildInfoServer::start(move |call| {
        arm_tx.send(call).expect("test is receiving ARM calls");
        Ok(BuildInfo::default())
    })
    .await
    .expect("start ARM scheduler");
    let service = BuildInfoService::new(
        BTreeMap::from([
            ("x86_64".into(), x86.endpoint().clone()),
            ("aarch64".into(), arm.endpoint().clone()),
        ]),
        x86.token_path(),
    )
    .expect("configure both test schedulers");

    let prpa = target("x86_64");
    let info = service
        .buildinfo(&prpa, package(), BuildInfoRequest::default())
        .await
        .expect("calculation errors are returned as buildinfo");
    assert_eq!(info.error.as_deref(), Some("excluded"));
    let get = x86_rx.try_recv().expect("GET reached the x86 scheduler");
    assert_eq!(get.prpa, prpa);
    assert_eq!(get.subject, package());
    assert_eq!(get.upload, None);

    let prpa = target("aarch64");
    let subject = BuildInfoSubject::Repository {
        flavor: Some("tools".into()),
    };
    let mut request = BuildInfoRequest::default();
    request.add = vec!["make".into(), "gcc".into()];
    request.internal = true;
    request.debug = true;
    request.upload = Some(b"Name: example\n".to_vec());
    service
        .buildinfo(&prpa, subject.clone(), request)
        .await
        .expect("POST returned buildinfo");
    let post = arm_rx.try_recv().expect("POST reached the ARM scheduler");
    assert_eq!(post.prpa, prpa);
    assert_eq!(post.subject, subject);
    assert_eq!(post.add, ["make", "gcc"]);
    assert!(post.internal);
    assert!(post.debug);
    assert_eq!(post.upload.as_deref(), Some(b"Name: example\n".as_slice()));

    let mut request = BuildInfoRequest::default();
    request.upload = Some(Vec::new());
    let subject = BuildInfoSubject::Repository { flavor: None };
    service
        .buildinfo(&prpa, subject.clone(), request)
        .await
        .expect("an empty POST body is still an upload");
    let post = arm_rx
        .try_recv()
        .expect("second POST reached the ARM scheduler");
    assert_eq!(post.subject, subject);
    assert_eq!(post.upload, Some(Vec::new()));
}

#[tokio::test]
async fn detail_exposes_only_scheduler_invalid_input_messages() {
    for (code, expected) in [
        (Code::InvalidArgument, BackendErrorKind::InvalidInput),
        (Code::NotFound, BackendErrorKind::NotFound),
        (Code::Unavailable, BackendErrorKind::Unavailable),
        (Code::DeadlineExceeded, BackendErrorKind::Unavailable),
        (Code::ResourceExhausted, BackendErrorKind::Unavailable),
        (Code::PermissionDenied, BackendErrorKind::Internal),
        (Code::Internal, BackendErrorKind::Internal),
    ] {
        let detail = "source service failed";
        let server = TestBuildInfoServer::start(move |_| Err(Status::new(code, detail)))
            .await
            .expect("start test scheduler");
        let result = facade(&server)
            .buildinfo(&target("x86_64"), package(), BuildInfoRequest::default())
            .await
            .expect_err("scheduler rejected the request");
        assert_eq!(result.kind(), expected, "{code:?}");
        assert_eq!(
            result.detail(),
            (code == Code::InvalidArgument).then_some(detail),
            "{code:?}"
        );
    }
}

#[tokio::test]
async fn preserves_dependency_header_checksums_with_and_without_uploads() {
    let mut expected = BuildInfo::default();
    for (name, checksum, preinstall) in [
        (
            Some("example"),
            Some("0123456789abcdef0123456789abcdef"),
            Some(true),
        ),
        (
            Some("container:base"),
            Some("fedcba9876543210fedcba9876543210"),
            None,
        ),
        (Some("extra"), None, Some(true)),
        (Some("container:extra"), None, None),
        (None, Some("abcdef0123456789abcdef0123456789"), None),
    ] {
        let mut dep = BuildDependency::default();
        dep.name = name.map(str::to_owned);
        dep.hdrmd5 = checksum.map(|value| value.parse().expect("valid header checksum"));
        dep.preinstall = preinstall;
        expected.build_dependencies.push(dep);
    }
    let response = expected.clone();
    let server = TestBuildInfoServer::start(move |_| Ok(response.clone()))
        .await
        .expect("start test scheduler");
    let service = facade(&server);
    let prpa = target("x86_64");

    for upload in [None, Some(b"Name: example\n".as_slice())] {
        let mut request = BuildInfoRequest::default();
        request.upload = upload.map(<[u8]>::to_vec);
        let actual = service
            .buildinfo(&prpa, package(), request)
            .await
            .expect("scheduler returned buildinfo");
        assert_eq!(actual, expected, "upload: {}", upload.is_some());
    }
}

#[tokio::test]
async fn rejects_an_oversized_upload_before_the_rpc() {
    let (sent, mut received) = mpsc::unbounded_channel();
    let server = TestBuildInfoServer::start(move |call| {
        sent.send(call.upload.map(|body| body.len()))
            .expect("test is receiving uploads");
        Ok(BuildInfo::default())
    })
    .await
    .expect("start test scheduler");
    let service = facade(&server);
    let prpa = target("x86_64");
    let mut request = BuildInfoRequest::default();
    request.upload = Some(vec![b'x'; MAX_BUILDINFO_UPLOAD_BYTES]);
    service
        .buildinfo(&prpa, package(), request)
        .await
        .expect("upload exactly at the limit succeeds");
    assert_eq!(
        received.try_recv().expect("the upload reached the server"),
        Some(MAX_BUILDINFO_UPLOAD_BYTES)
    );

    let mut request = BuildInfoRequest::default();
    request.upload = Some(vec![b'x'; MAX_BUILDINFO_UPLOAD_BYTES + 1]);
    let error = service
        .buildinfo(&prpa, package(), request)
        .await
        .expect_err("oversize upload must fail locally");
    assert_eq!(error.kind(), BackendErrorKind::PayloadTooLarge);
    assert!(received.try_recv().is_err());
}

#[tokio::test]
async fn an_unconfigured_architecture_is_unavailable() {
    let server = TestBuildInfoServer::start(|_| Ok(BuildInfo::default()))
        .await
        .expect("start test scheduler");
    let error = facade(&server)
        .buildinfo(&target("aarch64"), package(), BuildInfoRequest::default())
        .await
        .expect_err("requests must not fall back to a different architecture");
    assert_eq!(error.kind(), BackendErrorKind::Unavailable);
}
