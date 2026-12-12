#[path = "support/repository_uploads.rs"]
mod repository_uploads;
#[path = "support/source.rs"]
pub mod support;

use std::{io, sync::Arc, time::Duration};

use axum::{
    body::{Body, Bytes},
    http::{Method, StatusCode, header},
};
use obsr_backend::{Backend, BackendErrorKind, RepositoryUploadOptions};
use repository_uploads::{FakeRepositoryUploads, Write};
use serde_json::json;
use support::{ADMIN, ALICE, BOB, SourceApi, XML_BODY_LIMIT};
use tokio::{sync::mpsc, time::timeout};
use tokio_stream::wrappers::ReceiverStream;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_bytes, header as has_header, method, path, query_param},
};

const TARGET: &str = "Core/standard/x86_64";
const RPM: &str = "/build/Core/standard/x86_64/_repository/a.rpm";
const ARCHIVE: &str = "/build/Core/standard/x86_64/_repository/set.cpio?wipe=1&ignoreolder=1";
const PACKAGE: &str = "/build/Core/standard/x86_64/app:debug/a.rpm";

async fn project(api: &SourceApi) {
    api.call(Method::GET, "/source", Some(ALICE), "")
        .await
        .assert_api_xml(StatusCode::OK, "directory.xsd");
    api.call(Method::PUT, "/source/Core/_meta", Some(ADMIN),
        r#"<project><person userid="alice" role="maintainer"/><repository name="standard"><arch>x86_64</arch></repository></project>"#)
        .await.assert_ok();
}

async fn fixture() -> (SourceApi, Arc<FakeRepositoryUploads>) {
    let fake = Arc::new(FakeRepositoryUploads::default());
    let api = SourceApi::configured(None, |api, _| api.with_repository_uploads(fake.clone())).await;
    project(&api).await;
    (api, fake)
}

#[tokio::test]
async fn admin_imports_binaries_and_maintainer_deletes_uploads() {
    let (api, fake) = fixture().await;
    api.call(Method::PUT, RPM, Some(ADMIN), "rpm")
        .await
        .assert_backend_ok();
    api.call(Method::PUT, ARCHIVE, Some(ADMIN), "cpio")
        .await
        .assert_backend_ok();
    api.call(Method::DELETE, RPM, Some(ALICE), "")
        .await
        .assert_backend_ok();
    let mut options = RepositoryUploadOptions::new();
    options.wipe = true;
    options.ignore_older = true;
    assert_eq!(
        *fake.writes.lock().expect("writes"),
        [
            Write::Put(
                TARGET.into(),
                "a.rpm".into(),
                RepositoryUploadOptions::default(),
                b"rpm".to_vec()
            ),
            Write::Put(TARGET.into(), "set.cpio".into(), options, b"cpio".to_vec()),
            Write::Delete(TARGET.into(), "a.rpm".into()),
        ]
    );
    api.close().await;
}

#[tokio::test]
async fn streams_before_eof_and_beyond_xml_limit() {
    let (api, fake) = fixture().await;
    let (tx, rx) = mpsc::channel::<io::Result<Bytes>>(1);
    let request = api.call(
        Method::PUT,
        RPM,
        Some(ADMIN),
        Body::from_stream(ReceiverStream::new(rx)),
    );
    let send = async {
        tx.send(Ok(Bytes::from_static(b"header")))
            .await
            .expect("first chunk");
        timeout(Duration::from_secs(5), fake.first_chunk.notified())
            .await
            .expect("forwarded before EOF");
        let chunk = Bytes::from(vec![42; XML_BODY_LIMIT * 16]);
        for _ in 0..32 {
            tx.send(Ok(chunk.clone())).await.expect("write chunk");
        }
        drop(tx);
    };
    let (response, ()) = tokio::join!(request, send);
    response.assert_backend_ok();
    {
        let writes = fake.writes.lock().expect("writes");
        let [Write::Put(_, _, _, bytes)] = writes.as_slice() else {
            panic!("expected a single upload")
        };
        assert_eq!(bytes.len(), 6 + XML_BODY_LIMIT * 512);
        assert!(bytes.starts_with(b"header"));
        assert!(bytes[6..].iter().all(|&byte| byte == 42));
    }
    api.close().await;
}

#[tokio::test]
async fn visibility_and_permissions_precede_operation_and_parameter_checks() {
    let (api, fake) = fixture().await;
    for (uri, meta) in [
        ("/source/Core/app/_meta", "<package/>"),
        (
            "/source/Hidden/_meta",
            "<project><access><disable/></access></project>",
        ),
        (
            "/source/Locked/_meta",
            "<project><lock><enable/></lock></project>",
        ),
        (
            "/source/Restricted/_meta",
            "<project><binarydownload><disable/></binarydownload></project>",
        ),
    ] {
        api.call(Method::PUT, uri, Some(ADMIN), meta)
            .await
            .assert_ok();
    }
    for method in [Method::PUT, Method::DELETE] {
        let reply = api.call(method, RPM, None, "").await;
        reply.assert_api_xml(StatusCode::UNAUTHORIZED, "status.rng");
        assert!(
            reply.headers[header::WWW_AUTHENTICATE]
                .to_str()
                .expect("challenge")
                .starts_with("Bearer ")
        );
    }
    for (method, uri, user, status, code) in [
        (Method::PUT, RPM, ALICE, 403, "upload_binary_no_permission"),
        (
            Method::PUT,
            PACKAGE,
            BOB,
            403,
            "upload_binary_no_permission",
        ),
        (Method::DELETE, RPM, BOB, 403, "delete_binary_no_permission"),
        (
            Method::DELETE,
            PACKAGE,
            BOB,
            403,
            "delete_binary_no_permission",
        ),
        (Method::DELETE, PACKAGE, ALICE, 400, "invalid_operation"),
        (
            Method::DELETE,
            "/build/Locked/r/x86_64/_repository/a.rpm",
            ADMIN,
            403,
            "delete_binary_no_permission",
        ),
        (
            Method::PUT,
            "/build/Restricted/r/x86_64/_repository/a.rpm",
            BOB,
            403,
            "download_binary_no_permission",
        ),
        (
            Method::PUT,
            "/build/Missing/r/x86_64/_repository/a.rpm",
            ADMIN,
            404,
            "unknown_project",
        ),
        (
            Method::DELETE,
            "/build/Hidden/r/x86_64/_repository/a.rpm",
            BOB,
            404,
            "unknown_project",
        ),
        (
            Method::PUT,
            "/build/Core/r/x86_64/missing/a.rpm",
            BOB,
            404,
            "unknown_package",
        ),
        (
            Method::PUT,
            "/build/Core/standard/x86_64/_repository/a.rpm?wipe=2",
            ADMIN,
            400,
            "invalid_parameter",
        ),
        (
            Method::PUT,
            "/build/Core/standard/x86_64/_repository/a.rpm?ignoreolder=true",
            ADMIN,
            400,
            "invalid_parameter",
        ),
    ] {
        api.call(method, uri, Some(user), "")
            .await
            .assert_error(StatusCode::from_u16(status).expect("HTTP status"), code);
    }
    let response = api
        .call(Method::PUT, &PACKAGE.replace(':', "%3A"), Some(ADMIN), "")
        .await;
    response.assert_error(StatusCode::BAD_REQUEST, "400");
    assert!(
        response
            .text()
            .contains(&format!("unknown request: PUT:{PACKAGE}"))
    );
    for (method, uri, summary) in [
        (
            Method::PUT,
            RPM.replace("standard", "missing"),
            "project 'Core' has no repository 'missing'",
        ),
        (
            Method::DELETE,
            RPM.replace("x86_64", "aarch64"),
            "repository 'Core/standard' has no architecture 'aarch64'",
        ),
    ] {
        let response = api.call(method, &uri, Some(ADMIN), "").await;
        response.assert_error(StatusCode::NOT_FOUND, "not_found");
        assert!(response.text().contains(summary), "{}", response.text());
    }
    assert!(fake.writes.lock().expect("writes").is_empty());
    api.close().await;
}

#[tokio::test]
async fn only_public_storage_errors_reach_the_client() {
    let (api, fake) = fixture().await;
    for (kind, status, code) in [
        (
            BackendErrorKind::InvalidInput,
            StatusCode::BAD_REQUEST,
            "400",
        ),
        (
            BackendErrorKind::PayloadTooLarge,
            StatusCode::PAYLOAD_TOO_LARGE,
            "request_too_large",
        ),
        (
            BackendErrorKind::NotFound,
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            BackendErrorKind::Unavailable,
            StatusCode::SERVICE_UNAVAILABLE,
            "build_service_unavailable",
        ),
    ] {
        *fake.failure.lock().expect("failure") = Some((kind, "shard detail".into()));
        let response = api.call(Method::PUT, RPM, Some(ADMIN), "rpm").await;
        response.assert_error(status, code);
        assert_eq!(
            response.text().contains("shard detail"),
            status != StatusCode::SERVICE_UNAVAILABLE
        );
    }
    api.close().await;
}

#[tokio::test]
async fn missing_upload_service_is_unavailable() {
    let api = SourceApi::start().await;
    project(&api).await;
    api.call(Method::DELETE, RPM, Some(ADMIN), "")
        .await
        .assert_error(StatusCode::SERVICE_UNAVAILABLE, "build_service_unavailable");
    api.close().await;
}

#[tokio::test]
async fn facade_forwards_bytes_and_flags_and_preserves_shard_errors() {
    let server = MockServer::start().await;
    let token = tempfile::NamedTempFile::new().expect("test service token");
    std::fs::write(token.path(), "repo-test-service").expect("write test token");
    let api = SourceApi::configured(Some(&server.uri()), |api, db| {
        let backend = Backend::connect(db.clone(), token.path()).expect("repository facade");
        api.with_repository_uploads(Arc::new(backend))
    })
    .await;
    project(&api).await;
    let bytes = vec![0, 255, 42];
    Mock::given(method("PUT"))
        .and(path(format!("/v1/repo/{TARGET}/_repository/set.cpio")))
        .and(has_header("authorization", "Bearer repo-test-service"))
        .and(query_param("wipe", "1"))
        .and(query_param("ignoreolder", "1"))
        .and(body_bytes(bytes.clone()))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"generation": 1, "changed": true})),
        )
        .expect(1)
        .mount(&server)
        .await;
    api.call(Method::PUT, ARCHIVE, Some(ADMIN), bytes)
        .await
        .assert_backend_ok();
    for (verb, status, code, message) in [
        (Method::PUT, StatusCode::BAD_REQUEST, "400", "invalid rpm"),
        (
            Method::DELETE,
            StatusCode::NOT_FOUND,
            "not_found",
            "Core/standard/x86_64/a.rpm: No such file or directory",
        ),
    ] {
        Mock::given(method(verb.as_str()))
            .and(path(format!("/v1/repo/{TARGET}/_repository/a.rpm")))
            .respond_with(
                ResponseTemplate::new(status.as_u16())
                    .set_body_json(json!({"error":"repository_error", "message": message})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let response = api.call(verb, RPM, Some(ADMIN), "bad").await;
        response.assert_error(status, code);
        assert!(response.text().contains(message), "{}", response.text());
    }
    api.close().await;
}
