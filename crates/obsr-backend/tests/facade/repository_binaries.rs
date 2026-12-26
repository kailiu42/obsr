use anyhow::Result;
use bytes::Bytes;
use futures_util::stream;
use obsr_backend::{RepositoryBinaries, RepositoryUploadOptions, RepositoryVersion, UploadStream};
use serde_json::json;
use wiremock::matchers::body_bytes;

use super::*;

const UPLOADS_PATH: &str = "/v1/repo/Factory/standard/x86_64/_repository-uploads";
const UPLOAD_PATH: &str = "/v1/repo/Factory/standard/x86_64/_repository-uploads/sample.rpm";
const SHA256: &str = "d5bb4f50cf9e3d667fd4aa6a48545d51426e292f9bb06b906ebbd7a942ad5179";

#[tokio::test]
async fn streams_repository_upload_with_query_flags() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    Mock::given(method("PUT"))
        .and(path(REPOSITORY_PATH))
        .and(query_param("wipe", "1"))
        .and(query_param("ignoreolder", "1"))
        .and(header("authorization", "Bearer facade-test-token"))
        .and(header("content-type", "application/octet-stream"))
        .and(body_bytes(b"\x00rpm\xffcontents"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "generation": 12,
            "changed": false,
        })))
        .expect(1)
        .mount(&shard)
        .await;
    let mut options = RepositoryUploadOptions::new();
    options.wipe = true;
    options.ignore_older = true;
    let change = fixture
        .backend
        .put_repository_binary(
            &fixture.prpa,
            &REPOSITORY_NAME.parse()?,
            upload([b"\x00rpm", b"\xffcontents"]),
            options,
        )
        .await?;
    assert_eq!(change.generation, 12);
    assert!(!change.changed);
    assert_eq!(change.version, None);
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn preserves_public_repository_error_details_without_replaying_uploads() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let file = REPOSITORY_NAME.parse()?;
    for (status, kind, public_detail) in [
        (
            400,
            BackendErrorKind::InvalidInput,
            Some("cannot parse package header: sample.rpm"),
        ),
        (
            413,
            BackendErrorKind::PayloadTooLarge,
            Some("repository upload exceeds the size limit"),
        ),
        (421, BackendErrorKind::Unavailable, None),
        (503, BackendErrorKind::Unavailable, None),
        (507, BackendErrorKind::Unavailable, None),
    ] {
        let _mock = Mock::given(method("PUT"))
            .and(path(REPOSITORY_PATH))
            .respond_with(ResponseTemplate::new(status).set_body_json(json!({
                "error": "repository_upload_failed",
                "message": public_detail.unwrap_or("storage internals"),
            })))
            .expect(1)
            .mount_as_scoped(&shard)
            .await;
        let error = fixture
            .backend
            .put_repository_binary(
                &fixture.prpa,
                &file,
                upload([b"contents"]),
                RepositoryUploadOptions::default(),
            )
            .await
            .expect_err("mock rejected the upload");
        assert_eq!(error.kind(), kind, "HTTP {status}");
        assert_eq!(error.detail(), public_detail, "HTTP {status}");
    }
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn deletes_an_upload_and_preserves_the_shards_missing_file_message() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let file = REPOSITORY_NAME.parse()?;
    let delete = || {
        Mock::given(method("DELETE"))
            .and(path(REPOSITORY_PATH))
            .and(header("authorization", "Bearer facade-test-token"))
    };
    {
        let _mock = delete()
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("etag", "\"0\"")
                    .set_body_json(json!({
                        "generation": 13,
                        "changed": true,
                    })),
            )
            .expect(1)
            .mount_as_scoped(&shard)
            .await;
        let change = fixture
            .backend
            .delete_repository_binary(&fixture.prpa, &file)
            .await?;
        assert_eq!(change.generation, 13);
        assert!(change.changed);
        assert_eq!(change.version, Some(RepositoryVersion::EMPTY));
    }
    let detail = "Factory/standard/x86_64/sample.rpm: No such file or directory";
    let _mock = delete()
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "error": "file_not_found",
            "message": detail,
        })))
        .expect(1)
        .mount_as_scoped(&shard)
        .await;
    let error = fixture
        .backend
        .delete_repository_binary(&fixture.prpa, &file)
        .await
        .expect_err("the upload has already been deleted");
    assert_eq!(error.kind(), BackendErrorKind::NotFound);
    assert_eq!(error.detail(), Some(detail));
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn lists_uploads_and_uses_versions_for_conditional_mutations() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let file = REPOSITORY_NAME.parse()?;
    let etag = format!("\"{SHA256}\"");
    let version: RepositoryVersion = etag.parse()?;
    Mock::given(method("GET"))
        .and(path(UPLOADS_PATH))
        .and(header("authorization", "Bearer facade-test-token"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", etag.as_str())
                .set_body_json(json!({
                    "version": &etag,
                    "files": [{"name": REPOSITORY_NAME, "sha256": SHA256, "size": 8}],
                })),
        )
        .expect(1)
        .mount(&shard)
        .await;
    let uploads = fixture.backend.repository_uploads(&fixture.prpa).await?;
    assert_eq!(uploads.version, version);
    assert_eq!(serde_json::to_value(uploads.version)?, json!(etag));
    let [upload_file] = uploads.files.as_slice() else {
        anyhow::bail!("expected exactly one listed upload");
    };
    assert_eq!(upload_file.name, file);
    assert_eq!(upload_file.sha256.as_str(), SHA256);
    assert_eq!(upload_file.size, 8);

    Mock::given(method("DELETE"))
        .and(path(UPLOAD_PATH))
        .and(header("if-match", etag.as_str()))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", "\"0\"")
                .set_body_json(json!({"generation": 13, "changed": true})),
        )
        .expect(1)
        .mount(&shard)
        .await;
    let change = fixture
        .backend
        .delete_repository_binary_if(&fixture.prpa, &file, uploads.version)
        .await?;
    assert_eq!(change.generation, 13);
    assert!(change.changed);
    assert_eq!(change.version, Some(RepositoryVersion::EMPTY));

    Mock::given(method("PUT"))
        .and(path(UPLOAD_PATH))
        .and(header("if-match", "\"0\""))
        .and(body_bytes(b"contents"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", etag.as_str())
                .set_body_json(json!({"generation": 14, "changed": true})),
        )
        .expect(1)
        .mount(&shard)
        .await;
    let change = fixture
        .backend
        .put_repository_binary_if(
            &fixture.prpa,
            &file,
            upload([b"contents"]),
            RepositoryUploadOptions::default(),
            change
                .version
                .expect("the conditional delete supplied a version"),
        )
        .await?;
    assert_eq!(change.generation, 14);
    assert!(change.changed);
    assert_eq!(change.version, Some(version));
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn classifies_precondition_failure_only_with_a_valid_current_version() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let file = REPOSITORY_NAME.parse()?;
    let expected = RepositoryVersion::from_digest([1; 32]);
    let expected_etag = expected.to_string();
    for (status, etag, kind) in [
        (
            412,
            Some("\"0\""),
            BackendErrorKind::PreconditionFailed {
                current: RepositoryVersion::EMPTY,
            },
        ),
        (412, None, BackendErrorKind::Internal),
        (412, Some("W/\"0\""), BackendErrorKind::Internal),
        (412, Some("\"not-a-version\""), BackendErrorKind::Internal),
        (503, Some("\"0\""), BackendErrorKind::Unavailable),
        (200, None, BackendErrorKind::Internal),
    ] {
        let body = if status == 200 {
            json!({"generation": 14, "changed": false})
        } else {
            json!({"error": "repository_change_failed", "message": "cannot change upload set"})
        };
        let mut response = ResponseTemplate::new(status).set_body_json(body);
        if let Some(etag) = etag {
            response = response.insert_header("etag", etag);
        }
        let _mock = Mock::given(method("DELETE"))
            .and(path(UPLOAD_PATH))
            .and(header("if-match", expected_etag.as_str()))
            .respond_with(response)
            .expect(1)
            .mount_as_scoped(&shard)
            .await;
        let error = fixture
            .backend
            .delete_repository_binary_if(&fixture.prpa, &file, expected)
            .await
            .expect_err("a rejected or unversioned conditional response cannot succeed");
        assert_eq!(error.kind(), kind, "HTTP {status}, ETag {etag:?}");
    }
    fixture.db.close().await;
    Ok(())
}

fn upload<const N: usize>(chunks: [&'static [u8]; N]) -> UploadStream {
    Box::pin(stream::iter(
        chunks.map(|chunk| Ok(Bytes::from_static(chunk))),
    ))
}
