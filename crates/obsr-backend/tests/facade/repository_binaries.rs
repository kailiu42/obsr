use anyhow::Result;
use bytes::Bytes;
use futures_util::stream;
use obsr_backend::{RepositoryBinaries, RepositoryUploadOptions, UploadStream};
use serde_json::json;
use wiremock::matchers::body_bytes;

use super::*;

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
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "generation": 13,
                "changed": true,
            })))
            .expect(1)
            .mount_as_scoped(&shard)
            .await;
        let change = fixture
            .backend
            .delete_repository_binary(&fixture.prpa, &file)
            .await?;
        assert_eq!(change.generation, 13);
        assert!(change.changed);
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

fn upload<const N: usize>(chunks: [&'static [u8]; N]) -> UploadStream {
    Box::pin(stream::iter(
        chunks.map(|chunk| Ok(Bytes::from_static(chunk))),
    ))
}
