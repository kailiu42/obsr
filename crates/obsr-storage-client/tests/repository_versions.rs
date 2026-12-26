use obsr_storage_client::v1::{
    RepositoryUpload, RepositoryUploadSet, RepositoryVersion, repository_upload_fingerprint,
};
use serde_json::json;

#[test]
fn repository_version_uses_only_canonical_strong_etags() {
    let digest = RepositoryVersion::from_digest([0xaf; 32]);
    let expected = format!("\"{}\"", "af".repeat(32));
    assert_eq!(digest.to_string(), expected);
    assert_eq!(expected.parse(), Ok(digest));
    assert_eq!(RepositoryVersion::EMPTY.to_string(), "\"0\"");
    assert_eq!("\"0\"".parse(), Ok(RepositoryVersion::EMPTY));
    assert_ne!(
        RepositoryVersion::from_digest([0; 32]),
        RepositoryVersion::EMPTY
    );
    for invalid in [
        "*".to_owned(),
        "0".to_owned(),
        "\"00\"".to_owned(),
        "W/\"0\"".to_owned(),
        "\"0\", \"0\"".to_owned(),
        " \"0\"".to_owned(),
        format!("\"{}\"", "AF".repeat(32)),
        format!("\"{}\"", "g0".repeat(32)),
        "af".repeat(32),
    ] {
        assert!(invalid.parse::<RepositoryVersion>().is_err(), "{invalid}");
    }
}

#[test]
fn repository_upload_snapshot_matches_the_journal_fingerprint_and_json_contract() {
    let app = RepositoryUpload {
        name: "app.rpm".parse().expect("filename"),
        sha256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
            .parse()
            .expect("digest"),
        size: 5,
    };
    let helper = RepositoryUpload {
        name: "helper.rpm".parse().expect("filename"),
        sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            .parse()
            .expect("digest"),
        size: 0,
    };
    let fingerprint =
        repository_upload_fingerprint([(&app.name, &app.sha256), (&helper.name, &helper.sha256)]);
    let snapshot = RepositoryUploadSet {
        version: RepositoryVersion::from_digest(fingerprint),
        files: vec![app, helper],
    };
    let wire = json!({
        "version": "\"81fa95d6b8b5756ae87dc4e8fd82f771906d378cbee673bc61c18bb33e33dfb1\"",
        "files": [
            {
                "name": "app.rpm",
                "sha256": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
                "size": 5,
            },
            {
                "name": "helper.rpm",
                "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "size": 0,
            }
        ],
    });
    assert_eq!(
        serde_json::to_value(&snapshot).expect("encode snapshot"),
        wire
    );
    assert_eq!(
        serde_json::from_value::<RepositoryUploadSet>(wire).expect("decode snapshot"),
        snapshot
    );
    assert!(serde_json::from_value::<RepositoryVersion>(json!("0")).is_err());
}

#[cfg(feature = "server")]
#[tokio::test]
async fn precondition_error_sends_current_etag_without_changing_the_json_envelope() {
    use axum::body::to_bytes;
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse;
    use obsr_storage_client::server::response::ApiError;

    let response = ApiError::new(
        StatusCode::PRECONDITION_FAILED,
        "precondition_failed",
        "repository uploads changed",
    )
    .with_etag(RepositoryVersion::EMPTY)
    .into_response();
    assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);
    assert_eq!(response.headers()[header::ETAG], "\"0\"");
    let body = to_bytes(response.into_body(), 1024)
        .await
        .expect("error body");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).expect("error JSON"),
        json!({"error": "precondition_failed", "message": "repository uploads changed"})
    );
}
