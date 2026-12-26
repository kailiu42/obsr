use std::sync::Arc;

use base64::prelude::{BASE64_STANDARD, Engine as _};
use obsr_backend::{Backend, testing::TestRepoShard};
use obsr_db::testing::TestDb;
use obsr_model::types::GlobalRole;
use reqwest::{Client, StatusCode, header};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{Fixture, RO_AUDIENCE, RW_AUDIENCE};

struct Writes<'a> {
    fixture: &'a Fixture,
    client: Client,
    token: String,
}

impl<'a> Writes<'a> {
    fn new(fixture: &'a Fixture) -> Self {
        Self {
            fixture,
            client: fixture.tls.client(Some(fixture.tls.identity())),
            token: fixture.token(json!(RW_AUDIENCE)),
        }
    }

    async fn call(
        &self,
        tool: &str,
        action: &str,
        mut args: Value,
        stage: Option<Value>,
    ) -> (StatusCode, Value) {
        args["action"] = json!(action);
        if let Some(stage) = stage {
            args["upload"] = stage;
        }
        let response = self
            .client
            .post(format!(
                "{}/internal/mcp/v1/rw/write/{tool}/{action}",
                self.fixture.url
            ))
            .bearer_auth(&self.token)
            .json(&args)
            .send()
            .await
            .expect("internal write");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let status = response.status();
        let body = response.json().await.expect("write envelope");
        (status, body)
    }

    async fn upload(&self, target: &Target<'_>, bytes: &[u8], digest: &str) -> String {
        let (status, started) = self
            .call(
                target.tool,
                target.action,
                target.args.clone(),
                Some(json!({"size": bytes.len(), "sha256": digest})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{started}");
        let id = started["data"]["upload_id"]
            .as_str()
            .expect("upload ID")
            .to_owned();
        let middle = bytes.len() / 2;
        let (status, out_of_order) = self
            .call(
                target.tool,
                target.action,
                target.args.clone(),
                Some(chunk(&id, middle as u64, &bytes[middle..])),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{out_of_order}");
        assert_eq!(out_of_order["data"]["received"], 0);
        for (offset, end) in [(0, middle), (0, middle), (middle, bytes.len())] {
            let (status, stored) = self
                .call(
                    target.tool,
                    target.action,
                    target.args.clone(),
                    Some(chunk(&id, offset as u64, &bytes[offset..end])),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{stored}");
            assert_eq!(stored["data"]["received"], end);
        }
        id
    }

    async fn complete(&self, target: &Target<'_>, id: &str) -> (StatusCode, Value) {
        self.call(
            target.tool,
            target.action,
            target.args.clone(),
            Some(json!({"id": id, "complete": true})),
        )
        .await
    }

    async fn artifact_version(&self) -> String {
        let response = self
            .fixture
            .read(
                &self.client,
                "/internal/mcp/v1/ro/read/obsr_artifact_read/repository_uploads?project=UploadArtifacts&repository=standard&arch=x86_64",
                &self.fixture.token(json!(RO_AUDIENCE)),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let data: Value = response.json().await.expect("repository validator");
        data["data"]["etag"]
            .as_str()
            .expect("repository ETag")
            .to_owned()
    }
}

struct Target<'a> {
    tool: &'a str,
    action: &'a str,
    args: Value,
}

pub(super) fn digest(bytes: &[u8]) -> String {
    format!(
        "{:x}",
        axum::body::Bytes::copy_from_slice(&Sha256::digest(bytes))
    )
}

#[tokio::test]
async fn expired_uploads_are_rejected_and_reclaimed_on_next_start() {
    let fixture = Fixture::start_with_source_store(true).await;
    fixture
        .put_source("/source/home:alice:expiry/_meta", "<project/>")
        .await;
    fixture
        .put_source("/source/home:alice:expiry/demo/_meta", "<package/>")
        .await;
    let writes = Writes::new(&fixture);
    let args = json!({"project":"home:alice:expiry","package":"demo","file":"note"});
    let start = || {
        writes.call(
            "obsr_source_write",
            "upload_source_blob",
            args.clone(),
            Some(json!({"size":2,"sha256":digest(b"ab")})),
        )
    };
    let (status, started) = start().await;
    assert_eq!(status, StatusCode::CREATED);
    let id = started["data"]["upload_id"].as_str().expect("upload ID");
    let pool = fixture.db.db().pool();
    sqlx::query("UPDATE mcp_upload_sessions SET created_at = statement_timestamp() - interval '2 hours', expires_at = statement_timestamp() - interval '1 hour' WHERE id = $1")
        .bind(id.parse::<uuid::Uuid>().expect("UUID")).execute(pool).await.expect("expire fixture");
    let (status, expired) = writes
        .call(
            "obsr_source_write",
            "upload_source_blob",
            args.clone(),
            Some(chunk(id, 0, b"ab")),
        )
        .await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(expired["data"]["code"], "upload_expired");
    assert_eq!(start().await.0, StatusCode::CREATED);
    let still_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mcp_upload_sessions WHERE id = $1)")
            .bind(id.parse::<uuid::Uuid>().expect("UUID"))
            .fetch_one(pool)
            .await
            .expect("inspect cleanup");
    assert!(!still_exists);
}

fn chunk(id: &str, offset: u64, bytes: &[u8]) -> Value {
    json!({
        "id": id,
        "offset": offset,
        "data": BASE64_STANDARD.encode(bytes),
        "chunk_sha256": digest(bytes),
    })
}

#[tokio::test]
async fn staged_source_uploads_bind_the_action_and_revision_and_reauthorize_replay() {
    const PROJECT: &str = "/source/UploadSources/_meta";
    const FILE: &str = "/source/UploadSources/demo/note";
    const SOURCE: &str = "UTF-8: λ\n";
    let fixture = Fixture::start_with_source_store(true).await;
    fixture
        .put_project_as_admin(
            PROJECT,
            r#"<project><person userid="alice" role="maintainer"/></project>"#,
        )
        .await;
    fixture
        .put_source("/source/UploadSources/demo/_meta", "<package/>")
        .await;
    let writes = Writes::new(&fixture);
    let mut target = Target {
        tool: "obsr_source_write",
        action: "upload_source_blob",
        args: json!({"project": "UploadSources", "package": "demo", "file": "note"}),
    };
    let blob = writes
        .upload(&target, SOURCE.as_bytes(), &digest(SOURCE.as_bytes()))
        .await;
    let (status, result) = writes.complete(&target, &blob).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["data"]["sha256"], digest(SOURCE.as_bytes()));
    assert_eq!(result["data"]["size"], SOURCE.len());
    // The next write still uses the empty checked-in revision: ingestion did not commit.
    target.action = "put_file";
    target.args["if_match"] = json!("0");
    let (status, _) = writes.complete(&target, &blob).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let staged = writes
        .upload(&target, SOURCE.as_bytes(), &digest(SOURCE.as_bytes()))
        .await;
    target.args["if_match"] = json!("1");
    let (status, _) = writes.complete(&target, &staged).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    target.args["if_match"] = json!("0");
    let (status, committed) = writes.complete(&target, &staged).await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    assert_eq!(committed["data"]["revision"], 1);
    assert_eq!(fixture.get_source(FILE).await, SOURCE.as_bytes());
    let (status, replay) = writes.complete(&target, &staged).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["data"], committed["data"]);
    assert_eq!(replay["revision"], committed["revision"]);

    let mut inline = target.args.clone();
    inline["if_match"] = json!("1");
    inline["body"] = json!("inline ✓\n");
    let (status, edited) = writes.call(target.tool, target.action, inline, None).await;
    assert_eq!(status, StatusCode::OK, "{edited}");
    assert_eq!(edited["data"]["revision"], 2);
    assert_eq!(fixture.get_source(FILE).await, "inline ✓\n".as_bytes());

    fixture
        .put_project_as_admin(
            PROJECT,
            r#"<project><person userid="builder" role="maintainer"/><access><disable/></access></project>"#,
        )
        .await;
    let (status, denied) = writes.complete(&target, &staged).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");
    assert_ne!(denied["data"], committed["data"]);
}

#[tokio::test]
async fn artifact_upload_never_publishes_corrupt_bytes_and_delete_uses_shard_cas() {
    let db = TestDb::start().await;
    let repo = TestRepoShard::start(db.db()).await;
    let fixture = Fixture::start_on(db, true, None, |api, db| {
        let backend = Backend::connect(db.db().clone(), repo.token_path()).expect("repo backend");
        api.with_repository_uploads(Arc::new(backend))
    })
    .await;
    fixture
        .put_project_as_admin(
            "/source/UploadArtifacts/_meta",
            r#"<project><person userid="alice" role="maintainer"/><repository name="standard"><arch>x86_64</arch></repository></project>"#,
        )
        .await;
    fixture.set_roles(&[GlobalRole::Admin]).await;
    let writes = Writes::new(&fixture);
    let empty = writes.artifact_version().await;
    assert_eq!(empty, "\"0\"");
    let mut target = Target {
        tool: "obsr_artifact_write",
        action: "repository_put",
        args: json!({
            "project": "UploadArtifacts", "repository": "standard", "arch": "x86_64",
            "file": "artifact.rpm", "if_match": empty,
        }),
    };
    let bytes = b"artifact contents";
    let invalid = writes
        .upload(&target, bytes, &digest(b"other contents"))
        .await;
    let (status, corrupt) = writes.complete(&target, &invalid).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{corrupt}");
    assert_eq!(corrupt["data"]["code"], "upload_content_mismatch");
    assert_eq!(writes.artifact_version().await, empty);

    let valid = writes.upload(&target, bytes, &digest(bytes)).await;
    let (status, result) = writes.complete(&target, &valid).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let updated = writes.artifact_version().await;
    assert_ne!(updated, empty);
    assert_eq!(result["revision"], updated);

    target.action = "repository_delete";
    let (status, stale) = writes
        .call(target.tool, target.action, target.args.clone(), None)
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{stale}");
    assert_eq!(writes.artifact_version().await, updated);
    target.args["if_match"] = json!(updated);
    let (status, deleted) = writes
        .call(target.tool, target.action, target.args, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(writes.artifact_version().await, empty);
}
