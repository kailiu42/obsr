#[path = "upload_source.rs"]
mod source_upload;

use std::{io, num::NonZeroU64, time::Duration};

use axum::{
    Json,
    body::{Bytes, to_bytes},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::prelude::{BASE64_STANDARD, Engine as _};
use futures_util::{TryStreamExt as _, pin_mut, stream};
use obsr_backend::{RepositoryChange, RepositoryUploadOptions, RepositoryVersion, UploadStream};
use obsr_db::mcp::{
    self, AppendOutcome, ClaimOutcome, CompletionClaim, CreateError, Sha256Digest, UploadSpec,
};
use obsr_model::types::{ProjectName, Prpa};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    sync::mpsc,
    time::{Instant, timeout_at},
};
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

use crate::{
    authz::Subject,
    build::uploads,
    error::ApiError,
    routes::{
        build::repository::{self, DirectUpload},
        files::file_name,
    },
    source::meta,
};

use super::{Dispatch, Identity, WriteCall, invalid};

const MAX_BYTES: u64 = 32 * 1024 * 1024;
const MAX_CHUNK: usize = 48 * 1024;
const MAX_SESSIONS: u32 = 4;
const TTL: Duration = Duration::from_secs(30 * 60);
const LEASE: Duration = Duration::from_secs(90);
// Leave room for receipt fields and PostgreSQL's JSON representation.
const RECEIPT_BODY_BYTES: usize = 8 * 1024;

enum Stage {
    Start {
        size: NonZeroU64,
        sha256: Sha256Digest,
    },
    Chunk {
        id: Uuid,
        offset: u64,
        data: Vec<u8>,
        sha256: Sha256Digest,
    },
    Finish(Uuid),
}

impl Stage {
    fn parse(value: &Value) -> Result<Self, ApiError> {
        let fields = value.as_object().ok_or_else(invalid)?;
        let text = |key| fields.get(key).and_then(Value::as_str).ok_or_else(invalid);
        let number = |key| fields.get(key).and_then(Value::as_u64).ok_or_else(invalid);
        let id = || Uuid::try_parse(text("id")?).map_err(|_| invalid());
        match fields.len() {
            2 if fields.contains_key("size") => Ok(Self::Start {
                size: NonZeroU64::new(number("size")?)
                    .filter(|size| size.get() <= MAX_BYTES)
                    .ok_or_else(invalid)?,
                sha256: parse_digest(text("sha256")?)?,
            }),
            2 if fields.get("complete") == Some(&Value::Bool(true)) => Ok(Self::Finish(id()?)),
            4 => {
                let offset = number("offset")?;
                let encoded = text("data")?;
                if offset >= MAX_BYTES || encoded.len() > MAX_CHUNK / 3 * 4 {
                    return Err(invalid());
                }
                let data = BASE64_STANDARD.decode(encoded).map_err(|_| invalid())?;
                if !(1..=MAX_CHUNK).contains(&data.len()) || offset + data.len() as u64 > MAX_BYTES
                {
                    return Err(invalid());
                }
                Ok(Self::Chunk {
                    id: id()?,
                    offset,
                    data,
                    sha256: parse_digest(text("chunk_sha256")?)?,
                })
            }
            _ => Err(invalid()),
        }
    }
}

fn parse_digest(value: &str) -> Result<Sha256Digest, ApiError> {
    if value.len() != 64 {
        return Err(invalid());
    }
    let digit = |byte| match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(invalid()),
    };
    let mut digest = [0; 32];
    for (output, pair) in digest.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
        *output = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Ok(Sha256Digest(digest))
}

enum Target {
    Source(source_upload::SourceUpload),
    Artifact {
        upload: DirectUpload,
        options: RepositoryUploadOptions,
        expected: RepositoryVersion,
    },
}

impl Target {
    async fn authorize(
        state: &Dispatch,
        subject: &Subject,
        call: &WriteCall<'_>,
    ) -> Result<Self, ApiError> {
        match call.op.action {
            "put_file" | "upload_source_blob" => Ok(Self::Source(
                source_upload::authorize(state, subject, call).await?,
            )),
            "repository_put" | "repository_delete" => {
                let delete = call.op.action == "repository_delete";
                let project = call.param("project")?.parse().map_err(|_| invalid())?;
                let repository = call.param("repository")?.parse().map_err(|_| invalid())?;
                let arch = call.param("arch")?.parse().map_err(|_| invalid())?;
                let file = file_name(call.param("file")?.to_owned())?;
                let upload = repository::authorize_direct_upload(
                    &state.app,
                    subject,
                    Prpa::new(project, repository, arch),
                    "_repository",
                    file,
                    delete,
                )
                .await?;
                let options = repository::upload_options(&call.uri()?)?;
                let expected = call.condition()?.parse().map_err(|_| invalid())?;
                Ok(Self::Artifact {
                    upload,
                    options,
                    expected,
                })
            }
            _ => Err(invalid()),
        }
    }

    fn project(&self) -> &ProjectName {
        match self {
            Self::Source(source) => &source.target.target().project,
            Self::Artifact { upload, .. } => upload.target.project(),
        }
    }

    fn binding(&self, call: &WriteCall<'_>, subject: i64) -> Result<Sha256Digest, ApiError> {
        let incarnation = match self {
            Self::Source(source) => {
                let target = source.target.target();
                (target.project_id, target.id)
            }
            Self::Artifact { upload, .. } => (upload.project_id, upload.repository_id),
        };
        let canonical = serde_json::to_vec(&(
            subject,
            call.op.tool,
            call.op.action,
            &call.params,
            &call.if_match,
            incarnation,
        ))
        .map_err(ApiError::internal)?;
        Ok(Sha256Digest(Sha256::digest(canonical).into()))
    }

    async fn put(
        &self,
        state: &Dispatch,
        identity: &Identity,
        subject: &Subject,
        call: &WriteCall<'_>,
        body: UploadStream,
        trace: Uuid,
    ) -> Result<Response, ApiError> {
        match self {
            Self::Source(source) => {
                source_upload::apply(state, identity, subject, call, source, body, trace).await
            }
            Self::Artifact {
                upload,
                options,
                expected,
            } => artifact_receipt(
                uploads(&state.app)?
                    .put_if(&upload.target, &upload.file, body, *options, *expected)
                    .await?,
            ),
        }
    }
}

pub(super) async fn execute(
    state: &Dispatch,
    identity: &Identity,
    mut call: WriteCall<'_>,
    trace: Uuid,
) -> Result<Response, ApiError> {
    if call.op.action == "repository_delete" || call.body.is_some() {
        let project = call.param("project")?.parse().map_err(|_| invalid())?;
        let _lock = meta::write_lock(&state.app, &project).await?;
        let subject = state
            .app
            .authz
            .subject_uncached(&identity.principal)
            .await?;
        let target = Target::authorize(state, &subject, &call).await?;
        if let Some(inline) = call.body.take() {
            let body = Box::pin(stream::once(async move { Ok(Bytes::from(inline)) }));
            return target
                .put(state, identity, &subject, &call, body, trace)
                .await;
        }
        if let Target::Artifact {
            upload, expected, ..
        } = target
        {
            return artifact_receipt(
                uploads(&state.app)?
                    .delete_if(&upload.target, &upload.file, expected)
                    .await?,
            );
        }
        return Err(invalid());
    }

    let stage = Stage::parse(&call.upload.take().ok_or_else(invalid)?)?;
    let subject = identity.body.subject_id;
    let target = Target::authorize(state, &identity.subject, &call).await?;
    let binding = target.binding(&call, subject)?;
    match stage {
        Stage::Start { size, sha256 } => {
            let mut conn = state
                .auth
                .pool
                .acquire()
                .await
                .map_err(ApiError::internal)?;
            mcp::purge_expired(&mut conn, 32)
                .await
                .map_err(ApiError::internal)?;
            let spec = UploadSpec {
                subject_id: subject,
                tool: call.op.tool,
                action: call.op.action,
                target_digest: binding,
                size,
                sha256,
            };
            let session = mcp::create_upload(&mut conn, spec, TTL, MAX_SESSIONS)
                .await
                .map_err(|error| match error {
                    CreateError::TooMany => ApiError::new(
                        StatusCode::TOO_MANY_REQUESTS,
                        "upload_limit",
                        "Too many active uploads",
                    ),
                    CreateError::Store(error) => ApiError::internal(error),
                })?;
            let expires_at = session
                .expires_at
                .format(&time::format_description::well_known::Rfc3339)
                .map_err(ApiError::internal)?;
            Ok((
                StatusCode::CREATED,
                Json(json!({"upload_id": session.id.to_string(), "chunk_max": MAX_CHUNK, "received": session.received, "expires_at": expires_at})),
            )
                .into_response())
        }
        Stage::Chunk {
            id,
            offset,
            data,
            sha256,
        } => {
            if Sha256Digest(Sha256::digest(&data).into()) != sha256 {
                return Err(content_mismatch());
            }
            let mut conn = state
                .auth
                .pool
                .acquire()
                .await
                .map_err(ApiError::internal)?;
            match mcp::append_chunk(&mut conn, id, subject, binding, offset, &data, sha256)
                .await
                .map_err(ApiError::internal)?
            {
                AppendOutcome::Appended { received } | AppendOutcome::Duplicate { received } => {
                    Ok(Json(json!({"id": id.to_string(), "received": received})).into_response())
                }
                AppendOutcome::OutOfOrder { received } => {
                    Ok(progress("upload_out_of_order", received))
                }
                AppendOutcome::Mismatch => Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "upload_chunk_mismatch",
                    "Chunk differs from the stored chunk or exceeds the declared size",
                )),
                AppendOutcome::Expired => Err(expired()),
                AppendOutcome::NotFound => Err(not_found()),
            }
        }
        Stage::Finish(id) => complete(state, identity, &call, &target, binding, id, trace).await,
    }
}

async fn complete(
    state: &Dispatch,
    identity: &Identity,
    call: &WriteCall<'_>,
    target: &Target,
    binding: Sha256Digest,
    id: Uuid,
    trace: Uuid,
) -> Result<Response, ApiError> {
    let subject_id = identity.body.subject_id;
    let mut conn = state
        .auth
        .pool
        .acquire()
        .await
        .map_err(ApiError::internal)?;
    // Work runs against a conservative local deadline, measured before the
    // database starts the lease. Storage still needs CAS or idempotency.
    let deadline = Instant::now() + LEASE;
    let claim = match mcp::claim_complete(&mut conn, id, subject_id, binding, LEASE)
        .await
        .map_err(ApiError::internal)?
    {
        ClaimOutcome::Claimed(claim) => claim,
        ClaimOutcome::Completed(value) => return Receipt::replay(value),
        ClaimOutcome::InProgress => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "upload_in_progress",
                "An upload completion is already in progress",
            ));
        }
        ClaimOutcome::Incomplete { received } => {
            return Ok(progress("upload_incomplete", received));
        }
        ClaimOutcome::Expired => return Err(expired()),
        ClaimOutcome::NotFound => return Err(not_found()),
    };
    drop(conn);
    let result = timeout_at(deadline, async {
        let _lock = meta::write_lock(&state.app, target.project()).await?;
        let subject = state
            .app
            .authz
            .subject_uncached(&identity.principal)
            .await?;
        let fresh = Target::authorize(state, &subject, call).await?;
        if fresh.binding(call, subject_id)? != binding {
            return Err(not_found());
        }
        let (send, receive) = mpsc::channel(1);
        let body = Box::pin(ReceiverStream::new(receive));
        let publish = fresh.put(state, identity, &subject, call, body, trace);
        let claim = &claim;
        let feed = async move {
            let result = feed_chunks(&state.auth.pool, claim, &send).await;
            if result.is_err() {
                // The storage receiver must see a stream error, not a clean EOF.
                let _ = send
                    .send(Err(io::Error::other("invalid upload stream")))
                    .await;
            }
            result
        };
        let (response, feed_result) = tokio::join!(publish, feed);
        feed_result?;
        response
    })
    .await;
    match result {
        Ok(Ok(response)) if response.status().is_success() => {
            match record_completion(state, &claim, response).await {
                Ok(response) => Ok(response),
                Err(error) => {
                    tracing::warn!(
                        code = error.code(),
                        "could not record MCP upload completion"
                    );
                    Ok(unknown())
                }
            }
        }
        // Checked source commits report stale base revisions as a response
        // with the current revision. Release the attempt without losing it.
        Ok(Ok(response)) if response.status().is_client_error() => {
            release(state, &claim, Ok(response)).await
        }
        Ok(Err(error)) if error.status().is_client_error() => {
            release(state, &claim, Err(error)).await
        }
        Ok(Err(error)) => {
            tracing::warn!(
                code = error.code(),
                "MCP upload publication outcome unknown"
            );
            Ok(unknown())
        }
        Ok(Ok(_)) | Err(_) => Ok(unknown()),
    }
}

async fn record_completion(
    state: &Dispatch,
    claim: &CompletionClaim,
    response: Response,
) -> Result<Response, ApiError> {
    let receipt = Receipt::capture(response).await?;
    let value = serde_json::to_value(&receipt).map_err(ApiError::internal)?;
    let mut conn = state
        .auth
        .pool
        .acquire()
        .await
        .map_err(ApiError::internal)?;
    mcp::finish_complete(&mut conn, claim, &value)
        .await
        .map_err(ApiError::internal)?;
    receipt.response()
}

async fn feed_chunks(
    pool: &sqlx::PgPool,
    claim: &CompletionClaim,
    send: &mpsc::Sender<io::Result<Bytes>>,
) -> Result<(), ApiError> {
    // Both receivers stage data and publish only after a complete body.
    // Withhold the final chunk and EOF until the sequence and digest agree.
    let last = {
        let mut conn = pool.acquire().await.map_err(ApiError::internal)?;
        let chunks = mcp::chunks(&mut conn, claim);
        pin_mut!(chunks);
        let mut size = 0;
        let mut last = None;
        let mut hasher = Sha256::new();
        while let Some(chunk) = chunks.try_next().await.map_err(ApiError::internal)? {
            let len = chunk.data.len();
            if chunk.offset != size
                || !(1..=MAX_CHUNK).contains(&len)
                || size + len as u64 > claim.size()
            {
                return Err(content_mismatch());
            }
            size += len as u64;
            hasher.update(&chunk.data);
            let bytes = Bytes::from(chunk.data);
            if size == claim.size() {
                last = Some(bytes);
            } else if send.send(Ok(bytes)).await.is_err() {
                return Ok(());
            }
        }
        if size != claim.size() || Sha256Digest(hasher.finalize().into()) != claim.sha256() {
            return Err(content_mismatch());
        }
        last.ok_or_else(content_mismatch)?
    };
    let _ = send.send(Ok(last)).await;
    Ok(())
}

#[derive(Deserialize, Serialize)]
struct Receipt {
    status: u16,
    revision: Option<String>,
    data: Value,
}

impl Receipt {
    async fn capture(response: Response) -> Result<Self, ApiError> {
        let (parts, body) = response.into_parts();
        let revision = parts
            .headers
            .get(header::ETAG)
            .map(|value| value.to_str().map(str::to_owned))
            .transpose()
            .map_err(ApiError::internal)?;
        let bytes = to_bytes(body, RECEIPT_BODY_BYTES)
            .await
            .map_err(ApiError::internal)?;
        let mut data: Value = serde_json::from_slice(&bytes).map_err(ApiError::internal)?;
        data["outcome"] = json!("committed");
        Ok(Self {
            status: parts.status.as_u16(),
            revision,
            data,
        })
    }

    fn replay(value: Value) -> Result<Response, ApiError> {
        serde_json::from_value::<Self>(value)
            .map_err(ApiError::internal)?
            .response()
    }

    fn response(self) -> Result<Response, ApiError> {
        let status = StatusCode::from_u16(self.status).map_err(ApiError::internal)?;
        let mut response = (status, Json(self.data)).into_response();
        if let Some(revision) = self.revision {
            response.headers_mut().insert(
                header::ETAG,
                HeaderValue::try_from(revision).map_err(ApiError::internal)?,
            );
        }
        Ok(response)
    }
}

async fn release(
    state: &Dispatch,
    claim: &CompletionClaim,
    result: Result<Response, ApiError>,
) -> Result<Response, ApiError> {
    let mut conn = state
        .auth
        .pool
        .acquire()
        .await
        .map_err(ApiError::internal)?;
    match mcp::release_complete(&mut conn, claim).await {
        Ok(()) => result,
        Err(mcp::McpStoreError::Fenced) => Ok(unknown()),
        Err(error) => Err(ApiError::internal(error)),
    }
}

fn artifact_receipt(change: RepositoryChange) -> Result<Response, ApiError> {
    let mut response =
        Json(json!({"generation": change.generation, "changed": change.changed})).into_response();
    if let Some(version) = change.version {
        response.headers_mut().insert(
            header::ETAG,
            HeaderValue::try_from(version.to_string()).map_err(ApiError::internal)?,
        );
    }
    Ok(response)
}

fn expired() -> ApiError {
    ApiError::new(
        StatusCode::GONE,
        "upload_expired",
        "Upload has expired or is closed",
    )
}

fn not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "upload_not_found",
        "Upload not found",
    )
}

fn content_mismatch() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "upload_content_mismatch",
        "Upload length or digest does not match",
    )
}

fn progress(code: &'static str, received: u64) -> Response {
    (
        StatusCode::CONFLICT,
        Json(json!({"code": code, "received": received})),
    )
        .into_response()
}

fn unknown() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({"code": "upload_completion_unknown", "outcome": "unknown"})),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maximum_chunk_fits_at_exactly_the_end_of_an_upload() {
        let data = BASE64_STANDARD.encode(vec![0; MAX_CHUNK]);
        let mut value = json!({
            "id": Uuid::nil().to_string(),
            "offset": MAX_BYTES - MAX_CHUNK as u64,
            "chunk_sha256": "0".repeat(64),
            "data": data,
        });
        assert!(matches!(Stage::parse(&value), Ok(Stage::Chunk { .. })));
        value["offset"] = json!(MAX_BYTES - MAX_CHUNK as u64 + 1);
        assert!(Stage::parse(&value).is_err());
    }
}
