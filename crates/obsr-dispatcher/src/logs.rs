//! Attempt-scoped live logs. The staged logfile remains authoritative.

use obsr_db::build::jobs::JobAttempt;
use obsr_db::redis::{MAX_LOG_END, Redis, RedisOp, best_effort};
use obsr_proto::capability::VerifiedCapability;
use obsr_proto::worker::v1::{StreamLogRequest, StreamLogResponse};
use tonic::{Request, Status, Streaming};

use crate::auth::Identity;
use crate::{Gateway, capability};

const MAX_LOG_CHUNK_BYTES: usize = 1024 * 1024;

/// Streams deduplicated log chunks for the authorized current job attempt.
///
/// # Errors
///
/// Returns a gRPC error for unauthorized attempts, invalid chunks, or an
/// unavailable live log store.
pub async fn stream(
    g: &Gateway,
    identity: &Identity,
    request: Request<Streaming<StreamLogRequest>>,
) -> Result<StreamLogResponse, Status> {
    let (metadata, _, mut stream) = request.into_parts();
    let mut chunk = stream
        .message()
        .await?
        .ok_or_else(|| Status::invalid_argument("empty log stream"))?;
    let job_id = chunk.job_id;
    let attempt = chunk.attempt;
    let capability = capability::authorize(
        g,
        identity,
        &metadata,
        job_id,
        attempt,
        capability::Use::Live,
    )
    .await?
    .capability;
    drop(metadata);

    let redis =
        g.0.redis
            .as_ref()
            .ok_or_else(|| Status::unavailable("live logs are unavailable"))?;
    let job = job_id.to_string();
    let mut received_offset = 0;
    loop {
        if (chunk.job_id, chunk.attempt) != (job_id, attempt) {
            return Err(Status::invalid_argument(
                "log stream changed job or attempt",
            ));
        }
        if chunk.data.len() > MAX_LOG_CHUNK_BYTES {
            return Err(Status::resource_exhausted("log chunk exceeds 1 MiB"));
        }
        if chunk
            .offset
            .checked_add(chunk.data.len() as u64)
            .is_none_or(|end| end > MAX_LOG_END)
        {
            return Err(Status::invalid_argument(
                "log chunk end offset exceeds 2^53",
            ));
        }
        let received = append(g, redis, &job, &capability, &chunk).await?;
        received_offset = received_offset.max(received);
        let Some(next) = stream.message().await? else {
            return Ok(StreamLogResponse { received_offset });
        };
        chunk = next;
    }
}

async fn append(
    g: &Gateway,
    redis: &Redis,
    job: &str,
    capability: &VerifiedCapability,
    chunk: &StreamLogRequest,
) -> Result<u64, Status> {
    if capability.is_expired(capability::unix_seconds(g.0.clock.now())?) {
        return Err(Status::unauthenticated("job capability expired"));
    }
    best_effort(
        RedisOp::AppendLog,
        redis
            .append_log(job, chunk.attempt, chunk.offset, &chunk.data)
            .await,
    )
    .ok_or_else(|| Status::unavailable("could not append live log chunk"))
}

pub(crate) async fn finish(g: &Gateway, job: JobAttempt) {
    if let Some(redis) = &g.0.redis {
        let _ = best_effort(
            RedisOp::FinishLog,
            redis
                .finish_log(&job.id.get().to_string(), job.attempt.get())
                .await,
        );
    }
}
