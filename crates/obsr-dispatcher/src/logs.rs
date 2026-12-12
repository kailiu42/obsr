//! Attempt-scoped live logs. The staged logfile remains authoritative.

use obsr_db::advisory;
use obsr_db::build::jobs::JobAttempt;
use obsr_db::redis::{Redis, RedisOp, best_effort};
use obsr_proto::capability::VerifiedCapability;
use obsr_proto::worker::v1::{StreamLogRequest, StreamLogResponse};
use tonic::{Request, Status, Streaming};

use crate::auth::Identity;
use crate::{Gateway, capability, unavailable};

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
    let lock = format!("{job_id}:{attempt}");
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
        let end = chunk
            .offset
            .checked_add(chunk.data.len() as u64)
            .ok_or_else(|| Status::invalid_argument("log chunk end offset overflow"))?;
        let acknowledged = append(g, redis, &lock, &job, &capability, &chunk, end).await?;
        received_offset = received_offset.max(acknowledged);
        let Some(next) = stream.message().await? else {
            return Ok(StreamLogResponse { received_offset });
        };
        chunk = next;
    }
}

async fn append(
    g: &Gateway,
    redis: &Redis,
    lock: &str,
    job: &str,
    capability: &VerifiedCapability,
    chunk: &StreamLogRequest,
    end: u64,
) -> Result<u64, Status> {
    // Different starts can overlap even though Valkey rejects non-increasing
    // stream IDs. Serialize the tail read and append, never the client's stream.
    let mut tx = g.0.db.pool().begin().await.map_err(unavailable)?;
    advisory::xact_lock(&mut tx, "dispatcher-log", lock)
        .await
        .map_err(unavailable)?;
    let attempt = chunk.attempt;
    let tail = best_effort(RedisOp::LogEnd, redis.log_end(job, attempt).await)
        .ok_or_else(|| Status::unavailable("could not read live log offset"))?
        .unwrap_or(0);
    // Waiting for the lock or the tail read can outlive the capability.
    if capability.is_expired(capability::unix_seconds(g.0.clock.now())?) {
        return Err(Status::unauthenticated("job capability expired"));
    }
    let received = if chunk.data.is_empty() || tail >= end {
        // Never acknowledge bytes beyond this client's segment, even if a
        // concurrent stream has already written them.
        tail.min(end)
    } else {
        let start = tail.max(chunk.offset);
        let skip = (start - chunk.offset) as usize;
        best_effort(
            RedisOp::AppendLog,
            redis
                .append_log(job, attempt, start, &chunk.data[skip..])
                .await,
        )
        .ok_or_else(|| Status::unavailable("could not append live log chunk"))?;
        end
    };
    tx.commit().await.map_err(unavailable)?;
    Ok(received)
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
