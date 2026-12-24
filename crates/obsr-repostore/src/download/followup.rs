//! Capability-only reads from the winning pesign follow-up.

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::time::Duration;

use axum::body::Body;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response, Result};
use axum::routing::get;
use axum::{Json, Router};
use futures_util::{StreamExt as _, stream};
use obsr_db::build::jobs::{BuildJobRepository as _, JobLease, PgBuildJobs};
use obsr_db::sign::{
    BuildFollowup, BuildFollowupRead, FollowupError, FollowupFile, PgBuildFollowups,
};
use obsr_filestore::{ObjectReader, VolumePath, layout::RepoLayout};
use obsr_model::types::{Attempt, FileName, JobId, Md5, Sha256};
use obsr_proto::capability::VerifiedCapability;
use obsr_storage_client::routes::{WORKER_FOLLOWUP_METADATA_PATH, WORKER_FOLLOWUP_PATH};
use obsr_storage_client::server::auth::{AuthError, WorkerCaller};
use obsr_storage_client::server::response::{BlobRead, ReadMethod, ReadSelection};
use obsr_storage_client::v1::MAX_FOLLOWUP_METADATA_BYTES;
use sha2::{Digest as _, Sha256 as Sha256Hasher};
use time::OffsetDateTime;
use tokio::fs::File;
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _, SeekFrom};
use tokio::time::{Instant, sleep_until, timeout_at};
use tokio_util::io::ReaderStream;

use super::{internal_error, invalid_path, misdirected, not_found, strong_etag};
use crate::signing::PESIGN_MD5_METADATA;
use crate::state::{RepostoreHandle, RepostoreState};

const READ_TTL: Duration = Duration::from_secs(5 * 60);
const RECHECK_INTERVAL: Duration = Duration::from_secs(10);
const MIN_RECHECK_INTERVAL: Duration = Duration::from_secs(1);

type FileRoute = std::result::Result<Path<(JobId, Attempt, FileName)>, PathRejection>;

pub(super) fn routes() -> Router<RepostoreHandle> {
    Router::new()
        .route(WORKER_FOLLOWUP_PATH, get(file).head(only_get))
        .route(WORKER_FOLLOWUP_METADATA_PATH, get(metadata).head(only_get))
}

async fn only_get() -> impl IntoResponse {
    (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "GET")])
}

async fn file(
    WorkerCaller(capability): WorkerCaller,
    State(state): State<RepostoreHandle>,
    route: FileRoute,
    headers: HeaderMap,
) -> Result<Response> {
    let Path((job, attempt, name)) = route.map_err(invalid_path)?;
    let (mut reservation, followup) = reserve(&state, &capability, job, attempt).await?;
    let (path, entry) = select_file(&followup, &name)?;
    let reader = reservation
        .run(state.volume.open_object(&path))
        .await
        .map_err(read_error)?
        .map_err(internal_error)?;
    let mut reader = reservation
        .run(verify(reader, entry.size, &entry.sha256))
        .await
        .map_err(read_error)?
        .map_err(internal_error)?;
    let read = BlobRead::with_etag(
        ReadMethod::Get,
        &headers,
        entry.size,
        strong_etag(&entry.sha256),
        Some(&entry.sha256),
    )?;
    let ReadSelection::Body { offset, length } = read.selection() else {
        unreachable!("GET always selects a response body");
    };
    if offset != 0 {
        reservation
            .run(reader.seek(SeekFrom::Start(offset)))
            .await
            .map_err(read_error)?
            .map_err(internal_error)?;
    }
    let stream = stream::try_unfold(
        (ReaderStream::new(reader.take(length)), reservation, length),
        |(mut reader, mut reservation, remaining)| async move {
            if remaining == 0 {
                return Ok(None);
            }
            let bytes = reservation
                .run(reader.next())
                .await
                .map_err(io::Error::other)?
                .ok_or(io::ErrorKind::UnexpectedEof)??;
            let remaining = remaining - bytes.len() as u64;
            Ok::<_, io::Error>(Some((bytes, (reader, reservation, remaining))))
        },
    );
    Ok(no_cache(read.into_response(Body::from_stream(stream))))
}

async fn metadata(
    WorkerCaller(capability): WorkerCaller,
    State(state): State<RepostoreHandle>,
    path: super::JobRoute,
) -> Result<Response> {
    let Path((job, attempt)) = path.map_err(invalid_path)?;
    let (mut reservation, followup) = reserve(&state, &capability, job, attempt).await?;
    let path = RepoLayout::signed_file(
        job,
        followup.source_attempt,
        followup.source_claim_attempt,
        PESIGN_MD5_METADATA,
    )
    .map_err(internal_error)?;
    let checksums = reservation
        .run(async {
            let reader = state.volume.open_object(&path).await?;
            if reader.len() > MAX_FOLLOWUP_METADATA_BYTES as u64 {
                anyhow::bail!("follow-up metadata exceeds its size limit");
            }
            let mut bytes = Vec::with_capacity(reader.len() as usize);
            File::from_std(reader.into_file())
                .take(MAX_FOLLOWUP_METADATA_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .await?;
            anyhow::ensure!(
                bytes.len() <= MAX_FOLLOWUP_METADATA_BYTES,
                "follow-up metadata exceeds its size limit"
            );
            let checksums: BTreeMap<FileName, Md5> = serde_json::from_slice(&bytes)?;
            let manifest = &followup.manifest;
            anyhow::ensure!(
                checksums.len() == manifest.originals.len() + manifest.signatures.len()
                    && manifest
                        .originals
                        .iter()
                        .chain(&manifest.signatures)
                        .all(|file| checksums.contains_key(basename(&file.name))),
                "follow-up metadata does not match its manifest"
            );
            Ok::<_, anyhow::Error>(checksums)
        })
        .await
        .map_err(read_error)?
        .map_err(internal_error)?;
    Ok(no_cache(Json(checksums).into_response()))
}

fn no_cache(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn select_file<'a>(
    followup: &'a BuildFollowup,
    name: &FileName,
) -> Result<(VolumePath, &'a FollowupFile)> {
    let (file, signed) = followup
        .manifest
        .originals
        .iter()
        .map(|file| (file, false))
        .chain(followup.manifest.signatures.iter().map(|file| (file, true)))
        .find(|(file, _)| basename(&file.name) == name.as_str())
        .ok_or_else(not_found)?;
    let job = followup.job_id;
    let source = followup.source_attempt;
    let path = if signed {
        RepoLayout::signed_file(job, source, followup.source_claim_attempt, &file.name)
    } else {
        RepoLayout::job_file(job, source, &file.name)
    }
    .map_err(internal_error)?;
    if path.as_str() != file.volume_ref {
        return Err(internal_error("noncanonical follow-up volume reference").into());
    }
    Ok((path, file))
}

fn basename(name: &str) -> &str {
    name.rsplit_once('/').map_or(name, |(_, name)| name)
}

async fn verify(reader: ObjectReader, size: u64, expected: &Sha256) -> anyhow::Result<File> {
    anyhow::ensure!(reader.len() == size, "follow-up file has the wrong size");
    let mut reader = File::from_std(reader.into_file());
    let mut hasher = Sha256Hasher::new();
    let mut total = 0;
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let len = reader.read(&mut buffer).await?;
        if len == 0 {
            break;
        }
        total += len as u64;
        anyhow::ensure!(total <= size, "follow-up file grew during verification");
        hasher.update(&buffer[..len]);
    }
    anyhow::ensure!(
        total == size && crate::headers::lower_hex(&hasher.finalize()) == expected.as_str(),
        "follow-up file does not match its manifest"
    );
    reader.rewind().await?;
    Ok(reader)
}

async fn reserve(
    state: &RepostoreState,
    capability: &VerifiedCapability,
    job: JobId,
    attempt: Attempt,
) -> Result<(Reservation, BuildFollowup)> {
    let wire_id = u64::try_from(job.get()).map_err(|_| AuthError::Forbidden)?;
    capability
        .ensure_job(wire_id, attempt.get())
        .map_err(|_| AuthError::Forbidden)?;
    let lease = {
        let mut conn = state.db.pool().acquire().await.map_err(internal_error)?;
        let lease = PgBuildJobs
            .active_leases_for_worker(&mut conn, capability.worker_id())
            .await
            .map_err(internal_error)?
            .into_iter()
            .find(|lease| lease.job.id == job && lease.job.attempt == attempt)
            .ok_or(AuthError::Forbidden)?;
        capability
            .ensure_lease(wire_id, attempt.get(), lease.lease_id.get())
            .map_err(|_| AuthError::Forbidden)?;
        let inputs = PgBuildJobs
            .dispatch_inputs(&mut conn, job)
            .await
            .map_err(internal_error)?
            .filter(|inputs| inputs.job == lease.job)
            .ok_or(AuthError::Forbidden)?;
        if inputs.repo_shard_id != state.shard.id.0 {
            return Err(misdirected().into());
        }
        if !state
            .pesign
            .allows(inputs.prpa.project().as_str(), inputs.package_name.as_str())
        {
            return Err(AuthError::Forbidden.into());
        }
        lease
    };
    let reads = PgBuildFollowups::new(&state.db);
    let read = reads
        .acquire_read(&lease, READ_TTL)
        .await
        .map_err(read_error)?
        .ok_or_else(not_found)?;
    let (permit, followup) = Permit::new(&reads, read);
    if followup.job_id != job
        || followup.source_attempt.get() >= attempt.get()
        || followup.source_task_id <= 0
        || followup.source_claim_attempt <= 0
    {
        return Err(internal_error("invalid follow-up claim identity").into());
    }
    Ok((
        Reservation {
            reads,
            lease,
            source: source_identity(&followup),
            permit,
        },
        followup,
    ))
}

fn read_error(error: FollowupError) -> Response {
    match error {
        FollowupError::Fenced => AuthError::Forbidden.into_response(),
        error => internal_error(error).into_response(),
    }
}

fn source_identity(followup: &BuildFollowup) -> (Attempt, i64, i32) {
    (
        followup.source_attempt,
        followup.source_task_id,
        followup.source_claim_attempt,
    )
}

struct Permit {
    reads: PgBuildFollowups,
    id: i64,
    deadline: Instant,
    recheck: Instant,
}

impl Permit {
    fn new(reads: &PgBuildFollowups, read: BuildFollowupRead) -> (Self, BuildFollowup) {
        let now = Instant::now();
        let remaining = Duration::try_from(read.read_deadline - OffsetDateTime::now_utc())
            .unwrap_or_default()
            .min(READ_TTL);
        let recheck = (remaining / 2)
            .clamp(MIN_RECHECK_INTERVAL, RECHECK_INTERVAL)
            .min(remaining);
        (
            Self {
                reads: reads.clone(),
                id: read.reader_id,
                deadline: now + remaining,
                recheck: now + recheck,
            },
            read.followup,
        )
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let reads = self.reads.clone();
        let id = self.id;
        tokio::spawn(async move {
            if let Err(error) = reads.release_read(id).await {
                tracing::warn!(%error, "could not release follow-up read reservation");
            }
        });
    }
}

struct Reservation {
    reads: PgBuildFollowups,
    lease: JobLease,
    source: (Attempt, i64, i32),
    permit: Permit,
}

impl Reservation {
    async fn run<T>(
        &mut self,
        read: impl Future<Output = T>,
    ) -> std::result::Result<T, FollowupError> {
        tokio::pin!(read);
        loop {
            if Instant::now() >= self.permit.deadline {
                return Err(FollowupError::Fenced);
            }
            tokio::select! {
                biased;
                () = sleep_until(self.permit.recheck) => self.renew().await?,
                result = &mut read => {
                    // The read may have become ready at the same time as the timer.
                    if Instant::now() >= self.permit.deadline {
                        return Err(FollowupError::Fenced);
                    }
                    return Ok(result);
                }
            }
        }
    }

    async fn renew(&mut self) -> std::result::Result<(), FollowupError> {
        // Keep the old reservation until a replacement is committed. Do not
        // resume the read if the gap between reservations might have let GC run.
        let read = timeout_at(
            self.permit.deadline,
            self.reads.acquire_read(&self.lease, READ_TTL),
        )
        .await
        .map_err(|_| FollowupError::Fenced)??
        .ok_or(FollowupError::Fenced)?;
        let (permit, followup) = Permit::new(&self.reads, read);
        if Instant::now() >= self.permit.deadline || source_identity(&followup) != self.source {
            return Err(FollowupError::Fenced);
        }
        self.permit = permit;
        Ok(())
    }
}
