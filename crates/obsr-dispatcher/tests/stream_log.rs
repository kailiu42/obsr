#![cfg(feature = "testing")]

mod common;

use std::num::NonZeroUsize;

use obsr_db::redis::LogChunk;
use obsr_db::testing::TestRedis;
use obsr_dispatcher::testing::{WORKER_BEARER, rpc_request};
use obsr_proto::worker::v1::{AssignJob, StreamLogRequest};
use tonic::{Code, Status};

use common::{Fixture, Replica, assign};

fn chunk(assignment: &AssignJob, offset: u64, data: Vec<u8>) -> StreamLogRequest {
    StreamLogRequest {
        job_id: assignment.job_id,
        attempt: assignment.attempt,
        offset,
        data,
    }
}

async fn send(
    replica: &Replica,
    assignment: &AssignJob,
    chunks: impl IntoIterator<IntoIter: Send + 'static, Item = StreamLogRequest>,
) -> Result<u64, Status> {
    let request = rpc_request(
        tokio_stream::iter(chunks),
        WORKER_BEARER,
        Some(&assignment.capability_token),
    )
    .expect("valid worker RPC metadata");
    Ok(replica
        .rpc()
        .stream_log(request)
        .await?
        .into_inner()
        .received_offset)
}

#[tokio::test]
async fn overlapping_streams_on_two_replicas_store_only_one_copy() {
    let fixture = Fixture::start().await;
    let valkey = TestRedis::start().await;
    let redis = valkey.redis();
    let first = fixture.replica(Some(redis.clone())).await;
    let second = fixture.replica(Some(redis.clone())).await;
    fixture.enqueue("live-log").await;
    let mut worker = first.worker("logging-worker", 1).await;
    let job = assign(&mut worker).await;

    let end = send(
        &first,
        &job,
        [
            chunk(&job, 0, b"abcd".to_vec()),
            chunk(&job, 2, b"cdef".to_vec()),
        ],
    )
    .await
    .expect("the first log stream stores six bytes");
    assert_eq!(end, 6);

    let (short, long) = tokio::join!(
        send(&first, &job, [chunk(&job, 4, b"efghi".to_vec())]),
        send(&second, &job, [chunk(&job, 5, b"fghijk".to_vec())]),
    );
    assert_eq!(short.expect("overlapping shorter segment"), 9);
    assert_eq!(long.expect("overlapping longer segment"), 11);

    let end = send(&second, &job, [chunk(&job, 14, b"after gap".to_vec())])
        .await
        .expect("a gap does not stop live delivery");
    assert_eq!(end, 23);
    let mut chunks = redis
        .read_log(
            &job.job_id.to_string(),
            job.attempt,
            ..,
            NonZeroUsize::new(16).expect("positive chunk limit"),
        )
        .await
        .expect("read the stored live log");
    assert_eq!(
        chunks.pop(),
        Some(LogChunk {
            offset: 14,
            data: b"after gap".to_vec(),
        }),
    );
    let mut data = Vec::new();
    for entry in chunks {
        assert_eq!(entry.offset, data.len() as u64, "overlap or unexpected gap");
        data.extend(entry.data);
    }
    assert_eq!(data, b"abcdefghijk");

    drop((worker, first, second));
    fixture.close().await;
    valkey.close().await;
}

#[tokio::test]
async fn invalid_chunks_do_not_create_a_live_log() {
    let fixture = Fixture::start().await;
    let valkey = TestRedis::start().await;
    let replica = fixture.replica(Some(valkey.redis().clone())).await;
    fixture.enqueue("invalid-log").await;
    let mut worker = replica.worker("logging-worker", 1).await;
    let job = assign(&mut worker).await;

    let oversized = chunk(&job, 0, vec![0; 1024 * 1024 + 1]);
    let status = send(&replica, &job, [oversized])
        .await
        .expect_err("a log chunk above 1 MiB must be rejected");
    assert_eq!(status.code(), Code::ResourceExhausted);

    let overflow = chunk(&job, u64::MAX, vec![0]);
    let status = send(&replica, &job, [overflow])
        .await
        .expect_err("a log chunk end must fit in u64");
    assert_eq!(status.code(), Code::InvalidArgument);

    let end = valkey
        .redis()
        .log_end(&job.job_id.to_string(), job.attempt)
        .await
        .expect("read the live log tail");
    assert_eq!(end, None);

    drop((worker, replica));
    fixture.close().await;
    valkey.close().await;
}
