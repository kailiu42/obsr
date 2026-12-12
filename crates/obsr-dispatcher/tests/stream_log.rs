#![cfg(feature = "testing")]

mod common;

use std::num::NonZeroUsize;
use std::time::Duration;

use obsr_db::redis::LogChunk;
use obsr_db::testing::TestRedis;
use obsr_dispatcher::Clock;
use obsr_dispatcher::testing::{WORKER_BEARER, rpc_request};
use obsr_proto::worker::v1::{AssignJob, StreamLogRequest};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Code, Status};

use common::{DEADLINE, Fixture, Replica, assign};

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
async fn expired_capability_cannot_append_to_an_open_stream() {
    let fixture = Fixture::start().await;
    let valkey = TestRedis::start().await;
    let redis = valkey.redis();
    let replica = fixture.replica(Some(redis.clone())).await;
    fixture.enqueue("expiring-log").await;
    let mut worker = replica.worker("logging-worker", 1).await;
    let job = assign(&mut worker).await;
    let id = job.job_id.to_string();
    let (tx, rx) = mpsc::channel(1);
    let request = rpc_request(
        ReceiverStream::new(rx),
        WORKER_BEARER,
        Some(&job.capability_token),
    )
    .expect("valid worker RPC metadata");
    let produce = async {
        tx.send(chunk(&job, 0, b"first".to_vec()))
            .await
            .expect("send first chunk");
        // Wait for the server to authorize the stream and store the first chunk.
        while redis
            .log_end(&id, job.attempt)
            .await
            .expect("read log tail")
            .is_none()
        {
            tokio::task::yield_now().await;
        }
        let now = u64::try_from(fixture.clock.now().unix_timestamp()).expect("fixture time");
        // The capability extends 60s past the lease, plus 30s verifier skew.
        fixture
            .clock
            .advance(Duration::from_secs(job.lease_expires_at + 91 - now));
        tx.send(chunk(&job, 5, b"late".to_vec()))
            .await
            .expect("send late chunk");
        drop(tx);
    };
    let mut client = replica.rpc();
    let (result, ()) = timeout(DEADLINE, async {
        tokio::join!(client.stream_log(request), produce)
    })
    .await
    .expect("log stream completed");
    let status = result.expect_err("expired stream rejected");
    assert_eq!(status.code(), Code::Unauthenticated);
    assert_eq!(
        redis.log_end(&id, job.attempt).await.expect("log tail"),
        Some(5)
    );

    drop((client, worker, replica));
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
