//! Live delivery is best effort; the separately staged logfile is authoritative.

use crate::slot::{Failure, Job};
use obsr_proto::worker::v1::{CancelMode, StreamLogRequest};
use std::{io::SeekFrom, path::Path, time::Duration};
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncSeekExt},
    sync::{mpsc, watch},
    time::{Instant, sleep},
};
use tokio_stream::wrappers::ReceiverStream;

const SEGMENT: u64 = 4 * 1024 * 1024;
const CHUNK: usize = 64 * 1024;
const POLL: Duration = Duration::from_millis(100);

async fn segment(
    path: &Path,
    job_id: u64,
    attempt: u32,
    offset: u64,
    mut done: watch::Receiver<bool>,
    tx: mpsc::Sender<StreamLogRequest>,
) -> std::io::Result<u64> {
    let mut file = File::options()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .await?;
    let metadata = file.metadata().await?;
    if !metadata.is_file() || std::os::unix::fs::MetadataExt::nlink(&metadata) != 1 {
        return Err(std::io::Error::other("invalid build log"));
    }
    file.seek(SeekFrom::Start(offset)).await?;
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut end = offset;
    let mut data = Vec::with_capacity(CHUNK);
    while end - offset < SEGMENT && Instant::now() < deadline {
        let finished = *done.borrow_and_update();
        let limit = CHUNK.min((SEGMENT - (end - offset)) as usize);
        data.resize(limit, 0);
        let count = file.read(&mut data).await?;
        if count == 0 {
            if finished {
                break;
            }
            tokio::select! {
                _=sleep(POLL)=>(),
                _=done.changed()=>(),
                _=tx.closed()=>break,
            }
            continue;
        }
        data.truncate(count);
        let request = StreamLogRequest {
            job_id,
            attempt,
            offset: end,
            data,
        };
        if tx.send(request).await.is_err() {
            break;
        }
        end += count as u64;
        data = Vec::new();
    }
    Ok(end)
}

pub(crate) async fn stream(
    job: &Job,
    done: watch::Receiver<bool>,
    stop: &watch::Sender<CancelMode>,
) {
    let mut offset = 0;
    let path = job.root.join(".build.log");
    loop {
        let finished = *done.borrow();
        if *job.cancel.borrow() == CancelMode::Discard {
            return;
        }
        if !tokio::fs::symlink_metadata(&path)
            .await
            .is_ok_and(|m| m.is_file() && m.len() > offset)
        {
            if finished {
                return;
            }
            sleep(POLL).await;
            continue;
        }
        let (tx, rx) = mpsc::channel(4);
        let deliver = job.rpc(
            |_| Ok(ReceiverStream::new(rx)),
            |mut client, request| async move { client.stream_log(request).await },
        );
        let produce = async {
            segment(&path, job.id, job.attempt, offset, done.clone(), tx)
                .await
                .map_err(|_| Failure::Retry)
        };
        match tokio::try_join!(produce, deliver) {
            Err(Failure::Fenced) => {
                // A cancellation may already require a replacement result (W5).
                stop.send_if_modified(|mode| {
                    if *mode != CancelMode::Unspecified {
                        return false;
                    }
                    *mode = CancelMode::Discard;
                    true
                });
                return;
            }
            Ok((end, reply)) if reply.received_offset > offset && reply.received_offset <= end => {
                offset = reply.received_offset
            }
            _ if finished => return,
            _ => sleep(Duration::from_millis(250)).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resumes_at_acknowledged_byte_and_caps_each_stream() {
        let source = tempfile::NamedTempFile::new().unwrap();
        let data: Vec<_> = (0..SEGMENT + 109).map(|i| (i % 251) as u8).collect();
        tokio::fs::write(source.path(), &data).await.unwrap();
        let (_, done) = watch::channel(true);
        let mut offset = 5;
        for expected in [SEGMENT + 5, data.len() as u64] {
            let (tx, mut rx) = mpsc::channel(2);
            let receive = async {
                let mut cursor = offset;
                while let Some(chunk) = rx.recv().await {
                    let chunk: StreamLogRequest = chunk;
                    assert_eq!((chunk.job_id, chunk.attempt, chunk.offset), (23, 2, cursor));
                    let end = cursor + chunk.data.len() as u64;
                    assert_eq!(chunk.data, &data[cursor as usize..end as usize]);
                    cursor = end;
                }
                cursor
            };
            let (end, received) = tokio::join!(
                segment(source.path(), 23, 2, offset, done.clone(), tx),
                receive
            );
            assert_eq!(end.unwrap(), expected);
            assert_eq!(received, expected);
            offset = received;
        }
    }
}
