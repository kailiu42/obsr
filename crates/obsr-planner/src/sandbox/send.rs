//! Read bounded runner artifacts from read-only mounts and upload them once.

use std::{
    fs::File,
    io,
    os::fd::AsFd,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use anyhow::{Context as _, Result, ensure};
use bytes::Bytes;
use futures_util::{Stream, TryStreamExt as _, stream};
use reqwest::{StatusCode, header};
use rustix::{
    fs::{self, Mode, OFlags, ResolveFlags},
    path::DecInt,
};
use tempfile::NamedTempFile;
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio_util::io::ReaderStream;

use super::TransferClient;
use crate::{
    job::PACK_PATH,
    output::{DiffLimits, OutputError, TARGET_LIMIT, pack_attribution},
};

pub(crate) const OUTPUT_TOO_LARGE: i32 = 42;
pub(crate) const INVALID_OUTPUT: i32 = 43;

#[derive(Debug, thiserror::Error)]
enum SendOutputError {
    #[error("planner output exceeds its byte limit")]
    TooLarge,
    #[error("expected a regular planner output file")]
    Invalid,
    #[error("planner output has an invalid byte length")]
    InvalidLength,
}

pub(crate) fn exit_code(error: &anyhow::Error) -> Option<i32> {
    match (
        error.downcast_ref::<SendOutputError>(),
        error.downcast_ref::<OutputError>(),
    ) {
        (Some(SendOutputError::TooLarge), _) | (_, Some(OutputError::TooLarge)) => {
            Some(OUTPUT_TOO_LARGE)
        }
        (Some(_), _) | (_, Some(_)) => Some(INVALID_OUTPUT),
        _ => None,
    }
}

pub(crate) async fn run() -> Result<()> {
    let plan_limit: usize = std::env::var("OBSR_PLANNER_PLAN_LIMIT")?.parse()?;
    let diff_limits = DiffLimits::from_env()?;
    let client = TransferClient::load().await?;
    let (proc_fds, plan, targets, sigdata, diff) =
        tokio::task::spawn_blocking(move || -> Result<_> {
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let out = fs::open("/obsr/out", flags, Mode::empty())?;
            let proc_fds = fs::open("/proc/self/fd", flags, Mode::empty())?;
            let plan = open_output(&out, "plan.json", plan_limit)?;
            let targets = open_output(&out, "targets.json", TARGET_LIMIT)?;
            let mut sigdata = NamedTempFile::new_in(PACK_PATH).context("create sigdata spool")?;
            let mut diff = NamedTempFile::new_in(PACK_PATH).context("create diff spool")?;
            let sizes = pack_attribution(
                Path::new("/obsr/work"),
                diff_limits,
                &mut sigdata,
                &mut diff,
            )?;
            let sigdata = Upload::packed(sigdata, sizes.sigdata)?;
            let diff = sizes
                .diff
                .map(|size| Upload::packed(diff, size))
                .transpose()?;
            Ok((proc_fds, plan, targets, sigdata, diff))
        })
        .await??;

    for (name, upload) in [("output", plan), ("targets", targets), ("sigdata", sigdata)]
        .into_iter()
        .chain(diff.map(|archive| ("diff", archive)))
    {
        let url = client.url(&["v1", name])?;
        let invalid = Arc::new(AtomicBool::new(false));
        let response = client
            .request_replaying(|| {
                ensure!(
                    !invalid.load(Ordering::Relaxed),
                    SendOutputError::InvalidLength
                );
                let file = upload.reopen(&proc_fds)?;
                let body = exact_body(
                    tokio::fs::File::from_std(file),
                    upload.size,
                    invalid.clone(),
                );
                Ok(client
                    .client
                    .put(url.clone())
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .header(header::CONTENT_LENGTH, upload.size)
                    .body(reqwest::Body::wrap_stream(body)))
            })
            .await;
        ensure!(
            !invalid.load(Ordering::Relaxed),
            SendOutputError::InvalidLength
        );
        let status = response?.status();
        if status == StatusCode::PAYLOAD_TOO_LARGE {
            return Err(SendOutputError::TooLarge.into());
        }
        // If the acknowledgement was lost, replay finds the exact upload
        // already registered under this one-use, per-artifact ticket slot.
        ensure!(
            matches!(status, StatusCode::NO_CONTENT | StatusCode::CONFLICT),
            "planner {name} upload returned {status}"
        );
    }
    Ok(())
}

struct Upload {
    file: File,
    size: u64,
    // Keep staged files visible to kubelet's disk-usage accounting until sent.
    _spool: Option<tempfile::TempPath>,
}

impl Upload {
    fn packed(spool: NamedTempFile, size: usize) -> Result<Self> {
        let (file, path) = spool.into_parts();
        let size = size as u64;
        ensure!(
            file.metadata()?.len() == size,
            SendOutputError::InvalidLength
        );
        Ok(Self {
            file,
            size,
            _spool: Some(path),
        })
    }

    fn reopen(&self, proc_fds: &impl AsFd) -> Result<File> {
        // Each retry needs its own offset, including when a previous body was
        // cancelled while a read was in flight. Reopen the pinned inode, not
        // the runner's pathname.
        let fd = fs::openat(
            proc_fds,
            DecInt::from_fd(&self.file),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(File::from(fd))
    }
}

fn exact_body(
    reader: impl AsyncRead + Unpin,
    size: u64,
    invalid: Arc<AtomicBool>,
) -> impl Stream<Item = io::Result<Bytes>> {
    // Check one byte beyond the declared length before yielding the final
    // chunk: HTTP/1 need not poll the stream again once it has sent that chunk.
    stream::try_unfold(
        (
            ReaderStream::new(reader.take(size.saturating_add(1))),
            size,
            invalid,
        ),
        |(mut stream, remaining, invalid)| async move {
            if remaining == 0 {
                return Ok(None);
            }
            let invalid_length = || {
                invalid.store(true, Ordering::Relaxed);
                io::Error::new(io::ErrorKind::InvalidData, SendOutputError::InvalidLength)
            };
            let chunk = stream.try_next().await?.ok_or_else(invalid_length)?;
            let remaining = remaining
                .checked_sub(chunk.len() as u64)
                .ok_or_else(invalid_length)?;
            if remaining == 0 && stream.try_next().await?.is_some() {
                return Err(invalid_length());
            }
            Ok(Some((chunk, (stream, remaining, invalid))))
        },
    )
}

fn open_output(dir: &impl AsFd, name: &str, limit: usize) -> Result<Upload> {
    let fd = fs::openat2(
        dir,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .map_err(|error| match error {
        rustix::io::Errno::NOENT
        | rustix::io::Errno::ACCESS
        | rustix::io::Errno::LOOP
        | rustix::io::Errno::XDEV
        | rustix::io::Errno::NXIO => SendOutputError::Invalid.into(),
        _ => anyhow::Error::from(io::Error::from(error)),
    })
    .with_context(|| format!("open planner {name}"))?;
    let file = File::from(fd);
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), SendOutputError::Invalid);
    let size = metadata.len();
    ensure!(size <= limit as u64, SendOutputError::TooLarge);
    ensure!(size != 0, SendOutputError::InvalidLength);
    Ok(Upload {
        file,
        size,
        _spool: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sender_rejects_symlinks_and_oversized_output() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let real = temp.path().join("file");
        std::fs::write(&real, b"report")?;
        std::os::unix::fs::symlink(&real, temp.path().join("plan.json"))?;
        let dir = File::open(temp.path())?;
        std::fs::File::create(temp.path().join("empty"))?;
        for (name, limit, expected) in [
            ("plan.json", 64, INVALID_OUTPUT),
            ("file", 5, OUTPUT_TOO_LARGE),
            ("empty", 64, INVALID_OUTPUT),
        ] {
            let Err(error) = open_output(&dir, name, limit) else {
                panic!("unexpectedly accepted {name}");
            };
            assert_eq!(exit_code(&error), Some(expected));
        }
        assert_eq!(open_output(&dir, "file", 6)?.size, 6);
        Ok(())
    }

    #[tokio::test]
    async fn streamed_length_checks_short_and_overlong_bodies() -> Result<()> {
        let bytes = [0_u8; 8193];
        for size in [8192, 8193, 8194] {
            let invalid = Arc::new(AtomicBool::new(false));
            let result = exact_body(bytes.as_slice(), size, invalid.clone())
                .try_fold(0, |sent, chunk| async move { Ok(sent + chunk.len()) })
                .await;
            if size == 8193 {
                assert_eq!(result?, bytes.len());
                assert!(!invalid.load(Ordering::Relaxed));
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
                assert!(invalid.load(Ordering::Relaxed));
            }
        }
        Ok(())
    }

    #[test]
    fn retries_read_the_pinned_file_from_the_start() -> Result<()> {
        use std::io::Read as _;

        let temp = tempfile::tempdir()?;
        let path = temp.path().join("plan.json");
        std::fs::write(&path, b"first")?;
        let upload = open_output(&File::open(temp.path())?, "plan.json", 64)?;
        let proc_fds = File::open("/proc/self/fd")?;
        let mut first = upload.reopen(&proc_fds)?;
        let mut middle = [0; 2];
        first.read_exact(&mut middle)?;
        assert_eq!(&middle, b"fi");
        std::fs::remove_file(&path)?;
        std::fs::write(path, b"other")?;
        let mut replay = [0; 5];
        upload.reopen(&proc_fds)?.read_exact(&mut replay)?;
        assert_eq!(&replay, b"first");
        first.read_exact(&mut middle)?;
        assert_eq!(&middle, b"rs");
        Ok(())
    }
}
