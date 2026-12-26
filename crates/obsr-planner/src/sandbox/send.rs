//! Send bounded runner artifacts from read-only mounts.

use std::{
    collections::HashSet,
    fs::File,
    io::{self, Read as _, Seek as _},
    os::fd::AsFd,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context as _, Result, bail, ensure};
use bytes::Bytes;
use futures_util::{Stream, TryStreamExt as _, stream};
use obsr_model::{
    types::Sha256,
    yocto::{LayerPath, YoctoFetchOutput},
};
use obsr_storage_client::v1::repr_digest_header;
use reqwest::{StatusCode, header};
use rustix::{
    fs::{self, Mode, OFlags, ResolveFlags},
    path::DecInt,
};
use sha2::{Digest as _, Sha256 as Hasher};
use tempfile::NamedTempFile;
use tokio::{
    io::{AsyncRead, AsyncReadExt as _},
    time::{Instant, sleep_until},
};
use tokio_util::io::ReaderStream;

use super::{RETRY_DELAY, SMALL_REQUEST_TIMEOUT, TransferClient, TransferMode, retry_status};
use crate::{
    job::PACK_PATH,
    output::{DiffLimits, OutputError, TARGET_LIMIT, pack_attribution},
    transfer::is_native_download_path,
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
            let out = open_dir("/obsr/out")?;
            let proc_fds = open_dir("/proc/self/fd")?;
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
    let (file, size) = open_regular(dir, name)?;
    ensure!(size <= limit as u64, SendOutputError::TooLarge);
    ensure!(size != 0, SendOutputError::InvalidLength);
    Ok(Upload {
        file,
        size,
        _spool: None,
    })
}

pub(crate) async fn run_resolve() -> Result<()> {
    let limit = std::env::var("OBSR_PLANNER_PLAN_LIMIT")?.parse()?;
    let client = TransferClient::load().await?;
    let report = tokio::task::spawn_blocking(move || {
        read_output(&open_dir("/obsr/out")?, "resolve.json", limit)
    })
    .await??;
    put_output(&client, "output", report).await
}

pub(crate) async fn run_fetch() -> Result<()> {
    let report_limit = std::env::var("OBSR_PLANNER_PLAN_LIMIT")?.parse()?;
    let file_limit: u64 = std::env::var("OBSR_PLANNER_DOWNLOAD_FILE_LIMIT")?.parse()?;
    let total_limit: u64 = std::env::var("OBSR_PLANNER_DOWNLOAD_TOTAL_LIMIT")?.parse()?;
    let client = TransferClient::load_for(TransferMode::DownloadSender).await?;
    let (report, downloads) = tokio::task::spawn_blocking(move || -> Result<_> {
        Ok((
            read_output(&open_dir("/obsr/out")?, "fetch.json", report_limit)?,
            open_dir("/obsr/work/downloads")?,
        ))
    })
    .await??;
    let output: YoctoFetchOutput =
        serde_json::from_slice(&report).map_err(|_| SendOutputError::Invalid)?;
    let mut seen = HashSet::new();
    let mut remaining = total_limit;
    for item in &output.downloads {
        ensure!(seen.insert(&item.filename), SendOutputError::Invalid);
        let name = item.filename.clone();
        let dir = downloads.try_clone()?;
        let (file, size, sha256) = tokio::task::spawn_blocking(move || {
            let (mut file, size) = open_download(&dir, &name, file_limit.min(remaining))?;
            let digest = hash_download(&mut file, size)?;
            Ok::<_, anyhow::Error>((file, size, digest))
        })
        .await??;
        remaining -= size;
        put_download(&client, &downloads, &item.filename, file, size, &sha256).await?;
    }
    put_output(&client, "fetch-report", report).await
}

async fn put_output(client: &TransferClient, name: &str, body: Vec<u8>) -> Result<()> {
    let request = client
        .client
        .put(client.url(&["v1", name])?)
        .timeout(SMALL_REQUEST_TIMEOUT)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Bytes::from(body));
    let status = client.request(request).await?.status();
    if status == StatusCode::PAYLOAD_TOO_LARGE {
        return Err(SendOutputError::TooLarge.into());
    }
    // A lost acknowledgement can be replayed against a one-use report slot.
    ensure!(
        matches!(status, StatusCode::NO_CONTENT | StatusCode::CONFLICT),
        "planner {name} upload returned {status}"
    );
    Ok(())
}

async fn put_download(
    client: &TransferClient,
    dir: &File,
    name: &LayerPath,
    mut file: File,
    size: u64,
    sha256: &Sha256,
) -> Result<()> {
    let segments: Vec<_> = ["v1", "downloads"]
        .into_iter()
        .chain(name.as_str().split('/'))
        .collect();
    let url = client.url(&segments)?;
    let digest = repr_digest_header(sha256);
    // The controller bounds the body by the attempt deadline, and Kubernetes
    // bounds the sender by the Job deadline. The retry window only bounds
    // retries, not an active multi-GiB upload.
    let mut deadline = None;
    loop {
        let reader = tokio::fs::File::from_std(file).take(size);
        let response = client
            .client
            .put(url.clone())
            .header(header::AUTHORIZATION, client.authorization.clone())
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CONTENT_LENGTH, size)
            .header("repr-digest", &digest)
            .body(reqwest::Body::wrap_stream(ReaderStream::new(reader)))
            .send()
            .await;
        match &response {
            Ok(response) if response.status() == StatusCode::NO_CONTENT => return Ok(()),
            Ok(response) if response.status() == StatusCode::PAYLOAD_TOO_LARGE => {
                return Err(SendOutputError::TooLarge.into());
            }
            Ok(response)
                if matches!(
                    response.status(),
                    StatusCode::BAD_REQUEST
                        | StatusCode::CONFLICT
                        | StatusCode::UNPROCESSABLE_ENTITY
                ) =>
            {
                return Err(SendOutputError::Invalid.into());
            }
            Ok(response) if !retry_status(response.status()) => {
                bail!("planner download upload returned {}", response.status());
            }
            _ => {}
        }
        let now = Instant::now();
        let until = *deadline.get_or_insert(
            now.checked_add(client.retry.max(Duration::from_secs(1)))
                .context("invalid planner transfer retry window")?,
        );
        if now >= until {
            return match response {
                Ok(response) => bail!("planner download upload returned {}", response.status()),
                Err(error) => Err(error.without_url()).context("planner download upload failed"),
            };
        }
        drop(response);
        sleep_until(until.min(now + RETRY_DELAY)).await;
        let dir = dir.try_clone()?;
        let name = name.clone();
        file = tokio::task::spawn_blocking(move || {
            let (file, actual) = open_download(&dir, &name, size)?;
            ensure!(actual == size, SendOutputError::Invalid);
            Ok::<_, anyhow::Error>(file)
        })
        .await??;
    }
}

fn open_dir(path: &str) -> Result<File> {
    Ok(File::from(fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?))
}

fn open_regular(dir: &impl AsFd, name: &str) -> Result<(File, u64)> {
    let fd = fs::openat2(
        dir,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .map_err(|error| match error {
        rustix::io::Errno::NOENT
        | rustix::io::Errno::ACCESS
        | rustix::io::Errno::LOOP
        | rustix::io::Errno::NOTDIR
        | rustix::io::Errno::XDEV
        | rustix::io::Errno::NXIO => SendOutputError::Invalid.into(),
        _ => anyhow::Error::from(io::Error::from(error)),
    })
    .with_context(|| format!("open planner {name}"))?;
    let file = File::from(fd);
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), SendOutputError::Invalid);
    Ok((file, metadata.len()))
}

fn read_output(dir: &impl AsFd, name: &str, limit: usize) -> Result<Vec<u8>> {
    let (file, size) = open_regular(dir, name)?;
    ensure!(size <= limit as u64, SendOutputError::TooLarge);
    let mut bytes = Vec::new();
    file.take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, SendOutputError::TooLarge);
    Ok(bytes)
}

fn open_download(dir: &File, name: &LayerPath, limit: u64) -> Result<(File, u64)> {
    ensure!(is_native_download_path(name), SendOutputError::Invalid);
    let (file, size) = open_regular(dir, name.as_str())?;
    ensure!(size <= limit, SendOutputError::TooLarge);
    Ok((file, size))
}

fn hash_download(file: &mut File, size: u64) -> Result<Sha256> {
    let mut hasher = Hasher::new();
    let mut bytes = file.take(size.saturating_add(1));
    let mut buffer = [0; 64 * 1024];
    loop {
        let read = bytes.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    ensure!(bytes.limit() == 1, SendOutputError::Invalid);
    file.rewind()?;
    Ok(hex::encode(hasher.finalize()).parse()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn download_sender_can_stream_past_small_request_timeout() -> Result<()> {
        use axum::{Router, routing::put};
        use futures_util::StreamExt as _;
        use tokio::{net::TcpListener, time};

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/", listener.local_addr()?);
        let app = Router::new().route(
            "/",
            put(|body: Bytes| async move {
                if body.as_ref() == b"ab" {
                    StatusCode::NO_CONTENT
                } else {
                    StatusCode::BAD_REQUEST
                }
            }),
        );
        let short_timeout = Duration::from_millis(50);
        let upload = |mode: TransferMode| {
            let url = url.as_str();
            async move {
                let client = mode.client_builder().https_only(false).build()?;
                let body = stream::once(async { Ok::<_, io::Error>(Bytes::from_static(b"a")) })
                    .chain(stream::once(async move {
                        time::sleep(short_timeout * 2).await;
                        Ok(Bytes::from_static(b"b"))
                    }));
                client
                    .put(url)
                    .header(header::CONTENT_LENGTH, 2_u64)
                    .body(reqwest::Body::wrap_stream(body))
                    .send()
                    .await
            }
        };
        tokio::select! {
            result = axum::serve(listener, app) => result.context("test upload server exited"),
            result = time::timeout(Duration::from_secs(3), async {
                let error = upload(TransferMode::Bounded(short_timeout)).await.unwrap_err();
                assert!(error.is_timeout(), "{error}");
                let response = upload(TransferMode::DownloadSender).await?;
                assert_eq!(response.status(), StatusCode::NO_CONTENT);
                Ok(())
            }) => result?,
        }
    }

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

    #[test]
    fn download_sender_only_opens_regular_non_reserved_paths_beneath_the_mount() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path();
        std::fs::create_dir(path.join("nested"))?;
        std::fs::create_dir(path.join("git2"))?;
        std::fs::write(path.join("nested/source.tar"), b"abc")?;
        std::fs::write(path.join("git2/source.tar"), b"abc")?;
        let git_archive: LayerPath = "git2_example.org.repo.tar.gz".parse()?;
        std::fs::write(path.join(git_archive.as_str()), b"git")?;
        std::fs::write(path.join("source.tar.done"), b"abc")?;
        std::fs::write(path.join("source.tar.lock"), b"abc")?;
        std::fs::write(path.join("source.tar.tmp"), b"abc")?;
        std::fs::write(path.join("source.tar.partial"), b"abc")?;
        std::os::unix::fs::symlink("nested", path.join("dirlink"))?;
        std::os::unix::fs::symlink("nested/source.tar", path.join("filelink"))?;
        let dir = File::open(path)?;
        for path in [
            "git2/source.tar",
            "source.tar.done",
            "source.tar.lock",
            "source.tar.tmp",
            "source.tar.partial",
            "dirlink/source.tar",
            "filelink",
            "nested",
        ] {
            let error = open_download(&dir, &path.parse()?, 10).unwrap_err();
            assert_eq!(exit_code(&error), Some(INVALID_OUTPUT), "{path}");
        }
        assert!("../source.tar".parse::<LayerPath>().is_err());
        let (mut archive, _) = open_download(&dir, &git_archive, 3)?;
        let mut content = [0; 3];
        archive.read_exact(&mut content)?;
        assert_eq!(&content, b"git");
        let name: LayerPath = "nested/source.tar".parse()?;
        let error = open_download(&dir, &name, 2).unwrap_err();
        assert_eq!(exit_code(&error), Some(OUTPUT_TOO_LARGE));
        let (mut file, size) = open_download(&dir, &name, 3)?;
        let digest = hash_download(&mut file, size)?;
        assert_eq!(
            digest.as_str(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(file.stream_position()?, 0);
        Ok(())
    }
}
