//! Host-only cache access for an offline Yocto build.

use std::{
    collections::{HashMap, hash_map::Entry},
    fs::{self, DirBuilder, Permissions},
    io,
    os::{
        fd::AsRawFd as _,
        unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _},
    },
    path::Path,
    pin::Pin,
    task::{Context as PollContext, Poll},
};

use anyhow::{Context as _, Result, ensure};
use obsr_model::{types::Sha256, yocto::download_mirror_path};
use obsr_proto::worker::v1::{YoctoInputKind, YoctoTask};
use obsr_storage_client::{
    cache::{CacheClass, CacheKey},
    worker::{CacheClient, CapabilitySource},
};
use rustix::fs::{Mode, OFlags, open};
use sha2::{Digest as _, Sha256 as Hasher};
use tokio::{
    fs::File,
    io::{AsyncReadExt as _, AsyncWrite},
    net::UnixListener,
};

mod relay;
mod writeback;

pub(super) use relay::relays;
pub(super) use writeback::writeback;

const CHUNK_BYTES: usize = 64 * 1024;
const READ_ONLY: u32 = 0o444;

fn domains(task: &YoctoTask) -> Result<&[i64]> {
    match task.execution.as_ref() {
        Some(execution) if !execution.domain_chain.is_empty() => Ok(&execution.domain_chain),
        _ => anyhow::bail!("missing Yocto cache domain chain"),
    }
}

/// Bind inside an existing host-owned directory, even when its full path
/// exceeds sockaddr_un's limit. The sandbox connects via its short mount path.
pub(super) fn bind(dir: &Path, name: &str) -> io::Result<UnixListener> {
    let fd = open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let path = format!("/proc/self/fd/{}/{name}", fd.as_raw_fd());
    UnixListener::bind(path)
}

/// Materialize each pinned download at its native BitBake mirror path, sharing only
/// verified immutable inodes. The caller mounts the mirror read-only into the build.
pub(super) async fn downloads(
    client: &CacheClient,
    cap: &impl CapabilitySource,
    task: &YoctoTask,
    cache: &Path,
    mirror: &Path,
    max_bytes: u64,
) -> Result<()> {
    let inputs = download_inputs(task)?;
    private_dir(mirror)?;
    ensure!(
        fs::read_dir(mirror)?.next().is_none(),
        "Yocto download mirror must be empty"
    );
    if inputs.is_empty() {
        return Ok(());
    }
    let blobs = cache.join("download-blobs");
    private_dir(&blobs)?;
    let mut buffer = vec![0; CHUNK_BYTES];
    let mut remaining = max_bytes;
    for (name, (key, digest)) in inputs {
        let dest = mirror.join(name);
        if let Some(parent) = dest.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let blob = blobs.join(digest.as_str());
        if let Some(size) = link_verified(&blob, &dest, &digest, remaining, &mut buffer).await? {
            remaining -= size;
            continue;
        }

        // The cache pruner may remove a published blob at any time. Link directly
        // from the verified staging inode before allowing the pruner to see it.
        let temp = tempfile::NamedTempFile::new_in(cache)?;
        let mut file = LimitedFile {
            file: File::from_std(temp.reopen()?),
            remaining,
        };
        let metadata = client
            .read(&key, &digest, cap, &mut file)
            .await
            .context("fetch pinned Yocto download")?;
        remaining -= metadata.size;
        file.file
            .set_permissions(Permissions::from_mode(READ_ONLY))
            .await?;
        drop(file);
        tokio::fs::hard_link(temp.path(), &dest).await?;
        // An existing inode can only be a corrupt entry or a concurrent
        // publication of these same bytes. Replacing it does not change links.
        temp.persist(blob)
            .context("publish verified Yocto download")?;
    }
    Ok(())
}

fn download_inputs(task: &YoctoTask) -> Result<HashMap<String, (CacheKey, Sha256)>> {
    let mut inputs = HashMap::new();
    let domains = domains(task)?;
    for domain in domains {
        for input in task.inputs.iter().filter(|input| {
            input.kind == YoctoInputKind::Download as i32 && input.domain == *domain
        }) {
            let key = CacheKey::new(input.domain, CacheClass::Download, &input.path)?;
            let digest: Sha256 = input.sha256.parse()?;
            match inputs.entry(download_mirror_path(key.path())?.to_owned()) {
                Entry::Vacant(entry) => {
                    entry.insert((key, digest));
                }
                Entry::Occupied(entry) => ensure!(
                    entry.get().1 == digest,
                    "conflicting pinned Yocto downloads for one mirror path"
                ),
            }
        }
    }
    for path in inputs.keys() {
        ensure!(
            !Path::new(path)
                .ancestors()
                .skip(1)
                .filter_map(Path::to_str)
                .any(|parent| inputs.contains_key(parent)),
            "Yocto download paths overlap"
        );
    }
    Ok(inputs)
}

async fn link_verified(
    blob: &Path,
    dest: &Path,
    digest: &Sha256,
    remaining: u64,
    buffer: &mut [u8],
) -> Result<Option<u64>> {
    match tokio::fs::hard_link(blob, dest).await {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("link cached Yocto download"),
    }
    let verified = verify_blob(dest, digest, remaining, buffer).await;
    if !matches!(&verified, Ok(Some(_))) {
        let removed = tokio::fs::remove_file(dest).await;
        if verified.is_ok() {
            removed?;
        }
    }
    verified
}

async fn verify_blob(
    path: &Path,
    digest: &Sha256,
    remaining: u64,
    buffer: &mut [u8],
) -> Result<Option<u64>> {
    let fd = match open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::LOOP) => return Ok(None),
        Err(error) => return Err(error).context("open cached Yocto download"),
    };
    let mut file = File::from_std(fd.into());
    let metadata = file.metadata().await?;
    if !metadata.is_file() || metadata.mode() & 0o222 != 0 {
        return Ok(None);
    }
    ensure!(
        metadata.len() <= remaining,
        "Yocto downloads exceed the granted disk limit"
    );
    let mut hash = Hasher::new();
    loop {
        let n = file.read(buffer).await?;
        if n == 0 {
            return Ok((hex::encode(hash.finalize()) == digest.as_str()).then_some(metadata.len()));
        }
        hash.update(&buffer[..n]);
    }
}

// The worker CacheClient verifies streams but does not bound their size. Cap
// disk writes independently of any unverified upstream representation headers.
struct LimitedFile {
    file: File,
    remaining: u64,
}

#[derive(Debug, thiserror::Error)]
#[error("Yocto cache transfer exceeds disk limit")]
pub(super) struct TransferLimit;

impl AsyncWrite for LimitedFile {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buffer.len() as u64 > self.remaining {
            return Poll::Ready(Err(io::Error::other(TransferLimit)));
        }
        let n = std::task::ready!(Pin::new(&mut self.file).poll_write(cx, buffer))?;
        self.remaining -= n as u64;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.file).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.file).poll_shutdown(cx)
    }
}

fn private_dir(dir: &Path) -> Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let fd = open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let metadata = fs::File::from(fd).metadata()?;
    ensure!(
        metadata.uid() == rustix::process::geteuid().as_raw() && metadata.mode() & 0o022 == 0,
        "Yocto cache directory must be controlled by the worker"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use obsr_proto::worker::v1::{YoctoExecution, YoctoInputRef};

    use super::*;

    fn download(domain: i64, path: String, contents: &[u8]) -> YoctoInputRef {
        YoctoInputRef {
            kind: YoctoInputKind::Download as i32,
            domain,
            path,
            sha256: hex::encode(Hasher::digest(contents)),
        }
    }

    #[test]
    fn native_download_paths_include_uninative_and_unversion_scm() -> Result<()> {
        let task = YoctoTask {
            execution: Some(YoctoExecution {
                domain_chain: vec![2, 1],
                ..Default::default()
            }),
            inputs: vec![
                download(1, "uninative/checksum/x86_64.tar.xz".into(), b"loader"),
                download(
                    2,
                    format!("obsr-scm/{}/git2_repo.tar.gz", "a".repeat(64)),
                    b"repo",
                ),
            ],
            ..Default::default()
        };
        let inputs = download_inputs(&task)?;
        assert_eq!(inputs["git2_repo.tar.gz"].0.domain(), 2);
        assert_eq!(inputs["uninative/checksum/x86_64.tar.xz"].0.domain(), 1);
        Ok(())
    }

    #[test]
    fn rejects_downloads_pinning_different_bytes_to_one_native_path() {
        let task = YoctoTask {
            execution: Some(YoctoExecution {
                domain_chain: vec![2, 1],
                ..Default::default()
            }),
            inputs: vec![
                download(
                    1,
                    format!("obsr-scm/{}/git2_repo.tar.gz", "a".repeat(64)),
                    b"old",
                ),
                download(
                    2,
                    format!("obsr-scm/{}/git2_repo.tar.gz", "b".repeat(64)),
                    b"new",
                ),
            ],
            ..Default::default()
        };
        assert!(download_inputs(&task).is_err());
    }

    #[tokio::test]
    async fn mirror_links_only_verified_immutable_inodes() -> Result<()> {
        let root = tempfile::tempdir()?;
        let blob = root.path().join("blob");
        let dest = root.path().join("dest");
        let digest = hex::encode(Hasher::digest(b"right")).parse()?;
        let mut buffer = [0; 2];
        fs::write(&blob, b"wrong")?;
        fs::set_permissions(&blob, Permissions::from_mode(READ_ONLY))?;
        assert_eq!(
            link_verified(&blob, &dest, &digest, 5, &mut buffer).await?,
            None
        );
        assert!(!dest.exists());

        fs::remove_file(&blob)?;
        fs::write(&blob, b"right")?;
        assert_eq!(
            link_verified(&blob, &dest, &digest, 5, &mut buffer).await?,
            None
        );
        fs::set_permissions(&blob, Permissions::from_mode(READ_ONLY))?;
        assert!(verify_blob(&blob, &digest, 4, &mut buffer).await.is_err());
        assert_eq!(
            link_verified(&blob, &dest, &digest, 5, &mut buffer).await?,
            Some(5)
        );
        assert_eq!(fs::metadata(&blob)?.ino(), fs::metadata(&dest)?.ino());
        fs::remove_file(blob)?;
        assert_eq!(fs::read(dest)?, b"right");
        Ok(())
    }

    #[tokio::test]
    async fn download_limit_counts_existing_blobs_in_the_job_mirror() -> Result<()> {
        let root = tempfile::tempdir()?;
        let blobs = root.path().join("download-blobs");
        fs::create_dir(&blobs)?;
        let inputs = [("one", &b"123"[..]), ("two", &b"456"[..])]
            .into_iter()
            .map(|(name, bytes)| {
                let input = download(1, name.into(), bytes);
                let path = blobs.join(&input.sha256);
                fs::write(&path, bytes)?;
                fs::set_permissions(path, Permissions::from_mode(READ_ONLY))?;
                Ok(input)
            })
            .collect::<io::Result<_>>()?;
        let task = YoctoTask {
            execution: Some(YoctoExecution {
                domain_chain: vec![1],
                ..Default::default()
            }),
            inputs,
            ..Default::default()
        };
        let client = CacheClient::builder("https://cache.invalid")?.build()?;
        let cap = obsr_proto::capability::CapabilityToken::try_from("obsrcap.test".to_owned())?;
        let mirror = root.path().join("mirror");
        let error = downloads(&client, &cap, &task, root.path(), &mirror, 5)
            .await
            .expect_err("two three-byte inputs cannot fit in the five-byte grant");
        assert_eq!(
            error.to_string(),
            "Yocto downloads exceed the granted disk limit"
        );
        Ok(())
    }
}
