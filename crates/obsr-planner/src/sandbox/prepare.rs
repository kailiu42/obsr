//! Stage the immutable sources, previous signatures, and runner request.

use std::{
    fs, io,
    path::Path,
    time::{Duration, SystemTime},
};

use anyhow::{Context as _, Result, ensure};
use bytes::Bytes;
use futures_util::{Stream, TryStreamExt as _};
use obsr_model::types::{ProjectName, Sha256};
use obsr_storage_client::{
    layer_tree::{LayerBlobSource, LayerCache},
    v1::layers::{LayerManifest, MAX_LAYER_JSON_BYTES},
};
use reqwest::StatusCode;
use rustix::fs::{self as at, AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags};

use super::{PrepareSpec, TransferClient, bounded_body, stream_error};
use crate::output::{PREVIOUS_COMPRESSED_LIMIT, extract_previous};

const DOMAIN: &str = "/obsr/domain";
const REQUEST_LIMIT: usize = 8 * 1024 * 1024;
const LAYER_RETENTION: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);

pub(crate) async fn run() -> Result<()> {
    let mut spec: PrepareSpec = serde_json::from_slice(
        &tokio::fs::read("/obsr/config/request.json")
            .await
            .context("read planner prepare specification")?,
    )
    .context("decode planner prepare specification")?;
    let client = TransferClient::load().await?;
    let cache = LayerCache::open(Path::new(DOMAIN).join("layers")).await?;
    if let Some(cutoff) = SystemTime::now().checked_sub(LAYER_RETENTION) {
        cache.gc(cutoff).await?;
    }

    let tool = &spec.inputs.bitbake;
    let source = Snapshot::new(&client, &tool.project, tool.snapshot_id);
    let tree = cache.assemble(source.manifest().await?, &source).await?;
    let tree_root = at::open(tree.path(), DIRECTORY | OFlags::NOFOLLOW, Mode::empty())?;
    if let Some(subdir) = &tool.subdir {
        // The source subPath must be a directory, not a symlink into the PVC.
        at::openat2(
            &tree_root,
            subdir.as_str(),
            DIRECTORY,
            Mode::empty(),
            RESOLVE,
        )
        .context("open selected BitBake source directory")?;
    }
    tokio::fs::create_dir_all("/obsr/bitbake-meta/source").await?;
    tokio::fs::write("/obsr/bitbake-meta/commit", tool.commit.as_str()).await?;

    for layer in &spec.inputs.layers {
        let source = Snapshot::new(&client, &layer.project, layer.snapshot_id);
        // The Pod mounts the complete tree read-only under layer.mount.
        let _tree = cache.assemble(source.manifest().await?, &source).await?;
    }

    let previous = stage_previous(
        &client,
        &mut spec.request,
        spec.previous_context_id.is_some(),
    )
    .await?;
    if spec.fetch_manifest {
        let response = client.get(&["v1", "fetch-manifest"]).await?;
        ensure!(
            response.status() == StatusCode::OK,
            "missing fetch manifest for this attempt"
        );
        let body = bounded_body(response, REQUEST_LIMIT).await?;
        spec.request["downloads"] =
            serde_json::from_slice(&body).context("decode frozen fetch manifest")?;
    }
    let commit = spec.inputs.bitbake.commit;
    tokio::task::spawn_blocking(move || -> Result<()> {
        if spec.request["cache"]["parse"] == true {
            prepare_cache(
                &Path::new(DOMAIN).join("parse-cache"),
                commit.as_str(),
                spec.parse_cache_max_bytes,
            )?;
        }
        if let Some(bytes) = previous {
            extract_previous(&bytes, Path::new("/obsr/previous"))?;
        }
        let request = serde_json::to_vec(&spec.request)?;
        ensure!(
            request.len() <= REQUEST_LIMIT,
            "planner runner request exceeds 8 MiB"
        );
        fs::write("/obsr/in/request.json", request).context("write planner runner request")?;
        Ok(())
    })
    .await??;

    let request = client.client.post(client.url(&["v1", "prepared"])?);
    let status = client.request(request).await?.status();
    ensure!(
        status == StatusCode::NO_CONTENT,
        "prepare receipt returned {status}"
    );
    Ok(())
}

async fn stage_previous(
    client: &TransferClient,
    request: &mut serde_json::Value,
    expected: bool,
) -> Result<Option<Vec<u8>>> {
    let response = client.get(&["v1", "previous-request"]).await?;
    let status = response.status();
    if status == StatusCode::NOT_FOUND {
        ensure!(
            !expected,
            "missing previous planner request for this attempt"
        );
        return Ok(None);
    }
    ensure!(
        expected && status == StatusCode::OK,
        "unexpected previous request transfer status {status}"
    );
    let body = bounded_body(response, REQUEST_LIMIT).await?;
    let previous: serde_json::Value =
        serde_json::from_slice(&body).context("decode previous planner request fields")?;
    let has_sigdata = previous
        .get("sigdata")
        .and_then(serde_json::Value::as_object)
        .is_some_and(|entries| !entries.is_empty());
    request
        .as_object_mut()
        .context("expected a planner runner request object")?
        .insert("previous".to_owned(), previous);
    if !has_sigdata {
        return Ok(None);
    }
    let response = client.get(&["v1", "previous"]).await?;
    let status = response.status();
    ensure!(
        status == StatusCode::OK,
        "previous signature transfer returned {status}"
    );
    Ok(Some(
        bounded_body(response, PREVIOUS_COMPRESSED_LIMIT).await?,
    ))
}

struct Snapshot<'a> {
    client: &'a TransferClient,
    project: &'a ProjectName,
    snapshot: String,
}

impl<'a> Snapshot<'a> {
    fn new(client: &'a TransferClient, project: &'a ProjectName, snapshot: i64) -> Self {
        Self {
            client,
            project,
            snapshot: snapshot.to_string(),
        }
    }

    async fn manifest(&self) -> Result<LayerManifest> {
        let response = self
            .client
            .get(&[
                "v1",
                "layers",
                self.project.as_str(),
                &self.snapshot,
                "manifest",
            ])
            .await?;
        ensure!(
            response.status() == StatusCode::OK,
            "layer manifest transfer returned {}",
            response.status()
        );
        let body = bounded_body(response, MAX_LAYER_JSON_BYTES).await?;
        serde_json::from_slice(&body).context("decode layer manifest")
    }
}

impl LayerBlobSource for Snapshot<'_> {
    async fn download(
        &self,
        digest: &Sha256,
    ) -> io::Result<impl Stream<Item = io::Result<Bytes>> + Send> {
        let response = self
            .client
            .get(&[
                "v1",
                "layers",
                self.project.as_str(),
                &self.snapshot,
                "blobs",
                digest.as_str(),
            ])
            .await
            .map_err(io::Error::other)?;
        if response.status() != StatusCode::OK {
            return Err(io::Error::other(format!(
                "layer blob transfer returned {}",
                response.status()
            )));
        }
        Ok(response.bytes_stream().map_err(stream_error))
    }
}

fn prepare_cache(root: &Path, commit: &str, limit: u64) -> Result<()> {
    // The commit is used as a pathname, independently of the runner's checks.
    ensure!(
        commit.len() == 40
            && commit
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid BitBake cache commit"
    );
    match at::open(root, DIRECTORY | OFlags::NOFOLLOW, Mode::empty()) {
        Ok(fd) => {
            if exceeds_watermark(Dir::new(fd)?, limit)? {
                fs::remove_dir_all(root)?;
            }
        }
        Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(error).context("open planner parse cache"),
    }
    fs::create_dir_all(root)?;
    let parent = at::open(root, DIRECTORY | OFlags::NOFOLLOW, Mode::empty())?;
    match at::mkdirat(&parent, commit, Mode::from_raw_mode(0o755)) {
        Ok(()) => {}
        Err(rustix::io::Errno::EXIST) => {
            let meta = at::statat(&parent, commit, AtFlags::SYMLINK_NOFOLLOW)?;
            if !FileType::from_raw_mode(meta.st_mode).is_dir() {
                at::unlinkat(&parent, commit, AtFlags::empty())?;
                at::mkdirat(&parent, commit, Mode::from_raw_mode(0o755))?;
            }
        }
        Err(error) => return Err(error).context("create BitBake commit cache"),
    }
    Ok(())
}

fn exceeds_watermark(root: Dir, limit: u64) -> io::Result<bool> {
    // Charged even for zero-length files so a tree with no payload still has a bound.
    const MIN_ENTRY_BYTES: u64 = 4096;
    const MAX_DEPTH: usize = 64;
    let mut usage = 0u64;
    let mut stack = vec![root];
    loop {
        let depth = stack.len();
        let Some(dir) = stack.last_mut() else {
            break;
        };
        let Some(entry) = dir.next().transpose()? else {
            stack.pop();
            continue;
        };
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        let fd = dir.fd()?;
        let metadata = at::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW)?;
        let blocks = u64::try_from(metadata.st_blocks).unwrap_or(0);
        usage = usage.saturating_add(blocks.saturating_mul(512).max(MIN_ENTRY_BYTES));
        if usage > limit {
            return Ok(true);
        }
        if FileType::from_raw_mode(metadata.st_mode).is_dir() {
            if depth == MAX_DEPTH {
                return Ok(true);
            }
            let child = at::openat2(fd, name, DIRECTORY, Mode::empty(), RESOLVE)?;
            stack.push(Dir::new(child)?);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_eviction_does_not_touch_symlink_targets() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let domain = temp.path();
        let cache = domain.join("parse-cache");
        let sibling = domain.join("layers");
        let commit = "0".repeat(40);
        fs::create_dir_all(&cache)?;
        fs::create_dir_all(&sibling)?;
        fs::write(sibling.join("blob"), b"immutable layer")?;
        std::os::unix::fs::symlink(&sibling, cache.join(&commit))?;

        prepare_cache(&cache, &commit, 0)?;

        assert!(cache.join(&commit).symlink_metadata()?.is_dir());
        assert_eq!(fs::read(sibling.join("blob"))?, b"immutable layer");
        Ok(())
    }
}
