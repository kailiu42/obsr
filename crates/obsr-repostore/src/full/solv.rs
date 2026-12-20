use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use futures_util::TryStreamExt;
use obsr_db::build::Target;
use obsr_db::build::binaries::{BinaryRepository, FullBinary, PgBinaries};
use obsr_filestore::{ObjectReader, StoreError, Volume, VolumePath, layout::RepoLayout};
use obsr_model::types::{FileName, MultibuildName, Producer};
use obsr_solv::{BinRef, Pool, RepoId, SolvError};
use sqlx::PgTransaction;

use super::Delta;
use crate::RepostoreState;
use crate::headers::{binary_suffix, is_arch_package};

const REPOSITORY: &str = ":full";
const MAX_GENERATION_BYTES: u64 = 20;

struct SolvEntry {
    name: FileName,
    id: String,
    producer: Option<MultibuildName>,
}

impl From<FullBinary> for SolvEntry {
    fn from(entry: FullBinary) -> Self {
        let producer = match entry.binary.package {
            Producer::Package(package)
                if binary_suffix(entry.name.as_str())
                    .is_some_and(|(_, suffix)| is_arch_package(suffix) || suffix == "apk") =>
            {
                Some(package)
            }
            _ => None,
        };
        Self {
            name: entry.name,
            id: entry.binary.id.to_string(),
            producer,
        }
    }
}

struct Snapshot {
    marker_path: VolumePath,
    solv_path: VolumePath,
    marker: Option<i64>,
    solv: Option<ObjectReader>,
    tx: PgTransaction<'static>,
    latest: i64,
}

impl Snapshot {
    async fn open(state: &RepostoreState, target: &Target) -> Result<Self> {
        let volume = &state.volume;
        let marker_path = RepoLayout::full_generation(target.repository_id, &target.arch)?;
        let solv_path = RepoLayout::full_solv(target.repository_id, &target.arch)?;
        let marker = read_generation(volume, &marker_path).await?;
        let solv = open_if_present(volume, &solv_path).await?;
        let mut tx = state
            .db
            .pool()
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
        let latest = PgBinaries.full_generation(&mut tx, target).await?;
        Ok(Self {
            marker_path,
            solv_path,
            marker,
            solv,
            tx,
            latest,
        })
    }

    fn take_current(&mut self) -> Option<ObjectReader> {
        if self.marker == Some(self.latest) {
            self.solv.take()
        } else {
            None
        }
    }
}

pub(super) async fn current(
    state: &RepostoreState,
    target: &Target,
) -> Result<Option<(u64, ObjectReader)>> {
    let mut snapshot = Snapshot::open(state, target).await?;
    let generation = u64::try_from(snapshot.latest)?;
    let reader = snapshot.take_current();
    snapshot.tx.commit().await?;
    Ok(reader.map(|reader| (generation, reader)))
}

pub(super) async fn materialize(
    state: &RepostoreState,
    target: &Target,
    delta: Option<Delta>,
) -> Result<u64> {
    let mut snapshot = Snapshot::open(state, target).await?;
    let generation = u64::try_from(snapshot.latest)?;
    if snapshot.take_current().is_some() {
        snapshot.tx.commit().await?;
        return Ok(generation);
    }
    // Keep the generation check and any required catalog scan in the same snapshot.
    let Snapshot {
        marker_path,
        solv_path,
        marker,
        solv: old_solv,
        mut tx,
        latest,
    } = snapshot;
    let volume = &state.volume;
    let delta = delta.filter(|delta| {
        old_solv.is_some() && Some(delta.before) == marker && delta.after == latest
    });
    if delta
        .as_ref()
        .is_some_and(|delta| delta.removed.is_empty() && delta.selected.is_empty())
    {
        tx.commit().await?;
        write_object(volume, &marker_path, generation.to_string().into()).await?;
        return Ok(generation);
    }
    let entries = PgBinaries.list_full(&mut tx, target).await?;
    tx.commit().await?;
    let directory = RepoLayout::full(target.repository_id, &target.arch)?;
    if let Some(delta) = delta {
        for name in delta.removed {
            volume.remove_file(&directory.join(name.as_str())?).await?;
        }
        for selection in delta.selected {
            link(
                volume,
                target,
                &directory,
                &selection.name,
                &selection.producer,
                &selection.filename,
                selection.size,
            )
            .await?;
        }
    } else {
        reconcile_links(volume, target, &directory, &entries).await?;
    }

    let old = match old_solv {
        Some(reader) => Some(read_object(reader).await?),
        None => None,
    };
    let entries = entries.into_iter().map(SolvEntry::from).collect();
    let bytes = tokio::task::spawn_blocking({
        let directory = state.root.join(directory.as_str());
        move || update_solv(old, directory, entries)
    })
    .await??;
    write_object(volume, &solv_path, bytes).await?;
    // A stale or missing marker means interruption at any earlier step is replayable.
    write_object(volume, &marker_path, generation.to_string().into()).await?;
    Ok(generation)
}

async fn reconcile_links(
    volume: &Volume,
    target: &Target,
    directory: &VolumePath,
    entries: &[FullBinary],
) -> Result<()> {
    volume.ensure_tree(directory).await?;
    for present in volume.list_tree(directory, usize::MAX).await? {
        // `list_full` returns entries in bytewise name order.
        if entries
            .binary_search_by(|entry| entry.name.as_str().cmp(&present))
            .is_err()
        {
            let path = format!("{directory}/{present}").parse()?;
            volume.remove_file(&path).await?;
        }
    }
    for entry in entries {
        let binary = &entry.binary;
        link(
            volume,
            target,
            directory,
            &entry.name,
            &binary.package,
            &binary.file.filename,
            binary.file.size,
        )
        .await?;
    }
    Ok(())
}

async fn link(
    volume: &Volume,
    target: &Target,
    directory: &VolumePath,
    name: &FileName,
    producer: &Producer,
    filename: &FileName,
    size: u64,
) -> Result<()> {
    let source = RepoLayout::producer(target.repository_id, &target.arch, producer)?
        .join(filename.as_str())?;
    let reader = volume
        .open_object(&source)
        .await
        .with_context(|| format!("opening selected binary {source}"))?;
    ensure!(reader.len() == size, "view has incorrect size for {source}");
    volume
        .link_replace(&source, &directory.join(name.as_str())?)
        .await
        .with_context(|| format!("materializing :full entry {name}"))?;
    Ok(())
}

async fn read_generation(volume: &Volume, marker: &VolumePath) -> Result<Option<i64>> {
    let Some(reader) = open_if_present(volume, marker).await? else {
        return Ok(None);
    };
    if reader.len() > MAX_GENERATION_BYTES {
        return Ok(None);
    }
    let bytes = read_object(reader).await?;
    Ok(str::from_utf8(&bytes)
        .ok()
        .and_then(|generation| generation.parse().ok()))
}

async fn open_if_present(volume: &Volume, path: &VolumePath) -> Result<Option<ObjectReader>> {
    match volume.open_object(path).await {
        Ok(reader) => Ok(Some(reader)),
        Err(StoreError::NotFound) => Ok(None),
        Err(err) => Err(err).with_context(|| format!("opening {path}")),
    }
}

async fn read_object(reader: ObjectReader) -> io::Result<Vec<u8>> {
    let len = reader.len();
    let capacity = usize::try_from(len).map_err(io::Error::other)?;
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(capacity)
        .map_err(io::Error::other)?;
    let mut stream = reader.range(0, len).await.map_err(io::Error::other)?;
    while let Some(bytes) = stream.try_next().await? {
        buffer.extend_from_slice(&bytes);
    }
    Ok(buffer)
}

async fn write_object(volume: &Volume, path: &VolumePath, bytes: Bytes) -> Result<()> {
    let mut writer = volume.writer().await?;
    writer.write_bytes(bytes).await?;
    writer.commit_replace(path).await?;
    Ok(())
}

fn update_solv(old: Option<Vec<u8>>, path: PathBuf, entries: Vec<SolvEntry>) -> Result<Bytes> {
    let bins: Vec<_> = entries
        .iter()
        .map(|entry| BinRef {
            path: Path::new(entry.name.as_str()),
            id: &entry.id,
        })
        .collect();
    let producers: HashMap<_, _> = entries
        .iter()
        .filter_map(|entry| Some((entry.id.as_str(), entry.producer.as_ref()?.as_str())))
        .collect();
    let mut pool = Pool::new();
    if let Some(old) = old {
        match pool.repo_from_solv(REPOSITORY, &old) {
            Ok(repo) => match pool.update_from_bins(repo, &path, &bins) {
                Ok(changed) => {
                    let ownership_changed = set_producers(&mut pool, repo, &producers)?;
                    // Republish even if unchanged: a cancelled repair may still be
                    // finishing an earlier atomic replacement under the volume's path lock.
                    return if changed || ownership_changed {
                        Ok(pool.solv_bytes(repo)?.into())
                    } else {
                        Ok(old.into())
                    };
                }
                Err(SolvError::Unsupported(reason)) => {
                    tracing::warn!(reason, "rebuilding unsupported :full cache");
                }
                Err(err) => return Err(err).context("updating :full solv"),
            },
            Err(err) => tracing::warn!(%err, "rebuilding unreadable :full cache"),
        }
        pool = Pool::new();
    }
    let repo = pool
        .repo_from_bins(REPOSITORY, &path, &bins)
        .context("generating :full solv")?;
    set_producers(&mut pool, repo, &producers)?;
    Ok(pool.solv_bytes(repo)?.into())
}

fn set_producers(pool: &mut Pool, repo: RepoId, producers: &HashMap<&str, &str>) -> Result<bool> {
    if producers.is_empty() {
        return Ok(false);
    }
    let changed: Vec<_> = pool
        .packages(repo)
        .filter_map(|id| {
            let package = pool
                .pkg(id)
                .expect("enumerated package belongs to the pool");
            let producer = *producers.get(package.build_id()?)?;
            (package.obs_producer() != Some(producer)).then_some((id, producer))
        })
        .collect();
    if changed.is_empty() {
        return Ok(false);
    }
    pool.set_repo_producers(repo, changed)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use obsr_solv::BinaryInfo;

    use super::*;

    #[test]
    fn incremental_solver_update_reuses_existing_header_and_removes_old_winner() {
        let mut pool = Pool::new();
        let binary = |name: &str, id: &str| BinaryInfo {
            name: name.into(),
            arch: "noarch".into(),
            version: "1".into(),
            provides: vec![format!("{name}-capability")],
            path: Some(format!("{name}.rpm")),
            id: Some(id.into()),
            ..BinaryInfo::default()
        };
        let repo = pool
            .repo_from_data(REPOSITORY, &[binary("keep", "10"), binary("drop", "11")])
            .expect("create previous repository");
        let old = pool
            .solv_bytes(repo)
            .expect("serialize previous repository");
        let empty = tempfile::tempdir().expect("create empty binary directory");
        let current = update_solv(
            Some(old),
            empty.path().into(),
            vec![SolvEntry {
                name: "keep.rpm".parse().expect("valid full name"),
                id: "10".into(),
                producer: None,
            }],
        )
        .expect("reuse cached metadata instead of reopening the unchanged binary");
        let mut pool = Pool::new();
        let repo = pool
            .repo_from_solv(REPOSITORY, &current)
            .expect("open updated cache");
        let mut packages = pool.packages(repo);
        let kept = pool
            .pkg(packages.next().expect("unchanged binary retained"))
            .expect("read cached package");
        assert_eq!(kept.name(), "keep");
        assert!(
            kept.data()
                .provides
                .iter()
                .any(|dep| dep == "keep-capability")
        );
        assert!(
            packages.next().is_none(),
            "removed winner must not be cached"
        );
    }

    #[test]
    fn corrupt_cache_is_rebuilt_from_current_empty_index() {
        let empty = tempfile::tempdir().expect("create empty binary directory");
        let bytes = update_solv(Some(b"SOLV".to_vec()), empty.path().into(), Vec::new())
            .expect("replace corrupt cache");
        let mut pool = Pool::new();
        let repo = pool
            .repo_from_solv(REPOSITORY, &bytes)
            .expect("load rebuilt empty repository");
        assert!(pool.packages(repo).next().is_none());
    }

    #[test]
    fn alpine_full_cache_keeps_header_origin_and_exact_producer_after_rebuild() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let apk = include_bytes!("../../../obsr-solv/difftest/corpus/busybox-binsh-1.37.0-r24.apk");
        std::fs::write(directory.path().join("busybox-binsh.apk"), apk)?;
        let entries = || -> Result<Vec<SolvEntry>> {
            Ok(vec![SolvEntry {
                name: "busybox-binsh.apk".parse()?,
                id: "11".into(),
                producer: Some("shells:alpine".parse()?),
            }])
        };
        let path = directory.path();
        let initial = update_solv(None, path.into(), entries()?)?;
        let incremental = update_solv(Some(initial.to_vec()), path.into(), entries()?)?;
        let rebuilt = update_solv(Some(b"bad cache".to_vec()), path.into(), entries()?)?;
        for bytes in [&incremental, &rebuilt] {
            let mut pool = Pool::new();
            pool.set_disttype(obsr_solv::DistType::Apk);
            let repo = pool.repo_from_solv(REPOSITORY, bytes)?;
            let mut packages = pool.packages(repo);
            let bin = pool
                .pkg(packages.next().context("missing APK provider")?)
                .context("missing APK metadata")?;
            let header = bin.data();
            assert_eq!(bin.obs_producer(), Some("shells:alpine"));
            assert_eq!(header.source.as_deref(), Some("busybox"));
            assert_eq!(header.name, "busybox-binsh");
            assert_eq!(header.arch, "noarch");
            assert_eq!(header.version, "1.37.0");
            assert_eq!(header.release.as_deref(), Some("r24"));
            assert_eq!(
                header.hdrmd5.as_deref(),
                Some("68da2315549125ed1316d027f55e8150")
            );
            assert!(packages.next().is_none());
        }
        Ok(())
    }
}
