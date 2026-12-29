//! Local SCC object collection with a global root scan and durable deletion permit.

use std::{
    collections::{HashMap, HashSet},
    num::NonZeroU32,
};

use anyhow::{Context, Result, bail, ensure};
use obsr_db::{
    advisory::{SessionLock, try_session_lock},
    build::scc::roots::{self, Root, RootKind, SweepPermit},
    pool::Db,
    storage::{PgStorageShards, ShardKind, StorageShard, StorageShardRepository as _},
};
use obsr_filestore::{StoreError, Volume, VolumePath};
use obsr_storage_client::scc::{FixedInput, MAX_INPUT_MANIFEST_BYTES, MAX_VIEW_MANIFEST_BYTES};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::sync::{Mutex, MutexGuard};

use crate::{
    RepostoreState,
    importer::{candidate, journal},
};

const JOURNAL: &str = "scc/gc-v1.json";
const OBJECTS: &str = "scc/objects";
const VIEWS: &str = "scc/views";
const INPUTS: &str = "scc/inputs";
const MAX_BATCH: usize = 32;
const PAGE_SIZE: NonZeroU32 = NonZeroU32::new(256).unwrap();

// PostgreSQL can drop the scanner session while this process is still alive.
// Don't let a second task on the same Volume race a detached filesystem call.
static LOCAL_SCANNER: Mutex<()> = Mutex::const_new(());

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeletionJournal {
    shard: i64,
    permit: i64,
    // Exactly the distinct immutable object names admitted for this batch.
    objects: Vec<String>,
}

impl DeletionJournal {
    fn validate(&self, shard: i64, permit: SweepPermit) -> Result<()> {
        ensure!(
            self.shard == shard && self.permit == permit.id.0,
            "SCC deletion journal does not own permit {} for shard {shard}",
            permit.id.0,
        );
        ensure!(
            !self.objects.is_empty()
                && self.objects.len() <= MAX_BATCH
                && self.objects.len() == permit.max_objects.get() as usize
                && self.objects.iter().all(|digest| is_digest(digest))
                && self.objects.windows(2).all(|pair| pair[0] < pair[1]),
            "invalid SCC deletion journal object set",
        );
        Ok(())
    }
}

/// Deletes at most one admitted batch from this volume. The caller must ensure
/// every writer of SCC objects uses committed prepare pins before enabling it.
pub(crate) async fn sweep(state: &RepostoreState) -> Result<usize> {
    let Ok(local) = LOCAL_SCANNER.try_lock() else {
        return Ok(0);
    };
    let journal_path = JOURNAL.parse()?;
    let saved = journal::read_small(&state.volume, &journal_path).await?;
    let objects_path = OBJECTS.parse()?;
    if saved.is_none() && !state.volume.tree_exists(&objects_path).await? {
        return Ok(0);
    }
    let Some(scanner) = try_session_lock(&state.db, "scc", "volume-scanner").await? else {
        return Ok(0);
    };
    let pool = state.db.pool();
    let shard = state.shard.id.0;
    if let Some(permit) = roots::active_sweep(pool).await? {
        let Some(bytes) = saved else {
            // Could belong to a different volume, or the admission COMMIT
            // could have succeeded without returning its ID. Never guess.
            bail!(
                "SCC sweep permit {} has no local journal on shard {shard}; \
                 reconcile on the owning volume before releasing it",
                permit.id.0,
            );
        };
        let saved: DeletionJournal =
            serde_json::from_slice(&bytes).context("decoding SCC deletion journal")?;
        saved.validate(shard, permit)?;
        return delete(state, (local, scanner), permit, saved, journal_path, true).await;
    }
    if saved.is_some() {
        // Release may have committed before the process could retire its
        // journal. A journal with no active permit never authorizes deletion.
        state.volume.remove_file(&journal_path).await?;
    }

    let Some(mut scan) = roots::begin_scan(pool).await? else {
        return Ok(0);
    };
    let shards = repository_shards(&state.db).await?;
    ensure!(
        shards.iter().any(|entry| entry.id == shard),
        "local SCC shard {shard} is not registered",
    );
    let mut marked = Marked::default();
    loop {
        let page = scan.next_page(PAGE_SIZE).await?;
        if page.is_empty() {
            break;
        }
        for root in page {
            if root.kind == RootKind::Prepare {
                return Ok(0);
            }
            marked.visit(state, &shards, &root).await.with_context(|| {
                format!("marking SCC {:?} root {}", root.kind, root.artifact.key)
            })?;
        }
    }
    let objects = dead_objects(&state.volume, &objects_path, &marked.objects).await?;
    let Some(limit) = NonZeroU32::new(u32::try_from(objects.len())?) else {
        return Ok(0);
    };
    ensure!(
        repository_shards(&state.db).await? == shards,
        "repository shard registrations changed during SCC root scan",
    );
    let Some(permit) = scan
        .admit(limit)
        .await
        .context("admitting SCC sweep; an uncertain commit requires permit reconciliation")?
    else {
        return Ok(0);
    };
    let saved = DeletionJournal {
        shard,
        permit: permit.id.0,
        objects,
    };
    saved.validate(shard, permit)?;
    delete(state, (local, scanner), permit, saved, journal_path, false).await
}

async fn delete(
    state: &RepostoreState,
    guards: (MutexGuard<'static, ()>, SessionLock),
    permit: SweepPermit,
    saved: DeletionJournal,
    journal_path: VolumePath,
    recovery: bool,
) -> Result<usize> {
    let volume = state.volume.clone();
    let db = state.db.clone();
    // Volume mutations may outlive a cancelled await. This task keeps the
    // guards until every unlink has completed and the permit is retired.
    tokio::spawn(async move {
        let _guards = guards;
        if recovery {
            volume.sync_tree(&"scc".parse()?).await?;
        } else {
            journal::write(&volume, &journal_path, &serde_json::to_vec(&saved)?).await?;
        }
        ensure!(
            roots::active_sweep(db.pool()).await? == Some(permit),
            "SCC sweep permit {} lost before deletion",
            permit.id.0,
        );
        let directory: VolumePath = OBJECTS.parse()?;
        for digest in &saved.objects {
            volume.remove_file(&directory.join(digest)?).await?;
        }
        ensure!(
            roots::finish_sweep(db.pool(), permit.id).await?,
            "SCC sweep permit {} lost before release",
            permit.id.0,
        );
        volume.remove_file(&journal_path).await?;
        Ok(saved.objects.len())
    })
    .await?
}

async fn repository_shards(db: &Db) -> Result<Vec<StorageShard>> {
    let mut conn = db.pool().acquire().await?;
    let mut shards = PgStorageShards.list(&mut conn).await?;
    shards.retain(|shard| shard.kind == ShardKind::Repo);
    Ok(shards)
}

#[derive(Default)]
struct Marked {
    objects: HashSet<String>,
    manifests: HashMap<String, i64>,
}

#[derive(Clone, Copy)]
enum ManifestClass {
    View,
    Inputs,
}

impl ManifestClass {
    fn directory(self) -> &'static str {
        match self {
            Self::View => VIEWS,
            Self::Inputs => INPUTS,
        }
    }

    fn max_bytes(self) -> usize {
        match self {
            Self::View => MAX_VIEW_MANIFEST_BYTES,
            Self::Inputs => MAX_INPUT_MANIFEST_BYTES,
        }
    }
}

impl Marked {
    async fn visit(
        &mut self,
        state: &RepostoreState,
        shards: &[StorageShard],
        root: &Root,
    ) -> Result<()> {
        let reference = &root.artifact;
        let (class, _) = reference
            .key
            .rsplit_once('/')
            .unwrap_or(("", reference.key.as_str()));
        let manifest = match (root.kind, class) {
            (
                RootKind::View | RootKind::Reader | RootKind::Evidence | RootKind::Suppression,
                VIEWS,
            ) => ManifestClass::View,
            (
                RootKind::ActualInput
                | RootKind::Reader
                | RootKind::Evidence
                | RootKind::Suppression,
                INPUTS,
            ) => ManifestClass::Inputs,
            (RootKind::Evidence | RootKind::Suppression, OBJECTS) => {
                super::path(OBJECTS, reference)?;
                self.objects.insert(reference.sha256.clone());
                return Ok(());
            }
            // Evidence and differences are leaf documents in namespaces
            // outside this sweep. Unknown SCC namespaces are not understood.
            (RootKind::Evidence | RootKind::Suppression, _)
                if !reference.key.starts_with("scc/") && reference.key != "scc" =>
            {
                return Ok(());
            }
            _ => bail!("unknown or invalid SCC root storage class"),
        };
        let path = super::path(manifest.directory(), reference)?;
        if let Some(&size) = self.manifests.get(&reference.key) {
            ensure!(
                size == reference.size_bytes,
                "conflicting SCC manifest sizes"
            );
            return Ok(());
        }
        let size = u64::try_from(reference.size_bytes)?;
        ensure!(
            size <= manifest.max_bytes() as u64,
            "SCC manifest too large",
        );
        let mut digest = [0; 32];
        hex::decode_to_slice(&reference.sha256, &mut digest)?;

        // Root envelopes have no shard ID. A verified copy determines the
        // references for every volume match. If there is no local copy, probe
        // registered peers; only an authoritative NotFound is a miss.
        let mut bytes = local_manifest(&state.volume, &path, size).await?;
        if bytes.is_none() {
            for shard in shards.iter().filter(|shard| shard.id != state.shard.id.0) {
                bytes = super::peer_manifest(state, shard.id, reference)
                    .await
                    .with_context(|| format!("reading SCC manifest from shard {}", shard.id))?;
                if bytes.is_some() {
                    break;
                }
            }
        }
        let bytes = bytes.context("SCC manifest missing on all registered shards")?;
        ensure!(
            u64::try_from(bytes.len())? == size
                && <[u8; 32]>::from(Sha256::digest(&bytes)) == digest,
            "SCC manifest size or digest mismatch",
        );
        self.mark_manifest(manifest, &bytes, shards)?;
        self.manifests
            .insert(reference.key.clone(), reference.size_bytes);
        Ok(())
    }

    fn mark_manifest(
        &mut self,
        class: ManifestClass,
        bytes: &[u8],
        shards: &[StorageShard],
    ) -> Result<()> {
        match class {
            ManifestClass::View => {
                let view = serde_json::from_slice::<candidate::Manifest>(bytes)
                    .context("decoding SCC view manifest")?;
                candidate::validate_manifest(&view)?;
                self.objects.extend(
                    view.unchanged
                        .into_values()
                        .flat_map(candidate::Unchanged::objects)
                        .map(|object| object.sha256),
                );
                for package in view.packages.into_values() {
                    self.objects.extend(
                        package
                            .files
                            .into_iter()
                            .map(|file| file.artifact.sha256)
                            .chain(package.log.map(|log| log.sha256))
                            .chain(
                                package
                                    .metadata
                                    .and_then(|metadata| metadata.external)
                                    .map(|external| external.sha256),
                            ),
                    );
                }
            }
            ManifestClass::Inputs => {
                let inputs: Vec<FixedInput> =
                    serde_json::from_slice(bytes).context("decoding SCC input manifest")?;
                for input in inputs {
                    ensure!(
                        input.is_valid() && shards.iter().any(|shard| shard.id == input.shard),
                        "invalid SCC input entry or unknown input shard",
                    );
                    self.objects.insert(input.artifact.sha256);
                }
            }
        }
        Ok(())
    }
}

async fn local_manifest(volume: &Volume, path: &VolumePath, size: u64) -> Result<Option<Vec<u8>>> {
    let reader = match volume.open_object(path).await {
        Ok(reader) => reader,
        Err(StoreError::NotFound) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    ensure!(reader.len() == size, "local SCC manifest size mismatch");
    Ok(Some(journal::read_prefix(reader, size).await?))
}

async fn dead_objects(
    volume: &Volume,
    directory: &VolumePath,
    marked: &HashSet<String>,
) -> Result<Vec<String>> {
    match volume.list_tree(directory, usize::MAX).await {
        Ok(names) => Ok(names
            .into_iter()
            .filter(|name| is_digest(name) && !marked.contains(name))
            .take(MAX_BATCH)
            .collect()),
        Err(StoreError::NotFound) => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

fn is_digest(name: &str) -> bool {
    name.len() == 64
        && name
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use obsr_model::scc::ArtifactRef;

    #[test]
    fn a_saved_batch_cannot_replay_another_permit_or_an_unknown_path() -> Result<()> {
        let permit = SweepPermit {
            id: roots::SweepPermitId(7),
            max_objects: NonZeroU32::MIN,
        };
        let mut saved = DeletionJournal {
            shard: 2,
            permit: 7,
            objects: vec!["a".repeat(64)],
        };
        saved.validate(2, permit)?;
        assert!(saved.validate(3, permit).is_err());
        saved.permit = 6;
        assert!(saved.validate(2, permit).is_err());
        saved.permit = 7;
        saved.objects[0] = format!("future/{}", "a".repeat(64));
        assert!(saved.validate(2, permit).is_err());
        saved.objects[0] = "a".repeat(64);
        saved.objects.push("b".repeat(64));
        assert!(saved.validate(2, permit).is_err());
        Ok(())
    }

    #[test]
    fn a_live_view_keeps_its_log_object() -> Result<()> {
        let digest = "c".repeat(64);
        let log = ArtifactRef {
            key: format!("{OBJECTS}/{digest}"),
            sha256: digest.clone(),
            size_bytes: 10,
        };
        let view = serde_json::json!({
            "packages": {
                "package": { "files": [], "metadata": null, "log": log }
            }
        });
        let mut marked = Marked::default();
        marked.mark_manifest(ManifestClass::View, &serde_json::to_vec(&view)?, &[])?;
        assert!(marked.objects.contains(&digest));
        Ok(())
    }
}
