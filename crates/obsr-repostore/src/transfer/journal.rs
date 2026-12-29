use anyhow::{Context, Result, ensure};
use obsr_db::build::Target;
use obsr_db::build::binaries::{BinaryRepository, PgBinaries};
use obsr_db::build::scc::roots::PreparePinId;
use obsr_db::build::transfers::{CommittedTarget, PgTransfers, Receipt};
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{StoreError, Volume, VolumePath};
use obsr_model::types::{Producer, TransferState};
use obsr_storage_client::v1::transfer::{PreparedView, TransferView};

use crate::importer::journal::{read_prefix, read_small, write};
use crate::state::{RepostoreHandle, RepostoreState};

const PREFIX: &str = "transfer-";
const MANIFEST: &str = "receipts.json";
const SUCCESS: &str = ".success-transfer";
const VIEWS: &str = "views";
const STABLE_VIEW: &str = "stable-view.json";
const PREPARE_PIN: &str = "transfer-prepare-pin.json";

pub(crate) async fn release_staging_pin(state: &RepostoreState, stage: &VolumePath) -> Result<()> {
    if let Some(bytes) = read_small(&state.volume, &stage.join(PREPARE_PIN)?).await? {
        let id: i64 = serde_json::from_slice(&bytes)?;
        ensure!(id > 0, "invalid transfer prepare pin");
        crate::scc::release_prepare(state, PreparePinId(id)).await?;
    }
    Ok(())
}

pub(super) async fn save_pin(volume: &Volume, stage: &VolumePath, id: PreparePinId) -> Result<()> {
    write(
        volume,
        &stage.join(PREPARE_PIN)?,
        &serde_json::to_vec(&id.0)?,
    )
    .await
}

pub(super) async fn clear_pin(state: &RepostoreState, stage: &VolumePath) -> Result<()> {
    let path = stage.join(PREPARE_PIN)?;
    if read_small(&state.volume, &path).await?.is_some() {
        release_staging_pin(state, stage).await?;
        state.volume.remove_file(&path).await?;
    }
    Ok(())
}

pub(super) async fn has_pin(volume: &Volume, stage: &VolumePath) -> Result<bool> {
    Ok(read_small(volume, &stage.join(PREPARE_PIN)?)
        .await?
        .is_some())
}

pub(super) fn package_view(
    stage: &VolumePath,
    producer: &obsr_model::types::MultibuildName,
) -> Result<VolumePath> {
    Ok(stage.join(VIEWS)?.join(producer.as_str())?)
}

#[derive(Debug, thiserror::Error)]
#[error("repository target has an unsettled artifact transfer")]
pub(crate) struct Pending;

pub(crate) struct Journal {
    path: VolumePath,
    id: i64,
    attempt: i64,
}

impl Journal {
    pub(super) fn new(target: &Target, id: i64, attempt: i64) -> Result<Self> {
        let path = RepoLayout::tmp(target.repository_id, &target.arch)?
            .join(&format!("{PREFIX}{id}.{attempt}"))?;
        Ok(Self { path, id, attempt })
    }

    pub(crate) fn from_directory(name: &str, path: &VolumePath) -> Result<Option<Self>> {
        let Some(name) = name.strip_prefix(PREFIX) else {
            return Ok(None);
        };
        let (id, attempt) = name.split_once('.').context("invalid transfer journal")?;
        Ok(Some(Self {
            path: path.clone(),
            id: positive(id)?,
            attempt: positive(attempt)?,
        }))
    }

    pub(super) async fn read(&self, volume: &Volume) -> Result<Option<Vec<Receipt>>> {
        let reader = match volume.open_object(&self.path.join(MANIFEST)?).await {
            Ok(reader) => reader,
            Err(StoreError::NotFound) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let len = reader.len();
        let receipts: Vec<Receipt> = serde_json::from_slice(&read_prefix(reader, len).await?)?;
        ensure!(
            !receipts.is_empty()
                && receipts
                    .iter()
                    .all(|r| r.transfer_id == self.id && r.attempt == self.attempt),
            "invalid artifact transfer journal at {}",
            self.path,
        );
        Ok(Some(receipts))
    }

    pub(super) async fn sync(&self, volume: &Volume) -> Result<()> {
        volume.sync_tree(&self.path).await?;
        Ok(())
    }

    pub(super) async fn read_view(&self, volume: &Volume) -> Result<Option<Option<PreparedView>>> {
        let path = self.path.join(STABLE_VIEW)?;
        read_small(volume, &path)
            .await?
            .map(|bytes| serde_json::from_slice(&bytes).with_context(|| format!("decoding {path}")))
            .transpose()
    }

    pub(super) async fn save_view(
        &self,
        volume: &Volume,
        view: &Option<PreparedView>,
    ) -> Result<()> {
        write(
            volume,
            &self.path.join(STABLE_VIEW)?,
            &serde_json::to_vec(view)?,
        )
        .await
    }

    pub(super) fn staged_path(&self) -> &VolumePath {
        &self.path
    }

    /// The directory rename makes the complete journal discoverable in one durable operation.
    pub(super) async fn arm(
        &self,
        state: &RepostoreHandle,
        target: &Target,
        stage: &VolumePath,
        receipts: &[Receipt],
        stable_view: &Option<PreparedView>,
    ) -> Result<()> {
        write(
            &state.volume,
            &stage.join(MANIFEST)?,
            &serde_json::to_vec(receipts)?,
        )
        .await?;
        write(
            &state.volume,
            &stage.join(STABLE_VIEW)?,
            &serde_json::to_vec(stable_view)?,
        )
        .await?;
        let _view = state.view_lock(target).write_owned().await;
        state.mark_unsettled(target);
        state.volume.rename_tree(stage, &self.path).await?;
        Ok(())
    }

    async fn install(
        &self,
        state: &RepostoreState,
        target: &Target,
        committed: &[CommittedTarget],
        current_generation: i64,
        receipts: Vec<Receipt>,
    ) -> Result<()> {
        let volume = &state.volume;
        ensure!(
            receipts
                .iter()
                .eq(committed.iter().map(|result| &result.receipt)),
            "committed transfer differs from the volume journal",
        );
        let mut installed = false;
        for result in committed {
            let receipt = &result.receipt;
            let marker = TransferView {
                transfer_id: self.id,
                attempt: self.attempt,
                generation: result.generation,
            };
            let destination =
                RepoLayout::package(target.repository_id, &target.arch, &receipt.producer)?;
            if let Some(current) = read_marker(volume, &destination).await? {
                if current == marker {
                    // A prior exchange may have finished before syncing both parents.
                    volume.sync_tree(&destination).await?;
                    volume.sync_tree(&self.path.join(VIEWS)?).await?;
                    installed = true;
                    continue;
                }
                if current.generation > marker.generation {
                    continue;
                }
            }
            if current_generation != result.generation {
                let producer = Producer::Package(receipt.producer.clone());
                let mut conn = state.db.pool().acquire().await?;
                let live = PgBinaries
                    .list_package(&mut conn, target, &producer)
                    .await?;
                if live.len() != result.files.len()
                    || !live.iter().zip(&result.files).all(|(row, expected)| {
                        row.id == expected.binary_id
                            && row.file.sha256 == expected.sha256
                            && row.file.filename == expected.filename
                    })
                {
                    continue;
                }
            }
            let view = package_view(&self.path, &receipt.producer)?;
            for file in &receipt.files {
                let reader = volume
                    .open_object(&view.join(file.filename.as_str())?)
                    .await?;
                super::stage::verified_reader(reader, &file.sha256, file.size).await?;
            }
            write(volume, &view.join(SUCCESS)?, &serde_json::to_vec(&marker)?).await?;
            volume.replace_tree(&view, &destination).await?;
            installed = true;
        }
        if installed {
            crate::full::ensure(state, target).await?;
        }
        Ok(())
    }
}

pub(crate) async fn read_marker(
    volume: &Volume,
    package: &VolumePath,
) -> Result<Option<TransferView>> {
    let path = package.join(SUCCESS)?;
    read_small(volume, &path)
        .await?
        .map(|bytes| serde_json::from_slice(&bytes).with_context(|| format!("decoding {path}")))
        .transpose()
}

/// Runs with both local locks and the PostgreSQL repository writer fence held.
pub(crate) async fn replay(
    state: &RepostoreState,
    target: &Target,
    journals: Vec<Journal>,
) -> Result<()> {
    let mut pending = false;
    for journal in journals {
        let transfer = PgTransfers.get(state.db.pool(), journal.id).await?;
        ensure!(
            transfer.attempt >= journal.attempt,
            "transfer journal is newer than its database attempt"
        );
        if transfer.attempt == journal.attempt {
            match transfer.state {
                TransferState::Preparing | TransferState::Verified => {
                    pending = true;
                    continue;
                }
                TransferState::Committed => {
                    if let Some(receipts) = journal.read(&state.volume).await? {
                        let mut results = PgTransfers.results(state.db.pool(), journal.id).await?;
                        results.retain(|result| {
                            result.receipt.repository_id == target.repository_id
                                && result.receipt.arch == target.arch
                        });
                        ensure!(
                            !results.is_empty(),
                            "transfer journal has no committed target"
                        );
                        let current = {
                            let mut conn = state.db.pool().acquire().await?;
                            PgBinaries.full_generation(&mut conn, target).await?
                        };
                        journal
                            .install(state, target, &results, current, receipts)
                            .await?;
                    }
                }
                TransferState::Aborted => {}
            }
        }
        release_staging_pin(state, &journal.path).await?;
        // Retire the intent only after its pin has been released. Replay may
        // repeat both operations if cleanup is interrupted.
        if journal.read(&state.volume).await?.is_some() {
            state
                .volume
                .remove_file(&journal.path.join(MANIFEST)?)
                .await?;
        }
        state.volume.remove_tree(&journal.path).await?;
    }
    ensure!(!pending, Pending);
    Ok(())
}

fn positive(value: &str) -> Result<i64> {
    let number: i64 = value.parse().context("invalid transfer journal identity")?;
    ensure!(
        number > 0 && number.to_string() == value,
        "invalid transfer journal identity"
    );
    Ok(number)
}
