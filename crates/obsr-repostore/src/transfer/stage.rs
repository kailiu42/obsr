use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::Ordering;

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use futures_util::{Stream, TryStreamExt as _};
use obsr_db::build::Target;
use obsr_db::build::binaries::{BinaryFile, BinaryOrigin, BinaryRepository, PgBinaries};
use obsr_db::build::transfers::{
    InputFile, OutputFile, PgTransfers, Receipt, Transfer, TransferError, TransferInput,
    TransferTarget,
};
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{ObjectReader, StoreError, Volume, VolumePath};
use obsr_model::types::{Producer, Sha256};
use obsr_storage_client::v1::transfer::{PreparedView, TRANSFER_LEASE_SECONDS, TransferAttempt};
use serde::Serialize;

use crate::headers::lower_hex;
use crate::importer::recovery::repair_target;
use crate::state::RepostoreState;

use super::{
    Journal, Misdirected, Pending, Placement, TransferRouter, lease, owned_transfer, placement,
    same_target, target_of,
};

#[derive(Serialize)]
pub(super) struct Prepared {
    pub(super) receipts: Vec<Receipt>,
    pub(super) views: Vec<PreparedView>,
}

pub(super) async fn prepare(state: &TransferRouter, request: &TransferAttempt) -> Result<Prepared> {
    let state = state.clone();
    let request = request.clone();
    tokio::spawn(async move { prepare_owned(&state, &request).await }).await?
}

async fn prepare_owned(state: &TransferRouter, request: &TransferAttempt) -> Result<Prepared> {
    // Retry the same attempt with byte-identical receipts even when the previous response was lost.
    let _operation = state
        .store
        .transfer_lock(request.transfer_id)
        .lock_owned()
        .await;
    let transfer = owned_transfer(&state.store, request).await?;
    let id = state.store.staging_id.fetch_add(1, Ordering::Relaxed);
    let _staging = state.store.staging_lock(id).lock_owned().await;
    let stage = RepoLayout::repository_staging()?.join(&id.to_string())?;
    let result = prepare_local(state, request, transfer, &stage).await;
    // Any failed or cancelled private staging is not a journal and can be swept.
    if result.is_err() {
        if let Err(error) = super::journal::release_staging_pin(&state.store, &stage).await {
            tracing::warn!(%error, %stage, "leaving transfer staging pin for GC");
        } else if let Err(error) = state.store.volume.remove_tree(&stage).await {
            tracing::warn!(%error, %stage, "leaving transfer staging for GC");
        }
    }
    result
}

async fn prepare_local(
    state: &TransferRouter,
    request: &TransferAttempt,
    transfer: Transfer,
    stage: &VolumePath,
) -> Result<Prepared> {
    let store = &state.store;
    let mut receipts = Vec::new();
    let mut views = Vec::new();
    for group in transfer.plan.targets.chunk_by(same_target) {
        let target = target_of(&group[0]);
        let owner = {
            let mut conn = store.db.pool().acquire().await?;
            placement(&mut conn, &target)
                .await?
                .context(TransferError::Conflict)?
        };
        if owner.shard != store.shard.id {
            continue;
        }
        let journal = Journal::new(&target, transfer.id, transfer.attempt)?;
        {
            let _import = store.import_lock(&target).lock_owned().await;
            if let Some(saved) = journal.read(&store.volume).await? {
                let view = match journal.read_view(&store.volume).await? {
                    Some(view) => {
                        if view.is_some()
                            && !super::journal::has_pin(&store.volume, journal.staged_path())
                                .await?
                        {
                            let guard = crate::scc::prepare_transfer(store).await?;
                            let saved = super::journal::save_pin(
                                &store.volume,
                                journal.staged_path(),
                                guard.id(),
                            )
                            .await;
                            if let Err(error) = saved {
                                // A failed sync may still have published the marker.
                                std::mem::forget(guard);
                                return Err(error);
                            }
                            guard.persist();
                        }
                        view
                    }
                    None => {
                        super::journal::clear_pin(store, journal.staged_path()).await?;
                        let (view, guard) = prepare_view(
                            store,
                            &target,
                            &transfer,
                            group,
                            journal.staged_path(),
                            &saved,
                        )
                        .await?;
                        if let Some(guard) = guard {
                            let saved = super::journal::save_pin(
                                &store.volume,
                                journal.staged_path(),
                                guard.id(),
                            )
                            .await;
                            if let Err(error) = saved {
                                std::mem::forget(guard);
                                return Err(error);
                            }
                            guard.persist();
                        }
                        journal.save_view(&store.volume, &view).await?;
                        view
                    }
                };
                // An earlier request may have lost the result of the directory sync.
                journal.sync(&store.volume).await?;
                receipts.extend(saved);
                views.extend(view);
                continue;
            }
            repair_target(store, &target).await?;
        }
        let (mut ready, replacements) =
            stage_group(state, request, &transfer, group, &owner, stage).await?;
        let import = store.import_lock(&target).lock_owned().await;
        repair_target(store, &target).await?;
        let new_packages = group
            .iter()
            .filter(|t| t.package_id.is_none())
            .map(|t| crate::full::base_package(&t.producer))
            .collect::<BTreeSet<_>>();
        let full = {
            let mut tx = store
                .db
                .pool()
                .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .await?;
            let result = crate::full::transfer_selections(
                &mut tx,
                &target,
                group[0].generation,
                &replacements,
                &new_packages,
            )
            .await?;
            tx.commit().await?;
            result
        };
        for (receipt, selections) in ready.iter_mut().zip(full) {
            receipt.full = selections;
        }
        let (stable_view, guard) =
            prepare_view(store, &target, &transfer, group, stage, &ready).await?;

        PgTransfers
            .renew(store.db.pool(), &lease(request)?, TRANSFER_LEASE_SECONDS)
            .await?;
        let install = store.clone();
        let stage = stage.clone();
        // Filesystem publication can finish after cancellation. Own both target locks until
        // the complete directory and its in-memory reader fence are visible together.
        let (ready, stable_view) = tokio::spawn(async move {
            let _import = import;
            if let Some(guard) = guard {
                let saved = super::journal::save_pin(&install.volume, &stage, guard.id()).await;
                if let Err(error) = saved {
                    std::mem::forget(guard);
                    return Err(error);
                }
                guard.persist();
            }
            journal
                .arm(&install, &target, &stage, &ready, &stable_view)
                .await?;
            Ok::<_, anyhow::Error>((ready, stable_view))
        })
        .await??;
        receipts.extend(ready);
        views.extend(stable_view);
    }
    ensure!(!receipts.is_empty(), Misdirected);
    Ok(Prepared { receipts, views })
}

type Replacements = Vec<(Producer, Vec<BinaryFile>)>;

async fn prepare_view(
    store: &RepostoreState,
    target: &Target,
    transfer: &Transfer,
    group: &[TransferTarget],
    stage: &VolumePath,
    receipts: &[Receipt],
) -> Result<(Option<PreparedView>, Option<crate::scc::PrepareGuard>)> {
    let mut tx = store.db.pool().begin().await?;
    let Some((expected, mut manifest)) =
        crate::scc::promotion::stable(store, &mut tx, target).await?
    else {
        tx.commit().await?;
        return Ok((None, None));
    };
    let guard = crate::scc::prepare_transfer(store).await?;
    for (destination, receipt) in group.iter().zip(receipts) {
        let mut files_by_id = HashMap::new();
        for &position in &destination.inputs {
            let input = &transfer.plan.inputs[position];
            let source = Target {
                repository_id: input.repository_id,
                arch: input.arch.clone(),
            };
            for row in PgBinaries
                .list_package(&mut tx, &source, &Producer::Package(input.producer.clone()))
                .await?
            {
                files_by_id.insert(row.id, row.file);
            }
        }
        let package_path = super::journal::package_view(stage, &destination.producer)?;
        let mut files = Vec::with_capacity(receipt.files.len());
        for output in &receipt.files {
            let mut file = files_by_id
                .remove(&output.binary_id)
                .context(TransferError::Conflict)?;
            file.filename = output.filename.clone();
            file.sha256 = output.sha256.clone();
            file.size = output.size;
            let reader = store
                .volume
                .open_object(&package_path.join(file.filename.as_str())?)
                .await?;
            let reference =
                crate::scc::store_binary(&store.volume, reader, &file.sha256, file.size).await?;
            files.push(crate::importer::candidate::File::new(file, reference));
        }
        manifest.unchanged.remove(&destination.producer);
        manifest.packages.insert(
            destination.producer.clone(),
            crate::importer::candidate::Package {
                files,
                metadata: None,
                log: None,
            },
        );
    }
    tx.commit().await?;
    let reference = crate::importer::candidate::store_view(&store.volume, &manifest).await?;
    Ok((
        Some(PreparedView {
            repository_id: target.repository_id,
            arch: target.arch.clone(),
            expected,
            manifest: reference,
        }),
        Some(guard),
    ))
}

async fn stage_group(
    state: &TransferRouter,
    request: &TransferAttempt,
    transfer: &Transfer,
    group: &[TransferTarget],
    placement: &Placement,
    stage: &VolumePath,
) -> Result<(Vec<Receipt>, Replacements)> {
    let store = &state.store;
    let mut receipts = Vec::with_capacity(group.len());
    let mut replacements = Vec::with_capacity(group.len());
    let mut total = 0u64;
    for target in group {
        let mut files = Vec::new();
        let mut outputs = Vec::new();
        let package = super::journal::package_view(stage, &target.producer)?;
        for &position in &target.inputs {
            let input = &transfer.plan.inputs[position];
            let selection = load_input(store, input).await?;
            for (selected, file) in input.files.iter().zip(selection.files) {
                ensure!(
                    !matches!(
                        file.filename.as_str(),
                        ".job" | ".success-job" | ".success-transfer"
                    ),
                    TransferError::InvalidInput,
                );
                total = total
                    .checked_add(file.size)
                    .filter(|&size| size <= store.max_object_bytes)
                    .context("transfer staging exceeds repository byte limit")?;
                let path = package.join(file.filename.as_str())?;
                if selection.placement.shard == store.shard.id {
                    let source = RepoLayout::producer(
                        input.repository_id,
                        &input.arch,
                        &selection.producer,
                    )?
                    .join(file.filename.as_str())?;
                    store
                        .volume
                        .link_replace(&source, &path)
                        .await
                        .map_err(input_store_error)?;
                    let reader = store.volume.open_object(&path).await?;
                    verified_reader(reader, &file.sha256, file.size).await?;
                } else {
                    let response = state
                        .storage
                        .transfer_input(selection.placement.shard, request, selected.binary_id)
                        .await?;
                    copy_exact(&store.volume, &path, &file, response.bytes_stream()).await?;
                }
                outputs.push(OutputFile {
                    binary_id: selected.binary_id,
                    filename: file.filename.clone(),
                    sha256: file.sha256.clone(),
                    size: file.size,
                });
                files.push(file);
            }
        }
        let signature = if let Some(policy) = &target.policy_digest {
            Some(
                crate::signing::sign_transfer(
                    &store.volume,
                    &package,
                    &state.signer,
                    &placement.project,
                    policy,
                    &mut outputs,
                )
                .await?,
            )
        } else {
            None
        };
        receipts.push(Receipt {
            transfer_id: transfer.id,
            attempt: transfer.attempt,
            repository_id: target.repository_id,
            arch: target.arch.clone(),
            producer: target.producer.clone(),
            signature,
            files: outputs,
            full: Vec::new(),
        });
        replacements.push((Producer::Package(target.producer.clone()), files));
    }
    Ok((receipts, replacements))
}

struct Input {
    placement: Placement,
    producer: Producer,
    files: Vec<BinaryFile>,
}

async fn load_input(store: &RepostoreState, input: &TransferInput) -> Result<Input> {
    let target = Target {
        repository_id: input.repository_id,
        arch: input.arch.clone(),
    };
    let producer = Producer::Package(input.producer.clone());
    let mut tx = store
        .db
        .pool()
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let owner = placement(&mut tx, &target)
        .await?
        .context(TransferError::Conflict)?;
    ensure!(
        PgBinaries.full_generation(&mut tx, &target).await? == input.generation,
        TransferError::Conflict
    );
    let mut rows: HashMap<_, _> = PgBinaries
        .list_package(&mut tx, &target, &producer)
        .await?
        .into_iter()
        .map(|row| (row.id, row.file))
        .collect();
    let files = input
        .files
        .iter()
        .map(|selected| {
            rows.remove(&selected.binary_id)
                .filter(|file| matches(selected, file))
                .context(TransferError::Conflict)
        })
        .collect::<Result<Vec<_>>>()?;
    tx.commit().await?;
    if owner.shard == store.shard.id {
        repair_source(store, &target).await?;
    }
    Ok(Input {
        placement: owner,
        producer,
        files,
    })
}

pub(super) async fn open_input(
    state: &RepostoreState,
    request: &TransferAttempt,
    binary_id: i64,
) -> Result<(BinaryFile, ObjectReader)> {
    ensure!(binary_id > 0, TransferError::InvalidInput);
    let transfer = owned_transfer(state, request).await?;
    let (input, selected) = transfer
        .plan
        .inputs
        .iter()
        .find_map(|input| {
            input
                .files
                .iter()
                .find(|file| file.binary_id == binary_id)
                .map(|file| (input, file))
        })
        .context(TransferError::InvalidInput)?;
    let target = Target {
        repository_id: input.repository_id,
        arch: input.arch.clone(),
    };
    let producer = Producer::Package(input.producer.clone());
    {
        let mut conn = state.db.pool().acquire().await?;
        let location = placement(&mut conn, &target)
            .await?
            .context(TransferError::Conflict)?;
        ensure!(location.shard == state.shard.id, Misdirected);
    }
    repair_source(state, &target).await?;
    let _view = state.view_lock(&target).read_owned().await;
    let file = {
        let mut tx = state
            .db
            .pool()
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
        ensure!(
            PgBinaries.full_generation(&mut tx, &target).await? == input.generation,
            TransferError::Conflict
        );
        let row = PgBinaries
            .find_file(&mut tx, &target, &producer, &selected.filename)
            .await?
            .filter(|row| row.id == selected.binary_id && matches(selected, &row.file))
            .context(TransferError::Conflict)?;
        tx.commit().await?;
        row.file
    };
    let path = RepoLayout::producer(target.repository_id, &target.arch, &producer)?
        .join(file.filename.as_str())?;
    Ok((
        file,
        state
            .volume
            .open_object(&path)
            .await
            .map_err(input_store_error)?,
    ))
}

fn input_store_error(error: StoreError) -> anyhow::Error {
    match error {
        StoreError::NotFound => TransferError::Conflict.into(),
        error => error.into(),
    }
}

async fn repair_source(state: &RepostoreState, target: &Target) -> Result<()> {
    if state.is_unsettled(target) {
        let _import = state.import_lock(target).lock_owned().await;
        if let Err(error) = repair_target(state, target).await {
            // Unlike an index lookup, an exact input is safe during preparation:
            // the frozen row and the pinned descriptor's contents must both match.
            if !error.is::<Pending>() {
                return Err(error);
            }
        }
    }
    Ok(())
}

fn matches(selected: &InputFile, file: &BinaryFile) -> bool {
    selected.filename == file.filename
        && selected.sha256 == file.sha256
        && matches!(file.origin, BinaryOrigin::Job { .. })
}

pub(super) async fn verified_reader(
    reader: ObjectReader,
    expected: &Sha256,
    size: u64,
) -> Result<ObjectReader> {
    ensure!(reader.len() == size, TransferError::Conflict);
    let (reader, digest) = reader.sha256().await?;
    ensure!(
        lower_hex(&digest) == expected.as_str(),
        TransferError::Conflict
    );
    Ok(reader)
}

async fn copy_exact<E>(
    volume: &Volume,
    path: &VolumePath,
    file: &BinaryFile,
    stream: impl Stream<Item = Result<Bytes, E>>,
) -> Result<()>
where
    E: std::error::Error + Send + Sync + 'static,
{
    let mut writer = volume.writer().await?;
    let mut remaining = file.size;
    tokio::pin!(stream);
    while let Some(bytes) = stream.try_next().await? {
        remaining = remaining
            .checked_sub(bytes.len() as u64)
            .context(TransferError::Conflict)?;
        writer.write_bytes(bytes).await?;
    }
    ensure!(
        remaining == 0 && lower_hex(&writer.info().sha256) == file.sha256.as_str(),
        TransferError::Conflict
    );
    writer.commit_replace(path).await?;
    Ok(())
}
