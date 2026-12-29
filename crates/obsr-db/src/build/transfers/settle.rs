//! The short, database-only part of the transfer protocol.
use std::collections::HashMap;

use super::{
    Conflict, Fenced, InputFile, InvalidInput, PreparedTree, Receipt, Selection, Transfer,
    TransferError, TransferPlan, TransferTarget, TransferViewUpdate, arch, evidence, inputs,
    prepared, sources,
};
use crate::{
    advisory,
    build::{
        Target,
        binaries::{BinaryFile, BinaryKind, BinaryRepository, FullChange, FullEntry, PgBinaries},
        describe_target,
        scc::{
            SccError,
            views::{ViewKind, create_view, publish_ordinary_with_writer, stable_revision},
        },
        try_lock_repository_writer,
    },
    events::{self, NewEvent},
    publish::{PgPublishedRepos, PublishedRepoRepository},
    sign::SignedFormat,
};
use obsr_model::{
    events::{ArtifactTransferredV1, EventPayload, RepoFinishedV2},
    types::{Producer, TransferKind},
};
use sqlx::{PgTransaction, types::Json};

pub(super) fn validate(
    plan: &TransferPlan,
    target: &TransferTarget,
    r: &Receipt,
) -> Result<(), TransferError> {
    let originals: Vec<_> = target
        .inputs
        .iter()
        .flat_map(|&n| &plan.inputs[n].files)
        .collect();
    let mut outputs = HashMap::new();
    for file in &r.files {
        if outputs.insert(file.filename.as_str(), file).is_some() {
            return Err(InvalidInput);
        }
    }
    arch::validate(&r.files)?;
    if r.full.iter().any(|s| match s {
        Selection::Output { filename, .. } => !outputs.contains_key(filename.as_str()),
        Selection::Existing { binary_id, .. } => *binary_id <= 0,
        Selection::Remove { .. } => false,
    }) {
        return Err(InvalidInput);
    }
    if target.policy_digest.as_ref() != r.signature.as_ref().map(|s| &s.policy_digest) {
        return Err(InvalidInput);
    }
    let signed = if let Some(signature) = &r.signature {
        if signature.fingerprint.trim().is_empty() || signature.sign_attempt <= 0 {
            return Err(InvalidInput);
        }
        if let Some(manifest) = &signature.signed_outputs {
            manifest
                .validate_sources(
                    originals.iter().map(|f| (f.filename.as_str(), &f.sha256)),
                    signature.sign_attempt,
                )
                .map_err(|_| InvalidInput)?;
            Some(manifest)
        } else {
            // Legacy RPM signing modifies packages in place, with no separate manifest.
            if !originals
                .iter()
                .any(|f| f.filename.as_str().ends_with(".rpm"))
                || originals
                    .iter()
                    .any(|f| SignedFormat::for_name(f.filename.as_str()).is_some())
            {
                return Err(InvalidInput);
            }
            None
        }
    } else {
        None
    };
    let by_source: HashMap<_, _> = signed
        .into_iter()
        .flat_map(|m| &m.files)
        .map(|f| (f.source_name.as_str(), f))
        .collect();
    for file in originals {
        let name = file.filename.as_str();
        if let Some(s) = by_source.get(name) {
            let result = outputs.remove(s.name.as_str()).ok_or(InvalidInput)?;
            if result.binary_id != file.binary_id
                || result.sha256 != s.sha256
                || result.size != s.size
            {
                return Err(InvalidInput);
            }
            if signed.is_some_and(|m| m.format == SignedFormat::Apk) {
                continue;
            }
        }
        let result = outputs.remove(name).ok_or(InvalidInput)?;
        if result.binary_id != file.binary_id
            || (result.sha256 != file.sha256 && !(r.signature.is_some() && name.ends_with(".rpm")))
        {
            return Err(InvalidInput);
        }
    }
    if !outputs.is_empty() {
        return Err(InvalidInput);
    }
    Ok(())
}

async fn append<E: EventPayload>(
    tx: &mut PgTransaction<'_>,
    event: E,
) -> Result<(), TransferError> {
    let payload = serde_json::to_value(event)?;
    events::append(
        tx,
        &NewEvent {
            kind: E::TYPE,
            version: E::VERSION.try_into().map_err(|_| InvalidInput)?,
            payload: &payload,
        },
    )
    .await?;
    Ok(())
}

async fn handoff(tx: &mut PgTransaction<'_>, target: &Target) -> Result<(), TransferError> {
    let id = target.repository_id;
    advisory::xact_lock(tx, "publish-request", &id.to_string()).await?;
    let generation = PgPublishedRepos
        .get(tx, id)
        .await?
        .map(|r| r.generation.try_into())
        .transpose()
        .map_err(|_| Conflict)?;
    let info = describe_target(tx, target).await?.ok_or(Conflict)?;
    append(
        tx,
        RepoFinishedV2::new(info.prpa, id.try_into().map_err(|_| Conflict)?, generation),
    )
    .await
}

async fn install(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    r: &Receipt,
    originals: &HashMap<i64, BinaryFile>,
    generation: i64,
    changes: &mut Vec<FullChange>,
) -> Result<(i64, Vec<InputFile>), TransferError> {
    arch::check_origins(r, originals)?;
    let mut files = Vec::with_capacity(r.files.len());
    for output in &r.files {
        let mut file = originals.get(&output.binary_id).ok_or(Conflict)?.clone();
        if file.sha256 == output.sha256 && file.size != output.size {
            return Err(Conflict);
        }
        if file.filename != output.filename {
            file.kind = BinaryKind::Other;
            file.filename = output.filename.clone();
        }
        file.sha256 = output.sha256.clone();
        file.size = output.size;
        files.push(file);
    }
    let producer = Producer::Package(r.producer.clone());
    let replaced = PgBinaries
        .replace_package_results(tx, target, &producer, &files, Some(generation))
        .await?;
    let rows = PgBinaries.list_package(tx, target, &producer).await?;
    let ids: HashMap<_, _> = rows.iter().map(|b| (&b.file.filename, b.id)).collect();
    for selection in &r.full {
        changes.push(match selection {
            Selection::Output { name, filename } => FullChange::Select(FullEntry {
                name: name.clone(),
                binary_id: *ids.get(filename).ok_or(Conflict)?,
            }),
            Selection::Existing { name, binary_id } => FullChange::Select(FullEntry {
                name: name.clone(),
                binary_id: *binary_id,
            }),
            Selection::Remove { name } => FullChange::Remove(name.clone()),
        });
    }
    let manifest = rows
        .into_iter()
        .map(|b| InputFile {
            binary_id: b.id,
            filename: b.file.filename,
            sha256: b.file.sha256,
        })
        .collect();
    Ok((replaced, manifest))
}

pub(super) async fn verified(
    tx: &mut PgTransaction<'_>,
    transfer: &Transfer,
) -> Result<(Vec<Json<Receipt>>, Vec<PreparedTree>), TransferError> {
    let rows = sqlx::query!(
        r#"SELECT receipt AS "receipt!: Json<Receipt>",
                  prepared_tree AS "prepared_tree?: Json<PreparedTree>"
           FROM artifact_transfer_targets
           WHERE transfer_id=$1 AND receipt IS NOT NULL ORDER BY position"#,
        transfer.id,
    )
    .fetch_all(&mut **tx)
    .await?;
    if rows.len() != transfer.plan.targets.len()
        || rows.iter().any(|r| r.receipt.attempt != transfer.attempt)
    {
        return Err(Fenced);
    }
    let mut receipts = Vec::with_capacity(rows.len());
    let mut trees = Vec::new();
    for row in rows {
        receipts.push(row.receipt);
        if let Some(Json(tree)) = row.prepared_tree {
            trees.push(tree);
        } else if transfer.plan.kind == TransferKind::Release {
            return Err(Conflict);
        }
    }
    Ok((receipts, trees))
}

fn destination_groups(plan: &TransferPlan) -> impl Iterator<Item = &[TransferTarget]> {
    plan.targets
        .chunk_by(|a, b| a.repository_id == b.repository_id && a.arch == b.arch)
}

type ViewUpdates<'a> = HashMap<(i64, &'a str), &'a TransferViewUpdate>;

pub(super) fn validate_view_updates<'a>(
    plan: &TransferPlan,
    updates: &'a [TransferViewUpdate],
) -> Result<ViewUpdates<'a>, TransferError> {
    let mut by_target = HashMap::with_capacity(updates.len());
    for update in updates {
        let key = (update.target.repository_id, update.target.arch.as_str());
        if !update.manifest.is_valid()
            || update.expected.is_some_and(|revision| revision.0 <= 0)
            || plan
                .targets
                .binary_search_by(|target| (target.repository_id, target.arch.as_str()).cmp(&key))
                .is_err()
            || by_target.insert(key, update).is_some()
        {
            return Err(InvalidInput);
        }
    }
    Ok(by_target)
}

pub(super) async fn fence_writers(
    tx: &mut PgTransaction<'_>,
    plan: &TransferPlan,
) -> Result<(), TransferError> {
    // Never wait for a writer while holding the result locks it might need.
    for group in destination_groups(plan) {
        let target = &group[0];
        if !try_lock_repository_writer(tx, target.repository_id, &target.arch).await? {
            return Err(TransferError::WriterBusy);
        }
    }
    Ok(())
}

pub(super) async fn publish_views(
    tx: &mut PgTransaction<'_>,
    plan: &TransferPlan,
    updates: &ViewUpdates<'_>,
) -> Result<(), TransferError> {
    // All destination writer locks are held before any stable revision is read.
    for group in destination_groups(plan) {
        let destination = &group[0];
        let target = Target {
            repository_id: destination.repository_id,
            arch: destination.arch.clone(),
        };
        let update = updates.get(&(target.repository_id, target.arch.as_str()));
        let current = stable_revision(tx, &target).await.map_err(view_error)?;
        if current != update.and_then(|update| update.expected) {
            return Err(Conflict);
        }
        if let Some(update) = update {
            let new = create_view(
                tx,
                &target,
                ViewKind::Ordinary,
                update.expected,
                &update.manifest,
            )
            .await
            .map_err(view_error)?;
            publish_ordinary_with_writer(tx, &target, update.expected, new)
                .await
                .map_err(view_error)?;
        }
    }
    Ok(())
}

fn view_error(error: SccError) -> TransferError {
    match error {
        SccError::Conflict | SccError::Stale => Conflict,
        SccError::InvalidInput => InvalidInput,
        SccError::Database(error) => TransferError::Database(error),
        SccError::Build(error) => TransferError::Build(error),
        SccError::Json(error) => TransferError::Encoding(error),
    }
}

pub(super) async fn apply(
    tx: &mut PgTransaction<'_>,
    transfer: &Transfer,
    receipts: &[Json<Receipt>],
    trees: &[PreparedTree],
) -> Result<(), TransferError> {
    let plan = &transfer.plan;
    let mut loaded = Vec::with_capacity(plan.inputs.len());
    for input in &plan.inputs {
        loaded.push(inputs::load_with_origins(tx, input).await?);
    }
    let trees = prepared::validate_set_with_inputs(tx, transfer, trees, &loaded).await?;
    let mut originals = HashMap::new();
    let mut input_origins = Vec::with_capacity(plan.inputs.len());
    for (input, (files, origins)) in plan.inputs.iter().zip(loaded) {
        for (identity, file) in input.files.iter().zip(files) {
            originals.insert(identity.binary_id, file);
        }
        input_origins.push(origins);
    }
    let destinations = sources::register(tx, transfer, &trees).await?;
    let mut last_repository = None;
    let mut start = 0;
    // Canonical order groups producers by target. Resolve all replacements
    // before the target-scoped FK checks any fallback winner: a later
    // replacement could otherwise cascade-delete an earlier selection.
    for group in receipts.chunk_by(|a, b| a.repository_id == b.repository_id && a.arch == b.arch) {
        let t = &plan.targets[start];
        let target = Target {
            repository_id: t.repository_id,
            arch: t.arch.clone(),
        };
        let mut generation = t.generation;
        let mut changes = Vec::new();
        let mut manifests = Vec::with_capacity(group.len());
        for receipt in group {
            let (next, files) =
                install(tx, &target, receipt, &originals, generation, &mut changes).await?;
            generation = next;
            manifests.push(files);
        }
        let next = PgBinaries
            .update_full_entries(tx, &target, &changes, generation)
            .await?;
        for (offset, files) in manifests.into_iter().enumerate() {
            let pos = start + offset;
            let (package, revision) = destinations[pos];
            let data = serde_json::to_value(&files)?;
            let position = i32::try_from(pos).map_err(|_| InvalidInput)?;
            sqlx::query!(
                "UPDATE artifact_transfer_targets SET package_id=$3, revision_id=$4, generation=$5, files=$6
                 WHERE transfer_id=$1 AND position=$2 RETURNING position",
                transfer.id,position,package,revision,next,data,
            ).fetch_one(&mut **tx).await?;
            evidence::write(
                tx,
                transfer,
                position,
                next,
                &receipts[pos],
                &files,
                evidence::EvidenceInputs {
                    originals: &originals,
                    origins: &input_origins,
                },
            )
            .await?;
        }
        start += group.len();
        if last_repository != Some(t.repository_id) {
            handoff(tx, &target).await?;
            last_repository = Some(t.repository_id);
        }
    }
    append(
        tx,
        ArtifactTransferredV1::new(
            transfer.id,
            plan.kind,
            plan.source_package_id,
            plan.source_revision_id,
            transfer.attempt,
        ),
    )
    .await
}
