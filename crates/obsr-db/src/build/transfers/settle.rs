//! The short, database-only part of the transfer protocol.
use std::collections::{BTreeMap, HashMap};

use super::{
    Conflict, Fenced, InputFile, InvalidInput, Receipt, Selection, Transfer, TransferError,
    TransferPlan, TransferTarget, arch, inputs, sources,
};
use crate::{
    advisory,
    build::{
        Target,
        binaries::{BinaryFile, BinaryKind, BinaryRepository, FullChange, FullEntry, PgBinaries},
        describe_target,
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

async fn lock_inputs(tx: &mut PgTransaction<'_>, plan: &TransferPlan) -> Result<(), TransferError> {
    let mut generations = BTreeMap::new();
    for (repo, arch, generation) in plan
        .inputs
        .iter()
        .map(|i| (i.repository_id, &i.arch, i.generation))
        .chain(
            plan.targets
                .iter()
                .map(|t| (t.repository_id, &t.arch, t.generation)),
        )
    {
        if generations
            .insert((repo, arch.as_str()), generation)
            .is_some_and(|old| old != generation)
        {
            return Err(Conflict);
        }
    }
    let repos: Vec<_> = generations.keys().map(|k| k.0).collect();
    let packages: Vec<_> = plan
        .inputs
        .iter()
        .map(|i| i.package_id)
        .chain(plan.targets.iter().filter_map(|t| t.package_id))
        .chain([plan.source_package_id])
        .collect();
    sqlx::query!(
        "SELECT id FROM projects WHERE deleted_at IS NULL
         AND (id IN (SELECT project_id FROM repositories WHERE id=ANY($1))
              OR id IN (SELECT project_id FROM packages WHERE id=ANY($2)))
         ORDER BY id FOR UPDATE",
        &repos,
        &packages,
    )
    .fetch_all(&mut **tx)
    .await?;
    sqlx::query!(
        "SELECT id FROM packages WHERE id=ANY($1) ORDER BY id FOR UPDATE",
        &packages
    )
    .fetch_all(&mut **tx)
    .await?;
    for ((repo, arch), generation) in generations {
        sqlx::query!(
            "SELECT r.id FROM repositories r JOIN repository_architectures a ON a.repository_id=r.id
             JOIN projects p ON p.id=r.project_id WHERE r.id=$1 AND a.arch=$2
             AND p.deleted_at IS NULL FOR KEY SHARE OF r,a", repo, arch,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Conflict)?;
        // Absent rows are fenced by the zero-generation CAS on replacement.
        let actual = sqlx::query_scalar!(
            "SELECT generation FROM prpa_full_state WHERE repository_id=$1 AND arch=$2 FOR UPDATE",
            repo,
            arch
        )
        .fetch_optional(&mut **tx)
        .await?
        .unwrap_or(0);
        if actual != generation {
            return Err(Conflict);
        }
    }
    for t in &plan.targets {
        for &n in &t.inputs {
            let i = &plan.inputs[n];
            match plan.kind {
                TransferKind::Release => {
                    if t.arch != i.arch {
                        return Err(Conflict);
                    }
                    sqlx::query!(
                        "SELECT position FROM repository_release_targets
                         WHERE repository_id=$1 AND target_repository_id=$2 FOR SHARE",
                        i.repository_id,
                        t.repository_id,
                    )
                    .fetch_optional(&mut **tx)
                    .await?
                    .ok_or(Conflict)?;
                }
                TransferKind::Aggregate => {
                    sqlx::query!(
                        "SELECT position FROM aggregate_inputs
                         WHERE revision_id=$1 AND repository_id=$2 AND arch=$3
                           AND source_repository_id=$4 AND source_arch=$5
                           AND (source_package IS NULL OR source_package=$6) LIMIT 1 FOR SHARE",
                        plan.source_revision_id,
                        t.repository_id,
                        t.arch.as_str(),
                        i.repository_id,
                        i.arch.as_str(),
                        i.producer.as_str(),
                    )
                    .fetch_optional(&mut **tx)
                    .await?
                    .ok_or(Conflict)?;
                }
            }
        }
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

pub(super) async fn apply(
    tx: &mut PgTransaction<'_>,
    transfer: &Transfer,
) -> Result<(), TransferError> {
    let plan = &transfer.plan;
    let receipts=sqlx::query_scalar!(r#"SELECT receipt AS "receipt!: Json<Receipt>" FROM artifact_transfer_targets WHERE transfer_id=$1 AND receipt IS NOT NULL ORDER BY position"#,transfer.id).fetch_all(&mut **tx).await?;
    if receipts.len() != plan.targets.len()
        || receipts.iter().any(|r| r.attempt != transfer.attempt)
    {
        return Err(Fenced);
    }
    lock_inputs(tx, plan).await?;
    let mut originals = HashMap::new();
    for input in &plan.inputs {
        for (identity, file) in input.files.iter().zip(inputs::load(tx, input).await?) {
            originals.insert(identity.binary_id, file);
        }
    }
    let destinations = sources::register(tx, plan).await?;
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
            let data = serde_json::to_value(files)?;
            sqlx::query!(
                "UPDATE artifact_transfer_targets SET package_id=$3, revision_id=$4, generation=$5, files=$6
                 WHERE transfer_id=$1 AND position=$2 RETURNING position",
                transfer.id,i32::try_from(pos).map_err(|_|InvalidInput)?,package,revision,next,data,
            ).fetch_one(&mut **tx).await?;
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
