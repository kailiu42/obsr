//! File-level attestations from committed transfer receipts.

use std::collections::HashMap;

use obsr_model::types::{FileName, MultibuildName, Sha256};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgTransaction, types::Json};

use super::{
    Conflict, InputFile, InvalidInput, PgTransfers, Receipt, Transfer, TransferError, TransferInput,
};
use crate::build::{
    Target,
    binaries::{BinaryFile, BinaryOrigin},
    jobs::{JobAttempt, from_db_attempt},
};

const MAX_EVIDENCE_FILES: usize = 1024;

/// Exact file facts supplied by a caller looking up transfer evidence.
#[derive(Debug, Clone, Copy)]
pub struct EvidenceFile<'a> {
    /// Binary ID in the settled target, not the original input ID.
    pub binary_id: i64,
    /// Exact stored filename.
    pub filename: &'a FileName,
    /// Final bytes, after any signing.
    pub sha256: &'a Sha256,
    /// Length of the final file.
    pub size: u64,
    /// Originating build attempt, if supplied by the caller.
    pub job: Option<JobAttempt>,
}

/// Durable address of one target's committed receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TransferReceiptRef {
    /// Operation owning the receipt.
    pub transfer_id: i64,
    /// Target index in its canonical plan.
    pub position: i32,
    /// Winning transfer attempt.
    pub attempt: i64,
    /// Repository generation produced by settlement.
    pub generation: i64,
}

/// Signing attestation carried by the target receipt.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct TransferSignatureEvidence {
    /// Effective policy validated at settlement.
    pub policy_digest: Sha256,
    /// Fingerprint of the signing key.
    pub fingerprint: String,
    /// Winning signing attempt, not the build or transfer attempt.
    pub sign_attempt: i32,
}

/// Origin and settlement facts for one exact file.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommittedFileEvidence {
    /// Receipt that wrote this target file at the requested generation.
    pub receipt: TransferReceiptRef,
    /// Destination source package ID.
    pub package_id: i64,
    /// Destination source revision recorded by settlement.
    pub revision_id: i64,
    /// Exact input ID from this receipt; also identifies the file in `upstream`.
    pub input_binary_id: i64,
    /// Originating build attempt. Old receipts may not prove it.
    pub job: Option<JobAttempt>,
    /// Signing metadata for the receipt as a whole, not a claim this file was modified.
    pub signature: Option<TransferSignatureEvidence>,
    /// Prior transfer that supplied this exact input file, when proven.
    pub upstream: Option<TransferReceiptRef>,
}

/// Result for one requested file, without substituting a newer receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileEvidence {
    /// All supplied facts match a committed transfer.
    Verified(CommittedFileEvidence),
    /// No committed evidence for the ID, or a required fact is unknown to an old receipt.
    Missing,
    /// The ID is attested, but at a different scope or generation, or with different file facts.
    Mismatch,
}

/// File evidence and both generations as observed in the caller's snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EvidenceLookup {
    /// Exact settlement generation supplied in the request.
    pub committed_generation: i64,
    /// Generation of the live repository index, or `None` if the target no longer exists.
    pub live_generation: Option<i64>,
    /// Results in request order, including repeated IDs.
    pub files: Vec<FileEvidence>,
}

#[derive(sqlx::FromRow)]
struct EvidenceRow {
    live_generation: Option<i64>,
    recorded: bool,
    transfer_id: Option<i64>,
    position: Option<i32>,
    attempt: Option<i64>,
    package_id: Option<i64>,
    revision_id: Option<i64>,
    filename: Option<String>,
    sha256: Option<String>,
    size: Option<i64>,
    input_binary_id: Option<i64>,
    job_id: Option<i64>,
    job_attempt: Option<i32>,
    signature: Option<Json<TransferSignatureEvidence>>,
    upstream_transfer_id: Option<i64>,
    upstream_position: Option<i32>,
    upstream_attempt: Option<i64>,
    upstream_generation: Option<i64>,
}

impl EvidenceRow {
    fn check(
        self,
        file: &EvidenceFile<'_>,
        generation: i64,
    ) -> Result<FileEvidence, TransferError> {
        let Some(transfer_id) = self.transfer_id else {
            return Ok(if self.recorded {
                FileEvidence::Mismatch
            } else {
                FileEvidence::Missing
            });
        };
        if self.filename.as_deref() != Some(file.filename.as_str())
            || self.sha256.as_deref() != Some(file.sha256.as_str())
            || self.size.and_then(|size| u64::try_from(size).ok()) != Some(file.size)
        {
            return Ok(FileEvidence::Mismatch);
        }
        let job = evidence_job(self.job_id, self.job_attempt)?;
        if let Some(expected) = file.job {
            match job {
                Some(actual) if actual == expected => {}
                Some(_) => return Ok(FileEvidence::Mismatch),
                None => return Ok(FileEvidence::Missing),
            }
        }
        let upstream = self
            .upstream_transfer_id
            .map(|transfer_id| {
                Ok::<_, TransferError>(TransferReceiptRef {
                    transfer_id,
                    position: self.upstream_position.ok_or(Conflict)?,
                    attempt: self.upstream_attempt.ok_or(Conflict)?,
                    generation: self.upstream_generation.ok_or(Conflict)?,
                })
            })
            .transpose()?;
        Ok(FileEvidence::Verified(CommittedFileEvidence {
            receipt: TransferReceiptRef {
                transfer_id,
                position: self.position.ok_or(Conflict)?,
                attempt: self.attempt.ok_or(Conflict)?,
                generation,
            },
            package_id: self.package_id.ok_or(Conflict)?,
            revision_id: self.revision_id.ok_or(Conflict)?,
            input_binary_id: self.input_binary_id.ok_or(Conflict)?,
            job,
            signature: self.signature.map(|Json(signature)| signature),
            upstream,
        }))
    }
}

impl PgTransfers {
    /// Looks up up to 1,024 files in one committed generation of one full producer.
    ///
    /// The caller owns the snapshot. Live generation is informational and
    /// does not have to match the requested generation. No live binary or job
    /// is used to replace missing evidence.
    ///
    /// # Errors
    ///
    /// Returns [`TransferError::InvalidInput`] for a batch over the limit,
    /// nonpositive IDs, or a negative generation, and propagates database errors.
    pub async fn target_evidence(
        &self,
        connection: &mut PgConnection,
        target: &Target,
        producer: &MultibuildName,
        committed_generation: i64,
        files: &[EvidenceFile<'_>],
    ) -> Result<EvidenceLookup, TransferError> {
        if files.len() > MAX_EVIDENCE_FILES
            || target.repository_id <= 0
            || committed_generation < 0
            || files.iter().any(|file| file.binary_id <= 0)
        {
            return Err(InvalidInput);
        }
        let ids: Vec<_> = files.iter().map(|file| file.binary_id).collect();
        let rows = sqlx::query_as::<_, EvidenceRow>(
            "SELECT CASE WHEN a.repository_id IS NOT NULL THEN COALESCE(s.generation, 0) END
                     AS live_generation,
                    f.binary_id IS NOT NULL OR EXISTS (
                        SELECT FROM artifact_transfer_files other
                        JOIN artifact_transfers op ON op.id = other.transfer_id AND op.state = 'committed'
                        WHERE other.binary_id = q.id
                    ) AS recorded,
                    f.transfer_id, f.position, f.attempt, t.package_id, t.revision_id,
                    f.filename, f.sha256, f.size, f.input_binary_id, f.job_id, f.job_attempt,
                    NULLIF(t.receipt->'signature', 'null'::jsonb) - 'signed_outputs' AS signature,
                    f.upstream_transfer_id, f.upstream_position,
                    up.attempt AS upstream_attempt, u.generation AS upstream_generation
             FROM (VALUES (1)) AS anchor(n)
             LEFT JOIN repository_architectures a ON a.repository_id = $2 AND a.arch = $3
             LEFT JOIN prpa_full_state s USING (repository_id, arch)
             LEFT JOIN unnest($1::bigint[]) WITH ORDINALITY AS q(id, ord) ON true
             LEFT JOIN LATERAL (
                 SELECT e.*, op.attempt
                 FROM artifact_transfer_files e
                 JOIN artifact_transfers op ON op.id = e.transfer_id AND op.state = 'committed'
                 WHERE e.binary_id = q.id AND e.repository_id = $2 AND e.arch = $3
                   AND e.producer = $4 AND e.generation = $5
             ) f ON true
             LEFT JOIN artifact_transfer_targets t
                 ON (t.transfer_id, t.position) = (f.transfer_id, f.position)
             LEFT JOIN artifact_transfers up ON up.id = f.upstream_transfer_id
             LEFT JOIN artifact_transfer_targets u
                 ON (u.transfer_id, u.position) = (f.upstream_transfer_id, f.upstream_position)
             ORDER BY q.ord",
        )
        .bind(&ids)
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(producer.as_str())
        .bind(committed_generation)
        .fetch_all(connection)
        .await?;
        let live_generation = rows.first().and_then(|row| row.live_generation);
        let files = rows
            .into_iter()
            .zip(files)
            .map(|(row, file)| row.check(file, committed_generation))
            .collect::<Result<_, _>>()?;
        Ok(EvidenceLookup {
            committed_generation,
            live_generation,
            files,
        })
    }
}

fn evidence_job(
    id: Option<i64>,
    attempt: Option<i32>,
) -> Result<Option<JobAttempt>, TransferError> {
    id.zip(attempt)
        .map(|(id, attempt)| from_db_attempt(id, attempt).map_err(Into::into))
        .transpose()
}

fn binary_job(file: &BinaryFile) -> Result<JobAttempt, TransferError> {
    match file.origin {
        BinaryOrigin::Job { id, attempt } => Ok(JobAttempt { id, attempt }),
        BinaryOrigin::Upload => Err(Conflict),
    }
}

#[derive(sqlx::FromRow)]
struct InputOriginRow {
    ord: i64,
    transfer_id: i64,
    position: i32,
    attempt: i64,
    generation: i64,
    package_id: i64,
    revision_id: i64,
    filename: String,
    sha256: String,
    size: i64,
    job_id: Option<i64>,
    job_attempt: Option<i32>,
}

/// Finds the settlement that supplied each live input, if it was transferred.
pub(super) async fn input_origins(
    connection: &mut PgConnection,
    input: &TransferInput,
    files: &[BinaryFile],
) -> Result<Vec<Option<TransferReceiptRef>>, TransferError> {
    let ids: Vec<_> = input.files.iter().map(|file| file.binary_id).collect();
    // A later generation on the same target may touch only another producer.
    // Use the last settlement of this still-live row at or before the pinned
    // input snapshot; don't select a receipt by package/revision or final bytes first.
    let rows = sqlx::query_as::<_, InputOriginRow>(
        "SELECT q.ord, f.transfer_id, f.position, f.attempt, f.generation,
                t.package_id, t.revision_id, f.filename, f.sha256, f.size, f.job_id, f.job_attempt
         FROM unnest($1::bigint[]) WITH ORDINALITY AS q(id, ord)
         JOIN LATERAL (
             SELECT e.*, op.attempt
             FROM artifact_transfer_files e
             JOIN artifact_transfers op ON op.id = e.transfer_id AND op.state = 'committed'
             WHERE e.binary_id = q.id AND e.repository_id = $2 AND e.arch = $3
               AND e.producer = $4 AND e.generation <= $5
             ORDER BY e.generation DESC LIMIT 1
         ) f ON true
         JOIN artifact_transfer_targets t ON (t.transfer_id, t.position) = (f.transfer_id, f.position)",
    )
    .bind(&ids)
    .bind(input.repository_id)
    .bind(input.arch.as_str())
    .bind(input.producer.as_str())
    .bind(input.generation)
    .fetch_all(connection)
    .await?;
    let mut origins = vec![None; ids.len()];
    for row in rows {
        let index = usize::try_from(row.ord - 1).expect("ordinal came from the input array");
        let file = &files[index];
        let job = binary_job(file)?;
        if row.package_id != input.package_id
            || row.revision_id != input.revision_id
            || row.filename != file.filename.as_str()
            || row.sha256 != file.sha256.as_str()
            || u64::try_from(row.size) != Ok(file.size)
            || evidence_job(row.job_id, row.job_attempt)?.is_some_and(|expected| job != expected)
        {
            return Err(Conflict);
        }
        origins[index] = Some(TransferReceiptRef {
            transfer_id: row.transfer_id,
            position: row.position,
            attempt: row.attempt,
            generation: row.generation,
        });
    }
    Ok(origins)
}

#[derive(Serialize)]
struct FileRecord<'file> {
    binary_id: i64,
    filename: &'file FileName,
    sha256: &'file Sha256,
    size: i64,
    input_position: i32,
    input_binary_id: i64,
    job_id: i64,
    job_attempt: i32,
    upstream_transfer_id: Option<i64>,
    upstream_position: Option<i32>,
}

pub(super) struct EvidenceInputs<'data> {
    pub(super) originals: &'data HashMap<i64, BinaryFile>,
    pub(super) origins: &'data [Vec<Option<TransferReceiptRef>>],
}

pub(super) async fn write(
    tx: &mut PgTransaction<'_>,
    transfer: &Transfer,
    pos: i32,
    generation: i64,
    receipt: &Receipt,
    files: &[InputFile],
    inputs: EvidenceInputs<'_>,
) -> Result<(), TransferError> {
    let target = &transfer.plan.targets[usize::try_from(pos).map_err(|_| InvalidInput)?];
    let mut sources = HashMap::new();
    for &index in &target.inputs {
        let input = &transfer.plan.inputs[index];
        let refs = &inputs.origins[index];
        let input_position = i32::try_from(index).map_err(|_| InvalidInput)?;
        for (file, upstream) in input.files.iter().zip(refs) {
            sources.insert(file.binary_id, (input_position, upstream));
        }
    }
    let source_by_name: HashMap<_, _> = receipt
        .files
        .iter()
        .map(|output| (&output.filename, output))
        .collect();
    let mut records = Vec::with_capacity(files.len());
    for file in files {
        let output = source_by_name.get(&file.filename).ok_or(Conflict)?;
        let (input_position, upstream) = sources.get(&output.binary_id).ok_or(Conflict)?;
        let original = inputs.originals.get(&output.binary_id).ok_or(Conflict)?;
        let job = binary_job(original)?;
        records.push(FileRecord {
            binary_id: file.binary_id,
            filename: &file.filename,
            sha256: &file.sha256,
            size: i64::try_from(output.size).map_err(|_| InvalidInput)?,
            input_position: *input_position,
            input_binary_id: output.binary_id,
            job_id: job.id.get(),
            job_attempt: i32::try_from(job.attempt.get()).map_err(|_| InvalidInput)?,
            upstream_transfer_id: upstream.map(|r| r.transfer_id),
            upstream_position: upstream.map(|r| r.position),
        });
    }
    sqlx::query(
        "INSERT INTO artifact_transfer_files (
             transfer_id, position, repository_id, arch, producer, generation,
             binary_id, filename, sha256, size, input_position, input_binary_id, job_id, job_attempt,
             upstream_transfer_id, upstream_position
         )
         SELECT $1, $2, $3, $4, $5, $6, f.*
         FROM jsonb_to_recordset($7::jsonb) AS f(
             binary_id bigint, filename text, sha256 text, size bigint, input_position integer,
             input_binary_id bigint, job_id bigint, job_attempt integer, upstream_transfer_id bigint,
             upstream_position integer
         )",
    )
    .bind(transfer.id)
    .bind(pos)
    .bind(receipt.repository_id)
    .bind(receipt.arch.as_str())
    .bind(receipt.producer.as_str())
    .bind(generation)
    .bind(Json(records))
    .execute(&mut **tx)
    .await?;
    Ok(())
}
