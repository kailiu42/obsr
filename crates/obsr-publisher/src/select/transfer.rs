use anyhow::{Context, Result, bail, ensure};
use obsr_db::build::Target;
use obsr_db::build::binaries::Binary;
use obsr_db::build::jobs::JobAttempt;
use obsr_db::build::transfers::{CommittedFileEvidence, EvidenceFile, FileEvidence, PgTransfers};
use obsr_filestore::BuildReader;
use obsr_model::types::{Attempt, JobId, MultibuildName, Sha256};
use obsr_storage_client::v1::transfer::TransferView;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use super::debian::attempt;
use super::manifest::Provenance;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
    pub(super) marker: TransferView,
    pub(super) position: i32,
    pub(super) revision_id: i64,
    pub(super) signature: Option<Signature>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Signature {
    pub(super) policy_digest: Sha256,
    pub(super) fingerprint: String,
    pub(super) sign_attempt: i32,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FileReceipt {
    pub(super) input_binary_id: i64,
    pub(super) job: (JobId, Attempt),
}

pub(super) fn check_view(marker: TransferView, reader: &BuildReader) -> Result<bool> {
    let Some(bytes) = reader.transfer_marker()? else {
        return Ok(false);
    };
    Ok(marker == serde_json::from_slice(&bytes).context("invalid transfer readiness marker")?)
}

/// Binds every indexed output to the committed receipt, preserving its own input and job.
pub(super) async fn prove(
    conn: &mut PgConnection,
    target: &Target,
    producer: &MultibuildName,
    generation: i64,
    marker: TransferView,
    binaries: &[Binary],
) -> Result<(Receipt, Provenance, Vec<FileReceipt>)> {
    ensure!(
        marker.transfer_id > 0
            && marker.attempt > 0
            && (1..=generation).contains(&marker.generation),
        "transfer view is ahead of the checkpoint or uncommitted for {producer} in {}/{}",
        target.repository_id,
        target.arch
    );
    let mut first: Option<CommittedFileEvidence> = None;
    let mut proofs = Vec::with_capacity(binaries.len());
    for chunk in binaries.chunks(1024) {
        let requests: Vec<_> = chunk
            .iter()
            .map(|binary| {
                let file = &binary.file;
                let job = attempt(file.origin)
                    .with_context(|| format!("missing job identity for {}", file.filename))?;
                Ok(EvidenceFile {
                    binary_id: binary.id,
                    filename: &file.filename,
                    sha256: &file.sha256,
                    size: file.size,
                    job: Some(job),
                })
            })
            .collect::<Result<_>>()?;
        let lookup = PgTransfers
            .target_evidence(conn, target, producer, marker.generation, &requests)
            .await?;
        ensure!(
            lookup.live_generation == Some(generation) && lookup.files.len() == requests.len(),
            "transfer evidence no longer matches the checkpoint for {producer}"
        );
        for (request, proof) in requests.into_iter().zip(lookup.files) {
            let FileEvidence::Verified(proof) = proof else {
                bail!(
                    "missing or conflicting transfer evidence for {}",
                    request.filename
                );
            };
            ensure!(
                proof.receipt.transfer_id == marker.transfer_id
                    && proof.receipt.attempt == marker.attempt
                    && proof.receipt.generation == marker.generation
                    && first.as_ref().is_none_or(|a| {
                        a.receipt == proof.receipt
                            && a.package_id == proof.package_id
                            && a.revision_id == proof.revision_id
                            && a.signature == proof.signature
                    }),
                "incompatible committed transfer evidence for {}",
                request.filename
            );
            let JobAttempt { id, attempt } = proof.job.context("missing committed file job")?;
            proofs.push(FileReceipt {
                input_binary_id: proof.input_binary_id,
                job: (id, attempt),
            });
            if first.is_none() {
                first = Some(proof);
            }
        }
    }
    let first = first.context("missing committed file evidence")?;
    Ok((
        Receipt {
            marker,
            position: first.receipt.position,
            revision_id: first.revision_id,
            signature: first.signature.map(|s| Signature {
                policy_digest: s.policy_digest,
                fingerprint: s.fingerprint,
                sign_attempt: s.sign_attempt,
            }),
        },
        Provenance {
            package_id: first.package_id,
            path_repository_id: None,
        },
        proofs,
    ))
}
